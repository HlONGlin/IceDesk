use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use rand::Rng;
use tokio::sync::{Notify, OnceCell};

use crate::{
    config::{BalanceStrategy, OutboundConfig},
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, Outbound, UdpPacketSocket},
    types::TargetAddr,
};

use super::{health::Health, udp, GroupState};

pub(super) fn members(config: &OutboundConfig) -> Option<&[String]> {
    match config {
        OutboundConfig::LoadBalance { proxies, .. }
        | OutboundConfig::Selector { proxies, .. }
        | OutboundConfig::UrlTest { proxies, .. }
        | OutboundConfig::Fallback { proxies, .. } => Some(proxies),
        _ => None,
    }
}

pub(super) struct Group {
    name: String,
    members: Arc<[Arc<dyn Outbound>]>,
    choice: Choice,
}

enum Choice {
    RoundRobin(AtomicUsize),
    Random,
    ConsistentHashing,
    Selected(AtomicUsize),
    Health(Health, &'static str),
}

impl Group {
    pub(super) fn new(config: &OutboundConfig, members: Vec<Arc<dyn Outbound>>) -> Result<Self> {
        let name = config.name().to_owned();
        if members.is_empty() {
            return Err(CoreError::InvalidConfig(format!(
                "outbound group {name:?} is empty"
            )));
        }
        let members: Arc<[Arc<dyn Outbound>]> = members.into();
        let choice = match config {
            OutboundConfig::LoadBalance {
                strategy: BalanceStrategy::RoundRobin,
                ..
            } => Choice::RoundRobin(AtomicUsize::new(0)),
            OutboundConfig::LoadBalance {
                strategy: BalanceStrategy::Random,
                ..
            } => Choice::Random,
            OutboundConfig::LoadBalance {
                strategy: BalanceStrategy::ConsistentHashing,
                ..
            } => Choice::ConsistentHashing,
            OutboundConfig::Selector { .. } => Choice::Selected(AtomicUsize::new(0)),
            OutboundConfig::UrlTest {
                url,
                interval_secs,
                tolerance_ms,
                lazy,
                ..
            } => Choice::Health(
                Health::new(
                    members.clone(),
                    url.as_deref(),
                    *interval_secs,
                    Some(tolerance_ms.unwrap_or(150)),
                    *lazy,
                )?,
                "URLTest",
            ),
            OutboundConfig::Fallback {
                url,
                interval_secs,
                lazy,
                ..
            } => Choice::Health(
                Health::new(members.clone(), url.as_deref(), *interval_secs, None, *lazy)?,
                "Fallback",
            ),
            _ => unreachable!("expected group config"),
        };
        let group = Self {
            name,
            members,
            choice,
        };
        if let OutboundConfig::Selector { selected, .. } = config {
            group.select(selected)?;
        }
        Ok(group)
    }

    pub(super) fn stop_health(&self) -> Option<tokio::task::JoinHandle<()>> {
        match &self.choice {
            Choice::Health(health, _) => health.stop(),
            _ => None,
        }
    }

    pub(super) fn select(&self, target: &str) -> Result<()> {
        let Choice::Selected(selected) = &self.choice else {
            return Err(CoreError::InvalidConfig(format!(
                "{:?} is not a selector",
                self.name
            )));
        };
        let index = self
            .members
            .iter()
            .position(|member| member.name() == target)
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!("{target:?} is not a member of {:?}", self.name))
            })?;
        selected.store(index, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn state(&self) -> GroupState {
        let (kind, now) = match &self.choice {
            Choice::Selected(index) => (
                "Selector",
                Some(self.members[index.load(Ordering::Relaxed)].name().into()),
            ),
            Choice::Health(health, kind) => {
                (*kind, Some(self.members[health.active()].name().into()))
            }
            Choice::RoundRobin(_) | Choice::Random | Choice::ConsistentHashing => {
                ("LoadBalance", None)
            }
        };
        GroupState {
            name: self.name.clone(),
            kind,
            now,
            all: self
                .members
                .iter()
                .map(|member| member.name().into())
                .collect(),
        }
    }

    fn next(&self) -> usize {
        match &self.choice {
            Choice::RoundRobin(counter) => {
                counter.fetch_add(1, Ordering::Relaxed) % self.members.len()
            }
            Choice::Random => rand::rng().random_range(0..self.members.len()),
            Choice::Selected(index) => index.load(Ordering::Relaxed),
            Choice::Health(health, _) => {
                health.start();
                health.active()
            }
            Choice::ConsistentHashing => unreachable!("hashing requires a destination"),
        }
    }

    fn after_dial(&self, index: usize, ok: bool) -> Option<usize> {
        let Choice::Health(health, _) = &self.choice else {
            return None;
        };
        health.record(index, ok);
        let current = health.active();
        (!ok && current != index).then_some(current)
    }
}

fn hash_order(members: &[Arc<dyn Outbound>], target: &TargetAddr) -> Vec<usize> {
    let host = target.host().trim_end_matches('.').to_ascii_lowercase();
    let mut key = blake3::Hasher::new();
    key.update(host.as_bytes());
    key.update(b"\0");
    // Rendezvous hashing keeps assignments stable when members are reordered
    // or when an unavailable member is skipped.
    let mut ranked: Vec<_> = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let mut key = key.clone();
            key.update(member.name().as_bytes());
            (
                key.finalize().as_bytes()[..8]
                    .try_into()
                    .map(u64::from_le_bytes)
                    .unwrap(),
                index,
            )
        })
        .collect();
    ranked.sort_unstable_by(|a, b| b.cmp(a));
    ranked.into_iter().map(|(_, index)| index).collect()
}

impl Outbound for Group {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        match self.choice {
            Choice::Selected(_) => "SELECTOR",
            Choice::Health(_, kind) => kind,
            _ => "LOAD-BALANCE",
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            if matches!(self.choice, Choice::ConsistentHashing) {
                let mut last = CoreError::Rejected;
                for index in hash_order(&self.members, target) {
                    match self.members[index].dial_tcp(target).await {
                        Ok(stream) => return Ok(stream),
                        Err(error) => last = error,
                    }
                }
                return Err(last);
            }
            let index = self.next();
            let result = self.members[index].dial_tcp(target).await;
            if let Some(next) = self.after_dial(index, result.is_ok()) {
                let result = self.members[next].dial_tcp(target).await;
                self.after_dial(next, result.is_ok());
                return result;
            }
            result
        })
    }

    fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
        Box::pin(async move {
            if matches!(self.choice, Choice::ConsistentHashing) {
                return Ok(Box::new(HashUdp {
                    members: self.members.clone(),
                    sockets: (0..self.members.len()).map(|_| OnceCell::new()).collect(),
                    ready: Notify::new(),
                }) as BoxedUdpSocket);
            }
            let index = self.next();
            let result = self.members[index].dial_udp().await;
            if let Some(next) = self.after_dial(index, result.is_ok()) {
                let result = self.members[next].dial_udp().await;
                self.after_dial(next, result.is_ok());
                return result;
            }
            result
        })
    }
}

struct HashUdp {
    members: Arc<[Arc<dyn Outbound>]>,
    sockets: Vec<OnceCell<BoxedUdpSocket>>,
    ready: Notify,
}

impl UdpPacketSocket for HashUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut last = CoreError::Rejected;
            for index in hash_order(&self.members, target) {
                let entry = &self.sockets[index];
                let socket = entry
                    .get_or_try_init(|| self.members[index].dial_udp())
                    .await;
                match socket {
                    Ok(socket) => {
                        self.ready.notify_waiters();
                        match socket.send_to(payload, target).await {
                            Ok(len) => return Ok(len),
                            Err(error) => last = error,
                        }
                    }
                    Err(error) => last = error,
                }
            }
            Err(last)
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            use futures_util::{stream::FuturesUnordered, StreamExt as _};
            let mut reads = FuturesUnordered::new();
            let mut polling = vec![false; self.sockets.len()];
            let mut last = None;
            loop {
                let ready = self.ready.notified();
                for (entry, polling) in self.sockets.iter().zip(&mut polling) {
                    let Some(socket) = entry.get().filter(|_| !*polling) else {
                        continue;
                    };
                    *polling = true;
                    reads.push(async move {
                        let mut packet = vec![0; udp::MAX_DATAGRAM];
                        let (len, from) = socket.recv_from(&mut packet).await?;
                        packet.truncate(len);
                        Ok((packet, from))
                    });
                }
                if reads.is_empty() {
                    if let Some(last) = last.take() {
                        return Err(last);
                    }
                }
                tokio::select! {
                    _ = ready => {},
                    Some(result) = reads.next() => match result {
                        Ok((packet, from)) => return Ok((udp::copy_packet(&packet, buf)?, from)),
                        Err(error) => last = Some(error),
                    },
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundRegistry;
    use crate::traits::OutboundResolver;

    #[test]
    fn consistent_hash_normalizes_hosts_and_survives_reordering() {
        let configs =
            ["east", "west", "north"].map(|name| OutboundConfig::Direct { name: name.into() });
        let registry = OutboundRegistry::from_configs(&configs).unwrap();
        let mut members: Vec<_> = configs
            .iter()
            .map(|config| registry.resolve(config.name()).unwrap())
            .collect();
        let target = |host: &str, port| TargetAddr::Domain(host.to_owned(), port);
        let a = target("EXAMPLE.test.", 443);
        let b = target("example.test", 80);
        assert_eq!(hash_order(&members, &a), hash_order(&members, &b));
        let selected = members[hash_order(&members, &a)[0]].name().to_owned();
        members.reverse();
        assert_eq!(members[hash_order(&members, &b)[0]].name(), selected);
    }

    #[test]
    fn registry_exposes_health_group_kinds_and_current_member() {
        let registry = OutboundRegistry::from_configs(&[
            OutboundConfig::Direct {
                name: "direct".into(),
            },
            OutboundConfig::UrlTest {
                name: "latency".into(),
                proxies: vec!["direct".into()],
                url: None,
                interval_secs: None,
                tolerance_ms: None,
                lazy: true,
            },
            OutboundConfig::Fallback {
                name: "priority".into(),
                proxies: vec!["latency".into()],
                url: None,
                interval_secs: None,
                lazy: true,
            },
        ])
        .unwrap();
        let states = registry.group_states();
        assert_eq!(states[0].kind, "URLTest");
        assert_eq!(states[0].now.as_deref(), Some("direct"));
        assert_eq!(states[1].kind, "Fallback");
        assert_eq!(states[1].now.as_deref(), Some("latency"));
    }

    #[tokio::test]
    async fn consistent_hash_udp_routes_each_host_on_a_shared_socket() {
        use tokio::{
            net::UdpSocket,
            time::{timeout, Duration},
        };

        timeout(Duration::from_secs(2), async {
            let registry = OutboundRegistry::from_configs(&[
                OutboundConfig::Direct {
                    name: "east".into(),
                },
                OutboundConfig::Direct {
                    name: "west".into(),
                },
                OutboundConfig::LoadBalance {
                    name: "stable".into(),
                    proxies: vec!["east".into(), "west".into()],
                    strategy: BalanceStrategy::ConsistentHashing,
                },
            ])
            .unwrap();
            let proxy = registry.resolve("stable").unwrap();
            let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let second = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            let a = TargetAddr::Ip(first.local_addr().unwrap());
            let b = TargetAddr::Ip(second.local_addr().unwrap());
            let members = [
                registry.resolve("east").unwrap(),
                registry.resolve("west").unwrap(),
            ];
            let should_share = hash_order(&members, &a)[0] == hash_order(&members, &b)[0];
            let socket = proxy.dial_udp().await.unwrap();
            let mut wire = [0; 4];
            socket.send_to(b"one", &a).await.unwrap();
            let (n, from_a) = first.recv_from(&mut wire).await.unwrap();
            assert_eq!(&wire[..n], b"one");
            socket.send_to(b"two", &b).await.unwrap();
            let (n, from_b) = second.recv_from(&mut wire).await.unwrap();
            assert_eq!(&wire[..n], b"two");
            assert_eq!(from_a == from_b, should_share);
            first.send_to(b"one", from_a).await.unwrap();
            second.send_to(b"two", from_b).await.unwrap();
            let mut replies = Vec::new();
            for _ in 0..2 {
                let (len, from) = socket.recv_from(&mut wire).await.unwrap();
                replies.push((wire[..len].to_vec(), from));
            }
            replies.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(replies, [(b"one".to_vec(), a), (b"two".to_vec(), b)]);
        })
        .await
        .unwrap();
    }
}
