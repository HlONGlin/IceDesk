use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use http::Uri;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::Notify,
    task::JoinSet,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{DnsConfig, OutboundConfig, TlsConfig},
    error::{CoreError, Result},
    traits::{Outbound, OutboundResolver},
    types::TargetAddr,
    DnsResolver,
};

use super::{tls::TlsClient, unbracket};

const MAX_CONCURRENT_PROBES: usize = 16;

pub(super) struct Health {
    shared: Arc<Shared>,
    worker: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct Shared {
    members: Arc<[Arc<dyn Outbound>]>,
    state: Mutex<State>,
    probe: Probe,
    interval: Duration,
    tolerance: Option<f64>,
    wake: Notify,
    cancel: CancellationToken,
}

struct State {
    active: usize,
    members: Vec<Member>,
}

#[derive(Clone, Default)]
struct Member {
    unavailable: bool,
    failures: u8,
    latency: Option<f64>,
    generation: u64,
}

impl Health {
    pub(super) fn new(
        members: Arc<[Arc<dyn Outbound>]>,
        url: Option<&str>,
        interval: Option<u64>,
        tolerance: Option<u32>,
        lazy: bool,
    ) -> Result<Self> {
        let state = State {
            active: 0,
            members: vec![Member::default(); members.len()],
        };
        let health = Self {
            shared: Arc::new(Shared {
                members,
                state: Mutex::new(state),
                probe: Probe::new(url.unwrap_or("http://www.gstatic.com/generate_204"))?,
                interval: Duration::from_secs(interval.filter(|&value| value != 0).unwrap_or(300)),
                tolerance: tolerance.map(f64::from),
                wake: Notify::new(),
                cancel: CancellationToken::new(),
            }),
            worker: Mutex::new(None),
        };
        if !lazy {
            health.start();
        }
        Ok(health)
    }

    pub(super) fn start(&self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
            if worker.is_none() && !self.shared.cancel.is_cancelled() {
                *worker = Some(runtime.spawn(self.shared.clone().run()));
            }
        }
    }

    pub(super) fn stop(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.shared.cancel.cancel();
        self.worker.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    pub(super) fn active(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
    }

    pub(super) fn record(&self, index: usize, ok: bool) {
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let member = &mut state.members[index];
        if ok {
            member.failures = 0;
        } else {
            member.failures = member.failures.saturating_add(1);
            if member.failures >= 2 && !member.unavailable {
                member.unavailable = true;
                member.generation = member.generation.wrapping_add(1);
                state.choose(self.shared.tolerance);
                self.shared.wake.notify_one();
            }
        }
    }
}

impl Drop for Health {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

impl State {
    fn choose(&mut self, tolerance: Option<f64>) {
        let mut healthy = self
            .members
            .iter()
            .enumerate()
            .filter(|(_, member)| !member.unavailable);
        let best = if tolerance.is_some() {
            healthy.min_by(|(_, a), (_, b)| {
                a.latency
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&b.latency.unwrap_or(f64::INFINITY))
            })
        } else {
            healthy.next()
        };
        if let Some((best, candidate)) = best {
            let active = &self.members[self.active];
            if active.unavailable
                || tolerance.is_none_or(|tolerance| {
                    candidate.latency.is_some_and(|latency| {
                        latency + tolerance < active.latency.unwrap_or(f64::INFINITY)
                    })
                })
            {
                self.active = best;
            }
        }
    }
}

impl Shared {
    async fn run(self: Arc<Self>) {
        let mut timer = time::interval(self.interval);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = timer.tick() => {},
                _ = self.wake.notified() => {},
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                _ = self.probe_members() => {},
            }
        }
    }

    async fn probe_members(self: &Arc<Self>) {
        let mut pending = JoinSet::new();
        // Capture the whole batch before awaiting, without holding the state lock.
        let generations: Vec<_> = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .members
            .iter()
            .map(|member| member.generation)
            .collect();
        let mut samples = Vec::with_capacity(generations.len());
        for (index, generation) in generations.into_iter().enumerate() {
            if pending.len() >= MAX_CONCURRENT_PROBES {
                if let Some(Ok(sample)) = pending.join_next().await {
                    samples.push(sample);
                }
            }
            let shared = self.clone();
            pending.spawn(async move {
                let start = Instant::now();
                let result = time::timeout(
                    Duration::from_secs(4),
                    shared.probe.check(&*shared.members[index]),
                )
                .await;
                (
                    index,
                    generation,
                    matches!(result, Ok(Ok(()))).then(|| start.elapsed().as_secs_f64() * 1000.0),
                )
            });
        }
        // Apply one complete sample batch so a fast response cannot displace an
        // incumbent whose response is still in flight within the tolerance.
        while let Some(result) = pending.join_next().await {
            if let Ok(sample) = result {
                samples.push(sample);
            }
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (index, generation, latency) in samples {
            let member = &mut state.members[index];
            if member.generation == generation {
                member.unavailable = latency.is_none();
                if let Some(latency) = latency {
                    member.failures = 0;
                    member.latency = Some(
                        member
                            .latency
                            .map_or(latency, |old| old * 0.75 + latency * 0.25),
                    );
                }
            }
        }
        state.choose(self.tolerance);
    }
}

/// Measures a single HTTP(S) request through the named outbound.
pub async fn probe_outbound_delay(
    outbounds: &[OutboundConfig],
    dns: Option<&DnsConfig>,
    target_outbound: &str,
    url: &str,
    timeout: Duration,
) -> Result<u32> {
    let dns = Arc::new(DnsResolver::from_config(dns)?);
    let registry = crate::engine::registry(outbounds, None, dns)?;
    let outbound = registry
        .resolve(target_outbound)
        .ok_or_else(|| CoreError::OutboundNotFound(target_outbound.to_owned()))?;
    let probe = Probe::new(url)?;
    let start = Instant::now();
    time::timeout(timeout, probe.check(outbound.as_ref()))
        .await
        .map_err(std::io::Error::from)??;
    Ok(start.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32)
}

struct Probe {
    target: TargetAddr,
    request: Vec<u8>,
    tls: Option<TlsClient>,
}

impl Probe {
    fn new(url: &str) -> Result<Self> {
        let invalid = || CoreError::InvalidConfig(format!("invalid group health URL {url:?}"));
        let uri: Uri = url.parse().map_err(|_| invalid())?;
        let port = match uri.scheme_str() {
            Some("http") => 80,
            Some("https") => 443,
            _ => return Err(invalid()),
        };
        let authority = uri
            .authority()
            .filter(|a| !a.as_str().contains('@'))
            .ok_or_else(invalid)?;
        let host = unbracket(authority.host());
        let port_override = authority.port_u16().unwrap_or(port);
        let target = match host.parse() {
            Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, port_override)),
            Err(_) => TargetAddr::Domain(host.to_owned(), port_override),
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n",
            uri.path_and_query().map_or("/", |path| path.as_str())
        );
        let tls = (port == 443)
            .then(|| {
                TlsClient::new(
                    host,
                    &TlsConfig {
                        alpn: vec!["http/1.1".into()],
                        server_name: None,
                        skip_cert_verify: false,
                        reality: None,
                        ..TlsConfig::default()
                    },
                )
            })
            .transpose()?;
        Ok(Self {
            target,
            request: request.into_bytes(),
            tls,
        })
    }

    async fn check(&self, member: &dyn Outbound) -> Result<()> {
        let mut stream = member.dial_tcp(&self.target).await?;
        if let Some(tls) = &self.tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        stream.write_all(&self.request).await?;
        stream.flush().await?;
        let mut line = Vec::with_capacity(128);
        BufReader::new(stream.take(1024))
            .read_until(b'\n', &mut line)
            .await?;
        let status = line
            .strip_prefix(b"HTTP/1.0 ")
            .or_else(|| line.strip_prefix(b"HTTP/1.1 "))
            .and_then(|line| line.get(..3))
            .and_then(|code| http::StatusCode::from_bytes(code).ok());
        if status.is_some_and(|status| status.is_success() || status.is_redirection()) {
            return Ok(());
        }
        Err(std::io::Error::other("group health probe failed").into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::traits::{BoxFuture, BoxedStream};

    use super::*;

    #[test]
    fn urltest_hysteresis_requires_a_material_improvement() {
        let mut state = State {
            active: 0,
            members: vec![Member::default(); 3],
        };
        state.members[0].latency = Some(400.0);
        state.members[1].latency = Some(300.0);
        state.members[2].latency = Some(200.0);
        state.choose(Some(150.0));
        assert_eq!(state.active, 2);
        state.members[0].latency = Some(60.0);
        state.choose(Some(150.0));
        assert_eq!(state.active, 2);
        state.members[2].unavailable = true;
        state.choose(Some(150.0));
        assert_eq!(state.active, 0);
    }

    struct Mock {
        name: &'static str,
        works: AtomicBool,
        probes: AtomicUsize,
    }

    impl Mock {
        fn new(name: &'static str) -> Arc<Self> {
            Arc::new(Self {
                name,
                works: AtomicBool::new(true),
                probes: AtomicUsize::new(0),
            })
        }
    }

    impl Outbound for Mock {
        fn name(&self) -> &str {
            self.name
        }
        fn kind(&self) -> &'static str {
            "MOCK"
        }

        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
            Box::pin(async move {
                if !self.works.load(Ordering::Relaxed) {
                    return Err(CoreError::Closed);
                }
                let (client, mut server) = tokio::io::duplex(512);
                assert_eq!(target, &TargetAddr::Domain("probe.test".into(), 81));
                self.probes.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut request = [0; 73];
                    let expected = b"GET /status?q=1 HTTP/1.1\r\nHost: probe.test:81\r\nConnection: close\r\n\r\n";
                    server
                        .read_exact(&mut request[..expected.len()])
                        .await
                        .unwrap();
                    assert_eq!(&request[..expected.len()], expected);
                    server
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                });
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }

    #[tokio::test]
    async fn passive_breaker_switches_and_fallback_recovers_priority_after_http_probe() {
        let first = Mock::new("first");
        let second = Mock::new("second");
        let members: Arc<[Arc<dyn Outbound>]> =
            vec![first.clone() as Arc<dyn Outbound>, second.clone()].into();
        let health = Health::new(
            members,
            Some("http://probe.test:81/status?q=1"),
            None,
            None,
            true,
        )
        .unwrap();
        assert_eq!(health.active(), 0);
        assert_eq!(first.probes.load(Ordering::Relaxed), 0);
        health.record(0, false);
        assert_eq!(health.active(), 0);
        first.works.store(false, Ordering::Relaxed);
        health.record(0, false);
        assert_eq!(health.active(), 1);
        health.shared.probe_members().await;
        assert_eq!(health.active(), 1);
        first.works.store(true, Ordering::Relaxed);
        health.shared.probe_members().await;
        assert_eq!(health.active(), 0);
        assert_eq!(first.probes.load(Ordering::Relaxed), 1);
        assert_eq!(second.probes.load(Ordering::Relaxed), 2);
        let cancel = health.shared.cancel.clone();
        drop(health);
        assert!(cancel.is_cancelled());
    }
}
