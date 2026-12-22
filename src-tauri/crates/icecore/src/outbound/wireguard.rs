mod amnezia;
pub(super) mod dns;
pub(super) mod peers;
use super::ip_stack as stack;

use std::{io, net::IpAddr, sync::Arc, time::Duration};

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use boringtun::{
    noise::{errors::WireGuardError, Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use smoltcp::wire::IpCidr;
use tokio::{
    sync::{mpsc, Mutex},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::OutboundConfig,
    dns::DnsResolver,
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    udp::{Relay, MAX_DATAGRAM},
    Endpoint,
};
use peers::{Peer, Routes};
use stack::{Session, Stack};

const DEFAULT_MTU: usize = 1420;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct WireGuard {
    dns: Option<Arc<DnsResolver>>,
    remote_dns_resolve: bool,
    tunnel_dns: Vec<IpAddr>,
    private: StaticSecret,
    peers: Vec<Peer>,
    routes: Arc<Routes>,
    addresses: Vec<IpCidr>,
    mtu: usize,
    keepalive: Option<u16>,
    amnezia: Option<amnezia::Config>,
    session: Mutex<Option<Arc<Session>>>,
}

impl WireGuard {
    pub(super) fn new(
        endpoint: Endpoint,
        config: &OutboundConfig,
        dns: Option<Arc<DnsResolver>>,
    ) -> Result<Self> {
        let OutboundConfig::WireGuard {
            private_key,
            peer_public_key,
            preshared_key,
            local_address,
            local_ipv6,
            mtu,
            reserved,
            keepalive_secs,
            amnezia,
            peers,
            remote_dns_resolve,
            dns: wg_dns,
            ..
        } = config
        else {
            unreachable!("WireGuard config")
        };
        let private = StaticSecret::from(decode_key("private_key", private_key)?);
        let (peers, routes) = Peer::configure(
            endpoint,
            &private,
            peer_public_key,
            preshared_key.as_deref(),
            *reserved,
            peers,
        )?;

        if amnezia.is_some() && peers.iter().any(|peer| peer.reserved != [0; 3]) {
            return Err(CoreError::InvalidConfig(
                "WireGuard reserved bytes overlap AmneziaWG message headers".into(),
            ));
        }
        let amnezia = amnezia.as_ref().map(amnezia::Config::new).transpose()?;
        let keepalive = match keepalive_secs {
            Some(0) => None,
            Some(seconds) => Some(*seconds),
            None => Some(25),
        };
        let mut addresses = Vec::new();
        for address in std::iter::once(local_address.as_str())
            .chain(local_ipv6.as_deref())
            .flat_map(|addresses| addresses.split(','))
            .map(str::trim)
            .filter(|address| !address.is_empty())
        {
            let cidr = address.trim().parse::<IpCidr>().map_err(|_| {
                CoreError::InvalidConfig(format!("invalid WireGuard local CIDR {address:?}"))
            })?;
            if !cidr.address().is_unicast()
                || addresses.iter().any(|existing: &IpCidr| {
                    existing.address().version() == cidr.address().version()
                })
            {
                return Err(CoreError::InvalidConfig(
                    "WireGuard needs at most one unicast local CIDR per IP family".into(),
                ));
            }
            addresses.push(cidr);
        }
        if addresses.is_empty() {
            return Err(CoreError::InvalidConfig(
                "WireGuard needs a local CIDR".into(),
            ));
        }
        let mtu = mtu.map_or(DEFAULT_MTU, usize::from);
        let minimum = if addresses.iter().any(|cidr| matches!(cidr, IpCidr::Ipv6(_))) {
            1280
        } else {
            576
        };
        // Leave room for the WireGuard data header and tag in an outer IPv4 datagram.
        if !(minimum..=65_507 - 32).contains(&mtu) {
            return Err(CoreError::InvalidConfig(format!(
                "invalid WireGuard MTU {mtu}"
            )));
        }
        let tunnel_dns: Vec<IpAddr> = wg_dns
            .iter()
            .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
            .collect();
        Ok(Self {
            dns,
            remote_dns_resolve: *remote_dns_resolve,
            tunnel_dns,
            private,
            peers,
            routes: Arc::new(routes),
            addresses,
            mtu,
            keepalive,
            amnezia,
            session: Mutex::default(),
        })
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let session = self.session().await?;
            let target = session.stack.resolve_target(&session, target).await?;
            session
                .stack
                .tcp(session.clone(), target)?
                .connected()
                .await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "WireGuard TCP connection timed out",
            )
        })??;
        Ok(Box::new(stream))
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let session = self.session().await?;
        Ok(Box::new(session.stack.udp(session.clone())?))
    }

    async fn session(&self) -> Result<Arc<Session>> {
        let mut current = self.session.lock().await;
        if let Some(session) = current
            .as_ref()
            .filter(|session| !session.stop.is_cancelled())
        {
            return Ok(session.clone());
        }
        let stack = Arc::new(
            Stack::new(
                &self.addresses,
                self.mtu,
                self.dns.clone(),
                Some(self.routes.clone()),
            )
            .with_remote_dns(self.remote_dns_resolve, self.tunnel_dns.clone()),
        );
        let stop = CancellationToken::new();
        let session = Arc::new(Session {
            stack: stack.clone(),
            stop: stop.clone(),
        });
        let (incoming, receive) = mpsc::channel(stack::MAX_TX_PACKETS);
        let mut workers = tokio::task::JoinSet::new();
        let mut senders = Vec::with_capacity(self.peers.len());
        for (id, peer) in self.peers.iter().enumerate() {
            let (send, outgoing) = mpsc::channel(stack::MAX_TX_PACKETS);
            let private = self.private.clone();
            let key = peer.key;
            let psk = peer.psk;
            let endpoint = peer.endpoint.clone();
            let mut io = peers::PeerIo {
                outgoing,
                incoming: incoming.clone(),
                routes: self.routes.clone(),
                id,
                pool: stack.packet_pool(),
            };
            let reserved = peer.reserved;
            let mtu = self.mtu;
            let keepalive = self.keepalive;
            let amnezia = self.amnezia.clone();
            workers.spawn(async move {
                loop {
                    if let Ok(relay) = Relay::connect(&endpoint, &endpoint.target).await {
                        let Ok(tunnel) = Tunn::new(
                            private.clone(),
                            key,
                            psk,
                            keepalive,
                            rand::random::<u32>() & 0xff_ffff,
                            None,
                        ) else {
                            return;
                        };
                        let amnezia = amnezia.clone().map(|config| {
                            amnezia::Codec::new(
                                config,
                                PublicKey::from(&private).as_bytes(),
                                key.as_bytes(),
                            )
                        });
                        let _ = drive_peer(tunnel, relay, &mut io, reserved, mtu, amnezia).await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
            senders.push(send);
        }
        tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = peers::drive_stack(&stack, receive, &senders) => {},
                _ = workers.join_next() => {},
            }
            stop.cancel();
            stack.close();
        });
        *current = Some(session.clone());
        Ok(session)
    }
}

fn decode_key(field: &str, encoded: &str) -> Result<[u8; 32]> {
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "WireGuard {field} must be a Base64-encoded 32-byte key"
            ))
        })
}

async fn drive_peer(
    mut tunnel: Tunn,
    relay: Relay,
    io: &mut peers::PeerIo,
    reserved: [u8; 3],
    mtu: usize,
    mut amnezia: Option<amnezia::Codec>,
) -> Result<()> {
    let peer_ip = match &relay {
        Relay::Local(socket) => Some(socket.peer_addr()?.ip()),
        Relay::Chained { target, .. } => target.ip(),
    };
    let mut input = vec![0; MAX_DATAGRAM];
    let mut output = vec![0; MAX_DATAGRAM];
    const BATCH: usize = 64;
    let mut tx_batch = Vec::with_capacity(BATCH);
    let mut timers = PeerTimers::new(tunnel.persistent_keepalive());
    loop {
        let deadline = timers.deadline();
        tokio::select! {
            count = io.outgoing.recv_many(&mut tx_batch, BATCH) => {
                if count == 0 { return Ok(()) }
                timers.update(&mut tunnel, &mut output, &relay, reserved, &mut amnezia).await?;
                for mut packet in tx_batch.drain(..) {
                    if packet.len() < mtu {
                        packet.resize(packet.len().next_multiple_of(16).min(mtu), 0);
                    }
                    let result = tunnel.encapsulate(&packet, &mut output);
                    io.pool.recycle(packet);
                    if let TunnResult::WriteToNetwork(wire) = result {
                        timers.sent(wire);
                        send(&relay, wire, reserved, &mut amnezia).await?;
                    }
                }
                timers.active();
                if count == BATCH { tokio::task::yield_now().await; }
            }
            n = relay.recv(&mut input) => {
                let mut n = n?;
                timers.update(&mut tunnel, &mut output, &relay, reserved, &mut amnezia).await?;
                for index in 0..BATCH {
                    let datagram = &mut input[..n];
                    let next = if let Some(codec) = &mut amnezia {
                        codec.decode(datagram)
                    } else {
                        normalize(datagram, reserved).then_some(&*datagram)
                    };
                    if let Some(mut next) = next {
                        let response = next.first() == Some(&2);
                        loop {
                            match tunnel.decapsulate(peer_ip, next, &mut output) {
                                TunnResult::WriteToNetwork(wire) => {
                                    if response && !next.is_empty() { timers.handshake = None; }
                                    timers.sent(wire);
                                    send(&relay, wire, reserved, &mut amnezia).await?;
                                }
                                TunnResult::WriteToTunnelV4(ip, source) => {
                                    io.receive(ip, source.into());
                                    timers.active();
                                    break;
                                }
                                TunnResult::WriteToTunnelV6(ip, source) => {
                                    io.receive(ip, source.into());
                                    timers.active();
                                    break;
                                }
                                TunnResult::Done | TunnResult::Err(_) => break,
                            }
                            next = &[];
                        }
                    }
                    if index + 1 == BATCH {
                        tokio::task::yield_now().await;
                        break;
                    }
                    let Relay::Local(socket) = &relay else { break };
                    match socket.try_recv(&mut input) {
                        Ok(len) => n = len,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                timers.refresh_key_expiry(&tunnel);
            }
            _ = wait_peer_timer(deadline) => {
                timers.update(&mut tunnel, &mut output, &relay, reserved, &mut amnezia).await?;
            }
        }
    }
}

const TIMER_RESOLUTION: Duration = Duration::from_secs(1);

struct PeerTimers {
    updated: Option<Instant>,
    active_until: Option<Instant>,
    handshake: Option<Instant>,
    key_expiry: Option<Instant>,
    keepalive: Option<(Instant, Duration)>,
}

impl PeerTimers {
    fn new(keepalive: Option<u16>) -> Self {
        Self {
            updated: None,
            active_until: None,
            handshake: None,
            key_expiry: None,
            keepalive: keepalive.map(|seconds| {
                let interval = Duration::from_secs(u64::from(seconds));
                (Instant::now() + interval, interval)
            }),
        }
    }

    fn active(&mut self) {
        // BoringTun can schedule a response or rekey up to 15 seconds after data.
        self.active_until = Some(Instant::now() + Duration::from_secs(16));
    }

    fn sent(&mut self, wire: &[u8]) {
        match wire.first() {
            Some(1) => self.handshake = Some(Instant::now() + Duration::from_secs(5)),
            // A responder installs a key before the peer's first authenticated data.
            Some(2) => {
                self.handshake = None;
                self.key_expiry = Some(Instant::now() + Duration::from_secs(181));
            }
            _ => {}
        }
    }

    fn refresh_key_expiry(&mut self, tunnel: &Tunn) {
        let now = Instant::now();
        if let Some(age) = tunnel.time_since_last_handshake() {
            self.key_expiry = Some(
                now + Duration::from_secs(181)
                    .saturating_sub(age)
                    .max(TIMER_RESOLUTION),
            );
        } else if self.key_expiry.is_some_and(|expiry| expiry <= now) {
            self.key_expiry = None;
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let active = self
            .active_until
            .zip(self.updated)
            .map(|(until, last)| until.min(last + TIMER_RESOLUTION));
        [
            active,
            self.handshake,
            self.key_expiry,
            self.keepalive.map(|(next, _)| next),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    async fn update(
        &mut self,
        tunnel: &mut Tunn,
        output: &mut [u8],
        relay: &Relay,
        reserved: [u8; 3],
        amnezia: &mut Option<amnezia::Codec>,
    ) -> Result<()> {
        let now = Instant::now();
        if self
            .updated
            .is_some_and(|last| now - last < TIMER_RESOLUTION)
            && self.deadline().is_none_or(|deadline| deadline > now)
        {
            return Ok(());
        }
        self.updated = Some(now);
        if self.active_until.is_some_and(|until| until <= now) {
            self.active_until = None;
        }
        if self.handshake.is_some_and(|deadline| deadline <= now) {
            // Continue checking until the in-flight handshake succeeds or expires.
            self.handshake = Some(now + TIMER_RESOLUTION);
        }
        if let Some((next, interval)) = &mut self.keepalive {
            if *next <= now {
                *next = now + *interval;
            }
        }
        let result = match tunnel.update_timers(output) {
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                self.handshake = None;
                if self.keepalive.is_some() {
                    tunnel.format_handshake_initiation(output, false)
                } else {
                    TunnResult::Done
                }
            }
            result => result,
        };
        if let TunnResult::WriteToNetwork(wire) = result {
            self.sent(wire);
            send(relay, wire, reserved, amnezia).await?;
        }
        self.refresh_key_expiry(tunnel);
        Ok(())
    }
}

async fn wait_peer_timer(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn send(
    relay: &Relay,
    wire: &mut [u8],
    reserved: [u8; 3],
    amnezia: &mut Option<amnezia::Codec>,
) -> Result<()> {
    if let Some(codec) = amnezia {
        return codec.send(relay, wire).await;
    }
    // Peers supporting reserved bytes apply this outside the canonical Noise message.
    wire[1..4].copy_from_slice(&reserved);
    relay.send(wire).await
}

fn normalize(datagram: &mut [u8], reserved: [u8; 3]) -> bool {
    let Some(field) = datagram.get_mut(1..4) else {
        return false;
    };
    if field != [0; 3] && field != reserved {
        return false;
    }
    field.fill(0);
    true
}

#[cfg(all(test, feature = "full"))]
mod tests;
