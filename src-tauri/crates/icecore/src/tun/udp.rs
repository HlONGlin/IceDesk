use super::packet::Packet;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr},
};
use tokio::{
    sync::{mpsc, Mutex},
    task::JoinSet,
    time::{timeout, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::Result,
    telemetry::{Connection, UdpQueue},
    traits::{BoxedUdpSocket, Outbound},
    types::{InboundKind, Network, SessionMeta, TargetAddr},
};

use super::{dns, TunServices};

const FLOW_IDLE: Duration = Duration::from_secs(60);
const MAX_FLOWS: usize = 1024;
const MAX_DNS_QUERIES: usize = 64;
const FLOW_QUEUE: usize = 256;
const RESPONSE_QUEUE: usize = 256;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;

pub(super) fn is_udp(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&17),
        Some(6) => packet.get(6) == Some(&17),
        _ => false,
    }
}

pub(super) fn parse_packet(packet: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let checksums = ChecksumCapabilities::default();
    let (source, target, segment) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if usize::from(ip.header_len()) < IPV4_HEADER
                || ip.more_frags()
                || ip.frag_offset() != 0
            {
                return None;
            }
            let repr = Ipv4Repr::parse(&ip, &checksums).ok()?;
            if repr.next_header != IpProtocol::Udp {
                return None;
            }
            (
                IpAddr::V4(repr.src_addr),
                IpAddr::V4(repr.dst_addr),
                ip.payload(),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let repr = Ipv6Repr::parse(&ip).ok()?;
            if repr.next_header != IpProtocol::Udp {
                return None;
            }
            (
                IpAddr::V6(repr.src_addr),
                IpAddr::V6(repr.dst_addr),
                ip.payload(),
            )
        }
        _ => return None,
    };
    let udp = UdpPacket::new_checked(segment).ok()?;
    if source.is_ipv6() && udp.checksum() == 0 {
        return None;
    }
    let transport = UdpRepr::parse(&udp, &source.into(), &target.into(), &checksums).ok()?;
    Some((
        SocketAddr::new(source, transport.src_port),
        SocketAddr::new(target, transport.dst_port),
        udp.payload(),
    ))
}

pub(super) fn build_packet(
    source: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Option<Packet> {
    let (source_ip, target_ip) = (source.ip(), target.ip());
    let header_len = match (source_ip, target_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => IPV4_HEADER,
        (IpAddr::V6(_), IpAddr::V6(_)) => IPV6_HEADER,
        _ => return None,
    };
    let payload_len = UDP_HEADER + payload.len();
    let length = header_len + payload_len;
    if length > mtu || length > usize::from(u16::MAX) {
        return None;
    }
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: source.port(),
        dst_port: target.port(),
    };
    let mut packet = Packet::sized(length);
    match (source_ip, target_ip) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => Ipv4Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Udp,
            payload_len,
            hop_limit: 64,
        }
        .emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &checksums),
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => Ipv6Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Udp,
            payload_len,
            hop_limit: 64,
        }
        .emit(&mut Ipv6Packet::new_unchecked(&mut packet[..])),
        _ => unreachable!(),
    }
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[header_len..]),
        &source_ip.into(),
        &target_ip.into(),
        payload.len(),
        |data| data.copy_from_slice(payload),
        &checksums,
    );
    Some(packet)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Endpoints {
    client: SocketAddr,
    remote: SocketAddr,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct NatKey {
    client: SocketAddr,
    outbound: String,
    generation: u64,
}

struct NatFlowBinding {
    remote: SocketAddr,
    target: TargetAddr,
    connection: Arc<Connection>,
}

struct NatSession {
    socket: BoxedUdpSocket,
    bindings: StdMutex<HashMap<SocketAddr, NatFlowBinding>>,
    fallback_connection: StdMutex<Option<Arc<Connection>>>,
    started: Instant,
    last_activity_ms: AtomicU64,
    stop: CancellationToken,
    refs: AtomicUsize,
}

impl NatSession {
    fn try_register_flow(
        &self,
        remote: SocketAddr,
        target: TargetAddr,
        connection: Arc<Connection>,
    ) -> bool {
        let mut bindings = self.bindings.lock().unwrap();
        if self.stop.is_cancelled() {
            return false;
        }
        self.refs.fetch_add(1, Ordering::AcqRel);
        {
            let mut fallback = self.fallback_connection.lock().unwrap();
            if fallback.is_none() {
                *fallback = Some(connection.clone());
            }
        }
        bindings.insert(
            remote,
            NatFlowBinding {
                remote,
                target,
                connection,
            },
        );
        true
    }

    fn unregister_flow(&self, remote: SocketAddr) -> bool {
        let mut bindings = self.bindings.lock().unwrap();
        bindings.remove(&remote);
        let remaining = self.refs.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining == 0 {
            self.stop.cancel();
            true
        } else {
            let next_fallback = bindings.values().next().map(|b| b.connection.clone());
            *self.fallback_connection.lock().unwrap() = next_fallback;
            false
        }
    }

    fn resolve_reply(&self, source: &TargetAddr) -> Option<(SocketAddr, Option<Arc<Connection>>)> {
        let bindings = self.bindings.lock().unwrap();
        // Prefer an exact flow match (handles FakeIP domain rewriting as well as normal IPs).
        if let Some(binding) = bindings.values().find(|b| matches_reply(&b.target, source)) {
            return Some((binding.remote, Some(binding.connection.clone())));
        }
        // Full Cone NAT: forward packets from any external peer IP:port back to the client socket.
        if let TargetAddr::Ip(addr) = source {
            let fallback = self.fallback_connection.lock().unwrap().clone();
            return Some((*addr, fallback));
        }
        None
    }

    fn touch(&self) {
        let elapsed = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }

    fn idle_deadline(&self) -> Instant {
        let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
        self.started + Duration::from_millis(last_ms) + FLOW_IDLE
    }
}

type NatPool = Arc<Mutex<HashMap<NatKey, Arc<tokio::sync::OnceCell<Arc<NatSession>>>>>>;

struct Flow {
    upload: mpsc::Sender<Packet>,
    stop: CancellationToken,
    registered: Arc<std::sync::OnceLock<CancellationToken>>,
    generation: u64,
}

pub(super) struct UdpRelay {
    // Track per-destination flows for routing/telemetry while sharing one Full Cone NAT socket
    // per (client, outbound, policy_generation) via `nat_pool`.
    flows: HashMap<Endpoints, Flow>,
    nat_pool: NatPool,
    tasks: JoinSet<()>,
    replies: mpsc::Sender<Packet>,
    pub responses: mpsc::Receiver<Packet>,
    dns_tasks: JoinSet<()>,
    dns_hijack: bool,
    ipv6_enabled: bool,
    mtu: usize,
    next_sweep: Instant,
}

impl UdpRelay {
    pub fn new(mtu: usize, dns_hijack: bool, ipv6_enabled: bool) -> Self {
        let (replies, responses) = mpsc::channel(RESPONSE_QUEUE);
        Self {
            flows: HashMap::new(),
            nat_pool: Arc::new(Mutex::new(HashMap::new())),
            tasks: JoinSet::new(),
            replies,
            responses,
            dns_tasks: JoinSet::new(),
            dns_hijack,
            ipv6_enabled,
            mtu,
            next_sweep: Instant::now(),
        }
    }

    pub fn handle(&mut self, packet: &[u8], services: &TunServices) {
        let Some((client, remote, payload)) = parse_packet(packet) else {
            return;
        };
        if client.ip().is_unspecified()
            || remote.ip().is_multicast()
            || client.port() == 0
            || packet.len() > self.mtu
        {
            return;
        }
        let endpoints = Endpoints { client, remote };
        let mtu = self.mtu;
        let replies = self.replies.clone();
        if self.dns_hijack && remote.port() == 53 {
            while self.dns_tasks.try_join_next().is_some() {}
            if self.dns_tasks.len() < MAX_DNS_QUERIES {
                let resolver = (services.dns)();
                let ipv6 = self.ipv6_enabled;
                let query = Packet::copy_from(payload);
                self.dns_tasks.spawn(async move {
                    let packet = dns::respond(&resolver, &query, ipv6)
                        .await
                        .and_then(|response| build_packet(remote, client, &response, mtu));
                    if let Some(packet) = packet {
                        let _ = replies.send(packet).await;
                    }
                });
            }
            return;
        }
        while self.tasks.try_join_next().is_some() {}
        if let Some(flow) = self.flows.get(&endpoints) {
            if !flow.stop.is_cancelled()
                && !flow.upload.is_closed()
                && flow.registered.get().map_or_else(
                    || flow.generation == services.telemetry.policy_generation(),
                    |c| !c.is_cancelled(),
                )
            {
                match flow.upload.try_reserve() {
                    Ok(permit) => {
                        permit.send(Packet::copy_from(payload));
                    }
                    Err(mpsc::error::TrySendError::Full(())) => {
                        services.telemetry.record_udp_drop(UdpQueue::TunUpload)
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {}
                }
                return;
            }
        }
        if let Some(stale) = self.flows.remove(&endpoints) {
            stale.stop.cancel();
        }
        self.reap();
        if self.tasks.len() >= MAX_FLOWS || self.flows.len() >= MAX_FLOWS {
            return;
        }
        let meta = SessionMeta {
            protocol: crate::inbound::sniff::protocol(payload, true),
            id: uuid::Uuid::new_v4().to_string(),
            network: Network::Udp,
            inbound: InboundKind::Mixed,
            source: client,
            target: TargetAddr::Ip(remote),
        };
        let telemetry = services.telemetry.clone();
        let route = services.route.clone();
        let stop = CancellationToken::new();
        let (upload, receive) = mpsc::channel(FLOW_QUEUE);
        if upload.try_send(Packet::copy_from(payload)).is_err() {
            return;
        }
        let generation = telemetry.policy_generation();
        let registered = Arc::new(std::sync::OnceLock::new());
        let token = registered.clone();
        let task_stop = stop.clone();
        let nat_pool = self.nat_pool.clone();
        self.tasks.spawn(async move {
            let (meta, (decision, outbound, context)) = tokio::select! {
                biased;
                _ = task_stop.cancelled() => return,
                routed = (route)(meta, None) => routed,
            };
            telemetry.log_route(&meta, &decision, None);
            let outbound_name = decision.target.clone();
            let Some(outbound) = outbound else {
                telemetry.log_dial(
                    Network::Udp,
                    &outbound_name,
                    &meta.target,
                    &crate::CoreError::OutboundNotFound(outbound_name.clone()),
                );
                task_stop.cancel();
                return;
            };
            let connection = telemetry.register_routed(&meta, decision, context);
            let conn_stop = connection.cancellation().clone();
            let _ = token.set(conn_stop.clone());
            let nat_key = NatKey {
                client: endpoints.client,
                outbound: outbound_name.clone(),
                generation,
            };
            tokio::select! {
                biased;
                _ = task_stop.cancelled() => {}
                _ = conn_stop.cancelled() => {}
                result = relay(
                    nat_pool,
                    nat_key,
                    outbound,
                    &meta.target,
                    connection,
                    endpoints,
                    receive,
                    replies,
                    mtu,
                ) => {
                    if let Err(error) = result {
                        telemetry.log_dial(Network::Udp, &outbound_name, &meta.target, &error);
                    }
                }
            }
            task_stop.cancel();
        });
        self.flows.insert(
            endpoints,
            Flow {
                upload,
                stop,
                registered,
                generation,
            },
        );
    }

    pub fn reap(&mut self) {
        let now = Instant::now();
        if now >= self.next_sweep {
            self.next_sweep = now + Duration::from_secs(1);
            self.flows.retain(|_, flow| !flow.upload.is_closed());
            while self.tasks.try_join_next().is_some() {}
            while self.dns_tasks.try_join_next().is_some() {}
        }
    }

    pub async fn stop(&mut self) {
        self.tasks.shutdown().await;
        self.dns_tasks.shutdown().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn acquire_nat_session(
    nat_pool: &NatPool,
    nat_key: &NatKey,
    outbound: &Arc<dyn Outbound>,
    remote: SocketAddr,
    target: &TargetAddr,
    connection: &Arc<Connection>,
    replies: mpsc::Sender<Packet>,
    mtu: usize,
) -> Result<Arc<NatSession>> {
    loop {
        let cell = {
            let mut pool = nat_pool.lock().await;
            if let Some(existing) = pool.get(nat_key) {
                if existing
                    .get()
                    .is_some_and(|session| session.stop.is_cancelled())
                {
                    pool.remove(nat_key);
                }
            }
            pool.entry(nat_key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                .clone()
        };

        let result = cell
            .get_or_try_init(|| async {
                let socket = timeout(FLOW_IDLE, outbound.dial_udp())
                    .await
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
                let session = Arc::new(NatSession {
                    socket,
                    bindings: StdMutex::new(HashMap::new()),
                    fallback_connection: StdMutex::new(None),
                    started: Instant::now(),
                    last_activity_ms: AtomicU64::new(0),
                    stop: CancellationToken::new(),
                    refs: AtomicUsize::new(0),
                });
                let rx_session = session.clone();
                let rx_pool = nat_pool.clone();
                let rx_key = nat_key.clone();
                let client = nat_key.client;
                let rx_replies = replies.clone();
                tokio::spawn(async move {
                    drive_nat_receiver(rx_session, rx_pool, rx_key, client, rx_replies, mtu).await;
                });
                Ok::<Arc<NatSession>, crate::CoreError>(session)
            })
            .await;

        match result {
            Ok(session) if session.try_register_flow(remote, target.clone(), connection.clone()) => {
                return Ok(session.clone());
            }
            Ok(_) => {
                // Session closed while we raced to acquire it; evict and retry.
                let mut pool = nat_pool.lock().await;
                if pool.get(nat_key).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
                    pool.remove(nat_key);
                }
            }
            Err(error) => {
                let mut pool = nat_pool.lock().await;
                if pool.get(nat_key).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
                    pool.remove(nat_key);
                }
                return Err(error);
            }
        }
    }
}

async fn drive_nat_receiver(
    session: Arc<NatSession>,
    nat_pool: NatPool,
    nat_key: NatKey,
    client: SocketAddr,
    replies: mpsc::Sender<Packet>,
    mtu: usize,
) {
    let mut buffer = vec![0; mtu.max(4096)];
    let mut deadline = session.idle_deadline();
    loop {
        let next = tokio::time::timeout_at(deadline, async {
            tokio::select! {
                biased;
                _ = session.stop.cancelled() => Ok::<_, crate::CoreError>(None),
                received = session.socket.recv_from(&mut buffer) => {
                    let (length, source) = received?;
                    if let Some((reply_source, connection)) = session.resolve_reply(&source) {
                        let forwarded = buffer
                            .get(..length)
                            .and_then(|payload| build_packet(reply_source, client, payload, mtu))
                            .is_some_and(|packet| match replies.try_send(packet) {
                                Ok(()) => {
                                    if let Some(conn) = &connection {
                                        conn.record_download(length);
                                    }
                                    true
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    if let Some(conn) = &connection {
                                        conn.record_udp_drop(UdpQueue::TunDownload);
                                    }
                                    false
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => false,
                            });
                        if forwarded {
                            session.touch();
                        }
                        Ok(Some(forwarded))
                    } else {
                        Ok(Some(false))
                    }
                }
            }
        })
        .await;
        match next {
            Ok(Ok(Some(true))) => deadline = session.idle_deadline(),
            Ok(Ok(Some(false))) => {}
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => {
                let updated = session.idle_deadline();
                if updated > Instant::now() {
                    deadline = updated;
                } else {
                    break;
                }
            }
        }
    }
    session.stop.cancel();
    let mut pool = nat_pool.lock().await;
    if pool
        .get(&nat_key)
        .and_then(|cell| cell.get())
        .is_some_and(|current| Arc::ptr_eq(current, &session))
    {
        pool.remove(&nat_key);
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay(
    nat_pool: NatPool,
    nat_key: NatKey,
    outbound: Arc<dyn Outbound>,
    target: &TargetAddr,
    connection: Connection,
    endpoints: Endpoints,
    mut upload: mpsc::Receiver<Packet>,
    replies: mpsc::Sender<Packet>,
    mtu: usize,
) -> Result<()> {
    let connection = Arc::new(connection);
    let session = acquire_nat_session(
        &nat_pool,
        &nat_key,
        &outbound,
        endpoints.remote,
        target,
        &connection,
        replies,
        mtu,
    )
    .await?;
    struct FlowGuard {
        session: Arc<NatSession>,
        nat_pool: NatPool,
        nat_key: NatKey,
        remote: SocketAddr,
    }
    impl Drop for FlowGuard {
        fn drop(&mut self) {
            if self.session.unregister_flow(self.remote) {
                let pool = self.nat_pool.clone();
                let key = self.nat_key.clone();
                let session = self.session.clone();
                tokio::spawn(async move {
                    let mut guard = pool.lock().await;
                    if guard
                        .get(&key)
                        .and_then(|cell| cell.get())
                        .is_some_and(|current| Arc::ptr_eq(current, &session))
                    {
                        guard.remove(&key);
                    }
                });
            }
        }
    }
    let _guard = FlowGuard {
        session: session.clone(),
        nat_pool,
        nat_key,
        remote: endpoints.remote,
    };

    let mut deadline = Instant::now() + FLOW_IDLE;
    loop {
        let activity = tokio::time::timeout_at(deadline, async {
            tokio::select! {
                biased;
                _ = session.stop.cancelled() => Ok(None),
                payload = upload.recv() => {
                    let Some(payload) = payload else { return Ok(None) };
                    let written = session.socket.send_to(&payload, target).await?;
                    connection.record_upload(written);
                    session.touch();
                    Ok(Some(true))
                }
            }
        })
        .await;
        match activity {
            Ok(Ok(Some(true))) => deadline = Instant::now() + FLOW_IDLE,
            Ok(Ok(Some(false))) => {}
            Ok(Err(error)) => return Err(error),
            Ok(Ok(None)) | Err(_) => return Ok(()),
        }
    }
}

fn matches_reply(target: &TargetAddr, source: &TargetAddr) -> bool {
    match (target, source) {
        (TargetAddr::Ip(target), TargetAddr::Ip(source)) => target == source,
        (TargetAddr::Domain(target, port), TargetAddr::Domain(source, source_port)) => {
            port == source_port && target.eq_ignore_ascii_case(source)
        }
        (TargetAddr::Domain(_, port), TargetAddr::Ip(source)) => *port == source.port(),
        _ => false,
    }
}
