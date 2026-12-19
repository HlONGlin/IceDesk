use super::packet::Packet;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr},
};
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{timeout, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::Result,
    telemetry::{Connection, UdpQueue},
    traits::Outbound,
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

struct Flow {
    upload: mpsc::Sender<Packet>,
    stop: CancellationToken,
    registered: Arc<std::sync::OnceLock<CancellationToken>>,
    generation: u64,
}

pub(super) struct UdpRelay {
    // A client socket can use different rules and upstream sockets for each destination.
    flows: HashMap<Endpoints, Flow>,
    tasks: JoinSet<()>,
    replies: mpsc::Sender<Packet>,
    pub responses: mpsc::Receiver<Packet>,
    dns_tasks: JoinSet<()>,
    dns_hijack: bool,
    mtu: usize,
    next_sweep: Instant,
}

impl UdpRelay {
    pub fn new(mtu: usize, dns_hijack: bool) -> Self {
        let (replies, responses) = mpsc::channel(RESPONSE_QUEUE);
        Self {
            flows: HashMap::new(),
            tasks: JoinSet::new(),
            replies,
            responses,
            dns_tasks: JoinSet::new(),
            dns_hijack,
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
                let query = Packet::copy_from(payload);
                self.dns_tasks.spawn(async move {
                    let packet = dns::respond(&resolver, &query)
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
            tokio::select! {
                biased;
                _ = task_stop.cancelled() => {}
                _ = conn_stop.cancelled() => {}
                result = relay(outbound, &meta.target, connection, endpoints, receive, replies, mtu) => {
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

async fn relay(
    outbound: Arc<dyn Outbound>,
    target: &TargetAddr,
    connection: Connection,
    endpoints: Endpoints,
    mut upload: mpsc::Receiver<Packet>,
    replies: mpsc::Sender<Packet>,
    mtu: usize,
) -> Result<()> {
    let socket = timeout(FLOW_IDLE, outbound.dial_udp())
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    let mut buffer = vec![0; mtu.max(4096)];
    let mut deadline = Instant::now() + FLOW_IDLE;
    loop {
        let activity = tokio::time::timeout_at(deadline, async {
            tokio::select! {
                payload = upload.recv() => {
                    let Some(payload) = payload else { return Ok(None) };
                    connection.record_upload(socket.send_to(&payload, target).await?);
                    Ok(Some(true))
                }
                received = socket.recv_from(&mut buffer) => {
                    let (length, source) = received?;
                    if !matches_reply(target, &source) {
                        return Ok(Some(false));
                    }
                    let forwarded = buffer.get(..length).and_then(|payload| {
                        build_packet(endpoints.remote, endpoints.client, payload, mtu)
                    }).is_some_and(|packet| match replies.try_send(packet) {
                        Ok(()) => {
                            connection.record_download(length);
                            true
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            connection.record_udp_drop(UdpQueue::TunDownload);
                            false
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                    });
                    Ok(Some(forwarded))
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
