use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{sleep_until, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::InboundAuth,
    error::{CoreError, Result},
    telemetry::{Connection, Telemetry, UdpQueue},
    traits::Outbound,
    types::{InboundKind, Network, SessionMeta, TargetAddr},
};

use super::{Client, Request, RouteFuture};

pub(super) async fn handshake(
    client: &mut Client,
    auth: Option<&InboundAuth>,
    socks_udp: bool,
) -> Result<(TargetAddr, Request)> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(CoreError::Protocol("invalid SOCKS5 version".into()));
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;
    let required = if auth.is_some() { 2 } else { 0 };
    if !methods.contains(&required) {
        client.write_all(&[5, 255]).await?;
        return Err(CoreError::AuthFailed);
    }
    client.write_all(&[5, required]).await?;
    if let Some(auth) = auth {
        authenticate(client, auth).await?;
    }

    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        reply(client, 1).await?;
        return Err(CoreError::Protocol("invalid SOCKS5 request header".into()));
    }
    let command = match request[1] {
        1 => Request::Socks5,
        3 if socks_udp => Request::UdpAssociate,
        command => {
            reply(client, 7).await?;
            return Err(CoreError::Unsupported(format!("SOCKS5 command {command}")));
        }
    };

    let target = match request[3] {
        1 => {
            let mut bytes = [0; 4];
            client.read_exact(&mut bytes).await?;
            TargetAddr::Ip(SocketAddr::new(
                Ipv4Addr::from(bytes).into(),
                client.read_u16().await?,
            ))
        }
        4 => {
            let mut bytes = [0; 16];
            client.read_exact(&mut bytes).await?;
            TargetAddr::Ip(SocketAddr::new(
                Ipv6Addr::from(bytes).into(),
                client.read_u16().await?,
            ))
        }
        3 => {
            let mut bytes = [0; 255];
            let length = usize::from(client.read_u8().await?);
            let bytes = &mut bytes[..length];
            client.read_exact(bytes).await?;
            let port = client.read_u16().await?;
            let Some(target) = domain_target(bytes, port) else {
                reply(client, 8).await?;
                return Err(CoreError::InvalidAddress("invalid SOCKS5 domain".into()));
            };
            target
        }
        _ => {
            reply(client, 8).await?;
            return Err(CoreError::Unsupported(format!(
                "SOCKS5 address type {}",
                request[3]
            )));
        }
    };
    Ok((target, command))
}

pub(super) fn domain_target(bytes: &[u8], port: u16) -> Option<TargetAddr> {
    let host = std::str::from_utf8(bytes).ok()?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host.to_owned(), port),
    })
}

fn udp_request(packet: &[u8]) -> Option<(TargetAddr, &[u8])> {
    // RSV and FRAG must be zero. Fragment reassembly is optional in RFC 1928.
    let [0, 0, 0, kind, address @ ..] = packet else {
        return None;
    };
    let (host, tail) = match kind {
        1 => address.split_at_checked(4)?,
        4 => address.split_at_checked(16)?,
        3 => {
            let (&length, address) = address.split_first()?;
            address.split_at_checked(usize::from(length))?
        }
        _ => return None,
    };
    let [high, low, payload @ ..] = tail else {
        return None;
    };
    let port = u16::from_be_bytes([*high, *low]);
    if port == 0 {
        return None;
    }
    let target = match kind {
        1 => TargetAddr::Ip(SocketAddr::new(
            Ipv4Addr::from(<[u8; 4]>::try_from(host).ok()?).into(),
            port,
        )),
        4 => TargetAddr::Ip(SocketAddr::new(
            Ipv6Addr::from(<[u8; 16]>::try_from(host).ok()?).into(),
            port,
        )),
        _ => domain_target(host, port)?,
    };
    Some((target, payload))
}

fn encode_address(target: &TargetAddr, buffer: &mut [u8]) -> Option<usize> {
    let port_offset = match target {
        TargetAddr::Ip(SocketAddr::V4(addr)) => {
            buffer[0] = 1;
            buffer[1..5].copy_from_slice(&addr.ip().octets());
            5
        }
        TargetAddr::Ip(SocketAddr::V6(addr)) => {
            buffer[0] = 4;
            buffer[1..17].copy_from_slice(&addr.ip().octets());
            17
        }
        TargetAddr::Domain(host, _) => {
            let length = u8::try_from(host.len()).ok()?;
            buffer[0] = 3;
            buffer[1] = length;
            buffer[2..2 + host.len()].copy_from_slice(host.as_bytes());
            2 + host.len()
        }
    };
    buffer[port_offset..port_offset + 2].copy_from_slice(&target.port().to_be_bytes());
    Some(port_offset + 2)
}

const MAX_UDP_PACKET: usize = 65_535;
const MAX_UDP_HEADER: usize = 262;
const MAX_UDP_FLOWS: usize = 64;
const UDP_QUEUE_CAPACITY: usize = 256;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

// The association pins one peer. Key by the original SOCKS destination, even
// when routing rewrites it. Pending lookups share the same FIFO as live flows.
struct UdpFlow {
    generation: u64,
    queue: mpsc::Sender<Vec<u8>>,
    stop: CancellationToken,
    registered: Arc<OnceLock<CancellationToken>>,
}

impl UdpFlow {
    fn reusable(&self, generation: u64) -> bool {
        (self.generation == generation || self.registered.get().is_some())
            && !self.queue.is_closed()
            && !self.stop.is_cancelled()
            && !self
                .registered
                .get()
                .is_some_and(CancellationToken::is_cancelled)
    }

    fn enqueue(&self, payload: &[u8], telemetry: &Telemetry) {
        match self.queue.try_reserve() {
            Ok(permit) => {
                permit.send(payload.to_vec());
            }
            Err(_) => telemetry.record_udp_drop(UdpQueue::SocksUpload),
        }
    }
}

pub(super) async fn relay_udp(
    client: &mut Client,
    source: SocketAddr,
    endpoint: TargetAddr,
    telemetry: &Arc<Telemetry>,
    stop: &CancellationToken,
    route: impl Fn(SessionMeta) -> RouteFuture,
) -> Result<()> {
    let mut local = client.reader().get_ref().local_addr()?;
    local.set_port(0);
    let socket = match UdpSocket::bind(local).await {
        Ok(socket) => socket,
        Err(error) => {
            let error = CoreError::Io(error);
            reply(client, failure_code(&error)).await?;
            return Err(error);
        }
    };
    let mut response = [0; 22];
    response[0] = 5;
    let length = encode_address(&TargetAddr::Ip(socket.local_addr()?), &mut response[3..])
        .ok_or_else(|| CoreError::Protocol("invalid UDP bind address".into()))?;
    client.write_all(&response[..3 + length]).await?;

    let mut control = [0; 64];
    let mut buffer = vec![0; MAX_UDP_PACKET];
    let mut peer = None;
    let mut flows: HashMap<TargetAddr, UdpFlow> = HashMap::new();
    let mut relays = FuturesUnordered::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            read = client.read(&mut control) => {
                if read? == 0 {
                    return Ok(());
                }
            }
            Some((key, registered)) = relays.next() => {
                // An old relay can finish after a replacement was installed.
                if flows.get(&key).is_some_and(|flow| Arc::ptr_eq(&flow.registered, &registered)) {
                    flows.remove(&key);
                }
            }
            packet = socket.recv_from(&mut buffer) => {
                let (n, sender) = packet?;
                if sender.ip() != source.ip()
                    || endpoint.port() != 0 && sender.port() != endpoint.port()
                    || peer.is_some_and(|peer| peer != sender)
                {
                    continue;
                }
                let Some((target, payload)) = udp_request(&buffer[..n]) else {
                    continue;
                };
                peer = Some(sender);
                let generation = telemetry.policy_generation();
                if let Some(flow) = flows.get(&target) {
                    if flow.reusable(generation) {
                        flow.enqueue(payload, telemetry);
                        continue;
                    }
                    flow.stop.cancel();
                    flows.remove(&target);
                }
                if flows.len() >= MAX_UDP_FLOWS || relays.len() >= MAX_UDP_FLOWS * 2 {
                    telemetry.record_udp_drop(UdpQueue::SocksUpload);
                    continue;
                }
                let meta = SessionMeta {
                    id: uuid::Uuid::new_v4().to_string(),
                    network: Network::Udp,
                    inbound: InboundKind::Socks5,
                    source: sender,
                    target: target.clone(),
                };
                let (queue, packets) = mpsc::channel(UDP_QUEUE_CAPACITY);
                let stop_flow = CancellationToken::new();
                let registered = Arc::new(OnceLock::new());
                let flow = UdpFlow {
                    generation, queue, stop: stop_flow.clone(), registered: registered.clone(),
                };
                flow.enqueue(payload, telemetry);
                flows.insert(target.clone(), flow);
                let routing = route(meta);
                let socket = &socket;
                relays.push(async move {
                    let run = async {
                        let (meta, (decision, outbound, context)) = routing.await;
                        let Some(outbound) = outbound else {
                            telemetry.log_route(&meta, &decision, None);
                            telemetry.log_dial(Network::Udp, &decision.target, &meta.target,
                                &CoreError::OutboundNotFound(decision.target.clone()));
                            return;
                        };
                        let connection = telemetry.register_routed(&meta, decision.clone(), context);
                        let _ = registered.set(connection.cancellation().clone());
                        if generation != telemetry.policy_generation() {
                            return;
                        }
                        telemetry.log_route(&meta, &decision, None);
                        let reply_as = (target != meta.target).then_some(&target);
                        if let Err(error) = forward_udp(socket, sender, outbound, &meta.target, reply_as, connection, packets).await {
                            telemetry.log_dial(Network::Udp, &decision.target, &meta.target, &error);
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = stop_flow.cancelled() => {}
                        _ = run => {}
                    }
                    (target, registered)
                });
            }
        }
    }
}

async fn forward_udp(
    socket: &UdpSocket,
    peer: SocketAddr,
    outbound: Arc<dyn Outbound>,
    target: &TargetAddr,
    reply_as: Option<&TargetAddr>,
    connection: Connection,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let relay = async {
        let upstream = tokio::time::timeout(UDP_IDLE_TIMEOUT, outbound.dial_udp())
            .await
            .map_err(|_| io::Error::from(ErrorKind::TimedOut))??;
        let (activity, last_packet) = watch::channel(Instant::now());
        let uploading = async {
            while let Some(payload) = packets.recv().await {
                let written = upstream.send_to(&payload, target).await?;
                connection.record_upload(written);
                activity.send_replace(Instant::now());
            }
            Ok::<(), CoreError>(())
        };
        let downloading = async {
            let mut response = vec![0; MAX_UDP_HEADER + MAX_UDP_PACKET];
            loop {
                let (size, source) = upstream.recv_from(&mut response[MAX_UDP_HEADER..]).await?;
                let mut header = [0; MAX_UDP_HEADER];
                let Some(length) = encode_address(reply_as.unwrap_or(&source), &mut header[3..])
                else {
                    continue;
                };
                let start = MAX_UDP_HEADER - (3 + length);
                response[start..MAX_UDP_HEADER].copy_from_slice(&header[..3 + length]);
                let end = MAX_UDP_HEADER + size;
                let max_size = if peer.is_ipv4() { 65_507 } else { 65_527 };
                if end - start <= max_size
                    && socket.send_to(&response[start..end], peer).await.is_ok()
                {
                    connection.record_download(size);
                    activity.send_replace(Instant::now());
                }
            }
        };
        let idle = async {
            loop {
                let deadline = *last_packet.borrow() + UDP_IDLE_TIMEOUT;
                if deadline <= Instant::now() {
                    break;
                }
                sleep_until(deadline).await;
            }
            Ok::<(), CoreError>(())
        };
        tokio::select! {
            result = uploading => result,
            result = downloading => result,
            result = idle => result,
        }
    };
    tokio::select! {
        biased;
        _ = connection.cancellation().cancelled() => Ok(()),
        result = relay => result,
    }
}

async fn authenticate(client: &mut Client, auth: &InboundAuth) -> Result<()> {
    let mut header = [0; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 1 {
        client.write_all(&[1, 1]).await?;
        return Err(CoreError::AuthFailed);
    }
    let mut username = [0; 255];
    let mut password = [0; 255];
    let username = &mut username[..usize::from(header[1])];
    client.read_exact(username).await?;
    let length = usize::from(client.read_u8().await?);
    let password = &mut password[..length];
    client.read_exact(password).await?;
    let valid = !username.is_empty()
        && !password.is_empty()
        && username == auth.username.as_bytes()
        && password == auth.password.as_bytes();
    client.write_all(&[1, u8::from(!valid)]).await?;
    if valid {
        Ok(())
    } else {
        Err(CoreError::AuthFailed)
    }
}

pub(super) async fn reply(client: &mut Client, code: u8) -> Result<()> {
    // The outbound interface has no bound address. Reply with the unspecified endpoint.
    client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

pub(super) fn failure_code(error: &CoreError) -> u8 {
    match error {
        CoreError::Rejected => 2,
        CoreError::Io(error) => match error.kind() {
            ErrorKind::PermissionDenied => 2,
            ErrorKind::NetworkUnreachable => 3,
            ErrorKind::HostUnreachable | ErrorKind::NotFound => 4,
            ErrorKind::ConnectionRefused => 5,
            ErrorKind::TimedOut => 6,
            _ => 1,
        },
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_cache_requires_live_flow_and_current_generation() {
        let (queue, mut packets) = mpsc::channel(2);
        let flow = UdpFlow {
            generation: 4,
            queue,
            stop: CancellationToken::new(),
            registered: Arc::default(),
        };
        let telemetry = Telemetry::new();
        assert!(flow.reusable(4));
        assert!(!flow.reusable(5));
        flow.enqueue(&[1], &telemetry);
        let cancel = CancellationToken::new();
        flow.registered.set(cancel.clone()).unwrap();
        assert!(flow.reusable(4));
        flow.enqueue(&[2], &telemetry);
        assert_eq!(packets.try_recv().unwrap(), vec![1]);
        assert_eq!(packets.try_recv().unwrap(), vec![2]);
        cancel.cancel();
        assert!(!flow.reusable(4));
    }

    #[tokio::test]
    async fn pending_route_coalesces_packets_without_blocking_other_destinations() {
        use tokio::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut control = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, source) = listener.accept().await.unwrap();
        let (read, write) = server.into_split();
        let mut client = tokio::io::join(super::super::Buffered::new(read), write);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let telemetry = Arc::new(Telemetry::new());
        let stop = CancellationToken::new();
        let (events, mut calls) = mpsc::unbounded_channel();
        let relay = relay_udp(
            &mut client,
            source,
            TargetAddr::Ip(udp.local_addr().unwrap()),
            &telemetry,
            &stop,
            |meta| {
                assert!(!meta.id.is_empty());
                events.send(meta.target.port()).unwrap();
                Box::pin(async move {
                    if meta.target.port() == 80 {
                        std::future::pending::<()>().await;
                    }
                    (
                        meta,
                        (
                            crate::router::RouteDecision {
                                target: "missing".into(),
                                rule: String::new(),
                                payload: String::new(),
                            },
                            None,
                            Default::default(),
                        ),
                    )
                })
            },
        );
        let exercise = async {
            let mut response = [0; 10];
            control.read_exact(&mut response).await.unwrap();
            let relay_addr =
                SocketAddr::new(source.ip(), u16::from_be_bytes([response[8], response[9]]));
            for port in [80, 80, 81] {
                udp.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, port, 1], relay_addr)
                    .await
                    .unwrap();
            }
            assert_eq!(calls.recv().await, Some(80));
            assert_eq!(calls.recv().await, Some(81));
            stop.cancel();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(relay, exercise);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn udp_addresses_round_trip_and_invalid_headers_are_dropped() {
        for target in [
            TargetAddr::Ip("192.0.2.1:53".parse().unwrap()),
            TargetAddr::Ip("[2001:db8::1]:123".parse().unwrap()),
            TargetAddr::Domain("example.test".into(), 443),
        ] {
            let mut packet = [0; MAX_UDP_HEADER + 1];
            let end = 3 + encode_address(&target, &mut packet[3..]).unwrap();
            packet[end] = 42;
            assert_eq!(udp_request(&packet[..=end]), Some((target, &[42][..])));
            for truncated in 0..end {
                assert!(udp_request(&packet[..truncated]).is_none());
            }
            packet[0] = 1;
            assert!(udp_request(&packet[..=end]).is_none());
            packet[0] = 0;
            packet[2] = 0x81;
            assert!(udp_request(&packet[..=end]).is_none());
        }
    }
}
