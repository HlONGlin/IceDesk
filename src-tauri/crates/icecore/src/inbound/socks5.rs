use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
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
        3 => Request::UdpAssociate,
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
    let length = encode_address(&TargetAddr::Ip(socket.local_addr()?), &mut response[3..]).unwrap();
    client.write_all(&response[..3 + length]).await?;

    let mut control = [0; 64];
    let mut buffer = vec![0; MAX_UDP_PACKET];
    let mut peer = None;
    let mut flows: HashMap<_, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut relays = FuturesUnordered::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            read = client.read(&mut control) => {
                if read? == 0 {
                    return Ok(());
                }
            }
            Some(key) = relays.next() => {
                flows.remove(&key);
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
                let meta = SessionMeta {
                    id: String::new(),
                    network: Network::Udp,
                    inbound: InboundKind::Socks5,
                    source: sender,
                    target: target.clone(),
                };
                let (mut meta, (decision, outbound)) = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    routed = route(meta) => routed,
                };
                let key = (target, meta.target.clone(), decision.target.clone());
                if let Some(queue) = flows.get(&key) {
                    match queue.try_reserve() {
                        Ok(permit) => { permit.send(payload.to_vec()); }
                        Err(mpsc::error::TrySendError::Full(())) => telemetry.record_udp_drop(UdpQueue::SocksUpload),
                        Err(mpsc::error::TrySendError::Closed(())) => {}
                    }
                    continue;
                }
                if flows.len() >= MAX_UDP_FLOWS {
                    continue;
                }
                telemetry.log_route(&meta, &decision, None);
                let Some(outbound) = outbound else {
                    telemetry.log_dial(Network::Udp, &decision.target, &meta.target,
                        &CoreError::OutboundNotFound(decision.target.clone()));
                    continue;
                };
                meta.id = uuid::Uuid::new_v4().to_string();
                let outbound_name = decision.target.clone();
                let connection = telemetry.register(&meta, decision);
                let (queue, packets) = mpsc::channel(UDP_QUEUE_CAPACITY);
                queue.try_reserve().expect("new UDP queue is empty").send(payload.to_vec());
                flows.insert(key.clone(), queue);
                let socket = &socket;
                relays.push(async move {
                    let reply_as = (key.0 != key.1).then_some(&key.0);
                    if let Err(error) = forward_udp(socket, sender, outbound, &key.1, reply_as, connection, packets).await {
                        telemetry.log_dial(Network::Udp, &outbound_name, &key.1, &error);
                    }
                    key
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
