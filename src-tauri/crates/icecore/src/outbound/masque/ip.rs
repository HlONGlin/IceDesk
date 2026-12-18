use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use smoltcp::wire::IpCidr;

use crate::{
    dns::DnsResolver,
    outbound::ip_stack::{Session, Stack},
    traits::BoxedStream,
};

use super::*;

const MIN_DATAGRAM_MTU: usize = 1280;

pub(super) struct Config {
    addresses: Vec<IpCidr>,
    mtu: Option<usize>,
    dns: Option<Arc<DnsResolver>>,
    session: Mutex<Option<Arc<Session>>>,
}

impl Config {
    pub(super) fn new(
        local: Option<&str>,
        local_ipv6: Option<&str>,
        mtu: Option<u16>,
        dns: Option<Arc<DnsResolver>>,
    ) -> Result<Self> {
        let mut addresses = Vec::new();
        for address in [local, local_ipv6].into_iter().flatten() {
            let address = address
                .parse::<IpCidr>()
                .or_else(|_| {
                    address.parse::<IpAddr>().map(|address| {
                        IpCidr::new(address.into(), if address.is_ipv4() { 32 } else { 128 })
                    })
                })
                .map_err(|_| {
                    CoreError::InvalidConfig("invalid MASQUE CONNECT-IP local address".into())
                })?;
            if !address.address().is_unicast()
                || addresses.iter().any(|existing: &IpCidr| {
                    existing.address().version() == address.address().version()
                })
            {
                return Err(CoreError::InvalidConfig(
                    "MASQUE CONNECT-IP requires one unicast address per family".into(),
                ));
            }
            addresses.push(address);
        }
        if mtu.is_some_and(|mtu| mtu < 576) {
            return Err(CoreError::InvalidConfig(
                "MASQUE CONNECT-IP MTU is below 576".into(),
            ));
        }
        Ok(Self {
            addresses,
            mtu: mtu.map(usize::from),
            dns,
            session: Mutex::default(),
        })
    }

    pub(super) async fn session(&self, proxy: &Masque) -> Result<Arc<Session>> {
        let mut cached = self.session.lock().await;
        if let Some(session) = cached
            .as_ref()
            .filter(|session| !session.stop.is_cancelled())
        {
            return Ok(session.clone());
        }
        let setup = async {
            let mut tunnel = establish(
                &proxy.client,
                &proxy.authority,
                &proxy.template,
                b"connect-ip",
            )
            .await?;
            let mut addresses = self.addresses.clone();
            let mut capsules = CapsuleReader::default();
            if addresses.is_empty() {
                let mut wire = vec![2, 26, 1, 4, 0, 0, 0, 0, 0, 2, 6];
                wire.resize(28, 0);
                send_data(&mut tunnel.send, &wire).await?;
                while addresses.is_empty() {
                    let (kind, data) = capsules.next(&mut tunnel.recv).await?;
                    if kind == 1 {
                        addresses = assigned_addresses(&data)?;
                    }
                }
            }
            Ok::<_, CoreError>((tunnel, addresses, capsules))
        };
        let (tunnel, addresses, capsules) = tokio::time::timeout(TIMEOUT, setup)
            .await
            .map_err(io::Error::from)??;
        let mtu = self.mtu.unwrap_or(MIN_DATAGRAM_MTU).min(MIN_DATAGRAM_MTU);
        if mtu < MIN_DATAGRAM_MTU
            && addresses
                .iter()
                .any(|address| matches!(address, IpCidr::Ipv6(_)))
        {
            return Err(CoreError::InvalidConfig(
                "MASQUE IPv6 requires a 1280-byte MTU".into(),
            ));
        }
        let stack = Arc::new(Stack::new(
            &addresses,
            mtu,
            self.dns.clone(),
            #[cfg(feature = "proto-wireguard")]
            None,
        ));
        let stop = CancellationToken::new();
        let session = Arc::new(Session {
            stack: stack.clone(),
            stop: stop.clone(),
        });
        tokio::spawn(drive(tunnel, stack, stop, capsules, mtu));
        *cached = Some(session.clone());
        Ok(session)
    }

    pub(super) async fn tcp(&self, proxy: &Masque, target: &TargetAddr) -> Result<BoxedStream> {
        let session = self.session(proxy).await?;
        let connect = async {
            let target = session
                .stack
                .resolve_target(
                    #[cfg(feature = "proto-wireguard")]
                    &session,
                    target,
                )
                .await?;
            session
                .stack
                .tcp(session.clone(), target)?
                .connected()
                .await
        };
        Ok(Box::new(
            tokio::time::timeout(TIMEOUT, connect)
                .await
                .map_err(io::Error::from)??,
        ))
    }
}

fn assigned_addresses(mut data: &[u8]) -> Result<Vec<IpCidr>> {
    let mut addresses = Vec::new();
    while !data.is_empty() {
        take_varint(&mut data).ok_or_else(malformed)?;
        let (version, rest) = data.split_first().ok_or_else(malformed)?;
        data = rest;
        let (address, max): (IpAddr, u8) = match version {
            4 => {
                let (addr, rest) = data.split_first_chunk::<4>().ok_or_else(malformed)?;
                data = rest;
                (Ipv4Addr::from(*addr).into(), 32)
            }
            6 => {
                let (addr, rest) = data.split_first_chunk::<16>().ok_or_else(malformed)?;
                data = rest;
                (Ipv6Addr::from(*addr).into(), 128)
            }
            _ => return Err(malformed()),
        };
        let (&prefix, rest) = data.split_first().ok_or_else(malformed)?;
        data = rest;
        if prefix > max {
            return Err(malformed());
        }
        let cidr = IpCidr::new(address.into(), prefix);
        if cidr.address().is_unicast()
            && !addresses
                .iter()
                .any(|existing: &IpCidr| existing.address().version() == cidr.address().version())
        {
            addresses.push(cidr);
        }
    }
    Ok(addresses)
}

#[derive(Default)]
struct CapsuleReader {
    buffer: bytes::BytesMut,
}

impl CapsuleReader {
    async fn next(&mut self, read: &mut RecvStream) -> Result<(usize, Bytes)> {
        use bytes::Buf as _;
        loop {
            if let Some((prefix, kind, len)) = self.header() {
                if len > MAX_FIELDS {
                    return Err(malformed());
                }
                if self.buffer.len() >= prefix + len {
                    self.buffer.advance(prefix);
                    return Ok((kind, self.buffer.split_to(len).freeze()));
                }
            }
            let kind = read_varint(read).await?;
            let size = read_varint(read).await?;
            if size > MAX_FIELDS || self.buffer.len() + size > 2 * MAX_FIELDS {
                return Err(malformed());
            }
            let mut payload = vec![0; size];
            AsyncReadExt::read_exact(read, &mut payload).await?;
            match kind {
                0 => self.buffer.extend_from_slice(&payload),
                1 => {} // Trailers.
                4 | 5 | 7 | 13 => return Err(malformed()),
                _ => {}
            }
        }
    }

    fn header(&self) -> Option<(usize, usize, usize)> {
        let mut data = self.buffer.as_ref();
        let kind = take_varint(&mut data)?;
        let len = take_varint(&mut data)?;
        Some((self.buffer.len() - data.len(), kind, len))
    }
}

async fn send_data(send: &mut quinn::SendStream, payload: &[u8]) -> Result<()> {
    let mut wire = vec![0];
    push_varint(&mut wire, payload.len());
    wire.extend_from_slice(payload);
    send.write_all(&wire).await.map_err(io::Error::other)?;
    Ok(())
}

async fn drive(
    tunnel: Tunnel,
    stack: Arc<Stack>,
    stop: CancellationToken,
    mut capsules: CapsuleReader,
    mtu: usize,
) {
    let Tunnel {
        conn,
        quarter,
        mut send,
        mut recv,
        _critical,
    } = tunnel;
    let read_capsules = async {
        while let Ok((kind, payload)) = capsules.next(&mut recv).await {
            if kind == 0 {
                let mut packet = payload.as_ref();
                if take_varint(&mut packet) == Some(0) && packet.len() <= mtu && !packet.is_empty()
                {
                    stack.receive(packet);
                }
            }
        }
    };
    let receive_datagrams = async {
        while let Ok(wire) = conn.read_datagram().await {
            if let Some(packet) = datagram_payload(quarter, wire)
                .filter(|packet| !packet.is_empty() && packet.len() <= mtu)
            {
                stack.receive(&packet);
            }
        }
    };
    let send_packets = async {
        let pool = stack.packet_pool();
        loop {
            let (delay, packets) = stack.poll();
            let had_packets = !packets.is_empty();
            for packet in packets {
                let mut wire = Vec::with_capacity(packet.len() + 2);
                push_varint(&mut wire, quarter);
                wire.push(0);
                wire.extend_from_slice(&packet);
                let result = if conn
                    .max_datagram_size()
                    .is_some_and(|limit| wire.len() <= limit)
                {
                    conn.send_datagram_wait(wire.into())
                        .await
                        .map_err(|error| io::Error::other(error).into())
                } else {
                    // Use the reliable DATAGRAM capsule when the path datagram MTU is smaller.
                    let mut capsule = vec![0];
                    push_varint(&mut capsule, packet.len() + 1);
                    capsule.push(0);
                    capsule.extend_from_slice(&packet);
                    send_data(&mut send, &capsule).await
                };
                pool.recycle(packet);
                if result.is_err() {
                    return;
                }
            }
            tokio::select! {
                _ = stack.changed.notified() => {},
                _ = crate::outbound::ip_stack::wait_poll(delay, had_packets) => {},
            }
        }
    };
    tokio::select! {
        _ = stop.cancelled() => {},
        _ = read_capsules => {},
        _ = receive_datagrams => {},
        _ = send_packets => {},
        _ = conn.closed() => {},
    }
    conn.close(VarInt::from_u32(0x100), b"");
    stack.close();
    stop.cancel();
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::{
        config::TlsConfig,
        outbound::{
            ip_stack::{make_interface, packet_buffer, tcp_buffer, IpDevice},
            tests::test_server_tls,
            OutboundRegistry,
        },
        traits::OutboundResolver,
    };
    use smoltcp::{
        iface::SocketSet,
        socket::{tcp, udp},
        time::Instant as StackInstant,
    };
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn connect_ip_assigns_address_and_carries_tcp_and_udp() {
        tokio::time::timeout(TIMEOUT, async {
            let crypto =
                quinn::crypto::rustls::QuicServerConfig::try_from(test_server_tls(b"h3")).unwrap();
            let server = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let registry = OutboundRegistry::from_configs(&[OutboundConfig::Masque {
                name: "ip".into(),
                server: "127.0.0.1".into(),
                port: server.local_addr().unwrap().port(),
                mode: Some("connect-ip".into()),
                tls: TlsConfig {
                    skip_cert_verify: true,
                    ..TlsConfig::default()
                },
                uri_template: None,
                private_key: None,
                peer_public_key: None,
                local_address: None,
                local_ipv6: None,
                mtu: Some(1280),
                dialer_proxy: None,
            }])
            .unwrap();
            let proxy = registry.resolve("ip").unwrap();
            let client = async {
                let udp_target = TargetAddr::Ip("10.55.0.1:5300".parse().unwrap());
                let tcp_target = TargetAddr::Ip("10.55.0.1:8080".parse().unwrap());
                let udp = proxy.dial_udp().await.unwrap();
                udp.send_to(b"ping", &udp_target).await.unwrap();
                let mut reply = [0; 4];
                assert_eq!(udp.recv_from(&mut reply).await.unwrap(), (4, udp_target));
                assert_eq!(&reply, b"pong");
                let mut tcp = proxy.dial_tcp(&tcp_target).await.unwrap();
                tcp.write_all(b"http").await.unwrap();
                tcp.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"body");
            };
            let peer = async {
                let conn = server.accept().await.unwrap().await.unwrap();
                let mut control = conn.open_uni().await.unwrap();
                control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                assert_eq!(read_varint(&mut recv).await.unwrap(), 1);
                let size = read_varint(&mut recv).await.unwrap();
                let mut request = vec![0; size];
                recv.read_exact(&mut request).await.unwrap();
                assert!(request.windows(10).any(|name| name == b"connect-ip"));
                send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
                let mut capsules = CapsuleReader::default();
                let (kind, payload) = capsules.next(&mut recv).await.unwrap();
                assert_eq!((kind, payload.len()), (2, 26));
                send_data(&mut send, &[1, 7, 1, 4, 10, 55, 0, 2, 32])
                    .await
                    .unwrap();
                let mut device = IpDevice::new(1280);
                let mut iface = make_interface(&["10.55.0.1/24".parse().unwrap()], &mut device);
                let mut stack = SocketSet::new(Vec::new());
                let mut tcp = tcp::Socket::new(tcp_buffer(), tcp_buffer());
                tcp.listen(8080).unwrap();
                let tcp = stack.add(tcp);
                let mut udp = udp::Socket::new(packet_buffer(2, 1280), packet_buffer(2, 1280));
                udp.bind(5300).unwrap();
                let udp = stack.add(udp);
                let start = std::time::Instant::now();
                loop {
                    let wire = conn.read_datagram().await;
                    let Ok(wire) = wire else { break };
                    device.incoming = Some(datagram_payload(0, wire).unwrap().to_vec());
                    let now = StackInstant::from_millis(start.elapsed().as_millis() as i64);
                    iface.poll(now, &mut device, &mut stack);
                    let udp = stack.get_mut::<udp::Socket>(udp);
                    if let Ok((data, source)) = udp.recv() {
                        assert_eq!(data, b"ping");
                        udp.send_slice(b"pong", source.endpoint).unwrap();
                    }
                    let tcp = stack.get_mut::<tcp::Socket>(tcp);
                    if tcp.can_recv() {
                        let mut request = [0; 4];
                        assert_eq!(tcp.recv_slice(&mut request).unwrap(), 4);
                        assert_eq!(&request, b"http");
                        tcp.send_slice(b"body").unwrap();
                        tcp.close();
                    }
                    iface.poll(now, &mut device, &mut stack);
                    for packet in device.outgoing.drain(..) {
                        let wire = [&[0, 0], packet.as_slice()].concat();
                        conn.send_datagram_wait(wire.into()).await.unwrap();
                    }
                }
            };
            tokio::pin!(peer);
            tokio::select! {
                _ = client => {},
                _ = &mut peer => panic!("peer stopped before the exchanges completed"),
            }
        })
        .await
        .unwrap();
    }
}
