use std::net::SocketAddr;

use smoltcp::{
    iface::SocketSet,
    socket::{tcp, udp},
    time::Instant as StackInstant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::{timeout, Instant},
};

use crate::{config::DnsConfig, outbound::OutboundRegistry, traits::OutboundResolver};

use super::{
    stack::{make_interface, packet_buffer, tcp_buffer, IpDevice},
    *,
};

const TCP_PORT: u16 = 8080;
const UDP_PORT: u16 = 5353;
const RESERVED: [u8; 3] = [11, 23, 35];
const CLIENT_SECRET: [u8; 32] = [7; 32];
const PEER_SECRET: [u8; 32] = [9; 32];
const PSK: [u8; 32] = [13; 32];

#[tokio::test]
async fn amnezia_contract_carries_wireguard_data_after_padded_handshake() {
    timeout(Duration::from_secs(5), async {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let settings = crate::config::AmneziaWgConfig {
            jc: 2,
            jmin: 19,
            jmax: 19,
            s1: 12,
            s2: 8,
            h1: 0x601,
            h2: 0x602,
            h3: 0x603,
            h4: 0x604,
        };
        let mut proxy_config = config(peer.local_addr().unwrap(), false);
        if let OutboundConfig::WireGuard {
            amnezia,
            reserved,
            keepalive_secs,
            ..
        } = &mut proxy_config
        {
            *amnezia = Some(settings.clone());
            *reserved = None;
            *keepalive_secs = Some(1);
        }
        let registry = OutboundRegistry::from_configs(&[proxy_config]).unwrap();
        let client = registry.resolve("wg").unwrap();
        let socket = client.dial_udp().await.unwrap();
        let send = async {
            let target = TargetAddr::Ip("10.77.0.2:5353".parse().unwrap());
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
        };
        let receive = async {
            let private = StaticSecret::from(PEER_SECRET);
            let peer_key = PublicKey::from(&private);
            let client_key = PublicKey::from(&StaticSecret::from(CLIENT_SECRET));
            let mut codec = amnezia::Codec::new(
                amnezia::Config::new(&settings).unwrap(),
                peer_key.as_bytes(),
                client_key.as_bytes(),
            );
            let mut tunnel = Tunn::new(private, client_key, Some(PSK), None, 5, None).unwrap();
            let mut buf = [0; 2048];
            let mut output = [0; 2048];
            for _ in 0..2 {
                let (size, _) = peer.recv_from(&mut buf).await.unwrap();
                assert_eq!(size, 19);
            }
            let (size, source) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(size, 148 + 12);
            assert_eq!(&buf[12..16], &settings.h1.to_le_bytes());
            let message = codec.decode(&mut buf[..size]).unwrap();
            let TunnResult::WriteToNetwork(reply) =
                tunnel.decapsulate(Some(source.ip()), message, &mut output)
            else {
                panic!("AmneziaWG initiation did not authenticate");
            };
            codec.encode(reply).unwrap();
            assert_eq!(codec.encoded().len(), 92 + 8);
            peer.send_to(codec.encoded(), source).await.unwrap();
            loop {
                let (size, _) = peer.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..4], &settings.h4.to_le_bytes());
                let message = codec.decode(&mut buf[..size]).unwrap();
                match tunnel.decapsulate(Some(source.ip()), message, &mut output) {
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        assert_eq!(&packet[28..32], b"ping");
                        break;
                    }
                    TunnResult::Done => {}
                    _ => panic!("unexpected AmneziaWG data"),
                }
            }
            let (size, _) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..4], &settings.h4.to_le_bytes());
            let keepalive = codec.decode(&mut buf[..size]).unwrap();
            assert_eq!(keepalive.len(), 32);
            assert!(matches!(
                tunnel.decapsulate(Some(source.ip()), keepalive, &mut output),
                TunnResult::Done
            ));
        };
        tokio::join!(send, receive);
    })
    .await
    .unwrap();
}

fn config(addr: SocketAddr, chained: bool) -> OutboundConfig {
    OutboundConfig::WireGuard {
        amnezia: None,
        keepalive_secs: None,
        name: "wg".into(),
        server: addr.ip().to_string(),
        port: addr.port(),
        private_key: STANDARD.encode(CLIENT_SECRET),
        peer_public_key: STANDARD
            .encode(PublicKey::from(&StaticSecret::from(PEER_SECRET)).as_bytes()),
        preshared_key: Some(STANDARD.encode(PSK)),
        local_address: "10.77.0.1/32, fd42::1/128".into(),
        local_ipv6: None,
        mtu: Some(1280),
        reserved: Some(RESERVED),
        peers: Vec::new(),
        remote_dns_resolve: false,
        dns: Vec::new(),
        dialer_proxy: chained.then(|| "hop".into()),
    }
}

fn poll_peer(
    interface: &mut smoltcp::iface::Interface,
    device: &mut IpDevice,
    sockets: &mut SocketSet<'_>,
    tcp_handle: smoltcp::iface::SocketHandle,
    udp_handle: smoltcp::iface::SocketHandle,
    dns_handle: smoltcp::iface::SocketHandle,
    time: StackInstant,
) {
    interface.poll(time, device, sockets);
    let tcp = sockets.get_mut::<tcp::Socket>(tcp_handle);
    if tcp.can_recv() && tcp.can_send() {
        let mut buffer = [0; 4096];
        let limit = (tcp.send_capacity() - tcp.send_queue()).min(buffer.len());
        let count = tcp.recv_slice(&mut buffer[..limit]).unwrap();
        assert_eq!(tcp.send_slice(&buffer[..count]).unwrap(), count);
    }
    if tcp.state() == tcp::State::CloseWait && !tcp.can_recv() {
        tcp.close();
    }
    let udp = sockets.get_mut::<udp::Socket>(udp_handle);
    while udp.can_recv() && udp.can_send() {
        let (payload, source) = udp.recv().unwrap();
        let payload = payload.to_vec();
        udp.send_slice(&payload, source.endpoint).unwrap();
    }
    let dns = sockets.get_mut::<udp::Socket>(dns_handle);
    while dns.can_recv() && dns.can_send() {
        let (query, source) = dns.recv().unwrap();
        assert_eq!(&query[12..], b"\x04peer\x04test\0\0\x01\0\x01");
        let mut response = query.to_vec();
        response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 1, 1]);
        dns.send_slice(&response, source.endpoint).unwrap();
    }
    interface.poll(time, device, sockets);
}

async fn echo_peer(
    socket: UdpSocket,
    peer_ip: &str,
    stop: CancellationToken,
) -> (bool, usize, usize) {
    echo_peer_with_key(socket, peer_ip, stop, PEER_SECRET).await
}

async fn echo_peer_with_key(
    socket: UdpSocket,
    peer_ip: &str,
    stop: CancellationToken,
    secret: [u8; 32],
) -> (bool, usize, usize) {
    let client = PublicKey::from(&StaticSecret::from(CLIENT_SECRET));
    let mut tunnel = Tunn::new(
        StaticSecret::from(secret),
        client,
        Some(PSK),
        None,
        17,
        None,
    )
    .unwrap();
    let mut device = IpDevice::new(1280);
    let mut interface = make_interface(&[peer_ip.parse().unwrap()], &mut device);
    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp = tcp::Socket::new(tcp_buffer(), tcp_buffer());
    tcp.listen(TCP_PORT).unwrap();
    let tcp_handle = sockets.add(tcp);
    let mut udp = udp::Socket::new(packet_buffer(8, 1280), packet_buffer(8, 1280));
    udp.bind(UDP_PORT).unwrap();
    let udp_handle = sockets.add(udp);
    let mut dns = udp::Socket::new(packet_buffer(8, 1280), packet_buffer(8, 1280));
    dns.bind(53).unwrap();
    let dns_handle = sockets.add(dns);
    let start = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let mut received_init = false;
    let mut data_count = 0;
    let mut sources = std::collections::HashSet::new();
    let mut input = [0; 2048];
    let mut output = [0; 2048];
    let mut client_endpoint = None;
    loop {
        tokio::select! {
            result = socket.recv_from(&mut input) => {
                let (count, source) = result.unwrap();
                client_endpoint = Some(source);
                sources.insert(source);
                assert_eq!(input[1..4], RESERVED);
                received_init |= input[0] == 1;
                data_count += usize::from(input[0] == 4);
                if input[0] == 4 {
                    assert_eq!(count % 16, 0, "WireGuard plaintext is padded before encryption");
                }
                // Check the override on the wire and restore the original Noise message.
                input[1..4].fill(0);
                let mut datagram = &input[..count];
                loop {
                    match tunnel.decapsulate(Some(source.ip()), datagram, &mut output) {
                        TunnResult::WriteToNetwork(wire) => {
                            // Standard peers can reply with zero. Also exercise reserved-marked responses.
                            if wire[0] != 2 {
                                wire[1..4].copy_from_slice(&RESERVED);
                            }
                            socket.send_to(wire, source).await.unwrap();
                        }
                        TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                            device.incoming = Some(ip.to_vec());
                            break;
                        }
                        TunnResult::Done => break,
                        TunnResult::Err(error) => panic!("peer could not decrypt WireGuard packet: {error:?}"),
                    }
                    datagram = &[];
                }
            }
            _ = tick.tick() => {}
            _ = stop.cancelled() => return (received_init, data_count, sources.len()),
        }
        let time = StackInstant::from_millis(start.elapsed().as_millis() as i64);
        poll_peer(
            &mut interface,
            &mut device,
            &mut sockets,
            tcp_handle,
            udp_handle,
            dns_handle,
            time,
        );
        while let Some(ip) = device.outgoing.pop_front() {
            let TunnResult::WriteToNetwork(wire) = tunnel.encapsulate(&ip, &mut output) else {
                panic!("peer failed to encrypt an IP packet");
            };
            wire[1..4].copy_from_slice(&RESERVED);
            socket
                .send_to(wire, client_endpoint.unwrap())
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn dual_stack_routes_to_two_peers_by_longest_prefix() {
    timeout(Duration::from_secs(10), async {
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let make_peer = |port, secret, allowed: Vec<&str>| crate::config::WireGuardPeer {
            server: "127.0.0.1".into(),
            port,
            public_key: STANDARD.encode(PublicKey::from(&StaticSecret::from(secret)).as_bytes()),
            preshared_key: Some(STANDARD.encode(PSK)),
            allowed_ips: allowed.into_iter().map(str::to_owned).collect(),
            reserved: Some(RESERVED),
        };
        let mut outbound = config(v4.local_addr().unwrap(), true);
        let OutboundConfig::WireGuard {
            peers,
            local_address,
            local_ipv6,
            ..
        } = &mut outbound
        else {
            unreachable!()
        };
        *local_address = "10.77.0.1/32".into();
        *local_ipv6 = Some("fd42::1/128".into());
        *peers = vec![
            make_peer(
                v4.local_addr().unwrap().port(),
                PEER_SECRET,
                vec!["10.77.0.0/16", "fd42::/64"],
            ),
            make_peer(
                v6.local_addr().unwrap().port(),
                [8; 32],
                vec!["fd42::2/128"],
            ),
        ];
        let registry = OutboundRegistry::from_configs(&[
            outbound,
            OutboundConfig::Direct { name: "hop".into() },
        ])
        .unwrap();
        let proxy = registry.resolve("wg").unwrap();
        let stop = CancellationToken::new();
        let _guard = stop.clone().drop_guard();
        let a = tokio::spawn(echo_peer_with_key(
            v4,
            "10.77.0.2/32",
            stop.clone(),
            PEER_SECRET,
        ));
        let b = tokio::spawn(echo_peer_with_key(v6, "fd42::2/128", stop.clone(), [8; 32]));
        let udp = proxy.dial_udp().await.unwrap();
        for (ip, payload) in [
            ("10.77.0.2", b"v4"),
            ("fd42::2", b"v6"),
            ("10.77.0.2", b"v4"),
        ] {
            let target = TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), UDP_PORT));
            let mut output = [0; 2];
            udp.send_to(payload, &target).await.unwrap();
            assert_eq!(udp.recv_from(&mut output).await.unwrap(), (2, target));
            assert_eq!(&output, payload);
        }
        assert!(matches!(
            udp.send_to(
                b"unrouted",
                &TargetAddr::Ip("192.0.2.1:53".parse().unwrap())
            )
            .await,
            Err(CoreError::InvalidAddress(_))
        ));
        stop.cancel();
        assert!(a.await.unwrap().0);
        assert!(b.await.unwrap().0);
    })
    .await
    .unwrap();
}

async fn roundtrip(peer_ip: &str, chained: bool, dns: Option<Arc<DnsResolver>>) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut wireguard = config(peer.local_addr().unwrap(), chained);
    let domain = dns.is_some();
    if domain {
        let OutboundConfig::WireGuard { local_address, .. } = &mut wireguard else {
            unreachable!();
        };
        *local_address = if peer_ip.contains(':') {
            "fd42::1/128"
        } else {
            "10.77.0.1/32"
        }
        .into();
    }
    let registry = OutboundRegistry::from_configs_with_context(
        &[wireguard, OutboundConfig::Direct { name: "hop".into() }],
        None,
        dns,
    )
    .unwrap();
    let outbound = registry.resolve("wg").unwrap();
    let stop = CancellationToken::new();
    let peer_stop = stop.clone();
    let _guard = stop.clone().drop_guard();
    let peer_ip = peer_ip.to_owned();
    let ip = peer_ip.split('/').next().unwrap().parse().unwrap();
    let peer = tokio::spawn(async move { echo_peer(peer, &peer_ip, peer_stop).await });
    let target = |port| {
        if domain {
            TargetAddr::Domain("peer.test".into(), port)
        } else {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        }
    };

    timeout(Duration::from_secs(10), async {
        // Start with UDP so its first datagram must survive the Noise handshake queue.
        let udp = outbound.dial_udp().await.unwrap();
        let udp_target = target(UDP_PORT);
        let payload = b"UDP through a WireGuard peer";
        assert_eq!(
            udp.send_to(payload, &udp_target).await.unwrap(),
            payload.len()
        );
        let mut response = [0; 256];
        let (length, source) = udp.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..length], payload);
        assert_eq!(source, TargetAddr::Ip(SocketAddr::new(ip, UDP_PORT)));
        // TCP and UDP should use the same underlying WireGuard session.
        let tcp_target = target(TCP_PORT);
        let mut tcp = outbound.dial_tcp(&tcp_target).await.unwrap();
        let data = (0..96_000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let (mut reader, mut writer) = tokio::io::split(&mut tcp);
        let (written, received) = tokio::join!(
            async {
                writer.write_all(&data).await?;
                writer.shutdown().await
            },
            async {
                let mut result = Vec::new();
                reader.read_to_end(&mut result).await.map(|_| result)
            }
        );
        written.unwrap();
        assert_eq!(received.unwrap(), data);
        assert!(matches!(
            outbound
                .dial_tcp(&TargetAddr::Ip(SocketAddr::new(ip, 0)))
                .await,
            Err(CoreError::InvalidAddress(_))
        ));
        assert!(matches!(
            udp.send_to(&[0; 1280], &udp_target).await,
            Err(CoreError::Protocol(_))
        ));
    })
    .await
    .unwrap();
    stop.cancel();
    let (handshake, data, sources) = peer.await.unwrap();
    assert!(handshake);
    assert!(data > 10);
    assert_eq!(sources, 1);
}

#[tokio::test]
async fn noise_tcp_and_udp_over_ipv4() {
    roundtrip("10.77.1.2/32", false, None).await;
}

#[tokio::test]
async fn noise_tcp_and_udp_over_ipv6_with_named_udp_dialer() {
    roundtrip("fd42:77::2/128", true, None).await;
}

#[tokio::test]
async fn resolves_tcp_and_udp_through_configured_dns_using_the_tunnel_family() {
    let nameserver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = Arc::new(
        DnsResolver::from_config(Some(&DnsConfig {
            nameservers: vec![nameserver.local_addr().unwrap().to_string()],
            ..DnsConfig::default()
        }))
        .unwrap(),
    );
    let server = tokio::spawn(async move {
        let mut input = [0; 512];
        let mut kinds = Vec::new();
        for _ in 0..2 {
            let (len, source) = nameserver.recv_from(&mut input).await.unwrap();
            let question = b"\x04peer\x04test\0";
            assert_eq!(&input[12..12 + question.len()], question);
            let end = 12 + question.len() + 4;
            assert!(len >= end);
            let kind = u16::from_be_bytes(input[end - 4..end - 2].try_into().unwrap());
            kinds.push(kind);
            let mut response = input[..end].to_vec();
            response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&input[end - 4..end]);
            response.extend_from_slice(&60u32.to_be_bytes());
            match kind {
                1 => response.extend_from_slice(&[0, 4, 192, 0, 2, 1]),
                28 => {
                    response.extend_from_slice(&[0, 16]);
                    response.extend_from_slice(
                        &"fd42:77::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                    );
                }
                _ => panic!("unexpected DNS type {kind}"),
            }
            nameserver.send_to(&response, source).await.unwrap();
        }
        kinds.sort_unstable();
        assert_eq!(kinds, [1, 28]);
    });
    roundtrip("fd42:77::2/128", false, Some(dns)).await;
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn resolves_tcp_and_udp_inside_tunnel_after_dns_timeout() {
    // Keep the port bound and never reply, so the configured resolver misses its deadline.
    let nameserver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = Arc::new(
        DnsResolver::from_config(Some(&DnsConfig {
            nameservers: vec![nameserver.local_addr().unwrap().to_string()],
            ..DnsConfig::default()
        }))
        .unwrap(),
    );
    roundtrip("1.1.1.1/32", false, Some(dns)).await;
}

#[tokio::test]
async fn resolves_inside_tunnel_when_configured_dns_returns_fake_or_wrong_family() {
    let nameserver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = Arc::new(
        DnsResolver::from_config(Some(&DnsConfig {
            nameservers: vec![nameserver.local_addr().unwrap().to_string()],
            ..DnsConfig::default()
        }))
        .unwrap(),
    );
    let server = tokio::spawn(async move {
        let mut input = [0; 512];
        for _ in 0..2 {
            let (len, source) = nameserver.recv_from(&mut input).await.unwrap();
            let mut response = input[..len].to_vec();
            response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&input[len - 4..len]);
            response.extend_from_slice(&60u32.to_be_bytes());
            match input[len - 3] {
                1 => response.extend_from_slice(&[0, 4, 198, 18, 0, 7]),
                28 => {
                    response.extend_from_slice(&[0, 16]);
                    response.extend_from_slice(
                        &"fd42::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                    );
                }
                kind => panic!("unexpected DNS query type {kind}"),
            }
            nameserver.send_to(&response, source).await.unwrap();
        }
    });
    roundtrip("1.1.1.1/32", false, Some(dns)).await;
    server.await.unwrap();
}

#[test]
fn invalid_keys_addresses_and_mtu_are_rejected() {
    let valid = config("127.0.0.1:51820".parse().unwrap(), false);
    let mut broken = valid.clone();
    if let OutboundConfig::WireGuard {
        peer_public_key, ..
    } = &mut broken
    {
        *peer_public_key = STANDARD.encode([0; 32]);
    }
    assert!(matches!(
        OutboundRegistry::from_configs(&[broken]),
        Err(CoreError::InvalidConfig(_))
    ));
    let mut broken = valid.clone();
    if let OutboundConfig::WireGuard { local_address, .. } = &mut broken {
        *local_address = "10.0.0.1/33".into();
    }
    assert!(matches!(
        OutboundRegistry::from_configs(&[broken]),
        Err(CoreError::InvalidConfig(_))
    ));
    let mut broken = valid;
    if let OutboundConfig::WireGuard { mtu, .. } = &mut broken {
        *mtu = Some(576);
    }
    assert!(matches!(
        OutboundRegistry::from_configs(&[broken]),
        Err(CoreError::InvalidConfig(_))
    ));
}
#[test]
fn idle_peer_only_schedules_keepalive_when_configured() {
    let mut timers = super::PeerTimers::new(None);
    assert!(timers.deadline().is_none());
    let before = tokio::time::Instant::now();
    timers.sent(&[1]);
    assert!(timers.deadline().unwrap() >= before + Duration::from_secs(5));
    assert!(
        super::PeerTimers::new(Some(25)).deadline().unwrap() >= before + Duration::from_secs(25)
    );
}

#[tokio::test]
async fn peer_without_keepalive_retries_an_unanswered_handshake() {
    timeout(Duration::from_secs(8), async {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut outbound = config(peer.local_addr().unwrap(), false);
        if let OutboundConfig::WireGuard { keepalive_secs, .. } = &mut outbound {
            *keepalive_secs = Some(0);
        }
        let registry = OutboundRegistry::from_configs(&[outbound]).unwrap();
        let client = registry.resolve("wg").unwrap().dial_udp().await.unwrap();
        let target = TargetAddr::Ip("10.77.0.2:5353".parse().unwrap());
        client.send_to(b"ping", &target).await.unwrap();
        let mut first = [0; 148];
        let mut retry = [0; 148];
        let (length, source) = peer.recv_from(&mut first).await.unwrap();
        assert_eq!((length, first[0]), (148, 1));
        let (length, retry_source) = peer.recv_from(&mut retry).await.unwrap();
        assert_eq!((length, retry[0], retry_source), (148, 1, source));
        assert_ne!(first, retry);
    })
    .await
    .unwrap();
}
