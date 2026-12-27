use super::TunPacketDevice;

#[tokio::test]
async fn in_memory_device_sends_packets_in_both_directions() {
    let (mut device, mut peer) = InMemoryTunDevice::pair(1500);
    let sent = [0x45, 0, 0, 20];
    peer.send_packet(&sent).await.unwrap();

    let mut buffer = [0; 64];
    let length = device.recv_packet(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..length], &sent);

    device.send_packet(&sent).await.unwrap();
    assert_eq!(peer.recv_packet().await.unwrap(), sent);
}

#[tokio::test]
async fn in_memory_device_rejects_packets_larger_than_the_mtu() {
    let (mut device, _peer) = InMemoryTunDevice::pair(4);
    assert!(device.send_packet(&[0; 5]).await.is_err());
}

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{DnsConfig, RoutingMode, TunConfig},
    dns::DnsResolver,
    error::{CoreError, Result},
    router::Router,
    telemetry::Telemetry,
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, Outbound, UdpPacketSocket},
    types::TargetAddr,
};

use super::{udp, InMemoryTunDevice, InMemoryTunPeer, TunHandle, TunServices};

struct EchoOutbound;
type EchoPacket = (Vec<u8>, TargetAddr);

struct EchoSocket {
    send: mpsc::Sender<EchoPacket>,
    recv: tokio::sync::Mutex<mpsc::Receiver<EchoPacket>>,
}

impl Outbound for EchoOutbound {
    fn name(&self) -> &str {
        "ECHO"
    }

    fn kind(&self) -> &'static str {
        "ECHO"
    }

    fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async { Err(CoreError::Rejected) })
    }

    fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
        Box::pin(async {
            let (send, recv) = mpsc::channel(4);
            Ok(Box::new(EchoSocket {
                send,
                recv: recv.into(),
            }) as BoxedUdpSocket)
        })
    }
}

impl UdpPacketSocket for EchoSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            self.send
                .send((payload.to_vec(), target.clone()))
                .await
                .map_err(|_| CoreError::Closed)?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let (payload, source) = self
                .recv
                .lock()
                .await
                .recv()
                .await
                .ok_or(CoreError::Closed)?;
            buf[..payload.len()].copy_from_slice(&payload);
            Ok((payload.len(), source))
        })
    }
}

#[tokio::test]
async fn udp_nat_preserves_source_and_routes_each_destination() {
    timeout(Duration::from_secs(5), async {
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let router = Router::new(RoutingMode::Global, "ECHO".into(), &[]).unwrap();
        let telemetry = Arc::new(Telemetry::new());
        let (routes_tx, mut routes_rx) = mpsc::unbounded_channel();
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &CancellationToken::new(),
            TunServices {
                telemetry: telemetry.clone(),
                route: Arc::new(move |meta, _| {
                    routes_tx.send(meta.target.clone()).unwrap();
                    let decision = router.route(&meta);
                    Box::pin(async move {
                        (
                            meta,
                            (
                                decision,
                                Some(Arc::new(EchoOutbound) as Arc<dyn Outbound>),
                                Default::default(),
                            ),
                        )
                    })
                }),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(|| panic!("DNS interception is disabled")),
            },
        )
        .await
        .unwrap();

        let client = "10.255.255.2:55000".parse().unwrap();
        let first = "203.0.113.1:443".parse().unwrap();
        let second = "198.51.100.8:53".parse().unwrap();
        let ipv6_client = "[fdfe:dcba:9876::2]:55000".parse().unwrap();
        let ipv6_remote = "[2001:db8::8]:443".parse().unwrap();
        for (client, remote) in [
            (client, first),
            (client, second),
            (ipv6_client, ipv6_remote),
            (client, first),
            (ipv6_client, ipv6_remote),
        ] {
            peer.send_packet(&udp::build_packet(client, remote, b"ping", 1500).unwrap())
                .await
                .unwrap();
            let response = peer.recv_packet().await.unwrap();
            assert_eq!(
                udp::parse_packet(&response),
                Some((remote, client, b"ping".as_slice()))
            );
        }
        assert_eq!(routes_rx.try_recv().unwrap(), TargetAddr::Ip(first));
        assert_eq!(routes_rx.try_recv().unwrap(), TargetAddr::Ip(second));
        assert_eq!(routes_rx.try_recv().unwrap(), TargetAddr::Ip(ipv6_remote));
        assert!(
            routes_rx.try_recv().is_err(),
            "existing flow should reuse its upstream"
        );
        let traffic = telemetry.traffic_snapshot();
        assert_eq!(traffic.upload_total, 20);
        assert_eq!(traffic.download_total, 20);
        let connections = telemetry.connections_snapshot();
        assert_eq!(connections.len(), 3);
        assert!(connections
            .iter()
            .all(|connection| connection.network == "udp"));
        let id = &connections[0].id;
        assert!(telemetry.close_connection(id));
        while telemetry
            .connections_snapshot()
            .iter()
            .any(|entry| entry.id == *id)
        {
            tokio::task::yield_now().await;
        }
        tun.stop().await;
        assert!(telemetry.connections_snapshot().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_nat_reuses_socket_per_client_port_and_delivers_full_cone_replies() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FullConeOutbound {
        dials: Arc<AtomicUsize>,
        inject_tx: Arc<std::sync::Mutex<Option<mpsc::Sender<EchoPacket>>>>,
    }

    impl Outbound for FullConeOutbound {
        fn name(&self) -> &str {
            "FULLCONE"
        }
        fn kind(&self) -> &'static str {
            "FULLCONE"
        }
        fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
            Box::pin(async { Err(CoreError::Rejected) })
        }
        fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
            let dials = self.dials.clone();
            let inject_tx = self.inject_tx.clone();
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (send, recv) = mpsc::channel(8);
                *inject_tx.lock().unwrap() = Some(send.clone());
                Ok(Box::new(EchoSocket {
                    send,
                    recv: recv.into(),
                }) as BoxedUdpSocket)
            })
        }
    }

    timeout(Duration::from_secs(5), async {
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let router = Router::new(RoutingMode::Global, "FULLCONE".into(), &[]).unwrap();
        let telemetry = Arc::new(Telemetry::new());
        let dials = Arc::new(AtomicUsize::new(0));
        let inject_tx = Arc::new(std::sync::Mutex::new(None));
        let outbound: Arc<dyn Outbound> = Arc::new(FullConeOutbound {
            dials: dials.clone(),
            inject_tx: inject_tx.clone(),
        });
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &CancellationToken::new(),
            TunServices {
                telemetry: telemetry.clone(),
                route: Arc::new(move |meta, _| {
                    let decision = router.route(&meta);
                    let outbound = outbound.clone();
                    Box::pin(async move { (meta, (decision, Some(outbound), Default::default())) })
                }),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(|| panic!("DNS interception is disabled")),
            },
        )
        .await
        .unwrap();

        let client: SocketAddr = "10.255.255.2:54199".parse().unwrap();
        let stun: SocketAddr = "45.121.184.23:3478".parse().unwrap();
        let opponent: SocketAddr = "124.156.216.226:28400".parse().unwrap();
        let unsolicited: SocketAddr = "203.0.113.99:40000".parse().unwrap();

        for remote in [stun, opponent] {
            peer.send_packet(&udp::build_packet(client, remote, b"hello", 1500).unwrap())
                .await
                .unwrap();
            let response = peer.recv_packet().await.unwrap();
            assert_eq!(
                udp::parse_packet(&response),
                Some((remote, client, b"hello".as_slice()))
            );
        }
        // Endpoint-Independent Mapping: both destinations from client:54199 share ONE dial_udp().
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Endpoint-Independent Filtering: unsolicited peer sending to the mapped socket reaches client.
        let tx = inject_tx.lock().unwrap().clone().unwrap();
        tx.send((b"p2p-punch".to_vec(), TargetAddr::Ip(unsolicited)))
            .await
            .unwrap();
        let response = peer.recv_packet().await.unwrap();
        assert_eq!(
            udp::parse_packet(&response),
            Some((unsolicited, client, b"p2p-punch".as_slice()))
        );

        tun.stop().await;
    })
    .await
    .unwrap();
}

pub(super) async fn dns_exchange(peer: &mut InMemoryTunPeer, name: &str, kind: u16) -> Vec<u8> {
    let (client, remote, query) = dns_query(name, kind);
    peer.send_packet(&udp::build_packet(client, remote, &query, 1500).unwrap())
        .await
        .unwrap();
    let response = peer.recv_packet().await.unwrap();
    let (source, destination, answer) = udp::parse_packet(&response).unwrap();
    assert_eq!((source, destination), (remote, client));
    assert_eq!(&answer[..8], &[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1]);
    assert_eq!(&answer[12..query.len()], &query[12..]);
    answer[query.len()..].to_vec()
}

fn dns_query(name: &str, kind: u16) -> (SocketAddr, SocketAddr, Vec<u8>) {
    let (client, remote): (SocketAddr, SocketAddr) = if kind == 28 {
        (
            "[fdfe:dcba:9876::2]:55000".parse().unwrap(),
            "[2001:4860:4860::8888]:53".parse().unwrap(),
        )
    } else {
        (
            "10.255.255.2:55000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        )
    };
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&kind.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    (client, remote, query)
}

#[tokio::test]
async fn tun_dns_filter_returns_a_from_upstream_and_leaves_aaaa_on_upstream() {
    timeout(Duration::from_secs(5), async {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Arc::new(
            DnsResolver::from_config(Some(&DnsConfig {
                nameservers: vec![upstream.local_addr().unwrap().to_string()],
                fake_ip: true,
                fake_ip_filter: vec!["+.real.example".into()],
                ..DnsConfig::default()
            }))
            .unwrap(),
        );
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            for _ in 0..2 {
                let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                buffer[2..4].copy_from_slice(&[0x81, 0x80]);
                let mut response = buffer[..length].to_vec();
                if buffer[length - 3] == 1 {
                    response[7] = 1;
                    response.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53,
                    ]);
                } else {
                    response[7] = 1;
                    response.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    response.extend_from_slice(
                        &"2001:db8::53"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets(),
                    );
                }
                upstream.send_to(&response, peer).await.unwrap();
            }
        });
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                dns_hijack: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &CancellationToken::new(),
            TunServices {
                telemetry: Arc::new(Telemetry::new()),
                route: Arc::new(|_, _| panic!("DNS should not open an outbound")),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(move || resolver.clone()),
            },
        )
        .await
        .unwrap();
        let (_, _, query) = dns_query("example.test", 65);
        let reply = super::dns::respond(&crate::DnsResolver::from_config(None).unwrap(), &query, true)
            .await
            .unwrap();
        assert_eq!(reply[3] & 0x0f, 0);
        assert_eq!(&reply[6..8], &[0, 0]);
        let answer = dns_exchange(&mut peer, "example.test", 28).await;
        assert_eq!(&answer[..6], &[0xc0, 12, 0, 28, 0, 1]);
        assert!((1..=60).contains(&u32::from_be_bytes(answer[6..10].try_into().unwrap())));
        assert_eq!(&answer[10..12], &[0, 16]);
        assert_eq!(
            &answer[12..],
            &"2001:db8::53"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        let answer = dns_exchange(&mut peer, "Api.Real.Example", 1).await;
        assert_eq!(&answer[..6], &[0xc0, 12, 0, 1, 0, 1]);
        assert!((1..=60).contains(&u32::from_be_bytes(answer[6..10].try_into().unwrap())));
        assert_eq!(&answer[10..12], &[0, 4]);
        assert_eq!(&answer[12..], &[192, 0, 2, 53]);
        tun.stop().await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_hijack_returns_reversible_ipv6_fake_ip_with_one_second_ttl() {
    timeout(Duration::from_secs(5), async {
        let resolver = Arc::new(
            DnsResolver::from_config(Some(&DnsConfig {
                fake_ip: true,
                fake_ip_v6_cidr: Some("fc00::/18".into()),
                ..DnsConfig::default()
            }))
            .unwrap(),
        );
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let dns = resolver.clone();
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                dns_hijack: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &CancellationToken::new(),
            TunServices {
                telemetry: Arc::new(Telemetry::new()),
                route: Arc::new(|_, _| panic!("DNS should not open an outbound")),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(move || dns.clone()),
            },
        )
        .await
        .unwrap();
        let answer = dns_exchange(&mut peer, "ipv6.example.test", 28).await;
        assert_eq!(&answer[..12], &[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 1, 0, 16]);
        let address = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&answer[12..]).unwrap());
        assert_eq!(
            resolver.lookup_fake_ip_addr(address.into()).as_deref(),
            Some("ipv6.example.test")
        );
        assert_eq!(
            resolver.allocate_fake_ipv6("IPV6.Example.Test."),
            Some(address)
        );
        assert_eq!(resolver.allocate_fake_ipv6("private.lan"), None);
        tun.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stack_processes_dns_while_the_device_writer_is_blocked() {
    timeout(Duration::from_secs(5), async {
        let (mut device, peer) = InMemoryTunDevice::pair(1500);
        for _ in 0..128 {
            device.send_packet(&[0xff]).await.unwrap();
        }
        let resolver = Arc::new(
            DnsResolver::from_config(Some(&DnsConfig {
                fake_ip: true,
                fake_ip_cidr: Some("198.18.0.8/31".into()),
                ..DnsConfig::default()
            }))
            .unwrap(),
        );
        let dns = resolver.clone();
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                dns_hijack: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &CancellationToken::new(),
            TunServices {
                telemetry: Arc::new(Telemetry::new()),
                route: Arc::new(|_, _| panic!("DNS should not dial")),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(move || dns.clone()),
            },
        )
        .await
        .unwrap();
        for (name, ip) in [("first.test", "198.18.0.8"), ("second.test", "198.18.0.9")] {
            let ip = ip.parse().unwrap();
            let (source, target, query) = dns_query(name, 1);
            peer.send_packet(&udp::build_packet(source, target, &query, 1500).unwrap())
                .await
                .unwrap();
            timeout(Duration::from_millis(500), async {
                while resolver.lookup_fake_ip(ip).as_deref() != Some(name) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
        }
        tun.stop().await;
    })
    .await
    .unwrap();
}
