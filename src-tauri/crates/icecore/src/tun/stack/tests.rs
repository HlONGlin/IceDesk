use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant as StdInstant,
};

use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketSet},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout, Duration},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{DnsConfig, RoutingMode, RuleConfig, RuleKind, TunConfig},
    engine::IceCoreEngine,
    error::Result,
    router::Router,
    telemetry::Telemetry,
    traits::{BoxFuture, BoxedStream, Outbound, OutboundResolver},
    types::SessionMeta,
};

use super::PacketQueueDevice;
use crate::tun::{InMemoryTunDevice, RouteHandler, TunHandle, TunServices};

const REQUEST: &[u8] = b"GET /health HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 32768\r\n\r\n";
static BODY: [u8; 32 * 1024] = [b'x'; 32 * 1024];

struct MockOutbound(Option<crate::types::TargetAddr>);

impl Outbound for MockOutbound {
    fn name(&self) -> &str {
        "MOCK"
    }

    fn kind(&self) -> &'static str {
        "MOCK"
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a crate::types::TargetAddr,
    ) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            if let Some(expected) = &self.0 {
                assert_eq!(target, expected);
            }
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut request = vec![0; REQUEST.len()];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, REQUEST);
                let mut after_request = Vec::new();
                server.read_to_end(&mut after_request).await.unwrap();
                assert!(after_request.is_empty());
                server.write_all(RESPONSE).await.unwrap();
                server.write_all(&BODY).await.unwrap();
            });
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

struct MockResolver(Arc<MockOutbound>);

impl OutboundResolver for MockResolver {
    fn resolve(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        (name == "MOCK").then(|| self.0.clone() as Arc<dyn Outbound>)
    }
}

#[tokio::test]
async fn smoltcp_client_tcp_session_is_transparently_proxied() {
    timeout(Duration::from_secs(8), async {
        let config = TunConfig {
            enabled: true,
            name: "memory-test".into(),
            mtu: Some(1500),
            ipv4: Some("10.255.255.1/30".into()),
            wintun_path: None,
            auto_route: false,
            dns_hijack: false,
            override_destination: true,
            ..TunConfig::default()
        };
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let telemetry = Arc::new(Telemetry::new());
        let router = Arc::new(Router::new(RoutingMode::Global, "MOCK".into(), &[]).unwrap());
        let resolver: Arc<dyn OutboundResolver> =
            Arc::new(MockResolver(Arc::new(MockOutbound(None))));
        let route: RouteHandler = Arc::new(move |meta: SessionMeta, _| {
            let router = router.clone();
            let resolver = resolver.clone();
            Box::pin(async move {
                let decision = router.route(&meta);
                let outbound = resolver.resolve(&decision.target);
                (meta, (decision, outbound, Default::default()))
            })
        });
        let stop = CancellationToken::new();
        let mut tun = TunHandle::start_with_device(
            &config,
            Box::new(device),
            &stop,
            TunServices {
                telemetry: telemetry.clone(),
                route,
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(|| Arc::new(crate::dns::DnsResolver::default())),
            },
        )
        .await
        .unwrap();

        run_tcp_client(&mut peer, Ipv4Addr::new(93, 184, 216, 34).into(), REQUEST).await;
        run_tcp_client(&mut peer, "2001:db8::80".parse().unwrap(), REQUEST).await;
        let traffic = telemetry.traffic_snapshot();
        assert_eq!(traffic.upload_total, 2 * REQUEST.len() as u64);
        assert_eq!(
            traffic.download_total,
            2 * (RESPONSE.len() + BODY.len()) as u64
        );
        tun.stop().await;
        assert!(telemetry.connections_snapshot().is_empty());
    })
    .await
    .expect("transparent TCP test exceeded its deadline");
}

#[tokio::test]
async fn tun_dns_fake_ip_is_restored_by_the_engine_for_transparent_tcp() {
    timeout(Duration::from_secs(8), async {
        let mut config = crate::inbound::tests::config();
        config.tun = Some(TunConfig {
            enabled: true,
            dns_hijack: true,
            ..TunConfig::default()
        });
        config.dns = Some(DnsConfig {
            fake_ip: true,
            fake_ip_v6_cidr: Some("fc00::/18".into()),
            ..DnsConfig::default()
        });
        config.default_proxy = "UNAVAILABLE".into();
        config.rules = vec![RuleConfig {
            kind: RuleKind::Domain,
            value: "example.test".into(),
            target: "MOCK".into(),
        }];
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let resolver = Arc::new(MockResolver(Arc::new(MockOutbound(Some(
            crate::types::TargetAddr::Domain("example.test".into(), 80),
        )))));
        let engine = IceCoreEngine::start_with_resolver_and_tun_device(
            config.clone(),
            resolver.clone(),
            Some(Box::new(device)),
        )
        .await
        .unwrap();

        let reply = crate::tun::tests::dns_exchange(&mut peer, "example.test", 1).await;
        assert_eq!(&reply[..12], &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        let fake_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&reply[12..]).unwrap());
        assert_eq!(
            engine.dns().lookup_fake_ip(fake_ip).as_deref(),
            Some("example.test")
        );

        let reply = crate::tun::tests::dns_exchange(&mut peer, "example.test", 28).await;
        let fake_ipv6 = Ipv6Addr::from(<[u8; 16]>::try_from(&reply[12..]).unwrap());

        // Reusing the TUN device across a reload must preserve live FakeIP mappings.
        engine.reload_with_resolver(config, resolver).await.unwrap();
        run_tcp_client(&mut peer, fake_ip.into(), REQUEST).await;
        run_tcp_client(&mut peer, fake_ipv6.into(), REQUEST).await;
        assert_eq!(
            engine.telemetry().traffic_snapshot().upload_total,
            2 * REQUEST.len() as u64
        );
        engine.stop().await;
        assert!(engine.telemetry().connections_snapshot().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_override_destination_dials_ipv6_http_traffic_by_host() {
    timeout(Duration::from_secs(5), async {
        let mut config = crate::inbound::tests::config();
        config.tun = Some(TunConfig {
            enabled: true,
            override_destination: true,
            ..TunConfig::default()
        });
        config.mode = RoutingMode::Global;
        config.default_proxy = "MOCK".into();
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let resolver = Arc::new(MockResolver(Arc::new(MockOutbound(Some(
            crate::types::TargetAddr::Domain("example.test".into(), 80),
        )))));
        let engine = IceCoreEngine::start_with_resolver_and_tun_device(
            config,
            resolver,
            Some(Box::new(device)),
        )
        .await
        .unwrap();
        run_tcp_client(&mut peer, "2001:db8::80".parse().unwrap(), REQUEST).await;
        engine.stop().await;
    })
    .await
    .unwrap();
}

struct StalledUpload(Mutex<Option<tokio::io::DuplexStream>>);

impl Outbound for StalledUpload {
    fn name(&self) -> &str {
        "STALLED"
    }

    fn kind(&self) -> &'static str {
        "MOCK"
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a crate::TargetAddr,
    ) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async { Ok(Box::new(self.0.lock().unwrap().take().unwrap()) as BoxedStream) })
    }
}

#[tokio::test]
async fn upload_writes_ready_chunks_in_order_before_flushing_once() {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::AsyncWrite,
        sync::{mpsc, Notify},
    };

    #[derive(Default)]
    struct Writer {
        bytes: Vec<u8>,
        flush_offsets: Vec<usize>,
        shutdown: bool,
    }

    impl AsyncWrite for Writer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let length = bytes.len().min(2);
            self.bytes.extend_from_slice(&bytes[..length]);
            Poll::Ready(Ok(length))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let offset = self.bytes.len();
            self.flush_offsets.push(offset);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown = true;
            Poll::Ready(Ok(()))
        }
    }

    let (sender, upload) = mpsc::channel(super::FLOW_CHANNEL_CAPACITY);
    for chunk in [b"abc", b"def", b"ghi"] {
        sender.try_send(chunk.to_vec()).unwrap();
    }
    drop(sender);

    let mut writer = Writer::default();
    super::write_upload(&mut writer, upload, &Notify::new())
        .await
        .unwrap();
    assert_eq!(writer.bytes, b"abcdefghi");
    assert_eq!(writer.flush_offsets, [9]);
    assert!(writer.shutdown);
}

#[tokio::test]
async fn full_upload_queue_leaves_tcp_open_and_delivers_all_bytes_after_recovery() {
    timeout(Duration::from_secs(10), async {
        let (device, mut peer) = InMemoryTunDevice::pair(1500);
        let telemetry = Arc::new(Telemetry::new());
        let mut logs = telemetry.subscribe_logs();
        let (client, mut origin) = tokio::io::duplex(4096);
        let outbound: Arc<dyn Outbound> = Arc::new(StalledUpload(Mutex::new(Some(client))));
        let router = Router::new(RoutingMode::Global, "STALLED".into(), &[]).unwrap();
        let stop = CancellationToken::new();
        let mut tun = TunHandle::start_with_device(
            &TunConfig {
                enabled: true,
                ..TunConfig::default()
            },
            Box::new(device),
            &stop,
            TunServices {
                telemetry: telemetry.clone(),
                route: Arc::new(move |meta, _| {
                    let decision = router.route(&meta);
                    let outbound = outbound.clone();
                    Box::pin(async move { (meta, (decision, Some(outbound), Default::default())) })
                }),
                should_sniff: Arc::new(|_| false),
                dns: Arc::new(|| Arc::new(crate::dns::DnsResolver::default())),
            },
        )
        .await
        .unwrap();

        let payload: Vec<u8> = (0..384 * 1024).map(|offset| (offset % 251) as u8).collect();
        let recover = async {
            loop {
                let log = logs.recv().await.unwrap();
                if log.message.contains("upload queue full") {
                    assert_eq!(log.level, "debug");
                    break;
                }
            }
            assert_eq!(telemetry.connections_snapshot().len(), 1);
            let mut received = Vec::new();
            origin.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            origin.write_all(RESPONSE).await.unwrap();
            origin.write_all(&BODY).await.unwrap();
        };
        let transfer = run_tcp_client(&mut peer, Ipv4Addr::new(93, 184, 216, 34).into(), &payload);
        tokio::join!(transfer, recover);
        tun.stop().await;
    })
    .await
    .expect("transparent upload stalled");
}

#[tokio::test]
async fn idle_stack_waits_for_a_device_event_or_stop() {
    use std::{
        future::Future,
        task::{Context, Wake, Waker},
    };
    use tokio::sync::Notify;

    #[derive(Default)]
    struct StackWake(Notify);

    impl Wake for StackWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let (device, peer) = InMemoryTunDevice::pair(1500);
    let stop = CancellationToken::new();
    let stack = super::run(
        Box::new(device),
        super::prepare(1500, (Ipv4Addr::new(10, 255, 255, 1), 30), None).unwrap(),
        512 * 1024,
        false,
        stop.clone(),
        TunServices {
            telemetry: Arc::new(Telemetry::new()),
            route: Arc::new(|_, _| unreachable!()),
            should_sniff: Arc::new(|_| false),
            dns: Arc::new(|| unreachable!()),
        },
    );
    tokio::pin!(stack);
    let wake = Arc::new(StackWake::default());
    let waker = Waker::from(wake.clone());
    assert!(stack
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    assert!(timeout(Duration::from_millis(30), wake.0.notified())
        .await
        .is_err());

    peer.send_packet(&[0x45]).await.unwrap();
    timeout(Duration::from_secs(1), wake.0.notified())
        .await
        .unwrap();
    stop.cancel();
    timeout(Duration::from_secs(1), stack)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn outgoing_queue_is_bounded_while_device_send_is_pending() {
    use super::{Device, TunPacketDevice, TxToken, MAX_OUTGOING_PACKETS};

    let (mut device, peer) = InMemoryTunDevice::pair(1500);
    for _ in 0..128 {
        device.send_packet(&[0xff]).await.unwrap();
    }
    let (ingress, mut incoming) = tokio::sync::mpsc::channel(super::MAX_INCOMING_PACKETS);
    let (outgoing, egress) = tokio::sync::mpsc::channel(MAX_OUTGOING_PACKETS);
    let stop = CancellationToken::new();
    let telemetry = Arc::new(Telemetry::new());
    let device_stop = stop.clone();
    let device_telemetry = telemetry.clone();
    let task = tokio::spawn(async move {
        super::run_device(
            Box::new(device),
            ingress,
            egress,
            &device_stop,
            &device_telemetry,
        )
        .await
    });
    outgoing.send(super::Packet::copy_from(&[1])).await.unwrap();
    peer.send_packet(&[7]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_millis(500), incoming.recv())
            .await
            .unwrap()
            .as_deref(),
        Some(&[7][..])
    );

    let mut stack = PacketQueueDevice::new(1500);
    let timestamp = Instant::from_millis(0);
    for _ in 0..2 * MAX_OUTGOING_PACKETS {
        stack
            .transmit(timestamp)
            .unwrap()
            .consume(1, |packet| packet[0] = 2);
    }
    assert_eq!(stack.outgoing.packets.len(), MAX_OUTGOING_PACKETS);
    assert_eq!(stack.outgoing.drops, MAX_OUTGOING_PACKETS as u64);
    for _ in 0..=super::MAX_INCOMING_PACKETS {
        stack.push_incoming(super::Packet::copy_from(&[3]), &telemetry);
    }
    assert_eq!(stack.incoming.len(), super::MAX_INCOMING_PACKETS);
    assert_eq!(telemetry.drop_metrics().1, 1);
    stop.cancel();
    task.await.unwrap().unwrap();
}

async fn run_tcp_client(peer: &mut crate::tun::InMemoryTunPeer, target_ip: IpAddr, request: &[u8]) {
    let response = tcp_exchange(peer, target_ip, 80, request, RESPONSE.len() + BODY.len()).await;
    assert_eq!(&response[..RESPONSE.len()], RESPONSE);
    assert_eq!(&response[RESPONSE.len()..], &BODY);
}

#[tokio::test]
async fn tcp_dns_handles_two_frames_and_suppresses_ipv6_without_outbound() {
    use crate::dns::wire::{encode_query, RecordType};
    let resolver = Arc::new(
        crate::DnsResolver::from_config(Some(&DnsConfig {
            fake_ip: true,
            fake_ip_v6_cidr: Some("fc00::/18".into()),
            ..Default::default()
        }))
        .unwrap(),
    );
    let (device, mut peer) = InMemoryTunDevice::pair(1500);
    let mut tun = TunHandle::start_with_device(
        &TunConfig {
            enabled: true,
            dns_hijack: true,
            ipv6_enabled: false,
            ..Default::default()
        },
        Box::new(device),
        &CancellationToken::new(),
        TunServices {
            telemetry: Arc::new(Telemetry::new()),
            route: Arc::new(|_, _| panic!("DNS must stay local")),
            should_sniff: Arc::new(|_| panic!("DNS must bypass sniffing")),
            dns: Arc::new(move || resolver.clone()),
        },
    )
    .await
    .unwrap();
    let mut request = vec![];
    let mut expected = 0;
    for (id, kind) in [(8, RecordType::Aaaa), (9, RecordType::A)] {
        let query = encode_query(id, "tcp.example", kind);
        request.extend_from_slice(&(query.len() as u16).to_be_bytes());
        request.extend_from_slice(&query);
        expected += query.len() + 2;
    }
    let response = tcp_exchange(
        &mut peer,
        "10.255.255.2".parse().unwrap(),
        53,
        &request,
        expected + 16,
    )
    .await;
    tun.stop().await;
    assert_eq!(response.len(), expected + 16);
    let next = usize::from(u16::from_be_bytes([response[0], response[1]])) + 2;
    assert_eq!(&response[2..4], &[0, 8]);
    assert_eq!(response[5] & 15, 0);
    assert_eq!(&response[8..10], &[0, 0]);
    assert_eq!(&response[next + 2..next + 4], &[0, 9]);
    assert_eq!(&response[next + 8..next + 10], &[0, 1]);
}

async fn tcp_exchange(
    peer: &mut crate::tun::InMemoryTunPeer,
    target_ip: IpAddr,
    port: u16,
    request: &[u8],
    expected: usize,
) -> Vec<u8> {
    let (client_ip, prefix): (IpAddr, u8) = if target_ip.is_ipv4() {
        (Ipv4Addr::new(10, 255, 255, 2).into(), 30)
    } else {
        (
            "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap().into(),
            super::IPV6_PREFIX,
        )
    };
    let mut client_device = PacketQueueDevice::new(1500);
    let mut interface_config = InterfaceConfig::new(HardwareAddress::Ip);
    interface_config.random_seed = 7;
    let start = StdInstant::now();
    let mut interface = Interface::new(
        interface_config,
        &mut client_device,
        Instant::from_millis(0),
    );
    interface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(client_ip.into(), prefix))
            .unwrap();
    });
    interface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(10, 255, 255, 1))
        .unwrap();
    interface
        .routes_mut()
        .add_default_ipv6_route(super::IPV6_ADDRESS)
        .unwrap();
    let mut sockets = SocketSet::new(Vec::new());
    let receive = tcp::SocketBuffer::new(vec![0; 64 * 1024]);
    let transmit = tcp::SocketBuffer::new(vec![0; 64 * 1024]);
    let mut client_socket = tcp::Socket::new(receive, transmit);
    client_socket
        .connect(
            interface.context(),
            (target_ip, port),
            SocketAddr::new(client_ip, 51_234),
        )
        .unwrap();
    let client_handle = sockets.add(client_socket);
    let mut sent = 0;
    let mut response = Vec::new();

    for _ in 0..1200 {
        let timestamp = Instant::from_millis(start.elapsed().as_millis() as i64);
        interface.poll(timestamp, &mut client_device, &mut sockets);
        if sent < request.len() {
            let socket = sockets.get_mut::<tcp::Socket>(client_handle);
            if socket.state() == tcp::State::Established && socket.can_send() {
                sent += socket.send_slice(&request[sent..]).unwrap();
                if sent == request.len() {
                    socket.close();
                }
            }
        }
        forward_client_packets(&mut client_device, peer).await;

        if let Ok(Ok(packet)) = timeout(Duration::from_millis(1), peer.recv_packet()).await {
            client_device
                .incoming
                .push_back(super::Packet::copy_from(&packet));
        }
        interface.poll(timestamp, &mut client_device, &mut sockets);
        forward_client_packets(&mut client_device, peer).await;

        let socket = sockets.get_mut::<tcp::Socket>(client_handle);
        if socket.can_recv() {
            let mut buffer = [0; 4096];
            let length = socket.recv_slice(&mut buffer).unwrap();
            response.extend_from_slice(&buffer[..length]);
            if response.len() >= expected {
                break;
            }
        }
        sleep(Duration::from_millis(1)).await;
    }

    assert_eq!(sent, request.len(), "client TCP upload did not complete");
    response
}

async fn forward_client_packets(
    device: &mut PacketQueueDevice,
    peer: &crate::tun::InMemoryTunPeer,
) {
    while let Some(packet) = device.outgoing.packets.pop_front() {
        peer.send_packet(&packet).await.unwrap();
    }
}

#[test]
fn parser_detects_ipv4_tcp_syn_packets() {
    let mut packet = vec![0; 40];
    packet[0] = 0x45;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
    packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
    packet[20..22].copy_from_slice(&51_234u16.to_be_bytes());
    packet[22..24].copy_from_slice(&80u16.to_be_bytes());
    packet[33] = 0x02;
    assert!(super::tcp_syn_endpoints(&packet).is_some());
    packet[33] = 0x12;
    assert!(super::tcp_syn_endpoints(&packet).is_none());
}
