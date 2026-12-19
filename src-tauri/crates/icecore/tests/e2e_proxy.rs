use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use icecore::{
    geo::GeoDomainKind, CoreConfig, DnsConfig, GeoMatcher, IceCoreEngine, InboundConfig,
    OutboundConfig, RoutingMode, RuleConfig, RuleKind,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn e2e_mixed_inbound_routes_direct_proxy_and_reject_with_telemetry() {
    timeout(Duration::from_secs(10), async {
        let echo_port = spawn_echo_server().await;

        // Start an upstream IceCore instance acting as a SOCKS5 upstream server.
        let upstream = IceCoreEngine::start(CoreConfig {
            mode: RoutingMode::Direct,
            inbound: InboundConfig {
                listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
                socks_port: Some(0),
                ..InboundConfig::default()
            },
            default_proxy: "DIRECT".into(),
            outbounds: vec![OutboundConfig::Direct {
                name: "DIRECT".into(),
            }],
            rules: Vec::new(),
            rule_sets: Default::default(),
            dns: None,
            tun: None,
            outbound_interface_index: None,
            app_lock: None,
            find_process: false,
        })
        .await
        .unwrap();
        let upstream_socks_port = upstream.bound_ports().socks_port.unwrap();

        // Start the primary IceCore instance with Mixed inbound + Rule router + SOCKS5 upstream + Reject.
        let engine = IceCoreEngine::start(CoreConfig {
            mode: RoutingMode::Rule,
            inbound: InboundConfig {
                listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
                mixed_port: Some(0),
                ..InboundConfig::default()
            },
            default_proxy: "PROXY".into(),
            outbounds: vec![
                OutboundConfig::Direct {
                    name: "DIRECT".into(),
                },
                OutboundConfig::Reject {
                    name: "REJECT".into(),
                },
                OutboundConfig::Socks5 {
                    name: "PROXY".into(),
                    server: "127.0.0.1".into(),
                    port: upstream_socks_port,
                    username: None,
                    password: None,
                    version: 0,
                    tls: None,
                    dialer_proxy: None,
                },
            ],
            rules: vec![
                RuleConfig {
                    kind: RuleKind::Domain,
                    value: "blocked.example".into(),
                    target: "REJECT".into(),
                },
                RuleConfig {
                    kind: RuleKind::DstPort,
                    value: echo_port.to_string(),
                    target: "PROXY".into(),
                },
                RuleConfig {
                    kind: RuleKind::Match,
                    value: String::new(),
                    target: "DIRECT".into(),
                },
            ],
            rule_sets: Default::default(),
            dns: None,
            tun: None,
            outbound_interface_index: None,
            app_lock: None,
            find_process: false,
        })
        .await
        .unwrap();
        let mixed_port = engine.bound_ports().mixed_port.unwrap();

        // 1. HTTP CONNECT through Mixed -> PROXY (upstream SOCKS5) -> Echo Server
        let mut http_client = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port))
            .await
            .unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
        );
        http_client.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = http_client.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200"),
            "expected HTTP 200 from CONNECT"
        );
        let payload = b"hello-icecore-via-http-connect-and-upstream-socks5";
        http_client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        http_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);

        // Verify telemetry recorded traffic
        let traffic = engine.telemetry().traffic_snapshot();
        assert!(traffic.upload_total >= payload.len() as u64);
        assert!(traffic.download_total >= payload.len() as u64);
        drop(http_client);

        // 2. SOCKS5 client through Mixed -> REJECT rule for blocked.example
        let mut socks_client = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port))
            .await
            .unwrap();
        socks_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        socks_client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let host = b"blocked.example";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        socks_client.write_all(&req).await.unwrap();
        let mut reply = [0u8; 4];
        socks_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_ne!(reply[1], 0x00, "blocked.example must be rejected by rule");
        drop(socks_client);

        // 3. Hot switch mode to DIRECT & verify graceful stop
        engine.set_mode(RoutingMode::Direct);
        engine.stop().await;
        upstream.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn e2e_fakeip_restores_domain_for_native_geosite_routing() {
    timeout(Duration::from_secs(10), async {
        let engine = IceCoreEngine::start(CoreConfig {
            mode: RoutingMode::Rule,
            inbound: InboundConfig {
                listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
                mixed_port: Some(0),
                ..InboundConfig::default()
            },
            default_proxy: "DIRECT".into(),
            outbounds: vec![
                OutboundConfig::Direct {
                    name: "DIRECT".into(),
                },
                OutboundConfig::Reject {
                    name: "REJECT".into(),
                },
            ],
            rules: vec![
                RuleConfig {
                    kind: RuleKind::GeoSite,
                    value: "ads".into(),
                    target: "REJECT".into(),
                },
                RuleConfig {
                    kind: RuleKind::Match,
                    value: String::new(),
                    target: "DIRECT".into(),
                },
            ],
            rule_sets: Default::default(),
            dns: Some(DnsConfig {
                fake_ip: true,
                fake_ip_cidr: Some("198.18.0.0/16".into()),
                ..DnsConfig::default()
            }),
            tun: None,
            outbound_interface_index: None,
            app_lock: None,
            find_process: false,
        })
        .await
        .unwrap();

        let mut geo = GeoMatcher::new();
        geo.add_geosite_domain("ads", GeoDomainKind::Domain, "tracker.example");
        engine.set_geo(Arc::new(geo));

        let fake_ip = engine
            .dns()
            .allocate_fake_ip("pixel.tracker.example")
            .expect("FakeIP should be allocated");
        assert_eq!(
            engine.dns().lookup_fake_ip(fake_ip).as_deref(),
            Some("pixel.tracker.example")
        );

        let mixed_port = engine.bound_ports().mixed_port.unwrap();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port))
            .await
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);

        // Connect to the FakeIPv4 address; engine must restore "pixel.tracker.example" and hit GeoSite "ads" -> REJECT
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&fake_ip.octets());
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_ne!(
            reply[1], 0x00,
            "FakeIP mapped to GeoSite ads must be rejected"
        );

        engine.stop().await;
    })
    .await
    .unwrap();
}
