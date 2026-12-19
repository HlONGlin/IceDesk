use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

use crate::{
    config::{
        CoreConfig, DnsConfig, InboundAuth, InboundConfig, RoutingMode, RuleConfig, RuleKind,
    },
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, Outbound, OutboundResolver, UdpPacketSocket},
    types::TargetAddr,
    IceCoreEngine,
};

pub(crate) struct MockResolver;

struct MockOutbound(String);

impl OutboundResolver for MockResolver {
    fn resolve(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        Some(Arc::new(MockOutbound(name.into())))
    }
}

impl Outbound for MockOutbound {
    fn name(&self) -> &str {
        &self.0
    }

    fn kind(&self) -> &'static str {
        "mock"
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, crate::Result<BoxedStream>> {
        Box::pin(async move {
            if let TargetAddr::Ip(address) = target {
                let stream: BoxedStream = Box::new(TcpStream::connect(address).await?);
                return Ok(stream);
            }
            let (stream, mut peer) = io::duplex(4096);
            if let TargetAddr::Domain(host, _) = target {
                if host == "pending.test" {
                    return std::future::pending().await;
                }
            }
            let name = self.0.clone();
            tokio::spawn(async move {
                let (mut reader, mut writer) = io::split(&mut peer);
                if writer.write_all(name.as_bytes()).await.is_ok() {
                    let _ = io::copy(&mut reader, &mut writer).await;
                }
            });
            let stream: BoxedStream = Box::new(stream);
            Ok(stream)
        })
    }
    fn dial_udp(&self) -> BoxFuture<'_, crate::Result<BoxedUdpSocket>> {
        Box::pin(async {
            assert_eq!(self.0, "UDP");
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            Ok(Box::new(EchoPackets(sender, tokio::sync::Mutex::new(receiver))) as BoxedUdpSocket)
        })
    }
}

struct EchoPackets(
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
);

impl UdpPacketSocket for EchoPackets {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, crate::Result<usize>> {
        Box::pin(async move {
            assert_eq!(target, &TargetAddr::Domain("echo.test".into(), 53));
            self.0.send(payload.to_vec()).await.unwrap();
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, crate::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let payload = self.1.lock().await.recv().await.unwrap();
            buf[..payload.len()].copy_from_slice(&payload);
            Ok((
                payload.len(),
                TargetAddr::Ip("192.0.2.1:53".parse().unwrap()),
            ))
        })
    }
}

pub(crate) fn config() -> CoreConfig {
    CoreConfig {
        mode: RoutingMode::Rule,
        inbound: InboundConfig {
            listen: Ipv4Addr::LOCALHOST.into(),
            mixed_port: Some(0),
            ..InboundConfig::default()
        },
        default_proxy: "PROXY".into(),
        outbounds: vec![],
        rules: vec![],
        rule_sets: Default::default(),
        dns: None,
        tun: None,
        outbound_interface_index: None,
        app_lock: None,
        find_process: false,
    }
}

pub(crate) async fn connect(port: u16) -> TcpStream {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap()
}

pub(crate) async fn read_head(client: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024);
        head.push(client.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

pub(crate) async fn connect_tunnel(port: u16, authority: &str) -> TcpStream {
    let mut client = connect(port).await;
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));
    client
}

#[tokio::test]
async fn socks4_and_socks4a_relay_on_mixed_and_dedicated_ports() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.inbound.socks_port = Some(0);
        config.rules.push(RuleConfig {
            kind: RuleKind::Domain,
            value: "legacy.test".into(),
            target: "LEGACY".into(),
        });
        config.dns = Some(DnsConfig {
            fake_ip: true,
            fake_ip_cidr: Some("198.18.0.0/24".into()),
            ..DnsConfig::default()
        });
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let ports = engine.bound_ports();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let [hi, lo] = listener.local_addr().unwrap().port().to_be_bytes();
        let fake = engine.dns().allocate_fake_ip("legacy.test").unwrap();

        for port in [ports.mixed_port.unwrap(), ports.socks_port.unwrap()] {
            let mut v4 = connect(port).await;
            let mut request = vec![4, 1, hi, lo, 127, 0, 0, 1];
            request.extend_from_slice(b"user\0ping");
            v4.write_all(&request).await.unwrap();
            let mut result = [0; 8];
            v4.read_exact(&mut result).await.unwrap();
            assert_eq!(result, [0, 0x5a, 0, 0, 0, 0, 0, 0]);
            let (mut origin, _) = listener.accept().await.unwrap();
            let mut data = [0; 4];
            origin.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            origin.write_all(b"pong").await.unwrap();
            v4.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"pong");

            let mut v4a = connect(port).await;
            v4a.write_all(b"\x04\x01\x01\xbb\x00\x00\x00\x01user\0legacy.test\0ping")
                .await
                .unwrap();
            v4a.read_exact(&mut result).await.unwrap();
            assert_eq!(result, [0, 0x5a, 0, 0, 0, 0, 0, 0]);
            let mut data = [0; 10];
            v4a.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"LEGACYping");

            let mut fake_client = connect(port).await;
            let mut request = vec![4, 1, 1, 187];
            request.extend_from_slice(&fake.octets());
            request.extend_from_slice(b"\0ping");
            fake_client.write_all(&request).await.unwrap();
            fake_client.read_exact(&mut result).await.unwrap();
            assert_eq!(result[1], 0x5a);
            fake_client.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"LEGACYping");
            assert!(engine.telemetry().connections_snapshot().iter().any(|row| {
                row.inbound == "SOCKS4" && row.host == "legacy.test" && row.outbound == "LEGACY"
            }));
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks4_returns_rejected_when_outbound_dial_fails() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.inbound.override_destination = true;
        config.rules.push(RuleConfig {
            kind: RuleKind::Match,
            value: String::new(),
            target: "REJECT".into(),
        });
        let engine = IceCoreEngine::start(config).await.unwrap();
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client
            .write_all(b"\x04\x01\x01\xbb\x7f\x00\x00\x01\0")
            .await
            .unwrap();
        let mut result = [0; 8];
        client.read_exact(&mut result).await.unwrap();
        assert_eq!(result[1], 0x5b);
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks4_rejects_authentication_and_oversized_fields() {
    timeout(Duration::from_secs(5), async {
        for auth in [
            None,
            Some(InboundAuth {
                username: "fixture".into(),
                password: "fixture".into(),
            }),
        ] {
            let mut config = config();
            config.inbound.socks_port = Some(0);
            let requires_auth = auth.is_some();
            config.inbound.auth = auth;
            let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
                .await
                .unwrap();
            let ports = engine.bound_ports();
            for port in [ports.mixed_port.unwrap(), ports.socks_port.unwrap()] {
                let mut client = connect(port).await;
                let mut request = b"\x04\x01\x01\xbb\x00\x00\x00\x01".to_vec();
                if requires_auth {
                    request.extend_from_slice(b"fixture\0legacy.test\0");
                } else {
                    request.extend_from_slice(&[b'x'; 256]);
                }
                client.write_all(&request).await.unwrap();
                let mut reply = [0; 8];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0, 0x5b, 0, 0, 0, 0, 0, 0]);
            }
            assert!(engine.telemetry().connections_snapshot().is_empty());
            engine.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mixed_listener_forwards_socks_and_connect_with_early_payload() {
    timeout(Duration::from_secs(5), async {
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let port = engine.bound_ports().mixed_port.unwrap();
        let mut socks = connect(port).await;
        socks
            .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0cexample.test\x01\xbbearly")
            .await
            .unwrap();
        let mut response = [0; 12];
        socks.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &[5, 0, 5, 0]);
        let mut echoed = [0; 10];
        socks.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"PROXYearly");

        let mut http = connect(port).await;
        http.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\nearly")
            .await
            .unwrap();
        assert!(read_head(&mut http).await.starts_with("HTTP/1.1 200 "));
        http.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"PROXYearly");

        let entries = engine.telemetry().connections_snapshot();
        assert!(entries
            .iter()
            .any(|entry| entry.inbound == "SOCKS5" && entry.port == 443));
        assert!(entries
            .iter()
            .any(|entry| entry.inbound == "HTTP" && entry.host == "example.test"));
        engine.stop().await;
        assert_eq!(http.read(&mut echoed).await.unwrap(), 0);
        assert_eq!(socks.read(&mut echoed).await.unwrap(), 0);
        assert!(engine.telemetry().connections_snapshot().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authenticates_both_protocols_and_rejects_invalid_credentials() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.inbound.auth = Some(InboundAuth {
            username: "user".into(),
            password: "pass".into(),
        });
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let port = engine.bound_ports().mixed_port.unwrap();

        for (credentials, expected) in
            [(&b"\x04user\x04fail"[..], 1), (&b"\x04user\x04pass"[..], 0)]
        {
            let mut socks = connect(port).await;
            socks.write_all(&[5, 2, 0, 2]).await.unwrap();
            assert_eq!(socks.read_u16().await.unwrap(), 0x0502);
            socks.write_u8(1).await.unwrap();
            socks.write_all(credentials).await.unwrap();
            assert_eq!(socks.read_u16().await.unwrap(), 0x0100 + expected);
            if expected == 0 {
                socks
                    .write_all(b"\x05\x01\x00\x03\x0cexample.test\x01\xbb")
                    .await
                    .unwrap();
                let mut reply = [0; 10];
                socks.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply[1], 0);
            } else {
                assert_eq!(socks.read(&mut [0; 1]).await.unwrap(), 0);
            }
        }
        let mut no_method = connect(port).await;
        no_method.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(no_method.read_u16().await.unwrap(), 0x05ff);

        for (authorization, status) in [
            ("", "407"),
            ("Proxy-Authorization: Basic dXNlcjpmYWls\r\n", "407"),
            ("Proxy-Authorization: bAsIc dXNlcjpwYXNz\r\n", "200"),
        ] {
            let mut http = connect(port).await;
            http.write_all(
                format!("CONNECT example.test:443 HTTP/1.1\r\n{authorization}\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let head = read_head(&mut http).await;
            assert!(head.starts_with(&format!("HTTP/1.1 {status} ")));
            if status == "407" {
                assert!(head.contains("Proxy-Authenticate: Basic"));
            }
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forwards_simple_absolute_http_get_and_closes_on_content_length() {
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let authority = origin.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let head = read_head(&mut socket).await;
            assert_eq!(
                head,
                format!("GET /?q=ice HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply")
                .await
                .unwrap();
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client
            .write_all(
                format!("GET http://{authority}?q=ice HTTP/1.1\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"reply");
        origin.await.unwrap();
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn absolute_http_rewrites_head_and_streams_chunked_messages() {
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let authority = origin.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let head = read_head(&mut socket).await;
            assert!(head.starts_with("POST /a?b=c HTTP/1.1\r\n"));
            assert!(head.contains(&format!("Host: {authority}\r\n")));
            assert!(head.contains("Connection: close\r\n"));
            assert!(!head.contains("Proxy-Authorization"));
            assert!(!head.contains("X-Hop"));
            socket.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            let expected = b"4\r\nbody\r\n0\r\nDigest: data\r\n\r\n";
            let mut body = vec![0; expected.len()];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected);
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: X-Hop\r\nX-Hop: drop\r\n\r\n5\r\nreply\r\n0\r\n\r\n").await.unwrap();
            // Keep the origin open so the proxy must use response framing to finish.
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        });

        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver)).await.unwrap();
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client.write_all(format!("POST http://{authority}/a?b=c HTTP/1.1\r\nHost: ignored.test\r\nProxy-Authorization: Basic hidden\r\nConnection: X-Hop, close\r\nX-Hop: drop\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes()).await.unwrap();
        assert_eq!(read_head(&mut client).await, "HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"4\r\nbody\r\n0\r\nDigest: data\r\n\r\n").await.unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Connection: close\r\n"));
        assert!(!head.contains("X-Hop"));
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"5\r\nreply\r\n0\r\n\r\n");
        origin.await.unwrap();
        let bytes = engine.telemetry().traffic_snapshot();
        assert!(bytes.upload_total > 4 && bytes.download_total > 5);
        engine.stop().await;
    }).await.unwrap();
}

#[tokio::test]
async fn http_keep_alive_preserves_pipelined_requests_after_a_body() {
    timeout(Duration::from_secs(5), async {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let origins = tokio::spawn(async move {
            let (mut socket, _) = first.accept().await.unwrap();
            assert!(read_head(&mut socket).await.starts_with("POST /first HTTP/1.1\r\n"));
            let mut body = [0; 4];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"data");
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none").await.unwrap();
            let (mut socket, _) = second.accept().await.unwrap();
            assert!(read_head(&mut socket).await.starts_with("GET /second HTTP/1.1\r\n"));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo").await.unwrap();
        });
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver)).await.unwrap();
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client.write_all(format!(
            "POST http://{first_addr}/first HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata\r\nGET http://{second_addr}/second HTTP/1.1\r\nConnection: close\r\n\r\n"
        ).as_bytes()).await.unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 "));
        assert!(!head.contains("Connection: close"));
        let mut body = [0; 3];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"one");
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 "));
        assert!(head.contains("Connection: close"));
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(&body, b"two");
        origins.await.unwrap();
        engine.stop().await;
    }).await.unwrap();
}

#[tokio::test]
async fn tunnel_half_close_drains_a_delayed_response() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = listener.local_addr().unwrap();
        let response = vec![b'x'; 192 * 1024];
        let expected = response.clone();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut uploaded = Vec::new();
            socket.read_to_end(&mut uploaded).await.unwrap();
            assert_eq!(uploaded, b"request");
            tokio::time::sleep(Duration::from_millis(30)).await;
            socket.write_all(&response).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            &target.to_string(),
        )
        .await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, expected);
        origin.await.unwrap();
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_keeps_streaming_after_fin_past_the_old_five_second_limit() {
    timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut uploaded = Vec::new();
            socket.read_to_end(&mut uploaded).await.unwrap();
            assert_eq!(uploaded, b"request");
            for byte in b"stream" {
                tokio::time::sleep(Duration::from_millis(1_050)).await;
                socket.write_all(&[*byte]).await.unwrap();
            }
            socket.shutdown().await.unwrap();
        });
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            &target.to_string(),
        )
        .await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"stream");
        origin.await.unwrap();
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_sniffs_fragmented_tls_for_routing_without_changing_destination() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut config = config();
        config.rules = vec![RuleConfig {
            kind: RuleKind::And,
            value: "NETWORK=tcp\nDOMAIN-REGEX=regexp:^sniff\\.test$".into(),
            target: "SNI".into(),
        }];
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let mut logs = engine.subscribe_logs();
        let payload = super::sniff::test_client_hello("sniff.test");
        let expected = payload.clone();
        let origin = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = vec![0; expected.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            stream.write_all(b"ok").await.unwrap();
        });
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            &target.to_string(),
        )
        .await;
        client.write_all(&payload[..7]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        client.write_all(&payload[7..]).await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");
        loop {
            let log = logs.recv().await.unwrap();
            if log.message.contains("match AND using SNI") {
                assert!(log
                    .message
                    .contains(&format!("sniff.test:{}", target.port())));
                break;
            }
        }
        origin.await.unwrap();
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn core_logs_include_fake_ip_rule_and_redact_the_dial_error() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.dns = Some(DnsConfig {
            fake_ip: true,
            ..DnsConfig::default()
        });
        config.rules = vec![RuleConfig {
            kind: RuleKind::Domain,
            value: "denied.test".into(),
            target: "DENIED".into(),
        }];
        config.outbounds.push(crate::OutboundConfig::Reject {
            name: "DENIED".into(),
        });
        let engine = IceCoreEngine::start(config).await.unwrap();
        let fake = engine.dns().allocate_fake_ip("denied.test").unwrap();
        let mut logs = engine.subscribe_logs();
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client
            .write_all(format!("CONNECT {fake}:443 HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 403 "));
        let mut messages = Vec::new();
        while let Ok(log) = logs.try_recv() {
            messages.push((log.level, log.message));
        }
        assert!(messages.iter().any(|(level, message)| *level == "info"
            && message.contains("--> denied.test:443 match DOMAIN using DENIED")));
        assert!(messages.iter().any(|(level, message)| *level == "warning"
            && message == "[TCP] dial DENIED (denied.test:443) failed: rejected by rule"));
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dedicated_ports_parse_socks_ip_addresses_and_http_authorities() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.inbound.socks_port = Some(0);
        config.inbound.http_port = Some(0);
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let ports = engine.bound_ports();
        assert_ne!(ports.socks_port, ports.http_port);

        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let origin = match TcpListener::bind(bind).await {
                Ok(listener) => listener,
                Err(error)
                    if bind.starts_with('[')
                        && matches!(
                            error.kind(),
                            io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                        ) =>
                {
                    continue
                }
                Err(error) => panic!("{error}"),
            };
            let address = origin.local_addr().unwrap();
            let mut request = vec![5, 1, 0, 5, 1, 0];
            match address {
                SocketAddr::V4(address) => {
                    request.push(1);
                    request.extend_from_slice(&address.ip().octets());
                }
                SocketAddr::V6(address) => {
                    request.push(4);
                    request.extend_from_slice(&address.ip().octets());
                }
            }
            request.extend_from_slice(&address.port().to_be_bytes());
            let mut socks = connect(ports.socks_port.unwrap()).await;
            socks.write_all(&request).await.unwrap();
            let mut result = [0; 12];
            socks.read_exact(&mut result).await.unwrap();
            assert_eq!(&result[..4], &[5, 0, 5, 0]);
            let _socks_origin = origin.accept().await.unwrap();
            let _http = connect_tunnel(ports.http_port.unwrap(), &address.to_string()).await;
            let _http_origin = origin.accept().await.unwrap();
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_ambiguous_framing_and_invalid_connect_authority() {
    timeout(Duration::from_secs(5), async {
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver)).await.unwrap();
        for request in [
            "CONNECT example.test: HTTP/1.1\r\n\r\n",
            "CONNECT [example.test]:443 HTTP/1.1\r\n\r\n",
            "POST http://example.test/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST http://example.test/ HTTP/1.1\r\nContent-Length: 3\r\nConnection: Content-Length\r\n\r\n",
        ] {
            let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
            client.write_all(request.as_bytes()).await.unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 400 "));
        }
        assert!(engine.telemetry().connections_snapshot().is_empty());
        engine.stop().await;
    }).await.unwrap();
}

#[tokio::test]
async fn socks5_udp_associate_restores_fake_ip_and_cleans_up_on_tcp_eof() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.dns = Some(DnsConfig {
            fake_ip: true,
            ..DnsConfig::default()
        });
        config.rules.push(RuleConfig {
            kind: RuleKind::Domain,
            value: "echo.test".into(),
            target: "UDP".into(),
        });
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let fake_ip = engine.dns().allocate_fake_ip("echo.test").unwrap();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut control = connect(engine.bound_ports().mixed_port.unwrap()).await;
        let source_port = udp.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[
                5,
                1,
                0,
                5,
                3,
                0,
                1,
                0,
                0,
                0,
                0,
                source_port[0],
                source_port[1],
            ])
            .await
            .unwrap();
        let mut signed = [0; 12];
        control.read_exact(&mut signed).await.unwrap();
        assert_eq!(&signed[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = (
            Ipv4Addr::LOCALHOST,
            u16::from_be_bytes([signed[10], signed[11]]),
        );
        udp.connect(relay).await.unwrap();

        let mut packet = vec![0, 0, 0, 1];
        packet.extend(fake_ip.octets());
        packet.extend(b" 5hello");
        let mut fragment = packet.clone();
        fragment[2] = 1;
        udp.send(&fragment).await.unwrap();
        let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        stranger.send_to(&packet, relay).await.unwrap();
        udp.send(&packet).await.unwrap();
        let mut response = [0; 64];
        let size = udp.recv(&mut response).await.unwrap();
        assert_eq!(&response[..size], packet);
        let telemetry = engine.telemetry();
        let entries = telemetry.connections_snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].network, "udp");
        assert_eq!(entries[0].host, "echo.test");
        assert_eq!((entries[0].upload, entries[0].download), (5, 5));
        let total = telemetry.traffic_snapshot();
        assert_eq!((total.upload_total, total.download_total), (5, 5));
        assert!(telemetry.close_connection(&entries[0].id));
        tokio::task::yield_now().await;
        assert!(telemetry.connections_snapshot().is_empty());

        loop {
            udp.send(&packet).await.unwrap();
            if let Ok(size) = timeout(Duration::from_millis(50), udp.recv(&mut response)).await {
                assert_eq!(&response[..size.unwrap()], packet);
                break;
            }
        }
        drop(control);
        loop {
            if telemetry.connections_snapshot().is_empty() && UdpSocket::bind(relay).await.is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_upgrade_relays_bytes_buffered_with_both_headers() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver)).await.unwrap();
        let origin = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = read_head(&mut stream).await;
            assert!(head.starts_with("GET /chat HTTP/1.1\r\n"));
            assert!(head.contains("Upgrade: websocket\r\n"));
            assert!(head.contains("Sec-WebSocket-Key: fixture\r\n"));
            assert!(head.contains("Connection: Upgrade\r\n"));
            assert!(!head.contains("Proxy-Authorization"));
            stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: fixture\r\n\r\nfirst").await.unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        let mut client = connect(engine.bound_ports().mixed_port.unwrap()).await;
        client.write_all(format!("GET ws://{target}/chat HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: fixture\r\nProxy-Authorization: Basic fixture\r\n\r\nping").as_bytes()).await.unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101 "));
        assert!(head.contains("Sec-WebSocket-Accept: fixture"));
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"firstpong");
        origin.await.unwrap();
        engine.stop().await;
    }).await.unwrap();
}

#[tokio::test]
async fn relative_http_uses_host_and_strips_userinfo_from_absolute_http() {
    timeout(Duration::from_secs(5), async {
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let mixed = engine.bound_ports().mixed_port.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        for (uri, host) in [
            ("/path?foo=bar".into(), target.to_string()),
            (
                format!("http://user:secret@{target}/path?foo=bar"),
                "ignored.test".into(),
            ),
        ] {
            let mut client = connect(mixed).await;
            client
                .write_all(
                    format!("GET {uri} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let (mut origin, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_head(&mut origin).await,
                format!(
                    "GET /path?foo=bar HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
                )
            );
            origin
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 204 "));
        }
        for headers in [
            "",
            "Host: bad..test\r\n",
            "Host: user:secret@host.test\r\n",
            "Host: example.test\r\nHost: other.test\r\n",
        ] {
            let mut client = connect(mixed).await;
            client
                .write_all(format!("GET /path HTTP/1.1\r\n{headers}\r\n").as_bytes())
                .await
                .unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 400 "));
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn override_destination_uses_tls_sni_to_dial_an_ipv6_literal_as_a_domain() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.mode = RoutingMode::Global;
        config.inbound.override_destination = true;
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            "[2001:db8::42]:443",
        )
        .await;
        let hello = super::sniff::test_client_hello("sniff.test");
        client.write_all(&hello).await.unwrap();
        let mut response = vec![0; 5 + hello.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..5], b"PROXY");
        assert_eq!(&response[5..], &hello);
        assert_eq!(
            engine.telemetry().connections_snapshot()[0].host,
            "sniff.test"
        );
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn logs_upstream_failure_after_sniffed_connect_was_acknowledged() {
    timeout(Duration::from_secs(5), async {
        let mut config = config();
        config.inbound.override_destination = true;
        config.default_proxy = "DENIED".into();
        config.outbounds.push(crate::OutboundConfig::Reject {
            name: "DENIED".into(),
        });
        let engine = IceCoreEngine::start(config).await.unwrap();
        let mut logs = engine.subscribe_logs();
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            "[2001:db8::42]:443",
        )
        .await;
        client
            .write_all(&super::sniff::test_client_hello("sniff.test"))
            .await
            .unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        loop {
            let log = logs.recv().await.unwrap();
            if log
                .message
                .contains("CONNECT accepted (sniffed) but upstream dial failed")
            {
                assert_eq!(log.level, "warning");
                break;
            }
        }
        engine.stop().await;
    })
    .await
    .unwrap();
}
