use crate::config::{BalanceStrategy, TransportConfig};
use bytes::{Buf, Bytes, BytesMut};

use super::*;

#[tokio::test]
async fn groups_balance_and_switch_live_tcp_and_udp_routes() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let target = ip_target(listener.local_addr().unwrap());
        let configs = [
            OutboundConfig::LoadBalance {
                name: "rr".into(),
                proxies: vec!["direct".into(), "reject".into()],
                strategy: BalanceStrategy::RoundRobin,
            },
            OutboundConfig::LoadBalance {
                name: "random".into(),
                proxies: vec!["reject".into()],
                strategy: BalanceStrategy::Random,
            },
            OutboundConfig::Selector {
                name: "select".into(),
                proxies: vec!["rr".into(), "reject".into(), "direct".into()],
                selected: "rr".into(),
            },
            OutboundConfig::Direct {
                name: "direct".into(),
            },
            OutboundConfig::Reject {
                name: "reject".into(),
            },
        ];
        let registry = OutboundRegistry::from_configs(&configs).unwrap();
        let groups = registry.group_states();
        assert_eq!(
            groups,
            [
                GroupState {
                    name: "random".into(),
                    kind: "LoadBalance",
                    now: None,
                    all: vec!["reject".into()]
                },
                GroupState {
                    name: "rr".into(),
                    kind: "LoadBalance",
                    now: None,
                    all: vec!["direct".into(), "reject".into()]
                },
                GroupState {
                    name: "select".into(),
                    kind: "Selector",
                    now: Some("rr".into()),
                    all: vec!["rr".into(), "reject".into(), "direct".into()]
                },
            ]
        );
        let proxy = registry.resolve("select").unwrap();
        let first = proxy.dial_tcp(&target).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        assert!(matches!(
            proxy.dial_tcp(&target).await,
            Err(CoreError::Rejected)
        ));
        assert!(proxy.dial_udp().await.is_ok());
        assert!(matches!(proxy.dial_udp().await, Err(CoreError::Rejected)));
        assert!(matches!(
            registry.resolve("random").unwrap().dial_tcp(&target).await,
            Err(CoreError::Rejected)
        ));

        registry.select("select", "reject").unwrap();
        let mut switched = groups;
        switched[2].now = Some("reject".into());
        assert_eq!(registry.group_states(), switched);
        assert!(matches!(
            proxy.dial_tcp(&target).await,
            Err(CoreError::Rejected)
        ));
        assert!(matches!(proxy.dial_udp().await, Err(CoreError::Rejected)));
        let mut first = first;
        first.write_all(b"still connected").await.unwrap();
        wire_equals(&mut peer, b"still connected").await;
        registry.select("select", "direct").unwrap();
        switched[2].now = Some("direct".into());
        assert_eq!(registry.group_states(), switched);
        assert!(proxy.dial_tcp(&target).await.is_ok());
        assert!(proxy.dial_udp().await.is_ok());
        assert!(registry.select("select", "random").is_err());
        assert!(registry.select("rr", "direct").is_err());
        assert!(matches!(
            registry.select("missing", "direct"),
            Err(CoreError::OutboundNotFound(_))
        ));
    })
    .await
    .unwrap();
}

#[test]
fn groups_reject_mixed_cycles_and_invalid_members() {
    let group = |members: &[&str]| OutboundConfig::Selector {
        name: "group".into(),
        proxies: members.iter().map(|name| (*name).to_owned()).collect(),
        selected: "socks".into(),
    };
    assert!(
        matches!(OutboundRegistry::from_configs(&[group(&["socks"]), socks_config("socks", 1, false, Some("group"))]), Err(CoreError::InvalidConfig(message)) if message.contains("group -> socks -> group"))
    );
    assert!(
        matches!(OutboundRegistry::from_configs(&[group(&["missing"])]), Err(CoreError::OutboundNotFound(name)) if name == "missing")
    );
    assert!(matches!(
        OutboundRegistry::from_configs(&[group(&[])]),
        Err(CoreError::InvalidConfig(_))
    ));
    assert!(
        matches!(OutboundRegistry::from_configs(&[group(&["group"])]), Err(CoreError::InvalidConfig(message)) if message.contains("group -> group"))
    );
    assert!(matches!(
        OutboundRegistry::from_configs(&[
            group(&["direct"]),
            OutboundConfig::Direct {
                name: "direct".into()
            }
        ]),
        Err(CoreError::InvalidConfig(_))
    ));
}

async fn request_hunks(mut body: h2::RecvStream) -> Vec<u8> {
    let mut wire = BytesMut::new();
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        wire.extend_from_slice(&data);
    }
    let mut decoded = Vec::new();
    while wire.has_remaining() {
        assert_eq!(wire.get_u8(), 0);
        let len = wire.get_u32() as usize;
        let mut msg = wire.split_to(len);
        assert_eq!(msg.get_u8(), 0x0a);
        let mut field_len = 0;
        for shift in [0, 7, 14] {
            let byte = msg.get_u8();
            field_len |= usize::from(byte & 127) << shift;
            if byte < 128 {
                break;
            }
        }
        assert_eq!(field_len, msg.len());
        decoded.extend_from_slice(&msg);
    }
    decoded
}

async fn grpc_server(
    stream: BoxedStream,
    path: &str,
    header: &[u8],
    payload: &[u8],
    consumed: tokio::sync::oneshot::Receiver<()>,
) {
    let mut conn = h2::server::Builder::new()
        .initial_window_size(1024)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    let (req, mut respond) = conn.accept().await.unwrap().unwrap();
    assert_eq!(req.method(), ::http::Method::POST);
    assert_eq!(req.uri().path(), path);
    if req.uri().scheme_str() == Some("https") {
        assert_eq!(req.uri().authority().unwrap(), "proxy.test");
    }
    assert_eq!(req.headers()["content-type"], "application/grpc");
    assert_eq!(req.headers()["te"], "trailers");
    let response = async {
        let wire = request_hunks(req.into_body()).await;
        assert!(wire.starts_with(header));
        assert_eq!(&wire[header.len()..], payload);
        let response = ::http::Response::builder()
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        // Fragment one message across DATA frames, then coalesce two more.
        send.send_data(Bytes::from_static(b"\0\0"), false).unwrap();
        send.send_data(Bytes::from_static(b"\0\0\x06\x0a\x04\0\0he"), false)
            .unwrap();
        send.send_data(
            Bytes::from_static(b"\0\0\0\0\0\0\0\0\0\x05\x0a\x03llo"),
            false,
        )
        .unwrap();
        let mut trailers = ::http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        send.send_trailers(trailers).unwrap();
    };
    // Poll the connection alongside request and response to drive HTTP/2 flow control.
    tokio::select! {
        _ = response => {}
        _ = conn.accept() => panic!("HTTP/2 connection ended before gRPC response"),
    }
    // Keep driving H2 until the client has consumed the response. The client
    // holds the pooled sender during this phase, so TLS teardown cannot race it.
    tokio::select! {
        result = consumed => result.unwrap(),
        event = conn.accept() => panic!("unexpected gRPC event before response was consumed: {event:?}"),
    }
}

#[tokio::test]
async fn grpc_vless_h2c_and_tls_round_trip_under_flow_control() {
    timeout(TIMEOUT, async {
        const VLESS: &[u8] = b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01\x1f\x90\x02\x09dest.test";
        let data: Vec<u8> = (0..=250).cycle().take(192_345).collect();
        for (tls, service, path) in [(false, "", "/GunService/Tun"), (true, "proxy.Custom", "/proxy.Custom/Tun")] {
            let listener = listener().await;
            let port = listener.local_addr().unwrap().port();
            let expected = data.clone();
            let (consumed, response_read) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let stream: BoxedStream = if tls {
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(test_server_tls(b"h2")));
                    Box::new(acceptor.accept(stream).await.unwrap())
                } else { Box::new(stream) };
                grpc_server(stream, path, VLESS, &expected, response_read).await;
            });
            let proxy = dialer(&[OutboundConfig::Vless { encryption: None, packet_encoding: None, smux: None, 
                name: PROXY_NAME.into(), server: "127.0.0.1".into(), port, uuid: UUID.into(), flow: None,
                tls: tls.then(|| test_tls(true, &[])), transport: Some(TransportConfig::Grpc { authority: None, multi_mode: false,  service_name: service.into() }), dialer_proxy: None,
            }], PROXY_NAME);
            let mut stream = proxy.dial_tcp(&domain_target()).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"hello");
            consumed.send(()).unwrap();
            server.await.unwrap();
            drop(stream);
            drop(proxy);
        }
    }).await.unwrap();
}

fn quic_server() -> quinn::Endpoint {
    quic_server_with_salamander(None)
}

fn quic_server_with_salamander(password: Option<&str>) -> quinn::Endpoint {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(test_server_tls(b"h3")).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    if let Some(password) = password {
        use quinn::Runtime as _;
        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = runtime
            .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
        let socket = super::super::quic::obfs::Obfuscation::salamander(password)
            .unwrap()
            .wrap(socket);
        return quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            runtime,
        )
        .unwrap();
    }
    quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn udp_echo(conn: &quinn::Connection, tuic: bool) {
    let mut received = 0;
    let mut expected = 2;
    let mut fragments = Vec::new();
    while received < expected {
        let packet = conn.read_datagram().await.unwrap();
        if packet.as_ref() == [5, 4] {
            continue;
        }
        let (index, count) = if tuic {
            assert_eq!(&packet[..2], &[5, 2]);
            let size = usize::from(u16::from_be_bytes(packet[8..10].try_into().unwrap()));
            let address = if packet[7] == 0 {
                b"\x00\x09dest.test\x1f\x90".as_slice()
            } else {
                &[0xff]
            };
            assert_eq!(&packet[10..packet.len() - size], address);
            (packet[7], packet[6])
        } else {
            assert_eq!(&packet[8..23], b"\x0edest.test:8080");
            (packet[6], packet[7])
        };
        assert!(index < count);
        if count > 1 {
            expected = usize::from(count) + 1;
        }
        if count == 1 {
            conn.send_datagram_wait(packet).await.unwrap();
        } else {
            fragments.push((index, packet));
        }
        received += 1;
    }
    assert!(!fragments.is_empty());
    fragments.sort_unstable_by_key(|(index, _)| std::cmp::Reverse(*index));
    for (_, packet) in fragments {
        conn.send_datagram_wait(packet).await.unwrap();
    }
}

async fn round_trip_quic_udp(proxy: &dyn Outbound) {
    let first = proxy.dial_udp().await.unwrap();
    let second = proxy.dial_udp().await.unwrap();
    let target = domain_target();
    let data: Vec<u8> = (0..=250).cycle().take(3579).collect();
    assert_eq!(first.send_to(&data, &target).await.unwrap(), data.len());
    assert_eq!(second.send_to(b"second", &target).await.unwrap(), 6);
    let mut buffer = [0; 4000];
    assert_eq!(
        second.recv_from(&mut buffer).await.unwrap(),
        (6, target.clone())
    );
    assert_eq!(&buffer[..6], b"second");
    assert_eq!(
        first.recv_from(&mut buffer).await.unwrap(),
        (data.len(), target)
    );
    assert_eq!(&buffer[..data.len()], data);
}

#[tokio::test]
async fn hysteria2_http3_auth_tcp_and_fragmented_udp_share_one_quic_connection() {
    hysteria_roundtrip(None, false).await;
}

#[tokio::test]
async fn hysteria2_salamander_http3_tcp_and_udp_over_direct_and_named_dialer() {
    for chained in [false, true] {
        hysteria_roundtrip(Some("salamander-secret"), chained).await;
    }
}

async fn hysteria_roundtrip(obfs: Option<&str>, chained: bool) {
    timeout(TIMEOUT, async {
        let ep = quic_server_with_salamander(obfs);
        let port = ep.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let (mut response, mut request) = conn.accept_bi().await.unwrap();
            let request = request.read_to_end(4096).await.unwrap();
            assert_eq!(request[0], 1);
            let h3_len = u16::from_be_bytes([request[1], request[2]]) & 0x3fff;
            assert_eq!(usize::from(h3_len), request.len() - 3);
            assert!(request[3..].starts_with(
                b"\0\0\xd4\xd7\x50\x08hysteria\x51\x05/auth\x37\x06hysteria-auth\x06secret"
            ));
            let mut control = conn.open_uni().await.unwrap();
            control.write_all(&[0, 4, 2, 0x33, 1]).await.unwrap();
            // Status 233 uses a static name reference and a Huffman string.
            // The Huffman encodings for hysteria-udp and true are fixed HPACK vectors.
            let fields = bytes_from_hex("00005f0983132cff2f029fd2125b0c35ad92bf834d9697");
            let mut header = vec![1, fields.len() as u8];
            header.extend(fields);
            response.write_all(&header).await.unwrap();
            response.finish().unwrap();
            for attempt in 0..3 {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                wire_equals(&mut recv, b"\x44\x01\x0edest.test:8080").await;
                let padding = super::super::quic::read_varint(&mut recv).await.unwrap();
                assert!((64..512).contains(&padding));
                let mut pad = vec![0; padding];
                AsyncReadExt::read_exact(&mut recv, &mut pad).await.unwrap();
                assert!(pad.iter().all(u8::is_ascii_alphanumeric));
                if attempt == 0 {
                    send.write_all(b"\0\x02ok\x01!").await.unwrap();
                }
                // Some servers sniff client data before replying to the TCP request.
                wire_equals(&mut recv, b"ping").await;
                let reply: &[u8] = match attempt {
                    0 => b"pong",
                    1 => b"\0\x02ok\x01!pong",
                    _ => b"\x01\x06denied\x00",
                };
                send.write_all(reply).await.unwrap();
                send.finish().unwrap();
            }
            udp_echo(&conn, false).await;
            conn.closed().await;
        });
        let proxy = dialer(
            &[
                OutboundConfig::Direct { name: "hop".into() },
                OutboundConfig::Hysteria2 { cwnd: None, down_mbps: 0, up_mbps: 0, 
                    name: PROXY_NAME.into(),
                    server: "127.0.0.1".into(),
                    port,
                    password: "secret".into(),
                    obfs: obfs.map(|_| "salamander".into()),
                    obfs_password: obfs.map(str::to_owned),
                    ports: None,
                    hop_interval_secs: None,
                    pin_sha256: None,
                    tls: test_tls(true, &[]),
                    dialer_proxy: chained.then(|| "hop".into()),
                },
            ],
            PROXY_NAME,
        );
        for _ in 0..2 {
            ping(&mut proxy.dial_tcp(&domain_target()).await.unwrap()).await;
        }
        let mut refused = proxy.dial_tcp(&domain_target()).await.unwrap();
        refused.write_all(b"ping").await.unwrap();
        let error = refused.read_u8().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "Hysteria2 TCP status 1: denied");
        drop(refused);
        round_trip_quic_udp(proxy.as_ref()).await;
        drop(proxy);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tuic_v5_exporter_tcp_and_fragmented_udp_share_one_quic_connection() {
    timeout(TIMEOUT, async {
        let ep = quic_server();
        let port = ep.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let uid = bytes_from_hex("00112233445566778899aabbccddeeff");
            let auth = conn
                .accept_uni()
                .await
                .unwrap()
                .read_to_end(64)
                .await
                .unwrap();
            let mut expected = vec![5, 0];
            expected.extend_from_slice(&uid);
            let mut token = [0; 32];
            conn.export_keying_material(&mut token, &uid, b"secret")
                .unwrap();
            expected.extend_from_slice(&token);
            assert_eq!(auth, expected);
            for _ in 0..2 {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                wire_equals(&mut recv, b"\x05\x01\x00\x09dest.test\x1f\x90ping").await;
                send.write_all(b"pong").await.unwrap();
                send.finish().unwrap();
            }
            udp_echo(&conn, true).await;
            let mut ids = Vec::new();
            for _ in 0..2 {
                let dissociate = conn
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(4)
                    .await
                    .unwrap();
                assert_eq!(&dissociate[..2], &[5, 3]);
                ids.push(u16::from_be_bytes(dissociate[2..].try_into().unwrap()));
            }
            ids.sort_unstable();
            assert_eq!(ids, [0, 1]);
        });
        let proxy = dialer(
            &[
                OutboundConfig::Tuic { disable_sni: false, max_udp_relay_packet_size: None, heartbeat_interval_ms: None, max_open_streams: None, 
                    name: PROXY_NAME.into(),
                    server: "127.0.0.1".into(),
                    port,
                    uuid: UUID.into(),
                    password: "secret".into(),
                    token: None,
                    congestion_control: Some("bbr".into()),
                    udp_relay_mode: None,
                    reduce_rtt: false,
                    tls: test_tls(true, &[]),
                    dialer_proxy: Some("underlay".into()),
                },
                OutboundConfig::Direct {
                    name: "underlay".into(),
                },
            ],
            PROXY_NAME,
        );
        for _ in 0..2 {
            ping(&mut proxy.dial_tcp(&domain_target()).await.unwrap()).await;
        }
        round_trip_quic_udp(proxy.as_ref()).await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tuic_v4_tcp_and_v4_v5_quic_udp_streams() {
    timeout(TIMEOUT, async {
        for version in [4, 5] {
            let ep = quic_server();
            let port = ep.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let auth = conn
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(50)
                    .await
                    .unwrap();
                assert_eq!(&auth[..2], &[version, 0]);
                if version == 4 {
                    assert_eq!(&auth[2..], blake3::hash(b"test-token").as_bytes());
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    wire_equals(&mut recv, b"\x04\x01\x00\x09dest.test\x1f\x90").await;
                    send.write_all(&[4, 0xff, 0]).await.unwrap();
                    wire_equals(&mut recv, b"ping").await;
                    send.write_all(b"pong").await.unwrap();
                    send.finish().unwrap();
                }
                let wire = conn
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(20_000)
                    .await
                    .unwrap();
                assert_eq!(&wire[..2], &[version, 2]);
                let length = if version == 4 {
                    &wire[6..8]
                } else {
                    &wire[8..10]
                };
                assert_eq!(length, 4096u16.to_be_bytes());
                assert_eq!(&wire[wire.len() - 4096..], &[7; 4096]);
                let mut reply = conn.open_uni().await.unwrap();
                reply.write_all(&wire).await.unwrap();
                reply.finish().unwrap();
                let quit = conn
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(6)
                    .await
                    .unwrap();
                assert_eq!(&quit[..2], &[version, 3]);
            });
            let proxy = dialer(
                &[OutboundConfig::Tuic { disable_sni: false, max_udp_relay_packet_size: None, heartbeat_interval_ms: None, max_open_streams: None, 
                    name: PROXY_NAME.into(),
                    server: "127.0.0.1".into(),
                    port,
                    uuid: if version == 4 { "" } else { UUID }.into(),
                    password: "secret".into(),
                    token: (version == 4).then(|| "test-token".into()),
                    congestion_control: Some("new_reno".into()),
                    udp_relay_mode: Some("quic".into()),
                    reduce_rtt: true,
                    tls: test_tls(true, &[]),
                    dialer_proxy: None,
                }],
                PROXY_NAME,
            );
            if version == 4 {
                ping(&mut proxy.dial_tcp(&domain_target()).await.unwrap()).await;
            }
            let udp = proxy.dial_udp().await.unwrap();
            let mut data = [0; 4096];
            assert_eq!(
                udp.send_to(&[7; 4096], &domain_target()).await.unwrap(),
                4096
            );
            assert_eq!(
                udp.recv_from(&mut data).await.unwrap(),
                (4096, domain_target())
            );
            assert_eq!(data, [7; 4096]);
            drop(udp);
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

async fn anytls_frame(stream: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
    loop {
        let command = stream.read_u8().await.unwrap();
        let stream_id = stream.read_u32().await.unwrap();
        let len = stream.read_u16().await.unwrap() as usize;
        let mut data = vec![0; len];
        stream.read_exact(&mut data).await.unwrap();
        if command != 0 {
            return (command, stream_id, data);
        }
    }
}

#[tokio::test]
async fn anytls_authenticates_and_reuses_the_tls_session() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut stream = tls_acceptor()
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let expected =
                bytes_from_hex("2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b");
            wire_equals(&mut stream, &expected).await;
            assert_eq!(stream.read_u16().await.unwrap(), 30);
            wire_equals(&mut stream, &[0; 30]).await;
            let (command, id, settings) = anytls_frame(&mut stream).await;
            assert_eq!((command, id), (4, 0));
            assert!(settings.starts_with(b"v=2\nclient=IceCore/"));
            assert!(settings.windows(12).any(|part| part == b"padding-md5="));
            for id in 1..=2 {
                assert_eq!(anytls_frame(&mut stream).await, (1, id, vec![]));
                assert_eq!(
                    anytls_frame(&mut stream).await,
                    (2, id, b"\x03\x09dest.test\x1f\x90".to_vec())
                );
                let mut wire = vec![8, 0, 0, 0, id as u8, 0, 0];
                wire.extend_from_slice(&[7, 0, 0, 0, id as u8, 0, 0]);
                stream.write_all(&wire).await.unwrap();
                stream.flush().await.unwrap();
                let mut frames = [
                    anytls_frame(&mut stream).await,
                    anytls_frame(&mut stream).await,
                ];
                frames.sort_unstable();
                assert_eq!(frames, [(2, id, b"ping".to_vec()), (9, id, vec![])]);
                stream
                    .write_all(&[2, 0, 0, 0, id as u8, 0, 4])
                    .await
                    .unwrap();
                stream.write_all(b"pong").await.unwrap();
                stream
                    .write_all(&[3, 0, 0, 0, id as u8, 0, 0])
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }
        });
        let proxy = dialer(
            &[OutboundConfig::AnyTls { idle_session_check_interval_secs: None, idle_session_timeout_secs: None, min_idle_session: None, padding_scheme: Vec::new(), 
                name: PROXY_NAME.into(),
                server: "127.0.0.1".into(),
                port,
                password: "secret".into(),
                tls: test_tls(true, &[]),
                dialer_proxy: None,
            }],
            PROXY_NAME,
        );
        for _ in 1..=2 {
            let mut stream = proxy.dial_tcp(&domain_target()).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"pong");
        }
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anytls_refused_stream_leaves_the_authenticated_underlay_reusable() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let proxy = dialer(
            &[OutboundConfig::AnyTls { idle_session_check_interval_secs: None, idle_session_timeout_secs: None, min_idle_session: None, padding_scheme: Vec::new(), 
                name: PROXY_NAME.into(),
                server: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                password: "secret".into(),
                tls: test_tls(true, &[]),
                dialer_proxy: None,
            }],
            PROXY_NAME,
        );
        let server = async {
            let mut stream = tls_acceptor()
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            stream.read_exact(&mut [0; 32]).await.unwrap();
            let pad = stream.read_u16().await.unwrap();
            stream.read_exact(&mut vec![0; usize::from(pad)]).await.unwrap();
            assert_eq!(anytls_frame(&mut stream).await.0, 4);
            for id in 1..=3 {
                assert_eq!(anytls_frame(&mut stream).await, (1, id, vec![]));
                assert_eq!(anytls_frame(&mut stream).await, (2, id, b"\x03\x09dest.test\x1f\x90".to_vec()));
                if id < 3 {
                    let mut refused = vec![7, 0, 0, 0, id as u8, 0, 6];
                    refused.extend_from_slice(b"denied");
                    stream.write_all(&refused).await.unwrap();
                    stream.flush().await.unwrap();
                    assert_eq!(anytls_frame(&mut stream).await, (3, id, vec![]));
                } else {
                    stream
                        .write_all(b"\x07\x00\x00\x00\x03\x00\x00\x02\x00\x00\x00\x03\x00\x04pong\x03\x00\x00\x00\x03\x00\x00")
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                }
            }
        };
        let client = async {
            let mut first = proxy.dial_tcp(&domain_target()).await.unwrap();
            let refusal = first.read_u8().await.unwrap_err();
            assert_eq!(refusal.kind(), io::ErrorKind::ConnectionRefused);
            let result = proxy.dial_tcp(&domain_target()).await;
            assert!(matches!(result, Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::ConnectionRefused));
            let mut stream = proxy.dial_tcp(&domain_target()).await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anytls_retries_a_stale_session_and_keeps_downlink_after_shutdown() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let proxy = dialer(
            &[OutboundConfig::AnyTls { idle_session_check_interval_secs: None, idle_session_timeout_secs: None, min_idle_session: None, padding_scheme: Vec::new(), 
                name: PROXY_NAME.into(),
                server: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                password: "secret".into(),
                tls: test_tls(true, &[]),
                dialer_proxy: None,
            }],
            PROXY_NAME,
        );
        let (shutdown, wait_shutdown) = tokio::sync::oneshot::channel();
        let server = async {
            let mut wait_shutdown = Some(wait_shutdown);
            for fresh in [false, true] {
                let mut stream = tls_acceptor()
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                stream.read_exact(&mut [0; 32]).await.unwrap();
                let pad = stream.read_u16().await.unwrap();
                stream
                    .read_exact(&mut vec![0; usize::from(pad)])
                    .await
                    .unwrap();
                assert_eq!(anytls_frame(&mut stream).await.0, 4);
                assert_eq!(anytls_frame(&mut stream).await, (1, 1, vec![]));
                assert_eq!(
                    anytls_frame(&mut stream).await,
                    (2, 1, b"\x03\x09dest.test\x1f\x90".to_vec())
                );
                stream.write_all(&[7, 0, 0, 0, 1, 0, 0]).await.unwrap();
                assert_eq!(anytls_frame(&mut stream).await, (2, 1, b"ping".to_vec()));
                if fresh {
                    wait_shutdown.take().unwrap().await.unwrap();
                }
                stream
                    .write_all(b"\x02\x00\x00\x00\x01\x00\x04pong\x03\x00\x00\x00\x01\x00\x00")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                if !fresh {
                    assert_eq!(anytls_frame(&mut stream).await, (1, 2, vec![]));
                    assert_eq!(anytls_frame(&mut stream).await.0, 2);
                    stream.shutdown().await.unwrap();
                }
            }
        };
        let client = async {
            let mut first = proxy.dial_tcp(&domain_target()).await.unwrap();
            first.write_all(b"ping").await.unwrap();
            let mut reply = Vec::new();
            first.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
            let mut fresh = proxy.dial_tcp(&domain_target()).await.unwrap();
            fresh.write_all(b"ping").await.unwrap();
            fresh.shutdown().await.unwrap();
            shutdown.send(()).unwrap();
            reply.clear();
            fresh.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anytls_udp_uses_sing_uot_v2_and_preserves_reply_sources() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let mut stream = tls_acceptor().accept(listener.accept().await.unwrap().0).await.unwrap();
            let expected = bytes_from_hex("2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b");
            wire_equals(&mut stream, &expected).await;
            let pad = usize::from(stream.read_u16().await.unwrap());
            wire_equals(&mut stream, &vec![0; pad]).await;
            assert_eq!(anytls_frame(&mut stream).await.0, 4);
            assert_eq!(anytls_frame(&mut stream).await, (1, 1, vec![]));
            assert_eq!(anytls_frame(&mut stream).await, (2, 1, b"\x03\x17sp.v2.udp-over-tcp.arpa\0\0".to_vec()));
            let expected = b"\0\x03\x09dest.test\0\x35\x02\x09dest.test\0\x35\0\x04ping\0\x01\x01\x01\x01\0\x35\0\0";
            let mut upload = Vec::new();
            while upload.len() < expected.len() {
                let (command, id, data) = anytls_frame(&mut stream).await;
                assert_eq!((command, id), (2, 1));
                upload.extend(data);
            }
            assert_eq!(upload, expected);
            let reply = b"\0\x01\x01\x01\x01\0\x35\0\x04pong\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\x35\0\0";
            for chunk in reply.chunks(3) {
                stream.write_all(&[2, 0, 0, 0, 1, 0, chunk.len() as u8]).await.unwrap();
                stream.write_all(chunk).await.unwrap();
            }
            stream.write_all(&[3, 0, 0, 0, 1, 0, 0]).await.unwrap();
            stream.flush().await.unwrap();
        };
        let proxy = dialer(&[OutboundConfig::AnyTls { idle_session_check_interval_secs: None, idle_session_timeout_secs: None, min_idle_session: None, padding_scheme: Vec::new(), 
            name: PROXY_NAME.into(), server: "127.0.0.1".into(), port,
            password: "secret".into(), tls: test_tls(true, &[]), dialer_proxy: None,
        }], PROXY_NAME);
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            let ipv4 = ip_target("1.1.1.1:53".parse().unwrap());
            let mut buf = [0; 16];
            let receive = async {
                assert_eq!(socket.recv_from(&mut buf).await.unwrap(), (4, ipv4.clone()));
                assert_eq!(&buf[..4], b"pong");
                assert_eq!(socket.recv_from(&mut buf).await.unwrap(), (0, ip_target("[::1]:53".parse().unwrap())));
            };
            let send = async {
                assert_eq!(socket.send_to(b"ping", &TargetAddr::Domain("dest.test".into(), 53)).await.unwrap(), 4);
                assert_eq!(socket.send_to(b"", &ipv4).await.unwrap(), 0);
            };
            tokio::join!(receive, send);
        };
        tokio::join!(server, client);
    }).await.unwrap();
}

#[tokio::test]
async fn hysteria2_rejects_non_233_http3_response_and_unsupported_obfs() {
    timeout(TIMEOUT, async {
        let ep = quic_server();
        let config = |obfs: Option<String>| OutboundConfig::Hysteria2 { cwnd: None, down_mbps: 0, up_mbps: 0, 
            name: PROXY_NAME.into(),
            server: "127.0.0.1".into(),
            port: ep.local_addr().unwrap().port(),
            password: "wrong".into(),
            obfs,
            obfs_password: None,
            ports: None,
            hop_interval_secs: None,
            pin_sha256: None,
            tls: test_tls(true, &[]),
            dialer_proxy: None,
        };
        assert!(matches!(
            OutboundRegistry::from_configs(&[config(Some("unknown".into()))]),
            Err(CoreError::Unsupported(_))
        ));
        assert!(matches!(
            OutboundRegistry::from_configs(&[config(Some("salamander".into()))]),
            Err(CoreError::InvalidConfig(_))
        ));
        let proxy = dialer(&[config(None)], PROXY_NAME);
        let server = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let (mut send, mut read) = conn.accept_bi().await.unwrap();
            read.read_to_end(4096).await.unwrap();
            // QPACK static :status 403 (index 68).
            send.write_all(b"\x01\x04\0\0\xff\x05").await.unwrap();
            send.finish().unwrap();
            assert!(matches!(
                conn.closed().await,
                quinn::ConnectionError::ApplicationClosed(_)
            ));
        });
        assert!(matches!(
            proxy.dial_tcp(&domain_target()).await,
            Err(CoreError::AuthFailed)
        ));
        server.await.unwrap();
    })
    .await
    .unwrap();
}
