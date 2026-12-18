use super::*;

fn hysteria_config(port: u16, auth: &str) -> OutboundConfig {
    OutboundConfig::Hysteria { fast_open: false, protocol: None, hop_interval_secs: None, ports: None, 
        name: PROXY_NAME.into(),
        server: "127.0.0.1".into(),
        port,
        auth: auth.into(),
        obfs: None,
        up_mbps: 20,
        down_mbps: 40,
        tls: test_tls(true, &[]),
        dialer_proxy: None,
    }
}

fn hysteria_server() -> quinn::Endpoint {
    hysteria_server_with_obfs(None)
}

fn hysteria_server_with_obfs(password: Option<&str>) -> quinn::Endpoint {
    use quinn::Runtime as _;
    let tls = test_server_tls(b"hysteria");
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let runtime = Arc::new(quinn::TokioRuntime);
    let socket = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let socket = password.map_or_else(
        || socket.clone(),
        |password| super::super::quic::obfs::Obfuscation::xplus(password).wrap(socket.clone()),
    );
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        runtime,
    )
    .unwrap()
}

async fn accept_hysteria(conn: &quinn::Connection, accept: bool, secret: &[u8]) {
    let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
    assert_eq!(rx.read_u8().await.unwrap(), 3);
    assert_eq!(rx.read_u64().await.unwrap(), 2_500_000);
    assert_eq!(rx.read_u64().await.unwrap(), 5_000_000);
    assert_eq!(rx.read_u16().await.unwrap() as usize, secret.len());
    wire_equals(&mut rx, secret).await;
    let mut reply = vec![u8::from(accept)];
    reply.extend_from_slice(&5_000_000u64.to_be_bytes());
    reply.extend_from_slice(&2_500_000u64.to_be_bytes());
    let message = if accept {
        b"".as_slice()
    } else {
        b"wrong auth"
    };
    reply.extend_from_slice(&(message.len() as u16).to_be_bytes());
    reply.extend_from_slice(message);
    tx.write_all(&reply).await.unwrap();
    tx.finish().unwrap();
}

#[tokio::test]
async fn hysteria_v1_reuses_quic_for_tcp_and_fragmented_udp() {
    for password in [None, Some("xplus-password")] {
        hysteria_tcp_and_udp_round_trip(password).await;
    }
}

async fn hysteria_tcp_and_udp_round_trip(password: Option<&str>) {
    timeout(TIMEOUT, async {
        let endpoint = hysteria_server_with_obfs(password);
        let mut config = hysteria_config(endpoint.local_addr().unwrap().port(), "secret");
        let OutboundConfig::Hysteria { obfs, .. } = &mut config else {
            unreachable!()
        };
        *obfs = password.map(str::to_owned);
        let proxy = dialer(&[config], PROXY_NAME);
        let server = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            accept_hysteria(&conn, true, b"secret").await;
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            wire_equals(&mut rx, b"\x00\x00\x09dest.test\x1f\x90").await;
            tx.write_all(&[1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            wire_equals(&mut rx, b"ping").await;
            tx.write_all(b"pong").await.unwrap();
            tx.finish().unwrap();

            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            wire_equals(&mut rx, &[1, 0, 0, 0, 0]).await;
            tx.write_all(&[1, 0xab, 0xcd, 0xef, 0x01, 0, 0])
                .await
                .unwrap();
            let first = conn.read_datagram().await.unwrap();
            assert_eq!(&first[..17], b"\xab\xcd\xef\x01\x00\x09dest.test\x1f\x90");
            let count = first[20];
            assert!(count > 1);
            let mut packets = vec![first];
            for _ in 1..count {
                packets.push(conn.read_datagram().await.unwrap());
            }
            for packet in packets.into_iter().rev() {
                conn.send_datagram_wait(packet).await.unwrap();
            }
            assert_eq!(
                rx.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            drop(tx);
        });
        ping(&mut proxy.dial_tcp(&domain_target()).await.unwrap()).await;
        let socket = proxy.dial_udp().await.unwrap();
        let target = domain_target();
        let payload = vec![0x3a; 4200];
        assert_eq!(
            socket.send_to(&payload, &target).await.unwrap(),
            payload.len()
        );
        let mut output = vec![0; payload.len()];
        assert_eq!(
            socket.recv_from(&mut output).await.unwrap(),
            (payload.len(), target)
        );
        assert_eq!(output, payload);
        drop(socket);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hysteria_v1_rejects_bad_auth() {
    timeout(TIMEOUT, async {
        let endpoint = hysteria_server();
        let proxy = dialer(
            &[hysteria_config(
                endpoint.local_addr().unwrap().port(),
                "bad",
            )],
            PROXY_NAME,
        );
        let server = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            accept_hysteria(&conn, false, b"bad").await;
            conn.closed().await;
        });
        let error = proxy.dial_tcp(&domain_target()).await.err().unwrap();
        assert!(matches!(error, CoreError::Protocol(message) if message.contains("wrong auth")));
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hysteria_v1_retries_when_the_reused_quic_control_stream_fails() {
    timeout(TIMEOUT, async {
        let endpoint = hysteria_server();
        let proxy = dialer(
            &[hysteria_config(
                endpoint.local_addr().unwrap().port(),
                "secret",
            )],
            PROXY_NAME,
        );
        let server = async {
            let first = endpoint.accept().await.unwrap().await.unwrap();
            accept_hysteria(&first, true, b"secret").await;
            let (mut tx, mut rx) = first.accept_bi().await.unwrap();
            wire_equals(&mut rx, b"\x00\x00\x09dest.test\x1f\x90").await;
            tx.write_all(&[1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            tx.finish().unwrap();
            let (_, mut stale) = first.accept_bi().await.unwrap();
            wire_equals(&mut stale, b"\x00\x00\x09dest.test\x1f\x90").await;
            first.close(1u32.into(), b"stale");
            let fresh = endpoint.accept().await.unwrap().await.unwrap();
            accept_hysteria(&fresh, true, b"secret").await;
            let (mut tx, mut rx) = fresh.accept_bi().await.unwrap();
            wire_equals(&mut rx, b"\x00\x00\x09dest.test\x1f\x90").await;
            tx.write_all(&[1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            assert_eq!(rx.read_to_end(4).await.unwrap(), b"ping");
            tx.write_all(b"pong").await.unwrap();
            tx.finish().unwrap();
            assert!(tx.stopped().await.unwrap().is_none());
        };
        let client = async {
            let mut first = proxy.dial_tcp(&domain_target()).await.unwrap();
            assert_eq!(
                first.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            let mut fresh = proxy.dial_tcp(&domain_target()).await.unwrap();
            fresh.write_all(b"ping").await.unwrap();
            fresh.shutdown().await.unwrap();
            let mut reply = Vec::new();
            fresh.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
