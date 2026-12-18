use bytes::Bytes;

use super::*;

#[tokio::test]
async fn configured_nonce_padding_and_high_multiplexing() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    // NoncePattern: fixed prefix "a1b2", including subsequent UDP packets.
    // PaddingPattern: disable middle and end padding.
    let bytes = b"\x22\x0a\x08\x03\x10\x01\x2a\x04a1b2\x2a\x04\x08\x00\x10\x00";
    let pattern = Arc::new(pattern::Pattern::parse(Some(&STANDARD.encode(bytes))).unwrap());
    let mut codec = WireCodec::new(cipher(), "alice".into());
    codec.pattern = pattern.clone();
    let mut wire = Vec::new();
    codec
        .write(Metadata::new(OPEN, 1, 0, 0, 0), &[], &mut wire)
        .unwrap();
    assert_eq!(wire.len(), NONCE + HEADER + TAG);
    assert_eq!(&wire[..2], &[0xa1, 0xb2]);
    assert_eq!(
        &patterned_nonce("alice", &pattern, true)[..2],
        &[0xa1, 0xb2]
    );
    let mut hash = Sha256::new();
    hash.update(b"alice");
    hash.update(&wire[..16]);
    assert_eq!(&wire[20..NONCE], &hash.finalize()[..4]);

    let (client, _server) = tokio::io::duplex(4096);
    let mut cfg = config(12345, "TCP", "password", None);
    let OutboundConfig::Mieru {
        multiplexing,
        traffic_pattern,
        ..
    } = &mut cfg
    else {
        unreachable!()
    };
    *multiplexing = Some("MULTIPLEXING_HIGH".into());
    *traffic_pattern = Some(STANDARD.encode(bytes));
    let outbound = Mieru::new(
        Endpoint {
            target: TargetAddr::Ip("127.0.0.1:12345".parse().unwrap()),
            dialer: None,
            interface: None,
            dns: None,
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(outbound.sessions, 16);
    let tunnel = multiplex::Tunnel::new(
        Box::new(client),
        cipher(),
        "alice".into(),
        outbound.sessions,
        outbound.pattern,
    );
    let streams: Vec<_> = (0..16).map(|_| tunnel.open(Vec::new()).unwrap()).collect();
    assert!(tunnel.open(Vec::new()).is_none());
    assert_eq!(streams.len(), 16);
}
use crate::{outbound::OutboundRegistry, traits::OutboundResolver};
use tokio::{io::AsyncWriteExt, net::TcpListener};

const SOCKS_CONNECT: &[u8] = b"\x05\x01\x00\x03\x09dest.test\x1f\x90";
const SOCKS_OK: &[u8] = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00";

#[tokio::test]
async fn tcp_authenticates_low_entropy_frames_at_the_wire_length_limit() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let key = cipher();
    let mut encoder = WireCodec::new(key.clone(), "alice".into());
    let message = [0x32, 4, 0x08, 1, 0x10, 15];
    encoder.pattern = Arc::new(pattern::Pattern::parse(Some(&STANDARD.encode(message))).unwrap());
    let limit = encoder
        .pattern
        .low_entropy
        .unwrap()
        .payload_budget(u16::MAX.into());
    assert_eq!(limit, CHUNK - 4);
    let data = vec![0x9a; limit];
    let mut wire = Vec::new();
    for (kind, payload) in [(SEND, data.as_slice()), (RECEIVE, b"response".as_slice())] {
        encoder
            .write(
                Metadata::new(kind, 1, 1, 0, payload.len()),
                payload,
                &mut wire,
            )
            .unwrap();
    }
    let mut decoder = WireCodec::new(key.clone(), String::new());
    let mut frames = wire.as_slice();
    let (meta, payload) = multiplex::read_frame(&mut frames, &mut decoder)
        .await
        .unwrap();
    assert_eq!(meta.kind, SEND);
    assert_eq!(meta.len, 65_528);
    assert_eq!(payload.as_ref(), data);
    let (meta, payload) = multiplex::read_frame(&mut frames, &mut decoder)
        .await
        .unwrap();
    assert_eq!(
        (meta.kind, payload.as_ref()),
        (RECEIVE, b"response".as_slice())
    );
    assert!(frames.is_empty());

    wire[NONCE + HEADER + TAG + 65_528] ^= 1;
    let mut decoder = WireCodec::new(key, String::new());
    assert!(multiplex::read_frame(&mut wire.as_slice(), &mut decoder)
        .await
        .is_err());
}

fn config(port: u16, transport: &str, password: &str, dialer: Option<&str>) -> OutboundConfig {
    OutboundConfig::Mieru {
        mtu: None,
        name: "mieru".into(),
        server: "127.0.0.1".into(),
        port,
        port_range: None,
        transport: transport.into(),
        username: "alice".into(),
        password: password.into(),
        multiplexing: None,
        handshake_mode: None,
        traffic_pattern: None,
        dialer_proxy: dialer.map(str::to_owned),
    }
}

fn target() -> TargetAddr {
    TargetAddr::Domain("dest.test".into(), 8080)
}

fn cipher() -> MieruCipher {
    cipher_at(
        &Sha256::digest(b"secret\0alice").into(),
        unix_time().unwrap(),
    )
}

fn assert_nonce(nonce: &[u8], username: &str) {
    assert_eq!(nonce.len(), NONCE);
    assert!(nonce[..8].iter().all(|b| (0x21..=0x7e).contains(b)));
    let hash = Sha256::digest([username.as_bytes(), &nonce[..16]].concat());
    assert_eq!(&nonce[20..], &hash[..4]);
}

#[test]
fn nonce_allows_both_printable_ascii_boundaries_and_binds_username() {
    let mut endpoints = [false; 2];
    for _ in 0..1024 {
        let nonce = fresh_nonce("alice");
        assert_nonce(&nonce, "alice");
        endpoints[0] |= nonce[..8].contains(&0x21);
        endpoints[1] |= nonce[..8].contains(&0x7e);
    }
    assert_eq!(endpoints, [true, true]);
    assert_nonce(&fresh_nonce("another-user"), "another-user");
}

#[tokio::test]
async fn tcp_nonce_is_sent_on_first_frame_only_and_suffix_preserves_framing() {
    let mut encoder = WireCodec::new(cipher(), "alice".into());
    let mut wire = Vec::new();
    encoder
        .write(Metadata::new(OPEN, 1, 0, 0, 3), b"abc", &mut wire)
        .unwrap();
    assert_nonce(&wire[..NONCE], "alice");
    let second = wire.len();
    let mut ack = Metadata::new(ACK, 1, 0, 2, 0);
    ack.window = multiplex::MAX_RECEIVE_WINDOW;
    encoder.write(ack, b"", &mut wire).unwrap();
    let mut decoder = WireCodec::new(cipher(), String::new());
    let mut input = wire.as_slice();
    let (first, payload) = multiplex::read_frame(&mut input, &mut decoder)
        .await
        .unwrap();
    assert_eq!((first.kind, payload.as_ref()), (OPEN, b"abc".as_slice()));
    assert!((16..=48).contains(&first.suffix));
    assert_eq!(second, NONCE + HEADER + TAG * 2 + 3 + first.suffix);
    let (ack, payload) = multiplex::read_frame(&mut input, &mut decoder)
        .await
        .unwrap();
    assert_eq!(
        (ack.kind, ack.ack, ack.window),
        (ACK, 2, multiplex::MAX_RECEIVE_WINDOW)
    );
    assert!((16..=48).contains(&ack.suffix));
    assert!(payload.is_empty() && input.is_empty());
    assert_eq!(wire.len() - second, HEADER + TAG + ack.suffix);
}

#[tokio::test]
async fn udp_uses_fresh_printable_nonce_for_open_retry_and_ack() {
    timeout(Duration::from_secs(5), async {
        use tokio::net::UdpSocket;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let registry = OutboundRegistry::from_configs(&[config(
            server.local_addr().unwrap().port(),
            "UDP",
            "secret",
            None,
        )])
        .unwrap();
        let proxy = registry.resolve("mieru").unwrap();
        let server = async {
            let cipher = cipher();
            let mut nonces = std::collections::HashSet::new();
            for kind in [OPEN, OPEN, ACK] {
                let mut wire = [0; 1232];
                let (len, peer) = server.recv_from(&mut wire).await.unwrap();
                let (nonce, metadata) = wire[..NONCE + HEADER + TAG].split_at_mut(NONCE);
                assert_nonce(nonce, "alice");
                let nonce = <[u8; NONCE]>::try_from(&*nonce).unwrap();
                assert!(nonces.insert(nonce));
                open(&cipher, &nonce, metadata).unwrap();
                let meta = Metadata::decode(metadata).unwrap();
                assert_eq!(meta.kind, kind);
                assert!((16..=48).contains(&meta.suffix));
                assert_eq!(len, NONCE + HEADER + TAG + meta.body_len());
                if kind == OPEN && nonces.len() == 2 {
                    let nonce = fresh_nonce("alice");
                    let mut reply = nonce.to_vec();
                    let header = Metadata::new(OPEN_REPLY, meta.session, 0, 0, SOCKS_OK.len())
                        .encode()
                        .unwrap();
                    seal(&cipher, &nonce, &header, &mut reply).unwrap();
                    seal(&cipher, &nonce, SOCKS_OK, &mut reply).unwrap();
                    server.send_to(&reply, peer).await.unwrap();
                }
            }
        };
        tokio::join!(server, async { proxy.dial_tcp(&target()).await.unwrap() });
    })
    .await
    .unwrap();
}

async fn segment(
    peer: &mut (impl tokio::io::AsyncWrite + Unpin),
    codec: &mut WireCodec,
    kind: u8,
    id: u32,
    seq: u32,
    payload: &[u8],
) {
    let mut meta = Metadata::new(kind, id, seq, 0, payload.len());
    meta.window = multiplex::MAX_RECEIVE_WINDOW;
    write_segment(peer, codec, meta, payload).await;
}

async fn write_segment(
    peer: &mut (impl AsyncWrite + Unpin),
    codec: &mut WireCodec,
    meta: Metadata,
    payload: &[u8],
) {
    let mut wire = Vec::new();
    codec.write(meta, payload, &mut wire).unwrap();
    for chunk in wire.chunks(1021) {
        peer.write_all(chunk).await.unwrap();
    }
}

#[tokio::test]
async fn saturated_download_is_isolated_from_other_sessions_on_the_tunnel() {
    timeout(Duration::from_secs(10), async {
        let (client, mut server) = tokio::io::duplex(CHUNK * 4);
        let tunnel = multiplex::Tunnel::new(
            Box::new(client),
            cipher(),
            "alice".into(),
            2,
            Arc::default(),
        );
        let mut slow = tunnel.open(b"slow".to_vec()).unwrap();
        let mut fast = tunnel.open(b"fast".to_vec()).unwrap();
        let data = [0x73; 2048];
        let server = async {
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let mut decoder = WireCodec::new(cipher(), "alice".into());
            let mut slow_id = None;
            let mut fast_id = None;
            for _ in 0..2 {
                let (open, request) = read_non_ack(&mut server, &mut decoder).await;
                assert_eq!(open.kind, OPEN);
                match request.as_ref() {
                    b"slow" => slow_id = Some(open.session),
                    b"fast" => fast_id = Some(open.session),
                    _ => panic!("unexpected session"),
                }
                segment(&mut server, &mut codec, OPEN_REPLY, open.session, 0, b"").await;
            }
            let slow_id = slow_id.unwrap();
            let fast_id = fast_id.unwrap();
            // The slow reader stays idle while we fill its local pipe and queue.
            let frames = multiplex::RECEIVE_QUEUE + multiplex::STREAM_BUFFER / data.len() + 8;
            let (mut rd, mut wr) = tokio::io::split(&mut server);
            let send = async {
                for seq in 1..=frames as u32 {
                    segment(&mut wr, &mut codec, RECEIVE, slow_id, seq, &data).await;
                }
            };
            let read = read_non_ack(&mut rd, &mut decoder);
            let ((), (closed, _)) = tokio::join!(send, read);
            assert_eq!((closed.kind, closed.session), (CLOSE, slow_id));
            segment(&mut server, &mut codec, RECEIVE, fast_id, 1, b"ready").await;
            let mut sent = 0;
            let mut seq = 2;
            while sent < 4 * CHUNK {
                let (send, payload) = read_non_ack(&mut server, &mut decoder).await;
                assert_eq!((send.kind, send.session), (SEND, fast_id));
                sent += payload.len();
                segment(&mut server, &mut codec, RECEIVE, fast_id, seq, &payload).await;
                seq += 1;
            }
        };
        let client = async {
            let mut ready = [0; 5];
            fast.read_exact(&mut ready).await.unwrap();
            assert_eq!(&ready, b"ready");
            let data = vec![0xa5; 4 * CHUNK];
            let (mut read, mut write) = tokio::io::split(fast);
            let upload = async { write.write_all(&data).await.unwrap() };
            let download = async {
                let mut echoed = vec![0; data.len()];
                read.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, data);
            };
            tokio::join!(upload, download);
            let mut remaining = Vec::new();
            slow.read_to_end(&mut remaining).await.unwrap();
            assert!(!remaining.is_empty());
            assert!(remaining.len() <= multiplex::RECEIVE_QUEUE * CHUNK);
            assert!(remaining.iter().all(|&byte| byte == 0x73));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn send_respects_zero_and_exhausted_credit_then_resumes_on_both_update_types() {
    timeout(Duration::from_secs(10), async {
        let (client, server) = tokio::io::duplex(CHUNK * 2);
        let tunnel = multiplex::Tunnel::new(
            Box::new(client),
            cipher(),
            "alice".into(),
            1,
            Arc::default(),
        );
        let mut stream = tunnel.open(Vec::new()).unwrap();
        let (mut reader, mut writer) = tokio::io::split(server);
        let (frames, mut outbound) = tokio::sync::mpsc::channel(8);
        let reader = tokio::spawn(async move {
            let mut codec = WireCodec::new(cipher(), "alice".into());
            loop {
                let frame = read_non_ack(&mut reader, &mut codec).await;
                if frames.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let mut codec = WireCodec::new(cipher(), "alice".into());
        let (open, _) = outbound.recv().await.unwrap();
        assert_eq!(open.kind, OPEN);
        let id = open.session;
        segment(&mut writer, &mut codec, OPEN_REPLY, id, 0, b"").await;
        let mut zero = Metadata::new(RECEIVE, id, 1, 1, 1);
        zero.window = 0;
        write_segment(&mut writer, &mut codec, zero, b"z").await;
        assert_eq!(stream.read_u8().await.unwrap(), b'z');

        let upload = vec![0x42; CHUNK * 2];
        let (mut down, mut up) = tokio::io::split(stream);
        let client = async {
            up.write_all(&upload).await.unwrap();
            // A read must still make progress while the second SEND waits for credit.
            assert_eq!(down.read_u8().await.unwrap(), b'w');
        };
        let server = async {
            let quiet = Duration::from_millis(100);
            assert!(timeout(quiet, outbound.recv()).await.is_err());
            let mut ack = Metadata::new(ACK_REPLY, id, 1, 1, 0);
            ack.window = 1;
            write_segment(&mut writer, &mut codec, ack, b"").await;
            let (first, body) = outbound.recv().await.unwrap();
            assert_eq!((first.kind, first.seq, first.ack), (SEND, 1, 2));
            assert_eq!(body.as_ref(), &upload[..CHUNK]);

            // A stale acknowledgment must not increase available credit.
            let stale = Metadata::new(ACK_REPLY, id, 1, 0, 0);
            write_segment(&mut writer, &mut codec, stale, b"").await;
            assert!(timeout(quiet, outbound.recv()).await.is_err());
            let mut resume = Metadata::new(RECEIVE, id, 2, 2, 1);
            resume.window = 1;
            write_segment(&mut writer, &mut codec, resume, b"w").await;
            let (second, body) = outbound.recv().await.unwrap();
            assert_eq!((second.kind, second.seq), (SEND, 2));
            assert_eq!(body.as_ref(), &upload[CHUNK..]);
        };
        tokio::join!(client, server);
        reader.abort();
    })
    .await
    .unwrap();
}

async fn read_non_ack(
    peer: &mut (impl AsyncRead + Unpin),
    codec: &mut WireCodec,
) -> (Metadata, Bytes) {
    loop {
        let frame = multiplex::read_frame(peer, codec).await.unwrap();
        if frame.0.kind != ACK {
            return frame;
        }
    }
}

#[tokio::test]
async fn tcp_segment_round_trip_through_http_dialer() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let registry = OutboundRegistry::from_configs(&[
            config(9876, "TCP", "secret", Some("hop")),
            OutboundConfig::Http {
                headers: Default::default(),
                name: "hop".into(),
                server: "127.0.0.1".into(),
                port,
                username: None,
                password: None,
                tls: None,
                dialer_proxy: None,
            },
        ])
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(peer.read_u8().await.unwrap());
            }
            assert!(header.starts_with(b"CONNECT 127.0.0.1:9876 HTTP/1.1\r\n"));
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (first, payload) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
            assert_eq!(first.kind, OPEN);
            assert_eq!(first.seq, 0);
            assert_eq!(payload, SOCKS_CONNECT);
            segment(&mut peer, &mut codec, OPEN_REPLY, first.session, 0, b"").await;
            segment(&mut peer, &mut codec, RECEIVE, first.session, 1, SOCKS_OK).await;
            let mut received = 0;
            let mut sequence = 2;
            while received < 100_000 {
                let (meta, data) = read_non_ack(&mut peer, &mut codec).await;
                assert_eq!(meta.session, first.session);
                assert_eq!(meta.kind, SEND);
                assert!(data.iter().all(|&b| b == 0xd3));
                received += data.len();
                segment(
                    &mut peer,
                    &mut codec,
                    RECEIVE,
                    first.session,
                    sequence,
                    &data,
                )
                .await;
                sequence += 1;
            }
            segment(&mut peer, &mut codec, CLOSE, first.session, sequence, b"").await;
            assert_eq!(
                read_non_ack(&mut peer, &mut codec).await.0.kind,
                CLOSE_REPLY
            );
        });
        let mut stream = registry
            .resolve("mieru")
            .unwrap()
            .dial_tcp(&target())
            .await
            .unwrap();
        let input = vec![0xd3; 100_000];
        stream.write_all(&input).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(input, output);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_rejects_wrong_password() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let registry = OutboundRegistry::from_configs(&[config(port, "", "wrong", None)]).unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            assert!(multiplex::read_frame(&mut peer, &mut codec).await.is_err());
        });
        assert!(registry
            .resolve("mieru")
            .unwrap()
            .dial_tcp(&target())
            .await
            .is_err());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_negotiates_socks_greeting_when_required_and_replaces_failed_reuse() {
    timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(listener.local_addr().unwrap().port(), "TCP", "secret", None);
        let OutboundConfig::Mieru { multiplexing, .. } = &mut config else {
            unreachable!()
        };
        *multiplexing = Some("MULTIPLEXING_LOW".into());
        let registry = OutboundRegistry::from_configs(&[config]).unwrap();
        let server = async {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (meta, data) = multiplex::read_frame(&mut first, &mut codec).await.unwrap();
            assert_eq!(meta.kind, OPEN);
            assert_eq!(data, SOCKS_CONNECT);
            drop(first);

            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let first_id = greeted_session(&mut peer, &mut codec).await;
            loop {
                let (meta, data) = read_non_ack(&mut peer, &mut codec).await;
                if meta.kind == CLOSE {
                    assert_eq!(meta.session, first_id);
                    segment(&mut peer, &mut codec, CLOSE_REPLY, meta.session, 2, b"").await;
                    continue;
                }
                assert_eq!(meta.kind, OPEN);
                assert_ne!(meta.session, first_id);
                assert_eq!(data, b"\x05\x01\x00".as_slice());
                break;
            }
            // Keep the old socket open without answering the cached session.
            let (mut replacement, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            greeted_session(&mut replacement, &mut codec).await;
            drop(peer);
        };
        let client = async {
            let proxy = registry.resolve("mieru").unwrap();
            let first = proxy.dial_tcp(&target()).await.unwrap();
            let second = proxy.dial_tcp(&target()).await.unwrap();
            drop((first, second));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

async fn greeted_session(peer: &mut tokio::net::TcpStream, codec: &mut WireCodec) -> u32 {
    let (meta, payload) = read_non_ack(peer, codec).await;
    assert_eq!(meta.kind, OPEN);
    assert_eq!(payload, b"\x05\x01\x00".as_slice());
    segment(peer, codec, OPEN_REPLY, meta.session, 0, b"\x05\x00").await;
    let (request, data) = read_non_ack(peer, codec).await;
    assert_eq!(
        (request.kind, request.session, request.seq),
        (SEND, meta.session, 1)
    );
    assert_eq!(data, SOCKS_CONNECT);
    assert_eq!(request.ack, 1);
    segment(peer, codec, RECEIVE, meta.session, 1, SOCKS_OK).await;
    meta.session
}

#[tokio::test]
async fn explicit_handshake_modes_keep_the_same_greeting_after_reconnect() {
    for (mode, greeting) in [("HANDSHAKE_NO_WAIT", false), ("HANDSHAKE_STANDARD", true)] {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = config(listener.local_addr().unwrap().port(), "TCP", "secret", None);
            let OutboundConfig::Mieru { handshake_mode, .. } = &mut config else {
                unreachable!()
            };
            *handshake_mode = Some(mode.into());
            let registry = OutboundRegistry::from_configs(&[config]).unwrap();
            let proxy = registry.resolve("mieru").unwrap();
            let server = async {
                for _ in 0..2 {
                    let (mut peer, _) = listener.accept().await.unwrap();
                    let mut codec = WireCodec::new(cipher(), "alice".into());
                    let id = if greeting {
                        greeted_session(&mut peer, &mut codec).await
                    } else {
                        let (meta, data) =
                            multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
                        assert_eq!((meta.kind, data.as_ref()), (OPEN, SOCKS_CONNECT));
                        segment(&mut peer, &mut codec, OPEN_REPLY, meta.session, 0, SOCKS_OK).await;
                        meta.session
                    };
                    segment(&mut peer, &mut codec, CLOSE, id, 2, b"").await;
                    // EOF on the physical connection forces the next connection to redial.
                    peer.shutdown().await.unwrap();
                }
            };
            let client = async {
                for _ in 0..2 {
                    let mut stream = proxy.dial_tcp(&target()).await.unwrap();
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                }
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn download_only_ack_advances_cumulatively_without_consuming_send_sequence() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(listener.local_addr().unwrap().port(), "TCP", "secret", None);
        let registry = OutboundRegistry::from_configs(&[config]).unwrap();
        let proxy = registry.resolve("mieru").unwrap();
        let payload = [0x73; CHUNK];
        let server = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (open, _) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
            let id = open.session;
            segment(&mut peer, &mut codec, OPEN_REPLY, id, 0, b"").await;
            segment(&mut peer, &mut codec, RECEIVE, id, 1, SOCKS_OK).await;
            for (start, count) in [(2, 16), (18, 16), (34, 3)] {
                for seq in start..start + count {
                    segment(&mut peer, &mut codec, RECEIVE, id, seq, &payload).await;
                }
                loop {
                    let (ack, data) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
                    assert_eq!((ack.kind, ack.session, ack.seq), (ACK, id, 0));
                    assert_eq!(ack.window, multiplex::MAX_RECEIVE_WINDOW);
                    assert!(data.is_empty());
                    if ack.ack == start + count {
                        break;
                    }
                    assert!(ack.ack < start + count);
                }
            }
            segment(&mut peer, &mut codec, RECEIVE, id, 37, b"ready").await;
            loop {
                let (meta, data) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
                if meta.kind == SEND {
                    assert_eq!(
                        (meta.seq, meta.ack, data.as_ref()),
                        (1, 38, b"done".as_slice())
                    );
                    break;
                }
                assert_eq!(meta.kind, ACK);
            }
        };
        let client = async {
            let mut stream = proxy.dial_tcp(&target()).await.unwrap();
            let mut output = [0; CHUNK];
            for _ in 0..35 {
                stream.read_exact(&mut output).await.unwrap();
                assert_eq!(output, payload);
            }
            let mut ready = [0; 5];
            stream.read_exact(&mut ready).await.unwrap();
            assert_eq!(&ready, b"ready");
            stream.write_all(b"done").await.unwrap();
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_shares_one_underlay_across_independent_sessions() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(listener.local_addr().unwrap().port(), "TCP", "secret", None);
        let OutboundConfig::Mieru { multiplexing, .. } = &mut config else {
            unreachable!()
        };
        *multiplexing = Some("MULTIPLEXING_LOW".into());
        let registry = OutboundRegistry::from_configs(&[config]).unwrap();
        let proxy = registry.resolve("mieru").unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let mut sessions = Vec::new();
            for _ in 0..2 {
                let (meta, payload) = read_non_ack(&mut peer, &mut codec).await;
                assert_eq!(meta.kind, OPEN);
                assert_eq!(payload, SOCKS_CONNECT);
                sessions.push(meta.session);
                segment(&mut peer, &mut codec, OPEN_REPLY, meta.session, 0, SOCKS_OK).await;
            }
            assert_ne!(sessions[0], sessions[1]);
            for _ in 0..2 {
                let (meta, payload) = read_non_ack(&mut peer, &mut codec).await;
                assert_eq!(meta.kind, SEND);
                segment(&mut peer, &mut codec, RECEIVE, meta.session, 1, &payload).await;
            }
            for id in sessions {
                segment(&mut peer, &mut codec, CLOSE, id, 2, b"").await;
            }
            for _ in 0..2 {
                assert_eq!(
                    read_non_ack(&mut peer, &mut codec).await.0.kind,
                    CLOSE_REPLY
                );
            }
        });
        let mut first = proxy.dial_tcp(&target()).await.unwrap();
        let mut second = proxy.dial_tcp(&target()).await.unwrap();
        first.write_u8(0x11).await.unwrap();
        second.write_u8(0x22).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), 0x11);
        assert_eq!(second.read_u8().await.unwrap(), 0x22);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_spreads_active_sessions_over_six_carriers_then_reuses_them() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(listener.local_addr().unwrap().port(), "TCP", "secret", None);
        let registry = OutboundRegistry::from_configs(&[config]).unwrap();
        let proxy = registry.resolve("mieru").unwrap();
        let (done, finished) = tokio::sync::oneshot::channel();
        let server = async {
            let mut servers = tokio::task::JoinSet::new();
            for carrier in 0..INITIAL_TCP_TUNNELS as u8 {
                let (mut peer, _) = listener.accept().await.unwrap();
                servers.spawn(async move {
                    let mut codec = WireCodec::new(cipher(), "alice".into());
                    while let Ok((meta, payload)) =
                        multiplex::read_frame(&mut peer, &mut codec).await
                    {
                        match meta.kind {
                            OPEN => {
                                assert_eq!(payload, SOCKS_CONNECT);
                                segment(
                                    &mut peer,
                                    &mut codec,
                                    OPEN_REPLY,
                                    meta.session,
                                    0,
                                    SOCKS_OK,
                                )
                                .await;
                                segment(
                                    &mut peer,
                                    &mut codec,
                                    RECEIVE,
                                    meta.session,
                                    1,
                                    &[carrier],
                                )
                                .await;
                            }
                            SEND => {
                                segment(&mut peer, &mut codec, RECEIVE, meta.session, 2, &payload)
                                    .await;
                            }
                            ACK | CLOSE => {}
                            _ => panic!("unexpected Mieru frame {}", meta.kind),
                        }
                    }
                });
            }
            tokio::select! {
                _ = finished => {},
                _ = listener.accept() => panic!("opened an extra Mieru carrier before reusing the first six"),
                result = servers.join_next() => panic!("Mieru carrier stopped: {result:?}"),
            }
        };
        let client = async {
            let connect = || async {
                let mut stream = proxy.dial_tcp(&target()).await.unwrap();
                let carrier = stream.read_u8().await.unwrap();
                (carrier, stream)
            };
            let mut sessions = Vec::new();
            for _ in 0..=INITIAL_TCP_TUNNELS {
                sessions.push(connect().await);
            }
            let mut carriers: Vec<_> = sessions.iter().map(|(id, _)| *id).collect();
            carriers.sort_unstable();
            carriers.dedup();
            assert_eq!(carriers, (0..INITIAL_TCP_TUNNELS as u8).collect::<Vec<_>>());
            futures_util::future::join_all(sessions.iter_mut().map(
                |(carrier, stream)| async move {
                    stream.write_u8(*carrier).await.unwrap();
                    assert_eq!(stream.read_u8().await.unwrap(), *carrier);
                },
            ))
            .await;
            done.send(()).unwrap();
            sessions
        };
        let ((), _sessions) = tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_coalesces_thirty_five_cold_sessions_onto_at_most_ten_tunnels() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = OutboundRegistry::from_configs(&[config(addr.port(), "TCP", "secret", None)])
            .unwrap();
        let proxy = registry.resolve("mieru").unwrap();
        let (done, mut finished) = tokio::sync::oneshot::channel();
        let server = async {
            let mut workers = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    result = &mut finished => { result.unwrap(); break; }
                    result = listener.accept() => {
                        let (mut peer, _) = result.unwrap();
                        workers.spawn(async move {
                            let mut codec = WireCodec::new(cipher(), "alice".into());
                            let mut sessions = 0;
                            while let Ok((meta, data)) = multiplex::read_frame(&mut peer, &mut codec).await {
                                match meta.kind {
                                    OPEN => {
                                        sessions += 1;
                                        assert!(sessions <= 4);
                                        assert_eq!(data, SOCKS_CONNECT);
                                        segment(&mut peer, &mut codec, OPEN_REPLY, meta.session, 0, SOCKS_OK).await;
                                    }
                                    SEND => segment(&mut peer, &mut codec, RECEIVE, meta.session, meta.seq, &data).await,
                                    ACK => {}
                                    _ => panic!("unexpected Mieru frame {}", meta.kind),
                                }
                            }
                        });
                    }
                    result = workers.join_next(), if !workers.is_empty() => panic!("Mieru underlay stopped: {result:?}"),
                }
            }
            assert!((9..=10).contains(&workers.len()), "{} TCP tunnels", workers.len());
        };
        let client = async {
            let connect = || async { proxy.dial_tcp(&target()).await.unwrap() };
            let mut streams = futures_util::future::join_all((0..35).map(|_| connect())).await;
            futures_util::future::join_all(streams.iter_mut().enumerate().map(|(index, stream)| async move {
                let data = [index as u8; 1024];
                stream.write_all(&data).await.unwrap();
                let mut echo = [0; 1024];
                stream.read_exact(&mut echo).await.unwrap();
                assert_eq!(echo, data);
            })).await;
            done.send(()).unwrap();
            streams
        };
        let ((), _streams) = tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_probes_standard_greeting_once_for_twelve_cold_callers() {
    timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(4), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outbound = Mieru::new(
            Endpoint { target: TargetAddr::Ip(addr), dialer: None, interface: None, dns: None },
            &config(addr.port(), "TCP", "secret", None),
        ).unwrap();
        let (done, mut finished) = oneshot::channel();
        let server = async {
            let (mut silent, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (open, data) = read_non_ack(&mut silent, &mut codec).await;
            assert_eq!((open.kind, data.as_ref()), (OPEN, SOCKS_CONNECT));
            // Force exactly one real SOCKS timeout, keeping the TCP connection alive.
            assert!(timeout(Duration::from_millis(100), listener.accept()).await.is_err());

            let mut carriers = tokio::task::JoinSet::new();
            let mut accepted = 0;
            loop {
                tokio::select! {
                    result = &mut finished => { result.unwrap(); break; }
                    result = listener.accept() => {
                        let (mut peer, _) = result.unwrap();
                        accepted += 1;
                        assert!(accepted <= 3, "too many greeting tunnels");
                        carriers.spawn(async move {
                            let mut codec = WireCodec::new(cipher(), "alice".into());
                            let mut count = 0;
                            while let Ok((meta, data)) = multiplex::read_frame(&mut peer, &mut codec).await {
                                match meta.kind {
                                    OPEN => {
                                        count += 1;
                                        assert!(count <= 4);
                                        assert_eq!(data.as_ref(), b"\x05\x01\x00");
                                        segment(&mut peer, &mut codec, OPEN_REPLY, meta.session, 0, b"\x05\x00").await;
                                    }
                                    SEND if meta.seq == 1 => {
                                        assert_eq!(data, SOCKS_CONNECT);
                                        segment(&mut peer, &mut codec, RECEIVE, meta.session, 1, SOCKS_OK).await;
                                    }
                                    SEND => segment(&mut peer, &mut codec, RECEIVE, meta.session, meta.seq, &data).await,
                                    ACK => {}
                                    _ => panic!("unexpected Mieru frame {}", meta.kind),
                                }
                            }
                        });
                    }
                    result = carriers.join_next(), if !carriers.is_empty() => panic!("Mieru carrier stopped: {result:?}"),
                }
            }
            assert_eq!(accepted, 3);
        };
        let client = async {
            let target = target();
            let connects = (0..12).map(|_| outbound.connect(&target));
            let streams: Vec<_> = futures_util::future::join_all(connects).await.into_iter().map(Result::unwrap).collect();
            done.send(()).unwrap();
            streams
        };
        let (_server, _client) = tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_retires_stale_tunnel_and_coalesces_replacements() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = config(addr.port(), "TCP", "secret", None);
        let OutboundConfig::Mieru { multiplexing, .. } = &mut config else {
            unreachable!()
        };
        *multiplexing = Some("MULTIPLEXING_LOW".into());
        let outbound = Mieru::new(
            Endpoint {
                target: TargetAddr::Ip(addr),
                dialer: None,
                interface: None,
                dns: None,
            },
            &config,
        )
        .unwrap();

        let (cached_tx, cached_rx) = oneshot::channel();
        let (done, mut finished) = oneshot::channel();
        let server = async {
            let (mut stale, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (open, _) = read_non_ack(&mut stale, &mut codec).await;
            segment(
                &mut stale,
                &mut codec,
                OPEN_REPLY,
                open.session,
                0,
                SOCKS_OK,
            )
            .await;

            let cached: Arc<Tunnel> = cached_rx.await.unwrap();
            let (close, _) = read_non_ack(&mut stale, &mut codec).await;
            assert_eq!((close.kind, close.session), (CLOSE, open.session));
            let (first, _) = read_non_ack(&mut stale, &mut codec).await;
            let (second, _) = read_non_ack(&mut stale, &mut codec).await;
            assert_eq!((first.kind, second.kind), (OPEN, OPEN));
            // End just the opening sessions, keeping the stale underlay connected.
            segment(&mut stale, &mut codec, CLOSE_REPLY, first.session, 0, b"").await;
            segment(&mut stale, &mut codec, CLOSE_REPLY, second.session, 0, b"").await;

            let (mut replacement, _) = listener.accept().await.unwrap();
            assert!(cached.reusable_load(Instant::now()).is_none());
            assert!(cached.open(Vec::new()).is_none());
            let mut codec = WireCodec::new(cipher(), "alice".into());
            for _ in 0..2 {
                let (open, data) = read_non_ack(&mut replacement, &mut codec).await;
                assert_eq!((open.kind, data.as_ref()), (OPEN, SOCKS_CONNECT));
                segment(
                    &mut replacement,
                    &mut codec,
                    OPEN_REPLY,
                    open.session,
                    0,
                    SOCKS_OK,
                )
                .await;
                segment(
                    &mut replacement,
                    &mut codec,
                    RECEIVE,
                    open.session,
                    1,
                    b"fresh",
                )
                .await;
            }
            tokio::select! {
                result = &mut finished => result.unwrap(),
                _ = listener.accept() => panic!("unexpected extra replacement tunnel"),
            }
        };
        let client = async {
            let target = target();
            let warm = outbound.connect(&target).await.unwrap();
            let cached = outbound.pool.lock().unwrap().tunnels[0].0.clone();
            cached_tx.send(cached.clone()).ok().unwrap();
            drop(warm);
            while cached.reusable_load(Instant::now()) != Some(0) {
                tokio::task::yield_now().await;
            }
            let reconnect = || async {
                let mut stream = outbound.connect(&target).await.unwrap();
                let mut fresh = [0; 5];
                stream.read_exact(&mut fresh).await.unwrap();
                assert_eq!(&fresh, b"fresh");
                stream
            };
            let streams = tokio::join!(reconnect(), reconnect());
            done.send(()).unwrap();
            streams
        };
        let (_server, _streams) = tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_probe_releases_reservations_and_greeting_waiters() {
    let outbound = Mieru::new(
        Endpoint {
            target: TargetAddr::Ip(([127, 0, 0, 1], 1).into()),
            dialer: None,
            interface: None,
            dns: None,
        },
        &config(1, "TCP", "secret", None),
    )
    .unwrap();
    let Allocation::Dial(probe, None) = outbound.allocate(SOCKS_CONNECT, Instant::now()) else {
        panic!("expected a greeting probe");
    };
    let mut reservations = Vec::new();
    for _ in 1..outbound.sessions {
        let Allocation::Wait(waiter) = outbound.allocate(SOCKS_CONNECT, Instant::now()) else {
            panic!("expected a reserved session");
        };
        reservations.push(waiter);
    }
    let Allocation::AwaitGreeting(mut greeting) = outbound.allocate(SOCKS_CONNECT, Instant::now())
    else {
        panic!("expected to wait for greeting detection");
    };
    drop(probe);
    assert!(greeting.changed().await.is_err());
    for reservation in reservations {
        assert!(reservation.await.is_err());
    }
    assert!(matches!(
        outbound.allocate(SOCKS_CONNECT, Instant::now()),
        Allocation::Dial(_, None)
    ));
}

#[tokio::test]
async fn failed_probe_delivers_its_error_to_all_waiters() {
    let outbound = Mieru::new(
        Endpoint {
            target: TargetAddr::Ip(([127, 0, 0, 1], 1).into()),
            dialer: None,
            interface: None,
            dns: None,
        },
        &config(1, "TCP", "secret", None),
    )
    .unwrap();
    let request = SOCKS_CONNECT;
    let Allocation::Dial(probe, None) = outbound.allocate(request, Instant::now()) else {
        panic!("expected a greeting probe");
    };
    let reservations: Vec<_> = (1..outbound.sessions)
        .map(|_| {
            let Allocation::Wait(waiter) = outbound.allocate(request, Instant::now()) else {
                panic!("expected a reservation");
            };
            waiter
        })
        .collect();
    let Allocation::AwaitGreeting(mut greeting) = outbound.allocate(request, Instant::now()) else {
        panic!("expected to wait for greeting detection");
    };
    probe.complete(&Err(io::Error::from(io::ErrorKind::TimedOut).into()));
    greeting.changed().await.unwrap();
    assert!(matches!(
        &*greeting.borrow(),
        Some(Err(CoreError::Io(err))) if err.kind() == io::ErrorKind::TimedOut
    ));
    for reservation in reservations {
        assert!(matches!(
            reservation.await.unwrap(),
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::TimedOut
        ));
    }
    assert!(outbound.pool.lock().unwrap().pending.is_empty());
}

#[tokio::test]
async fn slow_tcp_consumer_closes_and_reopens_credit_without_losing_data() {
    timeout(Duration::from_secs(10), async {
        let (client, mut peer) = tokio::io::duplex(128 * 1024);
        let tunnel = multiplex::Tunnel::new(
            Box::new(client),
            cipher(),
            "alice".into(),
            1,
            Arc::default(),
        );
        let mut stream = tunnel.open(Vec::new()).unwrap();
        let mut codec = WireCodec::new(cipher(), "alice".into());
        let (open, _) = read_non_ack(&mut peer, &mut codec).await;
        let id = open.session;
        segment(&mut peer, &mut codec, OPEN_REPLY, id, 0, b"").await;
        let (ack, _) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
        assert_eq!((ack.ack, ack.window), (1, multiplex::MAX_RECEIVE_WINDOW));

        let frame_len = 1024;
        let pipe_frames = multiplex::STREAM_BUFFER / frame_len;
        let frames = pipe_frames + multiplex::RECEIVE_QUEUE;
        let mut next = 1;
        let mut credit = ack;
        while next <= frames as u32 {
            let limit = (credit.ack + u32::from(credit.window)).min(frames as u32 + 1);
            while next < limit {
                segment(
                    &mut peer,
                    &mut codec,
                    RECEIVE,
                    id,
                    next,
                    &[(next % 251) as u8; 1024],
                )
                .await;
                next += 1;
            }
            let (ack, _) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
            assert_eq!(ack.kind, ACK);
            assert!(ack.ack >= credit.ack && ack.ack <= next);
            assert!(ack.window <= multiplex::MAX_RECEIVE_WINDOW);
            assert!(
                usize::from(ack.window)
                    <= multiplex::RECEIVE_QUEUE
                        .saturating_sub((ack.ack as usize - 1).saturating_sub(pipe_frames))
            );
            credit = ack;
        }
        while (credit.ack, credit.window) != (next, 0) {
            (credit, _) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
            assert_eq!(credit.kind, ACK);
        }

        let server = async {
            loop {
                let (ack, _) = multiplex::read_frame(&mut peer, &mut codec).await.unwrap();
                assert_eq!((ack.kind, ack.ack), (ACK, next));
                if ack.window >= 512 {
                    break;
                }
            }
            segment(&mut peer, &mut codec, RECEIVE, id, next, b"resumed").await;
        };
        let client = async {
            let mut output = [0; 1024];
            for seq in 1..next {
                stream.read_exact(&mut output).await.unwrap();
                assert_eq!(output, [(seq % 251) as u8; 1024]);
            }
            let mut resumed = [0; 7];
            stream.read_exact(&mut resumed).await.unwrap();
            assert_eq!(&resumed, b"resumed");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_evicts_an_expired_idle_tunnel_before_reusing_it() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outbound = Mieru::new(
            Endpoint {
                target: TargetAddr::Ip(addr),
                dialer: None,
                interface: None,
                dns: None,
            },
            &config(addr.port(), "TCP", "secret", None),
        )
        .unwrap();
        let server = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (open, _) = read_non_ack(&mut peer, &mut codec).await;
            segment(&mut peer, &mut codec, OPEN_REPLY, open.session, 0, SOCKS_OK).await;
            let (close, _) = read_non_ack(&mut peer, &mut codec).await;
            assert_eq!((close.kind, close.session), (CLOSE, open.session));
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );

            let (mut peer, _) = listener.accept().await.unwrap();
            let mut codec = WireCodec::new(cipher(), "alice".into());
            let (open, _) = read_non_ack(&mut peer, &mut codec).await;
            segment(&mut peer, &mut codec, OPEN_REPLY, open.session, 0, SOCKS_OK).await;
            segment(&mut peer, &mut codec, RECEIVE, open.session, 1, b"fresh").await;
        };
        let client = async {
            let stream = outbound.connect(&target()).await.unwrap();
            let cached = outbound.pool.lock().unwrap().tunnels[0].0.clone();
            assert_eq!(
                cached.reusable_load(Instant::now() + TUNNEL_IDLE_TTL),
                Some(1)
            );
            drop(stream);
            while cached.reusable_load(Instant::now()) != Some(0) {
                tokio::task::yield_now().await;
            }
            let now = Instant::now();
            assert_eq!(cached.reusable_load(now), Some(0));
            assert!(matches!(
                outbound.allocate(SOCKS_CONNECT, now + TUNNEL_IDLE_TTL),
                Allocation::Dial(_, Some(false))
            ));
            assert!(outbound.pool.lock().unwrap().tunnels.is_empty());
            drop(cached);
            let mut stream = outbound.connect(&target()).await.unwrap();
            let mut fresh = [0; 5];
            stream.read_exact(&mut fresh).await.unwrap();
            assert_eq!(&fresh, b"fresh");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[test]
fn fast_xchacha_matches_reference_xchacha20poly1305_across_nonce_carry() {
    use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};

    let key = [0x37u8; 32];
    let fast = MieruCipher { key };
    let reference = XChaCha20Poly1305::new((&key).into());
    let mut nonce = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    ];
    let plain = b"Mieru AVX2 HChaCha20 + ring ChaCha20-Poly1305 compatibility test payload";
    let mut codec_send = WireCodec::new(fast.clone(), "alice".into());
    let mut codec_recv = WireCodec::new(fast.clone(), "alice".into());

    for _ in 0..4 {
        let mut fast_wire = Vec::new();
        seal(&fast, &nonce, plain, &mut fast_wire).unwrap();

        let mut ref_wire = plain.to_vec();
        let tag = reference
            .encrypt_in_place_detached((&nonce).into(), b"", &mut ref_wire)
            .unwrap();
        ref_wire.extend_from_slice(&tag);
        assert_eq!(fast_wire, ref_wire);

        open(&fast, &nonce, &mut fast_wire).unwrap();
        assert_eq!(&fast_wire[..plain.len()], plain);

        // Exercise cached subkey invalidation when nonce[16..24] carries into nonce[..16].
        let k1 = WireCodec::cached_key(&codec_send.cipher, &mut codec_send.send_key, &nonce);
        let mut cached_wire = Vec::new();
        seal_with_key(k1, &nonce, plain, &mut cached_wire).unwrap();
        assert_eq!(cached_wire, ref_wire);

        let k2 = WireCodec::cached_key(&codec_recv.cipher, &mut codec_recv.recv_key, &nonce);
        open_with_key(k2, &nonce, &mut cached_wire).unwrap();
        assert_eq!(&cached_wire[..plain.len()], plain);

        advance_nonce(&mut nonce).unwrap();
    }
}
