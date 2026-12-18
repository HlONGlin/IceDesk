use std::time::Duration;

use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    config::{OutboundConfig, TlsConfig, TransportConfig},
    outbound::{
        tests::{bytes_from_hex, tls_acceptor},
        tls::tls_provider,
        OutboundRegistry,
    },
    traits::OutboundResolver,
    types::TargetAddr,
};

use super::*;
use boringtun::x25519::{PublicKey, StaticSecret};

const SERVER_SECRET: [u8; 32] = [0x36; 32];
const SHORT_ID: [u8; 8] = [0xab, 0x1c, 0x24, 0, 0, 0, 0, 0];
const UUID: [u8; 16] = [
    0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn take_u16(data: &mut &[u8]) -> u16 {
    let (head, tail) = data.split_at(2);
    *data = tail;
    u16::from_be_bytes(head.try_into().unwrap())
}

fn take_vector<'a>(data: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (value, next) = data.split_at(len);
    *data = next;
    value
}

fn server_decode(hello: &[u8]) -> Option<[u8; 32]> {
    let random: &[u8; 32] = hello[6..38].try_into().unwrap();
    assert_eq!(hello[38], 32);
    let mut fields = &hello[71..];
    let suites_len = usize::from(take_u16(&mut fields));
    assert_eq!(
        &take_vector(&mut fields, suites_len)[..6],
        &[0x13, 1, 0x13, 2, 0x13, 3]
    );
    let compression_len = usize::from(fields[0]);
    fields = &fields[1 + compression_len..];
    assert_eq!(usize::from(take_u16(&mut fields)), fields.len());
    let mut client_key = None;
    let mut saw_sni = false;
    let mut saw_tls13 = false;
    let mut saw_alpn = false;
    while !fields.is_empty() {
        let kind = take_u16(&mut fields);
        let len = usize::from(take_u16(&mut fields));
        let mut field = take_vector(&mut fields, len);
        match kind {
            0 => saw_sni = field.ends_with(b"proxy.test"),
            16 => saw_alpn = field.windows(2).any(|bytes| bytes == b"h2"),
            43 => saw_tls13 = field == [2, 3, 4],
            51 => {
                assert_eq!(usize::from(take_u16(&mut field)), field.len());
                let first_group = take_u16(&mut field);
                if first_group == 0x11ec {
                    assert_eq!(take_u16(&mut field), 1216);
                    let hybrid = take_vector(&mut field, 1216);
                    assert_eq!(take_u16(&mut field), 29);
                    assert_eq!(take_u16(&mut field), 32);
                    assert_eq!(&hybrid[1184..], field);
                    client_key = Some(PublicKey::from(<[u8; 32]>::try_from(field).unwrap()));
                } else {
                    assert_eq!(first_group, 29);
                    assert_eq!(take_u16(&mut field), 32);
                    assert_eq!(field.len(), 32);
                    client_key = Some(PublicKey::from(<[u8; 32]>::try_from(field).unwrap()));
                }
            }
            _ => {}
        }
    }
    assert!(saw_sni && saw_alpn && saw_tls13);
    let shared = StaticSecret::from(SERVER_SECRET).diffie_hellman(&client_key.unwrap());
    let mut auth = [0; 32];
    Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut auth)
        .unwrap();
    let mut aad = hello.to_vec();
    let mut sid: [u8; 32] = aad[39..71].try_into().unwrap();
    aad[39..71].fill(0);
    let nonce = Nonce::assume_unique_for_key(random[20..32].try_into().unwrap());
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &auth).unwrap());
    let plaintext = key.open_in_place(nonce, Aad::from(aad), &mut sid).ok()?;
    assert_eq!(plaintext[3], 0);
    let timestamp = u32::from_be_bytes(plaintext[4..8].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    assert!(timestamp.abs_diff(now) < 10);
    (plaintext[8..] == SHORT_ID).then_some(auth)
}

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut value = vec![tag];
    if contents.len() < 128 {
        value.push(contents.len() as u8);
    } else {
        assert!(contents.len() < 256);
        value.extend_from_slice(&[0x81, contents.len() as u8]);
    }
    value.extend_from_slice(contents);
    value
}

fn certificate(auth: &[u8; 32], tamper: bool) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signing = Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap();
    let pub_key = signing.public_key().as_ref();
    let mut tbs =
        bytes_from_hex("a003020102020101300506032b657030123110300e06035504030c075245414c495459");
    tbs.extend_from_slice(b"\x30\x1e\x17\x0d240101000000Z\x17\x0d491231235959Z");
    tbs.extend(bytes_from_hex("30123110300e06035504030c075245414c495459"));
    tbs.extend_from_slice(ED25519_SPKI_PREFIX);
    tbs.extend_from_slice(pub_key);
    let mut cert = der(0x30, &tbs);
    cert.extend_from_slice(b"\x30\x05\x06\x03\x2b\x65\x70");
    let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, auth), pub_key);
    cert.extend_from_slice(&[3, 65, 0]);
    cert.extend_from_slice(signature.as_ref());
    if tamper {
        *cert.last_mut().unwrap() ^= 1;
    }
    (
        CertificateDer::from(der(0x30, &cert)),
        PrivatePkcs8KeyDer::from(private.as_ref().to_vec()).into(),
    )
}

async fn accept_reality(
    mut stream: TcpStream,
    tamper: bool,
    hybrid: bool,
) -> io::Result<Option<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let mut wire = header.to_vec();
    wire.resize(
        5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
        0,
    );
    stream.read_exact(&mut wire[5..]).await?;
    let Some(auth) = server_decode(&wire[5..]) else {
        return Ok(None);
    };
    let (cert, key) = certificate(&auth, tamper);
    let mut provider = (*tls_provider()).clone();
    if hybrid {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let (read, write) = stream.into_split();
    let io = tokio::io::join(std::io::Cursor::new(wire).chain(read), write);
    Ok(Some(TlsAcceptor::from(Arc::new(tls)).accept(io).await?))
}

async fn mock_server(stream: TcpStream, tamper: bool, vision: bool) -> io::Result<bool> {
    let Some(mut tunnel) = accept_reality(stream, tamper, vision).await? else {
        return Ok(false);
    };
    let mut expected = vec![0];
    expected.extend_from_slice(&UUID);
    if vision {
        expected.extend_from_slice(b"\x12\x0a\x10xtls-rprx-vision");
    } else {
        expected.push(0);
    }
    expected.extend_from_slice(b"\x01\x1f\x90\x02\x09dest.test");
    let mut header = vec![0; expected.len()];
    tunnel.read_exact(&mut header).await?;
    assert_eq!(header, expected);
    let mut response = vec![0, 0];
    if vision {
        response.extend_from_slice(&UUID);
        response.extend_from_slice(&[1, 0, 4, 0, 0]);
    }
    response.extend_from_slice(b"pong");
    tunnel.write_all(&response).await?;
    tunnel.flush().await?;
    if vision {
        let mut uuid = [0; 16];
        tunnel.read_exact(&mut uuid).await?;
        assert_eq!(uuid, UUID);
        assert_eq!(tunnel.read_u8().await?, 1);
        assert_eq!(tunnel.read_u16().await?, 4);
        let pad = usize::from(tunnel.read_u16().await?);
        let mut ping = vec![0; 4 + pad];
        tunnel.read_exact(&mut ping).await?;
        assert_eq!(&ping[..4], b"ping");
        return Ok(true);
    }
    let mut ping = [0; 4];
    tunnel.read_exact(&mut ping).await?;
    assert_eq!(&ping, b"ping");
    Ok(true)
}

fn config(port: u16, wrong_key: bool, wrong_id: bool, vision: bool) -> OutboundConfig {
    let secret = StaticSecret::from(if wrong_key { [7; 32] } else { SERVER_SECRET });
    let key = URL_SAFE_NO_PAD.encode(PublicKey::from(&secret).as_bytes());
    OutboundConfig::Vless {
        encryption: None,
        packet_encoding: None,
        smux: None,
        name: "reality".into(),
        server: "127.0.0.1".into(),
        port,
        uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
        flow: vision.then(|| "xtls-rprx-vision".into()),
        tls: Some(TlsConfig {
            server_name: Some("proxy.test".into()),
            skip_cert_verify: true,
            alpn: vec![],
            reality: Some(RealityConfig {
                public_key: key,
                short_id: if wrong_id { "ab1c25" } else { "ab1c24" }.into(),
                ..RealityConfig::default()
            }),
            ..TlsConfig::default()
        }),
        transport: None,
        dialer_proxy: None,
    }
}

async fn exchange(wrong_key: bool, wrong_id: bool, tamper: bool, vision: bool) {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let result = mock_server(listener.accept().await.unwrap().0, tamper, vision).await;
            if wrong_key || wrong_id {
                assert!(matches!(result, Ok(false)));
                // This mock closes on invalid credentials, so the first EOF gets one retry.
                assert!(
                    !mock_server(listener.accept().await.unwrap().0, false, vision)
                        .await
                        .unwrap()
                );
            }
            result
        };
        let registry =
            OutboundRegistry::from_configs(&[config(port, wrong_key, wrong_id, vision)]).unwrap();
        let proxy = registry.resolve("reality").unwrap();
        let client = async {
            let result = proxy
                .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
                .await;
            match (wrong_key || wrong_id, tamper, result) {
                (false, false, Ok(mut tunnel)) => {
                    tunnel.write_all(b"ping").await.unwrap();
                    tunnel.flush().await.unwrap();
                    let mut pong = [0; 4];
                    tunnel.read_exact(&mut pong).await.unwrap();
                    assert_eq!(&pong, b"pong");
                }
                (true, false, Err(CoreError::Io(error))) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                }
                (false, true, Err(CoreError::Tls(_))) => {}
                (_, _, Err(error)) => panic!("REALITY exchange failed: {error}"),
                (_, _, Ok(_)) => panic!("REALITY accepted invalid credentials"),
            }
        };
        let (result, ()) = tokio::join!(server, client);
        if tamper {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), !(wrong_key || wrong_id));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_reality_authenticates_and_round_trips_application_data() {
    exchange(false, false, false, false).await;
}

#[tokio::test]
async fn direct_reality_retries_eof_before_application_data() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let registry =
            OutboundRegistry::from_configs(&[config(port, false, false, false)]).unwrap();
        let proxy = registry.resolve("reality").unwrap();
        let server = async {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut record = [0; 5];
            first.read_exact(&mut record).await.unwrap();
            let mut hello = vec![0; usize::from(u16::from_be_bytes([record[3], record[4]]))];
            first.read_exact(&mut hello).await.unwrap();
            assert!(server_decode(&hello).is_some());
            drop(first);
            assert!(
                mock_server(listener.accept().await.unwrap().0, false, false)
                    .await
                    .unwrap()
            );
        };
        let client = async {
            let mut stream = proxy
                .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
                .await
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_vision_runs_over_reality() {
    exchange(false, false, false, true).await;
}

#[tokio::test]
async fn vless_xhttp_negotiates_h2_over_authenticated_reality() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut profile = config(listener.local_addr().unwrap().port(), false, false, false);
        let OutboundConfig::Vless { transport, .. } = &mut profile else {
            unreachable!()
        };
        *transport = Some(TransportConfig::Xhttp {
            headers: Default::default(),
            no_grpc_header: false,
            sc_max_each_post_bytes: None,
            sc_min_posts_interval_ms: None,
            x_padding_bytes: None,
            path: "/reality".into(),
            host: None,
            mode: Some("auto".into()),
        });
        let proxy = OutboundRegistry::from_configs(&[profile])
            .unwrap()
            .resolve("reality")
            .unwrap();
        let (consumed, response_read) = tokio::sync::oneshot::channel();
        let server = async {
            let stream = accept_reality(listener.accept().await.unwrap().0, false, true)
                .await
                .unwrap()
                .unwrap();
            let mut h2 = h2::server::handshake(stream).await.unwrap();
            let (request, mut respond) = h2.accept().await.unwrap().unwrap();
            assert_eq!(request.uri(), "https://proxy.test/reality/");
            let driver = tokio::spawn(async move {
                tokio::select! {
                    result = response_read => result.unwrap(),
                    event = h2.accept() => panic!("unexpected REALITY H2 event during exchange: {event:?}"),
                }
            });
            let mut body = request.into_body();
            let mut wire = Vec::new();
            while let Some(data) = body.data().await {
                wire.extend_from_slice(&data.unwrap());
            }
            let mut expected = vec![0];
            expected.extend_from_slice(&UUID);
            expected.extend_from_slice(b"\0\x01\x1f\x90\x02\x09dest.testping");
            assert_eq!(wire, expected);
            respond
                .send_response(http::Response::new(()), false)
                .unwrap()
                .send_data(bytes::Bytes::from_static(b"\0\0pong"), true)
                .unwrap();
            driver.await.unwrap();
        };
        let client = async {
            let mut stream = proxy
                .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
                .await
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
            consumed.send(()).unwrap();
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_vision_config_uses_xudp_over_reality() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registry = OutboundRegistry::from_configs(&[config(
            listener.local_addr().unwrap().port(),
            false,
            false,
            true,
        )])
        .unwrap();
        let proxy = registry.resolve("reality").unwrap();
        let server = async {
            let mut tunnel = accept_reality(listener.accept().await.unwrap().0, false, true)
                .await
                .unwrap()
                .unwrap();
            let mut expected = vec![0];
            expected.extend_from_slice(&UUID);
            expected.extend_from_slice(b"\x12\x0a\x10xtls-rprx-vision\x03");
            let mut wire = vec![0; expected.len()];
            tunnel.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, expected);
            let mut marker = [0; 16];
            tunnel.read_exact(&mut marker).await.unwrap();
            assert_eq!(marker, UUID);
            assert!(tunnel.read_u8().await.unwrap() <= 1);
            let len = usize::from(tunnel.read_u16().await.unwrap());
            let padding = usize::from(tunnel.read_u16().await.unwrap());
            let mut wire = vec![0; len + padding];
            tunnel.read_exact(&mut wire).await.unwrap();
            assert_eq!(
                &wire[..14],
                b"\0\x14\0\0\x01\x01\x02\0\x35\x01\x01\x01\x01\x01"
            );
            assert_eq!(&wire[22..len], b"\0\x04ping");
            let response = b"\0\x04\0\0\x02\x01\0\x04pong";
            tunnel.write_all(&[0, 0]).await.unwrap();
            tunnel.write_all(&UUID).await.unwrap();
            tunnel
                .write_all(&[1, 0, response.len() as u8, 0, 0])
                .await
                .unwrap();
            tunnel.write_all(response).await.unwrap();
            tunnel.flush().await.unwrap();
        };
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            let target = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
            let mut response = [0; 16];
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (4, target));
            assert_eq!(&response[..4], b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_reality_rejects_wrong_key_wrong_id_and_tampered_certificate() {
    exchange(true, false, false, false).await;
    exchange(false, true, false, false).await;
    exchange(false, false, true, false).await;
}

#[tokio::test]
async fn reality_requires_authentication_even_with_skip_cert_verify() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let raw = listener.accept().await.unwrap().0;
            tls_acceptor().accept(raw).await
        });
        let registry =
            OutboundRegistry::from_configs(&[config(port, false, false, false)]).unwrap();
        let result = registry
            .resolve("reality")
            .unwrap()
            .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
            .await;
        assert!(matches!(result, Err(CoreError::Tls(_))));
        assert!(server.await.unwrap().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_reality_plain_x25519_when_mlkem768_disabled() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config(listener.local_addr().unwrap().port(), false, false, false);
        if let OutboundConfig::Vless {
            tls:
                Some(TlsConfig {
                    reality: Some(ref mut reality),
                    ..
                }),
            ..
        } = cfg
        {
            reality.support_x25519_mlkem768 = false;
        }
        let registry = OutboundRegistry::from_configs(&[cfg]).unwrap();
        let proxy = registry.resolve("reality").unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(mock_server(stream, false, false).await.unwrap());
        };
        let client = async {
            let mut stream = proxy
                .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
                .await
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
