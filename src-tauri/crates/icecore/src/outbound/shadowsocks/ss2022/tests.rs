use std::time::Duration;

use chacha20poly1305::{aead::AeadInPlace, XChaCha20Poly1305};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

use super::*;
use crate::{
    outbound::{append_socks_target, udp::parse_socks_target},
    OutboundConfig, OutboundRegistry, OutboundResolver,
};

const SUITES: [(&str, Method, usize); 5] = [
    ("aes-128-gcm", Method::Aes128Gcm, 1),
    ("aes-256-gcm", Method::Aes256Gcm, 1),
    ("chacha20-poly1305", Method::ChaCha20Poly1305, 1),
    ("aes-128-gcm", Method::Aes128Gcm, 3),
    ("aes-256-gcm", Method::Aes256Gcm, 2),
];

fn credentials(method: Method, count: usize) -> Vec<Vec<u8>> {
    (1..=count)
        .map(|i| vec![i as u8; method.key_len()])
        .collect()
}

fn password(keys: &[Vec<u8>]) -> String {
    keys.iter()
        .map(|key| STANDARD.encode(key))
        .collect::<Vec<_>>()
        .join(":")
}

fn registry(suite: &str, keys: &[Vec<u8>], port: u16) -> Arc<OutboundRegistry> {
    OutboundRegistry::from_configs(&[OutboundConfig::Shadowsocks { smux: None, uot_version: 0, 
        name: "ss2022".into(),
        server: "127.0.0.1".into(),
        port,
        cipher: format!("2022-blake3-{suite}"),
        password: password(keys),
        plugin: None,
        plugin_opts: None,
        udp_over_tcp: false,
        dialer_proxy: None,
    }])
    .unwrap()
}

fn raw_cipher(method: Method, psk: &[u8], salt: &[u8]) -> LessSafeKey {
    let key = blake3::derive_key("shadowsocks 2022 session subkey", &[psk, salt].concat());
    let algorithm = match method {
        Method::Aes128Gcm => &ring::aead::AES_128_GCM,
        Method::Aes256Gcm => &ring::aead::AES_256_GCM,
        Method::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
        _ => unreachable!("test uses SIP022 suites"),
    };
    LessSafeKey::new(UnboundKey::new(algorithm, &key[..method.key_len()]).unwrap())
}

fn nonce(seq: u32) -> Nonce {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&seq.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

async fn read_record(
    socket: &mut (impl AsyncRead + Unpin),
    cipher: &LessSafeKey,
    seq: u32,
    len: usize,
) -> Vec<u8> {
    let mut wire = vec![0; len + 16];
    socket.read_exact(&mut wire).await.unwrap();
    cipher
        .open_in_place(nonce(seq), Aad::empty(), &mut wire)
        .unwrap()
        .to_vec()
}

fn seal(cipher: &LessSafeKey, nonce: Nonce, plain: &[u8], wire: &mut Vec<u8>) {
    let mut record = plain.to_vec();
    cipher
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut record)
        .unwrap();
    wire.extend_from_slice(&record);
}

fn target() -> TargetAddr {
    TargetAddr::Domain("dest.test".into(), 8080)
}

fn length(data: &[u8]) -> usize {
    usize::from(u16::from_be_bytes(data.try_into().unwrap()))
}

#[tokio::test]
async fn tcp_round_trip_checks_sip022_headers_and_sip023_identity_chain() {
    timeout(Duration::from_secs(12), async {
        for (suite, method, count) in SUITES {
            let keys = credentials(method, count);
            let key_len = method.key_len();
            let psk = keys.last().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let registry = registry(suite, &keys, listener.local_addr().unwrap().port());
            let proxy = registry.resolve("ss2022").unwrap();
            let server = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut salt = vec![0; key_len];
                socket.read_exact(&mut salt).await.unwrap();
                for pair in keys.windows(2) {
                    let mut block = [0; 16];
                    socket.read_exact(&mut block).await.unwrap();
                    let identity = blake3::derive_key(
                        "shadowsocks 2022 identity subkey",
                        &[pair[0].as_slice(), &salt].concat(),
                    );
                    aes_block(method, &identity, &mut block, false);
                    assert_eq!(block, blake3::hash(&pair[1]).as_bytes()[..16]);
                }
                let incoming = raw_cipher(method, psk, &salt);
                let fixed = read_record(&mut socket, &incoming, 0, 11).await;
                validate_header(&fixed, 0).unwrap();
                let variable = read_record(&mut socket, &incoming, 1, length(&fixed[9..])).await;
                let (address, used) = parse_socks_target(&variable).unwrap().unwrap();
                assert_eq!(address, target());
                let padding = length(&variable[used..used + 2]);
                assert_eq!(padding, 0);
                let initial = &variable[used + 2..];
                assert_eq!(variable.len(), 65535);
                assert!(initial.iter().all(|byte| *byte == 0x51));
                let first = read_record(&mut socket, &incoming, 2, 2).await;
                assert_eq!(length(&first), 65535);
                assert_eq!(
                    read_record(&mut socket, &incoming, 3, 65535).await,
                    vec![0x51; 65535]
                );
                let second = read_record(&mut socket, &incoming, 4, 2).await;
                assert_eq!(
                    read_record(&mut socket, &incoming, 5, length(&second)).await,
                    vec![0x51; 140_000 - initial.len() - 65535]
                );

                let mut wire = vec![0x93; key_len];
                let outgoing = raw_cipher(method, psk, &wire);
                let mut header = vec![1];
                header.extend_from_slice(&now().unwrap().to_be_bytes());
                header.extend_from_slice(&salt);
                header.extend_from_slice(&4u16.to_be_bytes());
                seal(&outgoing, nonce(0), &header, &mut wire);
                seal(&outgoing, nonce(1), b"pong", &mut wire);
                seal(&outgoing, nonce(2), &3u16.to_be_bytes(), &mut wire);
                seal(&outgoing, nonce(3), b"end", &mut wire);
                for part in wire.chunks(3) {
                    socket.write_all(part).await.unwrap();
                }
            };
            let client = async {
                let mut socket = proxy.dial_tcp(&target()).await.unwrap();
                socket.write_all(&vec![0x51; 140_000]).await.unwrap();
                socket.flush().await.unwrap();
                let mut output = Vec::new();
                socket.read_to_end(&mut output).await.unwrap();
                assert_eq!(output, b"pongend");
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_server_first_uses_padding_and_rejects_a_wrong_request_salt() {
    timeout(Duration::from_secs(5), async {
        let method = Method::Aes128Gcm;
        let keys = credentials(method, 1);
        let psk = &keys[0];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registry = registry("aes-128-gcm", &keys, listener.local_addr().unwrap().port());
        let proxy = registry.resolve("ss2022").unwrap();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request_salt = [0; 16];
            socket.read_exact(&mut request_salt).await.unwrap();
            let incoming = raw_cipher(method, psk, &request_salt);
            let fixed = read_record(&mut socket, &incoming, 0, 11).await;
            let variable = read_record(&mut socket, &incoming, 1, length(&fixed[9..])).await;
            let (address, used) = parse_socks_target(&variable).unwrap().unwrap();
            assert_eq!(address, target());
            let padding = length(&variable[used..used + 2]);
            assert!((1..=900).contains(&padding));
            assert_eq!(variable.len(), used + 2 + padding);

            let mut wire = request_salt.map(|byte| byte ^ 0xff).to_vec();
            let outgoing = raw_cipher(method, psk, &wire);
            let mut header = vec![1];
            header.extend_from_slice(&now().unwrap().to_be_bytes());
            request_salt[0] ^= 1;
            header.extend_from_slice(&request_salt);
            header.extend_from_slice(&4u16.to_be_bytes());
            seal(&outgoing, nonce(0), &header, &mut wire);
            seal(&outgoing, nonce(1), b"pong", &mut wire);
            socket.write_all(&wire).await.unwrap();
        };
        let client = async {
            let mut socket = proxy.dial_tcp(&target()).await.unwrap();
            let error = socket.read_u8().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("request salt"));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_round_trip_checks_both_envelopes_and_drops_replayed_packets() {
    timeout(Duration::from_secs(10), async {
        for (suite, method, count) in SUITES {
            let keys = credentials(method, count);
            let psk = keys.last().unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let registry = registry(suite, &keys, relay.local_addr().unwrap().port());
            let client = registry
                .resolve("ss2022")
                .unwrap()
                .dial_udp()
                .await
                .unwrap();
            client.send_to(b"ping", &target()).await.unwrap();
            let mut wire = [0; 1024];
            let (received, source) = relay.recv_from(&mut wire).await.unwrap();
            let wire = &mut wire[..received];
            let chacha = matches!(method, Method::ChaCha20Poly1305);
            let xchacha = chacha.then(|| XChaCha20Poly1305::new_from_slice(psk).unwrap());
            let (header, body) = if let Some(cipher) = &xchacha {
                let (nonce, wire) = wire.split_at_mut(24);
                let (body, tag) = wire.split_at_mut(wire.len() - 16);
                cipher
                    .decrypt_in_place_detached((&*nonce).into(), b"", body, (&*tag).into())
                    .unwrap();
                let (header, body) = body.split_at(16);
                (header.try_into().unwrap(), body)
            } else {
                let mut header: [u8; 16] = wire[..16].try_into().unwrap();
                aes_block(method, &keys[0], &mut header, false);
                for (index, pair) in keys.windows(2).enumerate() {
                    let start = 16 * (index + 1);
                    let mut identity: [u8; 16] = wire[start..start + 16].try_into().unwrap();
                    aes_block(method, &pair[0], &mut identity, false);
                    for (value, mask) in identity.iter_mut().zip(header) {
                        *value ^= mask;
                    }
                    assert_eq!(identity, blake3::hash(&pair[1]).as_bytes()[..16]);
                }
                let cipher = raw_cipher(method, psk, &header[..8]);
                let body = cipher
                    .open_in_place(
                        Nonce::assume_unique_for_key(header[4..].try_into().unwrap()),
                        Aad::empty(),
                        &mut wire[16 * keys.len()..],
                    )
                    .unwrap();
                (header, &*body)
            };
            assert_eq!(&header[8..], &[0; 8]);
            validate_header(body, 0).unwrap();
            let start = 11 + length(&body[9..11]);
            let (address, used) = parse_socks_target(&body[start..]).unwrap().unwrap();
            assert_eq!(address, target());
            assert_eq!(&body[start + used..], b"ping");

            let mut reply_header = [0x81; 16];
            let mut reply = vec![1];
            reply.extend_from_slice(&now().unwrap().to_be_bytes());
            reply.extend_from_slice(&header[..8]);
            reply.extend_from_slice(b"\0\x01\xab");
            append_socks_target(&mut reply, &address).unwrap();
            reply.extend_from_slice(b"pong");
            for id in [0u64, 0, 1] {
                reply_header[8..].copy_from_slice(&id.to_be_bytes());
                let wire = if let Some(cipher) = &xchacha {
                    let nonce = [id as u8; 24];
                    let mut data = [reply_header.as_slice(), &reply].concat();
                    let tag = cipher
                        .encrypt_in_place_detached((&nonce).into(), b"", &mut data)
                        .unwrap();
                    [nonce.as_slice(), &data, tag.as_slice()].concat()
                } else {
                    let cipher = raw_cipher(method, psk, &reply_header[..8]);
                    let mut separate = reply_header;
                    aes_block(method, psk, &mut separate, true);
                    let mut wire = separate.to_vec();
                    seal(
                        &cipher,
                        Nonce::assume_unique_for_key(reply_header[4..].try_into().unwrap()),
                        &reply,
                        &mut wire,
                    );
                    wire
                };
                relay.send_to(&wire, source).await.unwrap();
            }
            for _ in 0..2 {
                let mut buf = [0; 16];
                let (used, source) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, address);
                assert_eq!(&buf[..used], b"pong");
            }
            let mut buf = [0; 16];
            assert!(
                timeout(Duration::from_millis(50), client.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        }
    })
    .await
    .unwrap();
}

#[test]
fn invalid_and_unsupported_keys_are_rejected() {
    assert!(matches!(
        new("aes-128-gcm", "password"),
        Err(CoreError::InvalidConfig(_))
    ));
    let keys = credentials(Method::ChaCha20Poly1305, 2);
    assert!(matches!(
        new("chacha20-poly1305", &password(&keys)),
        Err(CoreError::Unsupported(_))
    ));
}
