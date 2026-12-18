use std::{io, time::Duration};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    aes::{cipher::BlockDecrypt, Aes128},
    Aes128Gcm,
};
use chacha20poly1305::ChaCha20Poly1305;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message;

use super::*;
use crate::{
    config::OutboundConfig,
    outbound::{
        tests::{bytes_from_hex, tls_acceptor},
        transport::tests::{headers, read_handshake, ws_server},
        OutboundRegistry,
    },
    traits::OutboundResolver,
};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UUID_COMMAND_KEY: &str = "d34482dca079f1e8ad37ff8d08a382cf";
const RESPONSE: &str =
    "9bdfb1639712b6a6348d0087b8d1af379ecf12afb5ebdc18d0e71f27e8ead4ba28f259cc5e00";

#[tokio::test]
async fn legacy_alter_id_round_trips_timestamp_auth_and_cfb_header() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let vmess = Vmess::new("127.0.0.1", UUID, "none", None, None)
            .unwrap()
            .with_alter_id(UUID, 4);
        let endpoint = Endpoint::new("127.0.0.1", port, None, None).unwrap();
        let client = async {
            let mut stream = vmess.connect(&endpoint, &target()).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        };
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut auth = [0; 16];
            stream.read_exact(&mut auth).await.unwrap();
            let alter_key = Md5::digest(
                [
                    Uuid::parse_str(UUID).unwrap().as_bytes().as_slice(),
                    b"16167dc8-16b6-4e6d-b8bb-65dd68113a81",
                ]
                .concat(),
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let timestamp = (now - 5..=now + 5)
                .find(|second| {
                    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(&alter_key).unwrap();
                    mac.update(&second.to_be_bytes());
                    mac.verify_slice(&auth).is_ok()
                })
                .unwrap();
            let iv = Md5::digest(timestamp.to_be_bytes().repeat(4));
            let aes = Aes::new(&bytes_from_hex(UUID_COMMAND_KEY));
            let mut decrypt = Cipher::new(iv.into());
            let mut header = [0; 51];
            stream.read_exact(&mut header).await.unwrap();
            decrypt.cfb(&aes, &mut header, false);
            assert_eq!(&header[36..], b"\0\x01\x1f\x90\x02\x09dest.test");
            let mut end = vec![0; usize::from(header[35] >> 4) + 4];
            stream.read_exact(&mut end).await.unwrap();
            decrypt.cfb(&aes, &mut end, false);
            let (padding, checksum) = end.split_at(end.len() - 4);
            assert_eq!(
                checksum,
                fnv1a(&[header.as_slice(), padding].concat()).to_be_bytes()
            );
            let mut payload = [0; 6];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"\0\x04ping");
            let mut reply = [header[33], 0, 0, 2, 0x12, 0x34];
            let key = Md5::digest(&header[17..33]);
            let iv = Md5::digest(&header[1..17]);
            Cipher::new(iv.into()).cfb(&Aes::new(&key), &mut reply, true);
            stream.write_all(&reply).await.unwrap();
            stream.write_all(b"\0\x04pong\0\0").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

fn target() -> TargetAddr {
    TargetAddr::Domain("dest.test".into(), 8080)
}

fn fixed_session() -> (Vmess, [u8; 61], Session, Vec<u8>) {
    let client = Vmess::new("localhost", UUID, "aes-128-gcm", None, None).unwrap();
    let entropy = std::array::from_fn(|index| index as u8);
    let (session, header) = client.request(TCP, &target(), &entropy).unwrap();
    (client, entropy, session, header)
}

#[test]
fn aead_request_matches_independent_wire_vector() {
    // Generated independently using Python hmac, zlib and cryptography.
    let (client, entropy, _, header) = fixed_session();
    assert_eq!(
        client.command_key.as_slice(),
        bytes_from_hex(UUID_COMMAND_KEY)
    );
    assert_eq!(
        header,
        bytes_from_hex(concat!(
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "20011300011f900209646573742e7465737422dfd15dc1",
        ))
    );
    let request = aead::seal_request(
        &client.command_key,
        1_700_000_000,
        &entropy[49..53],
        &entropy[53..61],
        &header,
    )
    .unwrap();
    assert_eq!(request, bytes_from_hex(concat!(
        "a66b56feb06b5cd22d61ea7bd248d245f93def18d4f85a44fd6057f07fb6660468e13",
        "5363738393a3b3ca777ad728d72a7b5529613fe3c291dcb532be4ef74203c7a2eee7f",
        "0d318f4a880c905cdcc30471ab18d59b00208d23490e504f648c07d90040290ec6944c62e4ef8e6bbcaa1bcb1b",
    )));
}

#[tokio::test]
async fn aead_response_matches_independent_vectors_and_rejects_wrong_auth() {
    let cases = [
        (
            Security::Aes128Gcm,
            RESPONSE,
            "001361cb4784c61b0db78fafd7e6cbd18198de060f00108e4463f014dda698f74faab7eea32090",
            true,
        ),
        (
            Security::ChaCha20Poly1305,
            RESPONSE,
            "0013ef408601d9224960e204e6efdfe1124cea1f930010eadac472e345c51ed08d25b20b7dc98c",
            true,
        ),
        (
            Security::Aes128Gcm,
            "9bdfb1639712b6a6348d0087b8d1af379ecf13afb5ebd8fbebe4cd2919e03eafef7c5da7d430",
            "",
            false,
        ),
        (
            Security::Aes128Gcm,
            RESPONSE,
            "001361cb4784c61b0db78fafd7e6cbd18198de060e",
            false,
        ),
        (Security::Aes128Gcm, RESPONSE, "4001", false),
    ];
    timeout(Duration::from_secs(10), async {
        for (security, response, chunks, valid) in cases {
            let (_, _, session, _) = fixed_session();
            let (client, mut server) = duplex(7);
            let mut client = stream::VmessStream::new(Box::new(client), security, session);
            let serve = async {
                server.write_all(&bytes_from_hex(response)).await.unwrap();
                server.write_all(&bytes_from_hex(chunks)).await.unwrap();
                server.shutdown().await.unwrap();
            };
            let read = async {
                let mut received = Vec::new();
                let result = client.read_to_end(&mut received).await;
                if valid {
                    assert_eq!(result.unwrap(), 3);
                    assert_eq!(received, b"abc");
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                    assert!(received.is_empty());
                }
            };
            tokio::join!(serve, read);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_coalesces_two_chunks_and_defers_a_bad_tag() {
    let (_, _, session, _) = fixed_session();
    let direction = session.inbound;
    let mut wire = response_header(direction, session.auth);
    for (counter, data) in [b"hello".as_slice(), b" world", b"bad"]
        .into_iter()
        .enumerate()
    {
        write_chunk(&mut wire, direction, 3, counter as u16, data).await;
    }
    *wire.last_mut().unwrap() ^= 1;
    let (client, mut peer) = duplex(4096);
    let mut stream = stream::VmessStream::new(Box::new(client), Security::Aes128Gcm, session);
    peer.write_all(&wire).await.unwrap();
    let mut data = [0; 64];
    let count = stream.read(&mut data).await.unwrap();
    assert_eq!(&data[..count], b"hello world");
    assert_eq!(
        stream.read(&mut data).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

async fn decode_request(
    stream: &mut (impl AsyncRead + Unpin),
    expected_security: &str,
    command: u8,
) -> (Direction, u8, u8) {
    decode_request_to(
        stream,
        expected_security,
        command,
        Some(&target()),
        if expected_security == "zero" { 0 } else { 1 },
    )
    .await
}

async fn decode_request_to(
    stream: &mut (impl AsyncRead + Unpin),
    expected_security: &str,
    command: u8,
    destination: Option<&TargetAddr>,
    options: u8,
) -> (Direction, u8, u8) {
    let command_key = bytes_from_hex(UUID_COMMAND_KEY);
    let mut auth_id = [0; 16];
    stream.read_exact(&mut auth_id).await.unwrap();
    let mut auth_plain = auth_id;
    let auth_key = aead::kdf(&command_key, &[b"AES Auth ID Encryption"]);
    Aes128::new((&auth_key[..16]).into()).decrypt_block((&mut auth_plain).into());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let timestamp = u64::from_be_bytes(auth_plain[..8].try_into().unwrap());
    assert!(now.abs_diff(timestamp) <= 120);
    let expected_crc = u32::from_be_bytes(auth_plain[12..].try_into().unwrap());
    let mut table = [0; 256];
    for (index, item) in table.iter_mut().enumerate() {
        let mut crc = index as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
        *item = crc;
    }
    let crc = auth_plain[..12].iter().fold(u32::MAX, |crc, byte| {
        (crc >> 8) ^ table[usize::from((crc as u8) ^ byte)]
    });
    assert_eq!(!crc, expected_crc);

    let mut length = [0; 18];
    stream.read_exact(&mut length).await.unwrap();
    let mut nonce = [0; 8];
    stream.read_exact(&mut nonce).await.unwrap();
    let open = |key_label: &[u8], iv_label: &[u8], ciphertext: &[u8]| {
        let key = aead::kdf(&command_key, &[key_label, &auth_id, &nonce]);
        let iv = aead::kdf(&command_key, &[iv_label, &auth_id, &nonce]);
        Aes128Gcm::new((&key[..16]).into())
            .decrypt(
                (&iv[..12]).into(),
                Payload {
                    msg: ciphertext,
                    aad: &auth_id,
                },
            )
            .unwrap()
    };
    let size = u16::from_be_bytes(
        open(
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
            &length,
        )
        .try_into()
        .unwrap(),
    );
    assert!((42..=320).contains(&size));
    let mut payload = vec![0; usize::from(size) + 16];
    stream.read_exact(&mut payload).await.unwrap();
    let request = open(
        b"VMess Header AEAD Key",
        b"VMess Header AEAD Nonce",
        &payload,
    );
    assert_eq!(request[0], 1);
    assert_eq!(request[34], options);
    let mode = request[35] & 0x0f;
    match expected_security {
        "aes-128-gcm" => assert_eq!(mode, 3),
        "chacha20-poly1305" => assert_eq!(mode, 4),
        "none" | "zero" => assert_eq!(mode, 5),
        "auto" => assert!(matches!(mode, 3 | 4)),
        _ => unreachable!(),
    }
    assert_eq!(&request[36..38], &[0, command]);
    let mut address = Vec::new();
    if let Some(destination) = destination {
        address.extend_from_slice(&destination.port().to_be_bytes());
        append_address(&mut address, destination, AddressFormat::V2ray).unwrap();
    }
    assert_eq!(&request[38..38 + address.len()], &address);
    let (body, checksum) = request.split_at(38 + address.len() + usize::from(request[35] >> 4));
    let hash = body.iter().fold(2166136261_u32, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(16777619)
    });
    assert_eq!(checksum, hash.to_be_bytes());
    let direction = Direction {
        iv: request[1..17].try_into().unwrap(),
        key: request[17..33].try_into().unwrap(),
    };
    (direction, mode, request[33])
}

fn response_header(direction: Direction, auth: u8) -> Vec<u8> {
    let seal = |key_label: &[u8], iv_label: &[u8], plaintext: &[u8]| {
        let key = aead::kdf(&direction.key, &[key_label]);
        let iv = aead::kdf(&direction.iv, &[iv_label]);
        Aes128Gcm::new((&key[..16]).into())
            .encrypt((&iv[..12]).into(), plaintext)
            .unwrap()
    };
    let mut response = seal(
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
        b"\0\x04",
    );
    response.extend_from_slice(&seal(
        b"AEAD Resp Header Key",
        b"AEAD Resp Header IV",
        &[auth, 0, 0, 0],
    ));
    response
}

fn mock_chunk(
    direction: Direction,
    mode: u8,
    counter: u16,
    bytes: &[u8],
    encrypt: bool,
) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..].copy_from_slice(&direction.iv[2..12]);
    match mode {
        3 => {
            let cipher = Aes128Gcm::new((&direction.key).into());
            if encrypt {
                cipher.encrypt((&nonce).into(), bytes)
            } else {
                cipher.decrypt((&nonce).into(), bytes)
            }
        }
        4 => {
            let first = Md5::digest(direction.key);
            let key = [first.as_slice(), Md5::digest(first).as_slice()].concat();
            let cipher = ChaCha20Poly1305::new(key.as_slice().into());
            if encrypt {
                cipher.encrypt((&nonce).into(), bytes)
            } else {
                cipher.decrypt((&nonce).into(), bytes)
            }
        }
        5 => return bytes.to_vec(),
        _ => unreachable!(),
    }
    .unwrap()
}

async fn read_chunk(
    stream: &mut (impl AsyncRead + Unpin),
    direction: Direction,
    mode: u8,
    index: u16,
) -> Vec<u8> {
    let size = stream.read_u16().await.unwrap();
    let mut wire = vec![0; usize::from(size)];
    stream.read_exact(&mut wire).await.unwrap();
    mock_chunk(direction, mode, index, &wire, false)
}

async fn write_chunk(
    stream: &mut (impl AsyncWrite + Unpin),
    direction: Direction,
    mode: u8,
    index: u16,
    chunk: &[u8],
) {
    let wire = mock_chunk(direction, mode, index, chunk, true);
    stream.write_u16(wire.len() as u16).await.unwrap();
    stream.write_all(&wire).await.unwrap();
}

#[tokio::test]
async fn zero_mode_encrypts_the_header_and_relays_plaintext_after_half_close() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = async {
            let vmess = Vmess::new("127.0.0.1", UUID, "zero", None, None).unwrap();
            let endpoint = Endpoint::new("127.0.0.1", port, None, None).unwrap();
            let mut stream = vmess.connect(&endpoint, &target()).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        };
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (direction, _, auth) = decode_request(&mut stream, "zero", TCP).await;
            let mut body = Vec::new();
            stream.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"ping");
            stream
                .write_all(&response_header(direction.response(), auth))
                .await
                .unwrap();
            stream.write_all(b"pong").await.unwrap();
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packetaddr_and_xudp_relay_multiple_targets_in_one_session() {
    timeout(Duration::from_secs(5), async {
        for encoding in ["packetaddr", "xudp"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let first = TargetAddr::Ip("1.2.3.4:53".parse().unwrap());
            let second = TargetAddr::Ip("5.6.7.8:54".parse().unwrap());
            let client = async {
                let registry = OutboundRegistry::from_configs(&[OutboundConfig::Vmess {
                    name: "vmess".into(),
                    server: "127.0.0.1".into(),
                    port,
                    uuid: UUID.into(),
                    alter_id: 0,
                    security: "aes-128-gcm".into(),
                    tls: None,
                    transport: None,
                    dialer_proxy: None,
                    smux: None,
                    authenticated_length: false,
                    global_padding: false,
                    packet_encoding: Some(encoding.into()),
                }])
                .unwrap();
                let socket = registry.resolve("vmess").unwrap().dial_udp().await.unwrap();
                socket.send_to(b"ping", &first).await.unwrap();
                socket.send_to(b"pong", &second).await.unwrap();
                let mut reply = [0; 4];
                assert_eq!(
                    socket.recv_from(&mut reply).await.unwrap(),
                    (4, second.clone())
                );
                assert_eq!(&reply, b"echo");
            };
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let service = TargetAddr::Domain(PACKET_ADDR_HOST.into(), 443);
                let (request, mode, auth) = if encoding == "packetaddr" {
                    decode_request_to(&mut stream, "aes-128-gcm", UDP, Some(&service), 1).await
                } else {
                    decode_request_to(&mut stream, "aes-128-gcm", MUX, None, 1).await
                };
                let a = read_chunk(&mut stream, request, mode, 0).await;
                let b = read_chunk(&mut stream, request, mode, 1).await;
                let encoded_reply = if encoding == "packetaddr" {
                    assert_eq!(a, b"\x01\x01\x02\x03\x04\0\x35ping");
                    assert_eq!(b, b"\x01\x05\x06\x07\x08\0\x36pong");
                    b"\x01\x05\x06\x07\x08\0\x36echo".as_slice()
                } else {
                    assert_eq!(
                        &a[..14],
                        b"\0\x14\0\0\x01\x01\x02\0\x35\x01\x01\x02\x03\x04"
                    );
                    assert_eq!(&a[22..], b"\0\x04ping");
                    assert_eq!(
                        b,
                        b"\0\x0c\0\0\x02\x01\x02\0\x36\x01\x05\x06\x07\x08\0\x04pong"
                    );
                    b"\0\x0c\0\0\x02\x01\x02\0\x36\x01\x05\x06\x07\x08\0\x04echo".as_slice()
                };
                let response = request.response();
                stream
                    .write_all(&response_header(response, auth))
                    .await
                    .unwrap();
                write_chunk(&mut stream, response, mode, 0, encoded_reply).await;
            };
            tokio::join!(client, server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn global_padding_and_authenticated_length_round_trip_and_validate_the_tag() {
    timeout(Duration::from_secs(5), async {
        for (authenticated, corrupt) in [(false, false), (true, false), (true, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let client = async {
                let vmess = Vmess::new("127.0.0.1", UUID, "aes-128-gcm", None, None)
                    .unwrap()
                    .with_chunk_options(true, authenticated)
                    .unwrap();
                let endpoint = Endpoint::new("127.0.0.1", port, None, None).unwrap();
                let mut stream = vmess.connect(&endpoint, &target()).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = [0; 4];
                if corrupt {
                    assert_eq!(
                        stream.read_exact(&mut reply).await.unwrap_err().kind(),
                        io::ErrorKind::InvalidData
                    );
                } else {
                    stream.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"pong");
                }
            };
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let options = 1
                    | CHUNK_MASK
                    | GLOBAL_PADDING
                    | if authenticated {
                        AUTHENTICATED_LENGTH
                    } else {
                        0
                    };
                let (request, mode, auth) =
                    decode_request_to(&mut stream, "aes-128-gcm", TCP, Some(&target()), options)
                        .await;
                let length_direction = Direction {
                    iv: request.iv,
                    key: aead::kdf(&request.key, &[b"auth_len"])[..16]
                        .try_into()
                        .unwrap(),
                };
                let mut shake = shake::Shake::new(request.iv);
                let padding = usize::from(shake.next_u16() % 64);
                let size = if authenticated {
                    let mut length = [0; 2 + TAG];
                    stream.read_exact(&mut length).await.unwrap();
                    let clear = mock_chunk(length_direction, mode, 0, &length, false);
                    usize::from(u16::from_be_bytes(clear.try_into().unwrap())) + TAG
                } else {
                    usize::from(stream.read_u16().await.unwrap() ^ shake.next_u16())
                };
                assert_eq!(size, 4 + TAG + padding);
                let mut upload = vec![0; size];
                stream.read_exact(&mut upload).await.unwrap();
                assert_eq!(
                    mock_chunk(request, mode, 0, &upload[..size - padding], false),
                    b"ping"
                );

                let response = request.response();
                stream
                    .write_all(&response_header(response, auth))
                    .await
                    .unwrap();
                let mut shake = shake::Shake::new(response.iv);
                let padding = shake.next_u16() % 64;
                let size = 4 + TAG as u16 + padding;
                let mut length = if authenticated {
                    mock_chunk(
                        length_direction,
                        mode,
                        0,
                        &(size - TAG as u16).to_be_bytes(),
                        true,
                    )
                } else {
                    (size ^ shake.next_u16()).to_be_bytes().to_vec()
                };
                if corrupt {
                    length[2] ^= 1;
                }
                length.extend_from_slice(&mock_chunk(response, mode, 0, b"pong", true));
                length.resize(length.len() + usize::from(padding), 42);
                stream.write_all(&length).await.unwrap();
            };
            tokio::join!(client, server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn aead_round_trips_standard_length_chunks_with_a_reference_mock() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upload: Vec<u8> = (0..=250).cycle().take(51_291).collect();
        let download: Vec<u8> = (0..=201).rev().cycle().take(71_311).collect();
        for security in ["aes-128-gcm", "chacha20-poly1305", "none", "auto"] {
            let registry = OutboundRegistry::from_configs(&[
                OutboundConfig::Vmess {
                    authenticated_length: false,
                    smux: None,
                    global_padding: false,
                    packet_encoding: None,
                    name: "vmess".into(),
                    server: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                    uuid: UUID.into(),
                    alter_id: 0,
                    security: security.into(),
                    tls: None,
                    transport: Some(TransportConfig::Tcp),
                    dialer_proxy: Some("direct".into()),
                },
                OutboundConfig::Direct {
                    name: "direct".into(),
                },
            ])
            .unwrap();
            let outbound = registry.resolve("vmess").unwrap();
            let server = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (request, mode, auth) = decode_request(&mut socket, security, TCP).await;
                let first = read_chunk(&mut socket, request, mode, 0).await;
                assert!(!first.is_empty());
                let response = request.response();
                socket
                    .write_all(&response_header(response, auth))
                    .await
                    .unwrap();
                let (mut reader, mut writer) = socket.into_split();
                let read = async {
                    let mut received = first;
                    let mut count = 1;
                    loop {
                        let data = read_chunk(&mut reader, request, mode, count).await;
                        if data.is_empty() {
                            break;
                        }
                        received.extend_from_slice(&data);
                        count += 1;
                    }
                    assert!(count > 1);
                    assert_eq!(received, upload);
                };
                let write = async {
                    let chunks = download.chunks(1901).chain([b"".as_slice()]);
                    for (index, chunk) in chunks.enumerate() {
                        write_chunk(&mut writer, response, mode, index as u16, chunk).await;
                    }
                    writer.shutdown().await.unwrap();
                };
                tokio::join!(read, write);
            };
            let client = async {
                let socket = outbound.dial_tcp(&target()).await.unwrap();
                let (mut reader, mut writer) = tokio::io::split(socket);
                let read = async {
                    let mut data = Vec::new();
                    reader.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, download);
                };
                let write = async {
                    writer.write_all(&upload).await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                tokio::join!(read, write);
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn aead_round_trips_over_tls_websocket_and_http_upgrade() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        for websocket in [true, false] {
            let path = "/vmess".to_owned();
            let (tls, transport) = if websocket {
                let tls = TlsConfig {
                    server_name: Some("proxy.test".into()),
                    skip_cert_verify: true,
                    alpn: vec!["http/1.1".into()],
                    reality: None,
                    fingerprint: None,
                    ..TlsConfig::default()
                };
                (
                    Some(tls),
                    TransportConfig::Ws {
                        path,
                        headers: headers(),
                        max_early_data: 0,
                        early_data_header_name: None,
                    },
                )
            } else {
                (None, TransportConfig::HttpUpgrade { fast_open: false,  path, headers: headers() })
            };
            let registry = OutboundRegistry::from_configs(&[OutboundConfig::Vmess { authenticated_length: false, smux: None, global_padding: false, packet_encoding: None,
                name: "vmess".into(), server: "127.0.0.1".into(), port: listener.local_addr().unwrap().port(),
                uuid: UUID.into(), alter_id: 0, security: "aes-128-gcm".into(), tls, transport: Some(transport), dialer_proxy: None,
            }]).unwrap();
            let outbound = registry.resolve("vmess").unwrap();
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let exchange = |request: Direction, mode, auth| async move {
                    let response = request.response();
                    let mut wire = response_header(response, auth);
                    write_chunk(&mut wire, response, mode, 0, b"pong").await;
                    write_chunk(&mut wire, response, mode, 1, b"").await;
                    wire
                };
                if websocket {
                    let tls = tls_acceptor().accept(socket).await.unwrap();
                    let mut socket = ws_server(tls, "/vmess").await;
                    let Message::Binary(header) = socket.next().await.unwrap().unwrap() else { panic!("expected binary request") };
                    let (request, mode, auth) = decode_request(&mut header.as_ref(), "aes-128-gcm", TCP).await;
                    let chunk = socket.next().await.unwrap().unwrap().into_data();
                    assert_eq!(read_chunk(&mut chunk.as_ref(), request, mode, 0).await, b"ping");
                    let end = socket.next().await.unwrap().unwrap().into_data();
                    assert!(read_chunk(&mut end.as_ref(), request, mode, 1).await.is_empty());
                    socket.send(Message::Binary(exchange(request, mode, auth).await.into())).await.unwrap();
                } else {
                    let (mut socket, _) = read_handshake(socket, "/vmess").await;
                    socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
                    let (request, mode, auth) = decode_request(&mut socket, "aes-128-gcm", TCP).await;
                    assert_eq!(read_chunk(&mut socket, request, mode, 0).await, b"ping");
                    assert!(read_chunk(&mut socket, request, mode, 1).await.is_empty());
                    socket.write_all(&exchange(request, mode, auth).await).await.unwrap();
                }
            };
            let client = async {
                let mut socket = outbound.dial_tcp(&target()).await.unwrap();
                socket.write_all(b"ping").await.unwrap();
                socket.shutdown().await.unwrap();
                let mut response = Vec::new();
                socket.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"pong");
            };
            tokio::join!(server, client);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn aead_udp_preserves_packet_boundaries_and_rejects_invalid_sends() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for security in ["aes-128-gcm", "chacha20-poly1305", "none"] {
            let registry = OutboundRegistry::from_configs(&[OutboundConfig::Vmess {
                authenticated_length: false,
                smux: None,
                global_padding: false,
                packet_encoding: None,
                name: "vmess".into(),
                server: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                uuid: UUID.into(),
                alter_id: 0,
                security: security.into(),
                tls: None,
                transport: None,
                dialer_proxy: None,
            }])
            .unwrap();
            let proxy = registry.resolve("vmess").unwrap();
            let server = async {
                let mut stream = listener.accept().await.unwrap().0;
                let (request, mode, auth) = decode_request(&mut stream, security, UDP).await;
                assert_eq!(read_chunk(&mut stream, request, mode, 0).await, b"ping");
                assert_eq!(
                    read_chunk(&mut stream, request, mode, 1).await,
                    b"ping again"
                );
                let response = request.response();
                let mut wire = response_header(response, auth);
                write_chunk(&mut wire, response, mode, 0, b"first packet").await;
                write_chunk(&mut wire, response, mode, 1, b"second packet").await;
                write_chunk(&mut wire, response, mode, 2, b"").await;
                stream.write_all(&wire).await.unwrap();
            };
            let client = async {
                let socket = proxy.dial_udp().await.unwrap();
                let target = target();
                let mut response = [0; 32];
                let recv = async {
                    assert!(matches!(
                        socket.recv_from(&mut [0; 2]).await,
                        Err(CoreError::Protocol(_))
                    ));
                    let (len, source) = socket.recv_from(&mut response).await.unwrap();
                    assert_eq!(
                        (&response[..len], source),
                        (b"second packet".as_slice(), target.clone())
                    );
                    assert!(matches!(
                        socket.recv_from(&mut response).await,
                        Err(CoreError::Closed)
                    ));
                };
                let send = async {
                    let other = TargetAddr::Domain("other.test".into(), 53);
                    assert!(matches!(
                        socket.send_to(b"", &other).await,
                        Err(CoreError::Protocol(_))
                    ));
                    assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
                    assert!(matches!(
                        socket.send_to(b"ping", &other).await,
                        Err(CoreError::InvalidAddress(_))
                    ));
                    assert!(matches!(
                        socket.send_to(&[0; 16 * 1024], &target).await,
                        Err(CoreError::Protocol(_))
                    ));
                    assert_eq!(socket.send_to(b"ping again", &target).await.unwrap(), 10);
                };
                tokio::join!(recv, send);
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}
