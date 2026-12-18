use super::*;
use crate::{
    outbound::{frame::Codec, OutboundRegistry},
    traits::OutboundResolver,
};
use bytes::BytesMut;
use std::net::SocketAddr;
use tokio::net::TcpListener;

#[test]
fn session_key_matches_hkdf_sha256_vector() {
    let seed: [u8; 32] = Sha256::digest(b"local test key").into();
    let (c2s, _) = session_bases(&seed, &[1; 32], &[2; 16]);
    assert_eq!(
        c2s.as_slice(),
        decode_hex("1bc7d9a7a2d7c15f60791ce73c71f4cf97761ddaf1c2449157da0fda0c9c9eb6").unwrap()
    );
}

#[test]
fn sudoku_all_plain_bytes_with_fragmented_padded_clues() {
    let table = Arc::new(Table::new("local test key"));
    let input: Vec<u8> = (0..=255).collect();
    for layout in [Layout::Ascii, Layout::Entropy] {
        let mut codec = PuzzleCodec::new(table.clone(), layout.clone(), layout, 1.0);
        let mut wire = Vec::new();
        assert_eq!(codec.encode(&input, &mut wire).unwrap(), input.len());
        assert_eq!(wire.len(), input.len() * 9);
        let mut decoded = Vec::new();
        for chunk in wire.chunks(11) {
            decoded.extend(codec.decode(&mut BytesMut::from(chunk)).unwrap().unwrap());
        }
        assert_eq!(decoded, input);
        assert!(codec.at_boundary());
    }
}

async fn accept_kip(socket: BoxedStream, config: Sudoku, feature: u32) -> Records {
    let mut socket = socket;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(socket.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"GET /"));

    let (uplink, downlink) = config.layouts[0].clone();
    let puzzle = PuzzleCodec::new(config.table, uplink, downlink, 0.15);
    let (c2s, s2c) = psk_bases(&config.seed);
    let mut stream = Records::new(
        Box::new(Stream::new(socket, puzzle)),
        config.method,
        (s2c, c2s),
    );
    let hello = read_kip(&mut stream, 1, 68).await.unwrap();
    assert_eq!(&hello[8..16], &config.user);
    assert_eq!(
        u32::from_be_bytes(hello[64..68].try_into().unwrap()),
        feature
    );
    let nonce = &hello[16..32];
    let key =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new()).unwrap();
    let mut reply = nonce.to_vec();
    reply.extend_from_slice(key.compute_public_key().unwrap().as_ref());
    reply.extend_from_slice(&feature.to_be_bytes());
    write_kip(&mut stream, 2, &reply).await.unwrap();
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &hello[32..64]);
    let (c2s, s2c) = agreement::agree_ephemeral(key, &peer, |secret| {
        session_bases(&config.seed, secret, nonce)
    })
    .unwrap();
    stream.rekey(config.method, (s2c, c2s));
    stream
}

async fn serve(socket: BoxedStream, config: Sudoku) {
    let mut stream = accept_kip(socket, config, OPEN_TCP_FEATURE).await;
    assert_eq!(
        read_kip(&mut stream, OPEN_TCP, 13).await.unwrap(),
        b"\x03\x09dest.test\x1f\x90"
    );
    let mut socket = stream.into_stream();
    let mut data = vec![0; 70_000];
    socket.read_exact(&mut data).await.unwrap();
    assert!(data.iter().all(|&byte| byte == 0xa5));
    socket.write_all(&data).await.unwrap();
    socket.shutdown().await.unwrap();
}

#[tokio::test]
async fn sudoku_uot_negotiates_and_round_trips_padded_addresses() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = OutboundConfig::Sudoku { custom_tables: Vec::new(), http_mask_mode: None, http_mask_path: None,
            name: "sudoku".into(), server: "127.0.0.1".into(), port,
            key: "local test key".into(), aead_method: "chacha20-poly1305".into(),
            padding_min: Some(2), padding_max: Some(15), table_type: None,
            dialer_proxy: None,
        };
        let reference = Sudoku::new(Endpoint::new("127.0.0.1", port, None, None).unwrap(), &config).unwrap();
        let registry = OutboundRegistry::from_configs(&[config]).unwrap();
        let proxy = registry.resolve("sudoku").unwrap();
        let server = async {
            let mut stream = accept_kip(Box::new(listener.accept().await.unwrap().0), reference, 4).await;
            assert!(read_kip(&mut stream, 0x12, 0).await.unwrap().is_empty());
            let mut stream = stream.into_stream();
            let mut wire = [0; 21];
            stream.read_exact(&mut wire).await.unwrap();
            assert_eq!(&wire, b"\0\x0d\0\x04\x03\x09dest.test\0\x35ping");
            stream.write_all(b"\0\x09\0\x04\x01\x01\x01\x01\x01\0\x35\xaa\xbbpong\0\x07\0\0\x01\x01\x01\x01\x01\0\x35").await.unwrap();
            stream.flush().await.unwrap();
        };
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            let target = TargetAddr::Domain("dest.test".into(), 53);
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
            let mut response = [0; 16];
            let (len, source) = socket.recv_from(&mut response).await.unwrap();
            assert_eq!(source, TargetAddr::Ip("1.1.1.1:53".parse().unwrap()));
            assert_eq!(&response[..len], b"pong");
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (0, source));
        };
        tokio::join!(server, client);
    }).await.unwrap();
}

#[tokio::test]
async fn sudoku_kip_round_trip_with_all_ciphers() {
    timeout(Duration::from_secs(15), async {
        for method in ["aes-128-gcm", "chacha20-poly1305", "none"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr: SocketAddr = listener.local_addr().unwrap();
            let config = OutboundConfig::Sudoku {
                custom_tables: Vec::new(),
                http_mask_mode: None,
                http_mask_path: None,
                name: "sudoku".into(),
                server: addr.ip().to_string(),
                port: addr.port(),
                key: "local test key".into(),
                aead_method: method.into(),
                padding_min: Some(2),
                padding_max: Some(15),
                table_type: Some("up_ascii_down_entropy".into()),
                dialer_proxy: None,
            };
            let reference = Sudoku::new(
                Endpoint::new("127.0.0.1", addr.port(), None, None).unwrap(),
                &config,
            )
            .unwrap();
            let registry = OutboundRegistry::from_configs(&[config]).unwrap();
            let server = tokio::spawn(async move {
                serve(Box::new(listener.accept().await.unwrap().0), reference).await;
            });
            let target = TargetAddr::Domain("dest.test".into(), 8080);
            let mut stream = registry
                .resolve("sudoku")
                .unwrap()
                .dial_tcp(&target)
                .await
                .unwrap();
            let input = vec![0xa5; 70_000];
            stream.write_all(&input).await.unwrap();
            stream.flush().await.unwrap();
            let mut output = Vec::new();
            stream.read_to_end(&mut output).await.unwrap();
            assert_eq!(output, input);
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}
