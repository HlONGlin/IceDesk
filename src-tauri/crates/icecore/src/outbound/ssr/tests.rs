use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
    time::{timeout, Duration},
};

use crate::{
    outbound::{tests::bytes_from_hex as hex, udp::parse_socks_target, OutboundRegistry},
    traits::OutboundResolver,
};

use super::*;

#[test]
fn aes_stream_modes_match_nist_sp_800_38a_vectors() {
    let key128 = "2b7e151628aed2a6abf7158809cf4f3c";
    let key256 = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    let cfb = "000102030405060708090a0b0c0d0e0f";
    let ctr = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    let plaintext = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    for (mode, key, iv, expected) in [
        (
            Mode::Cfb,
            key128,
            cfb,
            "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b",
        ),
        (
            Mode::Cfb,
            key256,
            cfb,
            "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407b",
        ),
        (
            Mode::Ctr,
            key128,
            ctr,
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff",
        ),
        (
            Mode::Ctr,
            key256,
            ctr,
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5",
        ),
    ] {
        let aes = Aes::new(&hex(key));
        let iv: [u8; BLOCK] = hex(iv).try_into().unwrap();
        let mut cipher = Cipher::new(iv);
        let mut encrypted = plaintext.clone();
        for chunk in encrypted.chunks_mut(7) {
            cipher.apply(&aes, mode, chunk, true);
        }
        assert_eq!(encrypted, hex(expected));
        let mut cipher = Cipher::new(iv);
        for chunk in encrypted.chunks_mut(11) {
            cipher.apply(&aes, mode, chunk, false);
        }
        assert_eq!(encrypted, plaintext);
    }
    assert_eq!(
        &evp_bytes_to_key("password", 32),
        hex("5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08").as_slice()
    );
}

fn config(listener: &TcpListener, obfs: bool, cipher: &str) -> OutboundConfig {
    profile(listener.local_addr().unwrap().port(), obfs, cipher)
}

fn profile(port: u16, obfs: bool, cipher: &str) -> OutboundConfig {
    OutboundConfig::ShadowsocksR {
        name: "ssr".into(),
        server: "127.0.0.1".into(),
        port,
        cipher: cipher.into(),
        password: "password".into(),
        protocol: String::new(),
        protocol_param: None,
        obfs: if obfs {
            "http_simple".into()
        } else {
            "plain".into()
        },
        obfs_param: obfs.then(|| "front.example#X-Test: value\\nUser-Agent: mock".into()),
        dialer_proxy: obfs.then(|| "hop".into()),
    }
}

#[tokio::test]
async fn udp_encrypts_each_datagram_with_its_own_iv() {
    timeout(Duration::from_secs(10), async {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for (cipher, mode, key_len) in [
            ("aes-128-cfb", Mode::Cfb, 16),
            ("aes-256-cfb", Mode::Cfb, 32),
            ("aes-128-ctr", Mode::Ctr, 16),
            ("aes-256-ctr", Mode::Ctr, 32),
        ] {
            let registry = OutboundRegistry::from_configs(&[
                profile(port, true, cipher),
                OutboundConfig::Direct { name: "hop".into() },
            ])
            .unwrap();
            let socket = registry.resolve("ssr").unwrap().dial_udp().await.unwrap();
            let target = TargetAddr::Domain("dest.test".into(), 53);
            let server = async {
                let aes = Aes::new(&evp_bytes_to_key("password", key_len)[..key_len]);
                let mut previous = None;
                for (index, payload) in [b"ping".as_slice(), b""].into_iter().enumerate() {
                    let mut wire = [0; 64];
                    let (len, peer) = listener.recv_from(&mut wire).await.unwrap();
                    let iv: [u8; BLOCK] = wire[..BLOCK].try_into().unwrap();
                    assert_ne!(previous, Some(iv));
                    previous = Some(iv);
                    Cipher::new(iv).apply(&aes, mode, &mut wire[BLOCK..len], false);
                    assert_eq!(
                        &wire[BLOCK..len],
                        &[b"\x03\x09dest.test\0\x35".as_slice(), payload].concat()
                    );
                    let iv = [0xab + index as u8; BLOCK];
                    let mut reply =
                        [iv.as_slice(), b"\x01\x01\x01\x01\x01\0\x35", payload].concat();
                    Cipher::new(iv).apply(&aes, mode, &mut reply[BLOCK..], true);
                    listener.send_to(b"truncated", peer).await.unwrap();
                    listener.send_to(&reply, peer).await.unwrap();
                }
            };
            let client = async {
                let mut response = [0; 32];
                for payload in [b"ping".as_slice(), b""] {
                    assert_eq!(
                        socket.send_to(payload, &target).await.unwrap(),
                        payload.len()
                    );
                    let (size, source) = socket.recv_from(&mut response).await.unwrap();
                    assert_eq!(source, TargetAddr::Ip("1.1.1.1:53".parse().unwrap()));
                    assert_eq!(&response[..size], payload);
                }
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

async fn roundtrip(obfs: bool, post: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = TargetAddr::Domain("echo.example".into(), 443);
    let mut address = Vec::new();
    append_socks_target(&mut address, &target).unwrap();
    let mut profile = config(
        &listener,
        obfs,
        if obfs { "aes-256-ctr" } else { "aes-128-cfb" },
    );
    if post {
        let OutboundConfig::ShadowsocksR {
            obfs, obfs_param, ..
        } = &mut profile
        else {
            unreachable!()
        };
        *obfs = "http_post".into();
        *obfs_param = Some("front.example".into());
    }
    let registry =
        OutboundRegistry::from_configs(&[profile, OutboundConfig::Direct { name: "hop".into() }])
            .unwrap();
    let outbound = registry.resolve("ssr").unwrap();
    let mode = if obfs { Mode::Ctr } else { Mode::Cfb };
    let expected_target = target.clone();
    let echo = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let aes = if obfs {
            Aes::new(&hex(
                "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08",
            ))
        } else {
            Aes::new(&hex("5f4dcc3b5aa765d61d8327deb882cf99"))
        };
        let mut request = vec![0; BLOCK + address.len()];
        if obfs {
            let header = http::read_header(&mut socket, &mut 4096).await.unwrap();
            let header = String::from_utf8(header).unwrap();
            assert!(header.contains(&format!("\r\nHost: front.example:{port}\r\n")));
            if post {
                assert!(header.contains("\r\nContent-Type: multipart/form-data; boundary="));
            } else {
                assert!(header.contains("\r\nX-Test: value\r\nUser-Agent: mock\r\n"));
            }
            let path = header
                .strip_prefix(if post { "POST /" } else { "GET /" })
                .unwrap()
                .split_once(" HTTP/1.1\r\n")
                .unwrap()
                .0;
            let bytes = path
                .strip_prefix('%')
                .unwrap()
                .split('%')
                .collect::<String>();
            request = hex(&bytes);
        } else {
            socket.read_exact(&mut request).await.unwrap();
        }
        let mut reader = Cipher::new(request[..BLOCK].try_into().unwrap());
        reader.apply(&aes, mode, &mut request[BLOCK..], false);
        assert_eq!(
            parse_socks_target(&request[BLOCK..]).unwrap(),
            Some((expected_target, address.len()))
        );

        let response_iv = [0x91; BLOCK];
        let mut writer = Cipher::new(response_iv);
        if obfs {
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nX-Test: split\r")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            let mut first = b"\n\r\n".to_vec();
            first.extend_from_slice(&response_iv[..5]);
            socket.write_all(&first).await.unwrap();
        } else {
            socket.write_all(&response_iv[..5]).await.unwrap();
        }
        tokio::task::yield_now().await;
        let mut first = b"ready".to_vec();
        writer.apply(&aes, mode, &mut first, true);
        let mut wire = response_iv[5..].to_vec();
        wire.extend_from_slice(&first);
        socket.write_all(&wire).await.unwrap();

        let mut chunk = [0; 997];
        loop {
            let len = socket.read(&mut chunk).await.unwrap();
            if len == 0 {
                break;
            }
            let body = &mut chunk[..len];
            reader.apply(&aes, mode, body, false);
            writer.apply(&aes, mode, body, true);
            socket.write_all(body).await.unwrap();
        }
    });

    timeout(Duration::from_secs(10), async {
        let mut stream = outbound.dial_tcp(&target).await.unwrap();
        let mut ready = [0; 5];
        stream.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        let payload = (0..128_000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let (mut read, mut write) = tokio::io::split(stream);
        let (written, received) = tokio::join!(
            async {
                for part in payload.chunks(3001) {
                    write.write_all(part).await?;
                }
                write.shutdown().await
            },
            async {
                let mut output = Vec::new();
                read.read_to_end(&mut output).await.map(|_| output)
            }
        );
        written.unwrap();
        assert_eq!(received.unwrap(), payload);
        echo.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn origin_plain_tcp_roundtrip() {
    roundtrip(false, false).await;
}

#[tokio::test]
async fn legacy_ciphers_round_trip_tcp_and_udp_with_their_iv_lengths() {
    timeout(Duration::from_secs(5), async {
        for (cipher, iv_len) in [
            ("none", 0),
            ("rc4-md5", 16),
            ("chacha20", 8),
            ("chacha20-ietf", 12),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let udp = UdpSocket::bind(listener.local_addr().unwrap())
                .await
                .unwrap();
            let config = config(&listener, false, cipher);
            let proxy = OutboundRegistry::from_configs(std::slice::from_ref(&config))
                .unwrap()
                .resolve("ssr")
                .unwrap();
            let method =
                ShadowsocksR::new(Endpoint::new("127.0.0.1", 1, None, None).unwrap(), &config)
                    .unwrap()
                    .method;
            let target = TargetAddr::Ip("1.2.3.4:53".parse().unwrap());
            let request = b"\x01\x01\x02\x03\x04\x00\x35ping";
            let client = async {
                let mut tcp = proxy.dial_tcp(&target).await.unwrap();
                tcp.write_all(b"ping").await.unwrap();
                tcp.shutdown().await.unwrap();
                let mut reply = Vec::new();
                tcp.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"pong");
                let socket = proxy.dial_udp().await.unwrap();
                socket.send_to(b"ping", &target).await.unwrap();
                let mut packet = [0; 4];
                assert_eq!(socket.recv_from(&mut packet).await.unwrap(), (4, target));
                assert_eq!(&packet, b"ping");
            };
            let server = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut iv = [0; BLOCK];
                tcp.read_exact(&mut iv[..iv_len]).await.unwrap();
                let mut data = Vec::new();
                tcp.read_to_end(&mut data).await.unwrap();
                method.cipher(iv).apply(&mut data, false).unwrap();
                assert_eq!(data, request);
                let iv = [0x62; BLOCK];
                let mut reply = *b"pong";
                method.cipher(iv).apply(&mut reply, true).unwrap();
                tcp.write_all(&iv[..iv_len]).await.unwrap();
                tcp.write_all(&reply).await.unwrap();
                tcp.shutdown().await.unwrap();
                let mut packet = [0; 128];
                let (size, peer) = udp.recv_from(&mut packet).await.unwrap();
                let mut iv = [0; BLOCK];
                iv[..iv_len].copy_from_slice(&packet[..iv_len]);
                let mut payload = packet[iv_len..size].to_vec();
                method.cipher(iv).apply(&mut payload, false).unwrap();
                assert_eq!(payload, request);
                udp.send_to(&packet[..size], peer).await.unwrap();
            };
            tokio::join!(client, server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_simple_tcp_roundtrip_over_named_dialer() {
    roundtrip(true, false).await;
}

#[tokio::test]
async fn http_post_tcp_roundtrip_over_named_dialer() {
    roundtrip(true, true).await;
}

#[tokio::test]
async fn unsupported_plugin_and_malformed_http_header_are_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut profile = config(&listener, false, "aes-128-cfb");
    if let OutboundConfig::ShadowsocksR { protocol, .. } = &mut profile {
        *protocol = "auth_chain_unknown".into();
    }
    assert!(matches!(
        OutboundRegistry::from_configs(&[profile]),
        Err(CoreError::Unsupported(_))
    ));
    let mut profile = config(&listener, true, "aes-128-cfb");
    if let OutboundConfig::ShadowsocksR {
        obfs_param,
        dialer_proxy,
        ..
    } = &mut profile
    {
        *obfs_param = Some("front.example#Host: injected.example".into());
        *dialer_proxy = None;
    }
    assert!(matches!(
        OutboundRegistry::from_configs(&[profile]),
        Err(CoreError::InvalidConfig(_))
    ));
}
