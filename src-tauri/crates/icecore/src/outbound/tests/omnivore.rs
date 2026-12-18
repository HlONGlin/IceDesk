use super::*;
use futures_util::{SinkExt, StreamExt};

fn shadowsocks(port: u16, options: Option<&str>, udp_over_tcp: bool) -> OutboundConfig {
    OutboundConfig::Shadowsocks { smux: None, uot_version: 0, 
        name: PROXY_NAME.into(),
        server: "127.0.0.1".into(),
        port,
        cipher: "none".into(),
        password: String::new(),
        plugin: options.map(|_| "v2ray-plugin".into()),
        plugin_opts: options.map(str::to_owned),
        udp_over_tcp,
        dialer_proxy: None,
    }
}

#[tokio::test]
async fn trojan_go_authentication_and_tcp_payload_are_inside_shadowsocks_aead() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        let config = OutboundConfig::Trojan { smux: None, 
            name: PROXY_NAME.into(), server: "127.0.0.1".into(), port: tcp.local_addr().unwrap().port(),
            password: "password".into(), tls: test_tls(true, &[]), transport: None,
            ss_cipher: Some("chacha20-ietf-poly1305".into()), ss_password: Some("inner password".into()),
            dialer_proxy: None,
        };
        let proxy = dialer(&[config], PROXY_NAME);
        let client = async {
            let mut stream = proxy.dial_tcp(&domain_target()).await.unwrap();
            ping(&mut stream).await;
        };
        let server = async {
            let tls = tls_acceptor().accept(tcp.accept().await.unwrap().0).await.unwrap();
            let mut stream = Shadowsocks::legacy_aead("chacha20-ietf-poly1305", "inner password")
                .unwrap().wrap(Box::new(tls)).unwrap();
            wire_equals(&mut stream, b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x09dest.test\x1f\x90\r\n").await;
            answer(&mut stream).await;
        };
        tokio::join!(client, server);
    }).await.unwrap();
}

#[tokio::test]
async fn shadowsocks_uot_v2_carries_multiple_destinations() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        let proxy = dialer(
            &[shadowsocks(tcp.local_addr().unwrap().port(), None, true)],
            PROXY_NAME,
        );
        let first = domain_target();
        let second = ip_target("1.2.3.4:53".parse().unwrap());
        let client = async {
            let udp = proxy.dial_udp().await.unwrap();
            assert_eq!(udp.send_to(b"ping", &first).await.unwrap(), 4);
            assert_eq!(udp.send_to(b"", &second).await.unwrap(), 0);
            let mut reply = [0; 4];
            assert_eq!(udp.recv_from(&mut reply).await.unwrap(), (4, second));
            assert_eq!(&reply, b"pong");
        };
        let server = async {
            let (mut raw, _) = tcp.accept().await.unwrap();
            wire_equals(
                &mut raw,
                b"\x03\x17sp.v2.udp-over-tcp.arpa\0\0\0\x03\x09dest.test\x1f\x90",
            )
            .await;
            wire_equals(
                &mut raw,
                b"\x02\x09dest.test\x1f\x90\0\x04ping\0\x01\x02\x03\x04\0\x35\0\0",
            )
            .await;
            raw.write_all(b"\0\x01\x02\x03\x04\0\x35\0\x04pong")
                .await
                .unwrap();
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shadowsocks_v2ray_plugin_upgrades_and_relays() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        let proxy = dialer(&[shadowsocks(tcp.local_addr().unwrap().port(), Some("mode=websocket;host=cover.test;path=/cover"), false)], PROXY_NAME);
        let client = async {
            let mut stream = proxy.dial_tcp(&domain_target()).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            wire_equals(&mut stream, b"pong").await;
        };
        let server = async {
            let (raw, _) = tcp.accept().await.unwrap();
            let mut raw = tokio::io::BufReader::new(raw);
            let header = http::read_header(&mut raw, &mut 4096).await.unwrap();
            let header = std::str::from_utf8(&header).unwrap();
            assert!(header.starts_with("GET /cover HTTP/1.1\r\n"));
            assert!(header.contains("\r\nHost: cover.test\r\n"));
            let key = header.lines().find_map(|line| line.strip_prefix("Sec-WebSocket-Key: ")).unwrap();
            let key = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes()));
            raw.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
            let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(raw, tokio_tungstenite::tungstenite::protocol::Role::Server, None).await;
            assert_eq!(ws.next().await.unwrap().unwrap().into_data(), &b"\x03\x09dest.test\x1f\x90"[..]);
            assert_eq!(ws.next().await.unwrap().unwrap().into_data(), &b"ping"[..]);
            ws.send(tokio_tungstenite::tungstenite::Message::Binary(bytes::Bytes::from_static(b"pong"))).await.unwrap();
        };
        tokio::join!(client, server);
    }).await.unwrap();
}
