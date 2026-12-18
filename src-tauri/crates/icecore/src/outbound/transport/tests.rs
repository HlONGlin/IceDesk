use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    net::TcpListener,
    time::timeout,
};
use tokio_tungstenite::tungstenite::protocol::frame::{
    coding::{Data, OpCode},
    Frame,
};

use super::*;
use crate::{
    config::{OutboundConfig, RealityConfig},
    outbound::{tests::tls_acceptor, OutboundRegistry},
    traits::OutboundResolver,
    types::TargetAddr,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const TROJAN: &[u8] = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x09dest.test\x1f\x90\r\n";
const VLESS: &[u8] = b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01\x1f\x90\x02\x09dest.test";

pub(in crate::outbound) fn headers() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("hOsT".into(), "virtual.test".into()),
        ("X-Test".into(), "icecore".into()),
    ])
}

pub(in crate::outbound) async fn read_handshake<T: AsyncRead + AsyncWrite + Unpin>(
    server: T,
    path: &str,
) -> (BufReader<T>, String) {
    let mut server = BufReader::new(server);
    let request = http::read_header(&mut server, &mut 4096).await.unwrap();
    let request = std::str::from_utf8(&request).unwrap();
    let mut lines = request.split("\r\n");
    assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
    let mut headers = BTreeMap::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').unwrap();
        assert!(headers
            .insert(name.to_ascii_lowercase(), value.trim())
            .is_none());
    }
    assert_eq!(headers["host"], "virtual.test");
    assert_eq!(headers["x-test"], "icecore");
    assert_eq!(headers["connection"], "Upgrade");
    assert_eq!(headers["upgrade"], "websocket");
    assert_eq!(headers["sec-websocket-version"], "13");
    assert_eq!(
        STANDARD.decode(headers["sec-websocket-key"]).unwrap().len(),
        16
    );
    (server, headers["sec-websocket-key"].into())
}

pub(in crate::outbound) async fn ws_server<T: AsyncRead + AsyncWrite + Unpin>(
    server: T,
    path: &str,
) -> WebSocketStream<BufReader<T>> {
    let (mut server, key) = read_handshake(server, path).await;
    let accept = websocket_accept(&key);
    let response = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, upgRade\r\nUpgrade: Websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    server.write_all(response.as_bytes()).await.unwrap();
    server.flush().await.unwrap();
    WebSocketStream::from_raw_socket(server, Role::Server, None).await
}

fn endpoint() -> Endpoint {
    Endpoint::new("127.0.0.1", 80, None, None).unwrap()
}

#[tokio::test]
async fn websocket_early_data_moves_first_bytes_into_upgrade_header() {
    timeout(TIMEOUT, async {
        for header in [None, Some("X-Early-Data")] {
            let (client, server) = tokio::io::duplex(128);
            let mut upgrade = Upgrade::new("/early", &BTreeMap::new(), true).unwrap();
            upgrade.early = websocket_early::Config::new(4, header, &BTreeMap::new()).unwrap();
            let mut client = websocket_early::wrap(Box::new(client), endpoint(), Arc::new(upgrade), 4);
            let (client, server) = tokio::join!(async {
                client.write_all(b"pingbody").await.unwrap();
                client.flush().await.unwrap();
                let mut reply = [0; 4];
                client.read_exact(&mut reply).await.unwrap();
                reply
            }, async {
                let mut raw = BufReader::new(server);
                let request = http::read_header(&mut raw, &mut 4096).await.unwrap();
                let header = header.unwrap_or("Sec-WebSocket-Protocol");
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.contains(&format!("{header}: cGluZw\r\n")));
                let key = request.lines().find_map(|line| line.strip_prefix("Sec-WebSocket-Key: ")).unwrap();
                let accept = websocket_accept(key);
                let echoed = if header == "Sec-WebSocket-Protocol" { format!("{header}: cGluZw\r\n") } else { String::new() };
                raw.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n{echoed}\r\n").as_bytes()).await.unwrap();
                let mut ws = WebSocketStream::from_raw_socket(raw, Role::Server, None).await;
                let data = ws.next().await.unwrap().unwrap();
                ws.send(Message::Binary(Bytes::from_static(b"pong"))).await.unwrap();
                data.into_data()
            });
            assert_eq!(&client, b"pong");
            assert_eq!(server, b"body".as_slice());
        }
    }).await.unwrap();
}

#[tokio::test]
async fn classic_http_transport_preserves_body_after_fragmented_response_header() {
    timeout(TIMEOUT, async {
        let (client, server) = tokio::io::duplex(128);
        let transport =
            http_transport::Http::new("path?q=1", &["cover.test".into()], Some("POST"), &headers())
                .unwrap();
        let client = async {
            let mut stream = transport
                .connect(Box::new(client), &endpoint())
                .await
                .unwrap();
            stream.write_all(b"up").await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"down");
        };
        let server = async {
            let mut server = BufReader::new(server);
            let request = http::read_header(&mut server, &mut 4096).await.unwrap();
            let mut lines = std::str::from_utf8(&request).unwrap().split("\r\n");
            assert_eq!(lines.next(), Some("POST /path?q=1 HTTP/1.1"));
            let headers: BTreeMap<_, _> = lines
                .take_while(|line| !line.is_empty())
                .map(|line| line.split_once(": ").unwrap())
                .collect();
            assert_eq!(headers["host"], "virtual.test");
            assert_eq!(headers["x-test"], "icecore");
            let mut payload = [0; 2];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"up");
            server.write_all(b"HTTP/1.1 200 OK\r\n\r").await.unwrap();
            tokio::task::yield_now().await;
            server.write_all(b"\ndown").await.unwrap();
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[test]
fn websocket_accept_matches_rfc_vector() {
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[tokio::test]
async fn http2_post_round_trips_under_tls_and_h2c_with_rotating_authorities() {
    timeout(TIMEOUT, async {
        for tls in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let endpoint = Endpoint::new(
                "127.0.0.1",
                listener.local_addr().unwrap().port(),
                None,
                None,
            )
            .unwrap();
            let tls_config = tls.then(|| crate::outbound::tests::test_tls(true, &["http/1.1"]));
            let transport = Transport::new(
                "127.0.0.1",
                tls_config.as_ref(),
                Some(&TransportConfig::H2 {
                    path: "cover?test=1".into(),
                    hosts: vec!["one.test".into(), "two.test".into()],
                }),
            )
            .unwrap();
            let client = async {
                for _ in 0..2 {
                    let mut stream = transport.connect(&endpoint).await.unwrap();
                    stream.write_all(b"ping").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"pong");
                }
            };
            let (done, completed) = tokio::sync::oneshot::channel();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let stream: BoxedStream = if tls {
                    let config = crate::outbound::tests::test_server_tls(b"h2");
                    Box::new(
                        tokio_rustls::TlsAcceptor::from(Arc::new(config))
                            .accept(stream)
                            .await
                            .unwrap(),
                    )
                } else {
                    Box::new(stream)
                };
                let mut conn = h2::server::handshake(stream).await.unwrap();
                for host in ["one.test", "two.test"] {
                    let (request, mut respond) = conn.accept().await.unwrap().unwrap();
                    assert_eq!(request.method(), ::http::Method::POST);
                    assert_eq!(request.uri().authority().unwrap().as_str(), host);
                    assert_eq!(
                        request.uri().path_and_query().unwrap().as_str(),
                        "/cover?test=1"
                    );
                    let mut send = respond
                        .send_response(::http::Response::new(()), false)
                        .unwrap();
                    let mut body = request.into_body();
                    let handle = async {
                        let mut received = Vec::new();
                        while let Some(bytes) = body.data().await {
                            received.extend_from_slice(&bytes.unwrap());
                        }
                        assert_eq!(received, b"ping");
                        send.send_data(Bytes::from_static(b"pong"), true).unwrap();
                    };
                    tokio::pin!(handle);
                    tokio::select! {
                        biased;
                        () = &mut handle => {},
                        next = conn.accept() => panic!("unexpected H2 accept: {next:?}"),
                    }
                }
                tokio::select! {
                    biased;
                    _ = completed => {},
                    next = conn.accept() => panic!("unexpected H2 accept: {next:?}"),
                }
            };
            tokio::join!(
                async {
                    client.await;
                    done.send(()).unwrap();
                },
                server
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_relays_fragmented_binary_and_control_frames_under_backpressure() {
    timeout(TIMEOUT, async {
        // Small in-memory socket buffers force reads and writes to make progress concurrently.
        let (client, server): (DuplexStream, _) = tokio::io::duplex(1024);
        let upgrade = Upgrade::new("/stream?mode=ws", &headers(), true).unwrap();
        let endpoint = endpoint();
        let (server, client) = tokio::join!(
            ws_server(server, "/stream?mode=ws"),
            upgrade.connect(Box::new(client), &endpoint, &[])
        );
        let upload: Vec<u8> = (0..=235).cycle().take(118_123).collect();
        let download: Vec<u8> = (0..=211).rev().cycle().take(105_633).collect();
        let mut client = client.unwrap();
        let (mut ws_write, mut ws_read) = server.split();
        let (mut client_read, mut client_write) = tokio::io::split(&mut client);
        let client_upload = async {
            client_write.write_all(&upload).await.unwrap();
            client_write.flush().await.unwrap();
        };
        let client_download = async {
            let mut received = vec![0; download.len()];
            client_read.read_exact(&mut received).await.unwrap();
            assert_eq!(received, download);
        };
        let server_upload = async {
            ws_write
                .send(Message::Frame(Frame::message(
                    Bytes::copy_from_slice(&download[..50_000]),
                    OpCode::Data(Data::Binary),
                    false,
                )))
                .await
                .unwrap();
            ws_write
                .send(Message::Ping(Bytes::from_static(b"ping")))
                .await
                .unwrap();
            ws_write
                .send(Message::Frame(Frame::message(
                    Bytes::copy_from_slice(&download[50_000..]),
                    OpCode::Data(Data::Continue),
                    true,
                )))
                .await
                .unwrap();
            ws_write
        };
        let server_download = async {
            let mut received = Vec::new();
            let mut pong = false;
            while received.len() < upload.len() || !pong {
                match ws_read.next().await.unwrap().unwrap() {
                    Message::Binary(data) => received.extend_from_slice(&data),
                    Message::Pong(data) => {
                        assert_eq!(data, b"ping".as_slice());
                        pong = true;
                    }
                    message => panic!("unexpected message {message:?}"),
                }
            }
            assert_eq!(received, upload);
            ws_read
        };
        let (_, _, mut ws_write, mut ws_read) = tokio::join!(
            client_upload,
            client_download,
            server_upload,
            server_download
        );
        let close = async {
            ws_write
                .send(Message::Binary(Bytes::from_static(b"tail")))
                .await
                .unwrap();
            ws_write.send(Message::Close(None)).await.unwrap();
            assert!(matches!(
                ws_read.next().await.unwrap().unwrap(),
                Message::Close(_)
            ));
        };
        let read = async {
            client.shutdown().await.unwrap();
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
        };
        tokio::join!(close, read);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_upgrade_keeps_response_bytes_and_passes_raw_data() {
    timeout(TIMEOUT, async {
        let upgrade = Upgrade::new("/raw?q=1", &headers(), false).unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let endpoint = endpoint();
        let server = async {
            let (mut server, _) = read_handshake(server, "/raw?q=1").await;
            server.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nEARLY").await.unwrap();
            let mut bytes = [0; 4];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            server.write_all(b"pong").await.unwrap();
        };
        let client = async {
            let mut client = upgrade.connect(Box::new(client), &endpoint, &[]).await.unwrap();
            let mut early = [0; 5];
            client.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"EARLY");
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"pong");
        };
        tokio::join!(server, client);
    }).await.unwrap();
}

#[test]
fn upgrade_validates_configuration_and_handshake() {
    assert!(Upgrade::new("/\r\nHost:other", &headers(), true).is_err());
    let fields = BTreeMap::from([("Host".into(), "x\r\nInjected: yes".into())]);
    assert!(Upgrade::new("/", &fields, true).is_err());
    let ws = Upgrade::new("", &headers(), true).unwrap();
    assert_eq!(ws.path, "/");
    assert!(ws
        .verify_response(b"HTTP/1.1 200 OK\r\n\r\n", "key", None)
        .is_err());
    assert!(ws.verify_response(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n", "key", None).is_err());
    let raw = Upgrade::new("/", &headers(), false).unwrap();
    assert!(raw
        .verify_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
            "key",
            None,
        )
        .is_err());
}

#[tokio::test]
async fn trojan_over_tls_websocket_with_a_named_dialer() {
    timeout(TIMEOUT, async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let registry = OutboundRegistry::from_configs(&[
            OutboundConfig::Trojan {
                smux: None,
                name: "trojan".into(),
                server: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                password: "password".into(),
                tls: TlsConfig {
                    server_name: Some("proxy.test".into()),
                    skip_cert_verify: true,
                    alpn: vec!["http/1.1".into()],
                    reality: None,
                    fingerprint: None,
                    ..TlsConfig::default()
                },
                transport: Some(TransportConfig::Ws {
                    path: "/trojan".into(),
                    headers: headers(),
                    max_early_data: 0,
                    early_data_header_name: None,
                }),
                ss_cipher: None,
                ss_password: None,
                dialer_proxy: Some("direct".into()),
            },
            OutboundConfig::Direct {
                name: "direct".into(),
            },
        ])
        .unwrap();
        let outbound = registry.resolve("trojan").unwrap();
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor().accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("proxy.test"));
            let mut ws = ws_server(tls, "/trojan").await;
            assert_eq!(ws.next().await.unwrap().unwrap().into_data(), TROJAN);
            assert_eq!(
                ws.next().await.unwrap().unwrap().into_data(),
                b"ping".as_slice()
            );
            ws.send(Message::Binary(Bytes::from_static(b"pong")))
                .await
                .unwrap();
            ws.send(Message::Close(None)).await.unwrap();
            assert!(matches!(
                ws.next().await.unwrap().unwrap(),
                Message::Close(_)
            ));
        };
        let client = async {
            let mut client = outbound
                .dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080))
                .await
                .unwrap();
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"pong");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_over_http_upgrade_receives_early_response_header() {
    timeout(TIMEOUT, async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let registry = OutboundRegistry::from_configs(&[OutboundConfig::Vless { encryption: None, packet_encoding: None, smux: None,
            name: "vless".into(), server: "127.0.0.1".into(), port: listener.local_addr().unwrap().port(), uuid: "00112233-4455-6677-8899-aabbccddeeff".into(), flow: None, tls: None,
            transport: Some(TransportConfig::HttpUpgrade { fast_open: false,  path: "/vless".into(), headers: headers() }), dialer_proxy: None,
        }]).unwrap();
        let outbound = registry.resolve("vless").unwrap();
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let (mut socket, _) = read_handshake(socket, "/vless").await;
            socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n\0\0").await.unwrap();
            let mut frame = [0; VLESS.len() + 4];
            socket.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame[..VLESS.len()], VLESS);
            assert_eq!(&frame[VLESS.len()..], b"ping");
            socket.write_all(b"pong").await.unwrap();
        };
        let client = async {
            let mut client = outbound.dial_tcp(&TargetAddr::Domain("dest.test".into(), 8080)).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"pong");
        };
        tokio::join!(server, client);
    }).await.unwrap();
}

#[tokio::test]
async fn http_upgrade_fast_open_writes_before_validating_the_response() {
    timeout(TIMEOUT, async {
        for valid in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = Endpoint::new("127.0.0.1", listener.local_addr().unwrap().port(), None, None).unwrap();
            let transport = Transport::new("127.0.0.1", None, Some(&TransportConfig::HttpUpgrade {
                path: "/fast".into(), headers: headers(), fast_open: true,
            })).unwrap();
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let (mut socket, _) = read_handshake(socket, "/fast").await;
                let mut upload = [0; 4];
                socket.read_exact(&mut upload).await.unwrap();
                assert_eq!(&upload, b"ping");
                let response = if valid {
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\npong".as_slice()
                } else {
                    b"HTTP/1.1 403 Forbidden\r\n\r\n"
                };
                socket.write_all(response).await.unwrap();
                socket.shutdown().await.unwrap();
            };
            let client = async {
                let mut stream = transport.connect(&endpoint).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                let result = stream.read_to_end(&mut reply).await;
                if valid {
                    assert_eq!(result.unwrap(), 4);
                    assert_eq!(reply, b"pong");
                } else {
                    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
                }
            };
            tokio::join!(server, client);
        }
    }).await.unwrap();
}

#[test]
fn reality_validates_public_key_short_id_and_sni() {
    let key = boringtun::x25519::StaticSecret::from([3; 32]);
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(boringtun::x25519::PublicKey::from(&key).as_bytes());
    let compile = |public_key: &str, short_id: &str| {
        TlsClient::new(
            "proxy.test",
            &TlsConfig {
                server_name: None,
                skip_cert_verify: true,
                alpn: vec![],
                reality: Some(RealityConfig {
                    public_key: public_key.into(),
                    short_id: short_id.into(),
                    ..RealityConfig::default()
                }),
                ..TlsConfig::default()
            },
        )
    };
    for short in ["", "aB01", "0001020304050607"] {
        assert!(compile(&public_key, short).is_ok());
    }
    for short in ["a", "gg", "001122334455667788"] {
        assert!(matches!(
            compile(&public_key, short),
            Err(CoreError::InvalidConfig(_))
        ));
    }
    for key in ["", "a", &format!("{public_key}=")] {
        assert!(matches!(compile(key, ""), Err(CoreError::InvalidConfig(_))));
    }
    let config = OutboundConfig::Vless {
        encryption: None,
        packet_encoding: None,
        smux: None,
        name: "reality".into(),
        server: "proxy.test".into(),
        port: 443,
        uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
        flow: Some("xtls-rprx-vision".into()),
        tls: Some(TlsConfig {
            server_name: None,
            skip_cert_verify: false,
            alpn: vec![],
            reality: Some(RealityConfig {
                public_key,
                short_id: String::new(),
                ..RealityConfig::default()
            }),
            ..TlsConfig::default()
        }),
        transport: None,
        dialer_proxy: None,
    };
    assert!(OutboundRegistry::from_configs(&[config]).is_ok());
}
