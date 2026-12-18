use std::{sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

use crate::{
    config::{OutboundConfig, TransportConfig},
    outbound::{
        http,
        tests::{test_server_tls, test_tls},
        transport::Transport,
        Endpoint, OutboundRegistry,
    },
    traits::OutboundResolver,
    types::TargetAddr,
};

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const VLESS: &[u8] = b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01\x1f\x90\x02\x09dest.test";
const TROJAN: &[u8] = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x09dest.test\x1f\x90\r\n";

#[tokio::test]
async fn split_modes_use_one_h2_session_and_preserve_downlink_after_shutdown() {
    timeout(TEST_TIMEOUT, async {
        for mode in ["packet-up", "stream-up"] {
            for tls in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let endpoint = Endpoint { target: TargetAddr::Ip(listener.local_addr().unwrap()), dialer: None, interface: None, dns: None };
                let server = async {
                    let (socket, _) = listener.accept().await.unwrap();
                    let socket: BoxedStream = if tls { Box::new(tls_acceptor(b"h2").accept(socket).await.unwrap()) } else { Box::new(socket) };
                    let mut conn = h2::server::handshake(socket).await.unwrap();
                    let (get, mut download) = conn.accept().await.unwrap().unwrap();
                    let mut down = download.send_response(::http::Response::new(()), false).unwrap();
                    assert_eq!(get.method(), Method::GET);
                    assert!(get.body().is_end_stream());
                    let path = get.uri().path().to_owned();
                    assert!(uuid::Uuid::parse_str(path.strip_prefix("/proxy/").unwrap()).is_ok());
                    assert_eq!(get.uri().query(), Some("q=two"));
                    assert_eq!(get.uri().authority().unwrap(), "proxy.test");
                    for seq in 0..if mode == "packet-up" { 2 } else { 1 } {
                        let (post, mut response) = conn.accept().await.unwrap().unwrap();
                        assert_eq!(post.method(), Method::POST);
                        assert_eq!(post.uri().query(), Some("q=two"));
                        if mode == "packet-up" {
                            assert_eq!(post.uri().path(), format!("{path}/{seq}"));
                            assert_eq!(post.headers()[::http::header::CONTENT_LENGTH], "5");
                        } else {
                            assert_eq!(post.uri().path(), path);
                        }
                        let mut body = post.into_body();
                        let mut upload = response.send_response(::http::Response::new(()), false).unwrap();
                        let exchange = async {
                            let mut result = Vec::new();
                            while let Some(bytes) = body.data().await {
                                let bytes = bytes.unwrap();
                                body.flow_control().release_capacity(bytes.len()).unwrap();
                                result.extend_from_slice(&bytes);
                            }
                            upload.send_data(Bytes::new(), true).unwrap();
                            result
                        };
                        let result = tokio::select! { data = exchange => data, request = conn.accept() => panic!("unexpected H2 event: {request:?}") };
                        if mode == "packet-up" {
                            assert_eq!(result, [b"hello", b"world"][seq]);
                        } else {
                            assert_eq!(result, b"helloworld");
                        }
                    }
                    down.send_data(Bytes::from_static(b"response"), true).unwrap();
                    conn.graceful_shutdown();
                    while conn.accept().await.is_some_and(|event| event.is_ok()) {}
                };
                let client = async {
                    let config = TransportConfig::Xhttp { headers: Default::default(), no_grpc_header: false, sc_max_each_post_bytes: None, sc_min_posts_interval_ms: None, x_padding_bytes: None,  path: "/proxy?q=two".into(), host: Some("proxy.test".into()), mode: Some(mode.into()) };
                    let tls_config = tls.then(|| test_tls(true, &[]));
                    let transport = Transport::new("127.0.0.1", tls_config.as_ref(), Some(&config)).unwrap();
                    let mut stream = transport.connect(&endpoint).await.unwrap();
                    stream.write_all(b"hello").await.unwrap();
                    stream.flush().await.unwrap();
                    stream.write_all(b"world").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"response");
                };
                tokio::join!(server, client);
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn split_modes_use_http1_after_tls_alpn_fallback() {
    timeout(TEST_TIMEOUT, async {
        for (mode, request_body) in [
            ("packet-up", b"hello".as_slice()),
            ("stream-up", b"5\r\nhello\r\n0\r\n\r\n".as_slice()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = Endpoint { target: TargetAddr::Ip(listener.local_addr().unwrap()), dialer: None, interface: None, dns: None };
            let server = async {
                let acceptor = tls_acceptor(b"http/1.1");
                let mut download = BufReader::new(acceptor.accept(listener.accept().await.unwrap().0).await.unwrap());
                let headers = http::read_header(&mut download, &mut 4096).await.unwrap();
                let uri = std::str::from_utf8(&headers).unwrap().lines().next().unwrap();
                let uri = uri.strip_prefix("GET /proxy/").unwrap().strip_suffix(" HTTP/1.1").unwrap();
                let id = uuid::Uuid::parse_str(uri).unwrap();
                let mut upload = BufReader::new(acceptor.accept(listener.accept().await.unwrap().0).await.unwrap());
                let headers = http::read_header(&mut upload, &mut 4096).await.unwrap();
                let headers = std::str::from_utf8(&headers).unwrap();
                let suffix = if mode == "packet-up" { "/0" } else { "" };
                assert!(headers.starts_with(&format!("POST /proxy/{id}{suffix} HTTP/1.1\r\n")));
                assert!(headers.contains(if mode == "packet-up" { "Content-Length: 5\r\n" } else { "Transfer-Encoding: chunked\r\n" }));
                let mut wire = vec![0; request_body.len()];
                upload.read_exact(&mut wire).await.unwrap();
                assert_eq!(wire, request_body);
                upload.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                download.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n").await.unwrap();
                upload.shutdown().await.unwrap();
                download.shutdown().await.unwrap();
            };
            let client = async {
                let config = TransportConfig::Xhttp { headers: Default::default(), no_grpc_header: false, sc_max_each_post_bytes: None, sc_min_posts_interval_ms: None, x_padding_bytes: None,  path: "/proxy".into(), host: None, mode: Some(mode.into()) };
                let tls = test_tls(true, &[]);
                let transport = Transport::new("127.0.0.1", Some(&tls), Some(&config)).unwrap();
                let mut stream = transport.connect(&endpoint).await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"pong");
            };
            tokio::join!(server, client);
        }
    }).await.unwrap();
}

fn config(host: Option<&str>) -> TransportConfig {
    TransportConfig::Xhttp {
        headers: Default::default(),
        no_grpc_header: false,
        sc_max_each_post_bytes: None,
        sc_min_posts_interval_ms: None,
        x_padding_bytes: None,
        path: "proxy?q=one".into(),
        host: host.map(str::to_owned),
        mode: Some("auto".into()),
    }
}

fn tls_acceptor(alpn: &[u8]) -> tokio_rustls::TlsAcceptor {
    let mut config = test_server_tls(alpn);
    if alpn.is_empty() {
        config.alpn_protocols.clear();
    }
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn assert_referer(referer: &str, prefix: &str) {
    let padding = referer.strip_prefix(prefix).unwrap();
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
}

fn assert_request(request: &Request<RecvStream>, scheme: &str, host: &str) {
    assert_eq!(request.method(), ::http::Method::POST);
    assert_eq!(request.uri().scheme_str(), Some(scheme));
    assert_eq!(request.uri().authority().unwrap().as_str(), host);
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/proxy/?q=one"
    );
    assert_eq!(request.headers()[CONTENT_TYPE], "application/grpc");
    assert!(request.headers()[USER_AGENT]
        .to_str()
        .unwrap()
        .starts_with("IceCore/"));
    assert_referer(
        request.headers()[REFERER].to_str().unwrap(),
        &format!("{scheme}://{host}/proxy/?x_padding="),
    );
}

async fn send(mut send: h2::SendStream<Bytes>, mut reply: Bytes) {
    while !reply.is_empty() {
        send.reserve_capacity(reply.len());
        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .unwrap()
            .unwrap();
        let chunk = reply.split_to(reply.len().min(capacity));
        send.send_data(chunk, reply.is_empty()).unwrap();
    }
}

#[tokio::test]
async fn xhttp_h2_tls_runs_vless_and_trojan_under_flow_control() {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = TargetAddr::Domain("dest.test".into(), 8080);
        let upload = vec![0xa5; 112_087];
        let download = vec![0x5a; 116_279];
        for vless in [true, false] {
            let tls = test_tls(true, &[]);
            let host = if vless {
                "front.test:8443"
            } else {
                "proxy.test"
            };
            let transport = Some(config(vless.then_some(host)));
            let profile = if vless {
                OutboundConfig::Vless {
                    encryption: None,
                    packet_encoding: None,
                    smux: None,
                    name: "proxy".into(),
                    server: "127.0.0.1".into(),
                    port,
                    uuid: UUID.into(),
                    flow: None,
                    tls: Some(tls),
                    transport,
                    dialer_proxy: Some("hop".into()),
                }
            } else {
                OutboundConfig::Trojan {
                    smux: None,
                    name: "proxy".into(),
                    server: "127.0.0.1".into(),
                    port,
                    password: "password".into(),
                    tls,
                    transport,
                    ss_cipher: None,
                    ss_password: None,
                    dialer_proxy: Some("hop".into()),
                }
            };
            let registry = OutboundRegistry::from_configs(&[
                profile,
                OutboundConfig::Direct { name: "hop".into() },
            ])
            .unwrap();
            let proxy = registry.resolve("proxy").unwrap();
            let (consumed, response_read) = tokio::sync::oneshot::channel();
            let (received, request_read) = tokio::sync::oneshot::channel();

            let server = async {
                let stream = tls_acceptor(b"h2")
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut h2 = h2::server::handshake(stream).await.unwrap();
                let (req, mut res) = h2.accept().await.unwrap().unwrap();
                assert_request(&req, "https", host);
                let exchange = async {
                    let mut recv = req.into_body();
                    // The proxy protocol must write before the HTTP response is available.
                    let mut wire = recv.data().await.unwrap().unwrap().to_vec();
                    recv.flow_control().release_capacity(wire.len()).unwrap();
                    let response = ::http::Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header("x-padding", "XXXXX")
                        .body(())
                        .unwrap();
                    let send_body = res.send_response(response, false).unwrap();
                    let mut reply = Vec::new();
                    if vless {
                        reply.extend_from_slice(b"\0\0");
                    }
                    reply.extend_from_slice(&download);
                    let receive = async {
                        while let Some(frame) = recv.data().await {
                            let frame = frame.unwrap();
                            recv.flow_control().release_capacity(frame.len()).unwrap();
                            wire.extend_from_slice(&frame);
                        }
                        let (header, payload) =
                            wire.split_at(if vless { VLESS.len() } else { TROJAN.len() });
                        assert_eq!(header, if vless { VLESS } else { TROJAN });
                        assert_eq!(payload, upload);
                    };
                    tokio::join!(send(send_body, reply.into()), receive);
                    received.send(()).unwrap();
                    response_read.await.unwrap();
                };
                tokio::select! {
                    _ = exchange => {},
                    event = h2.accept() => panic!("unexpected H2 event during exchange: {event:?}"),
                }
            };
            let client = async {
                let stream = proxy.dial_tcp(&target).await.unwrap();
                let (mut read, mut write) = tokio::io::split(stream);
                let receive = async {
                    let mut bytes = Vec::new();
                    read.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(bytes, download);
                };
                let send = async {
                    write.write_all(&upload).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                tokio::join!(receive, send);
                request_read.await.unwrap();
                consumed.send(()).unwrap();
                (read, write)
            };
            // Keep the stream alive until the server stops polling its connection.
            let ((), _client_halves) = tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_cleartext_prefers_h2c_before_post() {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            None,
            None,
        )
        .unwrap();
        let transport = Transport::new("127.0.0.1", None, Some(&config(None))).unwrap();
        let server = async {
            let mut h2 = h2::server::handshake(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let (req, mut res) = h2.accept().await.unwrap().unwrap();
            assert_request(&req, "http", "127.0.0.1");
            let driver = tokio::spawn(async move {
                assert!(h2.accept().await.is_none());
            });
            let mut recv = req.into_body();
            assert_eq!(recv.data().await.unwrap().unwrap(), "ping");
            while let Some(frame) = recv.data().await {
                assert!(frame.unwrap().is_empty());
            }
            let mut send = res.send_response(::http::Response::new(()), false).unwrap();
            send.send_data(Bytes::from_static(b"pong"), true).unwrap();
            driver.await.unwrap();
        };
        let client = async {
            let mut stream = transport.connect(&endpoint).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
            drop(stream);
            drop(transport);
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_auto_and_stream_one_use_separate_tls_h2_connections() {
    timeout(TEST_TIMEOUT, async {
        for mode in [None, Some("auto"), Some("stream-one")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = Endpoint::new(
                "127.0.0.1",
                listener.local_addr().unwrap().port(),
                None,
                None,
            )
            .unwrap();
            let tls = test_tls(true, &[]);
            let mut config = config(None);
            let TransportConfig::Xhttp {
                mode: configured, ..
            } = &mut config
            else {
                unreachable!()
            };
            *configured = mode.map(str::to_owned);
            let transport = Transport::new("127.0.0.1", Some(&tls), Some(&config)).unwrap();
            let (consumed, response_read) = tokio::sync::watch::channel(false);
            let serve = |socket, mut response_read: tokio::sync::watch::Receiver<bool>| async move {
                let socket = tls_acceptor(b"h2").accept(socket).await.unwrap();
                let mut h2 = h2::server::handshake(socket).await.unwrap();
                let (request, mut response) = h2.accept().await.unwrap().unwrap();
                assert_eq!(request.method(), Method::POST);
                let exchange = async {
                    let mut body = request.into_body();
                    assert_eq!(body.data().await.unwrap().unwrap(), "ping");
                    while let Some(frame) = body.data().await {
                        assert!(frame.unwrap().is_empty());
                    }
                    let mut body = response
                        .send_response(::http::Response::new(()), false)
                        .unwrap();
                    body.send_data(Bytes::from_static(b"po"), false).unwrap();
                    body.send_data(Bytes::from_static(b"ng"), true).unwrap();
                    response_read.wait_for(|consumed| *consumed).await.unwrap();
                };
                tokio::select! {
                    biased;
                    _ = exchange => {}
                    event = h2.accept() => panic!("unexpected HTTP/2 event: {event:?}"),
                }
            };
            let server = async {
                let first = listener.accept().await.unwrap().0;
                let second = listener.accept().await.unwrap().0;
                tokio::join!(
                    serve(first, response_read.clone()),
                    serve(second, response_read)
                );
            };
            let exchange = || async {
                let mut stream = transport.connect(&endpoint).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"pong");
                stream
            };
            let client = async {
                let streams = tokio::join!(exchange(), exchange());
                consumed.send(true).unwrap();
                streams
            };
            let ((), _streams) = tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

async fn h1_echo(stream: impl AsyncRead + AsyncWrite + Unpin, scheme: &str, host: &str) {
    let mut stream = BufReader::new(stream);
    let header = http::read_header(&mut stream, &mut 4096).await.unwrap();
    let header = std::str::from_utf8(&header).unwrap();
    assert!(header.starts_with("POST /proxy/?q=one HTTP/1.1\r\n"));
    assert!(header.contains("Transfer-Encoding: chunked\r\n"));
    assert!(header.contains(&format!("host: {host}\r\n")));
    let referer = header
        .lines()
        .find_map(|line| line.strip_prefix("referer: "))
        .unwrap();
    assert_referer(referer, &format!("{scheme}://{host}/proxy/?x_padding="));
    let mut wire = [0; 9];
    stream.read_exact(&mut wire).await.unwrap();
    assert_eq!(&wire, b"4\r\nping\r\n");
    stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX-Padding: XXXX\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=ok\r\npo\r\n").await.unwrap();
    stream.flush().await.unwrap();
    let mut end = [0; 5];
    stream.read_exact(&mut end).await.unwrap();
    assert_eq!(&end, b"0\r\n\r\n");
    stream
        .write_all(b"2\r\nng\r\n0\r\nX-Final: yes\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.read_u8().await.ok(), None);
}

#[tokio::test]
async fn xhttp_http1_is_full_duplex_with_or_without_tls() {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            None,
            None,
        )
        .unwrap();
        for tls in [true, false] {
            let tls_config = tls.then(|| test_tls(true, &[]));
            let transport =
                Transport::new("127.0.0.1", tls_config.as_ref(), Some(&config(None))).unwrap();
            let server = async {
                let mut stream = listener.accept().await.unwrap().0;
                if tls {
                    let stream = tls_acceptor(b"").accept(stream).await.unwrap();
                    h1_echo(stream, "https", "proxy.test").await;
                } else {
                    let mut preface = [0; 24];
                    stream.read_exact(&mut preface).await.unwrap();
                    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                    drop(stream);
                    h1_echo(listener.accept().await.unwrap().0, "http", "127.0.0.1").await;
                }
            };
            let client = async {
                let mut stream = transport.connect(&endpoint).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut first = [0; 2];
                stream.read_exact(&mut first).await.unwrap();
                assert_eq!(&first, b"po");
                stream.shutdown().await.unwrap();
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, b"ng");
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_http1_rejects_bad_status_and_truncated_chunked_body() {
    timeout(TEST_TIMEOUT, async {
        for (reply, error_kind) in [
            (
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".as_slice(),
                io::ErrorKind::Other,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nxy".as_slice(),
                io::ErrorKind::UnexpectedEof,
            ),
        ] {
            let (client, server) = tokio::io::duplex(2048);
            let xhttp = Xhttp::new("/", "test.example", None).unwrap();
            let server = async {
                let mut server = BufReader::new(server);
                http::read_header(&mut server, &mut 4096).await.unwrap();
                server.write_all(reply).await.unwrap();
                server.shutdown().await.unwrap();
            };
            let client = async {
                let mut stream = h1::post(Box::new(client), xhttp.request(false))
                    .await
                    .unwrap();
                let error = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
                assert_eq!(error.kind(), error_kind);
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[test]
fn xhttp_validates_modes_paths_and_hosts() {
    for mode in [None, Some(""), Some("auto"), Some("stream-one")] {
        let xhttp = Xhttp::new("?q=yes", "::1", mode).unwrap();
        assert_eq!(xhttp.request(false).uri(), "http://[::1]/?q=yes");
    }
    assert!(matches!(
        Xhttp::new("/", "example.com", Some("unknown")),
        Err(CoreError::Unsupported(_))
    ));
    assert!(Xhttp::new("/a#b", "example.com", None).is_err());
    assert!(Xhttp::new("\r\nX-Invalid: yes", "example.com", None).is_err());
    assert!(Xhttp::new("/", "bad@host.example", None).is_err());

    let request = Xhttp::new("/proxy?x_padding=original", "example.com", None)
        .unwrap()
        .request(true);
    assert_eq!(request.uri().query(), Some("x_padding=original"));
    assert_referer(
        request.headers()[REFERER].to_str().unwrap(),
        "https://example.com/proxy/?x_padding=",
    );
}
