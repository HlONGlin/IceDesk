// Test-only self-signed localhost fixture.
const CERT: &str = "MIIBCzCBvqADAgECAgECMAUGAytlcDAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAqMAUGAytlcAMhAOfxYqEL7FWa/qGV5NzoS2lWjV0ssJY+tEbAaF4rF/LwozMwMTAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwEwYDVR0lBAwwCgYIKwYBBQUHAwEwBQYDK2VwA0EArEaq4AqDJqMGGaWp70Ck3gut3S2fwwcE6pVbhT4T2FkEIzbiEQHjYsfjL6Y6baWrt3LMGU4U/0SH8N72P66xAg==";
const KEY: &str = "MC4CAQAwBQYDK2VwBCIEICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9A";

use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore, ServerConfig,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;

fn fixture() -> (TlsAcceptor, TlsConnector) {
    let cert = CertificateDer::from(STANDARD.decode(CERT).unwrap());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(STANDARD.decode(KEY).unwrap()));
    let server = ServerConfig::builder_with_provider(upstream::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    (
        TlsAcceptor::from(Arc::new(server)),
        TlsConnector::from(Arc::new(upstream::client_tls_config(roots))),
    )
}

fn addresses() -> Vec<IpAddr> {
    vec![
        "192.0.2.10".parse().unwrap(),
        "2001:db8::10".parse().unwrap(),
    ]
}

#[test]
fn parses_encrypted_nameservers_and_rejects_invalid_urls() {
    for (input, authority) in [
        ("tls://Dns.Example.Test", "dns.example.test:853"),
        #[cfg(feature = "dns-doq")]
        ("quic://Dns.Example.Test", "dns.example.test:853"),
        ("tls://[::1]:8853", "[::1]:8853"),
        ("https://example.test/custom?feature=1", "example.test:443"),
        ("https://example.test/#PROXY", "example.test:443"),
        ("1.1.1.1#PROXY", "1.1.1.1:53"),
        ("udp://localhost:553", "localhost:553"),
    ] {
        assert_eq!(Upstream::parse(input).unwrap().authority(), authority);
    }
    assert_eq!(
        Upstream::parse("https://example.test/#PROXY")
            .unwrap()
            .outbound(),
        Some("PROXY")
    );
    assert_eq!(
        Upstream::parse("1.1.1.1#PROXY").unwrap().outbound(),
        Some("PROXY")
    );
    for input in [
        "https://user@example.test",
        "tls://example.test/dns-query",
        "udp://example.test?x=1",
        "https://example.test:0/",
        "https://example.test:65536/",
        "https://example.test/#",
        "https://example.test/#a#b",
        "https://0.0.0.0/",
        "http://example.test/dns-query",
    ] {
        assert!(Upstream::parse(input).is_err(), "{input}");
    }
}

#[tokio::test]
async fn dot_uses_length_framing_and_reuses_the_ttl_cache() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, connector) = fixture();
        let mut resolver = with_interface(
            vec![format!("tls://{}", listener.local_addr().unwrap())],
            loopback_interface(),
        );
        resolver.upstream_mut().tls = Some(connector);
        let server = async {
            for _ in 0..2 {
                let mut tls = acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let length = usize::from(tls.read_u16().await.unwrap());
                let mut request = vec![0; length];
                tls.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[12..26], b"\x07example\x04test\0");
                let reply = response(&request, 60);
                tls.write_u16(reply.len() as u16).await.unwrap();
                tls.write_all(&reply).await.unwrap();
                tls.flush().await.unwrap();
            }
        };
        let client = async {
            assert_eq!(
                resolver.resolve_ip("example.test").await.unwrap(),
                addresses()
            );
            assert_eq!(
                resolver.resolve_ip("EXAMPLE.TEST.").await.unwrap(),
                addresses()
            );
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh_posts_dns_messages_and_decodes_fixed_and_chunked_bodies() {
    timeout(Duration::from_secs(5), async {
        for path in ["", "/profiles/dns?token=example", "/"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = listener.local_addr().unwrap();
            let (acceptor, connector) = fixture();
            let mut resolver =
                with_interface(vec![format!("https://{local}{path}")], loopback_interface());
            resolver.upstream_mut().tls = Some(connector);
            let server = async {
                for chunked in [false, true] {
                    let tls = acceptor
                        .accept(listener.accept().await.unwrap().0)
                        .await
                        .unwrap();
                    let mut stream = BufReader::new(tls);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    let expected_path = if path.is_empty() || path == "/" {
                        "/dns-query"
                    } else {
                        path
                    };
                    assert_eq!(line, format!("POST {expected_path} HTTP/1.1\r\n"));
                    let mut headers = std::collections::HashMap::new();
                    loop {
                        line.clear();
                        stream.read_line(&mut line).await.unwrap();
                        if line == "\r\n" {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap();
                        headers.insert(name.to_owned(), value.trim().to_owned());
                    }
                    assert_eq!(headers["Host"], local.to_string());
                    assert_eq!(headers["Content-Type"], "application/dns-message");
                    assert_eq!(headers["Accept"], "application/dns-message");
                    let mut request = vec![0; headers["Content-Length"].parse().unwrap()];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..2], &[0, 0]);
                    let answer = response(&request, 60);
                    let mut reply =
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n".to_vec();
                    if chunked {
                        reply.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                        for chunk in answer.chunks(13) {
                            reply.extend_from_slice(
                                format!("{:x};example=1\r\n", chunk.len()).as_bytes(),
                            );
                            reply.extend_from_slice(chunk);
                            reply.extend_from_slice(b"\r\n");
                        }
                        reply.extend_from_slice(b"0\r\nX-Test: complete\r\n\r\n");
                    } else {
                        reply.extend_from_slice(
                            format!("Content-Length: {}\r\n\r\n", answer.len()).as_bytes(),
                        );
                        reply.extend_from_slice(&answer);
                    }
                    stream.write_all(&reply).await.unwrap();
                    stream.flush().await.unwrap();
                }
            };
            let client = async {
                assert_eq!(
                    resolver.resolve_ip("example.test").await.unwrap(),
                    addresses()
                );
            };
            tokio::join!(client, server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_untrusted_doh_and_races_it_with_udp() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, _) = fixture();
        let encrypted = format!("https://{}", listener.local_addr().unwrap());
        let bad_tls = async {
            for _ in 0..2 {
                let stream = listener.accept().await.unwrap().0;
                assert!(acceptor.accept(stream).await.is_err());
            }
        };
        let resolver = with_servers(vec![encrypted.clone()]);
        let (result, ()) = tokio::join!(resolver.resolve_ip("example.test"), bad_tls);
        assert!(result.is_err());

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![
            encrypted,
            format!("udp://{}", udp.local_addr().unwrap()),
        ]);
        let serve_udp = async {
            let mut packet = [0; 512];
            for _ in 0..2 {
                let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                udp.send_to(&response(&packet[..length], 60), peer)
                    .await
                    .unwrap();
            }
        };
        let (result, ()) = tokio::join!(resolver.resolve_ip("example.test"), serve_udp);
        assert_eq!(result.unwrap(), addresses());
    })
    .await
    .unwrap();
}

#[cfg(feature = "dns-doq")]
#[tokio::test]
async fn doq_loopback_validates_tls_alpn_message_id_and_fin() {
    timeout(Duration::from_secs(5), async {
        let (acceptor, connector) = fixture();
        let mut tls = (**acceptor.config()).clone();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut resolver = with_interface(
            vec![format!("quic://{}", server.local_addr().unwrap())],
            loopback_interface(),
        );
        resolver.upstream_mut().tls = Some(connector);
        let handle = |incoming: quinn::Incoming| async move {
            let connection = incoming.await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let frame = receive.read_to_end(65537).await.unwrap();
            let length = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
            assert_eq!(length, frame.len() - 2);
            assert_eq!(&frame[2..4], &[0, 0]);
            let reply = response(&frame[2..], 60);
            send.write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&reply).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        };
        let test_server = async {
            let first = tokio::spawn(handle(server.accept().await.unwrap()));
            let second = tokio::spawn(handle(server.accept().await.unwrap()));
            first.await.unwrap();
            second.await.unwrap();
        };
        let test_client = async {
            assert_eq!(
                resolver.resolve_ip("example.test").await.unwrap(),
                addresses()
            );
        };
        tokio::join!(test_server, test_client);
    })
    .await
    .unwrap();
}
