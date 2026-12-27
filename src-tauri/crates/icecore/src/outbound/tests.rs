use std::{io, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

use crate::{config::{OutboundConfig, TlsConfig}, traits::OutboundResolver};

use super::{shadowsocks::Shadowsocks, trojan::Trojan, vless::Vless, *};

mod final_protocols;
mod omnivore;

const TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_NAME: &str = "proxy";
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn ip_target(addr: std::net::SocketAddr) -> TargetAddr {
    TargetAddr::Ip(addr)
}

fn domain_target() -> TargetAddr {
    TargetAddr::Domain("dest.test".into(), 8080)
}

async fn listener() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}

fn dialer(configs: &[OutboundConfig], name: &str) -> Arc<dyn Outbound> {
    OutboundRegistry::from_configs(configs)
        .unwrap()
        .resolve(name)
        .unwrap()
}

async fn wire_equals(stream: &mut (impl AsyncRead + Unpin), expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, expected);
}

async fn answer(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    wire_equals(stream, b"ping").await;
    stream.write_all(b"pong").await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn ping(stream: &mut BoxedStream) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    wire_equals(stream, b"pong").await;
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
}

fn socks_config(name: &str, port: u16, auth: bool, via: Option<&str>) -> OutboundConfig {
    OutboundConfig::Socks5 { tls: None, version: 0, 
        name: name.into(),
        server: "127.0.0.1".into(),
        port,
        username: auth.then(|| "user".into()),
        password: auth.then(|| "pass".into()),
        dialer_proxy: via.map(str::to_owned),
    }
}

fn http_config(port: u16, auth: bool, tls: Option<TlsConfig>, via: Option<&str>) -> OutboundConfig {
    OutboundConfig::Http { headers: Default::default(), 
        name: PROXY_NAME.into(),
        server: "127.0.0.1".into(),
        port,
        username: auth.then(|| "user".into()),
        password: auth.then(|| "pass".into()),
        tls,
        dialer_proxy: via.map(str::to_owned),
    }
}

#[tokio::test]
async fn direct_udp_round_trips_ipv4_ipv6_and_domain_and_rejects() {
    timeout(TIMEOUT, async {
        let configs = [
            OutboundConfig::Direct {
                name: "direct".into(),
            },
            OutboundConfig::Reject {
                name: "reject".into(),
            },
        ];
        assert!(matches!(
            dialer(&configs, "reject").dial_udp().await,
            Err(CoreError::Rejected)
        ));
        let client = dialer(&configs, "direct").dial_udp().await.unwrap();
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ipv6 = UdpSocket::bind("[::1]:0").await;
        let localhost = tokio::net::lookup_host(("localhost", 0))
            .await
            .unwrap()
            .next()
            .unwrap();
        let local = UdpSocket::bind(localhost).await.unwrap();
        let mut targets = vec![
            (&ipv4, ip_target(ipv4.local_addr().unwrap())),
            (
                &local,
                TargetAddr::Domain("localhost".into(), local.local_addr().unwrap().port()),
            ),
        ];
        if let Ok(ipv6) = &ipv6 {
            targets.push((ipv6, ip_target(ipv6.local_addr().unwrap())));
        }
        for (server, target) in targets {
            assert_eq!(client.send_to(b"ping", &target).await.unwrap(), 4);
            let mut buffer = [0; 32];
            let (size, peer) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], b"ping");
            server.send_to(b"", peer).await.unwrap();
            server.send_to(b"pong", peer).await.unwrap();
            assert_eq!(
                client.recv_from(&mut buffer).await.unwrap(),
                (0, ip_target(server.local_addr().unwrap()))
            );
            let (size, source) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], b"pong");
            assert_eq!(source, ip_target(server.local_addr().unwrap()));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_udp_authenticates_associates_and_ends_with_tcp_control() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy = dialer(
            &[
                socks_config(
                    PROXY_NAME,
                    tcp.local_addr().unwrap().port(),
                    true,
                    Some("direct"),
                ),
                OutboundConfig::Direct {
                    name: "direct".into(),
                },
            ],
            PROXY_NAME,
        );
        let (finish, finished) = tokio::sync::oneshot::channel();
        let server = async {
            let mut control = tcp.accept().await.unwrap().0;
            wire_equals(&mut control, b"\x05\x02\x00\x02").await;
            control.write_all(b"\x05\x02").await.unwrap();
            wire_equals(&mut control, b"\x01\x04user\x04pass").await;
            control.write_all(b"\x01\x00").await.unwrap();
            wire_equals(&mut control, b"\x05\x03\0\x01\0\0\0\0\0\0").await;
            let mut response = b"\x05\0\0\x01\0\0\0\0".to_vec();
            response.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
            control.write_all(&response).await.unwrap();

            let mut buffer = [0; 64];
            let (size, peer) = udp.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], b"\0\0\0\x03\x09dest.test\x1f\x90ping");
            udp.send_to(b"\0\0\x01\x01\x7f\0\0\x01\x1f\x90fragment", peer)
                .await
                .unwrap();
            udp.send_to(b"\0\0\0\x01\x7f\0\0\x01\x1f\x90pong", peer)
                .await
                .unwrap();
            finished.await.unwrap();
            control.shutdown().await.unwrap();
        };
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            assert_eq!(socket.send_to(b"ping", &domain_target()).await.unwrap(), 4);
            let mut response = [0; 32];
            let (size, peer) = socket.recv_from(&mut response).await.unwrap();
            assert_eq!(peer, ip_target("127.0.0.1:8080".parse().unwrap()));
            assert_eq!(&response[..size], b"pong");
            finish.send(()).unwrap();
            assert!(matches!(
                socket.recv_from(&mut response).await,
                Err(CoreError::Closed)
            ));
            assert!(matches!(
                socket.send_to(b"closed", &domain_target()).await,
                Err(CoreError::Closed)
            ));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_udp_over_tls_preserves_datagram_boundaries_and_addresses() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        for inner in [false, true] {
        let proxy = dialer(&[OutboundConfig::Trojan { smux: None, 
            name: PROXY_NAME.into(), server: "127.0.0.1".into(), port: tcp.local_addr().unwrap().port(),
            password: "password".into(), tls: test_tls(true, &[]), transport: None, ss_cipher: inner.then(|| "aes-128-gcm".into()), ss_password: inner.then(|| "ss-password".into()), dialer_proxy: None,
        }], PROXY_NAME);
        let server = async {
            let mut stream: BoxedStream = Box::new(tls_acceptor().accept(tcp.accept().await.unwrap().0).await.unwrap());
            if inner {
                stream = Box::new(Shadowsocks::legacy_aead("aes-128-gcm", "ss-password").unwrap().wrap(stream).unwrap());
            }
            wire_equals(&mut stream, b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x03\x01\0\0\0\0\0\0\r\n").await;
            wire_equals(&mut stream, b"\x03\x09dest.test\x1f\x90\0\x04\r\nping").await;
            wire_equals(&mut stream, b"\x01\x7f\0\0\x01\0\x35\0\0\r\n").await;
            stream.write_all(b"\x01\x7f\0\0").await.unwrap();
            stream.write_all(b"\x01\0\x35\0\x04\r\npong\x03\x09dest.test\x1f\x90\0\0\r\n").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            let ip = ip_target("127.0.0.1:53".parse().unwrap());
            assert_eq!(socket.send_to(b"ping", &domain_target()).await.unwrap(), 4);
            assert_eq!(socket.send_to(b"", &ip).await.unwrap(), 0);
            let mut response = [0; 16];
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (4, ip));
            assert_eq!(&response[..4], b"pong");
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (0, domain_target()));
            assert!(matches!(socket.recv_from(&mut response).await, Err(CoreError::Closed)));
        };
        tokio::join!(server, client);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn vless_xudp_preserves_partial_frames_and_relays_multiple_destinations() {
    timeout(TIMEOUT, async {
        let tcp = listener().await;
        let proxy = dialer(
            &[OutboundConfig::Vless { encryption: None, packet_encoding: None, smux: None, 
                name: PROXY_NAME.into(),
                server: "127.0.0.1".into(),
                port: tcp.local_addr().unwrap().port(),
                uuid: UUID.into(),
                flow: None,
                tls: None,
                transport: None,
                dialer_proxy: None,
            }],
            PROXY_NAME,
        );
        let (resume, resumed) = tokio::sync::oneshot::channel();
        let (partial, received) = tokio::sync::oneshot::channel();
        let server = async {
            let mut stream = tcp.accept().await.unwrap().0;
            let mut request = vec![0];
            request.extend(bytes_from_hex("00112233445566778899aabbccddeeff"));
            request.extend_from_slice(b"\0\x03\0\x1a\0\0\x01\x01\x02\x1f\x90\x02\x09dest.test");
            wire_equals(&mut stream, &request).await;
            let mut global_id = [0; 8];
            stream.read_exact(&mut global_id).await.unwrap();
            wire_equals(
                &mut stream,
                b"\0\x04ping\0\x0c\0\0\x02\x01\x02\0\x35\x01\x7f\0\0\x01\0\x03dns",
            )
            .await;
            stream
                .write_all(b"\0\x02ab\0\x04\0\0\x02\x01\0\x04p")
                .await
                .unwrap();
            partial.send(()).unwrap();
            resumed.await.unwrap();
            stream
                .write_all(b"ong\0\x0c\0\0\x02\x01\x02\0\x35\x01\x7f\0\0\x01\0\x03yes")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            let target = domain_target();
            let other = ip_target("127.0.0.1:53".parse().unwrap());
            let mut response = [0; 16];
            assert!(
                timeout(Duration::from_millis(25), socket.recv_from(&mut response))
                    .await
                    .is_err()
            );
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
            assert_eq!(socket.send_to(b"dns", &other).await.unwrap(), 3);
            received.await.unwrap();
            assert!(
                timeout(Duration::from_millis(25), socket.recv_from(&mut response))
                    .await
                    .is_err()
            );
            resume.send(()).unwrap();
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (4, target));
            assert_eq!(&response[..4], b"pong");
            assert_eq!(socket.recv_from(&mut response).await.unwrap(), (3, other));
            assert_eq!(&response[..3], b"yes");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_dials_ip_and_domain_and_reject_returns_immediately() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let registry = OutboundRegistry::from_configs(&[
            OutboundConfig::Direct {
                name: "direct".into(),
            },
            OutboundConfig::Reject {
                name: "reject".into(),
            },
        ])
        .unwrap();
        let direct = registry.resolve("direct").unwrap();
        let reject = registry.resolve("reject").unwrap();
        assert!(matches!(
            reject.dial_tcp(&ip_target(addr)).await,
            Err(CoreError::Rejected)
        ));
        assert!(matches!(
            reject.dial_tcp(&domain_target()).await,
            Err(CoreError::Rejected)
        ));

        for target in [
            ip_target(addr),
            TargetAddr::Domain("localhost".into(), addr.port()),
        ] {
            let server = async { answer(&mut listener.accept().await.unwrap().0).await };
            let client = async { ping(&mut direct.dial_tcp(&target).await.unwrap()).await };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_authenticates_and_encodes_each_address_kind() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let port = listener.local_addr().unwrap().port();
        let cases: [(bool, TargetAddr, &[u8], &[u8]); 3] = [
            (
                true,
                domain_target(),
                b"\x05\x01\x00\x03\x09dest.test\x1f\x90",
                b"\x05\x00\x00\x03\x04bind\x00\x01",
            ),
            (
                false,
                ip_target("192.0.2.1:443".parse().unwrap()),
                b"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb",
                b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00",
            ),
            (
                false,
                ip_target("[::1]:80".parse().unwrap()),
                b"\x05\x01\x00\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x00\x50",
                b"\x05\x00\x00\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0",
            ),
        ];
        for (auth, target, request, reply) in cases {
            let outbound = dialer(&[socks_config(PROXY_NAME, port, auth, None)], PROXY_NAME);
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                if auth {
                    wire_equals(&mut stream, b"\x05\x02\x00\x02").await;
                    stream.write_all(b"\x05\x02").await.unwrap();
                    wire_equals(&mut stream, b"\x01\x04user\x04pass").await;
                    stream.write_all(b"\x01\x00").await.unwrap();
                } else {
                    wire_equals(&mut stream, b"\x05\x01\x00").await;
                    stream.write_all(b"\x05\x00").await.unwrap();
                }
                wire_equals(&mut stream, request).await;
                stream.write_all(reply).await.unwrap();
                answer(&mut stream).await;
            };
            let client = async { ping(&mut outbound.dial_tcp(&target).await.unwrap()).await };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_reports_failed_authentication() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let outbound = dialer(
            &[socks_config(
                PROXY_NAME,
                listener.local_addr().unwrap().port(),
                true,
                None,
            )],
            PROXY_NAME,
        );
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            wire_equals(&mut stream, b"\x05\x02\x00\x02").await;
            stream.write_all(b"\x05\x02").await.unwrap();
            wire_equals(&mut stream, b"\x01\x04user\x04pass").await;
            stream.write_all(b"\x01\x01").await.unwrap();
        };
        let client = async {
            assert!(matches!(
                outbound.dial_tcp(&domain_target()).await,
                Err(CoreError::AuthFailed)
            ));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_authenticates_and_preserves_coalesced_tunnel_bytes() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let target = ip_target("[2001:db8::1]:443".parse().unwrap());
        let outbound = dialer(&[http_config(listener.local_addr().unwrap().port(), true, None, None)], PROXY_NAME);
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            wire_equals(&mut stream, b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n").await;
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 20").await.unwrap();
            tokio::task::yield_now().await;
            stream.write_all(b"1 Connected\r\nProxy-Agent: mock\r\n\r\nready").await.unwrap();
            answer(&mut stream).await;
        };
        let client = async {
            let mut stream = outbound.dial_tcp(&target).await.unwrap();
            wire_equals(&mut stream, b"ready").await;
            ping(&mut stream).await;
        };
        tokio::join!(server, client);
    }).await.unwrap();
}

#[tokio::test]
async fn http_connect_rejects_auth_failure_and_request_injection() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let outbound = dialer(
            &[http_config(
                listener.local_addr().unwrap().port(),
                false,
                None,
                None,
            )],
            PROXY_NAME,
        );
        let invalid = TargetAddr::Domain("dest.test\r\nInjected: yes".into(), 8080);
        assert!(matches!(
            outbound.dial_tcp(&invalid).await,
            Err(CoreError::InvalidAddress(_))
        ));
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            wire_equals(
                &mut stream,
                b"CONNECT dest.test:8080 HTTP/1.1\r\nHost: dest.test:8080\r\n\r\n",
            )
            .await;
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        };
        let client = async {
            assert!(matches!(
                outbound.dial_tcp(&domain_target()).await,
                Err(CoreError::AuthFailed)
            ));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shadowsocks_round_trips_all_ciphers_and_fragments_large_bidirectional_payloads() {
    timeout(TIMEOUT, async {
        for cipher in ["aes-256-gcm", "aes-128-gcm", "chacha20-poly1305"] {
            let listener = listener().await;
            let outbound = dialer(
                &[OutboundConfig::Shadowsocks { smux: None, uot_version: 0, 
                    name: PROXY_NAME.into(),
                    server: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                    cipher: cipher.into(),
                    password: "password".into(),
                    plugin: None,
                    plugin_opts: None,
                    udp_over_tcp: false,
                    dialer_proxy: None,
                }],
                PROXY_NAME,
            );
            let upload: Vec<u8> = (0..=250).cycle().take(52_123).collect();
            let download: Vec<u8> = (0..=201).rev().cycle().take(70_031).collect();
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let ss = Shadowsocks::new(cipher, "password").unwrap();
                let mut stream = ss.wrap(Box::new(socket)).unwrap();
                wire_equals(&mut stream, b"\x03\x09dest.test\x1f\x90").await;
                let (mut read, mut write) = tokio::io::split(stream);
                let receive = async {
                    let mut data = Vec::new();
                    read.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, upload);
                };
                let send = async {
                    write.write_all(&download).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                tokio::join!(receive, send);
            };
            let client = async {
                let stream = outbound.dial_tcp(&domain_target()).await.unwrap();
                let (mut read, mut write) = tokio::io::split(stream);
                let receive = async {
                    let mut data = Vec::new();
                    read.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, download);
                };
                let send = async {
                    write.write_all(&upload).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                tokio::join!(receive, send);
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[test]
fn trojan_request_matches_password_hash_and_socks_target() {
    let trojan = Trojan::new("example.test", "password", &test_tls(true, &[]), None).unwrap();
    let frame = trojan.request(&domain_target()).unwrap();
    assert_eq!(frame, b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x09dest.test\x1f\x90\r\n");
}

#[test]
fn vless_request_encodes_uuid_port_and_all_address_types() {
    let vless = Vless::new("example.test", UUID, None, None, None).unwrap();
    let prefix = b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01";
    let cases: [(TargetAddr, &[u8]); 3] = [
        (domain_target(), b"\x1f\x90\x02\x09dest.test"),
        (
            ip_target("192.0.2.1:443".parse().unwrap()),
            b"\x01\xbb\x01\xc0\x00\x02\x01",
        ),
        (
            ip_target("[::1]:80".parse().unwrap()),
            b"\x00\x50\x03\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01",
        ),
    ];
    for (target, suffix) in cases {
        assert_eq!(
            vless.request(&target).unwrap(),
            [prefix.as_slice(), suffix].concat()
        );
    }
}

#[tokio::test]
async fn vless_response_is_lazy_and_preserves_payload_after_split_addons() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let outbound = dialer(&[OutboundConfig::Vless { encryption: None, packet_encoding: None, smux: None, 
            name: PROXY_NAME.into(),
            server: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            uuid: UUID.into(),
            flow: Some(String::new()),
            tls: None,
            transport: None,
            dialer_proxy: None,
        }], PROXY_NAME);
        let request = b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01\x1f\x90\x02\x09dest.test";
        for (response, error) in [
            (b"\x00\x03abcpong".as_slice(), None),
            (b"\x00\x00pong".as_slice(), None),
            (b"\x01\x00pong".as_slice(), Some(io::ErrorKind::InvalidData)),
            (b"\x00\x02a".as_slice(), Some(io::ErrorKind::UnexpectedEof)),
        ] {
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                wire_equals(&mut stream, request).await;
                wire_equals(&mut stream, b"ping").await;
                for byte in response {
                    stream.write_all(&[*byte]).await.unwrap();
                    tokio::task::yield_now().await;
                }
                stream.shutdown().await.unwrap();
            };
            let client = async {
                let mut stream = outbound.dial_tcp(&domain_target()).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                let mut received = Vec::new();
                let result = stream.read_to_end(&mut received).await;
                if let Some(error) = error {
                    assert_eq!(result.unwrap_err().kind(), error);
                    assert!(received.is_empty());
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    result.unwrap();
                    assert_eq!(received, b"pong");
                }
                stream
            };
            // Keep the client socket alive until the server finishes even if decoding fails early.
            tokio::join!(server, client);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn dialer_proxy_routes_http_through_socks5_and_direct() {
    timeout(TIMEOUT, async {
        let first = listener().await;
        let second = listener().await;
        let second_addr = second.local_addr().unwrap();
        let outbound = dialer(
            &[
                http_config(second_addr.port(), false, None, Some("first")),
                socks_config(
                    "first",
                    first.local_addr().unwrap().port(),
                    false,
                    Some("direct"),
                ),
                OutboundConfig::Direct {
                    name: "direct".into(),
                },
            ],
            PROXY_NAME,
        );

        let socks = async {
            let (mut incoming, _) = first.accept().await.unwrap();
            wire_equals(&mut incoming, b"\x05\x01\x00").await;
            incoming.write_all(b"\x05\x00").await.unwrap();
            let mut expected = b"\x05\x01\x00\x01\x7f\x00\x00\x01".to_vec();
            expected.extend_from_slice(&second_addr.port().to_be_bytes());
            wire_equals(&mut incoming, &expected).await;
            let mut outgoing = TcpStream::connect(second_addr).await.unwrap();
            incoming
                .write_all(b"\x05\x00\x00\x01\0\0\0\0\0\0")
                .await
                .unwrap();
            tokio::io::copy_bidirectional(&mut incoming, &mut outgoing)
                .await
                .unwrap();
        };
        let http = async {
            let (mut stream, _) = second.accept().await.unwrap();
            wire_equals(
                &mut stream,
                b"CONNECT dest.test:8080 HTTP/1.1\r\nHost: dest.test:8080\r\n\r\n",
            )
            .await;
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            answer(&mut stream).await;
        };
        let client = async { ping(&mut outbound.dial_tcp(&domain_target()).await.unwrap()).await };
        tokio::join!(socks, http, client);
    })
    .await
    .unwrap();
}

#[test]
fn dialer_proxy_rejects_cycles_missing_references_and_duplicate_names() {
    assert!(
        matches!(OutboundRegistry::from_configs(&[socks_config("self", 1, false, Some("self"))]),
        Err(CoreError::InvalidConfig(message)) if message.contains("self -> self"))
    );
    assert!(matches!(OutboundRegistry::from_configs(&[
        socks_config("first", 1, false, Some(PROXY_NAME)), http_config(2, false, None, Some("first")),
    ]), Err(CoreError::InvalidConfig(message)) if message.contains("first -> proxy -> first")));
    assert!(
        matches!(OutboundRegistry::from_configs(&[socks_config("first", 1, false, Some("missing"))]),
        Err(CoreError::OutboundNotFound(name)) if name == "missing")
    );
    assert!(
        matches!(OutboundRegistry::from_configs(&[socks_config("first", 1, false, None), socks_config("first", 2, false, None)]),
        Err(CoreError::InvalidConfig(message)) if message.contains("duplicate"))
    );
}

pub(super) fn test_tls(skip_cert_verify: bool, alpn: &[&str]) -> TlsConfig {
    TlsConfig {
        server_name: Some("proxy.test".into()),
        skip_cert_verify,
        alpn: alpn.iter().map(|id| (*id).into()).collect(),
        reality: None,
        fingerprint: None,
        ..TlsConfig::default()
    }
}

pub(super) fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(Arc::new(test_server_tls(b"http/1.1")))
}

pub(super) fn test_key() -> Vec<u8> {
    bytes_from_hex(concat!(
        "302e020100300506032b6570042204200102030405060708090a0b0c0d0e0f10",
        "1112131415161718191a1b1c1d1e1f20",
    ))
}

pub(super) fn test_server_tls(alpn: &[u8]) -> rustls::ServerConfig {
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    };
    let key = test_key();
    let mut config = ServerConfig::builder_with_provider(tls::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(test_certificate())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

pub(super) fn test_certificate() -> Vec<u8> {
    // Self-signed Ed25519 fixture for proxy.test with a deterministic test-only key.
    bytes_from_hex(concat!(
        "308201083081bba003020102020101300506032b657030153113301106035504",
        "030c0a70726f78792e746573743020170d3230303130313030303030305a180f",
        "32313230303130313030303030305a30153113301106035504030c0a70726f78",
        "792e74657374302a300506032b657003210079b5562e8fe654f94078b112e8a9",
        "8ba7901f853ae695bed7e0e3910bad049664a32e302c30150603551d11040e30",
        "0c820a70726f78792e7465737430130603551d25040c300a06082b0601050507",
        "0301300506032b65700341009c5acdd27c9ff81c16834b7b1ed273612d0cdb17",
        "61aea42d283c857b75b56af617c90dbc247da2b29d6e86eb7538f7f9118cf6b0",
        "1bb7fbe4649530c5a1d1d101",
    ))
}

mod sprint2;

pub(super) fn bytes_from_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[tokio::test]
async fn https_trojan_and_vless_use_tls_with_sni_and_alpn() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let port = listener.local_addr().unwrap().port();
        let tls = test_tls(true, &["http/1.1"]);
        let cases: [(OutboundConfig, &[u8], &[u8]); 3] = [
            (
                http_config(port, false, Some(tls.clone()), None),
                b"CONNECT dest.test:8080 HTTP/1.1\r\nHost: dest.test:8080\r\n\r\n",
                b"HTTP/1.1 200 Connection Established\r\n\r\n",
            ),
            (
                OutboundConfig::Trojan { smux: None, 
                    name: PROXY_NAME.into(), server: "127.0.0.1".into(), port,
                    password: "password".into(), tls: tls.clone(), transport: None, ss_cipher: None, ss_password: None, dialer_proxy: None,
                },
                b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01\x03\x09dest.test\x1f\x90\r\n",
                b"",
            ),
            (
                OutboundConfig::Vless { encryption: None, packet_encoding: None, smux: None, 
                    name: PROXY_NAME.into(), server: "127.0.0.1".into(), port,
                    uuid: UUID.into(), flow: None, tls: Some(tls), transport: None, dialer_proxy: None,
                },
                b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01\x1f\x90\x02\x09dest.test",
                b"\x00\x00",
            ),
        ];
        let acceptor = tls_acceptor();
        for (config, request, reply) in cases {
            let outbound = dialer(&[config], PROXY_NAME);
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(socket).await.unwrap();
                assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                wire_equals(&mut stream, request).await;
                stream.write_all(reply).await.unwrap();
                stream.flush().await.unwrap();
                answer(&mut stream).await;
                // Consume the client's close_notify before dropping the socket.
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let client = async { ping(&mut outbound.dial_tcp(&domain_target()).await.unwrap()).await };
            tokio::join!(server, client);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn tls_rejects_untrusted_certificates_by_default() {
    timeout(TIMEOUT, async {
        let listener = listener().await;
        let acceptor = tls_acceptor();
        let outbound = dialer(
            &[http_config(
                listener.local_addr().unwrap().port(),
                false,
                Some(test_tls(false, &[])),
                None,
            )],
            PROXY_NAME,
        );
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(socket).await.is_err());
        };
        let client = async {
            assert!(matches!(
                outbound.dial_tcp(&domain_target()).await,
                Err(CoreError::Tls(_))
            ));
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_custom_ca_and_fragmented_client_hello_complete_a_verified_handshake() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use crate::config::TlsFragmentConfig;

    timeout(TIMEOUT, async {
        let listener = listener().await;
        let mut config = test_tls(false, &["http/1.1"]);
        config.ca_pem = Some(format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(test_certificate())
        ));
        config.fragment = Some(TlsFragmentConfig {
            enabled: true,
            length_min: 16,
            length_max: 16,
            interval_ms_min: 1,
            interval_ms_max: 1,
        });
        let client = tls::TlsClient::new("proxy.test", &config).unwrap();
        let addr = listener.local_addr().unwrap();
        let serve = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = tls_acceptor().accept(socket).await.unwrap();
            answer(&mut stream).await;
        };
        let exchange = async {
            let raw = TcpStream::connect(addr).await.unwrap();
            let mut stream: BoxedStream = Box::new(client.connect(Box::new(raw)).await.unwrap());
            ping(&mut stream).await;
        };
        tokio::join!(serve, exchange);
    }).await.unwrap();
}
