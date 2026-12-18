use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};

use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};

#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
use crate::error::{CoreError, Result};

#[derive(Clone, Debug)]
pub(super) struct Hopping {
    ports: Arc<[u16]>,
    interval: Duration,
}

impl Hopping {
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    pub(super) fn new(list: &str, interval: Option<u64>) -> Result<Self> {
        let invalid = || CoreError::InvalidConfig("invalid Hysteria2 port list".into());
        let mut ports = Vec::new();
        let mut seen = vec![false; 65_536];
        for item in list.split(',').map(str::trim) {
            let (lo, hi) = item.split_once('-').unwrap_or((item, item));
            let lo = lo.trim().parse::<u16>().map_err(|_| invalid())?;
            let hi = hi.trim().parse::<u16>().map_err(|_| invalid())?;
            if lo == 0 || hi < lo {
                return Err(invalid());
            }
            for port in lo..=hi {
                if !std::mem::replace(&mut seen[usize::from(port)], true) {
                    ports.push(port);
                }
            }
        }
        Ok(Self {
            ports: ports.into(),
            interval: Duration::from_secs(interval.unwrap_or(30).max(5)),
        })
    }

    pub(super) fn route(&self, canonical: SocketAddr) -> Route {
        Route {
            canonical,
            hopping: self.clone(),
            state: Mutex::new((Instant::now(), rand::random_range(0..self.ports.len()))),
        }
    }

    pub(super) fn wrap(
        &self,
        canonical: SocketAddr,
        socket: Arc<dyn AsyncUdpSocket>,
    ) -> Arc<dyn AsyncUdpSocket> {
        Arc::new(Socket {
            route: self.route(canonical),
            socket,
        })
    }
}

#[derive(Debug)]
pub(super) struct Route {
    canonical: SocketAddr,
    hopping: Hopping,
    state: Mutex<(Instant, usize)>,
}

impl Route {
    pub(super) fn destination(&self) -> SocketAddr {
        let mut state = self.state.lock().unwrap();
        self.destination_at(&mut state, Instant::now())
    }

    fn destination_at(&self, state: &mut (Instant, usize), now: Instant) -> SocketAddr {
        if now.duration_since(state.0) >= self.hopping.interval {
            state.0 = now;
            let len = self.hopping.ports.len();
            if len > 1 {
                state.1 = (state.1 + rand::random_range(1..len)) % len;
            }
        }
        SocketAddr::new(self.canonical.ip(), self.hopping.ports[state.1])
    }

    pub(super) fn accepts(&self, source: SocketAddr) -> bool {
        source.ip() == self.canonical.ip()
            && (source.port() == self.canonical.port()
                || self.hopping.ports.contains(&source.port()))
    }
}

#[derive(Debug)]
struct Socket {
    route: Route,
    socket: Arc<dyn AsyncUdpSocket>,
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let destination = if transmit.destination == self.route.canonical {
            self.route.destination()
        } else {
            transmit.destination
        };
        self.socket.try_send(&Transmit {
            destination,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..16 {
            let count = ready!(self.socket.poll_recv(cx, bufs, meta))?;
            let mut out = 0;
            for i in 0..count {
                if self.route.accepts(meta[i].addr) {
                    if i != out {
                        let (earlier, rest) = bufs.split_at_mut(i);
                        earlier[out][..meta[i].len].copy_from_slice(&rest[0][..meta[i].len]);
                    }
                    meta[out] = RecvMeta {
                        addr: self.route.canonical,
                        ..meta[i]
                    };
                    out += 1;
                }
            }
            if out != 0 || count == 0 {
                return Poll::Ready(Ok(out));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::outbound::{
        quic::QuicClient,
        tests::{test_server_tls, test_tls},
        Endpoint,
    };
    use base64::{engine::general_purpose::STANDARD, Engine};
    use quinn::Runtime;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn pinned_quic_connection_survives_switching_udp_relay_ports() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let crypto =
                quinn::crypto::rustls::QuicServerConfig::try_from(test_server_tls(b"h3")).unwrap();
            let server =
                quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), bind)
                    .unwrap();
            let upstream = UdpSocket::bind(bind).await.unwrap();
            upstream
                .connect(server.local_addr().unwrap())
                .await
                .unwrap();
            let first = UdpSocket::bind(bind).await.unwrap();
            let second = UdpSocket::bind(bind).await.unwrap();
            let canonical = first.local_addr().unwrap();
            let ports = format!(
                "{},{}",
                canonical.port(),
                second.local_addr().unwrap().port()
            );
            let hopping = Hopping::new(&ports, None).unwrap();
            let route = hopping.route(canonical);
            let runtime = Arc::new(quinn::TokioRuntime);
            let socket = std::net::UdpSocket::bind(bind).unwrap();
            let socket = Arc::new(Socket {
                route,
                socket: runtime.wrap_udp_socket(socket).unwrap(),
            });
            let client_ep = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket.clone(),
                runtime,
            )
            .unwrap();
            let pin = STANDARD.encode(ring::digest::digest(
                &ring::digest::SHA256,
                &crate::outbound::tests::test_certificate(),
            ));
            let endpoint = Endpoint::new("127.0.0.1", canonical.port(), None, None).unwrap();
            let client = QuicClient::with_pinning(
                endpoint,
                "proxy.test",
                &test_tls(false, &["h3"]),
                Some(&pin),
            )
            .unwrap();

            let received = Arc::new([
                std::sync::atomic::AtomicBool::new(false),
                std::sync::atomic::AtomicBool::new(false),
            ]);
            let relay = tokio::spawn({
                let received = received.clone();
                async move {
                    let (mut one, mut two, mut reply) = ([0; 2048], [0; 2048], [0; 2048]);
                    let mut last = None;
                    loop {
                        tokio::select! {
                            next = first.recv_from(&mut one) => {
                                let (size, peer) = next.unwrap();
                                received[0].store(true, std::sync::atomic::Ordering::Relaxed);
                                upstream.send(&one[..size]).await.unwrap();
                                last = Some((&first, peer));
                            }
                            next = second.recv_from(&mut two) => {
                                let (size, peer) = next.unwrap();
                                received[1].store(true, std::sync::atomic::Ordering::Relaxed);
                                upstream.send(&two[..size]).await.unwrap();
                                last = Some((&second, peer));
                            }
                            next = upstream.recv(&mut reply) => {
                                let size = next.unwrap();
                                let (relay, peer) = last.unwrap();
                                relay.send_to(&reply[..size], peer).await.unwrap();
                            }
                        }
                    }
                }
            });
            let serve = async {
                let conn = tokio::time::timeout(Duration::from_secs(3), async {
                    server.accept().await.unwrap().await.unwrap()
                })
                .await
                .expect("QUIC server handshake");
                for _ in 0..2 {
                    let (mut send, mut recv) =
                        tokio::time::timeout(Duration::from_secs(3), conn.accept_bi())
                            .await
                            .expect("QUIC server stream")
                            .unwrap();
                    let ping = recv.read_to_end(4).await.unwrap();
                    send.write_all(&ping).await.unwrap();
                    send.finish().unwrap();
                }
                conn
            };
            let talk = async {
                let (endpoint, conn, _) =
                    client.handshake(client_ep, canonical, None).await.unwrap();
                for expected in [b"ping", b"pong"] {
                    let (mut send, mut recv) = conn.open_bi().await.unwrap();
                    send.write_all(expected).await.unwrap();
                    send.finish().unwrap();
                    assert_eq!(
                        tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(4))
                            .await
                            .expect("QUIC client echo")
                            .unwrap(),
                        expected
                    );
                    socket.route.state.lock().unwrap().0 -= hopping.interval;
                }
                (endpoint, conn)
            };
            let (_server, _client) = tokio::join!(serve, talk);
            assert!(received
                .iter()
                .all(|port| port.load(std::sync::atomic::Ordering::Relaxed)));
            relay.abort();
            let bad = QuicClient::with_pinning(
                Endpoint::new("127.0.0.1", server.local_addr().unwrap().port(), None, None)
                    .unwrap(),
                "proxy.test",
                &test_tls(true, &["h3"]),
                Some(&"00:".repeat(32)[..95]),
            )
            .unwrap();
            let accept = tokio::spawn(async move {
                if let Some(incoming) = server.accept().await {
                    let _ = incoming.await;
                }
            });
            let error = bad.connect().await.unwrap_err().to_string();
            accept.abort();
            assert!(error.contains("certificate"), "{error}");
        })
        .await
        .unwrap();
    }
}
