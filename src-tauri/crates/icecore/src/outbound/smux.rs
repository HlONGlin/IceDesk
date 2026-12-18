use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    config::SmuxConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, Outbound},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    frame::{Codec, Stream},
    http2::{self, Pool, Underlay},
    udp::{DeferredSocket, FramedSocket, Framing},
    xhttp,
};

mod binary;

const PADDED_WRITES: u8 = 16;

pub(super) struct Client {
    proxy: Arc<dyn Outbound>,
    sessions: Mutex<Vec<Arc<Session>>>,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    padding: bool,
    protocol: Protocol,
}

#[derive(Clone, Copy)]
enum Protocol {
    H2,
    Binary(binary::Protocol),
}

#[derive(Default)]
struct Session {
    pool: Pool,
    binary: tokio::sync::Mutex<Option<Arc<binary::Session>>>,
    streams: std::sync::atomic::AtomicUsize,
}

struct Lease(Arc<Session>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0
            .streams
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Client {
    pub(super) fn new(proxy: Arc<dyn Outbound>, config: &SmuxConfig) -> Result<Self> {
        let protocol = match config.protocol.as_str() {
            "" | "h2mux" => Protocol::H2,
            "smux" | "smux-v1" => Protocol::Binary(binary::Protocol::Smux(1)),
            "smux-v2" => Protocol::Binary(binary::Protocol::Smux(2)),
            "yamux" => Protocol::Binary(binary::Protocol::Yamux),
            protocol => {
                return Err(CoreError::Unsupported(format!(
                    "multiplexing protocol {protocol:?}"
                )))
            }
        };
        if config.brutal_up_mbps != 0 || config.brutal_down_mbps != 0 {
            return Err(CoreError::Unsupported("h2mux TCP Brutal".into()));
        }
        let max_streams = usize::from(config.max_streams);
        let min_streams = usize::from(config.min_streams);
        if max_streams > 0 && min_streams > max_streams {
            return Err(CoreError::InvalidConfig(
                "h2mux min_streams exceeds max_streams".into(),
            ));
        }
        Ok(Self {
            proxy,
            sessions: Mutex::default(),
            max_connections: usize::from(config.max_connections.max(1)),
            min_streams: min_streams.max(1),
            max_streams: if max_streams == 0 {
                usize::MAX
            } else {
                max_streams
            },
            padding: config.padding,
            protocol,
        })
    }

    fn lease(&self) -> Result<Lease> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut sessions = self.sessions.lock().unwrap();
        let least_busy = sessions
            .iter()
            .min_by_key(|session| session.streams.load(Relaxed));
        let session = match least_busy {
            Some(session)
                if sessions.len() >= self.max_connections
                    || session.streams.load(Relaxed) < self.min_streams =>
            {
                session.clone()
            }
            _ => {
                let session = Arc::<Session>::default();
                sessions.push(session.clone());
                session
            }
        };
        if session.streams.load(Relaxed) >= self.max_streams {
            return Err(
                io::Error::new(io::ErrorKind::WouldBlock, "h2mux stream limit reached").into(),
            );
        }
        session.streams.fetch_add(1, Relaxed);
        Ok(Lease(session))
    }

    async fn open(&self, target: &TargetAddr, flags: u16) -> Result<BoxedStream> {
        let mut header = flags.to_be_bytes().to_vec();
        append_socks_target(&mut header, target)?;
        let lease = self.lease()?;
        let mut stream = match self.protocol {
            Protocol::H2 => self.open_http2(&lease).await?,
            Protocol::Binary(protocol) => {
                let mut pool = lease.0.binary.lock().await;
                if pool.as_ref().is_none_or(|session| session.is_closed()) {
                    *pool = Some(binary::Session::new(
                        self.carrier(protocol.code()).await?,
                        protocol,
                    ));
                }
                let session = pool.as_ref().unwrap().clone();
                drop(pool);
                match session.open().await {
                    Ok(stream) => stream,
                    Err(CoreError::Closed) => {
                        let mut pool = lease.0.binary.lock().await;
                        if pool
                            .as_ref()
                            .is_none_or(|current| Arc::ptr_eq(current, &session))
                        {
                            *pool = Some(binary::Session::new(
                                self.carrier(protocol.code()).await?,
                                protocol,
                            ));
                        }
                        let session = pool.as_ref().unwrap().clone();
                        drop(pool);
                        session.open().await?
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(Box::new(Channel {
            stream,
            _lease: lease,
            response: false,
        }))
    }

    async fn open_http2(&self, lease: &Lease) -> Result<BoxedStream> {
        let request = || {
            http::Request::connect("localhost")
                .body(())
                .expect("fixed h2mux authority")
        };
        let post = lease
            .0
            .pool
            .post(request, || async {
                let stream = self.carrier(2).await?;
                Ok(Underlay::Http2(http2::handshake(stream, false).await?))
            })
            .await?;
        xhttp::stream(post).await
    }

    async fn carrier(&self, protocol: u8) -> Result<BoxedStream> {
        let destination = TargetAddr::Domain("sp.mux.sing-box.arpa".into(), 444);
        let mut stream = self.proxy.dial_tcp(&destination).await?;
        let mut hello = vec![u8::from(self.padding), protocol];
        if self.padding {
            hello.push(1);
            let size = pad_size();
            hello.extend_from_slice(&size.to_be_bytes());
            hello.resize(hello.len() + usize::from(size), 0);
        }
        stream.write_all(&hello).await?;
        stream.flush().await?;
        if self.padding {
            stream = Box::new(Stream::new(stream, Padding::default()));
        }
        Ok(stream)
    }
}

pub(super) struct SharedClient(pub(super) Arc<Client>);

impl Outbound for SharedClient {
    fn name(&self) -> &str {
        self.0.proxy.name()
    }
    fn kind(&self) -> &'static str {
        self.0.proxy.kind()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(self.0.open(target, 0))
    }

    fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
        let client = self.0.clone();
        Box::pin(async move {
            Ok(Box::new(DeferredSocket::new(
                0..=usize::from(u16::MAX),
                move |target| {
                    let client = client.clone();
                    Box::pin(async move {
                        let stream = client.open(&target, 3).await?;
                        Ok(Box::new(FramedSocket::new(stream, Framing::Smux)) as BoxedUdpSocket)
                    })
                },
            )) as BoxedUdpSocket)
        })
    }
}

struct Channel {
    stream: BoxedStream,
    _lease: Lease,
    response: bool,
}

impl AsyncRead for Channel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.response {
            let mut status = [0];
            let mut buf = ReadBuf::new(&mut status);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            match buf.filled() {
                [0] => self.response = true,
                [] => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "multiplexed stream refused",
                    )))
                }
            }
        }
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn pad_size() -> u16 {
    rand::random_range(256..=767)
}

#[derive(Default)]
struct Padding {
    reads: u8,
    writes: u8,
}

impl Codec for Padding {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if self.reads == PADDED_WRITES {
            return Ok((!input.is_empty()).then(|| input.split().freeze()));
        }
        let Some(&[data_hi, data_lo, pad_hi, pad_lo]) = input.first_chunk::<4>() else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([data_hi, data_lo]));
        let pad = usize::from(u16::from_be_bytes([pad_hi, pad_lo]));
        if input.len() < 4 + size + pad {
            return Ok(None);
        }
        input.advance(4);
        let payload = input.split_to(size).freeze();
        input.advance(pad);
        self.reads += 1;
        Ok(Some(payload))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let size = input.len().min(usize::from(u16::MAX));
        if self.writes == PADDED_WRITES {
            output.extend_from_slice(&input[..size]);
            return Ok(size);
        }
        let pad = pad_size();
        output.extend_from_slice(&(size as u16).to_be_bytes());
        output.extend_from_slice(&pad.to_be_bytes());
        output.extend_from_slice(&input[..size]);
        output.resize(output.len() + usize::from(pad), 0);
        self.writes += 1;
        Ok(size)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::{config::OutboundConfig, outbound::OutboundRegistry, traits::OutboundResolver};
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    #[tokio::test]
    async fn h2mux_reuses_one_carrier_for_concurrent_streams_and_half_closes() {
        timeout(std::time::Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let client = async {
                let registry = OutboundRegistry::from_configs(&[OutboundConfig::Shadowsocks {
                    name: "mux".into(),
                    server: "127.0.0.1".into(),
                    port,
                    cipher: "none".into(),
                    password: String::new(),
                    plugin: None,
                    plugin_opts: None,
                    udp_over_tcp: false,
                    uot_version: 0,
                    dialer_proxy: None,
                    smux: Some(SmuxConfig {
                        enabled: true,
                        protocol: "h2mux".into(),
                        max_connections: 1,
                        min_streams: 2,
                        max_streams: 2,
                        ..SmuxConfig::default()
                    }),
                }])
                .unwrap();
                let client = registry.resolve("mux").unwrap();
                let round_trip = |port| {
                    let client = client.clone();
                    async move {
                        let target = TargetAddr::Ip(([1, 2, 3, 4], port).into());
                        let mut stream = client.dial_tcp(&target).await.unwrap();
                        let payload = port.to_be_bytes();
                        stream.write_all(&payload).await.unwrap();
                        stream.shutdown().await.unwrap();
                        let mut reply = Vec::new();
                        stream.read_to_end(&mut reply).await.unwrap();
                        assert_eq!(reply, payload);
                    }
                };
                tokio::join!(round_trip(53), round_trip(443));
            };
            let server = async {
                let (mut raw, _) = listener.accept().await.unwrap();
                let expected = b"\x03\x14sp.mux.sing-box.arpa\x01\xbc\x00\x02";
                let mut hello = vec![0; expected.len()];
                raw.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, expected);
                let mut h2 = h2::server::handshake(raw).await.unwrap();
                for _ in 0..2 {
                    let (request, mut respond) = h2.accept().await.unwrap().unwrap();
                    assert_eq!(request.method(), http::Method::CONNECT);
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let mut upload = Vec::new();
                        while let Some(data) = body.data().await {
                            let data = data.unwrap();
                            body.flow_control().release_capacity(data.len()).unwrap();
                            upload.extend_from_slice(&data);
                        }
                        assert_eq!(&upload[..7], b"\0\0\x01\x01\x02\x03\x04");
                        assert_eq!(&upload[7..9], &upload[9..]);
                        let mut send = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        send.send_data(Bytes::from(vec![0, upload[9], upload[10]]), true)
                            .unwrap();
                    });
                }
                while let Some(extra) = h2.accept().await {
                    assert!(extra.is_err(), "unexpected h2mux stream");
                }
            };
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
