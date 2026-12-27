use std::{
    future::{poll_fn, Future},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Duration,
};

use socket2::{SockRef, TcpKeepalive};

use tokio::{
    io::{self, AsyncBufRead, AsyncBufReadExt, AsyncWrite},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpStream,
    },
    time::{sleep, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::InboundConfig,
    error::{CoreError, Result},
    router::RouteDecision,
    telemetry::{error_kind, CountingStream, Telemetry},
    traits::Outbound,
    types::{InboundKind, Network, SessionMeta, TargetAddr},
};

mod http;
pub(crate) mod pool;
pub(crate) mod sniff;
mod socks4;
mod socks5;

use pool::Buffered;

type Client = io::Join<Buffered<OwnedReadHalf>, OwnedWriteHalf>;
pub(crate) type Route = (
    RouteDecision,
    Option<Arc<dyn Outbound>>,
    crate::app_lock::Context,
);
pub(crate) type RouteFuture = Pin<Box<dyn Future<Output = (SessionMeta, Route)> + Send>>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(60);
const WRITE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

enum Request {
    Socks4,
    Socks5,
    UdpAssociate,
    Connect,
    Http(http::ForwardRequest),
}

pub(crate) async fn serve(
    stream: TcpStream,
    source: SocketAddr,
    listener_kind: InboundKind,
    config: &InboundConfig,
    telemetry: &Arc<Telemetry>,
    stop: &CancellationToken,
    routing: (
        impl Fn(SessionMeta, Option<String>) -> RouteFuture,
        impl Fn(&TargetAddr) -> bool,
    ),
) -> Result<()> {
    let auth = config.auth.as_ref();
    let (route, should_sniff) = routing;
    stream.set_nodelay(true)?;
    let socket = SockRef::from(&stream);
    if let Err(error) = socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10)),
    ) {
        telemetry.log(
            "debug",
            format_args!("[TCP] keepalive for {source}: {:?}", error.kind()),
        );
    }
    let (read, write) = stream.into_split();
    let mut client = io::join(Buffered::new(read), write);
    let mut kind = listener_kind;
    let mut socks4 = false;
    loop {
        let request = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        result = timeout(HANDSHAKE_TIMEOUT, async {
            if kind != InboundKind::Http {
                let version = *client.reader_mut().fill_buf().await?.first().ok_or(CoreError::Closed)?;
                if version == 4 {
                    socks4 = true;
                    kind = InboundKind::Socks5;
                    return socks4::handshake(&mut client, auth).await;
                }
                if kind == InboundKind::Mixed {
                    kind = if version == 5 { InboundKind::Socks5 } else { InboundKind::Http };
                }
            }
            match kind {
                InboundKind::Socks5 => socks5::handshake(&mut client, auth, config.socks_udp).await,
                InboundKind::Http => http::handshake(&mut client, auth).await,
                InboundKind::Mixed => unreachable!(),
            }
        }) => result,
        };
        let (target, request) = match request {
            Ok(Ok(request)) => request,
            Ok(Err(error)) if normal_close(&error) => return Ok(()),
            Ok(Err(error)) => {
                let protocol = if socks4 {
                    "SOCKS4"
                } else {
                    match kind {
                        InboundKind::Socks5 => "SOCKS5",
                        InboundKind::Http => "HTTP",
                        InboundKind::Mixed => "MIXED",
                    }
                };
                telemetry.log(
                    "warning",
                    format_args!(
                        "[TCP] {protocol} handshake from {source} failed: {}",
                        error_kind(&error),
                    ),
                );
                return Err(error);
            }
            Err(_) => return Ok(()),
        };

        if matches!(request, Request::UdpAssociate) {
            return socks5::relay_udp(&mut client, source, target, telemetry, stop, |meta| {
                route(meta, None)
            })
            .await;
        }
        let mut meta = SessionMeta {
            protocol: matches!(&request, Request::Http(_)).then(|| "http".into()),
            id: uuid::Uuid::new_v4().to_string(),
            network: Network::Tcp,
            inbound: kind,
            source,
            target,
        };
        let mut tunnel_acknowledged = false;
        let domain = match &request {
            Request::Http(request) => request.sniffed_host(&meta.target),
            // SOCKS4 reports success only once its outbound connection exists.
            Request::Socks4 => None,
            tunnel if should_sniff(&meta.target) => {
                // Clients usually wait for the success response before sending TLS.
                acknowledge(&mut client, tunnel).await?;
                tunnel_acknowledged = true;
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    result = timeout(sniff::TIMEOUT, sniff_client(&mut client, &mut meta.protocol)) => result.unwrap_or_default(),
                }
            }
            _ => None,
        };
        let (meta, (decision, outbound, context)) = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            routed = route(meta, domain.clone()) => routed,
        };
        telemetry.log_route(&meta, &decision, domain.as_deref());
        let outbound_name = decision.target.clone();
        let connection = if socks4 {
            telemetry.register_inbound(&meta, decision, "SOCKS4", context)
        } else {
            telemetry.register_routed(&meta, decision, context)
        };
        let next = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = connection.cancellation().cancelled() => return Ok(()),
            result = async {
                let dial = match outbound {
                    Some(outbound) => outbound.dial_tcp(&meta.target).await,
                    None => Err(CoreError::OutboundNotFound(outbound_name.clone())),
                };
                let stream = match dial {
                    Ok(stream) => stream,
                    Err(error) => {
                        telemetry.log_dial(Network::Tcp, &outbound_name, &meta.target, &error);
                        if tunnel_acknowledged && matches!(request, Request::Connect) {
                            telemetry.log("warning", format_args!(
                                "[TCP] {source}: CONNECT accepted (sniffed) but upstream dial failed"
                            ));
                        }
                        if !tunnel_acknowledged {
                            match request {
                                Request::Socks4 => socks4::reply(&mut client, false).await?,
                                Request::Socks5 => socks5::reply(&mut client, socks5::failure_code(&error)).await?,
                                _ => http::dial_failed(&mut client, &error).await?,
                            }
                        }
                        return Ok(None);
                    }
                };
                let mut outbound = CountingStream::new(stream, &connection);
                if let Request::Http(request) = request {
                    return request.forward(client, &mut outbound, telemetry, source).await;
                }
                if !tunnel_acknowledged {
                    acknowledge(&mut client, &request).await?;
                }
                relay(&mut client, &mut Buffered::new(outbound), telemetry, source).await?;
                Ok(None)
            } => result,
        };
        match next {
            Ok(Some(next)) => client = next,
            Ok(None) => return Ok(()),
            Err(error) if normal_close(&error) => return Ok(()),
            Err(error) => {
                telemetry.log(
                    "warning",
                    format_args!("[TCP] relay from {source} failed: {}", error_kind(&error)),
                );
                return Err(error);
            }
        }
    }
}

async fn acknowledge(client: &mut Client, request: &Request) -> Result<()> {
    match request {
        Request::Socks4 => socks4::reply(client, true).await,
        Request::Socks5 => socks5::reply(client, 0).await,
        Request::Connect => http::connected(client).await,
        _ => unreachable!(),
    }
}

async fn sniff_client(client: &mut Client, protocol: &mut Option<String>) -> Option<String> {
    let read = client.reader_mut();
    let mut probe = vec![0; sniff::LIMIT];
    loop {
        let prefix = read.buffer();
        let prefix_len = prefix.len().min(probe.len());
        probe[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
        *protocol = sniff::protocol(&probe[..prefix_len], false);
        match sniff::inspect(&probe[..prefix_len]) {
            sniff::Sniff::Domain(domain) => return Some(domain.into_owned()),
            sniff::Sniff::Unknown => return None,
            sniff::Sniff::More if prefix_len == probe.len() => return None,
            sniff::Sniff::More => {}
        }
        let length = read.get_mut().peek(&mut probe[prefix_len..]).await.ok()?;
        if length == 0 {
            return None;
        }
        *protocol = sniff::protocol(&probe[..prefix_len + length], false);
        match sniff::inspect(&probe[..prefix_len + length]) {
            sniff::Sniff::Domain(domain) => return Some(domain.into_owned()),
            sniff::Sniff::Unknown => return None,
            sniff::Sniff::More if prefix_len + length == probe.len() => return None,
            sniff::Sniff::More => tokio::time::sleep(Duration::from_millis(2)).await,
        }
    }
}

fn normal_io_close(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        ConnectionAborted | ConnectionReset | BrokenPipe | NotConnected | UnexpectedEof
    )
}

fn normal_close(error: &CoreError) -> bool {
    matches!(error, CoreError::Closed)
        || matches!(error, CoreError::Io(error) if normal_io_close(error))
}

async fn relay(
    client: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    outbound: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    telemetry: &Telemetry,
    source: SocketAddr,
) -> io::Result<()> {
    if !relay_io(client, outbound, HALF_CLOSE_IDLE).await? {
        telemetry.log(
            "warning",
            format_args!(
                "[TCP] half-close drain from {source} timed out after {}s idle",
                HALF_CLOSE_IDLE.as_secs()
            ),
        );
    }
    Ok(())
}

async fn relay_io(
    client: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    outbound: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    idle: Duration,
) -> io::Result<bool> {
    let mut upload = RelayDirection::default();
    let mut download = RelayDirection::default();
    let upload_shutdown = sleep(WRITE_SHUTDOWN_TIMEOUT);
    let download_shutdown = sleep(WRITE_SHUTDOWN_TIMEOUT);
    let idle_timer = sleep(idle);
    tokio::pin!(upload_shutdown, download_shutdown, idle_timer);
    let mut last_write = None;

    poll_fn(|cx| {
        let mut wrote = false;
        let uploaded = upload.poll(cx, client, outbound, upload_shutdown.as_mut(), &mut wrote)?;
        let downloaded =
            download.poll(cx, outbound, client, download_shutdown.as_mut(), &mut wrote)?;
        if uploaded && downloaded {
            return Poll::Ready(Ok(true));
        }
        if uploaded || downloaded {
            let last = last_write.get_or_insert_with(|| {
                let now = Instant::now();
                idle_timer.as_mut().reset(now + idle);
                now
            });
            if wrote {
                *last = Instant::now();
            }
            if idle_timer.as_mut().poll(cx).is_ready() {
                let deadline = *last + idle;
                if deadline <= Instant::now() {
                    return Poll::Ready(Ok(false));
                }
                idle_timer.as_mut().reset(deadline);
                if idle_timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(false));
                }
            }
        }
        Poll::Pending
    })
    .await
}

#[derive(Default)]
enum RelayPhase {
    #[default]
    Copying,
    ShuttingDown,
    Done,
}

#[derive(Default)]
struct RelayDirection {
    phase: RelayPhase,
    eof: bool,
    dirty: bool,
}

impl RelayDirection {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncBufRead + Unpin),
        writer: &mut (impl AsyncWrite + Unpin),
        mut shutdown_timer: Pin<&mut tokio::time::Sleep>,
        wrote: &mut bool,
    ) -> io::Result<bool> {
        if matches!(self.phase, RelayPhase::Copying) {
            match self.poll_copy(cx, reader, writer, wrote) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(error)) if !normal_io_close(&error) => return Err(error),
                Poll::Ready(_) => {}
            }
            self.phase = RelayPhase::ShuttingDown;
            shutdown_timer
                .as_mut()
                .reset(Instant::now() + WRITE_SHUTDOWN_TIMEOUT);
        }
        if matches!(self.phase, RelayPhase::ShuttingDown) {
            match Pin::new(writer).poll_shutdown(cx) {
                Poll::Pending if shutdown_timer.poll(cx).is_pending() => return Ok(false),
                Poll::Ready(Err(error)) if !normal_io_close(&error) => return Err(error),
                _ => self.phase = RelayPhase::Done,
            }
        }
        Ok(true)
    }

    fn poll_copy(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut (impl AsyncBufRead + Unpin),
        writer: &mut (impl AsyncWrite + Unpin),
        wrote: &mut bool,
    ) -> Poll<io::Result<()>> {
        // Bound the work per direction, including streams that never yield on I/O.
        for _ in 0..16 {
            if !self.eof {
                match Pin::new(&mut *reader).poll_fill_buf(cx) {
                    Poll::Ready(Ok([])) => self.eof = true,
                    Poll::Ready(Ok(bytes)) => {
                        let written = match ready!(Pin::new(&mut *writer).poll_write(cx, bytes)) {
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            result => result?,
                        };
                        if written == 0 {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Pin::new(&mut *reader).consume(written);
                        self.dirty = true;
                        *wrote = true;
                        continue;
                    }
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
            if self.dirty {
                ready!(Pin::new(&mut *writer).poll_flush(cx))?;
                self.dirty = false;
            }
            return if self.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            };
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod relay_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn aborted_connection_is_a_normal_close() {
        assert!(normal_close(&CoreError::Io(
            io::ErrorKind::ConnectionAborted.into()
        )));
        #[cfg(windows)]
        assert!(normal_io_close(&io::Error::from_raw_os_error(10053)));
        assert!(!normal_io_close(&io::ErrorKind::TimedOut.into()));
    }

    #[tokio::test]
    async fn drain_counts_idle_time_since_last_successful_write() {
        let (mut client, client_relay) = io::duplex(64);
        let (mut remote, remote_relay) = io::duplex(64);
        let mut client_relay = Buffered::new(client_relay);
        let mut remote_relay = Buffered::new(remote_relay);
        let traffic = async {
            client.shutdown().await.unwrap();
            assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
            for _ in 0..4 {
                sleep(Duration::from_millis(100)).await;
                remote.write_all(b"x").await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), b'x');
            }
            remote.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(
            relay_io(
                &mut client_relay,
                &mut remote_relay,
                Duration::from_millis(300)
            ),
            traffic
        );
        assert!(result.unwrap());

        let mut closed = io::empty();
        let (stalled, _open) = io::duplex(64);
        let mut stalled = Buffered::new(stalled);
        assert!(!relay_io(&mut closed, &mut stalled, Duration::ZERO)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn relay_flushes_written_bytes_at_read_pending_and_at_eof() {
        #[derive(Default)]
        struct Writer {
            bytes: Vec<u8>,
            flushes: usize,
        }

        impl AsyncWrite for Writer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                let len = data.len().min(2);
                self.bytes.extend_from_slice(&data[..len]);
                Poll::Ready(Ok(len))
            }

            fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut tx, rx) = io::duplex(64);
        let mut reader = Buffered::new(rx);
        let mut writer = Writer::default();
        let mut direction = RelayDirection::default();
        let mut wrote = false;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(direction
            .poll_copy(&mut cx, &mut reader, &mut writer, &mut wrote)
            .is_pending());
        assert_eq!(writer.flushes, 0);
        tx.write_all(b"first").await.unwrap();
        for _ in 0..2 {
            assert!(direction
                .poll_copy(&mut cx, &mut reader, &mut writer, &mut wrote)
                .is_pending());
            assert_eq!(writer.flushes, 1);
        }
        tx.write_all(b"second").await.unwrap();
        tx.shutdown().await.unwrap();
        assert!(matches!(
            direction.poll_copy(&mut cx, &mut reader, &mut writer, &mut wrote),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(writer.flushes, 2);
        assert_eq!(writer.bytes, b"firstsecond");
        assert!(wrote);
    }
}
