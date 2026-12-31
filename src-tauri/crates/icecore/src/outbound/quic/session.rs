use std::{
    collections::HashMap,
    future::Future,
    io::{self, Write},
    pin::Pin,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, sync::{mpsc, Mutex as AsyncMutex}, time::timeout};

use crate::{error::{CoreError, Result}, types::TargetAddr};
use super::udp;

const STREAM_PACKET_LIMIT: usize = udp::MAX_DATAGRAM + 259 + 10;

pub(in crate::outbound) async fn with_cached_session<T, Get, Open>(
    cache: &AsyncMutex<Option<Arc<Session>>>,
    get: impl Fn() -> Get,
    open: impl Fn(Arc<Session>) -> Open,
) -> Result<T>
where
    Get: Future<Output = Result<(Arc<Session>, bool)>>,
    Open: Future<Output = Result<T>>,
{
    for attempt in 0..2 {
        let (session, reused) = get().await?;
        let result = open(session.clone()).await;
        if !matches!(&result, Err(CoreError::Io(_) | CoreError::Closed)) {
            return result;
        }
        let mut cached = cache.lock().await;
        if cached
            .as_ref()
            .is_some_and(|cached| Arc::ptr_eq(cached, &session))
        {
            *cached = None;
        }
        if !reused || attempt != 0 {
            return result;
        }
    }
    unreachable!("bounded QUIC stream open attempts")
}

pub(in crate::outbound) struct QuicStream<R = RecvStream> {
    send: SendStream,
    recv: R,
    _session: Arc<Session>,
}

impl<R> QuicStream<R> {
    pub(in crate::outbound) fn new(send: SendStream, recv: R, session: Arc<Session>) -> Self {
        Self {
            send,
            recv,
            _session: session,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for QuicStream<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<R: Unpin> AsyncWrite for QuicStream<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

const DATAGRAM_QUEUE_CAPACITY: usize = 256;
const DROP_LOG_INTERVAL_MS: u64 = 5_000;
static DATAGRAM_DROPS: DatagramDrops = DatagramDrops::new();

/// Process-wide count of incoming QUIC datagrams dropped at a full association queue.
pub fn quic_udp_queue_drops() -> u64 {
    DATAGRAM_DROPS.total.load(Ordering::Relaxed)
}

struct DatagramDrops {
    total: AtomicU64,
    next_warning_ms: AtomicU64,
    started: OnceLock<Instant>,
}

impl DatagramDrops {
    const fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            next_warning_ms: AtomicU64::new(0),
            started: OnceLock::new(),
        }
    }

    fn record_full(&self, elapsed_ms: u64) -> Option<u64> {
        let total = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        let next = self.next_warning_ms.load(Ordering::Relaxed);
        if elapsed_ms >= next
            && self
                .next_warning_ms
                .compare_exchange(
                    next,
                    elapsed_ms.saturating_add(DROP_LOG_INTERVAL_MS),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            return Some(total);
        }
        None
    }
}

#[derive(Default)]
struct DatagramRoutes {
    senders: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
}

impl DatagramRoutes {
    fn dispatch(&self, id: u32, packet: Bytes) -> bool {
        let mut senders = self.senders.lock().unwrap();
        if let Some(sender) = senders.get(&id) {
            match sender.try_send(packet) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => return true,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    senders.remove(&id);
                }
            }
        }
        false
    }
}

pub(in crate::outbound) struct Session {
    _endpoint: quinn::Endpoint,
    pub(in crate::outbound) connection: Connection,
    routes: Arc<DatagramRoutes>,
#[cfg(any(feature = "proto-hysteria2", feature = "proto-tuic"))]
    next_id: Mutex<u64>,
    udp_enabled: bool,
    relay: UdpRelay,
}

#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
fn hysteria_id(mut wire: &[u8]) -> Option<u32> {
    wire.try_get_u32().ok()
}

#[derive(Clone, Copy)]
pub(in crate::outbound) enum UdpRelay {
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    Hysteria,
    #[cfg(feature = "proto-tuic")]
    Tuic { version: u8, streams: bool },
}

impl UdpRelay {
    fn id(self, wire: &[u8]) -> Option<u32> {
        match self {
            #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
            Self::Hysteria => hysteria_id(wire),
            #[cfg(feature = "proto-tuic")]
            Self::Tuic { version, .. } => {
                let mut wire = wire;
                if wire.try_get_u8().ok()? != version || wire.try_get_u8().ok()? != 2 {
                    return None;
                }
                if version == 4 {
                    wire.try_get_u32().ok()
                } else {
                    Some(u32::from(wire.try_get_u16().ok()?))
                }
            }
        }
    }

    fn streams(self) -> bool {
        match self {
            #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
            Self::Hysteria => false,
            #[cfg(feature = "proto-tuic")]
            Self::Tuic { streams, .. } => streams,
        }
    }
}

impl Session {
    pub(in crate::outbound) fn new(
        endpoint: quinn::Endpoint,
        connection: Connection,
        udp_enabled: bool,
        relay: UdpRelay,
    ) -> Arc<Self> {
        let routes = Arc::<DatagramRoutes>::default();
        if udp_enabled {
            let conn = connection.clone();
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut reads = tokio::task::JoinSet::new();
                loop {
                    let packet = tokio::select! {
                        _ = conn.closed() => break,
                        datagram = conn.read_datagram(), if !relay.streams() => match datagram {
                            Ok(packet) => packet,
                            Err(_) => break,
                        },
                        stream = conn.accept_uni(), if relay.streams() && reads.len() < 32 => {
                            let Ok(mut stream) = stream else { break };
                            reads.spawn(async move {
                                timeout(Duration::from_secs(10), stream.read_to_end(STREAM_PACKET_LIMIT)).await.ok()?.ok().map(Bytes::from)
                            });
                            continue;
                        }
                        packet = reads.join_next(), if !reads.is_empty() => match packet {
                            Some(Ok(Some(packet))) => packet,
                            _ => continue,
                        },
                    };
                    if let Some(id) = relay.id(&packet) {
                        if routes.dispatch(id, packet) {
                            let elapsed =
                                DATAGRAM_DROPS.started.get_or_init(Instant::now).elapsed();
                            if let Some(total) =
                                DATAGRAM_DROPS.record_full(elapsed.as_millis() as u64)
                            {
                                tokio::task::spawn_blocking(move || {
                                    let _ = writeln!(
                                        io::stderr().lock(),
                                        "[IceCore] QUIC UDP receive queue full; {total} datagrams dropped in this process"
                                    );
                                });
                            }
                        }
                    }
                }
                routes.senders.lock().unwrap().clear();
            });
        }
        Arc::new(Self {
            _endpoint: endpoint,
            connection,
            routes,
#[cfg(any(feature = "proto-hysteria2", feature = "proto-tuic"))]
            next_id: Mutex::new(0),
            udp_enabled,
            relay,
        })
    }

    #[cfg(any(feature = "proto-hysteria2", feature = "proto-tuic"))]
    pub(in crate::outbound) fn association(self: &Arc<Self>, max_id: u32) -> Result<Association> {
        let mut next = self.next_id.lock().unwrap();
        if *next > u64::from(max_id) {
            return Err(CoreError::Protocol(
                "QUIC UDP association IDs exhausted".into(),
            ));
        }
        let id = *next as u32;
        let association = self.register_association(id)?;
        *next += 1;
        Ok(association)
    }

    pub(in crate::outbound) fn register_association(self: &Arc<Self>, id: u32) -> Result<Association> {
        if !self.udp_enabled
            || (!self.relay.streams() && self.connection.max_datagram_size().is_none())
        {
            return Err(CoreError::Unsupported(
                "QUIC DATAGRAM relay unavailable".into(),
            ));
        }
        let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE_CAPACITY);
        let mut routes = self.routes.senders.lock().unwrap();
        if self.connection.close_reason().is_some() {
            return Err(CoreError::Closed);
        }
        match routes.entry(id) {
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(sender),
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(CoreError::Protocol(
                    "duplicate QUIC UDP association ID".into(),
                ));
            }
        };
        Ok(Association {
            session: Arc::clone(self),
            id,
            receiver: AsyncMutex::new(receiver),
        })
    }

    #[cfg(feature = "proto-tuic")]
    pub(in crate::outbound) fn can_allocate(&self, max_id: u32) -> bool {
        *self.next_id.lock().unwrap() <= u64::from(max_id)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

pub(in crate::outbound) struct Association {
    pub(in crate::outbound) session: Arc<Session>,
    pub(in crate::outbound) id: u32,
    receiver: AsyncMutex<mpsc::Receiver<Bytes>>,
}

impl Association {
    pub(in crate::outbound) async fn recv(&self) -> Result<Bytes> {
        self.receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(CoreError::Closed)
    }

    pub(in crate::outbound) fn max_size(&self) -> Result<usize> {
        if self.session.relay.streams() {
            return Ok(STREAM_PACKET_LIMIT);
        }
        self.session
            .connection
            .max_datagram_size()
            .ok_or_else(|| CoreError::Unsupported("QUIC DATAGRAM relay unavailable".into()))
    }

    pub(in crate::outbound) async fn send(&self, packet: Vec<u8>) -> Result<()> {
        if self.session.relay.streams() {
            return timeout(Duration::from_secs(10), async {
                let mut send = self
                    .session
                    .connection
                    .open_uni()
                    .await
                    .map_err(io::Error::other)?;
                send.write_all(&packet).await.map_err(io::Error::other)?;
                send.finish().map_err(io::Error::other)?;
                Ok(())
            })
            .await
            .map_err(io::Error::from)?;
        }
        self.session
            .connection
            .send_datagram_wait(packet.into())
            .await
            .map_err(io::Error::other)?;
        Ok(())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.session.routes.senders.lock().unwrap().remove(&self.id);
    }
}

pub(in crate::outbound) struct Fragment {
    pub(in crate::outbound) id: u16,
    pub(in crate::outbound) count: u8,
    pub(in crate::outbound) index: u8,
    pub(in crate::outbound) target: Option<TargetAddr>,
    pub(in crate::outbound) data: Bytes,
}

struct PartialPacket {
    created: Instant,
    parts: Vec<Option<Bytes>>,
    remaining: usize,
    target: Option<TargetAddr>,
    bytes: usize,
}

#[derive(Default)]
pub(in crate::outbound) struct Reassembly(HashMap<u16, PartialPacket>);

impl Reassembly {
    pub(in crate::outbound) fn add(
        &mut self,
        frag: Fragment,
        output: &mut [u8],
    ) -> Option<Result<(usize, TargetAddr)>> {
        if frag.count == 1 {
            let target = frag.target?;
            return Some(udp::copy_packet(&frag.data, output).map(|len| (len, target)));
        }
        let index = usize::from(frag.index);
        let count = usize::from(frag.count);
        if index >= count || (index == 0 && frag.target.is_none()) {
            return None;
        }
        let now = Instant::now();
        self.0
            .retain(|_, packet| now.duration_since(packet.created) < Duration::from_secs(5));
        if self.0.len() >= 32 && !self.0.contains_key(&frag.id) {
            return None;
        }
        let packet = self.0.entry(frag.id).or_insert_with(|| PartialPacket {
            created: now,
            parts: vec![None; count],
            remaining: count,
            target: None,
            bytes: 0,
        });
        if packet.parts.len() != count || packet.parts[index].is_some() {
            return None;
        }
        packet.bytes += frag.data.len();
        if packet.bytes > udp::MAX_DATAGRAM {
            self.0.remove(&frag.id);
            return None;
        }
        if let Some(target) = frag.target {
            if packet
                .target
                .as_ref()
                .is_some_and(|existing| *existing != target)
            {
                self.0.remove(&frag.id);
                return None;
            }
            packet.target = Some(target);
        }
        packet.parts[index] = Some(frag.data);
        packet.remaining -= 1;
        if packet.remaining != 0 {
            return None;
        }
        let packet = self.0.remove(&frag.id)?;
        let target = packet.target?;
        if output.len() < packet.bytes {
            return Some(Err(CoreError::Protocol(
                "UDP receive buffer is too small".into(),
            )));
        }
        let mut len = 0;
        for part in packet.parts.into_iter().flatten() {
            output[len..len + part.len()].copy_from_slice(&part);
            len += part.len();
        }
        Some(Ok((len, target)))
    }
}

pub(in crate::outbound) fn fragment_count(payload: usize, chunk: usize) -> Result<u8> {
    if chunk == 0 || payload > udp::MAX_DATAGRAM {
        return Err(CoreError::Protocol(
            "QUIC UDP payload or address exceeds datagram capacity".into(),
        ));
    }
    u8::try_from(payload.div_ceil(chunk).max(1))
        .map_err(|_| CoreError::Protocol("too many QUIC UDP fragments".into()))
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn saturated_datagram_association_does_not_block_other_receivers() {
        let routes = DatagramRoutes::default();
        let (slow, mut backlog) = mpsc::channel(DATAGRAM_QUEUE_CAPACITY);
        let (fast, mut ready) = mpsc::channel(DATAGRAM_QUEUE_CAPACITY);
        routes
            .senders
            .lock()
            .unwrap()
            .extend([(1, slow), (2, fast)]);
        for _ in 0..DATAGRAM_QUEUE_CAPACITY {
            assert!(!routes.dispatch(1, Bytes::new()));
        }
        assert!(routes.dispatch(1, Bytes::new()));
        assert!(!routes.dispatch(2, Bytes::from_static(b"ready")));
        assert_eq!(backlog.len(), DATAGRAM_QUEUE_CAPACITY);
        assert_eq!(ready.try_recv().unwrap(), "ready");
        backlog.close();
        assert!(!routes.dispatch(1, Bytes::new()));
        assert!(!routes.senders.lock().unwrap().contains_key(&1));
    }

    #[test]
    fn datagram_drop_reports_are_rate_limited_and_totals_include_suppressed_logs() {
        let drops = DatagramDrops::new();
        assert_eq!(drops.record_full(0), Some(1));
        assert_eq!(drops.record_full(0), None);
        assert_eq!(drops.record_full(4_999), None);
        assert_eq!(drops.record_full(5_000), Some(4));
        assert_eq!(drops.total.load(Ordering::Relaxed), 4);
    }
}
