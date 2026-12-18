mod padding;

use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex as SyncMutex, Weak,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use sha2::{Digest, Sha256};
use tokio::{
    io::{
        self as tokio_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream,
        ReadBuf, ReadHalf, WriteHalf,
    },
    sync::{mpsc, oneshot, Mutex},
    time::{timeout, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    tls::{ClientStream, TlsClient},
    udp::{DeferredSocket, FramedSocket, Framing},
    Endpoint,
};
use padding::{PaddedWriter, Padding};

const WASTE: u8 = 0;
const SYN: u8 = 1;
const PSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING: u8 = 6;
const SYN_ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const STREAM_BUFFER: usize = 512 * 1024;
const READ_BUFFER: usize = 256 * 1024;
const FRAME_HEADER: usize = 7;
const IDLE_LIMIT: usize = 16;
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct IdlePool {
    sessions: SyncMutex<BTreeMap<u64, (Instant, mpsc::Sender<Job>)>>,
    added: Arc<tokio::sync::Notify>,
}

impl IdlePool {
    fn expiry(
        &self,
        sequence: u64,
        policy: IdlePolicy,
        now: Instant,
    ) -> io::Result<Option<Instant>> {
        let mut idle = self.sessions.lock().unwrap();
        if idle.len() <= policy.minimum {
            return Ok(None);
        }
        let deadline = idle
            .get(&sequence)
            .and_then(|(since, _)| since.checked_add(policy.reap_after));
        if deadline.is_some_and(|deadline| deadline <= now) {
            idle.remove(&sequence);
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(deadline)
    }
}
type ErrorSlot = Arc<SyncMutex<Option<io::Error>>>;

pub(super) struct AnyTls {
    endpoint: Endpoint,
    tls: TlsClient,
    password: [u8; 32],
    pool: Arc<IdlePool>,
    sequence: AtomicU64,
    padding: Arc<Padding>,
    idle: IdlePolicy,
}

#[derive(Clone, Copy)]
struct IdlePolicy {
    reap_after: Duration,
    minimum: usize,
}

impl AnyTls {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::AnyTls {
            server,
            password,
            tls,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            padding_scheme,
            ..
        } = config
        else {
            unreachable!("AnyTLS config")
        };
        let check = idle_session_check_interval_secs
            .filter(|value| *value != 0)
            .unwrap_or(15);
        let timeout = idle_session_timeout_secs
            .filter(|value| *value != 0)
            .unwrap_or(IDLE_TIMEOUT.as_secs());
        let idle = IdlePolicy {
            reap_after: Duration::from_secs(timeout.div_ceil(check).saturating_mul(check)),
            minimum: min_idle_session.unwrap_or_default(),
        };
        if idle.minimum > IDLE_LIMIT {
            return Err(CoreError::InvalidConfig(format!(
                "AnyTLS min_idle_session exceeds {IDLE_LIMIT}"
            )));
        }
        Ok(Self {
            endpoint,
            tls: TlsClient::new(server, tls)?,
            password: Sha256::digest(password.as_bytes()).into(),
            pool: Arc::default(),
            sequence: AtomicU64::default(),
            padding: Arc::new(Padding::configured(padding_scheme)?),
            idle,
        })
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut address = Vec::new();
        append_socks_target(&mut address, target)?;
        let mut idle = {
            let mut pool = self.pool.sessions.lock().unwrap();
            pool.retain(|_, (_, sender)| !sender.is_closed());
            pool.pop_last().map(|(_, (_, sender))| sender)
        };
        loop {
            let reused = idle.is_some();
            let sender = match idle.take() {
                Some(sender) => sender,
                None => self.start().await?,
            };
            let (local, transport) = tokio_io::duplex(STREAM_BUFFER);
            let (start, notify) = oneshot::channel();
            let closed = CancellationToken::new();
            let error = ErrorSlot::default();
            let upload = Arc::<UploadProgress>::default();
            let job = Job {
                transport,
                address: address.clone(),
                start,
                closed: closed.clone(),
                error: error.clone(),
                progress: UploadGuard(upload.clone()),
            };
            if sender.send(job).await.is_ok() {
                match notify.await {
                    Ok(Ok(())) => {
                        return Ok(Box::new(Stream {
                            local,
                            closed,
                            error,
                            upload,
                            written: 0,
                        }))
                    }
                    Ok(Err(err)) if !reused || err.kind() == io::ErrorKind::ConnectionRefused => {
                        return Err(err.into());
                    }
                    _ => {}
                }
            }
            if !reused {
                return Err(CoreError::Closed);
            }
        }
    }

    pub(super) fn udp(self: &Arc<Self>) -> BoxedUdpSocket {
        let proxy = self.clone();
        Box::new(DeferredSocket::new(
            0..=usize::from(u16::MAX),
            move |target| {
                let proxy = proxy.clone();
                Box::pin(async move {
                    let mut request = vec![0]; // Unconnected UoT v2 association.
                    append_socks_target(&mut request, &target)?;
                    let magic = TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0);
                    let mut stream = proxy.connect(&magic).await?;
                    stream.write_all(&request).await?;
                    stream.flush().await?;
                    Ok(Box::new(FramedSocket::new(stream, Framing::Uot)) as BoxedUdpSocket)
                })
            },
        ))
    }

    async fn start(&self) -> Result<mpsc::Sender<Job>> {
        let mut stream = self.tls.connect(self.endpoint.connect().await?).await?;
        let pad = self.padding.auth_len();
        let mut auth = Vec::with_capacity(34 + pad);
        auth.extend_from_slice(&self.password);
        auth.extend_from_slice(&(pad as u16).to_be_bytes());
        auth.resize(34 + pad, 0);
        timeout(CONTROL_TIMEOUT, async {
            stream.write_all(&auth).await?;
            stream.flush().await
        })
        .await
        .map_err(io::Error::other)??;

        let (reader, writer) = tokio_io::split(stream);
        let (sender, jobs) = mpsc::channel(1);
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mut session = Session {
            reader: FrameReader {
                reader,
                wire: BytesMut::with_capacity(READ_BUFFER),
            },
            writer: Mutex::new(PaddedWriter::new(writer, self.padding.clone())),
            padding: self.padding.clone(),
            id: 0,
            acknowledges_open: false,
        };
        let pool = Arc::downgrade(&self.pool);
        let idle = self.idle;
        tokio::spawn(async move {
            session.run(jobs, pool, sequence, idle).await;
        });
        Ok(sender)
    }
}

struct Stream {
    local: DuplexStream,
    closed: CancellationToken,
    error: ErrorSlot,
    upload: Arc<UploadProgress>,
    written: u64,
}

#[derive(Default)]
struct UploadProgress {
    sent: AtomicU64,
    done: AtomicBool,
    waker: AtomicWaker,
}

struct UploadGuard(Arc<UploadProgress>);

impl Drop for UploadGuard {
    fn drop(&mut self) {
        self.0.done.store(true, Ordering::Release);
        self.0.waker.wake();
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = buf.remaining();
        let result = Pin::new(&mut self.local).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && remaining > 0 && buf.remaining() == remaining {
            if let Some(error) = self.error.lock().unwrap().take() {
                return Poll::Ready(Err(error));
            }
        }
        result
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = ready!(Pin::new(&mut self.local).poll_write(cx, buf))?;
        self.written += len as u64;
        Poll::Ready(Ok(len))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.upload.sent.load(Ordering::Acquire) == self.written {
            return Poll::Ready(Ok(()));
        }
        self.upload.waker.register(cx.waker());
        let done = self.upload.done.load(Ordering::Acquire);
        if self.upload.sent.load(Ordering::Acquire) == self.written {
            return Poll::Ready(Ok(()));
        }
        if done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Pending
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.local).poll_shutdown(cx)
    }
}

struct Job {
    address: Vec<u8>,
    transport: DuplexStream,
    start: oneshot::Sender<io::Result<()>>,
    closed: CancellationToken,
    error: ErrorSlot,
    progress: UploadGuard,
}

struct Session {
    reader: FrameReader,
    writer: Mutex<PaddedWriter>,
    padding: Arc<Padding>,
    id: u32,
    acknowledges_open: bool,
}

enum SessionEnd {
    Finished(WriteHalf<DuplexStream>),
    Refused(oneshot::Sender<io::Result<()>>, io::Error),
}

impl SessionEnd {
    fn complete(self) {
        match self {
            Self::Finished(output) => drop(output),
            Self::Refused(start, error) => {
                let _ = start.send(Err(error));
            }
        }
    }
}

impl Session {
    async fn run(
        &mut self,
        mut jobs: mpsc::Receiver<Job>,
        pool: Weak<IdlePool>,
        sequence: u64,
        policy: IdlePolicy,
    ) {
        if let Some(job) = jobs.recv().await {
            let mut job = job;
            loop {
                let Ok(end) = self.open(job).await else {
                    break;
                };
                let next = pool.upgrade().and_then(|idle_pool| {
                    let mut idle = idle_pool.sessions.lock().unwrap();
                    if idle.len() >= IDLE_LIMIT || self.id == u32::MAX {
                        return None;
                    }
                    let (sender, jobs) = mpsc::channel(1);
                    idle.insert(sequence, (Instant::now(), sender));
                    idle_pool.added.notify_waiters();
                    Some(jobs)
                });
                // Publish the idle session before waking the caller.
                end.complete();
                let Some(mut jobs) = next else { break };
                let result = self.wait_job(&mut jobs, &pool, sequence, policy).await;
                if let Some(pool) = pool.upgrade() {
                    pool.sessions.lock().unwrap().remove(&sequence);
                }
                let Ok(next) = result else {
                    break;
                };
                job = next;
            }
        }
    }

    async fn wait_job(
        &mut self,
        jobs: &mut mpsc::Receiver<Job>,
        pool: &Weak<IdlePool>,
        sequence: u64,
        policy: IdlePolicy,
    ) -> io::Result<Job> {
        let added = pool
            .upgrade()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .added
            .clone();
        loop {
            let added = added.notified();
            let deadline = pool.upgrade().ok_or(io::ErrorKind::BrokenPipe)?.expiry(
                sequence,
                policy,
                Instant::now(),
            )?;
            tokio::select! {
                biased;
                frame = self.reader.read() => control(&self.writer, &self.padding, frame?).await?,
                job = jobs.recv() => return job.ok_or_else(|| io::ErrorKind::BrokenPipe.into()),
                _ = added => {},
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    async fn open(&mut self, job: Job) -> io::Result<SessionEnd> {
        self.id += 1;
        let id = self.id;
        let mut request = Vec::new();
        if id == 1 {
            let settings = format!(
                "v=2\nclient=IceCore/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                self.padding.md5()
            );
            frame(&mut request, SETTINGS, 0, settings.as_bytes());
        }
        frame(&mut request, SYN, id, &[]);
        frame(&mut request, PSH, id, &job.address);
        let open = async {
            write_with_timeout(&self.writer, &request).await?;
            if self.acknowledges_open {
                timeout(CONTROL_TIMEOUT, self.wait_open(id))
                    .await
                    .map_err(io::Error::from)?
            } else {
                Ok(None)
            }
        };
        let first = match open.await {
            Ok(first) => first,
            Err(error) => {
                let _ = job
                    .start
                    .send(Err(io::Error::new(error.kind(), error.to_string())));
                return Err(error);
            }
        };
        let first = match first {
            Some(ack) if ack.command == SYN_ACK => {
                if let Err(error) = check_open(&ack.data) {
                    if let Err(failure) = self.finish(id).await {
                        let _ = job.start.send(Err(error));
                        return Err(failure);
                    }
                    return Ok(SessionEnd::Refused(job.start, error));
                }
                None
            }
            first => first,
        };
        let (mut input, mut output) = tokio_io::split(job.transport);
        let mut download = Download {
            reader: &mut self.reader,
            writer: &self.writer,
            padding: &self.padding,
            acknowledges_open: &mut self.acknowledges_open,
        };
        let result = if job.start.send(Ok(())).is_err() {
            Ok((true, None))
        } else {
            tokio::select! {
                _ = job.closed.cancelled() => Ok((true, None)),
                sent = async {
                    upload(&self.writer, id, &mut input, &job.progress.0).await?;
                    // AnyTLS FIN terminates both directions on existing peers.
                    // Keep receiving until peer FIN or until the caller drops the stream.
                    std::future::pending().await
                } => sent,
                received = download.run(id, &mut output, first) => {
                    received.map(|refusal| (refusal.is_some(), refusal))
                },
            }
        };
        let finish = match result {
            Ok((finish, refusal)) => {
                *job.error.lock().unwrap() = refusal;
                finish
            }
            Err(err) => {
                *job.error.lock().unwrap() = Some(io::Error::new(err.kind(), err.to_string()));
                return Err(err);
            }
        };
        // Cancellation during a TLS frame write makes the session unusable.
        if !self.writer.get_mut().is_clean() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if finish {
            self.finish(id).await?;
        }
        Ok(SessionEnd::Finished(output))
    }

    async fn finish(&mut self, id: u32) -> io::Result<()> {
        let mut fin = Vec::new();
        frame(&mut fin, FIN, id, &[]);
        write_with_timeout(&self.writer, &fin).await
    }

    async fn wait_open(&mut self, id: u32) -> io::Result<Option<Frame>> {
        loop {
            let message = self.reader.read().await?;
            match message.command {
                SYN_ACK | PSH | FIN if message.id == id => return Ok(Some(message)),
                _ => control(&self.writer, &self.padding, message).await?,
            }
        }
    }
}

async fn write_with_timeout(writer: &Mutex<PaddedWriter>, buf: &[u8]) -> io::Result<()> {
    timeout(CONTROL_TIMEOUT, async {
        writer.lock().await.send(buf).await
    })
    .await
    .map_err(|err| io::Error::new(io::ErrorKind::TimedOut, err))?
}

async fn upload(
    writer: &Mutex<PaddedWriter>,
    id: u32,
    reader: &mut ReadHalf<DuplexStream>,
    progress: &UploadProgress,
) -> io::Result<()> {
    let mut buf = vec![0; 32 * 1024 + FRAME_HEADER];
    buf[0] = PSH;
    buf[1..5].copy_from_slice(&id.to_be_bytes());
    loop {
        let n = reader.read(&mut buf[FRAME_HEADER..]).await?;
        if n == 0 {
            return Ok(());
        }
        buf[5..7].copy_from_slice(&(n as u16).to_be_bytes());
        writer.lock().await.send(&buf[..FRAME_HEADER + n]).await?;
        progress.sent.fetch_add(n as u64, Ordering::Release);
        progress.waker.wake();
    }
}

struct Download<'a> {
    reader: &'a mut FrameReader,
    writer: &'a Mutex<PaddedWriter>,
    padding: &'a Padding,
    acknowledges_open: &'a mut bool,
}

impl Download<'_> {
    async fn run(
        &mut self,
        id: u32,
        output: &mut WriteHalf<DuplexStream>,
        mut first: Option<Frame>,
    ) -> io::Result<Option<io::Error>> {
        let mut batch = Vec::new();
        loop {
            let frame = match first.take() {
                Some(frame) => frame,
                None => self.reader.read().await?,
            };
            match frame.command {
                PSH if frame.id == id => {
                    let data = coalesce_push(&mut self.reader.wire, id, &frame.data, &mut batch);
                    output.write_all(data).await?;
                }
                FIN if frame.id == id => return Ok(None),
                SYN_ACK if frame.id == id => {
                    *self.acknowledges_open = true;
                    if let Err(refusal) = check_open(&frame.data) {
                        return Ok(Some(refusal));
                    }
                }
                _ => control(self.writer, self.padding, frame).await?,
            }
        }
    }
}

fn check_open(data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("AnyTLS stream refused: {}", String::from_utf8_lossy(data)),
        ))
    }
}

async fn control(
    writer: &Mutex<PaddedWriter>,
    padding: &Padding,
    message: Frame,
) -> io::Result<()> {
    match message.command {
        ALERT => {
            return Err(io::Error::other(format!(
                "AnyTLS alert: {}",
                String::from_utf8_lossy(&message.data)
            )))
        }
        UPDATE_PADDING => padding.update(&message.data),
        HEART_REQUEST => {
            let mut response = Vec::new();
            frame(&mut response, HEART_RESPONSE, message.id, &[]);
            write_with_timeout(writer, &response).await?;
        }
        _ => {}
    }
    Ok(())
}

struct FrameReader {
    reader: ReadHalf<ClientStream>,
    wire: BytesMut,
}

struct Frame {
    command: u8,
    id: u32,
    data: Bytes,
}

impl FrameReader {
    async fn read(&mut self) -> io::Result<Frame> {
        loop {
            if let Some(mut wire) = buffered_frame(&mut self.wire) {
                let command = wire.get_u8();
                let id = wire.get_u32();
                wire.advance(2);
                if !wire.is_empty() && matches!(command, FIN | HEART_REQUEST | HEART_RESPONSE) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid AnyTLS control frame",
                    ));
                }
                if !matches!(
                    command,
                    WASTE
                        | PSH
                        | FIN
                        | ALERT
                        | UPDATE_PADDING
                        | SYN_ACK
                        | HEART_REQUEST
                        | HEART_RESPONSE
                        | SERVER_SETTINGS
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown AnyTLS server command",
                    ));
                }
                return Ok(Frame {
                    command,
                    id,
                    data: wire,
                });
            }
            if self.wire.capacity() - self.wire.len() < 32 * 1024 {
                self.wire.reserve(64 * 1024);
            }
            if self.reader.read_buf(&mut self.wire).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn buffered_frame(wire: &mut BytesMut) -> Option<Bytes> {
    let end = buffered_frame_len(wire)?;
    Some(wire.split_to(end).freeze())
}

fn buffered_frame_len(wire: &[u8]) -> Option<usize> {
    let length = usize::from(u16::from_be_bytes(
        wire.get(5..FRAME_HEADER)?.try_into().unwrap(),
    ));
    let end = FRAME_HEADER + length;
    (wire.len() >= end).then_some(end)
}

fn coalesce_push<'a>(
    wire: &mut BytesMut,
    id: u32,
    first: &'a [u8],
    batch: &'a mut Vec<u8>,
) -> &'a [u8] {
    let [a, b, c, d] = id.to_be_bytes();
    let prefix = [PSH, a, b, c, d];
    batch.clear();
    while batch.len() < READ_BUFFER && wire.starts_with(&prefix) {
        let Some(length) = buffered_frame_len(wire) else {
            break;
        };
        let data = &wire[FRAME_HEADER..length];
        if data.is_empty() {
            wire.advance(length);
            continue;
        }
        if batch.is_empty() {
            batch.extend_from_slice(first);
        }
        batch.extend_from_slice(data);
        wire.advance(length);
    }
    if batch.is_empty() {
        first
    } else {
        batch
    }
}

fn frame(wire: &mut Vec<u8>, command: u8, id: u32, data: &[u8]) {
    wire.push(command);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
    wire.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_pool_disarms_deadlines_at_the_retention_floor() {
        let pool = IdlePool::default();
        let now = Instant::now();
        let policy = IdlePolicy {
            reap_after: Duration::from_secs(30),
            minimum: 1,
        };
        assert!(pool.expiry(0, policy, now).unwrap().is_none());
        pool.sessions
            .lock()
            .unwrap()
            .insert(0, (now, mpsc::channel(1).0));
        assert!(pool.expiry(0, policy, now).unwrap().is_none());
        pool.sessions
            .lock()
            .unwrap()
            .insert(1, (now, mpsc::channel(1).0));
        let deadline = now + policy.reap_after;
        assert_eq!(pool.expiry(0, policy, now).unwrap(), Some(deadline));
        assert_eq!(
            pool.expiry(0, policy, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(pool.expiry(1, policy, deadline).unwrap().is_none());
    }

    #[test]
    fn coalescing_preserves_controls_other_streams_and_partial_frames() {
        let mut encoded = Vec::new();
        frame(&mut encoded, PSH, 1, b"two");
        frame(&mut encoded, HEART_REQUEST, 0, b"");
        frame(&mut encoded, PSH, 2, b"other");
        frame(&mut encoded, PSH, 1, b"three");
        let end = encoded.len();
        frame(&mut encoded, FIN, 1, b"");
        let mut wire = BytesMut::from(&encoded[..end - 1]);
        let mut batch = Vec::new();
        assert_eq!(coalesce_push(&mut wire, 1, b"one", &mut batch), b"onetwo");
        assert_eq!(buffered_frame(&mut wire).unwrap()[0], HEART_REQUEST);
        let other = buffered_frame(&mut wire).unwrap();
        assert_eq!(other[4], 2);
        assert_eq!(&other[FRAME_HEADER..], b"other");
        assert_eq!(coalesce_push(&mut wire, 1, b"", &mut batch), b"");
        assert_eq!(wire.len(), FRAME_HEADER + b"three".len() - 1);
        wire.extend_from_slice(&encoded[end - 1..]);
        assert_eq!(coalesce_push(&mut wire, 1, b"", &mut batch), b"three");
        assert_eq!(buffered_frame(&mut wire).unwrap()[0], FIN);
        assert!(wire.is_empty());
    }
}
