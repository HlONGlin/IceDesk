use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering},
        Mutex,
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{mpsc, oneshot, Notify},
};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::*;

const REQUESTS: usize = 512;
const CHANNELS: usize = 128;
const STREAM_BUFFER: usize = 512 * 1024;
const WRITE_BATCH: usize = 256 * 1024;

pub(super) struct Session {
    inner: Arc<Inner>,
}

struct Inner {
    next_id: AtomicU32,
    routes: Mutex<HashMap<u32, Route>>,
    writer: mpsc::Sender<Vec<u8>>,
    closed: CancellationToken,
}

enum Route {
    Opening(oneshot::Sender<Result<Opened>>),
    Active {
        channel: Arc<Channel>,
        forward: Option<mpsc::Sender<Bytes>>,
    },
}

struct Opened {
    channel: Arc<Channel>,
    incoming: mpsc::Receiver<Bytes>,
}

struct Channel {
    local: u32,
    remote: u32,
    max_packet: u32,
    upload: AtomicU32,
    download: AtomicU32,
    credit_changed: Notify,
    done: CancellationToken,
}

impl Session {
    pub(super) fn new<R, W>(read: Reader<R>, write: Writer<W>) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (writer, output) = mpsc::channel(REQUESTS);
        let inner = Arc::new(Inner {
            next_id: AtomicU32::new(0),
            routes: Mutex::default(),
            writer,
            closed: CancellationToken::new(),
        });
        tokio::spawn(read_packets(read, inner.clone()));
        tokio::spawn(write_packets(write, output, inner.clone()));
        Arc::new(Self { inner })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.closed.is_cancelled()
    }

    pub(super) async fn open(self: &Arc<Self>, target: &TargetAddr) -> Result<BoxedStream> {
        let host = target.host();
        if host.len() > 255 || host.is_empty() {
            return Err(CoreError::InvalidAddress(target.to_string()));
        }
        let (confirm, opened) = oneshot::channel();
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut routes = self.inner.routes.lock().unwrap();
            if id == u32::MAX {
                self.inner.closed.cancel();
            }
            if self.is_closed() {
                return Err(CoreError::Closed);
            }
            if routes.len() >= CHANNELS {
                return Err(
                    io::Error::new(io::ErrorKind::WouldBlock, "SSH channel limit reached").into(),
                );
            }
            routes.insert(id, Route::Opening(confirm));
        }
        let mut pending = Pending {
            inner: &self.inner,
            id: Some(id),
        };
        let mut open = vec![90];
        field(&mut open, b"direct-tcpip");
        for value in [id, CHANNEL_WINDOW, PACKET_LIMIT] {
            open.extend_from_slice(&value.to_be_bytes());
        }
        field(&mut open, host.as_bytes());
        open.extend_from_slice(&u32::from(target.port()).to_be_bytes());
        field(&mut open, b"127.0.0.1");
        open.extend_from_slice(&0u32.to_be_bytes());
        self.inner.send(open).await?;
        let Opened { channel, incoming } = tokio::select! {
            _ = self.inner.closed.cancelled() => return Err(CoreError::Closed),
            opened = opened => opened.map_err(|_| CoreError::Closed)??,
        };
        pending.id = None;
        let (stream, relay) = tokio::io::duplex(STREAM_BUFFER);
        let abandoned = CancellationToken::new();
        tokio::spawn(channel.relay(self.inner.clone(), incoming, relay, abandoned.clone()));
        Ok(Box::new(Stream {
            stream,
            _live: abandoned.drop_guard(),
            _session: self.clone(),
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inner.closed.cancel();
    }
}

struct Pending<'a> {
    inner: &'a Inner,
    id: Option<u32>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            if let Some(Route::Active { channel, .. }) =
                self.inner.routes.lock().unwrap().remove(&id)
            {
                self.inner.control(channel_message(97, channel.remote));
            }
        }
    }
}

impl Inner {
    async fn send(&self, packet: Vec<u8>) -> Result<()> {
        tokio::select! {
            _ = self.closed.cancelled() => Err(CoreError::Closed),
            result = self.writer.send(packet) => result.map_err(|_| CoreError::Closed),
        }
    }

    fn control(&self, packet: Vec<u8>) {
        if self.writer.try_send(packet).is_err() {
            self.closed.cancel();
        }
    }

    fn route(&self, packet: &[u8]) -> Result<()> {
        let mut body = &packet[1..];
        match packet[0] {
            1 => return Err(CoreError::Closed),
            2 | 4 | 81 | 82 => return Ok(()),
            80 => {
                take(&mut body)?;
                if body.first() == Some(&1) {
                    self.control(vec![82]);
                }
                return Ok(());
            }
            90 => {
                take(&mut body)?;
                let remote = take_u32(&mut body)?;
                let mut reply = channel_message(92, remote);
                reply.extend_from_slice(&1u32.to_be_bytes());
                field(&mut reply, b"Client does not accept inbound channels");
                field(&mut reply, b"");
                self.control(reply);
                return Ok(());
            }
            91..=100 => {}
            _ => return Err(invalid("unexpected SSH session message")),
        }
        let id = take_u32(&mut body)?;
        let mut routes = self.routes.lock().unwrap();
        match packet[0] {
            91 => {
                let remote = take_u32(&mut body)?;
                let window = take_u32(&mut body)?;
                let max_packet = take_u32(&mut body)?.min(PACKET_LIMIT);
                if max_packet == 0 || !body.is_empty() {
                    return Err(invalid("invalid SSH channel limits"));
                }
                let Some(Route::Opening(confirm)) = routes.remove(&id) else {
                    self.control(channel_message(97, remote));
                    return Ok(());
                };
                let channel = Arc::new(Channel {
                    local: id,
                    remote,
                    max_packet,
                    upload: AtomicU32::new(window),
                    download: AtomicU32::new(CHANNEL_WINDOW),
                    credit_changed: Notify::new(),
                    done: CancellationToken::new(),
                });
                let (forward, incoming) = mpsc::channel(REQUESTS);
                if confirm
                    .send(Ok(Opened {
                        channel: channel.clone(),
                        incoming,
                    }))
                    .is_ok()
                {
                    routes.insert(
                        id,
                        Route::Active {
                            channel,
                            forward: Some(forward),
                        },
                    );
                } else {
                    self.control(channel_message(97, remote));
                }
            }
            92 => {
                if let Some(Route::Opening(confirm)) = routes.remove(&id) {
                    let _ = confirm.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "SSH direct-tcpip refused",
                    )
                    .into()));
                }
            }
            kind => {
                let Some(Route::Active { channel, forward }) = routes.get_mut(&id) else {
                    return Ok(());
                };
                let close = match kind {
                    93 => !increase(&channel.upload, take_u32(&mut body)?),
                    94 => {
                        let data = take(&mut body)?;
                        let count = data.len() as u32;
                        if count > PACKET_LIMIT || channel.download.load(Ordering::Relaxed) < count
                        {
                            true
                        } else if let Some(forward) = forward {
                            channel.download.fetch_sub(count, Ordering::Relaxed);
                            forward.try_send(Bytes::copy_from_slice(data)).is_err()
                        } else {
                            true
                        }
                    }
                    96 => {
                        *forward = None;
                        false
                    }
                    97 => true,
                    98 => {
                        take(&mut body)?;
                        if body.first() == Some(&1) {
                            self.control(channel_message(100, channel.remote));
                        }
                        false
                    }
                    99 | 100 => false,
                    _ => true,
                };
                if close {
                    *forward = None;
                    channel.done.cancel();
                    self.control(channel_message(97, channel.remote));
                    routes.remove(&id);
                } else if kind == 93 {
                    channel.credit_changed.notify_one();
                }
            }
        }
        Ok(())
    }
}

fn increase(counter: &AtomicU32, amount: u32) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(amount) else {
            return false;
        };
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

impl Channel {
    async fn relay(
        self: Arc<Self>,
        inner: Arc<Inner>,
        mut incoming: mpsc::Receiver<Bytes>,
        relay: DuplexStream,
        abandoned: CancellationToken,
    ) {
        let (mut local_read, mut local_write) = tokio::io::split(relay);
        let upload = async {
            let mut bytes = vec![0; self.max_packet as usize];
            loop {
                let n = local_read.read(&mut bytes).await?;
                if n == 0 {
                    return inner.send(channel_message(96, self.remote)).await;
                }
                let mut pending = &bytes[..n];
                while !pending.is_empty() {
                    let credit = loop {
                        let updated = self.credit_changed.notified();
                        let credit = self.upload.load(Ordering::Relaxed);
                        if credit > 0 {
                            break credit;
                        }
                        updated.await;
                    };
                    let n = pending.len().min(credit as usize);
                    let (data, remaining) = pending.split_at(n);
                    self.upload.fetch_sub(n as u32, Ordering::Relaxed);
                    let mut packet = channel_message(94, self.remote);
                    field(&mut packet, data);
                    inner.send(packet).await?;
                    pending = remaining;
                }
            }
        };
        let download = async {
            let mut consumed = 0;
            while let Some(data) = incoming.recv().await {
                local_write.write_all(&data).await?;
                consumed += data.len() as u32;
                if consumed >= CHANNEL_WINDOW / 2 && !self.done.is_cancelled() {
                    self.download.fetch_add(consumed, Ordering::Relaxed);
                    let mut update = channel_message(93, self.remote);
                    update.extend_from_slice(&consumed.to_be_bytes());
                    inner.send(update).await?;
                    consumed = 0;
                }
            }
            local_write.shutdown().await?;
            Ok::<_, CoreError>(())
        };
        let transfer = async {
            let upload = async {
                tokio::select! {
                    _ = self.done.cancelled() => Ok(()),
                    result = upload => result,
                }
            };
            tokio::try_join!(upload, download)
        };
        tokio::select! {
            _ = inner.closed.cancelled() => {},
            _ = abandoned.cancelled() => {},
            _ = transfer => {},
        }
        if inner.routes.lock().unwrap().remove(&self.local).is_some() {
            let _ = inner.send(channel_message(97, self.remote)).await;
        }
    }
}

async fn read_packets(mut read: Reader<impl AsyncRead + Unpin>, inner: Arc<Inner>) {
    let _cancel = inner.closed.clone().drop_guard();
    loop {
        let result = tokio::select! {
            _ = inner.closed.cancelled() => break,
            result = read.recv() => result,
        };
        match result {
            Ok(packet) if inner.route(&packet).is_ok() => {}
            _ => break,
        }
    }
    inner.routes.lock().unwrap().clear();
}

async fn write_packets(
    mut write: Writer<impl AsyncWrite + Unpin>,
    mut output: mpsc::Receiver<Vec<u8>>,
    inner: Arc<Inner>,
) {
    let _cancel = inner.closed.clone().drop_guard();
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    let mut wire = Vec::new();
    keepalive.tick().await;
    loop {
        let packet = tokio::select! {
            _ = inner.closed.cancelled() => return,
            packet = output.recv() => match packet { Some(packet) => packet, None => return },
            _ = keepalive.tick() => {
                let mut packet = vec![80];
                field(&mut packet, b"keepalive@openssh.com");
                packet.push(0);
                packet
            }
        };
        tokio::select! {
            _ = inner.closed.cancelled() => return,
            result = async {
                wire.clear();
                write.encode(&packet, &mut wire)?;
                while wire.len() < WRITE_BATCH {
                    let Ok(packet) = output.try_recv() else { break };
                    write.encode(&packet, &mut wire)?;
                }
                write.io.write_all(&wire).await?;
                write.io.flush().await?;
                Ok::<_, CoreError>(())
            } => if result.is_err() { return },
        }
    }
}

struct Stream {
    stream: DuplexStream,
    _live: DropGuard,
    _session: Arc<Session>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for Stream {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_replenishes_credit_at_half_the_advertised_window() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (carrier, peer) = tokio::io::duplex(64 * 1024);
            let (read, write) = tokio::io::split(carrier);
            let session = Session::new(Reader::new(read), Writer::new(write));
            let client = async {
                let target = TargetAddr::Domain("example.test".into(), 80);
                let mut stream = session.open(&target).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                assert_eq!(data.len(), (CHANNEL_WINDOW + PACKET_LIMIT) as usize);
                assert!(data.iter().all(|&byte| byte == 0x63));
            };
            let server = async {
                let (read, write) = tokio::io::split(peer);
                let (mut read, mut write) = (Reader::new(read), Writer::new(write));
                let open = read.expect(90).await.unwrap();
                let mut body = &open[1..];
                take(&mut body).unwrap();
                let local = take_u32(&mut body).unwrap();
                assert_eq!(take_u32(&mut body).unwrap(), CHANNEL_WINDOW);
                let remote = 3;
                let mut confirm = channel_message(91, local);
                for value in [remote, 0, PACKET_LIMIT] {
                    confirm.extend_from_slice(&value.to_be_bytes());
                }
                write.send(&confirm).await.unwrap();
                assert_eq!(read.expect(96).await.unwrap(), channel_message(96, remote));
                let mut data = channel_message(94, local);
                field(&mut data, &vec![0x63; PACKET_LIMIT as usize]);
                for _ in 0..CHANNEL_WINDOW / 2 / PACKET_LIMIT {
                    write.send(&data).await.unwrap();
                }
                let update = read.expect(93).await.unwrap();
                let mut fields = &update[1..];
                assert_eq!(take_u32(&mut fields).unwrap(), remote);
                assert_eq!(take_u32(&mut fields).unwrap(), CHANNEL_WINDOW / 2);
                for _ in 0..=CHANNEL_WINDOW / 2 / PACKET_LIMIT {
                    write.send(&data).await.unwrap();
                }
                write.send(&channel_message(96, local)).await.unwrap();
                loop {
                    let packet = read.recv().await.unwrap();
                    if packet[0] == 97 {
                        break;
                    }
                    assert_eq!(packet[0], 93);
                }
            };
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_channels_are_independent_and_closed_carriers_are_detected() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (carrier, peer) = tokio::io::duplex(4096);
            let (read, write) = tokio::io::split(carrier);
            let session = Session::new(Reader::new(read), Writer::new(write));
            let client = async {
                let exchange = |target: TargetAddr, data: &'static [u8], session: Arc<Session>| async move {
                    let mut stream = session.open(&target).await.unwrap();
                    stream.write_all(data).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, data);
                };
                tokio::join!(
                    exchange(TargetAddr::Domain("one.test".into(), 80), b"alpha", session.clone()),
                    exchange(TargetAddr::Domain("two.test".into(), 443), b"bravo", session.clone()),
                );
                session.inner.closed.cancelled().await;
                assert!(matches!(session.open(&TargetAddr::Domain("example.test".into(), 80)).await, Err(CoreError::Closed)));
            };
            let server = async {
                let (read, write) = tokio::io::split(peer);
                let (mut read, mut write) = (Reader::new(read), Writer::new(write));
                let mut channels = HashMap::new();
                let mut closed = 0;
                while closed != 2 {
                    let packet = read.recv().await.unwrap();
                    let mut body = &packet[1..];
                    match packet[0] {
                        90 => {
                            assert_eq!(take(&mut body).unwrap(), b"direct-tcpip");
                            let local = take_u32(&mut body).unwrap();
                            let remote = local + 10;
                            assert!(channels.insert(remote, (local, Vec::new())).is_none());
                            let mut response = channel_message(91, local);
                            for value in [remote, CHANNEL_WINDOW, PACKET_LIMIT] {
                                response.extend_from_slice(&value.to_be_bytes());
                            }
                            write.send(&response).await.unwrap();
                        }
                        94 => {
                            let remote = take_u32(&mut body).unwrap();
                            channels.get_mut(&remote).unwrap().1.extend_from_slice(take(&mut body).unwrap());
                        }
                        96 => {
                            let remote = take_u32(&mut body).unwrap();
                            let (local, data) = &channels[&remote];
                            let mut response = channel_message(94, *local);
                            field(&mut response, data);
                            write.send(&response).await.unwrap();
                            write.send(&channel_message(96, *local)).await.unwrap();
                        }
                        97 => closed += 1,
                        93 => {}
                        packet => panic!("unexpected SSH packet {packet}"),
                    }
                }
                assert_eq!(channels.len(), 2);
            };
            tokio::join!(client, server);
        }).await.unwrap();
    }
}
