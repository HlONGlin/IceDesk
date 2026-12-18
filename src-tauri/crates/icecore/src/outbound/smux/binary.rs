use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf},
    sync::{mpsc, Notify},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{CoreError, Result},
    traits::BoxedStream,
};

const INITIAL_WINDOW: u32 = 256 * 1024;
const WINDOW: u32 = 2 * 1024 * 1024;
const STREAM_BUFFER: usize = 512 * 1024;
const CHUNK: usize = 32 * 1024;
const WRITE_BATCH: usize = 256 * 1024;
const QUEUE: usize = 256;

#[derive(Clone, Copy)]
pub(super) enum Protocol {
    Smux(u8),
    Yamux,
}

impl Protocol {
    pub(super) fn code(self) -> u8 {
        match self {
            Self::Smux(_) => 0,
            Self::Yamux => 1,
        }
    }

    fn frame(self, id: u32, event: Event) -> Bytes {
        let mut wire = Vec::new();
        match self {
            Self::Smux(version) => {
                let (command, data) = match event {
                    Event::Open => (0, Bytes::new()),
                    Event::Finish | Event::Reset => (1, Bytes::new()),
                    Event::Data(data) => (2, data),
                    Event::Credit(received, _) => {
                        let mut update = received.to_le_bytes().to_vec();
                        update.extend_from_slice(&WINDOW.to_le_bytes());
                        (4, Bytes::from(update))
                    }
                    Event::Pong(_) => unreachable!(),
                };
                wire.extend_from_slice(&[version, command]);
                wire.extend_from_slice(&(data.len() as u16).to_le_bytes());
                wire.extend_from_slice(&id.to_le_bytes());
                wire.extend_from_slice(&data);
            }
            Self::Yamux => {
                let (kind, flags, size, data) = match event {
                    Event::Open => (1, 1u16, WINDOW - INITIAL_WINDOW, Bytes::new()),
                    Event::Finish => (1, 4, 0, Bytes::new()),
                    Event::Reset => (1, 8, 0, Bytes::new()),
                    Event::Data(data) => (0, 0, data.len() as u32, data),
                    Event::Credit(_, count) => (1, 0, count, Bytes::new()),
                    Event::Pong(cookie) => (2, 2, cookie, Bytes::new()),
                };
                wire.extend_from_slice(&[0, kind]);
                wire.extend_from_slice(&flags.to_be_bytes());
                wire.extend_from_slice(&id.to_be_bytes());
                wire.extend_from_slice(&size.to_be_bytes());
                wire.extend_from_slice(&data);
            }
        }
        wire.into()
    }
}

enum Event {
    Open,
    Data(Bytes),
    Finish,
    Reset,
    Credit(u32, u32),
    Pong(u32),
}

struct Route {
    data: Option<mpsc::Sender<Bytes>>,
    writer: Arc<Credit>,
    reset: CancellationToken,
    queued: Arc<AtomicUsize>,
}

struct Shared {
    routes: Mutex<HashMap<u32, Route>>,
    closed: CancellationToken,
}

pub(super) struct Session {
    protocol: Protocol,
    output: mpsc::Sender<Bytes>,
    shared: Arc<Shared>,
    next_id: tokio::sync::Mutex<u32>,
}

impl Session {
    pub(super) fn new(stream: BoxedStream, protocol: Protocol) -> Arc<Self> {
        let shared = Arc::new(Shared {
            routes: Mutex::default(),
            closed: CancellationToken::new(),
        });
        let (output, queue) = mpsc::channel(QUEUE);
        let (read, write) = tokio::io::split(stream);
        tokio::spawn(drive_reader(read, protocol, output.clone(), shared.clone()));
        tokio::spawn(drive_writer(write, queue, shared.clone()));
        Arc::new(Self {
            protocol,
            output,
            shared,
            next_id: tokio::sync::Mutex::new(if matches!(protocol, Protocol::Yamux) {
                1
            } else {
                3
            }),
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.shared.closed.is_cancelled()
    }

    pub(super) async fn open(self: &Arc<Self>) -> Result<BoxedStream> {
        if self.is_closed() {
            return Err(CoreError::Closed);
        }
        let mut next = self.next_id.lock().await;
        let id = *next;
        *next = id.checked_add(2).ok_or(CoreError::Closed)?;
        let (sender, input) = mpsc::channel(QUEUE);
        let credit = Arc::new(Credit::new(self.protocol));
        let reset = CancellationToken::new();
        let queued = Arc::new(AtomicUsize::new(0));
        self.shared.routes.lock().unwrap().insert(
            id,
            Route {
                data: Some(sender),
                writer: credit.clone(),
                reset: reset.clone(),
                queued: queued.clone(),
            },
        );
        let lease = Channel {
            session: self.clone(),
            id,
            reset,
        };
        let open = self.protocol.frame(id, Event::Open);
        let open = if matches!(self.protocol, Protocol::Smux(2)) {
            let mut wire = open.to_vec();
            wire.extend_from_slice(&self.protocol.frame(id, Event::Credit(0, 0)));
            wire.into()
        } else {
            open
        };
        self.output
            .send(open)
            .await
            .map_err(|_| CoreError::Closed)?;
        drop(next);
        let (client, relay) = tokio::io::duplex(STREAM_BUFFER);
        let abandoned = CancellationToken::new();
        tokio::spawn(lease.relay(relay, credit, queued, input, abandoned.clone()));
        Ok(Box::new(Stream {
            client,
            _abandoned: abandoned.drop_guard(),
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.closed.cancel();
    }
}

struct Channel {
    session: Arc<Session>,
    id: u32,
    reset: CancellationToken,
}

struct Stream {
    client: DuplexStream,
    _abandoned: tokio_util::sync::DropGuard,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_read(cx, output)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.session.shared.routes.lock().unwrap().remove(&self.id);
    }
}

impl Channel {
    async fn write(&self, event: Event) -> io::Result<()> {
        self.session
            .output
            .send(self.session.protocol.frame(self.id, event))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    async fn relay(
        self,
        stream: DuplexStream,
        credit: Arc<Credit>,
        queued: Arc<AtomicUsize>,
        mut incoming: mpsc::Receiver<Bytes>,
        abandoned: CancellationToken,
    ) {
        let (mut local_read, mut local_write) = tokio::io::split(stream);
        let upload = async {
            let mut buffer = vec![0; CHUNK];
            loop {
                let n = local_read.read(&mut buffer).await?;
                if n == 0 {
                    return self.write(Event::Finish).await;
                }
                let mut pending = &buffer[..n];
                while !pending.is_empty() {
                    let n = credit.available().await.min(pending.len());
                    let (data, remaining) = pending.split_at(n);
                    credit.sent(n as u32);
                    self.write(Event::Data(Bytes::copy_from_slice(data)))
                        .await?;
                    pending = remaining;
                }
            }
        };
        let download = async {
            let mut received = 0u32;
            while let Some(data) = incoming.recv().await {
                local_write.write_all(&data).await?;
                let count = data.len() as u32;
                queued.fetch_sub(data.len(), Ordering::Relaxed);
                received = received.wrapping_add(count);
                if !matches!(self.session.protocol, Protocol::Smux(1)) && count > 0 {
                    self.write(Event::Credit(received, count)).await?;
                }
            }
            local_write.shutdown().await
        };
        let result = tokio::select! {
            _ = self.reset.cancelled() => return,
            _ = self.session.shared.closed.cancelled() => return,
            _ = abandoned.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = async { tokio::try_join!(upload, download) } => result,
        };
        if result.is_err() {
            let _ = self
                .session
                .output
                .try_send(self.session.protocol.frame(self.id, Event::Reset));
        }
    }
}

struct Credit {
    protocol: Protocol,
    counters: Mutex<(u32, u32, u32)>,
    update: Notify,
}

impl Credit {
    fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            counters: Mutex::new((0, 0, INITIAL_WINDOW)),
            update: Notify::new(),
        }
    }

    async fn available(&self) -> usize {
        if matches!(self.protocol, Protocol::Smux(1)) {
            return CHUNK;
        }
        loop {
            let changed = self.update.notified();
            let (sent, ack, window) = *self.counters.lock().unwrap();
            let count = if matches!(self.protocol, Protocol::Yamux) {
                window
            } else {
                window.saturating_sub(sent.wrapping_sub(ack))
            };
            if count > 0 {
                return count as usize;
            }
            changed.await;
        }
    }

    fn sent(&self, bytes: u32) {
        let mut counters = self.counters.lock().unwrap();
        if matches!(self.protocol, Protocol::Yamux) {
            counters.2 -= bytes;
        } else {
            counters.0 = counters.0.wrapping_add(bytes);
        }
    }

    fn update(&self, ack: u32, window: u32) -> io::Result<()> {
        let mut counters = self.counters.lock().unwrap();
        if matches!(self.protocol, Protocol::Yamux) {
            counters.2 = counters
                .2
                .checked_add(window)
                .ok_or(io::ErrorKind::InvalidData)?;
        } else {
            if ack.wrapping_sub(counters.1) > counters.0.wrapping_sub(counters.1) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            counters.1 = ack;
            counters.2 = window;
        }
        self.update.notify_one();
        Ok(())
    }
}

async fn drive_writer(
    mut write: impl AsyncWrite + Unpin,
    mut queue: mpsc::Receiver<Bytes>,
    shared: Arc<Shared>,
) {
    let _cancel = shared.closed.clone().drop_guard();
    let mut batch = Vec::new();
    loop {
        let result = tokio::select! {
            _ = shared.closed.cancelled() => return,
            result = async {
                let wire = queue.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                if let Ok(next) = queue.try_recv() {
                    batch.clear();
                    batch.extend_from_slice(&wire);
                    batch.extend_from_slice(&next);
                    while batch.len() < WRITE_BATCH {
                        let Ok(next) = queue.try_recv() else { break };
                        batch.extend_from_slice(&next);
                    }
                    write.write_all(&batch).await?;
                } else {
                    write.write_all(&wire).await?;
                }
                write.flush().await
            } => result,
        };
        if result.is_err() {
            return;
        }
    }
}

async fn drive_reader(
    read: impl AsyncRead + Unpin,
    protocol: Protocol,
    output: mpsc::Sender<Bytes>,
    shared: Arc<Shared>,
) {
    let _cancel = shared.closed.clone().drop_guard();
    let mut read = BufReader::with_capacity(64 * 1024, read);
    loop {
        let frame = tokio::select! {
            _ = shared.closed.cancelled() => return,
            result = read_frame(&mut read, protocol) => match result {
                Ok(frame) => frame,
                Err(_) => return,
            },
        };
        let Some((id, event, end)) = frame else {
            continue;
        };
        let mut routes = shared.routes.lock().unwrap();
        match event {
            Event::Pong(cookie) => {
                if output
                    .try_send(protocol.frame(0, Event::Pong(cookie)))
                    .is_err()
                {
                    return;
                }
            }
            Event::Open => {
                if output.try_send(protocol.frame(id, Event::Reset)).is_err() {
                    return;
                }
            }
            Event::Data(data) => {
                if let Some(route) = routes.get(&id) {
                    let size = data.len();
                    let queued = route.queued.fetch_add(size, Ordering::Relaxed) + size;
                    if queued > WINDOW as usize
                        || route
                            .data
                            .as_ref()
                            .is_none_or(|sender| sender.try_send(data).is_err())
                    {
                        route.reset.cancel();
                        routes.remove(&id);
                        let _ = output.try_send(protocol.frame(id, Event::Reset));
                    }
                }
            }
            Event::Credit(ack, window) => {
                if let Some(route) = routes.get(&id) {
                    if route.writer.update(ack, window).is_err() {
                        route.reset.cancel();
                        routes.remove(&id);
                        let _ = output.try_send(protocol.frame(id, Event::Reset));
                    }
                }
            }
            Event::Finish => {
                if let Some(route) = routes.get_mut(&id) {
                    route.data = None;
                }
            }
            Event::Reset => {
                if let Some(route) = routes.remove(&id) {
                    route.reset.cancel();
                }
            }
        }
        if end {
            if let Some(route) = routes.get_mut(&id) {
                route.data = None;
            }
        }
    }
}

async fn read_frame(
    read: &mut (impl AsyncRead + Unpin),
    protocol: Protocol,
) -> io::Result<Option<(u32, Event, bool)>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    match protocol {
        Protocol::Smux(version) => {
            let mut header = [0; 8];
            read.read_exact(&mut header).await?;
            if header[0] != version {
                return Err(invalid());
            }
            let id = u32::from_le_bytes(header[4..].try_into().unwrap());
            let size = usize::from(u16::from_le_bytes(header[2..4].try_into().unwrap()));
            let event = match (header[1], size) {
                (0, 0) if id != 0 => Event::Open,
                (1, 0) if id != 0 => Event::Finish,
                (2, _) if id != 0 => Event::Data(read_bytes(read, size).await?),
                (3, 0) => return Ok(None),
                (4, 8) if version == 2 && id != 0 => {
                    let ack = read.read_u32_le().await?;
                    let window = read.read_u32_le().await?;
                    Event::Credit(ack, window)
                }
                _ => return Err(invalid()),
            };
            Ok(Some((id, event, false)))
        }
        Protocol::Yamux => {
            let mut header = [0; 12];
            read.read_exact(&mut header).await?;
            let flags = u16::from_be_bytes(header[2..4].try_into().unwrap());
            let id = u32::from_be_bytes(header[4..8].try_into().unwrap());
            let size = u32::from_be_bytes(header[8..].try_into().unwrap());
            if header[0] != 0 || flags & !15 != 0 {
                return Err(invalid());
            }
            let event = match (header[1], flags, id) {
                (2, 1, 0) => Event::Pong(size),
                (2, 2, 0) => return Ok(None),
                (3, 0, 0) => return Err(io::ErrorKind::ConnectionAborted.into()),
                (0 | 1, flags, id) if id != 0 => {
                    let data = if header[1] == 0 {
                        if size > WINDOW {
                            return Err(invalid());
                        }
                        read_bytes(read, size as usize).await?
                    } else {
                        Bytes::new()
                    };
                    let control = if flags & 8 != 0 {
                        Some(Event::Reset)
                    } else if flags & 1 != 0 {
                        Some(Event::Open)
                    } else {
                        None
                    };
                    if let Some(control) = control {
                        control
                    } else if header[1] == 1 {
                        Event::Credit(0, size)
                    } else {
                        Event::Data(data)
                    }
                }
                _ => return Err(invalid()),
            };
            Ok(Some((id, event, flags & 4 != 0)))
        }
    }
}

async fn read_bytes(read: &mut (impl AsyncRead + Unpin), len: usize) -> io::Result<Bytes> {
    let mut data = vec![0; len];
    read.read_exact(&mut data).await?;
    Ok(data.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn yamux_advertises_expanded_window_without_assuming_peer_credit() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client, mut carrier) = tokio::io::duplex(64 * 1024);
            let session = Session::new(Box::new(client), Protocol::Yamux);
            let payload = vec![0x68; INITIAL_WINDOW as usize + CHUNK];
            let client = async {
                let mut stream = session.open().await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"ok");
            };
            let peer = async {
                let mut open = [0; 12];
                carrier.read_exact(&mut open).await.unwrap();
                assert_eq!(&open[..8], b"\0\x01\0\x01\0\0\0\x01");
                assert_eq!(
                    u32::from_be_bytes(open[8..].try_into().unwrap()),
                    WINDOW - INITIAL_WINDOW
                );
                let mut uploaded = 0;
                while uploaded < INITIAL_WINDOW as usize {
                    let (_, event, _) = read_frame(&mut carrier, Protocol::Yamux)
                        .await
                        .unwrap()
                        .unwrap();
                    let Event::Data(data) = event else {
                        panic!("expected Yamux DATA")
                    };
                    assert!(data.iter().all(|&byte| byte == 0x68));
                    uploaded += data.len();
                }
                assert_eq!(uploaded, INITIAL_WINDOW as usize);
                // The pending data must wait for credit. FIN can follow once
                // that data has drained, even when the peer window is empty.
                assert!(tokio::time::timeout(
                    std::time::Duration::from_millis(25),
                    carrier.read_u8()
                )
                .await
                .is_err());
                carrier
                    .write_all(&Protocol::Yamux.frame(1, Event::Credit(0, CHUNK as u32)))
                    .await
                    .unwrap();
                while uploaded < payload.len() {
                    let (_, event, _) = read_frame(&mut carrier, Protocol::Yamux)
                        .await
                        .unwrap()
                        .unwrap();
                    let Event::Data(data) = event else {
                        panic!("expected remaining Yamux DATA")
                    };
                    uploaded += data.len();
                }
                assert!(
                    read_frame(&mut carrier, Protocol::Yamux)
                        .await
                        .unwrap()
                        .unwrap()
                        .2
                );
                carrier
                    .write_all(&Protocol::Yamux.frame(1, Event::Data(Bytes::from_static(b"ok"))))
                    .await
                    .unwrap();
                carrier
                    .write_all(&Protocol::Yamux.frame(1, Event::Finish))
                    .await
                    .unwrap();
                let (_, event, _) = read_frame(&mut carrier, Protocol::Yamux)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(event, Event::Credit(_, 2)));
            };
            tokio::join!(client, peer);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_channels_share_the_carrier_and_read_after_fin() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for protocol in [Protocol::Smux(1), Protocol::Smux(2), Protocol::Yamux] {
                let (client, mut peer) = tokio::io::duplex(4096);
                let session = Session::new(Box::new(client), protocol);
                let branches = async {
                    let run = |payload: &'static [u8], session: Arc<Session>| async move {
                        let mut stream = session.open().await.unwrap();
                        stream.write_all(payload).await.unwrap();
                        stream.shutdown().await.unwrap();
                        let mut response = Vec::new();
                        stream.read_to_end(&mut response).await.unwrap();
                        assert_eq!(response, payload);
                    };
                    tokio::join!(
                        run(b"alpha", session.clone()),
                        run(b"beta", session.clone())
                    );
                };
                let server = async {
                    let mut data: HashMap<u32, Bytes> = HashMap::new();
                    let mut opened = 0;
                    let mut finished = 0;
                    while finished != 2 {
                        let (id, event, fin) =
                            read_frame(&mut peer, protocol).await.unwrap().unwrap();
                        let closing = fin || matches!(event, Event::Finish);
                        match event {
                            Event::Open => {
                                assert_eq!(id % 2, 1);
                                opened += 1;
                            }
                            Event::Data(bytes) => {
                                assert!(data.insert(id, bytes).is_none());
                            }
                            _ => {}
                        }
                        if closing {
                            if matches!(protocol, Protocol::Yamux) {
                                peer.write_all(&[0, 1, 0, 2]).await.unwrap();
                                peer.write_u32(id).await.unwrap();
                                peer.write_u32(16).await.unwrap();
                            }
                            let reply = protocol.frame(id, Event::Data(data.remove(&id).unwrap()));
                            peer.write_all(&reply).await.unwrap();
                            peer.write_all(&protocol.frame(id, Event::Finish))
                                .await
                                .unwrap();
                            finished += 1;
                        }
                    }
                    assert_eq!(opened, 2);
                    for _ in 0..2 {
                        if !matches!(protocol, Protocol::Smux(1)) {
                            let (_, event, _) =
                                read_frame(&mut peer, protocol).await.unwrap().unwrap();
                            assert!(matches!(event, Event::Credit(..)));
                        }
                    }
                };
                tokio::join!(branches, server);
            }
        })
        .await
        .unwrap();
    }
}
