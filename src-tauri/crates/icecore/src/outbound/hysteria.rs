use std::{
    borrow::Cow,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use std::{pin::Pin, task::{ready, Context, Poll}};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    quic::{self, Association, Fragment, QuicStream, Reassembly, Session},
    Endpoint,
};

const TIMEOUT: Duration = Duration::from_secs(10);
// Leave room for frame and packet overhead on older QUIC stacks.
const SEND_DATAGRAM_LIMIT: usize = 1100;

pub(super) struct Hysteria {
    client: quic::QuicClient,
    hello: Vec<u8>,
    fast_open: bool,
    session: Mutex<Option<Arc<Session>>>,
}

impl Hysteria {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Hysteria {
            server,
            auth,
            obfs,
            ports,
            hop_interval_secs,
            fast_open,
            protocol,
            up_mbps,
            down_mbps,
            tls,
            ..
        } = config
        else {
            unreachable!("Hysteria configuration")
        };
        let auth_len = u16::try_from(auth.len())
            .map_err(|_| CoreError::InvalidConfig("Hysteria v1 auth too long".into()))?;
        let mut hello = vec![3];
        for mbps in [*up_mbps, *down_mbps] {
            let mbps = if mbps == 0 { 100 } else { mbps };
            hello.extend_from_slice(&(u64::from(mbps) * 125_000).to_be_bytes());
        }
        hello.extend_from_slice(&auth_len.to_be_bytes());
        hello.extend_from_slice(auth.as_bytes());
        let alpn = if tls.alpn.is_empty() {
            vec![b"hysteria".to_vec()]
        } else {
            tls.alpn
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect()
        };
        let mut client = quic::QuicClient::with_alpn(endpoint, server, tls, None, alpn)?;
        client.set_brutal(*up_mbps, None);
        client.set_hopping(ports.as_deref(), *hop_interval_secs)?;
        let password = obfs.as_deref().filter(|value| !value.is_empty());
        let obfs = match protocol.as_deref().unwrap_or_default() {
            "" | "udp" => password.map(super::quic::obfs::Obfuscation::xplus),
            "wechat-video" => Some(super::quic::obfs::Obfuscation::wechat(password)),
            protocol => return Err(CoreError::Unsupported(format!("Hysteria v1 protocol {protocol:?}"))),
        };
        if let Some(obfs) = obfs {
            client.set_obfuscation(obfs);
        }
        Ok(Self {
            client,
            hello,
            fast_open: *fast_open,
            session: Mutex::new(None),
        })
    }

    async fn authenticate(&self, conn: &quinn::Connection) -> Result<()> {
        let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
        send.write_all(&self.hello)
            .await
            .map_err(io::Error::other)?;
        let status = recv.read_u8().await?;
        recv.read_u64().await?;
        recv.read_u64().await?;
        read_status(&mut recv, status, "authentication").await
    }

    async fn session(&self) -> Result<(Arc<Session>, bool)> {
        let mut cached = self.session.lock().await;
        if let Some(session) = cached
            .as_ref()
            .filter(|session| session.connection.close_reason().is_none())
        {
            return Ok((session.clone(), true));
        }
        let (endpoint, conn) = self.client.connect().await?;
        let auth = timeout(TIMEOUT, self.authenticate(&conn))
            .await
            .map_err(|error| CoreError::Io(io::Error::from(error)))
            .and_then(|result| result);
        if let Err(error) = auth {
            conn.close(2u32.into(), b"");
            return Err(error);
        }
        let session = Session::new(endpoint, conn, true, quic::UdpRelay::Hysteria);
        *cached = Some(session.clone());
        Ok((session, false))
    }

    async fn request(&self, request: Vec<u8>) -> Result<(BoxedStream, u32, Arc<Session>)> {
        quic::with_cached_session(
            &self.session,
            || self.session(),
            |session| Self::request_on(session, &request, self.fast_open && request[0] == 0),
        )
        .await
    }

    async fn request_on(
        session: Arc<Session>,
        request: &[u8],
        fast_open: bool,
    ) -> Result<(BoxedStream, u32, Arc<Session>)> {
        let mut stream = timeout(TIMEOUT, async {
            let (mut send, recv) = session.connection.open_bi().await.map_err(io::Error::other)?;
            send.write_all(request).await.map_err(io::Error::other)?;
            Ok::<_, CoreError>(QuicStream::new(send, recv, session.clone()))
        }).await.map_err(io::Error::from)??;
        if fast_open {
            return Ok((Box::new(FastOpen { stream, head: [0; 7], offset: 0, remaining: None }), 0, session));
        }
        let id = timeout(TIMEOUT, async {
            let status = stream.read_u8().await?;
            let id = stream.read_u32().await?;
            read_status(&mut stream, status, "request").await?;
            Ok::<_, CoreError>(id)
        }).await.map_err(io::Error::from)??;
        Ok((Box::new(stream), id, session))
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut request = vec![0];
        write_target(&mut request, target)?;
        let (stream, _, _) = self.request(request).await?;
        Ok(stream)
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let (mut control, id, session) = self.request(vec![1, 0, 0, 0, 0]).await?;
        let association = session.register_association(id)?;
        let closed = CancellationToken::new();
        let guard = closed.clone().drop_guard();
        let cancel = closed.clone();
        tokio::spawn(async move {
            let _guard = guard;
            tokio::select! {
                _ = cancel.cancelled() => { let _ = control.shutdown().await; }
                _ = control.read_u8() => {}
            }
        });
        Ok(Box::new(HysteriaUdp {
            association,
            _control: closed.clone().drop_guard(),
            closed,
            packet_id: AtomicU16::new(1),
            reassembly: Mutex::default(),
        }))
    }
}

struct FastOpen {
    stream: QuicStream,
    head: [u8; 7],
    offset: usize,
    remaining: Option<usize>,
}

impl AsyncRead for FastOpen {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if out.remaining() == 0 { return Poll::Ready(Ok(())); }
        let this = &mut *self;
        if this.remaining.is_none() {
            while this.offset < this.head.len() {
                let mut buf = ReadBuf::new(&mut this.head[this.offset..]);
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buf))?;
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.offset += buf.filled().len();
            }
            if this.head[0] != 1 {
                return Poll::Ready(Err(io::Error::other("Hysteria v1 fast-open request rejected")));
            }
            this.remaining = Some(usize::from(u16::from_be_bytes([this.head[5], this.head[6]])));
        }
        let remaining = this.remaining.as_mut().unwrap();
        let mut discard = [0; 256];
        while *remaining != 0 {
            let count = (*remaining).min(discard.len());
            let mut buf = ReadBuf::new(&mut discard[..count]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            *remaining -= buf.filled().len();
        }
        Pin::new(&mut this.stream).poll_read(cx, out)
    }
}

impl AsyncWrite for FastOpen {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn read_status(recv: &mut (impl AsyncRead + Unpin), status: u8, phase: &str) -> Result<()> {
    let len = recv.read_u16().await?;
    let mut message = vec![0; usize::from(len)];
    AsyncReadExt::read_exact(recv, &mut message).await?;
    if status != 1 {
        return Err(CoreError::Protocol(format!(
            "Hysteria v1 {phase} rejected: {}",
            String::from_utf8_lossy(&message)
        )));
    }
    Ok(())
}

fn write_target(wire: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    let host = match target {
        TargetAddr::Ip(addr) => Cow::Owned(addr.ip().to_string()),
        TargetAddr::Domain(host, _) => Cow::Borrowed(host.as_str()),
    };
    let len = u16::try_from(host.len())
        .ok()
        .filter(|&len| len > 0)
        .ok_or_else(|| CoreError::InvalidAddress(target.to_string()))?;
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(host.as_bytes());
    wire.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

fn decode_fragment(packet: Bytes) -> Option<Fragment> {
    let mut wire = packet.as_ref();
    wire.try_get_u32().ok()?;
    let host_len = usize::from(wire.try_get_u16().ok()?);
    let (host, tail) = wire.split_at_checked(host_len)?;
    let host = std::str::from_utf8(host).ok()?;
    if host.is_empty() {
        return None;
    }
    wire = tail;
    let port = wire.try_get_u16().ok()?;
    let id = wire.try_get_u16().ok()?;
    let index = wire.try_get_u8().ok()?;
    let count = wire.try_get_u8().ok()?;
    let len = wire.try_get_u16().ok()?;
    if usize::from(len) != wire.len() || count == 0 || (count > 1 && (index >= count || id == 0)) {
        return None;
    }
    let target = match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host.to_owned(), port),
    };
    Some(Fragment {
        id,
        index,
        count,
        target: Some(target),
        data: packet.slice(packet.len() - wire.len()..),
    })
}

struct HysteriaUdp {
    association: Association,
    closed: CancellationToken,
    _control: tokio_util::sync::DropGuard,
    packet_id: AtomicU16,
    reassembly: Mutex<Reassembly>,
}

impl UdpPacketSocket for HysteriaUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut header = self.association.id.to_be_bytes().to_vec();
            write_target(&mut header, target)?;
            let chunk_size = self
                .association
                .max_size()?
                .min(SEND_DATAGRAM_LIMIT)
                .saturating_sub(header.len() + 6);
            let count = quic::fragment_count(payload.len(), chunk_size)?;
            let id = if count == 1 {
                0
            } else {
                self.packet_id
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                        Some(id.wrapping_add(1).max(1))
                    })
                    .unwrap()
            };
            header.extend_from_slice(&id.to_be_bytes());
            for index in 0..count {
                let start = usize::from(index) * chunk_size;
                let chunk = &payload[start..payload.len().min(start + chunk_size)];
                let mut packet = Vec::with_capacity(header.len() + 4 + chunk.len());
                packet.extend_from_slice(&header);
                packet.extend_from_slice(&[index, count]);
                packet.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                packet.extend_from_slice(chunk);
                tokio::select! {
                    biased;
                    _ = self.closed.cancelled() => return Err(CoreError::Closed),
                    result = self.association.send(packet) => result?,
                }
            }
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, output: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reassembly = self.reassembly.lock().await;
            loop {
                let packet = tokio::select! {
                    biased;
                    _ = self.closed.cancelled() => return Err(CoreError::Closed),
                    result = self.association.recv() => result?,
                };
                if let Some(fragment) = decode_fragment(packet) {
                    if let Some(result) = reassembly.add(fragment, output) {
                        return result;
                    }
                }
            }
        })
    }
}
