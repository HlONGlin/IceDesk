use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    quic::{self, Association, Fragment, QuicStream, Reassembly, Session},
    udp, Endpoint,
};

pub(super) struct Tuic {
    client: quic::QuicClient,
    auth: Auth,
    streams: bool,
    max_udp_packet: usize,
    heartbeat: Duration,
    open_streams: Arc<Semaphore>,
    session: Mutex<Option<Arc<Session>>>,
}

enum Auth {
    Token([u8; 32]),
    Uuid(Uuid, String),
}

impl Auth {
    fn version(&self) -> u8 {
        match self {
            Self::Token(_) => 4,
            Self::Uuid(..) => 5,
        }
    }

    fn request(&self, conn: &quinn::Connection) -> Result<Vec<u8>> {
        let mut auth = vec![self.version(), 0];
        match self {
            Self::Token(token) => auth.extend_from_slice(token),
            Self::Uuid(uuid, password) => {
                let mut token = [0; 32];
                conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
                    .map_err(|_| CoreError::Tls("TUIC TLS exporter failed".into()))?;
                auth.extend_from_slice(uuid.as_bytes());
                auth.extend_from_slice(&token);
            }
        }
        Ok(auth)
    }

    fn early_request(&self) -> Option<[u8; 34]> {
        let Self::Token(token) = self else {
            return None;
        };
        let mut wire = [0; 34];
        wire[..2].copy_from_slice(&[4, 0]);
        wire[2..].copy_from_slice(token);
        Some(wire)
    }
}

fn max_assoc(version: u8) -> u32 {
    if version == 4 {
        u32::MAX
    } else {
        u32::from(u16::MAX)
    }
}

impl Tuic {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Tuic {
            server,
            uuid,
            password,
            token,
            congestion_control,
            udp_relay_mode,
            reduce_rtt,
            disable_sni,
            heartbeat_interval_ms,
            max_open_streams,
            max_udp_relay_packet_size,
            tls,
            ..
        } = config
        else {
            unreachable!("TUIC config")
        };
        let auth = match token.as_deref().filter(|token| !token.is_empty()) {
            Some(token) if uuid.is_empty() => {
                Auth::Token(*blake3::hash(token.as_bytes()).as_bytes())
            }
            _ => Auth::Uuid(
                Uuid::parse_str(uuid)
                    .map_err(|err| CoreError::InvalidConfig(format!("invalid TUIC UUID: {err}")))?,
                password.clone(),
            ),
        };
        let streams = match udp_relay_mode.as_deref().unwrap_or_default() {
            "" | "native" => false,
            "quic" => true,
            mode => {
                return Err(CoreError::Unsupported(format!(
                    "TUIC UDP relay mode {mode:?}"
                )))
            }
        };
        let open_streams = max_open_streams.filter(|count| *count > 0).unwrap_or(100);
        if open_streams as usize > Semaphore::MAX_PERMITS {
            return Err(CoreError::InvalidConfig("TUIC max_open_streams exceeds the local limit".into()));
        }
        let max_udp_packet = max_udp_relay_packet_size.filter(|size| *size > 0)
            .map_or(udp::MAX_DATAGRAM, usize::from);
        Ok(Self {
            client: quic::QuicClient::tuic(
                endpoint,
                server,
                tls,
                congestion_control.as_deref(),
                *reduce_rtt,
                *disable_sni,
                open_streams,
            )?,
            auth,
            streams,
            max_udp_packet,
            heartbeat: Duration::from_millis(heartbeat_interval_ms.filter(|value| *value != 0).unwrap_or(10_000)),
            open_streams: Arc::new(Semaphore::new(open_streams as usize)),
            session: Mutex::new(None),
        })
    }

    async fn session(&self, udp: bool) -> Result<(Arc<Session>, bool)> {
        let mut cached = self.session.lock().await;
        let version = self.auth.version();
        if let Some(session) = cached.as_ref().filter(|session| {
            session.connection.close_reason().is_none()
                && (!udp || session.can_allocate(max_assoc(version)))
        }) {
            return Ok((session.clone(), true));
        }
        let early = self.auth.early_request();
        let (endpoint, conn, accepted) = self
            .client
            .connect_early(early.as_ref().map(<[u8; 34]>::as_slice))
            .await?;
        if !accepted {
            let auth = self.auth.request(&conn)?;
            tokio::time::timeout(Duration::from_secs(10), quic::finish_uni(&conn, &auth))
                .await
                .map_err(io::Error::from)??;
        }
        let session = Session::new(
            endpoint,
            conn,
            true,
            quic::UdpRelay::Tuic {
                version,
                streams: self.streams,
            },
        );
        let conn = session.connection.clone();
        let heartbeat = Bytes::copy_from_slice(&[version, 4]);
        let interval = self.heartbeat;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = conn.closed() => break,
                    _ = tick.tick() => { let _ = conn.send_datagram(heartbeat.clone()); }
                }
            }
        });
        *cached = Some(session.clone());
        Ok((session, false))
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut header = vec![self.auth.version(), 1];
        append_address(&mut header, target)?;
        let permit = tokio::time::timeout(Duration::from_secs(10), self.open_streams.clone().acquire_owned())
            .await.map_err(io::Error::from)?.map_err(|_| CoreError::Closed)?;
        let stream = quic::with_cached_session(
            &self.session,
            || self.session(false),
            |session| Self::request(session, &header),
        )
        .await?;
        Ok(Box::new(LimitedStream { stream, _permit: permit }))
    }

    async fn request(session: Arc<Session>, header: &[u8]) -> Result<BoxedStream> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut send, mut recv) = session
                .connection
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            send.write_all(header).await.map_err(io::Error::other)?;
            if header[0] == 4 {
                let mut reply = [0; 3];
                recv.read_exact(&mut reply)
                    .await
                    .map_err(io::Error::other)?;
                if reply != [4, 0xff, 0] {
                    return Err(CoreError::Protocol(format!(
                        "TUIC v4 rejected CONNECT: {reply:02x?}"
                    )));
                }
            }
            Ok(Box::new(QuicStream::new(send, recv, session)) as BoxedStream)
        })
        .await
        .map_err(io::Error::from)?
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let version = self.auth.version();
        let association = self
            .session(true)
            .await?
            .0
            .association(max_assoc(version))?;
        Ok(Box::new(TuicUdp {
            association,
            version,
            max_udp_packet: self.max_udp_packet,
            packet_id: AtomicU16::default(),
            reassembly: Mutex::default(),
        }))
    }
}

fn append_address(wire: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    let offset = wire.len();
    append_socks_target(wire, target)?;
    wire[offset] = match wire[offset] {
        3 => 0,
        4 => 2,
        _ => 1,
    };
    Ok(())
}

struct TuicUdp {
    association: Association,
    version: u8,
    max_udp_packet: usize,
    packet_id: AtomicU16,
    reassembly: Mutex<Reassembly>,
}

struct LimitedStream {
    stream: BoxedStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AsyncRead for LimitedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for TuicUdp {
    fn drop(&mut self) {
        let session = self.association.session.clone();
        let mut request = vec![self.version, 3];
        let id = self.association.id.to_be_bytes();
        request.extend_from_slice(if self.version == 4 { &id } else { &id[2..] });
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    if let Ok(mut send) = session.connection.open_uni().await {
                        if send.write_all(&request).await.is_ok() {
                            let _ = send.finish();
                        }
                    }
                })
                .await;
            });
        }
    }
}

fn decode_fragment(packet: Bytes) -> Option<Fragment> {
    let mut wire = packet.get(4..)?; // Version, command, association (checked by dispatcher).
    let id = wire.try_get_u16().ok()?;
    let count = wire.try_get_u8().ok()?;
    let index = wire.try_get_u8().ok()?;
    let size = usize::from(wire.try_get_u16().ok()?);
    let target = if index == 0 {
        let address_len = wire.len().checked_sub(size)?;
        if address_len > udp::MAX_SOCKS_TARGET {
            return None;
        }
        let target = decode_address(wire.get(..address_len)?)?;
        wire.advance(address_len);
        Some(target)
    } else {
        if wire.try_get_u8().ok()? != 0xff {
            return None;
        }
        None
    };
    if wire.len() != size {
        return None;
    }
    let data = packet.slice(packet.len() - size..);
    Some(Fragment {
        id,
        count,
        index,
        target,
        data,
    })
}

fn decode_address(address: &[u8]) -> Option<TargetAddr> {
    let mut buffer = [0; udp::MAX_SOCKS_TARGET];
    let buffer = buffer.get_mut(..address.len())?;
    buffer.copy_from_slice(address);
    let kind = buffer.first_mut()?;
    *kind = match *kind {
        0 => 3,
        1 => 1,
        2 => 4,
        _ => return None,
    };
    let (target, size) = udp::parse_socks_target(buffer).ok()??;
    (size == buffer.len()).then_some(target)
}

fn decode_v4(packet: &[u8]) -> Option<(TargetAddr, &[u8])> {
    let mut wire = packet.get(6..)?;
    let length = usize::from(wire.try_get_u16().ok()?);
    let address_len = wire.len().checked_sub(length)?;
    let (address, payload) = wire.split_at(address_len);
    Some((decode_address(address)?, payload))
}

impl UdpPacketSocket for TuicUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut addr = Vec::new();
            append_address(&mut addr, target)?;
            if payload.len() > udp::MAX_DATAGRAM {
                return Err(CoreError::Protocol("TUIC UDP payload too large".into()));
            }
            if self.version == 4 {
                if payload.len() > self.max_udp_packet {
                    return Err(CoreError::Protocol("TUIC v4 UDP payload exceeds the configured limit".into()));
                }
                let mut wire = vec![4, 2];
                wire.extend_from_slice(&self.association.id.to_be_bytes());
                wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                wire.extend_from_slice(&addr);
                wire.extend_from_slice(payload);
                self.association.send(wire).await?;
                return Ok(payload.len());
            }
            let chunk_size = self.association.max_size()?.saturating_sub(10 + addr.len()).min(self.max_udp_packet);
            let count = quic::fragment_count(payload.len(), chunk_size)?;
            let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let assoc_id = (self.association.id as u16).to_be_bytes();
            for index in 0..count {
                let start = usize::from(index) * chunk_size;
                let chunk = &payload[start..(start + chunk_size).min(payload.len())];
                let addr = if index == 0 { addr.as_slice() } else { &[0xff] };
                let mut wire = Vec::with_capacity(10 + addr.len() + chunk.len());
                wire.extend_from_slice(&[
                    5,
                    2,
                    assoc_id[0],
                    assoc_id[1],
                    packet_id[0],
                    packet_id[1],
                    count,
                    index,
                ]);
                wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                wire.extend_from_slice(addr);
                wire.extend_from_slice(chunk);
                self.association.send(wire).await?;
            }
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reassembly = self.reassembly.lock().await;
            loop {
                let packet = self.association.recv().await?;
                if self.version == 4 {
                    if let Some((target, payload)) = decode_v4(&packet) {
                        return Ok((udp::copy_packet(payload, buf)?, target));
                    }
                    continue;
                }
                if let Some(fragment) = decode_fragment(packet) {
                    if let Some(result) = reassembly.add(fragment, buf) {
                        return result;
                    }
                }
            }
        })
    }
}
