mod auth;
use super::quic::obfs;

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes};
use rand::{distr::Alphanumeric, Rng};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::Mutex,
    time::timeout,
};

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    quic::{self, Association, Fragment, QuicStream, Reassembly, Session},
    udp::MAX_DATAGRAM,
    Endpoint,
};

const MAX_ADDRESS: usize = 2048;

pub(super) struct Hysteria2 {
    client: quic::QuicClient,
    password: http::HeaderValue,
    down_bps: u64,
    session: Mutex<Option<Arc<Session>>>,
}

impl Hysteria2 {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Hysteria2 {
            server,
            password,
            tls,
            obfs,
            obfs_password,
            ports,
            hop_interval_secs,
            pin_sha256,
            up_mbps,
            down_mbps,
            cwnd,
            ..
        } = config
        else {
            unreachable!("Hysteria2 config")
        };
        let obfs = obfs.as_deref();
        let obfs_password = obfs_password.as_deref();
        let password = http::HeaderValue::from_str(password)
            .map_err(|_| CoreError::InvalidConfig("invalid Hysteria2 auth header".into()))?;
        if password.len() > 4096 {
            return Err(CoreError::InvalidConfig(
                "Hysteria2 auth header too long".into(),
            ));
        }
        let mut client =
            quic::QuicClient::with_pinning(endpoint, server, tls, pin_sha256.as_deref())?;
        client.set_brutal(*up_mbps, *cwnd);
        client.set_hopping(ports.as_deref(), *hop_interval_secs)?;
        match obfs.unwrap_or_default() {
            "" if obfs_password.unwrap_or_default().is_empty() => {}
            "" => {
                return Err(CoreError::InvalidConfig(
                    "Hysteria2 obfs-password requires obfs".into(),
                ))
            }
            "salamander" => client.set_obfuscation(obfs::Obfuscation::salamander(
                obfs_password.unwrap_or_default(),
            )?),
            other => return Err(CoreError::Unsupported(format!("Hysteria2 obfs {other:?}"))),
        }
        Ok(Self {
            client,
            password,
            down_bps: u64::from(*down_mbps) * 125_000,
            session: Mutex::new(None),
        })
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
        let auth = timeout(
            Duration::from_secs(10),
            auth::authenticate(&conn, self.password.as_bytes(), self.down_bps),
        )
        .await
        .map_err(|err| CoreError::Io(io::Error::new(io::ErrorKind::TimedOut, err)));
        let udp = match auth.and_then(|auth| auth) {
            Ok(udp) => udp,
            Err(error) => {
                conn.close(quinn::VarInt::from_u32(0x100), b"");
                return Err(error);
            }
        };
        let session = Session::new(endpoint, conn, udp, quic::UdpRelay::Hysteria);
        *cached = Some(session.clone());
        Ok((session, false))
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let addr = encode_target(target)?;
        let mut request = Vec::with_capacity(addr.len() + 8);
        quic::push_varint(&mut request, 0x401);
        request.extend_from_slice(&addr);
        let padding = padding(64..512);
        quic::push_varint(&mut request, padding.len());
        request.extend_from_slice(&padding);
        quic::with_cached_session(
            &self.session,
            || self.session(),
            |session| async {
                timeout(Duration::from_secs(10), Self::request(session, &request))
                    .await
                    .map_err(io::Error::from)?
            },
        )
        .await
    }

    async fn request(session: Arc<Session>, request: &[u8]) -> Result<BoxedStream> {
        let (mut send, recv) = session
            .connection
            .open_bi()
            .await
            .map_err(io::Error::other)?;
        send.write_all(request).await.map_err(io::Error::other)?;
        // Some servers defer the TCP response until they receive client payload.
        // Let writes proceed while the read side validates and consumes the response.
        let response = TcpResponse::Pending(Box::pin(async move {
            timeout(Duration::from_secs(10), read_tcp_response(recv)).await?
        }));
        Ok(Box::new(QuicStream::new(send, response, session)))
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let association = self.session().await?.0.association(u32::MAX)?;
        Ok(Box::new(HysteriaUdp {
            association,
            packet_id: AtomicU16::new(1),
            reassembly: Mutex::default(),
        }))
    }
}

enum TcpResponse {
    Pending(BoxFuture<'static, io::Result<quinn::RecvStream>>),
    Ready(quinn::RecvStream),
    Failed,
}

impl AsyncRead for TcpResponse {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Self::Pending(response) = &mut *self {
            *self = match ready!(response.as_mut().poll(cx)) {
                Ok(recv) => Self::Ready(recv),
                Err(error) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            };
        }
        match &mut *self {
            Self::Ready(recv) => Pin::new(recv).poll_read(cx, buf),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

async fn read_tcp_response(mut recv: quinn::RecvStream) -> io::Result<quinn::RecvStream> {
    let status = recv.read_u8().await?;
    let message = read_field(&mut recv, 2048).await?;
    read_field(&mut recv, 4096).await?;
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "Hysteria2 TCP status {status}: {}",
                String::from_utf8_lossy(&message)
            ),
        ));
    }
    Ok(recv)
}

fn padding(range: std::ops::Range<usize>) -> Vec<u8> {
    let mut rng = rand::rng();
    let len = rng.random_range(range);
    rng.sample_iter(Alphanumeric).take(len).collect()
}

async fn read_field(recv: &mut quinn::RecvStream, max: usize) -> io::Result<Vec<u8>> {
    let len = quic::read_varint(recv).await?;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 TCP response field too long",
        ));
    }
    let mut buf = vec![0; len];
    AsyncReadExt::read_exact(recv, &mut buf).await?;
    Ok(buf)
}

fn encode_target(target: &TargetAddr) -> Result<Vec<u8>> {
    let addr = target.to_string();
    if addr.len() > MAX_ADDRESS || parse_target(addr.as_bytes()).is_none() {
        return Err(CoreError::InvalidAddress(addr));
    }
    let mut wire = Vec::with_capacity(addr.len() + 2);
    quic::push_varint(&mut wire, addr.len());
    wire.extend_from_slice(addr.as_bytes());
    Ok(wire)
}

fn parse_target(wire: &[u8]) -> Option<TargetAddr> {
    let address = std::str::from_utf8(wire).ok()?;
    if let Ok(ip) = address.parse::<SocketAddr>() {
        return Some(TargetAddr::Ip(ip));
    }
    let (host, port) = address.rsplit_once(':')?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"[]:".contains(&b))
    {
        return None;
    }
    Some(TargetAddr::Domain(host.to_owned(), port.parse().ok()?))
}

struct HysteriaUdp {
    association: Association,
    packet_id: AtomicU16,
    reassembly: Mutex<Reassembly>,
}

fn decode_fragment(packet: Bytes) -> Option<Fragment> {
    let mut wire = packet.as_ref();
    wire.try_get_u32().ok()?;
    let id = wire.try_get_u16().ok()?;
    let index = wire.try_get_u8().ok()?;
    let count = wire.try_get_u8().ok()?;
    let addr_len = quic::take_varint(&mut wire)?;
    if addr_len > MAX_ADDRESS {
        return None;
    }
    let (addr, data) = wire.split_at_checked(addr_len)?;
    let target = Some(parse_target(addr)?);
    let data = packet.slice(packet.len() - data.len()..);
    Some(Fragment {
        id,
        count,
        index,
        target,
        data,
    })
}

impl UdpPacketSocket for HysteriaUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let addr = encode_target(target)?;
            let chunk_size = self.association.max_size()?.saturating_sub(8 + addr.len());
            let count = quic::fragment_count(payload.len(), chunk_size)?;
            let id = if count == 1 {
                0
            } else {
                loop {
                    let id = self.packet_id.fetch_add(1, Ordering::Relaxed);
                    if id != 0 {
                        break id;
                    }
                }
            };
            for index in 0..count {
                let start = usize::from(index) * chunk_size;
                let chunk = &payload[start..(start + chunk_size).min(payload.len())];
                let mut wire = Vec::with_capacity(8 + addr.len() + chunk.len());
                wire.extend_from_slice(&self.association.id.to_be_bytes());
                wire.extend_from_slice(&id.to_be_bytes());
                wire.extend_from_slice(&[index, count]);
                wire.extend_from_slice(&addr);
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
                if let Some(fragment) =
                    decode_fragment(packet).filter(|frag| frag.data.len() <= MAX_DATAGRAM)
                {
                    if let Some(result) = reassembly.add(fragment, buf) {
                        return result;
                    }
                }
            }
        })
    }
}
