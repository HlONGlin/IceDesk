#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    feature = "proto-vmess"
))]
use super::append_socks_target;
use super::socket;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
use super::Endpoint;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
use crate::traits::BoxedStream;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
use crate::traits::BoxedUdpSocket;
#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque"
))]
use crate::traits::{BoxFuture, UdpPacketSocket};
use crate::{
    error::{CoreError, Result},
    types::TargetAddr,
};
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque",
    feature = "proto-trojan",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
use std::ops::RangeInclusive;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
use tokio::io::AsyncReadExt;
use tokio::net::lookup_host;
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
use tokio::net::UdpSocket;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
use tokio::sync::{Notify, OnceCell};
#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
use tokio::{
    io::{self as tokio_io, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
use tokio_util::sync::CancellationToken;

// Maximum UDP payload without IPv6 jumbograms. IPv4 sockets enforce their smaller limit.
pub(super) const MAX_DATAGRAM: usize = 65_527;
#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-socks",
    feature = "proto-ssr",
    feature = "proto-vless",
    feature = "proto-tuic",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
pub(super) const MAX_SOCKS_TARGET: usize = 1 + 1 + 255 + 2;

pub(super) async fn resolve_with_dns(
    target: &TargetAddr,
    dns: Option<&crate::DnsResolver>,
) -> Result<Vec<SocketAddr>> {
    let (host, port) = match target {
        TargetAddr::Ip(addr) => {
            super::direct::check_literal(*addr, dns)?;
            return Ok(vec![socket::canonical_addr(*addr)]);
        }
        TargetAddr::Domain(host, port) => (host, port),
    };
    if let Some(dns) = dns {
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), dns.resolve_ip(host)).await;
        if let Ok(Ok(ips)) = result {
            let addresses = super::direct::real_addresses(
                ips.into_iter().map(|ip| (ip, *port).into()),
                Some(dns),
            );
            if !addresses.is_empty() {
                return Ok(addresses);
            }
        }
    }
    let addresses =
        tokio::time::timeout(socket::CONNECT_TIMEOUT, lookup_host((host.as_str(), *port)))
            .await
            .map_err(std::io::Error::from)??;
    Ok(super::direct::real_addresses(addresses, dns))
}

pub(super) fn bind_addr(ipv6: bool) -> SocketAddr {
    let ip = if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, 0)
}

// Use a connected OS socket for a fixed relay so it only receives from that peer.
// A named dialer supplies the datagram path when UDP itself is chained.
#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
pub(super) enum Relay {
    Local(UdpSocket),
    Chained {
        socket: BoxedUdpSocket,
        target: TargetAddr,
    },
}

#[cfg(any(
    feature = "proto-socks",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-mieru",
    feature = "proto-wireguard",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
impl Relay {
    pub(super) async fn connect(endpoint: &Endpoint, target: &TargetAddr) -> Result<Self> {
        if let Some(dialer) = &endpoint.dialer {
            return Ok(Self::Chained {
                socket: dialer.dial_udp().await?,
                target: target.clone(),
            });
        }
        let mut last_error = None;
        for addr in resolve_with_dns(target, endpoint.dns.as_deref()).await? {
            let result = async {
                let socket = UdpSocket::from_std(socket::bind_udp(
                    bind_addr(addr.is_ipv6()),
                    endpoint.interface,
                )?)?;
                socket.connect(addr).await?;
                Ok(socket)
            }
            .await;
            match result {
                Ok(socket) => return Ok(Self::Local(socket)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.map_or_else(
            || CoreError::InvalidAddress(target.to_string()),
            CoreError::Io,
        ))
    }

    pub(super) async fn send(&self, wire: &[u8]) -> Result<()> {
        if wire.len() > MAX_DATAGRAM {
            return Err(CoreError::Protocol(
                "UDP relay datagram is too large".into(),
            ));
        }
        let written = match self {
            Self::Local(socket) => socket.send(wire).await?,
            Self::Chained { socket, target } => socket.send_to(wire, target).await?,
        };
        if written != wire.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        Ok(())
    }

    pub(super) async fn recv(&self, wire: &mut [u8]) -> Result<usize> {
        match self {
            Self::Local(socket) => Ok(socket.recv(wire).await?),
            Self::Chained { socket, target } => loop {
                let (len, source) = socket.recv_from(wire).await?;
                if source == *target
                    || (target.domain().is_some()
                        && matches!(source, TargetAddr::Ip(_))
                        && source.port() == target.port())
                {
                    return Ok(len);
                }
            },
        }
    }
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-sudoku",
    feature = "proto-socks",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-tuic"
))]
pub(super) fn parse_socks_target(wire: &[u8]) -> Result<Option<(TargetAddr, usize)>> {
    let Some(&kind) = wire.first() else {
        return Ok(None);
    };
    parse_target(wire, kind)
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-socks",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-tuic"
))]
fn parse_target(wire: &[u8], kind: u8) -> Result<Option<(TargetAddr, usize)>> {
    let (start, len) = match kind {
        1 => (1, 4),
        4 => (1, 16),
        3 => match wire.get(1) {
            None => return Ok(None),
            Some(0) => return Err(CoreError::Protocol("empty SOCKS address domain".into())),
            Some(&len) => (2, usize::from(len)),
        },
        _ => {
            return Err(CoreError::Protocol(format!(
                "invalid SOCKS address type {kind:#04x}"
            )))
        }
    };
    let end = start + len;
    let Some(address) = wire.get(start..end) else {
        return Ok(None);
    };
    let Some(port) = wire.get(end..end + 2) else {
        return Ok(None);
    };
    let port = u16::from_be_bytes([port[0], port[1]]);
    let target = match kind {
        1 => TargetAddr::Ip((Ipv4Addr::from(<[u8; 4]>::try_from(address).unwrap()), port).into()),
        4 => TargetAddr::Ip((Ipv6Addr::from(<[u8; 16]>::try_from(address).unwrap()), port).into()),
        _ => TargetAddr::Domain(
            std::str::from_utf8(address)
                .map_err(|_| CoreError::Protocol("invalid UTF-8 in SOCKS address".into()))?
                .to_owned(),
            port,
        ),
    };
    Ok(Some((target, end + 2)))
}

#[cfg(any(feature = "proto-socks", feature = "proto-mieru"))]
pub(super) async fn read_socks_target(stream: &mut BoxedStream, kind: u8) -> Result<TargetAddr> {
    let mut wire = [0; MAX_SOCKS_TARGET];
    wire[0] = kind;
    let end = match kind {
        1 => 7,
        4 => 19,
        3 => {
            wire[1] = stream.read_u8().await?;
            4 + usize::from(wire[1])
        }
        _ => {
            return Err(CoreError::Protocol(format!(
                "invalid SOCKS address type {kind:#04x}"
            )))
        }
    };
    let start = if kind == 3 { 2 } else { 1 };
    stream.read_exact(&mut wire[start..end]).await?;
    Ok(parse_socks_target(&wire[..end])?
        .expect("complete SOCKS address")
        .0)
}

pub(super) fn copy_packet(payload: &[u8], buf: &mut [u8]) -> Result<usize> {
    let len = payload.len();
    let output = buf
        .get_mut(..len)
        .ok_or_else(|| CoreError::Protocol("UDP receive buffer is too small".into()))?;
    output.copy_from_slice(payload);
    Ok(len)
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
pub(super) enum Framing {
    #[cfg(feature = "proto-vless")]
    Fixed(TargetAddr),
    #[cfg(feature = "proto-vless")]
    PacketAddr { udp443: bool },
    #[cfg(feature = "proto-trojan")]
    Trojan,
    #[cfg(feature = "proto-mieru")]
    Mieru,
    #[cfg(any(feature = "proto-shadowsocks", feature = "proto-anytls"))]
    Uot,
    #[cfg(feature = "proto-sudoku")]
    Sudoku,
    #[cfg(all(
        feature = "mux-smux",
        any(
            feature = "proto-shadowsocks",
            feature = "proto-trojan",
            feature = "proto-vless",
            feature = "proto-vmess"
        )
    ))]
    Smux,
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
type OpenUdp = dyn Fn(TargetAddr) -> BoxFuture<'static, Result<BoxedUdpSocket>> + Send + Sync;

// Some UDP tunnels need the destination in their handshake. Receiving can
// start concurrently with the first send, or before it.
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
pub(super) struct DeferredSocket {
    open: Box<OpenUdp>,
    payload_sizes: RangeInclusive<usize>,
    socket: OnceCell<BoxedUdpSocket>,
    ready: Notify,
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
impl DeferredSocket {
    pub(super) fn new(
        payload_sizes: RangeInclusive<usize>,
        open: impl Fn(TargetAddr) -> BoxFuture<'static, Result<BoxedUdpSocket>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            open: Box::new(open),
            payload_sizes,
            socket: OnceCell::new(),
            ready: Notify::new(),
        }
    }
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-masque",
    all(feature = "mux-smux", feature = "proto-trojan")
))]
impl UdpPacketSocket for DeferredSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if !self.payload_sizes.contains(&payload.len()) {
                return Err(CoreError::Protocol(
                    "invalid UDP tunnel payload size".into(),
                ));
            }
            let socket = self
                .socket
                .get_or_try_init(|| (self.open)(target.clone()))
                .await?;
            self.ready.notify_waiters();
            socket.send_to(payload, target).await
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            loop {
                let ready = self.ready.notified();
                if let Some(socket) = self.socket.get() {
                    return socket.recv_from(buf).await;
                }
                ready.await;
            }
        })
    }
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
pub(super) struct FramedSocket {
    framing: Framing,
    closed: CancellationToken,
    reader: Mutex<FrameReader>,
    writer: Mutex<WriteHalf<BoxedStream>>,
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
struct FrameReader {
    stream: ReadHalf<BoxedStream>,
    pending: Vec<u8>,
    offset: usize,
    header: Option<FrameHeader>,
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
struct FrameHeader {
    source: TargetAddr,
    prefix: usize,
    payload: usize,
    trailer: usize,
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
impl FramedSocket {
    pub(super) fn new(stream: BoxedStream, framing: Framing) -> Self {
        let (reader, writer) = tokio_io::split(stream);
        Self {
            framing,
            closed: CancellationToken::new(),
            reader: Mutex::new(FrameReader {
                stream: reader,
                pending: Vec::new(),
                offset: 0,
                header: None,
            }),
            writer: Mutex::new(writer),
        }
    }

    fn encode(&self, payload: &[u8], target: &TargetAddr) -> Result<Vec<u8>> {
        let len = u16::try_from(payload.len())
            .map_err(|_| CoreError::Protocol("UDP tunnel payload is too large".into()))?;
        let mut frame = Vec::with_capacity(payload.len() + MAX_SOCKS_TARGET + 4);
        match &self.framing {
            #[cfg(feature = "proto-vless")]
            Framing::Fixed(destination) => {
                if target != destination {
                    return Err(CoreError::Unsupported(
                        "VLESS UDP association has a fixed target".into(),
                    ));
                }
                frame.extend_from_slice(&len.to_be_bytes());
            }
            #[cfg(feature = "proto-vless")]
            Framing::PacketAddr { udp443 } => {
                if !udp443 && target.port() == 443 {
                    return Err(CoreError::Unsupported(
                        "UDP port 443 requires xtls-rprx-vision-udp443".into(),
                    ));
                }
                let addr = packet_address(target)?;
                let size = u16::try_from(addr.len() + payload.len()).map_err(|_| {
                    CoreError::Protocol("VLESS packetaddr payload is too large".into())
                })?;
                frame.extend_from_slice(&size.to_be_bytes());
                frame.extend_from_slice(&addr);
            }
            #[cfg(feature = "proto-trojan")]
            Framing::Trojan => {
                append_socks_target(&mut frame, target)?;
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(b"\r\n");
            }
            #[cfg(all(
                feature = "mux-smux",
                any(
                    feature = "proto-shadowsocks",
                    feature = "proto-trojan",
                    feature = "proto-vless",
                    feature = "proto-vmess"
                )
            ))]
            Framing::Smux => {
                append_socks_target(&mut frame, target)?;
                frame.extend_from_slice(&len.to_be_bytes());
            }
            #[cfg(feature = "proto-mieru")]
            Framing::Mieru => {
                let len = usize::from(len);
                frame.extend_from_slice(&[0; 6]);
                append_socks_target(&mut frame, target)?;
                let size = u16::try_from(frame.len() - 3 + len)
                    .map_err(|_| CoreError::Protocol("Mieru UDP packet too large".into()))?;
                frame[1..3].copy_from_slice(&size.to_be_bytes());
            }
            #[cfg(any(feature = "proto-shadowsocks", feature = "proto-anytls"))]
            Framing::Uot => {
                append_socks_target(&mut frame, target)?;
                frame[0] = match frame[0] {
                    1 => 0,
                    4 => 1,
                    3 => 2,
                    _ => unreachable!("SOCKS address family"),
                };
                frame.extend_from_slice(&len.to_be_bytes());
            }
            #[cfg(feature = "proto-sudoku")]
            Framing::Sudoku => {
                frame.extend_from_slice(&[0; 2]);
                frame.extend_from_slice(&len.to_be_bytes());
                append_socks_target(&mut frame, target)?;
                let size = (frame.len() - 4) as u16;
                frame[..2].copy_from_slice(&size.to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        #[cfg(feature = "proto-mieru")]
        if matches!(self.framing, Framing::Mieru) {
            frame.push(0xff);
        }
        Ok(frame)
    }
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
impl Framing {
    fn header(&self, bytes: &[u8]) -> Result<Option<FrameHeader>> {
        match self {
            #[cfg(feature = "proto-vless")]
            Self::Fixed(source) => Self::length_header(bytes, source.clone(), 0, 2),
            #[cfg(feature = "proto-vless")]
            Self::PacketAddr { .. } => {
                let Some(&[a, b]) = bytes.first_chunk::<2>() else {
                    return Ok(None);
                };
                let size = usize::from(u16::from_be_bytes([a, b]));
                let Some(packet) = bytes.get(2..2 + size) else {
                    return Ok(None);
                };
                let (source, length) = parse_packet_address(packet)?;
                Ok(Some(FrameHeader {
                    source,
                    prefix: 2 + length,
                    payload: size - length,
                    trailer: 0,
                }))
            }
            #[cfg(all(
                feature = "mux-smux",
                any(
                    feature = "proto-shadowsocks",
                    feature = "proto-trojan",
                    feature = "proto-vless",
                    feature = "proto-vmess"
                )
            ))]
            Self::Smux => {
                let Some((source, start)) = parse_socks_target(bytes)? else {
                    return Ok(None);
                };
                Self::length_header(bytes, source, start, 2)
            }
            #[cfg(feature = "proto-trojan")]
            Self::Trojan => {
                let Some((source, start)) = parse_socks_target(bytes)? else {
                    return Ok(None);
                };
                Self::length_header(bytes, source, start, 4)
            }
            #[cfg(any(feature = "proto-shadowsocks", feature = "proto-anytls"))]
            Self::Uot => {
                let kind = match bytes.first() {
                    None => return Ok(None),
                    Some(0) => 1,
                    Some(1) => 4,
                    Some(2) => 3,
                    Some(kind) => {
                        return Err(CoreError::Protocol(format!(
                            "invalid UoT address type {kind:#04x}"
                        )))
                    }
                };
                let Some((source, start)) = parse_target(bytes, kind)? else {
                    return Ok(None);
                };
                Self::length_header(bytes, source, start, 2)
            }
            #[cfg(feature = "proto-sudoku")]
            Self::Sudoku => {
                let Some(&[addr_hi, addr_lo, len_hi, len_lo]) = bytes.first_chunk::<4>() else {
                    return Ok(None);
                };
                let prefix = 4 + usize::from(u16::from_be_bytes([addr_hi, addr_lo]));
                let Some(address) = bytes.get(4..prefix) else {
                    return Ok(None);
                };
                let (source, _) = parse_socks_target(address)?
                    .ok_or_else(|| CoreError::Protocol("truncated Sudoku UDP address".into()))?;
                Ok(Some(FrameHeader {
                    source,
                    prefix,
                    payload: usize::from(u16::from_be_bytes([len_hi, len_lo])),
                    trailer: 0,
                }))
            }
            #[cfg(feature = "proto-mieru")]
            Self::Mieru => {
                let Some(prefix) = bytes.get(..6) else {
                    return Ok(None);
                };
                if prefix[0] != 0 || prefix[3..6] != [0; 3] {
                    return Err(CoreError::Protocol(
                        "invalid Mieru UDP packet header".into(),
                    ));
                }
                let len = usize::from(u16::from_be_bytes([prefix[1], prefix[2]]));
                if len < 7 {
                    return Err(CoreError::Protocol("invalid Mieru UDP packet size".into()));
                }
                let Some((source, addr_len)) =
                    parse_socks_target(&bytes[6..bytes.len().min(3 + len)])?
                else {
                    if bytes.len() >= 3 + len {
                        return Err(CoreError::Protocol("truncated Mieru UDP address".into()));
                    }
                    return Ok(None);
                };
                Ok(Some(FrameHeader {
                    source,
                    prefix: 6 + addr_len,
                    payload: len - 3 - addr_len,
                    trailer: 1,
                }))
            }
        }
    }

    #[cfg(any(
        feature = "proto-vless",
        feature = "proto-trojan",
        feature = "proto-shadowsocks",
        feature = "proto-anytls",
        all(feature = "mux-smux", feature = "proto-vmess")
    ))]
    fn length_header(
        bytes: &[u8],
        source: TargetAddr,
        start: usize,
        tail: usize,
    ) -> Result<Option<FrameHeader>> {
        let prefix = start + tail;
        let Some(length) = bytes.get(start..prefix) else {
            return Ok(None);
        };
        if tail == 4 && &length[2..] != b"\r\n" {
            return Err(CoreError::Protocol(
                "invalid Trojan UDP frame delimiter".into(),
            ));
        }
        let payload = usize::from(u16::from_be_bytes([length[0], length[1]]));
        Ok(Some(FrameHeader {
            source,
            prefix,
            payload,
            trailer: 0,
        }))
    }
}

#[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
pub(super) const PACKET_ADDR_HOST: &str = "sp.packet-addr.v2fly.arpa";

#[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
pub(super) fn packet_address(target: &TargetAddr) -> Result<Vec<u8>> {
    if !matches!(target, TargetAddr::Ip(_)) {
        return Err(CoreError::Unsupported(
            "packetaddr requires an IP destination".into(),
        ));
    }
    let mut address = Vec::with_capacity(19);
    append_socks_target(&mut address, target)?;
    if address[0] == 4 {
        address[0] = 2;
    }
    Ok(address)
}

#[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
pub(super) fn parse_packet_address(wire: &[u8]) -> Result<(TargetAddr, usize)> {
    let kind = match wire.first() {
        Some(1) => 1,
        Some(2) => 4,
        _ => {
            return Err(CoreError::Protocol(
                "invalid packetaddr address family".into(),
            ))
        }
    };
    parse_target(wire, kind)?
        .ok_or_else(|| CoreError::Protocol("truncated packetaddr header".into()))
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
impl FrameReader {
    async fn recv(
        &mut self,
        framing: &Framing,
        buf: &mut [u8],
    ) -> Result<(Result<usize>, TargetAddr)> {
        loop {
            let packet = &self.pending[self.offset..];
            if self.header.is_none() {
                self.header = framing.header(packet)?;
            }
            if let Some(header) = &self.header {
                let end = header.prefix + header.payload;
                if packet.len() >= end + header.trailer {
                    if header.trailer == 1 && packet[end] != 0xff {
                        return Err(CoreError::Protocol(
                            "invalid Mieru UDP packet trailer".into(),
                        ));
                    }
                    let payload = &packet[header.prefix..end];
                    self.offset += end + header.trailer;
                    let source = self.header.take().expect("header parsed").source;
                    return Ok((copy_packet(payload, buf), source));
                }
            }
            if self.offset != 0 {
                self.pending.drain(..self.offset);
                self.offset = 0;
            }
            // read is cancellation-safe. Keep both the header and partial payload across calls.
            let mut chunk = [0; 4096];
            let count = self.stream.read(&mut chunk).await?;
            if count == 0 {
                return if self.pending.is_empty() {
                    Err(CoreError::Closed)
                } else {
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                };
            }
            self.pending.extend_from_slice(&chunk[..count]);
        }
    }
}

#[cfg(any(
    feature = "proto-trojan",
    feature = "proto-mieru",
    feature = "proto-shadowsocks",
    feature = "proto-anytls",
    feature = "proto-sudoku",
    feature = "proto-vless",
    all(feature = "mux-smux", feature = "proto-vmess")
))]
impl UdpPacketSocket for FramedSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let frame = self.encode(payload, target)?;
            let mut stream = self.writer.lock().await;
            // A cancelled partial write cannot be retried on the same byte stream.
            let guard = self.closed.clone().drop_guard();
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(CoreError::Closed),
                result = async { stream.write_all(&frame).await?; stream.flush().await } => {
                    result?;
                    guard.disarm();
                    Ok(payload.len())
                }
            }
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(CoreError::Closed),
                result = reader.recv(&self.framing, buf) => {
                    match result {
                        Ok((length, source)) => Ok((length?, source)),
                        Err(error) => {
                            self.closed.cancel();
                            Err(error)
                        }
                    }
                }
            }
        })
    }
}
