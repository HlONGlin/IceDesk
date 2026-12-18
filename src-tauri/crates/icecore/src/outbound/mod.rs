#[cfg(feature = "proto-anytls")]
mod anytls;
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-ssr"))]
#[path = "shadowsocks/chacha.rs"]
mod chacha;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-vmess",
    feature = "proto-vless",
    feature = "proto-ssh"
))]
mod crypto_stream;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-ssr"
))]
mod key_derivation;
mod registry;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-snell"
))]
mod simple_obfs;
pub use registry::{GroupState, OutboundRegistry};
mod direct;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-snell",
    feature = "proto-ssr",
    feature = "proto-sudoku",
    feature = "proto-shadowtls",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess"
))]
mod frame;
mod group;
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
mod grpc;
mod health;
pub use health::probe_outbound_delay;
#[cfg(any(
    feature = "proto-http",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-sudoku",
    feature = "proto-masque"
))]
mod http;
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
mod http2;
#[cfg(feature = "proto-hysteria")]
mod hysteria;
#[cfg(feature = "proto-hysteria2")]
mod hysteria2;
#[cfg(any(feature = "proto-wireguard", feature = "proto-masque"))]
mod ip_stack;
#[cfg(feature = "proto-masque")]
mod masque;
#[cfg(feature = "proto-mieru")]
mod mieru;
#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
mod quic;
mod reality;
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-trojan"))]
mod shadowsocks;
#[cfg(feature = "proto-shadowtls")]
mod shadowtls;
#[cfg(all(
    feature = "mux-smux",
    any(
        feature = "proto-shadowsocks",
        feature = "proto-trojan",
        feature = "proto-vless",
        feature = "proto-vmess"
    )
))]
mod smux;
#[cfg(feature = "proto-snell")]
mod snell;
mod socket;
#[cfg(feature = "proto-socks")]
mod socks5;
#[cfg(feature = "proto-ssh")]
mod ssh;
#[cfg(feature = "proto-ssr")]
mod ssr;
#[cfg(feature = "proto-sudoku")]
mod sudoku;
mod tls;
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
mod transport;
#[cfg(feature = "proto-trojan")]
mod trojan;
#[cfg(feature = "proto-tuic")]
mod tuic;
mod udp;
#[cfg(feature = "proto-vless")]
mod vless;
#[cfg(feature = "proto-vmess")]
mod vmess;
#[cfg(feature = "proto-wireguard")]
mod wireguard;
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
mod xhttp;
#[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
#[path = "vless/xudp.rs"]
mod xudp;

#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic"
))]
pub use quic::quic_udp_queue_drops;

#[cfg(not(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic"
)))]
pub fn quic_udp_queue_drops() -> u64 {
    0
}

#[cfg(all(test, feature = "full"))]
mod tests;

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-wireguard",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
use crate::error::{CoreError, Result};
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh"
))]
use crate::traits::BoxedStream;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-wireguard",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
use crate::{dns::DnsResolver, traits::Outbound, types::TargetAddr};
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-tuic"
))]
use std::net::SocketAddr;
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess"
))]
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-wireguard",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
use std::{net::IpAddr, num::NonZeroU32, sync::Arc};
#[cfg(feature = "proto-vless")]
use tokio::io::{AsyncRead, ReadBuf};

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-wireguard",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
#[derive(Clone)]
struct Endpoint {
    target: TargetAddr,
    dialer: Option<Arc<dyn Outbound>>,
    interface: Option<NonZeroU32>,
    dns: Option<Arc<DnsResolver>>,
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-wireguard",
    feature = "proto-http",
    feature = "proto-shadowtls",
    feature = "proto-ssh",
    feature = "proto-masque"
))]
impl Endpoint {
    fn new(
        server: &str,
        port: u16,
        dialer: Option<Arc<dyn Outbound>>,
        interface: Option<NonZeroU32>,
    ) -> Result<Self> {
        let host = unbracket(server);
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(std::net::SocketAddr::new(ip, port))
        } else {
            if host.is_empty() || host.bytes().any(|byte| byte.is_ascii_whitespace()) {
                return Err(CoreError::InvalidConfig(format!(
                    "invalid proxy server {server:?}"
                )));
            }
            TargetAddr::Domain(host.to_owned(), port)
        };
        Ok(Self {
            target,
            dialer,
            interface,
            dns: None,
        })
    }

    #[cfg(any(
        feature = "proto-shadowsocks",
        feature = "proto-trojan",
        feature = "proto-vless",
        feature = "proto-vmess",
        feature = "proto-anytls",
        feature = "proto-mieru",
        feature = "proto-sudoku",
        feature = "proto-ssr",
        feature = "proto-snell",
        feature = "proto-socks",
        feature = "proto-http",
        feature = "proto-shadowtls",
        feature = "proto-ssh"
    ))]
    async fn connect(&self) -> Result<BoxedStream> {
        match &self.dialer {
            Some(dialer) => dialer.dial_tcp(&self.target).await,
            None => direct::connect(&self.target, self.interface, self.dns.as_deref()).await,
        }
    }
}

fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-tuic"
))]
enum AddressFormat {
    Socks,
    #[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
    V2ray,
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-tuic"
))]
fn append_address(frame: &mut Vec<u8>, target: &TargetAddr, format: AddressFormat) -> Result<()> {
    let (ipv6, domain) = match format {
        AddressFormat::Socks => (0x04, 0x03),
        #[cfg(any(feature = "proto-vless", feature = "proto-vmess"))]
        AddressFormat::V2ray => (0x03, 0x02),
    };

    match target {
        TargetAddr::Ip(SocketAddr::V4(addr)) => {
            frame.push(0x01);
            frame.extend_from_slice(&addr.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(addr)) => {
            frame.push(ipv6);
            frame.extend_from_slice(&addr.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            let len = u8::try_from(host.len())
                .ok()
                .filter(|len| *len != 0)
                .ok_or_else(|| CoreError::InvalidAddress(target.to_string()))?;
            frame.extend_from_slice(&[domain, len]);
            frame.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-anytls",
    feature = "proto-mieru",
    feature = "proto-sudoku",
    feature = "proto-ssr",
    feature = "proto-snell",
    feature = "proto-socks",
    feature = "proto-tuic"
))]
fn append_socks_target(frame: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    append_address(frame, target, AddressFormat::Socks)?;
    frame.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

// Returns false for EOF at the start of a field. Callers decide where EOF is allowed.
#[cfg(feature = "proto-vless")]
fn poll_read_field(
    stream: &mut (impl AsyncRead + Unpin),
    cx: &mut Context<'_>,
    field: &mut [u8],
    offset: &mut usize,
) -> Poll<io::Result<bool>> {
    use std::task::ready;

    while *offset < field.len() {
        let mut buf = ReadBuf::new(&mut field[*offset..]);
        ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            if *offset == 0 {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *offset += buf.filled().len();
    }
    Poll::Ready(Ok(true))
}

#[cfg(any(
    feature = "proto-shadowsocks",
    feature = "proto-trojan",
    feature = "proto-vmess"
))]
fn poll_buffered_field(
    stream: &mut tokio::io::BufReader<BoxedStream>,
    cx: &mut Context<'_>,
    field: &mut Vec<u8>,
    length: usize,
) -> Poll<io::Result<bool>> {
    use std::task::ready;
    use tokio::io::AsyncBufRead;

    while field.len() < length {
        let available = ready!(Pin::new(&mut *stream).poll_fill_buf(cx))?;
        if available.is_empty() {
            return Poll::Ready(if field.is_empty() {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            });
        }
        let count = available.len().min(length - field.len());
        field.extend_from_slice(&available[..count]);
        Pin::new(&mut *stream).consume(count);
    }
    Poll::Ready(Ok(true))
}
