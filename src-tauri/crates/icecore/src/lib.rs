mod app_lock;
pub use config::{AppLockAction, AppLockConfig, AppLockRule, AppMatcher};
pub use engine::{
    AppLockDiagnostics, AppLockUpdateResult, CloseConnectionsResult, ConnectionFilter,
};
pub mod config;
pub mod dns;
pub mod engine;
pub mod error;
pub mod geo;
pub mod inbound;
pub mod outbound;
pub mod process;
pub mod router;
pub mod telemetry;
pub mod traits;
pub mod tun;
pub mod types;

#[cfg(target_os = "android")]
mod socket_protector;
#[cfg(target_os = "android")]
pub use socket_protector::{set_socket_protector, SocketProtector};

pub use config::{
    AmneziaWgConfig, BalanceStrategy, CoreConfig, DnsConfig, InboundAuth, InboundConfig,
    OutboundConfig, RealityConfig, RoutingMode, RuleConfig, RuleKind, SmuxConfig, TlsConfig,
    TlsFragmentConfig, TransportConfig, TunConfig, WireGuardPeer,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the list of protocol modules compiled into this `icecore` binary.
pub fn compiled_protocols() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut protocols = vec!["direct", "reject"];
    #[cfg(feature = "proto-socks")]
    protocols.push("socks");
    #[cfg(feature = "proto-http")]
    protocols.push("http");
    #[cfg(feature = "proto-shadowsocks")]
    protocols.push("shadowsocks");
    #[cfg(feature = "proto-shadowtls")]
    protocols.push("shadowtls");
    #[cfg(feature = "proto-snell")]
    protocols.push("snell");
    #[cfg(feature = "proto-trojan")]
    protocols.push("trojan");
    #[cfg(feature = "proto-vless")]
    protocols.push("vless");
    #[cfg(feature = "proto-vmess")]
    protocols.push("vmess");
    #[cfg(feature = "proto-hysteria")]
    protocols.push("hysteria");
    #[cfg(feature = "proto-hysteria2")]
    protocols.push("hysteria2");
    #[cfg(feature = "proto-tuic")]
    protocols.push("tuic");
    #[cfg(feature = "proto-anytls")]
    protocols.push("anytls");
    #[cfg(feature = "proto-wireguard")]
    protocols.push("wireguard");
    #[cfg(feature = "proto-ssr")]
    protocols.push("shadowsocksr");
    #[cfg(feature = "proto-mieru")]
    protocols.push("mieru");
    #[cfg(feature = "proto-sudoku")]
    protocols.push("sudoku");
    #[cfg(feature = "proto-ssh")]
    protocols.push("ssh");
    #[cfg(feature = "proto-masque")]
    protocols.push("masque");
    protocols
}
pub use dns::DnsResolver;
pub use engine::{FakeIpFlushResult, IceCoreEngine};
pub use error::{CoreError, Result};
pub use geo::GeoMatcher;
pub use outbound::{probe_outbound_delay, GroupState, OutboundRegistry};
pub use router::{RouteDecision, Router};
pub use telemetry::{ConnectionSnapshot, CoreLog, Telemetry, TrafficSnapshot};
pub use traits::{
    BoxFuture, BoxedStream, BoxedUdpSocket, Outbound, OutboundResolver, ProxyStream,
    UdpPacketSocket,
};
pub use types::{InboundKind, Network, SessionMeta, TargetAddr};
