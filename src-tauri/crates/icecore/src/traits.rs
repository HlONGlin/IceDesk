use std::{future::Future, pin::Pin, sync::Arc};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    error::{CoreError, Result},
    types::TargetAddr,
};

/// Unified bidirectional async byte stream used across all transports and proxy chains.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for T {}

pub type BoxedStream = Box<dyn ProxyStream>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Bidirectional async UDP packet relay channel used for SOCKS5 UDP Associate and DNS/QUIC datagrams.
pub trait UdpPacketSocket: Send + Sync + 'static {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr)
        -> BoxFuture<'a, Result<usize>>;
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, TargetAddr)>>;
}

pub type BoxedUdpSocket = Box<dyn UdpPacketSocket>;

/// Core outbound trait implemented by every proxy protocol (DIRECT, REJECT, SOCKS5, HTTP, SS, Trojan, VLESS, VMess...).
pub trait Outbound: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;

    /// Open a TCP stream to `target` through this outbound.
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>>;

    /// Open a UDP packet relay socket through this outbound (default: unsupported).
    fn dial_udp<'a>(&'a self) -> BoxFuture<'a, Result<BoxedUdpSocket>> {
        Box::pin(async move {
            Err(CoreError::Unsupported(format!(
                "UDP relay not supported by outbound '{}'",
                self.kind()
            )))
        })
    }
}

/// Lookup table for resolving named outbounds (including `dialer-proxy` chains and routing targets).
pub trait OutboundResolver: Send + Sync + 'static {
    fn resolve(&self, name: &str) -> Option<Arc<dyn Outbound>>;
}
