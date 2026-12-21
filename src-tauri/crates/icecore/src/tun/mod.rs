//! Userspace L3 transparent proxy over Wintun or an injected packet device.

use std::{future::Future, pin::Pin, sync::Arc};

use tokio::{sync::mpsc, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::error::{CoreError, Result};
#[cfg(feature = "tun")]
use crate::{
    config::TunConfig, dns::DnsResolver, inbound::RouteFuture, telemetry::Telemetry,
    types::SessionMeta,
};

#[cfg(feature = "tun")]
mod dns;
#[cfg(unix)]
mod fd;
#[cfg(unix)]
pub use fd::FdTunDevice;
#[cfg(target_os = "android")]
pub use fd::FdTunDevice as AndroidFdTunDevice;
#[cfg(feature = "tun")]
mod packet;
#[cfg(feature = "tun")]
mod stack;
#[cfg(feature = "tun")]
mod udp;
#[cfg(all(windows, feature = "tun"))]
mod wintun;

pub type TunFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Independent packet receive operation for a split TUN device.
pub type TunReader = Box<dyn for<'a> FnMut(&'a mut [u8]) -> TunFuture<'a, Result<usize>> + Send>;
/// Independent packet send operation for a split TUN device.
pub type TunWriter = Box<dyn for<'a> FnMut(&'a [u8]) -> TunFuture<'a, Result<()>> + Send>;

/// An asynchronous raw IP packet device.
pub trait TunPacketDevice: Send + 'static {
    fn recv_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>>;
    fn send_packet<'a>(&'a mut self, packet: &'a [u8]) -> TunFuture<'a, Result<()>>;
    fn mtu(&self) -> usize;

    /// Devices that support simultaneous reading and writing can split their I/O.
    fn split_io(&mut self) -> Option<(TunReader, TunWriter)> {
        None
    }
}

/// In-memory packet device endpoint used by deterministic stack tests.
pub struct InMemoryTunDevice {
    incoming: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    mtu: usize,
}

/// Test-side endpoint paired with an [`InMemoryTunDevice`].
pub struct InMemoryTunPeer {
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: mpsc::Receiver<Vec<u8>>,
}

impl InMemoryTunDevice {
    pub fn pair(mtu: usize) -> (Self, InMemoryTunPeer) {
        let (peer_to_device_tx, peer_to_device_rx) = mpsc::channel(128);
        let (device_to_peer_tx, device_to_peer_rx) = mpsc::channel(128);
        (
            Self {
                incoming: Arc::new(tokio::sync::Mutex::new(peer_to_device_rx)),
                outgoing: device_to_peer_tx,
                mtu,
            },
            InMemoryTunPeer {
                outgoing: peer_to_device_tx,
                incoming: device_to_peer_rx,
            },
        )
    }
}

impl TunPacketDevice for InMemoryTunDevice {
    fn recv_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>> {
        Box::pin(
            async move { receive_memory_packet(&mut *self.incoming.lock().await, buffer).await },
        )
    }

    fn send_packet<'a>(&'a mut self, packet: &'a [u8]) -> TunFuture<'a, Result<()>> {
        Box::pin(send_memory_packet(&self.outgoing, self.mtu, packet))
    }

    fn split_io(&mut self) -> Option<(TunReader, TunWriter)> {
        let mtu = self.mtu;
        let incoming = self.incoming.clone();
        let outgoing = self.outgoing.clone();
        Some((
            Box::new(move |buffer| {
                let incoming = incoming.clone();
                Box::pin(
                    async move { receive_memory_packet(&mut *incoming.lock().await, buffer).await },
                )
            }),
            Box::new(move |packet| {
                let outgoing = outgoing.clone();
                Box::pin(async move { send_memory_packet(&outgoing, mtu, packet).await })
            }),
        ))
    }

    fn mtu(&self) -> usize {
        self.mtu
    }
}

async fn receive_memory_packet(
    incoming: &mut mpsc::Receiver<Vec<u8>>,
    buffer: &mut [u8],
) -> Result<usize> {
    let packet = incoming
        .recv()
        .await
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
    if packet.len() > buffer.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TUN packet exceeds the receive buffer",
        )
        .into());
    }
    buffer[..packet.len()].copy_from_slice(&packet);
    Ok(packet.len())
}

async fn send_memory_packet(
    outgoing: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
    packet: &[u8],
) -> Result<()> {
    if packet.len() > mtu {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TUN packet exceeds the configured MTU",
        )
        .into());
    }
    outgoing
        .send(packet.to_vec())
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
    Ok(())
}

impl InMemoryTunPeer {
    pub async fn send_packet(&self, packet: &[u8]) -> Result<()> {
        self.outgoing
            .send(packet.to_vec())
            .await
            .map_err(|_| CoreError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
    }

    pub async fn recv_packet(&mut self) -> Result<Vec<u8>> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| CoreError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
    }
}

#[cfg(feature = "tun")]
pub(crate) type RouteHandler =
    Arc<dyn Fn(SessionMeta, Option<String>) -> RouteFuture + Send + Sync>;

#[cfg(feature = "tun")]
pub(crate) struct TunServices {
    pub telemetry: Arc<Telemetry>,
    pub route: RouteHandler,
    pub should_sniff: Arc<dyn Fn(&crate::TargetAddr) -> bool + Send + Sync>,
    pub dns: Arc<dyn Fn() -> Arc<DnsResolver> + Send + Sync>,
}

/// Owns the packet pump and releases the underlying device when stopped or dropped.
pub struct TunHandle {
    stop: CancellationToken,
    task: Option<JoinHandle<Result<()>>>,
}

impl TunHandle {
    #[cfg(feature = "tun")]
    pub(crate) async fn start(
        config: &TunConfig,
        parent_stop: &CancellationToken,
        services: TunServices,
    ) -> Result<Self> {
        if !config.enabled {
            return Err(CoreError::Tun("cannot start a disabled TUN device".into()));
        }
        #[cfg(windows)]
        {
            let device = Box::new(wintun::WintunDevice::open(config, &services.telemetry).await?);
            Self::start_with_device(config, device, parent_stop, services).await
        }
        #[cfg(not(windows))]
        {
            let _ = (parent_stop, services);
            Err(CoreError::Unsupported(
                "Wintun TUN is only available on Windows".into(),
            ))
        }
    }

    #[cfg(feature = "tun")]
    pub(crate) async fn start_with_device(
        config: &TunConfig,
        device: Box<dyn TunPacketDevice>,
        parent_stop: &CancellationToken,
        services: TunServices,
    ) -> Result<Self> {
        if !config.enabled {
            return Err(CoreError::Tun("cannot start a disabled TUN device".into()));
        }
        let stop = parent_stop.child_token();
        let task_stop = stop.clone();
        let mtu = config.mtu.map(usize::from).unwrap_or_else(|| device.mtu());
        let address = stack::parse_ipv4_config(config.ipv4.as_deref())
            .map_err(|error| CoreError::Tun(error.to_string()))?;
        let ipv6 = config
            .ipv6_enabled
            .then(|| stack::parse_ipv6_config(config.ipv6.as_deref()))
            .transpose()
            .map_err(|error| CoreError::Tun(error.to_string()))?;
        let tcp_buffer_size = config.tcp_buffer_size.unwrap_or(512 * 1024);
        if !(1..=4 * 1024 * 1024).contains(&tcp_buffer_size) {
            return Err(CoreError::Tun(format!(
                "invalid TUN TCP buffer size {tcp_buffer_size}"
            )));
        }
        let dns_hijack = config.dns_hijack;
        if !(1280..=device.mtu().min(65_535)).contains(&mtu) {
            return Err(CoreError::Tun(format!("invalid TUN MTU {mtu}")));
        }
        let stack = std::panic::catch_unwind(|| stack::prepare(mtu, address, ipv6))
            .map_err(|_| CoreError::Tun("TUN stack initialization panicked".into()))??;
        services.telemetry.log(
            "info",
            format_args!("[TUN] started with MTU {mtu}, DNS interception: {dns_hijack}"),
        );
        // Also signal termination on panic, abort or runtime teardown before first poll.
        let guard = stop.clone().drop_guard();
        let task = tokio::spawn(async move {
            use futures_util::FutureExt;
            let _guard = guard;
            let telemetry = services.telemetry.clone();
            let result = std::panic::AssertUnwindSafe(stack::run(
                device,
                stack,
                tcp_buffer_size,
                dns_hijack,
                task_stop,
                services,
            ))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(CoreError::Protocol("TUN packet pump panicked".into())));
            match &result {
                Ok(()) => telemetry.log("info", format_args!("[TUN] stopped")),
                Err(error) => telemetry.log(
                    "error",
                    format_args!(
                        "[TUN] stopped after an error: {}",
                        crate::telemetry::error_kind(error)
                    ),
                ),
            }
            result
        });
        Ok(Self {
            stop,
            task: Some(task),
        })
    }

    pub(crate) fn status_token(&self) -> CancellationToken {
        self.stop.clone()
    }

    pub fn is_running(&self) -> bool {
        !self.stop.is_cancelled() && self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    pub async fn stop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            if let Err(error) = task.await {
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr(),
                    format_args!("[TUN] task join failed: {error}\n"),
                );
            }
        }
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[cfg(all(test, feature = "tun"))]
mod tests;
