use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as StackInstant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

use crate::{
    dns::DnsResolver,
    error::{CoreError, Result},
    traits::{BoxFuture, UdpPacketSocket},
    types::TargetAddr,
};

#[cfg(feature = "proto-wireguard")]
use super::wireguard::{dns, peers::Routes};
use crate::outbound::{
    socket::canonical_addr,
    udp::{copy_packet, resolve_with_dns},
};
use tokio_util::sync::CancellationToken;

const TCP_BUFFER: usize = 512 * 1024;
const UDP_RX_PACKETS: usize = 64;
const MAX_SOCKETS: usize = 1024;
pub(super) const MAX_TX_PACKETS: usize = 512;
const FIRST_PORT: u16 = 49152;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(15);
const RESOLVER_TIMEOUT: Duration = Duration::from_millis(1250);

pub(super) struct Stack {
    inner: Mutex<Inner>,
    dns: Option<Arc<DnsResolver>>,
    #[cfg(feature = "proto-wireguard")]
    routes: Option<Arc<Routes>>,
    #[cfg(feature = "proto-wireguard")]
    remote_dns_resolve: bool,
    #[cfg(feature = "proto-wireguard")]
    tunnel_dns: Vec<IpAddr>,
    pub(super) changed: Notify,
}

pub(super) struct Session {
    pub(super) stack: Arc<Stack>,
    pub(super) stop: CancellationToken,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Inner {
    interface: Interface,
    device: IpDevice,
    sockets: SocketSet<'static>,
    slots: HashMap<SocketHandle, Slot>,
    next_port: u16,
    started: Instant,
    closed: bool,
}

struct Slot {
    port: u16,
    tcp: bool,
    closing: Option<Instant>,
    read: Option<Waker>,
    write: Option<Waker>,
}

impl Stack {
    pub(super) fn new(
        addresses: &[IpCidr],
        mtu: usize,
        dns: Option<Arc<DnsResolver>>,
        #[cfg(feature = "proto-wireguard")] routes: Option<Arc<Routes>>,
    ) -> Self {
        let started = Instant::now();
        let mut device = IpDevice::new(mtu);
        let interface = make_interface(addresses, &mut device);
        Self {
            inner: Mutex::new(Inner {
                interface,
                device,
                sockets: SocketSet::new(Vec::new()),
                slots: HashMap::new(),
                next_port: rand::random_range(FIRST_PORT..=u16::MAX),
                started,
                closed: false,
            }),
            dns,
            #[cfg(feature = "proto-wireguard")]
            routes,
            #[cfg(feature = "proto-wireguard")]
            remote_dns_resolve: false,
            #[cfg(feature = "proto-wireguard")]
            tunnel_dns: Vec::new(),
            changed: Notify::new(),
        }
    }

    #[cfg(feature = "proto-wireguard")]
    pub(super) fn with_remote_dns(
        mut self,
        remote_dns_resolve: bool,
        tunnel_dns: Vec<IpAddr>,
    ) -> Self {
        self.remote_dns_resolve = remote_dns_resolve;
        self.tunnel_dns = tunnel_dns;
        self
    }

    #[cfg(feature = "proto-wireguard")]
    async fn resolve_in_tunnel(
        &self,
        session: &Arc<Session>,
        host: &str,
        port: u16,
    ) -> Result<Option<SocketAddr>> {
        let (v4, v6) = {
            let inner = self.inner.lock().unwrap();
            let addresses = inner.interface.ip_addrs();
            (
                addresses.iter().any(|cidr| matches!(cidr, IpCidr::Ipv4(_))),
                addresses.iter().any(|cidr| matches!(cidr, IpCidr::Ipv6(_))),
            )
        };
        let addresses = dns::resolve(session, host, v4, v6, &self.tunnel_dns).await?;
        Ok(self.usable_dns(addresses.into_iter().map(|ip| (ip, port).into())))
    }

    pub(super) async fn resolve_target(
        &self,
        #[cfg(feature = "proto-wireguard")] session: &Arc<Session>,
        target: &TargetAddr,
    ) -> Result<SocketAddr> {
        let (host, port) = match target {
            TargetAddr::Ip(addr) => {
                let addr = canonical_addr(*addr);
                self.check_route(addr)?;
                return Ok(addr);
            }
            TargetAddr::Domain(host, port) => (host, *port),
        };
        #[cfg(feature = "proto-wireguard")]
        if self.remote_dns_resolve && self.routes.is_some() {
            if let Ok(Some(address)) = self.resolve_in_tunnel(session, host, port).await {
                return Ok(address);
            }
        }
        if let Some(dns) = &self.dns {
            if let Ok(Ok(ips)) = tokio::time::timeout(RESOLVER_TIMEOUT, dns.resolve_ip(host)).await
            {
                if let Some(addr) = self.usable_dns(ips.into_iter().map(|ip| (ip, port).into())) {
                    return Ok(addr);
                }
            }
        }
        if let Ok(Ok(addresses)) =
            tokio::time::timeout(RESOLVER_TIMEOUT, resolve_with_dns(target, None)).await
        {
            if let Some(addr) = self.usable_dns(addresses) {
                return Ok(addr);
            }
        }

        #[cfg(feature = "proto-wireguard")]
        if !self.remote_dns_resolve && self.routes.is_some() {
            if let Some(address) = self.resolve_in_tunnel(session, host, port).await? {
                return Ok(address);
            }
        }
        Err(CoreError::InvalidAddress(format!(
            "no usable tunnel address for {target}"
        )))
    }

    fn usable_dns(&self, addresses: impl IntoIterator<Item = SocketAddr>) -> Option<SocketAddr> {
        let inner = self.inner.lock().unwrap();
        addresses.into_iter().map(canonical_addr).find(|addr| {
            // FakeIP addresses allocated by the host's DNS are local to its own TUN.
            let fake_ip = match addr.ip() {
                IpAddr::V4(ip) => {
                    matches!(ip.octets(), [198, 18 | 19, ..])
                        || self
                            .dns
                            .as_ref()
                            .is_some_and(|dns| dns.lookup_fake_ip(ip).is_some())
                }
                IpAddr::V6(ip) => ip.octets()[0] == 0xfc,
            };
            !fake_ip && self.has_route(addr.ip()) && inner.target(*addr).is_ok()
        })
    }

    pub(super) fn tcp(
        &self,
        session: std::sync::Arc<Session>,
        target: SocketAddr,
    ) -> Result<TcpStream> {
        let mut inner = self.inner.lock().unwrap();
        let target = inner.target(target)?;
        let port = inner.port()?;
        let mut socket = tcp::Socket::new(tcp_buffer(), tcp_buffer());
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
        socket
            .connect(inner.interface.context(), target, port)
            .map_err(|error| {
                CoreError::InvalidAddress(format!("IP tunnel TCP {target}: {error}"))
            })?;
        let handle = inner.sockets.add(socket);
        inner.slots.insert(handle, Slot::new(port, true));
        self.changed.notify_one();
        Ok(TcpStream { session, handle })
    }

    pub(super) fn udp(&self, session: std::sync::Arc<Session>) -> Result<UdpSocket> {
        let mut inner = self.inner.lock().unwrap();
        let port = inner.port()?;
        let mtu = inner.device.mtu;
        let mut socket = udp::Socket::new(
            packet_buffer(UDP_RX_PACKETS, mtu),
            packet_buffer(UDP_RX_PACKETS, mtu),
        );
        socket.bind(port).expect("nonzero ephemeral port");
        let handle = inner.sockets.add(socket);
        inner.slots.insert(handle, Slot::new(port, false));
        Ok(UdpSocket {
            session,
            handle,
            send: tokio::sync::Mutex::new(()),
            recv: tokio::sync::Mutex::new(()),
        })
    }

    fn has_route(&self, _ip: IpAddr) -> bool {
        #[cfg(feature = "proto-wireguard")]
        if let Some(routes) = &self.routes {
            return routes.peer(_ip).is_some();
        }
        true
    }

    #[cfg(feature = "proto-wireguard")]
    pub(super) fn route_peer(&self, ip: IpAddr) -> Option<usize> {
        self.routes.as_ref()?.peer(ip)
    }

    fn check_route(&self, target: SocketAddr) -> Result<()> {
        if !self.has_route(target.ip()) {
            return Err(CoreError::InvalidAddress(format!(
                "no IP tunnel peer route for {target}"
            )));
        }
        Ok(())
    }

    #[cfg(feature = "proto-masque")]
    pub(super) fn receive(&self, data: &[u8]) {
        let mut inner = self.inner.lock().unwrap();
        if inner.device.pending.len() < MAX_TX_PACKETS {
            let packet = inner.device.pool.copy(data);
            inner.device.pending.push_back(packet);
            self.changed.notify_one();
        }
    }

    #[cfg(feature = "proto-wireguard")]
    pub(super) fn receive_batch(&self, packets: impl IntoIterator<Item = Vec<u8>>) {
        let mut inner = self.inner.lock().unwrap();
        for packet in packets {
            if inner.device.pending.len() == MAX_TX_PACKETS {
                inner.device.pool.recycle(packet);
            } else {
                inner.device.pending.push_back(packet);
            }
        }
    }

    pub(super) fn poll(&self) -> (Option<Duration>, VecDeque<Vec<u8>>) {
        let mut guard = self.inner.lock().unwrap();
        let Inner {
            interface,
            device,
            sockets,
            slots,
            started,
            ..
        } = &mut *guard;
        let now = Instant::now();
        let time = StackInstant::from_millis(now.duration_since(*started).as_millis() as i64);
        for (&handle, slot) in slots.iter() {
            if slot.closing.is_some_and(|deadline| deadline <= now) {
                sockets.get_mut::<tcp::Socket>(handle).abort();
            }
        }
        interface.poll(time, device, sockets);

        let mut wakes = Vec::new();
        let mut closing_delay = None;
        slots.retain(|&handle, slot| {
            let (read, write) = if slot.tcp {
                let socket = sockets.get::<tcp::Socket>(handle);
                if let Some(deadline) = slot.closing {
                    // Retire the socket after smoltcp has had a chance to emit FIN or RST.
                    if device.outgoing.len() < MAX_TX_PACKETS
                        && (socket.state() == tcp::State::Closed || deadline <= now)
                    {
                        sockets.remove(handle);
                        return false;
                    }
                    let delay = deadline.saturating_duration_since(now);
                    closing_delay =
                        Some(closing_delay.map_or(delay, |current: Duration| current.min(delay)));
                }
                (
                    socket.can_recv() || !socket.may_recv(),
                    socket.can_send() || !socket.is_open(),
                )
            } else {
                let socket = sockets.get::<udp::Socket>(handle);
                (socket.can_recv(), socket.can_send())
            };
            slot.take_ready(read, write, &mut wakes);
            true
        });
        let delay = interface
            .poll_delay(time, sockets)
            .map(|delay| Duration::from_micros(delay.micros()));
        let delay = delay.into_iter().chain(closing_delay).min();
        let delay = if device.outgoing.len() == MAX_TX_PACKETS {
            Some(Duration::ZERO)
        } else {
            delay
        };
        let packets = std::mem::take(&mut device.outgoing);
        drop(guard);
        for waker in wakes {
            waker.wake();
        }
        (delay, packets)
    }

    pub(super) fn packet_pool(&self) -> Arc<PacketPool> {
        self.inner.lock().unwrap().device.pool.clone()
    }

    pub(super) fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        let mut wakes = Vec::new();
        for slot in inner.slots.values_mut() {
            slot.take_ready(true, true, &mut wakes);
        }
        drop(inner);
        for waker in wakes {
            waker.wake();
        }
    }
}

impl Inner {
    fn port(&mut self) -> Result<u16> {
        if self.closed {
            return Err(CoreError::Closed);
        }
        if self.slots.len() >= MAX_SOCKETS {
            return Err(io::Error::other("IP tunnel socket limit reached").into());
        }
        loop {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(FIRST_PORT);
            if !self.slots.values().any(|slot| slot.port == port) {
                return Ok(port);
            }
        }
    }

    fn target(&self, target: SocketAddr) -> Result<SocketAddr> {
        let address = IpAddress::from(target.ip());
        if target.port() == 0
            || !address.is_unicast()
            || !self
                .interface
                .ip_addrs()
                .iter()
                .any(|cidr| cidr.address().version() == address.version())
        {
            return Err(CoreError::InvalidAddress(format!(
                "unreachable IP tunnel destination {target}"
            )));
        }
        Ok(target)
    }
}

impl Slot {
    fn new(port: u16, tcp: bool) -> Self {
        Self {
            port,
            tcp,
            closing: None,
            read: None,
            write: None,
        }
    }

    fn take_ready(&mut self, read: bool, write: bool, wakes: &mut Vec<Waker>) {
        if read {
            wakes.extend(self.read.take());
        }
        if write {
            wakes.extend(self.write.take());
        }
    }
}

pub(super) struct TcpStream {
    session: std::sync::Arc<Session>,
    handle: SocketHandle,
}

impl TcpStream {
    pub(super) async fn connected(self) -> Result<Self> {
        poll_fn(|cx| {
            let mut inner = self.session.stack.inner.lock().unwrap();
            if inner.closed {
                return Poll::Ready(Err(CoreError::Closed));
            }
            match inner.sockets.get::<tcp::Socket>(self.handle).state() {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    inner.slots.get_mut(&self.handle).unwrap().write = Some(cx.waker().clone());
                    Poll::Pending
                }
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())),
            }
        })
        .await?;
        Ok(self)
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stack = &self.session.stack;
        let mut inner = stack.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.can_recv() {
            let capacity = buf.remaining().min(socket.recv_queue());
            let count = socket
                .recv_slice(buf.initialize_unfilled_to(capacity))
                .map_err(io::Error::other)?;
            buf.advance(count);
            stack.changed.notify_one();
        } else if socket.may_recv() {
            inner.slots.get_mut(&self.handle).unwrap().read = Some(cx.waker().clone());
            return Poll::Pending;
        } else if socket.recv_slice(&mut []) == Err(tcp::RecvError::InvalidState) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stack = &self.session.stack;
        let mut inner = stack.inner.lock().unwrap();
        if inner.closed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !socket.can_send() {
            inner.slots.get_mut(&self.handle).unwrap().write = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = socket.send_slice(buf).map_err(io::Error::other)?;
        stack.changed.notify_one();
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // As with an OS TcpStream, writes already enter the TCP transmit buffer.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stack = &self.session.stack;
        let mut inner = stack.inner.lock().unwrap();
        if !inner.closed {
            inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
            stack.changed.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let stack = &self.session.stack;
        let mut inner = stack.inner.lock().unwrap();
        inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
        inner.slots.get_mut(&self.handle).unwrap().closing = Some(Instant::now() + CLOSE_TIMEOUT);
        stack.changed.notify_one();
    }
}

pub(super) struct UdpSocket {
    session: std::sync::Arc<Session>,
    handle: SocketHandle,
    send: tokio::sync::Mutex<()>,
    recv: tokio::sync::Mutex<()>,
}

impl UdpPacketSocket for UdpSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let stack = &self.session.stack;
            let target = stack
                .resolve_target(
                    #[cfg(feature = "proto-wireguard")]
                    &self.session,
                    target,
                )
                .await?;
            let _send = self.send.lock().await;
            poll_fn(|cx| {
                let mut inner = stack.inner.lock().unwrap();
                if inner.closed {
                    return Poll::Ready(Err(CoreError::Closed));
                }
                let target = inner.target(target)?;
                let headers = if target.is_ipv4() { 28 } else { 48 };
                if payload.len() > inner.device.mtu - headers {
                    return Poll::Ready(Err(CoreError::Protocol(
                        "IP tunnel UDP payload exceeds the tunnel MTU".into(),
                    )));
                }
                let socket = inner.sockets.get_mut::<udp::Socket>(self.handle);
                match socket.send_slice(payload, target) {
                    Ok(()) => {
                        stack.changed.notify_one();
                        Poll::Ready(Ok(payload.len()))
                    }
                    Err(udp::SendError::BufferFull) => {
                        inner.slots.get_mut(&self.handle).unwrap().write = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(io::Error::other(error).into())),
                }
            })
            .await
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let _recv = self.recv.lock().await;
            poll_fn(|cx| {
                let mut inner = self.session.stack.inner.lock().unwrap();
                if inner.closed {
                    return Poll::Ready(Err(CoreError::Closed));
                }
                match inner.sockets.get_mut::<udp::Socket>(self.handle).recv() {
                    Ok((payload, meta)) => {
                        let addr = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                        Poll::Ready(Ok((copy_packet(payload, buf)?, TargetAddr::Ip(addr))))
                    }
                    Err(_) => {
                        inner.slots.get_mut(&self.handle).unwrap().read = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }
            })
            .await
        })
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let mut inner = self.session.stack.inner.lock().unwrap();
        inner.sockets.remove(self.handle);
        inner.slots.remove(&self.handle);
    }
}

pub(super) fn packet_buffer(packets: usize, mtu: usize) -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; packets],
        vec![0; packets * mtu],
    )
}

pub(super) fn tcp_buffer() -> tcp::SocketBuffer<'static> {
    tcp::SocketBuffer::new(vec![0; TCP_BUFFER])
}

pub(super) fn make_interface(addresses: &[IpCidr], device: &mut IpDevice) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut interface = Interface::new(config, device, StackInstant::from_millis(0));
    interface.update_ip_addrs(|addrs| {
        for &cidr in addresses {
            addrs
                .push(cidr)
                .expect("at most one IP tunnel address per IP family");
        }
    });
    // On an IP-only link, every destination goes through the same peer.
    for cidr in addresses {
        match cidr.address() {
            IpAddress::Ipv4(ip) => {
                interface.routes_mut().add_default_ipv4_route(ip).unwrap();
            }
            IpAddress::Ipv6(ip) => {
                interface.routes_mut().add_default_ipv6_route(ip).unwrap();
            }
        }
    }
    interface
}

pub(super) struct IpDevice {
    mtu: usize,
    pub(super) incoming: Option<Vec<u8>>,
    pending: VecDeque<Vec<u8>>,
    pub(super) outgoing: VecDeque<Vec<u8>>,
    pool: Arc<PacketPool>,
}

impl IpDevice {
    pub(super) fn new(mtu: usize) -> Self {
        Self {
            mtu,
            incoming: None,
            pending: VecDeque::new(),
            outgoing: VecDeque::new(),
            pool: Arc::new(PacketPool {
                mtu,
                buffers: Mutex::new(Vec::new()),
            }),
        }
    }
}

pub(super) struct PacketPool {
    mtu: usize,
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl PacketPool {
    fn take(&self) -> Vec<u8> {
        self.buffers
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu))
    }

    pub(super) fn copy(&self, data: &[u8]) -> Vec<u8> {
        let mut packet = self.take();
        packet.clear();
        packet.extend_from_slice(data);
        packet
    }

    pub(super) fn recycle(&self, packet: Vec<u8>) {
        let mut buffers = self.buffers.lock().unwrap();
        if buffers.len() < MAX_TX_PACKETS && packet.capacity() <= 2 * self.mtu {
            buffers.push(packet);
        }
    }
}

pub(super) async fn wait_poll(delay: Option<Duration>, had_packets: bool) {
    match delay {
        Some(delay) if delay.is_zero() && had_packets => tokio::task::yield_now().await,
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

pub(super) struct Rx<'a>(Vec<u8>, &'a PacketPool);
pub(super) struct Tx<'a>(&'a mut VecDeque<Vec<u8>>, &'a PacketPool);

impl Device for IpDevice {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: StackInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.outgoing.len() < MAX_TX_PACKETS {
            let packet = self.incoming.take().or_else(|| self.pending.pop_front())?;
            Some((Rx(packet, &self.pool), Tx(&mut self.outgoing, &self.pool)))
        } else {
            None
        }
    }

    fn transmit(&mut self, _: StackInstant) -> Option<Self::TxToken<'_>> {
        (self.outgoing.len() < MAX_TX_PACKETS).then_some(Tx(&mut self.outgoing, &self.pool))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let result = f(&self.0);
        self.1.recycle(self.0);
        result
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = self.1.take();
        packet.resize(len, 0);
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_stack_has_no_poll_deadline() {
        let stack = Stack::new(
            &["192.0.2.2/24".parse().unwrap()],
            1420,
            None,
            #[cfg(feature = "proto-wireguard")]
            None,
        );
        let (delay, packets) = stack.poll();
        assert!(delay.is_none());
        assert!(packets.is_empty());
    }
}
