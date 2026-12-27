use std::{
    collections::{HashMap, VecDeque},
    future::pending as wait_forever,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};

use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpEndpoint, Ipv4Address},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{CoreError, Result},
    inbound::sniff::{self, Sniff},
    telemetry::{Connection, CountingStream, Telemetry},
    traits::{BoxedStream, Outbound},
    types::{InboundKind, Network, SessionMeta, TargetAddr},
};

use super::{
    packet::Packet,
    udp::{self, UdpRelay},
    TunPacketDevice, TunServices,
};

const BRIDGE_BUFFER_SIZE: usize = 64 * 1024;
const CHANNEL_CAPACITY: usize = 128;
const FLOW_CHANNEL_CAPACITY: usize = 32;
const MAX_OUTGOING_PACKETS: usize = 2048;
const MAX_INCOMING_PACKETS: usize = 2048;
const PACKET_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PRESSURE_LOG_INTERVAL: Duration = Duration::from_secs(5);
const MAX_PENDING_SYN: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TCP_SESSIONS: usize = 1024;
const TCP_BUFFER_BUDGET: usize = 94 * 1024 * 1024;
const MIN_TCP_WINDOW: usize = 8 * 1024;
pub(super) const IPV6_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
pub(super) const IPV6_PREFIX: u8 = 64;

struct PacketQueueDevice {
    incoming: VecDeque<Packet>,
    outgoing: OutgoingPackets,
    mtu: usize,
}

impl PacketQueueDevice {
    fn new(mtu: usize) -> Self {
        Self {
            incoming: VecDeque::new(),
            outgoing: OutgoingPackets::default(),
            mtu,
        }
    }

    fn push_incoming(&mut self, packet: Packet, telemetry: &crate::telemetry::Telemetry) {
        if self.incoming.len() < MAX_INCOMING_PACKETS {
            self.incoming.push_back(packet);
        } else {
            telemetry.record_tun_ingress_drop();
        }
    }
}

#[derive(Default)]
struct OutgoingPackets {
    packets: VecDeque<Packet>,
    drops: u64,
}

impl OutgoingPackets {
    fn push(&mut self, packet: Packet) {
        if self.packets.len() < MAX_OUTGOING_PACKETS {
            self.packets.push_back(packet);
        } else {
            self.drops += 1;
        }
    }
}

#[derive(Default)]
struct PressureCounter {
    total: u64,
    last_report: Option<(StdInstant, u64)>,
}

impl PressureCounter {
    fn report(&mut self, now: StdInstant) -> Option<u64> {
        let due = match self.last_report {
            Some((last, count)) => {
                self.total != count && now.duration_since(last) >= PRESSURE_LOG_INTERVAL
            }
            None => self.total != 0,
        };
        if due {
            self.last_report = Some((now, self.total));
        }
        due.then_some(self.total)
    }
}

struct PacketRxToken(Packet);

struct PacketTxToken<'a>(&'a mut OutgoingPackets);

impl Device for PacketQueueDevice {
    type RxToken<'a> = PacketRxToken;
    type TxToken<'a> = PacketTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.incoming.pop_front()?;
        Some((PacketRxToken(packet), PacketTxToken(&mut self.outgoing)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, receive: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        receive(&self.0)
    }
}

impl TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, length: usize, transmit: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = Packet::sized(length);
        let result = transmit(&mut packet);
        self.0.push(packet);
        result
    }
}

struct TcpFlow {
    buffers: Arc<TcpBuffers>,
    upload: Option<mpsc::Sender<Vec<u8>>>,
    download: Option<mpsc::Receiver<Vec<u8>>>,
    pending_download: Option<(Vec<u8>, usize)>,
    cancellation: CancellationToken,
    bridge_closed: Option<oneshot::Sender<()>>,
}

enum FlowEvent {
    Ready {
        socket: SocketHandle,
        buffers: Arc<TcpBuffers>,
        upload: mpsc::Sender<Vec<u8>>,
        download: mpsc::Receiver<Vec<u8>>,
        bridge_closed: oneshot::Sender<()>,
        cancellation: CancellationToken,
    },
    Failed {
        socket: SocketHandle,
        buffers: Arc<TcpBuffers>,
    },
}

struct PendingTcp {
    buffers: Arc<TcpBuffers>,
    handshake_deadline: StdInstant,
    sniff_deadline: Option<StdInstant>,
}

#[derive(Clone, Copy)]
struct TcpBufferSizes {
    window: usize,
    chunk: usize,
    queue: usize,
}

impl TcpBufferSizes {
    fn new(window: usize) -> Self {
        let chunk = (window / 4).clamp(1, BRIDGE_BUFFER_SIZE);
        Self {
            window,
            chunk,
            queue: (window / (2 * BRIDGE_BUFFER_SIZE)).clamp(2, FLOW_CHANNEL_CAPACITY),
        }
    }

    fn bytes(self) -> usize {
        // Two socket windows, two queues, an upload in flight, a staged
        // download and the buffer feeding the download queue.
        2 * self.window + (2 * self.queue + 3) * self.chunk
    }
}

struct TcpBuffers {
    sizes: TcpBufferSizes,
    _slot: OwnedSemaphorePermit,
    _extra: OwnedSemaphorePermit,
}

struct TcpBufferBudget {
    slots: Arc<Semaphore>,
    extra: Arc<Semaphore>,
    configured_window: usize,
    minimum: TcpBufferSizes,
}

impl TcpBufferBudget {
    fn new(configured_window: usize) -> Self {
        let minimum = TcpBufferSizes::new(configured_window.min(MIN_TCP_WINDOW));
        // Leave a minimum allocation for every slot, even if existing
        // connections keep their larger negotiated TCP windows.
        Self {
            slots: Arc::new(Semaphore::new(MAX_TCP_SESSIONS)),
            extra: Arc::new(Semaphore::new(
                TCP_BUFFER_BUDGET - MAX_TCP_SESSIONS * minimum.bytes(),
            )),
            configured_window,
            minimum,
        }
    }

    fn reserve(&self) -> Option<Arc<TcpBuffers>> {
        let slot = self.slots.clone().try_acquire_owned().ok()?;
        let active = MAX_TCP_SESSIONS - self.slots.available_permits();
        let cap = match active {
            1..=32 => self.configured_window,
            33..=128 => 128 * 1024,
            _ => 64 * 1024,
        };
        let mut window = self.configured_window.min(cap);
        loop {
            let sizes = TcpBufferSizes::new(window);
            let extra = sizes.bytes() - self.minimum.bytes();
            if let Ok(extra) = self.extra.clone().try_acquire_many_owned(extra as u32) {
                return Some(Arc::new(TcpBuffers {
                    sizes,
                    _slot: slot,
                    _extra: extra,
                }));
            }
            // Every slot already has enough memory reserved for the minimum.
            window = (window / 2).max(self.minimum.window);
        }
    }
}

pub(super) struct PreparedStack {
    interface: Interface,
    stack_device: PacketQueueDevice,
    ipv6_enabled: bool,
}

/// Finish the fallible address and route setup before publishing a live TUN.
pub(super) fn prepare(
    mtu: usize,
    address: (Ipv4Addr, u8),
    ipv6: Option<(Ipv6Addr, u8)>,
) -> Result<PreparedStack> {
    let mut stack_device = PacketQueueDevice::new(mtu);
    let mut interface_config = InterfaceConfig::new(HardwareAddress::Ip);
    interface_config.random_seed = rand::random();
    let now = Instant::from_millis(0);
    let mut interface = Interface::new(interface_config, &mut stack_device, now);
    interface.set_any_ip(true);
    let mut address_error = false;
    interface.update_ip_addrs(|addresses| {
        address_error |= addresses
            .push(IpCidr::new(address.0.into(), address.1))
            .is_err();
        if let Some((address, prefix)) = ipv6 {
            address_error |= addresses.push(IpCidr::new(address.into(), prefix)).is_err();
        }
    });
    if address_error {
        return Err(CoreError::Tun("TUN address capacity exceeded".into()));
    }
    interface
        .routes_mut()
        .add_default_ipv4_route(address.0)
        .map_err(|_| CoreError::Tun("could not configure the TUN default route".into()))?;
    if let Some((address, _)) = ipv6 {
        interface
            .routes_mut()
            .add_default_ipv6_route(address)
            .map_err(|_| CoreError::Tun("could not configure the TUN IPv6 route".into()))?;
    }
    Ok(PreparedStack {
        interface,
        stack_device,
        ipv6_enabled: ipv6.is_some(),
    })
}

pub(super) async fn run(
    device: Box<dyn TunPacketDevice>,
    stack: PreparedStack,
    tcp_buffer_size: usize,
    dns_hijack: bool,
    stop: CancellationToken,
    services: TunServices,
) -> Result<()> {
    let PreparedStack {
        mut interface,
        mut stack_device,
        ipv6_enabled,
    } = stack;
    let mut udp = UdpRelay::new(stack_device.mtu, dns_hijack, ipv6_enabled);
    let mut sockets = SocketSet::new(Vec::new());
    let buffer_budget = TcpBufferBudget::new(tcp_buffer_size);
    let mut pending = HashMap::new();
    let mut flows = HashMap::<SocketHandle, TcpFlow>::new();
    let mut bridge_tasks = Vec::<JoinHandle<()>>::new();
    let (events_tx, mut events_rx) = mpsc::channel(CHANNEL_CAPACITY);
    let started = StdInstant::now();
    let wake = Arc::new(Notify::new());
    let (ingress, mut incoming) = mpsc::channel(MAX_INCOMING_PACKETS);
    let (outgoing, egress) = mpsc::channel(MAX_OUTGOING_PACKETS);
    let device_stop = stop.clone();
    let telemetry = services.telemetry.clone();
    let mut device_task =
        tokio::spawn(
            async move { run_device(device, ingress, egress, &device_stop, &telemetry).await },
        );
    let mut upload_pressure = PressureCounter::default();

    let mut device_result = None;
    loop {
        let timestamp = Instant::from_millis(started.elapsed().as_millis() as i64);
        let mut delay = interface
            .poll_delay(timestamp, &sockets)
            .map(|delay| Duration::from_millis(delay.total_millis()));
        if let Some(deadline) = pending
            .values()
            .map(|pending: &PendingTcp| {
                pending.sniff_deadline.unwrap_or(pending.handshake_deadline)
            })
            .min()
        {
            let until = deadline.saturating_duration_since(StdInstant::now());
            delay = Some(delay.map_or(until, |delay| delay.min(until)));
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            result = &mut device_task => {
                device_result = Some(result);
                break;
            }
            Some(packet) = incoming.recv() => {
                let ipv6_packet = packet.first().is_some_and(|byte| byte >> 4 == 6);
                if ipv6_enabled || !ipv6_packet {
                    if udp::is_udp(&packet) {
                        udp.handle(&packet, &services);
                    } else {
                        stack_device.push_incoming(packet, &services.telemetry);
                    }
                }
            }
            Some(packet) = udp.responses.recv() => {
                stack_device.outgoing.push(packet);
            }
            event = events_rx.recv() => {
                if let Some(event) = event {
                    apply_flow_event(event, &mut flows);
                }
            }
            _ = wake.notified() => {}
            _ = async {
                if let Some(delay) = delay {
                    sleep(delay).await;
                } else {
                    wait_forever::<()>().await;
                }
            } => {}
        }

        for _ in 0..CHANNEL_CAPACITY {
            let Ok(packet) = udp.responses.try_recv() else {
                break;
            };
            stack_device.outgoing.push(packet);
        }
        while let Ok(event) = events_rx.try_recv() {
            apply_flow_event(event, &mut flows);
        }

        let syn = stack_device
            .incoming
            .front()
            .and_then(|packet| tcp_syn_endpoints(packet));
        let listener = syn.and_then(|(source, target)| {
            if pending.len() >= MAX_PENDING_SYN || socket_matches(&sockets, source, target) {
                return None;
            }
            let buffers = buffer_budget.reserve()?;
            let receive = tcp::SocketBuffer::new(vec![0; buffers.sizes.window]);
            let transmit = tcp::SocketBuffer::new(vec![0; buffers.sizes.window]);
            let mut socket = tcp::Socket::new(receive, transmit);
            socket.set_congestion_control(tcp::CongestionControl::Cubic);
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
            socket.listen((target.ip(), target.port())).ok()?;
            Some((sockets.add(socket), buffers))
        });
        let timestamp = Instant::from_millis(started.elapsed().as_millis() as i64);
        interface.poll(timestamp, &mut stack_device, &mut sockets);
        if let Some((handle, buffers)) = listener {
            // A packet rejected by IP/TCP validation must not leave a wildcard listener behind.
            if sockets.get::<tcp::Socket>(handle).state() == tcp::State::SynReceived {
                pending.insert(
                    handle,
                    PendingTcp {
                        buffers,
                        handshake_deadline: StdInstant::now() + HANDSHAKE_TIMEOUT,
                        sniff_deadline: None,
                    },
                );
            } else {
                sockets.remove(handle);
            }
        }
        accept_listeners(
            &mut pending,
            &mut sockets,
            &mut flows,
            &services,
            &events_tx,
            &wake,
            &stop,
            &mut bridge_tasks,
            dns_hijack.then_some(ipv6_enabled),
        );
        drive_flows(
            &mut sockets,
            &mut flows,
            &services.telemetry,
            &mut upload_pressure,
        );
        interface.poll(timestamp, &mut stack_device, &mut sockets);
        let now = StdInstant::now();
        if let Some(total) = upload_pressure.report(now) {
            services.telemetry.log("debug", format_args!(
                "[TUN TCP] upload queue full; waiting for the outbound writer ({total} stalls total)"
            ));
        }
        while let Some(packet) = stack_device.outgoing.packets.pop_front() {
            if let Err(mpsc::error::TrySendError::Full(_)) = outgoing.try_send(packet) {
                services
                    .telemetry
                    .record_tun_egress_drop("device writer queue full", 1);
            }
        }
        let dropped = std::mem::take(&mut stack_device.outgoing.drops);
        if dropped != 0 {
            services
                .telemetry
                .record_tun_egress_drop("stack outgoing packet queue full", dropped);
        }
        reap_closed_flows(&mut sockets, &mut flows);
        udp.reap();
        let mut index = 0;
        while index < bridge_tasks.len() {
            if bridge_tasks[index].is_finished() {
                let task = bridge_tasks.swap_remove(index);
                let _ = task.await;
            } else {
                index += 1;
            }
        }
    }

    stop.cancel();
    drop(events_rx);
    udp.stop().await;
    for flow in flows.values() {
        flow.cancellation.cancel();
    }
    for task in bridge_tasks {
        let _ = task.await;
    }
    let result = match device_result {
        Some(result) => result,
        None => device_task.await,
    };
    result.map_err(std::io::Error::other)?
}

pub(super) fn parse_ipv4_config(value: Option<&str>) -> Result<(Ipv4Address, u8)> {
    let value = value.unwrap_or("10.255.255.1/30");
    let (address, prefix) = value.split_once('/').unwrap_or((value, "32"));
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| CoreError::InvalidConfig(format!("invalid TUN IPv4 address {value}")))?;
    let prefix = prefix
        .parse::<u8>()
        .ok()
        .filter(|prefix| *prefix <= 32)
        .ok_or_else(|| CoreError::InvalidConfig(format!("invalid TUN IPv4 prefix {value}")))?;
    Ok((address, prefix))
}

pub(super) fn parse_ipv6_config(value: Option<&str>) -> Result<(Ipv6Addr, u8)> {
    let Some(value) = value else {
        return Ok((IPV6_ADDRESS, IPV6_PREFIX));
    };
    let (address, prefix) = value.split_once('/').unwrap_or((value, "128"));
    let address = address
        .parse::<Ipv6Addr>()
        .map_err(|_| CoreError::InvalidConfig(format!("invalid TUN IPv6 address {value}")))?;
    let prefix = prefix
        .parse::<u8>()
        .ok()
        .filter(|prefix| *prefix <= 128)
        .ok_or_else(|| CoreError::InvalidConfig(format!("invalid TUN IPv6 prefix {value}")))?;
    Ok((address, prefix))
}

fn socket_matches(sockets: &SocketSet<'_>, source: SocketAddr, target: SocketAddr) -> bool {
    sockets.iter().any(|(_, socket)| {
        let smoltcp::socket::Socket::Tcp(socket) = socket else {
            return false;
        };
        socket.remote_endpoint().map(socket_address) == Some(source)
            && socket.local_endpoint().map(socket_address) == Some(target)
    })
}

#[allow(clippy::too_many_arguments)]
fn accept_listeners(
    pending: &mut HashMap<SocketHandle, PendingTcp>,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    services: &TunServices,
    events: &mpsc::Sender<FlowEvent>,
    wake: &Arc<Notify>,
    stop: &CancellationToken,
    bridge_tasks: &mut Vec<JoinHandle<()>>,
    dns_ipv6: Option<bool>,
) {
    let now = StdInstant::now();
    let accepted = pending
        .iter_mut()
        .filter_map(|(&handle, pending)| {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            match socket.state() {
                tcp::State::Established | tcp::State::CloseWait => {
                    let (source, target) = socket.remote_endpoint().zip(socket.local_endpoint())?;
                    let target_addr = TargetAddr::Ip(socket_address(target));
                    let mut protocol = None;
                    let domain = if !(dns_ipv6.is_some() && target_addr.port() == 53)
                        && (services.should_sniff)(&target_addr)
                    {
                        let deadline = *pending.sniff_deadline.get_or_insert(now + sniff::TIMEOUT);
                        let eof = socket.state() == tcp::State::CloseWait;
                        let bytes = socket.peek(sniff::LIMIT).unwrap_or_default();
                        protocol = sniff::protocol(bytes, false);
                        match sniff::inspect(bytes) {
                            Sniff::Domain(domain) => Some(domain.into_owned()),
                            Sniff::More if !eof && now < deadline => return None,
                            _ => None,
                        }
                    } else {
                        None
                    };
                    Some((handle, Some((source, target_addr, domain, protocol))))
                }
                tcp::State::Closed => Some((handle, None)),
                _ if now >= pending.handshake_deadline => Some((handle, None)),
                _ => None,
            }
        })
        .collect::<Vec<_>>();

    for (handle, endpoints) in accepted {
        let Some(listener) = pending.remove(&handle) else {
            continue;
        };
        let buffers = listener.buffers;
        let Some((source, target, domain, protocol)) = endpoints else {
            sockets.remove(handle);
            continue;
        };

        if let Some(ipv6) = dns_ipv6.filter(|_| target.port() == 53) {
            let (upload, queries) = mpsc::channel(buffers.sizes.queue);
            let (responses, download) = mpsc::channel(buffers.sizes.queue);
            let cancellation = stop.child_token();
            let task_stop = cancellation.clone();
            flows.insert(
                handle,
                TcpFlow {
                    buffers,
                    upload: Some(upload),
                    download: Some(download),
                    pending_download: None,
                    cancellation,
                    bridge_closed: None,
                },
            );
            let resolver = services.dns.clone();
            let wake = wake.clone();
            bridge_tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = task_stop.cancelled() => {}
                    _ = super::dns::serve_tcp(resolver, ipv6, queries, responses, &wake) => {}
                }
                wake.notify_one();
            }));
            continue;
        }

        let meta = SessionMeta {
            protocol,
            id: uuid::Uuid::new_v4().to_string(),
            network: Network::Tcp,
            inbound: InboundKind::Mixed,
            source: socket_address(source),
            target,
        };
        let telemetry = services.telemetry.clone();
        let route = services.route.clone();
        let task_stop = stop.child_token();
        flows.insert(
            handle,
            TcpFlow {
                buffers: buffers.clone(),
                upload: None,
                download: None,
                pending_download: None,
                cancellation: task_stop.clone(),
                bridge_closed: None,
            },
        );
        let events = events.clone();
        let wake = wake.clone();
        let task = tokio::spawn(async move {
            let (meta, (decision, outbound, context)) = tokio::select! {
                biased;
                _ = task_stop.cancelled() => return,
                routed = (route)(meta, domain.clone()) => routed,
            };
            telemetry.log_route(&meta, &decision, domain.as_deref());
            let outbound_name = decision.target.clone();
            let connection = telemetry.register_routed(&meta, decision, context);
            let cancellation = connection.cancellation().clone();
            let result = dial_outbound(outbound, &meta.target, &cancellation, &task_stop).await;
            let stream = match result {
                Ok(stream) => stream,
                Err(error) => {
                    if !matches!(error, CoreError::Closed) {
                        telemetry.log_dial(Network::Tcp, &outbound_name, &meta.target, &error);
                    }
                    let _ = events
                        .send(FlowEvent::Failed {
                            socket: handle,
                            buffers,
                        })
                        .await;
                    return;
                }
            };
            let (upload_tx, upload_rx) = mpsc::channel(buffers.sizes.queue);
            let (download_tx, download_rx) = mpsc::channel(buffers.sizes.queue);
            let (bridge_closed_tx, bridge_closed_rx) = oneshot::channel();
            if events
                .send(FlowEvent::Ready {
                    socket: handle,
                    buffers: buffers.clone(),
                    upload: upload_tx,
                    download: download_rx,
                    bridge_closed: bridge_closed_tx,
                    cancellation: cancellation.clone(),
                })
                .await
                .is_err()
            {
                return;
            }
            tokio::select! {
                biased;
                _ = task_stop.cancelled() => {}
                _ = cancellation.cancelled() => {}
                _ = bridge_stream(
                    stream,
                    connection,
                    upload_rx,
                    download_tx,
                    bridge_closed_rx,
                    &wake,
                    buffers.sizes.chunk,
                ) => {}
            }
            drop(buffers);
            wake.notify_one();
        });
        bridge_tasks.push(task);
    }
}

async fn dial_outbound(
    outbound: Option<Arc<dyn Outbound>>,
    target: &TargetAddr,
    connection_stop: &CancellationToken,
    tun_stop: &CancellationToken,
) -> Result<BoxedStream> {
    let outbound = outbound.ok_or_else(|| CoreError::OutboundNotFound("TUN route".into()))?;
    tokio::select! {
        biased;
        _ = tun_stop.cancelled() => Err(CoreError::Closed),
        _ = connection_stop.cancelled() => Err(CoreError::Closed),
        result = outbound.dial_tcp(target) => result,
    }
}

async fn bridge_stream(
    stream: BoxedStream,
    connection: Connection,
    upload: mpsc::Receiver<Vec<u8>>,
    download: mpsc::Sender<Vec<u8>>,
    mut bridge_closed: oneshot::Receiver<()>,
    wake: &Notify,
    chunk: usize,
) {
    let stream = CountingStream::new(stream, &connection);
    let (reader, writer) = tokio::io::split(stream);
    let upload = write_upload(writer, upload, wake);
    let download = read_download(reader, download, wake, chunk);
    tokio::select! {
        _ = &mut bridge_closed => {}
        result = async { tokio::try_join!(upload, download) } => {
            if result.is_ok() {
                let _ = bridge_closed.await;
            }
        }
    }
}

async fn read_download(
    reader: impl AsyncRead + Unpin,
    download: mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    chunk: usize,
) -> std::io::Result<()> {
    let mut reader = BufReader::with_capacity(chunk, reader);
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            drop(download);
            wake.notify_one();
            return Ok(());
        }
        let Ok(permit) = download.reserve().await else {
            return Ok(());
        };
        let length = bytes.len();
        permit.send(bytes.to_vec());
        reader.consume(length);
        wake.notify_one();
    }
}

async fn write_upload(
    mut writer: impl AsyncWrite + Unpin,
    mut upload: mpsc::Receiver<Vec<u8>>,
    wake: &Notify,
) -> std::io::Result<()> {
    while let Some(bytes) = upload.recv().await {
        wake.notify_one();
        writer.write_all(&bytes).await?;
        while let Ok(bytes) = upload.try_recv() {
            wake.notify_one();
            writer.write_all(&bytes).await?;
        }
        writer.flush().await?;
    }
    writer.shutdown().await
}

fn apply_flow_event(event: FlowEvent, flows: &mut HashMap<SocketHandle, TcpFlow>) {
    match event {
        FlowEvent::Ready {
            socket,
            buffers,
            upload,
            download,
            bridge_closed,
            cancellation,
        } => {
            if let Some(flow) = flows
                .get_mut(&socket)
                .filter(|flow| Arc::ptr_eq(&flow.buffers, &buffers))
            {
                if flow.cancellation.is_cancelled() {
                    cancellation.cancel();
                } else {
                    flow.cancellation = cancellation;
                    flow.upload = Some(upload);
                    flow.download = Some(download);
                    flow.bridge_closed = Some(bridge_closed);
                }
            }
        }
        FlowEvent::Failed { socket, buffers } => {
            if let Some(flow) = flows
                .get(&socket)
                .filter(|flow| Arc::ptr_eq(&flow.buffers, &buffers))
            {
                flow.cancellation.cancel();
            }
        }
    }
}

fn drive_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    telemetry: &Telemetry,
    upload_pressure: &mut PressureCounter,
) {
    for (&handle, flow) in flows.iter_mut() {
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if flow.cancellation.is_cancelled() {
            socket.abort();
            continue;
        }

        if let Some(upload) = flow.upload.as_ref().filter(|_| socket.can_recv()) {
            match upload.try_reserve() {
                Ok(permit) => {
                    if let Ok(buffer) = socket.recv(|bytes| {
                        let length = bytes.len().min(flow.buffers.sizes.chunk);
                        (length, bytes[..length].to_vec())
                    }) {
                        permit.send(buffer);
                    }
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    // Leave bytes in the TCP receive buffer to shrink the advertised window.
                    upload_pressure.total += 1;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    telemetry.log(
                        "warning",
                        format_args!(
                        "[TUN TCP] flow {handle:?} closed: outbound upload receiver disconnected"
                    ),
                    );
                    flow.cancellation.cancel();
                    socket.abort();
                    continue;
                }
            }
        }

        if !socket.may_recv() {
            flow.upload.take();
        }
        if !socket.may_send() {
            flow.download.take();
            flow.pending_download.take();
        }

        if let Some(download) = flow.download.as_mut() {
            loop {
                if flow.pending_download.is_none() {
                    match download.try_recv() {
                        Ok(bytes) => flow.pending_download = Some((bytes, 0)),
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.download.take();
                            socket.close();
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
                if !socket.can_send() {
                    break;
                }
                let Some((bytes, offset)) = flow.pending_download.as_mut() else {
                    break;
                };
                match socket.send_slice(&bytes[*offset..]) {
                    Ok(written) => {
                        *offset += written;
                        if *offset == bytes.len() {
                            flow.pending_download.take();
                        }
                    }
                    Err(_) => {
                        flow.cancellation.cancel();
                        break;
                    }
                }
            }
        }
    }
}

fn reap_closed_flows(sockets: &mut SocketSet<'static>, flows: &mut HashMap<SocketHandle, TcpFlow>) {
    let closed = flows
        .keys()
        .copied()
        .filter(|handle| sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Closed)
        .collect::<Vec<_>>();
    for handle in closed {
        let _ = sockets.remove(handle);
        if let Some(mut flow) = flows.remove(&handle) {
            if let Some(bridge_closed) = flow.bridge_closed.take() {
                let _ = bridge_closed.send(());
            }
        }
    }
}

async fn run_device(
    mut device: Box<dyn TunPacketDevice>,
    incoming: mpsc::Sender<Packet>,
    mut outgoing: mpsc::Receiver<Packet>,
    stop: &CancellationToken,
    telemetry: &crate::telemetry::Telemetry,
) -> Result<()> {
    let mut buffer = vec![0; 65_535];
    match device.split_io() {
        Some((mut reader, mut writer)) => {
            let read = async {
                loop {
                    let length = reader(&mut buffer).await?;
                    enqueue_ingress(&incoming, &buffer[..length], telemetry);
                    tokio::task::consume_budget().await;
                }
            };
            let write = async {
                while let Some(packet) = outgoing.recv().await {
                    finish_write(
                        tokio::time::timeout(PACKET_WRITE_TIMEOUT, writer(&packet)).await,
                        telemetry,
                    )?;
                }
                Ok(())
            };
            tokio::select! {
                biased;
                _ = stop.cancelled() => Ok(()),
                result = write => result,
                result = read => result,
            }
        }
        None => loop {
            // Legacy devices expose exclusive access. Run their I/O outside
            // the stack, even when receive must wait for a send to finish.
            tokio::select! {
                biased;
                _ = stop.cancelled() => break Ok(()),
                Some(packet) = outgoing.recv() => {
                    let result = tokio::select! {
                        biased;
                        _ = stop.cancelled() => break Ok(()),
                        result = tokio::time::timeout(PACKET_WRITE_TIMEOUT, device.send_packet(&packet)) => result,
                    };
                    finish_write(result, telemetry)?;
                }
                result = device.recv_packet(&mut buffer) => {
                    let length = result?;
                    enqueue_ingress(&incoming, &buffer[..length], telemetry);
                }
            }
            tokio::task::consume_budget().await;
        },
    }
}

fn enqueue_ingress(
    incoming: &mpsc::Sender<Packet>,
    packet: &[u8],
    telemetry: &crate::telemetry::Telemetry,
) {
    if !packet.is_empty() {
        match incoming.try_reserve() {
            Ok(permit) => permit.send(Packet::copy_from(packet)),
            Err(mpsc::error::TrySendError::Full(_)) => telemetry.record_tun_ingress_drop(),
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

fn finish_write(
    result: std::result::Result<Result<()>, tokio::time::error::Elapsed>,
    telemetry: &crate::telemetry::Telemetry,
) -> Result<()> {
    match result {
        Ok(result) => result,
        Err(_) => {
            telemetry.record_tun_egress_drop("device send timed out", 1);
            Ok(())
        }
    }
}

fn socket_address(endpoint: IpEndpoint) -> SocketAddr {
    let ip = match endpoint.addr {
        smoltcp::wire::IpAddress::Ipv4(address) => IpAddr::V4(address),
        smoltcp::wire::IpAddress::Ipv6(address) => IpAddr::V6(address),
    };
    SocketAddr::new(ip, endpoint.port)
}

fn tcp_syn_endpoints(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let version = packet.first()? >> 4;
    let (source_ip, target_ip, tcp_offset) = match version {
        4 => {
            if packet.len() < 40 || packet[9] != 6 {
                return None;
            }
            let header_length = usize::from(packet[0] & 0x0f) * 4;
            if header_length < 20 || packet.len() < header_length + 20 {
                return None;
            }
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff;
            if fragment != 0 {
                return None;
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let target = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (IpAddr::V4(source), IpAddr::V4(target), header_length)
        }
        6 => {
            if packet.len() < 60 || packet[6] != 6 {
                return None;
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let target = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            (IpAddr::V6(source), IpAddr::V6(target), 40)
        }
        _ => return None,
    };
    let flags = packet[tcp_offset + 13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    let source_port = u16::from_be_bytes([packet[tcp_offset], packet[tcp_offset + 1]]);
    let target_port = u16::from_be_bytes([packet[tcp_offset + 2], packet[tcp_offset + 3]]);
    Some((
        SocketAddr::new(source_ip, source_port),
        SocketAddr::new(target_ip, target_port),
    ))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod buffer_tests {
    use super::*;

    #[test]
    fn buffer_budget_preserves_fast_windows_and_bounds_a_connection_storm() {
        let budget = TcpBufferBudget::new(512 * 1024);
        let mut flows = Vec::new();
        for slot in 1..=MAX_TCP_SESSIONS {
            let buffers = budget.reserve().unwrap();
            let window = buffers.sizes.window;
            match slot {
                1..=32 => assert_eq!(window, 512 * 1024),
                33 => assert_eq!(window, 128 * 1024),
                34..=128 => assert!(window <= 128 * 1024),
                _ => assert!((MIN_TCP_WINDOW..=64 * 1024).contains(&window)),
            }
            assert!(buffers.sizes.chunk <= BRIDGE_BUFFER_SIZE);
            flows.push(buffers);
        }
        let bytes: usize = flows.iter().map(|buffers| buffers.sizes.bytes()).sum();
        assert!(bytes <= TCP_BUFFER_BUDGET);
        assert!(budget.reserve().is_none());

        let flow = flows.pop().unwrap();
        let bridge = Arc::clone(&flow);
        drop(flow);
        assert!(budget.reserve().is_none());
        drop(bridge);
        assert!(budget.reserve().is_some());
        drop(flows);
        assert_eq!(budget.reserve().unwrap().sizes.window, 512 * 1024);
    }

    #[test]
    fn buffer_budget_handles_the_smallest_and_largest_configured_windows() {
        for configured_window in [1, 4 * 1024 * 1024] {
            let budget = TcpBufferBudget::new(configured_window);
            let flows: Vec<_> = (0..MAX_TCP_SESSIONS)
                .map(|_| budget.reserve().unwrap())
                .collect();
            assert_eq!(flows[0].sizes.window, configured_window);
            assert!(flows
                .iter()
                .all(|flow| flow.sizes.window <= configured_window));
            let bytes: usize = flows.iter().map(|flow| flow.sizes.bytes()).sum();
            assert!(bytes <= TCP_BUFFER_BUDGET);
        }
    }

    #[tokio::test]
    async fn bridge_download_splits_large_reads_into_bounded_frames() {
        let bytes = vec![42; 3 * BRIDGE_BUFFER_SIZE + 7];
        let sizes = TcpBufferSizes::new(512 * 1024);
        let (sender, mut frames) = mpsc::channel(1);
        let wake = Notify::new();
        let download = read_download(bytes.as_slice(), sender, &wake, sizes.chunk);
        let read = async {
            let mut received = Vec::new();
            while let Some(frame) = frames.recv().await {
                assert!(!frame.is_empty());
                assert!(frame.len() <= BRIDGE_BUFFER_SIZE);
                received.extend_from_slice(&frame);
            }
            assert_eq!(received, bytes);
        };
        let (result, ()) = tokio::join!(download, read);
        result.unwrap();
    }
}
