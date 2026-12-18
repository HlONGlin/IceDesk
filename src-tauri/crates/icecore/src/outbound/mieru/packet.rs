use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use rand::Rng;
use tokio::{
    io::{self as tokio_io, AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::mpsc,
    time::{self, Instant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::{
    append_suffix, open, patterned_nonce, seal, Metadata, MieruCipher, ACK, ACK_REPLY, CLOSE,
    CLOSE_REPLY, HEADER, NONCE, OPEN, OPEN_REPLY, RECEIVE, SEND, TAG, TUNNEL_IDLE_TTL,
};
use crate::outbound::udp::Relay;

const PAYLOAD: usize = 1024;
const WINDOW: usize = 256;
const ACK_BATCH: u32 = 8;
const ACK_DELAY: Duration = Duration::from_millis(5);
const RETRY_TICK: Duration = Duration::from_millis(25);
const RETRY: Duration = Duration::from_millis(300);
const KEEPALIVE: Duration = Duration::from_secs(10);

struct Routes {
    next_id: u32,
    accepting: bool,
    sessions: HashMap<u32, mpsc::Sender<(Metadata, Vec<u8>)>>,
    idle_since: Instant,
}

pub(super) struct Tunnel {
    relay: Arc<Relay>,
    cipher: MieruCipher,
    username: String,
    capacity: usize,
    routes: Mutex<Routes>,
    closed: CancellationToken,
    pattern: Arc<super::pattern::Pattern>,
    datagram_budget: usize,
    sent: std::sync::atomic::AtomicBool,
}

impl Tunnel {
    pub(super) fn new(
        relay: Relay,
        cipher: MieruCipher,
        username: String,
        capacity: usize,
        pattern: Arc<super::pattern::Pattern>,
        datagram_budget: usize,
    ) -> Arc<Self> {
        let relay = Arc::new(relay);
        let tunnel = Arc::new(Self {
            relay: relay.clone(),
            cipher: cipher.clone(),
            username,
            capacity,
            routes: Mutex::new(Routes {
                next_id: rand::rng().random_range(1..=u32::MAX / 2),
                accepting: true,
                sessions: HashMap::new(),
                idle_since: Instant::now(),
            }),
            closed: CancellationToken::new(),
            pattern,
            datagram_budget,
            sent: std::sync::atomic::AtomicBool::new(false),
        });
        let closed = tunnel.closed.clone();
        let weak = Arc::downgrade(&tunnel);
        tokio::spawn(async move {
            let mut wire = vec![0; super::udp::MAX_DATAGRAM];
            loop {
                let size = tokio::select! {
                    _ = closed.cancelled() => break,
                    result = relay.recv(&mut wire) => match result {
                        Ok(size) => size,
                        Err(_) => break,
                    },
                };
                if let Some((meta, data)) = decode(&cipher, &mut wire[..size]) {
                    let Some(tunnel) = weak.upgrade() else {
                        break;
                    };
                    if let Some(route) = tunnel.routes.lock().unwrap().sessions.get(&meta.session) {
                        let _ = route.try_send((meta, data));
                    };
                }
            }
            closed.cancel();
        });
        tunnel
    }

    pub(super) fn retire(&self) {
        self.routes.lock().unwrap().accepting = false;
    }

    pub(super) fn reusable_load(&self, now: Instant) -> Option<usize> {
        let routes = self.routes.lock().unwrap();
        let load = routes.sessions.len();
        (routes.accepting
            && !self.closed.is_cancelled()
            && routes.next_id != u32::MAX
            && (load != 0 || now.saturating_duration_since(routes.idle_since) < TUNNEL_IDLE_TTL))
            .then_some(load)
    }

    pub(super) fn open(self: &Arc<Self>, request: Vec<u8>) -> Option<BoxedStream> {
        let mut routes = self.routes.lock().unwrap();
        if self.closed.is_cancelled() || !routes.accepting || routes.sessions.len() >= self.capacity
        {
            return None;
        }
        let id = routes.next_id;
        routes.next_id = id.checked_add(1)?;
        let (send, recv) = mpsc::channel(512);
        routes.sessions.insert(id, send);
        let (client, worker) = tokio_io::duplex(512 * 1024);
        let session = PacketSession {
            tunnel: self.clone(),
            id,
            next_send: 0,
            next_recv: 0,
            pending: BTreeMap::new(),
            reorder: BTreeMap::new(),
            inbound: VecDeque::new(),
            inbound_offset: 0,
            remote_window: 1,
            peer_ack: 0,
            established: false,
            sent_window: WINDOW,
            reopen_until: None,
            last_ack: Instant::now(),
            ack_deadline: None,
            acked: 0,
        };
        tokio::spawn(async move {
            let _ = session.run(worker, recv, request).await;
        });
        Some(Box::new(client))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

struct Pending {
    kind: u8,
    payload: Vec<u8>,
    sent: Instant,
    attempts: u8,
}

struct PacketSession {
    tunnel: Arc<Tunnel>,
    id: u32,
    next_send: u32,
    next_recv: u32,
    pending: BTreeMap<u32, Pending>,
    reorder: BTreeMap<u32, Vec<u8>>,
    inbound: VecDeque<Vec<u8>>,
    inbound_offset: usize,
    remote_window: usize,
    peer_ack: u32,
    established: bool,
    sent_window: usize,
    reopen_until: Option<Instant>,
    last_ack: Instant,
    ack_deadline: Option<Instant>,
    acked: u32,
}

impl PacketSession {
    async fn run(
        mut self,
        worker: DuplexStream,
        mut packets: mpsc::Receiver<(Metadata, Vec<u8>)>,
        request: Vec<u8>,
    ) -> Result<()> {
        self.send(OPEN, request).await?;
        let (mut reader, mut writer) = tokio_io::split(worker);
        let mut tick = time::interval(RETRY_TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut input = [0; PAYLOAD];
        let budget = self.tunnel.datagram_budget - NONCE - HEADER - 2 * TAG;
        let max_payload = self
            .tunnel
            .pattern
            .low_entropy
            .map_or(PAYLOAD.min(budget), |config| {
                PAYLOAD.min(config.payload_budget(budget))
            });
        let closed = self.tunnel.closed.clone();
        let mut shutdown = false;
        loop {
            if shutdown && self.pending.is_empty() {
                self.emit(CLOSE, self.next_send, b"").await?;
                break;
            }
            let writable = !shutdown
                && self.established
                && self.pending.len() < self.remote_window.min(WINDOW);
            let front = self
                .inbound
                .front()
                .map_or(&[][..], |data| &data[self.inbound_offset..]);
            let ack = self.ack_deadline;
            let retry = !self.pending.is_empty() || self.reopen_until.is_some();
            let keepalive = self.last_ack + KEEPALIVE;
            tokio::select! {
                _ = closed.cancelled() => break,
                received = packets.recv() => {
                    let Some((meta, data)) = received else { break; };
                    if !self.receive(meta, data).await? { break; }
                }
                read = reader.read(&mut input[..max_payload]), if writable => {
                    let len = read?;
                    if len == 0 {
                        shutdown = true;
                    } else {
                        self.send(SEND, input[..len].to_vec()).await?;
                    }
                }
                written = writer.write(front), if !front.is_empty() => {
                    let len = written?;
                    if len == 0 { return Err(io::Error::from(io::ErrorKind::WriteZero).into()); }
                    self.inbound_offset += len;
                    if self.inbound_offset == self.inbound.front().unwrap().len() {
                        self.inbound.pop_front();
                        self.inbound_offset = 0;
                        self.drain_ordered()?;
                        if self.window_reopened(self.free_slots()) {
                            self.send_ack().await?;
                        }
                    }
                }
                _ = time::sleep_until(ack.unwrap_or(keepalive)), if ack.is_some() || self.established => self.send_ack().await?,
                _ = tick.tick(), if retry => self.retry().await?,
            }
        }
        for (index, data) in self.inbound.iter().enumerate() {
            let offset = if index == 0 { self.inbound_offset } else { 0 };
            writer.write_all(&data[offset..]).await?;
        }
        Ok(())
    }

    fn free_slots(&self) -> usize {
        // Mailbox packets are unacknowledged until processed here. They still
        // consume the peer's in-flight credit, and can be retried if dropped.
        WINDOW.saturating_sub(self.reorder.len() + self.inbound.len())
    }

    fn window_reopened(&self, window: usize) -> bool {
        (self.sent_window == 0 && window != 0)
            || (self.sent_window <= WINDOW / 4 && window >= WINDOW / 2)
    }

    async fn emit(&self, kind: u8, seq: u32, data: &[u8]) -> Result<()> {
        let mut meta = Metadata::new(kind, self.id, seq, self.next_recv, data.len());
        meta.window = self.free_slots() as u16;
        meta.prepare_data(&self.tunnel.pattern);
        let used = NONCE + HEADER + TAG + meta.body_len();
        if used > self.tunnel.datagram_budget {
            return Err(CoreError::Protocol(
                "Mieru packet exceeds configured MTU".into(),
            ));
        }
        meta.pad(&self.tunnel.pattern, self.tunnel.datagram_budget - used);
        let mut wire = Vec::with_capacity(used + meta.prefix + meta.suffix);
        let subsequent = self
            .tunnel
            .sent
            .swap(true, std::sync::atomic::Ordering::Relaxed);
        let nonce = patterned_nonce(&self.tunnel.username, &self.tunnel.pattern, subsequent);
        wire.extend_from_slice(&nonce);
        seal(&self.tunnel.cipher, &nonce, &meta.encode()?, &mut wire)?;
        if meta.prefix != 0 {
            append_suffix(&mut wire, meta.prefix);
        }
        if !data.is_empty() {
            meta.seal_body(&self.tunnel.cipher, &nonce, data, &mut wire)?;
        }
        if meta.suffix != 0 {
            append_suffix(&mut wire, meta.suffix);
        }
        self.tunnel.relay.send(&wire).await
    }

    async fn send(&mut self, kind: u8, payload: Vec<u8>) -> Result<()> {
        self.emit(kind, self.next_send, &payload).await?;
        self.pending.insert(
            self.next_send,
            Pending {
                kind,
                payload,
                sent: Instant::now(),
                attempts: 1,
            },
        );
        self.next_send = self.next_send.checked_add(1).ok_or(CoreError::Closed)?;
        Ok(())
    }

    async fn send_ack(&mut self) -> Result<()> {
        let window = self.free_slots();
        if self.window_reopened(window) {
            self.reopen_until = Some(Instant::now() + Duration::from_secs(2));
        }
        self.sent_window = window;
        self.last_ack = Instant::now();
        self.acked = self.next_recv;
        self.ack_deadline = None;
        self.emit(ACK, self.next_send.saturating_sub(1), b"").await
    }

    async fn retry(&mut self) -> Result<()> {
        let now = Instant::now();
        let mut retransmitted = 0;
        for (&seq, pending) in &self.pending {
            let delay = RETRY * u32::from(pending.attempts.min(5));
            if now.duration_since(pending.sent) < delay {
                continue;
            }
            if pending.attempts >= 15 {
                return Err(io::Error::from(io::ErrorKind::TimedOut).into());
            }
            self.emit(pending.kind, seq, &pending.payload).await?;
            retransmitted += 1;
            if retransmitted == 32 {
                break;
            }
        }
        for pending in self
            .pending
            .values_mut()
            .filter(|pending| {
                now.duration_since(pending.sent) >= RETRY * u32::from(pending.attempts.min(5))
            })
            .take(retransmitted)
        {
            pending.sent = now;
            pending.attempts += 1;
        }
        // Repeat the last window update so losing a zero-window recovery ACK
        // cannot stall both peers indefinitely.
        if let Some(deadline) = self.reopen_until {
            if now >= deadline {
                self.reopen_until = None;
            } else if now.duration_since(self.last_ack) >= Duration::from_millis(100) {
                self.send_ack().await?;
            }
        }
        Ok(())
    }

    async fn receive(&mut self, meta: Metadata, data: Vec<u8>) -> Result<bool> {
        match meta.kind {
            OPEN_REPLY if meta.seq == 0 => {
                self.pending.remove(&0);
                self.established = true;
                self.remote_window = self.remote_window.max(1);
            }
            RECEIVE | ACK_REPLY => {
                if (self.peer_ack..=self.next_send).contains(&meta.ack) {
                    self.peer_ack = meta.ack;
                    while self
                        .pending
                        .first_key_value()
                        .is_some_and(|(&seq, _)| seq < meta.ack && (self.established || seq != 0))
                    {
                        self.pending.pop_first();
                    }
                    self.remote_window = usize::from(meta.window);
                }
                if meta.kind == ACK_REPLY {
                    return Ok(true);
                }
            }
            CLOSE => {
                self.emit(CLOSE_REPLY, self.next_send, b"").await?;
                return Ok(false);
            }
            CLOSE_REPLY => return Ok(false),
            _ => return Ok(true),
        }
        let free_slots = self.free_slots();
        // Keep a slot available for the next in-order packet.
        if meta.seq >= self.next_recv
            && meta.seq - self.next_recv < WINDOW as u32
            && (free_slots > 1 || free_slots == 1 && meta.seq == self.next_recv)
        {
            self.reorder.entry(meta.seq).or_insert(data);
            self.drain_ordered()?;
        }
        // ACK gaps, duplicate packets and window exhaustion promptly. Batch in-order data.
        if meta.kind == OPEN_REPLY
            || meta.seq < self.acked
            || meta.seq >= self.next_recv
            || self.free_slots() == 0
            || self.next_recv - self.acked >= ACK_BATCH
        {
            self.send_ack().await?;
        } else {
            self.ack_deadline
                .get_or_insert_with(|| Instant::now() + ACK_DELAY);
        }
        Ok(true)
    }

    fn drain_ordered(&mut self) -> Result<()> {
        while let Some(data) = self.reorder.remove(&self.next_recv) {
            self.next_recv = self.next_recv.checked_add(1).ok_or(CoreError::Closed)?;
            // Incoming fragments already have distinct sequence numbers and
            // can be exposed in order as a byte stream.
            if !data.is_empty() {
                self.inbound.push_back(data);
            }
        }
        Ok(())
    }
}

impl Drop for PacketSession {
    fn drop(&mut self) {
        let mut routes = self.tunnel.routes.lock().unwrap();
        if routes.sessions.remove(&self.id).is_some() && routes.sessions.is_empty() {
            routes.idle_since = Instant::now();
        }
    }
}

fn decode(cipher: &MieruCipher, wire: &mut [u8]) -> Option<(Metadata, Vec<u8>)> {
    let (header, body) = wire.split_at_mut_checked(NONCE + HEADER + TAG)?;
    let (nonce, header) = header.split_at_mut(NONCE);
    let nonce = (&*nonce).try_into().ok()?;
    open(cipher, nonce, header).ok()?;
    let meta = Metadata::decode(header).ok()?;
    if body.len() != meta.body_len() {
        return None;
    }
    let mut payload = Vec::new();
    if meta.len != 0 {
        let ciphertext = &mut body[meta.prefix..];
        let len = meta.open_body(cipher, nonce, ciphertext).ok()?;
        payload.extend_from_slice(&ciphertext[..len]);
    }
    Some((meta, payload))
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::{
        config::OutboundConfig, outbound::OutboundRegistry, traits::OutboundResolver,
        types::TargetAddr,
    };
    use sha2::{Digest, Sha256};
    use tokio::net::UdpSocket;

    async fn receive(
        socket: &UdpSocket,
        cipher: &MieruCipher,
    ) -> (Metadata, Vec<u8>, std::net::SocketAddr) {
        let mut wire = [0; 2048];
        let (len, peer) = socket.recv_from(&mut wire).await.unwrap();
        let (meta, data) = decode(cipher, &mut wire[..len]).unwrap();
        (meta, data, peer)
    }

    async fn respond(
        socket: &UdpSocket,
        cipher: &MieruCipher,
        peer: std::net::SocketAddr,
        meta: Metadata,
        data: &[u8],
    ) {
        let nonce = super::super::fresh_nonce("alice");
        let mut wire = nonce.to_vec();
        seal(cipher, &nonce, &meta.encode().unwrap(), &mut wire).unwrap();
        if !data.is_empty() {
            meta.seal_body(cipher, &nonce, data, &mut wire).unwrap();
        }
        socket.send_to(&wire, peer).await.unwrap();
    }

    fn peer_meta(kind: u8, id: u32, seq: u32, ack: u32, len: usize) -> Metadata {
        let mut meta = Metadata::new(kind, id, seq, ack, len);
        meta.window = WINDOW as u16;
        meta
    }

    #[tokio::test]
    async fn udp_low_entropy_frames_fit_the_datagram_budget() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        time::timeout(Duration::from_secs(5), async {
            for mode in 1..=4 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target = TargetAddr::Ip(socket.local_addr().unwrap());
                let endpoint = super::super::Endpoint {
                    target: target.clone(),
                    dialer: None,
                    interface: None,
                    dns: None,
                };
                let key = super::super::cipher_at(&[0x42; 32], super::super::unix_time().unwrap());
                let message = [0x32, 4, 0x08, mode, 0x10, 48];
                let traffic = Arc::new(
                    super::super::pattern::Pattern::parse(Some(&STANDARD.encode(message))).unwrap(),
                );
                let tunnel = Tunnel::new(
                    Relay::connect(&endpoint, &target).await.unwrap(),
                    key.clone(),
                    "alice".into(),
                    1,
                    traffic.clone(),
                    900,
                );
                let mut client = tunnel.open(b"open".to_vec()).unwrap();
                let (request, payload, peer) = receive(&socket, &key).await;
                assert_eq!(payload, b"open");
                let id = request.session;
                respond(
                    &socket,
                    &key,
                    peer,
                    Metadata::new(OPEN_REPLY, id, 0, 1, 0),
                    b"",
                )
                .await;
                let input = [0x55; PAYLOAD];
                client.write_all(&input).await.unwrap();
                let mut echoed = 0;
                let mut response_seq = 1;
                while echoed < input.len() {
                    let mut wire = [0; 2048];
                    let (len, _) = socket.recv_from(&mut wire).await.unwrap();
                    assert!(len <= 900);
                    let (meta, bytes) = decode(&key, &mut wire[..len]).unwrap();
                    if meta.kind == SEND && meta.seq == response_seq {
                        assert!(meta.low_entropy.is_some());
                        let mut reply =
                            peer_meta(RECEIVE, id, response_seq, meta.seq + 1, bytes.len());
                        reply.prepare_data(&traffic);
                        respond(&socket, &key, peer, reply, &bytes).await;
                        echoed += bytes.len();
                        response_seq += 1;
                    }
                }
                let mut output = [0; PAYLOAD];
                client.read_exact(&mut output).await.unwrap();
                assert_eq!(output, input);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_shares_one_socket_for_multiple_session_ids() {
        time::timeout(Duration::from_secs(8), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = TargetAddr::Ip(socket.local_addr().unwrap());
            let endpoint = super::super::Endpoint {
                target: target.clone(),
                dialer: None,
                interface: None,
                dns: None,
            };
            let cipher = super::super::cipher_at(&[0x42; 32], super::super::unix_time().unwrap());
            let tunnel = Tunnel::new(
                Relay::connect(&endpoint, &target).await.unwrap(),
                cipher.clone(),
                "alice".into(),
                2,
                Arc::default(),
                1200,
            );
            let mut first = tunnel.open(b"first".to_vec()).unwrap();
            let mut second = tunnel.open(b"second".to_vec()).unwrap();
            assert!(tunnel.open(Vec::new()).is_none());
            let mut source = None;
            let mut ids = Vec::new();
            for _ in 0..2 {
                let (meta, request, peer) = receive(&socket, &cipher).await;
                assert_eq!(meta.kind, OPEN);
                if let Some(expected) = source {
                    assert_eq!(peer, expected);
                }
                source = Some(peer);
                ids.push(meta.session);
                respond(
                    &socket,
                    &cipher,
                    peer,
                    Metadata::new(OPEN_REPLY, meta.session, 0, 1, request.len()),
                    &request,
                )
                .await;
            }
            assert_ne!(ids[0], ids[1]);
            let mut first_reply = [0; 5];
            let mut second_reply = [0; 6];
            first.read_exact(&mut first_reply).await.unwrap();
            second.read_exact(&mut second_reply).await.unwrap();
            assert_eq!(&first_reply, b"first");
            assert_eq!(&second_reply, b"second");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_bursts_past_the_old_window_and_acks_after_a_gap_is_filled() {
        time::timeout(Duration::from_secs(5), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = TargetAddr::Ip(socket.local_addr().unwrap());
            let endpoint = super::super::Endpoint {
                target: target.clone(),
                dialer: None,
                interface: None,
                dns: None,
            };
            let key = super::super::cipher_at(&[0x42; 32], super::super::unix_time().unwrap());
            let tunnel = Tunnel::new(
                Relay::connect(&endpoint, &target).await.unwrap(),
                key.clone(),
                "alice".into(),
                1,
                Arc::default(),
                1200,
            );
            let mut client = tunnel.open(b"open".to_vec()).unwrap();
            let (open, _, peer) = receive(&socket, &key).await;
            let id = open.session;
            respond(
                &socket,
                &key,
                peer,
                Metadata::new(OPEN_REPLY, id, 0, 1, 0),
                b"",
            )
            .await;
            let (initial_ack, _, _) = receive(&socket, &key).await;
            assert_eq!(initial_ack.kind, ACK);
            assert_eq!(usize::from(initial_ack.window), WINDOW);
            let credit = peer_meta(ACK_REPLY, id, 0, 1, 0);
            respond(&socket, &key, peer, credit, b"").await;

            let input = vec![0x77; 40 * PAYLOAD];
            client.write_all(&input).await.unwrap();
            let mut received = BTreeMap::new();
            while received.len() < 40 {
                let (packet, data, _) = receive(&socket, &key).await;
                if packet.kind == SEND {
                    received.insert(packet.seq, data);
                }
            }
            assert_eq!(received.into_values().flatten().collect::<Vec<_>>(), input);

            respond(
                &socket,
                &key,
                peer,
                Metadata::new(RECEIVE, id, 2, 41, 1),
                b"b",
            )
            .await;
            loop {
                let (message, _, _) = receive(&socket, &key).await;
                if message.kind == ACK && message.ack == 1 {
                    break;
                }
            }
            respond(
                &socket,
                &key,
                peer,
                Metadata::new(RECEIVE, id, 1, 41, 1),
                b"a",
            )
            .await;
            let mut output = [0; 2];
            client.read_exact(&mut output).await.unwrap();
            assert_eq!(&output, b"ab");
            loop {
                let (message, _, _) = receive(&socket, &key).await;
                if message.kind == ACK && message.ack == 3 {
                    break;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_retries_lost_open_reorders_data_and_relays_socks_datagrams() {
        time::timeout(Duration::from_secs(8), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = socket.local_addr().unwrap().port();
            let registry = OutboundRegistry::from_configs(&[
                OutboundConfig::Direct {
                    name: "direct".into(),
                },
                OutboundConfig::Mieru {
                    mtu: None,
                    name: "mieru".into(),
                    server: "127.0.0.1".into(),
                    port,
                    port_range: None,
                    transport: "UDP".into(),
                    username: "alice".into(),
                    password: "secret".into(),
                    multiplexing: None,
                    handshake_mode: None,
                    traffic_pattern: None,
                    dialer_proxy: Some("direct".into()),
                },
            ])
            .unwrap();
            let server = tokio::spawn(async move {
                let cipher = super::super::cipher_at(
                    &Sha256::digest(b"secret\0alice").into(),
                    super::super::unix_time().unwrap(),
                );
                let (first, request, _) = receive(&socket, &cipher).await;
                assert_eq!(first.kind, OPEN);
                assert_eq!(request, b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00");
                let (second, retry, peer) = receive(&socket, &cipher).await;
                assert_eq!(second.kind, OPEN);
                assert_eq!(second.session, first.session);
                assert_eq!(retry, request);
                let id = first.session;
                for (kind, seq, data) in [
                    (
                        RECEIVE,
                        1,
                        b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00".as_slice(),
                    ),
                    (OPEN_REPLY, 0, b"".as_slice()),
                ] {
                    respond(
                        &socket,
                        &cipher,
                        peer,
                        peer_meta(kind, id, seq, 1, data.len()),
                        data,
                    )
                    .await;
                }
                let mut frame = Vec::new();
                let mut ack = 1;
                while frame.last() != Some(&0xff) {
                    let (meta, data, _) = receive(&socket, &cipher).await;
                    if meta.kind == SEND && meta.seq == ack {
                        frame.extend_from_slice(&data);
                        ack += 1;
                        respond(
                            &socket,
                            &cipher,
                            peer,
                            peer_meta(ACK_REPLY, id, 1, ack, 0),
                            b"",
                        )
                        .await;
                    }
                }
                assert_eq!(
                    &frame[..],
                    b"\x00\x00\x0e\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35ping\xff"
                );
                let (first, second) = frame.split_at(7);
                for (seq, chunk) in [(3, second), (2, first)] {
                    respond(
                        &socket,
                        &cipher,
                        peer,
                        peer_meta(RECEIVE, id, seq, ack, chunk.len()),
                        chunk,
                    )
                    .await;
                }
                loop {
                    let (meta, _, _) = receive(&socket, &cipher).await;
                    if meta.kind == CLOSE {
                        break;
                    }
                }
            });
            let socket = registry.resolve("mieru").unwrap().dial_udp().await.unwrap();
            let target = TargetAddr::Ip(([127, 0, 0, 1], 53).into());
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
            let mut output = [0; 8];
            assert_eq!(socket.recv_from(&mut output).await.unwrap(), (4, target));
            assert_eq!(&output[..4], b"ping");
            drop(socket);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}
