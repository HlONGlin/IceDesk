mod low_entropy;
mod multiplex;
mod packet;
mod pattern;
#[cfg(all(test, feature = "full"))]
mod tests;

use std::{
    collections::BTreeMap,
    io,
    num::NonZeroU32,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Buf;
use rand::Rng;
use ring::{
    aead::{Aad, LessSafeKey, Nonce as AeadNonce, Tag, UnboundKey, CHACHA20_POLY1305},
    pbkdf2,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{oneshot, watch},
    time::{timeout, Instant},
};

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    udp::{self, FramedSocket, Framing},
    Endpoint,
};

const OPEN: u8 = 2;
const OPEN_REPLY: u8 = 3;
const CLOSE: u8 = 4;
const CLOSE_REPLY: u8 = 5;
const SEND: u8 = 6;
const RECEIVE: u8 = 7;
const SEND_LOW_ENTROPY: u8 = 10;
const RECEIVE_LOW_ENTROPY: u8 = 11;
const ACK: u8 = 8;
const ACK_REPLY: u8 = 9;
const HEADER: usize = 32;
const TAG: usize = 16;
const NONCE: usize = 24;
const CHUNK: usize = 32768;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TUNNELS: usize = 64;
const UDP_TUNNELS: usize = 16;
const INITIAL_TCP_TUNNELS: usize = 6;
const TUNNEL_IDLE_TTL: Duration = Duration::from_secs(45);

pub(super) struct Mieru {
    pattern: Arc<pattern::Pattern>,
    endpoint: Endpoint,
    ports: (u16, u16),
    username: String,
    password: [u8; 32],
    packet: bool,
    udp_budget: usize,
    sessions: usize,
    greeting: Option<bool>,
    pool: Mutex<TunnelPool>,
    opening: AtomicUsize,
}

#[derive(Default)]
struct TunnelPool {
    tunnels: Vec<(Arc<Tunnel>, bool)>,
    greeting: Option<bool>,
    pending: BTreeMap<u64, PendingTunnel>,
    next_dial: u64,
}

type GreetingResult = Option<Result<()>>;

struct Opening<'a>(&'a AtomicUsize);

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Session {
    tunnel: Arc<Tunnel>,
    stream: BoxedStream,
    greeting: bool,
}

struct Waiter {
    request: Vec<u8>,
    ready: oneshot::Sender<Result<Session>>,
}

struct PendingTunnel {
    waiters: Vec<Waiter>,
    probe: Option<watch::Sender<GreetingResult>>,
}

enum Allocation<'a> {
    Reuse(Session),
    Dial(Dial<'a>, Option<bool>),
    Wait(oneshot::Receiver<Result<Session>>),
    AwaitGreeting(watch::Receiver<GreetingResult>),
}

struct Dial<'a> {
    outbound: &'a Mieru,
    id: Option<u64>,
}

impl Dial<'_> {
    fn complete(mut self, result: &Result<Session>) {
        let mut pool = self.outbound.pool.lock().unwrap();
        let pending = pool.pending.remove(&self.id.take().unwrap()).unwrap();
        match result {
            Ok(session) => {
                if pending.probe.is_some() {
                    pool.greeting = Some(session.greeting);
                }
                // Open reservations before publishing the tunnel to new callers.
                for waiter in pending.waiters {
                    if !waiter.ready.is_closed() {
                        let result = session
                            .tunnel
                            .session(&waiter.request, session.greeting)
                            .ok_or(CoreError::Closed);
                        let _ = waiter.ready.send(result);
                    }
                }
                if self.outbound.sessions > 1 {
                    let now = Instant::now();
                    pool.tunnels
                        .retain(|(tunnel, _)| tunnel.reusable_load(now).is_some());
                    if pool.tunnels.len() < self.outbound.cache_limit()
                        && session.tunnel.reusable_load(now).is_some()
                    {
                        pool.tunnels
                            .push((session.tunnel.clone(), session.greeting));
                    }
                }
                if let Some(probe) = pending.probe {
                    probe.send_replace(Some(Ok(())));
                }
            }
            Err(error) => {
                for waiter in pending.waiters {
                    let _ = waiter.ready.send(Err(copy_dial_error(error)));
                }
                if let Some(probe) = pending.probe {
                    probe.send_replace(Some(Err(copy_dial_error(error))));
                }
            }
        }
    }
}

impl Drop for Dial<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            // Cancelled leaders release their reservations and wake all waiters.
            self.outbound.pool.lock().unwrap().pending.remove(&id);
        }
    }
}

fn copy_dial_error(error: &CoreError) -> CoreError {
    match error {
        CoreError::Io(error) => error
            .raw_os_error()
            .map_or_else(
                || io::Error::new(error.kind(), error.to_string()),
                io::Error::from_raw_os_error,
            )
            .into(),
        CoreError::InvalidAddress(message) => CoreError::InvalidAddress(message.clone()),
        CoreError::InvalidConfig(message) => CoreError::InvalidConfig(message.clone()),
        CoreError::Unsupported(message) => CoreError::Unsupported(message.clone()),
        CoreError::Protocol(message) => CoreError::Protocol(message.clone()),
        CoreError::Tls(message) => CoreError::Tls(message.clone()),
        CoreError::Tun(message) => CoreError::Tun(message.clone()),
        CoreError::OutboundNotFound(name) => CoreError::OutboundNotFound(name.clone()),
        CoreError::AuthFailed => CoreError::AuthFailed,
        CoreError::Rejected => CoreError::Rejected,
        CoreError::Closed => CoreError::Closed,
    }
}

enum Tunnel {
    Tcp(Arc<multiplex::Tunnel>),
    Udp(Arc<packet::Tunnel>),
}

impl Tunnel {
    fn retire(&self) {
        match self {
            Self::Tcp(tunnel) => tunnel.retire(),
            Self::Udp(tunnel) => tunnel.retire(),
        }
    }

    fn reusable_load(&self, now: Instant) -> Option<usize> {
        match self {
            Self::Tcp(tunnel) => tunnel.reusable_load(now),
            Self::Udp(tunnel) => tunnel.reusable_load(now),
        }
    }

    fn open(&self, request: Vec<u8>) -> Option<BoxedStream> {
        let stream = match self {
            Self::Tcp(tunnel) => tunnel.open(request),
            Self::Udp(tunnel) => tunnel.open(request),
        }?;
        Some(Box::new(Stream {
            stream,
            write_closed: false,
        }))
    }

    fn session(self: &Arc<Self>, request: &[u8], greeting: bool) -> Option<Session> {
        Some(Session {
            tunnel: self.clone(),
            stream: self.open(Mieru::initial(request, greeting))?,
            greeting,
        })
    }
}

struct Stream {
    stream: BoxedStream,
    write_closed: bool,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The Mieru CLOSE command tears down the entire session. Keep the
        // local pipe open until drop so the receive direction can finish.
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        self.write_closed = true;
        Poll::Ready(Ok(()))
    }
}

impl Mieru {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Mieru {
            port,
            port_range,
            transport,
            username,
            password,
            multiplexing,
            handshake_mode,
            traffic_pattern,
            mtu,
            ..
        } = config
        else {
            unreachable!("Mieru configuration")
        };
        let ports = match port_range.as_deref().filter(|range| !range.is_empty()) {
            None if *port > 0 => (*port, *port),
            Some(range) => range
                .split_once('-')
                .and_then(|(first, last)| {
                    Some((first.parse::<u16>().ok()?, last.parse::<u16>().ok()?))
                })
                .filter(|(first, last)| {
                    *first > 0 && first <= last && (*port == 0 || (*first..=*last).contains(port))
                })
                .ok_or_else(|| CoreError::InvalidConfig("invalid Mieru port range".into()))?,
            _ => {
                return Err(CoreError::InvalidConfig(
                    "Mieru requires either a port or a port range".into(),
                ))
            }
        };
        let packet = match transport.to_ascii_lowercase().as_str() {
            "" | "tcp" => false,
            "udp" => true,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "Mieru transport {transport:?}"
                )))
            }
        };
        let udp_budget = match *mtu {
            None | Some(0) => 1200,
            Some(mtu @ 576..=9000) => usize::from(mtu) - 48,
            _ => {
                return Err(CoreError::InvalidConfig(
                    "Mieru MTU must be 576 through 9000".into(),
                ))
            }
        };
        let sessions = match multiplexing.as_deref().unwrap_or_default() {
            "MULTIPLEXING_OFF" => 1,
            "MULTIPLEXING_LOW" => 2,
            "" | "MULTIPLEXING_DEFAULT" => 4,
            "MULTIPLEXING_MIDDLE" => 8,
            "MULTIPLEXING_HIGH" => 16,
            level => {
                return Err(CoreError::Unsupported(format!(
                    "Mieru multiplexing {level:?}"
                )))
            }
        };
        let greeting = match handshake_mode.as_deref().unwrap_or_default() {
            "" => None,
            "HANDSHAKE_NO_WAIT" => Some(false),
            "HANDSHAKE_STANDARD" => Some(true),
            mode => {
                return Err(CoreError::Unsupported(format!(
                    "Mieru handshake mode {mode:?}"
                )))
            }
        };
        if username.is_empty() || username.len() > 64 || password.is_empty() {
            return Err(CoreError::InvalidConfig("invalid Mieru credentials".into()));
        }
        let mut hash = Sha256::new();
        hash.update(password);
        hash.update([0]);
        hash.update(username);
        Ok(Self {
            endpoint,
            ports,
            username: username.clone(),
            password: hash.finalize().into(),
            packet,
            udp_budget,
            sessions,
            greeting,
            pattern: Arc::new(pattern::Pattern::parse(traffic_pattern.as_deref())?),
            pool: Mutex::default(),
            opening: AtomicUsize::new(0),
        })
    }

    async fn open(&self, command: u8, target: &TargetAddr) -> Result<BoxedStream> {
        let mut request = vec![5, command, 0];
        append_socks_target(&mut request, target)?;
        self.opening.fetch_add(1, Ordering::Relaxed);
        let _opening = Opening(&self.opening);
        let mut retried = false;
        loop {
            let (session, reused) = match self.allocate(&request, Instant::now()) {
                Allocation::Reuse(session) => (session, true),
                Allocation::Wait(ready) => (ready.await.map_err(|_| CoreError::Closed)??, true),
                Allocation::AwaitGreeting(mut probe) => {
                    probe.changed().await.map_err(|_| CoreError::Closed)?;
                    if let Some(Err(error)) = &*probe.borrow() {
                        return Err(copy_dial_error(error));
                    }
                    continue;
                }
                Allocation::Dial(dial, Some(greeting)) => {
                    let result = self.connect_session(&request, greeting).await;
                    dial.complete(&result);
                    (result?, false)
                }
                Allocation::Dial(dial, None) => {
                    let result = self.probe_greeting(&request).await;
                    dial.complete(&result);
                    return result.map(|session| session.stream);
                }
            };
            let result = Self::handshake(session.stream, &request, session.greeting).await;
            if result.as_ref().is_err_and(Self::retryable) {
                // Keep existing sessions alive while preventing new ones from opening.
                session.tunnel.retire();
                self.pool
                    .lock()
                    .unwrap()
                    .tunnels
                    .retain(|(current, _)| !Arc::ptr_eq(current, &session.tunnel));
                if reused && !retried {
                    retried = true;
                    continue;
                }
            }
            return result;
        }
    }

    async fn connect_session(&self, request: &[u8], greeting: bool) -> Result<Session> {
        Arc::new(self.new_tunnel().await?)
            .session(request, greeting)
            .ok_or(CoreError::Closed)
    }

    async fn probe_greeting(&self, request: &[u8]) -> Result<Session> {
        let mut session = self.connect_session(request, false).await?;
        match Self::handshake(session.stream, request, false).await {
            Ok(stream) => {
                session.stream = stream;
                Ok(session)
            }
            Err(error) if Self::retryable(&error) => {
                let mut session = self.connect_session(request, true).await?;
                session.stream = Self::handshake(session.stream, request, true).await?;
                Ok(session)
            }
            Err(error) => Err(error),
        }
    }

    fn cache_limit(&self) -> usize {
        if self.packet {
            UDP_TUNNELS
        } else {
            TCP_TUNNELS
        }
    }

    fn allocate(&self, request: &[u8], now: Instant) -> Allocation<'_> {
        let mut pool = self.pool.lock().unwrap();
        let greeting = self.greeting.or(pool.greeting);
        pool.tunnels
            .retain(|(tunnel, _)| tunnel.reusable_load(now).is_some());
        // Spread sequential opens, and pack concurrent opens into available capacity.
        let spread = pool.pending.is_empty()
            && self.opening.load(Ordering::Relaxed) == 1
            && !self.packet
            && self.sessions > 2
            && pool.tunnels.len() < INITIAL_TCP_TUNNELS;
        while let Some((load, index, tunnel, greeting)) = pool
            .tunnels
            .iter()
            .enumerate()
            .filter_map(|(index, (tunnel, greeting))| {
                tunnel
                    .reusable_load(now)
                    .map(|load| (load, index, tunnel, *greeting))
            })
            .min_by_key(|(load, _, _, _)| *load)
        {
            if load >= self.sessions || (spread && load != 0) {
                break;
            }
            if let Some(session) = tunnel.session(request, greeting) {
                return Allocation::Reuse(session);
            }
            pool.tunnels.swap_remove(index);
        }
        for pending in pool.pending.values_mut() {
            pending.waiters.retain(|waiter| !waiter.ready.is_closed());
            if pending.waiters.len() + 1 < self.sessions {
                let (ready, session) = oneshot::channel();
                pending.waiters.push(Waiter {
                    request: request.to_vec(),
                    ready,
                });
                return Allocation::Wait(session);
            }
            if let Some(probe) = &pending.probe {
                return Allocation::AwaitGreeting(probe.subscribe());
            }
        }
        // The cache limit controls retention. Pending reservations also work on uncached tunnels.
        let id = pool.next_dial;
        pool.next_dial = id.wrapping_add(1);
        pool.pending.insert(
            id,
            PendingTunnel {
                waiters: Vec::new(),
                probe: greeting.is_none().then(|| watch::channel(None).0),
            },
        );
        Allocation::Dial(
            Dial {
                outbound: self,
                id: Some(id),
            },
            greeting,
        )
    }

    fn initial(request: &[u8], greet: bool) -> Vec<u8> {
        if greet {
            vec![5, 1, 0]
        } else {
            request.to_vec()
        }
    }

    fn retryable(error: &CoreError) -> bool {
        matches!(error, CoreError::Closed)
            || matches!(error, CoreError::Io(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::NotConnected))
    }

    async fn new_tunnel(&self) -> Result<Tunnel> {
        let port = rand::rng().random_range(self.ports.0..=self.ports.1);
        let mut endpoint = self.endpoint.clone();
        match &mut endpoint.target {
            TargetAddr::Ip(addr) => addr.set_port(port),
            TargetAddr::Domain(_, current) => *current = port,
        }
        let cipher = cipher_at(&self.password, unix_time()?);
        if self.packet {
            let relay = udp::Relay::connect(&endpoint, &endpoint.target).await?;
            Ok(Tunnel::Udp(packet::Tunnel::new(
                relay,
                cipher,
                self.username.clone(),
                self.sessions,
                self.pattern.clone(),
                self.udp_budget,
            )))
        } else {
            let socket = endpoint.connect().await?;
            Ok(Tunnel::Tcp(multiplex::Tunnel::new(
                socket,
                cipher,
                self.username.clone(),
                self.sessions,
                self.pattern.clone(),
            )))
        }
    }

    async fn handshake(
        mut stream: BoxedStream,
        request: &[u8],
        greet: bool,
    ) -> Result<BoxedStream> {
        timeout(HANDSHAKE_TIMEOUT, async {
            if greet {
                let mut method = [0; 2];
                stream.read_exact(&mut method).await?;
                if method != [5, 0] {
                    return Err(CoreError::AuthFailed);
                }
                stream.write_all(request).await?;
                stream.flush().await?;
            }
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await?;
            if reply[0] != 5 || reply[2] != 0 || reply[1] != 0 {
                return Err(CoreError::Protocol(format!(
                    "Mieru SOCKS reply {reply:02x?}"
                )));
            }
            udp::read_socks_target(&mut stream, reply[3]).await?;
            Ok::<_, CoreError>(())
        })
        .await
        .map_err(io::Error::from)??;
        Ok(stream)
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        self.open(1, target).await
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let target = TargetAddr::Ip(([0, 0, 0, 0], 0).into());
        let stream = self.open(3, &target).await?;
        Ok(Box::new(FramedSocket::new(stream, Framing::Mieru)))
    }
}

fn unix_time() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

#[derive(Clone)]
pub(super) struct MieruCipher {
    key: [u8; 32],
}

impl MieruCipher {
    fn subkey(&self, prefix: &[u8; 16]) -> LessSafeKey {
        let derived = hchacha20(&self.key, prefix);
        LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &derived).expect("32-byte ChaCha20-Poly1305 key"),
        )
    }
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut s = [0u32; 16];
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

#[inline(always)]
fn ietf_nonce(nonce: &[u8; NONCE]) -> AeadNonce {
    let mut raw = [0u8; 12];
    raw[4..12].copy_from_slice(&nonce[16..24]);
    AeadNonce::assume_unique_for_key(raw)
}

fn cipher_at(password: &[u8; 32], time: u64) -> MieruCipher {
    let rounded = (time + 60) / 120 * 120;
    let salt = Sha256::digest(rounded.to_be_bytes());
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(64).unwrap(),
        &salt,
        password,
        &mut key,
    );
    MieruCipher { key }
}

#[cfg(all(test, feature = "full"))]
fn fresh_nonce(username: &str) -> [u8; NONCE] {
    patterned_nonce(username, &pattern::Pattern::default(), false)
}

fn patterned_nonce(
    username: &str,
    pattern: &pattern::Pattern,
    subsequent_udp: bool,
) -> [u8; NONCE] {
    let mut nonce = rand::random::<[u8; NONCE]>();
    // Upstream Mieru v3 populates the first 8 nonce bytes with printable ASCII
    // (0x21..=0x7E) to satisfy anti-DPI/relay printable-prefix checks.
    pattern.rewrite_nonce(&mut nonce, subsequent_udp);
    let mut hash = Sha256::new();
    hash.update(username);
    hash.update(&nonce[..16]);
    nonce[20..].copy_from_slice(&hash.finalize()[..4]);
    nonce
}

fn advance_nonce(nonce: &mut [u8; NONCE]) -> io::Result<()> {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Ok(());
        }
    }
    Err(invalid("Mieru nonce exhausted"))
}

fn append_suffix(wire: &mut Vec<u8>, len: usize) {
    let start = wire.len();
    wire.resize(start + len, 0);
    rand::rng().fill(&mut wire[start..]);
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn seal_with_key(
    key: &LessSafeKey,
    nonce: &[u8; NONCE],
    plain: &[u8],
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    let start = wire.len();
    wire.extend_from_slice(plain);
    let tag = key
        .seal_in_place_separate_tag(ietf_nonce(nonce), Aad::empty(), &mut wire[start..])
        .map_err(|_| invalid("Mieru encryption failed"))?;
    wire.extend_from_slice(tag.as_ref());
    Ok(())
}

fn open_with_key(key: &LessSafeKey, nonce: &[u8; NONCE], wire: &mut [u8]) -> io::Result<()> {
    let split = wire.len() - TAG;
    let (body, tag_bytes) = wire.split_at_mut(split);
    let tag = Tag::from(<[u8; TAG]>::try_from(&*tag_bytes).unwrap());
    key.open_in_place_separate_tag(ietf_nonce(nonce), Aad::empty(), tag, body, 0..)
        .map_err(|_| invalid("Mieru authentication failed"))?;
    Ok(())
}

fn seal(
    cipher: &MieruCipher,
    nonce: &[u8; NONCE],
    plain: &[u8],
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    let prefix: &[u8; 16] = nonce[..16].try_into().unwrap();
    let key = cipher.subkey(prefix);
    seal_with_key(&key, nonce, plain, wire)
}

fn open(cipher: &MieruCipher, nonce: &[u8; NONCE], wire: &mut [u8]) -> io::Result<()> {
    let prefix: &[u8; 16] = nonce[..16].try_into().unwrap();
    let key = cipher.subkey(prefix);
    open_with_key(&key, nonce, wire)
}

#[derive(Clone, Copy)]
struct Metadata {
    kind: u8,
    session: u32,
    seq: u32,
    ack: u32,
    window: u16,
    fragment: u8,
    len: usize,
    prefix: usize,
    suffix: usize,
    low_entropy: Option<low_entropy::Layout>,
}

impl Metadata {
    fn new(kind: u8, session: u32, seq: u32, ack: u32, len: usize) -> Self {
        Self {
            kind,
            session,
            seq,
            ack,
            window: 0,
            fragment: 0,
            len,
            prefix: 0,
            suffix: 0,
            low_entropy: None,
        }
    }

    fn encode(self) -> io::Result<[u8; HEADER]> {
        let mut meta = [0; HEADER];
        meta[0] = self.kind;
        meta[2..6].copy_from_slice(&((unix_time()? / 60) as u32).to_be_bytes());
        meta[6..10].copy_from_slice(&self.session.to_be_bytes());
        meta[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if self.kind <= CLOSE_REPLY {
            meta[15..17].copy_from_slice(&(self.len as u16).to_be_bytes());
            meta[17] = self.suffix as u8;
        } else {
            meta[14..18].copy_from_slice(&self.ack.to_be_bytes());
            meta[18..20].copy_from_slice(&self.window.to_be_bytes());
            meta[20] = self.fragment;
            meta[21] = self.prefix as u8;
            meta[22..24].copy_from_slice(&(self.len as u16).to_be_bytes());
            meta[24] = self.suffix as u8;
        }
        if let Some(layout) = self.low_entropy {
            meta[0] = if self.kind == SEND {
                SEND_LOW_ENTROPY
            } else {
                RECEIVE_LOW_ENTROPY
            };
            layout.encode(&mut meta);
        }
        Ok(meta)
    }

    fn pad(&mut self, pattern: &pattern::Pattern, budget: usize) {
        (self.prefix, self.suffix) = pattern.padding(self.len, self.kind <= CLOSE_REPLY, budget);
    }

    fn decode(wire: &[u8]) -> io::Result<Self> {
        let mut input = &wire[..HEADER];
        let wire_kind = input.get_u8();
        let kind = match wire_kind {
            SEND_LOW_ENTROPY => SEND,
            RECEIVE_LOW_ENTROPY => RECEIVE,
            kind => kind,
        };
        input.advance(1);
        let timestamp = input.get_u32();
        if u64::from(timestamp).abs_diff(unix_time()? / 60) > 1 {
            return Err(invalid("stale Mieru metadata"));
        }
        let session = input.get_u32();
        let seq = input.get_u32();
        let (ack, window, fragment, prefix, len, suffix) = match kind {
            OPEN..=CLOSE_REPLY => {
                let status = input.get_u8();
                if status != 0 {
                    return Err(invalid("Mieru session rejected"));
                }
                (0, 0, 0, 0, input.get_u16(), input.get_u8())
            }
            SEND..=ACK_REPLY => (
                input.get_u32(),
                input.get_u16(),
                input.get_u8(),
                input.get_u8(),
                input.get_u16(),
                input.get_u8(),
            ),
            _ => return Err(invalid("unsupported Mieru segment type")),
        };
        let low_entropy = if matches!(wire_kind, SEND_LOW_ENTROPY | RECEIVE_LOW_ENTROPY) {
            Some(low_entropy::Layout::decode(wire, len.into())?)
        } else {
            None
        };
        let limit = if kind <= CLOSE_REPLY {
            1024
        } else {
            2 * CHUNK - 1
        };
        if usize::from(len) > limit
            || (low_entropy.is_none() && usize::from(len) > CHUNK)
            || (matches!(kind, CLOSE | CLOSE_REPLY | ACK | ACK_REPLY) && len != 0)
        {
            return Err(invalid("invalid Mieru payload length"));
        }
        Ok(Self {
            kind,
            session,
            seq,
            ack,
            window,
            fragment,
            len: len.into(),
            prefix: prefix.into(),
            suffix: suffix.into(),
            low_entropy,
        })
    }

    fn body_len(self) -> usize {
        self.prefix + self.len + if self.len == 0 { 0 } else { TAG } + self.suffix
    }

    fn prepare_data(&mut self, pattern: &pattern::Pattern) {
        if let Some(config) = pattern
            .low_entropy
            .filter(|_| matches!(self.kind, SEND | RECEIVE) && self.len != 0)
        {
            let layout = config.layout(self.len);
            self.len = layout.wire_len();
            self.low_entropy = Some(layout);
        }
    }

    fn seal_body(
        self,
        cipher: &MieruCipher,
        nonce: &[u8; NONCE],
        data: &[u8],
        frame: &mut Vec<u8>,
    ) -> io::Result<()> {
        let prefix: &[u8; 16] = nonce[..16].try_into().unwrap();
        let key = cipher.subkey(prefix);
        self.seal_body_with_key(&key, nonce, data, frame)
    }

    fn seal_body_with_key(
        self,
        key: &LessSafeKey,
        nonce: &[u8; NONCE],
        data: &[u8],
        frame: &mut Vec<u8>,
    ) -> io::Result<()> {
        let start = frame.len();
        seal_with_key(key, nonce, data, frame)?;
        if let Some(layout) = self.low_entropy {
            layout.expand(frame, start);
        }
        Ok(())
    }

    fn open_body(
        self,
        cipher: &MieruCipher,
        nonce: &[u8; NONCE],
        frame: &mut [u8],
    ) -> io::Result<usize> {
        let prefix: &[u8; 16] = nonce[..16].try_into().unwrap();
        let key = cipher.subkey(prefix);
        self.open_body_with_key(&key, nonce, frame)
    }

    fn open_body_with_key(
        self,
        key: &LessSafeKey,
        nonce: &[u8; NONCE],
        frame: &mut [u8],
    ) -> io::Result<usize> {
        let frame = &mut frame[..self.len + TAG];
        let len = match self.low_entropy {
            Some(layout) => layout.shrink(frame)?,
            None => self.len,
        };
        open_with_key(key, nonce, &mut frame[..len + TAG])?;
        Ok(len)
    }
}

struct WireCodec {
    cipher: MieruCipher,
    username: String,
    send: Option<[u8; NONCE]>,
    recv: Option<[u8; NONCE]>,
    send_key: Option<([u8; 16], LessSafeKey)>,
    recv_key: Option<([u8; 16], LessSafeKey)>,
    pattern: Arc<pattern::Pattern>,
}

impl WireCodec {
    fn new(cipher: MieruCipher, username: String) -> Self {
        Self {
            cipher,
            username,
            send: None,
            recv: None,
            send_key: None,
            recv_key: None,
            pattern: Arc::default(),
        }
    }

    #[inline]
    fn cached_key<'a>(
        cipher: &MieruCipher,
        slot: &'a mut Option<([u8; 16], LessSafeKey)>,
        nonce: &[u8; NONCE],
    ) -> &'a LessSafeKey {
        let prefix: [u8; 16] = nonce[..16].try_into().unwrap();
        let matches = slot.as_ref().is_some_and(|(cached, _)| *cached == prefix);
        if !matches {
            *slot = Some((prefix, cipher.subkey(&prefix)));
        }
        &slot.as_ref().unwrap().1
    }

    fn write(&mut self, mut meta: Metadata, data: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        meta.prepare_data(&self.pattern);
        meta.pad(&self.pattern, 510);
        let header = meta.encode()?;
        let nonce = match self.send.as_mut() {
            Some(nonce) => {
                advance_nonce(nonce)?;
                *nonce
            }
            None => {
                let nonce = patterned_nonce(&self.username, &self.pattern, false);
                wire.extend_from_slice(&nonce);
                *self.send.insert(nonce)
            }
        };
        let key = Self::cached_key(&self.cipher, &mut self.send_key, &nonce);
        seal_with_key(key, &nonce, &header, wire)?;
        if meta.prefix != 0 {
            append_suffix(wire, meta.prefix);
        }
        if !data.is_empty() {
            let nonce = self.send.as_mut().unwrap();
            advance_nonce(nonce)?;
            let next_nonce = *nonce;
            let key = Self::cached_key(&self.cipher, &mut self.send_key, &next_nonce);
            meta.seal_body_with_key(key, &next_nonce, data, wire)?;
        }
        if meta.suffix != 0 {
            append_suffix(wire, meta.suffix);
        }
        Ok(())
    }
    fn header_len(&self) -> usize {
        HEADER + TAG + if self.recv.is_none() { NONCE } else { 0 }
    }

    fn read_metadata(&mut self, mut wire: &mut [u8]) -> io::Result<Metadata> {
        let nonce = match self.recv.as_mut() {
            Some(nonce) => {
                advance_nonce(nonce)?;
                *nonce
            }
            None => {
                let (nonce, metadata) = wire.split_at_mut(NONCE);
                wire = metadata;
                *self.recv.insert((&*nonce).try_into().unwrap())
            }
        };
        let key = Self::cached_key(&self.cipher, &mut self.recv_key, &nonce);
        open_with_key(key, &nonce, wire)?;
        Metadata::decode(wire)
    }

    fn read_body(&mut self, meta: Metadata, frame: &mut [u8]) -> io::Result<usize> {
        if meta.len == 0 {
            return Ok(0);
        }
        let nonce = self.recv.as_mut().unwrap();
        advance_nonce(nonce)?;
        let next_nonce = *nonce;
        let key = Self::cached_key(&self.cipher, &mut self.recv_key, &next_nonce);
        meta.open_body_with_key(key, &next_nonce, &mut frame[meta.prefix..])
    }
}
