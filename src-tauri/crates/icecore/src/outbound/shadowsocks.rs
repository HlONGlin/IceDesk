#[cfg(feature = "proto-shadowsocks")]
use super::chacha;
#[cfg(feature = "proto-shadowsocks")]
mod classic;
#[cfg(feature = "proto-shadowsocks")]
mod plugin;
mod ss2022;

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    aes::Aes192,
    AesGcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use rand::{rngs::OsRng, TryRngCore};
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};

use crate::{
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::{key_derivation::evp_bytes_to_key, poll_buffered_field};

#[cfg(feature = "proto-shadowsocks")]
pub(super) struct Client {
    cipher: ClientCipher,
    plugin: Option<plugin::Plugin>,
    uot_version: Option<u8>,
}

#[cfg(feature = "proto-shadowsocks")]
enum ClientCipher {
    Classic(classic::Classic),
    Aead(Shadowsocks),
}

#[cfg(feature = "proto-shadowsocks")]
impl Client {
    pub(super) fn new(endpoint: &Endpoint, config: &crate::config::OutboundConfig) -> Result<Self> {
        let crate::config::OutboundConfig::Shadowsocks {
            cipher,
            password,
            plugin,
            plugin_opts,
            udp_over_tcp,
            uot_version,
            ..
        } = config
        else {
            unreachable!("Shadowsocks config")
        };
        let cipher = match classic::Classic::new(cipher, password) {
            Some(cipher) => ClientCipher::Classic(cipher),
            None => ClientCipher::Aead(Shadowsocks::new(cipher, password)?),
        };
        let plugin = plugin
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(|name| plugin::Plugin::new(endpoint, name, plugin_opts.as_deref()))
            .transpose()?;
        Ok(Self {
            cipher,
            plugin,
            uot_version: match (*udp_over_tcp, *uot_version) {
                (false, _) => None,
                (true, 0 | 2) => Some(2),
                (true, 1) => Some(1),
                (true, version) => {
                    return Err(CoreError::Unsupported(format!(
                        "Shadowsocks UoT version {version}"
                    )))
                }
            },
        })
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let mut request = Vec::new();
        append_socks_target(&mut request, target)?;
        let stream = match &self.plugin {
            Some(plugin) => plugin.connect(endpoint).await?,
            None => endpoint.connect().await?,
        };
        match &self.cipher {
            ClientCipher::Classic(cipher) => cipher.connect(stream, &request).await,
            ClientCipher::Aead(cipher) => cipher.connect(stream, request).await,
        }
    }

    pub(super) async fn udp(self: &Arc<Self>, endpoint: &Endpoint) -> Result<BoxedUdpSocket> {
        if let Some(version) = self.uot_version {
            let client = self.clone();
            let endpoint = endpoint.clone();
            return Ok(Box::new(DeferredSocket::new(
                0..=usize::from(u16::MAX),
                move |target| {
                    let client = client.clone();
                    let endpoint = endpoint.clone();
                    Box::pin(async move {
                        let host = if version == 1 {
                            "sp.udp-over-tcp.arpa"
                        } else {
                            "sp.v2.udp-over-tcp.arpa"
                        };
                        let magic = TargetAddr::Domain(host.into(), 0);
                        let mut stream = client.connect(&endpoint, &magic).await?;
                        if version == 2 {
                            let mut request = vec![0];
                            append_socks_target(&mut request, &target)?;
                            stream.write_all(&request).await?;
                            stream.flush().await?;
                        }
                        Ok(Box::new(FramedSocket::new(stream, Framing::Uot)) as BoxedUdpSocket)
                    })
                },
            )));
        }
        match &self.cipher {
            ClientCipher::Classic(cipher) => {
                Ok(cipher.udp(Relay::connect(endpoint, &endpoint.target).await?))
            }
            ClientCipher::Aead(cipher) => cipher.udp(endpoint).await,
        }
    }
}

#[cfg(feature = "proto-shadowsocks")]
use super::{
    append_socks_target,
    udp::{
        copy_packet, parse_socks_target, DeferredSocket, FramedSocket, Framing, Relay,
        MAX_DATAGRAM, MAX_SOCKS_TARGET,
    },
    Endpoint,
};
#[cfg(feature = "proto-shadowsocks")]
use crate::{
    traits::{BoxFuture, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};
#[cfg(feature = "proto-shadowsocks")]
use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
};
#[cfg(feature = "proto-shadowsocks")]
use tokio::io::AsyncWriteExt;

const MAX_PAYLOAD: usize = 0x3fff;
const TAG_LEN: usize = 16;
const LENGTH_RECORD_LEN: usize = 2 + TAG_LEN;
#[cfg(feature = "proto-shadowsocks")]
const UDP_SALT_WINDOW: usize = 1024;

#[derive(Clone, Copy)]
enum Method {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl Method {
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            _ => 32,
        }
    }

    fn session(self, subkey: &[u8]) -> CipherKey {
        let algorithm = match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            Self::Aes192Gcm => {
                return CipherKey::Aes192(Box::new(Aes192Gcm::new_from_slice(subkey).unwrap()))
            }
            Self::XChaCha20Poly1305 => {
                return CipherKey::XChaCha(XChaCha20Poly1305::new_from_slice(subkey).unwrap())
            }
        };
        CipherKey::Ring(Box::new(LessSafeKey::new(
            UnboundKey::new(algorithm, subkey).unwrap(),
        )))
    }
}

#[derive(Clone)]
pub(super) struct Shadowsocks {
    method: Method,
    master_key: [u8; 32],
    modern: Option<Arc<ss2022::Identity>>,
}

impl Shadowsocks {
    #[cfg(feature = "proto-shadowsocks")]
    pub(super) fn new(cipher: &str, password: &str) -> Result<Self> {
        if let Some(cipher) = cipher.strip_prefix("2022-blake3-") {
            return ss2022::new(cipher, password);
        }
        Self::legacy_aead(cipher, password)
    }

    pub(super) fn legacy_aead(cipher: &str, password: &str) -> Result<Self> {
        let method = match cipher {
            "aes-128-gcm" | "AEAD_AES_128_GCM" => Method::Aes128Gcm,
            "aes-192-gcm" => Method::Aes192Gcm,
            "aes-256-gcm" | "AEAD_AES_256_GCM" => Method::Aes256Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" | "AEAD_CHACHA20_POLY1305" => {
                Method::ChaCha20Poly1305
            }
            "xchacha20-ietf-poly1305" => Method::XChaCha20Poly1305,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "Shadowsocks cipher {cipher:?}"
                )))
            }
        };
        let master_key = evp_bytes_to_key(password, method.key_len());
        Ok(Self {
            method,
            master_key,
            modern: None,
        })
    }

    #[cfg(feature = "proto-shadowsocks")]
    async fn connect(&self, stream: BoxedStream, request: Vec<u8>) -> Result<BoxedStream> {
        let mut stream = self.wrap(stream)?;
        if self.modern.is_some() {
            stream.request_2022 = Some(request);
            return Ok(Box::new(stream));
        }
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(Box::new(stream))
    }

    #[cfg(feature = "proto-shadowsocks")]
    pub(super) async fn udp(&self, endpoint: &Endpoint) -> Result<BoxedUdpSocket> {
        let relay = Relay::connect(endpoint, &endpoint.target).await?;
        if self.modern.is_some() {
            return ss2022::udp(self.clone(), relay);
        }
        Ok(Box::new(ShadowsocksUdp {
            relay,
            key: self.clone(),
            input: tokio::sync::Mutex::new(vec![0; usize::from(u16::MAX)]),
            output: tokio::sync::Mutex::new(Vec::new()),
            salts: Mutex::default(),
        }))
    }

    #[cfg(feature = "proto-shadowsocks")]
    fn encode_udp(
        &self,
        salt: &[u8],
        target: &TargetAddr,
        payload: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<()> {
        wire.clear();
        wire.reserve(salt.len() + MAX_SOCKS_TARGET + payload.len() + TAG_LEN);
        wire.extend_from_slice(salt);
        append_socks_target(wire, target)?;
        wire.extend_from_slice(payload);
        self.session(salt).encrypt(wire, salt.len())?;
        Ok(())
    }

    #[cfg(feature = "proto-shadowsocks")]
    fn decode_udp<'a>(&self, wire: &'a mut [u8]) -> Result<(TargetAddr, &'a [u8])> {
        let (salt, ciphertext) = wire
            .split_at_mut_checked(self.method.key_len())
            .ok_or_else(|| CoreError::Protocol("truncated Shadowsocks UDP salt".into()))?;
        let plaintext = self.session(salt).open(ciphertext)?;
        let (source, offset) = parse_socks_target(plaintext)?
            .ok_or_else(|| CoreError::Protocol("truncated Shadowsocks UDP address".into()))?;
        Ok((source, &plaintext[offset..]))
    }

    pub(super) fn wrap(&self, stream: BoxedStream) -> io::Result<AeadStream> {
        let salt_len = self.method.key_len();
        let mut send_salt = [0; 32];
        OsRng
            .try_fill_bytes(&mut send_salt[..salt_len])
            .map_err(io::Error::other)?;
        let chunk = if self.modern.is_some() {
            usize::from(u16::MAX)
        } else {
            MAX_PAYLOAD
        };
        Ok(AeadStream {
            stream: BufReader::with_capacity(128 * 1024, stream),
            key: self.clone(),
            send_salt,
            request_2022: None,
            request_flushed: false,
            reader: Reader {
                cipher: None,
                state: ReadState::Salt,
                buffer: Vec::with_capacity(chunk + TAG_LEN),
                offset: 0,
                length: salt_len,
                error: None,
            },
            writer: Writer {
                cipher: None,
                buffer: Vec::with_capacity(if self.modern.is_some() {
                    0
                } else {
                    salt_len + LENGTH_RECORD_LEN + chunk + TAG_LEN
                }),
                offset: 0,
                failed: false,
            },
        })
    }

    fn session(&self, salt: &[u8]) -> SessionCipher {
        let key_len = self.method.key_len();
        let subkey = if self.modern.is_some() {
            ss2022::derive(ss2022::SESSION_CONTEXT, &self.master_key[..key_len], salt)
        } else {
            let mut subkey = [0; 32];
            Hkdf::<Sha1>::new(Some(salt), &self.master_key[..key_len])
                .expand(b"ss-subkey", &mut subkey[..key_len])
                .expect("valid Shadowsocks subkey length");
            subkey
        };
        SessionCipher {
            cipher: self.method.session(&subkey[..key_len]),
            nonce: Some([0; 24]),
        }
    }
}

#[cfg(feature = "proto-shadowsocks")]
struct ShadowsocksUdp {
    relay: Relay,
    key: Shadowsocks,
    input: tokio::sync::Mutex<Vec<u8>>,
    output: tokio::sync::Mutex<Vec<u8>>,
    salts: Mutex<RecentSalts>,
}

#[derive(Default)]
#[cfg(feature = "proto-shadowsocks")]
struct RecentSalts {
    order: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
}

#[cfg(feature = "proto-shadowsocks")]
impl RecentSalts {
    fn insert(&mut self, salt: [u8; 32]) -> bool {
        if !self.set.insert(salt) {
            return false;
        }
        if self.order.len() == UDP_SALT_WINDOW {
            self.set
                .remove(&self.order.pop_front().expect("full salt history"));
        }
        self.order.push_back(salt);
        true
    }
}

#[cfg(feature = "proto-shadowsocks")]
impl UdpPacketSocket for ShadowsocksUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if payload.len() > MAX_DATAGRAM {
                return Err(CoreError::Protocol(
                    "Shadowsocks UDP payload is too large".into(),
                ));
            }
            let mut wire = self.output.lock().await;
            let salt_len = self.key.method.key_len();
            let mut salt = [0; 32];
            loop {
                OsRng
                    .try_fill_bytes(&mut salt[..salt_len])
                    .map_err(io::Error::other)?;
                if self.salts.lock().unwrap().insert(salt) {
                    break;
                }
            }
            self.key
                .encode_udp(&salt[..salt_len], target, payload, &mut wire)?;
            self.relay.send(&wire).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut wire = self.input.lock().await;
            let salt_len = self.key.method.key_len();
            loop {
                let len = self.relay.recv(&mut wire).await?;
                if len < salt_len + TAG_LEN {
                    continue;
                }
                let mut salt = [0; 32];
                salt[..salt_len].copy_from_slice(&wire[..salt_len]);
                let Ok((source, payload)) = self.key.decode_udp(&mut wire[..len]) else {
                    continue;
                };
                // Only authenticated packets can add salts to the receive history.
                if self.salts.lock().unwrap().insert(salt) {
                    return Ok((copy_packet(payload, buf)?, source));
                }
            }
        })
    }
}

type Aes192Gcm = AesGcm<Aes192, aes_gcm::aead::consts::U12>;

enum CipherKey {
    Ring(Box<LessSafeKey>),
    Aes192(Box<Aes192Gcm>),
    XChaCha(XChaCha20Poly1305),
}

struct SessionCipher {
    cipher: CipherKey,
    nonce: Option<[u8; 24]>,
}

impl SessionCipher {
    #[cfg(feature = "proto-shadowsocks")]
    fn into_ring(self) -> Box<LessSafeKey> {
        match self.cipher {
            CipherKey::Ring(key) => key,
            _ => unreachable!("SIP022 selects only ring AEAD suites"),
        }
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 24]> {
        let nonce = self
            .nonce
            .ok_or_else(|| io::Error::other("Shadowsocks nonce exhausted"))?;
        let mut next = nonce;
        let len = if matches!(self.cipher, CipherKey::XChaCha(_)) {
            24
        } else {
            12
        };
        for byte in &mut next[..len] {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                self.nonce = Some(next);
                return Ok(nonce);
            }
        }
        self.nonce = None;
        Ok(nonce)
    }

    fn encrypt(&mut self, buffer: &mut Vec<u8>, start: usize) -> io::Result<()> {
        let nonce = self.next_nonce()?;
        let data = &mut buffer[start..];
        let failure = |_| io::Error::other("Shadowsocks encryption failed");
        let tag: [u8; TAG_LEN] = match &self.cipher {
            CipherKey::Ring(key) => key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
                    Aad::empty(),
                    data,
                )
                .map_err(|_| io::Error::other("Shadowsocks encryption failed"))?
                .as_ref()
                .try_into()
                .unwrap(),
            CipherKey::Aes192(key) => key
                .encrypt_in_place_detached((&nonce[..12]).into(), b"", data)
                .map_err(failure)?
                .into(),
            CipherKey::XChaCha(key) => key
                .encrypt_in_place_detached((&nonce).into(), b"", data)
                .map_err(failure)?
                .into(),
        };
        buffer.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        let plaintext_len = self.open(buffer)?.len();
        buffer.truncate(plaintext_len);
        Ok(())
    }

    fn open<'a>(&mut self, buffer: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.next_nonce()?;
        let failure = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Shadowsocks record authentication failed",
            )
        };
        if let CipherKey::Ring(key) = &self.cipher {
            return key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
                    Aad::empty(),
                    buffer,
                )
                .map_err(|_| failure());
        }
        let len = buffer.len().checked_sub(TAG_LEN).ok_or_else(failure)?;
        let (plaintext, tag) = buffer.split_at_mut(len);
        let tag = (&*tag).into();
        match &self.cipher {
            CipherKey::Aes192(key) => {
                key.decrypt_in_place_detached((&nonce[..12]).into(), b"", plaintext, tag)
            }
            CipherKey::XChaCha(key) => {
                key.decrypt_in_place_detached((&nonce).into(), b"", plaintext, tag)
            }
            CipherKey::Ring(_) => unreachable!(),
        }
        .map_err(|_| failure())?;
        Ok(plaintext)
    }
}

enum ReadState {
    Salt,
    ResponseHeader,
    Length,
    Payload,
    Plaintext,
    Eof,
    Failed,
}

struct Reader {
    cipher: Option<SessionCipher>,
    state: ReadState,
    buffer: Vec<u8>,
    offset: usize,
    length: usize,
    error: Option<io::Error>,
}

struct Writer {
    cipher: Option<SessionCipher>,
    buffer: Vec<u8>,
    offset: usize,
    failed: bool,
}

pub(super) struct AeadStream {
    stream: BufReader<BoxedStream>,
    key: Shadowsocks,
    send_salt: [u8; 32],
    request_2022: Option<Vec<u8>>,
    request_flushed: bool,
    reader: Reader,
    writer: Writer,
}

impl AeadStream {
    fn start_2022(&mut self, payload: &[u8]) -> io::Result<usize> {
        let target = self.request_2022.take().expect("initial SS2022 request");
        let (prefix, cipher, consumed) =
            match ss2022::request(&self.key, &self.send_salt, target, payload) {
                Ok(request) => request,
                Err(error) => {
                    self.writer.failed = true;
                    return Err(error);
                }
            };
        self.writer.buffer = prefix;
        self.writer.buffer.reserve(
            (usize::from(u16::MAX) + LENGTH_RECORD_LEN + TAG_LEN)
                .saturating_sub(self.writer.buffer.len()),
        );
        self.writer.cipher = Some(cipher);
        Ok(consumed)
    }

    fn poll_start_2022(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.request_2022.is_some() {
            self.start_2022(&[])?;
        }
        ready!(self.poll_drain(cx))?;
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        self.request_flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_decrypt(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let reader = &mut self.reader;
        for _ in 0..64 {
            match reader.state {
                ReadState::Plaintext => {
                    let data = &reader.buffer[reader.offset..];
                    let len = data.len().min(output.remaining());
                    output.put_slice(&data[..len]);
                    reader.offset += len;
                    if reader.offset == reader.buffer.len() {
                        reader.offset = 0;
                        reader.buffer.clear();
                        reader.length = LENGTH_RECORD_LEN;
                        reader.state = ReadState::Length;
                    }
                    if output.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Shadowsocks read stream failed",
                    )))
                }
                _ => {}
            }

            if !ready!(poll_buffered_field(
                &mut self.stream,
                cx,
                &mut reader.buffer,
                reader.length,
            ))? {
                if matches!(reader.state, ReadState::Payload | ReadState::ResponseHeader) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                reader.state = ReadState::Eof;
                return Poll::Ready(Ok(()));
            }
            reader.offset = 0;
            match reader.state {
                ReadState::Salt => {
                    if reader.buffer == self.send_salt[..self.key.method.key_len()] {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "reflected Shadowsocks salt",
                        )));
                    }
                    reader.cipher = Some(self.key.session(&reader.buffer));
                    if self.key.modern.is_some() {
                        reader.length = LENGTH_RECORD_LEN + 9 + self.key.method.key_len();
                        reader.state = ReadState::ResponseHeader;
                    } else {
                        reader.length = LENGTH_RECORD_LEN;
                        reader.state = ReadState::Length;
                    }
                }
                ReadState::Length | ReadState::ResponseHeader => {
                    reader
                        .cipher
                        .as_mut()
                        .expect("salt processed")
                        .decrypt(&mut reader.buffer)?;
                    let len = if matches!(reader.state, ReadState::ResponseHeader) {
                        ss2022::response_length(
                            &reader.buffer,
                            &self.send_salt[..self.key.method.key_len()],
                        )?
                    } else {
                        usize::from(u16::from_be_bytes([reader.buffer[0], reader.buffer[1]]))
                    };
                    if self.key.modern.is_none() && len > MAX_PAYLOAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized Shadowsocks record",
                        )));
                    }
                    reader.length = len + TAG_LEN;
                    reader.state = ReadState::Payload;
                }
                ReadState::Payload => {
                    reader
                        .cipher
                        .as_mut()
                        .expect("salt processed")
                        .decrypt(&mut reader.buffer)?;
                    reader.state = ReadState::Plaintext;
                    continue;
                }
                _ => unreachable!("only encrypted records reach this match"),
            }
            reader.buffer.clear();
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let writer = &mut self.writer;
        if writer.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while writer.offset < writer.buffer.len() {
            match ready!(Pin::new(&mut self.stream).poll_write(cx, &writer.buffer[writer.offset..]))
            {
                Ok(0) => {
                    writer.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(len) => writer.offset += len,
                Err(error) => {
                    writer.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        writer.buffer.clear();
        writer.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for AeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let Some(error) = this.reader.error.take() {
            return Poll::Ready(Err(error));
        }
        if this.key.modern.is_some() && !this.request_flushed {
            ready!(this.poll_start_2022(cx))?;
        }
        let offset = output.filled().len();
        match this.poll_decrypt(cx, output) {
            Poll::Ready(Err(error)) => {
                this.reader.state = ReadState::Failed;
                if output.filled().len() == offset {
                    return Poll::Ready(Err(error));
                }
                this.reader.error = Some(error);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if output.filled().len() != offset => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl AsyncWrite for AeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if this.request_2022.is_some() {
            let len = this.start_2022(input)?;
            if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(len));
        }
        let writer = &mut this.writer;
        let limit = if this.key.modern.is_some() {
            usize::from(u16::MAX)
        } else {
            MAX_PAYLOAD
        };
        let len = input.len().min(limit);
        let salt_len = this.key.method.key_len();
        let prefix = if writer.cipher.is_none() { salt_len } else { 0 };
        writer
            .buffer
            .reserve(prefix + LENGTH_RECORD_LEN + len + TAG_LEN);
        let cipher = writer.cipher.get_or_insert_with(|| {
            let salt = &this.send_salt[..salt_len];
            writer.buffer.extend_from_slice(salt);
            this.key.session(salt)
        });
        let start = writer.buffer.len();
        writer.buffer.extend_from_slice(&(len as u16).to_be_bytes());
        let result = cipher.encrypt(&mut writer.buffer, start).and_then(|()| {
            writer.buffer.extend_from_slice(&input[..len]);
            cipher.encrypt(&mut writer.buffer, start + LENGTH_RECORD_LEN)
        });
        if let Err(error) = result {
            writer.failed = true;
            return Poll::Ready(Err(error));
        }
        // The frame is owned by the stream now, even if the next write has to wait.
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.key.modern.is_some() && !this.request_flushed {
            return this.poll_start_2022(cx);
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.key.modern.is_some() && !this.request_flushed {
            ready!(this.poll_start_2022(cx))?;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{duplex, AsyncReadExt},
        net::UdpSocket,
        time::timeout,
    };

    use super::*;
    use crate::{
        config::OutboundConfig,
        outbound::{tests::bytes_from_hex, OutboundRegistry},
        traits::OutboundResolver,
    };

    // Independent Python cryptography vectors for a SOCKS domain header and 'abc'.
    const UDP_VECTORS: [(&str, &str); 3] = [
        (
            "aes-128-gcm",
            "5f278f11730d7032df4fa0f4ba9560979dac05da0ad4f0cd935ac35154e4fb7e",
        ),
        (
            "aes-256-gcm",
            "7dacf7c696ae1c2d3500f61a0905a1b7b0ebf4918c515b3b7e97d50a7042c96c",
        ),
        (
            "chacha20-poly1305",
            "ae41ea948dce5c2cf395171c61f41ae82dce0cb999de64cea14efa01c96e457c",
        ),
    ];

    #[tokio::test]
    async fn udp_round_trips_all_ciphers_and_discards_invalid_and_replayed_packets() {
        timeout(Duration::from_secs(10), async {
            let target = TargetAddr::Domain("dest.test".into(), 8080);
            for (cipher, vector) in UDP_VECTORS {
                let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let registry = OutboundRegistry::from_configs(&[OutboundConfig::Shadowsocks {
                    smux: None,
                    uot_version: 0,
                    name: "ss".into(),
                    server: "127.0.0.1".into(),
                    port: server.local_addr().unwrap().port(),
                    cipher: cipher.into(),
                    password: "password".into(),
                    plugin: None,
                    plugin_opts: None,
                    udp_over_tcp: false,
                    dialer_proxy: None,
                }])
                .unwrap();
                let socket = registry.resolve("ss").unwrap().dial_udp().await.unwrap();
                let ss = Shadowsocks::new(cipher, "password").unwrap();
                let salt_len = ss.method.key_len();
                let salt = (0..salt_len as u8).collect::<Vec<_>>();
                let mut reference = salt.clone();
                reference.extend(bytes_from_hex(vector));
                let mut encoded = Vec::new();
                ss.encode_udp(&salt, &target, b"abc", &mut encoded).unwrap();
                assert_eq!(encoded, reference);

                let payload = [b'p'; 16_384];
                let mut wire = [0; 20_000];
                assert_eq!(
                    socket.send_to(&payload, &target).await.unwrap(),
                    payload.len()
                );
                let (size, peer) = server.recv_from(&mut wire).await.unwrap();
                server.send_to(&wire[..size], peer).await.unwrap(); // Reflected client salt.
                assert_eq!(
                    ss.decode_udp(&mut wire[..size]).unwrap(),
                    (target.clone(), payload.as_slice())
                );

                let mut tampered = reference.clone();
                *tampered.last_mut().unwrap() ^= 1;
                server.send_to(&tampered, peer).await.unwrap();
                server
                    .send_to(&reference[..reference.len() - 1], peer)
                    .await
                    .unwrap();
                server.send_to(&reference, peer).await.unwrap();
                server.send_to(&reference, peer).await.unwrap();
                ss.encode_udp(&vec![0xa5; salt_len], &target, b"", &mut encoded)
                    .unwrap();
                server.send_to(&encoded, peer).await.unwrap();
                let (size, source) = socket.recv_from(&mut wire).await.unwrap();
                assert_eq!(source, target);
                assert_eq!(&wire[..size], b"abc");
                assert_eq!(
                    socket.recv_from(&mut wire).await.unwrap(),
                    (0, target.clone())
                );
            }
        })
        .await
        .unwrap();
    }

    // Generated independently with Python cryptography from password "password",
    // salt bytes 0..key_len and the two plaintext records [0x00, 0x03] and "abc".
    const VECTORS: [(&str, &str); 3] = [
        (
            "aes-128-gcm",
            "5c2dd834373cacc73aa00f05cc2926464ed09d73781cc6d2cd6d894d140c3032021ccfd6ee",
        ),
        (
            "aes-256-gcm",
            "7ea606ec171eda844d12fd3857f995dd8d759442bc161e37bff0173e78651fccb3bbd8644a",
        ),
        (
            "chacha20-poly1305",
            "ad4b75a2be4a1b5bed277a1c98cff6c0acc8e1aac87ad2a9aaddea918e98783ffe28342b90",
        ),
    ];

    fn test_frame(ss: &Shadowsocks, records: &str) -> Vec<u8> {
        let mut frame: Vec<u8> = (0..ss.method.key_len() as u8).collect();
        frame.extend_from_slice(&bytes_from_hex(records));
        frame
    }

    #[tokio::test]
    async fn aead_wire_vectors_survive_backpressure_and_short_reads() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for (cipher, records) in VECTORS {
                let ss = Shadowsocks::new(cipher, "password").unwrap();
                let frame = test_frame(&ss, records);
                let (socket, mut raw) = duplex(7);
                let mut stream = ss.wrap(Box::new(socket)).unwrap();
                stream.send_salt[..ss.method.key_len()]
                    .copy_from_slice(&frame[..ss.method.key_len()]);
                let write = async {
                    stream.write_all(b"abc").await.unwrap();
                    stream.shutdown().await.unwrap();
                };
                let read = async {
                    let mut wire = Vec::new();
                    raw.read_to_end(&mut wire).await.unwrap();
                    assert_eq!(wire, frame);
                };
                tokio::join!(write, read);

                let (socket, mut raw) = duplex(7);
                let mut stream = ss.wrap(Box::new(socket)).unwrap();
                let write = async {
                    raw.write_all(&frame).await.unwrap();
                    raw.shutdown().await.unwrap();
                };
                let read = async {
                    let mut data = Vec::new();
                    stream.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"abc");
                };
                tokio::join!(write, read);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reads_multiple_aead_records_before_reporting_a_later_bad_tag() {
        let ss = Shadowsocks::new("aes-128-gcm", "password").unwrap();
        let salt = [7; 16];
        let mut cipher = ss.session(&salt);
        let mut wire = salt.to_vec();
        for payload in [b"first".as_slice(), b"second", b"bad"] {
            let start = wire.len();
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            cipher.encrypt(&mut wire, start).unwrap();
            let start = wire.len();
            wire.extend_from_slice(payload);
            cipher.encrypt(&mut wire, start).unwrap();
        }
        *wire.last_mut().unwrap() ^= 1;
        let (socket, mut peer) = duplex(4096);
        let mut stream = ss.wrap(Box::new(socket)).unwrap();
        peer.write_all(&wire).await.unwrap();
        let mut data = [0; 64];
        let count = stream.read(&mut data).await.unwrap();
        assert_eq!(&data[..count], b"firstsecond");
        assert_eq!(
            stream.read(&mut data).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn aead_rejects_tampering_truncation_and_reflected_salt() {
        let (cipher, records) = VECTORS[1];
        let ss = Shadowsocks::new(cipher, "password").unwrap();
        let mut frame = test_frame(&ss, records);
        let last = frame.len() - 1;
        frame[last] ^= 1;

        for (wire, error, reflect) in [
            (frame.as_slice(), io::ErrorKind::InvalidData, false),
            (&frame[..last], io::ErrorKind::UnexpectedEof, false),
            (
                &frame[..ss.method.key_len() + LENGTH_RECORD_LEN],
                io::ErrorKind::UnexpectedEof,
                false,
            ),
            (frame.as_slice(), io::ErrorKind::InvalidData, true),
        ] {
            let (socket, mut raw) = duplex(128);
            let mut stream = ss.wrap(Box::new(socket)).unwrap();
            if reflect {
                stream
                    .send_salt
                    .copy_from_slice(&wire[..ss.method.key_len()]);
            }
            raw.write_all(wire).await.unwrap();
            raw.shutdown().await.unwrap();
            let mut data = Vec::new();
            assert_eq!(
                stream.read_to_end(&mut data).await.unwrap_err().kind(),
                error
            );
            assert!(data.is_empty());
        }
    }
}
