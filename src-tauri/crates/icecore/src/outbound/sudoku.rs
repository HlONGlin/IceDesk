mod go_rng_seed;
mod mask;
mod record;
mod table;
#[cfg(all(test, feature = "full"))]
mod tests;

use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hkdf::Hkdf;
use rand::{seq::IndexedRandom, Rng};
use ring::{agreement, rand::SystemRandom};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    frame::Stream,
    udp::{FramedSocket, Framing},
    Endpoint,
};
use record::{Method, Record};
use table::{Layout, PuzzleCodec, Table};

const OPEN_TCP: u8 = 0x10;
const OPEN_TCP_FEATURE: u32 = 1;
const START_UOT: u8 = 0x12;
const UOT_FEATURE: u32 = 1 << 2;

pub(super) struct Sudoku {
    endpoint: Endpoint,
    method: Option<Method>,
    seed: [u8; 32],
    user: [u8; 8],
    table: Arc<Table>,
    layouts: Vec<(Layout, Layout)>,
    padding: (u8, u8),
    host: http::HeaderValue,
    path_root: String,
    mask: mask::Mode,
}

impl Sudoku {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Sudoku {
            key,
            aead_method,
            padding_min,
            padding_max,
            table_type,
            http_mask_mode,
            http_mask_path,
            custom_tables,
            ..
        } = config
        else {
            unreachable!("Sudoku configuration")
        };
        let mask = mask::Mode::parse(http_mask_mode.as_deref())?;
        let path_root = http_mask_path
            .as_deref()
            .unwrap_or_default()
            .trim()
            .trim_matches('/');
        if !path_root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
            || matches!(path_root, "." | "..")
        {
            return Err(CoreError::InvalidConfig(
                "invalid Sudoku HTTP mask path segment".into(),
            ));
        }
        let path_root = if path_root.is_empty() {
            String::new()
        } else {
            format!("/{path_root}")
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(CoreError::InvalidConfig("Sudoku key is required".into()));
        }
        let raw = decode_hex(key);
        if raw.as_ref().is_some_and(|key| key.len() == 64) {
            return Err(CoreError::Unsupported("Sudoku split private keys".into()));
        }
        // Compressed public points are supplied directly as 32-byte lowercase hex.
        let canonical = if raw.as_ref().is_some_and(|key| key.len() == 32) {
            key.to_ascii_lowercase()
        } else {
            key.to_owned()
        };
        let method = match aead_method.as_str() {
            "" | "chacha20-poly1305" => Some(Method::ChaCha),
            "aes-128-gcm" => Some(Method::Aes),
            "none" => None,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "Sudoku cipher {aead_method:?}"
                )))
            }
        };
        let (uplink, downlink) = match table_type
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "entropy" | "prefer_entropy" => (Layout::Entropy, Layout::Entropy),
            "ascii" | "prefer_ascii" => (Layout::Ascii, Layout::Ascii),
            "up_entropy_down_ascii" => (Layout::Entropy, Layout::Ascii),
            "up_ascii_down_entropy" => (Layout::Ascii, Layout::Entropy),
            mode => return Err(CoreError::Unsupported(format!("Sudoku table {mode:?}"))),
        };
        let layouts = if custom_tables.is_empty() {
            vec![(uplink, downlink)]
        } else {
            custom_tables
                .iter()
                .map(|pattern| {
                    Ok((
                        uplink.with_pattern(pattern)?,
                        downlink.with_pattern(pattern)?,
                    ))
                })
                .collect::<Result<_>>()?
        };
        let min = padding_min.unwrap_or_else(|| padding_max.map_or(10, |max| 10.min(max)));
        let max = padding_max.unwrap_or(30.max(min));
        if min > max || max > 100 {
            return Err(CoreError::InvalidConfig(
                "invalid Sudoku padding range".into(),
            ));
        }
        let host = http::HeaderValue::from_str(&super::http::authority(&endpoint.target)?)
            .map_err(|_| CoreError::InvalidConfig("invalid Sudoku server authority".into()))?;
        let user = Sha256::digest(raw.as_deref().unwrap_or(key.as_bytes()))[..8]
            .try_into()
            .unwrap();
        Ok(Self {
            endpoint,
            method,
            seed: Sha256::digest(&canonical).into(),
            user,
            table: Arc::new(Table::new(&canonical)),
            layouts,
            padding: (min, max),
            host,
            path_root,
            mask,
        })
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut address = Vec::new();
        append_socks_target(&mut address, target)?;
        let mut stream = self.open(OPEN_TCP_FEATURE).await?;
        write_kip(&mut stream, OPEN_TCP, &address).await?;
        Ok(stream.into_stream())
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        let mut stream = self.open(UOT_FEATURE).await?;
        write_kip(&mut stream, START_UOT, b"").await?;
        Ok(Box::new(FramedSocket::new(
            stream.into_stream(),
            Framing::Sudoku,
        )))
    }

    async fn open(&self, feature: u32) -> Result<Records> {
        let host = self.host.to_str().map_err(io::Error::other)?;
        let socket = if self.mask == mask::Mode::Legacy {
            let mut socket = self.endpoint.connect().await?;
            let path: u64 = rand::random();
            let header = format!(
                "GET {}/{path:016x} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n",
                self.path_root
            );
            socket.write_all(header.as_bytes()).await?;
            socket
        } else {
            self.mask
                .connect(&self.endpoint, host, &self.path_root)
                .await?
        };
        let padding =
            rand::rng().random_range(f64::from(self.padding.0)..=f64::from(self.padding.1)) / 100.0;
        let (uplink, downlink) = self
            .layouts
            .choose(&mut rand::rng())
            .expect("at least one layout");
        let socket = Box::new(Stream::buffered(
            socket,
            PuzzleCodec::new(
                self.table.clone(),
                downlink.clone(),
                uplink.clone(),
                padding,
            ),
        ));
        let mut stream = Records::new(socket, self.method, psk_bases(&self.seed));
        timeout(
            Duration::from_secs(10),
            self.handshake(&mut stream, feature),
        )
        .await
        .map_err(io::Error::from)??;
        Ok(stream)
    }

    async fn handshake(&self, stream: &mut Records, feature: u32) -> Result<()> {
        let ephemeral =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(crypto_error)?;
        let public = ephemeral.compute_public_key().map_err(crypto_error)?;
        let nonce: [u8; 16] = rand::random();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let mut hello = Vec::with_capacity(68);
        hello.extend_from_slice(&time.to_be_bytes());
        hello.extend_from_slice(&self.user);
        hello.extend_from_slice(&nonce);
        hello.extend_from_slice(public.as_ref());
        hello.extend_from_slice(&feature.to_be_bytes());
        write_kip(stream, 1, &hello).await?;
        let reply = read_kip(stream, 2, 52).await?;
        if reply[..16] != nonce {
            return Err(CoreError::AuthFailed);
        }
        if u32::from_be_bytes(reply[48..].try_into().unwrap()) & feature == 0 {
            let name = if feature == UOT_FEATURE {
                "UoT"
            } else {
                "OpenTCP"
            };
            return Err(CoreError::Protocol(format!(
                "Sudoku peer did not negotiate {name}"
            )));
        }
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &reply[16..48]);
        let bases = agreement::agree_ephemeral(ephemeral, &peer, |shared| {
            session_bases(&self.seed, shared, &nonce)
        })
        .map_err(crypto_error)?;
        stream.rekey(self.method, bases);
        Ok(())
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    input
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            Some(
                ((pair[0] as char).to_digit(16)? as u8) << 4
                    | (pair[1] as char).to_digit(16)? as u8,
            )
        })
        .collect()
}

fn crypto_error(_: ring::error::Unspecified) -> CoreError {
    CoreError::AuthFailed
}

type Bases = ([u8; 32], [u8; 32]);

fn expand(hkdf: &Hkdf<Sha256>, first: &[u8], second: &[u8]) -> Bases {
    let mut up = [0; 32];
    let mut down = [0; 32];
    hkdf.expand(first, &mut up).unwrap();
    hkdf.expand(second, &mut down).unwrap();
    (up, down)
}

fn psk_bases(seed: &[u8; 32]) -> Bases {
    expand(
        &Hkdf::from_prk(seed).unwrap(),
        b"sudoku-psk-c2s",
        b"sudoku-psk-s2c",
    )
}

fn session_bases(seed: &[u8; 32], shared: &[u8], nonce: &[u8]) -> Bases {
    let mut secret = [0; 48];
    secret[..32].copy_from_slice(shared);
    secret[32..].copy_from_slice(nonce);
    expand(
        &Hkdf::new(Some(seed), &secret),
        b"sudoku-session-c2s",
        b"sudoku-session-s2c",
    )
}

enum Records {
    Plain(BoxedStream),
    Encrypted(Box<Stream<Record>>),
}

impl Records {
    fn new(socket: BoxedStream, method: Option<Method>, (send, recv): Bases) -> Self {
        match method {
            Some(method) => Self::Encrypted(Box::new(Stream::buffered(
                socket,
                Record::new(method, send, recv),
            ))),
            None => Self::Plain(socket),
        }
    }

    fn rekey(&mut self, method: Option<Method>, (send, recv): Bases) {
        if let (Self::Encrypted(stream), Some(method)) = (self, method) {
            stream.codec = Record::new(method, send, recv);
        }
    }

    fn io(&mut self) -> &mut dyn crate::traits::ProxyStream {
        match self {
            Self::Plain(socket) => socket.as_mut(),
            Self::Encrypted(socket) => socket.as_mut(),
        }
    }

    fn into_stream(self) -> BoxedStream {
        match self {
            Self::Plain(socket) => socket,
            Self::Encrypted(socket) => socket,
        }
    }
}

async fn write_kip(stream: &mut Records, kind: u8, data: &[u8]) -> io::Result<()> {
    let mut message = b"kip".to_vec();
    message.push(kind);
    message.extend_from_slice(&(data.len() as u16).to_be_bytes());
    message.extend_from_slice(data);
    let socket = stream.io();
    socket.write_all(&message).await?;
    socket.flush().await
}

async fn read_kip(stream: &mut Records, kind: u8, len: usize) -> Result<Vec<u8>> {
    let mut header = [0; 6];
    let socket = stream.io();
    socket.read_exact(&mut header).await?;
    if &header[..3] != b"kip"
        || header[3] != kind
        || usize::from(u16::from_be_bytes(header[4..].try_into().unwrap())) != len
    {
        return Err(CoreError::Protocol("unexpected Sudoku KIP response".into()));
    }
    let mut data = vec![0; len];
    socket.read_exact(&mut data).await?;
    Ok(data)
}
