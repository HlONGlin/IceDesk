mod aead;
mod shake;
mod stream;

#[cfg(all(test, feature = "full"))]
mod tests;

use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::{rngs::OsRng, TryRngCore};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::{
    config::{TlsConfig, TransportConfig},
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_address,
    crypto_stream::{Aes, Cipher},
    transport::Transport,
    udp::{DeferredSocket, PACKET_ADDR_HOST},
    xudp, AddressFormat, Endpoint,
};

const TAG: usize = 16;
const TCP: u8 = 0x01;
const UDP: u8 = 0x02;
const MUX: u8 = 0x03;
const CHUNK_MASK: u8 = 4;
const GLOBAL_PADDING: u8 = 8;
const AUTHENTICATED_LENGTH: u8 = 16;

#[derive(Clone, Copy)]
enum PacketEncoding {
    Fixed,
    PacketAddr,
    Xudp,
}

#[derive(Clone)]
pub(super) struct Vmess {
    command_key: [u8; 16],
    alter_key: Option<[u8; 16]>,
    security: Security,
    packet_encoding: PacketEncoding,
    chunk_options: u8,
    transport: Arc<Transport>,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Security {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
    None = 5,
    Zero = 6,
}

fn automatic_security() -> Security {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
        return Security::Aes128Gcm;
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
    {
        return Security::Aes128Gcm;
    }
    Security::ChaCha20Poly1305
}

impl Vmess {
    pub(super) fn new(
        server: &str,
        uuid: &str,
        security: &str,
        tls: Option<&TlsConfig>,
        transport: Option<&TransportConfig>,
    ) -> Result<Self> {
        let uuid = Uuid::parse_str(uuid)
            .map_err(|err| CoreError::InvalidConfig(format!("invalid VMess UUID: {err}")))?;
        let security = match security {
            "" | "auto" => automatic_security(),
            "aes-128-gcm" => Security::Aes128Gcm,
            "chacha20-poly1305" => Security::ChaCha20Poly1305,
            "none" => Security::None,
            "zero" => Security::Zero,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "VMess security {security:?}"
                )))
            }
        };
        let mut digest = Md5::new();
        digest.update(uuid.as_bytes());
        digest.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        Ok(Self {
            command_key: digest.finalize().into(),
            alter_key: None,
            security,
            packet_encoding: PacketEncoding::Fixed,
            chunk_options: 0,
            transport: Arc::new(Transport::new(server, tls, transport)?),
        })
    }

    pub(super) fn with_packet_encoding(mut self, encoding: Option<&str>) -> Result<Self> {
        self.packet_encoding = match encoding.unwrap_or_default() {
            "" | "none" => PacketEncoding::Fixed,
            "packetaddr" | "packet" => PacketEncoding::PacketAddr,
            "xudp" => PacketEncoding::Xudp,
            value => {
                return Err(CoreError::Unsupported(format!(
                    "VMess packet encoding {value:?}"
                )))
            }
        };
        Ok(self)
    }

    pub(super) fn with_chunk_options(
        mut self,
        padding: bool,
        authenticated_length: bool,
    ) -> Result<Self> {
        if !padding && !authenticated_length {
            return Ok(self);
        }
        if matches!(self.security, Security::None | Security::Zero) {
            return Err(CoreError::Unsupported(
                "VMess global padding and authenticated length require an AEAD security mode"
                    .into(),
            ));
        }
        self.chunk_options = CHUNK_MASK
            | if padding { GLOBAL_PADDING } else { 0 }
            | if authenticated_length {
                AUTHENTICATED_LENGTH
            } else {
                0
            };
        Ok(self)
    }

    pub(super) fn with_alter_id(mut self, uuid: &str, count: u16) -> Self {
        if count > 0 {
            let uuid = Uuid::parse_str(uuid).expect("UUID validated by constructor");
            let mut digest = Md5::new();
            digest.update(uuid.as_bytes());
            digest.update(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
            loop {
                let key: [u8; 16] = digest.clone().finalize().into();
                if &key != uuid.as_bytes() {
                    self.alter_key = Some(key);
                    break;
                }
                digest.update(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
            }
        }
        self
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        Ok(Box::new(self.connect_command(endpoint, TCP, target).await?))
    }

    pub(super) fn udp(&self, endpoint: &Endpoint) -> BoxedUdpSocket {
        let proxy = self.clone();
        let endpoint = endpoint.clone();
        Box::new(DeferredSocket::new(
            1..=stream::MAX_SEND_CHUNK,
            move |target| {
                let proxy = proxy.clone();
                let endpoint = endpoint.clone();
                Box::pin(async move {
                    let socket: BoxedUdpSocket = match proxy.packet_encoding {
                        PacketEncoding::Xudp => {
                            let stream = proxy.connect_command(&endpoint, MUX, &target).await?;
                            Box::new(xudp::Socket::new(Box::new(stream), target))
                        }
                        PacketEncoding::PacketAddr => {
                            let service = TargetAddr::Domain(PACKET_ADDR_HOST.into(), 443);
                            let stream = proxy.connect_command(&endpoint, UDP, &service).await?;
                            Box::new(stream::PacketSocket::new(stream, None))
                        }
                        PacketEncoding::Fixed => {
                            let stream = proxy.connect_command(&endpoint, UDP, &target).await?;
                            Box::new(stream::PacketSocket::new(stream, Some(target)))
                        }
                    };
                    Ok(socket)
                })
            },
        ))
    }

    async fn connect_command(
        &self,
        endpoint: &Endpoint,
        command: u8,
        target: &TargetAddr,
    ) -> Result<stream::VmessStream> {
        let mut entropy = [0; 61];
        OsRng
            .try_fill_bytes(&mut entropy)
            .map_err(io::Error::other)?;
        let (session, header) = self.request(command, target, &entropy)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let request = match self.alter_key {
            Some(key) => self.legacy_request(&key, timestamp, header),
            None => aead::seal_request(
                &self.command_key,
                timestamp,
                &entropy[49..53],
                &entropy[53..61],
                &header,
            )?,
        };
        let mut stream = self.transport.connect(endpoint).await?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let security = if matches!(self.security, Security::Zero) && command != TCP {
            Security::None
        } else {
            self.security
        };
        Ok(stream::VmessStream::new(stream, security, session))
    }

    fn legacy_request(&self, key: &[u8; 16], timestamp: u64, mut header: Vec<u8>) -> Vec<u8> {
        let ts = timestamp.to_be_bytes();
        let mut mac = Hmac::<Md5>::new_from_slice(key).expect("HMAC accepts all key lengths");
        mac.update(&ts);
        let mut request = mac.finalize().into_bytes().to_vec();
        let iv = Md5::digest([ts; 4].as_flattened()).into();
        Cipher::new(iv).cfb(&Aes::new(&self.command_key), &mut header, true);
        request.extend_from_slice(&header);
        request
    }

    fn request(
        &self,
        command: u8,
        target: &TargetAddr,
        entropy: &[u8; 61],
    ) -> Result<(Session, Vec<u8>)> {
        let outbound = Direction {
            iv: entropy[..16].try_into().expect("16-byte IV"),
            key: entropy[16..32].try_into().expect("16-byte key"),
        };
        let auth = entropy[32];
        let padding = entropy[33] & 0x0f;
        let mut header = vec![0x01];
        header.extend_from_slice(&outbound.iv);
        header.extend_from_slice(&outbound.key);
        let raw = matches!(self.security, Security::Zero) && command == TCP;
        let security = if matches!(self.security, Security::Zero) {
            Security::None
        } else {
            self.security
        };
        header.extend_from_slice(&[
            auth,
            u8::from(!raw) | self.chunk_options,
            (padding << 4) | security as u8,
            0x00,
            command,
        ]);
        if command != MUX {
            header.extend_from_slice(&target.port().to_be_bytes());
            append_address(&mut header, target, AddressFormat::V2ray)?;
        }
        header.extend_from_slice(&entropy[34..34 + usize::from(padding)]);
        header.extend_from_slice(&fnv1a(&header).to_be_bytes());
        Ok((
            Session {
                outbound,
                inbound: if self.alter_key.is_some() {
                    outbound.legacy_response()
                } else {
                    outbound.response()
                },
                auth,
                legacy: self.alter_key.is_some(),
                chunk_options: self.chunk_options,
            },
            header,
        ))
    }
}

#[derive(Clone, Copy)]
struct Direction {
    iv: [u8; 16],
    key: [u8; 16],
}

impl Direction {
    fn legacy_response(self) -> Self {
        Self {
            iv: Md5::digest(self.iv).into(),
            key: Md5::digest(self.key).into(),
        }
    }

    fn response(self) -> Self {
        fn digest(value: &[u8; 16]) -> [u8; 16] {
            Sha256::digest(value)[..16]
                .try_into()
                .expect("16-byte digest prefix")
        }
        Self {
            iv: digest(&self.iv),
            key: digest(&self.key),
        }
    }
}

struct Session {
    outbound: Direction,
    inbound: Direction,
    auth: u8,
    legacy: bool,
    chunk_options: u8,
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c9dc5, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x01000193)
    })
}
