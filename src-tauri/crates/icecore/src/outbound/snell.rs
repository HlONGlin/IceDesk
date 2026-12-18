mod kdf;

use std::{io, sync::Arc, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use rand::{rngs::OsRng, TryRngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    frame::{Codec, Stream},
    simple_obfs::Obfs,
    udp, Endpoint,
};

const LIMIT: usize = 0x3fff;
const TAG: usize = 16;
const HEADER: usize = 7 + TAG;
const SALT: usize = 16;

pub(super) struct Snell {
    endpoint: Endpoint,
    psk: Arc<[u8]>,
    obfs: Option<Obfs>,
    version: u8,
}

impl Snell {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Snell {
            psk,
            version,
            obfs_mode,
            obfs_host,
            ..
        } = config
        else {
            unreachable!("Snell config")
        };
        // Snell v5 servers accept v4 clients.
        if *version > 5 {
            return Err(CoreError::Unsupported(format!("Snell version {version}")));
        }
        if psk.is_empty() {
            return Err(CoreError::InvalidConfig("empty Snell PSK".into()));
        }
        let obfs = obfs_mode
            .as_deref()
            .filter(|mode| !matches!(*mode, "" | "none"))
            .map(|mode| {
                Obfs::new(
                    &endpoint,
                    mode,
                    obfs_host.as_deref().unwrap_or("www.bing.com"),
                )
            })
            .transpose()?;
        Ok(Self {
            endpoint,
            psk: psk.as_bytes().into(),
            obfs,
            version: if *version == 0 { 4 } else { *version },
        })
    }

    async fn dial(&self, request: &[u8]) -> Result<Stream<Records>> {
        let wire = self.endpoint.connect().await?;
        let wire = match &self.obfs {
            Some(obfs) => obfs.wrap(wire),
            None => wire,
        };
        let mut stream =
            Stream::buffered(wire, Records::new(self.psk.clone(), true, self.version)?);
        stream.write_all(request).await?;
        stream.flush().await?;
        Ok(stream)
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let host = target.host();
        let size = u8::try_from(host.len())
            .ok()
            .filter(|size| *size != 0)
            .ok_or_else(|| CoreError::InvalidAddress(target.to_string()))?;
        let mut request = vec![1, if self.version == 2 { 5 } else { 1 }, 0, size];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&target.port().to_be_bytes());
        Ok(Box::new(self.dial(&request).await?))
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        if self.version < 3 {
            return Err(CoreError::Unsupported(
                "Snell UDP requires v3 or newer".into(),
            ));
        }
        let (read, write) = tokio::io::split(self.dial(&[1, 6, 0]).await?);
        Ok(Box::new(PacketSocket {
            read: Mutex::new(read),
            write: Mutex::new(write),
        }))
    }
}

struct Aead {
    key: LessSafeKey,
    counter: u128,
}

impl Aead {
    fn new(psk: &[u8], salt: &[u8], version: u8) -> Self {
        let key = kdf::derive(psk, salt);
        let algorithm = if version == 1 {
            &CHACHA20_POLY1305
        } else {
            &AES_128_GCM
        };
        Self {
            key: LessSafeKey::new(UnboundKey::new(algorithm, &key[..algorithm.key_len()]).unwrap()),
            counter: 0,
        }
    }

    fn nonce(&mut self) -> io::Result<Nonce> {
        if self.counter >= 1 << 96 {
            return Err(io::Error::other("Snell nonce exhausted"));
        }
        let nonce =
            Nonce::assume_unique_for_key(self.counter.to_le_bytes()[..12].try_into().unwrap());
        self.counter += 1;
        Ok(nonce)
    }

    fn open(&mut self, wire: &mut [u8]) -> io::Result<usize> {
        let nonce = self.nonce()?;
        self.key
            .open_in_place(nonce, Aad::empty(), wire)
            .map(|plain| plain.len())
            .map_err(|_| invalid("Snell authentication failed"))
    }

    fn seal(&mut self, wire: &mut Vec<u8>, start: usize) -> io::Result<()> {
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut wire[start..])
            .map_err(|_| invalid("Snell encryption failed"))?;
        wire.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

struct Records {
    psk: Arc<[u8]>,
    reader: Option<Aead>,
    writer: Aead,
    salt: Option<[u8; SALT]>,
    frame: Option<(usize, usize)>,
    reply: bool,
    closed: bool,
    version: u8,
}

impl Records {
    fn new(psk: Arc<[u8]>, reply: bool, version: u8) -> io::Result<Self> {
        let mut salt = [0; SALT];
        OsRng.try_fill_bytes(&mut salt).map_err(io::Error::other)?;
        let writer = Aead::new(&psk, &salt, version);
        Ok(Self {
            psk,
            reader: None,
            writer,
            salt: Some(salt),
            frame: None,
            reply,
            closed: false,
            version,
        })
    }

    fn decode_frame(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if self.reader.is_none() {
            if input.len() < SALT {
                return Ok(None);
            }
            self.reader = Some(Aead::new(&self.psk, &input.split_to(SALT), self.version));
        }
        let reader = self.reader.as_mut().unwrap();
        if self.frame.is_none() {
            let header_len = if self.version < 4 { 2 + TAG } else { HEADER };
            if input.len() < header_len {
                return Ok(None);
            }
            let mut header = input.split_to(header_len);
            reader.open(&mut header)?;
            let (padding, length) = if self.version < 4 {
                (0, usize::from(u16::from_be_bytes([header[0], header[1]])))
            } else {
                if header[0] != 4 {
                    return Err(invalid("invalid Snell frame version"));
                }
                (
                    usize::from(u16::from_be_bytes([header[3], header[4]])),
                    usize::from(u16::from_be_bytes([header[5], header[6]])),
                )
            };
            if length > LIMIT || padding > LIMIT || (length == 0 && padding != 0) {
                return Err(invalid("invalid Snell frame length"));
            }
            if length == 0 && self.version >= 4 {
                self.closed = true;
                return Ok(None);
            }
            self.frame = Some((padding, length));
        }
        let (padding, length) = self.frame.unwrap();
        if input.len() < padding + length + TAG {
            return Ok(None);
        }
        let mut frame = input.split_to(padding + length + TAG);
        let (pad, body) = frame.split_at_mut(padding);
        swap_padding(pad, body);
        reader.open(body)?;
        self.frame = None;
        if length == 0 {
            self.closed = true;
            return Ok(None);
        }
        frame.advance(padding);
        frame.truncate(length);
        Ok(Some(frame.freeze()))
    }
}

impl Codec for Records {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(mut frame) = self.decode_frame(input)? else {
            return Ok(None);
        };
        if self.reply {
            self.reply = false;
            if frame.get_u8() != 0 {
                return Err(invalid("Snell server rejected request"));
            }
        }
        Ok(Some(frame))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let fresh = if let Some(salt) = self.salt.take() {
            output.extend_from_slice(&salt);
            true
        } else {
            false
        };
        let count = input.len().min(LIMIT);
        let start = output.len();
        let padding: u16 = if fresh && self.version >= 4 {
            rand::random_range(256..512)
        } else {
            0
        };
        if self.version >= 4 {
            output.extend_from_slice(&[4, 0, 0]);
            output.extend_from_slice(&padding.to_be_bytes());
        }
        let padding = usize::from(padding);
        output.extend_from_slice(&(count as u16).to_be_bytes());
        self.writer.seal(output, start)?;
        let pad_start = output.len();
        output.resize(pad_start + padding, 0);
        OsRng
            .try_fill_bytes(&mut output[pad_start..])
            .map_err(io::Error::other)?;
        output.extend_from_slice(&input[..count]);
        self.writer.seal(output, pad_start + padding)?;
        let (pad, body) = output[pad_start..].split_at_mut(padding);
        swap_padding(pad, body);
        Ok(count)
    }

    fn close(&mut self, output: &mut Vec<u8>) -> io::Result<()> {
        if self.version == 2 {
            self.encode(&[], output)?;
        }
        Ok(())
    }

    fn at_boundary(&self) -> bool {
        self.frame.is_none() && !self.reply
    }
    fn read_closed(&self) -> bool {
        self.closed
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn swap_padding(padding: &mut [u8], body: &mut [u8]) {
    for (a, b) in padding.iter_mut().zip(body).step_by(2) {
        std::mem::swap(a, b);
    }
}

struct PacketSocket {
    read: Mutex<ReadHalf<Stream<Records>>>,
    write: Mutex<WriteHalf<Stream<Records>>>,
}

impl UdpPacketSocket for PacketSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut address = Vec::new();
            append_socks_target(&mut address, target)?;
            let mut packet = vec![1];
            match address[0] {
                1 => packet.extend_from_slice(&[0, 4]),
                4 => packet.extend_from_slice(&[0, 6]),
                _ => {}
            }
            packet.extend_from_slice(&address[1..]);
            if payload.len() > LIMIT - packet.len() {
                return Err(invalid("Snell UDP payload too large").into());
            }
            packet.extend_from_slice(payload);
            tokio::time::timeout(Duration::from_secs(10), async {
                let mut write = self.write.lock().await;
                write.write_all(&packet).await?;
                write.flush().await
            })
            .await
            .map_err(io::Error::from)??;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, output: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut receive = self.read.lock().await;
            let mut packet = [0; LIMIT];
            let length = receive.read(&mut packet).await?;
            if length == 0 {
                return Err(CoreError::Closed);
            }
            packet[0] = match packet[0] {
                4 => 1,
                6 => 4,
                _ => return Err(invalid("invalid Snell UDP reply address").into()),
            };
            let (source, offset) = udp::parse_socks_target(&packet[..length])?
                .ok_or_else(|| invalid("truncated Snell UDP reply"))?;
            Ok((udp::copy_packet(&packet[offset..length], output)?, source))
        })
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::{
        outbound::{tests::bytes_from_hex, OutboundRegistry},
        traits::OutboundResolver,
    };
    use tokio::net::TcpListener;

    #[test]
    fn snell_argon2id_matches_go_reference() {
        assert_eq!(
            kdf::derive(b"snell-pass", b"0123456789abcdef").as_slice(),
            bytes_from_hex("bad4d52fe52f5ff6a73e00de50e4b69681db30346a9fc5cb18b7862257f7bae5")
        );
    }

    #[tokio::test]
    async fn snell_versions_use_their_tcp_and_udp_wire_records() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for version in 0..=5 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let registry = OutboundRegistry::from_configs(&[OutboundConfig::Snell {
                    name: "snell".into(),
                    server: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                    psk: "snell-pass".into(),
                    version,
                    obfs_mode: None,
                    obfs_host: None,
                    dialer_proxy: None,
                }])
                .unwrap();
                let server = tokio::spawn(async move {
                    let key = Arc::<[u8]>::from(b"snell-pass".as_slice());
                    let mut tcp = Stream::new(
                        Box::new(listener.accept().await.unwrap().0),
                        Records::new(key.clone(), false, if version == 0 { 4 } else { version })
                            .unwrap(),
                    );
                    let mut request = [0; 13];
                    tcp.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[2..], b"\x00\x071.1.1.1\x00\x35");
                    assert_eq!(&request[..2], &[1, if version == 2 { 5 } else { 1 }]);
                    let mut data = [0; 4];
                    tcp.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"ping");
                    tcp.write_all(b"\0pong").await.unwrap();
                    tcp.shutdown().await.unwrap();

                    if matches!(version, 1 | 2) {
                        return;
                    }
                    let mut udp = Stream::new(
                        Box::new(listener.accept().await.unwrap().0),
                        Records::new(key, false, if version == 0 { 4 } else { version }).unwrap(),
                    );
                    let mut request = [0; 3];
                    udp.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, [1, 6, 0]);
                    let mut data = [0; 11];
                    udp.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"\x01\x00\x04\x01\x01\x01\x01\x00\x35up");
                    udp.write_all(b"\0\x04\x01\x01\x01\x01\x00\x35down")
                        .await
                        .unwrap();
                    udp.shutdown().await.unwrap();
                });
                let proxy = registry.resolve("snell").unwrap();
                let target = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
                let mut stream = proxy.dial_tcp(&target).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                let mut reply = [0; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
                if matches!(version, 1 | 2) {
                    assert!(matches!(
                        proxy.dial_udp().await,
                        Err(CoreError::Unsupported(_))
                    ));
                    server.await.unwrap();
                    continue;
                }
                let udp = proxy.dial_udp().await.unwrap();
                assert_eq!(udp.send_to(b"up", &target).await.unwrap(), 2);
                let (size, source) = udp.recv_from(&mut reply).await.unwrap();
                assert_eq!((size, source, &reply), (4, target, b"down"));
                server.await.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
