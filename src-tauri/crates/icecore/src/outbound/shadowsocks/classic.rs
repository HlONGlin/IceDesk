use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use md5::{Digest, Md5};

use crate::outbound::crypto_stream::{Aes, Cipher, Mode, Rc4};

use super::*;

#[derive(Clone)]
pub(super) enum Classic {
    None,
    Aes(Aes, Mode),
    Rc4([u8; 16]),
    ChaCha([u8; 32]),
}

impl Classic {
    pub(super) fn new(name: &str, password: &str) -> Option<Self> {
        let key_len = match name {
            "none" | "plain" => return Some(Self::None),
            "aes-128-cfb" | "aes-128-ctr" | "rc4-md5" => 16,
            "aes-256-cfb" | "aes-256-ctr" | "chacha20-ietf" => 32,
            _ => return None,
        };
        let key = evp_bytes_to_key(password, key_len);
        Some(if name == "rc4-md5" {
            Self::Rc4(key[..16].try_into().unwrap())
        } else if name == "chacha20-ietf" {
            Self::ChaCha(key)
        } else {
            let mode = if name.ends_with("-ctr") {
                Mode::Ctr
            } else {
                Mode::Cfb
            };
            Self::Aes(Aes::new(&key[..key_len]), mode)
        })
    }

    fn iv_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::ChaCha(_) => 12,
            _ => 16,
        }
    }

    fn cipher(&self, iv: [u8; 16]) -> State {
        match self {
            Self::None => State::None,
            Self::Aes(aes, mode) => State::Aes(aes.clone(), Cipher::new(iv), *mode),
            Self::Rc4(master) => {
                let mut hash = Md5::new();
                hash.update(master);
                hash.update(iv);
                State::Rc4(Box::new(Rc4::new(&hash.finalize())))
            }
            Self::ChaCha(master) => State::ChaCha(super::chacha::ChaCha20::new(
                master,
                iv[..12].try_into().unwrap(),
            )),
        }
    }

    pub(super) async fn connect(
        &self,
        mut stream: BoxedStream,
        request: &[u8],
    ) -> Result<BoxedStream> {
        if matches!(self, Self::None) {
            stream.write_all(request).await?;
            stream.flush().await?;
            return Ok(stream);
        }
        let iv = random_iv()?;
        let iv_len = self.iv_len();
        let mut writer = self.cipher(iv);
        let mut prefix = iv[..iv_len].to_vec();
        prefix.extend_from_slice(request);
        writer.apply(&mut prefix[iv_len..], true)?;
        stream.write_all(&prefix).await?;
        stream.flush().await?;
        let (mut read, write) = tokio::io::split(stream);
        let method = self.clone();
        Ok(Box::new(Stream {
            read: Reader::Start(Box::pin(async move {
                let mut iv = [0; 16];
                if read.read(&mut iv[..1]).await? == 0 {
                    return Ok(None);
                }
                read.read_exact(&mut iv[1..iv_len]).await?;
                Ok(Some((read, method.cipher(iv))))
            })),
            write,
            writer,
            pending: Vec::new(),
            offset: 0,
        }))
    }

    pub(super) fn udp(&self, relay: Relay) -> BoxedUdpSocket {
        Box::new(PacketSocket {
            relay,
            method: self.clone(),
            input: tokio::sync::Mutex::new(vec![0; MAX_DATAGRAM]),
        })
    }

    fn encode(&self, target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
        let iv_len = self.iv_len();
        let iv = if iv_len == 0 { [0; 16] } else { random_iv()? };
        let mut wire = iv[..iv_len].to_vec();
        append_socks_target(&mut wire, target)?;
        if payload.len() > MAX_DATAGRAM - wire.len() {
            return Err(CoreError::Protocol(
                "Shadowsocks UDP packet too large".into(),
            ));
        }
        wire.extend_from_slice(payload);
        self.cipher(iv).apply(&mut wire[iv_len..], true)?;
        Ok(wire)
    }

    fn decode<'a>(&self, wire: &'a mut [u8]) -> Result<Option<(TargetAddr, &'a [u8])>> {
        let iv_len = self.iv_len();
        let Some((iv, packet)) = wire.split_at_mut_checked(iv_len) else {
            return Ok(None);
        };
        let mut nonce = [0; 16];
        nonce[..iv_len].copy_from_slice(iv);
        self.cipher(nonce).apply(packet, false)?;
        Ok(parse_socks_target(packet)?.map(|(source, offset)| (source, &packet[offset..])))
    }
}

fn random_iv() -> io::Result<[u8; 16]> {
    let mut iv = [0; 16];
    OsRng.try_fill_bytes(&mut iv).map_err(io::Error::other)?;
    Ok(iv)
}

enum State {
    None,
    Aes(Aes, Cipher, Mode),
    Rc4(Box<Rc4>),
    ChaCha(super::chacha::ChaCha20),
}

impl State {
    fn apply(&mut self, bytes: &mut [u8], encrypt: bool) -> io::Result<()> {
        match self {
            Self::None => {}
            Self::Aes(aes, cipher, mode) => cipher.apply(aes, *mode, bytes, encrypt),
            Self::Rc4(rc4) => rc4.apply(bytes),
            Self::ChaCha(chacha) => chacha.apply(bytes)?,
        }
        Ok(())
    }
}

type ReadSide = (ReadHalf<BoxedStream>, State);

enum Reader {
    Start(BoxFuture<'static, io::Result<Option<ReadSide>>>),
    Body(ReadSide),
    Eof,
}

struct Stream {
    read: Reader,
    write: WriteHalf<BoxedStream>,
    writer: State,
    pending: Vec<u8>,
    offset: usize,
}

impl Stream {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            let written =
                ready!(Pin::new(&mut self.write).poll_write(cx, &self.pending[self.offset..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += written;
        }
        self.pending.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Reader::Start(start) = &mut self.read {
            let result = ready!(start.as_mut().poll(cx));
            self.read = Reader::Eof;
            if let Some(side) = result? {
                self.read = Reader::Body(side);
            }
        }
        if let Reader::Body((read, cipher)) = &mut self.read {
            let start = output.filled().len();
            ready!(Pin::new(read).poll_read(cx, output))?;
            cipher.apply(&mut output.filled_mut()[start..], false)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let count = bytes.len().min(16 * 1024);
        this.pending.extend_from_slice(&bytes[..count]);
        this.writer.apply(&mut this.pending, true)?;
        if let Poll::Ready(Err(error)) = this.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

struct PacketSocket {
    relay: Relay,
    method: Classic,
    input: tokio::sync::Mutex<Vec<u8>>,
}

impl UdpPacketSocket for PacketSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            self.relay
                .send(&self.method.encode(target, payload)?)
                .await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, output: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut input = self.input.lock().await;
            loop {
                let len = self.relay.recv(&mut input).await?;
                if let Ok(Some((address, data))) = self.method.decode(&mut input[..len]) {
                    return Ok((copy_packet(data, output)?, address));
                }
            }
        })
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::{config::OutboundConfig, outbound::OutboundRegistry, traits::OutboundResolver};
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn classic_ciphers_carry_bidirectional_tcp_and_udp() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for cipher in [
                "aes-128-cfb",
                "aes-256-cfb",
                "aes-128-ctr",
                "aes-256-ctr",
                "rc4-md5",
                "chacha20-ietf",
                "none",
            ] {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = tcp.local_addr().unwrap();
                let udp = UdpSocket::bind(address).await.unwrap();
                let config = OutboundConfig::Shadowsocks {
                    smux: None,
                    uot_version: 0,
                    name: "classic".into(),
                    server: "127.0.0.1".into(),
                    port: address.port(),
                    cipher: cipher.into(),
                    password: "example".into(),
                    plugin: None,
                    plugin_opts: None,
                    udp_over_tcp: false,
                    dialer_proxy: None,
                };
                let registry = OutboundRegistry::from_configs(&[config]).unwrap();
                let proxy = registry.resolve("classic").unwrap();
                let method = Classic::new(cipher, "example").unwrap();
                let target = TargetAddr::Ip("1.2.3.4:53".parse().unwrap());
                let client = async {
                    let mut tcp = proxy.dial_tcp(&target).await.unwrap();
                    tcp.write_all(b"ping").await.unwrap();
                    tcp.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    tcp.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"pong", "{cipher}");
                    let socket = proxy.dial_udp().await.unwrap();
                    socket.send_to(b"ping", &target).await.unwrap();
                    let mut packet = [0; 4];
                    assert_eq!(
                        socket.recv_from(&mut packet).await.unwrap(),
                        (4, target.clone())
                    );
                    assert_eq!(&packet, b"pong");
                };
                let server = async {
                    let (mut tcp, _) = tcp.accept().await.unwrap();
                    let mut iv = [0; 16];
                    tcp.read_exact(&mut iv[..method.iv_len()]).await.unwrap();
                    let mut body = Vec::new();
                    tcp.read_to_end(&mut body).await.unwrap();
                    method.cipher(iv).apply(&mut body, false).unwrap();
                    assert_eq!(&body, b"\x01\x01\x02\x03\x04\0\x35ping");
                    let mut reply = *b"pong";
                    let iv = [0x34; 16];
                    method.cipher(iv).apply(&mut reply, true).unwrap();
                    tcp.write_all(&iv[..method.iv_len()]).await.unwrap();
                    tcp.write_all(&reply).await.unwrap();
                    tcp.shutdown().await.unwrap();
                    let mut request = [0; 64];
                    let (size, peer) = udp.recv_from(&mut request).await.unwrap();
                    assert_eq!(
                        method.decode(&mut request[..size]).unwrap(),
                        Some((target.clone(), b"ping".as_slice()))
                    );
                    udp.send_to(&method.encode(&target, b"pong").unwrap(), peer)
                        .await
                        .unwrap();
                };
                tokio::join!(client, server);
            }
        })
        .await
        .unwrap();
    }
}
