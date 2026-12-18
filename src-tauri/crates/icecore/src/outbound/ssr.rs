mod auth;
mod chain;
mod sha1_v4;
mod ticket;

use std::{
    fmt::Write as _,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use md5::{Digest, Md5};
use rand::{rngs::OsRng, TryRngCore};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::sync::Mutex;

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    chacha::ChaCha20,
    crypto_stream::{Aes, Cipher, Mode, Rc4, BLOCK},
    http,
    key_derivation::evp_bytes_to_key,
    udp, Endpoint,
};

const WRITE_CHUNK: usize = 32 * 1024;

struct HttpSimple {
    hosts: Vec<String>,
    headers: String,
    post: bool,
}

impl HttpSimple {
    fn new(endpoint: &Endpoint, param: Option<&str>, post: bool) -> Result<Self> {
        let param = param.unwrap_or_default();
        let (hosts, headers) = param.split_once('#').unwrap_or((param, ""));
        let port = endpoint.target.port();
        let with_port = |host: &str| {
            let target = TargetAddr::Domain(host.to_owned(), port);
            let authority = http::authority(&target)?;
            Ok(if port == 80 {
                authority
                    .strip_suffix(":80")
                    .expect("authority includes port")
                    .to_owned()
            } else {
                authority
            })
        };
        let hosts = if hosts.is_empty() {
            vec![with_port(&endpoint.target.host())?]
        } else {
            hosts
                .split(',')
                .map(str::trim)
                .map(with_port)
                .collect::<Result<_>>()?
        };
        let mut custom_headers = String::new();
        if headers.is_empty() {
            custom_headers.push_str("Accept: */*\r\nConnection: keep-alive\r\n");
            if post {
                let boundary: u128 = rand::random();
                writeln!(
                    custom_headers,
                    "Content-Type: multipart/form-data; boundary={boundary:032x}\r"
                )
                .expect("writing to a String");
            }
        } else {
            for line in headers.replace("\\n", "\n").lines() {
                let (name, value) = line.split_once(':').ok_or_else(invalid_http_header)?;
                let name = ::http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| invalid_http_header())?;
                if name == ::http::header::HOST || ::http::HeaderValue::from_str(value).is_err() {
                    return Err(invalid_http_header());
                }
                writeln!(custom_headers, "{line}\r").expect("writing to a String");
            }
            if custom_headers.len() > 16 * 1024 {
                return Err(invalid_http_header());
            }
        }
        Ok(Self {
            hosts,
            headers: custom_headers,
            post,
        })
    }

    fn encode(&self, encrypted: &[u8]) -> Vec<u8> {
        let mut request = String::with_capacity(3 * encrypted.len() + 128 + self.headers.len());
        request.push_str(if self.post { "POST /" } else { "GET /" });
        let head = encrypted.len().min(BLOCK + 30 + rand::random_range(0..=64));
        for byte in &encrypted[..head] {
            write!(request, "%{byte:02x}").expect("writing to a String");
        }
        let host = &self.hosts[rand::random_range(0..self.hosts.len())];
        write!(request, " HTTP/1.1\r\nHost: {host}\r\n{}\r\n", self.headers)
            .expect("writing to a String");
        let mut request = request.into_bytes();
        request.extend_from_slice(&encrypted[head..]);
        request
    }
}

fn invalid_http_header() -> CoreError {
    CoreError::InvalidConfig("invalid ShadowsocksR http_simple header".into())
}

pub(super) struct ShadowsocksR {
    endpoint: Endpoint,
    method: Method,
    obfs: Option<HttpSimple>,
    ticket: Option<ticket::Ticket>,
    protocol: Protocol,
}

#[derive(Clone)]
enum Protocol {
    Origin,
    Aes(Arc<auth::Auth>),
    Sha1(Arc<sha1_v4::Auth>),
    Chain(Arc<chain::Auth>),
}

#[derive(Clone)]
enum Method {
    Aes(Aes, Mode),
    Rc4([u8; 16]),
    ChaCha([u8; 32], bool),
    Plain,
}

impl Method {
    fn iv_len(&self) -> usize {
        match self {
            Self::Aes(..) | Self::Rc4(_) => BLOCK,
            Self::ChaCha(_, true) => 12,
            Self::ChaCha(_, false) => 8,
            Self::Plain => 0,
        }
    }

    fn cipher(&self, iv: [u8; BLOCK]) -> StreamCipher {
        match self {
            Self::Aes(aes, mode) => StreamCipher::Aes(aes.clone(), Cipher::new(iv), *mode),
            Self::Rc4(key) => {
                let mut digest = Md5::new();
                digest.update(key);
                digest.update(iv);
                StreamCipher::Rc4(Box::new(Rc4::new(&digest.finalize())))
            }
            Self::ChaCha(key, true) => {
                StreamCipher::ChaCha(ChaCha20::new(key, iv[..12].try_into().unwrap()))
            }
            Self::ChaCha(key, false) => {
                StreamCipher::ChaCha(ChaCha20::original(key, iv[..8].try_into().unwrap()))
            }
            Self::Plain => StreamCipher::Plain,
        }
    }
}

#[derive(Clone)]
enum StreamCipher {
    Aes(Aes, Cipher, Mode),
    Rc4(Box<Rc4>),
    ChaCha(ChaCha20),
    Plain,
}

impl StreamCipher {
    fn apply(&mut self, bytes: &mut [u8], encrypt: bool) -> io::Result<()> {
        match self {
            Self::Aes(aes, cipher, mode) => cipher.apply(aes, *mode, bytes, encrypt),
            Self::Rc4(cipher) => cipher.apply(bytes),
            Self::ChaCha(cipher) => cipher.apply(bytes)?,
            Self::Plain => {}
        }
        Ok(())
    }
}

impl ShadowsocksR {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::ShadowsocksR {
            cipher,
            password,
            protocol,
            protocol_param,
            obfs,
            obfs_param,
            ..
        } = config
        else {
            unreachable!("ShadowsocksR config");
        };
        let len = match cipher.as_str() {
            "aes-128-cfb" | "aes-128-ctr" | "rc4-md5" | "none" | "dummy" => 16,
            "aes-256-cfb" | "aes-256-ctr" | "chacha20" | "chacha20-ietf" => 32,
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "ShadowsocksR cipher {cipher:?}"
                )))
            }
        };
        let key = evp_bytes_to_key(password, len);
        let method = match cipher.as_str() {
            "rc4-md5" => Method::Rc4(key[..16].try_into().unwrap()),
            "chacha20" | "chacha20-ietf" => Method::ChaCha(key, cipher.ends_with("-ietf")),
            "none" | "dummy" => Method::Plain,
            _ => Method::Aes(
                Aes::new(&key[..len]),
                if cipher.ends_with("-ctr") {
                    Mode::Ctr
                } else {
                    Mode::Cfb
                },
            ),
        };
        let protocol = match protocol.as_str() {
            "auth_chain_a" => Protocol::Chain(Arc::new(chain::Auth::new(
                &key[..len],
                protocol_param.as_deref(),
            )?)),
            "auth_sha1_v4" => Protocol::Sha1(Arc::new(sha1_v4::Auth::new(&key[..len]))),
            protocol => auth::Auth::new(protocol, &key[..len], protocol_param.as_deref())?
                .map_or(Protocol::Origin, Protocol::Aes),
        };
        let mut ticket = None;
        let obfs = match obfs.as_str() {
            "" | "plain" => None,
            "http_simple" | "http_simple_compatible" => {
                Some(HttpSimple::new(&endpoint, obfs_param.as_deref(), false)?)
            }
            "http_post" | "http_post_compatible" => {
                Some(HttpSimple::new(&endpoint, obfs_param.as_deref(), true)?)
            }
            "tls1.2_ticket_auth" | "tls1.2_ticket_auth_compatible" | "tls1.2_ticket_fastauth" => {
                let host = endpoint.target.host();
                ticket = Some(ticket::Ticket::new(
                    &key[..len],
                    obfs_param.as_deref().unwrap_or(&host),
                )?);
                None
            }
            _ => {
                return Err(CoreError::Unsupported(format!(
                    "ShadowsocksR obfs {obfs:?}"
                )))
            }
        };
        Ok(Self {
            endpoint,
            method,
            obfs,
            ticket,
            protocol,
        })
    }

    pub(super) async fn connect(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut iv = [0; BLOCK];
        let iv_len = self.method.iv_len();
        OsRng
            .try_fill_bytes(&mut iv[..iv_len])
            .map_err(io::Error::other)?;
        let mut header = Vec::new();
        append_socks_target(&mut header, target)?;
        let mut request = iv[..iv_len].to_vec();
        let mut chain = None;
        match &self.protocol {
            Protocol::Origin => request.extend_from_slice(&header),
            Protocol::Aes(auth) => {
                request.extend_from_slice(&auth.request(&iv[..iv_len], &header)?)
            }
            Protocol::Sha1(auth) => {
                request.extend_from_slice(&auth.request(&iv[..iv_len], &header)?)
            }
            Protocol::Chain(auth) => {
                let overhead = if self.ticket.is_some() { 9 } else { 4 };
                chain = Some(auth.request(&iv[..iv_len], &header, overhead, &mut request)?);
            }
        };
        let mut writer = self.method.cipher(iv);
        writer.apply(&mut request[iv_len..], true)?;
        let mut stream = self.endpoint.connect().await?;
        if let Some(ticket) = &self.ticket {
            stream = ticket.connect(stream).await?;
        }
        if let Some(obfs) = &self.obfs {
            stream.write_all(&obfs.encode(&request)).await?;
        } else {
            stream.write_all(&request).await?;
        }
        stream.flush().await?;

        let (read, write) = tokio::io::split(stream);
        let obfs = self.obfs.is_some();
        let method = self.method.clone();
        let reader = Box::pin(async move {
            let mut read = BufReader::with_capacity(64 * 1024, read);
            if obfs {
                http::read_header(&mut read, &mut (64 * 1024))
                    .await
                    .map_err(io::Error::other)?;
            }
            let mut iv = [0; BLOCK];
            if iv_len > 0 {
                if read.read(&mut iv[..1]).await? == 0 {
                    return Ok(None);
                }
                read.read_exact(&mut iv[1..iv_len]).await?;
            }
            Ok(Some((read, method.cipher(iv))))
        });
        let stream: BoxedStream = Box::new(Stream {
            write,
            reader: Reader::Start(reader),
            writer,
            scratch: Vec::new(),
        });
        Ok(match (&self.protocol, chain) {
            (Protocol::Aes(auth), _) => {
                Box::new(super::frame::Stream::buffered(stream, auth.frame()))
            }
            (Protocol::Sha1(_), _) => {
                Box::new(super::frame::Stream::buffered(stream, sha1_v4::Frames))
            }
            (_, Some(frames)) => Box::new(super::frame::Stream::buffered(stream, frames)),
            _ => stream,
        })
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        Ok(Box::new(PacketSocket {
            relay: udp::Relay::connect(&self.endpoint, &self.endpoint.target).await?,
            method: self.method.clone(),
            protocol: self.protocol.clone(),
            input: Mutex::new(vec![0; udp::MAX_DATAGRAM]),
            output: Mutex::new(Vec::new()),
        }))
    }
}

struct PacketSocket {
    relay: udp::Relay,
    method: Method,
    protocol: Protocol,
    input: Mutex<Vec<u8>>,
    output: Mutex<Vec<u8>>,
}

impl UdpPacketSocket for PacketSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if payload.len() > udp::MAX_DATAGRAM {
                return Err(CoreError::Protocol(
                    "ShadowsocksR UDP datagram is too large".into(),
                ));
            }
            let mut iv = [0; BLOCK];
            let iv_len = self.method.iv_len();
            OsRng
                .try_fill_bytes(&mut iv[..iv_len])
                .map_err(io::Error::other)?;
            let mut wire = self.output.lock().await;
            wire.clear();
            wire.reserve(iv_len + udp::MAX_SOCKS_TARGET + payload.len());
            wire.extend_from_slice(&iv[..iv_len]);
            append_socks_target(&mut wire, target)?;
            wire.extend_from_slice(payload);
            match &self.protocol {
                Protocol::Aes(auth) => auth.encode_udp(&mut wire, iv_len),
                Protocol::Chain(auth) => auth.encode_udp(&mut wire, iv_len)?,
                _ => {}
            }
            if wire.len() > udp::MAX_DATAGRAM {
                return Err(CoreError::Protocol(
                    "ShadowsocksR UDP datagram is too large".into(),
                ));
            }
            self.method.cipher(iv).apply(&mut wire[iv_len..], true)?;
            self.relay.send(&wire).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut wire = self.input.lock().await;
            loop {
                let len = self.relay.recv(&mut wire).await?;
                let iv_len = self.method.iv_len();
                if len <= iv_len {
                    continue;
                }
                let (prefix, packet) = wire[..len].split_at_mut(iv_len);
                let mut iv = [0; BLOCK];
                iv[..iv_len].copy_from_slice(prefix);
                self.method.cipher(iv).apply(packet, false)?;
                let decoded = match &self.protocol {
                    Protocol::Aes(auth) => auth.decode_udp(packet),
                    Protocol::Chain(auth) => auth.decode_udp(packet),
                    _ => Some(&*packet),
                };
                let Some(packet) = decoded else { continue };
                if let Ok(Some((source, offset))) = udp::parse_socks_target(packet) {
                    return Ok((udp::copy_packet(&packet[offset..], buf)?, source));
                }
            }
        })
    }
}

type ReadSide = (BufReader<ReadHalf<BoxedStream>>, StreamCipher);

enum Reader {
    Start(BoxFuture<'static, io::Result<Option<ReadSide>>>),
    Data(ReadSide),
    End,
}

struct Stream {
    write: WriteHalf<BoxedStream>,
    reader: Reader,
    writer: StreamCipher,
    scratch: Vec<u8>,
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Reader::Start(future) = &mut this.reader {
            let result = ready!(future.as_mut().poll(cx));
            this.reader = Reader::End;
            if let Some(reader) = result? {
                this.reader = Reader::Data(reader);
            }
        }
        if let Reader::Data((reader, cipher)) = &mut this.reader {
            let start = buf.filled().len();
            ready!(Pin::new(reader).poll_read(cx, buf))?;
            cipher.apply(&mut buf.filled_mut()[start..], false)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let bytes = &buf[..buf.len().min(WRITE_CHUNK)];
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.scratch.clear();
        this.scratch.extend_from_slice(bytes);
        let mut next = this.writer.clone();
        next.apply(&mut this.scratch, true)?;
        let written = ready!(Pin::new(&mut this.write).poll_write(cx, &this.scratch))?;
        if written == bytes.len() {
            this.writer = next;
        } else {
            // Commit feedback only for bytes accepted by the underlying stream.
            this.scratch[..written].copy_from_slice(&bytes[..written]);
            this.writer.apply(&mut this.scratch[..written], true)?;
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests;
