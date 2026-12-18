use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use md5::{Digest, Md5};
use rand::{rngs::OsRng, TryRngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use tokio::{
    io::{
        self as tokio_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
        ReadHalf, WriteHalf,
    },
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{CoreError, Result},
    outbound::{
        crypto_stream::{Aes, Cipher},
        poll_buffered_field,
        udp::{copy_packet, packet_address, parse_packet_address},
    },
    traits::{BoxFuture, BoxedStream, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    aead::{kdf, open_response, ResponseField},
    shake::Shake,
    Direction, Security, Session, AUTHENTICATED_LENGTH, CHUNK_MASK, GLOBAL_PADDING, TAG,
};
const MAX_WIRE_CHUNK: usize = 16 * 1024;
const MAX_PADDING: usize = 63;
pub(super) const MAX_SEND_CHUNK: usize = MAX_WIRE_CHUNK - 2 - TAG;

struct Chunks {
    cipher: Option<LessSafeKey>,
    length_cipher: Option<(LessSafeKey, [u8; 12])>,
    shake: Option<Shake>,
    options: u8,
    iv: [u8; 12],
    counter: u32,
}

impl Chunks {
    fn key(security: Security, key: &[u8; 16]) -> Option<LessSafeKey> {
        let unbound = match security {
            Security::Aes128Gcm => UnboundKey::new(&AES_128_GCM, key),
            Security::ChaCha20Poly1305 => {
                let mut extended = [0; 32];
                let first = Md5::digest(key);
                extended[..16].copy_from_slice(&first);
                extended[16..].copy_from_slice(&Md5::digest(first));
                UnboundKey::new(&CHACHA20_POLY1305, &extended)
            }
            Security::None | Security::Zero => return None,
        };
        Some(LessSafeKey::new(
            unbound.expect("valid VMess chunk key length"),
        ))
    }

    fn new(security: Security, direction: Direction, request: Direction, options: u8) -> Self {
        Self {
            cipher: Self::key(security, &direction.key),
            length_cipher: (options & AUTHENTICATED_LENGTH != 0).then(|| {
                let key = kdf(&request.key, &[b"auth_len"]);
                (
                    Self::key(security, key[..16].try_into().unwrap()).expect("AEAD security"),
                    request.iv[..12].try_into().unwrap(),
                )
            }),
            shake: (options & (CHUNK_MASK | GLOBAL_PADDING) != 0).then(|| Shake::new(direction.iv)),
            options,
            iv: direction.iv[..12].try_into().expect("12-byte nonce"),
            counter: 0,
        }
    }

    fn length_width(&self) -> usize {
        if self.length_cipher.is_some() {
            2 + TAG
        } else {
            2
        }
    }

    fn max_payload(&self) -> usize {
        MAX_WIRE_CHUNK
            - self.length_width()
            - TAG
            - if self.options & GLOBAL_PADDING != 0 {
                MAX_PADDING
            } else {
                0
            }
    }

    fn padding_and_mask(&mut self) -> (usize, u16) {
        let Some(shake) = self.shake.as_mut() else {
            return (0, 0);
        };
        let padding = if self.options & GLOBAL_PADDING != 0 {
            usize::from(shake.next_u16() & 63)
        } else {
            0
        };
        let mask = if self.options & CHUNK_MASK != 0 && self.length_cipher.is_none() {
            shake.next_u16()
        } else {
            0
        };
        (padding, mask)
    }

    fn overhead(&self) -> usize {
        self.cipher
            .as_ref()
            .map_or(0, |key| key.algorithm().tag_len())
    }

    fn nonce(counter: u32, mut iv: [u8; 12]) -> io::Result<Nonce> {
        let value =
            u16::try_from(counter).map_err(|_| io::Error::other("VMess chunk nonce exhausted"))?;
        iv[..2].copy_from_slice(&value.to_be_bytes());
        Ok(Nonce::assume_unique_for_key(iv))
    }

    fn encode(&mut self, data: &[u8], frame: &mut Vec<u8>) -> io::Result<()> {
        let (padding, mask) = self.padding_and_mask();
        let size = (data.len() + self.overhead() + padding) as u16;
        frame.reserve(self.length_width() + usize::from(size));
        if let Some((cipher, iv)) = &self.length_cipher {
            let mut length = (size - TAG as u16).to_be_bytes();
            let tag = cipher
                .seal_in_place_separate_tag(
                    Self::nonce(self.counter, *iv)?,
                    Aad::empty(),
                    &mut length,
                )
                .map_err(|_| io::Error::other("VMess length encryption failed"))?;
            frame.extend_from_slice(&length);
            frame.extend_from_slice(tag.as_ref());
        } else {
            frame.extend_from_slice(&(size ^ mask).to_be_bytes());
        }
        let start = frame.len();
        frame.extend_from_slice(data);
        let Some(cipher) = &self.cipher else {
            return Ok(());
        };
        // Leave the final distinct nonce for the authenticated end marker.
        if !data.is_empty() && self.counter == u32::from(u16::MAX) {
            return Err(io::Error::other("VMess chunk nonce exhausted"));
        }
        let nonce = Self::nonce(self.counter, self.iv)?;
        let tag = cipher
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut frame[start..])
            .map_err(|_| io::Error::other("VMess chunk encryption failed"))?;
        frame.extend_from_slice(tag.as_ref());
        let padding_start = frame.len();
        frame.resize(padding_start + padding, 0);
        if padding != 0 {
            OsRng
                .try_fill_bytes(&mut frame[padding_start..])
                .map_err(io::Error::other)?;
        }
        self.counter += 1;
        Ok(())
    }

    fn decode_length(&mut self, length: &mut [u8]) -> io::Result<(usize, usize)> {
        let (padding, mask) = self.padding_and_mask();
        let size = if let Some((cipher, iv)) = &self.length_cipher {
            let clear = cipher
                .open_in_place(Self::nonce(self.counter, *iv)?, Aad::empty(), length)
                .map_err(|_| invalid("VMess chunk length authentication failed"))?;
            usize::from(u16::from_be_bytes(
                clear.try_into().expect("two-byte length"),
            )) + TAG
        } else {
            usize::from(u16::from_be_bytes([length[0], length[1]]) ^ mask)
        };
        if !(self.overhead() + padding..=MAX_WIRE_CHUNK).contains(&size) {
            return Err(invalid("invalid VMess chunk length"));
        }
        Ok((size, padding))
    }

    fn decode(&mut self, frame: &mut Vec<u8>) -> io::Result<()> {
        let Some(cipher) = &self.cipher else {
            return Ok(());
        };
        let nonce = Self::nonce(self.counter, self.iv)?;
        let plaintext_len = cipher
            .open_in_place(nonce, Aad::empty(), frame)
            .map_err(|_| invalid("VMess chunk authentication failed"))?
            .len();
        frame.truncate(plaintext_len);
        self.counter += 1;
        Ok(())
    }
}

enum ReadState {
    HeaderLength,
    Header,
    LegacyHeader,
    LegacyCommand,
    Length,
    Chunk(usize),
    Plaintext,
    Raw,
    Eof,
    Failed,
}

#[derive(PartialEq)]
enum WriteState {
    Open,
    Ending,
    Closed,
    Failed,
}

pub(super) struct VmessStream {
    stream: BufReader<BoxedStream>,
    reader: Chunks,
    writer: Chunks,
    response: Direction,
    auth: u8,
    read_state: ReadState,
    input: Vec<u8>,
    input_length: usize,
    read_offset: usize,
    read_error: Option<io::Error>,
    write_state: WriteState,
    output: Vec<u8>,
    write_offset: usize,
    raw: bool,
    packets: bool,
}

impl VmessStream {
    pub(super) fn new(stream: BoxedStream, security: Security, session: Session) -> Self {
        let raw = matches!(security, Security::Zero);
        Self {
            stream: BufReader::with_capacity(128 * 1024, stream),
            reader: Chunks::new(
                security,
                session.inbound,
                session.outbound,
                session.chunk_options,
            ),
            writer: Chunks::new(
                security,
                session.outbound,
                session.outbound,
                session.chunk_options,
            ),
            response: session.inbound,
            auth: session.auth,
            read_state: if session.legacy {
                ReadState::LegacyHeader
            } else {
                ReadState::HeaderLength
            },
            input: Vec::with_capacity(if raw { 256 } else { MAX_WIRE_CHUNK }),
            input_length: if session.legacy { 4 } else { 2 + TAG },
            read_offset: 0,
            read_error: None,
            write_state: WriteState::Open,
            output: Vec::with_capacity(if raw { 0 } else { MAX_WIRE_CHUNK }),
            write_offset: 0,
            raw,
            packets: false,
        }
    }

    fn begin_body(&mut self) {
        self.input_length = self.reader.length_width();
        self.read_state = if self.raw {
            ReadState::Raw
        } else {
            ReadState::Length
        };
    }

    fn poll_decode(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..64 {
            match self.read_state {
                ReadState::Plaintext => {
                    let data = &self.input[self.read_offset..];
                    let count = data.len().min(output.remaining());
                    output.put_slice(&data[..count]);
                    self.read_offset += count;
                    if self.read_offset == self.input.len() {
                        self.read_offset = 0;
                        self.input.clear();
                        self.input_length = self.reader.length_width();
                        self.read_state = ReadState::Length;
                    }
                    if self.packets || output.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Raw => return Pin::new(&mut self.stream).poll_read(cx, output),
                ReadState::Failed => return Poll::Ready(Err(invalid("VMess read stream failed"))),
                _ => {}
            }

            if !ready!(poll_buffered_field(
                &mut self.stream,
                cx,
                &mut self.input,
                self.input_length,
            ))? {
                if matches!(self.read_state, ReadState::Length) {
                    self.read_state = ReadState::Eof;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_offset = 0;
            match self.read_state {
                ReadState::LegacyHeader => {
                    Cipher::new(self.response.iv).cfb(
                        &Aes::new(&self.response.key),
                        &mut self.input,
                        false,
                    );
                    if self.input[0] != self.auth {
                        return Poll::Ready(Err(invalid("invalid legacy VMess response header")));
                    }
                    let command_length = usize::from(self.input[3]);
                    if command_length != 0 {
                        self.input_length = command_length;
                        self.read_state = ReadState::LegacyCommand;
                        self.input.clear();
                        continue;
                    }
                    self.begin_body();
                }
                ReadState::LegacyCommand => {
                    self.begin_body();
                }
                ReadState::HeaderLength => {
                    let size =
                        open_response(self.response, ResponseField::Length, &mut self.input)?;
                    let size = usize::from(u16::from_be_bytes([size[0], size[1]]));
                    if !(4..=259).contains(&size) {
                        return Poll::Ready(Err(invalid("invalid VMess response header length")));
                    }
                    self.input_length = size + TAG;
                    self.read_state = ReadState::Header;
                }
                ReadState::Header => {
                    let header =
                        open_response(self.response, ResponseField::Payload, &mut self.input)?;
                    if header[0] != self.auth || header.len() != 4 + usize::from(header[3]) {
                        return Poll::Ready(Err(invalid("invalid VMess response header")));
                    }
                    self.begin_body();
                }
                ReadState::Length => {
                    let (size, padding) = self.reader.decode_length(&mut self.input)?;
                    self.input_length = size;
                    self.read_state = ReadState::Chunk(padding);
                }
                ReadState::Chunk(padding) => {
                    self.input.truncate(self.input.len() - padding);
                    self.reader.decode(&mut self.input)?;
                    self.read_state = if self.input.is_empty() {
                        ReadState::Eof
                    } else {
                        ReadState::Plaintext
                    };
                    continue;
                }
                _ => unreachable!(),
            }
            self.input.clear();
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_state == WriteState::Failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while self.write_offset < self.output.len() {
            match ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.output[self.write_offset..])
            ) {
                Ok(0) => {
                    self.write_state = WriteState::Failed;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(size) => self.write_offset += size,
                Err(error) => {
                    self.write_state = WriteState::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.output.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn encode(&mut self, data: &[u8]) -> io::Result<()> {
        self.writer.encode(data, &mut self.output).inspect_err(|_| {
            self.write_state = WriteState::Failed;
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let Some(error) = this.read_error.take() {
            return Poll::Ready(Err(error));
        }
        let offset = output.filled().len();
        match this.poll_decode(cx, output) {
            Poll::Ready(Err(error)) => {
                this.read_state = ReadState::Failed;
                if output.filled().len() == offset {
                    return Poll::Ready(Err(error));
                }
                this.read_error = Some(error);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if output.filled().len() != offset => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.write_state != WriteState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.raw {
            return Pin::new(&mut this.stream).poll_write(cx, input);
        }
        ready!(this.poll_drain(cx))?;
        let count = input.len().min(this.writer.max_payload());
        this.encode(&input[..count])?;
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_state == WriteState::Closed {
            return Poll::Ready(Ok(()));
        }
        if this.raw {
            this.write_state = WriteState::Ending;
            ready!(Pin::new(&mut this.stream).poll_shutdown(cx))?;
            this.write_state = WriteState::Closed;
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_drain(cx))?;
        if this.write_state == WriteState::Open {
            this.encode(b"")?;
            this.write_state = WriteState::Ending;
            ready!(this.poll_drain(cx))?;
        }
        // A VMess end marker half-closes the byte stream. Keep the transport
        // open for responses, including WebSocket transports with a full close.
        ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
        this.write_state = WriteState::Closed;
        Poll::Ready(Ok(()))
    }
}

pub(super) struct PacketSocket {
    target: Option<TargetAddr>,
    max_payload: usize,
    reader: Mutex<(ReadHalf<VmessStream>, Vec<u8>)>,
    writer: Mutex<WriteHalf<VmessStream>>,
    closed: CancellationToken,
}

impl PacketSocket {
    pub(super) fn new(mut stream: VmessStream, target: Option<TargetAddr>) -> Self {
        let max_payload = stream.writer.max_payload();
        stream.packets = true;
        let (reader, writer) = tokio_io::split(stream);
        Self {
            target,
            max_payload,
            reader: Mutex::new((reader, vec![0; MAX_WIRE_CHUNK])),
            writer: Mutex::new(writer),
            closed: CancellationToken::new(),
        }
    }
}

impl UdpPacketSocket for PacketSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let encoded;
            let packet = match &self.target {
                Some(destination) if target != destination => {
                    return Err(CoreError::InvalidAddress(format!(
                        "VMess UDP tunnel is bound to {destination}, received {target}",
                    )));
                }
                Some(_) => payload,
                None => {
                    let mut address = packet_address(target)?;
                    address.extend_from_slice(payload);
                    encoded = address;
                    &encoded
                }
            };
            if packet.len() > self.max_payload {
                return Err(CoreError::Protocol("VMess datagram is too large".into()));
            }
            let mut writer = self.writer.lock().await;
            let guard = self.closed.clone().drop_guard();
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(CoreError::Closed),
                result = async { writer.write_all(packet).await?; writer.flush().await } => {
                    result?;
                    guard.disarm();
                    Ok(payload.len())
                }
            }
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            let (stream, packet) = &mut *reader;
            // A full-size read consumes exactly one decoded chunk even if the
            // caller's buffer is too short for that packet.
            let result = tokio::select! {
                biased;
                _ = self.closed.cancelled() => return Err(CoreError::Closed),
                result = stream.read(packet) => result,
            };
            match result {
                Ok(size) if size != 0 => {
                    let (source, offset) = match &self.target {
                        Some(destination) => (destination.clone(), 0),
                        None => parse_packet_address(&packet[..size])?,
                    };
                    Ok((copy_packet(&packet[offset..size], buf)?, source))
                }
                result => {
                    self.closed.cancel();
                    result?;
                    Err(CoreError::Closed)
                }
            }
        })
    }
}
