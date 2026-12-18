use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{poll_read_field, ResponseStream};
use crate::outbound::tls::ClientStream;

pub(super) const FLOW: &str = "xtls-rprx-vision";
const FRAME_MAX: usize = 8 * 1024;
const CONTENT_MAX: usize = FRAME_MAX - 21;
// Xray ends padding one block before its shared eight-block TLS filter expires.
const NON_TLS_PADDING_LIMIT: usize = 7;
const MAX_SERVER_HELLO: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl Command {
    fn parse(byte: u8) -> io::Result<Self> {
        match byte {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            _ => Err(invalid("invalid Vision command")),
        }
    }
}

enum ReadState {
    Uuid([u8; 16], usize),
    Header([u8; 5], usize),
    Frame {
        command: Command,
        content: usize,
        padding: usize,
    },
    Tls,
    Direct,
    Eof,
    Failed,
}

pub(super) struct Vision {
    io: ResponseStream<ClientStream>,
    uuid: [u8; 16],
    read: ReadState,
    hello: ServerHello,
    uplink: Records,
    written_frames: usize,
    command: Command,
    pending: Vec<u8>,
    sent: usize,
    initial_flushed: bool,
    direct_write: bool,
    failed_write: bool,
}

impl Vision {
    pub(super) fn new(io: ResponseStream<ClientStream>, uuid: [u8; 16], request: Vec<u8>) -> Self {
        Self {
            io,
            uuid,
            read: ReadState::Uuid([0; 16], 0),
            hello: ServerHello::default(),
            uplink: Records::default(),
            written_frames: 0,
            command: Command::Continue,
            pending: request,
            sent: 0,
            initial_flushed: false,
            direct_write: false,
            failed_write: false,
        }
    }

    fn decode(&mut self, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut discard = [0; 1024];
        for _ in 0..64 {
            match &mut self.read {
                ReadState::Uuid(uuid, offset) => {
                    if !ready!(poll_read_field(&mut self.io, cx, uuid, offset))? {
                        self.read = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    if uuid != &self.uuid {
                        return Poll::Ready(Err(invalid("Vision response UUID mismatch")));
                    }
                    self.read = ReadState::Header([0; 5], 0);
                }
                ReadState::Header(header, offset) => {
                    if !ready!(poll_read_field(&mut self.io, cx, header, offset))? {
                        self.read = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    self.read = ReadState::Frame {
                        command: Command::parse(header[0])?,
                        content: usize::from(u16::from_be_bytes([header[1], header[2]])),
                        padding: usize::from(u16::from_be_bytes([header[3], header[4]])),
                    };
                }
                ReadState::Frame {
                    command,
                    content,
                    padding,
                } => {
                    if *content != 0 {
                        let limit = output.remaining().min(*content);
                        let start = output.filled().len();
                        let mut part = ReadBuf::new(output.initialize_unfilled_to(limit));
                        ready!(Pin::new(&mut self.io).poll_read(cx, &mut part))?;
                        let count = part.filled().len();
                        if count == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        output.advance(count);
                        *content -= count;
                        self.hello.observe(&output.filled()[start..]);
                        return Poll::Ready(Ok(()));
                    }
                    if *padding != 0 {
                        let limit = (*padding).min(discard.len());
                        let mut part = ReadBuf::new(&mut discard[..limit]);
                        ready!(Pin::new(&mut self.io).poll_read(cx, &mut part))?;
                        if part.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *padding -= part.filled().len();
                        continue;
                    }
                    self.read = match command {
                        Command::Continue => ReadState::Header([0; 5], 0),
                        Command::End => {
                            self.io.stream.io_mut().disable_record_boundaries();
                            ReadState::Tls
                        }
                        Command::Direct => {
                            if self.hello.status != HelloStatus::Tls13
                                || !self.io.stream.is_clean_direct_boundary()
                            {
                                return Poll::Ready(Err(invalid(
                                    "invalid Vision direct transition",
                                )));
                            }
                            ReadState::Direct
                        }
                    };
                }
                ReadState::Tls | ReadState::Direct => {
                    let start = output.filled().len();
                    if matches!(self.read, ReadState::Direct) {
                        ready!(
                            Pin::new(&mut self.io.stream.io_mut().stream).poll_read(cx, output)
                        )?;
                    } else {
                        ready!(Pin::new(&mut self.io).poll_read(cx, output))?;
                    }
                    if output.filled().len() == start {
                        self.read = ReadState::Eof;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed => return Poll::Ready(Err(invalid("Vision read failed"))),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed_write {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while self.sent < self.pending.len() {
            match ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.sent..])) {
                Ok(0) => {
                    self.failed_write = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(count) => self.sent += count,
                Err(error) => {
                    self.failed_write = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.pending.clear();
        self.sent = 0;
        if self.command == Command::Direct && !self.direct_write {
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.direct_write = true;
        }
        Poll::Ready(Ok(()))
    }

    fn frame(&mut self, data: &[u8]) {
        let tls =
            !self.uplink.invalid && (self.uplink.is_tls || self.hello.status == HelloStatus::Tls13);
        let padding = if data.is_empty() || (tls && data.len() < 900) {
            900 + rand::random_range(0..500) - data.len()
        } else {
            rand::random_range(0..256)
        }
        .min(CONTENT_MAX - data.len());
        if self.written_frames == 0 {
            self.pending.extend_from_slice(&self.uuid);
        }
        self.written_frames += 1;
        self.pending.push(self.command as u8);
        self.pending
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.pending
            .extend_from_slice(&(padding as u16).to_be_bytes());
        self.pending.extend_from_slice(data);
        self.pending.resize(self.pending.len() + padding, 0);
    }

    fn poll_start(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.written_frames == 0 {
            // Server-first protocols still need a complete first Vision block.
            self.frame(&[]);
        }
        ready!(self.drain(cx))?;
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.initial_flushed = true;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Vision {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.initial_flushed && this.written_frames <= 1 {
            ready!(this.poll_start(cx))?;
        }
        let result = this.decode(cx, output);
        if matches!(result, Poll::Ready(Err(_))) {
            this.read = ReadState::Failed;
        }
        result
    }
}

impl AsyncWrite for Vision {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Keep the VLESS header and initial Vision UUID/frame in one outer TLS write.
        if this.written_frames != 0 {
            ready!(this.drain(cx))?;
        }
        match this.command {
            Command::End => return Pin::new(&mut this.io).poll_write(cx, input),
            Command::Direct => {
                return Pin::new(&mut this.io.stream.io_mut().stream).poll_write(cx, input)
            }
            Command::Continue => {}
        }
        let count = input.len().min(CONTENT_MAX);
        let allow_direct = this.hello.status == HelloStatus::Tls13;
        let (count, app_data) = this.uplink.consume(&input[..count], allow_direct);
        if app_data {
            this.command = Command::Direct;
        } else if this.uplink.invalid
            || (this.written_frames + 1 >= NON_TLS_PADDING_LIMIT
                && this.hello.status == HelloStatus::Pending)
        {
            this.command = Command::End;
        }
        this.frame(&input[..count]);
        if let Poll::Ready(Err(error)) = this.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.written_frames <= 1 && !this.initial_flushed {
            return this.poll_start(cx);
        }
        ready!(this.drain(cx))?;
        if this.direct_write {
            Pin::new(&mut this.io.stream.io_mut().stream).poll_flush(cx)
        } else {
            Pin::new(&mut this.io).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.written_frames == 0 {
            this.frame(&[]);
        }
        ready!(this.drain(cx))?;
        if this.direct_write {
            Pin::new(&mut this.io.stream.io_mut().stream).poll_shutdown(cx)
        } else {
            Pin::new(&mut this.io).poll_shutdown(cx)
        }
    }
}

#[derive(Default)]
struct Records {
    header: [u8; 5],
    offset: usize,
    remaining: usize,
    is_tls: bool,
    invalid: bool,
    app_data: bool,
}

impl Records {
    fn consume(&mut self, data: &[u8], allow_direct: bool) -> (usize, bool) {
        let mut pos = 0;
        while !self.invalid && pos < data.len() {
            if self.remaining == 0 {
                let n = (5 - self.offset).min(data.len() - pos);
                self.header[self.offset..self.offset + n].copy_from_slice(&data[pos..pos + n]);
                self.offset += n;
                pos += n;
                if !(0x14..=0x17).contains(&self.header[0])
                    || (self.offset >= 2 && self.header[1] != 3)
                    || (self.offset >= 3 && self.header[2] > 3)
                {
                    self.invalid = true;
                    break;
                }
                if self.offset < 5 {
                    break;
                }
                let [kind, major, minor, high, low] = self.header;
                self.remaining = usize::from(u16::from_be_bytes([high, low]));
                self.offset = 0;
                self.invalid = !(0x14..=0x17).contains(&kind)
                    || major != 3
                    || minor > 3
                    || self.remaining == 0
                    || self.remaining > 16_640;
                if self.invalid {
                    break;
                }
                self.is_tls = true;
                self.app_data = allow_direct && kind == 0x17 && minor == 3;
            }
            let n = self.remaining.min(data.len() - pos);
            pos += n;
            self.remaining -= n;
            if self.remaining == 0 && self.app_data {
                return (pos, true);
            }
        }
        (data.len(), false)
    }
}

#[derive(Default, PartialEq, Eq)]
enum HelloStatus {
    #[default]
    Pending,
    Tls13,
    Other,
}

#[derive(Default)]
struct ServerHello {
    status: HelloStatus,
    record: [u8; 5],
    offset: usize,
    remaining: usize,
    handshake: Vec<u8>,
}

impl ServerHello {
    fn observe(&mut self, mut data: &[u8]) {
        while self.status == HelloStatus::Pending && !data.is_empty() {
            if self.remaining == 0 {
                let n = (5 - self.offset).min(data.len());
                self.record[self.offset..self.offset + n].copy_from_slice(&data[..n]);
                self.offset += n;
                data = &data[n..];
                if self.offset < 5 {
                    break;
                }
                let [kind, major, minor, high, low] = self.record;
                self.remaining = usize::from(u16::from_be_bytes([high, low]));
                self.offset = 0;
                if kind != 0x16 || major != 3 || minor > 3 || self.remaining == 0 {
                    self.status = HelloStatus::Other;
                    break;
                }
            }
            let count = data
                .len()
                .min(self.remaining)
                .min(MAX_SERVER_HELLO - self.handshake.len());
            self.handshake.extend_from_slice(&data[..count]);
            data = &data[count..];
            self.remaining -= count;
            if let [kind, a, b, c, ..] = self.handshake.as_slice() {
                let len = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
                if *kind != 2 || len > MAX_SERVER_HELLO {
                    self.status = HelloStatus::Other;
                } else if self.handshake.len() >= len {
                    self.status = if tls13_server_hello(&self.handshake[4..len]) {
                        HelloStatus::Tls13
                    } else {
                        HelloStatus::Other
                    };
                }
            }
        }
        if self.status != HelloStatus::Pending {
            self.handshake = Vec::new();
        }
    }
}

fn tls13_server_hello(hello: &[u8]) -> bool {
    if !hello.starts_with(&[3, 3]) {
        return false;
    }
    let Some(&sid) = hello.get(34) else {
        return false;
    };
    let Some([0x13, 1..=4, 0, high, low, extensions @ ..]) = hello.get(35 + usize::from(sid)..)
    else {
        return false;
    };
    if extensions.len() != usize::from(u16::from_be_bytes([*high, *low])) {
        return false;
    }
    let mut extensions = extensions;
    while let [a, b, high, low, rest @ ..] = extensions {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let Some((value, next)) = rest.split_at_checked(length) else {
            return false;
        };
        if [*a, *b] == [0, 43] {
            return value == [3, 4];
        }
        extensions = next;
    }
    false
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(all(test, feature = "full"))]
mod tests;
