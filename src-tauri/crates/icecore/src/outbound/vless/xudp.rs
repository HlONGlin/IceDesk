use bytes::{Buf, BytesMut};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

use crate::{
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, UdpPacketSocket},
    types::TargetAddr,
};

use super::{append_address, udp, AddressFormat};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const UDP: u8 = 2;
const MAX_METADATA: usize = 512;

pub(super) struct Socket {
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
    initial: TargetAddr,
    udp443: bool,
}

struct Reader {
    stream: ReadHalf<BoxedStream>,
    buffered: BytesMut,
}

struct Writer {
    stream: WriteHalf<BoxedStream>,
    global_id: [u8; 8],
    first: bool,
    failed: bool,
}

impl Socket {
    pub(super) fn new(stream: BoxedStream, initial: TargetAddr) -> Self {
        let (read, write) = io::split(stream);
        Self {
            reader: Mutex::new(Reader {
                stream: read,
                buffered: BytesMut::new(),
            }),
            writer: Mutex::new(Writer {
                stream: write,
                global_id: rand::random(),
                first: true,
                failed: false,
            }),
            initial,
            udp443: true,
        }
    }

    #[cfg(feature = "proto-vless")]
    pub(super) fn with_udp443(mut self, allow: bool) -> Self {
        self.udp443 = allow;
        self
    }
}

impl UdpPacketSocket for Socket {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if !self.udp443 && target.port() == 443 {
                return Err(CoreError::Unsupported(
                    "UDP port 443 requires xtls-rprx-vision-udp443".into(),
                ));
            }
            let len = u16::try_from(data.len()).map_err(|_| invalid("payload too long"))?;
            let mut writer = self.writer.lock().await;
            if writer.failed {
                return Err(CoreError::Closed);
            }
            let mut frame = Vec::with_capacity(32 + data.len());
            frame.extend_from_slice(&[
                0,
                0,
                0,
                0,
                if writer.first { NEW } else { KEEP },
                DATA,
                UDP,
            ]);
            frame.extend_from_slice(&target.port().to_be_bytes());
            append_address(&mut frame, target, AddressFormat::V2ray)?;
            if writer.first {
                frame.extend_from_slice(&writer.global_id);
            }
            let metadata = (frame.len() - 2) as u16;
            frame[..2].copy_from_slice(&metadata.to_be_bytes());
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(data);
            // A cancelled write may have emitted a partial frame.
            writer.failed = true;
            writer.stream.write_all(&frame).await?;
            writer.stream.flush().await?;
            writer.first = false;
            writer.failed = false;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(&'a self, out: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            loop {
                reader.fill(2).await?;
                let size =
                    usize::from(u16::from_be_bytes(reader.buffered[..2].try_into().unwrap()));
                if !(4..=MAX_METADATA).contains(&size) {
                    return Err(invalid("invalid metadata size"));
                }
                let offset = 2 + size;
                reader.fill(offset).await?;
                let status = reader.buffered[4];
                let options = reader.buffered[5];
                if status == END || options & ERROR != 0 {
                    return Err(CoreError::Closed);
                }
                if !matches!(status, KEEP | KEEP_ALIVE)
                    || reader.buffered[2..4] != [0, 0] && status == KEEP
                {
                    return Err(invalid("unexpected session or status"));
                }
                if options & DATA == 0 {
                    reader.buffered.advance(offset);
                    continue;
                }
                reader.fill(offset + 2).await?;
                let len = usize::from(u16::from_be_bytes(
                    reader.buffered[offset..offset + 2].try_into().unwrap(),
                ));
                let end = offset + 2 + len;
                reader.fill(end).await?;
                let packet = reader.buffered.split_to(end);
                if status == KEEP_ALIVE {
                    continue;
                }
                let source = if size == 4 {
                    self.initial.clone()
                } else {
                    address(&packet[6..offset])?
                };
                return Ok((udp::copy_packet(&packet[offset + 2..], out)?, source));
            }
        })
    }
}

impl Reader {
    async fn fill(&mut self, size: usize) -> Result<()> {
        while self.buffered.len() < size {
            self.buffered.reserve(size - self.buffered.len());
            if self.stream.read_buf(&mut self.buffered).await? == 0 {
                return Err(CoreError::Closed);
            }
        }
        Ok(())
    }
}

fn address(wire: &[u8]) -> Result<TargetAddr> {
    let &[UDP, port_high, port_low, kind, ref addr @ ..] = wire else {
        return Err(invalid("missing UDP address"));
    };
    let kind = match kind {
        1 => 1,
        2 => 3,
        3 => 4,
        _ => return Err(invalid("unknown address type")),
    };
    let len = match kind {
        1 => 4,
        4 => 16,
        _ => 1 + usize::from(*addr.first().ok_or_else(|| invalid("empty domain"))?),
    };
    let mut socks = vec![kind];
    socks.extend_from_slice(
        addr.get(..len)
            .ok_or_else(|| invalid("truncated address"))?,
    );
    socks.extend_from_slice(&[port_high, port_low]);
    udp::parse_socks_target(&socks)?
        .map(|(addr, _)| addr)
        .ok_or_else(|| invalid("truncated address"))
}

fn invalid(message: &str) -> CoreError {
    CoreError::Protocol(format!("VLESS XUDP: {message}"))
}
