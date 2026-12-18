use std::{
    future::Future,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{client::ResponseFuture, RecvStream};
use http::{uri::PathAndQuery, HeaderMap, Request, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::http2::{BodyWriter, WRITE_CHUNK};

const MAX_MESSAGE: usize = 4 * 1024 * 1024;

pub(super) fn path(service: &str, multi: bool) -> Result<PathAndQuery> {
    let service = if service.is_empty() {
        "GunService"
    } else {
        service
    };
    if !service
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(CoreError::InvalidConfig("invalid gRPC service name".into()));
    }
    let method = if multi { "TunMulti" } else { "Tun" };
    Ok(format!("/{service}/{method}")
        .parse()
        .expect("validated gRPC path"))
}

pub(super) fn request(authority: String, path: PathAndQuery, tls: bool) -> Result<Request<()>> {
    let uri = Uri::builder()
        .scheme(if tls { "https" } else { "http" })
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|err| CoreError::InvalidConfig(err.to_string()))?;
    Ok(Request::post(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .expect("validated gRPC request"))
}

pub(super) fn stream(response: ResponseFuture, send: BodyWriter, multi: bool) -> BoxedStream {
    Box::new(GrpcStream {
        response: Some(response),
        recv: None,
        send,
        wire: BytesMut::new(),
        data: Bytes::new(),
        done: false,
        read_error: None,
        multi,
    })
}

struct GrpcStream {
    response: Option<ResponseFuture>,
    recv: Option<RecvStream>,
    send: BodyWriter,
    wire: BytesMut,
    data: Bytes,
    done: bool,
    read_error: Option<io::Error>,
    multi: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check_status(headers: &HeaderMap) -> io::Result<bool> {
    if let Some(status) = headers.get("grpc-status") {
        if status != "0" {
            return Err(io::Error::other(format!("gRPC status {status:?}")));
        }
        return Ok(true);
    }
    Ok(false)
}

fn put_varint(buf: &mut BytesMut, mut value: usize) {
    while value >= 128 {
        buf.put_u8((value as u8) | 0x80);
        value >>= 7;
    }
    buf.put_u8(value as u8);
}

fn get_varint(buf: &mut Bytes) -> io::Result<u64> {
    let mut result = 0;
    for shift in (0..64).step_by(7) {
        let byte = buf
            .try_get_u8()
            .map_err(|_| invalid("truncated Protobuf varint"))?;
        if shift == 63 && byte > 1 {
            break;
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Ok(result);
        }
    }
    Err(invalid("oversized Protobuf varint"))
}

fn decode_hunk(mut msg: Bytes, multi: bool) -> io::Result<Bytes> {
    let mut data = Bytes::new();
    let mut combined = BytesMut::new();
    while msg.has_remaining() {
        let tag = get_varint(&mut msg)?;
        let size = match tag & 7 {
            0 if tag >= 8 => {
                get_varint(&mut msg)?;
                continue;
            }
            1 if tag >= 8 => 8,
            2 if tag >= 8 => usize::try_from(get_varint(&mut msg)?)
                .map_err(|_| invalid("invalid Protobuf field length"))?,
            5 if tag >= 8 => 4,
            _ => return Err(invalid("invalid Protobuf field type")),
        };
        if msg.len() < size {
            return Err(invalid("truncated Protobuf field"));
        }
        let field = msg.split_to(size);
        if tag == 0x0a {
            if !multi || data.is_empty() && combined.is_empty() {
                data = field;
            } else {
                if combined.is_empty() {
                    combined.extend_from_slice(&data);
                }
                combined.extend_from_slice(&field);
            }
        }
    }
    Ok(if combined.is_empty() {
        data
    } else {
        combined.freeze()
    })
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.read_error.take() {
            return Poll::Ready(Err(error));
        }
        if this.done {
            return Poll::Ready(Ok(()));
        }
        if let Some(response) = &mut this.response {
            let response = ready!(Pin::new(response).poll(cx)).map_err(io::Error::other)?;
            this.response = None;
            if response.status() != 200
                || !response
                    .headers()
                    .get("content-type")
                    .and_then(|s| s.to_str().ok())
                    .is_some_and(|s| {
                        s == "application/grpc"
                            || s.starts_with("application/grpc+")
                            || s.starts_with("application/grpc;")
                    })
            {
                return Poll::Ready(Err(invalid("invalid gRPC response headers")));
            }
            if check_status(response.headers())? {
                this.done = true;
                return Poll::Ready(Ok(()));
            }
            this.recv = Some(response.into_body());
        }
        let offset = buf.filled().len();
        let mut credit = 0;
        let mut result = this.poll_body(cx, buf, &mut credit);
        if credit != 0 {
            let recv = this.recv.as_mut().expect("gRPC body");
            if let Err(error) = recv.flow_control().release_capacity(credit) {
                if !matches!(result, Poll::Ready(Err(_))) {
                    result = Poll::Ready(Err(io::Error::other(error)));
                }
            }
        }
        if let Poll::Ready(Err(error)) = result {
            this.done = true;
            if buf.filled().len() == offset {
                return Poll::Ready(Err(error));
            }
            this.read_error = Some(error);
            return Poll::Ready(Ok(()));
        }
        if buf.filled().len() != offset {
            return Poll::Ready(Ok(()));
        }
        result
    }
}

impl GrpcStream {
    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        credit: &mut usize,
    ) -> Poll<io::Result<()>> {
        let this = self;
        for _ in 0..32 {
            if this.data.has_remaining() {
                let len = buf.remaining().min(this.data.len());
                buf.put_slice(&this.data.split_to(len));
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if this.wire.len() >= 5 {
                let len = u32::from_be_bytes(this.wire[1..5].try_into().unwrap()) as usize;
                if this.wire[0] != 0 || len > MAX_MESSAGE {
                    return Poll::Ready(Err(invalid(
                        "unsupported gRPC compression or message size",
                    )));
                }
                if this.wire.len() - 5 >= len {
                    this.wire.advance(5);
                    this.data = decode_hunk(this.wire.split_to(len).freeze(), this.multi)?;
                    continue;
                }
            }
            let recv = this
                .recv
                .as_mut()
                .ok_or_else(|| invalid("missing gRPC response"))?;
            if let Some(chunk) = ready!(recv.poll_data(cx)) {
                let chunk = chunk.map_err(io::Error::other)?;
                *credit += chunk.len();
                this.wire.extend_from_slice(&chunk);
            } else {
                if !this.wire.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                let trailers = ready!(recv.poll_trailers(cx)).map_err(io::Error::other)?;
                if let Some(trailers) = trailers {
                    if check_status(&trailers)? {
                        this.done = true;
                        return Poll::Ready(Ok(()));
                    }
                }
                return Poll::Ready(Err(invalid("missing grpc-status trailer")));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.send.ready(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = data.len().min(WRITE_CHUNK);
        let mut frame = BytesMut::with_capacity(9 + len);
        frame.put_u32(0);
        frame.put_u8(0);
        frame.put_u8(0x0a);
        put_varint(&mut frame, len);
        frame.extend_from_slice(&data[..len]);
        let message_len = (frame.len() - 5) as u32;
        frame[1..5].copy_from_slice(&message_len.to_be_bytes());
        self.send.send(cx, frame.freeze())?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_multi_concatenates_repeated_payloads() {
        let wire = Bytes::from_static(b"\x0a\x03one\x10\x01\x0a\x03two");
        assert_eq!(decode_hunk(wire.clone(), true).unwrap(), &b"onetwo"[..]);
        assert_eq!(decode_hunk(wire, false).unwrap(), &b"two"[..]);
        assert_eq!(
            path("GunService", true).unwrap().as_str(),
            "/GunService/TunMulti"
        );
    }
}
