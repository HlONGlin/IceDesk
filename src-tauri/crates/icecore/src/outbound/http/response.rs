use crate::traits::BoxedStream;
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

pub(in crate::outbound) fn skip_response(stream: BoxedStream) -> BoxedStream {
    checked_response(stream, |header| {
        if header.starts_with(b"HTTP/1.") {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    })
}

pub(in crate::outbound) fn checked_response(
    stream: BoxedStream,
    verify: impl FnOnce(&[u8]) -> io::Result<()> + Send + 'static,
) -> BoxedStream {
    Box::new(RawHttp {
        stream: BufReader::new(stream),
        header: Vec::new(),
        ready: false,
        verify: Some(Box::new(verify)),
    })
}

type Verify = Box<dyn FnOnce(&[u8]) -> io::Result<()> + Send>;

struct RawHttp {
    stream: BufReader<BoxedStream>,
    header: Vec<u8>,
    ready: bool,
    verify: Option<Verify>,
}

impl AsyncRead for RawHttp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        while !this.ready {
            if this.verify.is_none() {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            let chunk = ready!(Pin::new(&mut this.stream).poll_fill_buf(cx))?;
            if chunk.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let mut length = 0;
            for &byte in chunk {
                length += 1;
                this.header.push(byte);
                if this.header.len() > 64 * 1024 {
                    this.verify = None;
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                if this.header.ends_with(b"\r\n\r\n") {
                    this.verify.take().expect("pending response verifier")(&this.header)?;
                    this.header = Vec::new();
                    this.ready = true;
                    break;
                }
            }
            Pin::new(&mut this.stream).consume(length);
        }
        Pin::new(&mut this.stream).poll_read(cx, output)
    }
}

impl AsyncWrite for RawHttp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}
