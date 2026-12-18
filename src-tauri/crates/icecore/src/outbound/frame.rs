use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::traits::BoxedStream;

pub(super) trait Codec: Unpin {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>>;
    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize>;
    fn close(&mut self, _output: &mut Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    fn at_boundary(&self) -> bool {
        true
    }
    fn read_closed(&self) -> bool {
        false
    }
    fn shutdown_transport(&self) -> bool {
        true
    }
}

pub(super) struct Stream<C> {
    socket: BoxedStream,
    pub(super) codec: C,
    receive: BytesMut,
    plaintext: Bytes,
    transmit: Vec<u8>,
    sent: usize,
    closing: bool,
    read_failed: bool,
    read_error: Option<io::Error>,
    read_chunk: usize,
    merge_reads: bool,
}

impl<C: Codec> Stream<C> {
    pub(super) fn new(socket: BoxedStream, codec: C) -> Self {
        Self {
            socket,
            codec,
            receive: BytesMut::new(),
            plaintext: Bytes::new(),
            transmit: Vec::new(),
            sent: 0,
            closing: false,
            read_failed: false,
            read_error: None,
            read_chunk: 8192,
            merge_reads: false,
        }
    }

    #[cfg(any(
        feature = "proto-shadowtls",
        feature = "proto-snell",
        feature = "proto-ssr",
        feature = "proto-sudoku"
    ))]
    pub(super) fn buffered(socket: BoxedStream, codec: C) -> Self {
        let mut stream = Self::new(socket, codec);
        stream.read_chunk = 64 * 1024;
        stream.merge_reads = true;
        stream
    }

    #[cfg(feature = "proto-shadowtls")]
    pub(super) fn into_inner(self) -> io::Result<(BoxedStream, C)> {
        if self.receive.is_empty() && self.plaintext.is_empty() && self.transmit.is_empty() {
            Ok((self.socket, self.codec))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "framed stream has buffered data",
            ))
        }
    }

    fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.transmit.len() {
            let count =
                ready!(Pin::new(&mut self.socket).poll_write(cx, &self.transmit[self.sent..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.sent = 0;
        self.transmit.clear();
        Poll::Ready(Ok(()))
    }

    fn read_frame(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..64 {
            if !self.plaintext.is_empty() {
                let len = output.remaining().min(self.plaintext.len());
                output.put_slice(&self.plaintext[..len]);
                self.plaintext.advance(len);
                if !self.merge_reads || output.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if let Some(plain) = self.codec.decode(&mut self.receive)? {
                self.plaintext = plain;
                continue;
            }
            if self.codec.read_closed() {
                return Poll::Ready(Ok(()));
            }
            self.receive.reserve(self.read_chunk);
            let count = ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut self.socket),
                cx,
                &mut self.receive
            ))?;
            if count == 0 {
                return Poll::Ready(if self.receive.is_empty() && self.codec.at_boundary() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<C: Codec> AsyncRead for Stream<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        if self.read_failed {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        if let Poll::Ready(Err(error)) = self.drain_write(cx) {
            return Poll::Ready(Err(error));
        }
        let offset = output.filled().len();
        match self.read_frame(cx, output) {
            Poll::Ready(Err(error)) => {
                self.read_failed = true;
                if output.filled().len() == offset {
                    return Poll::Ready(Err(error));
                }
                self.read_error = Some(error);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if output.filled().len() != offset => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl<C: Codec> AsyncWrite for Stream<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if stream.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(stream.drain_write(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let written = stream.codec.encode(input, &mut stream.transmit)?;
        if let Poll::Ready(result) = stream.drain_write(cx) {
            result?;
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_write(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.drain_write(cx))?;
        if !stream.closing {
            stream.codec.close(&mut stream.transmit)?;
            stream.closing = true;
            ready!(stream.drain_write(cx))?;
        }
        if stream.codec.shutdown_transport() {
            Pin::new(&mut stream.socket).poll_shutdown(cx)
        } else {
            Pin::new(&mut stream.socket).poll_flush(cx)
        }
    }
}
