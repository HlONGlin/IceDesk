use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use http::{header::CONTENT_LENGTH, Request};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    error::Result,
    traits::{BoxFuture, BoxedStream},
};

use super::{h1, http2, stream};

pub(in crate::outbound) type Open =
    Arc<dyn Fn(Request<()>) -> BoxFuture<'static, Result<http2::Post>> + Send + Sync>;

pub(super) fn stream_up(down: BoxedStream, up: BoxedStream) -> BoxedStream {
    Box::new(Split {
        down,
        up: Upload::Stream(up),
    })
}

pub(super) fn packet_up(down: BoxedStream, base: Request<()>, open: Open, limit: usize, interval: Duration) -> BoxedStream {
    Box::new(Split {
        down,
        up: Upload::Packet(Box::new(Packet {
            base,
            open,
            next: 0,
            limit,
            interval,
            last_post: Arc::new(std::sync::Mutex::new(None)),
            pending: None,
            closed: false,
            failed: false,
            read_waker: None,
            write_waker: None,
        })),
    })
}

struct Split {
    down: BoxedStream,
    up: Upload,
}

enum Upload {
    Stream(BoxedStream),
    Packet(Box<Packet>),
}

impl AsyncRead for Split {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Drain upload response padding even when only the download is active.
        // Upload response EOF can arrive independently of download EOF.
        if let Upload::Stream(up) = &mut self.up {
            let mut discard = [0; 4096];
            let mut buffer = ReadBuf::new(&mut discard);
            match Pin::new(up).poll_read(cx, &mut buffer) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => cx.waker().wake_by_ref(),
                _ => {}
            }
        }
        if let Upload::Packet(packet) = &mut self.up {
            packet.read_waker = Some(cx.waker().clone());
            if let Poll::Ready(result) = packet.flush(cx) {
                result?;
            }
        }
        Pin::new(&mut self.down).poll_read(cx, out)
    }
}

impl AsyncWrite for Split {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.up {
            Upload::Stream(up) => Pin::new(up).poll_write(cx, data),
            Upload::Packet(packet) => packet.write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            Upload::Stream(up) => Pin::new(up).poll_flush(cx),
            Upload::Packet(packet) => packet.flush_write(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            Upload::Stream(up) => Pin::new(up).poll_shutdown(cx),
            Upload::Packet(packet) => {
                ready!(packet.flush_write(cx))?;
                packet.closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

struct Packet {
    base: Request<()>,
    open: Open,
    next: u64,
    limit: usize,
    interval: Duration,
    last_post: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    pending: Option<BoxFuture<'static, io::Result<()>>>,
    closed: bool,
    failed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl Packet {
    fn write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.flush_write(cx))?;
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = data.len().min(self.limit);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut request = self.base.clone();
        let mut uri = request.uri().clone().into_parts();
        let base = uri.path_and_query.take().expect("XHTTP request path");
        let mut path = format!("{}/{}", base.path(), self.next);
        if let Some(query) = base.query() {
            path.push('?');
            path.push_str(query);
        }
        uri.path_and_query = Some(path.parse().expect("valid XHTTP packet path"));
        *request.uri_mut() = http::Uri::from_parts(uri).expect("valid XHTTP packet URI");
        request.headers_mut().insert(CONTENT_LENGTH, len.into());
        self.next += 1;
        let data = Bytes::copy_from_slice(&data[..len]);
        let open = self.open.clone();
        let last_post = self.last_post.clone();
        let interval = self.interval;
        self.pending = Some(Box::pin(async move {
            let at = last_post.lock().unwrap().and_then(|previous| previous.checked_add(interval));
            if let Some(at) = at {
                tokio::time::sleep_until(at).await;
            }
            *last_post.lock().unwrap() = Some(tokio::time::Instant::now());
            tokio::time::timeout(Duration::from_secs(30), async move {
                send_packet(open(request).await?, data).await
            })
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
            .map_err(io::Error::other)
        }));
        // Start while writes are still arriving, including callers that read
        // their response without first calling flush.
        if let Poll::Ready(result) = self.flush_write(cx) {
            result?;
        }
        Poll::Ready(Ok(len))
    }

    fn flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker = Some(cx.waker().clone());
        self.flush(cx)
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(pending) = &mut self.pending {
            let result = ready!(pending.as_mut().poll(cx));
            self.pending = None;
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
            if let Some(waker) = self.write_waker.take() {
                waker.wake();
            }
            if result.is_err() {
                self.failed = true;
            }
            result?;
        }
        Poll::Ready(Ok(()))
    }
}

async fn send_packet(post: http2::Post, data: Bytes) -> Result<()> {
    let mut response = match post {
        http2::Post::Http1(stream, mut request) => {
            request.headers_mut().remove(CONTENT_LENGTH);
            h1::packet(stream, request, &data).await?
        }
        post => {
            let mut stream = stream(post).await?;
            stream.write_all(&data).await?;
            stream.shutdown().await?;
            stream
        }
    };
    tokio::io::copy(&mut response, &mut tokio::io::sink()).await?;
    Ok(())
}
