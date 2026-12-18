use std::{
    io,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{Mutex, OnceLock},
    task::{ready, Context, Poll},
};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

const SMALL_SIZE: usize = 16 * 1024;
const LARGE_SIZE: usize = 256 * 1024;
const PROMOTION_THRESHOLD: usize = 8 * 1024;
type Block = Box<[u8]>;

#[derive(Default)]
struct BufferPool {
    small: Mutex<Vec<Block>>,
    large: Mutex<Vec<Block>>,
}

impl BufferPool {
    fn tier(&self, size: usize) -> (&Mutex<Vec<Block>>, usize) {
        if size == LARGE_SIZE {
            (&self.large, 12)
        } else {
            (&self.small, 64)
        }
    }

    fn rent(&self, size: usize) -> Buffer<'_> {
        let idle = self.tier(size).0.lock().unwrap().pop();
        Buffer {
            pool: self,
            block: Some(idle.unwrap_or_else(|| vec![0; size].into_boxed_slice())),
        }
    }
}

struct Buffer<'a> {
    pool: &'a BufferPool,
    block: Option<Block>,
}

impl Deref for Buffer<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.block.as_ref().unwrap()
    }
}

impl DerefMut for Buffer<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.block.as_mut().unwrap()
    }
}

impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        let block = self.block.take().unwrap();
        let (tier, limit) = self.pool.tier(block.len());
        let mut idle = tier.lock().unwrap();
        if idle.len() < limit {
            idle.push(block);
        }
    }
}

fn rent(size: usize) -> Buffer<'static> {
    static POOL: OnceLock<BufferPool> = OnceLock::new();
    POOL.get_or_init(BufferPool::default).rent(size)
}

pub(crate) struct Buffered<R> {
    inner: R,
    block: Option<Buffer<'static>>,
    start: usize,
    end: usize,
    size: usize,
}

impl<R> Buffered<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            block: None,
            start: 0,
            end: 0,
            size: SMALL_SIZE,
        }
    }

    pub(crate) fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    pub(crate) fn get_ref(&self) -> &R {
        &self.inner
    }

    pub(super) fn map_inner<T>(self, map: impl FnOnce(R) -> T) -> Buffered<T> {
        Buffered {
            inner: map(self.inner),
            block: self.block,
            start: self.start,
            end: self.end,
            size: self.size,
        }
    }

    pub(crate) fn buffer(&self) -> &[u8] {
        match &self.block {
            Some(block) => &block[self.start..self.end],
            None => &[],
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncBufRead for Buffered<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.start == this.end {
            if this
                .block
                .as_ref()
                .is_some_and(|block| block.len() != this.size)
            {
                this.block = None;
            }
            let block = this.block.get_or_insert_with(|| rent(this.size));
            let mut read = ReadBuf::new(block);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            this.start = 0;
            this.end = read.filled().len();
            if this.end >= PROMOTION_THRESHOLD {
                this.size = LARGE_SIZE;
            }
        }
        Poll::Ready(Ok(this.buffer()))
    }

    fn consume(mut self: Pin<&mut Self>, amount: usize) {
        self.start += amount.min(self.end - self.start);
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Buffered<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.start == self.end && buf.remaining() >= self.size {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if buf.filled().len() - before >= PROMOTION_THRESHOLD {
                self.size = LARGE_SIZE;
            }
            return Poll::Ready(Ok(()));
        }
        let bytes = ready!(self.as_mut().poll_fill_buf(cx))?;
        let count = bytes.len().min(buf.remaining());
        buf.put_slice(&bytes[..count]);
        self.consume(count);
        Poll::Ready(Ok(()))
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for Buffered<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_blocks_returned_by_raii_up_to_the_idle_limit() {
        let pool = BufferPool::default();
        for (size, limit) in [(16 * 1024, 64), (256 * 1024, 12)] {
            let mut buffer = pool.rent(size);
            let address = buffer.as_ptr();
            buffer[0] = 42;
            drop(buffer);
            let reused = pool.rent(size);
            assert_eq!(reused.as_ptr(), address);
            assert_eq!(reused[0], 42);
            let buffers = (0..limit).map(|_| pool.rent(size)).collect::<Vec<_>>();
            drop(buffers);
            drop(reused);
            assert_eq!(pool.tier(size).0.lock().unwrap().len(), limit);
        }
    }

    #[tokio::test]
    async fn promotes_after_consuming_a_large_read_without_losing_read_ahead() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};

        let payload: Vec<_> = (0..SMALL_SIZE + LARGE_SIZE + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        let mut read = Buffered::new(payload.as_slice());
        assert_eq!(read.fill_buf().await.unwrap().len(), SMALL_SIZE);
        assert_eq!(read.block.as_ref().unwrap().len(), SMALL_SIZE);
        let mut prefix = [0; 3];
        read.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, payload[..3]);
        assert_eq!(read.fill_buf().await.unwrap(), &payload[3..SMALL_SIZE]);
        read.consume(SMALL_SIZE - 3);
        assert_eq!(read.fill_buf().await.unwrap().len(), LARGE_SIZE);
        let mut remaining = Vec::new();
        let copied = tokio::io::copy_buf(&mut read, &mut remaining)
            .await
            .unwrap();
        assert_eq!(copied as usize, payload.len() - SMALL_SIZE);
        assert_eq!(remaining, payload[SMALL_SIZE..]);
    }

    #[tokio::test]
    async fn promotes_at_eight_kib_but_not_one_byte_below() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};

        let first = [0; 8 * 1024];
        let rest = vec![1; 256 * 1024];
        for (length, next_read) in [(first.len() - 1, 16 * 1024), (first.len(), 256 * 1024)] {
            let mut read = Buffered::new(first[..length].chain(rest.as_slice()));
            assert_eq!(read.fill_buf().await.unwrap(), &first[..length]);
            read.consume(length);
            assert_eq!(read.fill_buf().await.unwrap(), &rest[..next_read]);
        }
    }

    #[tokio::test]
    async fn buffered_reader_exposes_only_bytes_read() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};

        let mut read = Buffered::new(b"hello".as_slice());
        assert_eq!(read.read_u8().await.unwrap(), b'h');
        assert_eq!(read.buffer(), b"ello");
        read.consume(4);
        assert!(read.fill_buf().await.unwrap().is_empty());
    }
}
