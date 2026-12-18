use std::{future::Future, io, pin::Pin, task::{ready, Context, Poll}, time::Duration};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{config::TlsFragmentConfig, error::{CoreError, Result}, traits::BoxedStream};

#[derive(Clone, Copy)]
pub(super) struct Config {
    min: u16,
    max: u16,
    delay_min: u16,
    delay_max: u16,
}

impl Config {
    pub(super) fn new(config: Option<&TlsFragmentConfig>) -> Result<Option<Self>> {
        let Some(config) = config.filter(|config| config.enabled) else { return Ok(None) };
        if config.length_min == 0 || config.length_min > config.length_max
            || config.interval_ms_min > config.interval_ms_max {
            return Err(CoreError::InvalidConfig("invalid TLS fragment length or interval range".into()));
        }
        Ok(Some(Self { min: config.length_min, max: config.length_max,
            delay_min: config.interval_ms_min, delay_max: config.interval_ms_max }))
    }
}

pub(super) fn wrap(stream: BoxedStream, config: Option<Config>) -> BoxedStream {
    match config {
        None => stream,
        Some(config) => Box::new(Stream {
            stream, config, remaining: None, chunk: 0, sleep: None,
        }),
    }
}

struct Stream {
    stream: BoxedStream,
    config: Config,
    remaining: Option<usize>,
    chunk: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, data)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        if input.is_empty() || self.remaining == Some(0) {
            return Pin::new(&mut self.stream).poll_write(cx, input);
        }
        let this = &mut *self;
        let remaining = this.remaining.get_or_insert_with(|| {
            input.get(..5).filter(|header| header[0] == 22).map_or(input.len(), |header| {
                5 + usize::from(u16::from_be_bytes([header[3], header[4]]))
            })
        });
        if let Some(sleep) = &mut this.sleep {
            ready!(sleep.as_mut().poll(cx));
            this.sleep = None;
        }
        if this.chunk == 0 {
            this.chunk = usize::from(rand::random_range(this.config.min..=this.config.max)).min(*remaining);
        }
        let cap = input.len().min(this.chunk);
        let written = ready!(Pin::new(&mut this.stream).poll_write(cx, &input[..cap]))?;
        *remaining -= written;
        this.chunk -= written;
        if *remaining != 0 && this.chunk == 0 {
            let millis = rand::random_range(this.config.delay_min..=this.config.delay_max);
            if millis != 0 {
                this.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(u64::from(millis)))));
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
