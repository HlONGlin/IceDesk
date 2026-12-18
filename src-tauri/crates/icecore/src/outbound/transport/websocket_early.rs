use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream},
};

use super::{Endpoint, Upgrade};

#[derive(Clone)]
pub(super) struct Config {
    pub(super) max: usize,
    pub(super) header: String,
}

impl Config {
    pub(super) fn new(
        max: usize,
        header: Option<&str>,
        extra: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        if max == 0 {
            return Ok(None);
        }
        let header = header
            .filter(|name| !name.is_empty())
            .unwrap_or("Sec-WebSocket-Protocol");
        let name = ::http::HeaderName::from_bytes(header.as_bytes()).map_err(|_| invalid())?;
        if max > 16 * 1024
            || extra.keys().any(|key| key.eq_ignore_ascii_case(header))
            || matches!(
                name.as_str(),
                "host"
                    | "connection"
                    | "upgrade"
                    | "content-length"
                    | "transfer-encoding"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-extensions"
                    | "sec-websocket-accept"
            )
        {
            return Err(invalid());
        }
        Ok(Some(Self {
            max,
            header: header.to_owned(),
        }))
    }
}

fn invalid() -> CoreError {
    CoreError::InvalidConfig("invalid WebSocket early data configuration".into())
}

pub(super) fn wrap(
    stream: BoxedStream,
    endpoint: Endpoint,
    upgrade: Arc<Upgrade>,
    max: usize,
) -> BoxedStream {
    Box::new(Early {
        state: State::Idle(Some((stream, endpoint, upgrade))),
        max,
    })
}

enum State {
    Idle(Option<(BoxedStream, Endpoint, Arc<Upgrade>)>),
    Connecting(BoxFuture<'static, Result<BoxedStream>>),
    Ready(BoxedStream),
    Failed,
}

struct Early {
    state: State,
    max: usize,
}

impl Early {
    fn start(&mut self, data: Vec<u8>) {
        if let State::Idle(inner) = &mut self.state {
            let (stream, endpoint, upgrade) = inner.take().expect("initial WebSocket transport");
            self.state = State::Connecting(Box::pin(async move {
                upgrade.connect(stream, &endpoint, &data).await
            }));
        }
    }

    fn stream(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxedStream>> {
        if let State::Connecting(connecting) = &mut self.state {
            let result = ready!(connecting.as_mut().poll(cx));
            self.state = State::Failed;
            self.state = State::Ready(result.map_err(io::Error::other)?);
        }
        match &mut self.state {
            State::Ready(stream) => Poll::Ready(Ok(stream)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl AsyncRead for Early {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.start(Vec::new());
        Pin::new(ready!(self.stream(cx))?).poll_read(cx, output)
    }
}

impl AsyncWrite for Early {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(self.state, State::Idle(_)) {
            let len = self.max.min(data.len());
            self.start(data[..len].to_vec());
            // Bytes belong to the stream as soon as accepted, even if the caller cancels.
            if let Poll::Ready(result) = self.stream(cx) {
                result?;
            }
            return Poll::Ready(Ok(len));
        }
        Pin::new(ready!(self.stream(cx))?).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, State::Idle(_)) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(ready!(self.stream(cx))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.start(Vec::new());
        Pin::new(ready!(self.stream(cx))?).poll_shutdown(cx)
    }
}
