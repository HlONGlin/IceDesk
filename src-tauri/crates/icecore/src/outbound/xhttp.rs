mod h1;
mod split;
pub(super) use split::Open;
#[cfg(all(test, feature = "full"))]
mod live;
#[cfg(all(test, feature = "full"))]
mod tests;

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::Ipv6Addr,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use h2::{client::ResponseFuture, RecvStream};
use http::{
    header::{CONTENT_TYPE, HOST, REFERER, USER_AGENT},
    uri::{Authority, PathAndQuery},
    HeaderMap, Method, Request, StatusCode, Uri,
};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    config::TransportConfig,
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::http2;

pub(super) struct Xhttp {
    path: PathAndQuery,
    authority: Authority,
    mode: Mode,
    headers: HeaderMap,
    no_grpc_header: bool,
    padding: (usize, usize),
    post_limit: usize,
    post_interval: Duration,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    One,
    Stream,
    Packet,
}

impl Xhttp {
    pub(super) fn new(path: &str, authority: &str, mode: Option<&str>) -> Result<Self> {
        let mode = match mode.unwrap_or_default().trim() {
            "" | "auto" | "stream-one" => Mode::One,
            "stream-up" => Mode::Stream,
            "packet-up" => Mode::Packet,
            mode => return Err(CoreError::Unsupported(format!("XHTTP mode {mode:?}"))),
        };
        if !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        {
            return Err(CoreError::InvalidConfig("invalid XHTTP path".into()));
        }
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut normalized = String::new();
        if !path.starts_with('/') {
            normalized.push('/');
        }
        normalized.push_str(path);
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        if !query.is_empty() {
            normalized.push('?');
            normalized.push_str(query);
        }
        let path = normalized
            .parse()
            .map_err(|_| CoreError::InvalidConfig("invalid XHTTP path".into()))?;
        let authority = if authority.parse::<Ipv6Addr>().is_ok() {
            format!("[{authority}]").parse::<Authority>()
        } else {
            authority.parse::<Authority>()
        }
        .map_err(|_| CoreError::InvalidConfig("invalid XHTTP Host".into()))?;
        if authority.host().is_empty() || authority.as_str().contains('@') {
            return Err(CoreError::InvalidConfig("invalid XHTTP Host".into()));
        }
        Ok(Self {
            path,
            authority,
            mode,
            headers: HeaderMap::new(),
            no_grpc_header: false,
            padding: (100, 1000),
            post_limit: 64 * 1024,
            post_interval: Duration::ZERO,
        })
    }

    pub(super) fn configure(mut self, config: &TransportConfig) -> Result<Self> {
        let TransportConfig::Xhttp {
            headers,
            no_grpc_header,
            sc_max_each_post_bytes,
            sc_min_posts_interval_ms,
            x_padding_bytes,
            ..
        } = config
        else {
            unreachable!("XHTTP configuration")
        };
        self.headers = extra_headers(headers)?;
        self.no_grpc_header = *no_grpc_header;
        if let Some(limit) = sc_max_each_post_bytes {
            if !(1..=16 * 1024 * 1024).contains(limit) {
                return Err(CoreError::InvalidConfig(
                    "invalid XHTTP per-POST size".into(),
                ));
            }
            self.post_limit = *limit;
        }
        if let Some(interval) = sc_min_posts_interval_ms {
            self.post_interval = Duration::from_millis(*interval);
        }
        if let Some(value) = x_padding_bytes.as_deref().filter(|value| !value.is_empty()) {
            let (min, max) = value.split_once('-').unwrap_or((value, value));
            self.padding = min
                .parse::<usize>()
                .ok()
                .zip(max.parse::<usize>().ok())
                .filter(|(min, max)| min <= max && *max <= 8192)
                .ok_or_else(|| CoreError::InvalidConfig("invalid XHTTP x_padding_bytes".into()))?;
        }
        Ok(self)
    }

    pub(super) fn request(&self, tls: bool) -> Request<()> {
        self.request_at(tls, Method::POST, "", true)
    }

    pub(super) fn is_stream_one(&self) -> bool {
        self.mode == Mode::One
    }

    fn request_at(&self, tls: bool, method: Method, suffix: &str, streaming: bool) -> Request<()> {
        let scheme = if tls { "https" } else { "http" };
        let mut path = format!("{}{suffix}", self.path.path());
        if let Some(query) = self.path.query() {
            path.push('?');
            path.push_str(query);
        }
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .expect("validated XHTTP URI parts");
        let padding = "X".repeat(rand::rng().random_range(self.padding.0..=self.padding.1));
        let referer = format!(
            "{scheme}://{}{}?x_padding={padding}",
            self.authority,
            self.path.path()
        );
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(HOST, self.authority.as_str())
            .header(USER_AGENT, concat!("IceCore/", env!("CARGO_PKG_VERSION")))
            .header(REFERER, referer);
        if streaming && !self.no_grpc_header {
            request = request.header(CONTENT_TYPE, "application/grpc");
        }
        let mut request = request.body(()).expect("validated XHTTP request");
        request.headers_mut().extend(self.headers.clone());
        request
    }

    pub(super) async fn connect(&self, tls: bool, open: split::Open) -> Result<BoxedStream> {
        if self.mode == Mode::One {
            return stream(open(self.request(tls)).await?).await;
        }
        let session = uuid::Uuid::new_v4().to_string();
        let down = stream(open(self.request_at(tls, Method::GET, &session, false)).await?).await?;
        if self.mode == Mode::Stream {
            let up =
                stream(open(self.request_at(tls, Method::POST, &session, true)).await?).await?;
            Ok(split::stream_up(down, up))
        } else {
            let base = self.request_at(tls, Method::POST, &session, false);
            Ok(split::packet_up(
                down,
                base,
                open,
                self.post_limit,
                self.post_interval,
            ))
        }
    }
}

fn extra_headers(headers: &BTreeMap<String, String>) -> Result<HeaderMap> {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| CoreError::InvalidConfig("invalid XHTTP header name".into()))?;
        let value = http::HeaderValue::from_str(value)
            .map_err(|_| CoreError::InvalidConfig("invalid XHTTP header value".into()))?;
        if matches!(
            name.as_str(),
            "host" | "referer" | "connection" | "transfer-encoding" | "content-length" | "upgrade"
        ) || out.insert(name, value).is_some()
        {
            return Err(CoreError::InvalidConfig("conflicting XHTTP header".into()));
        }
    }
    Ok(out)
}

pub(super) async fn stream(post: http2::Post) -> Result<BoxedStream> {
    match post {
        http2::Post::Http1(stream, request) => h1::post(stream, request).await,
        http2::Post::Http2(response, send) => Ok(Box::new(H2Stream {
            response: Some(response),
            recv: None,
            data: Bytes::new(),
            send,
            read_error: None,
        })),
    }
}

fn check_status(status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(io::Error::other(format!("XHTTP server returned {status}")))
    }
}

struct H2Stream {
    response: Option<ResponseFuture>,
    recv: Option<RecvStream>,
    data: Bytes,
    send: http2::BodyWriter,
    read_error: Option<io::Error>,
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        // A peer may wait for application bytes before sending HTTP headers.
        if let Some(response) = &mut self.response {
            let result = ready!(Pin::new(response).poll(cx));
            self.response = None;
            let response = result.map_err(io::Error::other)?;
            check_status(response.status())?;
            self.recv = Some(response.into_body());
        }
        let this = self.get_mut();
        let Some(recv) = &mut this.recv else {
            return Poll::Ready(Ok(()));
        };
        let mut copied = 0;
        let mut ended = false;
        let mut error = None;
        let mut pending = false;
        for _ in 0..32 {
            if this.data.is_empty() {
                match recv.poll_data(cx) {
                    Poll::Ready(Some(Ok(data))) => this.data = data,
                    Poll::Ready(Some(Err(cause))) => {
                        error = Some(io::Error::other(cause));
                        break;
                    }
                    Poll::Ready(None) => {
                        ended = true;
                        break;
                    }
                    Poll::Pending => {
                        pending = true;
                        break;
                    }
                }
            }
            let len = this.data.len().min(buf.remaining());
            buf.put_slice(&this.data.split_to(len));
            copied += len;
            if buf.remaining() == 0 {
                break;
            }
        }
        if copied != 0 {
            if let Err(cause) = recv.flow_control().release_capacity(copied) {
                error.get_or_insert_with(|| io::Error::other(cause));
            }
        }
        if ended || error.is_some() {
            this.recv = None;
        }
        if copied != 0 {
            this.read_error = error;
            Poll::Ready(Ok(()))
        } else if let Some(error) = error {
            Poll::Ready(Err(error))
        } else if ended {
            Poll::Ready(Ok(()))
        } else {
            if !pending {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.send.ready(cx))?;
        let len = data.len().min(http2::WRITE_CHUNK);
        if len != 0 {
            self.send.send(cx, Bytes::copy_from_slice(&data[..len]))?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.shutdown(cx)
    }
}
