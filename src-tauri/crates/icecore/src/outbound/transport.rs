use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::{Sink, Stream};
use rand::{rngs::OsRng, TryRngCore};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio_tungstenite::{
    tungstenite::{
        protocol::{Role, WebSocketConfig},
        Bytes, Error as WsError, Message,
    },
    WebSocketStream,
};

use crate::{
    config::{TlsConfig, TransportConfig},
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::{
    grpc, http, http2,
    tls::TlsClient,
    xhttp::{self, Open, Xhttp},
    Endpoint,
};

#[cfg(feature = "proto-vless")]
use super::tls::ClientStream;

mod http_transport;
#[cfg(all(test, feature = "full"))]
pub(super) mod tests;
mod websocket_early;

#[derive(Clone)]
pub(super) struct Transport {
    tls: Option<Arc<TlsClient>>,
    kind: TransportKind,
    h2: Arc<http2::Pool>,
}

#[derive(Clone)]
enum TransportKind {
    Tcp,
    Upgrade(Arc<Upgrade>),
    Xhttp(Arc<Xhttp>),
    Http(Arc<http_transport::Http>),
    H2(Arc<http_transport::H2>),
    Grpc {
        path: ::http::uri::PathAndQuery,
        authority: Option<String>,
        multi: bool,
    },
}

impl Transport {
    #[cfg(feature = "proto-vless")]
    pub(super) fn check_vision(&self) -> Result<()> {
        if !matches!(self.kind, TransportKind::Tcp) || self.tls.is_none() {
            return Err(CoreError::Unsupported(
                "VLESS Vision requires TCP with TLS or REALITY".into(),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "proto-vless")]
    pub(super) async fn connect_vision(&self, endpoint: &Endpoint) -> Result<ClientStream> {
        self.tls
            .as_ref()
            .expect("Vision TLS checked")
            .dial(endpoint, true)
            .await
    }

    pub(super) fn new(
        server: &str,
        tls: Option<&TlsConfig>,
        config: Option<&TransportConfig>,
    ) -> Result<Self> {
        let kind = match config {
            None | Some(TransportConfig::Tcp) => TransportKind::Tcp,
            Some(TransportConfig::Ws {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            }) => {
                let mut upgrade = Upgrade::new(path, headers, true)?;
                upgrade.early = websocket_early::Config::new(
                    *max_early_data,
                    early_data_header_name.as_deref(),
                    headers,
                )?;
                TransportKind::Upgrade(Arc::new(upgrade))
            }
            Some(TransportConfig::H2 { path, hosts }) => {
                TransportKind::H2(Arc::new(http_transport::H2::new(path, hosts)?))
            }
            Some(TransportConfig::Http {
                path,
                hosts,
                method,
                headers,
            }) => TransportKind::Http(Arc::new(http_transport::Http::new(
                path,
                hosts,
                method.as_deref(),
                headers,
            )?)),
            Some(TransportConfig::HttpUpgrade {
                path,
                headers,
                fast_open,
            }) => {
                let mut upgrade = Upgrade::new(path, headers, false)?;
                upgrade.fast_open = *fast_open;
                TransportKind::Upgrade(Arc::new(upgrade))
            }
            Some(
                config @ TransportConfig::Xhttp {
                    path, host, mode, ..
                },
            ) => {
                let authority = host
                    .as_deref()
                    .filter(|host| !host.is_empty())
                    .or_else(|| {
                        tls.and_then(|config| config.server_name.as_deref())
                            .filter(|name| !name.is_empty())
                    })
                    .unwrap_or(server);
                TransportKind::Xhttp(Arc::new(
                    Xhttp::new(path, authority, mode.as_deref())?.configure(config)?,
                ))
            }
            Some(TransportConfig::Grpc {
                service_name,
                multi_mode,
                authority,
            }) => {
                let authority = authority
                    .clone()
                    .filter(|value| !value.is_empty())
                    .or_else(|| {
                        tls.and_then(|config| config.server_name.clone())
                            .map(|name| {
                                match super::unbracket(&name).parse::<std::net::Ipv6Addr>() {
                                    Ok(ip) => format!("[{ip}]"),
                                    Err(_) => name,
                                }
                            })
                    });
                if let Some(authority) = &authority {
                    grpc::request(authority.clone(), "/".parse().unwrap(), tls.is_some())?;
                }
                TransportKind::Grpc {
                    path: grpc::path(service_name, *multi_mode)?,
                    authority,
                    multi: *multi_mode,
                }
            }
        };
        let tls = tls
            .map(|config| {
                let alpn: &[&str] = match kind {
                    TransportKind::Grpc { .. } | TransportKind::H2(_) => &["h2"],
                    TransportKind::Http(_) => &["http/1.1"],
                    TransportKind::Xhttp(_) => &["h2", "http/1.1"],
                    _ => return TlsClient::new(server, config),
                };
                let mut config = config.clone();
                config.alpn = alpn.iter().map(|id| (*id).into()).collect();
                TlsClient::new(server, &config)
            })
            .transpose()?;
        Ok(Self {
            tls: tls.map(Arc::new),
            kind,
            h2: Arc::new(http2::Pool::parallel()),
        })
    }

    async fn connect_underlay(&self, endpoint: &Endpoint) -> Result<(BoxedStream, bool)> {
        let Some(tls) = &self.tls else {
            return Ok((endpoint.connect().await?, false));
        };
        let secured = tls.dial(endpoint, false).await?;
        let alpn = secured.alpn_protocol();
        let use_h2 = alpn == Some(b"h2");
        match &self.kind {
            TransportKind::Grpc { .. } | TransportKind::H2(_) if !use_h2 => {
                return Err(CoreError::Protocol("transport requires h2 ALPN".into()));
            }
            TransportKind::Upgrade(_) if !matches!(alpn, None | Some(b"http/1.1")) => {
                return Err(CoreError::Protocol(
                    "HTTP upgrade requires HTTP/1.1 ALPN".into(),
                ));
            }
            TransportKind::Xhttp(_) if !matches!(alpn, None | Some(b"h2" | b"http/1.1")) => {
                return Err(CoreError::Protocol("unsupported XHTTP ALPN".into()));
            }
            _ => {}
        }
        Ok((Box::new(secured), use_h2))
    }

    async fn connect_xhttp(&self, endpoint: &Endpoint) -> Result<http2::Underlay> {
        let (stream, use_h2) = self.connect_underlay(endpoint).await?;
        let tls = self.tls.is_some();
        if tls && !use_h2 {
            return Ok(http2::Underlay::Http1(stream));
        }
        match http2::handshake(stream, !tls).await {
            Ok(sender) => Ok(http2::Underlay::Http2(sender)),
            Err(error) if tls => Err(error.into()),
            Err(_) => Ok(http2::Underlay::Http1(endpoint.connect().await?)),
        }
    }

    pub(super) async fn connect(&self, endpoint: &Endpoint) -> Result<BoxedStream> {
        let tls = self.tls.is_some();
        // A chained dial re-evaluates its selected route on each request.
        let pool = if endpoint.dialer.is_some() {
            Arc::<http2::Pool>::default()
        } else {
            self.h2.clone()
        };
        match &self.kind {
            TransportKind::H2(h2) => {
                let request = h2.request(endpoint, tls)?;
                let post = pool
                    .post(
                        || request.clone(),
                        || async {
                            let (stream, _) = self.connect_underlay(endpoint).await?;
                            Ok(http2::Underlay::Http2(
                                http2::handshake(stream, false).await?,
                            ))
                        },
                    )
                    .await?;
                xhttp::stream(post).await
            }
            TransportKind::Http(http) => {
                http.connect(self.connect_underlay(endpoint).await?.0, endpoint)
                    .await
            }
            TransportKind::Grpc {
                path,
                authority,
                multi,
            } => {
                let authority = authority
                    .clone()
                    .unwrap_or_else(|| endpoint.target.to_string());
                let request = grpc::request(authority, path.clone(), tls)?;
                let post = pool
                    .post(
                        || request.clone(),
                        || async {
                            let (stream, _) = self.connect_underlay(endpoint).await?;
                            Ok(http2::Underlay::Http2(
                                http2::handshake(stream, false).await?,
                            ))
                        },
                    )
                    .await?;
                let http2::Post::Http2(response, send) = post else {
                    unreachable!("gRPC has no HTTP/1 fallback");
                };
                Ok(grpc::stream(response, send, *multi))
            }
            TransportKind::Upgrade(upgrade) => {
                let (stream, _) = self.connect_underlay(endpoint).await?;
                match &upgrade.early {
                    Some(config) => Ok(websocket_early::wrap(
                        stream,
                        endpoint.clone(),
                        upgrade.clone(),
                        config.max,
                    )),
                    None => upgrade.connect(stream, endpoint, &[]).await,
                }
            }
            TransportKind::Tcp => Ok(self.connect_underlay(endpoint).await?.0),
            TransportKind::Xhttp(xhttp) => {
                if xhttp.is_stream_one() {
                    let underlay = self.connect_xhttp(endpoint).await?;
                    return xhttp::stream(http2::post_once(underlay, xhttp.request(tls)).await?)
                        .await;
                }
                // Keep each split session's GET and POSTs on the same carrier.
                let slot = pool.select();
                let transport = self.clone();
                let endpoint = endpoint.clone();
                let open: Open = Arc::new(move |request| {
                    let transport = transport.clone();
                    let endpoint = endpoint.clone();
                    let pool = pool.clone();
                    Box::pin(async move {
                        pool.slot(slot)
                            .post(|| request.clone(), || transport.connect_xhttp(&endpoint))
                            .await
                    })
                });
                xhttp.connect(tls, open).await
            }
        }
    }
}

#[derive(Clone)]
struct Upgrade {
    path: String,
    host: Option<String>,
    headers: String,
    subprotocols: Vec<String>,
    websocket: bool,
    early: Option<websocket_early::Config>,
    fast_open: bool,
}

impl Upgrade {
    fn new(path: &str, headers: &BTreeMap<String, String>, websocket: bool) -> Result<Self> {
        let path = if path.is_empty() { "/" } else { path };
        if !path.starts_with('/')
            || !path
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        {
            return Err(CoreError::InvalidConfig("invalid HTTP upgrade path".into()));
        }

        let mut host = None;
        let mut extra = String::new();
        let mut subprotocols = Vec::new();
        let mut names = HashSet::new();
        for (name, value) in headers {
            if name.is_empty()
                || !name.bytes().all(is_token_byte)
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t')
            {
                return Err(CoreError::InvalidConfig(
                    "invalid HTTP upgrade header".into(),
                ));
            }
            let normalized = name.to_ascii_lowercase();
            if !names.insert(normalized.clone()) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate HTTP upgrade header {name}"
                )));
            }
            match normalized.as_str() {
                "host" => {
                    if value.is_empty()
                        || !value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:[]".contains(&byte))
                    {
                        return Err(CoreError::InvalidConfig("invalid HTTP upgrade Host".into()));
                    }
                    host = Some(value.clone());
                    continue;
                }
                "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
                | "content-length"
                | "transfer-encoding" => {
                    return Err(CoreError::InvalidConfig(format!(
                        "HTTP upgrade header {name} is managed by the transport"
                    )));
                }
                "sec-websocket-protocol" if websocket => {
                    for protocol in value.split(',').map(str::trim) {
                        if protocol.is_empty() || !protocol.bytes().all(is_token_byte) {
                            return Err(CoreError::InvalidConfig(
                                "invalid WebSocket subprotocol".into(),
                            ));
                        }
                        subprotocols.push(protocol.to_owned());
                    }
                }
                _ => {}
            }
            write!(extra, "{name}: {value}\r\n").expect("writing to a String cannot fail");
        }
        Ok(Self {
            path: path.into(),
            host,
            headers: extra,
            subprotocols,
            websocket,
            early: None,
            fast_open: false,
        })
    }

    async fn connect(
        &self,
        mut stream: BoxedStream,
        endpoint: &Endpoint,
        early: &[u8],
    ) -> Result<BoxedStream> {
        let default_host;
        let host = match &self.host {
            Some(host) => host,
            None => {
                default_host = http::authority(&endpoint.target)?;
                &default_host
            }
        };
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).map_err(io::Error::other)?;
        let key = STANDARD.encode(nonce);
        let (early_header, early_value) = match &self.early {
            Some(config) if !early.is_empty() => {
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let encoded = URL_SAFE_NO_PAD.encode(early);
                (format!("{}: {encoded}\r\n", config.header), Some(encoded))
            }
            _ => (String::new(), None),
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n{}{early_header}\r\n", self.path, self.headers,
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        if self.fast_open {
            let upgrade = self.clone();
            return Ok(http::checked_response(stream, move |header| {
                upgrade
                    .verify_response(header, &key, None)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            }));
        }
        let mut stream = BufReader::new(stream);
        let mut remaining = 64 * 1024;
        let response = http::read_header(&mut stream, &mut remaining).await?;
        self.verify_response(
            &response,
            &key,
            early_value.as_deref().filter(|_| {
                self.early
                    .as_ref()
                    .is_some_and(|c| c.header.eq_ignore_ascii_case("sec-websocket-protocol"))
            }),
        )?;
        let buffered: BoxedStream = Box::new(stream);
        if !self.websocket {
            return Ok(buffered);
        }

        // icecore enables the frame API without tungstenite's HTTP handshake feature.
        let config = WebSocketConfig::default()
            .write_buffer_size(WS_CHUNK)
            .max_write_buffer_size(4 * WS_CHUNK);
        let websocket =
            WebSocketStream::from_raw_socket(buffered, Role::Client, Some(config)).await;
        Ok(Box::new(WebSocketBytes {
            websocket,
            unread: Bytes::new(),
            peer_closed: false,
            pong_pending: false,
            write_pending: false,
            read_error: None,
            write_closed: false,
        }))
    }

    fn verify_response(
        &self,
        response: &[u8],
        key: &str,
        early_protocol: Option<&str>,
    ) -> Result<()> {
        let mut lines = response
            .split(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
        let valid_status = lines
            .next()
            .and_then(|line| line.strip_prefix(b"HTTP/1.1 101"))
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(b" "));
        if !valid_status {
            return Err(upgrade_error("expected HTTP/1.1 101"));
        }

        let mut upgrade = false;
        let mut connection = false;
        let mut accept = None;
        let mut subprotocol = None;
        for line in lines.take_while(|line| !line.is_empty()) {
            let Some(separator) = line.iter().position(|byte| *byte == b':') else {
                return Err(upgrade_error("malformed header"));
            };
            let name = &line[..separator];
            if name.is_empty() || !name.iter().copied().all(is_token_byte) {
                return Err(upgrade_error("malformed header name"));
            }
            let value = line[separator + 1..].trim_ascii();
            if name.eq_ignore_ascii_case(b"upgrade") {
                upgrade |= has_token(value, b"websocket");
            } else if name.eq_ignore_ascii_case(b"connection") {
                connection |= has_token(value, b"upgrade");
            } else if name.eq_ignore_ascii_case(b"sec-websocket-accept") {
                if accept.replace(value).is_some() {
                    return Err(upgrade_error("duplicate Sec-WebSocket-Accept"));
                }
            } else if self.websocket && name.eq_ignore_ascii_case(b"sec-websocket-protocol") {
                if subprotocol.replace(value).is_some() {
                    return Err(upgrade_error("duplicate Sec-WebSocket-Protocol"));
                }
            } else if self.websocket && name.eq_ignore_ascii_case(b"sec-websocket-extensions") {
                return Err(upgrade_error("unexpected WebSocket extension"));
            }
        }
        if !upgrade || !connection {
            return Err(upgrade_error(
                "missing WebSocket Upgrade or Connection token",
            ));
        }
        if (self.websocket || accept.is_some()) && accept != Some(websocket_accept(key).as_bytes())
        {
            return Err(upgrade_error("invalid Sec-WebSocket-Accept"));
        }
        if let Some(protocol) = subprotocol {
            if early_protocol.map(str::as_bytes) != Some(protocol)
                && !self
                    .subprotocols
                    .iter()
                    .any(|offered| offered.as_bytes() == protocol)
            {
                return Err(upgrade_error("unexpected WebSocket subprotocol"));
            }
        }
        Ok(())
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn has_token(value: &[u8], expected: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(expected))
}

fn upgrade_error(message: &str) -> CoreError {
    CoreError::Protocol(format!("HTTP upgrade: {message}"))
}

pub(super) fn websocket_accept(key: &str) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(sha1.finalize())
}

const WS_CHUNK: usize = 64 * 1024;

struct WebSocketBytes {
    websocket: WebSocketStream<BoxedStream>,
    unread: Bytes,
    peer_closed: bool,
    pong_pending: bool,
    write_pending: bool,
    read_error: Option<io::Error>,
    write_closed: bool,
}

fn ws_error(error: WsError) -> io::Error {
    match error {
        WsError::Io(error) => error,
        WsError::ConnectionClosed | WsError::AlreadyClosed => io::ErrorKind::BrokenPipe.into(),
        error => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

impl AsyncRead for WebSocketBytes {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.read_error.take() {
            return Poll::Ready(Err(error));
        }
        let offset = output.filled().len();
        match this.read_messages(cx, output) {
            Poll::Ready(Err(error)) if output.filled().len() != offset => {
                this.read_error = Some(error);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if output.filled().len() != offset => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl WebSocketBytes {
    fn read_messages(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        let mut websocket = Pin::new(&mut this.websocket);
        for _ in 0..32 {
            if this.pong_pending || this.peer_closed || this.write_pending {
                // tungstenite has already queued the Pong or Close reply.
                match websocket.as_mut().poll_flush(cx) {
                    Poll::Pending if this.peer_closed => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        this.pong_pending = false;
                        this.write_pending = false;
                    }
                    Poll::Ready(Err(WsError::AlreadyClosed)) if this.peer_closed => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(ws_error(error))),
                    Poll::Pending => {}
                }
            }
            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }
            if !this.unread.is_empty() {
                let count = this.unread.len().min(output.remaining());
                output.put_slice(&this.unread.split_to(count));
                if output.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            match ready!(websocket.as_mut().poll_next(cx)) {
                Some(Ok(Message::Binary(payload))) => this.unread = payload,
                Some(Ok(Message::Ping(_))) => this.pong_pending = true,
                Some(Ok(Message::Close(_))) => this.peer_closed = true,
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket tunnel received a non-binary message",
                    )))
                }
                Some(Err(error)) => return Poll::Ready(Err(ws_error(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for WebSocketBytes {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut websocket = Pin::new(&mut self.websocket);
        ready!(websocket.as_mut().poll_ready(cx)).map_err(ws_error)?;
        let count = input.len().min(WS_CHUNK);
        websocket
            .start_send(Message::Binary(Bytes::copy_from_slice(&input[..count])))
            .map_err(ws_error)?;
        self.write_pending = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.websocket).poll_flush(cx)).map_err(ws_error)?;
        self.write_pending = false;
        self.pong_pending = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.peer_closed {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        // A WebSocket Close frame also terminates the receive direction.
        self.write_closed = true;
        Poll::Ready(Ok(()))
    }
}
