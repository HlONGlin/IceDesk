use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "proto-http")]
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(feature = "proto-http")]
use base64::{engine::general_purpose::STANDARD, Engine as _};
#[cfg(any(
    feature = "proto-http",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-sudoku"
))]
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
#[cfg(feature = "proto-http")]
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};

use crate::{
    error::{CoreError, Result},
    types::TargetAddr,
};

use super::unbracket;
#[cfg(feature = "proto-http")]
use super::{tls::TlsClient, Endpoint};
#[cfg(feature = "proto-http")]
use crate::{config::TlsConfig, traits::BoxedStream};

#[cfg(feature = "proto-http")]
pub(super) struct Http {
    authorization: Option<String>,
    tls: Option<TlsClient>,
    headers: Vec<u8>,
}

#[cfg(feature = "proto-http")]
impl Http {
    pub(super) fn new(
        server: &str,
        username: Option<&str>,
        password: Option<&str>,
        tls: Option<&TlsConfig>,
        headers: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        let authorization = match (username, password) {
            (None, None) => None,
            (Some(username), password)
                if !username.contains(':')
                    && !username
                        .chars()
                        .chain(password.unwrap_or_default().chars())
                        .any(char::is_control) =>
            {
                let credentials = format!("{username}:{}", password.unwrap_or_default());
                Some(STANDARD.encode(credentials.as_bytes()))
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "invalid HTTP Basic credentials".into(),
                ))
            }
        };
        let mut extra = Vec::new();
        let mut names = std::collections::HashSet::new();
        for (name, value) in headers {
            let name = ::http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| CoreError::InvalidConfig("invalid HTTP CONNECT header name".into()))?;
            let value = ::http::HeaderValue::from_str(value).map_err(|_| {
                CoreError::InvalidConfig("invalid HTTP CONNECT header value".into())
            })?;
            if matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding"
            ) || (authorization.is_some() && name == ::http::header::PROXY_AUTHORIZATION)
                || !names.insert(name.clone())
            {
                return Err(CoreError::InvalidConfig(format!(
                    "conflicting HTTP CONNECT header {name}"
                )));
            }
            extra.extend_from_slice(name.as_str().as_bytes());
            extra.extend_from_slice(b": ");
            extra.extend_from_slice(value.as_bytes());
            extra.extend_from_slice(b"\r\n");
        }
        Ok(Self {
            authorization,
            headers: extra,
            tls: tls
                .map(|config| TlsClient::new(server, config))
                .transpose()?,
        })
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let authority = authority(target)?;
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(authorization) = &self.authorization {
            request.push_str("Proxy-Authorization: Basic ");
            request.push_str(authorization);
            request.push_str("\r\n");
        }
        let mut request = request.into_bytes();
        request.extend_from_slice(&self.headers);
        request.extend_from_slice(b"\r\n");

        let mut stream = endpoint.connect().await?;
        if let Some(tls) = &self.tls {
            let tls_stream = tls.connect(stream).await?;
            if let Some(alpn) = tls_stream.alpn_protocol() {
                if alpn != b"http/1.1" {
                    return Err(CoreError::Protocol(
                        "HTTP CONNECT requires HTTP/1.1 ALPN".into(),
                    ));
                }
            }
            stream = Box::new(tls_stream);
        }
        stream.write_all(&request).await?;
        stream.flush().await?;

        connect_response(BufReader::new(stream)).await
    }
}

#[cfg(feature = "proto-http")]
async fn connect_response(mut stream: BufReader<BoxedStream>) -> Result<BoxedStream> {
    let mut remaining = 64 * 1024;
    loop {
        match parse_status(&read_header(&mut stream, &mut remaining).await?)? {
            101 => {
                return Err(CoreError::Protocol(
                    "unexpected HTTP CONNECT protocol upgrade".into(),
                ))
            }
            100..=199 => continue,
            200..=299 if stream.buffer().is_empty() => return Ok(stream.into_inner()),
            200..=299 => {
                let prefix = bytes::Bytes::copy_from_slice(stream.buffer());
                return Ok(Box::new(PrefixStream {
                    prefix,
                    stream: stream.into_inner(),
                }));
            }
            407 => return Err(CoreError::AuthFailed),
            status => {
                return Err(CoreError::Protocol(format!(
                    "HTTP CONNECT failed with status {status}"
                )))
            }
        }
    }
}

#[cfg(feature = "proto-http")]
struct PrefixStream {
    prefix: bytes::Bytes,
    stream: BoxedStream,
}

#[cfg(feature = "proto-http")]
impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.stream).poll_read(cx, output);
        }
        let count = self.prefix.len().min(output.remaining());
        output.put_slice(&self.prefix.split_to(count));
        if self.prefix.is_empty() {
            self.prefix = bytes::Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "proto-http")]
impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(any(
    feature = "proto-http",
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks",
    feature = "proto-ssr",
    feature = "proto-sudoku"
))]
pub(super) async fn read_header(
    stream: &mut (impl AsyncBufRead + Unpin),
    remaining: &mut usize,
) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    loop {
        let buf = stream.fill_buf().await?;
        if buf.is_empty() {
            return Err(CoreError::Protocol("truncated HTTP response header".into()));
        }
        let mut consumed = 0;
        for &byte in buf.iter().take(*remaining) {
            header.push(byte);
            consumed += 1;
            if header.ends_with(b"\r\n\r\n") {
                *remaining -= consumed;
                stream.consume(consumed);
                return Ok(header);
            }
        }
        *remaining -= consumed;
        stream.consume(consumed);
        if *remaining == 0 {
            return Err(CoreError::Protocol(
                "HTTP response headers exceed 64 KiB".into(),
            ));
        }
    }
}

#[cfg(feature = "proto-http")]
fn parse_status(header: &[u8]) -> Result<u16> {
    let status = header
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| header.strip_prefix(b"HTTP/1.0 "))
        .and_then(|status| {
            status
                .windows(2)
                .position(|pair| pair == b"\r\n")
                .map(|end| &status[..end])
        });
    match status {
        Some(
            [a @ b'1'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9']
            | [a @ b'1'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', ..],
        ) => Ok(100 * u16::from(a - b'0') + 10 * u16::from(b - b'0') + u16::from(c - b'0')),
        _ => Err(CoreError::Protocol(
            "invalid HTTP CONNECT response status line".into(),
        )),
    }
}

pub(super) fn authority(target: &TargetAddr) -> Result<String> {
    match target {
        TargetAddr::Ip(addr) => Ok(SocketAddr::new(addr.ip(), addr.port()).to_string()),
        TargetAddr::Domain(host, port) => {
            if let Ok(ip) = unbracket(host).parse::<IpAddr>() {
                return Ok(SocketAddr::new(ip, *port).to_string());
            }
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
            {
                return Err(CoreError::InvalidAddress(target.to_string()));
            }
            Ok(format!("{host}:{port}"))
        }
    }
}

#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks",
    feature = "proto-snell"
))]
mod response;
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
pub(super) use response::checked_response;

#[cfg(all(test, feature = "proto-http"))]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, DuplexStream};

    struct ReadSize(DuplexStream, Arc<AtomicUsize>);

    impl AsyncRead for ReadSize {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.1.store(buf.remaining(), Ordering::Relaxed);
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ReadSize {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn connect_response_releases_header_buffer_and_preserves_read_ahead() {
        for prefix in [&b""[..], b"early"] {
            let (client, mut peer) = tokio::io::duplex(128);
            let last_read = Arc::new(AtomicUsize::new(0));
            let client: BoxedStream = Box::new(ReadSize(client, last_read.clone()));
            let mut reply = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n".to_vec();
            reply.extend_from_slice(prefix);
            peer.write_all(&reply).await.unwrap();
            let mut stream = connect_response(BufReader::new(client)).await.unwrap();
            last_read.store(0, Ordering::Relaxed);
            let mut byte = [0];
            for expected in prefix {
                stream.read_exact(&mut byte).await.unwrap();
                assert_eq!(byte[0], *expected);
                assert_eq!(last_read.load(Ordering::Relaxed), 0);
            }
            peer.write_all(b"z").await.unwrap();
            stream.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"z");
            assert_eq!(last_read.load(Ordering::Relaxed), 1);
            stream.write_all(b"up").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut uplink = Vec::new();
            peer.read_to_end(&mut uplink).await.unwrap();
            assert_eq!(uplink, b"up");
        }
    }
}
#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks",
    feature = "proto-snell"
))]
pub(super) use response::skip_response;
