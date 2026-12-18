use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

use tokio::io::{self, AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    config::InboundAuth,
    error::{CoreError, Result},
    telemetry::{CountingStream, Telemetry},
    types::TargetAddr,
};

use super::{pool::Buffered, Client, Request};

const MAX_HEAD: usize = 32 * 1024;

#[derive(Clone, Copy)]
enum Body {
    Empty,
    Fixed(u64),
    Chunked,
    UntilEof,
}

pub(super) struct ForwardRequest {
    head: Vec<u8>,
    body: Body,
    is_head: bool,
    persistent: bool,
    http10: bool,
    host: Option<String>,
    upgrade: Option<Vec<u8>>,
}

impl ForwardRequest {
    pub(super) fn sniffed_host(&self, target: &TargetAddr) -> Option<String> {
        target.ip().and(self.host.clone())
    }

    pub(super) async fn forward(
        self,
        client: Client,
        outbound: &mut CountingStream,
        telemetry: &Telemetry,
        source: SocketAddr,
    ) -> Result<Option<Client>> {
        outbound.write_all(&self.head).await?;
        outbound.flush().await?;
        let (mut client_read, mut client_write) = client.into_inner();
        let (outbound_read, mut outbound_write) = io::split(outbound);
        let uploaded = AtomicBool::new(matches!(self.body, Body::Empty | Body::Fixed(0)));
        let upload = async {
            copy_body(self.body, &mut client_read, &mut outbound_write).await?;
            outbound_write.flush().await?;
            uploaded.store(true, Relaxed);
            Ok::<_, CoreError>(())
        };
        let mut outbound_read = Buffered::new(outbound_read);
        let download = async {
            loop {
                let head = read_head(&mut outbound_read).await?;
                let (line, headers) = parse_head(&head)?;
                let mut parts = line.splitn(3, ' ');
                let version = parts.next().unwrap_or_default();
                let status = parts
                    .next()
                    .and_then(|value| value.parse::<u16>().ok())
                    .filter(|&status| (100..=599).contains(&status))
                    .ok_or_else(|| protocol("invalid HTTP status"))?;
                if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
                    return Err(protocol("unsupported HTTP response"));
                }

                if status == 101 {
                    let upgrade = upgrade_protocol(&headers)?;
                    if version != "HTTP/1.1"
                        || !matches!((&self.upgrade, upgrade), (Some(requested), Some(accepted)) if requested.eq_ignore_ascii_case(accepted))
                        || framing(&headers)?.is_some()
                    {
                        return Err(protocol("invalid HTTP upgrade response"));
                    }
                    let head = rewrite_head(line, &headers, None, Some("Upgrade"))?;
                    client_write.write_all(&head).await?;
                    client_write.flush().await?;
                    return Ok((false, true));
                }
                let informational = status < 200;
                let body = if informational || self.is_head || matches!(status, 204 | 304) {
                    Body::Empty
                } else {
                    framing(&headers)?.unwrap_or(Body::UntilEof)
                };
                let keep_alive =
                    self.persistent && uploaded.load(Relaxed) && !matches!(body, Body::UntilEof);
                let connection = if informational {
                    None
                } else if !keep_alive {
                    Some("close")
                } else if self.http10 || version == "HTTP/1.0" {
                    Some("keep-alive")
                } else {
                    None
                };
                let head = rewrite_head(line, &headers, None, connection)?;
                client_write.write_all(&head).await?;
                if !informational {
                    copy_body(body, &mut outbound_read, &mut client_write).await?;
                    client_write.flush().await?;
                    return Ok((keep_alive, false));
                }
            }
        };
        let (keep_alive, upgraded) = {
            tokio::pin!(upload, download);
            tokio::select! {
                biased;
                result = &mut upload => {
                    result?;
                    download.await
                }
                result = &mut download => result,
            }
        }?;
        if upgraded {
            let mut client = io::join(client_read, client_write);
            let mut outbound = outbound_read.map_inner(|read| read.unsplit(outbound_write));
            super::relay(&mut client, &mut outbound, telemetry, source).await?;
            return Ok(None);
        }
        Ok(keep_alive.then(|| io::join(client_read, client_write)))
    }
}

pub(super) async fn handshake(
    client: &mut Client,
    auth: Option<&InboundAuth>,
) -> Result<(TargetAddr, Request)> {
    let head = read_request_head(client.reader_mut()).await;
    let request = head.and_then(|head| parse_request(&head, auth));
    match &request {
        Ok(_) => {}
        Err(CoreError::AuthFailed) => {
            client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"IceCore\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
        }
        Err(CoreError::Io(_) | CoreError::Closed) => {}
        Err(_) => {
            client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
        }
    }
    request
}

pub(super) async fn connected(client: &mut Client) -> Result<()> {
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(())
}

pub(super) async fn dial_failed(client: &mut Client, error: &CoreError) -> Result<()> {
    let status: &[u8] = match error {
        CoreError::Rejected => b"HTTP/1.1 403 Forbidden\r\n",
        CoreError::Io(error) if error.kind() == io::ErrorKind::TimedOut => {
            b"HTTP/1.1 504 Gateway Timeout\r\n"
        }
        _ => b"HTTP/1.1 502 Bad Gateway\r\n",
    };
    client.write_all(status).await?;
    client
        .write_all(b"Connection: close\r\nContent-Length: 0\r\n\r\n")
        .await?;
    Ok(())
}

fn parse_request(head: &[u8], auth: Option<&InboundAuth>) -> Result<(TargetAddr, Request)> {
    let (line, headers) = parse_head(head)?;
    let mut parts = line.split(' ');
    let method = parts
        .next()
        .filter(|method| is_token(method.as_bytes()))
        .ok_or_else(|| protocol("invalid HTTP method"))?;
    let uri = parts
        .next()
        .filter(|uri| {
            !uri.is_empty()
                && uri.bytes().all(|byte| byte.is_ascii_graphic())
                && !uri.contains(['#', '\\'])
        })
        .ok_or_else(|| protocol("invalid HTTP request target"))?;
    let version = parts.next().unwrap_or_default();
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return Err(protocol("invalid HTTP request line"));
    }

    if let Some(auth) = auth {
        let mut credentials = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"));
        if !credentials
            .next()
            .is_some_and(|(_, value)| basic_matches(value, auth))
            || credentials.next().is_some()
        {
            return Err(CoreError::AuthFailed);
        }
    }

    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"));
    let host_header = hosts.next().map(|(_, value)| *value);
    if hosts.next().is_some() {
        return Err(protocol("duplicate Host header"));
    }
    let body = framing(&headers)?.unwrap_or(Body::Empty);
    if method == "CONNECT" {
        if !matches!(body, Body::Empty | Body::Fixed(0)) {
            return Err(protocol("unexpected CONNECT message body"));
        }
        return Ok((parse_authority(uri, 443)?, Request::Connect));
    }
    let (authority, path, websocket) =
        if uri.starts_with('/') || (method == "OPTIONS" && uri == "*") {
            let authority = host_header
                .and_then(|value| std::str::from_utf8(value).ok())
                .ok_or_else(|| protocol("expected a valid Host header"))?;
            (authority, uri, false)
        } else {
            let (scheme, rest) = uri
                .split_once("://")
                .ok_or_else(|| protocol("invalid HTTP request target"))?;
            let websocket = scheme.eq_ignore_ascii_case("ws");
            if !websocket && !scheme.eq_ignore_ascii_case("http") {
                return Err(protocol("unsupported HTTP URI scheme"));
            }
            let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
            let (authority, path) = rest.split_at(authority_end);
            let authority = authority
                .split_once('@')
                .map_or(authority, |(_, host)| host);
            let path = if method == "OPTIONS" && path.is_empty() {
                "*"
            } else {
                path
            };
            (authority, path, websocket)
        };
    let target = parse_authority(authority, 80)?;
    let host = if target.ip().is_some() {
        match super::sniff::inspect(head) {
            super::sniff::Sniff::Domain(host) => Some(host.into_owned()),
            _ => None,
        }
    } else {
        None
    };
    let head = if path.starts_with('/') || path == "*" {
        format!("{method} {path} {version}")
    } else {
        format!("{method} /{path} {version}")
    };
    let upgrade = upgrade_protocol(&headers)?.map(<[u8]>::to_vec);
    if websocket
        && !upgrade
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
    {
        return Err(protocol("ws URI requires WebSocket upgrade"));
    }
    if upgrade.is_some() && (version != "HTTP/1.1" || !matches!(body, Body::Empty | Body::Fixed(0)))
    {
        return Err(protocol("invalid HTTP upgrade request"));
    }
    let connection = if upgrade.is_some() {
        "Upgrade"
    } else {
        "close"
    };
    let head = rewrite_head(&head, &headers, Some(authority), Some(connection))?;
    let http10 = version == "HTTP/1.0";
    Ok((
        target,
        Request::Http(ForwardRequest {
            head,
            body,
            is_head: method == "HEAD",
            persistent: persistent(&headers, http10),
            http10,
            host,
            upgrade,
        }),
    ))
}

fn upgrade_protocol<'a>(headers: &[Header<'a>]) -> Result<Option<&'a [u8]>> {
    let mut protocols = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("upgrade"));
    let Some(&(_, protocol_value)) = protocols.next() else {
        return Ok(None);
    };
    let requested = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(|&byte| byte == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
    if !requested || protocols.next().is_some() || !is_token(protocol_value) {
        return Err(protocol("invalid HTTP upgrade header"));
    }
    Ok(Some(protocol_value))
}

fn persistent(headers: &[Header<'_>], http10: bool) -> bool {
    let mut keep_alive = !http10;
    for token in headers
        .iter()
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        })
        .flat_map(|(_, value)| value.split(|&byte| byte == b',').map(<[u8]>::trim_ascii))
    {
        if token.eq_ignore_ascii_case(b"close") {
            return false;
        }
        keep_alive |= token.eq_ignore_ascii_case(b"keep-alive");
    }
    keep_alive
}

fn parse_authority(authority: &str, default_port: u16) -> Result<TargetAddr> {
    let invalid = || CoreError::InvalidAddress("invalid HTTP authority".into());
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (ip, suffix) = rest.split_once(']').ok_or_else(invalid)?;
        ip.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        (
            ip,
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or_else(invalid)?)
            },
        )
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        {
            return Err(invalid());
        }
        (host, port)
    };
    let port = match port {
        Some(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            value.parse().ok()
        }
        Some(_) => None,
        None => Some(default_port),
    }
    .filter(|&port| port != 0)
    .ok_or_else(invalid)?;
    Ok(match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host.to_owned(), port),
    })
}

type Header<'a> = (&'a str, &'a [u8]);

fn parse_head(head: &[u8]) -> Result<(&str, Vec<Header<'_>>)> {
    let mut lines = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or_else(|| protocol("invalid HTTP head"))?
        .split(|&byte| byte == b'\n');
    let start = lines.next().unwrap_or_default();
    let start = std::str::from_utf8(start.strip_suffix(b"\r").unwrap_or(start))
        .map_err(|_| protocol("invalid HTTP start line"))?;
    if !start.bytes().all(|b| b == b'\t' || b >= b' ' && b != 127) {
        return Err(protocol("invalid HTTP start line"));
    }
    let headers = lines
        .map(|line| parse_header(line.strip_suffix(b"\r").unwrap_or(line)))
        .collect::<Result<_>>()?;
    Ok((start, headers))
}

fn parse_header(line: &[u8]) -> Result<Header<'_>> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| protocol("invalid HTTP header"))?;
    let name = &line[..colon];
    let value = &line[colon + 1..];
    if !is_token(name)
        || value
            .iter()
            .any(|&byte| byte != b'\t' && (byte < b' ' || byte == 127))
    {
        return Err(protocol("invalid HTTP header"));
    }
    let name = std::str::from_utf8(name).expect("HTTP tokens are ASCII");
    let value = value.trim_ascii();
    Ok((name, value))
}

fn is_token(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
}

fn framing(headers: &[Header<'_>]) -> Result<Option<Body>> {
    let mut content_length = None;
    let mut transfer_encoding = false;
    for &(name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let length = std::str::from_utf8(value)
                .ok()
                .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| protocol("invalid HTTP Content-Length"))?;
            if content_length.replace(length).is_some() {
                return Err(protocol("duplicate HTTP Content-Length"));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(protocol("unsupported HTTP Transfer-Encoding"));
            }
            transfer_encoding = true;
        }
    }
    match (content_length, transfer_encoding) {
        (Some(_), true) => Err(protocol("ambiguous HTTP message framing")),
        (_, true) => Ok(Some(Body::Chunked)),
        (Some(length), false) => Ok(Some(Body::Fixed(length))),
        (None, false) => Ok(None),
    }
}

fn rewrite_head(
    line: &str,
    headers: &[Header<'_>],
    host: Option<&str>,
    connection: Option<&str>,
) -> Result<Vec<u8>> {
    let mut hop_by_hop = Vec::new();
    for &(name, value) in headers {
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        {
            for name in value
                .split(|&b| b == b',')
                .map(<[u8]>::trim_ascii)
                .filter(|name| !name.is_empty())
            {
                if !is_token(name)
                    || name.eq_ignore_ascii_case(b"content-length")
                    || name.eq_ignore_ascii_case(b"transfer-encoding")
                {
                    return Err(protocol("invalid HTTP connection header"));
                }
                hop_by_hop.push(name);
            }
        }
    }

    let mut head = Vec::from(line.as_bytes());
    head.extend_from_slice(b"\r\n");
    if let Some(host) = host {
        push_header(&mut head, "Host", host.as_bytes());
    }
    for &(name, value) in headers {
        let skip = (host.is_some() && name.eq_ignore_ascii_case("host"))
            || [
                "connection",
                "proxy-connection",
                "keep-alive",
                "proxy-authorization",
                "proxy-authenticate",
                "te",
                "upgrade",
            ]
            .iter()
            .any(|other| name.eq_ignore_ascii_case(other))
            || hop_by_hop
                .iter()
                .any(|other| name.as_bytes().eq_ignore_ascii_case(other));
        let upgrade_header = connection == Some("Upgrade")
            && (name.eq_ignore_ascii_case("upgrade")
                || name
                    .get(..14)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sec-websocket-")));
        if !skip || upgrade_header {
            push_header(&mut head, name, value);
        }
    }
    if let Some(connection) = connection {
        push_header(&mut head, "Connection", connection.as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    Ok(head)
}

fn push_header(head: &mut Vec<u8>, name: &str, value: &[u8]) {
    head.extend_from_slice(name.as_bytes());
    head.extend_from_slice(b": ");
    head.extend_from_slice(value);
    head.extend_from_slice(b"\r\n");
}

async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        read_line(reader, &mut head, MAX_HEAD - start).await?;
        if head[start..] == *b"\r\n" {
            return Ok(head);
        }
    }
}

async fn read_request_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let head = read_head(reader).await?;
    if head == b"\r\n" {
        // Some clients leave one extra CRLF between requests.
        return read_head(reader).await;
    }
    Ok(head)
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    buf: &mut Vec<u8>,
    remaining: usize,
) -> Result<()> {
    let start = buf.len();
    let read = reader.take(remaining as u64).read_until(b'\n', buf).await?;
    if read == 0 {
        return Err(if remaining == 0 {
            protocol("HTTP header too large")
        } else {
            CoreError::Closed
        });
    }
    if !buf[start..].ends_with(b"\r\n") {
        return Err(protocol("invalid HTTP line ending or size"));
    }
    Ok(())
}

async fn copy_body(
    body: Body,
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    match body {
        Body::Empty => {}
        Body::Fixed(length) => copy_exact(length, reader, writer).await?,
        Body::UntilEof => {
            io::copy_buf(reader, writer).await?;
        }
        Body::Chunked => {
            let mut line = Vec::new();
            loop {
                line.clear();
                read_line(reader, &mut line, MAX_HEAD).await?;
                let size = line[..line.len() - 2]
                    .split(|&byte| byte == b';')
                    .next()
                    .unwrap_or_default();
                let size = std::str::from_utf8(size)
                    .ok()
                    .filter(|size| !size.is_empty() && size.bytes().all(|b| b.is_ascii_hexdigit()))
                    .and_then(|size| u64::from_str_radix(size, 16).ok())
                    .ok_or_else(|| protocol("invalid HTTP chunk size"))?;
                writer.write_all(&line).await?;
                if size == 0 {
                    let mut remaining = MAX_HEAD;
                    loop {
                        line.clear();
                        read_line(reader, &mut line, remaining).await?;
                        remaining -= line.len();
                        if line == b"\r\n" {
                            writer.write_all(&line).await?;
                            break;
                        }
                        let (name, _) = parse_header(&line[..line.len() - 2])?;
                        if ![
                            "content-length",
                            "transfer-encoding",
                            "host",
                            "connection",
                            "proxy-connection",
                            "proxy-authorization",
                            "proxy-authenticate",
                        ]
                        .iter()
                        .any(|other| name.eq_ignore_ascii_case(other))
                        {
                            writer.write_all(&line).await?;
                        }
                    }
                    break;
                }
                copy_exact(size, reader, writer).await?;
                let mut ending = [0; 2];
                reader.read_exact(&mut ending).await?;
                if ending != *b"\r\n" {
                    return Err(protocol("invalid HTTP chunk ending"));
                }
                writer.write_all(&ending).await?;
            }
        }
    }
    Ok(())
}

async fn copy_exact(
    length: u64,
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    if io::copy_buf(&mut reader.take(length), writer).await? != length {
        return Err(CoreError::Closed);
    }
    Ok(())
}

fn basic_matches(value: &[u8], auth: &InboundAuth) -> bool {
    if auth.username.contains(':') {
        return false;
    }
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let mut fields = value.split_ascii_whitespace();
    if !fields
        .next()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
    {
        return false;
    }
    let Some(encoded) = fields.next() else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let credentials = format!("{}:{}", auth.username, auth.password);
    let expected_len = credentials.len().div_ceil(3) * 4;
    if encoded.len() != expected_len {
        return false;
    }

    let mut mismatch = 0;
    let (encoded, _) = encoded.as_bytes().as_chunks::<4>();
    for (input, encoded) in credentials.as_bytes().chunks(3).zip(encoded) {
        let a = input[0];
        let b = input.get(1).copied().unwrap_or(0);
        let c = input.get(2).copied().unwrap_or(0);
        let expected = [
            ALPHABET[(a >> 2) as usize],
            ALPHABET[((a & 3) << 4 | b >> 4) as usize],
            if input.len() > 1 {
                ALPHABET[((b & 15) << 2 | c >> 6) as usize]
            } else {
                b'='
            },
            if input.len() > 2 {
                ALPHABET[(c & 63) as usize]
            } else {
                b'='
            },
        ];
        for (actual, expected) in encoded.iter().zip(expected) {
            mismatch |= actual ^ expected;
        }
    }
    mismatch == 0
}

fn protocol(message: &str) -> CoreError {
    CoreError::Protocol(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_defaults_missing_ports_and_preserves_explicit_ports() {
        for (authority, expected) in [
            ("localhost", TargetAddr::Domain("localhost".into(), 443)),
            (
                "WIN_proxy.:8443",
                TargetAddr::Domain("WIN_proxy".into(), 8443),
            ),
            (
                "127.0.0.1",
                TargetAddr::Ip("127.0.0.1:443".parse().unwrap()),
            ),
            ("[::1]", TargetAddr::Ip("[::1]:443".parse().unwrap())),
            ("[::1]:8443", TargetAddr::Ip("[::1]:8443".parse().unwrap())),
        ] {
            let head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            let (target, request) = parse_request(head.as_bytes(), None).unwrap();
            assert_eq!(target, expected);
            assert!(matches!(request, Request::Connect));
        }
    }

    #[test]
    fn forwards_trimmed_host_query_only_and_server_wide_options() {
        for (head, expected_line, expected_host, port) in [
            (
                "GET /[x]?q=%2F HTTP/1.1\r\nHost:\t Win_proxy:8080 \t\r\n\r\n",
                "GET /[x]?q=%2F HTTP/1.1",
                "Win_proxy:8080",
                8080,
            ),
            (
                "GET http://Win_proxy?q=x HTTP/1.1\r\n\r\n",
                "GET /?q=x HTTP/1.1",
                "Win_proxy",
                80,
            ),
            (
                "GET http://Win_proxy HTTP/1.1\r\n\r\n",
                "GET / HTTP/1.1",
                "Win_proxy",
                80,
            ),
            (
                "OPTIONS http://Win_proxy HTTP/1.1\r\n\r\n",
                "OPTIONS * HTTP/1.1",
                "Win_proxy",
                80,
            ),
        ] {
            let (target, request) = parse_request(head.as_bytes(), None).unwrap();
            let Request::Http(request) = request else {
                panic!("expected a forward request");
            };
            assert_eq!(target, TargetAddr::Domain("Win_proxy".into(), port));
            let expected = format!("{expected_line}\r\nHost: {expected_host}\r\n");
            assert!(request.head.starts_with(expected.as_bytes()));
        }
    }

    #[test]
    fn rejects_malformed_authority_and_duplicate_host() {
        for authority in [
            "host:",
            "host:0",
            "host:65536",
            "host:+443",
            "::1",
            "[::1]/",
            "user@host",
            "host?query",
        ] {
            let head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert!(parse_request(head.as_bytes(), None).is_err(), "{authority}");
        }

        for head in [
            "CONNECT host HTTP/1.1\r\nHost: host\r\nHost: other\r\n\r\n",
            "GET http://host/ HTTP/1.1\r\nHost: host\r\nHost: other\r\n\r\n",
            "GET http://user@other@host/ HTTP/1.1\r\n\r\n",
            "GET http://host\\path/ HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : host\r\n\r\n",
        ] {
            assert!(parse_request(head.as_bytes(), None).is_err(), "{head}");
        }
    }

    #[test]
    fn normalizes_a_single_terminal_dot_and_preserves_port() {
        assert_eq!(
            parse_authority("example.com.:443", 80).unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert!(parse_authority("example.com..:443", 80).is_err());
    }

    #[test]
    fn websocket_uri_defaults_to_port_80_and_requires_upgrade() {
        let (target, request) = parse_request(
            b"GET ws://chat.test/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            None,
        )
        .unwrap();
        let Request::Http(request) = request else {
            panic!("expected HTTP request")
        };
        assert_eq!(target, TargetAddr::Domain("chat.test".into(), 80));
        assert_eq!(request.upgrade.as_deref(), Some(b"websocket".as_slice()));
        assert!(parse_request(b"GET ws://chat.test/ HTTP/1.1\r\n\r\n", None).is_err());
    }
}
