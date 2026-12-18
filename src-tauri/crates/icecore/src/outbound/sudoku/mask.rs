use std::{
    pin::Pin,
    task::{Context, Poll},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, DuplexStream, ReadBuf};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::*;
use crate::outbound::http::read_header;

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_LINE: usize = 64 * 1024;
const TRANSFER_BUFFER: usize = 32 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Legacy,
    Stream,
    Poll,
    Auto,
}

impl Mode {
    pub(super) fn parse(value: Option<&str>) -> Result<Self> {
        match value.unwrap_or_default().trim() {
            "" | "legacy" => Ok(Self::Legacy),
            "stream" => Ok(Self::Stream),
            "poll" => Ok(Self::Poll),
            "auto" => Ok(Self::Auto),
            value => Err(CoreError::Unsupported(format!(
                "Sudoku HTTP mask mode {value:?}"
            ))),
        }
    }

    fn name(self) -> &'static str {
        if self == Self::Poll {
            "poll"
        } else {
            "stream"
        }
    }

    pub(super) async fn connect(
        self,
        endpoint: &Endpoint,
        host: &str,
        root: &str,
    ) -> Result<BoxedStream> {
        let authorize = |mode| async move {
            let client = Client {
                endpoint: endpoint.clone(),
                host: host.into(),
                root: root.into(),
                mode,
            };
            let mut reply = client.request("GET", "/session", &[]).await?;
            let mut body = Vec::new();
            let mut chunk = [0; 4097];
            while body.len() <= 4096 {
                let n = reply.read_next(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            let body = std::str::from_utf8(&body).map_err(io::Error::other)?;
            if body.len() > 4096 || !body.lines().any(|line| line.trim() == "cap=upload-seq") {
                return Err(CoreError::Protocol(
                    "Sudoku HTTP mask lacks upload sequencing".into(),
                ));
            }
            let token = body
                .lines()
                .find_map(|line| line.trim().strip_prefix("token="))
                .filter(|token| {
                    !token.is_empty()
                        && token.len() <= 2048
                        && token
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                })
                .ok_or_else(|| CoreError::Protocol("invalid Sudoku HTTP mask token".into()))?;
            Ok::<_, CoreError>((client, token.to_owned()))
        };
        let authorize_with_timeout = |mode| async move {
            timeout(TIMEOUT, authorize(mode))
                .await
                .map_err(io::Error::from)?
        };
        let (client, token) = if self == Self::Auto {
            match authorize_with_timeout(Self::Stream).await {
                Ok(session) => session,
                Err(_) => authorize_with_timeout(Self::Poll).await?,
            }
        } else {
            authorize_with_timeout(self).await?
        };
        let (stream, relay) = tokio::io::duplex(512 * 1024);
        let stop = CancellationToken::new();
        tokio::spawn(client.drive(token, relay, stop.clone()));
        Ok(Box::new(Tunnel {
            stream,
            _stop: stop.drop_guard(),
        }))
    }
}

struct Client {
    endpoint: Endpoint,
    host: String,
    root: String,
    mode: Mode,
}

impl Client {
    async fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<Body> {
        let mut stream = self.endpoint.connect().await?;
        let content_type = if self.mode == Mode::Poll {
            "text/plain"
        } else {
            "application/octet-stream"
        };
        let header = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nX-Sudoku-Tunnel: {}\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            self.root, self.host, self.mode.name(), body.len(),
        );
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;
        let mut read = BufReader::with_capacity(64 * 1024, stream);
        let header = read_header(&mut read, &mut (64 * 1024)).await?;
        let head = String::from_utf8_lossy(&header);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .ok_or_else(|| CoreError::Protocol("invalid Sudoku HTTP mask status line".into()))?;
        if status != "200" {
            return Err(CoreError::Protocol(format!(
                "Sudoku HTTP mask returned HTTP {status}"
            )));
        }
        let mut chunked = false;
        let mut length = None;
        let mut eof = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(CoreError::Protocol(
                        "invalid Sudoku HTTP mask transfer encoding".into(),
                    ));
                }
                chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(CoreError::Protocol(
                        "duplicate Sudoku HTTP mask content length".into(),
                    ));
                }
                length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
                );
            } else if name.eq_ignore_ascii_case("X-Sudoku-Stream-EOF") {
                eof = value == "1";
            }
        }
        if chunked && length.is_some() {
            return Err(CoreError::Protocol(
                "ambiguous Sudoku HTTP mask response framing".into(),
            ));
        }
        Ok(Body {
            read,
            chunked,
            remaining: length.unwrap_or(0),
            fixed: length.is_some(),
            eof,
            line: String::new(),
        })
    }

    async fn drive(self, token: String, relay: DuplexStream, stop: CancellationToken) {
        let (mut read, mut write) = tokio::io::split(relay);
        let upload = async {
            let mut data = vec![0; TRANSFER_BUFFER];
            let mut encoded = String::new();
            for sequence in 1u64.. {
                let n = read.read(&mut data).await?;
                if n == 0 {
                    let path = format!("/api/v1/upload?token={token}&fin=1");
                    timeout(TIMEOUT, self.request("POST", &path, &[]))
                        .await
                        .map_err(io::Error::from)??;
                    break;
                }
                let body = if self.mode == Mode::Poll {
                    encoded.clear();
                    STANDARD.encode_string(&data[..n], &mut encoded);
                    encoded.push('\n');
                    encoded.as_bytes()
                } else {
                    &data[..n]
                };
                let path = format!("/api/v1/upload?seq={sequence}&token={token}");
                let first = timeout(TIMEOUT, self.request("POST", &path, body)).await;
                if !matches!(first, Ok(Ok(_))) {
                    timeout(TIMEOUT, self.request("POST", &path, body))
                        .await
                        .map_err(io::Error::from)??;
                }
            }
            Ok::<_, CoreError>(())
        };
        let download = async {
            let path = format!("/stream?token={token}");
            let mut data = vec![0; 64 * 1024];
            let mut line = Vec::new();
            let mut plain = Vec::new();
            loop {
                let mut body = self.request("GET", &path, &[]).await?;
                loop {
                    let n = body.read_next(&mut data).await?;
                    if n == 0 {
                        break;
                    }
                    if self.mode == Mode::Poll {
                        plain.clear();
                        for segment in data[..n].split_inclusive(|&byte| byte == b'\n') {
                            let content = segment.strip_suffix(b"\n").unwrap_or(segment);
                            if line.len() + content.len() > MAX_LINE {
                                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
                            }
                            let complete = segment.len() != content.len();
                            if complete && line.is_empty() {
                                STANDARD
                                    .decode_vec(content.trim_ascii(), &mut plain)
                                    .map_err(io::Error::other)?;
                            } else {
                                line.extend_from_slice(content);
                                if complete {
                                    STANDARD
                                        .decode_vec(line.trim_ascii(), &mut plain)
                                        .map_err(io::Error::other)?;
                                    line.clear();
                                }
                            }
                        }
                        write.write_all(&plain).await?;
                    } else {
                        write.write_all(&data[..n]).await?;
                    }
                }
                if !line.is_empty() {
                    let plain = STANDARD
                        .decode(line.trim_ascii())
                        .map_err(io::Error::other)?;
                    write.write_all(&plain).await?;
                    line.clear();
                }
                if body.eof {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            write.shutdown().await?;
            Ok::<_, CoreError>(())
        };
        tokio::select! {
            _ = stop.cancelled() => {},
            _ = async { tokio::try_join!(upload, download) } => {},
        }
        let path = format!("/api/v1/upload?token={token}&close=1");
        let _ = timeout(Duration::from_secs(1), self.request("POST", &path, &[])).await;
    }
}

struct Body {
    read: BufReader<BoxedStream>,
    chunked: bool,
    remaining: usize,
    fixed: bool,
    eof: bool,
    line: String,
}

impl Body {
    async fn read_next(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.chunked && self.remaining == 0 {
            self.read_line().await?;
            self.remaining =
                usize::from_str_radix(self.line.split(';').next().unwrap_or_default().trim(), 16)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
            if self.remaining == 0 {
                for _ in 0..128 {
                    self.read_line().await?;
                    if self.line == "\r\n" {
                        self.chunked = false;
                        self.fixed = true;
                        return Ok(0);
                    }
                    if self.line.split_once(':').is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("X-Sudoku-Stream-EOF") && value.trim() == "1"
                    }) {
                        self.eof = true;
                    }
                }
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if self.chunked || self.fixed {
            let length = self.remaining.min(data.len());
            self.read.read_exact(&mut data[..length]).await?;
            self.remaining -= length;
            if self.chunked && self.remaining == 0 {
                let mut delimiter = [0; 2];
                self.read.read_exact(&mut delimiter).await?;
                if delimiter != *b"\r\n" {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            return Ok(length);
        }
        self.read.read(data).await
    }

    async fn read_line(&mut self) -> io::Result<()> {
        self.line.clear();
        let length = (&mut self.read)
            .take(4097)
            .read_line(&mut self.line)
            .await?;
        if length > 4096 || !self.line.ends_with("\r\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}

struct Tunnel {
    stream: DuplexStream,
    _stop: DropGuard,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn split_masks_sequence_uploads_and_keep_reading_after_fin() {
        timeout(Duration::from_secs(5), async {
            for (mode, expected) in [(Mode::Stream, Mode::Stream), (Mode::Poll, Mode::Poll), (Mode::Auto, Mode::Poll)] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let endpoint = Endpoint::new("127.0.0.1", listener.local_addr().unwrap().port(), None, None).unwrap();
                let client = async {
                    let mut stream = mode.connect(&endpoint, "example.test", "/root").await.unwrap();
                    stream.write_all(b"ping").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"pong");
                };
                let server = async {
                    let mut pull = None;
                    let mut uploaded = false;
                    let mut finished = false;
                    while !finished || pull.is_none() {
                        let (stream, _) = listener.accept().await.unwrap();
                        let mut stream = BufReader::new(stream);
                        let head = read_header(&mut stream, &mut 4096).await.unwrap();
                        let head = std::str::from_utf8(&head).unwrap();
                        let request = head.lines().next().unwrap();
                        let mask = head.lines().find_map(|line| line.strip_prefix("X-Sudoku-Tunnel: ")).unwrap();
                        assert!(request.contains("/root/"));
                        let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                            .unwrap().parse::<usize>().unwrap();
                        let mut body = vec![0; length];
                        stream.read_exact(&mut body).await.unwrap();
                        let response: &[u8] = if request.contains("/session ") {
                            if mode == Mode::Auto && mask == "stream" {
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                            } else {
                                assert_eq!(mask, expected.name());
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1a\r\ntoken=test\ncap=upload-seq\n\r\n0\r\n\r\n"
                            }
                        } else if request.contains("/stream?") {
                            pull = Some(stream);
                            continue;
                        } else if request.contains("seq=1") {
                            assert_eq!(&body, if expected == Mode::Poll { &b"cGluZw==\n"[..] } else { b"ping" });
                            uploaded = true;
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            assert!(request.contains("fin=1"));
                            assert!(uploaded);
                            finished = true;
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                        };
                        stream.write_all(response).await.unwrap();
                    }
                    let mut pull = pull.unwrap();
                    pull.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                    if expected == Mode::Poll {
                        pull.write_all(b"9\r\ncG9uZw==\n\r\n").await.unwrap();
                    } else {
                        pull.write_all(b"4\r\npong\r\n").await.unwrap();
                    }
                    pull.write_all(b"0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n").await.unwrap();
                };
                tokio::join!(client, server);
            }
        }).await.unwrap();
    }
}
