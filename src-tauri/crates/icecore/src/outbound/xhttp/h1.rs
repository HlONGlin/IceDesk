use std::{
    io::{self, Write},
    str,
};

use bytes::{Buf, Bytes, BytesMut};
use http::{Request, StatusCode};
use tokio::io::AsyncWriteExt;

use crate::{error::Result, traits::BoxedStream};

use super::{
    super::{frame, http2::WRITE_CHUNK},
    check_status,
};

const MAX_HEADER: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 4096;

pub(super) async fn post(mut stream: BoxedStream, request: Request<()>) -> Result<BoxedStream> {
    send_headers(&mut stream, request, None).await?;
    Ok(response_stream(stream))
}

pub(super) async fn packet(
    mut stream: BoxedStream,
    request: Request<()>,
    payload: &[u8],
) -> Result<BoxedStream> {
    send_headers(&mut stream, request, Some(payload.len())).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(response_stream(stream))
}

async fn send_headers(
    stream: &mut BoxedStream,
    request: Request<()>,
    length: Option<usize>,
) -> Result<()> {
    let path = request.uri().path_and_query().expect("XHTTP request path");
    let mut header = format!(
        "{} {path} HTTP/1.1\r\nConnection: close\r\n",
        request.method()
    )
    .into_bytes();
    if request.method() == http::Method::POST {
        match length {
            Some(length) => write!(&mut header, "Content-Length: {length}\r\n")?,
            None => header.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        }
    }
    for (name, value) in request.headers() {
        write!(&mut header, "{}: ", name.as_str())?;
        header.extend_from_slice(value.as_bytes());
        header.extend_from_slice(b"\r\n");
    }
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

fn response_stream(stream: BoxedStream) -> BoxedStream {
    Box::new(frame::Stream::new(
        stream,
        Chunked {
            state: State::Headers(MAX_HEADER),
        },
    ))
}

struct Chunked {
    state: State,
}

enum State {
    Headers(usize),
    Size,
    Chunk(usize),
    Delimiter,
    Trailers(usize),
    Fixed(usize),
    UntilEof,
    End,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn section(input: &[u8], delimiter: &[u8], limit: usize) -> io::Result<Option<usize>> {
    let end = input[..input.len().min(limit)]
        .windows(delimiter.len())
        .position(|bytes| bytes == delimiter);
    if end.is_none() && input.len() >= limit {
        return Err(invalid("XHTTP response framing exceeds its size limit"));
    }
    Ok(end)
}

fn response(header: &[u8], remaining: usize) -> io::Result<State> {
    let mut lines = header.split(|byte| *byte == b'\n');
    let status = lines.next().unwrap_or_default();
    let status = status
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| status.strip_prefix(b"HTTP/1.0 "))
        .and_then(|line| line.split(|byte| *byte == b' ' || *byte == b'\r').next())
        .and_then(|code| StatusCode::from_bytes(code).ok())
        .ok_or_else(|| invalid("invalid XHTTP status line"))?;
    if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
        return Ok(State::Headers(remaining));
    }
    check_status(status)?;
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_at(
            line.iter()
                .position(|&byte| byte == b':')
                .ok_or_else(|| invalid("malformed XHTTP response header"))?,
        );
        let value = value[1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(invalid("unsupported XHTTP transfer encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(invalid("invalid XHTTP content length"));
            }
            length = Some(
                str::from_utf8(value)
                    .expect("ASCII digits")
                    .parse::<usize>()
                    .map_err(|_| invalid("invalid XHTTP content length"))?,
            );
        }
    }
    match (chunked, length) {
        (true, None) => Ok(State::Size),
        (true, Some(_)) => Err(invalid("ambiguous XHTTP response framing")),
        (false, Some(0)) => Ok(State::End),
        (false, Some(length)) => Ok(State::Fixed(length)),
        (false, None) => Ok(State::UntilEof),
    }
}

impl frame::Codec for Chunked {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        loop {
            match self.state {
                State::Headers(limit) => {
                    let Some(end) = section(input, b"\r\n\r\n", limit)? else {
                        return Ok(None);
                    };
                    self.state = response(&input[..end], limit - end - 4)?;
                    input.advance(end + 4);
                }
                State::Size => {
                    let Some(end) = section(input, b"\r\n", MAX_CHUNK_LINE)? else {
                        return Ok(None);
                    };
                    let size = input[..end]
                        .split(|&byte| byte == b';')
                        .next()
                        .unwrap_or_default()
                        .trim_ascii();
                    if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
                        return Err(invalid("invalid XHTTP chunk size"));
                    }
                    let size = usize::from_str_radix(str::from_utf8(size).expect("hex digits"), 16)
                        .map_err(|_| invalid("invalid XHTTP chunk size"))?;
                    self.state = if size == 0 {
                        State::Trailers(MAX_HEADER)
                    } else {
                        State::Chunk(size)
                    };
                    input.advance(end + 2);
                }
                State::Chunk(ref mut left) | State::Fixed(ref mut left) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let len = (*left).min(input.len());
                    *left -= len;
                    if *left == 0 {
                        self.state = if matches!(self.state, State::Chunk(_)) {
                            State::Delimiter
                        } else {
                            State::End
                        };
                    }
                    return Ok(Some(input.split_to(len).freeze()));
                }
                State::Delimiter => {
                    let Some(delimiter) = input.get(..2) else {
                        return Ok(None);
                    };
                    if delimiter != b"\r\n" {
                        return Err(invalid("missing XHTTP chunk delimiter"));
                    }
                    input.advance(2);
                    self.state = State::Size;
                }
                State::Trailers(limit) => {
                    let Some(end) = section(input, b"\r\n", limit)? else {
                        return Ok(None);
                    };
                    input.advance(end + 2);
                    self.state = if end == 0 {
                        State::End
                    } else {
                        State::Trailers(limit - end - 2)
                    };
                }
                State::UntilEof if !input.is_empty() => return Ok(Some(input.split().freeze())),
                State::UntilEof | State::End => return Ok(None),
            }
        }
    }

    fn encode(&mut self, data: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let len = data.len().min(WRITE_CHUNK);
        write!(output, "{len:x}\r\n")?;
        output.extend_from_slice(&data[..len]);
        output.extend_from_slice(b"\r\n");
        Ok(len)
    }

    fn close(&mut self, output: &mut Vec<u8>) -> io::Result<()> {
        output.extend_from_slice(b"0\r\n\r\n");
        Ok(())
    }

    fn at_boundary(&self) -> bool {
        matches!(self.state, State::UntilEof | State::End)
    }

    fn read_closed(&self) -> bool {
        matches!(self.state, State::End)
    }

    fn shutdown_transport(&self) -> bool {
        // Ending the request body leaves the connection open for response data.
        false
    }
}
