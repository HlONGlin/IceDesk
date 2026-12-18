use std::{io,time::{SystemTime, UNIX_EPOCH}};
use rand::{rngs::OsRng, TryRngCore};
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
use bytes::{Buf, Bytes, BytesMut};
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
use crate::error::{CoreError, Result};
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
use super::{frame::{Codec, Stream}, http, BoxedStream, Endpoint, TargetAddr};
#[derive(Clone)]
#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
pub(in crate::outbound) enum Obfs {
    Http(String),
    Tls(String),
}

#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
impl Obfs {
    pub(in crate::outbound) fn new(endpoint: &Endpoint, mode: &str, host: &str) -> Result<Self> {
        let port = endpoint.target.port();
        let authority = http::authority(&TargetAddr::Domain(host.into(), port))?;
        match mode {
            "http" => Ok(Self::Http(
                authority
                    .strip_suffix(":80")
                    .filter(|_| port == 80)
                    .unwrap_or(&authority)
                    .to_owned(),
            )),
            "tls" => {
                if host.len() > 253
                    || host.is_empty()
                    || !host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                {
                    return Err(CoreError::InvalidConfig(
                        "invalid simple-obfs TLS host".into(),
                    ));
                }
                Ok(Self::Tls(host.into()))
            }
            _ => Err(CoreError::Unsupported(format!("simple-obfs mode {mode:?}"))),
        }
    }

    pub(in crate::outbound) fn wrap(&self, stream: BoxedStream) -> BoxedStream {
        let stream = if matches!(self, Self::Http(_)) {
            http::skip_response(stream)
        } else {
            stream
        };
        Box::new(Stream::new(
            stream,
            Records {
                mode: self.clone(),
                first_write: true,
                first_read: true,
            },
        ))
    }
}

#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
struct Records {
    mode: Obfs,
    first_write: bool,
    first_read: bool,
}

#[cfg(any(feature = "proto-shadowsocks", feature = "proto-snell"))]
impl Codec for Records {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if matches!(self.mode, Obfs::Http(_)) {
            return Ok((!input.is_empty()).then(|| input.split().freeze()));
        }
        if self.first_read {
            // simple-obfs sends a 96-byte ServerHello, ChangeCipherSpec, then
            // carries the first encrypted Shadowsocks bytes in a Finished record.
            const HELLO_SIZE: usize = 96;
            const FINISHED: usize = HELLO_SIZE + 6;
            let Some(prefix) = input.get(..FINISHED + 5) else {
                return Ok(None);
            };
            if prefix[..5] != [22, 3, 1, 0, 91]
                || prefix[HELLO_SIZE..FINISHED] != [20, 3, 3, 0, 1, 1]
                || prefix[FINISHED..FINISHED + 3] != [22, 3, 3]
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid simple-obfs TLS first flight",
                ));
            }
            let size = usize::from(u16::from_be_bytes([
                prefix[FINISHED + 3],
                prefix[FINISHED + 4],
            ]));
            if size > 18_432 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if input.len() < FINISHED + 5 + size {
                return Ok(None);
            }
            input.advance(FINISHED + 5);
            self.first_read = false;
            if size > 0 {
                return Ok(Some(input.split_to(size).freeze()));
            }
        }
        while let Some(header) = input.get(..5) {
            let kind = header[0];
            let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if header[1..3] != [3, 3] || kind != 23 || size > 18_432 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid simple-obfs TLS record",
                ));
            }
            if input.len() < 5 + size {
                return Ok(None);
            }
            input.advance(5);
            let body = input.split_to(size).freeze();
            if !body.is_empty() {
                return Ok(Some(body));
            }
        }
        Ok(None)
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let length = input.len().min(16 * 1024);
        let input = &input[..length];
        match (&self.mode, self.first_write) {
            (Obfs::Http(host), true) => {
                let mut nonce = [0; 16];
                OsRng.try_fill_bytes(&mut nonce).map_err(io::Error::other)?;
                let key = URL_SAFE.encode(nonce);
                output.extend_from_slice(format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.54.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {length}\r\n\r\n").as_bytes());
                output.extend_from_slice(input);
            }
            (Obfs::Http(_), false) => output.extend_from_slice(input),
            (Obfs::Tls(host), true) => client_hello(host, input, output)?,
            (Obfs::Tls(_), false) => tls_record(23, 3, input, output),
        }
        self.first_write = false;
        Ok(length)
    }
}

pub(super) fn tls_record(kind: u8, version: u8, data: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(&[kind, 3, version]);
    output.extend_from_slice(&(data.len() as u16).to_be_bytes());
    output.extend_from_slice(data);
}

pub(in crate::outbound) fn client_hello(
    host: &str,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> io::Result<()> {
    let mut hello = vec![1, 0, 0, 0, 3, 3];
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as u32;
    hello.extend_from_slice(&timestamp.to_be_bytes());
    let mut random = [0; 60];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(io::Error::other)?;
    hello.extend_from_slice(&random[..28]);
    hello.push(32);
    hello.extend_from_slice(&random[28..]);
    hello.extend_from_slice(&[
        0, 56, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b,
        0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00,
        0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d,
        0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff, 1, 0,
    ]);
    let extensions = hello.len();
    hello.extend_from_slice(&[0; 2]);
    hello.extend_from_slice(&[0, 0x23]);
    hello.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    hello.extend_from_slice(payload);
    hello.extend_from_slice(&[0, 0]);
    let host_len = host.len() as u16;
    hello.extend_from_slice(&(host_len + 5).to_be_bytes());
    hello.extend_from_slice(&(host_len + 3).to_be_bytes());
    hello.push(0);
    hello.extend_from_slice(&host_len.to_be_bytes());
    hello.extend_from_slice(host.as_bytes());
    hello.extend_from_slice(&[
        0, 11, 0, 4, 3, 1, 0, 2, 0, 10, 0, 10, 0, 8, 0, 29, 0, 23, 0, 25, 0, 24, 0, 13, 0, 32, 0,
        30, 6, 1, 6, 2, 6, 3, 5, 1, 5, 2, 5, 3, 4, 1, 4, 2, 4, 3, 3, 1, 3, 2, 3, 3, 2, 1, 2, 2, 2,
        3, 0, 22, 0, 0, 0, 23, 0, 0,
    ]);
    let ext_len = (hello.len() - extensions - 2) as u16;
    let hs_len = (hello.len() - 4) as u16;
    hello[extensions..extensions + 2].copy_from_slice(&ext_len.to_be_bytes());
    hello[2..4].copy_from_slice(&hs_len.to_be_bytes());
    tls_record(22, 1, &hello, output);
    Ok(())
}

