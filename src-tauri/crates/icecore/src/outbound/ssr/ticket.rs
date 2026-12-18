use std::{io, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use rand::{rngs::OsRng, TryRngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::outbound::{
    frame::{Codec, Stream},
    simple_obfs::client_hello as obfs_client_hello,
};

use super::{
    auth::{append_random, sha1_tag, timestamp, verify_sha1},
    BoxedStream, CoreError, Result,
};

pub(super) struct Ticket {
    key: Vec<u8>,
    hosts: Vec<String>,
    id: [u8; 32],
}

impl Ticket {
    pub(super) fn new(key: &[u8], hosts: &str) -> Result<Self> {
        let hosts = hosts
            .split(',')
            .map(str::trim)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if hosts.iter().any(|host| {
            host.len() > 253
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
        }) {
            return Err(CoreError::InvalidConfig(
                "invalid SSR TLS ticket host".into(),
            ));
        }
        let mut id = [0; 32];
        OsRng.try_fill_bytes(&mut id).map_err(io::Error::other)?;
        let key = [key, &id].concat();
        Ok(Self { key, hosts, id })
    }

    fn hello(&self) -> io::Result<Vec<u8>> {
        let host = &self.hosts[rand::random_range(0..self.hosts.len())];
        let host = if host.parse::<std::net::IpAddr>().is_ok() {
            ""
        } else {
            host
        };
        let mut ticket = Vec::new();
        append_random(&mut ticket, 16 * rand::random_range(8..=24))?;
        let mut hello = Vec::new();
        obfs_client_hello(host, &ticket, &mut hello)?;
        hello[11..15].copy_from_slice(&timestamp()?.to_be_bytes());
        let mac = sha1_tag(&self.key, &hello[11..33]);
        hello[33..43].copy_from_slice(&mac[..10]);
        hello[44..76].copy_from_slice(&self.id);
        Ok(hello)
    }

    pub(super) async fn connect(&self, stream: BoxedStream) -> Result<BoxedStream> {
        let stream = tokio::time::timeout(Duration::from_secs(10), self.handshake(stream))
            .await
            .map_err(io::Error::from)??;
        Ok(Box::new(Stream::new(stream, Records)))
    }

    async fn handshake(&self, mut stream: BoxedStream) -> Result<BoxedStream> {
        stream.write_all(&self.hello()?).await?;
        stream.flush().await?;
        let mut flight = Vec::new();
        let (kind, hello) = read_flight_record(&mut stream, &mut flight).await?;
        if kind != 22
            || hello.first() != Some(&2)
            || flight.len() < 76
            || !verify_sha1(&self.key, &flight[11..33], &flight[33..43])
        {
            return Err(invalid().into());
        }
        let (mut kind, mut record) = read_flight_record(&mut stream, &mut flight).await?;
        if kind == 22 && record.first() == Some(&4) {
            (kind, record) = read_flight_record(&mut stream, &mut flight).await?;
        }
        if kind != 20 || record != [1] {
            return Err(invalid().into());
        }
        // The original server appends a raw MAC after ChangeCipherSpec.
        let mut tag = [0; 10];
        stream.read_exact(&mut tag).await?;
        if !verify_sha1(&self.key, &flight, &tag) {
            return Err(invalid().into());
        }
        let mut response = vec![20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 32];
        append_random(&mut response, 22)?;
        response.extend_from_slice(&sha1_tag(&self.key, &response)[..10]);
        stream.write_all(&response).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

async fn read_flight_record<'a>(
    stream: &mut BoxedStream,
    flight: &'a mut Vec<u8>,
) -> io::Result<(u8, &'a [u8])> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[1..3] != [3, 3] || !(1..=4096).contains(&size) {
        return Err(invalid());
    }
    flight.extend_from_slice(&header);
    let start = flight.len();
    flight.resize(start + size, 0);
    stream.read_exact(&mut flight[start..]).await?;
    Ok((header[0], &flight[start..]))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid ShadowsocksR TLS ticket flight",
    )
}

struct Records;

impl Codec for Records {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(header) = input.get(..5) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[..3] != [23, 3, 3] || size == 0 || size > 16 * 1024 {
            return Err(invalid());
        }
        if input.len() < 5 + size {
            return Ok(None);
        }
        input.advance(5);
        Ok(Some(input.split_to(size).freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let size = input.len().min(16 * 1024);
        output.extend_from_slice(&[23, 3, 3]);
        output.extend_from_slice(&(size as u16).to_be_bytes());
        output.extend_from_slice(&input[..size]);
        Ok(size)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verifies_server_flight_with_optional_ticket_and_preserves_records() {
        for include_ticket in [false, true] {
            let ticket = Ticket::new(b"test key", "cover.test").unwrap();
            let (client, mut server) = tokio::io::duplex(64);
            let client = async {
                let mut stream = ticket.connect(Box::new(client)).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"pong");
            };
            let server = async {
                let mut hello = Vec::new();
                let mut header = [0; 5];
                server.read_exact(&mut header).await.unwrap();
                assert_eq!(header[..3], [22, 3, 1]);
                hello.resize(
                    5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
                    0,
                );
                server.read_exact(&mut hello[5..]).await.unwrap();
                let key = [b"test key".as_slice(), &hello[44..76]].concat();
                assert!(verify_sha1(&key, &hello[11..33], &hello[33..43]));

                let mut flight = vec![22, 3, 3, 0, 71, 2, 0, 0, 67, 3, 3];
                flight.extend_from_slice(&[0; 22]);
                flight.extend_from_slice(&sha1_tag(&key, &flight[11..33])[..10]);
                flight.extend_from_slice(&hello[43..76]);
                if include_ticket {
                    flight.extend_from_slice(&[22, 3, 3, 0, 6, 4, 0, 0, 2, 0, 0]);
                }
                flight.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
                flight.extend_from_slice(&sha1_tag(&key, &flight)[..10]);
                server.write_all(&flight).await.unwrap();

                let mut finished = [0; 43];
                server.read_exact(&mut finished).await.unwrap();
                assert_eq!(&finished[..11], &[20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 32]);
                assert!(verify_sha1(&key, &finished[..33], &finished[33..]));
                let mut packet = [0; 9];
                server.read_exact(&mut packet).await.unwrap();
                assert_eq!(&packet, b"\x17\x03\x03\0\x04ping");
                server.write_all(b"\x17\x03\x03\0\x04pong").await.unwrap();
                server.shutdown().await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(client, server);
            })
            .await
            .unwrap();
        }
    }
}
