use std::{net::Ipv6Addr, time::Duration};

use tokio::{net::UdpSocket, time::Instant};
use url::Url;

use crate::error::{Error, Result};

const INVALID_TARGET: Error =
    Error::Mapping("Use a UDP test target such as dns:1.1.1.1 or ntp:pool.ntp.org");
const DNS_QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
const STUN_HEADER: &[u8] = b"\x00\x01\x00\x00\x21\x12\xa4\x42";
const RAKNET_MAGIC: &[u8] = b"\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78";

#[derive(Clone, Copy)]
enum Protocol {
    Dns,
    Ntp,
    Stun,
    Mcbe,
}

pub struct Target {
    pub address: String,
    protocol: Protocol,
}

impl Target {
    pub(crate) fn request(&self) -> Result<Vec<u8>> {
        self.protocol.request()
    }

    pub(crate) fn matches(&self, request: &[u8], response: &[u8]) -> bool {
        self.protocol.matches(request, response)
    }

    pub fn parse(value: &str) -> Result<Self> {
        let (protocol, host) = value.trim().split_once(':').unwrap_or((value.trim(), ""));
        let (protocol, default_host, default_port) = match protocol.to_ascii_lowercase().as_str() {
            "dns" | "" => (Protocol::Dns, "1.1.1.1", 53),
            "ntp" => (Protocol::Ntp, "pool.ntp.org", 123),
            "stun" => (Protocol::Stun, "stun.cloudflare.com", 3478),
            "mcbe" => (Protocol::Mcbe, "pms.mc-complex.com", 19132),
            _ => return Err(INVALID_TARGET),
        };
        let host = if host.is_empty() { default_host } else { host };
        let authority = if host.parse::<Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.into()
        };
        let url = Url::parse(&format!("udp://{authority}")).map_err(|_| INVALID_TARGET)?;
        let host = url.host().ok_or(INVALID_TARGET)?.to_string();
        let port = url.port().unwrap_or(default_port);
        if host.is_empty()
            || !url.username().is_empty()
            || url.password().is_some()
            || !url.path().is_empty()
            || url.query().is_some()
            || url.fragment().is_some()
            || port == 0
        {
            return Err(INVALID_TARGET);
        }
        Ok(Self {
            address: format!("{host}:{port}"),
            protocol,
        })
    }

    pub async fn measure(&self, port: u16, timeout: Duration) -> Result<i32> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        socket
            .connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await?;
        let deadline = Instant::now() + timeout;
        let mut best: Option<i32> = None;
        let mut timed_out = false;
        let mut response = [0; 2048];
        for _ in 0..2 {
            let request = self.protocol.request()?;
            let started = Instant::now();
            socket.send(&request).await?;
            match tokio::time::timeout_at(deadline, socket.recv(&mut response)).await {
                Ok(Ok(len)) if self.protocol.matches(&request, &response[..len]) => {
                    let latency = started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32;
                    best = Some(best.map_or(latency, |previous| previous.min(latency)));
                }
                Ok(_) => {}
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        Ok(best.unwrap_or(if timed_out { -1 } else { -2 }))
    }
}

impl Protocol {
    fn request(self) -> Result<Vec<u8>> {
        let mut bytes = match self {
            Self::Dns => DNS_QUERY.to_vec(),
            Self::Ntp => {
                let mut data = vec![0; 48];
                data[0] = 0x23;
                let seconds = (chrono::Utc::now().timestamp() + 2_208_988_800) as u32;
                data[40..44].copy_from_slice(&seconds.to_be_bytes());
                data
            }
            Self::Stun => {
                let mut data = STUN_HEADER.to_vec();
                data.resize(20, 0);
                data
            }
            Self::Mcbe => {
                let mut data = vec![0; 9];
                data[0] = 0x01;
                data.extend_from_slice(RAKNET_MAGIC);
                data.resize(33, 0);
                data
            }
        };
        let nonce = match self {
            Self::Dns => &mut bytes[..2],
            Self::Ntp => &mut bytes[44..48],
            Self::Stun => &mut bytes[8..20],
            Self::Mcbe => &mut bytes[1..9],
        };
        getrandom::fill(nonce).map_err(|_| Error::Network)?;
        Ok(bytes)
    }

    fn matches(self, request: &[u8], response: &[u8]) -> bool {
        match self {
            Self::Dns => {
                response.len() >= request.len() + 12
                    && response[..2] == request[..2]
                    && response[2] & 0x80 != 0
                    && response[3] & 0x0f == 0
                    && response[6..8] != [0, 0]
                    && response[12..request.len()] == request[12..]
            }
            Self::Ntp => {
                response.len() >= 48 && response[0] & 7 == 4 && response[24..32] == request[40..48]
            }
            Self::Stun => {
                response.len() >= 20
                    && matches!(&response[..2], [0x01, 0x01] | [0x01, 0x11])
                    && response[4..20] == request[4..20]
                    && response.len()
                        >= 20 + u16::from_be_bytes([response[2], response[3]]) as usize
            }
            Self::Mcbe => {
                if response.len() < 35
                    || response[0] != 0x1c
                    || response[1..9] != request[1..9]
                    || &response[17..33] != RAKNET_MAGIC
                {
                    return false;
                }
                let size = u16::from_be_bytes([response[33], response[34]]) as usize;
                response.get(35..35 + size).is_some_and(|payload| {
                    matches!(
                        payload.split(|byte| *byte == b';').next(),
                        Some(b"MCPE" | b"MCEE")
                    )
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_protocol_hosts_and_validates_matching_datagrams() {
        assert_eq!(
            Target::parse("stun:stun.example.test:19302")
                .unwrap()
                .address,
            "stun.example.test:19302"
        );
        assert_eq!(
            Target::parse("dns:[2001:db8::1]").unwrap().address,
            "[2001:db8::1]:53"
        );
        assert!(Target::parse("http:example.test").is_err());
        for (protocol, offset) in [
            (Protocol::Ntp, 24),
            (Protocol::Stun, 8),
            (Protocol::Mcbe, 1),
        ] {
            let request = protocol.request().unwrap();
            let mut reply = match protocol {
                Protocol::Ntp => {
                    let mut reply = vec![0; 48];
                    reply[0] = 0x24;
                    reply[24..32].copy_from_slice(&request[40..48]);
                    reply
                }
                Protocol::Stun => {
                    let mut reply = request.clone();
                    reply[0] = 0x01;
                    reply
                }
                Protocol::Mcbe => {
                    let mut reply = vec![0x1c];
                    reply.extend_from_slice(&request[1..9]);
                    reply.extend_from_slice(&[0; 8]);
                    reply.extend_from_slice(RAKNET_MAGIC);
                    reply.extend_from_slice(b"\0\x05MCPE;");
                    reply
                }
                Protocol::Dns => unreachable!(),
            };
            assert!(protocol.matches(&request, &reply));
            reply[offset] ^= 1;
            assert!(!protocol.matches(&request, &reply));
        }
    }
}
