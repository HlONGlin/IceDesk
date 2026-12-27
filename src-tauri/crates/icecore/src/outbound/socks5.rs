use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    config::TlsConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedStream, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target, direct,
    udp::{
        copy_packet, parse_socks_target, read_socks_target, Relay, MAX_DATAGRAM, MAX_SOCKS_TARGET,
    },
    tls::TlsClient, Endpoint,
};

pub(super) struct Socks5 {
    credentials: Option<Vec<u8>>,
    socks4_user: Option<Vec<u8>>,
    tls: Option<TlsClient>,
}

impl Socks5 {
    pub(super) fn new(server: &str, version: u8, username: Option<&str>, password: Option<&str>, tls: Option<&TlsConfig>) -> Result<Self> {
        let tls = tls.map(|config| TlsClient::new(server, config)).transpose()?;
        if version == 4 {
            let user = username.unwrap_or_default().as_bytes();
            if password.is_some_and(|password| !password.is_empty()) || user.len() > 255 || user.contains(&0) {
                return Err(CoreError::InvalidConfig("invalid SOCKS4 user ID or password".into()));
            }
            return Ok(Self { credentials: None, socks4_user: Some(user.to_vec()), tls });
        }
        if !matches!(version, 0 | 5) {
            return Err(CoreError::Unsupported(format!("SOCKS version {version}")));
        }
        let credentials = match (username, password) {
            (None, None) => None,
            (Some(username), Some(password))
                if (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()) =>
            {
                let mut request = Vec::with_capacity(3 + username.len() + password.len());
                request.extend_from_slice(&[0x01, username.len() as u8]);
                request.extend_from_slice(username.as_bytes());
                request.push(password.len() as u8);
                request.extend_from_slice(password.as_bytes());
                Some(request)
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "SOCKS5 authentication requires a username and password of 1 to 255 bytes each"
                        .into(),
                ));
            }
        };
        Ok(Self { credentials, socks4_user: None, tls })
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let mut stream = endpoint.connect().await?;
        if let Some(tls) = &self.tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        if let Some(user) = &self.socks4_user {
            Self::connect_v4(&mut stream, user, target).await?;
        } else {
            self.request(&mut stream, 0x01, target).await?;
        }
        Ok(stream)
    }

    pub(super) fn kind(&self) -> &'static str {
        if self.socks4_user.is_some() { "SOCKS4" } else { "SOCKS5" }
    }

    async fn connect_v4(stream: &mut BoxedStream, user: &[u8], target: &TargetAddr) -> Result<()> {
        let mut request = vec![4, 1];
        request.extend_from_slice(&target.port().to_be_bytes());
        let domain = match target {
            TargetAddr::Ip(std::net::SocketAddr::V4(address)) => {
                request.extend_from_slice(&address.ip().octets());
                None
            }
            TargetAddr::Domain(host, _) if !host.is_empty() && host.len() <= 255 && !host.as_bytes().contains(&0) => {
                request.extend_from_slice(&[0, 0, 0, 1]);
                Some(host.as_bytes())
            }
            _ => return Err(CoreError::InvalidAddress(target.to_string())),
        };
        request.extend_from_slice(user);
        request.push(0);
        if let Some(domain) = domain {
            request.extend_from_slice(domain);
            request.push(0);
        }
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut reply = [0; 8];
        stream.read_exact(&mut reply).await?;
        match &reply[..2] {
            [0, 90] => Ok(()),
            [0, 92 | 93] => Err(CoreError::AuthFailed),
            _ => Err(CoreError::Protocol(format!("invalid SOCKS4 CONNECT reply: {:02x?}", &reply[..2]))),
        }
    }

    pub(super) async fn udp(&self, endpoint: &Endpoint) -> Result<BoxedUdpSocket> {
        if self.socks4_user.is_some() {
            return Err(CoreError::Unsupported("SOCKS4 UDP relay".into()));
        }
        let (mut control, peer): (BoxedStream, _) = if endpoint.dialer.is_some() {
            (endpoint.connect().await?, endpoint.target.clone())
        } else {
            let stream = direct::tcp(
                &endpoint.target,
                endpoint.interface,
                endpoint.dns.as_deref(),
            )
            .await?;
            let peer = TargetAddr::Ip(stream.peer_addr()?);
            (Box::new(stream), peer)
        };
        if let Some(tls) = &self.tls {
            control = Box::new(tls.connect(control).await?);
        }
        let unspecified = if peer.ip().is_some_and(|ip| ip.is_ipv6()) {
            TargetAddr::Ip((Ipv6Addr::UNSPECIFIED, 0).into())
        } else {
            TargetAddr::Ip((Ipv4Addr::UNSPECIFIED, 0).into())
        };
        let mut address = self.request(&mut control, 0x03, &unspecified).await?;
        if address.port() == 0 {
            return Err(CoreError::Protocol(
                "SOCKS5 returned a zero UDP relay port".into(),
            ));
        }
        if address.ip().is_some_and(|ip| ip.is_unspecified()) {
            address = match peer {
                TargetAddr::Ip(mut peer) => {
                    peer.set_port(address.port());
                    TargetAddr::Ip(peer)
                }
                TargetAddr::Domain(host, _) => TargetAddr::Domain(host, address.port()),
            };
        }
        let relay = Relay::connect(endpoint, &address).await?;
        let closed = CancellationToken::new();
        let lifetime = closed.clone();
        tokio::spawn(async move {
            // UDP ASSOCIATE lasts exactly as long as its TCP control connection.
            tokio::select! {
                _ = lifetime.cancelled() => {},
                _ = control.read_u8() => lifetime.cancel(),
            }
        });
        Ok(Box::new(SocksUdp {
            relay,
            input: Mutex::new(vec![0; usize::from(u16::MAX)]),
            _stop: closed.clone().drop_guard(),
            closed,
        }))
    }

    async fn request(
        &self,
        stream: &mut BoxedStream,
        command: u8,
        target: &TargetAddr,
    ) -> Result<TargetAddr> {
        let mut request = vec![0x05, command, 0x00];
        append_socks_target(&mut request, target)?;

        let greeting: &[u8] = if self.credentials.is_some() {
            &[0x05, 2, 0x00, 0x02]
        } else {
            &[0x05, 1, 0x00]
        };
        stream.write_all(greeting).await?;
        stream.flush().await?;

        let mut selection = [0; 2];
        stream.read_exact(&mut selection).await?;
        match (selection, &self.credentials) {
            ([0x05, 0x00], _) => {}
            ([0x05, 0x02], Some(credentials)) => {
                stream.write_all(credentials).await?;
                stream.flush().await?;
                stream.read_exact(&mut selection).await?;
                if selection != [0x01, 0x00] {
                    return Err(CoreError::AuthFailed);
                }
            }
            ([0x05, 0xff], _) => return Err(CoreError::AuthFailed),
            _ => {
                return Err(CoreError::Protocol(format!(
                    "invalid SOCKS5 method selection {selection:02x?}"
                )))
            }
        }

        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        let [version, status, reserved, address_type] = header;
        if version != 0x05 || reserved != 0x00 {
            return Err(CoreError::Protocol(format!(
                "invalid SOCKS5 command reply {header:02x?}"
            )));
        }
        if status != 0x00 {
            return Err(CoreError::Protocol(format!(
                "SOCKS5 command {command:#04x} failed with reply code {status:#04x}"
            )));
        }
        read_socks_target(stream, address_type).await
    }
}

struct SocksUdp {
    relay: Relay,
    input: Mutex<Vec<u8>>,
    closed: CancellationToken,
    _stop: DropGuard,
}

impl UdpPacketSocket for SocksUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if payload.len() > MAX_DATAGRAM {
                return Err(CoreError::Protocol(
                    "SOCKS5 UDP payload is too large".into(),
                ));
            }
            let mut wire = Vec::with_capacity(payload.len() + 3 + MAX_SOCKS_TARGET);
            wire.extend_from_slice(&[0, 0, 0]);
            append_socks_target(&mut wire, target)?;
            wire.extend_from_slice(payload);
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(CoreError::Closed),
                result = self.relay.send(&wire) => { result?; Ok(payload.len()) },
            }
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut wire = self.input.lock().await;
            loop {
                let len = tokio::select! {
                    biased;
                    _ = self.closed.cancelled() => return Err(CoreError::Closed),
                    result = self.relay.recv(&mut wire) => result?,
                };
                let packet = &wire[..len];
                if !packet.starts_with(&[0, 0, 0]) {
                    // RFC 1928 requires dropping fragmented packets when FRAG is unsupported.
                    continue;
                }
                let packet = &packet[3..];
                let Ok(Some((source, offset))) = parse_socks_target(packet) else {
                    continue;
                };
                return Ok((copy_packet(&packet[offset..], buf)?, source));
            }
        })
    }
}

#[tokio::test]
async fn configured_credentials_are_not_sent_when_loopback_selects_no_auth() {
    let proxy = Socks5::new("127.0.0.1", 5, Some("user"), Some("pass"), None).unwrap();
    let (client, mut server) = tokio::io::duplex(128);
    let mut stream: BoxedStream = Box::new(client);
    let target = TargetAddr::Ip("192.0.2.1:443".parse().unwrap());
    let peer = async {
        let mut greeting = [0; 4];
        server.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        server.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 1, 187]);
        server.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
    };
    let (result, ()) = tokio::join!(proxy.request(&mut stream, 1, &target), peer);
    result.unwrap();
}
