use std::{fmt::Write as _, net::Ipv4Addr};

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::{
    config::{TlsConfig, TransportConfig},
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_socks_target,
    shadowsocks::Shadowsocks,
    transport::Transport,
    udp::{FramedSocket, Framing},
    Endpoint,
};

pub(super) struct Trojan {
    password_hash: [u8; 56],
    transport: Transport,
    inner: Option<Shadowsocks>,
}

impl Trojan {
    pub(super) fn new(
        server: &str,
        password: &str,
        tls: &TlsConfig,
        transport: Option<&TransportConfig>,
    ) -> Result<Self> {
        let mut hex = String::with_capacity(56);
        for byte in Sha224::digest(password.as_bytes()) {
            write!(&mut hex, "{byte:02x}").expect("writing to a String cannot fail");
        }
        let mut password_hash = [0; 56];
        password_hash.copy_from_slice(hex.as_bytes());
        Ok(Self {
            password_hash,
            transport: Transport::new(server, Some(tls), transport)?,
            inner: None,
        })
    }

    pub(super) fn with_shadowsocks(
        mut self,
        cipher: Option<&str>,
        password: Option<&str>,
    ) -> Result<Self> {
        match (
            cipher.filter(|value| !value.is_empty()),
            password.filter(|value| !value.is_empty()),
        ) {
            (None, None) => {}
            (Some(cipher), Some(password)) => {
                self.inner = Some(Shadowsocks::legacy_aead(cipher, password)?)
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "Trojan-Go requires both the Shadowsocks cipher and password".into(),
                ))
            }
        }
        Ok(self)
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let request = self.request(target)?;
        self.connect_request(endpoint, &request).await
    }

    pub(super) async fn udp(&self, endpoint: &Endpoint) -> Result<BoxedUdpSocket> {
        let request = self.command(0x03, &TargetAddr::Ip((Ipv4Addr::UNSPECIFIED, 0).into()))?;
        let stream = self.connect_request(endpoint, &request).await?;
        Ok(Box::new(FramedSocket::new(stream, Framing::Trojan)))
    }

    async fn connect_request(&self, endpoint: &Endpoint, request: &[u8]) -> Result<BoxedStream> {
        let mut stream = self.transport.connect(endpoint).await?;
        if let Some(inner) = &self.inner {
            stream = Box::new(inner.wrap(stream)?);
        }
        stream.write_all(request).await?;
        stream.flush().await?;
        Ok(stream)
    }

    pub(super) fn request(&self, target: &TargetAddr) -> Result<Vec<u8>> {
        self.command(0x01, target)
    }

    fn command(&self, command: u8, target: &TargetAddr) -> Result<Vec<u8>> {
        let mut request = self.password_hash.to_vec();
        request.extend_from_slice(b"\r\n");
        request.push(command);
        append_socks_target(&mut request, target)?;
        request.extend_from_slice(b"\r\n");
        Ok(request)
    }
}
