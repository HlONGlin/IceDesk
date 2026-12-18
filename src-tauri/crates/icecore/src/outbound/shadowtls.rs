use std::{io, sync::Arc, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, TryRngCore};
use rustls::{client::Resumption, pki_types::ServerName, ClientConfig, ClientConnection};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use crate::{
    config::TlsConfig,
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::{
    frame::{Codec, Stream},
    reality::{self, HelloInputs},
    tls::{self, Fingerprint, TlsIo},
    Endpoint,
};

const TAG: usize = 4;
const SID: std::ops::Range<usize> = 39..71;
const MAX_PAYLOAD: usize = 16_384;
type Auth = Hmac<Sha1>;

pub(super) struct ShadowTls {
    config: TlsConfig,
    name: ServerName<'static>,
    alpn: Vec<Vec<u8>>,
    password: Arc<[u8]>,
    version: u8,
}

impl ShadowTls {
    pub(super) fn new(
        server: &str,
        password: &str,
        version: u8,
        config: &TlsConfig,
    ) -> Result<Self> {
        if !matches!(version, 0 | 2 | 3) || config.reality.is_some() {
            return Err(CoreError::Unsupported(
                "ShadowTLS requires a v2 or v3 TLS cover server".into(),
            ));
        }
        if password.is_empty() {
            return Err(CoreError::InvalidConfig("empty ShadowTLS password".into()));
        }
        let (name, mut alpn) = tls::tls_identity(server, config)?;
        if !matches!(name, ServerName::DnsName(_)) {
            return Err(CoreError::InvalidConfig(
                "ShadowTLS requires a DNS cover server name".into(),
            ));
        }
        if alpn.is_empty() {
            alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        Ok(Self {
            config: config.clone(),
            name,
            alpn,
            password: password.as_bytes().into(),
            version,
        })
    }

    pub(super) async fn connect(&self, endpoint: &Endpoint) -> Result<BoxedStream> {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.handshake(endpoint.connect().await?),
        )
        .await
        .map_err(io::Error::from)?
    }

    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream> {
        if self.version == 2 {
            return self.handshake_v2(stream).await;
        }
        let mut provider =
            (*Fingerprint::parse(self.config.fingerprint.as_deref()).provider()).clone();
        let mut inputs = HelloInputs::plain(&mut provider)?;
        OsRng
            .try_fill_bytes(&mut inputs.sid[..32 - TAG])
            .map_err(io::Error::other)?;
        let mut config: ClientConfig = tls::standard_config_with_provider(
            &self.config,
            self.alpn.clone(),
            None,
            Arc::new(provider),
            &[&rustls::version::TLS13],
        )?;
        config.resumption = Resumption::disabled();
        let config = Arc::new(config);
        let mut template = Vec::new();
        reality::scoped(&mut inputs, || -> Result<()> {
            let mut connection =
                ClientConnection::new(config.clone(), self.name.clone()).map_err(tls_error)?;
            reality::drain_hello(&mut connection, &mut template)?;
            Ok(())
        })?;
        let hello = reality::hello_message(&template)?;
        let mut auth = mac(&self.password);
        auth.update(hello);
        inputs.sid[32 - TAG..].copy_from_slice(&tag(&auth));
        template[5 + SID.start..5 + SID.end].copy_from_slice(&inputs.sid);

        let wire = Stream::new(
            Box::new(TlsIo::new(stream, true)),
            Handshake {
                password: self.password.clone(),
                server: None,
                authorized: false,
            },
        );
        let connector = TlsConnector::from(config);
        let mut written = Vec::new();
        let mut drained = Ok(());
        let mut pending = reality::scoped(&mut inputs, || {
            connector.connect_with(self.name.clone(), wire, |connection| {
                drained = reality::drain_hello(connection, &mut written);
            })
        });
        drained?;
        if template != written {
            return Err(tls_error("ClientHello changed during authentication"));
        }
        let io = pending
            .get_mut()
            .ok_or_else(|| tls_error("ClientHello setup failed"))?;
        io.write_all(&written).await?;
        io.flush().await?;
        let (wire, _) = pending.await.map_err(tls_error)?.into_inner();
        let (wire, state) = wire.into_inner()?;
        let server = state
            .server
            .filter(|_| state.authorized)
            .ok_or_else(|| tls_error("unauthenticated handshake"))?;
        let seed = |direction| {
            let mut auth = mac(&self.password);
            auth.update(&server.random);
            auth.update(&[direction]);
            auth
        };
        Ok(Box::new(Stream::buffered(
            wire,
            Verified {
                write: seed(b'C'),
                read: seed(b'S'),
                trailing: Some(server.auth),
                closed: false,
            },
        )))
    }

    async fn handshake_v2(&self, stream: BoxedStream) -> Result<BoxedStream> {
        let mut config = tls::standard_config_with_provider(
            &self.config,
            self.alpn.clone(),
            None,
            Fingerprint::parse(self.config.fingerprint.as_deref()).provider(),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )?;
        config.resumption = Resumption::disabled();
        let wire = Stream::new(
            Box::new(TlsIo::new(stream, true)),
            V2Handshake(mac(&self.password)),
        );
        let (wire, _) = TlsConnector::from(Arc::new(config))
            .connect(self.name.clone(), wire)
            .await
            .map_err(tls_error)?
            .into_inner();
        let (wire, handshake) = wire.into_inner()?;
        let authenticator = handshake.0.finalize().into_bytes()[..8].try_into().unwrap();
        Ok(Box::new(Stream::buffered(
            wire,
            V2Data {
                authenticator: Some(authenticator),
            },
        )))
    }
}

struct V2Handshake(Auth);

impl Codec for V2Handshake {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(frame) = record(input)? else {
            return Ok(None);
        };
        self.0.update(&frame);
        Ok(Some(frame.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        output.extend_from_slice(input);
        Ok(input.len())
    }
}

struct V2Data {
    authenticator: Option<[u8; 8]>,
}

impl Codec for V2Data {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(frame) = record(input)? else {
            return Ok(None);
        };
        if frame[0] != 23 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ShadowTLS v2 application record",
            ));
        }
        Ok(Some(frame.freeze().slice(5..)))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let tag_len = if self.authenticator.is_some() { 8 } else { 0 };
        let count = input.len().min(MAX_PAYLOAD - tag_len);
        output.extend_from_slice(&[23, 3, 3]);
        output.extend_from_slice(&((count + tag_len) as u16).to_be_bytes());
        if let Some(tag) = self.authenticator.take() {
            output.extend_from_slice(&tag);
        }
        output.extend_from_slice(&input[..count]);
        Ok(count)
    }
}

fn tls_error(error: impl std::fmt::Display) -> CoreError {
    CoreError::Tls(format!("ShadowTLS: {error}"))
}

fn mac(password: &[u8]) -> Auth {
    Auth::new_from_slice(password).expect("HMAC accepts all key lengths")
}

fn tag(auth: &Auth) -> [u8; TAG] {
    auth.clone().finalize().into_bytes()[..TAG]
        .try_into()
        .unwrap()
}

fn record(input: &mut BytesMut) -> io::Result<Option<BytesMut>> {
    let Some(header) = input.get(..5) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[1] != 3 || length > 18_432 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((input.len() >= 5 + length).then(|| input.split_to(5 + length)))
}

struct Handshake {
    password: Arc<[u8]>,
    server: Option<ServerHandshake>,
    authorized: bool,
}

struct ServerHandshake {
    random: [u8; 32],
    auth: Auth,
    mask: [u8; 32],
}

impl Codec for Handshake {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let Some(mut frame) = record(input)? else {
            return Ok(None);
        };
        match frame[0] {
            22 if frame.get(5) == Some(&2) && frame.len() >= 43 && self.server.is_none() => {
                let random: [u8; 32] = frame[11..43].try_into().unwrap();
                let mut auth = mac(&self.password);
                auth.update(&random);
                let mut digest = Sha256::new();
                digest.update(&self.password);
                digest.update(random);
                self.server = Some(ServerHandshake {
                    random,
                    auth,
                    mask: digest.finalize().into(),
                });
            }
            23 => {
                let server = self
                    .server
                    .as_mut()
                    .filter(|_| frame.len() > 5 + TAG)
                    .ok_or(io::ErrorKind::InvalidData)?;
                server.auth.update(&frame[5 + TAG..]);
                if server
                    .auth
                    .clone()
                    .verify_truncated_left(&frame[5..5 + TAG])
                    .is_err()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid ShadowTLS handshake HMAC",
                    ));
                }
                for (byte, mask) in frame[5 + TAG..].iter_mut().zip(server.mask.iter().cycle()) {
                    *byte ^= mask;
                }
                frame.copy_within(..5, TAG);
                frame.advance(TAG);
                let length = (frame.len() - 5) as u16;
                frame[3..5].copy_from_slice(&length.to_be_bytes());
                self.authorized = true;
            }
            _ => {}
        }
        Ok(Some(frame.freeze()))
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        output.extend_from_slice(input);
        Ok(input.len())
    }
}

struct Verified {
    write: Auth,
    read: Auth,
    trailing: Option<Auth>,
    closed: bool,
}

impl Codec for Verified {
    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        while let Some(mut frame) = record(input)? {
            if frame[0] == 21 {
                self.closed = true;
                return Ok(None);
            }
            if !frame.starts_with(&[23, 3, 3]) || frame.len() <= 5 + TAG {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let data = frame.split_off(5 + TAG).freeze();
            let expected = &frame[5..];
            if let Some(trailing) = &mut self.trailing {
                trailing.update(&data);
                if trailing.clone().verify_truncated_left(expected).is_ok() {
                    continue;
                }
                self.trailing = None;
            }
            self.read.update(&data);
            let authenticated = tag(&self.read);
            if self.read.clone().verify_truncated_left(expected).is_err() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.read.update(&authenticated);
            return Ok(Some(data));
        }
        Ok(None)
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
        let count = MAX_PAYLOAD.min(input.len());
        let data = &input[..count];
        self.write.update(data);
        let authenticated = tag(&self.write);
        self.write.update(&authenticated);
        output.extend_from_slice(&[23, 3, 3]);
        output.extend_from_slice(&((count + TAG) as u16).to_be_bytes());
        output.extend_from_slice(&authenticated);
        output.extend_from_slice(data);
        Ok(count)
    }

    fn read_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::outbound::tests::{test_server_tls, test_tls};
    use tokio::io::{AsyncRead, AsyncReadExt};

    #[test]
    fn application_record_rejects_wrong_password_and_tampering() {
        for (password, corrupt) in [(b"other".as_slice(), false), (b"correct", true)] {
            let mut sender = Verified {
                write: mac(b"correct"),
                read: mac(b"correct"),
                trailing: None,
                closed: false,
            };
            let mut receiver = Verified {
                write: mac(password),
                read: mac(password),
                trailing: None,
                closed: false,
            };
            let mut wire = Vec::new();
            sender.encode(b"payload", &mut wire).unwrap();
            if corrupt {
                wire[5 + TAG] ^= 1;
            }
            assert_eq!(
                receiver
                    .decode(&mut BytesMut::from(wire.as_slice()))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    async fn read_record(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
        let mut header = [0; 5];
        from.read_exact(&mut header).await?;
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut frame = header.to_vec();
        frame.resize(5 + size, 0);
        from.read_exact(&mut frame[5..]).await?;
        Ok(frame)
    }

    #[tokio::test]
    async fn cover_handshake_commits_session_id_and_switches_to_authenticated_records() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"shadow-pass";
            let (client_socket, relay) = tokio::io::duplex(64 * 1024);
            let (cover, upstream) = tokio::io::duplex(64 * 1024);
            let mut server_config = test_server_tls(b"h2");
            server_config.send_tls13_tickets = 0;
            let cover = tokio::spawn(async move {
                let server = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
                drop(server.accept(cover).await.unwrap());
            });
            let (mut from_client, mut to_client) = tokio::io::split(relay);
            let (mut from_cover, mut to_cover) = tokio::io::split(upstream);
            let relay = tokio::spawn(async move {
                let hello = read_record(&mut from_client).await.unwrap();
                let mut bytes = hello[5..].to_vec();
                let received: [u8; TAG] = bytes[SID.end - TAG..SID.end].try_into().unwrap();
                bytes[SID.end - TAG..SID.end].fill(0);
                let mut verify = mac(password);
                verify.update(&bytes);
                verify.verify_truncated_left(&received).unwrap();
                to_cover.write_all(&hello).await.unwrap();
                let hello = read_record(&mut from_cover).await.unwrap();
                let random = &hello[11..43];
                let seed = |direction| {
                    let mut auth = mac(password);
                    auth.update(random);
                    if let Some(direction) = direction {
                        auth.update(&[direction]);
                    }
                    auth
                };
                let mut initial = seed(None);
                let mut digest = Sha256::new();
                digest.update(password);
                digest.update(random);
                let mask = digest.finalize();
                to_client.write_all(&hello).await.unwrap();
                let mut application = Verified {
                    write: seed(Some(b'S')),
                    read: seed(Some(b'C')),
                    trailing: None,
                    closed: false,
                };
                let (mut from_client, mut to_client) = tokio::join!(
                    async {
                        loop {
                            let frame = read_record(&mut from_client).await.unwrap();
                            to_cover.write_all(&frame).await.unwrap();
                            if frame[0] == 23 {
                                break;
                            }
                        }
                        from_client
                    },
                    async {
                        while let Ok(mut frame) = read_record(&mut from_cover).await {
                            if frame[0] == 23 {
                                for (byte, mask) in frame[5..].iter_mut().zip(mask.iter().cycle()) {
                                    *byte ^= mask;
                                }
                                initial.update(&frame[5..]);
                                let length = (frame.len() - 5 + TAG) as u16;
                                frame[3..5].copy_from_slice(&length.to_be_bytes());
                                frame.splice(5..5, tag(&initial));
                            }
                            to_client.write_all(&frame).await.unwrap();
                        }
                        to_client
                    }
                );
                cover.await.unwrap();
                let frame = read_record(&mut from_client).await.unwrap();
                let plain = application
                    .decode(&mut BytesMut::from(frame.as_slice()))
                    .unwrap()
                    .unwrap();
                assert_eq!(plain, b"ping".as_slice());
                let mut reply = Vec::new();
                application.encode(b"pong", &mut reply).unwrap();
                to_client.write_all(&reply).await.unwrap();
            });
            let client =
                ShadowTls::new("proxy.test", "shadow-pass", 3, &test_tls(true, &["h2"])).unwrap();
            let mut client = client.handshake(Box::new(client_socket)).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            relay.await.unwrap();
        })
        .await
        .unwrap();
    }
}
