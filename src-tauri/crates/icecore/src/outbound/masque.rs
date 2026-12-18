use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use quinn::{Connection, RecvStream, VarInt};
use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, Mutex},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::OutboundConfig,
    error::{CoreError, Result},
    traits::{BoxFuture, BoxedUdpSocket, UdpPacketSocket},
    types::TargetAddr,
};

use super::{
    http,
    quic::{push_varint, qpack, read_varint, take_varint, QuicClient},
    udp::{copy_packet, DeferredSocket},
    Endpoint,
};

mod ip;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FIELDS: usize = 16 * 1024;

pub(super) struct Masque {
    client: Arc<QuicClient>,
    authority: String,
    template: String,
    ip: Option<ip::Config>,
}

impl Masque {
    pub(super) fn new(endpoint: Endpoint, config: &OutboundConfig) -> Result<Self> {
        let OutboundConfig::Masque {
            server,
            tls,
            mode,
            uri_template,
            private_key,
            peer_public_key,
            local_address,
            local_ipv6,
            mtu,
            ..
        } = config
        else {
            unreachable!("MASQUE config")
        };
        if private_key.is_some() || peer_public_key.is_some() {
            return Err(CoreError::Unsupported(
                "WireGuard keys are incompatible with MASQUE CONNECT-IP".into(),
            ));
        }
        let ip = match mode.as_deref() {
            Some("ip" | "connect-ip") => Some(ip::Config::new(
                local_address.as_deref(),
                local_ipv6.as_deref(),
                *mtu,
                endpoint.dns.clone(),
            )?),
            None | Some("" | "udp" | "connect-udp")
                if local_address.is_none() && local_ipv6.is_none() && mtu.is_none() =>
            {
                None
            }
            _ => {
                return Err(CoreError::InvalidConfig(
                    "invalid MASQUE mode or tunnel addressing".into(),
                ))
            }
        };
        if ip.is_some() {
            let template = uri_template
                .as_deref()
                .unwrap_or("/.well-known/masque/ip/*/*/");
            if !template.starts_with('/')
                || template.len() > 2048
                || template.parse::<::http::uri::PathAndQuery>().is_err()
            {
                return Err(CoreError::InvalidConfig(
                    "invalid MASQUE CONNECT-IP URI".into(),
                ));
            }
            return Ok(Self {
                authority: http::authority(&endpoint.target)?,
                client: Arc::new(QuicClient::masque(endpoint, server, tls)?),
                template: template.into(),
                ip,
            });
        }
        let template = uri_template
            .as_deref()
            .unwrap_or("/.well-known/masque/udp/{target_host}/{target_port}/");
        if !template.starts_with('/')
            || template.len() > 2048
            || template.matches("{target_host}").count() != 1
            || template.matches("{target_port}").count() != 1
            || template
                .replace("{target_host}", "host")
                .replace("{target_port}", "53")
                .parse::<::http::uri::PathAndQuery>()
                .is_err()
        {
            return Err(CoreError::InvalidConfig(
                "invalid MASQUE CONNECT-UDP URI template".into(),
            ));
        }
        Ok(Self {
            authority: http::authority(&endpoint.target)?,
            client: Arc::new(QuicClient::masque(endpoint, server, tls)?),
            template: template.into(),
            ip,
        })
    }

    pub(super) async fn tcp(&self, target: &TargetAddr) -> Result<crate::traits::BoxedStream> {
        let config = self
            .ip
            .as_ref()
            .ok_or_else(|| CoreError::Unsupported("TCP requires MASQUE CONNECT-IP".into()))?;
        config.tcp(self, target).await
    }

    pub(super) async fn udp(&self) -> Result<BoxedUdpSocket> {
        if let Some(config) = &self.ip {
            let session = config.session(self).await?;
            return Ok(Box::new(session.stack.udp(session.clone())?));
        }
        let client = self.client.clone();
        let authority = Arc::<str>::from(self.authority.as_str());
        let template = Arc::<str>::from(self.template.as_str());
        Ok(Box::new(DeferredSocket::new(0..=65_507, move |target| {
            let client = client.clone();
            let authority = authority.clone();
            let template = template.clone();
            Box::pin(async move {
                tokio::time::timeout(TIMEOUT, associate(&client, &authority, &template, target))
                    .await
                    .map_err(io::Error::from)?
            })
        })))
    }
}

fn path(template: &str, target: &TargetAddr) -> String {
    let mut encoded = String::new();
    for byte in target.host().bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "%{byte:02X}").unwrap();
        }
    }
    template
        .replace("{target_host}", &encoded)
        .replace("{target_port}", &target.port().to_string())
}

struct Tunnel {
    conn: Connection,
    quarter: usize,
    send: quinn::SendStream,
    recv: RecvStream,
    _critical: (
        quinn::Endpoint,
        [quinn::SendStream; 3],
        JoinSet<io::Result<u64>>,
    ),
}

async fn establish(
    client: &QuicClient,
    authority: &str,
    path: &str,
    protocol: &[u8],
) -> Result<Tunnel> {
    let (endpoint, conn) = client.connect().await?;
    let mut control = conn.open_uni().await.map_err(io::Error::other)?;
    control
        .write_all(&[0, 4, 4, 8, 1, 0x33, 1])
        .await
        .map_err(io::Error::other)?;
    let mut encoder = conn.open_uni().await.map_err(io::Error::other)?;
    encoder.write_all(&[2]).await.map_err(io::Error::other)?;
    let mut decoder = conn.open_uni().await.map_err(io::Error::other)?;
    decoder.write_all(&[3]).await.map_err(io::Error::other)?;

    let mut drains = JoinSet::new();
    let mut settings = None;
    while settings.is_none() {
        let mut stream = conn.accept_uni().await.map_err(io::Error::other)?;
        let kind = read_varint(&mut stream).await?;
        if kind == 0 {
            read_settings(&mut stream).await?;
            settings = Some(stream);
        } else if drains.len() < 8 {
            drains.spawn(async move { tokio::io::copy(&mut stream, &mut tokio::io::sink()).await });
        }
    }
    let mut settings = settings.unwrap();
    drains.spawn(async move { tokio::io::copy(&mut settings, &mut tokio::io::sink()).await });
    let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let quarter = usize::try_from(send.id().index()).map_err(io::Error::other)?;
    let mut fields = vec![0, 0, 0xcf, 0xd7]; // CONNECT and https.
    qpack::encode_field(&mut fields, b":protocol", protocol);
    fields.push(0x50);
    qpack::encode_string(&mut fields, 0, 7, authority.as_bytes());
    fields.push(0x51);
    qpack::encode_string(&mut fields, 0, 7, path.as_bytes());
    qpack::encode_field(&mut fields, b"capsule-protocol", b"?1");
    let mut wire = vec![1];
    push_varint(&mut wire, fields.len());
    wire.extend_from_slice(&fields);
    send.write_all(&wire).await.map_err(io::Error::other)?;
    let status = read_response(&mut recv).await?;
    if !(200..300).contains(&status) {
        return Err(CoreError::Protocol(format!(
            "MASQUE CONNECT returned HTTP {status}"
        )));
    }
    if conn.max_datagram_size().is_none() {
        return Err(CoreError::Protocol(
            "MASQUE peer disabled QUIC datagrams".into(),
        ));
    }

    Ok(Tunnel {
        conn,
        quarter,
        send,
        recv,
        _critical: (endpoint, [control, encoder, decoder], drains),
    })
}

async fn associate(
    client: &QuicClient,
    authority: &str,
    template: &str,
    target: TargetAddr,
) -> Result<BoxedUdpSocket> {
    let tunnel = establish(client, authority, &path(template, &target), b"connect-udp").await?;
    let conn = tunnel.conn.clone();
    let quarter = tunnel.quarter;
    let closed = CancellationToken::new();
    let lifetime = closed.clone();
    let (messages, input) = mpsc::channel(256);
    let transport = conn.clone();
    let stream = tokio::spawn(async move {
        let Tunnel {
            mut send,
            mut recv,
            _critical,
            ..
        } = tunnel;
        let _guard = lifetime.clone().drop_guard();
        let mut discard = [0; 1024];
        loop {
            tokio::select! {
                _ = lifetime.cancelled() => break,
                result = AsyncReadExt::read(&mut recv, &mut discard) => {
                    if !matches!(result, Ok(n) if n != 0) { break; }
                }
                packet = transport.read_datagram() => {
                    let Ok(packet) = packet else { break };
                    if let Some(payload) = datagram_payload(quarter, packet) {
                        if matches!(messages.try_send(payload), Err(mpsc::error::TrySendError::Closed(_))) { break; }
                    }
                }
                uni = transport.accept_uni() => {
                    let Ok(mut uni) = uni else { break };
                    // QPACK dynamic tables are disabled. Refuse later unrecognized unidirectional streams.
                    let _ = uni.stop(VarInt::from_u32(0x103));
                }
            }
        }
        let _ = send.finish();
        transport.close(VarInt::from_u32(0x100), b"");
    });
    Ok(Box::new(Association {
        conn,
        quarter,
        target,
        closed,
        input: Mutex::new(input),
        _stream: stream,
    }))
}

async fn read_settings(recv: &mut RecvStream) -> Result<()> {
    if read_varint(recv).await? != 4 {
        return Err(CoreError::Protocol(
            "MASQUE control stream is missing SETTINGS".into(),
        ));
    }
    let size = read_varint(recv).await?;
    if size > MAX_FIELDS {
        return Err(CoreError::Protocol("MASQUE SETTINGS too large".into()));
    }
    let mut bytes = vec![0; size];
    AsyncReadExt::read_exact(recv, &mut bytes).await?;
    let mut bytes = bytes.as_slice();
    let mut seen = std::collections::HashSet::new();
    let mut required = 0;
    while !bytes.is_empty() {
        let key = take_varint(&mut bytes).ok_or_else(malformed)?;
        let value = take_varint(&mut bytes).ok_or_else(malformed)?;
        if !seen.insert(key) {
            return Err(malformed());
        }
        if matches!(key, 8 | 0x33) && value == 1 {
            required += 1;
        }
    }
    if required == 2 {
        Ok(())
    } else {
        Err(CoreError::Unsupported(
            "MASQUE peer requires Extended CONNECT and HTTP datagrams".into(),
        ))
    }
}

async fn read_response(recv: &mut RecvStream) -> Result<u16> {
    for _ in 0..16 {
        let kind = read_varint(recv).await?;
        let size = read_varint(recv).await?;
        if size > MAX_FIELDS || matches!(kind, 0 | 4 | 5 | 7 | 13) {
            return Err(malformed());
        }
        let mut fields = vec![0; size];
        AsyncReadExt::read_exact(recv, &mut fields).await?;
        if kind == 1 {
            let (status, _) = qpack::decode_response(&fields).ok_or_else(malformed)?;
            if status >= 200 {
                return Ok(status);
            }
        }
    }
    Err(malformed())
}

fn malformed() -> CoreError {
    CoreError::Protocol("invalid MASQUE HTTP/3 frame".into())
}

fn datagram_payload(quarter: usize, packet: Bytes) -> Option<Bytes> {
    let mut wire = packet.as_ref();
    if take_varint(&mut wire)? != quarter || take_varint(&mut wire)? != 0 {
        return None;
    }
    Some(packet.slice(packet.len() - wire.len()..))
}

struct Association {
    conn: Connection,
    quarter: usize,
    target: TargetAddr,
    closed: CancellationToken,
    input: Mutex<mpsc::Receiver<Bytes>>,
    _stream: tokio::task::JoinHandle<()>,
}

impl Drop for Association {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl UdpPacketSocket for Association {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            if *target != self.target {
                return Err(CoreError::Unsupported(
                    "MASQUE CONNECT-UDP association has a fixed target".into(),
                ));
            }
            let mut packet = Vec::with_capacity(9 + data.len());
            push_varint(&mut packet, self.quarter);
            packet.push(0);
            packet.extend_from_slice(data);
            self.conn
                .send_datagram_wait(Bytes::from(packet))
                .await
                .map_err(io::Error::other)?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(&'a self, output: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let packet = self
                .input
                .lock()
                .await
                .recv()
                .await
                .ok_or(CoreError::Closed)?;
            Ok((copy_packet(&packet, output)?, self.target.clone()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_ipv6_and_datagram_context_use_rfc_9298_encoding() {
        let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        assert_eq!(
            path("/udp/{target_host}/{target_port}/", &target),
            "/udp/2001%3Adb8%3A%3A1/53/"
        );
        assert_eq!(
            datagram_payload(0, Bytes::from_static(b"\0\0test")).unwrap(),
            &b"test"[..]
        );
        assert!(datagram_payload(1, Bytes::from_static(b"\0\0test")).is_none());
        assert!(datagram_payload(0, Bytes::from_static(b"\0\x01test")).is_none());
    }

    #[cfg(feature = "full")]
    #[tokio::test]
    async fn connect_udp_round_trips_datagrams_over_http3() {
        use crate::{
            config::TlsConfig,
            outbound::{tests::test_server_tls, OutboundRegistry},
            traits::OutboundResolver,
        };
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(test_server_tls(b"h3")).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let registry = OutboundRegistry::from_configs(&[OutboundConfig::Masque {
            name: "masque".into(),
            server: "127.0.0.1".into(),
            port: server.local_addr().unwrap().port(),
            mode: None,
            uri_template: None,
            private_key: None,
            peer_public_key: None,
            local_address: None,
            local_ipv6: None,
            mtu: None,
            dialer_proxy: None,
            tls: TlsConfig {
                skip_cert_verify: true,
                ..TlsConfig::default()
            },
        }])
        .unwrap();
        let proxy = registry.resolve("masque").unwrap();
        let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        let client = async {
            let socket = proxy.dial_udp().await.unwrap();
            assert_eq!(socket.send_to(b"ping", &target).await.unwrap(), 4);
            let mut reply = [0; 4];
            assert_eq!(
                socket.recv_from(&mut reply).await.unwrap(),
                (4, target.clone())
            );
            assert_eq!(&reply, b"pong");
        };
        let peer = async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut control = conn.open_uni().await.unwrap();
            control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
            let mut client_control = conn.accept_uni().await.unwrap();
            assert_eq!(read_varint(&mut client_control).await.unwrap(), 0);
            read_settings(&mut client_control).await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            assert_eq!(read_varint(&mut recv).await.unwrap(), 1);
            let length = read_varint(&mut recv).await.unwrap();
            let mut fields = vec![0; length];
            recv.read_exact(&mut fields).await.unwrap();
            assert_eq!(&fields[..4], &[0, 0, 0xcf, 0xd7]);
            assert!(fields
                .windows(b"connect-udp".len())
                .any(|part| part == b"connect-udp"));
            assert!(fields
                .windows(b"/udp/2001%3Adb8%3A%3A1/53/".len())
                .any(|part| part == b"/udp/2001%3Adb8%3A%3A1/53/"));
            send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
            assert_eq!(conn.read_datagram().await.unwrap(), &b"\0\0ping"[..]);
            conn.send_datagram(Bytes::from_static(b"\0\x01discard"))
                .unwrap();
            conn.send_datagram(Bytes::from_static(b"\0\0pong")).unwrap();
            let _ = conn.closed().await;
        };
        tokio::time::timeout(TIMEOUT, async {
            tokio::join!(client, peer);
        })
        .await
        .unwrap();
    }
}
