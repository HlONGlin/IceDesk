use std::{io, net::SocketAddr, sync::Arc, time::Duration};

#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
use bytes::Buf;
use quinn::{Connection, Runtime};
#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use crate::{
    config::TlsConfig,
    error::{CoreError, Result},
};

use super::{socket, tls::client_config_pinned, udp, Endpoint};

#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
mod brutal;
mod hopping;
#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
pub(super) mod obfs;
#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
pub(super) mod qpack;
#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
use obfs::Obfuscation;
mod relay;
#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic"
))]
mod session;
#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic"
))]
pub use session::quic_udp_queue_drops;
#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic"
))]
pub(super) use session::{
    fragment_count, with_cached_session, Association, Fragment, QuicStream, Reassembly, Session,
    UdpRelay,
};

fn default_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(quinn::VarInt::from_u32(60_000).into()));
    transport.stream_receive_window((16 * 1024 * 1024u32).into());
    transport.receive_window((32 * 1024 * 1024u32).into());
    transport.send_window(16 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    transport.initial_rtt(Duration::from_millis(100));
    transport.min_mtu(1200);
    transport.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    transport
}

pub(super) struct QuicClient {
    endpoint: Endpoint,
    config: quinn::ClientConfig,
    name: String,
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    obfs: Option<Obfuscation>,
    hopping: Option<hopping::Hopping>,
    reduce_rtt: bool,
}

#[derive(Default)]
struct Options<'a> {
    congestion: Option<&'a str>,
    pin: Option<[u8; 32]>,
    reduce_rtt: bool,
    disable_sni: bool,
    max_open_streams: Option<u32>,
}

impl QuicClient {
    #[cfg(feature = "proto-masque")]
    pub(super) fn masque(endpoint: Endpoint, server: &str, tls: &TlsConfig) -> Result<Self> {
        Self::configured(
            endpoint,
            server,
            tls,
            vec![b"h3".to_vec()],
            Options::default(),
        )
    }

    #[cfg(feature = "proto-hysteria")]
    pub(super) fn with_alpn(
        endpoint: Endpoint,
        server: &str,
        tls: &TlsConfig,
        congestion: Option<&str>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self> {
        Self::configured(
            endpoint,
            server,
            tls,
            alpn,
            Options {
                congestion,
                ..Options::default()
            },
        )
    }

    #[cfg(feature = "proto-tuic")]
    pub(super) fn tuic(
        endpoint: Endpoint,
        server: &str,
        tls: &TlsConfig,
        congestion: Option<&str>,
        reduce_rtt: bool,
        disable_sni: bool,
        max_open_streams: u32,
    ) -> Result<Self> {
        let alpn = if tls.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            tls.alpn.iter().map(|id| id.as_bytes().to_vec()).collect()
        };
        Self::configured(
            endpoint,
            server,
            tls,
            alpn,
            Options {
                congestion,
                reduce_rtt,
                disable_sni,
                max_open_streams: Some(max_open_streams),
                ..Options::default()
            },
        )
    }

    #[cfg(feature = "proto-hysteria2")]
    pub(super) fn with_pinning(
        endpoint: Endpoint,
        server: &str,
        tls: &TlsConfig,
        pin: Option<&str>,
    ) -> Result<Self> {
        Self::configured(
            endpoint,
            server,
            tls,
            vec![b"h3".to_vec()],
            Options {
                congestion: Some("bbr"),
                pin: pin.map(super::tls::parse_pin).transpose()?,
                ..Options::default()
            },
        )
    }

    fn configured(
        endpoint: Endpoint,
        server: &str,
        tls: &TlsConfig,
        alpn: Vec<Vec<u8>>,
        options: Options<'_>,
    ) -> Result<Self> {
        let (name, mut tls) = client_config_pinned(server, tls, options.pin)?;
        tls.alpn_protocols = alpn;
        tls.enable_early_data = options.reduce_rtt;
        tls.enable_sni = !options.disable_sni;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|err| CoreError::Tls(err.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = default_transport();
        if let Some(limit) = options.max_open_streams {
            transport.max_concurrent_bidi_streams(limit.into());
            transport.max_concurrent_uni_streams(limit.into());
        }
        match options.congestion.unwrap_or("cubic") {
            "" | "cubic" => {}
            "bbr" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            "new_reno" | "new-reno" | "reno" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            other => {
                return Err(CoreError::Unsupported(format!(
                    "QUIC congestion control {other:?}"
                )))
            }
        }
        config.transport_config(Arc::new(transport));
        Ok(Self {
            endpoint,
            config,
            name: name.to_str().into_owned(),
            #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
            obfs: None,
            hopping: None,
            reduce_rtt: options.reduce_rtt,
        })
    }

    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    pub(super) fn set_brutal(&mut self, up_mbps: u32, cwnd: Option<u32>) {
        if up_mbps == 0 {
            return;
        }
        let mut transport = default_transport();
        transport.congestion_controller_factory(Arc::new(brutal::Factory::new(up_mbps, cwnd)));
        self.config.transport_config(Arc::new(transport));
    }

    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    pub(super) fn set_hopping(&mut self, ports: Option<&str>, interval: Option<u64>) -> Result<()> {
        self.hopping = ports
            .filter(|ports| !ports.trim().is_empty())
            .map(|ports| hopping::Hopping::new(ports, interval))
            .transpose()?;
        Ok(())
    }

    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    pub(super) fn set_obfuscation(&mut self, obfs: Obfuscation) {
        self.obfs = Some(obfs);
    }

    #[cfg(any(
        feature = "proto-hysteria",
        feature = "proto-hysteria2",
        feature = "proto-masque"
    ))]
    pub(super) async fn connect(&self) -> Result<(quinn::Endpoint, Connection)> {
        let (endpoint, conn, _) = self.connect_early(None).await?;
        Ok((endpoint, conn))
    }

    pub(super) async fn connect_early(
        &self,
        auth: Option<&[u8]>,
    ) -> Result<(quinn::Endpoint, Connection, bool)> {
        if let Some(dialer) = &self.endpoint.dialer {
            if let Some(hopping) = &self.hopping {
                let mut last = CoreError::InvalidAddress(self.endpoint.target.to_string());
                for remote in
                    udp::resolve_with_dns(&self.endpoint.target, self.endpoint.dns.as_deref())
                        .await?
                {
                    let socket = dialer.dial_udp().await?;
                    let (endpoint, remote) = relay::hopping_endpoint(
                        socket,
                        remote,
                        hopping.clone(),
                        #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
                        self.obfs.as_ref(),
                    )?;
                    match self.handshake(endpoint, remote, auth).await {
                        Ok(connection) => return Ok(connection),
                        Err(error) => last = error,
                    }
                }
                return Err(last);
            }
            // Resolve the actual peer through the dialer. Quinn sees a fixed
            // virtual address for this single-peer socket.
            let relay = udp::Relay::connect(&self.endpoint, &self.endpoint.target).await?;
            let (endpoint, remote) = relay::endpoint(
                relay,
                #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
                self.obfs.as_ref(),
            )?;
            return self.handshake(endpoint, remote, auth).await;
        }
        let mut last = CoreError::InvalidAddress(self.endpoint.target.to_string());
        for remote in
            udp::resolve_with_dns(&self.endpoint.target, self.endpoint.dns.as_deref()).await?
        {
            let result = match self.local_endpoint(remote) {
                Ok(endpoint) => self.handshake(endpoint, remote, auth).await,
                Err(error) => Err(error.into()),
            };
            match result {
                Ok(connection) => return Ok(connection),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn local_endpoint(&self, remote: SocketAddr) -> io::Result<quinn::Endpoint> {
        let runtime = Arc::new(quinn::TokioRuntime);
        let bind = udp::bind_addr(remote.is_ipv6());
        let mut socket =
            runtime.wrap_udp_socket(socket::bind_udp(bind, self.endpoint.interface)?)?;
        if let Some(hopping) = &self.hopping {
            socket = hopping.wrap(remote, socket);
        }
        #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
        let socket = match &self.obfs {
            Some(codec) => codec.wrap(socket),
            None => socket,
        };
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )
    }

    async fn handshake(
        &self,
        endpoint: quinn::Endpoint,
        remote: SocketAddr,
        auth: Option<&[u8]>,
    ) -> Result<(quinn::Endpoint, Connection, bool)> {
        let connecting = endpoint
            .connect_with(self.config.clone(), remote, &self.name)
            .map_err(io::Error::other)?;
        let (connection, sent) = timeout(Duration::from_secs(10), async {
            let connecting = if let Some(auth) = auth.filter(|_| self.reduce_rtt) {
                match connecting.into_0rtt() {
                    Ok((conn, accepted)) => {
                        let sent = finish_uni(&conn, auth).await.is_ok();
                        let accepted = accepted.await;
                        if let Some(error) = conn.close_reason() {
                            return Err(io::Error::other(error));
                        }
                        return Ok((conn, sent && accepted));
                    }
                    Err(connecting) => connecting,
                }
            } else {
                connecting
            };
            Ok((connecting.await.map_err(io::Error::other)?, false))
        })
        .await
        .map_err(io::Error::from)??;
        Ok((endpoint, connection, sent))
    }
}

pub(super) async fn finish_uni(conn: &Connection, data: &[u8]) -> io::Result<()> {
    let mut send = conn.open_uni().await.map_err(io::Error::other)?;
    send.write_all(data).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)
}

#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
pub(super) fn push_varint(wire: &mut Vec<u8>, value: usize) {
    if value < 64 {
        wire.push(value as u8);
    } else if value < 16_384 {
        wire.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else {
        wire.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    }
}

#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
pub(super) fn take_varint(wire: &mut &[u8]) -> Option<usize> {
    let first = wire.try_get_u8().ok()?;
    let len = 1 << (first >> 6);
    let tail = wire.get(..len - 1)?;
    let mut value = u64::from(first & 0x3f);
    for byte in tail {
        value = (value << 8) | u64::from(*byte);
    }
    wire.advance(len - 1);
    usize::try_from(value).ok()
}

#[cfg(any(feature = "proto-hysteria2", feature = "proto-masque"))]
pub(super) async fn read_varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<usize> {
    let mut wire = [0; 8];
    wire[0] = reader.read_u8().await?;
    let len = 1 << (wire[0] >> 6);
    reader.read_exact(&mut wire[1..len]).await?;
    take_varint(&mut &wire[..len])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "QUIC varint out of range"))
}
