use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::{Arc, OnceLock},
};

use http::Uri;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use socket2::{Domain, Socket, Type};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::{lookup_host, TcpSocket, TcpStream, UdpSocket},
};
use tokio_rustls::TlsConnector;

use super::wire::{self, Answer, RecordType};
use crate::{
    error::{CoreError, Result},
    traits::{BoxedStream, OutboundResolver},
    types::TargetAddr,
};

const MAX_PACKET: usize = u16::MAX as usize;
const MAX_HTTP_METADATA: usize = 32 * 1024;
const MEDIA_TYPE: &str = "application/dns-message";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Transport {
    Udp,
    Tls,
    #[cfg(feature = "dns-doq")]
    Quic,
    Https(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Upstream {
    host: String,
    port: u16,
    transport: Transport,
    outbound: Option<String>,
}

impl Upstream {
    pub(super) fn parse(input: &str) -> Result<Self> {
        let invalid = || CoreError::InvalidConfig(format!("invalid DNS nameserver {input:?}"));
        let (raw_addr, outbound) = match input.split_once('#') {
            Some((addr, tag)) => {
                let tag = tag.trim();
                if tag.is_empty() || tag.contains('#') {
                    return Err(invalid());
                }
                (addr.trim(), Some(tag.to_owned()))
            }
            None => (input, None),
        };
        let (host, port, transport) = if let Ok(ip) = raw_addr.parse::<IpAddr>() {
            (ip.to_string(), 53, Transport::Udp)
        } else if let Ok(address) = raw_addr.parse::<SocketAddr>() {
            (address.ip().to_string(), address.port(), Transport::Udp)
        } else {
            let (_, location) = raw_addr.split_once("://").ok_or_else(invalid)?;
            if location.contains('#') {
                return Err(invalid());
            }
            let uri: Uri = raw_addr.parse().map_err(|_| invalid())?;
            let authority = uri.authority().ok_or_else(invalid)?;
            if authority.as_str().contains('@') {
                return Err(invalid());
            }
            let literal_host = authority.host();
            let host = literal_host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(literal_host);
            let path = uri.path_and_query().map_or("", |path| path.as_str());
            let (default_port, transport) = match uri.scheme_str() {
                Some("udp") if matches!(path, "" | "/") => (53, Transport::Udp),
                #[cfg(not(feature = "dns-doq"))]
                Some("quic") => {
                    return Err(CoreError::Unsupported(
                        "DoQ is not enabled in this build".into(),
                    ))
                }
                #[cfg(feature = "dns-doq")]
                Some("quic") if matches!(path, "" | "/") => (853, Transport::Quic),
                Some("tls") if matches!(path, "" | "/") => (853, Transport::Tls),
                Some("https") => {
                    let path = if uri.path().is_empty() || uri.path() == "/" {
                        match uri.query() {
                            Some(query) => format!("/dns-query?{query}"),
                            None => "/dns-query".to_owned(),
                        }
                    } else {
                        path.to_owned()
                    };
                    (443, Transport::Https(path))
                }
                _ => return Err(invalid()),
            };
            let port = match authority.as_str().strip_prefix(literal_host) {
                Some("") => default_port,
                Some(suffix) => suffix
                    .strip_prefix(':')
                    .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
                    .and_then(|port| port.parse::<u16>().ok())
                    .ok_or_else(invalid)?,
                None => return Err(invalid()),
            };
            let host = match host.parse::<IpAddr>() {
                Ok(ip) => ip.to_string(),
                Err(_) => wire::normalize_domain(host).map_err(|_| invalid())?,
            };
            if !matches!(transport, Transport::Udp) {
                ServerName::try_from(host.as_str()).map_err(|_| invalid())?;
            }
            (host, port, transport)
        };
        if port == 0 || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
            return Err(invalid());
        }
        Ok(Self {
            host,
            port,
            transport,
            outbound,
        })
    }

    pub(super) fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(super) fn encrypted(&self) -> bool {
        self.transport != Transport::Udp
    }

    pub(super) fn host(&self) -> &str {
        &self.host
    }

    pub(super) fn outbound(&self) -> Option<&str> {
        self.outbound.as_deref()
    }

    pub(super) fn is_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    pub(super) async fn addresses(
        &self,
        bootstrap: Option<Vec<IpAddr>>,
    ) -> Result<Vec<SocketAddr>> {
        let mut addresses = if let Some(ips) = bootstrap {
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, self.port))
                .collect::<Vec<_>>()
        } else if let Ok(ip) = self.host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, self.port)]
        } else {
            lookup_host((self.host.as_str(), self.port))
                .await?
                .collect()
        };
        for address in &mut addresses {
            if let SocketAddr::V6(v6) = address {
                if let Some(ip) = v6.ip().to_ipv4_mapped() {
                    *address = (ip, v6.port()).into();
                }
            }
        }
        addresses.retain(|address| !address.ip().is_unspecified());
        Ok(addresses)
    }

    pub(super) async fn query(
        &self,
        addresses: &[SocketAddr],
        interface: Option<NonZeroU32>,
        tls: Option<&TlsConnector>,
        proxy: Option<&Arc<dyn OutboundResolver>>,
        domain: &str,
        kind: RecordType,
    ) -> Result<Answer> {
        // DoQ requires zero; DoH uses it to allow HTTP caches to reuse responses.
        let zero_id = matches!(self.transport, Transport::Https(_));
        #[cfg(feature = "dns-doq")]
        let zero_id = zero_id || self.transport == Transport::Quic;
        let id = if zero_id { 0 } else { rand::random() };
        let request = wire::encode_query(id, domain, kind);

        if let Some(outbound_name) = &self.outbound {
            let resolver = proxy.ok_or_else(|| {
                CoreError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("DNS outbound {outbound_name:?} is not attached"),
                ))
            })?;
            let outbound = resolver
                .resolve(outbound_name)
                .ok_or_else(|| CoreError::OutboundNotFound(outbound_name.clone()))?;
            let target = match self.host.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, self.port)),
                Err(_) => TargetAddr::Domain(self.host.clone(), self.port),
            };
            #[cfg(feature = "dns-doq")]
            if self.transport == Transport::Quic {
                return Err(CoreError::Unsupported(
                    "DoQ over proxy outbound is not supported".into(),
                ));
            }
            let mut tcp: BoxedStream = outbound.dial_tcp(&target).await?;
            let packet = match &self.transport {
                // RFC 1035 DNS-over-TCP uses the exact same 2-byte length prefix as DoT,
                // avoiding UDP relay dependency and ISP UDP:53 interception.
                Transport::Udp => query_dot(&mut tcp, &request).await?,
                #[cfg(feature = "dns-doq")]
                Transport::Quic => unreachable!(),
                Transport::Tls => {
                    let tls = tls.expect("encrypted DNS uses a TLS connector");
                    let server_name = ServerName::try_from(self.host.clone())
                        .map_err(|_| protocol("invalid DNS TLS server name"))?;
                    let mut stream = tls.connect(server_name, tcp).await?;
                    query_dot(&mut stream, &request).await?
                }
                Transport::Https(path) => {
                    let tls = tls.expect("encrypted DNS uses a TLS connector");
                    let server_name = ServerName::try_from(self.host.clone())
                        .map_err(|_| protocol("invalid DNS TLS server name"))?;
                    let stream = tls.connect(server_name, tcp).await?;
                    query_doh(stream, &self.authority(), path, &request).await?
                }
            };
            return wire::decode_response(&packet, id, domain, kind)?
                .ok_or_else(|| protocol("proxied DNS response does not match the query"));
        }

        if self.transport == Transport::Udp {
            return query_udp(addresses, interface, &request, id, domain, kind).await;
        }
        let tls = tls.expect("encrypted DNS uses a TLS connector");
        #[cfg(feature = "dns-doq")]
        if self.transport == Transport::Quic {
            let packet = query_doq(addresses, interface, &self.host, tls, &request).await?;
            return wire::decode_response(&packet, id, domain, kind)?
                .ok_or_else(|| protocol("DoQ response does not match the query"));
        }
        let tcp = connect_tcp(addresses, interface).await?;
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| protocol("invalid DNS TLS server name"))?;
        let mut stream = tls.connect(server_name, tcp).await?;
        let packet = match &self.transport {
            Transport::Udp => unreachable!(),
            #[cfg(feature = "dns-doq")]
            Transport::Quic => unreachable!(),
            Transport::Tls => query_dot(&mut stream, &request).await?,
            Transport::Https(path) => query_doh(stream, &self.authority(), path, &request).await?,
        };
        wire::decode_response(&packet, id, domain, kind)?
            .ok_or_else(|| protocol("encrypted DNS response does not match the query"))
    }
}

async fn connect_tcp(
    addresses: &[SocketAddr],
    interface: Option<NonZeroU32>,
) -> io::Result<TcpStream> {
    let mut error = no_upstream_address();
    for &address in addresses {
        match outbound_socket(address, Type::STREAM, interface) {
            Ok(socket) => match TcpSocket::from_std_stream(socket.into())
                .connect(address)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => error = err,
            },
            Err(err) => error = err,
        }
    }
    Err(error)
}

async fn send_udp(
    address: SocketAddr,
    interface: Option<NonZeroU32>,
    request: &[u8],
) -> io::Result<UdpSocket> {
    let bind = if address.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    };
    let socket = outbound_socket(address, Type::DGRAM, interface)?;
    socket.bind(&bind.into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(address).await?;
    socket.send(request).await?;
    Ok(socket)
}

async fn query_udp(
    addresses: &[SocketAddr],
    interface: Option<NonZeroU32>,
    request: &[u8],
    id: u16,
    domain: &str,
    kind: RecordType,
) -> Result<Answer> {
    let mut error = no_upstream_address();
    for &address in addresses {
        let socket = match send_udp(address, interface, request).await {
            Ok(socket) => socket,
            Err(err) => {
                error = err;
                continue;
            }
        };
        let mut packet = [0; 4096];
        loop {
            let length = socket.recv(&mut packet).await?;
            if let Some(answer) = wire::decode_response(&packet[..length], id, domain, kind)? {
                return Ok(answer);
            }
        }
    }
    Err(error.into())
}

fn no_upstream_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no usable DNS nameserver address",
    )
}

fn outbound_socket(
    address: SocketAddr,
    kind: Type,
    interface: Option<NonZeroU32>,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    #[cfg(target_os = "android")]
    crate::socket_protector::protect(&socket)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if let Some(interface) = interface {
        bind_interface(&socket, address.is_ipv4(), interface)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(windows)]
fn bind_interface(socket: &Socket, ipv4: bool, interface: NonZeroU32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        SOCKET_ERROR,
    };

    // socket2's interface-index methods are Unix-only. Winsock takes the
    // IPv4 index in network byte order and the IPv6 index in host byte order.
    let (level, option, index) = if ipv4 {
        (IPPROTO_IP, IP_UNICAST_IF, interface.get().to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, interface.get())
    };
    let value = index.to_ne_bytes();
    // The socket owns a live Winsock handle and the buffer holds one DWORD.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            value.as_ptr(),
            value.len() as i32,
        )
    };
    if status == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(all(test, windows))]
#[test]
fn windows_dns_sockets_use_the_requested_interface_for_each_family() {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::GetBestInterfaceEx,
        Networking::WinSock::{
            getsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        },
    };

    for (address, level, option) in [
        ("127.0.0.1:0", IPPROTO_IP, IP_UNICAST_IF),
        ("[::1]:0", IPPROTO_IPV6, IPV6_UNICAST_IF),
    ] {
        let address: SocketAddr = address.parse().unwrap();
        let raw_address = socket2::SockAddr::from(address);
        let mut index = 0;
        assert_eq!(
            unsafe { GetBestInterfaceEx(raw_address.as_ptr().cast(), &mut index) },
            0
        );
        let interface = NonZeroU32::new(index).unwrap();
        for kind in [Type::STREAM, Type::DGRAM] {
            let socket = outbound_socket(address, kind, Some(interface)).unwrap();
            let mut actual = 0_u32;
            let mut len = size_of_val(&actual) as i32;
            assert_eq!(
                unsafe {
                    getsockopt(
                        socket.as_raw_socket() as _,
                        level,
                        option,
                        (&raw mut actual).cast(),
                        &mut len,
                    )
                },
                0
            );
            // Winsock returns the selected index in host order for both families.
            assert_eq!(actual, index);
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "illumos",
    target_os = "solaris"
))]
fn bind_interface(socket: &Socket, ipv4: bool, interface: NonZeroU32) -> io::Result<()> {
    if ipv4 {
        socket.bind_device_by_index_v4(Some(interface))
    } else {
        socket.bind_device_by_index_v6(Some(interface))
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "illumos",
    target_os = "solaris"
)))]
fn bind_interface(_: &Socket, _: bool, _: NonZeroU32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "DNS interface binding is unavailable",
    ))
}

pub(super) fn tls_connector() -> TlsConnector {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    TlsConnector::from(
        CONFIG
            .get_or_init(|| {
                let roots =
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                Arc::new(client_tls_config(roots))
            })
            .clone(),
    )
}

pub(super) fn client_tls_config(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

pub(super) fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Arc::new(provider)
}

#[cfg(feature = "dns-doq")]
async fn query_doq(
    addresses: &[SocketAddr],
    interface: Option<NonZeroU32>,
    host: &str,
    tls: &TlsConnector,
    request: &[u8],
) -> Result<Vec<u8>> {
    let mut tls = (**tls.config()).clone();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| protocol("could not configure DoQ TLS"))?;
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut attempts = futures_util::stream::FuturesUnordered::new();
    for &address in addresses {
        let config = config.clone();
        attempts.push(async move {
            let socket = outbound_socket(address, Type::DGRAM, interface)?;
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let bind: SocketAddr = bind.parse().expect("valid wildcard address");
            socket.bind(&bind.into())?;
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket.into(),
                Arc::new(quinn::TokioRuntime),
            )?;
            let connection = endpoint
                .connect_with(config, address, host)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)?;
            let (mut send, mut receive) = connection.open_bi().await.map_err(io::Error::other)?;
            send.write_all(&(request.len() as u16).to_be_bytes())
                .await
                .map_err(io::Error::other)?;
            send.write_all(request).await.map_err(io::Error::other)?;
            send.finish().map_err(io::Error::other)?;
            let packet = receive
                .read_to_end(MAX_PACKET + 2)
                .await
                .map_err(io::Error::other)?;
            let length = packet
                .get(..2)
                .map(|prefix| u16::from_be_bytes([prefix[0], prefix[1]]));
            if length.map(usize::from) != packet.len().checked_sub(2) || length.is_none() {
                return Err(protocol("invalid DoQ message length"));
            }
            Ok(packet[2..].to_vec())
        });
    }
    use futures_util::StreamExt;
    let mut error = CoreError::Io(no_upstream_address());
    while let Some(result) = attempts.next().await {
        match result {
            Ok(packet) => return Ok(packet),
            Err(err) => error = err,
        }
    }
    Err(error)
}

async fn query_dot(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &[u8],
) -> Result<Vec<u8>> {
    let mut message = Vec::with_capacity(2 + request.len());
    message.extend_from_slice(&(request.len() as u16).to_be_bytes());
    message.extend_from_slice(request);
    stream.write_all(&message).await?;
    stream.flush().await?;
    let length = usize::from(stream.read_u16().await?);
    let mut packet = vec![0; length];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn query_doh(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    path: &str,
    request: &[u8],
) -> Result<Vec<u8>> {
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: {MEDIA_TYPE}\r\nAccept: {MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request.len(),
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(request).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut remaining = MAX_HTTP_METADATA;
    let mut line = Vec::new();
    read_line(&mut reader, &mut remaining, &mut line).await?;
    let mut status = line.splitn(3, |byte| *byte == b' ');
    if !matches!(status.next(), Some(b"HTTP/1.1" | b"HTTP/1.0")) || status.next() != Some(b"200") {
        return Err(protocol("DoH upstream did not return HTTP 200"));
    }
    let mut length = None;
    let mut chunked = false;
    let mut dns_message = false;
    loop {
        read_line(&mut reader, &mut remaining, &mut line).await?;
        if line.is_empty() {
            break;
        }
        let text = std::str::from_utf8(&line).map_err(|_| protocol("invalid DoH header"))?;
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| protocol("invalid DoH header"))?;
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            let size = parse_size(value, 10)?;
            if length.replace(size).is_some() {
                return Err(protocol("duplicate DoH Content-Length"));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(protocol("unsupported DoH Transfer-Encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            let media_type = value.split(';').next().unwrap_or_default().trim();
            if !media_type.eq_ignore_ascii_case(MEDIA_TYPE) {
                return Err(protocol("invalid DoH Content-Type"));
            }
            dns_message = true;
        }
    }
    if !dns_message || (chunked && length.is_some()) {
        return Err(protocol("invalid DoH response headers"));
    }

    let mut packet = Vec::new();
    if chunked {
        loop {
            read_line(&mut reader, &mut remaining, &mut line).await?;
            let size = line.split(|byte| *byte == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(size).map_err(|_| protocol("invalid DoH chunk size"))?;
            let size = parse_size(size, 16)?;
            if size == 0 {
                loop {
                    read_line(&mut reader, &mut remaining, &mut line).await?;
                    if line.is_empty() {
                        return Ok(packet);
                    }
                }
            }
            read_body(&mut reader, &mut packet, size).await?;
            if reader.read_u16().await? != u16::from_be_bytes(*b"\r\n") {
                return Err(protocol("invalid DoH chunk terminator"));
            }
        }
    } else if let Some(length) = length {
        read_body(&mut reader, &mut packet, length).await?;
    } else {
        return Err(protocol("missing DoH response length"));
    }
    Ok(packet)
}

fn parse_size(text: &str, base: u32) -> Result<usize> {
    if text.starts_with('+') {
        return Err(protocol("invalid DoH body length"));
    }
    usize::from_str_radix(text, base)
        .ok()
        .filter(|length| *length <= MAX_PACKET)
        .ok_or_else(|| protocol("invalid DoH body length"))
}

async fn read_body(
    reader: &mut (impl AsyncRead + Unpin),
    packet: &mut Vec<u8>,
    size: usize,
) -> Result<()> {
    let start = packet.len();
    if start + size > MAX_PACKET {
        return Err(protocol("DoH response exceeds the DNS message size limit"));
    }
    packet.resize(start + size, 0);
    reader.read_exact(&mut packet[start..]).await?;
    Ok(())
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    remaining: &mut usize,
    line: &mut Vec<u8>,
) -> Result<()> {
    line.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(protocol("unexpected EOF in DoH response"));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(available.len(), |offset| offset + 1);
        if count > *remaining {
            return Err(protocol("DoH response metadata is too large"));
        }
        *remaining -= count;
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            if !line.ends_with(b"\r\n") {
                return Err(protocol("invalid DoH line ending"));
            }
            line.truncate(line.len() - 2);
            return Ok(());
        }
    }
}

fn protocol(message: &str) -> CoreError {
    CoreError::Protocol(message.into())
}
