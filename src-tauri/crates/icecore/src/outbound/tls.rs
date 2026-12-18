use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::{
        verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms,
    },
    pki_types::{
        pem::PemObject, CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime,
    },
    CipherSuite, ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore,
    SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{client::TlsStream, TlsConnector};

use crate::{
    config::TlsConfig,
    error::{CoreError, Result},
    traits::BoxedStream,
};

#[cfg(any(
    feature = "proto-vless",
    feature = "proto-vmess",
    feature = "proto-trojan",
    feature = "proto-shadowsocks"
))]
use super::Endpoint;
use super::{reality::Reality, unbracket};
mod fragment;
mod utls;

pub(super) enum ClientStream {
    Rustls(Box<TlsStream<TlsIo>>),
    Utls(Box<utls::UtlsStream<TlsIo>>),
}

impl ClientStream {
    pub(super) fn rustls(stream: TlsStream<TlsIo>) -> Self {
        Self::Rustls(Box::new(stream))
    }

    #[allow(dead_code)]
    pub(super) fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Rustls(stream) => stream.get_ref().1.alpn_protocol(),
            Self::Utls(stream) => stream.alpn_protocol(),
        }
    }

    #[allow(dead_code)]
    pub(super) fn protocol_version(&self) -> Option<ProtocolVersion> {
        match self {
            Self::Rustls(stream) => stream.get_ref().1.protocol_version(),
            Self::Utls(stream) => stream.protocol_version(),
        }
    }

    #[cfg(feature = "proto-vless")]
    pub(super) fn io_mut(&mut self) -> &mut TlsIo {
        match self {
            Self::Rustls(stream) => stream.get_mut().0,
            Self::Utls(stream) => stream.io_mut(),
        }
    }

    #[cfg(feature = "proto-vless")]
    pub(super) fn is_clean_direct_boundary(&mut self) -> bool {
        use io::Read as _;
        match self {
            Self::Rustls(stream) => {
                let (io, tls) = stream.get_mut();
                io.at_record_boundary()
                    && matches!(
                        tls.reader().read(&mut [0]),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                    )
            }
            Self::Utls(stream) => {
                !stream.has_buffered_read_data() && stream.io_mut().at_record_boundary()
            }
        }
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            Self::Utls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            Self::Utls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(&mut **stream).poll_flush(cx),
            Self::Utls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            Self::Utls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

pub(super) struct TlsClient {
    server_name: ServerName<'static>,
    mode: TlsMode,
    fragment: Option<fragment::Config>,
}

enum TlsMode {
    Standard(TlsConnector),
    Utls {
        utls: utls::UtlsConnector,
        #[allow(dead_code)]
        fallback: TlsConnector,
    },
    Reality(Reality),
}

impl TlsClient {
    pub(super) fn new(server: &str, config: &TlsConfig) -> Result<Self> {
        let (server_name, alpn) = tls_identity(server, config)?;
        let fragment = fragment::Config::new(config.fragment.as_ref())?;
        if config.ech_config.is_some() && !matches!(server_name, ServerName::DnsName(_)) {
            return Err(CoreError::InvalidConfig(
                "ECH requires a DNS server name".into(),
            ));
        }
        let mode = if let Some(reality) = &config.reality {
            if config.ca_pem.is_some()
                || config.client_cert_pem.is_some()
                || config.client_key_pem.is_some()
                || config.ech_config.is_some()
            {
                return Err(CoreError::Unsupported(
                    "custom CA, mTLS and ECH cannot be combined with REALITY".into(),
                ));
            }

            if !matches!(server_name, ServerName::DnsName(_)) {
                return Err(CoreError::InvalidConfig(
                    "REALITY requires a DNS name for SNI".into(),
                ));
            }
            let alpn = if alpn.is_empty() {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                alpn
            };
            TlsMode::Reality(Reality::new(
                reality,
                alpn,
                Fingerprint::parse(config.fingerprint.as_deref()),
            )?)
        } else {
            let fingerprint = Fingerprint::parse(config.fingerprint.as_deref());
            let fallback_cfg = standard_config(config, alpn.clone(), None)?;
            let fallback = TlsConnector::from(Arc::new(fallback_cfg));
            if fingerprint != Fingerprint::Default
                && config.ech_config.is_none()
                && config.client_cert_pem.is_none()
                && config.client_key_pem.is_none()
            {
                let provider = fingerprint.provider();
                let verifier = build_verifier(config, None, &provider)?;
                TlsMode::Utls {
                    utls: utls::UtlsConnector::new(
                        fingerprint,
                        alpn,
                        verifier,
                        provider.signature_verification_algorithms,
                    ),
                    fallback,
                }
            } else {
                TlsMode::Standard(fallback)
            }
        };
        Ok(Self {
            server_name,
            mode,
            fragment,
        })
    }

    pub(super) async fn connect(&self, stream: BoxedStream) -> Result<ClientStream> {
        self.connect_io(TlsIo::new(fragment::wrap(stream, self.fragment), false))
            .await
    }

    #[cfg(any(
        feature = "proto-vless",
        feature = "proto-vmess",
        feature = "proto-trojan",
        feature = "proto-shadowsocks"
    ))]
    pub(super) async fn dial(&self, endpoint: &Endpoint, vision: bool) -> Result<ClientStream> {
        let wrap = |stream| TlsIo::new(fragment::wrap(stream, self.fragment), vision);
        let first = match &self.mode {
            TlsMode::Utls { utls, fallback } => {
                match utls
                    .connect(self.server_name.clone(), wrap(endpoint.connect().await?))
                    .await
                {
                    Ok(stream) => Ok(ClientStream::Utls(Box::new(stream))),
                    Err(utls::HandshakeFailure::FallbackTls12) => fallback
                        .connect(self.server_name.clone(), wrap(endpoint.connect().await?))
                        .await
                        .map(ClientStream::rustls)
                        .map_err(|err| CoreError::Tls(err.to_string())),
                    Err(utls::HandshakeFailure::Error(err)) => Err(err),
                }
            }
            _ => self.connect_io(wrap(endpoint.connect().await?)).await,
        };
        let stream = match first {
            Err(CoreError::Io(error))
                if endpoint.dialer.is_none()
                    && matches!(self.mode, TlsMode::Reality(_))
                    && matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
            {
                match endpoint.connect().await {
                    Ok(stream) => self.connect_io(wrap(stream)).await?,
                    Err(_) => return Err(CoreError::Io(error)),
                }
            }
            result => result?,
        };
        if vision && stream.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(CoreError::Unsupported(
                "VLESS Vision requires outer TLS 1.3".into(),
            ));
        }
        Ok(stream)
    }

    async fn connect_io(&self, stream: TlsIo) -> Result<ClientStream> {
        match &self.mode {
            TlsMode::Standard(connector) => connector
                .connect(self.server_name.clone(), stream)
                .await
                .map(ClientStream::rustls)
                .map_err(|err| CoreError::Tls(err.to_string())),
            TlsMode::Utls { utls, .. } => utls
                .connect(self.server_name.clone(), stream)
                .await
                .map(|s| ClientStream::Utls(Box::new(s)))
                .map_err(|failure| match failure {
                    utls::HandshakeFailure::FallbackTls12 => CoreError::Tls(
                        "peer negotiated TLS 1.2 over a pre-connected fingerprinted stream".into(),
                    ),
                    utls::HandshakeFailure::Error(err) => err,
                }),
            TlsMode::Reality(reality) => reality.connect(self.server_name.clone(), stream).await,
        }
    }
}

#[cfg(all(test, feature = "full"))]
fn client_config(server: &str, config: &TlsConfig) -> Result<(ServerName<'static>, ClientConfig)> {
    client_config_pinned(server, config, None)
}

#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
pub(super) fn client_config_pinned(
    server: &str,
    config: &TlsConfig,
    pin: Option<[u8; 32]>,
) -> Result<(ServerName<'static>, ClientConfig)> {
    if config.reality.is_some() {
        return Err(CoreError::Unsupported(
            "REALITY requires a TLS byte stream".into(),
        ));
    }
    if config
        .fragment
        .as_ref()
        .is_some_and(|fragment| fragment.enabled)
        || config.ech_config.is_some()
    {
        return Err(CoreError::Unsupported(
            "TLS fragmentation and ECH are unavailable in this QUIC transport".into(),
        ));
    }
    let (name, alpn) = tls_identity(server, config)?;
    Ok((name, standard_config(config, alpn, pin)?))
}

#[cfg(any(
    feature = "proto-hysteria",
    feature = "proto-hysteria2",
    feature = "proto-tuic",
    feature = "proto-masque"
))]
#[cfg(feature = "proto-hysteria2")]
pub(super) fn parse_pin(value: &str) -> Result<[u8; 32]> {
    use base64::{
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
        Engine as _,
    };
    let value = value.trim();
    let hex = value.replace(':', "");
    let mut digest = [0; 32];
    if hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("validated hexadecimal");
        }
        return Ok(digest);
    }
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            CoreError::InvalidConfig("pin-sha256 must contain a 32-byte SHA-256 digest".into())
        })
}

pub(super) fn tls_identity(
    server: &str,
    config: &TlsConfig,
) -> Result<(ServerName<'static>, Vec<Vec<u8>>)> {
    let name = config.server_name.as_deref().unwrap_or(server);
    let server_name = ServerName::try_from(unbracket(name).to_owned())
        .map_err(|_| CoreError::InvalidConfig(format!("invalid TLS server name {name:?}")))?;
    if config.alpn.iter().any(|id| !(1..=255).contains(&id.len())) {
        return Err(CoreError::InvalidConfig(
            "TLS ALPN identifiers must be 1 to 255 bytes long".into(),
        ));
    }
    Ok((
        server_name,
        config
            .alpn
            .iter()
            .map(|id| id.as_bytes().to_vec())
            .collect(),
    ))
}

fn standard_config(
    config: &TlsConfig,
    alpn: Vec<Vec<u8>>,
    pin: Option<[u8; 32]>,
) -> Result<ClientConfig> {
    let provider = Fingerprint::parse(config.fingerprint.as_deref()).provider();
    standard_config_with_provider(config, alpn, pin, provider, rustls::DEFAULT_VERSIONS)
}

pub(super) fn standard_config_with_provider(
    config: &TlsConfig,
    alpn: Vec<Vec<u8>>,
    pin: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider.clone());
    let builder = if let Some(encoded) = &config.ech_config {
        use base64::{
            engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
            Engine as _,
        };
        use rustls::{client::EchConfig, crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES};
        let bytes = STANDARD
            .decode(encoded.trim())
            .or_else(|_| STANDARD_NO_PAD.decode(encoded.trim()))
            .map_err(|_| {
                CoreError::InvalidConfig("ech_config must be a base64 ECHConfigList".into())
            })?;
        let ech = EchConfig::new(EchConfigListBytes::from(bytes), ALL_SUPPORTED_SUITES)
            .map_err(|err| CoreError::InvalidConfig(format!("invalid ECH configuration: {err}")))?;
        builder.with_ech(ech.into())
    } else {
        builder.with_protocol_versions(versions)
    }
    .map_err(|err| CoreError::Tls(err.to_string()))?;
    let verifier = build_verifier(config, pin, &provider)?;
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut client = match (&config.client_cert_pem, &config.client_key_pem) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|err| {
                CoreError::InvalidConfig(format!("invalid TLS client private key: {err}"))
            })?;
            builder
                .with_client_auth_cert(certificates(cert)?, key)
                .map_err(|err| {
                    CoreError::InvalidConfig(format!("invalid TLS client identity: {err}"))
                })?
        }
        _ => {
            return Err(CoreError::InvalidConfig(
                "mTLS requires both client_cert_pem and client_key_pem".into(),
            ))
        }
    };
    client.alpn_protocols = alpn;
    Ok(client)
}

fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| CoreError::InvalidConfig(format!("invalid TLS certificate PEM: {err}")))?;
    if certs.is_empty() {
        return Err(CoreError::InvalidConfig(
            "TLS certificate PEM contains no certificates".into(),
        ));
    }
    Ok(certs)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fingerprint {
    Default,
    Chrome,
    Firefox,
    Safari,
    Android,
    Randomized,
}

impl Fingerprint {
    pub(super) fn parse(value: Option<&str>) -> Self {
        match value
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "chrome" | "edge" | "360" | "qq" => Self::Chrome,
            "firefox" => Self::Firefox,
            "safari" | "ios" => Self::Safari,
            "android" => Self::Android,
            "random" | "randomized" => Self::Randomized,
            _ => Self::Default,
        }
    }

    pub(super) fn provider(self) -> Arc<CryptoProvider> {
        let base = tls_provider();
        let order = match self {
            Self::Default => return base,
            Self::Chrome | Self::Safari | Self::Android | Self::Randomized => [
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            Self::Firefox => [
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ],
        };
        let mut provider = (*base).clone();
        provider.cipher_suites.sort_by_key(|suite| {
            order
                .iter()
                .position(|&id| id == suite.suite())
                .unwrap_or(order.len())
        });
        Arc::new(provider)
    }
}

pub(super) struct TlsIo {
    pub(super) stream: BoxedStream,
    boundary: Option<RecordBoundary>,
}

#[derive(Default)]
struct RecordBoundary {
    header: [u8; 5],
    offset: usize,
    remaining: usize,
}

impl TlsIo {
    pub(super) fn new(stream: BoxedStream, record_boundaries: bool) -> Self {
        Self {
            stream,
            boundary: record_boundaries.then(RecordBoundary::default),
        }
    }

    #[cfg(feature = "proto-vless")]
    pub(super) fn disable_record_boundaries(&mut self) {
        self.boundary = None;
    }

    #[cfg(feature = "proto-vless")]
    pub(super) fn at_record_boundary(&self) -> bool {
        self.boundary
            .as_ref()
            .is_some_and(|boundary| boundary.remaining == 0 && boundary.offset == 0)
    }
}

impl AsyncRead for TlsIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(record) = &mut this.boundary else {
            return Pin::new(&mut this.stream).poll_read(cx, output);
        };
        // rustls stops reading when it has plaintext. Limit the lower stream to
        // one record at a time so that raw Vision bytes stay outside rustls.
        let limit = if record.remaining == 0 {
            5 - record.offset
        } else {
            record.remaining
        };
        let limit = limit.min(output.remaining());
        let mut part = ReadBuf::new(output.initialize_unfilled_to(limit));
        std::task::ready!(Pin::new(&mut this.stream).poll_read(cx, &mut part))?;
        let bytes = part.filled();
        let len = bytes.len();
        if record.remaining != 0 {
            record.remaining -= len;
        } else {
            record.header[record.offset..record.offset + len].copy_from_slice(bytes);
            record.offset += len;
            if record.offset == 5 {
                record.remaining =
                    usize::from(u16::from_be_bytes([record.header[3], record.header[4]]));
                record.offset = 0;
            }
        }
        output.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(super) fn tls_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            // Select AWS-LC explicitly when the host enables additional rustls providers.
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            Arc::new(provider)
        })
        .clone()
}

fn build_verifier(
    config: &TlsConfig,
    pin: Option<[u8; 32]>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>> {
    if config.skip_cert_verify || (pin.is_some() && config.ca_pem.is_none()) {
        return Ok(Arc::new(SkipCertificateVerification(
            provider.signature_verification_algorithms,
            pin,
        )));
    }
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let roots = ROOTS
        .get_or_init(|| Arc::new(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()));
    let mut roots = roots.clone();
    if let Some(pem) = &config.ca_pem {
        for cert in certificates(pem)? {
            Arc::make_mut(&mut roots)
                .add(cert)
                .map_err(|err| CoreError::InvalidConfig(format!("invalid TLS CA: {err}")))?;
        }
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|err| CoreError::Tls(err.to_string()))?;
    match pin {
        Some(pin) => Ok(Arc::new(PinnedWebPkiVerifier { inner: webpki, pin })),
        None => Ok(webpki),
    }
}

#[derive(Debug)]
struct PinnedWebPkiVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for PinnedWebPkiVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(cert, intermediates, server_name, ocsp_response, now)?;
        let hash = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
        if hash.as_ref() != self.pin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct SkipCertificateVerification(WebPkiSupportedAlgorithms, Option<[u8; 32]>);

impl ServerCertVerifier for SkipCertificateVerification {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(pin) = self.1 {
            let hash = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
            if hash.as_ref() != pin {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabling_record_boundaries_allows_reads_across_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (socket, mut peer) = tokio::io::duplex(128);
        let mut socket = TlsIo::new(Box::new(socket), true);
        let wire = b"\x17\x03\x03\x00\x01a\x17\x03\x03\x00\x01b";
        peer.write_all(wire).await.unwrap();
        let mut bytes = [0; 12];
        assert_eq!(socket.read(&mut bytes).await.unwrap(), 5);
        assert!(!socket.at_record_boundary());
        socket.disable_record_boundaries();
        assert_eq!(socket.read(&mut bytes).await.unwrap(), 7);
        assert_eq!(&bytes[..7], &wire[5..]);
    }

    #[test]
    fn fingerprint_preferences_keep_explicit_transport_alpn_and_cipher_coverage() {
        let mut config = crate::outbound::tests::test_tls(false, &["h2"]);
        for (name, second) in [
            ("chrome", CipherSuite::TLS13_AES_256_GCM_SHA384),
            ("edge", CipherSuite::TLS13_AES_256_GCM_SHA384),
            ("firefox", CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
            ("safari", CipherSuite::TLS13_AES_256_GCM_SHA384),
            ("ios", CipherSuite::TLS13_AES_256_GCM_SHA384),
        ] {
            config.fingerprint = Some(name.into());
            let (_, client) = client_config("proxy.test", &config).unwrap();
            assert_eq!(client.alpn_protocols, [b"h2".to_vec()]);
            let suites = &client.crypto_provider().cipher_suites;
            assert_eq!(suites[0].suite(), CipherSuite::TLS13_AES_128_GCM_SHA256);
            assert_eq!(suites[1].suite(), second);
            assert_eq!(suites.len(), tls_provider().cipher_suites.len());
        }
    }

    #[test]
    fn utls_client_hello_wire_profiles_emit_real_browser_grease_extensions_and_key_shares() {
        let name = ServerName::try_from("proxy.test".to_owned()).unwrap();
        let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let chrome =
            utls::hello::build_client_hello(utls::hello::Profile::Chrome, &name, &alpn).unwrap();
        let parsed_chrome = utls::hello::inspect_client_hello(&chrome.message);
        assert!(parsed_chrome.has_grease_cipher);
        assert!(parsed_chrome.has_grease_ext);
        assert!(utls::hello::is_grease(parsed_chrome.ciphers[0]));
        assert!(utls::hello::is_grease(parsed_chrome.extensions[0]));
        assert!(parsed_chrome.key_share_groups.contains(&0x11ec));
        assert!(parsed_chrome.key_share_groups.contains(&0x001d));
        assert_eq!(parsed_chrome.has_compress_cert, Some(2)); // brotli
        assert!(parsed_chrome.versions.contains(&0x0304));

        let firefox =
            utls::hello::build_client_hello(utls::hello::Profile::Firefox, &name, &alpn).unwrap();
        let parsed_ff = utls::hello::inspect_client_hello(&firefox.message);
        assert!(!parsed_ff.has_grease_cipher);
        assert!(!parsed_ff.has_grease_ext);
        assert_eq!(&parsed_ff.ciphers[..3], &[0x1301, 0x1303, 0x1302]);
        assert!(parsed_ff.extensions.contains(&0x001c)); // record_size_limit
        assert_eq!(parsed_ff.key_share_groups, vec![0x001d, 0x0017]);

        let safari =
            utls::hello::build_client_hello(utls::hello::Profile::Safari, &name, &alpn).unwrap();
        let parsed_safari = utls::hello::inspect_client_hello(&safari.message);
        assert!(parsed_safari.has_grease_cipher);
        assert!(parsed_safari.has_grease_ext);
        assert_eq!(parsed_safari.has_compress_cert, Some(1)); // zlib
        assert!(parsed_safari.key_share_groups.contains(&0x001d));
    }

    fn ca_pem_from_test_cert() -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(crate::outbound::tests::test_certificate())
        )
    }

    fn custom_server_acceptor(
        versions: &[&'static rustls::SupportedProtocolVersion],
        kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        alpn: &[&[u8]],
    ) -> tokio_rustls::TlsAcceptor {
        let mut provider = (*tls_provider()).clone();
        provider.kx_groups = kx_groups;
        let cert = CertificateDer::from(crate::outbound::tests::test_certificate());
        let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            crate::outbound::tests::test_key(),
        ));
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server.alpn_protocols = alpn.iter().map(|id| id.to_vec()).collect();
        tokio_rustls::TlsAcceptor::from(Arc::new(server))
    }

    #[tokio::test]
    async fn utls_end_to_end_tls13_handshake_alpn_and_bidirectional_data_across_profiles() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let acceptor = custom_server_acceptor(
            &[&rustls::version::TLS13],
            tls_provider().kx_groups.clone(),
            &[b"h2", b"http/1.1"],
        );
        let ca_pem = ca_pem_from_test_cert();
        for fp in ["chrome", "firefox", "safari", "android", "randomized"] {
            let mut config = crate::outbound::tests::test_tls(false, &["h2", "http/1.1"]);
            config.ca_pem = Some(ca_pem.clone());
            config.fingerprint = Some(fp.into());
            let client = TlsClient::new("proxy.test", &config).unwrap();

            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            let payload = vec![0x5au8; 40_000];
            let expected = payload.clone();
            let acceptor = acceptor.clone();
            let server = async move {
                let mut stream = acceptor.accept(server_io).await.unwrap();
                assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut buf = vec![0u8; expected.len()];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, expected);
                stream.write_all(&buf).await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let run_client = async move {
                let mut stream = client.connect(Box::new(client_io)).await.unwrap();
                assert!(matches!(stream, ClientStream::Utls(_)));
                assert_eq!(stream.alpn_protocol(), Some(b"h2".as_slice()));
                assert_eq!(stream.protocol_version(), Some(ProtocolVersion::TLSv1_3));
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
                let mut echoed = vec![0u8; payload.len()];
                stream.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
                stream.shutdown().await.unwrap();
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(server, run_client);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn utls_handles_hello_retry_request_for_secp256r1_only_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Server accepts ONLY secp256r1, forcing Chrome/Safari (which send X25519/MLKEM768) into HRR.
        let acceptor = custom_server_acceptor(
            &[&rustls::version::TLS13],
            vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
            &[b"http/1.1"],
        );
        let mut config = crate::outbound::tests::test_tls(false, &["http/1.1"]);
        config.ca_pem = Some(ca_pem_from_test_cert());
        config.fingerprint = Some("chrome".into());
        let client = TlsClient::new("proxy.test", &config).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"hrr!");
            stream.write_all(b"ok!").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let run_client = async move {
            let mut stream = client.connect(Box::new(client_io)).await.unwrap();
            assert!(matches!(stream, ClientStream::Utls(_)));
            stream.write_all(b"hrr!").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 3];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok!");
            stream.shutdown().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, run_client);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn utls_dial_falls_back_to_rustls_on_tls12_only_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = custom_server_acceptor(
            &[&rustls::version::TLS12],
            tls_provider().kx_groups.clone(),
            &[b"http/1.1"],
        );
        let mut config = crate::outbound::tests::test_tls(false, &["http/1.1"]);
        config.ca_pem = Some(ca_pem_from_test_cert());
        config.fingerprint = Some("chrome".into());
        let client = TlsClient::new("proxy.test", &config).unwrap();
        let endpoint = Endpoint {
            target: crate::types::TargetAddr::Ip(addr),
            dialer: None,
            interface: None,
            dns: None,
        };

        let server = async move {
            // First connection triggers TLS 1.2 ServerHello -> uTLS closes & retries via rustls.
            let (first, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(first).await;
            let (second, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(second).await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tls12");
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let run_client = async move {
            let mut stream = client.dial(&endpoint, false).await.unwrap();
            assert!(matches!(stream, ClientStream::Rustls(_)));
            assert_eq!(stream.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            stream.write_all(b"tls12").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, run_client);
        })
        .await
        .unwrap();
    }

    #[test]
    fn additive_ca_pem_and_pin_sha256_enforces_both_pki_and_leaf_pin() {
        let cert_der = crate::outbound::tests::test_certificate();
        let real_pin: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, &cert_der)
            .as_ref()
            .try_into()
            .unwrap();
        let mut wrong_pin = real_pin;
        wrong_pin[0] ^= 0xff;

        let mut config = crate::outbound::tests::test_tls(false, &[]);
        config.ca_pem = Some(ca_pem_from_test_cert());
        let name = ServerName::try_from("proxy.test".to_owned()).unwrap();
        let cert = CertificateDer::from(cert_der);
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000));

        let good = build_verifier(&config, Some(real_pin), &tls_provider()).unwrap();
        assert!(good.verify_server_cert(&cert, &[], &name, &[], now).is_ok());

        let bad_pin = build_verifier(&config, Some(wrong_pin), &tls_provider()).unwrap();
        assert!(bad_pin.verify_server_cert(&cert, &[], &name, &[], now).is_err());

        let wrong_name = ServerName::try_from("evil.test".to_owned()).unwrap();
        assert!(good
            .verify_server_cert(&cert, &[], &wrong_name, &[], now)
            .is_err());
    }

    #[tokio::test]
    #[ignore = "live public TLS 1.3 handshake + JA4/Brotli verification"]
    async fn utls_live_public_tls13_cloudflare_and_ja4_check() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for fp in ["chrome", "firefox", "safari"] {
            let config = TlsConfig {
                server_name: Some("cp.cloudflare.com".into()),
                alpn: vec!["http/1.1".into()],
                fingerprint: Some(fp.into()),
                ..TlsConfig::default()
            };
            let client = TlsClient::new("cp.cloudflare.com", &config).unwrap();
            let tcp = tokio::net::TcpStream::connect(("cp.cloudflare.com", 443))
                .await
                .unwrap();
            let mut tls = client.connect(Box::new(tcp)).await.unwrap();
            assert!(matches!(tls, ClientStream::Utls(_)));
            tls.write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let head = String::from_utf8_lossy(&resp);
            assert!(
                head.starts_with("HTTP/1.1 204"),
                "{fp} unexpected Cloudflare response: {head}"
            );
            eprintln!(
                "[uTLS LIVE] profile={fp} cp.cloudflare.com -> {}",
                head.lines().next().unwrap_or("")
            );
        }

        // Also inspect real JA3/JA4 fingerprint via tls.peet.ws
        for fp in ["chrome", "firefox", "safari"] {
            let config = TlsConfig {
                server_name: Some("tls.peet.ws".into()),
                alpn: vec!["http/1.1".into()],
                fingerprint: Some(fp.into()),
                ..TlsConfig::default()
            };
            let client = TlsClient::new("tls.peet.ws", &config).unwrap();
            if let Ok(Ok(tcp)) = tokio::time::timeout(
                std::time::Duration::from_secs(6),
                tokio::net::TcpStream::connect(("tls.peet.ws", 443)),
            )
            .await
            {
                if let Ok(Ok(mut tls)) = tokio::time::timeout(
                    std::time::Duration::from_secs(6),
                    client.connect(Box::new(tcp)),
                )
                .await
                {
                    let _ = tls
                        .write_all(
                            b"GET /api/clean HTTP/1.1\r\nHost: tls.peet.ws\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = tls.flush().await;
                    let mut resp = Vec::new();
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(6),
                        tls.read_to_end(&mut resp),
                    )
                    .await;
                    let text = String::from_utf8_lossy(&resp);
                    if let Some((_, body)) = text.split_once("\r\n\r\n") {
                        eprintln!("[uTLS JA3/JA4] profile={fp} -> {}", body.trim());
                    }
                }
            }
        }
    }
}
