use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    config::OutboundConfig,
    error::CoreError,
    outbound::{tls::tls_provider, OutboundRegistry},
    traits::{BoxedStream, Outbound, OutboundResolver},
    types::TargetAddr,
};

#[tokio::test]
#[ignore = "requires an explicitly provided local configuration and live network"]
async fn probes_daily_xhttp_nodes() {
    let file =
        std::env::var_os("ICECORE_XHTTP_TEST_CONFIG").expect("set ICECORE_XHTTP_TEST_CONFIG");
    let configs: Vec<OutboundConfig> =
        serde_json::from_slice(&std::fs::read(file).expect("cannot read XHTTP configuration"))
            .unwrap_or_else(|_| panic!("invalid XHTTP configuration"));
    let only = std::env::var("ICECORE_XHTTP_TEST_NODE")
        .ok()
        .map(|index| index.parse::<usize>().expect("invalid XHTTP node ordinal"));
    for (index, config) in configs.iter().enumerate() {
        if only.is_some_and(|only| only != index + 1) {
            continue;
        }
        let Ok(registry) = OutboundRegistry::from_configs(std::slice::from_ref(config)) else {
            println!(
                "XHTTP-{} HTTP configuration-error HTTPS configuration-error",
                index + 1
            );
            continue;
        };
        let proxy = registry.resolve(config.name()).unwrap();
        let http = probe(proxy.as_ref(), false).await;
        let https = probe(proxy.as_ref(), true).await;
        println!("XHTTP-{} HTTP {http} HTTPS {https}", index + 1);
    }
}

async fn probe(proxy: &dyn Outbound, secure: bool) -> String {
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(15), exchange(proxy, secure)).await;
    let status = match result {
        Ok(Ok(status)) => status.to_string(),
        Err(_) => "timeout".into(),
        Ok(Err(error)) => error.into(),
    };
    format!("{status} ({}ms)", start.elapsed().as_millis())
}

fn is_reality_io(error: &io::Error, kind: io::ErrorKind) -> bool {
    error.kind() == kind
        && error.get_ref().is_some_and(|error| {
            matches!(error.downcast_ref::<CoreError>(), Some(CoreError::Tls(_)))
        })
}

async fn exchange(proxy: &dyn Outbound, secure: bool) -> Result<u16, &'static str> {
    let host = if secure {
        "cp.cloudflare.com"
    } else {
        "api.ipify.org"
    };
    let port = if secure { 443 } else { 80 };
    let path = if secure { "/generate_204" } else { "/" };
    let target = TargetAddr::Domain(host.into(), port);
    let stream = proxy.dial_tcp(&target).await.map_err(|error| match error {
        CoreError::Tls(message) if message.contains("BadSignature") => "proxy-tls-bad-signature",
        CoreError::Tls(message) if message.contains("UnknownIssuer") => "proxy-tls-unknown-issuer",
        CoreError::Tls(message) if message.contains("NotValidForName") => "proxy-tls-name-mismatch",
        CoreError::Tls(message) if message.contains("os error 10060") => {
            "proxy-tls-network-timeout"
        }
        CoreError::Tls(message)
            if message.contains("os error 10053") || message.contains("os error 10054") =>
        {
            "proxy-tls-connection-reset"
        }
        CoreError::Tls(message) if message.contains("eof") => "proxy-tls-eof",
        CoreError::Tls(message) if message.contains("AlertReceived") => "proxy-tls-alert",
        CoreError::Tls(_) => "proxy-tls-error",
        CoreError::Io(error) if is_reality_io(&error, std::io::ErrorKind::UnexpectedEof) => {
            "proxy-tls-eof"
        }
        CoreError::Io(error) if is_reality_io(&error, std::io::ErrorKind::ConnectionReset) => {
            "proxy-tls-connection-reset"
        }
        CoreError::Io(_) => "proxy-connect-io",
        _ => "proxy-connect-error",
    })?;
    let mut stream: BoxedStream = if secure {
        let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let config = rustls::ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(host).unwrap(), stream)
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => "inner-tls-eof",
                _ => "inner-tls-error",
            })?;
        Box::new(stream)
    } else {
        stream
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| "http-write-error")?;
    stream.flush().await.map_err(|_| "http-flush-error")?;
    let mut status = Vec::new();
    while status.len() < 512 {
        let byte = stream.read_u8().await.map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => "http-response-eof",
            _ => "http-read-error",
        })?;
        if byte == b'\n' {
            let line = std::str::from_utf8(&status).map_err(|_| "bad-http-status")?;
            return line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .ok_or("bad-http-status");
        }
        status.push(byte);
    }
    Err("bad-http-status")
}
