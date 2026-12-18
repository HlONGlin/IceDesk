use std::collections::BTreeMap;

use super::{BoxedStream, CoreError, Endpoint, Result};
use crate::config::{TlsConfig, TransportConfig};
use crate::outbound::{simple_obfs::Obfs, transport::Transport};

pub(super) enum Plugin {
    Websocket(Box<Transport>, bool),
    Simple(Obfs),
}

impl Plugin {
    pub(super) fn new(endpoint: &Endpoint, name: &str, opts: Option<&str>) -> Result<Self> {
        let server = endpoint.target.host();
        let mut options = BTreeMap::new();
        for option in opts
            .unwrap_or_default()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (key, value) = option.split_once('=').unwrap_or((option, ""));
            if options.insert(key, value).is_some() {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate Shadowsocks plugin option {key:?}"
                )));
            }
        }
        match name {
            "simple-obfs" | "obfs-local" => {
                let host = options
                    .remove("obfs-host")
                    .filter(|value| !value.is_empty())
                    .unwrap_or(&server);
                let mode = options.remove("obfs").unwrap_or("http");
                if !options.is_empty() {
                    return Err(unsupported_options(name));
                }
                Ok(Self::Simple(Obfs::new(endpoint, mode, host)?))
            }
            "v2ray-plugin" => {
                if options.remove("mode").unwrap_or("websocket") != "websocket" {
                    return Err(unsupported_options(name));
                }
                let tls = enabled(options.remove("tls"), name)?;
                let skip_cert_verify = enabled(options.remove("skip-cert-verify"), name)?;
                let mux = enabled(options.remove("mux"), name)?;
                let host = options
                    .remove("host")
                    .filter(|value| !value.is_empty())
                    .unwrap_or(&server);
                let path = options.remove("path").unwrap_or("/").to_owned();
                let mut headers = options
                    .remove("headers")
                    .map(serde_json::from_str::<BTreeMap<String, String>>)
                    .transpose()
                    .map_err(|error| {
                        CoreError::InvalidConfig(format!("invalid v2ray-plugin headers: {error}"))
                    })?
                    .unwrap_or_default();
                if !headers.keys().any(|name| name.eq_ignore_ascii_case("host")) {
                    headers.insert("Host".into(), host.into());
                }
                if !options.is_empty() {
                    return Err(unsupported_options(name));
                }
                let tls = tls.then(|| TlsConfig {
                    server_name: Some(host.to_owned()),
                    skip_cert_verify,
                    alpn: vec!["http/1.1".into()],
                    reality: None,
                    ..TlsConfig::default()
                });
                let ws = TransportConfig::Ws {
                    path,
                    headers,
                    max_early_data: 0,
                    early_data_header_name: None,
                };
                Ok(Self::Websocket(
                    Box::new(Transport::new(&server, tls.as_ref(), Some(&ws))?),
                    mux,
                ))
            }
            _ => Err(CoreError::Unsupported(format!(
                "Shadowsocks plugin {name:?}"
            ))),
        }
    }

    pub(super) async fn connect(&self, endpoint: &Endpoint) -> Result<BoxedStream> {
        match self {
            Self::Websocket(transport, mux) => {
                let stream = transport.connect(endpoint).await?;
                if *mux {
                    Ok(Box::new(crate::outbound::frame::Stream::new(
                        stream,
                        mux::Mux::default(),
                    )))
                } else {
                    Ok(stream)
                }
            }
            Self::Simple(obfs) => Ok(obfs.wrap(endpoint.connect().await?)),
        }
    }
}

mod mux {
    use std::io;

    use bytes::{Buf, Bytes, BytesMut};

    use crate::outbound::frame::Codec;

    #[derive(Default)]
    pub(super) struct Mux {
        started: bool,
        closed: bool,
    }

    impl Codec for Mux {
        fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
            let Some(length) = input.get(..2) else {
                return Ok(None);
            };
            let size = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
            if !(4..=512).contains(&size) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let end = size + 2;
            let Some(metadata) = input.get(2..end) else {
                return Ok(None);
            };
            let [id_high, id_low, command, flags, ..] = *metadata else {
                unreachable!("validated metadata size");
            };
            if !matches!(command, 2..=4)
                || flags & !3 != 0
                || (command != 4 && [id_high, id_low] != [0, 0])
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let length = if flags & 1 != 0 {
                let Some(length) = input.get(end..end + 2) else {
                    return Ok(None);
                };
                usize::from(u16::from_be_bytes(length.try_into().unwrap()))
            } else {
                0
            };
            let prefix = end + 2 * usize::from(flags & 1 != 0);
            if input.len() < prefix + length {
                return Ok(None);
            }
            if flags & 2 != 0 {
                return Err(io::Error::other(
                    "v2ray-plugin mux peer reported a stream error",
                ));
            }
            self.closed = command == 3;
            input.advance(prefix);
            Ok(Some(input.split_to(length).freeze()))
        }

        fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> io::Result<usize> {
            const OPEN: &[u8] = b"\0\x0c\0\0\x01\0\x01\0\0\x01\x7f\0\0\x01";
            if !self.started {
                output.extend_from_slice(OPEN);
                self.started = true;
            }
            let count = input.len().min(16 * 1024);
            output.extend_from_slice(b"\0\x04\0\0\x02\x01");
            output.extend_from_slice(&(count as u16).to_be_bytes());
            output.extend_from_slice(&input[..count]);
            Ok(count)
        }

        fn close(&mut self, output: &mut Vec<u8>) -> io::Result<()> {
            if self.started {
                output.extend_from_slice(b"\0\x04\0\0\x03\0");
            }
            Ok(())
        }

        fn read_closed(&self) -> bool {
            self.closed
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn v2ray_mux_prefix_and_fragmented_response_match_wire_format() {
            let mut mux = Mux::default();
            let mut wire = Vec::new();
            mux.encode(b"ping", &mut wire).unwrap();
            assert_eq!(
                &wire,
                b"\0\x0c\0\0\x01\0\x01\0\0\x01\x7f\0\0\x01\0\x04\0\0\x02\x01\0\x04ping"
            );
            let mut input = BytesMut::from(b"\0\x04\0\0\x02\x01\0".as_slice());
            assert!(mux.decode(&mut input).unwrap().is_none());
            input.extend_from_slice(b"\x04pong\0\x04\0\0\x03\0");
            assert_eq!(mux.decode(&mut input).unwrap().unwrap(), &b"pong"[..]);
            assert!(mux.decode(&mut input).unwrap().unwrap().is_empty());
            assert!(mux.read_closed());
        }
    }
}

fn enabled(option: Option<&str>, plugin: &str) -> Result<bool> {
    match option {
        None | Some("false" | "0") => Ok(false),
        Some("" | "true" | "1") => Ok(true),
        _ => Err(unsupported_options(plugin)),
    }
}

fn unsupported_options(name: &str) -> CoreError {
    CoreError::Unsupported(format!("unsupported {name} plugin options"))
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::outbound::{http, simple_obfs::tls_record};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn simple_obfs_carries_initial_and_later_data_in_http_and_tls_modes() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for mode in ["http", "tls"] {
                let endpoint = Endpoint::new("127.0.0.1", 80, None, None).unwrap();
                let (client, server) = tokio::io::duplex(97);
                let mut client = Obfs::new(&endpoint, mode, "cover.test")
                    .unwrap()
                    .wrap(Box::new(client));
                let client = async {
                    for payload in [b"ping", b"next"] {
                        client.write_all(payload).await.unwrap();
                        client.flush().await.unwrap();
                    }
                    let mut reply = Vec::new();
                    client.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"pongtail");
                };
                let server = async {
                    let mut server = BufReader::new(server);
                    if mode == "http" {
                        let head = http::read_header(&mut server, &mut 4096).await.unwrap();
                        assert!(head.starts_with(b"GET / HTTP/1.1\r\nHost: cover.test\r\n"));
                        assert!(head.ends_with(b"Content-Length: 4\r\n\r\n"));
                        let mut body = [0; 8];
                        server.read_exact(&mut body).await.unwrap();
                        assert_eq!(&body, b"pingnext");
                        server
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\npongtail")
                            .await
                            .unwrap();
                    } else {
                        let mut hello = [0; 156];
                        server.read_exact(&mut hello).await.unwrap();
                        // obfs-server reads the session-ticket length at byte 140.
                        assert_eq!(&hello[138..146], b"\0\x23\0\x04ping");
                        let mut rest = vec![
                            0;
                            5 + usize::from(u16::from_be_bytes([
                                hello[3], hello[4]
                            ])) - hello.len()
                        ];
                        server.read_exact(&mut rest).await.unwrap();
                        let mut next = [0; 9];
                        server.read_exact(&mut next).await.unwrap();
                        assert_eq!(&next, b"\x17\x03\x03\0\x04next");
                        let mut reply = vec![22, 3, 1, 0, 91];
                        reply.resize(96, 0);
                        reply.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
                        tls_record(22, 3, b"pong", &mut reply);
                        tls_record(23, 3, b"tail", &mut reply);
                        server.write_all(&reply).await.unwrap();
                    }
                    server.shutdown().await.unwrap();
                };
                tokio::join!(client, server);
            }
        })
        .await
        .unwrap();
    }
}
