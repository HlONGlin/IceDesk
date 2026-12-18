mod encryption;
mod vision;

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::{
    config::{TlsConfig, TransportConfig},
    error::{CoreError, Result},
    traits::{BoxedStream, BoxedUdpSocket},
    types::TargetAddr,
};

use super::{
    append_address, poll_read_field, transport::Transport, udp::DeferredSocket, xudp,
    AddressFormat, Endpoint,
};

#[derive(Clone)]
pub(super) struct Vless {
    uuid: Uuid,
    transport: Arc<Transport>,
    vision: bool,
    udp443: bool,
    udp_mode: UdpMode,
    encryption: Option<Arc<encryption::Client>>,
}

#[derive(Clone, Copy)]
enum UdpMode {
    Fixed,
    PacketAddr,
    Xudp,
}

impl Vless {
    pub(super) fn new(
        server: &str,
        uuid: &str,
        flow: Option<&str>,
        tls: Option<&TlsConfig>,
        transport: Option<&TransportConfig>,
    ) -> Result<Self> {
        let transport = Transport::new(server, tls, transport)?;
        let udp443 = flow == Some("xtls-rprx-vision-udp443");
        let vision = match flow.unwrap_or_default() {
            "" => false,
            vision::FLOW | "xtls-rprx-vision-udp443" => {
                transport.check_vision()?;
                true
            }
            flow => return Err(CoreError::Unsupported(format!("VLESS flow {flow:?}"))),
        };
        let uuid = Uuid::parse_str(uuid)
            .map_err(|err| CoreError::InvalidConfig(format!("invalid VLESS UUID: {err}")))?;
        Ok(Self {
            uuid,
            transport: Arc::new(transport),
            vision,
            udp443,
            udp_mode: UdpMode::Xudp,
            encryption: None,
        })
    }

    pub(super) fn configure_udp(
        mut self,
        encoding: Option<&str>,
        encryption: Option<&str>,
    ) -> Result<Self> {
        if !matches!(encryption, None | Some("" | "none")) {
            if self.vision {
                return Err(CoreError::Unsupported(
                    "VLESS 2025 encryption with XTLS Vision".into(),
                ));
            }
            self.encryption = encryption
                .map(encryption::Client::new)
                .transpose()?
                .map(Arc::new);
        }
        self.udp_mode = match encoding.unwrap_or_default() {
            "" | "xudp" => UdpMode::Xudp,
            "none" => UdpMode::Fixed,
            "packetaddr" | "packet" => UdpMode::PacketAddr,
            value => {
                return Err(CoreError::Unsupported(format!(
                    "VLESS packet encoding {value:?}"
                )))
            }
        };
        Ok(self)
    }

    pub(super) async fn connect(
        &self,
        endpoint: &Endpoint,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let request = self.request(target)?;
        if self.vision {
            let stream = self.transport.connect_vision(endpoint).await?;
            return Ok(Box::new(vision::Vision::new(
                ResponseStream::new(stream, true),
                *self.uuid.as_bytes(),
                request,
            )));
        }
        self.connect_request(endpoint, &request).await
    }

    pub(super) fn udp(&self, endpoint: &Endpoint) -> BoxedUdpSocket {
        let proxy = self.clone();
        let endpoint = endpoint.clone();
        Box::new(DeferredSocket::new(
            0..=usize::from(u16::MAX),
            move |target| {
                let proxy = proxy.clone();
                let endpoint = endpoint.clone();
                Box::pin(async move {
                    if proxy.vision && !proxy.udp443 && target.port() == 443 {
                        return Err(CoreError::Unsupported(
                            "UDP port 443 requires xtls-rprx-vision-udp443".into(),
                        ));
                    }
                    if !matches!(proxy.udp_mode, UdpMode::Xudp) {
                        let destination = match proxy.udp_mode {
                            UdpMode::PacketAddr => {
                                TargetAddr::Domain(super::udp::PACKET_ADDR_HOST.into(), 443)
                            }
                            _ => target.clone(),
                        };
                        let request = proxy.command(0x02, &destination)?;
                        let stream = proxy.connect_request(&endpoint, &request).await?;
                        return Ok(Box::new(super::udp::FramedSocket::new(
                            stream,
                            match proxy.udp_mode {
                                UdpMode::PacketAddr => super::udp::Framing::PacketAddr {
                                    udp443: !proxy.vision || proxy.udp443,
                                },
                                _ => super::udp::Framing::Fixed(target),
                            },
                        )) as BoxedUdpSocket);
                    }
                    let request = proxy.command(0x03, &target)?;
                    let stream = if proxy.vision {
                        let stream = proxy.transport.connect_vision(&endpoint).await?;
                        Box::new(vision::Vision::new(
                            ResponseStream::new(stream, true),
                            *proxy.uuid.as_bytes(),
                            request,
                        )) as BoxedStream
                    } else {
                        proxy.connect_request(&endpoint, &request).await?
                    };
                    Ok(Box::new(
                        xudp::Socket::new(stream, target)
                            .with_udp443(!proxy.vision || proxy.udp443),
                    ) as BoxedUdpSocket)
                })
            },
        ))
    }

    async fn connect_request(&self, endpoint: &Endpoint, request: &[u8]) -> Result<BoxedStream> {
        let mut stream = self.transport.connect(endpoint).await?;
        if let Some(client) = &self.encryption {
            stream =
                tokio::time::timeout(std::time::Duration::from_secs(10), client.connect(stream))
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        }
        stream.write_all(request).await?;
        stream.flush().await?;
        // A server can wait for client payload before sending its response header.
        Ok(Box::new(ResponseStream::new(stream, false)))
    }

    pub(super) fn request(&self, target: &TargetAddr) -> Result<Vec<u8>> {
        self.command(0x01, target)
    }

    fn command(&self, command: u8, target: &TargetAddr) -> Result<Vec<u8>> {
        let mut request = vec![0x00];
        request.extend_from_slice(self.uuid.as_bytes());
        if self.vision && matches!(command, 0x01 | 0x03) {
            request.extend_from_slice(&[
                vision::FLOW.len() as u8 + 2,
                0x0a,
                vision::FLOW.len() as u8,
            ]);
            request.extend_from_slice(vision::FLOW.as_bytes());
        } else {
            request.push(0);
        }
        request.push(command);
        // Mux has an implicit destination. The UDP destination is in its first frame.
        if command != 0x03 {
            request.extend_from_slice(&target.port().to_be_bytes());
            append_address(&mut request, target, AddressFormat::V2ray)?;
        }
        Ok(request)
    }
}

enum Response {
    Header([u8; 2], usize),
    Addons(usize),
    Payload,
    Eof,
    Failed,
}

struct ResponseStream<T> {
    stream: T,
    response: Response,
    allow_empty: bool,
}

impl<T> ResponseStream<T> {
    fn new(stream: T, allow_empty: bool) -> Self {
        Self {
            stream,
            response: Response::Header([0; 2], 0),
            allow_empty,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ResponseStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            let error = match &mut this.response {
                Response::Header(header, offset) => {
                    match ready!(poll_read_field(&mut this.stream, cx, header, offset)) {
                        Ok(true) if header[0] == 0x00 => {
                            this.response = Response::Addons(usize::from(header[1]));
                            continue;
                        }
                        Ok(true) => io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid VLESS response version",
                        ),
                        Ok(false) if this.allow_empty => {
                            this.response = Response::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Ok(false) => io::ErrorKind::UnexpectedEof.into(),
                        Err(error) => error,
                    }
                }
                Response::Addons(remaining) => {
                    if *remaining == 0 {
                        this.response = Response::Payload;
                        continue;
                    }
                    let mut discard = [0; 255];
                    let mut addons = ReadBuf::new(&mut discard[..*remaining]);
                    match ready!(Pin::new(&mut this.stream).poll_read(cx, &mut addons)) {
                        Ok(()) if !addons.filled().is_empty() => {
                            *remaining -= addons.filled().len();
                            continue;
                        }
                        Ok(()) => io::ErrorKind::UnexpectedEof.into(),
                        Err(error) => error,
                    }
                }
                Response::Payload => return Pin::new(&mut this.stream).poll_read(cx, buf),
                Response::Eof => return Poll::Ready(Ok(())),
                Response::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VLESS response header failed",
                    )))
                }
            };
            this.response = Response::Failed;
            return Poll::Ready(Err(error));
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ResponseStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
