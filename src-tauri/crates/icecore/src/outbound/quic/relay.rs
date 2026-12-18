use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
};

use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use tokio::{sync::mpsc, task::JoinHandle};

use super::hopping::{Hopping, Route};
use super::udp::{Relay, MAX_DATAGRAM};
#[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
use super::Obfuscation;
use crate::{error::Result, traits::BoxedUdpSocket, types::TargetAddr};

const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
const REMOTE: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 2);

pub(super) fn endpoint(
    relay: Relay,
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    obfs: Option<&Obfuscation>,
) -> io::Result<(quinn::Endpoint, SocketAddr)> {
    spawn(Underlay::Fixed(relay), #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
        obfs)
}

pub(super) fn hopping_endpoint(
    socket: BoxedUdpSocket,
    remote: SocketAddr,
    hopping: Hopping,
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    obfs: Option<&Obfuscation>,
) -> io::Result<(quinn::Endpoint, SocketAddr)> {
    spawn(Underlay::Hopping(socket, hopping.route(remote)), #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
        obfs)
}

enum Underlay {
    Fixed(Relay),
    Hopping(BoxedUdpSocket, Route),
}

impl Underlay {
    async fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Fixed(relay) => relay.send(data).await,
            Self::Hopping(socket, route) => {
                let written = socket
                    .send_to(data, &TargetAddr::Ip(route.destination()))
                    .await?;
                if written != data.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                Ok(())
            }
        }
    }

    async fn recv(&self, data: &mut [u8]) -> Result<usize> {
        match self {
            Self::Fixed(relay) => relay.recv(data).await,
            Self::Hopping(socket, route) => loop {
                let (len, source) = socket.recv_from(data).await?;
                if let TargetAddr::Ip(source) = source {
                    if route.accepts(source) {
                        return Ok(len);
                    }
                }
            },
        }
    }
}

fn spawn(relay: Underlay, #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    obfs: Option<&Obfuscation>) -> io::Result<(quinn::Endpoint, SocketAddr)> {
    let (send, mut tx) = mpsc::channel::<Vec<u8>>(64);
    let (rx, recv) = mpsc::channel(64);
    let worker = tokio::spawn(async move {
        let send = async {
            while let Some(packet) = tx.recv().await {
                relay.send(&packet).await?;
            }
            Ok(())
        };
        let recv = async {
            let mut buf = vec![0; MAX_DATAGRAM];
            loop {
                let len = relay.recv(&mut buf).await?;
                if rx.send(Ok(buf[..len].to_vec())).await.is_err() {
                    return Ok(());
                }
            }
        };
        let result: crate::error::Result<()> =
            tokio::select! { result = send => result, result = recv => result };
        if let Err(error) = result {
            let _ = rx.send(Err(io::Error::other(error))).await;
        }
    });
    let socket: Arc<dyn AsyncUdpSocket> = Arc::new(Socket {
        send,
        recv: Mutex::new(recv),
        worker,
    });
    #[cfg(any(feature = "proto-hysteria", feature = "proto-hysteria2"))]
    let socket = match obfs {
        Some(codec) => codec.wrap(socket),
        None => socket,
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((endpoint, REMOTE))
}

#[derive(Debug)]
struct Socket {
    send: mpsc::Sender<Vec<u8>>,
    recv: Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    worker: JoinHandle<()>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            sender: self.send.clone(),
            waiting: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != REMOTE {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        match self.send.try_reserve() {
            Ok(permit) => {
                permit.send(transmit.contents.to_vec());
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let mut recv = self.recv.lock().unwrap();
        loop {
            let packet = ready!(recv.poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)??;
            if packet.is_empty() || packet.len() > buf.len() {
                continue;
            }
            buf[..packet.len()].copy_from_slice(&packet);
            *meta = RecvMeta {
                addr: REMOTE,
                len: packet.len(),
                stride: packet.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(LOCAL)
    }
}

type Reserve = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct Writable {
    sender: mpsc::Sender<Vec<u8>>,
    waiting: Option<Reserve>,
}

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.waiting.is_none() {
            let sender = self.sender.clone();
            self.waiting = Some(Box::pin(async move {
                sender
                    .reserve_owned()
                    .await
                    .map(drop)
                    .map_err(|_| io::ErrorKind::BrokenPipe.into())
            }));
        }
        let result = ready!(self.waiting.as_mut().unwrap().as_mut().poll(cx));
        self.waiting = None;
        Poll::Ready(result)
    }
}
