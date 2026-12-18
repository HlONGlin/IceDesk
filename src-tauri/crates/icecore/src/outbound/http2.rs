use std::{
    future::Future,
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use h2::{
    client::{ResponseFuture, SendRequest},
    Ping, SendStream,
};
use http::Request;

use crate::{error::Result, traits::BoxedStream};

pub(super) const WRITE_CHUNK: usize = 64 * 1024;
const STREAMS_PER_CONNECTION: usize = 2;

pub(super) enum Underlay {
    Http1(BoxedStream),
    Http2(SendRequest<Bytes>),
}

pub(super) enum Post {
    Http1(BoxedStream, Request<()>),
    Http2(ResponseFuture, BodyWriter),
}

pub(super) struct Pool {
    slots: Box<[Slot]>,
}

struct Carrier {
    sender: SendRequest<Bytes>,
    active: AtomicUsize,
}

struct Lease(Arc<Carrier>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct Slot {
    sender: ArcSwapOption<Carrier>,
    establish: tokio::sync::Semaphore,
    opening: AtomicUsize,
}

struct Opening<'a>(&'a AtomicUsize);

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new(1)
    }
}

impl Pool {
    fn new(size: usize) -> Self {
        Self {
            slots: (0..size)
                .map(|_| Slot {
                    sender: ArcSwapOption::empty(),
                    establish: tokio::sync::Semaphore::new(1),
                    opening: AtomicUsize::new(0),
                })
                .collect(),
        }
    }

    pub(super) fn parallel() -> Self {
        Self::new(4)
    }

    pub(super) fn select(&self) -> usize {
        let mut idle = None;
        let mut least = None;
        for (index, slot) in self.slots.iter().enumerate() {
            let opening = slot.opening.load(Ordering::Relaxed);
            let sender = slot.sender.load();
            if opening != 0 || sender.is_some() {
                let load = opening
                    + sender
                        .as_ref()
                        .map_or(0, |sender| sender.active.load(Ordering::Relaxed));
                if least.is_none_or(|(_, min)| load < min) {
                    least = Some((index, load));
                }
            } else {
                idle.get_or_insert(index);
            }
        }
        match least {
            Some((index, load)) if load < STREAMS_PER_CONNECTION => index,
            Some((index, _)) => idle.unwrap_or(index),
            None => 0,
        }
    }

    pub(super) fn slot(&self, index: usize) -> &Slot {
        &self.slots[index]
    }

    pub(super) async fn post<F: Future<Output = Result<Underlay>>>(
        &self,
        request: impl Fn() -> Request<()>,
        establish: impl Fn() -> F,
    ) -> Result<Post> {
        self.slot(self.select()).post(request, establish).await
    }
}

impl Slot {
    pub(super) async fn post<F: Future<Output = Result<Underlay>>>(
        &self,
        request: impl Fn() -> Request<()>,
        establish: impl Fn() -> F,
    ) -> Result<Post> {
        for attempt in 0..2 {
            self.opening.fetch_add(1, Ordering::Relaxed);
            let opening = Opening(&self.opening);
            let (sender, reused) = if let Some(sender) = self.sender.load_full() {
                (sender, true)
            } else {
                let _permit = self
                    .establish
                    .acquire()
                    .await
                    .expect("pool semaphore is never closed");
                if let Some(sender) = self.sender.load_full() {
                    (sender, true)
                } else {
                    match establish().await? {
                        Underlay::Http1(stream) => return Ok(Post::Http1(stream, request())),
                        Underlay::Http2(sender) => {
                            let candidate = Arc::new(Carrier {
                                sender,
                                active: AtomicUsize::new(0),
                            });
                            self.sender.store(Some(candidate.clone()));
                            (candidate, false)
                        }
                    }
                }
            };
            sender.active.fetch_add(1, Ordering::Relaxed);
            let lease = Lease(sender.clone());
            drop(opening);
            match send_request(sender.sender.clone(), request(), Some(lease)).await {
                Ok(post) => return Ok(post),
                Err(error) => {
                    if !(error.is_io()
                        || error.is_go_away()
                        || error.is_reset()
                        || error.reason() == Some(h2::Reason::REFUSED_STREAM))
                    {
                        return Err(io::Error::other(error).into());
                    }
                    self.sender.compare_and_swap(&Some(sender), None);
                    if !reused || attempt != 0 {
                        return Err(io::Error::other(error).into());
                    }
                }
            }
        }
        unreachable!("bounded HTTP/2 open attempts")
    }
}

pub(super) async fn post_once(underlay: Underlay, request: Request<()>) -> Result<Post> {
    match underlay {
        Underlay::Http1(stream) => Ok(Post::Http1(stream, request)),
        Underlay::Http2(sender) => send_request(sender, request, None)
            .await
            .map_err(|error| io::Error::other(error).into()),
    }
}

async fn send_request(
    sender: SendRequest<Bytes>,
    request: Request<()>,
    lease: Option<Lease>,
) -> std::result::Result<Post, h2::Error> {
    let end_stream = request.method() == http::Method::GET;
    let (response, send) = sender.ready().await?.send_request(request, end_stream)?;
    Ok(Post::Http2(
        response,
        BodyWriter {
            send,
            outgoing: Bytes::new(),
            shutdown: end_stream,
            _lease: lease,
        },
    ))
}

pub(super) async fn handshake(
    stream: BoxedStream,
    confirm_http2: bool,
) -> io::Result<SendRequest<Bytes>> {
    let (sender, mut connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_send_buffer_size(512 * 1024)
        .max_header_list_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .initial_window_size(8 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .handshake(stream)
        .await
        .map_err(io::Error::other)?;
    if confirm_http2 {
        // Confirm cleartext HTTP/2 before sending a POST that could carry proxy data.
        let mut ping = connection.ping_pong().expect("new HTTP/2 connection");
        tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(3), ping.ping(Ping::opaque())) => {
                result.map_err(io::Error::other)?.map_err(io::Error::other)?;
            }
            result = &mut connection => {
                result.map_err(io::Error::other)?;
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
    tokio::spawn(connection);
    Ok(sender)
}

pub(super) struct BodyWriter {
    send: SendStream<Bytes>,
    outgoing: Bytes,
    shutdown: bool,
    _lease: Option<Lease>,
}

impl BodyWriter {
    pub(super) fn ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.flush(cx)
    }

    pub(super) fn send(&mut self, cx: &mut Context<'_>, data: Bytes) -> io::Result<()> {
        self.outgoing = data;
        // Queue whatever the flow window permits before the caller asks us to flush.
        if let Poll::Ready(result) = self.flush(cx) {
            result?;
        }
        Ok(())
    }

    pub(super) fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.outgoing.is_empty() {
            self.send.reserve_capacity(self.outgoing.len());
            let mut available = self.send.capacity();
            if available == 0 {
                available = ready!(self.send.poll_capacity(cx))
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .map_err(io::Error::other)?;
                if available == 0 {
                    continue;
                }
            }
            let data = self.outgoing.split_to(available.min(self.outgoing.len()));
            self.send.send_data(data, false).map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush(cx))?;
        if !self.shutdown {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use tokio::{io::duplex, sync::Barrier, time::timeout};

    #[tokio::test]
    async fn parallel_pool_limits_carriers_balances_requests_and_replaces_goaway() {
        timeout(Duration::from_secs(5), async {
            let pool = Pool::parallel();
            let servers = std::cell::RefCell::new(tokio::task::JoinSet::new());
            let drivers = std::cell::RefCell::new(Vec::new());
            let mut requests = Vec::new();
            for _ in 0..12 {
                let post = pool.post(
                    || Request::get("https://proxy.test/Tun").body(()).unwrap(),
                    || {
                        let (client, server) = duplex(4096);
                        let (close, mut closing) = tokio::sync::oneshot::channel();
                        drivers.borrow_mut().push(close);
                        servers.borrow_mut().spawn(async move {
                            let mut connection = h2::server::handshake(server).await.unwrap();
                            loop {
                                tokio::select! {
                                    _ = &mut closing => {
                                        connection.graceful_shutdown();
                                        assert!(!matches!(connection.accept().await, Some(Ok(_))));
                                        break;
                                    }
                                    request = connection.accept() => {
                                        let Some(Ok((_, mut response))) = request else { break };
                                        response.send_response(http::Response::new(()), true).unwrap();
                                    }
                                }
                            }
                        });
                        async move { Ok(Underlay::Http2(handshake(Box::new(client), false).await?)) }
                    },
                ).await.unwrap();
                let Post::Http2(response, writer) = post else { panic!("expected HTTP/2") };
                assert!(response.await.unwrap().status().is_success());
                requests.push(writer);
            }
            let mut drivers = drivers.into_inner();
            let mut servers = servers.into_inner();
            assert_eq!(drivers.len(), 4);
            for slot in &pool.slots {
                assert_eq!(slot.sender.load().as_ref().unwrap().active.load(Ordering::Relaxed), 3);
            }
            drop(requests);
            drivers.remove(0).send(()).unwrap();
            servers.join_next().await.unwrap().unwrap();
            let replaced = std::cell::Cell::new(false);
            let post = pool.slot(0).post(
                || Request::get("https://proxy.test/Tun").body(()).unwrap(),
                || {
                    replaced.set(true);
                    let (client, server) = duplex(4096);
                    tokio::spawn(async move {
                        let mut connection = h2::server::handshake(server).await.unwrap();
                        while let Some(Ok((_, mut response))) = connection.accept().await {
                            response.send_response(http::Response::new(()), true).unwrap();
                        }
                    });
                    async move { Ok(Underlay::Http2(handshake(Box::new(client), false).await?)) }
                },
            ).await.unwrap();
            assert!(replaced.get());
            let Post::Http2(response, _) = post else { panic!("expected HTTP/2") };
            assert!(response.await.unwrap().status().is_success());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_cold_posts_share_one_dial() {
        const REQUESTS: usize = 8;
        timeout(Duration::from_secs(5), async {
            let pool = Arc::new(Pool::default());
            let start = Arc::new(Barrier::new(REQUESTS));
            let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (accepted, mut requests) = tokio::sync::mpsc::channel(REQUESTS);
            let mut posts = tokio::task::JoinSet::new();
            for _ in 0..REQUESTS {
                let pool = pool.clone();
                let start = start.clone();
                let dials = dials.clone();
                let accepted = accepted.clone();
                posts.spawn(async move {
                    start.wait().await;
                    let post = pool
                        .post(
                            || Request::post("https://proxy.test/Tun").body(()).unwrap(),
                            || async {
                                dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                tokio::task::yield_now().await;
                                let (client, server) = duplex(4096);
                                let accepted = accepted.clone();
                                tokio::spawn(async move {
                                    let mut connection =
                                        h2::server::handshake(server).await.unwrap();
                                    while let Some(Ok((_, mut response))) =
                                        connection.accept().await
                                    {
                                        accepted.send(response.stream_id()).await.unwrap();
                                        response
                                            .send_response(http::Response::new(()), true)
                                            .unwrap();
                                    }
                                });
                                Ok(Underlay::Http2(handshake(Box::new(client), false).await?))
                            },
                        )
                        .await
                        .unwrap();
                    let Post::Http2(response, _) = post else {
                        panic!("expected HTTP/2");
                    };
                    assert!(response.await.unwrap().status().is_success());
                });
            }
            while let Some(post) = posts.join_next().await {
                post.unwrap();
            }
            let mut ids = Vec::new();
            for _ in 0..REQUESTS {
                ids.push(requests.recv().await.unwrap().as_u32());
            }
            ids.sort_unstable();
            assert_eq!(ids, (1..REQUESTS as u32 * 2).step_by(2).collect::<Vec<_>>());
            assert_eq!(dials.load(std::sync::atomic::Ordering::Relaxed), 1);
        })
        .await
        .unwrap();
    }
}
