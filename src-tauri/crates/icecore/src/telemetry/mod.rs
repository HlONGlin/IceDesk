use std::{
    collections::HashMap,
    io::{IoSlice, Result as IoResult},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex, RwLock,
    },
    task::{Context, Poll},
    time::Duration,
};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{broadcast, Notify},
    time::{sleep_until, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    router::RouteDecision,
    traits::BoxedStream,
    types::{InboundKind, Network, SessionMeta, TargetAddr},
};

#[derive(Clone, Debug)]
pub struct CoreLog {
    pub level: &'static str,
    pub message: String,
}

pub(crate) fn emit_log(
    logs: &broadcast::Sender<CoreLog>,
    level: &'static str,
    message: std::fmt::Arguments<'_>,
) {
    if logs.receiver_count() != 0 {
        let _ = logs.send(CoreLog {
            level,
            message: message.to_string(),
        });
    }
}

// Outbound implementations can include remote-supplied text in errors.
pub(crate) fn error_kind(error: &crate::CoreError) -> String {
    use crate::CoreError::*;
    match error {
        Io(error) => format!("I/O {:?}", error.kind()),
        InvalidAddress(_) => "invalid address".into(),
        InvalidConfig(_) => "invalid configuration".into(),
        Unsupported(_) => "unsupported operation".into(),
        Protocol(_) => "protocol error".into(),
        AuthFailed => "authentication failed".into(),
        Tls(_) => "TLS handshake failed".into(),
        OutboundNotFound(_) => "outbound not found".into(),
        Rejected => "rejected by rule".into(),
        Tun(_) => "TUN error".into(),
        Closed => "connection closed".into(),
    }
}

pub(crate) fn log_target(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Domain(host, port)
            if host.len() > 253
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)) =>
        {
            format!("<invalid host>:{port}")
        }
        _ => target.to_string(),
    }
}

fn network_label(network: Network) -> &'static str {
    match network {
        Network::Tcp => "TCP",
        Network::Udp => "UDP",
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_rate: u64,
    pub download_rate: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_lock_id: Option<String>,
    #[serde(default)]
    pub policy_generation: u64,
    pub id: String,
    pub network: String,
    pub inbound: String,
    pub source: String,
    pub host: String,
    pub port: u16,
    pub outbound: String,
    pub rule: String,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Default)]
#[repr(align(64))]
struct Traffic {
    upload: AtomicU64,
    download: AtomicU64,
}

struct ActiveConn {
    identity: Option<crate::process::Identity>,
    _lease: Option<Arc<dyn Send + Sync>>,
    snapshot: ConnectionSnapshot,
    traffic: Traffic,
    outbound_traffic: Arc<Traffic>,
    cancellation: CancellationToken,
}

#[derive(Clone, Copy)]
pub(crate) enum UdpQueue {
    SocksUpload,
    #[cfg(feature = "tun")]
    TunUpload,
    #[cfg(feature = "tun")]
    TunDownload,
}

impl UdpQueue {
    const COUNT: usize = if cfg!(feature = "tun") { 3 } else { 1 };
}

#[derive(Default)]
struct QueueDrops {
    total: AtomicU64,
    next_warning_ms: AtomicU64,
}

pub struct Telemetry {
    pub(crate) generation: Arc<AtomicU64>,
    pub(crate) stats: Arc<crate::app_lock::Stats>,
    total: Traffic,
    rate: Traffic,
    active: RwLock<HashMap<String, Arc<ActiveConn>>>,
    outbounds: RwLock<HashMap<String, Arc<Traffic>>>,
    activity: Arc<Notify>,
    external_activity: Notify,
    pub(crate) logs: broadcast::Sender<CoreLog>,
    startup_logs: Mutex<Option<broadcast::Receiver<CoreLog>>>,
    started: Instant,
    udp_drops: [QueueDrops; UdpQueue::COUNT],
    inbound_rejected: QueueDrops,
    tun_ingress_drops: QueueDrops,
    tun_egress_drops: QueueDrops,
}

impl Default for Telemetry {
    fn default() -> Self {
        let (logs, startup_logs) = broadcast::channel(512);
        Self {
            generation: Default::default(),
            stats: Default::default(),
            total: Traffic::default(),
            rate: Traffic::default(),
            active: RwLock::default(),
            outbounds: RwLock::default(),
            activity: Arc::new(Notify::new()),
            external_activity: Notify::new(),
            logs,
            startup_logs: Mutex::new(Some(startup_logs)),
            started: Instant::now(),
            udp_drops: Default::default(),
            inbound_rejected: Default::default(),
            tun_ingress_drops: Default::default(),
            tun_egress_drops: Default::default(),
        }
    }
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn subscribe_logs(&self) -> broadcast::Receiver<CoreLog> {
        self.startup_logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_else(|| self.logs.subscribe())
    }

    pub(crate) fn log(&self, level: &'static str, message: std::fmt::Arguments<'_>) {
        emit_log(&self.logs, level, message);
    }

    pub(crate) fn record_udp_drop(&self, queue: UdpQueue) {
        let name = match queue {
            UdpQueue::SocksUpload => "SOCKS5 upload",
            #[cfg(feature = "tun")]
            UdpQueue::TunUpload => "TUN upload",
            #[cfg(feature = "tun")]
            UdpQueue::TunDownload => "TUN download",
        };
        self.record_drop(
            &self.udp_drops[queue as usize],
            format_args!("[UDP] {name} queue full"),
            1,
        );
    }

    pub(crate) fn record_inbound_rejected(&self) {
        self.record_drop(
            &self.inbound_rejected,
            format_args!("[TCP] inbound connection limit reached"),
            1,
        );
    }

    #[cfg(feature = "tun")]
    pub(crate) fn record_tun_ingress_drop(&self) {
        self.record_drop(
            &self.tun_ingress_drops,
            format_args!("[TUN] incoming packet queue full"),
            1,
        );
    }

    #[cfg(feature = "tun")]
    pub(crate) fn record_tun_egress_drop(&self, reason: &str, count: u64) {
        self.record_drop(
            &self.tun_egress_drops,
            format_args!("[TUN] {reason}"),
            count,
        );
    }

    pub fn drop_metrics(&self) -> (u64, u64, u64, u64) {
        (
            self.inbound_rejected.total.load(Relaxed),
            self.tun_ingress_drops.total.load(Relaxed),
            self.tun_egress_drops.total.load(Relaxed),
            crate::outbound::quic_udp_queue_drops(),
        )
    }

    fn record_drop(&self, drops: &QueueDrops, reason: std::fmt::Arguments<'_>, count: u64) {
        let total = drops.total.fetch_add(count, Relaxed) + count;
        let now = self.started.elapsed().as_millis() as u64;
        let next = drops.next_warning_ms.load(Relaxed);
        if now >= next
            && self.logs.receiver_count() != 0
            && drops
                .next_warning_ms
                .compare_exchange(next, now + 5_000, Relaxed, Relaxed)
                .is_ok()
        {
            self.log("warning", format_args!("{reason}; {total} dropped total"));
        }
    }

    pub(crate) fn log_route(
        &self,
        meta: &SessionMeta,
        route: &RouteDecision,
        domain: Option<&str>,
    ) {
        if self.logs.receiver_count() == 0 {
            return;
        }
        let target = match domain {
            Some(domain) if meta.target.ip().is_some() => {
                format!("{domain}:{}", meta.target.port())
            }
            _ => log_target(&meta.target),
        };
        self.log(
            "info",
            format_args!(
                "[{}] {} --> {} match {} using {}",
                network_label(meta.network),
                meta.source,
                target,
                route.rule,
                route.target.escape_debug(),
            ),
        );
    }

    pub(crate) fn log_dial(
        &self,
        network: Network,
        outbound: &str,
        target: &TargetAddr,
        error: &crate::CoreError,
    ) {
        if self.logs.receiver_count() != 0 {
            self.log(
                "warning",
                format_args!(
                    "[{}] dial {} ({}) failed: {}",
                    network_label(network),
                    outbound.escape_debug(),
                    log_target(target),
                    error_kind(error),
                ),
            );
        }
    }

    pub fn outbound_traffic_snapshot(&self) -> HashMap<String, (u64, u64)> {
        self.outbounds
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(tag, traffic)| {
                (
                    tag.clone(),
                    (traffic.upload.load(Relaxed), traffic.download.load(Relaxed)),
                )
            })
            .collect()
    }

    pub fn traffic_snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            upload_total: self.total.upload.load(Relaxed),
            download_total: self.total.download.load(Relaxed),
            upload_rate: self.rate.upload.load(Relaxed),
            download_rate: self.rate.download.load(Relaxed),
        }
    }

    pub fn active_connection_count(&self) -> usize {
        self.active.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub async fn wait_for_activity(&self) {
        self.external_activity.notified().await;
    }

    pub fn connections_snapshot(&self) -> Vec<ConnectionSnapshot> {
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        active
            .values()
            .map(|conn| {
                let mut snapshot = conn.snapshot.clone();
                snapshot.upload = conn.traffic.upload.load(Relaxed);
                snapshot.download = conn.traffic.download.load(Relaxed);
                snapshot
            })
            .collect()
    }

    // Publish the generation and select old flows under the same lock used
    // for registration. Late arrivals from a previous snapshot self-cancel.
    pub(crate) fn invalidate(
        &self,
        generation: Option<u64>,
        mut matches: impl FnMut(&ConnectionSnapshot, Option<&crate::process::Identity>) -> bool,
    ) -> (usize, Vec<String>) {
        let active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = generation {
            self.generation
                .store(n, std::sync::atomic::Ordering::Release);
        }
        let mut ids = Vec::new();
        let mut cancelled = 0;
        for (id, c) in active.iter() {
            if matches(&c.snapshot, c.identity.as_ref()) {
                ids.push(id.clone());
                if !c.cancellation.is_cancelled() {
                    c.cancellation.cancel();
                    cancelled += 1;
                }
            }
        }
        (cancelled, ids)
    }

    pub(crate) async fn wait_closed(
        &self,
        (cancelled, ids): (usize, Vec<String>),
    ) -> crate::CloseConnectionsResult {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = {
                let active = self.active.read().unwrap_or_else(|e| e.into_inner());
                ids.iter().filter(|id| active.contains_key(*id)).count()
            };
            if remaining == 0 || Instant::now() >= until {
                return crate::CloseConnectionsResult {
                    matched: ids.len(),
                    cancelled,
                    remaining,
                };
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    pub fn close_connection(&self, id: &str) -> bool {
        if let Some(conn) = self
            .active
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
        {
            conn.cancellation.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) -> usize {
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        let count = active.len();
        for (_, conn) in active.drain() {
            conn.cancellation.cancel();
        }
        count
    }

    pub fn register(self: &Arc<Self>, meta: &SessionMeta, route: RouteDecision) -> Connection {
        self.register_routed(
            meta,
            route,
            crate::app_lock::Context {
                generation: self.policy_generation(),
                ..Default::default()
            },
        )
    }

    pub(crate) fn policy_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn register_routed(
        self: &Arc<Self>,
        meta: &SessionMeta,
        route: RouteDecision,
        context: crate::app_lock::Context,
    ) -> Connection {
        let inbound = match meta.inbound {
            InboundKind::Socks5 => "SOCKS5",
            InboundKind::Http => "HTTP",
            InboundKind::Mixed => "MIXED",
        };
        self.register_inbound(meta, route, inbound, context)
    }

    pub(crate) fn register_inbound(
        self: &Arc<Self>,
        meta: &SessionMeta,
        route: RouteDecision,
        inbound: &str,
        context: crate::app_lock::Context,
    ) -> Connection {
        let outbound_traffic = self
            .outbounds
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&route.target)
            .cloned();
        let outbound_traffic = outbound_traffic.unwrap_or_else(|| {
            self.outbounds
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .entry(route.target.clone())
                .or_default()
                .clone()
        });
        let process = context.identity.as_ref().filter(|_| context.visible);
        let conn = Arc::new(ActiveConn {
            snapshot: ConnectionSnapshot {
                process_id: process.map(|i| i.pid),
                process_path: process.map(|i| i.path.clone()),
                process_name: process
                    .and_then(|i| i.path.rsplit(['\\', '/']).next().map(str::to_owned)),
                policy_generation: context.generation,
                app_lock_id: context.lock_id,
                id: meta.id.clone(),
                network: match meta.network {
                    Network::Tcp => "tcp",
                    Network::Udp => "udp",
                }
                .into(),
                inbound: inbound.into(),
                source: meta.source.to_string(),
                host: meta.target.host(),
                port: meta.target.port(),
                outbound: route.target,
                rule: route.rule,
                rule_payload: route.payload,
                upload: 0,
                download: 0,
                start: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            },
            traffic: Traffic::default(),
            outbound_traffic,
            identity: context.identity,
            _lease: context._lease,
            cancellation: context.cancellation,
        });
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if context.generation != self.policy_generation() {
            conn.cancellation.cancel();
        }
        if let Some(previous) = active.insert(meta.id.clone(), conn.clone()) {
            previous.cancellation.cancel();
        }
        drop(active);
        self.activity.notify_one();
        self.external_activity.notify_one();
        Connection {
            telemetry: self.clone(),
            conn,
        }
    }

    pub(crate) async fn sample_rates(&self, stop: &CancellationToken) {
        let period = Duration::from_secs(1);
        let mut last = Instant::now();
        let mut upload = 0;
        let mut download = 0;
        loop {
            if self.rate.upload.load(Relaxed) == 0
                && self.rate.download.load(Relaxed) == 0
                && self
                    .active
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty()
                && self.total.upload.load(Relaxed) == upload
                && self.total.download.load(Relaxed) == download
            {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = self.activity.notified() => last = Instant::now(),
                }
                continue;
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                _ = sleep_until(last + period) => {
                    let now = Instant::now();
                    let elapsed = now.duration_since(last).as_secs_f64();
                    let current_upload = self.total.upload.load(Relaxed);
                    let current_download = self.total.download.load(Relaxed);
                    self.rate.upload.store((current_upload.wrapping_sub(upload) as f64 / elapsed).round() as u64, Relaxed);
                    self.rate.download.store((current_download.wrapping_sub(download) as f64 / elapsed).round() as u64, Relaxed);
                    (last, upload, download) = (now, current_upload, current_download);
                }
            }
        }
        self.rate.upload.store(0, Relaxed);
        self.rate.download.store(0, Relaxed);
    }
}

pub struct Connection {
    telemetry: Arc<Telemetry>,
    conn: Arc<ActiveConn>,
}

impl Connection {
    #[cfg(feature = "tun")]
    pub(crate) fn record_udp_drop(&self, queue: UdpQueue) {
        self.telemetry.record_udp_drop(queue);
    }

    pub(crate) fn record_upload(&self, bytes: usize) {
        record(
            &self.telemetry.activity,
            &self.telemetry.external_activity,
            &self.telemetry.total.upload,
            &self.conn.traffic.upload,
            &self.conn.outbound_traffic.upload,
            bytes,
        );
    }

    pub(crate) fn record_download(&self, bytes: usize) {
        record(
            &self.telemetry.activity,
            &self.telemetry.external_activity,
            &self.telemetry.total.download,
            &self.conn.traffic.download,
            &self.conn.outbound_traffic.download,
            bytes,
        );
    }

    pub fn cancellation(&self) -> &CancellationToken {
        &self.conn.cancellation
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.conn.cancellation.cancel();
        let id = &self.conn.snapshot.id;
        let mut active = self
            .telemetry
            .active
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if active
            .get(id)
            .is_some_and(|conn| Arc::ptr_eq(conn, &self.conn))
        {
            active.remove(id);
        }
    }
}

/// Wraps the outbound side. Reads are downloads and writes are uploads.
pub struct CountingStream {
    stream: BoxedStream,
    telemetry: Arc<Telemetry>,
    conn: Arc<ActiveConn>,
    upload: usize,
    download: usize,
}

impl CountingStream {
    pub fn new(stream: BoxedStream, connection: &Connection) -> Self {
        Self {
            stream,
            telemetry: connection.telemetry.clone(),
            conn: connection.conn.clone(),
            upload: 0,
            download: 0,
        }
    }
    fn flush_upload(&mut self) {
        record(
            &self.telemetry.activity,
            &self.telemetry.external_activity,
            &self.telemetry.total.upload,
            &self.conn.traffic.upload,
            &self.conn.outbound_traffic.upload,
            std::mem::take(&mut self.upload),
        );
    }

    fn flush_download(&mut self) {
        record(
            &self.telemetry.activity,
            &self.telemetry.external_activity,
            &self.telemetry.total.download,
            &self.conn.traffic.download,
            &self.conn.outbound_traffic.download,
            std::mem::take(&mut self.download),
        );
    }

    fn count_write(&mut self, result: &Poll<IoResult<usize>>) {
        match result {
            Poll::Ready(Ok(written)) if *written != 0 => {
                self.upload += written;
                if self.upload >= TRAFFIC_BATCH {
                    self.flush_upload();
                }
            }
            _ => self.flush_upload(),
        }
    }
}

const TRAFFIC_BATCH: usize = 256 * 1024;

impl Drop for CountingStream {
    fn drop(&mut self) {
        self.flush_upload();
        self.flush_download();
    }
}

fn record(
    activity: &Notify,
    external_activity: &Notify,
    total: &AtomicU64,
    connection: &AtomicU64,
    outbound: &AtomicU64,
    bytes: usize,
) {
    if bytes != 0 {
        total.fetch_add(bytes as u64, Relaxed);
        connection.fetch_add(bytes as u64, Relaxed);
        outbound.fetch_add(bytes as u64, Relaxed);
        activity.notify_one();
        external_activity.notify_one();
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        self.download += read;
        if self.download >= TRAFFIC_BATCH || read == 0 || !matches!(result, Poll::Ready(Ok(()))) {
            self.flush_download();
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<IoResult<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.count_write(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<IoResult<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.count_write(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.flush_upload();
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        self.flush_upload();
        self.flush_download();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
