use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const PROBE_BATCH_SIZE: usize = 64;
const DOWNLOAD_LIMIT: usize = 64 * 1024 * 1024;
const REPORT_INTERVAL: Duration = Duration::from_millis(16);
const REPORT_BATCH_SIZE: usize = 128;
const FIRST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const RESPONSE_STATUS_LIMIT: u64 = 1024;

use futures_util::{stream, StreamExt};
use icecore::{
    BoxedStream, CoreConfig, DnsResolver, IceCoreEngine, InboundConfig, Outbound, OutboundConfig,
    OutboundRegistry, OutboundResolver, RoutingMode, TargetAddr,
};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time,
};
use tokio_rustls::{rustls, TlsConnector};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::subscription::{bounded_response, client, validated_url, Channel};
use super::udp_probe;
use crate::{
    error::{Error, Result},
    mihomo::{
        config_builder,
        icecore_adapter::server_to_outbound,
        process::{free_port, CoreManager},
    },
    models::{new_id, ServerProfile},
    storage::db::Snapshot,
};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Tcp,
    Delay,
    Udp,
    Download,
    Combined,
    ExitIp,
}

impl Kind {
    fn checks_delay(self) -> bool {
        matches!(self, Self::Delay | Self::Download | Self::Combined)
    }

    fn downloads(self) -> bool {
        matches!(self, Self::Download | Self::Combined)
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Measurement {
    pub latency_ms: Option<i32>,
    pub speed_mbps: Option<f64>,
    pub exit_ip_info: Option<String>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    Running,
    Result,
    Failed,
    Skipped,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Progress {
    task_id: String,
    operation: Kind,
    kind: Kind,
    completed: usize,
    total: usize,
    server_id: String,
    #[serde(flatten)]
    result: Measurement,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_ids: Option<Vec<String>>,
    done: bool,
    cancelled: bool,
}

pub type Results = HashMap<String, Vec<(Kind, Measurement)>>;

#[derive(Default)]
struct ReportState {
    completed: usize,
    results: Results,
    pending: Vec<Progress>,
    first_result_sent: bool,
}

struct Report<'a> {
    app: &'a AppHandle,
    task: String,
    operation: Kind,
    total: usize,
    state: Mutex<ReportState>,
}

impl Report<'_> {
    fn boundary(
        &self,
        completed: usize,
        target_ids: Option<Vec<String>>,
        cancelled: bool,
    ) -> Progress {
        Progress {
            task_id: self.task.clone(),
            operation: self.operation,
            kind: self.operation,
            completed,
            total: self.total,
            server_id: String::new(),
            result: Measurement::default(),
            outcome: Outcome::Running,
            done: target_ids.is_none(),
            target_ids,
            cancelled,
        }
    }

    fn emit(&self, progress: &[Progress]) {
        if !progress.is_empty() {
            let _ = self.app.emit_to("main", "test://progress", progress);
        }
    }

    fn flush(&self) {
        if let Ok(mut state) = self.state.lock() {
            self.emit(&state.pending);
            state.pending.clear();
        }
    }

    fn finish(&self, cancelled: bool) -> Result<Results> {
        let mut state = self.state.lock().map_err(|_| Error::Busy)?;
        let completed = state.completed;
        state
            .pending
            .push(self.boundary(completed, None, cancelled));
        self.emit(&state.pending);
        Ok(std::mem::take(&mut state.results))
    }

    fn node(&self, id: &str, kind: Kind, result: Measurement, outcome: Outcome, finished: bool) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.completed += usize::from(finished);
        let completed = state.completed;
        if !matches!(outcome, Outcome::Running) {
            state
                .results
                .entry(id.into())
                .or_default()
                .push((kind, result.clone()));
        }
        state.pending.push(Progress {
            task_id: self.task.clone(),
            operation: self.operation,
            kind,
            completed,
            total: self.total,
            server_id: id.into(),
            result,
            outcome,
            target_ids: None,
            done: false,
            cancelled: false,
        });
        let first_result = !state.first_result_sent && !matches!(outcome, Outcome::Running);
        if first_result || state.pending.len() >= REPORT_BATCH_SIZE {
            state.first_result_sent |= first_result;
            self.emit(&state.pending);
            state.pending.clear();
        }
    }
}

#[derive(Default)]
pub struct Task(Mutex<Option<CancellationToken>>);

impl Task {
    pub fn start(&self) -> Result<Token<'_>> {
        let mut task = self.0.lock().map_err(|_| Error::Busy)?;
        if task.is_some() {
            return Err(Error::Busy);
        }
        let cancel = CancellationToken::new();
        *task = Some(cancel.clone());
        Ok(Token(self, cancel))
    }
    pub fn is_running(&self) -> bool {
        self.0.lock().is_ok_and(|task| task.is_some())
    }

    pub fn cancel(&self) {
        if let Ok(task) = self.0.lock() {
            if let Some(task) = task.as_ref() {
                task.cancel();
            }
        }
    }
}

pub struct Token<'a>(&'a Task, pub CancellationToken);

impl Drop for Token<'_> {
    fn drop(&mut self) {
        if let Ok(mut task) = self.0 .0.lock() {
            *task = None;
        }
    }
}

#[derive(Default)]
pub struct TestPool(Mutex<(u64, HashMap<u64, CancellationToken>)>);

impl TestPool {
    pub fn start(&self) -> Result<TestToken<'_>> {
        let mut guard = self.0.lock().map_err(|_| Error::Busy)?;
        guard.0 = guard.0.wrapping_add(1);
        let id = guard.0;
        let cancel = CancellationToken::new();
        guard.1.insert(id, cancel.clone());
        Ok(TestToken(self, cancel, id))
    }

    pub fn is_running(&self) -> bool {
        self.0.lock().is_ok_and(|guard| !guard.1.is_empty())
    }

    pub fn cancel(&self) {
        if let Ok(guard) = self.0.lock() {
            for token in guard.1.values() {
                token.cancel();
            }
        }
    }
}

pub struct TestToken<'a>(&'a TestPool, pub CancellationToken, u64);

impl Drop for TestToken<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0 .0.lock() {
            guard.1.remove(&self.2);
        }
    }
}

async fn tcp(node: &ServerProfile, timeout: Duration) -> Measurement {
    let started = Instant::now();
    let latency = match tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect((node.address.as_str(), node.port)),
    )
    .await
    {
        Ok(Ok(_)) => started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32,
        Ok(Err(_)) => -2,
        Err(_) => -1,
    };
    Measurement {
        latency_ms: Some(latency),
        ..Measurement::default()
    }
}

struct TestOptions {
    timeout: Duration,
    delay_url: Option<Url>,
    download_url: Option<Url>,
    ip_url: Option<Url>,
    udp_target: Option<udp_probe::Target>,
}

impl TestOptions {
    fn new(snapshot: &Snapshot, kind: Kind) -> Result<Self> {
        let settings = &snapshot.desktop_settings;
        let ip_url = if matches!(kind, Kind::ExitIp) {
            Some(validated_url(&settings.ip_lookup_url, true)?)
        } else if kind.checks_delay()
            && settings
                .visible_columns
                .iter()
                .any(|column| column == "exitIp")
        {
            validated_url(&settings.ip_lookup_url, true).ok()
        } else {
            None
        };
        Ok(Self {
            timeout: Duration::from_millis(settings.speed_test_timeout_ms.clamp(200, 30000)),
            delay_url: kind
                .checks_delay()
                .then(|| validated_url(&snapshot.app_settings.test_url, true))
                .transpose()?,
            download_url: kind
                .downloads()
                .then(|| validated_url(&settings.speed_download_url, true))
                .transpose()?,
            ip_url,
            udp_target: matches!(kind, Kind::Udp)
                .then(|| udp_probe::Target::parse(&settings.udp_test_target))
                .transpose()?,
        })
    }
}

fn eligible(node: &ServerProfile, kind: Kind) -> bool {
    node.custom_raw_yaml.is_none()
        && ((!node.address.trim().is_empty() && node.port > 0)
            || (!matches!(kind, Kind::Tcp) && node.composition.is_some()))
}

pub async fn run(
    app: &AppHandle,
    snapshot: &Snapshot,
    core: &CoreManager,
    kind: Kind,
    ids: &[String],
    token: &CancellationToken,
) -> Result<(Results, Option<Error>)> {
    let by_id: HashMap<_, _> = snapshot
        .store
        .servers
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut seen = HashSet::new();
    let nodes: Vec<_> = ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .filter(|node| seen.insert(node.id.as_str()) && eligible(node, kind))
        .collect();
    if nodes.is_empty() {
        return Err(Error::NoNodes);
    }
    let options = TestOptions::new(snapshot, kind)?;
    let targets = nodes.iter().map(|node| node.id.clone()).collect();
    let concurrency = if matches!(kind, Kind::Download) {
        1
    } else {
        (snapshot.desktop_settings.speed_test_concurrency as usize).clamp(1, 32)
    };
    let report = Report {
        app,
        task: new_id(),
        operation: kind,
        total: nodes.len(),
        state: Mutex::default(),
    };
    report.emit(&[report.boundary(0, Some(targets), false)]);
    let measurements = measure_nodes(&report, nodes, options, concurrency, core, snapshot, token);
    tokio::pin!(measurements);
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + REPORT_INTERVAL,
        REPORT_INTERVAL,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result = loop {
        tokio::select! {
            result = &mut measurements => break result,
            _ = tick.tick() => report.flush(),
        }
    };
    Ok((report.finish(token.is_cancelled())?, result.err()))
}

async fn measure_nodes(
    report: &Report<'_>,
    nodes: Vec<&ServerProfile>,
    options: TestOptions,
    concurrency: usize,
    core: &CoreManager,
    snapshot: &Snapshot,
    token: &CancellationToken,
) -> Result<()> {
    let kind = report.operation;
    if matches!(kind, Kind::Tcp) {
        let timeout = options.timeout;
        let jobs: Vec<_> = nodes
            .into_iter()
            .map(|node| async move {
                let result = tcp(node, timeout).await;
                report.node(&node.id, Kind::Tcp, result, Outcome::Result, true);
            })
            .collect();
        token
            .run_until_cancelled(
                stream::iter(jobs)
                    .buffer_unordered(concurrency)
                    .collect::<()>(),
            )
            .await;
        Ok(())
    } else {
        let context = NativeProbeContext::new(crate::platform::direct_outbound_interface_index())?;
        let mut native = Vec::new();
        let mut legacy = Vec::new();
        for node in nodes {
            if let Some(outbounds) = native_outbounds(snapshot, node) {
                native.push((node, outbounds));
            } else {
                legacy.push(node);
            }
        }
        let jobs: Vec<_> = native
            .into_iter()
            .map(|(node, outbounds)| measure_native(&context, outbounds, node, &options, report))
            .collect();
        if token
            .run_until_cancelled(
                stream::iter(jobs)
                    .buffer_unordered(concurrency)
                    .collect::<()>(),
            )
            .await
            .is_none()
        {
            return Ok(());
        }
        let udp_target = options
            .udp_target
            .as_ref()
            .map(|target| target.address.as_str());
        let mut batches: VecDeque<_> = legacy.chunks(PROBE_BATCH_SIZE).collect();
        let mut status = Ok(());
        while let Some(batch) = batches.pop_front() {
            if token.is_cancelled() {
                break;
            }
            let ids: Vec<_> = batch.iter().map(|node| node.id.as_str()).collect();
            let probe = match Probe::start(core, snapshot, &ids, udp_target, token).await {
                Ok(probe) => probe,
                Err(Error::Cancelled) => break,
                Err(Error::CoreConfigRejected | Error::CoreStartFailed) if batch.len() > 1 => {
                    let (first, second) = batch.split_at(batch.len() / 2);
                    batches.push_front(second);
                    batches.push_front(first);
                    continue;
                }
                Err(Error::NoNodes | Error::CoreConfigRejected | Error::CoreStartFailed) => {
                    for node in batch {
                        failed_probe(report, kind, &node.id);
                    }
                    continue;
                }
                Err(error) => {
                    status = Err(error);
                    break;
                }
            };
            let jobs: Vec<_> = batch
                .iter()
                .map(|node| probe.measure(node, &options, report))
                .collect();
            token
                .run_until_cancelled(
                    stream::iter(jobs)
                        .buffer_unordered(concurrency)
                        .collect::<()>(),
                )
                .await;
            probe.core.stop().await;
        }
        status
    }
}

fn failed_probe(report: &Report<'_>, kind: Kind, id: &str) {
    if kind.checks_delay() || matches!(kind, Kind::Udp) {
        let metric = if matches!(kind, Kind::Udp) {
            Kind::Udp
        } else {
            Kind::Delay
        };
        report.node(
            id,
            metric,
            Measurement {
                latency_ms: Some(-2),
                ..Measurement::default()
            },
            Outcome::Failed,
            !kind.downloads(),
        );
        if !kind.downloads() {
            return;
        }
    }
    let metric = if kind.downloads() {
        Kind::Download
    } else {
        Kind::ExitIp
    };
    report.node(id, metric, Measurement::default(), Outcome::Skipped, true);
}

const NATIVE_PROBE_OUTBOUND: &str = "probe";

fn expand_native_chain<'a>(
    snapshot: &'a Snapshot,
    node: &'a ServerProfile,
    visiting: &mut HashSet<&'a str>,
    hops: &mut Vec<&'a ServerProfile>,
) -> Option<()> {
    if !visiting.insert(node.id.as_str()) {
        return None;
    }
    if let Some(comp) = &node.composition {
        if comp.kind != crate::models::ProxyCompositionKind::Chain || comp.server_ids.is_empty() {
            return None;
        }
        for id in &comp.server_ids {
            let member = snapshot.store.servers.iter().find(|entry| entry.id == *id)?;
            expand_native_chain(snapshot, member, visiting, hops)?;
        }
    } else {
        hops.push(node);
    }
    visiting.remove(node.id.as_str());
    Some(())
}

fn native_outbounds(snapshot: &Snapshot, node: &ServerProfile) -> Option<Vec<OutboundConfig>> {
    let hops = snapshot
        .store
        .subscriptions
        .iter()
        .find(|group| node.subscription_id.as_ref() == Some(&group.id))
        .map(|group| {
            (
                group.front_node_id.as_deref(),
                group.landing_node_id.as_deref(),
            )
        })
        .or_else(|| {
            snapshot
                .store
                .local_groups
                .iter()
                .find(|group| node.group_id.as_ref() == Some(&group.id))
                .map(|group| {
                    (
                        group.front_node_id.as_deref(),
                        group.landing_node_id.as_deref(),
                    )
                })
        });
    let (front, landing) = hops.unwrap_or_default();
    let front = front.filter(|id| *id != node.id);
    let landing = landing.filter(|id| *id != node.id && Some(*id) != front);
    let mut chain_profiles = Vec::with_capacity(4);
    let mut visiting = HashSet::new();
    for id in front
        .into_iter()
        .chain(std::iter::once(node.id.as_str()))
        .chain(landing)
    {
        let profile = if id == node.id {
            node
        } else {
            snapshot.store.servers.iter().find(|entry| entry.id == id)?
        };
        expand_native_chain(snapshot, profile, &mut visiting, &mut chain_profiles)?;
    }
    if chain_profiles.is_empty() {
        return None;
    }
    let last = chain_profiles.len() - 1;
    let mut outbounds = Vec::with_capacity(chain_profiles.len());
    let mut dialer = None;
    for (index, profile) in chain_profiles.into_iter().enumerate() {
        let name = if index == last {
            NATIVE_PROBE_OUTBOUND.to_owned()
        } else {
            format!("probe-{index}")
        };
        outbounds.push(server_to_outbound(profile, name.clone(), dialer)?);
        dialer = Some(name);
    }
    Some(outbounds)
}

fn report_udp(report: &Report<'_>, id: &str, delay: i32) {
    report.node(
        id,
        Kind::Udp,
        Measurement {
            latency_ms: Some(delay),
            ..Measurement::default()
        },
        Outcome::Result,
        true,
    );
}

struct NativeProbeContext {
    interface: Option<u32>,
    dns: Arc<DnsResolver>,
}

impl NativeProbeContext {
    fn physical() -> Result<Self> {
        Self::new(crate::platform::direct_outbound_interface_index())
    }

    fn new(interface: Option<u32>) -> Result<Self> {
        let dns =
            DnsResolver::from_config_with_interface(None, interface).map_err(|_| Error::Network)?;
        Ok(Self {
            interface,
            dns: Arc::new(dns),
        })
    }

    fn dialer(&self, outbounds: &[OutboundConfig]) -> Result<Arc<dyn Outbound>> {
        OutboundRegistry::from_configs_with_context(
            outbounds,
            self.interface,
            Some(self.dns.clone()),
        )
        .map_err(|_| Error::InvalidData)?
        .resolve(NATIVE_PROBE_OUTBOUND)
        .ok_or(Error::InvalidData)
    }
}

async fn measure_native(
    context: &NativeProbeContext,
    outbounds: Vec<OutboundConfig>,
    node: &ServerProfile,
    options: &TestOptions,
    report: &Report<'_>,
) {
    let Ok(outbound) = context.dialer(&outbounds) else {
        failed_probe(report, report.operation, &node.id);
        return;
    };
    if let Some(target) = &options.udp_target {
        report_udp(
            report,
            &node.id,
            measure_native_udp(&*outbound, target, options.timeout)
                .await
                .unwrap_or(-2),
        );
        return;
    }
    let mut reachable = true;
    if let Some(url) = &options.delay_url {
        let latency = direct_delay(&*outbound, url, options.timeout).await;
        reachable = latency > 0;
        report_delay(report, &node.id, options, latency);
    }
    if options.ip_url.is_none() && options.download_url.is_none() {
        return;
    }
    let probe = if reachable {
        NativeProbe::start(outbound).await.ok()
    } else {
        None
    };
    let http = probe
        .as_ref()
        .and_then(|probe| probe_http_client(probe.port, options.timeout).ok());
    measure_http_extras(http.as_ref(), &node.id, options, report, reachable).await;
    if let Some(probe) = probe {
        probe.engine.stop().await;
    }
}

struct NativeProbe {
    engine: IceCoreEngine,
    port: u16,
}

impl NativeProbe {
    async fn start(outbound: Arc<dyn Outbound>) -> icecore::Result<Self> {
        struct ProbeResolver(Arc<dyn Outbound>);
        impl OutboundResolver for ProbeResolver {
            fn resolve(&self, name: &str) -> Option<Arc<dyn Outbound>> {
                (name == NATIVE_PROBE_OUTBOUND).then(|| self.0.clone())
            }
        }
        let engine = IceCoreEngine::start_with_resolver(
            CoreConfig {
                mode: RoutingMode::Global,
                inbound: InboundConfig {
                    listen: Ipv4Addr::LOCALHOST.into(),
                    mixed_port: Some(0),
                    ..InboundConfig::default()
                },
                default_proxy: NATIVE_PROBE_OUTBOUND.into(),
                outbounds: Vec::new(),
                rules: Vec::new(),
                rule_sets: Default::default(),
                dns: None,
                tun: None,
                outbound_interface_index: None,
                app_lock: None,
                find_process: false,
            },
            Arc::new(ProbeResolver(outbound)),
        )
        .await?;
        let port = engine
            .bound_ports()
            .mixed_port
            .expect("native probe bound its mixed port");
        Ok(Self { engine, port })
    }
}

async fn measure_native_udp(
    outbound: &dyn Outbound,
    target: &udp_probe::Target,
    timeout: Duration,
) -> Result<i32> {
    let url = Url::parse(&format!("udp://{}", target.address)).map_err(|_| Error::InvalidData)?;
    let destination = probe_destination(
        url.host().ok_or(Error::InvalidData)?,
        url.port().ok_or(Error::InvalidData)?,
    );
    let probe = async {
        let upstream = outbound.dial_udp().await.map_err(|_| Error::Network)?;
        let mut reply = vec![0; usize::from(u16::MAX)];
        for _ in 0..2 {
            let request = target.request()?;
            let started = Instant::now();
            upstream
                .send_to(&request, &destination)
                .await
                .map_err(|_| Error::Network)?;
            let (length, source) = upstream
                .recv_from(&mut reply)
                .await
                .map_err(|_| Error::Network)?;
            if reply_matches(&destination, &source)
                && reply
                    .get(..length)
                    .is_some_and(|reply| target.matches(&request, reply))
            {
                return Ok(elapsed_ms(started));
            }
        }
        Ok(-2)
    };
    time::timeout(timeout.min(FIRST_RESPONSE_TIMEOUT), probe)
        .await
        .unwrap_or(Ok(-1))
}

fn reply_matches(target: &TargetAddr, source: &TargetAddr) -> bool {
    match (target, source) {
        (TargetAddr::Ip(target), TargetAddr::Ip(source)) => target == source,
        (TargetAddr::Domain(host, port), TargetAddr::Domain(other, other_port)) => {
            port == other_port && host.eq_ignore_ascii_case(other)
        }
        (TargetAddr::Domain(_, port), TargetAddr::Ip(source)) => *port == source.port(),
        _ => false,
    }
}

pub(crate) async fn native_proxy_delay(
    node: &ServerProfile,
    url: &Url,
    timeout: Duration,
) -> Result<i32> {
    let outbound =
        server_to_outbound(node, NATIVE_PROBE_OUTBOUND.into(), None).ok_or(Error::InvalidData)?;
    let context = NativeProbeContext::physical()?;
    let outbound = context.dialer(&[outbound])?;
    Ok(direct_delay(&*outbound, url, timeout).await)
}

fn probe_destination(host: url::Host<&str>, port: u16) -> TargetAddr {
    match host {
        url::Host::Domain(domain) => domain.parse::<std::net::IpAddr>().map_or_else(
            |_| TargetAddr::Domain(domain.to_owned(), port),
            |ip| TargetAddr::Ip((ip, port).into()),
        ),
        url::Host::Ipv4(ip) => TargetAddr::Ip((ip, port).into()),
        url::Host::Ipv6(ip) => TargetAddr::Ip((ip, port).into()),
    }
}

async fn direct_delay(outbound: &dyn Outbound, url: &Url, timeout: Duration) -> i32 {
    match time::timeout(
        timeout.min(FIRST_RESPONSE_TIMEOUT),
        request_delay(outbound, url, probe_tls()),
    )
    .await
    {
        Ok(Ok(ms)) => ms,
        Ok(Err(_)) => -2,
        Err(_) => -1,
    }
}

fn probe_tls() -> &'static TlsConnector {
    static TLS: OnceLock<TlsConnector> = OnceLock::new();
    TLS.get_or_init(|| {
        tls_with_roots(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    })
}

fn tls_with_roots(roots: rustls::RootCertStore) -> TlsConnector {
    TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .expect("the TLS provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

async fn read_probe_response_head<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, bool, Option<usize>)> {
    use tokio::io::AsyncBufReadExt;

    let mut line = Vec::new();
    let mut bytes_read = 0usize;
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).await?;
        bytes_read = bytes_read.saturating_add(n);
        if n == 0 || bytes_read > RESPONSE_STATUS_LIMIT as usize {
            return Err(Error::Network);
        }
        let status = line.strip_suffix(b"\r\n").ok_or(Error::Network)?;
        let (version, rest) = status.split_at_checked(9).ok_or(Error::Network)?;
        let is_http11 = match version {
            b"HTTP/1.1 " => true,
            b"HTTP/1.0 " => false,
            _ => return Err(Error::Network),
        };
        let code_bytes = rest.get(..3).ok_or(Error::Network)?;
        if rest.get(3).is_some_and(|&b| b != b' ') {
            return Err(Error::Network);
        }
        let code: u16 = std::str::from_utf8(code_bytes)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Error::Network)?;

        if (100..200).contains(&code) {
            loop {
                line.clear();
                let hn = reader.read_until(b'\n', &mut line).await?;
                bytes_read = bytes_read.saturating_add(hn);
                if hn == 0 || bytes_read > RESPONSE_STATUS_LIMIT as usize {
                    return Err(Error::Network);
                }
                if line == b"\r\n" {
                    break;
                }
            }
            continue;
        }
        if !(200..400).contains(&code) {
            return Err(Error::Network);
        }

        let mut keep_alive = is_http11;
        let mut content_length = if matches!(code, 204 | 304) {
            Some(0usize)
        } else {
            None
        };
        let mut chunked = false;
        loop {
            line.clear();
            let hn = reader.read_until(b'\n', &mut line).await?;
            bytes_read = bytes_read.saturating_add(hn);
            if hn == 0 || bytes_read > RESPONSE_STATUS_LIMIT as usize {
                return Err(Error::Network);
            }
            if line == b"\r\n" {
                break;
            }
            if let Ok(header) = std::str::from_utf8(line.trim_ascii()) {
                if let Some((name, value)) = header.split_once(':') {
                    let name = name.trim();
                    let value = value.trim();
                    if name.eq_ignore_ascii_case("connection") {
                        if value
                            .split(',')
                            .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                        {
                            keep_alive = false;
                        } else if value
                            .split(',')
                            .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
                        {
                            keep_alive = true;
                        }
                    } else if name.eq_ignore_ascii_case("content-length")
                        && !matches!(code, 204 | 304)
                    {
                        content_length = value.parse::<usize>().ok();
                    } else if name.eq_ignore_ascii_case("transfer-encoding")
                        && value.to_ascii_lowercase().contains("chunked")
                    {
                        chunked = true;
                    }
                }
            }
        }
        let body_len = if chunked { None } else { content_length };
        return Ok((code, keep_alive, body_len));
    }
}

async fn request_delay(outbound: &dyn Outbound, url: &Url, tls: &TlsConnector) -> Result<i32> {
    const MAX_DRAIN_BODY: usize = 4096;

    let host = url.host().ok_or(Error::InvalidData)?;
    let port = url.port_or_known_default().ok_or(Error::InvalidData)?;
    let authority = url
        .port()
        .map_or_else(|| host.to_string(), |port| format!("{host}:{port}"));
    let target = probe_destination(host.clone(), port);
    let stream = outbound
        .dial_tcp(&target)
        .await
        .map_err(|_| Error::Network)?;
    let stream: BoxedStream = match url.scheme() {
        "http" => stream,
        "https" => {
            let name = match host {
                url::Host::Domain(host) => rustls::pki_types::ServerName::try_from(host.to_owned())
                    .map_err(|_| Error::InvalidData)?,
                url::Host::Ipv4(ip) => std::net::IpAddr::from(ip).into(),
                url::Host::Ipv6(ip) => std::net::IpAddr::from(ip).into(),
            };
            Box::new(tls.connect(name, stream).await?)
        }
        _ => return Err(Error::InvalidData),
    };
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }

    let mut reader = tokio::io::BufReader::new(stream);
    let req1 = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n");
    let first_started = Instant::now();
    reader.get_mut().write_all(req1.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let (_, keep_alive, body_len) = read_probe_response_head(&mut reader).await?;
    let first_ms = elapsed_ms(first_started);

    // Measure steady-state 1-RTT real delay on the warmed keep-alive tunnel (matching v2rayN),
    // seamlessly falling back to first_ms if the server closes the connection or streams a large body.
    if keep_alive {
        if let Some(len) = body_len.filter(|&len| len <= MAX_DRAIN_BODY) {
            let drained = if len > 0 {
                let mut sink = vec![0u8; len];
                reader.read_exact(&mut sink).await.is_ok()
            } else {
                true
            };
            if drained {
                let req2 =
                    format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
                let second_started = Instant::now();
                if reader.get_mut().write_all(req2.as_bytes()).await.is_ok()
                    && reader.get_mut().flush().await.is_ok()
                    && read_probe_response_head(&mut reader).await.is_ok()
                {
                    return Ok(elapsed_ms(second_started));
                }
            }
        }
    }

    Ok(first_ms)
}

fn elapsed_ms(started: Instant) -> i32 {
    started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32
}

fn probe_http_client(port: u16, timeout: Duration) -> Result<reqwest::Client> {
    client(
        Some(&Channel {
            endpoint: format!("http://127.0.0.1:{port}"),
            credentials: None,
        }),
        true,
        timeout,
    )
}

struct Probe {
    core: CoreManager,
    mapping: config_builder::TestNodes,
    _directory: ProbeDir,
}
struct ProbeDir(PathBuf);
impl Drop for ProbeDir {
    fn drop(&mut self) {
        let dir = std::mem::take(&mut self.0);
        if dir.as_os_str().is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _ = std::fs::remove_dir_all(dir);
            });
        } else {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Probe {
    async fn start(
        main: &CoreManager,
        snapshot: &Snapshot,
        ids: &[&str],
        udp_target: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let executable = main
            .executable(snapshot.desktop_settings.core_path.as_deref())
            .ok_or(Error::CoreMissing)?;
        let root = main.directory().join(format!("probe-{}", new_id()));
        let directory = ProbeDir(root.clone());
        let core = CoreManager::new(root, main.directory().to_owned())?;
        let mut ports = HashSet::new();
        let mut assigned = Vec::with_capacity(ids.len());
        let reserve_port = || -> Result<u16> {
            if udp_target.is_some() {
                Ok(std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
                    .local_addr()?
                    .port())
            } else {
                free_port()
            }
        };
        for id in ids {
            let mut port = reserve_port()?;
            while !ports.insert(port) {
                port = reserve_port()?;
            }
            assigned.push((*id, port));
        }
        let outbound_interface = if main.is_tun_active().await {
            crate::platform::direct_outbound_interface()
        } else {
            None
        };
        let (config, mapping) = config_builder::test_config(
            snapshot,
            &assigned,
            udp_target,
            outbound_interface.as_deref(),
        )?;
        tokio::select! {
            _ = cancel.cancelled() => return Err(Error::Cancelled),
            result = core.start_test(executable, config) => result?,
        }
        Ok(Self {
            core,
            mapping,
            _directory: directory,
        })
    }

    async fn measure(&self, node: &ServerProfile, options: &TestOptions, report: &Report<'_>) {
        let id = &node.id;
        let operation = report.operation;
        let Some(&port) = self.mapping.get(id) else {
            failed_probe(report, operation, id);
            return;
        };
        if let Some(target) = &options.udp_target {
            let delay = target.measure(port, options.timeout).await.unwrap_or(-2);
            report_udp(report, id, delay);
        } else {
            measure_port(port, node, options, report).await;
        }
    }
}

async fn measure_port(port: u16, node: &ServerProfile, options: &TestOptions, report: &Report<'_>) {
    let id = &node.id;
    let http = probe_http_client(port, options.timeout).ok();
    let mut reachable = true;
    if let Some(url) = &options.delay_url {
        let latency_ms = match &http {
            Some(http) => real_delay_with_client(http, url, options.timeout).await,
            None => -2,
        };
        reachable = latency_ms > 0;
        report_delay(report, id, options, latency_ms);
    }
    measure_http_extras(http.as_ref(), id, options, report, reachable).await;
}

fn report_delay(report: &Report<'_>, id: &str, options: &TestOptions, latency: i32) {
    report.node(
        id,
        Kind::Delay,
        Measurement {
            latency_ms: Some(latency),
            ..Measurement::default()
        },
        Outcome::Result,
        options.download_url.is_none() && options.ip_url.is_none(),
    );
}

async fn measure_http_extras(
    http: Option<&reqwest::Client>,
    id: &str,
    options: &TestOptions,
    report: &Report<'_>,
    reachable: bool,
) {
    if let Some(url) = &options.ip_url {
        let ip = if reachable {
            match http {
                Some(http) => exit_ip_with_client(http, url).await.ok(),
                None => None,
            }
        } else {
            None
        };
        let outcome = if !reachable {
            Outcome::Skipped
        } else if ip.is_some() {
            Outcome::Result
        } else {
            Outcome::Failed
        };
        report.node(
            id,
            Kind::ExitIp,
            Measurement {
                exit_ip_info: ip,
                ..Measurement::default()
            },
            outcome,
            options.download_url.is_none(),
        );
    }
    if let Some(url) = &options.download_url {
        if !reachable {
            report.node(
                id,
                Kind::Download,
                Measurement::default(),
                Outcome::Skipped,
                true,
            );
            return;
        }
        let speed = match http {
            Some(http) => download_with_client(http, url, |speed_mbps| {
                report.node(
                    id,
                    Kind::Download,
                    Measurement {
                        speed_mbps,
                        ..Measurement::default()
                    },
                    Outcome::Running,
                    false,
                );
            })
            .await
            .ok(),
            None => None,
        };
        let outcome = if speed.is_some() {
            Outcome::Result
        } else {
            Outcome::Failed
        };
        report.node(
            id,
            Kind::Download,
            Measurement {
                speed_mbps: speed,
                ..Measurement::default()
            },
            outcome,
            true,
        );
    }
}

async fn real_delay_with_client(client: &reqwest::Client, url: &Url, timeout: Duration) -> i32 {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut best = None::<i32>;
    let mut failure = -2;
    for attempt in 0..2 {
        let started = Instant::now();
        let request = async {
            let response = client
                .get(url.clone())
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|error| if error.is_timeout() { -1 } else { -2 })?;
            bounded_response(response, 1024 * 1024)
                .await
                .map_err(|_| -2)
        };
        match tokio::time::timeout_at(deadline, request).await {
            Ok(Ok(_)) => {
                let latency = started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32;
                best = Some(best.map_or(latency, |previous| previous.min(latency)));
            }
            Ok(Err(code)) => failure = code,
            Err(_) => {
                failure = -1;
                break;
            }
        }
        if attempt == 0 {
            tokio::time::sleep_until(
                (tokio::time::Instant::now() + Duration::from_millis(100)).min(deadline),
            )
            .await;
        }
    }
    best.unwrap_or(failure)
}

async fn fetch_probe_with_client(client: &reqwest::Client, url: &Url) -> Result<reqwest::Response> {
    client
        .get(url.clone())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| Error::Network)
}

async fn download_with_client(
    client: &reqwest::Client,
    url: &Url,
    report: impl Fn(Option<f64>),
) -> Result<f64> {
    report(None);
    let mut response = fetch_probe_with_client(client, url).await?;
    let start = Instant::now();
    let mut updated = start;
    let mut bytes = 0usize;
    let speed = |bytes| (bytes as f64 / start.elapsed().as_secs_f64().max(0.001)) / 1_000_000.0;
    while bytes < DOWNLOAD_LIMIT {
        match response.chunk().await {
            Ok(Some(chunk)) => bytes += chunk.len().min(DOWNLOAD_LIMIT - bytes),
            Ok(None) => break,
            Err(error) if error.is_timeout() && bytes > 0 => break,
            Err(_) => return Err(Error::Network),
        }
        if updated.elapsed() >= Duration::from_millis(500) {
            report(Some(speed(bytes)));
            updated = Instant::now();
        }
    }
    if bytes == 0 {
        return Err(Error::Network);
    }
    Ok(speed(bytes))
}

async fn exit_ip_with_client(client: &reqwest::Client, url: &Url) -> Result<String> {
    let response = fetch_probe_with_client(client, url).await?;
    let bytes = bounded_response(response, 128 * 1024).await?;
    let data: Value = serde_json::from_slice(&bytes)?;
    let ip = data["ip"]
        .as_str()
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
        .ok_or(Error::InvalidData)?;
    let country = data["country"]
        .as_str()
        .filter(|country| country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()));
    Ok(country.map_or_else(
        || ip.to_string(),
        |country| format!("{ip} · {}", country.to_ascii_uppercase()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_outbound_selection_keeps_working_with_tun_enabled() {
        use crate::models::Protocol;

        let mut snapshot = Snapshot::default();
        let node = ServerProfile {
            address: "127.0.0.1".into(),
            port: 1080,
            protocol: Protocol::Socks,
            ..ServerProfile::default()
        };
        let without_tun = native_outbounds(&snapshot, &node).unwrap();
        snapshot.desktop_settings.tun_enabled = true;
        let with_tun = native_outbounds(&snapshot, &node).unwrap();
        assert_eq!(without_tun[0].name(), with_tun[0].name());
        let context = NativeProbeContext::new(Some(42)).unwrap();
        assert_eq!(context.dialer(&with_tun).unwrap().kind(), "SOCKS5");
        let unsupported = ServerProfile {
            protocol: Protocol::Http,
            address: String::new(),
            ..node
        };
        assert!(native_outbounds(&snapshot, &unsupported).is_none());
    }

    #[tokio::test]
    async fn native_http_probe_measures_a_supported_node_without_mihomo() {
        use tokio::net::TcpListener;

        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let node = ServerProfile {
            protocol: crate::models::Protocol::Http,
            address: Ipv4Addr::LOCALHOST.to_string(),
            port: upstream.local_addr().unwrap().port(),
            ..ServerProfile::default()
        };
        let responder = async {
            let (mut socket, _) = upstream.accept().await.unwrap();
            assert!(read_http_head(&mut socket)
                .await
                .starts_with(b"CONNECT origin.test:80 HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            assert!(read_http_head(&mut socket)
                .await
                .starts_with(b"GET /health?q=1 HTTP/1.1\r\n"));
            socket.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </health>\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        };
        let check = async {
            let url = Url::parse("http://origin.test/health?q=1#excluded").unwrap();
            let context = NativeProbeContext::new(None).unwrap();
            let outbound = context
                .dialer(&native_outbounds(&Snapshot::default(), &node).unwrap())
                .unwrap();
            let delay = direct_delay(&*outbound, &url, Duration::from_secs(2)).await;
            assert!(delay > 0);
        };
        time::timeout(Duration::from_secs(3), async {
            tokio::join!(responder, check);
        })
        .await
        .unwrap();
    }

    async fn read_http_head(reader: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096);
            header.push(reader.read_u8().await.unwrap());
        }
        header
    }

    #[tokio::test]
    async fn native_https_dials_the_outbound_and_verifies_the_origin_certificate() {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        fn hex(bytes: &str) -> Vec<u8> {
            bytes
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        }

        // Self-signed proxy.test certificate with a test-only Ed25519 key.
        let cert = CertificateDer::from(hex(concat!(
            "308201083081bba003020102020101300506032b657030153113301106035504",
            "030c0a70726f78792e746573743020170d3230303130313030303030305a180f",
            "32313230303130313030303030305a30153113301106035504030c0a70726f78",
            "792e74657374302a300506032b657003210079b5562e8fe654f94078b112e8a9",
            "8ba7901f853ae695bed7e0e3910bad049664a32e302c30150603551d11040e30",
            "0c820a70726f78792e7465737430130603551d25040c300a06082b0601050507",
            "0301300506032b65700341009c5acdd27c9ff81c16834b7b1ed273612d0cdb17",
            "61aea42d283c857b75b56af617c90dbc247da2b29d6e86eb7538f7f9118cf6b0",
            "1bb7fbe4649530c5a1d1d101",
        )));
        let key = PrivatePkcs8KeyDer::from(hex(concat!(
            "302e020100300506032b6570042204200102030405060708090a0b0c0d0e0f10",
            "1112131415161718191a1b1c1d1e1f20",
        )));
        let config = rustls::ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let tls = tls_with_roots(roots);
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let upstream = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let outbound = NativeProbeContext::new(None)
            .unwrap()
            .dialer(&[OutboundConfig::Http {
                name: NATIVE_PROBE_OUTBOUND.into(),
                server: "127.0.0.1".into(),
                port: upstream.local_addr().unwrap().port(),
                username: None,
                password: None,
                headers: Default::default(),
                tls: None,
                dialer_proxy: None,
            }])
            .unwrap();
        let client = async {
            let url = Url::parse("https://proxy.test/health").unwrap();
            assert!(request_delay(&*outbound, &url, &tls).await.is_ok());
            assert_eq!(
                direct_delay(&*outbound, &url, Duration::from_secs(2)).await,
                -2
            );
        };
        let fixture = async {
            for trusted in [true, false] {
                let (mut socket, _) = upstream.accept().await.unwrap();
                assert!(read_http_head(&mut socket)
                    .await
                    .starts_with(b"CONNECT proxy.test:443 HTTP/1.1\r\n"));
                socket
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let handshake = server.accept(socket).await;
                if trusted {
                    let mut stream = handshake.unwrap();
                    assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                    assert!(read_http_head(&mut stream)
                        .await
                        .starts_with(b"GET /health HTTP/1.1\r\n"));
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                } else {
                    assert!(handshake.is_err());
                }
            }
        };
        time::timeout(Duration::from_secs(4), async {
            tokio::join!(client, fixture);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_a_stalled_native_probe_closes_the_connection() {
        let origin = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/health", origin.local_addr().unwrap())).unwrap();
        let outbound = NativeProbeContext::new(None)
            .unwrap()
            .dialer(&[OutboundConfig::Direct {
                name: NATIVE_PROBE_OUTBOUND.into(),
            }])
            .unwrap();
        let stop = CancellationToken::new();
        let probe =
            stop.run_until_cancelled(direct_delay(&*outbound, &url, Duration::from_secs(3)));
        let fixture = async {
            let (mut stream, _) = origin.accept().await.unwrap();
            assert!(read_http_head(&mut stream)
                .await
                .starts_with(b"GET /health HTTP/1.1\r\n"));
            stop.cancel();
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        };
        let (result, ()) = time::timeout(Duration::from_secs(1), async {
            tokio::join!(probe, fixture)
        })
        .await
        .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn native_udp_probe_validates_dns_through_direct_outbound() {
        let fixture = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target =
            udp_probe::Target::parse(&format!("dns:{}", fixture.local_addr().unwrap())).unwrap();
        let probe = NativeProbeContext::new(None)
            .unwrap()
            .dialer(&[OutboundConfig::Direct {
                name: NATIVE_PROBE_OUTBOUND.into(),
            }])
            .unwrap();
        let responder = async {
            let mut request = [0; 512];
            for valid in [false, true] {
                let (n, peer) = fixture.recv_from(&mut request).await.unwrap();
                request[2] = 0x81;
                request[7] = 1;
                if !valid {
                    request[0] ^= 1;
                }
                let answer = b"\xc0\x0c\0\x01\0\x01\0\0\x01\x2c\0\x04\xc0\0\x02\x01";
                request[n..n + answer.len()].copy_from_slice(answer);
                fixture
                    .send_to(&request[..n + answer.len()], peer)
                    .await
                    .unwrap();
            }
        };
        let measure = async {
            assert!(
                measure_native_udp(&*probe, &target, Duration::from_secs(2))
                    .await
                    .unwrap()
                    > 0
            );
        };
        time::timeout(Duration::from_secs(3), async {
            tokio::join!(responder, measure);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_probe_requires_a_matching_dns_response() {
        let fixture = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = fixture.local_addr().unwrap().port();
        let responder = async {
            let mut request = [0; 512];
            for valid in [true, true, false, false] {
                let (n, source) = fixture.recv_from(&mut request).await.unwrap();
                assert_eq!(&request[12..n], b"\x07example\x03com\0\0\x01\0\x01");
                request[2] = 0x81;
                request[7] = 1;
                if !valid {
                    request[0] ^= 1;
                }
                let answer = b"\xc0\x0c\0\x01\0\x01\0\0\x01\x2c\0\x04\xc0\0\x02\x01";
                request[n..n + answer.len()].copy_from_slice(answer);
                fixture
                    .send_to(&request[..n + answer.len()], source)
                    .await
                    .unwrap();
            }
        };
        let client = async {
            let timeout = Duration::from_secs(1);
            let target = udp_probe::Target::parse("dns").unwrap();
            assert!(target.measure(port, timeout).await.unwrap() > 0);
            assert_eq!(target.measure(port, timeout).await.unwrap(), -2);
        };
        tokio::join!(
            client,
            tokio::time::timeout(Duration::from_secs(3), responder)
        )
        .1
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_measures_loopback_and_reports_closed_port() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let node = ServerProfile {
            address: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            ..ServerProfile::default()
        };
        let (first, second) = tokio::join!(
            tcp(&node, Duration::from_secs(1)),
            tcp(&node, Duration::from_secs(1))
        );
        assert!(first.latency_ms.unwrap() > 0 && second.latency_ms.unwrap() > 0);
        drop(listener);
        assert!(matches!(
            tcp(&node, Duration::from_secs(1)).await.latency_ms,
            Some(-1 | -2)
        ));
    }
}
