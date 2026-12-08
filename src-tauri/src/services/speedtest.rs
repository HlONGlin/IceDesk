use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::Ipv4Addr,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

const PROBE_BATCH_SIZE: usize = 64;
const DOWNLOAD_LIMIT: usize = 64 * 1024 * 1024;
const REPORT_INTERVAL: Duration = Duration::from_millis(50);
const REPORT_BATCH_SIZE: usize = 128;

use futures_util::{stream, StreamExt};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::subscription::{bounded_response, client, validated_url, Channel};
use super::udp_probe;
use crate::{
    error::{Error, Result},
    mihomo::{
        config_builder,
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
        if state.pending.len() == REPORT_BATCH_SIZE {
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
        let udp_target = options
            .udp_target
            .as_ref()
            .map(|target| target.address.as_str());
        let mut batches: VecDeque<_> = nodes.chunks(PROBE_BATCH_SIZE).collect();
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

struct Probe {
    core: CoreManager,
    mapping: config_builder::TestNodes,
    _directory: ProbeDir,
}
struct ProbeDir(PathBuf);
impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
        main.prepare_assets()?;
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
            let latency_ms = target.measure(port, options.timeout).await.unwrap_or(-2);
            let result = Measurement {
                latency_ms: Some(latency_ms),
                ..Measurement::default()
            };
            report.node(id, Kind::Udp, result, Outcome::Result, true);
            return;
        }

        let channel = Channel {
            endpoint: format!("http://127.0.0.1:{port}"),
            credentials: None,
        };
        let mut reachable = true;
        if let Some(url) = &options.delay_url {
            let latency_ms = real_delay(&channel, url, options.timeout).await;
            reachable = latency_ms > 0;
            report.node(
                id,
                Kind::Delay,
                Measurement {
                    latency_ms: Some(latency_ms),
                    ..Measurement::default()
                },
                Outcome::Result,
                options.download_url.is_none() && options.ip_url.is_none(),
            );
        }

        if let Some(url) = &options.ip_url {
            let ip = if reachable {
                exit_ip(&channel, url, options.timeout).await.ok()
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
            let speed = download(&channel, url, options.timeout, |speed_mbps| {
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
            .ok();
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
}

async fn real_delay(channel: &Channel, url: &Url, timeout: Duration) -> i32 {
    let Ok(client) = client(Some(channel), true, timeout) else {
        return -2;
    };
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

async fn fetch_probe(channel: &Channel, url: &Url, timeout: Duration) -> Result<reqwest::Response> {
    client(Some(channel), true, timeout)?
        .get(url.clone())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| Error::Network)
}

async fn download(
    channel: &Channel,
    url: &Url,
    timeout: Duration,
    report: impl Fn(Option<f64>),
) -> Result<f64> {
    report(None);
    let mut response = fetch_probe(channel, url, timeout).await?;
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

async fn exit_ip(channel: &Channel, url: &Url, timeout: Duration) -> Result<String> {
    let response = fetch_probe(channel, url, timeout).await?;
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
