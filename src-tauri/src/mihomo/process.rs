use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    sync::{broadcast, oneshot, watch, Mutex, Notify, RwLock},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Error, Result},
    models::{new_id, LogLevel, SystemProxyMode},
    storage::db::Snapshot,
};

use super::{
    api::{Controller, TUN_APPLY_TIMEOUT},
    config_builder,
    streams::{self, Redactor, StreamEvent, StreamMode},
};

pub const ASSETS: &[&str] = &["geoip.dat", "geosite.dat", "country.mmdb", "wintun.dll"];
pub const CORE: &str = if cfg!(windows) {
    "mihomo.exe"
} else {
    "mihomo"
};

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub running: bool,
    pub core_ready: bool,
    pub core_version: Option<String>,
    pub active_server_id: Option<String>,
    pub active_server_name: Option<String>,
    pub system_proxy_mode: SystemProxyMode,
    pub tun_enabled: bool,
    pub controller_port: Option<u16>,
    pub last_error: Option<String>,
}

pub struct CoreManager {
    directory: PathBuf,
    assets: PathBuf,
    state: Mutex<CoreState>,
    events: broadcast::Sender<StreamEvent>,
    stream_mode: watch::Sender<StreamMode>,
    core_exit: Arc<Notify>,
    traffic: std::sync::RwLock<Option<TrafficContext>>,
}

#[derive(Clone)]
pub struct TrafficContext {
    pub port: u16,
    pub active_id: Option<String>,
    pub owners: Arc<config_builder::ProxyOwners>,
}

#[derive(Default)]
struct CoreState {
    active: Option<Active>,
    status: RuntimeStatus,
}

impl CoreState {
    async fn stop(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.cancel.cancel();
            if self.status.tun_enabled && matches!(active.child.try_wait(), Ok(None)) {
                // Let Mihomo remove routes and close Wintun before terminating the process.
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    active.controller.patch_tun(false),
                )
                .await;
            }
            stop_child(&mut active.child).await;
        }
        self.status.running = false;
        self.status.tun_enabled = false;
        self.status.controller_port = None;
    }
}

struct Active {
    child: Child,
    #[cfg(windows)]
    _job: Job,
    executable: PathBuf,
    config: ConfigFile,
    controller: Controller,
    port: u16,
    secret: Arc<str>,
    cancel: CancellationToken,
    redactor: Arc<RwLock<Redactor>>,
    inbound_ports: HashSet<u16>,
    managed_geo: bool,
    selector_targets: HashMap<String, String>,
    live_selection: Option<String>,
}

impl Active {
    async fn restore_config(&self, uses_tun: bool) -> Result<()> {
        self.controller.reload(&self.config.0, uses_tun).await?;
        if let Some(name) = &self.live_selection {
            self.controller.select_proxy("PROXY", name).await?;
        }
        Ok(())
    }
}

struct ConfigFile(PathBuf);

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl CoreManager {
    pub fn new(directory: PathBuf, assets: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&directory)?;
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("runtime-config-")
                && name.ends_with(".yaml")
                && entry.file_type()?.is_file()
            {
                std::fs::remove_file(entry.path())?;
            }
        }
        let (events, _) = broadcast::channel(128);
        let (stream_mode, _) = watch::channel(StreamMode::default());
        Ok(Self {
            directory,
            assets,
            events,
            state: Mutex::default(),
            stream_mode,
            core_exit: Arc::new(Notify::new()),
            traffic: std::sync::RwLock::default(),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn subscribe(&self) -> broadcast::Receiver<StreamEvent> {
        self.events.subscribe()
    }

    pub fn log(&self, level: &str, message: String) {
        let _ = self.events.send(StreamEvent::Log(vec![streams::log_entry(
            level, "app", message,
        )]));
    }

    pub fn set_connections_visible(&self, visible: bool) {
        self.stream_mode.send_if_modified(|mode| {
            if mode.show_connections == visible {
                return false;
            }
            mode.show_connections = visible;
            true
        });
    }

    pub fn set_ui_visible(&self, visible: bool) {
        self.stream_mode.send_if_modified(|mode| {
            let next_connections = if visible { mode.show_connections } else { false };
            if mode.ui_visible == visible && mode.show_connections == next_connections {
                return false;
            }
            mode.ui_visible = visible;
            mode.show_connections = next_connections;
            true
        });
    }

    pub fn set_stream_settings(&self, track_traffic: bool, log_level: LogLevel) {
        self.stream_mode.send_if_modified(|mode| {
            if mode.track_traffic == track_traffic && mode.log_level == log_level {
                return false;
            }
            mode.track_traffic = track_traffic;
            mode.log_level = log_level;
            true
        });
    }

    pub fn core_exit(&self) -> Arc<Notify> {
        self.core_exit.clone()
    }

    pub fn has_executable(&self, configured: Option<&str>) -> bool {
        if let Some(configured) = configured.filter(|value| !value.trim().is_empty()) {
            return Path::new(configured).is_file();
        }
        self.directory.join(CORE).is_file() || self.assets.join(CORE).is_file()
    }

    pub fn executable(&self, configured: Option<&str>) -> Option<PathBuf> {
        if let Some(configured) = configured.filter(|value| !value.trim().is_empty()) {
            let path = PathBuf::from(configured);
            return path
                .is_file()
                .then(|| std::fs::canonicalize(path).ok())
                .flatten();
        }
        let installed = self.directory.join(CORE);
        let bundled = self.assets.join(CORE);
        [installed, bundled]
            .into_iter()
            .find(|path| path.is_file())
            .and_then(|path| std::fs::canonicalize(path).ok())
    }

    pub fn asset_present(&self, asset: &str) -> bool {
        self.directory.join(asset).is_file() || self.assets.join(asset).is_file()
    }

    pub fn asset_path(&self, asset: &str) -> Option<PathBuf> {
        [self.directory.join(asset), self.assets.join(asset)]
            .into_iter()
            .find(|path| path.is_file())
    }

    pub async fn start_test(&self, executable: PathBuf, mut config: Value) -> Result<()> {
        let mut state = self.state.lock().await;
        self.prepare_assets()?;
        let port = free_port()?;
        let secret = secret()?;
        config["external-controller"] = serde_json::json!(format!("127.0.0.1:{port}"));
        config["secret"] = serde_json::json!(&*secret);
        let file = write_config(&self.directory, &config)?;
        validate(&executable, &self.directory, &file.0).await?;
        new_active(self, &mut state, executable, file, config, port, secret).await
    }

    pub fn prepare_assets(&self) -> Result<()> {
        for asset in ASSETS {
            let from = self.assets.join(asset);
            let destination = self.directory.join(asset);
            if from.is_file() && !destination.exists() {
                std::fs::copy(from, destination)?;
            }
        }
        Ok(())
    }

    pub async fn status(&self, configured: Option<&str>) -> RuntimeStatus {
        let mut state = self.state.lock().await;
        self.refresh_status(&mut state, configured)
    }

    pub async fn is_tun_active(&self) -> bool {
        let mut state = self.state.lock().await;
        let running = state
            .active
            .as_mut()
            .is_some_and(|active| matches!(active.child.try_wait(), Ok(None)));
        running && state.status.tun_enabled
    }

    pub fn try_status(&self, configured: Option<&str>) -> Option<RuntimeStatus> {
        let mut state = self.state.try_lock().ok()?;
        Some(self.refresh_status(&mut state, configured))
    }

    pub async fn record_startup_error(&self, error: String) {
        let mut state = self.state.lock().await;
        state.status.last_error = Some(error.clone());
        self.log("error", error);
    }

    fn refresh_status(&self, state: &mut CoreState, configured: Option<&str>) -> RuntimeStatus {
        let exited = state
            .active
            .as_mut()
            .is_some_and(|active| !matches!(active.child.try_wait(), Ok(None)));
        if exited {
            state.active = None;
            state.status.running = false;
            state.status.tun_enabled = false;
            state.status.controller_port = None;
            state.status.last_error = Some("Mihomo stopped unexpectedly".into());
            self.log("error", "Mihomo stopped unexpectedly".into());
        }
        state.status.core_ready = if state.active.is_some() && configured.is_none_or(|value| value.trim().is_empty()) {
            true
        } else {
            self.has_executable(configured)
        };
        state.status.clone()
    }

    pub async fn set_system_proxy(&self, mode: SystemProxyMode) {
        self.state.lock().await.status.system_proxy_mode = mode;
    }

    pub async fn start(&self, snapshot: &Snapshot) -> Result<RuntimeStatus> {
        self.start_cancellable(snapshot, &CancellationToken::new())
            .await
    }

    pub async fn start_cancellable(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        let mut state = cancel
            .run_until_cancelled(self.state.lock())
            .await
            .ok_or(Error::Cancelled)?;
        if state
            .active
            .as_mut()
            .is_some_and(|active| !matches!(active.child.try_wait(), Ok(None)))
        {
            state.active = None;
        }
        let executable = self
            .executable(snapshot.desktop_settings.core_path.as_deref())
            .ok_or(Error::CoreMissing)?;
        self.prepare_assets()?;
        let reuse = state
            .active
            .as_ref()
            .filter(|active| active.executable == executable);
        let (port, secret) = if let Some(active) = reuse {
            (active.port, active.secret.clone())
        } else {
            (free_port()?, secret()?)
        };
        let config_builder::RuntimeConfig {
            config,
            owners,
            selector_targets,
        } = config_builder::compile(snapshot, port, &secret)?;
        let managed_geo = config["mode"] == "rule"
            && config["geodata-mode"] == true
            && config["geo-auto-update"] != true
            && config["geox-url"]
                == config_builder::geo_urls(&snapshot.desktop_settings.geo_source_mirror)
            && config["rules"].as_array().is_some_and(|rules| {
                ["GEOSITE,", "GEOIP,"].iter().all(|prefix| {
                    rules
                        .iter()
                        .any(|rule| rule.as_str().is_some_and(|rule| rule.contains(prefix)))
                })
            });
        let desired_ports = inbound_ports(&config);
        let current_ports = state.active.as_ref().map(|active| &active.inbound_ports);
        if let Some(&port) = desired_ports.iter().find(|&&candidate| {
            candidate == port
                || (!current_ports.is_some_and(|ports| ports.contains(&candidate))
                    && TcpListener::bind((
                        if snapshot.app_settings.allow_lan {
                            Ipv4Addr::UNSPECIFIED
                        } else {
                            Ipv4Addr::LOCALHOST
                        },
                        candidate,
                    ))
                    .is_err())
        }) {
            return Err(Error::ProxyPortUnavailable(port));
        }
        let new_file = write_config(&self.directory, &config)?;
        cancel
            .run_until_cancelled(validate(&executable, &self.directory, &new_file.0))
            .await
            .ok_or(Error::Cancelled)??;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        // Once configuration is applied, finish the transaction and keep the active state in sync.
        let mut reloaded = false;
        let previous_tun = state.status.tun_enabled;
        let next_tun = snapshot.desktop_settings.tun_enabled;
        if let Some(active) = state
            .active
            .as_mut()
            .filter(|active| active.executable == executable)
        {
            let uses_tun = previous_tun || next_tun;
            if active
                .controller
                .reload(&new_file.0, uses_tun)
                .await
                .is_ok()
            {
                // Mihomo can accept a configuration even if opening the TUN adapter fails.
                if uses_tun {
                    if let Err(error) = active.controller.verify_tun(next_tun).await {
                        if active.restore_config(uses_tun).await.is_err()
                            || active.controller.verify_tun(previous_tun).await.is_err()
                        {
                            state.stop().await;
                        }
                        return Err(error);
                    }
                }
                *active.redactor.write().await = Redactor::from_config(&config);
                active.config = new_file;
                active.inbound_ports = desired_ports;
                // Close connections opened under the previous node/routing rules in the background
                // so browsers and long-lived sessions immediately use the new config without blocking reload.
                let controller = active.controller.clone();
                tokio::spawn(async move {
                    let _ = controller.close_all_connections().await;
                });
                reloaded = true;
            } else {
                // A process that failed the reload probe can be restarted with the validated file.
                let port = free_port()?;
                let secret = self::secret()?;
                let config = config_builder::build(snapshot, port, &secret)?;
                let fallback_file = write_config(&self.directory, &config)?;
                state.stop().await;
                new_active(
                    self,
                    &mut state,
                    executable,
                    fallback_file,
                    config,
                    port,
                    secret,
                )
                .await?;
            }
        } else {
            state.stop().await;
            new_active(self, &mut state, executable, new_file, config, port, secret).await?;
        }
        let server = snapshot
            .store
            .selected_id
            .as_ref()
            .and_then(|id| snapshot.store.servers.iter().find(|node| &node.id == id));
        state.status.active_server_id = server.map(|node| node.id.clone());
        state.status.active_server_name = server.map(|node| node.name.clone());
        state.status.tun_enabled = next_tun;
        state.status.last_error = None;
        if let Some(active) = state.active.as_mut() {
            active.managed_geo = managed_geo;
            active.selector_targets = selector_targets;
            active.live_selection = None;
        }
        if let Some(port) = state.status.controller_port {
            if let Ok(mut traffic) = self.traffic.write() {
                *traffic = Some(TrafficContext {
                    port,
                    active_id: state.status.active_server_id.clone(),
                    owners: Arc::new(owners),
                });
            }
        }
        self.log(
            "info",
            if reloaded {
                "Mihomo configuration reloaded"
            } else {
                "Mihomo is ready"
            }
            .into(),
        );
        Ok(state.status.clone())
    }

    pub async fn switch_server(
        &self,
        id: &str,
        name: &str,
        tun_enabled: bool,
        proxy_mode: SystemProxyMode,
    ) -> Result<Option<RuntimeStatus>> {
        let mut state = self.state.lock().await;
        if state.status.tun_enabled != tun_enabled
            || (matches!(proxy_mode, SystemProxyMode::Auto | SystemProxyMode::Pac)
                && state.status.system_proxy_mode != proxy_mode)
        {
            return Ok(None);
        }
        let Some(active) = state.active.as_mut() else {
            return Ok(None);
        };
        let Some(target) = active.selector_targets.get(id) else {
            return Ok(None);
        };
        if !matches!(active.child.try_wait(), Ok(None)) {
            return Ok(None);
        }
        active.controller.select_proxy("PROXY", target).await?;
        let controller = active.controller.clone();
        tokio::spawn(async move {
            let _ = controller.select_proxy("GLOBAL", "PROXY").await;
            if controller
                .close_matching_connections(&["PROXY", "GLOBAL"])
                .await
                .is_err()
            {
                let _ = controller.close_all_connections().await;
            }
        });
        active.live_selection = Some(target.clone());
        state.status.active_server_id = Some(id.into());
        state.status.active_server_name = Some(name.into());
        state.status.last_error = None;
        if let Ok(mut traffic) = self.traffic.write() {
            if let Some(traffic) = traffic.as_mut() {
                traffic.active_id = state.status.active_server_id.clone();
            }
        }
        Ok(Some(state.status.clone()))
    }

    pub async fn set_routing_mode(&self, mode: crate::models::RoutingMode) -> Result<()> {
        let mut state = self.state.lock().await;
        let active = state.active.as_mut().ok_or(Error::CoreUnavailable)?;
        // An explicit mode change can override the routing mode in the saved configuration.
        active.selector_targets.clear();
        active
            .controller
            .change(
                reqwest::Method::PATCH,
                &["configs"],
                &[],
                Some(&serde_json::json!({"mode": config_builder::mode_text(mode)})),
            )
            .await?;
        if mode == crate::models::RoutingMode::Global {
            let _ = active.controller.select_proxy("GLOBAL", "PROXY").await;
        }
        let _ = active.controller.close_all_connections().await;
        Ok(())
    }

    pub async fn switch_tun(
        &self,
        enabled: bool,
        cancel: &CancellationToken,
    ) -> Result<Option<RuntimeStatus>> {
        let mut state = cancel
            .run_until_cancelled(self.state.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let previous = state.status.tun_enabled;
        let Some(active) = state.active.as_mut() else {
            return Ok(None);
        };
        if !matches!(active.child.try_wait(), Ok(None)) {
            state.stop().await;
            return Ok(None);
        }
        if previous == enabled {
            return Ok(Some(state.status.clone()));
        }

        // Keep the rollback file consistent with the running core after a successful PATCH.
        let file = std::fs::File::open(&active.config.0)?;
        let mut config: Value = serde_yaml_ng::from_reader(std::io::BufReader::new(file))
            .map_err(|_| Error::InvalidYaml)?;
        config["tun"]["enable"] = Value::Bool(enabled);
        let new_file = write_config(&self.directory, &config)?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let started = Instant::now();
        match active.controller.patch_tun(enabled).await {
            Ok(false) => return Ok(None),
            Err(error) => {
                // A lost response leaves the change in flight. Stop before restoring the prior mode.
                state.stop().await;
                return Err(error);
            }
            Ok(true) => {}
        }
        if let Err(error) = active.controller.verify_tun(enabled).await {
            if active.controller.verify_tun(previous).await.is_err() {
                state.stop().await;
            }
            return Err(error);
        }
        active.config = new_file;
        state.status.tun_enabled = enabled;
        state.status.last_error = None;
        self.log(
            "info",
            format!(
                "Mihomo TUN enabled={enabled} in {} ms",
                started.elapsed().as_millis()
            ),
        );
        Ok(Some(state.status.clone()))
    }

    pub async fn controller(&self) -> Result<Controller> {
        self.state
            .lock()
            .await
            .active
            .as_ref()
            .map(|active| active.controller.clone())
            .ok_or(Error::CoreUnavailable)
    }

    pub async fn geo_controller(&self) -> Option<Controller> {
        self.state
            .lock()
            .await
            .active
            .as_ref()
            .filter(|active| active.managed_geo)
            .map(|active| active.controller.clone())
    }

    pub fn traffic_context(&self, port: u16) -> Option<TrafficContext> {
        self.traffic
            .read()
            .ok()?
            .as_ref()
            .filter(|context| context.port == port)
            .cloned()
    }

    pub async fn stop(&self) -> RuntimeStatus {
        let mut state = self.state.lock().await;
        state.stop().await;
        state.status.clone()
    }
}

fn inbound_ports(config: &Value) -> HashSet<u16> {
    ["mixed-port", "port", "socks-port"]
        .into_iter()
        .map(|key| &config[key])
        .chain(
            config["listeners"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|listener| &listener["port"]),
        )
        .filter_map(Value::as_u64)
        .filter_map(|port| u16::try_from(port).ok())
        .filter(|&port| port > 0)
        .collect()
}

async fn new_active(
    manager: &CoreManager,
    state: &mut CoreState,
    executable: PathBuf,
    config_file: ConfigFile,
    config: Value,
    port: u16,
    secret: Arc<str>,
) -> Result<()> {
    state.status.running = false;
    state.status.tun_enabled = false;
    state.status.controller_port = None;
    let controller = Controller::new(port, secret.clone())?;
    let mut command = command(&executable, &manager.directory, &config_file.0);
    if config["tun"]["enable"] == true {
        command.stdout(Stdio::piped());
    }
    let mut child = command.spawn()?;
    #[cfg(windows)]
    let job = Job::attach(&child)?;
    let redactor = Arc::new(RwLock::new(Redactor::from_config(&config)));
    let tun_failure = child.stdout.take().map(|stdout| {
        let (sender, receiver) = oneshot::channel();
        let mut sender = Some(sender);
        let redactor = redactor.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                // Startup errors can occur before the logs WebSocket is connected.
                if line.contains("level=error") && line.contains("msg=\"Start TUN listening error:")
                {
                    if let Some(sender) = sender.take() {
                        let _ = sender.send(redactor.read().await.redact(&line));
                    }
                }
            }
        });
        receiver
    });
    let ready = tokio::time::timeout(Duration::from_secs(12), async {
        let mut backoff = Duration::from_millis(15);
        loop {
            if !matches!(child.try_wait(), Ok(None)) {
                return Err(Error::CoreStartFailed);
            }
            if let Ok(version) = controller.version().await {
                return Ok(version);
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_millis(100));
        }
    })
    .await;
    let version = match ready {
        Ok(Ok(version)) => version,
        _ => {
            stop_child(&mut child).await;
            return Err(Error::CoreStartFailed);
        }
    };
    if let Some(tun_failure) = tun_failure {
        let started = Instant::now();
        let result = tokio::select! {
            result = wait_for_tun(&controller) => result,
            _ = child.wait() => Err(Error::CoreStartFailed),
            failure = async {
                match tun_failure.await {
                    Ok(failure) => failure,
                    Err(_) => std::future::pending().await,
                }
            } => {
                let _ = manager.events.send(StreamEvent::Log(vec![streams::log_entry(
                    "error", "mihomo", failure,
                )]));
                Err(Error::TunApplyFailed)
            }
        };
        if let Err(error) = result {
            stop_child(&mut child).await;
            return Err(error);
        }
        manager.log(
            "info",
            format!(
                "Mihomo TUN ready in {} ms after controller startup",
                started.elapsed().as_millis()
            ),
        );
    }
    let cancel = CancellationToken::new();
    if let Some(pid) = child.id() {
        watch_child_exit(pid, cancel.clone(), manager.core_exit.clone());
    }
    streams::start(
        controller.clone(),
        port,
        cancel.clone(),
        manager.events.clone(),
        redactor.clone(),
        manager.stream_mode.subscribe(),
    );
    state.active = Some(Active {
        child,
        managed_geo: false,
        #[cfg(windows)]
        _job: job,
        executable,
        config: config_file,
        controller,
        port,
        secret,
        cancel,
        redactor,
        inbound_ports: inbound_ports(&config),
        selector_targets: HashMap::new(),
        live_selection: None,
    });
    state.status.running = true;
    state.status.core_ready = true;
    state.status.core_version = Some(version);
    state.status.controller_port = Some(port);
    Ok(())
}

async fn wait_for_tun(controller: &Controller) -> Result<()> {
    // /version can respond before Mihomo finishes applying the TUN configuration.
    tokio::time::timeout(TUN_APPLY_TIMEOUT, async {
        while controller.verify_tun(true).await.is_err() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::TunStartupTimeout)
}

async fn stop_child(child: &mut Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
}

pub fn free_port() -> Result<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}

pub fn secret() -> Result<Arc<str>> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::CoreStartFailed)?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into())
}

fn write_config(directory: &Path, config: &Value) -> Result<ConfigFile> {
    use std::io::Write;
    let data = serde_yaml_ng::to_string(config).map_err(|_| Error::InvalidYaml)?;
    let path = directory.join(format!("runtime-config-{}.yaml", new_id()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let config = ConfigFile(path);
    file.write_all(data.as_bytes())?;
    Ok(config)
}

fn command(executable: &Path, directory: &Path, config: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .arg("-d")
        .arg(directory)
        .arg("-f")
        .arg(config)
        .current_dir(directory)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if std::env::var_os("GOGC").is_none() {
        command.env("GOGC", "30");
    }
    if std::env::var_os("GOMEMLIMIT").is_none() {
        command.env("GOMEMLIMIT", "48MiB");
    }
    #[cfg(windows)]
    command.creation_flags(0x00000008); // DETACHED_PROCESS: avoids spawning a ~6-10 MB conhost.exe
    command
}

fn watch_child_exit(pid: u32, cancel: CancellationToken, notify: Arc<Notify>) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{
            CreateEventW, OpenProcess, SetEvent, WaitForMultipleObjects, INFINITE,
            PROCESS_SYNCHRONIZE,
        };
        let (proc_raw, event_raw) = unsafe {
            let proc_handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if proc_handle.is_null() {
                notify.notify_one();
                return;
            }
            let stop_event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if stop_event.is_null() {
                CloseHandle(proc_handle);
                return;
            }
            (proc_handle as usize, stop_event as usize)
        };
        let event_slot = Arc::new(std::sync::Mutex::new(Some(event_raw)));
        let event_wait = event_slot.clone();
        tokio::task::spawn_blocking(move || {
            let handles = [
                proc_raw as windows_sys::Win32::Foundation::HANDLE,
                event_raw as windows_sys::Win32::Foundation::HANDLE,
            ];
            let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            unsafe {
                CloseHandle(handles[0]);
            }
            if let Ok(mut slot) = event_wait.lock() {
                if let Some(raw) = slot.take() {
                    unsafe {
                        CloseHandle(raw as windows_sys::Win32::Foundation::HANDLE);
                    }
                }
            }
            if result == WAIT_OBJECT_0 {
                notify.notify_one();
            }
        });
        tokio::spawn(async move {
            cancel.cancelled().await;
            if let Ok(slot) = event_slot.lock() {
                if let Some(raw) = *slot {
                    unsafe {
                        SetEvent(raw as windows_sys::Win32::Foundation::HANDLE);
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = interval.tick() => notify.notify_one(),
                }
            }
        });
    }
}

async fn validate(executable: &Path, directory: &Path, config: &Path) -> Result<()> {
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        command(executable, directory, config).arg("-t").status(),
    )
    .await
    .map_err(|_| Error::CoreConfigRejected)??;
    if !result.success() {
        return Err(Error::CoreConfigRejected);
    }
    Ok(())
}

#[cfg(windows)]
struct Job(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl Job {
    fn attach(child: &Child) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let process = child.raw_handle().ok_or(Error::CoreStartFailed)?;
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let job = Self(std::os::windows::io::OwnedHandle::from_raw_handle(handle));
            use std::os::windows::io::AsRawHandle;
            let handle = job.0.as_raw_handle();
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
                || AssignProcessToJobObject(handle, process) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(job)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn tun_readiness_retries_until_the_adapter_is_enabled() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let controller =
            Controller::new(listener.local_addr().unwrap().port(), secret().unwrap()).unwrap();
        let server = tokio::spawn(async move {
            for (status, body) in [
                ("503 Service Unavailable", ""),
                ("200 OK", r#"{"tun":{"enable":false}}"#),
                ("200 OK", r#"{"tun":{"enable":true}}"#),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                socket.read_line(&mut request).await.unwrap();
                assert!(request.starts_with("GET /configs "));
                loop {
                    let mut header = String::new();
                    if socket.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(5), wait_for_tun(&controller))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a downloaded official Mihomo binary and Geo assets"]
    async fn real_mihomo_geo_refresh_replaces_live_rules_and_rejects_invalid_data() {
        let directory = tempfile::tempdir().unwrap();
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), resources.clone()).unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let upstream = listener.local_addr().unwrap();
        let valid = Arc::new(AtomicBool::new(false));
        let server = tokio::spawn({
            let valid = valid.clone();
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let mut socket = BufReader::new(socket);
                    let mut request = String::new();
                    socket.read_line(&mut request).await.unwrap();
                    loop {
                        let mut header = String::new();
                        if socket.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                            break;
                        }
                    }
                    assert!(request.starts_with("GET /geosite.dat "));
                    // GeoSiteList with one CN entry and one suffix domain (update.test).
                    let body: &[u8] = if valid.load(Ordering::Relaxed) {
                        b"\x0a\x15\x0a\x02CN\x12\x0f\x08\x02\x12\x0bupdate.test"
                    } else {
                        b"invalid GeoSite data"
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(header.as_bytes()).await.unwrap();
                    socket.write_all(body).await.unwrap();
                }
            }
        });
        let config = serde_json::json!({
            "mode": "rule",
            "geodata-mode": true,
            "geodata-loader": "standard",
            "geox-url": {"geosite": format!("http://{upstream}/geosite.dat")},
            "rules": ["GEOSITE,cn,DIRECT", "MATCH,DIRECT"],
        });
        core.start_test(resources.join(CORE), config).await.unwrap();
        let api = core.controller().await.unwrap();
        let mut logs = core.subscribe();
        let cn_count = || async {
            let rules: Value = api.json(&["rules"], &[]).await.unwrap();
            assert_eq!(rules["rules"][0]["payload"], "cn");
            rules["rules"][0]["size"].as_u64().unwrap()
        };
        let bundled_count = cn_count().await;
        assert!(bundled_count > 1);
        assert!(api.refresh_geo().await.is_err());
        assert_eq!(cn_count().await, bundled_count);
        valid.store(true, Ordering::Relaxed);
        if let Err(error) = api.refresh_geo().await {
            while let Ok(event) = logs.try_recv() {
                if let StreamEvent::Log(lines) = event {
                    for line in lines {
                        eprintln!("{line:?}");
                    }
                }
            }
            panic!("Geo refresh failed: {error}");
        }
        assert_eq!(cn_count().await, 1);
        core.stop().await;
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires a downloaded official Mihomo binary and Geo assets"]
    async fn real_mihomo_start_hot_reload_and_stop() {
        let directory = tempfile::tempdir().unwrap();
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        assert!(
            resources.join(CORE).is_file(),
            "Run the Mihomo fetch script first"
        );
        let core = CoreManager::new(directory.path().into(), resources).unwrap();
        let mut snapshot = Snapshot::default();
        let first = crate::parser::share_links::parse("socks5://127.0.0.1:4567#Test").unwrap();
        let second = crate::parser::share_links::parse("socks5://127.0.0.1:4568#Next").unwrap();
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.store.selected_id = Some(first.id.clone());
        snapshot
            .store
            .servers
            .extend([first.clone(), second.clone()]);
        snapshot.store.servers.extend((4600..4798).map(|port| {
            crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{port}#Fixture-{port}"))
                .unwrap()
        }));
        let occupied =
            TcpListener::bind((Ipv4Addr::LOCALHOST, snapshot.app_settings.socks_port)).unwrap();
        assert!(
            matches!(core.start(&snapshot).await, Err(Error::ProxyPortUnavailable(port)) if port == snapshot.app_settings.socks_port)
        );
        drop(occupied);
        let started = core.start(&snapshot).await.unwrap();
        assert!(started.running);
        assert!(!core
            .controller()
            .await
            .unwrap()
            .version()
            .await
            .unwrap()
            .is_empty());
        let api = core.controller().await.unwrap();
        let before_config = core
            .state
            .lock()
            .await
            .active
            .as_ref()
            .unwrap()
            .config
            .0
            .clone();
        let started_at = Instant::now();
        let switched = core
            .switch_server(&second.id, &second.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .unwrap();
        let switch_time = started_at.elapsed();
        assert_eq!(
            switched.active_server_id.as_deref(),
            Some(second.id.as_str())
        );
        assert_eq!(switched.controller_port, started.controller_port);
        let group: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert!(group["now"].as_str().unwrap().starts_with("Next"));
        assert_eq!(
            core.state.lock().await.active.as_ref().unwrap().config.0,
            before_config
        );

        // A failed TUN reload restores the live selection along with the previous file.
        snapshot.desktop_settings.tun_enabled = true;
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::TunApplyFailed)
        ));
        let restored: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert_eq!(restored["now"], group["now"]);
        snapshot.desktop_settings.tun_enabled = false;
        snapshot.desktop_settings.tun_dns_hijack = Vec::new();

        core.set_routing_mode(crate::models::RoutingMode::Global)
            .await
            .unwrap();
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let global: Value = api.json(&["proxies", "GLOBAL"], &[]).await.unwrap();
        assert_eq!(global["now"], "PROXY");
        let proxy: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert_eq!(proxy["now"], group["now"]);
        assert!(core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .is_none());
        snapshot.store.selected_id = Some(second.id.clone());
        let started_at = Instant::now();
        core.start(&snapshot).await.unwrap();
        eprintln!(
            "200 nodes: selector {switch_time:?}, validated reload {:?}",
            started_at.elapsed()
        );
        assert!(core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .is_some());

        snapshot.desktop_settings.active_routing_profile_id = "global".into();
        assert_eq!(
            core.start(&snapshot).await.unwrap().controller_port,
            started.controller_port
        );
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let global: Value = api.json(&["proxies", "GLOBAL"], &[]).await.unwrap();
        assert_eq!(global["now"], "PROXY");
        let switched = core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(switched.controller_port, started.controller_port);
        let proxy: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert!(proxy["now"].as_str().unwrap().starts_with("Test"));

        snapshot.desktop_settings.active_routing_profile_id = "direct".into();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            core.start_cancellable(&snapshot, &cancel).await,
            Err(Error::Cancelled)
        ));
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let reloaded = core.start(&snapshot).await.unwrap();
        assert_eq!(started.controller_port, reloaded.controller_port);
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "direct");
        assert!(!core.stop().await.running);
        assert!(api.version().await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires the bundled Mihomo"]
    async fn real_mihomo_rejected_tun_preserves_the_running_core() {
        let directory = tempfile::tempdir().unwrap();
        let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), assets).unwrap();
        let mut snapshot = Snapshot::default();
        let node = crate::parser::share_links::parse("socks5://127.0.0.1:4567#Test").unwrap();
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.store.selected_id = Some(node.id.clone());
        snapshot.store.servers.push(node);
        snapshot.desktop_settings.active_routing_profile_id = "direct".into();
        snapshot.desktop_settings.tun_auto_route = false;
        snapshot.desktop_settings.tun_strict_route = false;

        let previous = core.start(&snapshot).await.unwrap();
        snapshot.desktop_settings.tun_enabled = true;
        // Listener initialization rejects this before touching a real network adapter.
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::TunApplyFailed)
        ));
        assert_eq!(core.status(None).await, previous);
        core.controller()
            .await
            .unwrap()
            .verify_tun(false)
            .await
            .unwrap();

        snapshot.desktop_settings.tun_enabled = false;
        let before_patch = core.start(&snapshot).await.unwrap();
        let controller = core.controller().await.unwrap();
        controller
            .change(
                reqwest::Method::PATCH,
                &["configs"],
                &[],
                Some(&serde_json::json!({"mode": "global"})),
            )
            .await
            .unwrap();
        assert!(matches!(
            core.switch_tun(true, &CancellationToken::new()).await,
            Err(Error::TunApplyFailed)
        ));
        // A TUN-only toggle preserves live changes made to the current core.
        assert_eq!(core.status(None).await, before_patch);
        let config: Value = controller.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        assert_eq!(config["tun"]["enable"], false);
        core.stop().await;

        snapshot.desktop_settings.tun_enabled = true;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(15), core.start(&snapshot)).await,
            Ok(Err(Error::TunApplyFailed))
        ));
        assert!(!core.status(None).await.running);
        snapshot.desktop_settings.tun_enabled = false;
        let recovered = core.start(&snapshot).await.unwrap();
        assert!(recovered.running);
        assert!(!recovered.tun_enabled);
        core.stop().await;
    }
}
