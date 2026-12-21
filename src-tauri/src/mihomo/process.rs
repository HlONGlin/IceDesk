use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use icecore::{CoreConfig, CoreError, GeoMatcher, IceCoreEngine, OutboundConfig, RuleKind};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    sync::{broadcast, oneshot, watch, Mutex, Notify, RwLock},
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Error, Result},
    models::{new_id, CoreEngineMode, LogLevel, RoutingMode, SystemProxyMode},
    storage::db::Snapshot,
};

use super::{
    api::{Controller, TUN_APPLY_TIMEOUT},
    config_builder, icecore_adapter,
    streams::{self, Redactor, StreamEvent, StreamMode},
};

pub const ASSETS: &[&str] = &["geoip.dat", "geosite.dat", "country.mmdb", "wintun.dll"];
pub const CORE: &str = if cfg!(windows) {
    "mihomo.exe"
} else {
    "mihomo"
};

// Traffic events use the controller port as a source ID. Native has no controller.
const NATIVE_STREAM_PORT: u16 = 0;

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
    live_controller: std::sync::RwLock<Option<(Controller, bool)>>,
    native_geo: Arc<std::sync::Mutex<GeoCache>>,
    native_active: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone)]
pub struct TrafficContext {
    pub port: u16,
    pub active_id: Option<String>,
    pub owners: Arc<config_builder::ProxyOwners>,
}

#[derive(Default)]
struct CoreState {
    active: Option<Backend>,
    status: RuntimeStatus,
    engine_mode: CoreEngineMode,
}

impl CoreState {
    fn mihomo(&self) -> Option<&Active> {
        match &self.active {
            Some(Backend::Mihomo(active)) => Some(active),
            _ => None,
        }
    }

    fn mihomo_mut(&mut self) -> Option<&mut Active> {
        match &mut self.active {
            Some(Backend::Mihomo(active)) => Some(active),
            _ => None,
        }
    }

    fn native(&self) -> Option<&NativeActive> {
        match &self.active {
            Some(Backend::Native(active)) => Some(active),
            _ => None,
        }
    }

    async fn stop(&mut self) {
        match self.active.take() {
            Some(Backend::Mihomo(mut active)) => {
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
            Some(Backend::Native(mut active)) => {
                active.cancel.cancel();
                if let Some(pump) = active.pump.take() {
                    let _ = pump.await;
                }
                active.engine.stop().await;
            }
            None => {}
        }
        self.status.running = false;
        self.status.tun_enabled = false;
        self.status.controller_port = None;
    }

    fn set_active_server(&mut self, snapshot: &Snapshot) {
        let active = snapshot
            .store
            .selected_id
            .as_ref()
            .and_then(|id| snapshot.store.servers.iter().find(|node| &node.id == id));
        self.status.active_server_id = active.map(|node| node.id.clone());
        self.status.active_server_name = active.map(|node| node.name.clone());
    }
}

enum Backend {
    Mihomo(Box<Active>),
    Native(Box<NativeActive>),
}

impl Backend {
    fn inbound_ports(&self) -> &HashSet<u16> {
        match self {
            Self::Mihomo(active) => &active.inbound_ports,
            Self::Native(active) => &active.inbound_ports,
        }
    }
}

struct NativeActive {
    engine: Arc<IceCoreEngine>,
    cancel: CancellationToken,
    inbound_ports: HashSet<u16>,
    config: CoreConfig,
    owners: Arc<config_builder::ProxyOwners>,
    tun_active: Arc<std::sync::atomic::AtomicBool>,
    pump: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for NativeActive {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Active {
    child: Child,
    #[cfg(windows)]
    _job: Job,
    executable: PathBuf,
    config: ConfigFile,
    config_value: Value,
    controller: Controller,
    port: u16,
    secret: Arc<str>,
    cancel: CancellationToken,
    redactor: Arc<RwLock<Redactor>>,
    inbound_ports: HashSet<u16>,
    managed_geo: bool,
    selector_targets: HashMap<String, String>,
    live_selection: Option<String>,
    logical_mode: RoutingMode,
    app_lock_active: bool,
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
            live_controller: std::sync::RwLock::default(),
            native_geo: Arc::default(),
            native_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    pub fn is_native_active(&self) -> bool {
        self.native_active
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn is_ui_visible(&self) -> bool {
        self.stream_mode.borrow().ui_visible
    }

    fn set_live_controller(&self, value: Option<(Controller, bool)>) {
        if let Ok(mut live) = self.live_controller.write() {
            *live = value;
        }
    }

    fn set_traffic_context(&self, context: Option<TrafficContext>) {
        if let Ok(mut traffic) = self.traffic.write() {
            *traffic = context;
        }
    }

    async fn stop_backend(&self, state: &mut CoreState) {
        self.set_live_controller(None);
        self.set_traffic_context(None);
        state.stop().await;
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
            let next_connections = if visible {
                mode.show_connections
            } else {
                false
            };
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
        let port = free_port()?;
        let secret = secret()?;
        config["external-controller"] = serde_json::json!(format!("127.0.0.1:{port}"));
        config["secret"] = serde_json::json!(&*secret);
        let file = write_config_async(self.directory.clone(), config.clone()).await?;
        validate(&executable, &self.directory, &file.0).await?;
        self.stop_backend(&mut state).await;
        new_active(self, &mut state, executable, file, config, port, secret).await
    }

    pub async fn prepare_assets_async(&self) -> Result<()> {
        let assets = self.assets.clone();
        let directory = self.directory.clone();
        tokio::task::spawn_blocking(move || prepare_assets_in(&assets, &directory))
            .await
            .map_err(|_| Error::CoreStartFailed)?
    }

    pub fn prepare_assets(&self) -> Result<()> {
        prepare_assets_in(&self.assets, &self.directory)
    }

    pub async fn status(&self, configured: Option<&str>) -> RuntimeStatus {
        let mut state = self.state.lock().await;
        self.refresh_status(&mut state, configured)
    }

    pub async fn is_tun_active(&self) -> bool {
        let mut state = self.state.lock().await;
        let tun_enabled = state.status.tun_enabled;
        match state.active.as_mut() {
            Some(Backend::Native(active)) => active.engine.is_tun_running(),
            Some(Backend::Mihomo(active)) => {
                tun_enabled && matches!(active.child.try_wait(), Ok(None))
            }
            None => false,
        }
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
        self.clear_exited_mihomo(state);
        if let Some(Backend::Native(active)) = state.active.as_ref() {
            let live_tun = active.engine.is_tun_running();
            active
                .tun_active
                .store(live_tun, std::sync::atomic::Ordering::Relaxed);
            state.status.tun_enabled = live_tun;
        }
        state.status.core_ready =
            state.engine_mode != CoreEngineMode::Mihomo || self.has_executable(configured);
        state.status.clone()
    }

    fn clear_exited_mihomo(&self, state: &mut CoreState) {
        if state
            .mihomo_mut()
            .is_some_and(|active| !matches!(active.child.try_wait(), Ok(None)))
        {
            state.active = None;
            self.set_live_controller(None);
            self.set_traffic_context(None);
            state.status.running = false;
            state.status.tun_enabled = false;
            state.status.controller_port = None;
            state.status.last_error = Some("Mihomo stopped unexpectedly".into());
            self.log("error", "Mihomo stopped unexpectedly".into());
        }
    }

    pub async fn set_system_proxy(&self, mode: SystemProxyMode) {
        self.state.lock().await.status.system_proxy_mode = mode;
    }

    pub async fn set_engine_mode(&self, mode: CoreEngineMode) {
        self.state.lock().await.engine_mode = mode;
    }

    pub fn try_set_engine_mode(&self, mode: CoreEngineMode) {
        if let Ok(mut state) = self.state.try_lock() {
            state.engine_mode = mode;
        }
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
        self.start_with_options(snapshot, cancel, true, false).await
    }

    pub async fn start_for_app_lock_reload(&self, snapshot: &Snapshot) -> Result<RuntimeStatus> {
        self.start_with_options(snapshot, &CancellationToken::new(), true, true)
            .await
    }

    #[cfg(test)]
    async fn start_with_selection(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
        allow_native: bool,
    ) -> Result<RuntimeStatus> {
        self.start_with_options(snapshot, cancel, allow_native, false)
            .await
    }

    async fn start_with_options(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
        allow_native: bool,
        app_lock_reload: bool,
    ) -> Result<RuntimeStatus> {
        let mut state = cancel
            .run_until_cancelled(self.state.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let engine_mode = snapshot.desktop_settings.core_engine_mode;
        state.engine_mode = engine_mode;
        let effective_native = allow_native && engine_mode != CoreEngineMode::Mihomo;
        self.clear_exited_mihomo(&mut state);
        if effective_native {
            if let Some((config, owners)) = icecore_adapter::compile_native_runtime(snapshot) {
                return self
                    .start_native_with_options(
                        &mut state,
                        snapshot,
                        config,
                        owners,
                        cancel,
                        app_lock_reload,
                    )
                    .await;
            }
            let reason = icecore_adapter::explain_native_fallback(snapshot);
            if engine_mode == CoreEngineMode::Native
                || !icecore_adapter::uses_raw_clash_yaml(snapshot)
            {
                self.log(
                    "warning",
                    format!("IceCore native rejected configuration: {reason}"),
                );
                return Err(Error::Mapping(
                    "IceCore does not support the selected configuration",
                ));
            }
            self.log(
                "warning",
                format!("IceCore AUTO falling back to Mihomo: {reason}"),
            );
        }
        let executable = self
            .executable(snapshot.desktop_settings.core_path.as_deref())
            .ok_or(Error::CoreMissing)?;
        self.prepare_assets_async().await?;
        let reuse = state
            .mihomo()
            .filter(|active| active.executable == executable);
        let (port, secret) = if let Some(active) = reuse {
            (active.port, active.secret.clone())
        } else {
            (free_port()?, secret()?)
        };
        let config_builder::RuntimeConfig {
            config,
            owners,
            mut selector_targets,
            logical_mode,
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
        let listen = if snapshot.app_settings.allow_lan {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        check_ports(&state, &desired_ports, listen.into(), Some(port))?;
        if effective_native {
            for node in &snapshot.store.servers {
                if !selector_targets.contains_key(&node.id) {
                    continue;
                }
                let eligible =
                    icecore_adapter::compile_native_config_for_server(snapshot, node).is_some();
                if eligible {
                    selector_targets.remove(&node.id);
                }
            }
        }
        let new_file = write_config_async(self.directory.clone(), config.clone()).await?;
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
            .mihomo_mut()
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
                            self.stop_backend(&mut state).await;
                        }
                        return Err(error);
                    }
                }
                *active.redactor.write().await = Redactor::from_config(&config);
                active.config = new_file;
                active.config_value = config;
                active.inbound_ports = desired_ports;
                // Close connections opened under the previous node/routing rules in the background
                // so browsers and long-lived sessions immediately use the new config without blocking reload.
                // During App Lock updates, respect the user's close_connections preference.
                if !app_lock_reload || snapshot.desktop_settings.app_lock_close_connections {
                    let controller = active.controller.clone();
                    tokio::spawn(async move {
                        let _ = controller.close_all_connections().await;
                    });
                }
                reloaded = true;
            } else {
                // A process that failed the reload probe can be restarted with the validated file.
                let port = free_port()?;
                let secret = self::secret()?;
                let config = config_builder::build(snapshot, port, &secret)?;
                let fallback_file =
                    write_config_async(self.directory.clone(), config.clone()).await?;
                self.stop_backend(&mut state).await;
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
            let previous_native = state.native().map(|active| {
                (
                    active.config.clone(),
                    active.owners.clone(),
                    active.engine.geo(),
                    state.status.clone(),
                )
            });
            self.stop_backend(&mut state).await;
            if let Err(error) =
                new_active(self, &mut state, executable, new_file, config, port, secret).await
            {
                if let Some((config, owners, geo, status)) = previous_native {
                    if let Ok(engine) = IceCoreEngine::start(config.clone()).await {
                        engine.set_geo(geo);
                        self.install_native(&mut state, Arc::new(engine), config, owners);
                        state.status = status;
                        self.set_native_traffic_context(&state);
                    }
                }
                return Err(error);
            }
        }
        state.set_active_server(snapshot);
        state.status.tun_enabled = next_tun;
        state.status.last_error = None;
        let app_lock_active = config_builder::has_active_app_locks(&snapshot.desktop_settings);
        if let Some(active) = state.mihomo_mut() {
            active.managed_geo = managed_geo;
            active.selector_targets = selector_targets;
            active.live_selection = None;
            active.logical_mode = logical_mode;
            active.app_lock_active = app_lock_active;
            self.set_live_controller(Some((active.controller.clone(), managed_geo)));
        }
        if let Some(port) = state.status.controller_port {
            self.set_traffic_context(Some(TrafficContext {
                port,
                active_id: state.status.active_server_id.clone(),
                owners: Arc::new(owners),
            }));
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

    #[cfg(test)]
    async fn start_native(
        &self,
        state: &mut CoreState,
        snapshot: &Snapshot,
        config: CoreConfig,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        self.start_native_with_options(state, snapshot, config, HashMap::new(), cancel, false)
            .await
    }

    async fn start_native_with_options(
        &self,
        state: &mut CoreState,
        snapshot: &Snapshot,
        mut config: CoreConfig,
        owners: config_builder::ProxyOwners,
        cancel: &CancellationToken,
        app_lock_reload: bool,
    ) -> Result<RuntimeStatus> {
        if let Some(tun) = config.tun.as_mut() {
            if tun.wintun_path.is_none() {
                tun.wintun_path = self
                    .asset_path("wintun.dll")
                    .map(|path| path.to_string_lossy().into_owned());
            }
        }
        let inbound = &config.inbound;
        let ports = [inbound.mixed_port, inbound.socks_port, inbound.http_port]
            .into_iter()
            .flatten()
            .filter(|&port| port != 0)
            .collect();
        check_ports(state, &ports, inbound.listen, None)?;

        let geo = cancel
            .run_until_cancelled(self.load_native_geo(&config))
            .await
            .ok_or(Error::Cancelled)??;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let owners = Arc::new(owners);

        // Like the controller reload, once applied this transaction must update the manager state.
        let (reloaded, actual_tun) = if let Some(Backend::Native(active)) = state.active.as_mut() {
            let result = active.engine.reload(config.clone()).await;
            active.inbound_ports = native_ports(&active.engine);
            result.map_err(native_error)?;
            if let Some(geo) = geo {
                active.engine.set_geo(geo);
            }
            if !app_lock_reload {
                active.engine.telemetry().close_all();
            }
            let live_tun = active.engine.is_tun_running();
            active
                .tun_active
                .store(live_tun, std::sync::atomic::Ordering::Relaxed);
            active.config = config;
            active.owners = owners;
            (true, live_tun)
        } else {
            let previous_mihomo = state.mihomo().map(|active| {
                (
                    active.executable.clone(),
                    active.config_value.clone(),
                    active.managed_geo,
                    active.selector_targets.clone(),
                    active.live_selection.clone(),
                    active.logical_mode,
                    active.app_lock_active,
                    state.status.clone(),
                    self.traffic
                        .read()
                        .ok()
                        .and_then(|t| t.as_ref().map(|ctx| ctx.owners.clone()))
                        .unwrap_or_default(),
                )
            });
            if previous_mihomo.is_some() {
                icecore::OutboundRegistry::from_configs(&config.outbounds).map_err(native_error)?;
                self.stop_backend(state).await;
            }
            let engine = match IceCoreEngine::start(config.clone()).await {
                Ok(engine) => Arc::new(engine),
                Err(error) => {
                    let mapped = native_error(error);
                    if let Some((
                        executable,
                        mut prev_config,
                        managed_geo,
                        selector_targets,
                        live_selection,
                        logical_mode,
                        app_lock_active,
                        prev_status,
                        prev_owners,
                    )) = previous_mihomo
                    {
                        if let (Ok(port), Ok(secret)) = (free_port(), secret()) {
                            prev_config["external-controller"] =
                                serde_json::json!(format!("127.0.0.1:{port}"));
                            prev_config["secret"] = serde_json::json!(&*secret);
                            if let Ok(file) =
                                write_config_async(self.directory.clone(), prev_config.clone())
                                    .await
                            {
                                if new_active(
                                    self,
                                    state,
                                    executable,
                                    file,
                                    prev_config,
                                    port,
                                    secret,
                                )
                                .await
                                .is_ok()
                                {
                                    state.status = RuntimeStatus {
                                        controller_port: Some(port),
                                        ..prev_status
                                    };
                                    if let Some(active) = state.mihomo_mut() {
                                        active.managed_geo = managed_geo;
                                        active.selector_targets = selector_targets;
                                        active.live_selection = live_selection.clone();
                                        active.logical_mode = logical_mode;
                                        active.app_lock_active = app_lock_active;
                                        if let Some(sel) = live_selection.as_deref() {
                                            let _ =
                                                active.controller.select_proxy("PROXY", sel).await;
                                        }
                                        self.set_live_controller(Some((
                                            active.controller.clone(),
                                            managed_geo,
                                        )));
                                    }
                                    self.set_traffic_context(Some(TrafficContext {
                                        port,
                                        active_id: state.status.active_server_id.clone(),
                                        owners: prev_owners,
                                    }));
                                }
                            }
                        }
                    }
                    return Err(mapped);
                }
            };
            if let Some(geo) = geo {
                engine.set_geo(geo);
            }
            let live_tun = engine.is_tun_running();
            self.install_native(state, engine, config, owners);
            (false, live_tun)
        };
        state.set_active_server(snapshot);
        self.set_native_traffic_context(state);
        state.status.running = true;
        state.status.core_ready = true;
        state.status.core_version = Some(format!("IceCore {} (Rust)", icecore::VERSION));
        state.status.tun_enabled = actual_tun;
        state.status.controller_port = None;
        state.status.last_error = None;
        self.log(
            "info",
            if reloaded {
                "IceCore configuration reloaded"
            } else {
                "IceCore is ready"
            }
            .into(),
        );
        Ok(state.status.clone())
    }

    fn install_native(
        &self,
        state: &mut CoreState,
        engine: Arc<IceCoreEngine>,
        config: CoreConfig,
        owners: Arc<config_builder::ProxyOwners>,
    ) {
        let cancel = CancellationToken::new();
        let logs = engine.subscribe_logs();
        let tun_active = Arc::new(std::sync::atomic::AtomicBool::new(
            engine.is_tun_running(),
        ));
        let pump = tokio::spawn(pump_native_telemetry(
            engine.clone(),
            logs,
            self.stream_mode.subscribe(),
            self.events.clone(),
            tun_active.clone(),
            self.native_active.clone(),
            config.outbound_interface_index,
            cancel.clone(),
        ));
        state.active = Some(Backend::Native(Box::new(NativeActive {
            inbound_ports: native_ports(&engine),
            engine,
            cancel,
            config,
            owners,
            tun_active,
            pump: Some(pump),
        })));
    }

    fn set_native_traffic_context(&self, state: &CoreState) {
        let owners = state
            .native()
            .map(|active| active.owners.clone())
            .unwrap_or_default();
        self.set_traffic_context(Some(TrafficContext {
            port: NATIVE_STREAM_PORT,
            active_id: state.status.active_server_id.clone(),
            owners,
        }));
    }

    /// Hot-reloads `geosite.dat` / `geoip.dat` into the running native IceCore engine without
    /// restarting listeners or Wintun. Returns `Ok(true)` if native IceCore was updated.
    pub async fn reload_native_geo(&self) -> Result<bool> {
        let config = {
            let state = self.state.lock().await;
            let Some(active) = state.native() else {
                return Ok(false);
            };
            active.config.clone()
        };
        let geo = self.load_native_geo(&config).await?;
        let state = self.state.lock().await;
        let Some(active) = state.native() else {
            return Ok(false);
        };
        if let Some(geo) = geo {
            active.engine.set_geo(geo);
        }
        Ok(true)
    }

    async fn load_native_geo(&self, config: &CoreConfig) -> Result<Option<Arc<GeoMatcher>>> {
        let all_rules = config
            .rules
            .iter()
            .chain(config.rule_sets.values().flat_map(|rules| rules.iter()));
        let mut site = config.dns.as_ref().is_some_and(|dns| {
            dns.nameserver_policy
                .keys()
                .any(|key| key.to_ascii_lowercase().starts_with("geosite:"))
        });
        let mut ip = config
            .dns
            .as_ref()
            .is_some_and(|dns| dns.fallback_filter_geoip.is_some());
        for rule in all_rules {
            match rule.kind {
                RuleKind::GeoSite => site = true,
                RuleKind::GeoIp => ip = true,
                RuleKind::And | RuleKind::Or | RuleKind::Not => {
                    let upper = rule.value.to_ascii_uppercase();
                    if upper.contains("GEOSITE=") {
                        site = true;
                    }
                    if upper.contains("GEOIP=") {
                        ip = true;
                    }
                }
                _ => {}
            }
            if site && ip {
                break;
            }
        }
        if !site && !ip {
            return Ok(None);
        }
        let directory = self.directory.clone();
        let assets = self.assets.clone();
        let cache = self.native_geo.clone();
        let (geo, errors) = tokio::task::spawn_blocking(move || {
            let sites = site
                .then(|| geo_file(&directory, &assets, "geosite.dat"))
                .flatten();
            let ips = ip
                .then(|| geo_file(&directory, &assets, "geoip.dat"))
                .flatten();
            let mut cache = cache.lock().unwrap();
            if let Some(entry) = cache.get(&(site, ip)) {
                if entry.sites == sites && entry.ips == ips {
                    return (entry.matcher.clone(), Vec::new());
                }
            }
            let mut geo = GeoMatcher::new();
            let mut errors = Vec::new();
            for (file, load) in [
                (
                    sites.as_ref(),
                    GeoMatcher::load_geosite_bytes as fn(&mut GeoMatcher, &[u8]) -> _,
                ),
                (ips.as_ref(), GeoMatcher::load_geoip_bytes),
            ] {
                if let Some(file) = file {
                    let result = std::fs::read(&file.path)
                        .map_err(CoreError::Io)
                        .and_then(|bytes| load(&mut geo, &bytes));
                    if let Err(error) = result {
                        errors.push(format!(
                            "IceCore could not load {}: {error}",
                            file.path.display()
                        ));
                    }
                }
            }
            let matcher = Arc::new(geo);
            cache.insert(
                (site, ip),
                GeoCacheEntry {
                    sites,
                    ips,
                    matcher: matcher.clone(),
                },
            );
            (matcher, errors)
        })
        .await
        .map_err(|_| Error::Mapping("IceCore Geo data loading failed"))?;
        for error in errors {
            self.log("warning", error);
        }
        crate::platform::trim_working_set();
        Ok(Some(geo))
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
        let Some(active) = state.mihomo_mut() else {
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

    pub async fn set_routing_mode(&self, mode: RoutingMode) -> Result<()> {
        let mut state = self.state.lock().await;
        let active = match state.active.as_mut() {
            Some(Backend::Native(active)) => {
                active.config.mode = icecore_adapter::native_mode(mode);
                active.engine.set_mode(active.config.mode);
                active.engine.telemetry().close_all();
                return Ok(());
            }
            Some(Backend::Mihomo(active)) => active,
            None => return Err(Error::CoreUnavailable),
        };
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
        active.logical_mode = mode;
        let _ = active.controller.close_all_connections().await;
        Ok(())
    }

    /// Re-compiles and reloads Mihomo when App Lock rules are active so switching between
    /// Rule / Global / Direct keeps `mode: rule` with App Lock rules pinned at the top.
    pub async fn set_mihomo_logical_mode(
        &self,
        snapshot: &Snapshot,
        mode: RoutingMode,
    ) -> Result<()> {
        let mut state = self.state.lock().await;
        let previous_tun = state.status.tun_enabled;
        let Some(active) = state.mihomo_mut() else {
            return Err(Error::CoreUnavailable);
        };
        if !matches!(active.child.try_wait(), Ok(None)) {
            return Err(Error::CoreUnavailable);
        }
        let mut effective_snapshot = snapshot.clone();
        effective_snapshot.desktop_settings.tun_enabled = previous_tun;
        let config_builder::RuntimeConfig {
            config,
            logical_mode,
            ..
        } = config_builder::compile_with_mode(
            &effective_snapshot,
            active.port,
            &active.secret,
            Some(mode),
        )?;
        let new_file = write_config_async(self.directory.clone(), config.clone()).await?;
        validate(&active.executable, &self.directory, &new_file.0).await?;
        active.controller.reload(&new_file.0, previous_tun).await?;
        if previous_tun {
            if let Err(error) = active.controller.verify_tun(true).await {
                if active.restore_config(true).await.is_err()
                    || active.controller.verify_tun(true).await.is_err()
                {
                    self.stop_backend(&mut state).await;
                }
                return Err(error);
            }
        }
        *active.redactor.write().await = Redactor::from_config(&config);
        active.config = new_file;
        active.config_value = config;
        active.selector_targets.clear();
        active.logical_mode = logical_mode;
        active.app_lock_active =
            config_builder::has_active_app_locks(&effective_snapshot.desktop_settings);
        let controller = active.controller.clone();
        tokio::spawn(async move {
            let _ = controller.close_all_connections().await;
        });
        Ok(())
    }

    pub async fn mihomo_logical_mode(&self) -> Option<RoutingMode> {
        let state = self.state.lock().await;
        state
            .mihomo()
            .filter(|active| active.app_lock_active)
            .map(|active| active.logical_mode)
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
        if let Some(Backend::Native(active)) = state.active.as_mut() {
            let actual_tun = active.engine.is_tun_running();
            if actual_tun == enabled {
                active
                    .tun_active
                    .store(actual_tun, std::sync::atomic::Ordering::Relaxed);
                state.status.tun_enabled = actual_tun;
                return Ok(Some(state.status.clone()));
            }
            let mut config = active.config.clone();
            let Some(tun) = config.tun.as_mut() else {
                return Ok(None);
            };
            tun.enabled = enabled;
            if enabled && tun.wintun_path.is_none() {
                tun.wintun_path = self
                    .asset_path("wintun.dll")
                    .map(|path| path.to_string_lossy().into_owned());
            }
            config.outbound_interface_index = enabled
                .then(crate::platform::direct_outbound_interface_index)
                .flatten();
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            active
                .engine
                .reload(config.clone())
                .await
                .map_err(native_error)?;
            let live_tun = active.engine.is_tun_running();
            active
                .tun_active
                .store(live_tun, std::sync::atomic::Ordering::Relaxed);
            active.config = config;
            state.status.tun_enabled = live_tun;
            state.status.last_error = None;
            self.log("info", format!("IceCore TUN enabled={live_tun}"));
            return Ok(Some(state.status.clone()));
        }
        let Some(active) = state.mihomo_mut() else {
            return Ok(None);
        };
        if !matches!(active.child.try_wait(), Ok(None)) {
            self.stop_backend(&mut state).await;
            return Ok(None);
        }
        if previous == enabled {
            return Ok(Some(state.status.clone()));
        }
        // Keep the rollback file consistent with the running core after a successful PATCH.
        let mut next_config = active.config_value.clone();
        next_config["tun"]["enable"] = Value::Bool(enabled);
        let new_file = write_config_async(self.directory.clone(), next_config.clone()).await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let started = Instant::now();
        match active.controller.patch_tun(enabled).await {
            Ok(false) => return Ok(None),
            Err(error) => {
                // A lost response leaves the change in flight. Stop before restoring the prior mode.
                self.stop_backend(&mut state).await;
                return Err(error);
            }
            Ok(true) => {}
        }
        if let Err(error) = active.controller.verify_tun(enabled).await {
            if active.controller.verify_tun(previous).await.is_err() {
                self.stop_backend(&mut state).await;
            }
            return Err(error);
        }
        active.config = new_file;
        active.config_value = next_config;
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

    pub async fn close_native_connection(&self, id: &str) -> bool {
        self.state
            .lock()
            .await
            .native()
            .is_some_and(|active| active.engine.telemetry().close_connection(id))
    }

    pub async fn close_all_native_connections(&self) -> bool {
        self.state.lock().await.native().is_some_and(|active| {
            active.engine.telemetry().close_all();
            true
        })
    }

    pub async fn apply_native_app_locks(
        &self,
        snapshot: &Snapshot,
    ) -> Result<Option<icecore::AppLockUpdateResult>> {
        let mut state = self.state.lock().await;
        let Some(Backend::Native(active)) = state.active.as_mut() else {
            return Ok(None);
        };
        let Some(app_lock) = icecore_adapter::compile_hot_native_app_lock(snapshot) else {
            return Ok(None);
        };
        let result = active
            .engine
            .update_app_locks(app_lock.clone())
            .await
            .map_err(native_error)?;
        active.config.app_lock = app_lock;
        let has_active = active
            .config
            .app_lock
            .as_ref()
            .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));
        active.config.find_process =
            snapshot.desktop_settings.find_process_mode != crate::models::FindProcessMode::Off
                || has_active;
        self.log(
            "info",
            format!(
                "IceCore app locks updated (gen {}, closed {} connection(s))",
                result.policy_generation, result.closed.cancelled
            ),
        );
        Ok(Some(result))
    }

    pub async fn native_app_lock_diagnostics(&self) -> Option<icecore::AppLockDiagnostics> {
        let state = self.state.lock().await;
        state
            .native()
            .map(|active| active.engine.app_lock_diagnostics())
    }

    pub async fn native_routing_mode(&self) -> Option<RoutingMode> {
        let state = self.state.lock().await;
        Some(match state.native()?.config.mode {
            icecore::RoutingMode::Rule => RoutingMode::Rule,
            icecore::RoutingMode::Global => RoutingMode::Global,
            icecore::RoutingMode::Direct => RoutingMode::Direct,
        })
    }

    pub async fn flush_native_fakeip(&self) -> bool {
        let state = self.state.lock().await;
        let Some(active) = state.native() else {
            return false;
        };
        let result = active.engine.flush_fake_ip();
        self.log(
            "info",
            format!(
                "Flushed IceCore FakeIP cache (removed {} IPv4, {} IPv6; retained {} active)",
                result.removed_v4, result.removed_v6, result.retained_active
            ),
        );
        true
    }

    pub async fn native_proxies(&self) -> Option<Value> {
        let state = self.state.lock().await;
        let active = state.native()?;
        let mut proxies = serde_json::Map::new();
        proxies.insert("DIRECT".into(), native_proxy_entry("DIRECT", "Direct"));
        for outbound in &active.config.outbounds {
            let name = outbound.name();
            proxies.insert(
                name.to_owned(),
                native_proxy_entry(name, native_proxy_kind(outbound)),
            );
        }
        for group in active.engine.group_states() {
            let mut proxy = native_proxy_entry(&group.name, group.kind);
            proxy["all"] = json!(group.all);
            if let Some(now) = group.now {
                proxy["now"] = json!(now);
            }
            proxies.insert(group.name, proxy);
        }
        if let Some((name, outbound)) = native_legacy_proxy(active, &state.status) {
            proxies.insert(
                name.to_owned(),
                native_proxy_entry(name, native_proxy_kind(outbound)),
            );
            proxies.insert(
                "PROXY".into(),
                json!({
                    "name": "PROXY", "type": "Selector", "now": name,
                    "all": [name], "alive": true, "history": []
                }),
            );
        }
        Some(json!({"proxies": proxies}))
    }

    pub async fn select_native_proxy(&self, group: &str, name: &str) -> bool {
        let mut state = self.state.lock().await;
        let status = state.status.clone();
        let Some(Backend::Native(active)) = state.active.as_mut() else {
            return false;
        };
        if active.engine.select_proxy(group, name).is_ok() {
            for outbound in &mut active.config.outbounds {
                if let OutboundConfig::Selector {
                    name: candidate,
                    selected,
                    ..
                } = outbound
                {
                    if candidate == group {
                        name.clone_into(selected);
                        break;
                    }
                }
            }
            return true;
        }
        group == "PROXY"
            && native_legacy_proxy(active, &status)
                .is_some_and(|(legacy_name, _)| name == legacy_name)
    }

    pub async fn controller(&self) -> Result<Controller> {
        self.live_controller
            .read()
            .ok()
            .and_then(|live| live.as_ref().map(|(controller, _)| controller.clone()))
            .ok_or(Error::CoreUnavailable)
    }

    pub async fn geo_controller(&self) -> Option<Controller> {
        self.live_controller.read().ok().and_then(|live| {
            live.as_ref()
                .filter(|(_, managed_geo)| *managed_geo)
                .map(|(controller, _)| controller.clone())
        })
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
        self.stop_backend(&mut state).await;
        state.status.clone()
    }
}

fn native_error(error: CoreError) -> Error {
    match error {
        CoreError::Io(error) => Error::Io(error),
        CoreError::Tun(_) => Error::TunApplyFailed,
        _ => Error::Mapping("IceCore rejected the runtime configuration"),
    }
}

fn native_legacy_proxy<'a>(
    active: &'a NativeActive,
    status: &'a RuntimeStatus,
) -> Option<(&'a str, &'a OutboundConfig)> {
    let outbound = active.config.outbounds.iter().find(|outbound| {
        outbound.name() == active.config.default_proxy
            && !matches!(
                outbound,
                OutboundConfig::Selector { .. }
                    | OutboundConfig::LoadBalance { .. }
                    | OutboundConfig::UrlTest { .. }
                    | OutboundConfig::Fallback { .. }
            )
    })?;
    if outbound.name() != "PROXY" {
        return Some((outbound.name(), outbound));
    }
    let name = status
        .active_server_name
        .as_deref()
        .filter(|name| {
            !matches!(*name, "" | "PROXY" | "DIRECT")
                && !active
                    .config
                    .outbounds
                    .iter()
                    .any(|outbound| outbound.name() == *name)
        })
        .or_else(|| {
            (!active
                .config
                .outbounds
                .iter()
                .any(|outbound| outbound.name() == "IceCore"))
            .then_some("IceCore")
        })?;
    Some((name, outbound))
}

fn native_proxy_entry(name: &str, kind: &str) -> Value {
    json!({"name": name, "type": kind, "alive": true, "history": []})
}

fn native_proxy_kind(outbound: &OutboundConfig) -> &'static str {
    match outbound {
        OutboundConfig::Direct { .. } => "Direct",
        OutboundConfig::Reject { .. } => "Reject",
        OutboundConfig::Socks5 { .. } => "Socks5",
        OutboundConfig::Http { .. } => "Http",
        OutboundConfig::Shadowsocks { .. } => "Shadowsocks",
        OutboundConfig::ShadowTls { .. } => "ShadowTLS",
        OutboundConfig::Snell { .. } => "Snell",
        OutboundConfig::Trojan { .. } => "Trojan",
        OutboundConfig::Vless { .. } => "Vless",
        OutboundConfig::Vmess { .. } => "Vmess",
        OutboundConfig::Hysteria2 { .. } => "Hysteria2",
        OutboundConfig::Tuic { .. } => "Tuic",
        OutboundConfig::AnyTls { .. } => "AnyTls",
        OutboundConfig::LoadBalance { .. } => "LoadBalance",
        OutboundConfig::Selector { .. } => "Selector",
        OutboundConfig::UrlTest { .. } => "URLTest",
        OutboundConfig::Fallback { .. } => "Fallback",
        OutboundConfig::WireGuard { .. } => "WireGuard",
        OutboundConfig::ShadowsocksR { .. } => "ShadowsocksR",
        OutboundConfig::Hysteria { .. } => "Hysteria",
        OutboundConfig::Mieru { .. } => "Mieru",
        OutboundConfig::Sudoku { .. } => "Sudoku",
        OutboundConfig::Ssh { .. } => "SSH",
        OutboundConfig::Masque { .. } => "MASQUE",
    }
}

type GeoCache = HashMap<(bool, bool), GeoCacheEntry>;

struct GeoCacheEntry {
    sites: Option<GeoFile>,
    ips: Option<GeoFile>,
    matcher: Arc<GeoMatcher>,
}

#[derive(PartialEq, Eq)]
struct GeoFile {
    path: PathBuf,
    modified: Option<SystemTime>,
    len: u64,
}

fn geo_file(directory: &Path, assets: &Path, name: &str) -> Option<GeoFile> {
    [directory.join(name), assets.join(name)]
        .into_iter()
        .find_map(|path| {
            let metadata = path.metadata().ok()?;
            metadata.is_file().then(|| GeoFile {
                path,
                modified: metadata.modified().ok(),
                len: metadata.len(),
            })
        })
}

fn native_ports(engine: &IceCoreEngine) -> HashSet<u16> {
    let ports = engine.bound_ports();
    [ports.mixed_port, ports.socks_port, ports.http_port]
        .into_iter()
        .flatten()
        .collect()
}

struct NativeActiveGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for NativeActiveGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_native_telemetry(
    engine: Arc<IceCoreEngine>,
    mut logs: broadcast::Receiver<icecore::CoreLog>,
    mut mode: watch::Receiver<StreamMode>,
    events: broadcast::Sender<StreamEvent>,
    tun_active: Arc<std::sync::atomic::AtomicBool>,
    native_active: Arc<std::sync::atomic::AtomicBool>,
    mut last_ifindex: Option<u32>,
    cancel: CancellationToken,
) {
    const ECO_BURST_OFF_BPS: u64 = 512 * 1024;
    const ECO_IDLE_ON_BPS: u64 = 128 * 1024;
    const ECO_IDLE_DELAY: Duration = Duration::from_secs(10);
    const ECO_GOVERNOR_TICK: Duration = Duration::from_secs(2);
    const NET_DEBOUNCE: Duration = Duration::from_millis(300);
    const FALLBACK_NET_POLL: Duration = Duration::from_secs(15);
    const MAX_ROAM_RETRIES: u32 = 5;

    native_active.store(true, std::sync::atomic::Ordering::Release);
    let _active_guard = NativeActiveGuard(native_active);

    let telemetry = engine.telemetry().clone();
    let net_notify = Arc::new(tokio::sync::Notify::new());
    let net_watcher = crate::platform::watch_network_changes(net_notify.clone());
    let has_os_watcher = net_watcher.is_some();

    let mut pending_logs = Vec::with_capacity(32);
    let mut log_deadline: Option<tokio::time::Instant> = None;
    let mut net_debounce: Option<tokio::time::Instant> = None;
    let mut roam_retry_deadline: Option<tokio::time::Instant> = None;
    let mut roam_retry_attempts: u32 = 0;
    let mut next_fallback_poll =
        (!has_os_watcher).then(|| tokio::time::Instant::now() + FALLBACK_NET_POLL);
    let mut last_fingerprint = tokio::task::spawn_blocking(
        crate::platform::direct_outbound_network_fingerprint,
    )
    .await
    .ok()
    .flatten();
    let mut last_totals: Option<(u64, u64, usize)> = None;
    let mut idle_since: Option<tokio::time::Instant> = None;
    let mut eco_armed = false;

    let base_tick_period = |current: StreamMode, eco_active: bool| -> Option<Duration> {
        if current.ui_visible {
            Some(Duration::from_secs(1))
        } else if current.track_traffic {
            Some(Duration::from_secs(5))
        } else if eco_active {
            Some(ECO_GOVERNOR_TICK)
        } else {
            None
        }
    };
    let mut current_mode = *mode.borrow_and_update();
    if !current_mode.ui_visible {
        eco_armed = true;
    }
    let mut next_tick = base_tick_period(current_mode, eco_armed)
        .map(|period| tokio::time::Instant::now() + period);

    loop {
        let log_sleep = async {
            match log_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let net_sleep = async {
            let earliest = match (net_debounce, roam_retry_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            match earliest {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let tick_sleep = async {
            match next_tick {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let fallback_sleep = async {
            match next_fallback_poll {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let watch_activity = next_tick.is_none() && !current_mode.ui_visible;

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                if !pending_logs.is_empty() {
                    let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                }
                break;
            }
            changed = mode.changed() => {
                if changed.is_err() { break; }
                current_mode = *mode.borrow_and_update();
                if current_mode.ui_visible {
                    idle_since = None;
                    eco_armed = false;
                    crate::platform::set_process_eco_qos(false);
                } else {
                    idle_since = Some(tokio::time::Instant::now());
                    eco_armed = true;
                }
                next_tick = base_tick_period(current_mode, eco_armed)
                    .map(|period| tokio::time::Instant::now() + period);
                continue;
            }
            _ = telemetry.wait_for_activity(), if watch_activity => {
                idle_since = None;
                eco_armed = true;
                let traffic = telemetry.traffic_snapshot();
                if traffic.upload_rate.saturating_add(traffic.download_rate) >= ECO_BURST_OFF_BPS {
                    crate::platform::set_process_eco_qos(false);
                }
                next_tick = Some(tokio::time::Instant::now() + ECO_GOVERNOR_TICK);
                continue;
            }
            received = logs.recv() => {
                match received {
                    Ok(entry) => {
                        pending_logs.push(streams::log_entry("core", entry.level, entry.message));
                        if pending_logs.len() >= 32 {
                            let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                            log_deadline = None;
                        } else if log_deadline.is_none() {
                            log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        pending_logs.push(streams::log_entry(
                            "core",
                            "warning",
                            format!("dropped {skipped} core log lines under burst load"),
                        ));
                        if log_deadline.is_none() {
                            log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {}
                }
                continue;
            }
            _ = log_sleep => {
                log_deadline = None;
                if !pending_logs.is_empty() {
                    let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                }
                continue;
            }
            _ = net_notify.notified(), if has_os_watcher => {
                roam_retry_attempts = 0;
                roam_retry_deadline = None;
                net_debounce = Some(tokio::time::Instant::now() + NET_DEBOUNCE);
                continue;
            }
            _ = net_sleep => {
                net_debounce = None;
                roam_retry_deadline = None;
                if let Ok(next_fp) = tokio::task::spawn_blocking(
                    crate::platform::direct_outbound_network_fingerprint,
                )
                .await
                {
                    let next_ifindex = next_fp.as_ref().map(|(index, _)| *index);
                    if next_fp != last_fingerprint || last_ifindex != next_ifindex {
                        let next_bind = tun_active
                            .load(std::sync::atomic::Ordering::Relaxed)
                            .then_some(next_ifindex)
                            .flatten();
                        match engine.on_network_change(next_bind) {
                            Ok(()) => {
                                last_fingerprint = next_fp;
                                last_ifindex = next_ifindex;
                                roam_retry_attempts = 0;
                            }
                            Err(error) => {
                                roam_retry_attempts = roam_retry_attempts.saturating_add(1);
                                if roam_retry_attempts <= MAX_ROAM_RETRIES {
                                    let backoff = Duration::from_secs(
                                        (1u64 << (roam_retry_attempts - 1).min(4)).min(15),
                                    );
                                    roam_retry_deadline = Some(tokio::time::Instant::now() + backoff);
                                }
                                pending_logs.push(streams::log_entry(
                                    "core",
                                    "warning",
                                    format!("network roaming rebind failed (attempt {roam_retry_attempts}): {error}"),
                                ));
                                if log_deadline.is_none() {
                                    log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                                }
                            }
                        }
                    } else {
                        roam_retry_attempts = 0;
                    }
                }
                continue;
            }
            _ = fallback_sleep => {
                next_fallback_poll = Some(tokio::time::Instant::now() + FALLBACK_NET_POLL);
                if let Ok(next_fp) = tokio::task::spawn_blocking(
                    crate::platform::direct_outbound_network_fingerprint,
                )
                .await
                {
                    let next_ifindex = next_fp.as_ref().map(|(index, _)| *index);
                    if next_fp != last_fingerprint || last_ifindex != next_ifindex {
                        let next_bind = tun_active
                            .load(std::sync::atomic::Ordering::Relaxed)
                            .then_some(next_ifindex)
                            .flatten();
                        match engine.on_network_change(next_bind) {
                            Ok(()) => {
                                last_fingerprint = next_fp;
                                last_ifindex = next_ifindex;
                                roam_retry_attempts = 0;
                                roam_retry_deadline = None;
                            }
                            Err(error) => {
                                roam_retry_attempts = roam_retry_attempts.saturating_add(1);
                                if roam_retry_attempts <= MAX_ROAM_RETRIES {
                                    let backoff = Duration::from_secs(
                                        (1u64 << (roam_retry_attempts - 1).min(4)).min(15),
                                    );
                                    roam_retry_deadline = Some(tokio::time::Instant::now() + backoff);
                                }
                                pending_logs.push(streams::log_entry(
                                    "core",
                                    "warning",
                                    format!("network roaming rebind failed (attempt {roam_retry_attempts}): {error}"),
                                ));
                                if log_deadline.is_none() {
                                    log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            _ = tick_sleep => {}
        }

        let visible = current_mode.ui_visible && current_mode.show_connections;
        let traffic = telemetry.traffic_snapshot();

        // Single authoritative EcoQoS governor while native IceCore runs:
        // unthrottle immediately on background bursts (including when track_traffic == false);
        // re-enable EcoQoS and park timer at 0 wakeups/s once idle for 10s with 0 active flows.
        if !current_mode.ui_visible {
            let total_rate = traffic.upload_rate.saturating_add(traffic.download_rate);
            if total_rate >= ECO_BURST_OFF_BPS {
                idle_since = None;
                eco_armed = true;
                crate::platform::set_process_eco_qos(false);
            } else if total_rate < ECO_IDLE_ON_BPS {
                let since = *idle_since.get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= ECO_IDLE_DELAY {
                    crate::platform::set_process_eco_qos(true);
                    if !current_mode.track_traffic && telemetry.active_connection_count() == 0 {
                        eco_armed = false;
                    }
                }
            }
        }

        next_tick = base_tick_period(current_mode, eco_armed)
            .map(|period| tokio::time::Instant::now() + period);

        if current_mode.ui_visible || current_mode.track_traffic {
            let snapshot_needed = visible
                || last_totals.is_none_or(|(up, down, conns)| {
                    up != traffic.upload_total || down != traffic.download_total || conns != 0
                });
            if snapshot_needed {
                let raw_connections = telemetry.connections_snapshot();
                let conn_count = raw_connections.len();
                let connections = raw_connections
                    .into_iter()
                    .map(|conn| {
                        let source = conn.source.parse::<SocketAddr>().ok();
                        let destination_ip = conn.host.parse::<IpAddr>().ok();
                        json!({
                            "id": conn.id,
                            "metadata": {
                                "host": destination_ip.is_none().then_some(&conn.host),
                                "destinationIP": destination_ip,
                                "destinationPort": conn.port.to_string(),
                                "sourceIP": source.map(|addr| addr.ip()),
                                "sourcePort": source.map(|addr| addr.port().to_string()),
                                "network": conn.network,
                                "type": conn.inbound,
                                "process": conn.process_name,
                                "processPath": conn.process_path,
                                "processId": conn.process_id,
                                "appLockId": conn.app_lock_id,
                                "policyGeneration": conn.policy_generation,
                            },
                            "chains": [conn.outbound],
                            "rule": conn.rule,
                            "rulePayload": conn.rule_payload,
                            "upload": conn.upload,
                            "download": conn.download,
                            "start": conn.start,
                        })
                    })
                    .collect::<Vec<_>>();
                last_totals = Some((traffic.upload_total, traffic.download_total, conn_count));
                let _ = events.send(StreamEvent::Connections {
                    port: NATIVE_STREAM_PORT,
                    payload: json!({
                        "uploadTotal": traffic.upload_total,
                        "downloadTotal": traffic.download_total,
                        "connections": connections,
                    }),
                    visible,
                });
            }
        }
        if current_mode.ui_visible {
            let _ = events.send(StreamEvent::Traffic(
                json!({"up": traffic.upload_rate, "down": traffic.download_rate}),
            ));
        }
    }
    drop(net_watcher);
}

fn check_ports(
    state: &CoreState,
    desired_ports: &HashSet<u16>,
    listen: IpAddr,
    controller_port: Option<u16>,
) -> Result<()> {
    let current_ports = state.active.as_ref().map(Backend::inbound_ports);
    for &port in desired_ports {
        if controller_port == Some(port)
            || (!current_ports.is_some_and(|ports| ports.contains(&port))
                && TcpListener::bind((listen, port)).is_err())
        {
            return Err(Error::ProxyPortUnavailable(port));
        }
    }
    Ok(())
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
    let inbound = inbound_ports(&config);
    manager.set_live_controller(Some((controller.clone(), false)));
    state.active = Some(Backend::Mihomo(Box::new(Active {
        child,
        managed_geo: false,
        #[cfg(windows)]
        _job: job,
        executable,
        config: config_file,
        config_value: config,
        controller,
        port,
        secret,
        cancel,
        redactor,
        inbound_ports: inbound,
        selector_targets: HashMap::new(),
        live_selection: None,
        logical_mode: RoutingMode::Rule,
        app_lock_active: false,
    })));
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

fn prepare_assets_in(assets: &Path, directory: &Path) -> Result<()> {
    for asset in ASSETS {
        let from = assets.join(asset);
        let destination = directory.join(asset);
        if from.is_file() && !destination.exists() {
            std::fs::copy(from, destination)?;
        }
    }
    Ok(())
}

async fn write_config_async(directory: PathBuf, config: Value) -> Result<ConfigFile> {
    tokio::task::spawn_blocking(move || write_config(&directory, &config))
        .await
        .map_err(|_| Error::CoreStartFailed)?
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
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    async fn echo_listener(marker: u8, socks: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                if socks {
                    let mut greeting = [0; 3];
                    socket.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    socket.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0; 10];
                    socket.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
                    socket
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                }
                let mut byte = [0; 1];
                socket.read_exact(&mut byte).await.unwrap();
                socket.write_all(&[marker, byte[0]]).await.unwrap();
                assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
            }
        });
        (port, task)
    }

    async fn through_native_socks(port: u16, target: u16, marker: u8) -> TcpStream {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        socket.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend(target.to_be_bytes());
        socket.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        socket.write_all(b"x").await.unwrap();
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [marker, b'x']);
        socket
    }

    fn socks_snapshot(proxy_port: u16) -> Snapshot {
        let node =
            crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{proxy_port}#Test"))
                .unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.store.selected_id = Some(node.id.clone());
        snapshot.store.servers.push(node);
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.desktop_settings.active_routing_profile_id = "global".into();
        snapshot
    }

    #[tokio::test]
    async fn reports_embedded_core_ready_without_an_external_executable() {
        let directory = tempfile::tempdir().unwrap();
        let core = CoreManager::new(
            directory.path().join("core"),
            directory.path().join("assets"),
        )
        .unwrap();
        let missing = directory.path().join(CORE);
        let path = missing.to_str().unwrap();
        assert!(!core.has_executable(None));
        assert!(core.status(None).await.core_ready);
        assert!(core.try_status(Some(path)).unwrap().core_ready);

        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.core_path = Some(path.into());
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Native;
        assert!(core.start(&snapshot).await.unwrap().core_ready);
        core.stop().await;
        assert!(core.status(Some(path)).await.core_ready);

        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Mihomo;
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::CoreMissing)
        ));
        assert!(!core.status(Some(path)).await.core_ready);

        let external = directory.path().join("custom-core.exe");
        std::fs::write(&external, []).unwrap();
        let configured = external.to_str().unwrap();
        assert!(core.status(Some(configured)).await.core_ready);
        assert_eq!(
            core.executable(Some(configured)),
            Some(external.canonicalize().unwrap())
        );
    }

    #[tokio::test]
    async fn auto_uses_external_fallback_for_raw_yaml_only() {
        let directory = tempfile::tempdir().unwrap();
        let core = CoreManager::new(
            directory.path().join("core"),
            directory.path().join("assets"),
        )
        .unwrap();
        let mut snapshot = socks_snapshot(1080);
        snapshot.store.servers[0].network = "unsupported-transport".into();
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::Mapping(_))
        ));
        snapshot.desktop_settings.config_override_yaml_enabled = true;
        snapshot.desktop_settings.config_override_yaml = "log-level: warning".into();
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::CoreMissing)
        ));
        assert!(core.status(None).await.core_ready);
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Native;
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::Mapping(_))
        ));
    }

    #[tokio::test]
    async fn native_groups_report_members_and_switch_the_live_selector() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let directory = tempfile::tempdir().unwrap();
            let core = CoreManager::new(directory.path().into(), directory.path().into()).unwrap();
            let (first_port, first) = echo_listener(b'A', true).await;
            let (next_port, next) = echo_listener(b'B', true).await;
            let snapshot = socks_snapshot(first_port);
            let mut config = icecore_adapter::compile_native_config_without_tun(&snapshot).unwrap();
            config.inbound.socks_port = Some(0);
            config
                .outbounds
                .retain(|outbound| outbound.name() != "PROXY");
            for (name, port) in [("First", first_port), ("Second", next_port)] {
                config.outbounds.push(
                    icecore_adapter::server_to_outbound(
                        &socks_snapshot(port).store.servers[0],
                        name.into(),
                        None,
                    )
                    .unwrap(),
                );
            }
            let members = vec!["First".into(), "Second".into()];
            config.outbounds.extend([
                OutboundConfig::Selector {
                    name: "PROXY".into(),
                    proxies: vec!["Regional".into(), "Balanced".into()],
                    selected: "Regional".into(),
                },
                OutboundConfig::Selector {
                    name: "Regional".into(),
                    proxies: members.clone(),
                    selected: "First".into(),
                },
                OutboundConfig::LoadBalance {
                    name: "Balanced".into(),
                    proxies: members,
                    strategy: icecore::BalanceStrategy::RoundRobin,
                },
            ]);
            let cancel = CancellationToken::new();
            {
                let mut state = core.state.lock().await;
                core.start_native(&mut state, &snapshot, config, &cancel)
                    .await
                    .unwrap();
            }
            let port = core
                .state
                .lock()
                .await
                .native()
                .unwrap()
                .engine
                .bound_ports()
                .socks_port
                .unwrap();
            let proxies = core.native_proxies().await.unwrap();
            let proxies = &proxies["proxies"];
            assert_eq!(proxies["PROXY"]["now"], "Regional");
            assert_eq!(proxies["PROXY"]["all"], json!(["Regional", "Balanced"]));
            assert_eq!(proxies["Regional"]["type"], "Selector");
            assert_eq!(proxies["Regional"]["now"], "First");
            assert_eq!(proxies["Balanced"]["type"], "LoadBalance");
            assert_eq!(proxies["Balanced"]["all"], json!(["First", "Second"]));
            assert!(proxies["Balanced"].get("now").is_none());
            assert_eq!(proxies["Second"]["type"], "Socks5");
            drop(through_native_socks(port, 80, b'A').await);
            assert!(!core.select_native_proxy("Regional", "missing").await);
            assert!(!core.select_native_proxy("Balanced", "Second").await);
            assert!(core.select_native_proxy("Regional", "Second").await);
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Regional"]["now"],
                "Second"
            );
            drop(through_native_socks(port, 80, b'B').await);
            assert!(core.flush_native_fakeip().await);
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Regional"]["now"],
                "Second"
            );
            core.stop().await;
            first.abort();
            next.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn native_core_forwards_reloads_switches_modes_and_stops() {
        tokio::time::timeout(Duration::from_secs(12), async {
            let directory = tempfile::tempdir().unwrap();
            let core = CoreManager::new(directory.path().into(), directory.path().into()).unwrap();
            let (first_port, first) = echo_listener(b'A', true).await;
            let (next_port, next) = echo_listener(b'B', true).await;
            let (target, direct) = echo_listener(b'D', false).await;
            let mut snapshot = socks_snapshot(first_port);
            let port = snapshot.app_settings.socks_port;
            let cancel = CancellationToken::new();
            assert!(!core.has_executable(None));
            let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
            assert!(
                matches!(core.start_with_selection(&snapshot, &cancel, true).await,
                Err(Error::ProxyPortUnavailable(unavailable)) if unavailable == port)
            );
            drop(occupied);
            let started = core
                .start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap();
            assert!(started.running && started.core_ready && !started.tun_enabled);
            assert_eq!(
                started.core_version.as_deref(),
                Some("IceCore 0.1.0 (Rust)")
            );
            assert_eq!(started.controller_port, None);
            assert_eq!(core.status(None).await, started);
            assert_eq!(core.try_status(None), Some(started.clone()));
            assert!(!core.is_tun_active().await);
            assert!(matches!(
                core.controller().await,
                Err(Error::CoreUnavailable)
            ));
            assert_eq!(
                core.switch_tun(false, &cancel).await.unwrap(),
                Some(started.clone())
            );
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Test"]["type"],
                "Socks5"
            );
            assert!(core.select_native_proxy("PROXY", "Test").await);

            let engine = core.state.lock().await.native().unwrap().engine.clone();
            let mut events = core.subscribe();
            core.set_connections_visible(true);
            let mut socket = through_native_socks(port, target, b'A').await;
            let id = loop {
                if let StreamEvent::Connections {
                    port,
                    payload,
                    visible: true,
                } = events.recv().await.unwrap()
                {
                    if payload["uploadTotal"] != 1 || payload["downloadTotal"] != 2 {
                        continue;
                    }
                    if let Some(connection) = payload["connections"]
                        .as_array()
                        .and_then(|rows| rows.first())
                    {
                        assert_eq!(port, NATIVE_STREAM_PORT);
                        assert_eq!(
                            connection["metadata"]["destinationPort"],
                            target.to_string()
                        );
                        assert_eq!(connection["chains"], json!(["PROXY"]));
                        assert_eq!(
                            core.traffic_context(port).unwrap().active_id,
                            started.active_server_id
                        );
                        break connection["id"].as_str().unwrap().to_owned();
                    }
                }
            };
            assert!(matches!(
                events.recv().await.unwrap(),
                StreamEvent::Traffic(_)
            ));
            assert!(core.close_native_connection(&id).await);
            assert!(!core.close_native_connection(&id).await);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            core.set_routing_mode(RoutingMode::Direct).await.unwrap();
            assert_eq!(core.native_routing_mode().await, Some(RoutingMode::Direct));
            let mut socket = through_native_socks(port, target, b'D').await;
            assert!(core.close_all_native_connections().await);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            let node =
                crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{next_port}#Next"))
                    .unwrap();
            snapshot.store.selected_id = Some(node.id.clone());
            snapshot.store.servers.push(node);
            let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            snapshot.app_settings.socks_port = blocked.local_addr().unwrap().port();
            assert!(matches!(
                core.start_with_selection(&snapshot, &cancel, true).await,
                Err(Error::ProxyPortUnavailable(_))
            ));
            assert_eq!(core.status(None).await, started);
            assert_eq!(core.native_routing_mode().await, Some(RoutingMode::Direct));
            snapshot.app_settings.socks_port = port;
            let reloaded = core
                .start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap();
            assert_eq!(reloaded.active_server_id, snapshot.store.selected_id);
            assert_eq!(reloaded.active_server_name.as_deref(), Some("Next"));
            assert!(Arc::ptr_eq(
                &engine,
                &core.state.lock().await.native().unwrap().engine
            ));
            let mut socket = through_native_socks(port, target, b'B').await;
            assert!(!core.stop().await.running);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err());
            assert!(core.traffic_context(NATIVE_STREAM_PORT).is_none());
            assert!(!core.close_all_native_connections().await);
            for server in [first, next, direct] {
                server.abort();
                assert!(server.await.unwrap_err().is_cancelled());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn native_geo_prefers_local_data_and_reuses_the_matcher() {
        let directory = tempfile::tempdir().unwrap();
        let assets = tempfile::tempdir().unwrap();
        let core = CoreManager::new(directory.path().into(), assets.path().into()).unwrap();
        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.active_routing_profile_id = "default".into();
        let config = icecore_adapter::compile_native_config(&snapshot).unwrap();
        std::fs::write(
            assets.path().join("geosite.dat"),
            b"\x0a\x15\x0a\x02CN\x12\x0f\x08\x02\x12\x0bassets.test",
        )
        .unwrap();
        let asset = core.load_native_geo(&config).await.unwrap().unwrap();
        assert!(asset.match_geosite("CN", "assets.test"));
        std::fs::write(
            directory.path().join("geosite.dat"),
            b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0alocal.test",
        )
        .unwrap();
        std::fs::write(
            assets.path().join("geoip.dat"),
            b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\x7f\x00\x00\x00\x10\x08",
        )
        .unwrap();
        let local = core.load_native_geo(&config).await.unwrap().unwrap();
        assert!(local.match_geosite("CN", "local.test"));
        assert!(local.match_geoip("CN", Ipv4Addr::LOCALHOST.into()));
        assert!(!local.match_geosite("CN", "assets.test"));
        assert!(Arc::ptr_eq(
            &local,
            &core.load_native_geo(&config).await.unwrap().unwrap()
        ));

        let cancel = CancellationToken::new();
        core.start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &local,
            &core.state.lock().await.native().unwrap().engine.geo()
        ));
        core.stop().await;
    }

    #[tokio::test]
    #[ignore = "requires the bundled Mihomo"]
    async fn switches_between_native_and_mihomo_on_the_same_port() {
        let directory = tempfile::tempdir().unwrap();
        let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), assets).unwrap();
        let mut snapshot = socks_snapshot(1080);
        let cancel = CancellationToken::new();
        let port = snapshot.app_settings.socks_port;
        assert_eq!(
            core.start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap()
                .controller_port,
            None
        );
        snapshot.desktop_settings.config_override_yaml_enabled = true;
        snapshot.desktop_settings.config_override_yaml = "log-level: warning".into();
        let mihomo = core
            .start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(mihomo.running && mihomo.controller_port.is_some());
        let controller = core.controller().await.unwrap();
        assert!(controller.version().await.is_ok());
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok());
        snapshot.desktop_settings.config_override_yaml_enabled = false;
        snapshot.desktop_settings.active_routing_profile_id = "default".into();
        let native = core
            .start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(native.running && native.controller_port.is_none());
        assert!(controller.version().await.is_err());
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok());
        let geo = core.state.lock().await.native().unwrap().engine.geo();
        assert!(geo.match_geosite("cn", "baidu.com"));
        assert!(geo.match_geoip("private", Ipv4Addr::LOCALHOST.into()));
        assert!(!core.stop().await.running);
    }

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
        core.prepare_assets_async().await.unwrap();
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
            matches!(core.start_with_selection(&snapshot, &CancellationToken::new(), false).await, Err(Error::ProxyPortUnavailable(port)) if port == snapshot.app_settings.socks_port)
        );
        drop(occupied);
        let started = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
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
        let before_config = core.state.lock().await.mihomo().unwrap().config.0.clone();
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
            core.state.lock().await.mihomo().unwrap().config.0,
            before_config
        );

        // A failed TUN reload restores the live selection along with the previous file.
        snapshot.desktop_settings.tun_enabled = true;
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await,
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
        core.start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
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
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await
                .unwrap()
                .controller_port,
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
            core.start_with_selection(&snapshot, &cancel, false).await,
            Err(Error::Cancelled)
        ));
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let reloaded = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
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

        let previous = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        snapshot.desktop_settings.tun_enabled = true;
        // Listener initialization rejects this before touching a real network adapter.
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await,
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
        let before_patch = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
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
            tokio::time::timeout(
                Duration::from_secs(15),
                core.start_with_selection(&snapshot, &CancellationToken::new(), false)
            )
            .await,
            Ok(Err(Error::TunApplyFailed))
        ));
        assert!(!core.status(None).await.running);
        snapshot.desktop_settings.tun_enabled = false;
        let recovered = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        assert!(recovered.running);
        assert!(!recovered.tun_enabled);
        core.stop().await;
    }
}
