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
    pub app_lock_active: bool,
    pub app_lock_intercept_active: bool,
    pub app_lock_standalone: bool,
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
        self.status.app_lock_active = false;
        self.status.app_lock_intercept_active = false;
        self.status.app_lock_standalone = false;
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
    standalone: bool,
    pump: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Clone, Copy, Default)]
struct NativeStartOptions {
    app_lock_reload: bool,
    standalone: bool,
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

    pub fn set_floating_ball_visible(&self, visible: bool) {
        let _ = self.stream_mode.send_if_modified(|mode| {
            if mode.floating_ball_visible == visible {
                return false;
            }
            mode.floating_ball_visible = visible;
            true
        });
    }

    pub fn set_tray_popup_visible(&self, visible: bool) {
        let _ = self.stream_mode.send_if_modified(|mode| {
            if mode.tray_popup_visible == visible {
                return false;
            }
            mode.tray_popup_visible = visible;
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
            let app_lock_only = active.config.tun.as_ref().is_some_and(|t| t.app_lock_only);
            let has_locks = active
                .config
                .app_lock
                .as_ref()
                .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));
            active
                .tun_active
                .store(live_tun, std::sync::atomic::Ordering::Relaxed);
            state.status.running = !active.standalone;
            state.status.tun_enabled = !active.standalone && live_tun && !app_lock_only;
            state.status.app_lock_standalone = active.standalone;
            state.status.app_lock_active = has_locks;
            state.status.app_lock_intercept_active = has_locks && live_tun;
        } else if let Some(Backend::Mihomo(active)) = state.active.as_ref() {
            state.status.app_lock_standalone = false;
            state.status.app_lock_active = active.app_lock_active;
            state.status.app_lock_intercept_active =
                active.app_lock_active && state.status.tun_enabled;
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
            state.status.app_lock_active = false;
            state.status.app_lock_intercept_active = false;
            state.status.app_lock_standalone = false;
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
        self.start_with_options(snapshot, cancel, true, false, false)
            .await
    }

    pub async fn start_with_intercept(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
        allow_transparent_app_lock: bool,
        app_lock_reload: bool,
    ) -> Result<RuntimeStatus> {
        self.start_with_options(
            snapshot,
            cancel,
            true,
            app_lock_reload,
            allow_transparent_app_lock,
        )
        .await
    }

    /// Starts (or reloads) native IceCore in standalone Proxifier App-Routing mode: global proxy
    /// stays stopped, no local proxy ports are bound, unmatched traffic flows `DIRECT`, and active
    /// App Lock rules are enforced transparently via Wintun.
    pub async fn start_app_lock_standalone(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        let mut state = cancel
            .run_until_cancelled(self.state.lock())
            .await
            .ok_or(Error::Cancelled)?;
        state.engine_mode = snapshot.desktop_settings.core_engine_mode;
        self.clear_exited_mihomo(&mut state);
        let (config, owners) = icecore_adapter::compile_native_app_lock_standalone(snapshot)
            .ok_or(Error::Mapping(
                "App Lock standalone mode requires IceCore and at least one enabled rule",
            ))?;
        self.start_native_with_options(
            &mut state,
            snapshot,
            config,
            owners,
            cancel,
            NativeStartOptions {
                app_lock_reload: true,
                standalone: true,
            },
        )
        .await
    }

    #[cfg(test)]
    async fn start_with_selection(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
        allow_native: bool,
    ) -> Result<RuntimeStatus> {
        self.start_with_options(snapshot, cancel, allow_native, false, false)
            .await
    }

    async fn start_with_options(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
        allow_native: bool,
        app_lock_reload: bool,
        allow_transparent_app_lock: bool,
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
            if let Some((config, owners)) = icecore_adapter::compile_native_runtime_with_intercept(
                snapshot,
                allow_transparent_app_lock,
            ) {
                let is_auto_transparent =
                    config.tun.as_ref().is_some_and(|t| t.enabled && t.app_lock_only);
                let result = self
                    .start_native_with_options(
                        &mut state,
                        snapshot,
                        config,
                        owners,
                        cancel,
                        NativeStartOptions {
                            app_lock_reload,
                            standalone: false,
                        },
                    )
                    .await;
                if let Err(ref error) = result {
                    if is_auto_transparent && error.is_tun_setup_failure() {
                        self.log(
                            "warning",
                            format!(
                                "Transparent App Lock intercept unavailable ({error}); continuing in standard proxy mode"
                            ),
                        );
                        if let Some((fallback_cfg, fallback_owners)) =
                            icecore_adapter::compile_native_runtime_with_intercept(snapshot, false)
                        {
                            return self
                                .start_native_with_options(
                                    &mut state,
                                    snapshot,
                                    fallback_cfg,
                                    fallback_owners,
                                    cancel,
                                    NativeStartOptions {
                                        app_lock_reload,
                                        standalone: false,
                                    },
                                )
                                .await;
                        }
                    }
                }
                return result;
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
                let should_close_connections = if app_lock_reload {
                    snapshot.desktop_settings.app_lock_close_connections
                } else {
                    crate::app::diff::mihomo_proxy_or_routing_changed(&active.config_value, &config)
                };
                *active.redactor.write().await = Redactor::from_config(&config);
                active.config = new_file;
                active.config_value = config;
                active.inbound_ports = desired_ports;
                // Close connections opened under the previous node/routing rules in the background
                // so browsers and long-lived sessions immediately use the new config without blocking reload.
                // Skip closing sockets when only non-routing fields or unused fast-selector nodes changed.
                if should_close_connections {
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
                    active.standalone,
                    active.engine.geo(),
                    state.status.clone(),
                )
            });
            self.stop_backend(&mut state).await;
            if let Err(error) =
                new_active(self, &mut state, executable, new_file, config, port, secret).await
            {
                if let Some((config, owners, standalone, geo, status)) = previous_native {
                    if let Ok(engine) = IceCoreEngine::start(config.clone()).await {
                        engine.set_geo(geo);
                        self.install_native(
                            &mut state,
                            Arc::new(engine),
                            config,
                            owners,
                            standalone,
                        );
                        state.status = status;
                        self.set_native_traffic_context(&state);
                    }
                }
                return Err(error);
            }
        }
        state.set_active_server(snapshot);
        state.status.tun_enabled = next_tun;
        state.status.app_lock_standalone = false;
        state.status.last_error = None;
        let app_lock_active = config_builder::has_active_app_locks(&snapshot.desktop_settings);
        state.status.app_lock_active = app_lock_active;
        state.status.app_lock_intercept_active = app_lock_active && next_tun;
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


    /// Removes modified or deleted node IDs from the running Mihomo process's
    /// fast-switch selector map when a store edit skipped full reload.
    pub async fn invalidate_mihomo_selectors(&self, before: &Snapshot, after: &Snapshot) {
        let mut state = self.state.lock().await;
        let Some(active) = state.mihomo_mut() else {
            return;
        };
        if active.selector_targets.is_empty() {
            return;
        }
        let selected_id = after.store.selected_id.as_deref();
        let groups_changed = before.store.local_groups.len() != after.store.local_groups.len()
            || before.store.subscriptions.len() != after.store.subscriptions.len()
            || before
                .store
                .local_groups
                .iter()
                .zip(&after.store.local_groups)
                .any(|(a, b)| {
                    a.id != b.id
                        || a.balance_strategy != b.balance_strategy
                        || a.balance_node_ids != b.balance_node_ids
                })
            || before
                .store
                .subscriptions
                .iter()
                .zip(&after.store.subscriptions)
                .any(|(a, b)| {
                    a.id != b.id
                        || a.balance_strategy != b.balance_strategy
                        || a.balance_node_ids != b.balance_node_ids
                });
        if groups_changed {
            active
                .selector_targets
                .retain(|id, _| Some(id.as_str()) == selected_id);
            return;
        }
        let after_by_id: HashMap<&str, &crate::models::ServerProfile> = after
            .store
            .servers
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();
        let mut changed_ids = HashSet::new();
        for prev in &before.store.servers {
            match after_by_id.get(prev.id.as_str()) {
                Some(next) if crate::app::diff::server_proxy_config_equal(prev, next) => {}
                _ => {
                    changed_ids.insert(prev.id.clone());
                }
            }
        }
        if changed_ids.is_empty() {
            return;
        }
        let has_composition = after.store.servers.iter().any(|n| n.composition.is_some());
        if has_composition {
            active
                .selector_targets
                .retain(|id, _| Some(id.as_str()) == selected_id);
        } else {
            active
                .selector_targets
                .retain(|id, _| Some(id.as_str()) == selected_id || !changed_ids.contains(id));
        }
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
        keep_app_lock_intercept: bool,
    ) -> Result<Option<RuntimeStatus>> {
        let mut state = cancel
            .run_until_cancelled(self.state.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let previous = state.status.tun_enabled;
        if let Some(Backend::Native(active)) = state.active.as_mut() {
            if active.standalone {
                return Ok(None);
            }
            let has_locks = active
                .config
                .app_lock
                .as_ref()
                .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));
            let target_app_lock_only = !enabled && keep_app_lock_intercept && has_locks;
            let target_tun_enabled = enabled || target_app_lock_only;
            let actual_tun = active.engine.is_tun_running();
            let current_app_lock_only =
                active.config.tun.as_ref().is_some_and(|t| t.app_lock_only);
            if actual_tun == target_tun_enabled && current_app_lock_only == target_app_lock_only {
                active
                    .tun_active
                    .store(actual_tun, std::sync::atomic::Ordering::Relaxed);
                state.status.tun_enabled = actual_tun && !target_app_lock_only;
                state.status.app_lock_intercept_active = has_locks && actual_tun;
                return Ok(Some(state.status.clone()));
            }
            let mut config = active.config.clone();
            let Some(tun) = config.tun.as_mut() else {
                return Ok(None);
            };
            tun.enabled = target_tun_enabled;
            tun.app_lock_only = target_app_lock_only;
            if target_tun_enabled && tun.wintun_path.is_none() {
                tun.wintun_path = self
                    .asset_path("wintun.dll")
                    .map(|path| path.to_string_lossy().into_owned());
            }
            config.outbound_interface_index = target_tun_enabled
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
            state.status.tun_enabled = live_tun && !target_app_lock_only;
            state.status.app_lock_intercept_active = has_locks && live_tun;
            state.status.last_error = None;
            self.log(
                "info",
                format!(
                    "IceCore global TUN enabled={}, transparent app-lock intercept={}",
                    state.status.tun_enabled, state.status.app_lock_intercept_active
                ),
            );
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

mod external_helpers;
mod native;
mod native_helpers;

pub use external_helpers::{free_port, secret};
use external_helpers::{
    check_ports, inbound_ports, new_active, prepare_assets_in, stop_child, validate,
    write_config_async, Job,
};
use native_helpers::{
    geo_file, native_error, native_legacy_proxy, native_ports, native_proxy_entry,
    native_proxy_kind, pump_native_telemetry, GeoCache, GeoCacheEntry,
};

#[cfg(test)]
mod tests;
