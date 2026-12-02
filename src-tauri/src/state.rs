use std::{
    borrow::Cow,
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Error, Result},
    mihomo::{
        config_builder,
        process::{CoreManager, RuntimeStatus},
    },
    models::{
        backup::validate_settings, AutostartMode, DesktopSettings, Subscription, SystemProxyMode,
    },
    parser::ParsedNodes,
    platform::{self, PlatformService, ProxyApply},
    services::{pac_server::PacServer, speedtest::Task, subscription},
    storage::db::{Database, Snapshot},
};

pub(crate) enum ImportData {
    Nodes(ParsedNodes),
    Subscription(Box<Subscription>),
    V2rayn(crate::parser::v2rayn::Backup),
}

pub struct AppState {
    pub database: Arc<Database>,
    pub core: Arc<CoreManager>,
    pub directory: PathBuf,
    pub platform: Box<dyn PlatformService>,
    pub pac: PacServer,
    pub tests: Task,
    pub subscriptions: Task,
    pub core_change: Task,
    pub changes: Mutex<()>,
    pub geo_updates: Mutex<()>,
    restoring_core: AtomicBool,
    published_status: std::sync::Mutex<Option<RuntimeStatus>>,
    pub(crate) imports: std::sync::Mutex<HashMap<String, (Instant, ImportData)>>,
    pub(crate) deep_links: std::sync::Mutex<Vec<crate::parser::ImportPreview>>,
}

impl AppState {
    pub fn open(app: &AppHandle) -> Result<Self> {
        let directory = app
            .path()
            .app_local_data_dir()
            .map_err(|_| Error::InvalidData)?;
        std::fs::create_dir_all(&directory)?;
        let packaged = app
            .path()
            .resource_dir()
            .map_err(|_| Error::InvalidData)?
            .join("resources");
        let development = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let assets = if cfg!(debug_assertions) && development.is_dir() {
            development
        } else {
            packaged
        };
        let database = Arc::new(Database::open(&directory.join("icedesk.sqlite3"))?);
        let core = Arc::new(CoreManager::new(directory.join("mihomo"), assets)?);
        let platform = platform::service(&directory);
        let _ = platform.recover_proxy()?;
        Ok(Self {
            database,
            core,
            directory,
            platform,
            pac: PacServer::default(),
            tests: Task::default(),
            subscriptions: Task::default(),
            core_change: Task::default(),
            changes: Mutex::new(()),
            geo_updates: Mutex::new(()),
            restoring_core: AtomicBool::new(true),
            published_status: std::sync::Mutex::default(),
            imports: std::sync::Mutex::default(),
            deep_links: std::sync::Mutex::default(),
        })
    }

    pub async fn bootstrap_runtime(&self, desktop: &DesktopSettings) -> Result<RuntimeStatus> {
        let path = desktop.core_path.as_deref();
        if !self.restoring_core.load(Ordering::Acquire) {
            if let Ok(_guard) = self.changes.try_lock() {
                let mut status = self.core.status(path).await;
                self.recover_proxy_if_stopped(&mut status).await?;
                return Ok(status);
            }
        }
        let published = self
            .published_status
            .lock()
            .map_err(|_| Error::InvalidData)?
            .clone();
        Ok(published
            .or_else(|| self.core.try_status(path))
            .unwrap_or_else(|| RuntimeStatus {
                core_ready: self.core.executable(path).is_some(),
                ..RuntimeStatus::default()
            }))
    }

    pub async fn restore_at_startup(&self, app: &AppHandle, enable_tun: bool) {
        let result = if enable_tun {
            let result = self.set_tun(app, true).await.map(|_| ());
            if let Err(error) = &result {
                if error.is_tun_setup_failure() || matches!(error, Error::CoreStartFailed) {
                    if let Err(fallback) = self.resume_saved_core(app, true).await {
                        self.core.log("error", fallback.to_string());
                    }
                }
            }
            result
        } else {
            self.resume_saved_core(app, false).await
        };
        if let Err(error) = result {
            self.core.record_startup_error(error.to_string()).await;
        }
        self.restoring_core.store(false, Ordering::Release);
    }

    async fn resume_saved_core(&self, app: &AppHandle, without_tun: bool) -> Result<()> {
        let _guard = self.changes.lock().await;
        if !without_tun && !self.database.resume_core()? {
            return Ok(());
        }
        let mut snapshot = self.database.base_snapshot()?;
        snapshot.desktop_settings.tun_enabled &= !without_tun;
        let core_path = snapshot.desktop_settings.core_path.as_deref();
        if !self.core.status(core_path).await.running {
            let mut tun_error = None;
            let mut status = match self.start(&snapshot).await {
                Err(error)
                    if snapshot.desktop_settings.tun_enabled
                        && (error.is_tun_setup_failure()
                            || matches!(error, Error::CoreStartFailed)) =>
                {
                    snapshot.desktop_settings.tun_enabled = false;
                    let status = self.start(&snapshot).await.inspect_err(|_| {
                        self.core.log("error", error.to_string());
                    })?;
                    tun_error = Some(error);
                    status
                }
                result => result?,
            };
            if snapshot.desktop_settings.system_proxy_mode == SystemProxyMode::Clear {
                if let Err(error) = self.apply_proxy(&snapshot, SystemProxyMode::Clear).await {
                    let _ = self.stop_inner().await;
                    return Err(error);
                }
                status.system_proxy_mode = SystemProxyMode::Clear;
            }
            publish(app, &snapshot, &status);
            if let Some(error) = tun_error {
                return Err(error);
            }
        }
        Ok(())
    }

    pub async fn runtime(&self) -> Result<RuntimeStatus> {
        let desktop = self.database.desktop_settings()?;
        let mut status = self.core.status(desktop.core_path.as_deref()).await;
        if needs_proxy_recovery(&status) {
            let _guard = self.changes.lock().await;
            status = self.core.status(desktop.core_path.as_deref()).await;
            self.recover_proxy_if_stopped(&mut status).await?;
        }
        Ok(status)
    }

    async fn recover_proxy_if_stopped(&self, status: &mut RuntimeStatus) -> Result<()> {
        if needs_proxy_recovery(status) {
            self.restore_proxy().await?;
            status.system_proxy_mode = SystemProxyMode::Unchanged;
        }
        Ok(())
    }

    pub async fn poll_runtime(&self, app: &AppHandle) -> Result<()> {
        let Ok(_guard) = self.changes.try_lock() else {
            return Ok(());
        };
        let desktop = self.database.desktop_settings()?;
        let mut status = self.core.status(desktop.core_path.as_deref()).await;
        self.recover_proxy_if_stopped(&mut status).await?;
        if self
            .published_status
            .lock()
            .map_err(|_| Error::InvalidData)?
            .as_ref()
            != Some(&status)
        {
            let snapshot = self.database.base_snapshot()?;
            publish(app, &snapshot, &status);
        }
        Ok(())
    }

    fn remember_status(&self, status: &RuntimeStatus) {
        if let Ok(mut previous) = self.published_status.lock() {
            *previous = Some(status.clone());
        }
    }

    fn publish_runtime(&self, app: &AppHandle, status: &RuntimeStatus) {
        self.remember_status(status);
        let _ = app.emit("runtime://status", status);
    }

    pub fn verify_tun(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.desktop_settings.tun_enabled {
            return Ok(());
        }
        if !self.wintun_ready() {
            return Err(Error::WintunMissing);
        }
        if !self.platform.is_elevated() {
            return Err(Error::TunNeedsElevation);
        }
        Ok(())
    }

    pub fn wintun_ready(&self) -> bool {
        self.core
            .asset_path("wintun.dll")
            .is_some_and(|path| platform::wintun_matches(&path))
    }

    pub async fn activate(&self, app: &AppHandle, id: &str) -> Result<()> {
        let _guard = self.changes.lock().await;
        let mut snapshot = self.database.base_snapshot()?;
        let node = snapshot
            .store
            .servers
            .iter()
            .find(|node| node.id == id)
            .ok_or(Error::NotFound)?;
        let desktop = &snapshot.desktop_settings;
        let switched = self
            .core
            .switch_server(
                id,
                &node.name,
                desktop.tun_enabled && self.platform.is_elevated(),
                desktop.system_proxy_mode,
            )
            .await;
        let (status, was_running) = if let Ok(Some(status)) = switched {
            (status, true)
        } else {
            let previous = self.core.status(desktop.core_path.as_deref()).await;
            let previous_id = snapshot.store.selected_id.replace(id.into());
            let result = self.start(&snapshot).await;
            snapshot.store.selected_id = previous_id;
            if result.is_err() && switched.is_err() {
                // The selector may have applied the request before its response was lost.
                self.restore_activation(&snapshot, previous.running).await;
            }
            (result?, previous.running)
        };
        if let Err(error) = self.database.save_active_node(id) {
            self.restore_activation(&snapshot, was_running).await;
            return Err(error);
        }
        snapshot.store.selected_id = Some(id.into());
        self.remember_status(&status);
        let _ = app.emit_to("main", "server://activated", &status);
        crate::services::tray::schedule_refresh(app, &snapshot, &status);
        Ok(())
    }

    async fn restore_activation(&self, snapshot: &Snapshot, was_running: bool) {
        if !was_running || self.start(snapshot).await.is_err() {
            let _ = self.stop_inner().await;
        }
    }

    pub async fn reload(&self, app: &AppHandle) -> Result<RuntimeStatus> {
        let task = self.core_change.start()?;
        let _guard = task
            .1
            .run_until_cancelled(self.changes.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let snapshot = self.database.base_snapshot()?;
        let was_running = self
            .core
            .status(snapshot.desktop_settings.core_path.as_deref())
            .await
            .running;
        let status = self.start_cancellable(&snapshot, &task.1).await?;
        if let Err(error) = self.database.set_resume_core(true) {
            if !was_running {
                let _ = self.stop_inner().await;
            }
            return Err(error);
        }
        publish(app, &snapshot, &status);
        Ok(status)
    }

    pub async fn start(&self, snapshot: &Snapshot) -> Result<RuntimeStatus> {
        self.start_cancellable(snapshot, &CancellationToken::new())
            .await
    }

    async fn start_cancellable(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        let snapshot = if snapshot.desktop_settings.tun_enabled && !self.platform.is_elevated() {
            // Keep the saved preference so an elevated launch can restore TUN later.
            let mut without_tun = snapshot.clone();
            without_tun.desktop_settings.tun_enabled = false;
            Cow::Owned(without_tun)
        } else {
            Cow::Borrowed(snapshot)
        };
        self.verify_tun(&snapshot)?;
        let status = self.core.start_cancellable(&snapshot, cancel).await?;
        let mode = snapshot.desktop_settings.system_proxy_mode;
        if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) {
            if let Err(error) = self.apply_proxy(&snapshot, mode).await {
                let _ = self.stop_inner().await;
                return Err(error);
            }
        }
        Ok(RuntimeStatus {
            system_proxy_mode: if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) {
                mode
            } else {
                status.system_proxy_mode
            },
            ..status
        })
    }

    pub async fn apply_proxy(&self, snapshot: &Snapshot, mode: SystemProxyMode) -> Result<()> {
        let desktop = &snapshot.desktop_settings;
        match mode {
            SystemProxyMode::Auto => {
                let port = subscription::http_port(snapshot).ok_or(Error::CoreUnavailable)?;
                let exceptions = if desktop.system_proxy_not_local
                    && !desktop
                        .system_proxy_exceptions
                        .split(';')
                        .any(|item| item.eq_ignore_ascii_case("<local>"))
                {
                    format!("{};<local>", desktop.system_proxy_exceptions)
                } else if !desktop.system_proxy_not_local {
                    desktop
                        .system_proxy_exceptions
                        .split(';')
                        .filter(|item| !item.eq_ignore_ascii_case("<local>"))
                        .collect::<Vec<_>>()
                        .join(";")
                } else {
                    desktop.system_proxy_exceptions.clone()
                };
                self.platform
                    .set_system_proxy(&ProxyApply::Automatic { port, exceptions })?;
                self.pac.stop().await;
            }
            SystemProxyMode::Pac => {
                let port = subscription::http_port(snapshot).ok_or(Error::CoreUnavailable)?;
                let url = self
                    .pac
                    .start(desktop.pac_port, port, &desktop.pac_rules)
                    .await?;
                self.platform.set_system_proxy(&ProxyApply::Pac { url })?;
            }
            SystemProxyMode::Clear => {
                self.platform.clear_system_proxy()?;
                self.pac.stop().await;
            }
            SystemProxyMode::Unchanged => {
                self.restore_proxy().await?;
            }
        }
        self.core.set_system_proxy(mode).await;
        Ok(())
    }

    pub async fn restore_proxy(&self) -> Result<()> {
        self.platform.recover_proxy()?;
        self.pac.stop().await;
        self.core.set_system_proxy(SystemProxyMode::Unchanged).await;
        Ok(())
    }

    pub async fn stop_inner(&self) -> Result<RuntimeStatus> {
        let restored = self.restore_proxy().await;
        let status = self.core.stop().await;
        restored?;
        Ok(status)
    }

    pub async fn stop(&self, app: &AppHandle) -> Result<RuntimeStatus> {
        let _guard = self.changes.lock().await;
        self.database.set_resume_core(false)?;
        let status = self.stop_inner().await?;
        publish(app, &self.database.base_snapshot()?, &status);
        Ok(status)
    }

    pub async fn shutdown(&self) {
        let _guard = self.changes.lock().await;
        let _ = self.stop_inner().await;
    }

    pub async fn select_group(&self, app: &AppHandle, group: Option<&str>) -> Result<()> {
        let _guard = self.changes.lock().await;
        if self.database.select_group(group)? {
            let _ = app.emit_to("main", "group://selected", group);
            let snapshot = self.database.base_snapshot()?;
            let status = self
                .core
                .status(snapshot.desktop_settings.core_path.as_deref())
                .await;
            crate::services::tray::schedule_refresh(app, &snapshot, &status);
        }
        Ok(())
    }

    pub async fn set_tun(&self, app: &AppHandle, enabled: bool) -> Result<RuntimeStatus> {
        let task = self.core_change.start()?;
        let _guard = task
            .1
            .run_until_cancelled(self.changes.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let mut snapshot = self.database.base_snapshot()?;
        snapshot.desktop_settings.tun_enabled = enabled;
        self.verify_tun(&snapshot)?;
        let before = self
            .core
            .status(snapshot.desktop_settings.core_path.as_deref())
            .await;
        let status = match self.apply_tun(&snapshot, &task.1).await {
            Ok(status) => status,
            Err(error) => {
                let core_path = snapshot.desktop_settings.core_path.as_deref();
                if before.running && !self.core.status(core_path).await.running {
                    snapshot.desktop_settings.tun_enabled = before.tun_enabled;
                    match self.start(&snapshot).await {
                        Ok(status) => publish(app, &snapshot, &status),
                        Err(fallback) => {
                            self.core.log("error", fallback.to_string());
                            let _ = self.stop_inner().await;
                        }
                    }
                }
                return Err(error);
            }
        };
        let resume_core = if snapshot.store.selected_id.is_none() {
            Some(false)
        } else if status.running && (!before.running || before.tun_enabled != status.tun_enabled) {
            Some(true)
        } else {
            None
        };
        if let Err(error) = self.database.set_tun_enabled(enabled, resume_core) {
            if status.running && !before.running {
                let _ = self.stop_inner().await;
            } else if status.tun_enabled != before.tun_enabled {
                snapshot.desktop_settings.tun_enabled = before.tun_enabled;
                if self
                    .apply_tun(&snapshot, &CancellationToken::new())
                    .await
                    .is_err()
                {
                    let _ = self.stop_inner().await;
                }
            }
            return Err(error);
        }
        publish(app, &snapshot, &status);
        let _ = app.emit("data://changed", ());
        Ok(status)
    }

    async fn apply_tun(
        &self,
        snapshot: &Snapshot,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        let enabled = snapshot.desktop_settings.tun_enabled;
        if let Some(status) = self.core.switch_tun(enabled, cancel).await? {
            return Ok(status);
        }
        let status = self
            .core
            .status(snapshot.desktop_settings.core_path.as_deref())
            .await;
        if enabled || status.running {
            self.start_cancellable(snapshot, cancel).await
        } else {
            Ok(status)
        }
    }

    pub async fn save(
        &self,
        app: &AppHandle,
        may_reload: bool,
        edit: impl FnOnce(&mut Snapshot) -> Result<()>,
    ) -> Result<Snapshot> {
        let _guard = self.changes.lock().await;
        let before = self.database.base_snapshot()?;
        let mut proposal = before.clone();
        edit(&mut proposal)?;
        validate_settings(&proposal.app_settings)?;
        crate::models::backup::validate_store(
            &proposal.store,
            proposal.desktop_settings.allow_insecure_subscriptions,
        )?;
        config_builder::check_settings(&proposal.app_settings, &proposal.desktop_settings)?;
        let before_status = self
            .core
            .status(before.desktop_settings.core_path.as_deref())
            .await;
        let mut runtime_changed = false;
        if before_status.running && proposal.store.selected_id.is_none() {
            self.stop_inner().await?;
            runtime_changed = true;
        } else if before_status.running && may_reload {
            let needs_reload = before.desktop_settings.core_path
                != proposal.desktop_settings.core_path
                || config_builder::build(&before, 0, "").ok().as_ref()
                    != Some(&config_builder::build(&proposal, 0, "")?);
            if needs_reload {
                self.start(&proposal).await?;
                runtime_changed = true;
            }
        }
        let previous_autostart = before.desktop_settings.autostart_mode();
        let next_autostart = proposal.desktop_settings.autostart_mode();
        let autostart_changed = previous_autostart != next_autostart;
        let result = async {
            if autostart_changed {
                set_autostart(app, previous_autostart, next_autostart).await?;
            }
            let resume_core = runtime_changed.then_some(true);
            let saved = self.database.mutate_with_resume_core(resume_core, |data| {
                *data = proposal;
                Ok(())
            });
            if saved.is_err() && autostart_changed {
                if let Err(error) = set_autostart(app, next_autostart, previous_autostart).await {
                    self.core.log("error", error.to_string());
                }
            }
            saved
        }
        .await;
        let snapshot = match result {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if runtime_changed && (!before_status.running || self.start(&before).await.is_err())
                {
                    let _ = self.stop_inner().await;
                }
                return Err(error);
            }
        };
        let status = self
            .core
            .status(snapshot.desktop_settings.core_path.as_deref())
            .await;
        publish(app, &snapshot, &status);
        let _ = app.emit("data://changed", ());
        Ok(snapshot)
    }
}

async fn set_autostart(
    app: &AppHandle,
    previous: AutostartMode,
    next: AutostartMode,
) -> Result<()> {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .platform
            .set_autostart(previous, next)
    })
    .await
    .map_err(|_| Error::AutostartFailed)?
}

pub fn publish(app: &AppHandle, snapshot: &Snapshot, status: &RuntimeStatus) {
    app.state::<AppState>().publish_runtime(app, status);
    crate::services::tray::schedule_refresh(app, snapshot, status);
}

fn needs_proxy_recovery(status: &RuntimeStatus) -> bool {
    !status.running
        && matches!(
            status.system_proxy_mode,
            SystemProxyMode::Auto | SystemProxyMode::Pac
        )
}
