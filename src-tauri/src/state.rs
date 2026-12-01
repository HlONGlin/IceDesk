use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Instant};

use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Error, Result},
    mihomo::{
        config_builder,
        process::{CoreManager, RuntimeStatus},
    },
    models::{backup::validate_settings, Subscription, SystemProxyMode},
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
            imports: std::sync::Mutex::default(),
            deep_links: std::sync::Mutex::default(),
        })
    }

    pub async fn runtime(&self) -> Result<RuntimeStatus> {
        let desktop = self.database.desktop_settings()?;
        let mut status = self.core.status(desktop.core_path.as_deref()).await;
        if !status.running
            && matches!(
                status.system_proxy_mode,
                SystemProxyMode::Auto | SystemProxyMode::Pac
            )
        {
            let _guard = self.changes.lock().await;
            status = self.core.status(desktop.core_path.as_deref()).await;
            if !status.running {
                self.restore_proxy().await?;
                status.system_proxy_mode = SystemProxyMode::Unchanged;
            }
        }
        Ok(status)
    }

    pub fn verify_tun(&self, snapshot: &Snapshot) -> Result<()> {
        if !snapshot.desktop_settings.tun_enabled {
            return Ok(());
        }
        if !self.wintun_ready() {
            return Err(Error::WintunMissing);
        }
        if !self.platform.is_elevated() {
            return Err(Error::NeedElevation);
        }
        Ok(())
    }

    pub fn wintun_ready(&self) -> bool {
        self.core
            .asset_path("wintun.dll")
            .is_some_and(|path| platform::wintun_matches(&path))
    }

    pub async fn activate(&self, app: &AppHandle, id: &str) -> Result<Snapshot> {
        let _guard = self.changes.lock().await;
        let before = self.database.base_snapshot()?;
        let mut proposal = before.clone();
        if !proposal.store.servers.iter().any(|node| node.id == id) {
            return Err(Error::NotFound);
        }
        proposal.store.selected_id = Some(id.into());
        self.start(&proposal).await?;
        let snapshot = self.database.mutate(|data| {
            data.store.selected_id = Some(id.into());
            Ok(())
        });
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if self.start(&before).await.is_err() {
                    let _ = self.stop_inner().await;
                }
                return Err(error);
            }
        };
        publish(
            app,
            &snapshot,
            &self
                .core
                .status(snapshot.desktop_settings.core_path.as_deref())
                .await,
        );
        let _ = app.emit("data://changed", ());
        Ok(snapshot)
    }

    pub async fn reload(&self, app: &AppHandle) -> Result<RuntimeStatus> {
        let task = self.core_change.start()?;
        let _guard = task
            .1
            .run_until_cancelled(self.changes.lock())
            .await
            .ok_or(Error::Cancelled)?;
        let snapshot = self.database.base_snapshot()?;
        let status = self.start_cancellable(&snapshot, &task.1).await?;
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
        self.verify_tun(snapshot)?;
        let status = self.core.start_cancellable(snapshot, cancel).await?;
        let mode = snapshot.desktop_settings.system_proxy_mode;
        if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) {
            if let Err(error) = self.apply_proxy(snapshot, mode).await {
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
        let status = self.stop_inner().await?;
        publish(app, &self.database.base_snapshot()?, &status);
        Ok(status)
    }

    pub async fn shutdown(&self) {
        let _guard = self.changes.lock().await;
        let _ = self.stop_inner().await;
    }

    pub async fn select_group(&self, app: &AppHandle, group: Option<&str>) -> Result<()> {
        self.save(app, false, |snapshot| {
            let store = &mut snapshot.store;
            if group.is_some_and(|id| {
                !store.local_groups.iter().any(|group| group.id == id)
                    && !store.subscriptions.iter().any(|group| group.id == id)
            }) {
                return Err(Error::NotFound);
            }
            store.selected_group_id = group.map(str::to_owned);
            Ok(())
        })
        .await?;
        Ok(())
    }

    pub async fn save(
        &self,
        app: &AppHandle,
        may_reload: bool,
        edit: impl FnOnce(&mut Snapshot) -> Result<()>,
    ) -> Result<Snapshot> {
        self.save_inner(app, may_reload, false, &CancellationToken::new(), edit)
            .await
    }

    pub async fn set_tun(&self, app: &AppHandle, enabled: bool) -> Result<RuntimeStatus> {
        let task = self.core_change.start()?;
        self.save_inner(app, true, enabled, &task.1, |snapshot| {
            snapshot.desktop_settings.tun_enabled = enabled;
            self.verify_tun(snapshot)
        })
        .await?;
        self.runtime().await
    }

    async fn save_inner(
        &self,
        app: &AppHandle,
        may_reload: bool,
        start_when_stopped: bool,
        cancel: &CancellationToken,
        edit: impl FnOnce(&mut Snapshot) -> Result<()>,
    ) -> Result<Snapshot> {
        let _guard = cancel
            .run_until_cancelled(self.changes.lock())
            .await
            .ok_or(Error::Cancelled)?;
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
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let mut runtime_changed = false;
        if before_status.running && proposal.store.selected_id.is_none() {
            self.stop_inner().await?;
            runtime_changed = true;
        } else if start_when_stopped || (before_status.running && may_reload) {
            let needs_reload = !before_status.running
                || before.desktop_settings.core_path != proposal.desktop_settings.core_path
                || config_builder::build(&before, 0, "").ok().as_ref()
                    != Some(&config_builder::build(&proposal, 0, "")?);
            if needs_reload {
                self.start_cancellable(&proposal, cancel).await?;
                runtime_changed = true;
            }
        }
        let result = self.database.mutate(|data| {
            *data = proposal;
            Ok(())
        });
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

pub fn publish(app: &AppHandle, snapshot: &Snapshot, status: &RuntimeStatus) {
    let _ = app.emit("runtime://status", status);
    let handle = app.clone();
    let snapshot = snapshot.clone();
    let status = status.clone();
    let _ = app.run_on_main_thread(move || {
        crate::services::tray::sync_window(&handle, &snapshot.desktop_settings);
        let _ = crate::services::tray::refresh(&handle, &snapshot, &status);
    });
}
