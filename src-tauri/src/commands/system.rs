use std::{
    path::Path,
    time::{Duration, SystemTime},
};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::{
    error::{Error, Result},
    mihomo::{process::RuntimeStatus, streams::LogEntry},
    platform::UwpApp,
    services::{
        subscription,
        updater::{self, UpdateInfo, UpdateProgress, Upgrade},
    },
    state::AppState,
    storage::db::{NodeTraffic, Snapshot},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bootstrap {
    #[serde(flatten)]
    snapshot: Snapshot,
    runtime_status: RuntimeStatus,
    is_admin: bool,
    wintun_ready: bool,
    platform: &'static str,
    version: &'static str,
    recent_logs: Vec<LogEntry>,
    release: Option<Upgrade>,
}

#[tauri::command]
pub async fn bootstrap_state(state: State<'_, AppState>) -> Result<Bootstrap> {
    let snapshot = state.snapshot_with_pending_traffic()?;
    let mut runtime_status = state.bootstrap_runtime(&snapshot.desktop_settings).await?;
    if !runtime_status.running {
        runtime_status.active_server_id = snapshot.store.selected_id.clone();
        runtime_status.active_server_name = snapshot
            .store
            .servers
            .iter()
            .find(|node| Some(&node.id) == snapshot.store.selected_id.as_ref())
            .map(|node| node.name.clone());
    }
    let recent_logs = state
        .recent_logs
        .lock()
        .map(|logs| logs.snapshot())
        .unwrap_or_default();
    let release = state
        .latest_release
        .lock()
        .ok()
        .and_then(|release| release.clone());
    Ok(Bootstrap {
        snapshot,
        runtime_status,
        is_admin: state.platform.is_elevated(),
        wintun_ready: state.wintun_ready(),
        platform: std::env::consts::OS,
        version: env!("CARGO_PKG_VERSION"),
        recent_logs,
        release,
    })
}

#[tauri::command]
pub async fn get_node_traffic_totals(
    state: State<'_, AppState>,
) -> Result<std::collections::HashMap<String, NodeTraffic>> {
    state.traffic_totals()
}

#[tauri::command]
pub fn open_config_dir(state: State<'_, AppState>) -> Result<()> {
    state.platform.open_directory(&state.directory)
}

#[tauri::command]
pub fn open_log_dir(state: State<'_, AppState>) -> Result<()> {
    state.flush_logs();
    let logs = state.directory.join("logs");
    std::fs::create_dir_all(&logs)?;
    state.platform.open_directory(&logs)
}

#[tauri::command]
pub async fn restart_as_admin(
    app: AppHandle,
    state: State<'_, AppState>,
    enable_tun_after_restart: bool,
) -> Result<()> {
    if state.platform.is_elevated() {
        if enable_tun_after_restart {
            state.set_tun(&app, true).await?;
        }
        return Ok(());
    }
    if enable_tun_after_restart && !state.wintun_ready() {
        return Err(Error::WintunMissing);
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle
            .state::<AppState>()
            .platform
            .restart_as_admin(enable_tun_after_restart)
    })
    .await
    .map_err(|_| Error::Platform)??;
    state.mark_exiting();
    state.core_change.cancel();
    state.shutdown().await;
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn list_uwp_apps(app: AppHandle) -> Result<Vec<UwpApp>> {
    tauri::async_runtime::spawn_blocking(move || app.state::<AppState>().platform.list_uwp_apps())
        .await
        .map_err(|_| crate::error::Error::Platform)?
}

#[tauri::command]
pub async fn apply_uwp_exemptions(app: AppHandle, sids: Vec<String>) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>().platform.set_uwp_exemptions(&sids)
    })
    .await
    .map_err(|_| crate::error::Error::Platform)?
}

fn emit_update_progress(app: &AppHandle, progress: UpdateProgress) {
    let _ = app.emit_to("main", "update://progress", progress);
}

/// Prefer the active local proxy whenever Mihomo is running so updates stay fast
/// without forcing users to toggle settings manually.
async fn active_proxy_channel(state: &AppState) -> Option<subscription::Channel> {
    if !state.runtime().await.ok().is_some_and(|status| status.running) {
        return None;
    }
    let snapshot = state.database.base_snapshot().ok()?;
    subscription::channel(&snapshot).ok()
}

#[tauri::command]
pub async fn check_updates(app: AppHandle, state: State<'_, AppState>) -> Result<UpdateInfo> {
    let channel = active_proxy_channel(&state).await;
    let via_proxy = channel.is_some();
    emit_update_progress(
        &app,
        UpdateProgress::stage("check", "checking", "IceDesk · Mihomo", via_proxy, false),
    );
    state.core.prepare_assets()?;
    match updater::check(state.core.directory(), channel.as_ref()).await {
        Ok(info) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("check", "done", info.mihomo.version.clone(), via_proxy, true),
            );
            Ok(info)
        }
        Err(error) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("check", "error", "IceDesk · Mihomo", via_proxy, true),
            );
            Err(error)
        }
    }
}

async fn startup_update_channel(
    state: &AppState,
    require_proxy: bool,
) -> Result<Option<subscription::Channel>> {
    if let Some(channel) = active_proxy_channel(state).await {
        return Ok(Some(channel));
    }
    if require_proxy {
        return Err(Error::CoreUnavailable);
    }
    Ok(None)
}

#[tauri::command]
pub fn copy_terminal_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    shell: String,
) -> Result<()> {
    crate::services::terminal::copy(&app, &state.database.base_snapshot()?, &shell)
}

#[tauri::command]
pub fn geo_status(state: State<'_, AppState>) -> Result<Vec<updater::GeoVersion>> {
    state.core.prepare_assets()?;
    Ok(updater::geo_status(state.core.directory()))
}

#[tauri::command]
pub async fn update_app(app: AppHandle, state: State<'_, AppState>) -> Result<String> {
    let settings = state.database.desktop_settings()?;
    let channel = active_proxy_channel(&state).await;
    let via_proxy = channel.is_some();
    let current_exe = std::env::current_exe()?;
    let updates_dir = state.directory.join("updates");
    let emitter_app = app.clone();
    let prepared = match updater::prepare_app_update(
        &updates_dir,
        &current_exe,
        &settings.geo_source_mirror,
        channel.as_ref(),
        move |progress| emit_update_progress(&emitter_app, progress),
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("app", "error", "IceDesk", via_proxy, true),
            );
            return Err(error);
        }
    };
    let version = prepared.version.clone();
    emit_update_progress(
        &app,
        UpdateProgress::stage(
            "app",
            "installing",
            format!("IceDesk {version}"),
            via_proxy,
            false,
        ),
    );
    state.core_change.cancel();
    state.shutdown().await;
    if let Err(error) = updater::apply_prepared_app_update(&prepared, &current_exe, std::process::id())
    {
        emit_update_progress(
            &app,
            UpdateProgress::stage("app", "error", format!("IceDesk {version}"), via_proxy, true),
        );
        return Err(error);
    }
    emit_update_progress(
        &app,
        UpdateProgress::stage("app", "done", format!("IceDesk {version}"), via_proxy, true),
    );
    let exit_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        exit_handle.state::<AppState>().request_exit(&exit_handle);
    });
    Ok(version)
}

#[tauri::command]
pub async fn update_mihomo_core(app: AppHandle, state: State<'_, AppState>) -> Result<Snapshot> {
    let settings = state.database.desktop_settings()?;
    let channel = active_proxy_channel(&state).await;
    let via_proxy = channel.is_some();
    state.core.prepare_assets()?;
    let emitter_app = app.clone();
    let path = match updater::core(
        state.core.directory(),
        &settings.geo_source_mirror,
        channel.as_ref(),
        move |progress| emit_update_progress(&emitter_app, progress),
    )
    .await
    {
        Ok(path) => path,
        Err(error) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("core", "error", "Mihomo", via_proxy, true),
            );
            return Err(error);
        }
    };
    if !state.core.asset_present("geoip.dat")
        || !state.core.asset_present("geosite.dat")
        || !state.core.asset_present("country.mmdb")
    {
        let _guard = state.geo_updates.lock().await;
        let geo_app = app.clone();
        if let Err(error) = updater::geo(
            state.core.directory(),
            &settings.geo_source_mirror,
            channel.as_ref(),
            move |progress| emit_update_progress(&geo_app, progress),
        )
        .await
        {
            emit_update_progress(
                &app,
                UpdateProgress::stage("core", "error", "Geo", via_proxy, true),
            );
            return Err(error);
        }
    }
    let result = state
        .save_ui(&app, true, |snapshot| {
            snapshot.desktop_settings.core_path = Some(path.to_string_lossy().into_owned());
            Ok(())
        })
        .await;
    match result {
        Ok(snapshot) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("core", "done", "Mihomo", via_proxy, true),
            );
            Ok(snapshot)
        }
        Err(error) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("core", "error", "Mihomo", via_proxy, true),
            );
            Err(error)
        }
    }
}

#[tauri::command]
pub async fn update_geo_assets(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<String>> {
    let _guard = state.geo_updates.lock().await;
    let directory = state.core.directory();
    let mirror = state.database.desktop_settings()?.geo_source_mirror;
    let channel = active_proxy_channel(&state).await;
    let via_proxy = channel.is_some();
    let emitter_app = app.clone();
    let assets = match updater::geo(directory, &mirror, channel.as_ref(), move |progress| {
        emit_update_progress(&emitter_app, progress)
    })
    .await
    {
        Ok(assets) => assets,
        Err(error) => {
            emit_update_progress(
                &app,
                UpdateProgress::stage("geo", "error", "Geo", via_proxy, true),
            );
            return Err(error);
        }
    };
    updater::record_geo_check(directory)?;
    if state.core.reload_native_geo().await.ok() != Some(true)
        && state.runtime().await.ok().is_some_and(|status| status.running)
    {
        let _ = state.reload(&app).await;
    }
    emit_update_progress(
        &app,
        UpdateProgress::stage("geo", "done", assets.join(" · "), via_proxy, true),
    );
    Ok(assets)
}

pub fn schedule_geo_updates(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let notify = state.schedule_notify.clone();
        let mut retry_delay: Option<Duration> = Some(Duration::from_secs(15));
        loop {
            let wait = if let Some(delay) = retry_delay.take() {
                Some(delay)
            } else {
                state
                    .database
                    .desktop_settings()
                    .ok()
                    .and_then(|settings| {
                        let interval =
                            Duration::from_secs(settings.geo_update_interval_hours.min(720) * 3600);
                        updater::geo_next_due_in(state.core.directory(), interval, SystemTime::now())
                    })
                    .map(|wait| wait.max(Duration::from_secs(1)))
            };
            match wait {
                Some(delay) => {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = notify.notified() => continue,
                    }
                }
                None => {
                    notify.notified().await;
                    continue;
                }
            }
            let Ok(_guard) = state.geo_updates.try_lock() else {
                retry_delay = Some(Duration::from_secs(60));
                continue;
            };
            let Ok(settings) = state.database.desktop_settings() else {
                retry_delay = Some(Duration::from_secs(300));
                continue;
            };
            let directory = state.core.directory();
            let interval = Duration::from_secs(settings.geo_update_interval_hours.min(720) * 3600);
            if !updater::geo_update_due(directory, interval, SystemTime::now()) {
                continue;
            }
            let result = if let Some(controller) = state.core.geo_controller().await {
                controller
                    .refresh_geo()
                    .await
                    .and_then(|()| updater::record_geo_check(directory))
            } else if state.core.is_native_active() {
                let channel = active_proxy_channel(&state).await;
                updater::geo(directory, &settings.geo_source_mirror, channel.as_ref(), |_| {})
                    .await
                    .and_then(|_| updater::record_geo_check(directory))
            } else {
                retry_delay = Some(Duration::from_secs(300));
                continue;
            };
            if result.is_ok() && state.core.is_native_active() {
                if let Err(error) = state.core.reload_native_geo().await {
                    state.core.log(
                        "warning",
                        format!("Geo routing databases updated, hot-reload failed: {error}"),
                    );
                } else {
                    state.core.log("info", "Updated Geo routing databases for IceCore".into());
                }
            }
            if result.is_err() {
                retry_delay = Some(Duration::from_secs(30 * 60));
                state.core.log(
                    "warning",
                    "Geo routing update failed. Retrying in 30 minutes.".into(),
                );
            }
        }
    });
}

#[tauri::command]
pub async fn set_core_path(
    app: AppHandle,
    state: State<'_, AppState>,
    path: Option<String>,
) -> Result<Snapshot> {
    if path
        .as_deref()
        .is_some_and(|path| state.core.executable(Some(path)).is_none())
    {
        return Err(crate::error::Error::CoreMissing);
    }
    state
        .save_ui(&app, true, |data| {
            data.desktop_settings.core_path = path;
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn export_diagnostics(state: State<'_, AppState>, path: String) -> Result<()> {
    let runtime = state.runtime().await?;
    let snapshot = state.database.base_snapshot()?;
    let is_native = state.core.is_native_active();
    let active_engine = if is_native {
        "IceCore"
    } else if runtime.running {
        "Mihomo"
    } else {
        "Stopped"
    };
    let app_lock_diag = if is_native {
        state.core.native_app_lock_diagnostics().await
    } else {
        None
    };
    let diagnostic = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "running": runtime.running,
        "coreReady": runtime.core_ready,
        "coreEngineMode": snapshot.desktop_settings.core_engine_mode,
        "activeEngine": active_engine,
        "tunEnabled": runtime.tun_enabled,
        "coreVersion": runtime.core_version,
        "systemProxyMode": runtime.system_proxy_mode,
        "servers": snapshot.store.servers.len(),
        "subscriptions": snapshot.store.subscriptions.len(),
        "appLocksEnabled": snapshot.desktop_settings.app_locks_enabled,
        "appLockRuleCount": snapshot.desktop_settings.app_locks.len(),
        "appLockActiveRuleCount": snapshot.desktop_settings.app_locks.iter().filter(|r| r.enabled).count(),
        "appLockDiagnostics": app_lock_diag,
    });
    super::import_export::write_export(Path::new(&path), &serde_json::to_vec_pretty(&diagnostic)?)
}

#[tauri::command]
pub fn exit_app(app: AppHandle) {
    app.state::<AppState>().request_exit(&app);
}

pub fn start_update_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        loop {
            let Ok(settings) = state.database.desktop_settings() else {
                return;
            };
            if !settings.auto_check_update {
                return;
            }
            let channel = match startup_update_channel(&state, settings.check_update_via_proxy).await {
                Ok(channel) => channel,
                Err(Error::CoreUnavailable) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
                Err(_) => return,
            };
            if let Ok(info) = updater::check(state.core.directory(), channel.as_ref()).await {
                if let Some(release) = info.app {
                    if let Ok(mut cached) = state.latest_release.lock() {
                        *cached = Some(release.clone());
                    }
                    let _ = app.emit_to("main", "app://update", release);
                }
            }
            return;
        }
    });
}
