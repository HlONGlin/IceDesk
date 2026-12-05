use std::{
    path::Path,
    time::{Duration, SystemTime},
};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::{
    error::{Error, Result},
    mihomo::process::RuntimeStatus,
    platform::UwpApp,
    services::{
        subscription,
        updater::{self, UpdateInfo},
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
}

#[tauri::command]
pub async fn bootstrap_state(state: State<'_, AppState>) -> Result<Bootstrap> {
    let snapshot = state.database.snapshot()?;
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
    Ok(Bootstrap {
        snapshot,
        runtime_status,
        is_admin: state.platform.is_elevated(),
        wintun_ready: state.wintun_ready(),
        platform: std::env::consts::OS,
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[tauri::command]
pub async fn get_node_traffic_totals(
    state: State<'_, AppState>,
) -> Result<std::collections::HashMap<String, NodeTraffic>> {
    state.database.traffic_totals()
}

#[tauri::command]
pub fn open_config_dir(state: State<'_, AppState>) -> Result<()> {
    state.platform.open_directory(&state.directory)
}

#[tauri::command]
pub fn open_log_dir(state: State<'_, AppState>) -> Result<()> {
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

#[tauri::command]
pub async fn check_updates(state: State<'_, AppState>) -> Result<UpdateInfo> {
    let via_proxy = state.database.desktop_settings()?.check_update_via_proxy;
    let channel = update_channel(&state, via_proxy).await?;
    state.core.prepare_assets()?;
    updater::check(state.core.directory(), channel.as_ref()).await
}

async fn update_channel(
    state: &AppState,
    via_proxy: bool,
) -> Result<Option<subscription::Channel>> {
    if !via_proxy {
        return Ok(None);
    }
    if !state.runtime().await?.running {
        return Err(Error::CoreUnavailable);
    }
    subscription::channel(&state.database.base_snapshot()?).map(Some)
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
pub async fn update_mihomo_core(app: AppHandle, state: State<'_, AppState>) -> Result<Snapshot> {
    let settings = state.database.desktop_settings()?;
    state.core.prepare_assets()?;
    let path = updater::core(state.core.directory(), &settings.geo_source_mirror).await?;
    if !state.core.asset_present("geoip.dat")
        || !state.core.asset_present("geosite.dat")
        || !state.core.asset_present("country.mmdb")
    {
        let _guard = state.geo_updates.lock().await;
        updater::geo(state.core.directory(), &settings.geo_source_mirror).await?;
    }
    state
        .save_ui(&app, true, |snapshot| {
            snapshot.desktop_settings.core_path = Some(path.to_string_lossy().into_owned());
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn update_geo_assets(state: State<'_, AppState>) -> Result<Vec<String>> {
    let _guard = state.geo_updates.lock().await;
    let directory = state.core.directory();
    let mirror = state.database.desktop_settings()?.geo_source_mirror;
    if let Some(controller) = state.core.geo_controller().await {
        controller.refresh_geo().await?;
        updater::record_geo_check(directory)?;
        let mut assets: Vec<_> = updater::ROUTING_GEO
            .iter()
            .map(|name| (*name).into())
            .collect();
        assets.extend(updater::geo_mmdb(directory, &mirror).await?);
        Ok(assets)
    } else {
        let assets = updater::geo(directory, &mirror).await?;
        updater::record_geo_check(directory)?;
        Ok(assets)
    }
}

pub fn schedule_geo_updates(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let mut next = Duration::from_secs(15);
        loop {
            tokio::time::sleep(next).await;
            next = Duration::from_secs(60);
            let Ok(_guard) = state.geo_updates.try_lock() else {
                continue;
            };
            let Ok(settings) = state.database.desktop_settings() else {
                continue;
            };
            let directory = state.core.directory();
            let interval = Duration::from_secs(settings.geo_update_interval_hours.min(720) * 3600);
            if !updater::geo_update_due(directory, interval, SystemTime::now()) {
                continue;
            }
            let Some(controller) = state.core.geo_controller().await else {
                continue;
            };
            let result = controller
                .refresh_geo()
                .await
                .and_then(|()| updater::record_geo_check(directory));
            if result.is_err() {
                next = Duration::from_secs(30 * 60);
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
    let diagnostic = serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
        "running":runtime.running,"coreReady":runtime.core_ready,"tunEnabled":runtime.tun_enabled,"coreVersion":runtime.core_version,
        "systemProxyMode":runtime.system_proxy_mode,"servers":snapshot.store.servers.len(),"subscriptions":snapshot.store.subscriptions.len()});
    super::import_export::write_export(Path::new(&path), &serde_json::to_vec_pretty(&diagnostic)?)
}

#[tauri::command]
pub fn exit_app(app: AppHandle) {
    app.exit(0);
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
            let channel = match update_channel(&state, settings.check_update_via_proxy).await {
                Ok(channel) => channel,
                Err(Error::CoreUnavailable) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
                Err(_) => return,
            };
            if let Ok(info) = updater::check(state.core.directory(), channel.as_ref()).await {
                if let Some(release) = info.app {
                    let _ = app.emit_to("main", "app://update", release);
                }
            }
            return;
        }
    });
}
