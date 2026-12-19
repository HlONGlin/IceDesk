use tauri::{AppHandle, State};

use crate::{
    error::{Error, Result},
    mihomo::process::RuntimeStatus,
    models::{RoutingMode, SystemProxyMode},
    state::{publish, AppState},
};

#[tauri::command]
pub async fn set_active_server(
    app: AppHandle,
    state: State<'_, AppState>,
    server_id: String,
) -> Result<()> {
    state.activate(&app, &server_id).await
}

#[tauri::command]
pub async fn reload_core(app: AppHandle, state: State<'_, AppState>) -> Result<RuntimeStatus> {
    state.reload(&app).await
}

#[tauri::command]
pub fn cancel_core_change(state: State<'_, AppState>) {
    state.core_change.cancel();
}

#[tauri::command]
pub async fn stop_core(app: AppHandle, state: State<'_, AppState>) -> Result<RuntimeStatus> {
    state.stop(&app).await
}

#[tauri::command]
pub async fn set_system_proxy_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: SystemProxyMode,
) -> Result<RuntimeStatus> {
    set_proxy(&app, &state, mode).await
}

pub async fn set_proxy(
    app: &AppHandle,
    state: &AppState,
    mode: SystemProxyMode,
) -> Result<RuntimeStatus> {
    let _guard = state.changes.lock().await;
    let snapshot = state.database.base_snapshot()?;
    let core_path = snapshot.desktop_settings.core_path.as_deref();
    let previous = state.core.status(core_path).await;
    if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) && !previous.running {
        return Err(Error::CoreUnavailable);
    }
    state.apply_proxy(&snapshot, mode).await?;
    let saved = state.database.mutate(|snapshot| {
        snapshot.desktop_settings.system_proxy_mode = mode;
        Ok(())
    });
    let saved = match saved {
        Ok(saved) => saved,
        Err(error) => {
            let _ = state
                .apply_proxy(&snapshot, previous.system_proxy_mode)
                .await;
            return Err(error);
        }
    };
    let status = state.core.status(core_path).await;
    publish(app, &saved, &status);
    Ok(status)
}

#[tauri::command]
pub async fn set_tun_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<RuntimeStatus> {
    state.set_tun_ui(&app, enabled).await
}

pub async fn set_tun(app: &AppHandle, state: &AppState, enabled: bool) -> Result<RuntimeStatus> {
    state.set_tun(app, enabled).await
}

#[tauri::command]
pub async fn set_clash_mode(state: State<'_, AppState>, mode: RoutingMode) -> Result<()> {
    let _guard = state.changes.lock().await;
    if !state.core.is_native_active() {
        let snapshot = state.database.base_snapshot()?;
        if crate::mihomo::config_builder::has_active_app_locks(&snapshot.desktop_settings) {
            return state.core.set_mihomo_logical_mode(&snapshot, mode).await;
        }
    }
    state.core.set_routing_mode(mode).await
}
