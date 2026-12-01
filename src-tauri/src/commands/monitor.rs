use reqwest::Method;
use serde_json::{json, Value};
use tauri::State;

use crate::{
    error::{Error, Result},
    models::RoutingMode,
    state::AppState,
};

#[tauri::command]
pub async fn get_clash_mode(state: State<'_, AppState>) -> Result<RoutingMode> {
    let config: Value = state
        .core
        .controller()
        .await?
        .json(&["configs"], &[])
        .await?;
    match config["mode"]
        .as_str()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("rule") => Ok(RoutingMode::Rule),
        Some("global") => Ok(RoutingMode::Global),
        Some("direct") => Ok(RoutingMode::Direct),
        _ => Err(Error::InvalidData),
    }
}

#[tauri::command]
pub async fn get_clash_proxies(state: State<'_, AppState>) -> Result<Value> {
    state.core.controller().await?.json(&["proxies"], &[]).await
}

#[tauri::command]
pub async fn select_clash_proxy(
    state: State<'_, AppState>,
    group: String,
    name: String,
) -> Result<()> {
    state
        .core
        .controller()
        .await?
        .change(
            Method::PUT,
            &["proxies", &group],
            &[],
            Some(&json!({"name":name})),
        )
        .await
}

#[tauri::command]
pub async fn test_clash_group_delay(state: State<'_, AppState>, group: String) -> Result<Value> {
    let snapshot = state.database.base_snapshot()?;
    let url = crate::services::subscription::validated_url(&snapshot.app_settings.test_url, true)?;
    let timeout = snapshot.desktop_settings.speed_test_timeout_ms.to_string();
    state
        .core
        .controller()
        .await?
        .json(
            &["group", &group, "delay"],
            &[("timeout", &timeout), ("url", url.as_str())],
        )
        .await
}

#[tauri::command]
pub async fn test_clash_proxy_delay(state: State<'_, AppState>, name: String) -> Result<Value> {
    let snapshot = state.database.base_snapshot()?;
    let url = crate::services::subscription::validated_url(&snapshot.app_settings.test_url, true)?;
    let timeout = snapshot.desktop_settings.speed_test_timeout_ms.to_string();
    state
        .core
        .controller()
        .await?
        .json(
            &["proxies", &name, "delay"],
            &[("timeout", &timeout), ("url", url.as_str())],
        )
        .await
}

#[tauri::command]
pub async fn close_clash_connection(state: State<'_, AppState>, id: String) -> Result<()> {
    state
        .core
        .controller()
        .await?
        .change(Method::DELETE, &["connections", &id], &[], None)
        .await
}

#[tauri::command]
pub async fn close_all_clash_connections(state: State<'_, AppState>) -> Result<()> {
    state
        .core
        .controller()
        .await?
        .change(Method::DELETE, &["connections"], &[], None)
        .await
}

#[tauri::command]
pub async fn flush_fakeip_cache(state: State<'_, AppState>) -> Result<()> {
    state
        .core
        .controller()
        .await?
        .change(Method::POST, &["cache", "fakeip", "flush"], &[], None)
        .await
}

#[tauri::command]
pub fn set_connections_visible(state: State<'_, AppState>, visible: bool) {
    state.core.set_connections_visible(visible);
}
