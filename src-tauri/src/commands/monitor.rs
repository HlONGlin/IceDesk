use std::time::Duration;

use reqwest::Method;
use serde_json::{json, Value};
use tauri::State;

use crate::{
    error::{Error, Result},
    models::RoutingMode,
    services::{speedtest, subscription::validated_url},
    state::AppState,
};

#[tauri::command]
pub async fn get_clash_mode(state: State<'_, AppState>) -> Result<RoutingMode> {
    if let Some(mode) = state.core.mihomo_logical_mode().await {
        return Ok(mode);
    }
    let controller = match state.core.controller().await {
        Ok(controller) => controller,
        Err(Error::CoreUnavailable) => {
            return state
                .core
                .native_routing_mode()
                .await
                .ok_or(Error::CoreUnavailable)
        }
        Err(error) => return Err(error),
    };
    let config: Value = controller.json(&["configs"], &[]).await?;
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
    match state.core.controller().await {
        Ok(controller) => controller.json(&["proxies"], &[]).await,
        Err(Error::CoreUnavailable) => state
            .core
            .native_proxies()
            .await
            .ok_or(Error::CoreUnavailable),
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub async fn select_clash_proxy(
    state: State<'_, AppState>,
    group: String,
    name: String,
) -> Result<()> {
    let _guard = state.changes.lock().await;
    if matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS"
    ) {
        if let Ok(desktop) = state.database.desktop_settings() {
            if desktop.app_locks_enabled
                && desktop.app_locks.iter().any(|rule| {
                    rule.enabled
                        && !rule.target.trim().is_empty()
                        && rule.action == crate::models::AppLockAction::Proxy
                })
            {
                return Err(Error::Mapping(
                    "Cannot switch proxy group to DIRECT or REJECT while App Lock Proxy-Only is active",
                ));
            }
        }
    }
    let controller = match state.core.controller().await {
        Ok(controller) => controller,
        Err(Error::CoreUnavailable) if state.core.select_native_proxy(&group, &name).await => {
            return Ok(())
        }
        Err(error) => return Err(error),
    };
    controller.select_proxy(&group, &name).await?;
    let _ = controller.close_proxy_connections(Some(&group)).await;
    Ok(())
}

#[tauri::command]
pub async fn test_clash_group_delay(state: State<'_, AppState>, group: String) -> Result<Value> {
    test_delay(&state, &group, true).await
}

#[tauri::command]
pub async fn test_clash_proxy_delay(state: State<'_, AppState>, name: String) -> Result<Value> {
    test_delay(&state, &name, false).await
}

async fn test_delay(state: &AppState, name: &str, group: bool) -> Result<Value> {
    let changes = state.changes.lock().await;
    let snapshot = state.database.base_snapshot_arc()?;
    let url = validated_url(&snapshot.app_settings.test_url, true)?;
    let timeout_ms = snapshot.desktop_settings.speed_test_timeout_ms;
    match state.core.controller().await {
        Ok(controller) => {
            drop(changes);
            let path = if group { "group" } else { "proxies" };
            controller
                .json(
                    &[path, name, "delay"],
                    &[("timeout", &timeout_ms.to_string()), ("url", url.as_str())],
                )
                .await
        }
        Err(Error::CoreUnavailable) => {
            let proxies = state
                .core
                .native_proxies()
                .await
                .ok_or(Error::CoreUnavailable)?;
            use futures_util::{stream, StreamExt};
            let entries = &proxies["proxies"];
            let members = if group {
                entries[name]["all"]
                    .as_array()
                    .ok_or(Error::NotFound)?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            } else {
                vec![name.to_owned()]
            };
            let status = state
                .core
                .status(snapshot.desktop_settings.core_path.as_deref())
                .await;
            let owners = state
                .core
                .traffic_context(0)
                .map(|ctx| ctx.owners)
                .unwrap_or_default();
            drop(changes);
            let timeout = Duration::from_millis(timeout_ms.clamp(200, 30_000));
            let probes = members.into_iter().map(|member| {
                let mut leaf = member.as_str();
                for _ in 0..32 {
                    let Some(next) = entries[leaf]["now"]
                        .as_str()
                        .or_else(|| entries[leaf]["all"][0].as_str())
                    else {
                        break;
                    };
                    leaf = next;
                }
                let id = owners
                    .get(leaf)
                    .map(String::as_str)
                    .or_else(|| leaf.strip_prefix("icecore-node-"))
                    .or_else(|| {
                        if leaf == "PROXY" || Some(leaf) == status.active_server_name.as_deref() {
                            status.active_server_id.as_deref()
                        } else {
                            None
                        }
                    });
                let node = snapshot
                    .store
                    .servers
                    .iter()
                    .find(|n| id.map_or(n.name == leaf || n.id == leaf, |id| n.id == id));
                let url = url.clone();
                let node = node.cloned();
                async move {
                    let result = match node {
                        Some(node) => speedtest::native_proxy_delay(&node, &url, timeout).await,
                        None => Err(Error::NotFound),
                    };
                    (member, result)
                }
            });
            let mut results = stream::iter(probes).buffer_unordered(8);
            let mut delays = serde_json::Map::new();
            let mut best = None;
            while let Some((member, result)) = results.next().await {
                let delay = if group { result.unwrap_or(0) } else { result? };
                icecore::engine::record_delay(&member, delay);
                if !group {
                    return Ok(json!({"delay":delay}));
                }
                if delay > 0 {
                    best = Some(delay.min(best.unwrap_or(delay)));
                }
                delays.insert(member, json!(delay));
            }
            icecore::engine::record_delay(name, best.unwrap_or(0));
            Ok(Value::Object(delays))
        }
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub async fn close_clash_connection(state: State<'_, AppState>, id: String) -> Result<()> {
    match state.core.controller().await {
        Ok(controller) => {
            controller
                .change(Method::DELETE, &["connections", &id], &[], None)
                .await
        }
        Err(Error::CoreUnavailable) if state.core.close_native_connection(&id).await => Ok(()),
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub async fn close_all_clash_connections(state: State<'_, AppState>) -> Result<()> {
    match state.core.controller().await {
        Ok(controller) => {
            controller
                .change(Method::DELETE, &["connections"], &[], None)
                .await
        }
        Err(Error::CoreUnavailable) if state.core.close_all_native_connections().await => Ok(()),
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub async fn flush_fakeip_cache(state: State<'_, AppState>) -> Result<()> {
    match state.core.controller().await {
        Ok(controller) => {
            controller
                .change(Method::POST, &["cache", "fakeip", "flush"], &[], None)
                .await
        }
        Err(Error::CoreUnavailable) if state.core.flush_native_fakeip().await => Ok(()),
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub fn set_connections_visible(state: State<'_, AppState>, visible: bool) {
    state.core.set_connections_visible(visible);
}
