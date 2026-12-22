use std::collections::{HashMap, HashSet};

use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::{
    error::{Error, Result},
    models::{AppSettings, DesktopSettings, HotkeyAction, SystemProxyMode},
    services::tray,
    state::AppState,
    storage::db::Snapshot,
};

#[tauri::command]
pub async fn save_app_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<Snapshot> {
    state
        .save_ui(&app, true, |snapshot| {
            snapshot.app_settings = settings;
            Ok(())
        })
        .await
}

#[tauri::command]
pub async fn save_desktop_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    mut settings: DesktopSettings,
) -> Result<Snapshot> {
    if !(0.15..=0.85).contains(&settings.split_ratio)
        || !(0.15..=0.85).contains(&settings.vertical_split_ratio)
        || settings.pac_port < 1024
        || !(1..=32).contains(&settings.speed_test_concurrency)
        || !(200..=30_000).contains(&settings.speed_test_timeout_ms)
        || settings.geo_update_interval_hours > 720
    {
        return Err(Error::InvalidData);
    }
    crate::services::udp_probe::Target::parse(&settings.udp_test_target)?;
    settings.nav_shortcuts =
        crate::models::sanitize_nav_shortcuts(std::mem::take(&mut settings.nav_shortcuts));
    let old = state.database.desktop_settings()?;
    let shortcuts_changed = old.hotkeys != settings.hotkeys;
    if shortcuts_changed {
        if let Err(error) = register_hotkeys(&app, &settings.hotkeys) {
            let _ = register_hotkeys(&app, &old.hotkeys);
            return Err(error);
        }
    }
    let result = state
        .save_ui(&app, true, |snapshot| {
            let current = &snapshot.desktop_settings;
            settings.system_proxy_mode = current.system_proxy_mode;
            settings.tun_enabled = current.tun_enabled;
            settings
                .routing_profiles
                .clone_from(&current.routing_profiles);
            settings
                .active_routing_profile_id
                .clone_from(&current.active_routing_profile_id);
            settings.app_locks_enabled = current.app_locks_enabled;
            settings.app_lock_close_connections = current.app_lock_close_connections;
            settings.app_lock_strict_unknown = current.app_lock_strict_unknown;
            settings.app_locks.clone_from(&current.app_locks);
            settings.floating_ball_enabled = current.floating_ball_enabled;
            settings.floating_ball_opacity =
                crate::services::floating_ball::clamp_opacity(current.floating_ball_opacity);
            settings.floating_ball_auto_hide = current.floating_ball_auto_hide;
            settings.floating_ball_x = current.floating_ball_x;
            settings.floating_ball_y = current.floating_ball_y;
            snapshot.desktop_settings = settings;
            Ok(())
        })
        .await;
    if result.is_err() && shortcuts_changed {
        let _ = register_hotkeys(&app, &old.hotkeys);
    }
    let snapshot = result?;
    let mode = snapshot.desktop_settings.system_proxy_mode;
    if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac)
        && state.runtime().await?.running
        && (old.system_proxy_exceptions != snapshot.desktop_settings.system_proxy_exceptions
            || old.system_proxy_not_local != snapshot.desktop_settings.system_proxy_not_local
            || old.pac_rules != snapshot.desktop_settings.pac_rules
            || old.pac_port != snapshot.desktop_settings.pac_port)
    {
        super::core::set_proxy(&app, &state, mode).await?;
    }
    Ok(snapshot)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSettings {
    layout_mode: Option<crate::models::LayoutMode>,
    split_ratio: Option<f64>,
    vertical_split_ratio: Option<f64>,
    visible_columns: Option<Vec<String>>,
    column_widths: Option<std::collections::BTreeMap<String, u32>>,
}

#[tauri::command]
pub async fn save_workspace(
    state: State<'_, AppState>,
    workspace: WorkspaceSettings,
) -> Result<DesktopSettings> {
    let _guard = state.changes.lock().await;
    let saved = state.database.update_desktop(|desk| {
        if let Some(layout) = workspace.layout_mode {
            desk.layout_mode = layout;
        }
        if let Some(split) = workspace.split_ratio {
            desk.split_ratio = split.clamp(0.15, 0.85);
        }
        if let Some(split) = workspace.vertical_split_ratio {
            desk.vertical_split_ratio = split.clamp(0.15, 0.85);
        }
        if let Some(columns) = workspace.visible_columns {
            desk.visible_columns = columns;
        }
        if let Some(widths) = workspace.column_widths {
            desk.column_widths = widths;
        }
    })?;
    Ok(saved)
}

#[tauri::command]
pub async fn clear_traffic_stats(state: State<'_, AppState>) -> Result<crate::models::ServerStore> {
    if let Ok(mut pending) = state.pending_traffic.lock() {
        pending.clear();
    }
    state.database.clear_traffic()?;
    Ok(state.snapshot_with_pending_traffic()?.store)
}

pub fn register_hotkeys(app: &AppHandle, keys: &HashMap<HotkeyAction, String>) -> Result<()> {
    let mut shortcuts = Vec::new();
    let mut unique = HashSet::new();
    for (&action, text) in keys.iter().filter(|(_, text)| !text.trim().is_empty()) {
        let shortcut: Shortcut = text
            .parse()
            .map_err(|_| Error::Mapping("Invalid global shortcut"))?;
        if !unique.insert(shortcut.id()) {
            return Err(Error::Mapping("Two actions use the same shortcut"));
        }
        shortcuts.push((action, shortcut));
    }
    app.global_shortcut()
        .unregister_all()
        .map_err(|_| Error::Platform)?;
    for (action, shortcut) in shortcuts {
        app.global_shortcut()
            .on_shortcut(shortcut, move |app, _, event| {
                if event.state != ShortcutState::Pressed {
                    return;
                }
                if action == HotkeyAction::ToggleWindow {
                    tray::toggle_window(app);
                    return;
                }
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app.state::<AppState>();
                    let result: Result<()> = match action {
                        HotkeyAction::ToggleProxy => {
                            async {
                                let status = state.runtime().await?;
                                let target = if matches!(
                                    status.system_proxy_mode,
                                    SystemProxyMode::Auto | SystemProxyMode::Pac
                                ) {
                                    SystemProxyMode::Clear
                                } else {
                                    SystemProxyMode::Auto
                                };
                                super::core::set_proxy(&app, &state, target)
                                    .await
                                    .map(|_| ())
                            }
                            .await
                        }
                        HotkeyAction::ClearProxy => {
                            super::core::set_proxy(&app, &state, SystemProxyMode::Clear)
                                .await
                                .map(|_| ())
                        }
                        HotkeyAction::ToggleTun => {
                            async {
                                let enabled = !state.database.desktop_settings()?.tun_enabled;
                                super::core::set_tun(&app, &state, enabled)
                                    .await
                                    .map(|_| ())
                            }
                            .await
                        }
                        HotkeyAction::ReloadCore => state.reload(&app).await.map(|_| ()),
                        HotkeyAction::CycleRouting => {
                            async {
                                let settings = state.database.desktop_settings()?;
                                let active = settings
                                    .routing_profiles
                                    .iter()
                                    .position(|profile| {
                                        profile.id == settings.active_routing_profile_id
                                    })
                                    .unwrap_or(0);
                                let count = settings.routing_profiles.len();
                                if count > 0 {
                                    super::routing::set_route(
                                        &app,
                                        &state,
                                        &settings.routing_profiles[(active + 1) % count].id,
                                    )
                                    .await?;
                                }
                                Ok(())
                            }
                            .await
                        }
                        HotkeyAction::ToggleWindow => Ok(()),
                    };
                    if let Err(error) = result {
                        let _ = app.emit_to(
                            "main",
                            "app://toast",
                            serde_json::json!({"level":"error","title":error.to_string()}),
                        );
                    }
                });
            })
            .map_err(|_| {
                Error::Mapping("The shortcut could not be registered. It may be in use.")
            })?;
    }
    Ok(())
}
