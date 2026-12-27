use tauri::{AppHandle, State};

use crate::{
    commands::core,
    error::{Error, Result},
    models::SystemProxyMode,
    services::{
        floating_ball::{self, FloatingBallState},
        speedtest::{self, Kind},
        tray,
    },
    state::AppState,
};

#[tauri::command]
pub async fn floating_ball_state(app: AppHandle) -> Result<FloatingBallState> {
    floating_ball::current_state(&app)
}

#[tauri::command]
pub fn floating_ball_group_nodes(
    app: AppHandle,
    group_id: Option<String>,
) -> Result<Vec<floating_ball::FloatingBallNode>> {
    floating_ball::group_nodes(&app, group_id)
}

#[tauri::command]
pub fn floating_ball_set_expanded(app: AppHandle, expanded: bool) -> Result<FloatingBallState> {
    floating_ball::set_expanded(&app, expanded)
}

#[tauri::command]
pub fn floating_ball_set_peek(app: AppHandle, peeking: bool) -> Result<FloatingBallState> {
    floating_ball::set_peek(&app, peeking)
}

#[tauri::command]
pub fn floating_ball_set_opacity(app: AppHandle, opacity: f64) -> Result<FloatingBallState> {
    floating_ball::set_opacity(&app, opacity)
}

#[tauri::command]
pub fn floating_ball_set_auto_hide(app: AppHandle, enabled: bool) -> Result<FloatingBallState> {
    floating_ball::set_auto_hide(&app, enabled)
}

#[tauri::command]
pub fn floating_ball_save_position(app: AppHandle) -> Result<()> {
    floating_ball::save_current_position(&app)
}

#[tauri::command]
pub async fn floating_ball_toggle_visible(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: Option<bool>,
) -> Result<bool> {
    let saved = state
        .save(&app, false, |snapshot| {
            let current = &mut snapshot.desktop_settings.floating_ball_enabled;
            *current = enabled.unwrap_or(!*current);
            Ok(())
        })
        .await?;
    let next = saved.desktop_settings.floating_ball_enabled;
    if next {
        if let Err(err) = floating_ball::show(&app).await {
            if !matches!(err, Error::Cancelled) && !floating_ball::is_visible(&app) {
                state
                    .save(&app, false, |snapshot| {
                        snapshot.desktop_settings.floating_ball_enabled = false;
                        Ok(())
                    })
                    .await?;
            }
            return Err(err);
        }
    } else {
        floating_ball::hide(&app);
    }
    Ok(next)
}

#[tauri::command]
pub async fn floating_ball_select_group(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: Option<String>,
) -> Result<FloatingBallState> {
    state.select_group(&app, group_id.as_deref()).await?;
    let payload = floating_ball::current_state(&app)?;
    floating_ball::emit_current(&app);
    Ok(payload)
}

#[tauri::command]
pub async fn floating_ball_activate_node(
    app: AppHandle,
    state: State<'_, AppState>,
    server_id: String,
) -> Result<FloatingBallState> {
    state.activate(&app, &server_id).await?;
    let payload = floating_ball::current_state(&app)?;
    floating_ball::emit_current(&app);
    Ok(payload)
}

#[tauri::command]
pub async fn floating_ball_toggle_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<FloatingBallState> {
    let mode = state.database.desktop_settings()?.system_proxy_mode;
    let next = if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) {
        SystemProxyMode::Clear
    } else {
        SystemProxyMode::Auto
    };
    core::set_proxy(&app, &state, next).await?;
    floating_ball::current_state(&app)
}

#[tauri::command]
pub async fn floating_ball_toggle_tun(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<FloatingBallState> {
    state.toggle_tun(&app).await?;
    floating_ball::current_state(&app)
}

#[tauri::command]
pub async fn floating_ball_lookup_exit_ip(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<FloatingBallState> {
    let snapshot = state.database.base_snapshot()?;
    let active_id = snapshot
        .store
        .selected_id
        .clone()
        .ok_or(Error::NoActiveServer)?;
    let task = state.tests.start()?;
    struct LoadingGuard {
        app: AppHandle,
        armed: bool,
    }
    impl Drop for LoadingGuard {
        fn drop(&mut self) {
            if self.armed {
                floating_ball::set_exit_ip_loading(&self.app, false);
            }
        }
    }
    floating_ball::set_exit_ip_loading(&app, true);
    let mut loading_guard = LoadingGuard {
        app: app.clone(),
        armed: true,
    };
    let result = speedtest::run(
        &app,
        &snapshot,
        &state.core,
        Kind::ExitIp,
        std::slice::from_ref(&active_id),
        &task.1,
    )
    .await;
    match result {
        Ok((mut results, _)) => {
            let info = results
                .remove(&active_id)
                .and_then(|items| {
                    items.into_iter().find_map(|(kind, res)| {
                        matches!(kind, Kind::ExitIp).then_some(res.exit_ip_info)
                    })
                })
                .flatten();
            if let Some(ref ip_info) = info {
                let id_clone = active_id.clone();
                let info_clone = ip_info.clone();
                let _ = state
                    .save_ui(&app, false, |snap| {
                        if let Some(node) = snap.store.servers.iter_mut().find(|n| n.id == id_clone)
                        {
                            node.exit_ip_info = Some(info_clone);
                        }
                        Ok(())
                    })
                    .await;
            }
            loading_guard.armed = false;
            floating_ball::set_exit_ip_result(&app, Some(active_id), info);
            floating_ball::current_state(&app)
        }
        Err(err) => {
            loading_guard.armed = false;
            floating_ball::set_exit_ip_loading(&app, false);
            Err(err)
        }
    }
}

#[tauri::command]
pub fn floating_ball_open_main(app: AppHandle) {
    tray::show_window(&app);
}

#[tauri::command]
pub fn floating_ball_set_mode(
    app: AppHandle,
    mode: floating_ball::BallWindowMode,
) -> Result<FloatingBallState> {
    floating_ball::set_window_mode(&app, mode)
}

#[tauri::command]
pub fn floating_ball_move_to(app: AppHandle, x: i32, y: i32) {
    floating_ball::move_to(&app, x, y);
}

#[tauri::command]
pub async fn floating_ball_begin_drag(app: AppHandle) -> Result<()> {
    floating_ball::begin_drag(&app)
}

#[tauri::command]
pub async fn floating_ball_set_routing_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: crate::models::RoutingMode,
) -> Result<FloatingBallState> {
    let target_profile = match mode {
        crate::models::RoutingMode::Rule => "default",
        crate::models::RoutingMode::Global => "global",
        crate::models::RoutingMode::Direct => "direct",
    };
    let has_profile = state
        .database
        .desktop_settings()?
        .routing_profiles
        .iter()
        .any(|p| p.id == target_profile);
    if has_profile {
        crate::commands::routing::set_route(&app, &state, target_profile).await?;
    } else {
        core::set_clash_mode(state.clone(), mode).await?;
    }
    let mut payload = floating_ball::current_state(&app)?;
    if !has_profile {
        payload.routing_mode = crate::commands::monitor::get_clash_mode(state).await?;
    }
    let _ = tauri::Emitter::emit_to(&app, floating_ball::LABEL, "floating://state", &payload);
    Ok(payload)
}

#[tauri::command]
pub async fn floating_ball_ping_nodes(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: Option<String>,
) -> Result<FloatingBallState> {
    let snapshot = state.database.base_snapshot()?;
    let ids = ping_ids(&snapshot.store.servers, group_id.as_deref());
    if ids.is_empty() {
        return floating_ball::current_state(&app);
    }
    let task = state.tests.start()?;
    let (mut results, error) =
        speedtest::run(&app, &snapshot, &state.core, Kind::Delay, &ids, &task.1).await?;
    if !results.is_empty() {
        let _ = state
            .save_ui(&app, false, |snap| {
                for node in &mut snap.store.servers {
                    if let Some(measurements) = results.remove(&node.id) {
                        for (kind, result) in measurements {
                            if matches!(kind, Kind::Tcp | Kind::Delay) {
                                node.latency_ms = result.latency_ms;
                                node.last_latency_kind = Some(crate::models::LatencyKind::Tcp);
                            }
                        }
                    }
                }
                Ok(())
            })
            .await;
    }
    if let Some(error) = error {
        let _ = floating_ball::emit_current(&app);
        return Err(error);
    }
    let payload = floating_ball::current_state(&app)?;
    floating_ball::emit_current(&app);
    Ok(payload)
}

#[tauri::command]
pub async fn floating_ball_hide(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    state
        .save(&app, false, |snapshot| {
            snapshot.desktop_settings.floating_ball_enabled = false;
            Ok(())
        })
        .await?;
    floating_ball::hide(&app);
    Ok(())
}

fn ping_ids(servers: &[crate::models::ServerProfile], group_id: Option<&str>) -> Vec<String> {
    // Null or omitted means all groups, independent of the desktop selection.
    let selected_group = group_id.filter(|id| !id.is_empty() && *id != "ALL");
    servers
        .iter()
        .filter(|node| {
            selected_group.is_none_or(|gid| {
                node.subscription_id.as_deref().or(node.group_id.as_deref()) == Some(gid)
            })
        })
        .take(24)
        .map(|node| node.id.clone())
        .collect()
}

#[test]
fn ping_filter_precedes_limit_and_null_means_all() {
    let servers: Vec<_> = (0..26)
        .map(|i| crate::models::ServerProfile {
            id: i.to_string(),
            subscription_id: (i == 24).then(|| "sub".into()),
            group_id: (i == 25).then(|| "local".into()),
            ..Default::default()
        })
        .collect();
    assert_eq!(ping_ids(&servers, None).len(), 24);
    assert_eq!(ping_ids(&servers, Some("ALL")), ping_ids(&servers, None));
    assert_eq!(ping_ids(&servers, Some("sub")), ["24"]);
    assert_eq!(ping_ids(&servers, Some("local")), ["25"]);
    assert!(ping_ids(&servers, Some("missing")).is_empty());
}
