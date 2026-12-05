use tauri::{AppHandle, State};

use crate::{
    error::{Error, Result},
    models::{LatencyKind, ServerStore},
    services::speedtest::{self, Kind},
    state::AppState,
};

async fn run(
    app: &AppHandle,
    state: &AppState,
    ids: Vec<String>,
    kind: Kind,
) -> Result<ServerStore> {
    if ids.is_empty() {
        return Err(Error::NoNodes);
    }
    let task = state.tests.start()?;
    let snapshot = state.database.base_snapshot()?;
    let (mut results, error) =
        speedtest::run(app, &snapshot, &state.core, kind, &ids, &task.1).await?;
    if results.is_empty() {
        if let Some(error) = error {
            return Err(error);
        }
        return Ok(state.database.snapshot()?.store);
    }
    let stored = state
        .save_ui(app, false, |snapshot| {
            for node in &mut snapshot.store.servers {
                if let Some(measurements) = results.remove(&node.id) {
                    for (kind, result) in measurements {
                        match kind {
                            Kind::Tcp | Kind::Delay => {
                                node.latency_ms = result.latency_ms;
                                node.last_latency_kind = Some(LatencyKind::Tcp);
                            }
                            Kind::Udp => {
                                node.udp_latency_ms = result.latency_ms;
                                node.last_latency_kind = Some(LatencyKind::Udp);
                            }
                            Kind::Download => node.speed_mbps = result.speed_mbps,
                            Kind::ExitIp => node.exit_ip_info = result.exit_ip_info,
                            Kind::Combined => {
                                unreachable!("combined results use individual metrics")
                            }
                        }
                    }
                }
            }
            Ok(())
        })
        .await?
        .store;
    if let Some(error) = error {
        return Err(error);
    }
    Ok(stored)
}

#[tauri::command]
pub async fn run_tcping(
    app: AppHandle,
    state: State<'_, AppState>,
    server_ids: Vec<String>,
) -> Result<ServerStore> {
    run(&app, &state, server_ids, Kind::Tcp).await
}

#[tauri::command]
pub async fn run_real_delay_test(
    app: AppHandle,
    state: State<'_, AppState>,
    server_ids: Vec<String>,
) -> Result<ServerStore> {
    run(&app, &state, server_ids, Kind::Delay).await
}

#[tauri::command]
pub async fn run_speed_test(
    app: AppHandle,
    state: State<'_, AppState>,
    server_ids: Vec<String>,
) -> Result<ServerStore> {
    run(&app, &state, server_ids, Kind::Download).await
}

#[tauri::command]
pub async fn run_udp_test(
    app: AppHandle,
    state: State<'_, AppState>,
    server_ids: Vec<String>,
) -> Result<ServerStore> {
    run(&app, &state, server_ids, Kind::Udp).await
}

#[tauri::command]
pub async fn run_combined_test(
    app: AppHandle,
    state: State<'_, AppState>,
    server_ids: Vec<String>,
) -> Result<ServerStore> {
    run(&app, &state, server_ids, Kind::Combined).await
}

#[tauri::command]
pub async fn lookup_exit_ip(
    app: AppHandle,
    state: State<'_, AppState>,
    server_id: String,
) -> Result<ServerStore> {
    run(&app, &state, vec![server_id], Kind::ExitIp).await
}

#[tauri::command]
pub fn cancel_tests(state: State<'_, AppState>) {
    state.tests.cancel();
}
