use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::broadcast;

use crate::{mihomo::streams::StreamEvent, services, state};

const LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const TRAFFIC_TOTALS_INTERVAL: Duration = Duration::from_secs(3);

/// Spawn the central telemetry & runtime event forwarding pipeline.
///
/// Decouples event fan-out, log batch persistence, traffic accumulation, and
/// per-window visibility gating (`main` vs `floating-ball`) from `lib.rs`.
pub fn spawn_pipelines(
    app: AppHandle,
    events: broadcast::Receiver<StreamEvent>,
) {
    forward_core_events(app.clone(), events);
    watch_core(app);
}

fn forward_core_events(
    app: AppHandle,
    mut events: broadcast::Receiver<StreamEvent>,
) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<state::AppState>();
        let logs_dir = state.directory.join("logs");
        let mut traffic = services::traffic::Tracker::default();
        let mut refresh = std::time::Instant::now();
        let mut changed = false;
        let mut log_flush_deadline: Option<tokio::time::Instant> = None;

        loop {
            let flush_future = async {
                match log_flush_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let event = tokio::select! {
                _ = flush_future => {
                    log_flush_deadline = None;
                    let writer = state.log_writer.clone();
                    tokio::task::spawn_blocking(move || {
                        if let Ok(mut writer) = writer.lock() {
                            writer.flush_if_due();
                        }
                    });
                    continue;
                }
                received = events.recv() => match received {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            };

            match event {
                StreamEvent::Traffic(payload) => {
                    let main_visible = state.core.is_ui_visible();
                    let ball_visible = services::floating_ball::is_visible(&app);
                    #[cfg(windows)]
                    let tray_visible = services::tray::popup::is_visible(&app);
                    #[cfg(not(windows))]
                    let tray_visible = false;
                    if main_visible || ball_visible || tray_visible {
                        let rates = traffic.rates(&payload);
                        if main_visible {
                            let _ = app.emit_to("main", "runtime://traffic", &rates);
                        }
                        if ball_visible {
                            let _ = app.emit_to(
                                services::floating_ball::LABEL,
                                "runtime://traffic",
                                &rates,
                            );
                        }
                        #[cfg(windows)]
                        if tray_visible {
                            let _ = app.emit_to(
                                services::tray::popup::LABEL,
                                "runtime://traffic",
                                &rates,
                            );
                        }
                    }
                }
                StreamEvent::Log(entries) => {
                    if let Ok(mut recent) = state.recent_logs.lock() {
                        recent.push_batch(&entries);
                    }
                    if state.core.is_ui_visible() {
                        let _ = app.emit_to("main", "monitor://log", &entries);
                    }
                    if let Some(retention_days) = state.database.log_retention_days() {
                        let writer = state.log_writer.clone();
                        let dir = logs_dir.clone();
                        tokio::task::spawn_blocking(move || {
                            if let Ok(mut writer) = writer.lock() {
                                writer.persist_entries(&dir, retention_days, &entries);
                            }
                        });
                    }
                    if log_flush_deadline.is_none() {
                        log_flush_deadline =
                            Some(tokio::time::Instant::now() + LOG_FLUSH_INTERVAL);
                    }
                }
                StreamEvent::Connections {
                    port,
                    payload,
                    visible,
                } => {
                    changed |= traffic.record(&state, port, &payload);
                    if changed && refresh.elapsed() >= TRAFFIC_TOTALS_INTERVAL {
                        if state.core.is_ui_visible() {
                            let _ = app.emit_to("main", "traffic://totals-changed", ());
                        }
                        refresh = std::time::Instant::now();
                        changed = false;
                    }
                    if visible && state.core.is_ui_visible() {
                        let _ = app.emit_to("main", "monitor://connections", payload);
                    }
                }
            }
        }
    });
}

fn watch_core(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<state::AppState>();
        let core_exit = state.core.core_exit();
        loop {
            core_exit.notified().await;
            let _ = state.poll_runtime(&app).await;
        }
    });
}
