use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
};

use crate::{
    error::{Error, Result},
    mihomo::process::RuntimeStatus,
    models::{Language, NightMode, RoutingMode, ServerProfile, ServerStore, TextSize, Theme},
    state::AppState,
    storage::db::Snapshot,
};

pub const LABEL: &str = "floating-ball";
pub const COLLAPSED_WIDTH: f64 = 168.0;
pub const COLLAPSED_HEIGHT: f64 = 84.0;
pub const CAPSULE_WIDTH: f64 = 168.0;
pub const CAPSULE_HEIGHT: f64 = 84.0;
pub const DOCKED_WIDTH: f64 = 44.0;
pub const DOCKED_HEIGHT: f64 = 80.0;
pub const EXPANDED_WIDTH: f64 = 296.0;
pub const EXPANDED_HEIGHT: f64 = 468.0;
pub const MIN_OPACITY: f64 = 0.25;
pub const MAX_OPACITY: f64 = 1.0;

const ORB_RADIUS: f64 = 26.0;
const ORB_MARGIN: f64 = 16.0;
const QUICK_NODES_LIMIT: usize = 500;
const EDGE_MARGIN: f64 = 0.0;
const DOCK_SNAP_THRESHOLD: f64 = 24.0;
const PEEK_VISIBLE_WIDTH: f64 = 44.0;

static BALL_VISIBLE: AtomicBool = AtomicBool::new(false);
static IS_DRAGGING: AtomicBool = AtomicBool::new(false);
static SAVE_POS_GEN: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DockedEdge {
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BallWindowMode {
    IdleBall,
    HoverCapsule,
    EdgeDocked,
    PanelOpen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelHorizontal {
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelVertical {
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelAnchor {
    pub horizontal: PanelHorizontal,
    pub vertical: PanelVertical,
}

#[derive(Default)]
struct BallRuntime {
    expanded: bool,
    peeking: bool,
    docked_edge: Option<DockedEdge>,
    window_mode: Option<BallWindowMode>,
    panel_anchor: Option<PanelAnchor>,
    exit_ip_loading: bool,
    last_exit_ip_server_id: Option<String>,
    last_exit_ip_info: Option<String>,
    last_position: Option<(i32, i32)>,
    ignore_move_until: Option<Instant>,
}

pub struct FloatingBallStateHandle {
    runtime: Mutex<BallRuntime>,
}

impl Default for FloatingBallStateHandle {
    fn default() -> Self {
        Self {
            runtime: Mutex::new(BallRuntime::default()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FloatingBallNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub latency_ms: Option<i32>,
    pub group_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FloatingBallGroup {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FloatingBallState {
    pub running: bool,
    pub engine_name: &'static str,
    pub active_server_id: Option<String>,
    pub active_server_name: Option<String>,
    pub active_protocol: Option<String>,
    pub active_latency_ms: Option<i32>,
    pub exit_ip_info: Option<String>,
    pub exit_ip_loading: bool,
    pub system_proxy_mode: crate::models::SystemProxyMode,
    pub tun_enabled: bool,
    pub routing_mode: RoutingMode,
    pub selected_group_id: Option<String>,
    pub groups: Vec<FloatingBallGroup>,
    pub quick_nodes: Vec<FloatingBallNode>,
    pub expanded: bool,
    pub window_mode: BallWindowMode,
    pub dragging: bool,
    pub docked_edge: Option<DockedEdge>,
    pub peeking: bool,
    pub panel_anchor: Option<PanelAnchor>,
    pub opacity: f64,
    pub auto_hide: bool,
    pub theme: Theme,
    pub night_mode: NightMode,
    pub text_size: TextSize,
    pub language: Language,
}

pub fn clamp_opacity(value: f64) -> f64 {
    if !value.is_finite() {
        return 0.82;
    }
    value.clamp(MIN_OPACITY, MAX_OPACITY)
}

pub fn install(app: &AppHandle) {
    app.manage(FloatingBallStateHandle::default());
}

pub fn is_visible(app: &AppHandle) -> bool {
    BALL_VISIBLE.load(Ordering::Acquire) && app.get_webview_window(LABEL).is_some()
}

pub fn set_exit_ip_loading(app: &AppHandle, loading: bool) {
    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.exit_ip_loading = loading;
        }
    }
    emit_current(app);
}

pub fn set_exit_ip_result(app: &AppHandle, server_id: Option<String>, info: Option<String>) {
    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.exit_ip_loading = false;
            rt.last_exit_ip_server_id = server_id;
            rt.last_exit_ip_info = info;
        }
    }
    emit_current(app);
}

fn group_of(node: &ServerProfile) -> Option<&str> {
    node.subscription_id.as_deref().or(node.group_id.as_deref())
}

fn build_groups(store: &ServerStore) -> Vec<FloatingBallGroup> {
    store
        .local_groups
        .iter()
        .map(|g| FloatingBallGroup {
            id: g.id.clone(),
            name: g.name.clone(),
        })
        .chain(store.subscriptions.iter().map(|s| FloatingBallGroup {
            id: s.id.clone(),
            name: s.name.clone(),
        }))
        .collect()
}

fn build_quick_nodes(store: &ServerStore) -> Vec<FloatingBallNode> {
    let active_id = store.selected_id.as_deref();
    let mut nodes: Vec<FloatingBallNode> = store
        .servers
        .iter()
        .take(QUICK_NODES_LIMIT)
        .map(|node| FloatingBallNode {
            id: node.id.clone(),
            name: node.name.clone(),
            protocol: format!("{:?}", node.protocol).to_uppercase(),
            latency_ms: node.latency_ms,
            group_id: group_of(node).map(str::to_owned),
        })
        .collect();
    if let Some(active) = active_id {
        if !nodes.iter().any(|n| n.id == active) {
            if let Some(node) = store.servers.iter().find(|n| n.id == active) {
                nodes.insert(
                    0,
                    FloatingBallNode {
                        id: node.id.clone(),
                        name: node.name.clone(),
                        protocol: format!("{:?}", node.protocol).to_uppercase(),
                        latency_ms: node.latency_ms,
                        group_id: group_of(node).map(str::to_owned),
                    },
                );
                nodes.truncate(QUICK_NODES_LIMIT);
            }
        }
    }
    nodes
}

fn engine_label(app: &AppHandle, snapshot: &Snapshot) -> &'static str {
    let native_active = app
        .try_state::<AppState>()
        .is_some_and(|s| s.core.is_native_active());
    crate::engine::EngineKind::from_mode(snapshot.desktop_settings.core_engine_mode, native_active)
        .as_str()
}

pub fn build_state(
    app: &AppHandle,
    snapshot: &Snapshot,
    status: &RuntimeStatus,
) -> FloatingBallState {
    let (expanded, peeking, docked_edge, window_mode, panel_anchor, exit_ip_loading, cached_server_id, cached_ip) =
        app.try_state::<FloatingBallStateHandle>()
            .and_then(|h| {
                h.runtime.lock().ok().map(|rt| {
                    (
                        rt.expanded,
                        rt.peeking,
                        rt.docked_edge,
                        rt.window_mode,
                        rt.panel_anchor,
                        rt.exit_ip_loading,
                        rt.last_exit_ip_server_id.clone(),
                        rt.last_exit_ip_info.clone(),
                    )
                })
            })
            .unwrap_or((false, false, None, None, None, false, None, None));

    let active_id = status
        .active_server_id
        .as_deref()
        .or(snapshot.store.selected_id.as_deref());
    let active_node = active_id.and_then(|id| snapshot.store.servers.iter().find(|n| n.id == id));

    let exit_ip_info = active_node
        .and_then(|n| n.exit_ip_info.clone())
        .or_else(|| {
            if cached_server_id.as_deref() == active_id {
                cached_ip
            } else {
                None
            }
        });

    let active_profile = snapshot
        .desktop_settings
        .routing_profiles
        .iter()
        .find(|p| p.id == snapshot.desktop_settings.active_routing_profile_id);
    let routing_mode = active_profile
        .map(|p| p.mode)
        .unwrap_or(snapshot.app_settings.routing_mode);

    let auto_hide = snapshot.desktop_settings.floating_ball_auto_hide;
    let dragging = IS_DRAGGING.load(Ordering::Acquire);
    let effective_docked = if dragging || expanded || !auto_hide {
        None
    } else {
        docked_edge
    };
    let effective_peeking = dragging || expanded || !auto_hide || effective_docked.is_none() || peeking;
    let effective_mode = if expanded {
        BallWindowMode::PanelOpen
    } else if !dragging && auto_hide && effective_docked.is_some() && !effective_peeking {
        BallWindowMode::EdgeDocked
    } else {
        match window_mode {
            Some(BallWindowMode::HoverCapsule) if !dragging => BallWindowMode::HoverCapsule,
            _ => BallWindowMode::IdleBall,
        }
    };

    FloatingBallState {
        running: status.running,
        engine_name: engine_label(app, snapshot),
        active_server_id: active_id.map(str::to_owned),
        active_server_name: status
            .active_server_name
            .clone()
            .or_else(|| active_node.map(|n| n.name.clone())),
        active_protocol: active_node.map(|n| format!("{:?}", n.protocol).to_uppercase()),
        active_latency_ms: active_node.and_then(|n| n.latency_ms),
        exit_ip_info,
        exit_ip_loading,
        system_proxy_mode: status.system_proxy_mode,
        tun_enabled: status.tun_enabled,
        routing_mode,
        selected_group_id: snapshot.store.selected_group_id.clone(),
        groups: build_groups(&snapshot.store),
        quick_nodes: build_quick_nodes(&snapshot.store),
        expanded,
        window_mode: effective_mode,
        dragging,
        docked_edge: if dragging { None } else { docked_edge },
        peeking: effective_peeking,
        panel_anchor,
        opacity: clamp_opacity(snapshot.desktop_settings.floating_ball_opacity),
        auto_hide,
        theme: snapshot.app_settings.theme,
        night_mode: snapshot.app_settings.night_mode,
        text_size: snapshot.app_settings.text_size,
        language: snapshot.app_settings.language,
    }
}

pub fn current_state(app: &AppHandle) -> Result<FloatingBallState> {
    let state = app.state::<AppState>();
    let snapshot = state.database.base_snapshot()?;
    let status = state
        .core
        .try_status(snapshot.desktop_settings.core_path.as_deref())
        .unwrap_or_default();
    Ok(build_state(app, &snapshot, &status))
}

pub fn schedule_refresh(app: &AppHandle, snapshot: &Snapshot, status: &RuntimeStatus) {
    if !is_visible(app) {
        return;
    }
    let payload = build_state(app, snapshot, status);
    let _ = app.emit_to(LABEL, "floating://state", payload);
}

pub fn emit_current(app: &AppHandle) {
    if !is_visible(app) {
        return;
    }
    if let Ok(payload) = current_state(app) {
        let _ = app.emit_to(LABEL, "floating://state", payload);
    }
}

fn mark_programmatic_move(app: &AppHandle, ms: u64) {
    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.ignore_move_until = Some(Instant::now() + Duration::from_millis(ms));
        }
    }
}

fn should_ignore_move(app: &AppHandle) -> bool {
    app.try_state::<FloatingBallStateHandle>()
        .and_then(|h| h.runtime.lock().ok().and_then(|rt| rt.ignore_move_until))
        .is_some_and(|deadline| Instant::now() < deadline)
}

fn detect_docked_edge(
    area_left: i32,
    area_width: u32,
    x: i32,
    width: u32,
    threshold: i32,
) -> Option<DockedEdge> {
    let area_right = area_left + area_width as i32;
    let dist_left = x - area_left;
    let dist_right = area_right - (x + width as i32);
    if dist_left <= threshold && dist_left <= dist_right {
        Some(DockedEdge::Left)
    } else if dist_right <= threshold {
        Some(DockedEdge::Right)
    } else {
        None
    }
}

fn docked_x(
    area_left: i32,
    area_width: u32,
    width: u32,
    edge: DockedEdge,
    _peeking: bool,
    margin: i32,
    _peek_visible: i32,
) -> i32 {
    let area_right = area_left + area_width as i32;
    // Flush edge docking: the window aligns directly to the monitor work area
    // edge so the CSS crescent handle sits at 0px gap against the taskbar/border.
    match edge {
        DockedEdge::Left => area_left + margin,
        DockedEdge::Right => (area_right - width as i32 - margin).max(area_left),
    }
}

fn clamp_y(area_top: i32, area_height: u32, y: i32, height: u32) -> i32 {
    let max_y = (area_top + area_height as i32 - height as i32).max(area_top);
    y.clamp(area_top, max_y)
}

fn clamp_to_work_area(
    area: &tauri::PhysicalRect<i32, u32>,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> PhysicalPosition<i32> {
    let min_x = area.position.x;
    let max_x = (area.position.x + area.size.width as i32 - width as i32).max(min_x);
    PhysicalPosition::new(
        x.clamp(min_x, max_x),
        clamp_y(area.position.y, area.size.height, y, height),
    )
}

fn default_position(app: &AppHandle, width_px: u32, height_px: u32) -> (PhysicalPosition<i32>, Option<DockedEdge>) {
    if let Ok(Some(monitor)) = app.primary_monitor() {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let margin = (EDGE_MARGIN * scale).round() as i32;
        let x = docked_x(
            area.position.x,
            area.size.width,
            width_px,
            DockedEdge::Right,
            true,
            margin,
            (PEEK_VISIBLE_WIDTH * scale).round() as i32,
        );
        let y = clamp_y(
            area.position.y,
            area.size.height,
            area.position.y + (area.size.height as f64 * 0.62).round() as i32
                - (height_px as i32 / 2),
            height_px,
        );
        return (PhysicalPosition::new(x, y), Some(DockedEdge::Right));
    }
    (PhysicalPosition::new(40, 200), None)
}

fn monitor_for_point(app: &AppHandle, x: i32, y: i32) -> Option<tauri::Monitor> {
    app.monitor_from_point(x as f64, y as f64)
        .ok()
        .flatten()
        .or_else(|| app.primary_monitor().ok().flatten())
}

fn move_window_instant(app: &AppHandle, window: WebviewWindow, target_x: i32, target_y: i32) {
    if let Ok(start) = window.outer_position() {
        if start.x == target_x && start.y == target_y {
            return;
        }
    }
    mark_programmatic_move(app, 280);
    let _ = app.run_on_main_thread(move || {
        let _ = window.set_position(PhysicalPosition::new(target_x, target_y));
    });
}

fn create_window(app: &AppHandle, saved_pos: Option<(i32, i32)>, auto_hide: bool) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window(LABEL) {
        return Ok(window);
    }
    let builder =
        WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#floating".into()))
            .title("IceDesk Float")
            .inner_size(COLLAPSED_WIDTH, COLLAPSED_HEIGHT)
            .transparent(true)
            .background_color(tauri::window::Color(0, 0, 0, 0))
            .decorations(false)
            .shadow(false)
            .resizable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .focused(false)
            .visible(false)
            .disable_drag_drop_handler();
    #[cfg(windows)]
    let builder = builder.additional_browser_args(crate::platform::WEBVIEW_BROWSER_ARGS);
    let window = builder.build()?;
    crate::platform::apply_webview_memory_target(&window);

    let scale = window.scale_factor().unwrap_or(1.0);
    let w = (COLLAPSED_WIDTH * scale).round() as u32;
    let h = (COLLAPSED_HEIGHT * scale).round() as u32;
    let margin = (EDGE_MARGIN * scale).round() as i32;
    let threshold = (DOCK_SNAP_THRESHOLD * scale).round() as i32;
    let peek_visible = (PEEK_VISIBLE_WIDTH * scale).round() as i32;

    let (mut pos, edge) = if let Some((x, y)) = saved_pos {
        if let Some(monitor) = monitor_for_point(app, x, y) {
            let area = monitor.work_area();
            let clamped = clamp_to_work_area(area, x, y, w, h);
            let edge = detect_docked_edge(area.position.x, area.size.width, clamped.x, w, threshold);
            if let Some(edge) = edge {
                let target_x = docked_x(
                    area.position.x,
                    area.size.width,
                    w,
                    edge,
                    !auto_hide,
                    margin,
                    peek_visible,
                );
                (PhysicalPosition::new(target_x, clamped.y), Some(edge))
            } else {
                (clamped, None)
            }
        } else {
            (PhysicalPosition::new(x, y), None)
        }
    } else {
        let (p, edge) = default_position(app, w, h);
        if let (Some(edge), Some(monitor)) = (edge, app.primary_monitor().ok().flatten()) {
            let area = monitor.work_area();
            let target_x = docked_x(
                area.position.x,
                area.size.width,
                w,
                edge,
                !auto_hide,
                margin,
                peek_visible,
            );
            (PhysicalPosition::new(target_x, p.y), Some(edge))
        } else {
            (p, edge)
        }
    };

    if pos.x < -30_000 || pos.y < -30_000 {
        let (fallback, fallback_edge) = default_position(app, w, h);
        pos = fallback;
        if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
            if let Ok(mut rt) = handle.runtime.lock() {
                rt.docked_edge = fallback_edge;
                rt.peeking = !auto_hide || fallback_edge.is_none();
                rt.window_mode = Some(if auto_hide && fallback_edge.is_some() {
                    BallWindowMode::EdgeDocked
                } else {
                    BallWindowMode::IdleBall
                });
                rt.panel_anchor = Some(PanelAnchor {
                    horizontal: if fallback_edge == Some(DockedEdge::Left) {
                        PanelHorizontal::Left
                    } else {
                        PanelHorizontal::Right
                    },
                    vertical: PanelVertical::Down,
                });
            }
        }
    } else if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        let horizontal = if edge == Some(DockedEdge::Left) {
            PanelHorizontal::Left
        } else {
            PanelHorizontal::Right
        };
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.docked_edge = edge;
            rt.peeking = !auto_hide || edge.is_none();
            rt.window_mode = Some(if auto_hide && edge.is_some() {
                BallWindowMode::EdgeDocked
            } else {
                BallWindowMode::IdleBall
            });
            rt.panel_anchor = Some(PanelAnchor {
                horizontal,
                vertical: PanelVertical::Down,
            });
        }
    }

    let initial_docked = auto_hide && edge.is_some();
    if initial_docked {
        let dw = (DOCKED_WIDTH * scale).round() as u32;
        let dh = (DOCKED_HEIGHT * scale).round() as u32;
        let _ = window.set_size(PhysicalSize::new(dw, dh));
        if let (Some(e), Some(monitor)) = (edge, monitor_for_point(app, pos.x, pos.y)) {
            let area = monitor.work_area();
            pos.x = docked_x(area.position.x, area.size.width, dw, e, false, margin, peek_visible);
        }
    }
    mark_programmatic_move(app, 400);
    let _ = window.set_position(pos);
    Ok(window)
}

/// Creates and displays the floating ball window directly on the caller's thread.
/// Must be called from the main UI thread (e.g. inside Tauri's `setup` hook) to
/// avoid deadlocking against `run_on_main_thread`.
pub fn show_on_main_thread(app: &AppHandle) -> Result<()> {
    let (saved_pos, auto_hide) = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| {
            let pos = match (d.floating_ball_x, d.floating_ball_y) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            };
            (pos, d.floating_ball_auto_hide)
        })
        .unwrap_or((None, true));
    let window = create_window(app, saved_pos, auto_hide).map_err(|_| Error::Platform)?;
    crate::platform::set_webview_background(&window, false);
    window.show().map_err(|_| Error::Platform)?;
    let _ = window.set_always_on_top(true);
    BALL_VISIBLE.store(true, Ordering::Release);
    if let Some(state) = app.try_state::<AppState>() {
        state.core.set_floating_ball_visible(true);
    }
    emit_current(app);
    Ok(())
}

pub fn show(app: &AppHandle) -> Result<()> {
    let (saved_pos, auto_hide) = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| {
            let pos = match (d.floating_ball_x, d.floating_ball_y) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            };
            (pos, d.floating_ball_auto_hide)
        })
        .unwrap_or((None, true));
    let app_clone = app.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    app.run_on_main_thread(move || {
        let res = (|| -> tauri::Result<()> {
            let window = create_window(&app_clone, saved_pos, auto_hide)?;
            crate::platform::set_webview_background(&window, false);
            window.show()?;
            let _ = window.set_always_on_top(true);
            BALL_VISIBLE.store(true, Ordering::Release);
            if let Some(state) = app_clone.try_state::<AppState>() {
                state.core.set_floating_ball_visible(true);
            }
            Ok(())
        })();
        let _ = tx.send(res);
    })
    .map_err(|_| Error::Platform)?;
    let _ = rx
        .recv()
        .map_err(|_| Error::Platform)?
        .map_err(|_| Error::Platform)?;
    emit_current(app);
    Ok(())
}

pub fn hide(app: &AppHandle) {
    BALL_VISIBLE.store(false, Ordering::Release);
    if let Some(state) = app.try_state::<AppState>() {
        state.core.set_floating_ball_visible(false);
    }
    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.expanded = false;
            rt.peeking = false;
        }
    }
    let app_clone = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(window) = app_clone.get_webview_window(LABEL) {
            let _ = window.hide();
            crate::platform::set_webview_background(&window, true);
            let _ = window.destroy();
        }
    });
}

pub fn sync_from_settings(app: &AppHandle, enabled: bool) {
    if enabled {
        let _ = show(app);
    } else if BALL_VISIBLE.load(Ordering::Acquire) || app.get_webview_window(LABEL).is_some() {
        hide(app);
    }
}

pub fn set_expanded(app: &AppHandle, expanded: bool) -> Result<FloatingBallState> {
    let auto_hide = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| d.floating_ball_auto_hide)
        .unwrap_or(true);
    let docked_edge = if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.expanded = expanded;
            if expanded {
                rt.peeking = true;
            } else {
                rt.peeking = !auto_hide || rt.docked_edge.is_none();
            }
            rt.docked_edge
        } else {
            None
        }
    } else {
        None
    };

    let app_clone = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(window) = app_clone.get_webview_window(LABEL) {
            let scale = window.scale_factor().unwrap_or(1.0);
            let (tw, th) = if expanded {
                (
                    (EXPANDED_WIDTH * scale).round() as u32,
                    (EXPANDED_HEIGHT * scale).round() as u32,
                )
            } else {
                (
                    (COLLAPSED_WIDTH * scale).round() as u32,
                    (COLLAPSED_HEIGHT * scale).round() as u32,
                )
            };
            let current_pos = window.outer_position().ok();
            let current_size = window.outer_size().ok();
            let margin = (EDGE_MARGIN * scale).round() as i32;
            let peek_visible = (PEEK_VISIBLE_WIDTH * scale).round() as i32;

            let next_pos = if let (Some(pos), Some(sz)) = (current_pos, current_size) {
                let anchor_mid_y = pos.y + (sz.height as i32 / 2);
                let mut ny = anchor_mid_y - (th as i32 / 2);
                let mut nx = if docked_edge == Some(DockedEdge::Left) {
                    pos.x
                } else {
                    pos.x + sz.width as i32 - tw as i32
                };
                if let Some(monitor) = monitor_for_point(
                    &app_clone,
                    pos.x + (sz.width as i32 / 2),
                    pos.y + (sz.height as i32 / 2),
                ) {
                    let area = monitor.work_area();
                    ny = clamp_y(area.position.y, area.size.height, ny, th);
                    if let Some(edge) = docked_edge {
                        let peeking = expanded || !auto_hide;
                        nx = docked_x(
                            area.position.x,
                            area.size.width,
                            tw,
                            edge,
                            peeking,
                            margin,
                            peek_visible,
                        );
                    } else {
                        let clamped = clamp_to_work_area(area, nx, ny, tw, th);
                        nx = clamped.x;
                        ny = clamped.y;
                    }
                }
                Some(PhysicalPosition::new(nx, ny))
            } else {
                None
            };
            mark_programmatic_move(&app_clone, 380);
            let _ = window.set_size(PhysicalSize::new(tw, th));
            if let Some(pos) = next_pos {
                let _ = window.set_position(pos);
            }
            if expanded {
                let _ = window.set_focus();
            }
        }
    });
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn set_peek(app: &AppHandle, peeking: bool) -> Result<FloatingBallState> {
    let auto_hide = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| d.floating_ball_auto_hide)
        .unwrap_or(true);
    let (expanded, docked_edge) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| h.runtime.lock().ok().map(|rt| (rt.expanded, rt.docked_edge)))
        .unwrap_or((false, None));
    if expanded || !auto_hide || docked_edge.is_none() {
        return current_state(app);
    }
    let edge = docked_edge.unwrap();
    let changed = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|mut rt| {
                if rt.peeking == peeking {
                    false
                } else {
                    rt.peeking = peeking;
                    true
                }
            })
        })
        .unwrap_or(false);
    if !changed {
        return current_state(app);
    }
    if let Some(window) = app.get_webview_window(LABEL) {
        let scale = window.scale_factor().unwrap_or(1.0);
        let w = (COLLAPSED_WIDTH * scale).round() as u32;
        let h = (COLLAPSED_HEIGHT * scale).round() as u32;
        let margin = (EDGE_MARGIN * scale).round() as i32;
        let peek_visible = (PEEK_VISIBLE_WIDTH * scale).round() as i32;
        if let Ok(pos) = window.outer_position() {
            let probe_x = if edge == DockedEdge::Left {
                pos.x + w as i32
            } else {
                pos.x
            };
            if let Some(monitor) = monitor_for_point(app, probe_x, pos.y) {
                let area = monitor.work_area();
                let target_x = docked_x(
                    area.position.x,
                    area.size.width,
                    w,
                    edge,
                    peeking,
                    margin,
                    peek_visible,
                );
                let target_y = clamp_y(area.position.y, area.size.height, pos.y, h);
                move_window_instant(app, window, target_x, target_y);
            }
        }
    }
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn set_opacity(app: &AppHandle, opacity: f64) -> Result<FloatingBallState> {
    let clamped = clamp_opacity(opacity);
    let state = app.state::<AppState>();
    state.database.mutate(|snapshot| {
        snapshot.desktop_settings.floating_ball_opacity = clamped;
        Ok(())
    })?;
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn set_auto_hide(app: &AppHandle, enabled: bool) -> Result<FloatingBallState> {
    let state = app.state::<AppState>();
    state.database.mutate(|snapshot| {
        snapshot.desktop_settings.floating_ball_auto_hide = enabled;
        Ok(())
    })?;
    let (expanded, docked_edge) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|mut rt| {
                let next_peek = rt.expanded || !enabled || rt.docked_edge.is_none();
                rt.peeking = next_peek;
                (rt.expanded, rt.docked_edge)
            })
        })
        .unwrap_or((false, None));
    if !expanded {
        if let (Some(edge), Some(window)) = (docked_edge, app.get_webview_window(LABEL)) {
            let scale = window.scale_factor().unwrap_or(1.0);
            let w = (COLLAPSED_WIDTH * scale).round() as u32;
            let h = (COLLAPSED_HEIGHT * scale).round() as u32;
            let margin = (EDGE_MARGIN * scale).round() as i32;
            let peek_visible = (PEEK_VISIBLE_WIDTH * scale).round() as i32;
            if let Ok(pos) = window.outer_position() {
                let probe_x = if edge == DockedEdge::Left {
                    pos.x + w as i32
                } else {
                    pos.x
                };
                if let Some(monitor) = monitor_for_point(app, probe_x, pos.y) {
                    let area = monitor.work_area();
                    let target_x = docked_x(
                        area.position.x,
                        area.size.width,
                        w,
                        edge,
                        !enabled,
                        margin,
                        peek_visible,
                    );
                    let target_y = clamp_y(area.position.y, area.size.height, pos.y, h);
                    move_window_instant(app, window, target_x, target_y);
                }
            }
        }
    }
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn schedule_save_position(app: &AppHandle) {
    if IS_DRAGGING.load(Ordering::Acquire) || should_ignore_move(app) {
        return;
    }
    let gen = SAVE_POS_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(160)).await;
        if IS_DRAGGING.load(Ordering::Acquire) || SAVE_POS_GEN.load(Ordering::Acquire) != gen {
            return;
        }
        let _ = save_current_position(&handle);
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DropLayout {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    mode: BallWindowMode,
    docked_edge: Option<DockedEdge>,
    anchor_h: PanelHorizontal,
}

#[allow(clippy::too_many_arguments)]
fn compute_drop_layout(
    area_left: i32,
    area_top: i32,
    area_width: u32,
    area_height: u32,
    win_x: i32,
    win_y: i32,
    win_w: u32,
    win_h: u32,
    prev_anchor_h: PanelHorizontal,
    prev_mode: BallWindowMode,
    auto_hide: bool,
    scale: f64,
) -> DropLayout {
    let cw = (COLLAPSED_WIDTH * scale).round() as u32;
    let ch = (COLLAPSED_HEIGHT * scale).round() as u32;
    let dw = (DOCKED_WIDTH * scale).round() as u32;
    let dh = (DOCKED_HEIGHT * scale).round() as u32;
    let orb_w = (ORB_RADIUS * 2.0 * scale).round() as u32;
    let orb_margin = (ORB_MARGIN * scale).round() as i32;
    let threshold = (DOCK_SNAP_THRESHOLD * scale).round() as i32;
    let margin = (EDGE_MARGIN * scale).round() as i32;
    let area_right = area_left + area_width as i32;
    let mid_x = area_left + (area_width as i32 / 2);

    // Compute the real visible orb rectangle BEFORE clamping the transparent outer wing.
    let orb_x = match prev_mode {
        BallWindowMode::EdgeDocked => win_x + ((win_w as i32 - orb_w as i32) / 2).max(0),
        _ if prev_anchor_h == PanelHorizontal::Right => {
            win_x + win_w as i32 - orb_margin - orb_w as i32
        }
        _ => win_x + orb_margin,
    };
    let check_x = if prev_mode == BallWindowMode::EdgeDocked {
        win_x
    } else {
        orb_x
    };
    let check_w = if prev_mode == BallWindowMode::EdgeDocked {
        win_w
    } else {
        orb_w
    };
    let edge = detect_docked_edge(area_left, area_width, check_x, check_w, threshold);

    if let Some(edge) = edge {
        if auto_hide {
            let nx = docked_x(area_left, area_width, dw, edge, false, margin, dw as i32);
            let center_y = win_y + (win_h as i32 / 2);
            let ny = clamp_y(area_top, area_height, center_y - (dh as i32 / 2), dh);
            return DropLayout {
                x: nx,
                y: ny,
                w: dw,
                h: dh,
                mode: BallWindowMode::EdgeDocked,
                docked_edge: Some(edge),
                anchor_h: if edge == DockedEdge::Left {
                    PanelHorizontal::Left
                } else {
                    PanelHorizontal::Right
                },
            };
        }
    }

    // Floating (not docked): clamp the orb strictly inside work area and keep 168x84 IdleBall.
    let clamped_orb_x = orb_x.clamp(area_left, (area_right - orb_w as i32).max(area_left));
    let orb_center_x = clamped_orb_x + (orb_w as i32 / 2);
    let anchor_h = if orb_center_x >= mid_x {
        PanelHorizontal::Right
    } else {
        PanelHorizontal::Left
    };
    let raw_win_x = if anchor_h == PanelHorizontal::Right {
        clamped_orb_x + orb_w as i32 + orb_margin - cw as i32
    } else {
        clamped_orb_x - orb_margin
    };
    let nx = raw_win_x.clamp(area_left, (area_right - cw as i32).max(area_left));
    let center_y = win_y + (win_h as i32 / 2);
    let ny = clamp_y(area_top, area_height, center_y - (ch as i32 / 2), ch);

    DropLayout {
        x: nx,
        y: ny,
        w: cw,
        h: ch,
        mode: BallWindowMode::IdleBall,
        docked_edge: None,
        anchor_h,
    }
}

fn apply_drop_layout(app: &AppHandle, window: &WebviewWindow) -> Result<()> {
    apply_drop_layout_at(app, window, None, None)
}

fn apply_drop_layout_at(
    app: &AppHandle,
    window: &WebviewWindow,
    override_pos: Option<(i32, i32)>,
    cursor_hint: Option<(i32, i32)>,
) -> Result<()> {
    let pos = match override_pos {
        Some((x, y)) => PhysicalPosition::new(x, y),
        None => match window.outer_position() {
            Ok(pos) => pos,
            Err(_) => return Ok(()),
        },
    };
    let (expanded, prev_mode, prev_anchor) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|rt| {
                (
                    rt.expanded,
                    rt.window_mode.unwrap_or(BallWindowMode::IdleBall),
                    rt.panel_anchor.unwrap_or(PanelAnchor {
                        horizontal: PanelHorizontal::Right,
                        vertical: PanelVertical::Down,
                    }),
                )
            })
        })
        .unwrap_or((
            false,
            BallWindowMode::IdleBall,
            PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            },
        ));
    if expanded {
        return Ok(());
    }
    let auto_hide = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| d.floating_ball_auto_hide)
        .unwrap_or(true);
    let scale = window.scale_factor().unwrap_or(1.0);
    let actual_sz = window.outer_size().ok();
    let w = actual_sz
        .map(|s| s.width)
        .unwrap_or_else(|| (COLLAPSED_WIDTH * scale).round() as u32);
    let h = actual_sz
        .map(|s| s.height)
        .unwrap_or_else(|| (COLLAPSED_HEIGHT * scale).round() as u32);
    let orb_w = (ORB_RADIUS * 2.0 * scale).round() as u32;
    let orb_margin = (ORB_MARGIN * scale).round() as i32;
    let orb_x = match prev_mode {
        BallWindowMode::EdgeDocked => pos.x + ((w as i32 - orb_w as i32) / 2).max(0),
        _ if prev_anchor.horizontal == PanelHorizontal::Right => {
            pos.x + w as i32 - orb_margin - orb_w as i32
        }
        _ => pos.x + orb_margin,
    };

    let (probe_x, probe_y) = cursor_hint.unwrap_or((orb_x + (orb_w as i32 / 2), pos.y + (h as i32 / 2)));
    let layout = if let Some(monitor) = monitor_for_point(app, probe_x, probe_y) {
        let area = monitor.work_area();
        compute_drop_layout(
            area.position.x,
            area.position.y,
            area.size.width,
            area.size.height,
            pos.x,
            pos.y,
            w,
            h,
            prev_anchor.horizontal,
            prev_mode,
            auto_hide,
            scale,
        )
    } else {
        DropLayout {
            x: pos.x,
            y: pos.y,
            w,
            h,
            mode: BallWindowMode::IdleBall,
            docked_edge: None,
            anchor_h: prev_anchor.horizontal,
        }
    };

    let need_resize = actual_sz.is_none_or(|sz| sz.width != layout.w || sz.height != layout.h);
    let need_move = layout.x != pos.x || layout.y != pos.y;
    if need_resize || need_move {
        let win = window.clone();
        let app_clone = app.clone();
        mark_programmatic_move(app, 350);
        let _ = app_clone.run_on_main_thread(move || {
            if need_resize {
                let _ = win.set_size(PhysicalSize::new(layout.w, layout.h));
            }
            if need_move || need_resize {
                let _ = win.set_position(PhysicalPosition::new(layout.x, layout.y));
            }
        });
    }

    let (state_changed, pos_changed) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|mut rt| {
                let next_anchor = PanelAnchor {
                    horizontal: layout.anchor_h,
                    vertical: prev_anchor.vertical,
                };
                let sc = rt.docked_edge != layout.docked_edge
                    || rt.window_mode != Some(layout.mode)
                    || rt.panel_anchor != Some(next_anchor);
                rt.docked_edge = layout.docked_edge;
                rt.window_mode = Some(layout.mode);
                rt.peeking = layout.mode != BallWindowMode::EdgeDocked;
                rt.panel_anchor = Some(next_anchor);
                let pc = rt.last_position != Some((layout.x, layout.y));
                rt.last_position = Some((layout.x, layout.y));
                (sc, pc)
            })
        })
        .unwrap_or((true, true));

    if pos_changed {
        let state = app.state::<AppState>();
        let _ = state.database.mutate(|snapshot| {
            snapshot.desktop_settings.floating_ball_x = Some(layout.x);
            snapshot.desktop_settings.floating_ball_y = Some(layout.y);
            Ok(())
        })?;
    }
    if state_changed || pos_changed {
        emit_current(app);
    }
    Ok(())
}

pub fn save_current_position(app: &AppHandle) -> Result<()> {
    if IS_DRAGGING.load(Ordering::Acquire) {
        return Ok(());
    }
    let Some(window) = app.get_webview_window(LABEL) else {
        return Ok(());
    };
    apply_drop_layout(app, &window)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DragStartLayout {
    win_x: i32,
    win_y: i32,
    offset_x: i32,
    offset_y: i32,
    anchor_h: PanelHorizontal,
    needs_reposition: bool,
}

#[allow(clippy::too_many_arguments)]
fn compute_drag_start(
    cur_x: i32,
    cur_y: i32,
    rect_x: i32,
    rect_y: i32,
    rect_w: u32,
    rect_h: u32,
    cw: u32,
    ch: u32,
    scale: f64,
    prev_mode: BallWindowMode,
    prev_edge: Option<DockedEdge>,
    prev_anchor: PanelAnchor,
) -> DragStartLayout {
    let half_orb = ((ORB_MARGIN + ORB_RADIUS) * scale).round() as i32;
    let orb_r = ((ORB_RADIUS + 4.0) * scale).round() as i32;
    let anchor_h = if prev_mode == BallWindowMode::EdgeDocked {
        if prev_edge == Some(DockedEdge::Left) {
            PanelHorizontal::Left
        } else {
            PanelHorizontal::Right
        }
    } else {
        prev_anchor.horizontal
    };
    let orb_offset_x = if anchor_h == PanelHorizontal::Left {
        half_orb
    } else {
        cw as i32 - half_orb
    };
    let orb_offset_y = ch as i32 / 2;

    let size_matches = (rect_w as i32 - cw as i32).abs() <= 2
        && (rect_h as i32 - ch as i32).abs() <= 2;
    let can_preserve_rect = !matches!(
        prev_mode,
        BallWindowMode::EdgeDocked | BallWindowMode::PanelOpen
    ) && size_matches;

    if can_preserve_rect {
        let orb_cx = rect_x + orb_offset_x;
        let orb_cy = rect_y + orb_offset_y;
        if (cur_x - orb_cx).abs() <= orb_r && (cur_y - orb_cy).abs() <= orb_r {
            return DragStartLayout {
                win_x: rect_x,
                win_y: rect_y,
                offset_x: cur_x - rect_x,
                offset_y: cur_y - rect_y,
                anchor_h,
                needs_reposition: false,
            };
        }
    }

    DragStartLayout {
        win_x: cur_x - orb_offset_x,
        win_y: cur_y - orb_offset_y,
        offset_x: orb_offset_x,
        offset_y: orb_offset_y,
        anchor_h,
        needs_reposition: true,
    }
}

/// Hardware-polled native drag loop that bypasses Windows's `DragFullWindows=0`
/// hollow wireframe box (`WM_NCLBUTTONDOWN`) and eliminates stuck cursor / DPI drift.
pub fn begin_drag(app: &AppHandle) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{POINT, RECT};
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetCursorPos, GetWindowRect, SetWindowPos, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE,
            SWP_NOSIZE, SWP_NOZORDER,
        };

        let Some(window) = app.get_webview_window(LABEL) else {
            return Ok(());
        };
        if IS_DRAGGING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let Ok(hwnd_raw) = window.hwnd() else {
            IS_DRAGGING.store(false, Ordering::Release);
            return Ok(());
        };
        let hwnd_val = hwnd_raw.0 as isize;
        let mut cur_start = POINT { x: 0, y: 0 };
        let got_cursor = unsafe { GetCursorPos(&mut cur_start) } != 0;
        let btn_down = (unsafe { GetAsyncKeyState(VK_LBUTTON as i32) } as u16 & 0x8000) != 0;
        if !got_cursor || !btn_down {
            IS_DRAGGING.store(false, Ordering::Release);
            emit_current(app);
            return Ok(());
        }

        let (prev_mode, prev_edge, prev_anchor) = app
            .try_state::<FloatingBallStateHandle>()
            .and_then(|h| {
                h.runtime.lock().ok().map(|rt| {
                    (
                        rt.window_mode.unwrap_or(BallWindowMode::IdleBall),
                        rt.docked_edge,
                        rt.panel_anchor.unwrap_or(PanelAnchor {
                            horizontal: PanelHorizontal::Right,
                            vertical: PanelVertical::Down,
                        }),
                    )
                })
            })
            .unwrap_or((
                BallWindowMode::IdleBall,
                None,
                PanelAnchor {
                    horizontal: PanelHorizontal::Right,
                    vertical: PanelVertical::Down,
                },
            ));

        let scale = window.scale_factor().unwrap_or(1.0);
        let cw = (COLLAPSED_WIDTH * scale).round() as u32;
        let ch = (COLLAPSED_HEIGHT * scale).round() as u32;

        // Read actual Win32 window rect in the exact same physical pixel space as GetCursorPos.
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let (rect_x, rect_y, rect_w, rect_h) = if unsafe {
            GetWindowRect(hwnd_val as windows_sys::Win32::Foundation::HWND, &mut rect)
        } != 0
        {
            (
                rect.left,
                rect.top,
                (rect.right - rect.left).max(0) as u32,
                (rect.bottom - rect.top).max(0) as u32,
            )
        } else {
            let p = window.outer_position().ok();
            let s = window.outer_size().ok();
            (
                p.map(|p| p.x).unwrap_or(0),
                p.map(|p| p.y).unwrap_or(0),
                s.map(|s| s.width).unwrap_or(cw),
                s.map(|s| s.height).unwrap_or(ch),
            )
        };

        let start = compute_drag_start(
            cur_start.x,
            cur_start.y,
            rect_x,
            rect_y,
            rect_w,
            rect_h,
            cw,
            ch,
            scale,
            prev_mode,
            prev_edge,
            prev_anchor,
        );

        // Immediately enter floating drag state (never stay in EdgeDocked or PanelOpen while dragging!).
        if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
            if let Ok(mut rt) = handle.runtime.lock() {
                rt.docked_edge = None;
                rt.peeking = true;
                rt.expanded = false;
                rt.window_mode = Some(BallWindowMode::IdleBall);
                rt.panel_anchor = Some(PanelAnchor {
                    horizontal: start.anchor_h,
                    vertical: prev_anchor.vertical,
                });
            }
        }

        if start.needs_reposition {
            let win_x = start.win_x;
            let win_y = start.win_y;
            let (tx, rx) = std::sync::mpsc::channel();
            mark_programmatic_move(app, 450);
            let _ = app.run_on_main_thread(move || {
                unsafe {
                    SetWindowPos(
                        hwnd_val as windows_sys::Win32::Foundation::HWND,
                        std::ptr::null_mut(),
                        win_x,
                        win_y,
                        cw as i32,
                        ch as i32,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                let _ = tx.send(());
            });
            let _ = rx.recv_timeout(Duration::from_millis(80));
        }

        let offset_x = start.offset_x;
        let offset_y = start.offset_y;
        let win_x = start.win_x;
        let win_y = start.win_y;
        emit_current(app);

        let app_clone = app.clone();
        std::thread::spawn(move || {
            let mut last = (win_x, win_y);
            let mut last_cur = (cur_start.x, cur_start.y);
            let hwnd = hwnd_val as windows_sys::Win32::Foundation::HWND;
            loop {
                let down = (unsafe { GetAsyncKeyState(VK_LBUTTON as i32) } as u16 & 0x8000) != 0;
                if !down {
                    break;
                }
                let mut cur = POINT { x: 0, y: 0 };
                if unsafe { GetCursorPos(&mut cur) } != 0 {
                    last_cur = (cur.x, cur.y);
                    let nx = cur.x - offset_x;
                    let ny = cur.y - offset_y;
                    if (nx, ny) != last {
                        last = (nx, ny);
                        mark_programmatic_move(&app_clone, 300);
                        unsafe {
                            SetWindowPos(
                                hwnd,
                                std::ptr::null_mut(),
                                nx,
                                ny,
                                0,
                                0,
                                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                            );
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(6));
            }
            IS_DRAGGING.store(false, Ordering::Release);
            if let Some(win) = app_clone.get_webview_window(LABEL) {
                let _ = apply_drop_layout_at(&app_clone, &win, Some(last), Some(last_cur));
            }
            emit_current(&app_clone);
        });
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        if let Some(window) = app.get_webview_window(LABEL) {
            let _ = window.start_dragging();
        }
        Ok(())
    }
}

pub fn set_window_mode(app: &AppHandle, mut mode: BallWindowMode) -> Result<FloatingBallState> {
    let auto_hide = app
        .try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| d.floating_ball_auto_hide)
        .unwrap_or(true);
    let mut docked_edge = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| h.runtime.lock().ok().map(|rt| rt.docked_edge))
        .unwrap_or(None);

    // Hard invariant: NEVER allow entering EdgeDocked unless auto_hide is enabled
    // and the ball is actually docked at a screen edge.
    if mode == BallWindowMode::EdgeDocked && (!auto_hide || docked_edge.is_none()) {
        mode = BallWindowMode::IdleBall;
        docked_edge = None;
        if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
            if let Ok(mut rt) = handle.runtime.lock() {
                rt.docked_edge = None;
                rt.peeking = true;
                rt.window_mode = Some(BallWindowMode::IdleBall);
            }
        }
    }

    let (tw_log, th_log) = match mode {
        BallWindowMode::IdleBall => (COLLAPSED_WIDTH, COLLAPSED_HEIGHT),
        BallWindowMode::HoverCapsule => (CAPSULE_WIDTH, CAPSULE_HEIGHT),
        BallWindowMode::EdgeDocked => (DOCKED_WIDTH, DOCKED_HEIGHT),
        BallWindowMode::PanelOpen => (EXPANDED_WIDTH, EXPANDED_HEIGHT),
    };

    let (prev_mode, prev_anchor) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|rt| {
                (
                    rt.window_mode.unwrap_or(if rt.expanded {
                        BallWindowMode::PanelOpen
                    } else if rt.docked_edge.is_some() && !rt.peeking {
                        BallWindowMode::EdgeDocked
                    } else {
                        BallWindowMode::IdleBall
                    }),
                    rt.panel_anchor.unwrap_or(PanelAnchor {
                        horizontal: PanelHorizontal::Right,
                        vertical: PanelVertical::Down,
                    }),
                )
            })
        })
        .unwrap_or((
            BallWindowMode::IdleBall,
            PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            },
        ));

    // IDLE_BALL and HOVER_CAPSULE share the exact same 168x84 OS window so
    // hovering NEVER triggers OS set_size/set_position reallocation or runaway jumps.
    if matches!(
        (prev_mode, mode),
        (
            BallWindowMode::IdleBall | BallWindowMode::HoverCapsule,
            BallWindowMode::IdleBall | BallWindowMode::HoverCapsule
        )
    ) {
        if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
            if let Ok(mut rt) = handle.runtime.lock() {
                rt.window_mode = Some(mode);
            }
        }
        return current_state(app);
    }

    let computed_anchor = if let Some(window) = app.get_webview_window(LABEL) {
        let scale = window.scale_factor().unwrap_or(1.0);
        let pos = window.outer_position().ok();
        let sz = window.outer_size().ok();
        let tw = (tw_log * scale).round() as u32;
        let th = (th_log * scale).round() as u32;
        let half_orb = ((ORB_MARGIN + ORB_RADIUS) * scale).round() as i32; // 42px from anchored edge

        let (anchor, target_pos) = if let (Some(pos), Some(sz)) = (pos, sz) {
            // Reconstruct the orb center in physical pixels from the previous window mode & anchor.
            let center_x = match (prev_mode, docked_edge, prev_anchor.horizontal) {
                (BallWindowMode::EdgeDocked, Some(DockedEdge::Left), _) => pos.x + ((ORB_RADIUS * scale).round() as i32).min(sz.width as i32 / 2),
                (BallWindowMode::EdgeDocked, Some(DockedEdge::Right), _) => pos.x + sz.width as i32 - ((ORB_RADIUS * scale).round() as i32).min(sz.width as i32 / 2),
                (_, _, PanelHorizontal::Right) => pos.x + sz.width as i32 - half_orb,
                (_, _, PanelHorizontal::Left) => pos.x + half_orb,
            };
            let center_y = match (prev_mode, prev_anchor.vertical) {
                (BallWindowMode::PanelOpen, PanelVertical::Up) => pos.y + sz.height as i32 - half_orb,
                (BallWindowMode::PanelOpen, PanelVertical::Down) => pos.y + half_orb,
                _ => pos.y + (sz.height as i32 / 2),
            };

            let monitor = monitor_for_point(app, center_x, center_y);
            let anchor = if let Some(ref m) = monitor {
                let area = m.work_area();
                let mid_x = area.position.x + (area.size.width as i32 / 2);
                let horizontal = if mode == BallWindowMode::EdgeDocked {
                    if docked_edge == Some(DockedEdge::Left) {
                        PanelHorizontal::Left
                    } else {
                        PanelHorizontal::Right
                    }
                } else if center_x >= mid_x {
                    PanelHorizontal::Right
                } else {
                    PanelHorizontal::Left
                };
                let area_bottom = area.position.y + area.size.height as i32;
                let expanded_h = (EXPANDED_HEIGHT * scale).round() as i32;
                let vertical = if mode == BallWindowMode::PanelOpen {
                    if area_bottom - (center_y - half_orb) < expanded_h {
                        PanelVertical::Up
                    } else {
                        PanelVertical::Down
                    }
                } else {
                    prev_anchor.vertical
                };
                PanelAnchor {
                    horizontal,
                    vertical,
                }
            } else {
                prev_anchor
            };

            let (mut nx, mut ny) = match mode {
                BallWindowMode::IdleBall | BallWindowMode::HoverCapsule => {
                    let nx = if anchor.horizontal == PanelHorizontal::Right {
                        center_x + half_orb - tw as i32
                    } else {
                        center_x - half_orb
                    };
                    (nx, center_y - (th as i32 / 2))
                }
                BallWindowMode::EdgeDocked => {
                    let edge = docked_edge.unwrap_or(if anchor.horizontal == PanelHorizontal::Left {
                        DockedEdge::Left
                    } else {
                        DockedEdge::Right
                    });
                    let nx = if let Some(ref m) = monitor {
                        let area = m.work_area();
                        docked_x(area.position.x, area.size.width, tw, edge, false, 0, 0)
                    } else {
                        pos.x
                    };
                    (nx, center_y - (th as i32 / 2))
                }
                BallWindowMode::PanelOpen => {
                    let nx = if anchor.horizontal == PanelHorizontal::Right {
                        center_x + half_orb - tw as i32
                    } else {
                        center_x - half_orb
                    };
                    let ny = if anchor.vertical == PanelVertical::Up {
                        center_y + half_orb - th as i32
                    } else {
                        center_y - half_orb
                    };
                    (nx, ny)
                }
            };
            if let Some(ref m) = monitor {
                let area = m.work_area();
                let clamped = clamp_to_work_area(area, nx, ny, tw, th);
                nx = clamped.x;
                ny = clamped.y;
            }
            (anchor, Some(PhysicalPosition::new(nx, ny)))
        } else {
            (prev_anchor, None)
        };

        let app_clone = app.clone();
        let _ = app.run_on_main_thread(move || {
            mark_programmatic_move(&app_clone, 320);
            let _ = window.set_size(PhysicalSize::new(tw, th));
            if let Some(p) = target_pos {
                let _ = window.set_position(p);
            }
            if mode == BallWindowMode::PanelOpen {
                let _ = window.set_focus();
            }
        });
        anchor
    } else {
        prev_anchor
    };

    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.window_mode = Some(mode);
            rt.panel_anchor = Some(computed_anchor);
            rt.expanded = mode == BallWindowMode::PanelOpen;
            rt.peeking = mode != BallWindowMode::EdgeDocked;
        }
    }
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn move_to(app: &AppHandle, x: i32, y: i32) {
    if let Some(window) = app.get_webview_window(LABEL) {
        mark_programmatic_move(app, 180);
        let _ = window.set_position(PhysicalPosition::new(x, y));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opacity_is_clamped_safely() {
        assert_eq!(clamp_opacity(0.05), MIN_OPACITY);
        assert_eq!(clamp_opacity(1.8), MAX_OPACITY);
        assert_eq!(clamp_opacity(f64::NAN), 0.82);
        assert_eq!(clamp_opacity(0.65), 0.65);
    }

    #[test]
    fn detects_left_right_and_floating_edges() {
        assert_eq!(detect_docked_edge(0, 1920, 10, 84, 16), Some(DockedEdge::Left));
        assert_eq!(detect_docked_edge(0, 1920, 1826, 84, 16), Some(DockedEdge::Right));
        assert_eq!(detect_docked_edge(0, 1920, 48, 84, 16), None);
        assert_eq!(detect_docked_edge(0, 1920, 900, 84, 16), None);
    }

    #[test]
    fn docked_x_positions_flush_to_work_area_edge() {
        assert_eq!(docked_x(0, 1920, 44, DockedEdge::Left, true, 0, 44), 0);
        assert_eq!(docked_x(0, 1920, 44, DockedEdge::Left, false, 0, 44), 0);
        assert_eq!(docked_x(0, 1920, 44, DockedEdge::Right, true, 0, 44), 1876);
        assert_eq!(docked_x(0, 1920, 44, DockedEdge::Right, false, 0, 44), 1876);
    }

    #[test]
    fn mid_screen_drop_never_docks_even_from_edge_docked() {
        let layout = compute_drop_layout(
            0, 0, 1920, 1080, 900, 420, 44, 80, PanelHorizontal::Left, BallWindowMode::EdgeDocked, true, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::IdleBall);
        assert_eq!(layout.docked_edge, None);
        assert_eq!((layout.w, layout.h), (168, 84));
        assert_eq!(layout.anchor_h, PanelHorizontal::Left);
    }

    #[test]
    fn right_anchored_orb_dragged_to_left_edge_docks_flush() {
        // Right-anchored 168px window has orb at win_x + 100..152.
        // Putting win_x = -96 places orb_x = 4 (within 14px threshold of left edge 0).
        let layout = compute_drop_layout(
            0, 0, 1920, 1080, -96, 400, 168, 84, PanelHorizontal::Right, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::EdgeDocked);
        assert_eq!(layout.docked_edge, Some(DockedEdge::Left));
        assert_eq!((layout.x, layout.w, layout.h), (0, 44, 80));
        assert_eq!(layout.anchor_h, PanelHorizontal::Left);
    }

    #[test]
    fn left_anchored_orb_dragged_to_right_edge_docks_flush() {
        // Left-anchored 168px window has orb at win_x + 16..68.
        // Putting win_x = 1848 places orb_x = 1864..1916 (4px from right edge 1920).
        let layout = compute_drop_layout(
            0, 0, 1920, 1080, 1848, 400, 168, 84, PanelHorizontal::Left, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::EdgeDocked);
        assert_eq!(layout.docked_edge, Some(DockedEdge::Right));
        assert_eq!((layout.x, layout.w, layout.h), (1876, 44, 80));
        assert_eq!(layout.anchor_h, PanelHorizontal::Right);
    }

    #[test]
    fn drop_at_edge_with_auto_hide_off_stays_idle_ball() {
        let layout = compute_drop_layout(
            0, 0, 1920, 1080, -10, 400, 168, 84, PanelHorizontal::Left, BallWindowMode::IdleBall, false, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::IdleBall);
        assert_eq!(layout.docked_edge, None);
        assert_eq!((layout.w, layout.h), (168, 84));
        assert!(layout.x >= 0);
    }

    #[test]
    fn drop_near_edge_outside_threshold_stays_floating() {
        // Left-anchored orb at x = 28 (> 14px threshold) must NOT dock.
        let layout = compute_drop_layout(
            0, 0, 1920, 1080, 12, 400, 168, 84, PanelHorizontal::Left, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::IdleBall);
        assert_eq!(layout.docked_edge, None);
    }

    #[test]
    fn negative_monitor_coordinates_dock_and_clamp_cleanly() {
        let layout = compute_drop_layout(
            -1920, 0, 1920, 1080, -1930, 500, 168, 84, PanelHorizontal::Left, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::EdgeDocked);
        assert_eq!(layout.docked_edge, Some(DockedEdge::Left));
        assert_eq!(layout.x, -1920);
    }

    #[test]
    fn overshooting_left_or_right_edge_still_docks_reliably() {
        // Dragged hard into left edge: orb_x = -26 (half past edge).
        let left = compute_drop_layout(
            0, 0, 1920, 1080, -42, 400, 168, 84, PanelHorizontal::Left, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(left.mode, BallWindowMode::EdgeDocked);
        assert_eq!(left.docked_edge, Some(DockedEdge::Left));
        assert_eq!(left.x, 0);

        // Dragged hard into right edge: orb right edge at 1946 (past 1920).
        let right = compute_drop_layout(
            0, 0, 1920, 1080, 1794, 400, 168, 84, PanelHorizontal::Right, BallWindowMode::IdleBall, true, 1.0,
        );
        assert_eq!(right.mode, BallWindowMode::EdgeDocked);
        assert_eq!(right.docked_edge, Some(DockedEdge::Right));
        assert_eq!(right.x, 1876);
    }

    #[test]
    fn drag_start_from_panel_open_resizes_and_centers_orb_under_cursor() {
        let start = compute_drag_start(
            1800,
            200,
            1554,
            158,
            288,
            436,
            168,
            84,
            1.0,
            BallWindowMode::PanelOpen,
            None,
            PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            },
        );
        assert!(start.needs_reposition);
        assert_eq!(start.anchor_h, PanelHorizontal::Right);
        assert_eq!(start.offset_x, 126);
        assert_eq!(start.offset_y, 42);
        assert_eq!(start.win_x, 1800 - 126);
        assert_eq!(start.win_y, 200 - 42);
    }

    #[test]
    fn drag_start_from_idle_orb_preserves_exact_grab_offset() {
        // Right-anchored 168x84 window at (1000, 300) has orb center at (1126, 342).
        let start = compute_drag_start(
            1130,
            345,
            1000,
            300,
            168,
            84,
            168,
            84,
            1.0,
            BallWindowMode::IdleBall,
            None,
            PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            },
        );
        assert!(!start.needs_reposition);
        assert_eq!((start.win_x, start.win_y), (1000, 300));
        assert_eq!((start.offset_x, start.offset_y), (130, 45));
    }

    #[test]
    fn drag_start_from_hover_capsule_drawer_recenters_orb_under_cursor() {
        // Cursor grabbed the capsule drawer far to the left of the right-anchored orb.
        let start = compute_drag_start(
            1040,
            342,
            1000,
            300,
            168,
            84,
            168,
            84,
            1.0,
            BallWindowMode::HoverCapsule,
            None,
            PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            },
        );
        assert!(start.needs_reposition);
        assert_eq!(start.win_x, 1040 - 126);
        assert_eq!(start.win_y, 342 - 42);
    }
}
