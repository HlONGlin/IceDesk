use std::sync::atomic::AtomicU64;
use std::sync::{
    atomic::{AtomicBool, Ordering},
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
static WINDOW_GEN: AtomicU64 = AtomicU64::new(0);
static DRAG_GEN: AtomicU64 = AtomicU64::new(0);
static BLUR_GEN: AtomicU64 = AtomicU64::new(0);

static BALL_VISIBLE: AtomicBool = AtomicBool::new(false);
static IS_DRAGGING: AtomicBool = AtomicBool::new(false);
#[cfg(not(windows))]
static SAVE_POS_GEN: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DockedEdge {
    Left,
    Right,
}

impl DockedEdge {
    fn as_str(self) -> &'static str {
        match self {
            DockedEdge::Left => "left",
            DockedEdge::Right => "right",
        }
    }

    fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            Some("left") => Some(DockedEdge::Left),
            Some("right") => Some(DockedEdge::Right),
            _ => None,
        }
    }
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
    before_panel: Option<(i32, i32, PanelHorizontal)>,
    last_status: Option<RuntimeStatus>,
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
    pub app_lock_standalone: bool,
    pub app_lock_intercept_active: bool,
    pub engine_name: String,
    pub active_engine: String,
    pub engine_mode: crate::models::CoreEngineMode,
    pub bridge_active: bool,
    pub bridge_role: Option<String>,
    pub bridge_reason: Option<String>,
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

pub fn group_nodes(app: &AppHandle, group_id: Option<String>) -> Result<Vec<FloatingBallNode>> {
    let state = app.try_state::<AppState>().ok_or(Error::CoreUnavailable)?;
    let snapshot = state.database.base_snapshot()?;
    let selected_group = group_id.filter(|id| !id.is_empty() && id != "ALL");
    Ok(snapshot
        .store
        .servers
        .iter()
        .filter(|node| {
            selected_group.as_deref().is_none_or(|group| group_of(node) == Some(group))
        })
        .take(QUICK_NODES_LIMIT)
        .map(|node| FloatingBallNode {
            id: node.id.clone(),
            name: node.name.clone(),
            protocol: format!("{:?}", node.protocol).to_uppercase(),
            latency_ms: node.latency_ms,
            group_id: group_of(node).map(str::to_owned),
        })
        .collect())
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
    let (
        expanded,
        peeking,
        docked_edge,
        window_mode,
        panel_anchor,
        exit_ip_loading,
        cached_server_id,
        cached_ip,
    ) = app
        .try_state::<FloatingBallStateHandle>()
        .and_then(|h| {
            h.runtime.lock().ok().map(|mut rt| {
                rt.last_status = Some(status.clone());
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
    let effective_peeking =
        dragging || expanded || !auto_hide || effective_docked.is_none() || peeking;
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

    let active_engine = if !status.active_engine.is_empty() {
        status.active_engine.clone()
    } else {
        engine_label(app, snapshot).to_owned()
    };

    FloatingBallState {
        running: status.running,
        app_lock_standalone: status.app_lock_standalone,
        app_lock_intercept_active: status.app_lock_intercept_active,
        engine_name: active_engine.clone(),
        active_engine,
        engine_mode: snapshot.desktop_settings.core_engine_mode,
        bridge_active: status.bridge_active,
        bridge_role: status.bridge_role.clone(),
        bridge_reason: status.bridge_reason.clone(),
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

fn status_or_cached(
    live: Option<RuntimeStatus>,
    cached: impl FnOnce() -> Option<RuntimeStatus>,
) -> RuntimeStatus {
    live.or_else(cached).unwrap_or_default()
}

pub fn current_state(app: &AppHandle) -> Result<FloatingBallState> {
    let state = app.state::<AppState>();
    let snapshot = state.database.base_snapshot()?;
    let status = status_or_cached(
        state
            .core
            .try_status(snapshot.desktop_settings.core_path.as_deref()),
        || {
            app.state::<FloatingBallStateHandle>()
                .runtime
                .lock()
                .ok()?
                .last_status
                .clone()
        },
    );
    Ok(build_state(app, &snapshot, &status))
}

pub fn schedule_refresh(app: &AppHandle, snapshot: &Snapshot, status: &RuntimeStatus) {
    if !is_visible(app) {
        if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
            if let Ok(mut rt) = handle.runtime.lock() {
                rt.last_status = Some(status.clone());
            }
        }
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

fn monitor_for_point(app: &AppHandle, x: i32, y: i32) -> Option<tauri::Monitor> {
    app.monitor_from_point(x as f64, y as f64)
        .ok()
        .flatten()
        .or_else(|| app.primary_monitor().ok().flatten())
}

#[cfg(windows)]
mod frame {
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST},
        UI::{
            Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
            WindowsAndMessaging::*,
        },
    };

    // tao rewrites both style words on visibility and other flag changes.
    pub(super) fn normalize(index: i32, bits: u32) -> u32 {
        match index {
            GWL_STYLE => {
                (bits
                    & !(WS_CAPTION
                        | WS_THICKFRAME
                        | WS_SYSMENU
                        | WS_MINIMIZEBOX
                        | WS_MAXIMIZEBOX
                        | WS_BORDER))
                    | WS_POPUP
                    | WS_CLIPSIBLINGS
            }
            GWL_EXSTYLE => {
                (bits
                    & !(WS_EX_WINDOWEDGE
                        | WS_EX_CLIENTEDGE
                        | WS_EX_DLGMODALFRAME
                        | WS_EX_APPWINDOW))
                    | WS_EX_TOOLWINDOW
            }
            _ => bits,
        }
    }

    unsafe extern "system" fn subclass(
        hwnd: HWND,
        msg: u32,
        wp: WPARAM,
        lp: LPARAM,
        id: usize,
        _: usize,
    ) -> LRESULT {
        // STYLESTRUCT is owned by Windows and valid only during WM_STYLECHANGING.
        unsafe {
            match msg {
                WM_STYLECHANGING if lp != 0 => {
                    let style = &mut *(lp as *mut STYLESTRUCT);
                    style.styleNew = normalize(wp as i32, style.styleNew);
                }
                WM_NCPAINT => return 0,
                WM_NCACTIVATE => return DefSubclassProc(hwnd, msg, wp, -1),
                WM_DISPLAYCHANGE => {
                    reposition_to_work_area(hwnd);
                }
                WM_SETTINGCHANGE if wp as u32 == SPI_SETWORKAREA => {
                    reposition_to_work_area(hwnd);
                }
                WM_NCDESTROY => {
                    RemoveWindowSubclass(hwnd, Some(subclass), id);
                }
                _ => {}
            }
            DefSubclassProc(hwnd, msg, wp, lp)
        }
    }

    unsafe fn reposition_to_work_area(hwnd: HWND) {
        if super::IS_DRAGGING.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return;
        }
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if monitor.is_null() {
            return;
        }
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            rcMonitor: RECT::default(),
            rcWork: RECT::default(),
            dwFlags: 0,
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return;
        }
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        let min_x = info.rcWork.left;
        let max_x = (info.rcWork.right - width).max(min_x);
        let min_y = info.rcWork.top;
        let max_y = (info.rcWork.bottom - height).max(min_y);
        let x = rect.left.clamp(min_x, max_x);
        let y = rect.top.clamp(min_y, max_y);
        if x != rect.left || y != rect.top {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                x,
                y,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    // Called only by the creator thread before the first ShowWindow.
    pub(super) fn install(hwnd: HWND) -> std::io::Result<()> {
        unsafe {
            if SetWindowSubclass(hwnd, Some(subclass), 1, 0) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut changed = false;
            for index in [GWL_STYLE, GWL_EXSTYLE] {
                let old = GetWindowLongW(hwnd, index) as u32;
                let new = normalize(index, old);
                if old != new {
                    SetWindowLongW(hwnd, index, new as i32);
                    if GetWindowLongW(hwnd, index) as u32 != new {
                        return Err(std::io::Error::last_os_error());
                    }
                    changed = true;
                }
            }
            if changed
                && SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

fn apply_window_bounds(
    window: &WebviewWindow,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) -> tauri::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowPos, HWND_TOPMOST, SWP_NOACTIVATE,
        };
        let hwnd = window.hwnd()?.0 as _;
        if unsafe { SetWindowPos(hwnd, HWND_TOPMOST, x, y, w as i32, h as i32, SWP_NOACTIVATE) }
            == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(not(windows))]
    {
        window.set_size(PhysicalSize::new(w, h))?;
        window.set_position(PhysicalPosition::new(x, y))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_restore_layout(
    area_left: i32,
    area_top: i32,
    area_width: u32,
    area_height: u32,
    saved_pos: Option<(i32, i32)>,
    saved_docked_edge: Option<DockedEdge>,
    auto_hide: bool,
    scale: f64,
) -> DropLayout {
    let cw = (COLLAPSED_WIDTH * scale).round() as u32;
    let ch = (COLLAPSED_HEIGHT * scale).round() as u32;
    let dw = (DOCKED_WIDTH * scale).round() as u32;
    let dh = (DOCKED_HEIGHT * scale).round() as u32;
    let margin = (EDGE_MARGIN * scale).round() as i32;
    let area_right = area_left + area_width as i32;
    let mid_x = area_left + (area_width as i32 / 2);

    if auto_hide {
        if let Some(edge) = saved_docked_edge {
            let nx = docked_x(area_left, area_width, dw, edge, false, margin, dw as i32);
            let default_y = area_top + (area_height as f64 * 0.62).round() as i32 - (dh as i32 / 2);
            let ny = clamp_y(
                area_top,
                area_height,
                saved_pos.map(|(_, y)| y).unwrap_or(default_y),
                dh,
            );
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

    if let Some((sx, sy)) = saved_pos {
        let min_x = area_left;
        let max_x = (area_right - cw as i32).max(min_x);
        let nx = sx.clamp(min_x, max_x);
        let ny = clamp_y(area_top, area_height, sy, ch);
        let anchor_h = match saved_docked_edge {
            Some(DockedEdge::Left) => PanelHorizontal::Left,
            Some(DockedEdge::Right) => PanelHorizontal::Right,
            None => {
                if nx + (cw as i32 / 2) >= mid_x {
                    PanelHorizontal::Right
                } else {
                    PanelHorizontal::Left
                }
            }
        };
        return DropLayout {
            x: nx,
            y: ny,
            w: cw,
            h: ch,
            mode: BallWindowMode::IdleBall,
            docked_edge: None,
            anchor_h,
        };
    }

    let pad = (16.0 * scale).round() as i32;
    let nx = (area_right - cw as i32 - pad).max(area_left);
    let ny = clamp_y(
        area_top,
        area_height,
        area_top + (area_height as f64 * 0.62).round() as i32 - (ch as i32 / 2),
        ch,
    );
    DropLayout {
        x: nx,
        y: ny,
        w: cw,
        h: ch,
        mode: BallWindowMode::IdleBall,
        docked_edge: None,
        anchor_h: PanelHorizontal::Right,
    }
}

fn read_saved_layout_prefs(app: &AppHandle) -> (Option<(i32, i32)>, Option<DockedEdge>, bool) {
    app.try_state::<AppState>()
        .and_then(|s| s.database.desktop_settings().ok())
        .map(|d| {
            let pos = match (d.floating_ball_x, d.floating_ball_y) {
                (Some(x), Some(y)) if x > -30_000 && y > -30_000 => Some((x, y)),
                _ => None,
            };
            let edge = DockedEdge::parse(d.floating_ball_docked_edge.as_deref());
            (pos, edge, d.floating_ball_auto_hide)
        })
        .unwrap_or((None, None, true))
}

fn resolve_restore_layout(
    app: &AppHandle,
    saved_pos: Option<(i32, i32)>,
    saved_docked_edge: Option<DockedEdge>,
    auto_hide: bool,
    fallback_scale: f64,
) -> DropLayout {
    let monitor = match saved_pos {
        Some((x, y)) => monitor_for_point(app, x, y),
        None => app.primary_monitor().ok().flatten(),
    };
    if let Some(monitor) = monitor {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        return compute_restore_layout(
            area.position.x,
            area.position.y,
            area.size.width,
            area.size.height,
            saved_pos,
            saved_docked_edge,
            auto_hide,
            scale,
        );
    }
    let cw = (COLLAPSED_WIDTH * fallback_scale).round() as u32;
    let ch = (COLLAPSED_HEIGHT * fallback_scale).round() as u32;
    let (x, y) = saved_pos.unwrap_or((40, 200));
    DropLayout {
        x,
        y,
        w: cw,
        h: ch,
        mode: BallWindowMode::IdleBall,
        docked_edge: None,
        anchor_h: PanelHorizontal::Right,
    }
}

fn create_window(
    app: &AppHandle,
    saved_pos: Option<(i32, i32)>,
    saved_docked_edge: Option<DockedEdge>,
    auto_hide: bool,
) -> tauri::Result<(WebviewWindow, DropLayout)> {
    if let Some(window) = app.get_webview_window(LABEL) {
        let layout = resolve_restore_layout(
            app,
            saved_pos,
            saved_docked_edge,
            auto_hide,
            window.scale_factor().unwrap_or(1.0),
        );
        return Ok((window, layout));
    }
    let builder =
        WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#floating".into()))
            .title("")
            .inner_size(COLLAPSED_WIDTH, COLLAPSED_HEIGHT)
            .transparent(true)
            .background_color(tauri::window::Color(0, 0, 0, 0))
            .decorations(false)
            .shadow(false)
            .resizable(false)
            .minimizable(false)
            .maximizable(false)
            .closable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .focused(false)
            .visible(false)
            .disable_drag_drop_handler();
    #[cfg(windows)]
    let builder = builder.additional_browser_args(crate::platform::WEBVIEW_BROWSER_ARGS);
    let window = builder.build()?;
    #[cfg(windows)]
    if let Err(err) = frame::install(window.hwnd()?.0 as _) {
        let _ = window.destroy();
        return Err(err.into());
    }
    crate::platform::apply_webview_memory_target(&window);

    let layout = resolve_restore_layout(
        app,
        saved_pos,
        saved_docked_edge,
        auto_hide,
        window.scale_factor().unwrap_or(1.0),
    );

    Ok((window, layout))
}

fn show_and_pin_window(
    app: &AppHandle,
    window: &WebviewWindow,
    layout: DropLayout,
) -> tauri::Result<()> {
    crate::platform::set_webview_background(window, false);
    mark_programmatic_move(app, 1200);
    apply_window_bounds(window, layout.x, layout.y, layout.w, layout.h)?;
    window.show()?;
    window.set_always_on_top(true)?;
    // ShowWindow may shift a hidden window by the left/top taskbar inset.
    apply_window_bounds(window, layout.x, layout.y, layout.w, layout.h)?;
    if let Some(handle) = app.try_state::<FloatingBallStateHandle>() {
        if let Ok(mut rt) = handle.runtime.lock() {
            rt.expanded = false;
            rt.before_panel = None;
            rt.docked_edge = layout.docked_edge;
            rt.peeking = layout.mode != BallWindowMode::EdgeDocked;
            rt.window_mode = Some(layout.mode);
            rt.panel_anchor = Some(PanelAnchor {
                horizontal: layout.anchor_h,
                vertical: PanelVertical::Down,
            });
            rt.last_position = Some((layout.x, layout.y));
        }
    }

    Ok(())
}

/// Creates and displays the floating ball window directly on the caller's thread.
/// Must be called from the main UI thread (e.g. inside Tauri's `setup` hook) to
/// avoid deadlocking against `run_on_main_thread`.
pub fn show_on_main_thread(app: &AppHandle) -> Result<()> {
    let generation = WINDOW_GEN.load(Ordering::Acquire);
    let (saved_pos, saved_docked_edge, auto_hide) = read_saved_layout_prefs(app);
    let (window, layout) =
        create_window(app, saved_pos, saved_docked_edge, auto_hide).map_err(|_| Error::Platform)?;
    show_and_pin_window(app, &window, layout).map_err(|_| Error::Platform)?;
    if generation != WINDOW_GEN.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    BALL_VISIBLE.store(true, Ordering::Release);
    if let Some(state) = app.try_state::<AppState>() {
        state.core.set_floating_ball_visible(true);
    }
    emit_current(app);
    Ok(())
}

fn queue_show(app: &AppHandle) -> Result<tokio::sync::oneshot::Receiver<Result<()>>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if is_visible(app) {
        let _ = tx.send(Ok(()));
        return Ok(rx);
    }
    let generation = WINDOW_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    let ui = app.clone();
    app.run_on_main_thread(move || {
        if generation != WINDOW_GEN.load(Ordering::Acquire) {
            let _ = tx.send(Err(Error::Cancelled));
            return;
        }
        let result = show_on_main_thread(&ui);
        if result.is_err() && generation == WINDOW_GEN.load(Ordering::Acquire) {
            if let Some(state) = ui.try_state::<AppState>() {
                state
                    .core
                    .log("warning", "Floating ball window could not be shown".into());
            }
            hide(&ui);
        }
        let _ = tx.send(result);
    })
    .map_err(|_| Error::Platform)?;
    Ok(rx)
}

pub async fn show(app: &AppHandle) -> Result<()> {
    queue_show(app)?.await.map_err(|_| Error::Platform)?
}

pub fn hide(app: &AppHandle) {
    let generation = WINDOW_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    DRAG_GEN.fetch_add(1, Ordering::AcqRel);
    IS_DRAGGING.store(false, Ordering::Release);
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
        if WINDOW_GEN.load(Ordering::Acquire) != generation {
            return;
        }
        if let Some(window) = app_clone.get_webview_window(LABEL) {
            let _ = window.hide();
            crate::platform::set_webview_background(&window, true);
            let _ = window.destroy();
        }
    });
}

pub fn sync_from_settings(app: &AppHandle, enabled: bool) {
    if enabled {
        let _ = queue_show(app);
    } else {
        hide(app);
    }
}

pub fn focus_changed(app: &AppHandle, focused: bool) {
    let blur = BLUR_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    if focused {
        return;
    }
    let generation = WINDOW_GEN.load(Ordering::Acquire);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let ui = app.clone();
        let _ = app.run_on_main_thread(move || {
            if blur != BLUR_GEN.load(Ordering::Acquire)
                || generation != WINDOW_GEN.load(Ordering::Acquire)
                || IS_DRAGGING.load(Ordering::Acquire)
                || !is_visible(&ui)
            {
                return;
            }
            let Some(win) = ui.get_webview_window(LABEL) else {
                return;
            };
            if !matches!(win.is_focused(), Ok(false)) {
                return;
            }
            let open = ui
                .state::<FloatingBallStateHandle>()
                .runtime
                .lock()
                .is_ok_and(|rt| rt.window_mode == Some(BallWindowMode::PanelOpen));
            if open {
                let _ = set_expanded(&ui, false);
            }
        });
    });
}

pub fn set_expanded(app: &AppHandle, expanded: bool) -> Result<FloatingBallState> {
    let mode = if expanded {
        BallWindowMode::PanelOpen
    } else if app
        .state::<FloatingBallStateHandle>()
        .runtime
        .lock()
        .map_err(|_| Error::Busy)?
        .docked_edge
        .is_some()
    {
        BallWindowMode::EdgeDocked
    } else {
        BallWindowMode::IdleBall
    };
    set_window_mode(app, mode)
}

pub fn set_peek(app: &AppHandle, peeking: bool) -> Result<FloatingBallState> {
    let eligible = app
        .state::<FloatingBallStateHandle>()
        .runtime
        .lock()
        .is_ok_and(|rt| !rt.expanded && rt.docked_edge.is_some());
    if !eligible {
        return current_state(app);
    }
    set_window_mode(
        app,
        if peeking {
            BallWindowMode::IdleBall
        } else {
            BallWindowMode::EdgeDocked
        },
    )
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
        if !enabled {
            snapshot.desktop_settings.floating_ball_docked_edge = None;
        }
        Ok(())
    })?;
    let (expanded, edge) = {
        let handle = app.state::<FloatingBallStateHandle>();
        let rt = handle.runtime.lock().map_err(|_| Error::Busy)?;
        (rt.expanded, rt.docked_edge)
    };
    if edge.is_some() && !expanded {
        return set_window_mode(
            app,
            if enabled {
                BallWindowMode::EdgeDocked
            } else {
                BallWindowMode::IdleBall
            },
        );
    }
    if !enabled {
        app.state::<FloatingBallStateHandle>()
            .runtime
            .lock()
            .map_err(|_| Error::Busy)?
            .docked_edge = None;
    }
    let payload = current_state(app)?;
    let _ = app.emit_to(LABEL, "floating://state", &payload);
    Ok(payload)
}

pub fn schedule_save_position(app: &AppHandle) {
    // On Windows, `begin_drag` owns 100% of user drags and persists the exact
    // dropped position/docked edge directly in `apply_drop_layout_at`.
    // Ignoring OS-generated WM_MOVE noise prevents startup `ShowWindow`, taskbar
    // resizing, or display wake events from corrupting the saved position.
    #[cfg(windows)]
    {
        let _ = app;
    }
    #[cfg(not(windows))]
    {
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

    let (probe_x, probe_y) =
        cursor_hint.unwrap_or((orb_x + (orb_w as i32 / 2), pos.y + (h as i32 / 2)));
    let layout = if let Some(monitor) = monitor_for_point(app, probe_x, probe_y) {
        let area = monitor.work_area();
        let target_scale = monitor.scale_factor();
        compute_drop_layout(
            area.position.x,
            area.position.y,
            area.size.width,
            area.size.height,
            pos.x,
            pos.y,
            if cursor_hint.is_some() {
                (COLLAPSED_WIDTH * target_scale).round() as u32
            } else {
                w
            },
            if cursor_hint.is_some() {
                (COLLAPSED_HEIGHT * target_scale).round() as u32
            } else {
                h
            },
            prev_anchor.horizontal,
            prev_mode,
            auto_hide,
            target_scale,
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
    if need_resize || need_move || cursor_hint.is_some() {
        mark_programmatic_move(app, 450);
        apply_window_bounds(window, layout.x, layout.y, layout.w, layout.h)
            .map_err(|_| Error::Platform)?;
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

    if pos_changed || state_changed || cursor_hint.is_some() {
        let state = app.state::<AppState>();
        let docked_str = layout.docked_edge.map(|e| e.as_str().to_owned());
        let _ = state.database.mutate(|snapshot| {
            snapshot.desktop_settings.floating_ball_x = Some(layout.x);
            snapshot.desktop_settings.floating_ball_y = Some(layout.y);
            snapshot.desktop_settings.floating_ball_docked_edge = docked_str;
            Ok(())
        })?;
        if cursor_hint.is_none() {
            emit_current(app);
        }
    }
    Ok(())
}

pub fn save_current_position(app: &AppHandle) -> Result<()> {
    if IS_DRAGGING.load(Ordering::Acquire) || should_ignore_move(app) {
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

    let size_matches =
        (rect_w as i32 - cw as i32).abs() <= 2 && (rect_h as i32 - ch as i32).abs() <= 2;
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
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetCursorPos, GetWindowRect};
        let generation = WINDOW_GEN.load(Ordering::Acquire);
        if !is_visible(app) {
            return Ok(());
        }
        let Some(window) = app.get_webview_window(LABEL) else {
            return Ok(());
        };
        if IS_DRAGGING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let drag = DRAG_GEN.fetch_add(1, Ordering::AcqRel) + 1;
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
                rt.before_panel = None;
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

        emit_current(app);
        let app = app.clone();
        let current = move || {
            WINDOW_GEN.load(Ordering::Acquire) == generation
                && DRAG_GEN.load(Ordering::Acquire) == drag
        };
        // Coalesce movement while the UI thread is busy. Only it touches the HWND.
        std::thread::spawn(move || {
            let mut last = if start.needs_reposition {
                None
            } else {
                Some((start.win_x + start.offset_x, start.win_y + start.offset_y))
            };
            let mut cursor = cur_start;
            let pending = std::sync::Arc::new(AtomicBool::new(false));
            while current() {
                let released = unsafe { GetAsyncKeyState(VK_LBUTTON as i32) } >= 0;
                let mut pt = POINT { x: 0, y: 0 };
                if unsafe { GetCursorPos(&mut pt) } != 0 {
                    cursor = pt;
                }
                let xy = (cursor.x, cursor.y);
                if released || (last != Some(xy) && !pending.swap(true, Ordering::AcqRel)) {
                    last = Some(xy);
                    let ui = app.clone();
                    let queued = pending.clone();
                    if app
                        .run_on_main_thread(move || {
                            queued.store(false, Ordering::Release);
                            if !current() {
                                return;
                            }
                            if let Some(win) = ui.get_webview_window(LABEL) {
                                let dpi = monitor_for_point(&ui, xy.0, xy.1)
                                    .map_or(scale, |m| m.scale_factor());
                                let (x, y) =
                                    drag_origin(xy, (start.offset_x, start.offset_y), scale, dpi);
                                let w = (COLLAPSED_WIDTH * dpi).round() as u32;
                                let h = (COLLAPSED_HEIGHT * dpi).round() as u32;
                                if released {
                                    let _ = apply_drop_layout_at(&ui, &win, Some((x, y)), Some(xy));
                                } else {
                                    let _ = apply_window_bounds(&win, x, y, w, h);
                                }
                            }
                            if released && current() {
                                IS_DRAGGING.store(false, Ordering::Release);
                                emit_current(&ui);
                            }
                        })
                        .is_err()
                    {
                        if current() {
                            IS_DRAGGING.store(false, Ordering::Release);
                        }
                        break;
                    }
                }
                if released {
                    break;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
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

#[cfg(any(windows, test))]
fn drag_origin(cursor: (i32, i32), offset: (i32, i32), source: f64, target: f64) -> (i32, i32) {
    let ratio = target / source;
    (
        cursor.0 - (offset.0 as f64 * ratio).round() as i32,
        cursor.1 - (offset.1 as f64 * ratio).round() as i32,
    )
}

fn panel_height(scale: f64, work_height: u32) -> u32 {
    ((EXPANDED_HEIGHT * scale).round() as u32).min(work_height.saturating_sub(16).max(1))
}

fn compact_origin(
    center: (i32, i32, PanelHorizontal),
    width: u32,
    height: u32,
    inset: i32,
) -> (i32, i32) {
    let (x, y, side) = center;
    (
        if side == PanelHorizontal::Right {
            x + inset - width as i32
        } else {
            x - inset
        },
        y - height as i32 / 2,
    )
}

pub fn set_window_mode(app: &AppHandle, mut mode: BallWindowMode) -> Result<FloatingBallState> {
    if IS_DRAGGING.load(Ordering::Acquire) {
        return current_state(app);
    }
    let auto = app
        .state::<AppState>()
        .database
        .desktop_settings()?
        .floating_ball_auto_hide;
    let handle = app.state::<FloatingBallStateHandle>();
    let (prev, anchor, edge, saved) = {
        let rt = handle.runtime.lock().map_err(|_| Error::Busy)?;
        (
            rt.window_mode.unwrap_or(BallWindowMode::IdleBall),
            rt.panel_anchor.unwrap_or(PanelAnchor {
                horizontal: PanelHorizontal::Right,
                vertical: PanelVertical::Down,
            }),
            rt.docked_edge,
            rt.before_panel,
        )
    };
    if mode == BallWindowMode::EdgeDocked && (!auto || edge.is_none()) {
        mode = BallWindowMode::IdleBall;
    }
    let win = app.get_webview_window(LABEL).ok_or(Error::Platform)?;
    let pos = win.outer_position().map_err(|_| Error::Platform)?;
    let size = win.outer_size().map_err(|_| Error::Platform)?;
    let inset = ((ORB_MARGIN + ORB_RADIUS) * win.scale_factor().map_err(|_| Error::Platform)?)
        .round() as i32;
    let center = saved.unwrap_or_else(|| {
        let cx = if prev == BallWindowMode::EdgeDocked {
            pos.x + size.width as i32 / 2
        } else if anchor.horizontal == PanelHorizontal::Right {
            pos.x + size.width as i32 - inset
        } else {
            pos.x + inset
        };
        (cx, pos.y + size.height as i32 / 2, anchor.horizontal)
    });
    let (cx, cy, side) = center;
    let monitor = monitor_for_point(app, cx, cy).ok_or(Error::Platform)?;
    let area = monitor.work_area();
    let scale = monitor.scale_factor();
    let inset = ((ORB_MARGIN + ORB_RADIUS) * scale).round() as i32;
    let (w, h) = match mode {
        BallWindowMode::PanelOpen => (
            (EXPANDED_WIDTH * scale).round() as u32,
            panel_height(scale, area.size.height),
        ),
        BallWindowMode::EdgeDocked => (
            (DOCKED_WIDTH * scale).round() as u32,
            (DOCKED_HEIGHT * scale).round() as u32,
        ),
        BallWindowMode::IdleBall => (
            (COLLAPSED_WIDTH * scale).round() as u32,
            (COLLAPSED_HEIGHT * scale).round() as u32,
        ),
        BallWindowMode::HoverCapsule => (
            (CAPSULE_WIDTH * scale).round() as u32,
            (CAPSULE_HEIGHT * scale).round() as u32,
        ),
    };
    let mut next = PanelAnchor {
        horizontal: side,
        vertical: PanelVertical::Down,
    };
    let (mut x, mut y) = compact_origin(center, w, h, inset);
    if mode == BallWindowMode::PanelOpen {
        y = cy - inset;
        if y + h as i32 > area.position.y + area.size.height as i32 {
            next.vertical = PanelVertical::Up;
            y = cy + inset - h as i32;
        }
    } else if mode == BallWindowMode::EdgeDocked {
        x = docked_x(
            area.position.x,
            area.size.width,
            w,
            edge.ok_or(Error::Platform)?,
            false,
            0,
            0,
        );
    }
    let target = clamp_to_work_area(area, x, y, w, h);
    if target != pos || size != PhysicalSize::new(w, h) {
        mark_programmatic_move(app, 400);
        apply_window_bounds(&win, target.x, target.y, w, h).map_err(|_| Error::Platform)?;
    }
    let expanded = mode == BallWindowMode::PanelOpen;
    {
        let mut rt = handle.runtime.lock().map_err(|_| Error::Busy)?;
        rt.before_panel = expanded.then_some(center);
        rt.window_mode = Some(mode);
        rt.panel_anchor = Some(next);
        rt.expanded = expanded;
        rt.peeking = mode != BallWindowMode::EdgeDocked;
        if !auto {
            rt.docked_edge = None;
        }
    }
    if expanded {
        BLUR_GEN.fetch_add(1, Ordering::AcqRel);
        if win.set_focus().is_err() {
            focus_changed(app, false);
        }
    } else if !auto && (prev == BallWindowMode::PanelOpen || edge.is_some()) {
        app.state::<AppState>().database.mutate(|snap| {
            snap.desktop_settings.floating_ball_x = Some(target.x);
            snap.desktop_settings.floating_ball_y = Some(target.y);
            snap.desktop_settings.floating_ball_docked_edge = None;
            Ok(())
        })?;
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
    fn busy_status_preserves_running_state_but_real_stop_wins() {
        let cached = RuntimeStatus {
            running: true,
            ..Default::default()
        };
        assert!(status_or_cached(None, || Some(cached.clone())).running);
        assert!(!status_or_cached(Some(RuntimeStatus::default()), || Some(cached)).running);
    }

    #[cfg(windows)]
    #[test]
    fn tao_style_rewrites_preserve_visibility_and_remove_chrome() {
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let bits = frame::normalize(
            GWL_STYLE,
            WS_VISIBLE | WS_CAPTION | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX,
        );
        assert_eq!(bits, WS_VISIBLE | WS_POPUP | WS_CLIPSIBLINGS);
        assert_eq!(frame::normalize(GWL_STYLE, bits), bits);
        let ex = frame::normalize(
            GWL_EXSTYLE,
            WS_EX_WINDOWEDGE
                | WS_EX_CLIENTEDGE
                | WS_EX_APPWINDOW
                | WS_EX_DLGMODALFRAME
                | WS_EX_TOPMOST
                | WS_EX_LAYERED,
        );
        assert_eq!(ex, WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED);
    }

    #[test]
    fn drag_offset_tracks_destination_dpi() {
        assert_eq!(drag_origin((-100, 240), (42, 42), 1.0, 1.5), (-163, 177));
        assert_eq!(drag_origin((500, 300), (63, 63), 1.5, 1.0), (458, 258));
    }

    #[test]
    fn clipped_panel_preserves_compact_anchor() {
        assert_eq!(panel_height(1.5, 600), 584);
        assert_eq!(panel_height(1.0, 768), 468);
        assert_eq!(
            compact_origin((940, 380, PanelHorizontal::Left), 168, 84, 42),
            (898, 338)
        );
        assert_eq!(
            compact_origin((980, 380, PanelHorizontal::Right), 168, 84, 42),
            (854, 338)
        );
    }

    #[test]
    fn opacity_is_clamped_safely() {
        assert_eq!(clamp_opacity(0.05), MIN_OPACITY);
        assert_eq!(clamp_opacity(1.8), MAX_OPACITY);
        assert_eq!(clamp_opacity(f64::NAN), 0.82);
        assert_eq!(clamp_opacity(0.65), 0.65);
    }

    #[test]
    fn detects_left_right_and_floating_edges() {
        assert_eq!(
            detect_docked_edge(0, 1920, 10, 84, 16),
            Some(DockedEdge::Left)
        );
        assert_eq!(
            detect_docked_edge(0, 1920, 1826, 84, 16),
            Some(DockedEdge::Right)
        );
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
            0,
            0,
            1920,
            1080,
            900,
            420,
            44,
            80,
            PanelHorizontal::Left,
            BallWindowMode::EdgeDocked,
            true,
            1.0,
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
            0,
            0,
            1920,
            1080,
            -96,
            400,
            168,
            84,
            PanelHorizontal::Right,
            BallWindowMode::IdleBall,
            true,
            1.0,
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
            0,
            0,
            1920,
            1080,
            1848,
            400,
            168,
            84,
            PanelHorizontal::Left,
            BallWindowMode::IdleBall,
            true,
            1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::EdgeDocked);
        assert_eq!(layout.docked_edge, Some(DockedEdge::Right));
        assert_eq!((layout.x, layout.w, layout.h), (1876, 44, 80));
        assert_eq!(layout.anchor_h, PanelHorizontal::Right);
    }

    #[test]
    fn drop_at_edge_with_auto_hide_off_stays_idle_ball() {
        let layout = compute_drop_layout(
            0,
            0,
            1920,
            1080,
            -10,
            400,
            168,
            84,
            PanelHorizontal::Left,
            BallWindowMode::IdleBall,
            false,
            1.0,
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
            0,
            0,
            1920,
            1080,
            12,
            400,
            168,
            84,
            PanelHorizontal::Left,
            BallWindowMode::IdleBall,
            true,
            1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::IdleBall);
        assert_eq!(layout.docked_edge, None);
    }

    #[test]
    fn negative_monitor_coordinates_dock_and_clamp_cleanly() {
        let layout = compute_drop_layout(
            -1920,
            0,
            1920,
            1080,
            -1930,
            500,
            168,
            84,
            PanelHorizontal::Left,
            BallWindowMode::IdleBall,
            true,
            1.0,
        );
        assert_eq!(layout.mode, BallWindowMode::EdgeDocked);
        assert_eq!(layout.docked_edge, Some(DockedEdge::Left));
        assert_eq!(layout.x, -1920);
    }

    #[test]
    fn overshooting_left_or_right_edge_still_docks_reliably() {
        // Dragged hard into left edge: orb_x = -26 (half past edge).
        let left = compute_drop_layout(
            0,
            0,
            1920,
            1080,
            -42,
            400,
            168,
            84,
            PanelHorizontal::Left,
            BallWindowMode::IdleBall,
            true,
            1.0,
        );
        assert_eq!(left.mode, BallWindowMode::EdgeDocked);
        assert_eq!(left.docked_edge, Some(DockedEdge::Left));
        assert_eq!(left.x, 0);

        // Dragged hard into right edge: orb right edge at 1946 (past 1920).
        let right = compute_drop_layout(
            0,
            0,
            1920,
            1080,
            1794,
            400,
            168,
            84,
            PanelHorizontal::Right,
            BallWindowMode::IdleBall,
            true,
            1.0,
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

    #[test]
    fn restore_floating_position_never_false_docks_even_near_edge() {
        // Saved floating IdleBall near left edge (x = 12, well within old 24px dock threshold)
        // must restore as IdleBall at exact (12, 320), never falsely entering EdgeDocked.
        let near_left = compute_restore_layout(0, 0, 1920, 1080, Some((12, 320)), None, true, 1.0);
        assert_eq!(near_left.mode, BallWindowMode::IdleBall);
        assert_eq!(near_left.docked_edge, None);
        assert_eq!(
            (near_left.x, near_left.y, near_left.w, near_left.h),
            (12, 320, 168, 84)
        );
        assert_eq!(near_left.anchor_h, PanelHorizontal::Left);

        // Saved floating IdleBall near right edge must stay IdleBall at exact saved position.
        let near_right =
            compute_restore_layout(0, 0, 1920, 1080, Some((1740, 420)), None, true, 1.0);
        assert_eq!(near_right.mode, BallWindowMode::IdleBall);
        assert_eq!(near_right.docked_edge, None);
        assert_eq!(
            (near_right.x, near_right.y, near_right.w, near_right.h),
            (1740, 420, 168, 84)
        );
        assert_eq!(near_right.anchor_h, PanelHorizontal::Right);
    }

    #[test]
    fn restore_on_secondary_monitor_with_left_taskbar_preserves_exact_coords() {
        // Reproduces secondary display rcMonitor=(2560,0,4480,1080), rcWork=(2671,0,4480,1080)
        // with a 111px left-side taskbar.
        let floating =
            compute_restore_layout(2671, 0, 1809, 1080, Some((2950, 241)), None, true, 1.0);
        assert_eq!(floating.mode, BallWindowMode::IdleBall);
        assert_eq!(floating.docked_edge, None);
        assert_eq!(
            (floating.x, floating.y, floating.w, floating.h),
            (2950, 241, 168, 84)
        );

        // Explicitly left-docked restores flush at work area left (2671), width 44, NOT 2782.
        let docked_left = compute_restore_layout(
            2671,
            0,
            1809,
            1080,
            Some((2671, 241)),
            Some(DockedEdge::Left),
            true,
            1.0,
        );
        assert_eq!(docked_left.mode, BallWindowMode::EdgeDocked);
        assert_eq!(docked_left.docked_edge, Some(DockedEdge::Left));
        assert_eq!(
            (docked_left.x, docked_left.y, docked_left.w, docked_left.h),
            (2671, 241, 44, 80)
        );

        // Explicitly right-docked restores flush at work area right (4480 - 44 = 4436).
        let docked_right = compute_restore_layout(
            2671,
            0,
            1809,
            1080,
            Some((4436, 241)),
            Some(DockedEdge::Right),
            true,
            1.0,
        );
        assert_eq!(docked_right.mode, BallWindowMode::EdgeDocked);
        assert_eq!(docked_right.docked_edge, Some(DockedEdge::Right));
        assert_eq!(
            (
                docked_right.x,
                docked_right.y,
                docked_right.w,
                docked_right.h
            ),
            (4436, 241, 44, 80)
        );
    }

    #[test]
    fn restore_docked_with_auto_hide_disabled_and_first_launch_default() {
        let expanded = compute_restore_layout(
            0,
            0,
            1920,
            1080,
            Some((0, 300)),
            Some(DockedEdge::Left),
            false,
            1.25,
        );
        assert_eq!(expanded.mode, BallWindowMode::IdleBall);
        assert_eq!(expanded.docked_edge, None);
        assert_eq!((expanded.w, expanded.h), (210, 105));
        assert_eq!(expanded.anchor_h, PanelHorizontal::Left);

        let first_launch = compute_restore_layout(0, 0, 2470, 1440, None, None, true, 1.0);
        assert_eq!(first_launch.mode, BallWindowMode::IdleBall);
        assert_eq!(first_launch.docked_edge, None);
        assert_eq!((first_launch.w, first_launch.h), (168, 84));
        assert_eq!(first_launch.x, 2470 - 168 - 16);
    }
}
