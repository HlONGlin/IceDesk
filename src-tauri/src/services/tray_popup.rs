use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use tauri::{
    window::Color, AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl,
    WebviewWindow, WebviewWindowBuilder,
};

use super::{dispatch, TrayMenu};
use crate::{
    error::{Error, Result},
    models::{NightMode, TextSize, Theme},
};

pub const LABEL: &str = "tray-menu";
const WIDTH: f64 = 304.0;
const MIN_HEIGHT: f64 = 240.0;
const MAX_HEIGHT: f64 = 760.0;

pub fn is_visible(app: &AppHandle) -> bool {
    POPUP_WANTS_SHOW.load(Ordering::Acquire)
        && app
            .get_webview_window(LABEL)
            .is_some_and(|w| w.is_visible().unwrap_or(false))
}
const WARM_DESTROY_DELAY_MAIN_OPEN: Duration = Duration::from_secs(180);
const WARM_DESTROY_DELAY_TRAY_ONLY: Duration = Duration::from_secs(45);
const COLD_REVEAL_FALLBACK: Duration = Duration::from_millis(350);

static POPUP_GEN: AtomicU64 = AtomicU64::new(0);
static POPUP_READY: AtomicBool = AtomicBool::new(false);
static POPUP_WANTS_SHOW: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
struct PopupLayout {
    last_cursor: Option<PhysicalPosition<f64>>,
    measured_height: Option<f64>,
    last_size: Option<PhysicalSize<u32>>,
}

struct MenuState {
    menu: Mutex<TrayMenu>,
    layout: Mutex<PopupLayout>,
}

fn estimated_height(menu: &TrayMenu) -> f64 {
    let (row_h, picker_h) = match menu.text_size {
        TextSize::Small => (28.0, 44.0),
        TextSize::Medium => (30.0, 46.0),
        TextSize::Large => (33.0, 50.0),
    };
    let mut total: f64 = 12.0; // .tray-menu top + bottom padding
    for (index, group) in menu.groups.iter().enumerate() {
        if index > 0 {
            total += 11.0; // border-top + margin-top + padding-top
        }
        let has_picker = group.iter().any(|entry| entry.current.is_some());
        let gap = if has_picker { 4.0 } else { 2.0 };
        for (item_idx, entry) in group.iter().enumerate() {
            if item_idx > 0 {
                total += gap;
            }
            total += if entry.current.is_some() {
                picker_h
            } else {
                row_h
            };
        }
    }
    (total + 4.0).clamp(MIN_HEIGHT, MAX_HEIGHT)
}

fn backdrop_color(menu: &TrayMenu) -> Color {
    if menu.theme == Theme::ObsidianBlack {
        Color(0x22, 0x22, 0x25, 0xFF)
    } else if menu.night_mode == NightMode::Enabled {
        Color(0x2C, 0x2C, 0x2E, 0xFF)
    } else {
        Color(0xFF, 0xFF, 0xFF, 0xFF)
    }
}

fn target_height(app: &AppHandle) -> f64 {
    let state = app.state::<MenuState>();
    if let Ok(layout) = state.layout.lock() {
        if let Some(measured) = layout.measured_height {
            return measured.clamp(MIN_HEIGHT, MAX_HEIGHT);
        }
    }
    state
        .menu
        .lock()
        .map(|menu| estimated_height(&menu))
        .unwrap_or(492.0)
}

fn ensure_window(app: &AppHandle) -> tauri::Result<(WebviewWindow, bool)> {
    if let Some(window) = app.get_webview_window(LABEL) {
        return Ok((window, false));
    }
    POPUP_READY.store(false, Ordering::Release);
    let (height, bg) = app
        .state::<MenuState>()
        .menu
        .lock()
        .map(|menu| (estimated_height(&menu), backdrop_color(&menu)))
        .unwrap_or((492.0, Color(0xFF, 0xFF, 0xFF, 0xFF)));
    let window = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#tray".into()))
        .title("IceDesk")
        .inner_size(WIDTH, height)
        .background_color(bg)
        .decorations(false)
        .shadow(true)
        .resizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .focused(false)
        .visible(false)
        .disable_drag_drop_handler()
        .additional_browser_args(crate::platform::WEBVIEW_BROWSER_ARGS)
        .build()?;
    crate::platform::apply_webview_memory_target(&window);
    if let Ok(mut layout) = app.state::<MenuState>().layout.lock() {
        layout.last_size = None;
    }
    Ok((window, true))
}

fn position_window(
    app: &AppHandle,
    window: &WebviewWindow,
    cursor: PhysicalPosition<f64>,
    logical_height: f64,
) -> tauri::Result<()> {
    if let Some(monitor) = app.monitor_from_point(cursor.x, cursor.y)? {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let width = ((WIDTH * scale).round() as u32).min(area.size.width);
        let max_h = area.size.height.saturating_sub((12.0 * scale).round() as u32);
        let height = ((logical_height * scale).round() as u32).min(max_h.max(120));
        let gap = (6.0 * scale).round() as i32;
        let left = area.position.x;
        let top = area.position.y;
        let right = left + area.size.width as i32 - width as i32;
        let bottom = top + area.size.height as i32 - height as i32;
        let x = cursor.x.round() as i32;
        let y = cursor.y.round() as i32;
        let next_x = (x - width as i32 + gap).clamp(left, right);
        let next_y = if y + gap <= bottom {
            y + gap
        } else {
            y - height as i32 - gap
        };
        let next_size = PhysicalSize::new(width, height);
        let size_changed = app
            .state::<MenuState>()
            .layout
            .lock()
            .map(|mut layout| {
                let changed = layout.last_size != Some(next_size);
                layout.last_size = Some(next_size);
                changed
            })
            .unwrap_or(true);
        if size_changed {
            window.set_size(next_size)?;
        }
        window.set_position(PhysicalPosition::new(next_x, next_y.clamp(top, bottom)))?;
    }
    Ok(())
}

fn reveal_now(window: &WebviewWindow) -> tauri::Result<()> {
    crate::platform::set_webview_background(window, false);
    window.show()?;
    window.set_focus()?;
    Ok(())
}

pub(super) fn install(app: &AppHandle, content: TrayMenu) -> tauri::Result<()> {
    // Create the tray-menu WebView2 strictly on first tray right-click so startup
    // never pays for a second idle renderer process (~65-80 MB Working Set).
    app.manage(MenuState {
        menu: Mutex::new(content),
        layout: Mutex::new(PopupLayout::default()),
    });
    Ok(())
}

pub(super) fn update(app: &AppHandle, content: TrayMenu) {
    let state = app.state::<MenuState>();
    let text_size_changed = state
        .menu
        .lock()
        .map(|mut slot| {
            let changed = slot.text_size != content.text_size;
            *slot = content.clone();
            changed
        })
        .unwrap_or(false);
    if text_size_changed {
        if let Ok(mut layout) = state.layout.lock() {
            layout.measured_height = None;
        }
    }
    if app.get_webview_window(LABEL).is_some() {
        let _ = app.emit_to(LABEL, "tray://menu", content);
    }
}

pub(super) fn show(app: &AppHandle, cursor: PhysicalPosition<f64>) -> tauri::Result<()> {
    let generation = POPUP_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    POPUP_WANTS_SHOW.store(true, Ordering::Release);
    if let Some(app_state) = app.try_state::<crate::state::AppState>() {
        app_state.core.set_tray_popup_visible(true);
    }
    if let Ok(mut layout) = app.state::<MenuState>().layout.lock() {
        layout.last_cursor = Some(cursor);
    }
    let (window, created) = ensure_window(app)?;
    let logical_height = target_height(app);
    position_window(app, &window, cursor, logical_height)?;

    if !created && POPUP_READY.load(Ordering::Acquire) {
        reveal_now(&window)?;
        return Ok(());
    }

    // Cold open: let TrayMenu mount and report exact painted height via `tray_menu_ready`
    // so there is zero blank white flash. Keep a short safety fallback timer.
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(COLD_REVEAL_FALLBACK).await;
        if POPUP_GEN.load(Ordering::Acquire) != generation
            || !POPUP_WANTS_SHOW.load(Ordering::Acquire)
        {
            return;
        }
        let ui = handle.clone();
        let _ = handle.run_on_main_thread(move || {
            if POPUP_GEN.load(Ordering::Acquire) != generation
                || !POPUP_WANTS_SHOW.load(Ordering::Acquire)
            {
                return;
            }
            if let Some(popup) = ui.get_webview_window(LABEL) {
                if !popup.is_visible().unwrap_or(false) {
                    let _ = reveal_now(&popup);
                }
            }
        });
    });
    Ok(())
}

pub fn hide_popup(window: &WebviewWindow) {
    let generation = POPUP_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    POPUP_WANTS_SHOW.store(false, Ordering::Release);
    if let Some(app_state) = window.app_handle().try_state::<crate::state::AppState>() {
        app_state.core.set_tray_popup_visible(false);
    }
    if window.hide().is_ok() {
        crate::platform::set_webview_background(window, true);
    }
    let handle = window.app_handle().clone();
    let destroy_delay = if handle.get_webview_window("main").is_some() {
        WARM_DESTROY_DELAY_MAIN_OPEN
    } else {
        WARM_DESTROY_DELAY_TRAY_ONLY
    };
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(destroy_delay).await;
        if POPUP_GEN.load(Ordering::Acquire) != generation {
            return;
        }
        let ui = handle.clone();
        let _ = handle.run_on_main_thread(move || {
            if POPUP_GEN.load(Ordering::Acquire) != generation {
                return;
            }
            if let Some(popup) = ui.get_webview_window(LABEL) {
                if !popup.is_visible().unwrap_or(false) {
                    POPUP_READY.store(false, Ordering::Release);
                    let _ = popup.destroy();
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        if handle.get_webview_window("main").is_none()
            && handle.get_webview_window(LABEL).is_none()
        {
            crate::platform::trim_working_set();
        }
    });
}

pub fn dismiss(app: &AppHandle) {
    POPUP_WANTS_SHOW.store(false, Ordering::Release);
    if let Some(app_state) = app.try_state::<crate::state::AppState>() {
        app_state.core.set_tray_popup_visible(false);
    }
    if let Some(window) = app.get_webview_window(LABEL) {
        hide_popup(&window);
    }
}

#[tauri::command]
pub fn tray_menu_state(window: WebviewWindow) -> Result<TrayMenu> {
    if window.label() != LABEL {
        return Err(Error::Unsupported);
    }
    let state = window.state::<MenuState>();
    let content = state.menu.lock().map_err(|_| Error::Busy)?.clone();
    Ok(content)
}

#[tauri::command]
pub fn tray_menu_ready(window: WebviewWindow, height: Option<f64>) -> Result<()> {
    if window.label() != LABEL {
        return Err(Error::Unsupported);
    }
    POPUP_READY.store(true, Ordering::Release);
    let app = window.app_handle();
    let state = app.state::<MenuState>();
    let (cursor, applied_height) = {
        let mut layout = state.layout.lock().map_err(|_| Error::Busy)?;
        if let Some(measured) = height.filter(|value| value.is_finite() && *value >= MIN_HEIGHT) {
            let clamped = measured.ceil().clamp(MIN_HEIGHT, MAX_HEIGHT);
            layout.measured_height = Some(clamped);
        }
        (layout.last_cursor, layout.measured_height)
    };
    if let (Some(cursor), Some(logical_height)) = (cursor, applied_height) {
        let _ = position_window(app, &window, cursor, logical_height);
    }
    if POPUP_WANTS_SHOW.load(Ordering::Acquire) && !window.is_visible().unwrap_or(false) {
        let _ = reveal_now(&window);
    }
    Ok(())
}

#[tauri::command]
pub fn tray_menu_action(window: WebviewWindow, id: Option<String>) -> Result<()> {
    let content = tray_menu_state(window.clone())?;
    let app = window.app_handle();
    if let Some(id) = id {
        let allowed = matches!(id.as_str(), "proxy-toggle" | "tun-toggle" | "open-main")
            || (content.core_ready && content.nodes.iter().any(|node| node.id == id))
            || content
                .groups
                .iter()
                .flatten()
                .filter(|entry| entry.enabled)
                .any(|entry| {
                    (entry.items.is_empty() && entry.id == id)
                        || entry.items.iter().any(|item| item.enabled && item.id == id)
                });
        if !allowed {
            return Err(Error::NotFound);
        }
        if id.starts_with("group:")
            || id == "proxy-toggle"
            || id == "tun-toggle"
            || id.starts_with("route:")
            || id.starts_with("node:")
        {
            dispatch(app, id);
            return Ok(());
        }
        hide_popup(&window);
        if id == "scan" {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                dispatch(&app, id);
            });
        } else {
            dispatch(app, id);
        }
    } else {
        hide_popup(&window);
    }
    Ok(())
}
