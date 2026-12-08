use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
};

use super::{dispatch, TrayMenu};
use crate::error::{Error, Result};

pub const LABEL: &str = "tray-menu";
const WIDTH: f64 = 328.0;
const HEIGHT: f64 = 492.0;
const POPUP_DESTROY_DELAY: Duration = Duration::from_secs(3);

static POPUP_GEN: AtomicU64 = AtomicU64::new(0);

struct MenuState(Mutex<TrayMenu>);

fn ensure_window(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window(LABEL) {
        return Ok(window);
    }
    let window = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#tray".into()))
        .title("IceDesk")
        .inner_size(WIDTH, HEIGHT)
        .decorations(false)
        .resizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .focused(false)
        .visible(false)
        .disable_drag_drop_handler()
        .additional_browser_args(crate::platform::WEBVIEW_BROWSER_ARGS)
        .build()?;
    crate::platform::apply_webview_memory_target(&window);
    Ok(window)
}

pub(super) fn install(app: &AppHandle, content: TrayMenu) -> tauri::Result<()> {
    // Create the tray-menu WebView2 strictly on first tray right-click so startup
    // never pays for a second idle renderer process (~65-80 MB Working Set).
    app.manage(MenuState(Mutex::new(content)));
    Ok(())
}

pub(super) fn update(app: &AppHandle, content: TrayMenu) {
    if let Ok(mut state) = app.state::<MenuState>().0.lock() {
        *state = content.clone();
    }
    if app.get_webview_window(LABEL).is_some() {
        let _ = app.emit_to(LABEL, "tray://menu", content);
    }
}

pub(super) fn show(app: &AppHandle, cursor: PhysicalPosition<f64>) -> tauri::Result<()> {
    POPUP_GEN.fetch_add(1, Ordering::AcqRel);
    let window = ensure_window(app)?;
    if let Some(monitor) = app.monitor_from_point(cursor.x, cursor.y)? {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let width = ((WIDTH * scale).round() as u32).min(area.size.width);
        let height = ((HEIGHT * scale).round() as u32).min(area.size.height);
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
        window.set_position(PhysicalPosition::new(next_x, next_y.clamp(top, bottom)))?;
        window.set_size(PhysicalSize::new(width, height))?;
    }
    crate::platform::set_webview_background(&window, false);
    window.show()?;
    window.set_focus()?;
    Ok(())
}

pub fn hide_popup(window: &WebviewWindow) {
    let generation = POPUP_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    if window.hide().is_ok() {
        crate::platform::set_webview_background(window, true);
    }
    let handle = window.app_handle().clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(POPUP_DESTROY_DELAY).await;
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
    let content = state.0.lock().map_err(|_| Error::Busy)?.clone();
    Ok(content)
}

#[tauri::command]
pub fn tray_menu_action(window: WebviewWindow, id: Option<String>) -> Result<()> {
    let content = tray_menu_state(window.clone())?;
    let app = window.app_handle();
    if let Some(id) = id {
        let allowed = content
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
        if id.starts_with("group:") {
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
