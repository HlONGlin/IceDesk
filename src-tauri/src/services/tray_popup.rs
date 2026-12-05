use std::sync::Mutex;

use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder,
};

use super::{dispatch, TrayMenu};
use crate::error::{Error, Result};

pub const LABEL: &str = "tray-menu";
const WIDTH: f64 = 328.0;
const HEIGHT: f64 = 492.0;

struct MenuState(Mutex<TrayMenu>);

fn ensure_window(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window(LABEL) {
        return Ok(window);
    }
    WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html#tray".into()))
        .title("IceDesk")
        .inner_size(WIDTH, HEIGHT)
        .decorations(false)
        .resizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .focused(false)
        .visible(false)
        .disable_drag_drop_handler()
        .build()
}

pub(super) fn install(app: &AppHandle, content: TrayMenu) -> tauri::Result<()> {
    app.manage(MenuState(Mutex::new(content)));
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let main_handle = handle.clone();
        let _ = handle.run_on_main_thread(move || {
            let _ = ensure_window(&main_handle);
        });
    });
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
    window.show()?;
    window.set_focus()?;
    Ok(())
}

pub fn dismiss(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(LABEL) {
        let _ = window.hide();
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
        window.hide().map_err(|_| Error::Platform)?;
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
        window.hide().map_err(|_| Error::Platform)?;
    }
    Ok(())
}
