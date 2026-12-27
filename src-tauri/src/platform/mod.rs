use serde::Serialize;
use std::path::Path;

use crate::{error::Result, models::AutostartMode};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{handle_autostart_command, watch_proxy_host};

#[derive(Clone)]
pub enum ProxyApply {
    Automatic { port: u16, exceptions: String },
    Pac { url: String },
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UwpApp {
    pub sid: String,
    pub name: String,
    pub package_family: String,
    pub exempt: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalApp {
    pub name: String,
    pub process_name: String,
    pub path: String,
    pub dir: String,
    pub source: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub icon_data_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelatedProcess {
    pub name: String,
    pub process_name: String,
    pub path: String,
    pub dir: String,
    pub pid: u32,
    pub relation: String,
    pub icon_data_url: Option<String>,
}

pub trait PlatformService: Send + Sync {
    fn recover_proxy(&self) -> Result<bool>;
    fn set_system_proxy(&self, config: &ProxyApply) -> Result<()>;
    fn clear_system_proxy(&self) -> Result<()>;
    fn is_elevated(&self) -> bool;
    fn restart_as_admin(&self, enable_tun: bool) -> Result<()>;
    fn list_uwp_apps(&self) -> Result<Vec<UwpApp>>;
    fn set_uwp_exemptions(&self, sids: &[String]) -> Result<()>;
    fn open_directory(&self, path: &Path) -> Result<()>;
    fn set_autostart(&self, previous: AutostartMode, next: AutostartMode) -> Result<()>;
}

pub fn service(directory: &Path) -> std::sync::Arc<dyn PlatformService> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(windows::Windows::new(directory))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = directory;
        std::sync::Arc::new(linux::Linux)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = directory;
        std::sync::Arc::new(macos::MacOs)
    }
}

pub fn wintun_matches(path: &Path) -> bool {
    #[cfg(windows)]
    {
        windows::wintun_matches(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        true
    }
}

pub fn wait_for_previous_instance() {
    #[cfg(windows)]
    windows::wait_for_previous_instance();
}

pub fn hook_shutdown(app: &tauri::AppHandle) {
    #[cfg(windows)]
    windows::hook_shutdown(app);
    #[cfg(not(windows))]
    let _ = app;
}

#[cfg(windows)]
pub const WEBVIEW_BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,Translate,OptimizationHints,MediaRouter --disable-background-networking --disable-sync --disable-extensions --disable-default-apps --disable-component-update --disable-gpu-shader-disk-cache --renderer-process-limit=2 --js-flags=--max-old-space-size=64";

pub fn apply_webview_memory_target(window: &tauri::WebviewWindow) {
    #[cfg(windows)]
    windows::apply_webview_memory_target(window);
    #[cfg(not(windows))]
    let _ = window;
}

pub fn set_webview_background(window: &tauri::WebviewWindow, background: bool) {
    #[cfg(windows)]
    windows::set_webview_background(window, background);
    #[cfg(not(windows))]
    let _ = (window, background);
}

pub fn set_process_eco_qos(enabled: bool) {
    #[cfg(windows)]
    windows::set_process_eco_qos(enabled);
    #[cfg(not(windows))]
    let _ = enabled;
}

pub fn trim_working_set() {
    #[cfg(windows)]
    windows::trim_working_set();
}

pub fn direct_outbound_interface() -> Option<String> {
    #[cfg(windows)]
    {
        windows::direct_outbound_interface()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn direct_outbound_interface_index() -> Option<u32> {
    #[cfg(windows)]
    {
        windows::direct_outbound_interface_index()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn direct_outbound_network_fingerprint() -> Option<(u32, Vec<std::net::IpAddr>)> {
    #[cfg(windows)]
    {
        windows::direct_outbound_network_fingerprint()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
pub use windows::NetworkChangeWatcher;

#[cfg(not(windows))]
pub struct NetworkChangeWatcher;

pub fn watch_network_changes(
    notify: std::sync::Arc<tokio::sync::Notify>,
) -> Option<NetworkChangeWatcher> {
    #[cfg(windows)]
    {
        windows::watch_network_changes(notify)
    }
    #[cfg(not(windows))]
    {
        let _ = notify;
        None
    }
}

pub fn list_local_apps() -> Result<Vec<LocalApp>> {
    #[cfg(windows)]
    {
        windows::list_local_apps()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

pub fn inspect_local_app(path: &Path) -> Result<LocalApp> {
    #[cfg(windows)]
    {
        windows::inspect_local_app(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(crate::error::Error::Unsupported)
    }
}

pub fn app_icon_data_url(path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        windows::app_icon_data_url(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

pub fn list_related_processes(target: &str, match_kind: &str) -> Result<Vec<RelatedProcess>> {
    #[cfg(windows)]
    {
        windows::list_related_processes(target, match_kind)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, match_kind);
        Ok(Vec::new())
    }
}
