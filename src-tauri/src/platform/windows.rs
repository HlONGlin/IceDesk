use std::{
    collections::HashSet,
    ffi::OsStr,
    fs, io,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, Mutex, OnceLock,
    },
};

use serde::{Deserialize, Serialize};
use tauri::Manager;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_CANCELLED, ERROR_INVALID_PARAMETER, HANDLE, HWND, LPARAM, LRESULT,
        NO_ERROR, WAIT_OBJECT_0, WPARAM,
    },
    NetworkManagement::{
        IpHelper::{
            CancelMibChangeNotify2, FreeMibTable, GetIfEntry2, GetIpForwardTable2,
            GetIpInterfaceEntry, GetUnicastIpAddressTable, NotifyIpInterfaceChange,
            NotifyRouteChange2, IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
            MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::{
        WinInet::{InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED},
        WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
    },
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::{
        Memory::SetProcessWorkingSetSizeEx,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, ProcessPowerThrottling,
            QueryFullProcessImageNameW, SetProcessInformation, WaitForSingleObject,
            PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
    },
    UI::{
        Shell::{
            DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, ShellExecuteExW,
            SEE_MASK_NOASYNC, SHELLEXECUTEINFOW,
        },
        WindowsAndMessaging::{
            CreateWindowExW, EnumWindows, GetPropW, GetWindowThreadProcessId, PostMessageW,
            RegisterWindowMessageW, RemovePropW, SetPropW, SW_SHOWNORMAL, WM_ENDSESSION,
            WM_NCDESTROY, WM_QUERYENDSESSION, WS_OVERLAPPED,
        },
    },
};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE},
    RegKey,
};

use crate::{
    error::{Error, Result},
    models::AutostartMode,
    platform::{PlatformService, ProxyApply, UwpApp},
};

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const APP_CONTAINER: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";

mod apps;
mod autostart;
pub use apps::{
    extract_icon_data_url as app_icon_data_url, inspect_local_app, list_local_apps,
    list_related_processes,
};
pub use autostart::handle_autostart_command;

pub struct Windows {
    journal: PathBuf,
    watcher: Mutex<Option<Child>>,
}

impl Windows {
    pub fn new(directory: &Path) -> Self {
        Self {
            journal: directory.join("active_proxy.lock"),
            watcher: Mutex::new(None),
        }
    }

    fn lock_journal(&self) -> Result<fs::File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.journal.with_extension("guard"))?;
        file.lock()?;
        Ok(file)
    }

    fn start_watcher(&self) -> Result<()> {
        let mut watcher = self.watcher.lock().map_err(|_| Error::Platform)?;
        if let Some(process) = watcher.as_mut() {
            if process.try_wait()?.is_none() {
                return Ok(());
            }
        }
        *watcher = Some(
            Command::new(std::env::current_exe()?)
                .creation_flags(0x08000000)
                .arg(format!("--watch-proxy-host={}", std::process::id()))
                .spawn()?,
        );
        Ok(())
    }

    fn load_journal(&self) -> Result<Option<Journal>> {
        match fs::read(&self.journal) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn recover_locked(&self, key: &RegKey, owner: Option<u32>) -> Result<bool> {
        let Some(journal) = self.load_journal()? else {
            return Ok(false);
        };
        if owner.is_some_and(|owner| journal.owner != owner) {
            return Ok(false);
        }
        let current = Values::read(key)?;
        if journal.owns(&current) {
            journal.original.write(key)?;
            refresh()?;
        }
        fs::remove_file(&self.journal)?;
        Ok(true)
    }

    fn recover_for_owner(&self, owner: Option<u32>) -> Result<bool> {
        let _guard = self.lock_journal()?;
        if !self.journal.exists() {
            return Ok(false);
        }
        self.recover_locked(&settings()?, owner)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct Values {
    enable: Option<u32>,
    server: Option<String>,
    exceptions: Option<String>,
    pac: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Journal {
    #[serde(default)]
    owner: u32,
    original: Values,
    previous: Values,
    intended: Values,
}

impl Journal {
    fn owns(&self, current: &Values) -> bool {
        fn included<T: PartialEq>(actual: &T, original: &T, previous: &T, intended: &T) -> bool {
            actual == original || actual == previous || actual == intended
        }
        included(
            &current.enable,
            &self.original.enable,
            &self.previous.enable,
            &self.intended.enable,
        ) && included(
            &current.server,
            &self.original.server,
            &self.previous.server,
            &self.intended.server,
        ) && included(
            &current.exceptions,
            &self.original.exceptions,
            &self.previous.exceptions,
            &self.intended.exceptions,
        ) && included(
            &current.pac,
            &self.original.pac,
            &self.previous.pac,
            &self.intended.pac,
        )
    }
}

impl Values {
    fn read(key: &RegKey) -> Result<Self> {
        Ok(Self {
            enable: optional_value(key, "ProxyEnable")?,
            server: optional_value(key, "ProxyServer")?,
            exceptions: optional_value(key, "ProxyOverride")?,
            pac: optional_value(key, "AutoConfigURL")?,
        })
    }

    fn write(&self, key: &RegKey) -> Result<()> {
        write_value(key, "ProxyServer", self.server.as_ref())?;
        write_value(key, "ProxyOverride", self.exceptions.as_ref())?;
        write_value(key, "AutoConfigURL", self.pac.as_ref())?;
        write_value(key, "ProxyEnable", self.enable.as_ref())?;
        Ok(())
    }
}

fn optional_value<T: winreg::types::FromRegValue>(key: &RegKey, name: &str) -> Result<Option<T>> {
    match key.get_value(name) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_value<T: winreg::types::ToRegValue>(
    key: &RegKey,
    name: &str,
    value: Option<&T>,
) -> Result<()> {
    if let Some(value) = value {
        key.set_value(name, value)?;
    } else if let Err(error) = key.delete_value(name) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error.into());
        }
    }
    Ok(())
}

fn settings() -> Result<RegKey> {
    Ok(RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INTERNET_SETTINGS, KEY_READ | KEY_SET_VALUE)?)
}

fn refresh() -> Result<()> {
    unsafe {
        for flag in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            if InternetSetOptionW(std::ptr::null_mut(), flag, std::ptr::null(), 0) == 0 {
                return Err(Error::Platform);
            }
        }
    }
    Ok(())
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn hidden(program: &str) -> Command {
    let mut command = Command::new(program);
    command.creation_flags(0x08000000);
    command
}

impl PlatformService for Windows {
    fn recover_proxy(&self) -> Result<bool> {
        self.recover_for_owner(None)
    }

    fn set_system_proxy(&self, config: &ProxyApply) -> Result<()> {
        let _guard = self.lock_journal()?;
        let key = settings()?;
        let previous = Values::read(&key)?;
        let original = self
            .load_journal()?
            .filter(|journal| journal.owns(&previous))
            .map_or_else(|| previous.clone(), |journal| journal.original);
        let intended = match config {
            ProxyApply::Automatic { port, exceptions } => Values {
                enable: Some(1),
                server: Some(format!("127.0.0.1:{port}")),
                exceptions: Some(exceptions.clone()),
                pac: None,
            },
            ProxyApply::Pac { url } => Values {
                enable: Some(0),
                pac: Some(url.clone()),
                ..previous.clone()
            },
        };
        let journal = Journal {
            owner: std::process::id(),
            original,
            previous,
            intended,
        };
        self.start_watcher()?;
        let staged = self.journal.with_extension("pending");
        fs::write(&staged, serde_json::to_vec(&journal)?)?;
        fs::rename(staged, &self.journal)?;
        if let Err(error) = journal.intended.write(&key).and_then(|()| refresh()) {
            let _ = self.recover_locked(&key, None);
            return Err(error);
        }
        Ok(())
    }

    fn clear_system_proxy(&self) -> Result<()> {
        let _guard = self.lock_journal()?;
        let key = settings()?;
        let _ = self.recover_locked(&key, None)?;
        key.set_value("ProxyEnable", &0u32)?;
        write_value::<String>(&key, "AutoConfigURL", None)?;
        refresh()
    }

    fn is_elevated(&self) -> bool {
        is_elevated()
    }

    fn restart_as_admin(&self, enable_tun: bool) -> Result<()> {
        let _apartment = autostart::ComApartment::initialize().map_err(|_| Error::Platform)?;
        let exe = std::env::current_exe()?;
        let args = format!(
            "--wait-for-process={}{}",
            std::process::id(),
            if enable_tun { " --enable-tun" } else { "" }
        );
        let executable = wide(exe.as_os_str());
        let verb = wide(OsStr::new("runas"));
        let args = wide(OsStr::new(&args));
        let mut launch = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: executable.as_ptr(),
            lpParameters: args.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut launch) } == 0 {
            return if io::Error::last_os_error().raw_os_error() == Some(ERROR_CANCELLED as i32) {
                Err(Error::Cancelled)
            } else {
                Err(Error::Platform)
            };
        }
        Ok(())
    }

    fn list_uwp_apps(&self) -> Result<Vec<UwpApp>> {
        let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(APP_CONTAINER)?;
        let output = hidden("CheckNetIsolation.exe")
            .args(["LoopbackExempt", "-s"])
            .output()?;
        if !output.status.success() {
            return Err(Error::Platform);
        }
        let plain = String::from_utf8_lossy(&output.stdout);
        let wide = output
            .stdout
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>();
        let wide = String::from_utf16_lossy(&wide);
        let regex = regex::Regex::new(r"S-1-15-2(?:-[0-9]+)+").map_err(|_| Error::Platform)?;
        let exempt: HashSet<_> = regex
            .find_iter(&plain)
            .chain(regex.find_iter(&wide))
            .map(|item| item.as_str())
            .collect();
        let mut apps = Vec::new();
        for sid in key.enum_keys().filter_map(std::result::Result::ok) {
            if !regex.is_match(&sid) {
                continue;
            }
            if let Ok(app) = key.open_subkey(&sid) {
                let package_family = optional_value::<String>(&app, "Moniker")?.unwrap_or_default();
                let name = optional_value::<String>(&app, "DisplayName")?
                    .filter(|name| !name.starts_with('@'))
                    .unwrap_or_else(|| package_family.clone());
                apps.push(UwpApp {
                    exempt: exempt.contains(sid.as_str()),
                    sid,
                    name,
                    package_family,
                });
            }
        }
        apps.sort_by_key(|app| app.name.to_lowercase());
        Ok(apps)
    }

    fn set_uwp_exemptions(&self, sids: &[String]) -> Result<()> {
        if !self.is_elevated() {
            return Err(Error::NeedElevation);
        }
        let apps = self.list_uwp_apps()?;
        if sids
            .iter()
            .any(|sid| !apps.iter().any(|app| &app.sid == sid))
        {
            return Err(Error::InvalidData);
        }
        for app in apps {
            let wanted = sids.contains(&app.sid);
            if wanted != app.exempt {
                let status = hidden("CheckNetIsolation.exe")
                    .args([
                        "LoopbackExempt",
                        if wanted { "-a" } else { "-d" },
                        &format!("-p={}", app.sid),
                    ])
                    .status()?;
                if !status.success() {
                    return Err(Error::Platform);
                }
            }
        }
        Ok(())
    }

    fn open_directory(&self, path: &Path) -> Result<()> {
        Command::new("explorer.exe").arg(path).spawn()?;
        Ok(())
    }

    fn set_autostart(&self, previous: AutostartMode, next: AutostartMode) -> Result<()> {
        autostart::set(previous, next)
    }
}

fn is_elevated() -> bool {
    unsafe { process_is_elevated(GetCurrentProcess()) }
}

fn process_is_elevated(process: HANDLE) -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut length = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of_val(&elevation) as u32,
            &mut length,
        ) != 0;
        CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn wintun_matches(path: &Path) -> bool {
    let Ok(bytes) = crate::storage::paths::read_limited(path, 2 * 1024 * 1024) else {
        return false;
    };
    if !bytes.starts_with(b"MZ") {
        return false;
    }
    let Some(offset) = bytes
        .get(60..64)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return false;
    };
    let offset = offset as usize;
    let target = if cfg!(target_arch = "aarch64") {
        [0x64, 0xaa]
    } else {
        [0x64, 0x86]
    };
    bytes.get(offset..offset.saturating_add(4)) == Some(b"PE\0\0")
        && bytes.get(offset.saturating_add(4)..offset.saturating_add(6)) == Some(&target)
}

pub fn wait_for_previous_instance() {
    let previous = std::env::args()
        .find_map(|arg| arg.strip_prefix("--wait-for-process=")?.parse::<u32>().ok())
        .filter(|pid| *pid != std::process::id());
    if let Some(pid) = previous.or_else(request_elevation_handoff) {
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if !handle.is_null() {
                WaitForSingleObject(handle, 60000);
                CloseHandle(handle);
            }
        }
    }
}

fn elevation_window_property() -> Option<&'static [u16]> {
    static PROPERTY: OnceLock<Option<Vec<u16>>> = OnceLock::new();
    PROPERTY
        .get_or_init(|| {
            let user = autostart::user_sid().ok()?;
            Some(wide(OsStr::new(&format!("IceDesk.ElevationWindow.{user}"))))
        })
        .as_deref()
}

fn elevation_handoff_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| unsafe {
        RegisterWindowMessageW(wide(OsStr::new("IceDesk.ElevationHandoff")).as_ptr())
    })
}

fn request_elevation_handoff() -> Option<u32> {
    if !is_elevated() {
        return None;
    }
    let message = elevation_handoff_message();
    let mut target: (*const u16, HWND) =
        (elevation_window_property()?.as_ptr(), std::ptr::null_mut());
    if message == 0 {
        return None;
    }

    unsafe extern "system" fn find_window(hwnd: HWND, data: LPARAM) -> i32 {
        let (property, target) = &mut *(data as *mut (*const u16, HWND));
        if GetPropW(hwnd, *property).is_null() {
            return 1;
        }
        *target = hwnd;
        0
    }

    // The main window remains discoverable when the standard instance is hidden in the tray.
    unsafe {
        EnumWindows(Some(find_window), (&mut target as *mut _) as LPARAM);
        let mut pid = 0;
        if target.1.is_null() || GetWindowThreadProcessId(target.1, &mut pid) == 0 {
            return None;
        }
        if peer_elevation(pid) != Some(false) {
            return None;
        }
        (PostMessageW(target.1, message, std::process::id() as usize, 0) != 0).then_some(pid)
    }
}

fn peer_elevation(pid: u32) -> Option<bool> {
    let executable = std::env::current_exe().ok()?;
    let mut path = vec![0u16; 32768];
    let mut length = path.len() as u32;
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let matching = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) != 0
            && String::from_utf16_lossy(&path[..length as usize])
                .eq_ignore_ascii_case(&executable.to_string_lossy());
        let elevated = matching.then(|| process_is_elevated(process));
        CloseHandle(process);
        elevated
    }
}

pub fn watch_proxy_host() -> bool {
    let Some(pid) = std::env::args()
        .nth(1)
        .and_then(|arg| arg.strip_prefix("--watch-proxy-host=")?.parse::<u32>().ok())
        .filter(|pid| *pid != 0 && *pid != std::process::id())
    else {
        return false;
    };
    let host_exited = unsafe {
        let handle = OpenProcess(0x00100000, 0, pid);
        if handle.is_null() {
            io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32)
        } else {
            let result = WaitForSingleObject(handle, u32::MAX);
            CloseHandle(handle);
            result == WAIT_OBJECT_0
        }
    };
    if host_exited {
        if let Some(directory) = dirs::data_local_dir() {
            let _ =
                Windows::new(&directory.join("com.iceflow.icedesk")).recover_for_owner(Some(pid));
        }
    }
    true
}

pub fn apply_webview_memory_target(window: &tauri::WebviewWindow) {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    use windows_core::Interface;

    let _ = window.with_webview(move |webview| unsafe {
        let controller = webview.controller();
        let Ok(core) = controller.CoreWebView2() else {
            return;
        };
        if let Ok(memory) = core.cast::<ICoreWebView2_19>() {
            let _ = memory.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
        }
    });
}

pub fn set_webview_background(window: &tauri::WebviewWindow, background: bool) {
    use webview2_com::{Microsoft::Web::WebView2::Win32::*, TrySuspendCompletedHandler};
    use windows_core::Interface;

    let _ = window.with_webview(move |webview| unsafe {
        let controller = webview.controller();
        let Ok(core) = controller.CoreWebView2() else {
            return;
        };
        if let Ok(memory) = core.cast::<ICoreWebView2_19>() {
            let _ = memory.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
        }
        if let Ok(suspension) = core.cast::<ICoreWebView2_3>() {
            if background {
                if controller.SetIsVisible(false).is_ok() {
                    let handler = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                    let _ = suspension.TrySuspend(&handler);
                }
            } else {
                let _ = suspension.Resume();
                let _ = controller.SetIsVisible(true);
            }
        }
    });
}

pub fn set_process_eco_qos(enabled: bool) {
    static STATE: Mutex<Option<bool>> = Mutex::new(None);
    let mut cached = STATE.lock().unwrap_or_else(|poison| poison.into_inner());
    if *cached == Some(enabled) {
        return;
    }
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enabled {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    let ok = unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of_val(&state) as u32,
        ) != 0
    };
    if ok {
        *cached = Some(enabled);
    }
}

struct NetworkCallbackState {
    notify: Arc<tokio::sync::Notify>,
    active: AtomicBool,
    in_flight: AtomicUsize,
    drain_lock: Mutex<()>,
    drain_cond: Condvar,
}

impl NetworkCallbackState {
    fn fire(&self) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.active.load(Ordering::Acquire) {
            self.notify.notify_one();
        }
        if self.in_flight.fetch_sub(1, Ordering::AcqRel) == 1
            && !self.active.load(Ordering::Acquire)
        {
            let _guard = self
                .drain_lock
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            self.drain_cond.notify_all();
        }
    }
}

pub struct NetworkChangeWatcher {
    route_handle: HANDLE,
    iface_handle: HANDLE,
    context: *const NetworkCallbackState,
}

// SAFETY: Handles and context pointer are owned exclusively by NetworkChangeWatcher.
// Drop marks `active = false`, checks both CancelMibChangeNotify2 return codes,
// waits for `in_flight == 0`, and only frees the Arc when both cancellations succeed.
unsafe impl Send for NetworkChangeWatcher {}
unsafe impl Sync for NetworkChangeWatcher {}

unsafe extern "system" fn on_route_change(
    context: *const std::ffi::c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notification: MIB_NOTIFICATION_TYPE,
) {
    if !context.is_null() {
        let state = &*(context as *const NetworkCallbackState);
        state.fire();
    }
}

unsafe extern "system" fn on_iface_change(
    context: *const std::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification: MIB_NOTIFICATION_TYPE,
) {
    if !context.is_null() {
        let state = &*(context as *const NetworkCallbackState);
        state.fire();
    }
}

pub fn watch_network_changes(notify: Arc<tokio::sync::Notify>) -> Option<NetworkChangeWatcher> {
    let state = Arc::new(NetworkCallbackState {
        notify,
        active: AtomicBool::new(true),
        in_flight: AtomicUsize::new(0),
        drain_lock: Mutex::new(()),
        drain_cond: Condvar::new(),
    });
    let context = Arc::into_raw(state);
    let mut route_handle: HANDLE = std::ptr::null_mut();
    let mut iface_handle: HANDLE = std::ptr::null_mut();
    let route_ok = unsafe {
        NotifyRouteChange2(
            AF_UNSPEC,
            Some(on_route_change),
            context.cast(),
            false,
            &mut route_handle,
        ) == NO_ERROR
    };
    let iface_ok = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(on_iface_change),
            context.cast(),
            false,
            &mut iface_handle,
        ) == NO_ERROR
    };
    if !route_ok && !iface_ok {
        unsafe { drop(Arc::from_raw(context)) };
        return None;
    }
    Some(NetworkChangeWatcher {
        route_handle: if route_ok {
            route_handle
        } else {
            std::ptr::null_mut()
        },
        iface_handle: if iface_ok {
            iface_handle
        } else {
            std::ptr::null_mut()
        },
        context,
    })
}

impl Drop for NetworkChangeWatcher {
    fn drop(&mut self) {
        // SAFETY: `self.context` was created via `Arc::into_raw` and remains valid until freed below.
        let state = unsafe { &*self.context };
        state.active.store(false, Ordering::Release);
        let route_cancelled = self.route_handle.is_null()
            || unsafe { CancelMibChangeNotify2(self.route_handle) } == NO_ERROR;
        let iface_cancelled = self.iface_handle.is_null()
            || unsafe { CancelMibChangeNotify2(self.iface_handle) } == NO_ERROR;
        if route_cancelled && iface_cancelled {
            let mut guard = state
                .drain_lock
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            while state.in_flight.load(Ordering::Acquire) != 0 {
                guard = state
                    .drain_cond
                    .wait(guard)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            drop(guard);
            // Both OS registrations succeeded in cancelling and all in-flight callbacks drained.
            unsafe { drop(Arc::from_raw(self.context)) };
        }
        // If OS cancellation failed, intentionally leak `NetworkCallbackState` (~64 B) rather
        // than ever risking a use-after-free on a still-registered Windows callback.
    }
}

pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
}

pub fn hook_shutdown(app: &tauri::AppHandle) {
    // Keep a permanent lightweight hidden Win32 top-level window so WM_QUERYENDSESSION,
    // WM_ENDSESSION and elevation handoff keep working even when the main WebView2 is
    // destroyed while hidden in the tray.
    let class = wide(OsStr::new("STATIC"));
    let title = wide(OsStr::new("IceDesk.ShutdownGuard"));
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    let target = if !hwnd.is_null() {
        Some(hwnd)
    } else {
        app.get_webview_window("main")
            .and_then(|window| window.hwnd().ok())
            .map(|handle| handle.0)
    };
    if let Some(handle) = target {
        let data = Box::into_raw(Box::new(app.clone()));
        unsafe {
            if SetWindowSubclass(handle, Some(shutdown_proc), 1, data as usize) == 0 {
                drop(Box::from_raw(data));
            } else if !is_elevated() {
                if let Some(property) = elevation_window_property() {
                    SetPropW(handle, property.as_ptr(), handle);
                }
            }
        }
    }
}

unsafe extern "system" fn shutdown_proc(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    id: usize,
    data: usize,
) -> LRESULT {
    let app = data as *mut tauri::AppHandle;
    match msg {
        WM_QUERYENDSESSION | WM_ENDSESSION if msg == WM_QUERYENDSESSION || w != 0 => {
            let state = (&*app).state::<crate::state::AppState>();
            tauri::async_runtime::block_on(state.shutdown());
        }
        WM_NCDESTROY => {
            if let Some(property) = elevation_window_property() {
                RemovePropW(hwnd, property.as_ptr());
            }
            RemoveWindowSubclass(hwnd, Some(shutdown_proc), id);
            drop(Box::from_raw(app));
        }
        message
            if message == elevation_handoff_message()
                && message != 0
                && !is_elevated()
                && u32::try_from(w).ok().and_then(peer_elevation) == Some(true) =>
        {
            let app = &*app;
            app.state::<crate::state::AppState>().request_exit(app);
            return 0;
        }
        _ => {}
    }
    DefSubclassProc(hwnd, msg, w, l)
}

fn wide_cstr(buffer: &[u16]) -> String {
    let len = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

fn is_virtual_tunnel_adapter(if_type: u32, alias: &str, description: &str) -> bool {
    if matches!(
        if_type,
        IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
    ) {
        return true;
    }
    let combined = format!(
        "{} {}",
        alias.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );
    [
        "wintun",
        "mihomo",
        "meta",
        "utun",
        "sing-tun",
        "clash",
        "wireguard",
        "tailscale",
        "zerotier",
        "tap-windows",
        "loopback",
    ]
    .iter()
    .any(|keyword| combined.contains(keyword))
}

fn best_physical_default_interface(family: u16) -> Option<(u32, String)> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(family, &mut table) };
    if status != NO_ERROR || table.is_null() {
        return None;
    }
    struct TableGuard(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for TableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0.cast()) };
            }
        }
    }
    let _guard = TableGuard(table);
    let count = unsafe { (*table).NumEntries } as usize;
    let rows: &[MIB_IPFORWARD_ROW2] =
        unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };

    let mut best: Option<(u32, u32, String)> = None;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        if_row.InterfaceLuid = row.InterfaceLuid;
        if unsafe { GetIfEntry2(&mut if_row) } != NO_ERROR {
            continue;
        }
        if if_row.OperStatus != IfOperStatusUp || if_row.InterfaceIndex == 0 {
            continue;
        }
        let alias = wide_cstr(&if_row.Alias);
        let description = wide_cstr(&if_row.Description);
        if alias.trim().is_empty() || is_virtual_tunnel_adapter(if_row.Type, &alias, &description) {
            continue;
        }
        let mut ip_interface = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: row.InterfaceLuid,
            ..Default::default()
        };
        if unsafe { GetIpInterfaceEntry(&mut ip_interface) } != NO_ERROR {
            continue;
        }
        let score = row.Metric.saturating_add(ip_interface.Metric);
        if best
            .as_ref()
            .is_none_or(|(best_score, _, _)| score < *best_score)
        {
            best = Some((score, if_row.InterfaceIndex, alias));
        }
    }
    best.map(|(_, index, alias)| (index, alias))
}

fn physical_default_interface() -> Option<(u32, String)> {
    let find = || {
        best_physical_default_interface(AF_INET).or_else(|| best_physical_default_interface(AF_INET6))
    };
    find().or_else(|| {
        std::thread::sleep(std::time::Duration::from_millis(150));
        find()
    })
}

pub fn direct_outbound_interface() -> Option<String> {
    physical_default_interface().map(|(_, alias)| alias)
}

pub fn direct_outbound_interface_index() -> Option<u32> {
    physical_default_interface().map(|(index, _)| index)
}

pub fn direct_outbound_network_fingerprint() -> Option<(u32, Vec<std::net::IpAddr>)> {
    let index = direct_outbound_interface_index()?;
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut ips = Vec::new();
    if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) } == NO_ERROR && !table.is_null() {
        let count = unsafe { (*table).NumEntries as usize };
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in rows {
            if row.InterfaceIndex != index {
                continue;
            }
            let family = unsafe { row.Address.si_family };
            let ip = if family == AF_INET {
                let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
                let v4 = std::net::Ipv4Addr::from(raw);
                (!v4.is_link_local() && !v4.is_loopback()).then_some(std::net::IpAddr::V4(v4))
            } else if family == AF_INET6 {
                let raw = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
                let v6 = std::net::Ipv6Addr::from(raw);
                (!v6.is_unicast_link_local() && !v6.is_loopback())
                    .then_some(std::net::IpAddr::V6(v6))
            } else {
                None
            };
            if let Some(ip) = ip {
                ips.push(ip);
            }
        }
        unsafe { FreeMibTable(table.cast()) };
    }
    ips.sort();
    ips.dedup();
    Some((index, ips))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_outbound_interface_index_can_be_probed_without_a_default_route() {
        if let Some(index) = crate::platform::direct_outbound_interface_index() {
            assert_ne!(index, 0);
        }
    }

    #[test]
    fn registry_snapshot_restores_exact_original_values() {
        let hive = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = format!(r"Software\IceDeskTests-{}", crate::models::new_id());
        {
            let (key, _) = hive.create_subkey(&key_path).unwrap();
            let original = Values {
                enable: Some(0),
                exceptions: Some("<local>".into()),
                ..Values::default()
            };
            original.write(&key).unwrap();
            let active = Values {
                enable: Some(1),
                server: Some("127.0.0.1:10808".into()),
                ..Values::default()
            };
            active.write(&key).unwrap();
            let observed = Values::read(&key).unwrap();
            let journal = Journal {
                owner: std::process::id(),
                original: original.clone(),
                previous: original.clone(),
                intended: active,
            };
            assert!(journal.owns(&observed));
            assert!(!journal.owns(&Values {
                server: Some("external.example:4567".into()),
                ..observed
            }));
            journal.original.write(&key).unwrap();
            assert_eq!(Values::read(&key).unwrap(), original);
        }
        hive.delete_subkey(&key_path).unwrap();
    }

    #[test]
    fn virtual_tunnel_filter_skips_wintun_and_accepts_physical_adapters() {
        assert!(is_virtual_tunnel_adapter(
            IF_TYPE_PROP_VIRTUAL,
            "Meta",
            "Wintun Userspace Tunnel"
        ));
        assert!(is_virtual_tunnel_adapter(IF_TYPE_TUNNEL, "tun0", "Tunnel"));
        assert!(is_virtual_tunnel_adapter(
            6,
            "Mihomo",
            "Mihomo Virtual Adapter"
        ));
        assert!(!is_virtual_tunnel_adapter(
            6,
            "以太网 2",
            "Realtek PCIe GbE Family Controller"
        ));
        if let Some(iface) = direct_outbound_interface() {
            assert!(!iface.trim().is_empty());
            assert!(!is_virtual_tunnel_adapter(6, &iface, ""));
        }
    }

    #[test]
    fn network_change_watcher_and_eco_qos_survive_repeated_lifecycle() {
        let notify = Arc::new(tokio::sync::Notify::new());
        for _ in 0..20 {
            let watcher = watch_network_changes(notify.clone());
            drop(watcher);
        }
        let handles: Vec<_> = (0..4)
            .map(|idx| {
                std::thread::spawn(move || {
                    for step in 0..10 {
                        set_process_eco_qos((idx + step) % 2 == 0);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        set_process_eco_qos(false);
    }
}
