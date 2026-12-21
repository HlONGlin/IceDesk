use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::OsStr,
    io::Cursor,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use image::{ImageFormat, RgbaImage};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE},
    Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
    },
    Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
    UI::{
        Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_USEFILEATTRIBUTES},
        WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO},
    },
};
use winreg::{
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ},
    HKEY, RegKey,
};

use crate::{
    error::{Error, Result},
    platform::LocalApp,
};

const MAX_ICON_CACHE_ENTRIES: usize = 512;

const NOISE_EXECUTABLES: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "conhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "wmiprvse.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "widgets.exe",
    "widgetservice.exe",
    "applicationframehost.exe",
    "backgroundtaskhost.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "sgrmbroker.exe",
    "dashost.exe",
    "wlanext.exe",
    "unsecapp.exe",
    "wbemtest.exe",
    "wudfhost.exe",
    "aggregatorhost.exe",
    "msiexec.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "musnotification.exe",
    "compattelrunner.exe",
    "icedesk.exe",
    "mihomo.exe",
];

const UNINSTALLER_PREFIXES: &[&str] = &[
    "unins",
    "uninstall",
    "setup",
    "install",
    "update",
    "updater",
    "crashpad",
    "crashreporter",
    "elevation_service",
    "notification_helper",
    "createdump",
    "vc_redist",
];

struct IconCache {
    entries: HashMap<String, Option<String>>,
    order: VecDeque<String>,
}

fn icon_cache() -> &'static Mutex<IconCache> {
    static CACHE: OnceLock<Mutex<IconCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(IconCache {
            entries: HashMap::new(),
            order: VecDeque::new(),
        })
    })
}

type InstalledAppsCache = Mutex<Option<(Instant, HashMap<String, (String, String)>)>>;

fn installed_apps_cache() -> &'static InstalledAppsCache {
    static CACHE: OnceLock<InstalledAppsCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let without_prefix = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| trimmed.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned());
    without_prefix.replace('/', "\\")
}

fn path_key(path: &str) -> String {
    normalize_windows_path(path).to_lowercase()
}

fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn dir_of(path: &str) -> String {
    Path::new(path)
        .parent()
        .map(|p| normalize_windows_path(&p.to_string_lossy()))
        .unwrap_or_default()
}

fn default_display_name(process_name: &str) -> String {
    let stem = Path::new(process_name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| process_name.to_owned());
    if stem.is_empty() {
        process_name.to_owned()
    } else {
        stem
    }
}

fn is_noise_process(process_name: &str, full_path: &str) -> bool {
    let lower_name = process_name.to_ascii_lowercase();
    if NOISE_EXECUTABLES.contains(&lower_name.as_str()) {
        return true;
    }
    let lower_path = full_path.to_ascii_lowercase();
    if lower_path.contains(r"\windows\system32\")
        || lower_path.contains(r"\windows\syswow64\")
        || lower_path.contains(r"\windows\servicing\")
        || lower_path.contains(r"\windows\winsxs\")
    {
        // Still allow commonly proxied user tools under Windows dir if any (e.g. powershell/cmd/curl/ssh)
        let allowed_system_tools = [
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "curl.exe",
            "ssh.exe",
            "wsl.exe",
            "mstsc.exe",
            "winget.exe",
        ];
        if !allowed_system_tools.contains(&lower_name.as_str()) {
            return true;
        }
    }
    false
}

fn is_uninstaller_exe(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".exe") {
        return true;
    }
    let stem = lower.trim_end_matches(".exe");
    UNINSTALLER_PREFIXES
        .iter()
        .any(|prefix| stem == *prefix || stem.starts_with(prefix) || stem.contains("uninstall"))
}

fn query_process_image(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return None;
    }
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    let _guard = HandleGuard(handle);
    let mut buf = vec![0u16; 1024];
    loop {
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 && len > 0 {
            let raw = String::from_utf16_lossy(&buf[..len as usize]);
            return Some(normalize_windows_path(&raw));
        }
        if buf.len() >= 32_768 {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn discover_running_processes() -> Vec<(String, u32)> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return Vec::new();
    }
    struct SnapGuard(HANDLE);
    impl Drop for SnapGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let _guard = SnapGuard(snapshot);

    let self_pid = std::process::id();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        let pid = entry.th32ProcessID;
        if pid > 4 && pid != self_pid {
            if let Some(path) = query_process_image(pid) {
                let proc_name = file_name_of(&path);
                if !proc_name.is_empty() && !is_noise_process(&proc_name, &path) {
                    let key = path_key(&path);
                    if seen.insert(key) {
                        results.push((path, pid));
                    }
                }
            }
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    results
}

fn parse_exe_from_reg_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip trailing icon index like ",0" or ",-101"
    let without_index = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        trimmed.split(',').next().unwrap_or(trimmed)
    };
    let candidate = normalize_windows_path(without_index);
    if candidate.to_ascii_lowercase().ends_with(".exe") && Path::new(&candidate).is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn find_primary_exe_in_dir(dir: &Path, display_name: &str) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let target_hint = display_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    let mut best: Option<(i32, u64, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_uninstaller_exe(name) {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        let mut score = 0;
        if !target_hint.is_empty() && !stem.is_empty() {
            if stem == target_hint {
                score += 100;
            } else if target_hint.contains(&stem) || stem.contains(&target_hint) {
                score += 50;
            }
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if best
            .as_ref()
            .is_none_or(|(bs, bsize, _)| (score, size) > (*bs, *bsize))
        {
            best = Some((score, size, path));
        }
    }
    best.map(|(_, _, path)| normalize_windows_path(&path.to_string_lossy()))
}

fn scan_uninstall_hive(hive: HKEY, subkey: &str, out: &mut HashMap<String, (String, String)>) {
    let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) else {
        return;
    };
    for name in root.enum_keys().flatten() {
        let Ok(entry) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        if entry.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
            continue;
        }
        let display_name: String = match entry.get_value::<String, _>("DisplayName") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_owned(),
            _ => continue,
        };
        let exe_path = entry
            .get_value::<String, _>("DisplayIcon")
            .ok()
            .and_then(|v| parse_exe_from_reg_value(&v))
            .filter(|p| !is_uninstaller_exe(&file_name_of(p)))
            .or_else(|| {
                entry
                    .get_value::<String, _>("InstallLocation")
                    .ok()
                    .map(|d| normalize_windows_path(&d))
                    .filter(|d| !d.is_empty() && Path::new(d).is_dir())
                    .and_then(|d| find_primary_exe_in_dir(Path::new(&d), &display_name))
            });
        let Some(path) = exe_path else {
            continue;
        };
        let proc_name = file_name_of(&path);
        if is_noise_process(&proc_name, &path) {
            continue;
        }
        let key = path_key(&path);
        out.entry(key).or_insert((display_name, path));
    }
}

fn scan_app_paths_hive(hive: HKEY, out: &mut HashMap<String, (String, String)>) {
    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
    let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(SUBKEY, KEY_READ) else {
        return;
    };
    for name in root.enum_keys().flatten() {
        let Ok(entry) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let Ok(raw_path) = entry.get_value::<String, _>("") else {
            continue;
        };
        let Some(path) = parse_exe_from_reg_value(&raw_path) else {
            continue;
        };
        let proc_name = file_name_of(&path);
        if is_noise_process(&proc_name, &path) || is_uninstaller_exe(&proc_name) {
            continue;
        }
        let display_name = default_display_name(&proc_name);
        let key = path_key(&path);
        out.entry(key).or_insert((display_name, path));
    }
}

fn discover_installed_apps() -> HashMap<String, (String, String)> {
    let mut apps = HashMap::new();
    scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_hive(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_app_paths_hive(HKEY_LOCAL_MACHINE, &mut apps);
    scan_app_paths_hive(HKEY_CURRENT_USER, &mut apps);
    apps
}

fn discover_installed_apps_cached() -> HashMap<String, (String, String)> {
    const TTL: Duration = Duration::from_secs(15);
    if let Ok(guard) = installed_apps_cache().lock() {
        if let Some((at, map)) = guard.as_ref() {
            if at.elapsed() < TTL {
                return map.clone();
            }
        }
    }
    let fresh = discover_installed_apps();
    if let Ok(mut guard) = installed_apps_cache().lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

pub fn extract_icon_data_url(path: &str) -> Option<String> {
    let key = path_key(path);
    if let Ok(cache) = icon_cache().lock() {
        if let Some(cached) = cache.entries.get(&key) {
            return cached.clone();
        }
    }
    let extracted = extract_icon_png_uncached(path);
    if let Ok(mut cache) = icon_cache().lock() {
        if !cache.entries.contains_key(&key) {
            while cache.entries.len() >= MAX_ICON_CACHE_ENTRIES {
                if let Some(oldest) = cache.order.pop_front() {
                    cache.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            cache.order.push_back(key.clone());
        }
        cache.entries.insert(key, extracted.clone());
    }
    extracted
}

fn extract_icon_png_uncached(path: &str) -> Option<String> {
    let wide_path = wide(OsStr::new(path));
    let mut sfi: SHFILEINFOW = unsafe { std::mem::zeroed() };
    let flags = if Path::new(path).exists() {
        SHGFI_ICON | SHGFI_LARGEICON
    } else {
        SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES
    };
    let ok = unsafe {
        SHGetFileInfoW(
            wide_path.as_ptr(),
            FILE_ATTRIBUTE_NORMAL,
            &mut sfi,
            size_of::<SHFILEINFOW>() as u32,
            flags,
        )
    };
    if ok == 0 || sfi.hIcon.is_null() {
        return None;
    }
    struct IconGuard(HICON);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DestroyIcon(self.0) };
            }
        }
    }
    let _icon_guard = IconGuard(sfi.hIcon);

    let mut info: ICONINFO = unsafe { std::mem::zeroed() };
    if unsafe { GetIconInfo(sfi.hIcon, &mut info) } == 0 {
        return None;
    }
    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DeleteObject(self.0.cast()) };
            }
        }
    }
    let _color_guard = BitmapGuard(info.hbmColor);
    let _mask_guard = BitmapGuard(info.hbmMask);

    let target_bmp = if !info.hbmColor.is_null() {
        info.hbmColor
    } else {
        return None;
    };
    let mut bmp: BITMAP = unsafe { std::mem::zeroed() };
    if unsafe {
        GetObjectW(
            target_bmp.cast(),
            size_of::<BITMAP>() as i32,
            (&mut bmp as *mut BITMAP).cast(),
        )
    } == 0
    {
        return None;
    }
    let width = bmp.bmWidth.clamp(1, 128) as u32;
    let height = bmp.bmHeight.clamp(1, 128) as u32;

    let hdc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
    if hdc.is_null() {
        return None;
    }
    struct DcGuard(HDC);
    impl Drop for DcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DeleteDC(self.0) };
            }
        }
    }
    let _dc_guard = DcGuard(hdc);

    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        biHeight: -(height as i32), // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        ..unsafe { std::mem::zeroed() }
    };
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    let lines = unsafe {
        GetDIBits(
            hdc,
            target_bmp,
            0,
            height,
            pixels.as_mut_ptr().cast(),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return None;
    }

    // Check if alpha channel is all-zero (legacy 24-bit icon without alpha)
    let has_alpha = pixels.as_chunks::<4>().0.iter().any(|bgra| bgra[3] != 0);
    for bgra in pixels.as_chunks_mut::<4>().0 {
        bgra.swap(0, 2); // BGRA -> RGBA
        if !has_alpha {
            // Make non-black pixels opaque when source bitmap lacked alpha channel
            bgra[3] = if bgra[0] == 0 && bgra[1] == 0 && bgra[2] == 0 {
                0
            } else {
                255
            };
        }
    }

    let img = RgbaImage::from_raw(width, height, pixels)?;
    let mut png_bytes = Vec::new();
    img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .ok()?;
    Some(format!("data:image/png;base64,{}", BASE64.encode(png_bytes)))
}

pub fn list_local_apps() -> Result<Vec<LocalApp>> {
    let installed = discover_installed_apps_cached();
    let running = discover_running_processes();

    let mut merged: HashMap<String, LocalApp> = HashMap::new();

    for (key, (display_name, path)) in installed {
        let process_name = file_name_of(&path);
        let dir = dir_of(&path);
        merged.insert(
            key,
            LocalApp {
                name: display_name,
                process_name,
                dir,
                icon_data_url: extract_icon_data_url(&path),
                path,
                source: "installed".into(),
                running: false,
                pid: None,
            },
        );
    }

    for (path, pid) in running {
        let key = path_key(&path);
        if let Some(existing) = merged.get_mut(&key) {
            existing.running = true;
            existing.pid = Some(pid);
        } else {
            let process_name = file_name_of(&path);
            let dir = dir_of(&path);
            let name = default_display_name(&process_name);
            merged.insert(
                key,
                LocalApp {
                    name,
                    process_name,
                    dir,
                    icon_data_url: extract_icon_data_url(&path),
                    path,
                    source: "running".into(),
                    running: true,
                    pid: Some(pid),
                },
            );
        }
    }

    let mut list: Vec<LocalApp> = merged.into_values().collect();
    list.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(list)
}

pub fn inspect_local_app(path: &Path) -> Result<LocalApp> {
    let normalized = normalize_windows_path(&path.to_string_lossy());
    if normalized.is_empty() {
        return Err(Error::InvalidData);
    }
    let meta = std::fs::metadata(&normalized).map_err(|_| Error::NotFound)?;
    if meta.is_dir() {
        let folder_name = Path::new(&normalized)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| normalized.clone());
        return Ok(LocalApp {
            name: folder_name,
            process_name: String::new(),
            path: normalized.clone(),
            dir: normalized,
            source: "manual".into(),
            running: false,
            pid: None,
            icon_data_url: None,
        });
    }
    let process_name = file_name_of(&normalized);
    if process_name.is_empty() {
        return Err(Error::InvalidData);
    }
    let dir = dir_of(&normalized);
    let installed = discover_installed_apps_cached();
    let key = path_key(&normalized);
    let display_name = installed
        .get(&key)
        .map(|(name, _)| name.clone())
        .unwrap_or_else(|| default_display_name(&process_name));
    Ok(LocalApp {
        name: display_name,
        process_name,
        dir,
        icon_data_url: extract_icon_data_url(&normalized),
        path: normalized,
        source: "manual".into(),
        running: false,
        pid: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_extended_paths_and_separators() {
        assert_eq!(
            normalize_windows_path(r#"  "\\?\C:/Program Files/Test/app.exe"  "#),
            r"C:\Program Files\Test\app.exe"
        );
        assert_eq!(
            normalize_windows_path(r"\\?\UNC\server\share\app.exe"),
            r"\\server\share\app.exe"
        );
    }

    #[test]
    fn parses_registry_display_icon_paths() {
        let exe = std::env::current_exe().unwrap();
        let raw = format!("\"{}\",0", exe.display());
        let parsed = parse_exe_from_reg_value(&raw).unwrap();
        assert!(parsed.eq_ignore_ascii_case(&exe.to_string_lossy()));
    }

    #[test]
    fn inspects_current_executable_successfully() {
        let exe = std::env::current_exe().unwrap();
        let app = inspect_local_app(&exe).unwrap();
        assert!(!app.process_name.is_empty());
        assert!(!app.dir.is_empty());
        assert_eq!(app.source, "manual");
    }
}
