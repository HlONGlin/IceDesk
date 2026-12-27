use std::{
    collections::HashMap,
    sync::{atomic::Ordering, OnceLock},
    time::Duration,
};

#[cfg(windows)]
#[path = "tray_popup.rs"]
pub mod popup;

#[cfg(not(windows))]
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};

use tauri::{
    image::Image,
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WebviewWindow, WebviewWindowBuilder,
};

use crate::{
    commands::{core, import_export, routing, subscriptions},
    error::{Error, Result},
    mihomo::process::RuntimeStatus,
    models::{AppSettings, Language, RoutingProfile, ServerProfile, ServerStore, SystemProxyMode},
    state::AppState,
    storage::db::Snapshot,
};

const TRAY: &str = "icedesk";
const QUICK_NODES: usize = 24;
const MODES: [(SystemProxyMode, &str, &str); 3] = [
    (SystemProxyMode::Clear, "proxy-clear", "trayClearProxy"),
    (SystemProxyMode::Auto, "proxy-auto", "trayAutoProxy"),
    (
        SystemProxyMode::Unchanged,
        "proxy-unchanged",
        "trayUnchangedProxy",
    ),
];

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    id: String,
    label: String,
    enabled: bool,
    checked: Option<bool>,
    current: Option<String>,
    items: Vec<Entry>,
}

impl Entry {
    fn item(id: impl Into<String>, label: impl Into<String>, enabled: bool) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            enabled,
            checked: None,
            current: None,
            items: Vec::new(),
        }
    }

    fn check(mut self, checked: bool) -> Self {
        self.checked = Some(checked);
        self
    }

    fn children(mut self, items: Vec<Self>) -> Self {
        self.items = items;
        self
    }

    fn selection(mut self, current: impl Into<String>) -> Self {
        self.current = Some(current.into());
        self
    }
}

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayNode {
    pub(super) id: String,
    name: String,
    protocol: String,
    latency_ms: Option<i32>,
    group_id: String,
    selected: bool,
}

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayMenu {
    groups: Vec<Vec<Entry>>,
    pub(super) nodes: Vec<TrayNode>,
    pub(super) core_ready: bool,
    pub(super) mihomo_core_ready: bool,
    language: Language,
    theme: crate::models::Theme,
    night_mode: crate::models::NightMode,
    text_size: crate::models::TextSize,
    running: bool,
    app_lock_standalone: bool,
    app_lock_intercept_active: bool,
    active_engine: String,
    engine_name: String,
    engine_mode: crate::models::CoreEngineMode,
    bridge_active: bool,
    bridge_role: Option<String>,
    bridge_reason: Option<String>,
    system_proxy_enabled: bool,
    tun_enabled: bool,
    is_admin: bool,
    active_node_name: Option<String>,
    active_protocol: Option<String>,
    active_latency_ms: Option<i32>,
}

fn labels(language: Language) -> &'static HashMap<String, String> {
    static ZH_CN: OnceLock<HashMap<String, String>> = OnceLock::new();
    static ZH_TW: OnceLock<HashMap<String, String>> = OnceLock::new();
    static EN: OnceLock<HashMap<String, String>> = OnceLock::new();
    let (locale, json) = match language {
        Language::ZhCn => (&ZH_CN, include_str!("../../../src/i18n/locales/zh-CN.json")),
        Language::ZhTw => (&ZH_TW, include_str!("../../../src/i18n/locales/zh-TW.json")),
        Language::En => (&EN, include_str!("../../../src/i18n/locales/en.json")),
    };
    locale.get_or_init(|| {
        serde_json::from_str(json).expect("IceDesk locale must be a string dictionary")
    })
}

#[cfg(not(windows))]
fn native_label(value: &str) -> String {
    let mut chars = value.chars();
    let mut label: String = chars
        .by_ref()
        .take(42)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    if chars.next().is_some() {
        label.push('…');
    }
    label
}

fn route_label<'a>(route: &'a RoutingProfile, dictionary: &'a HashMap<String, String>) -> &'a str {
    let key = match (route.id.as_str(), route.name.as_str(), route.is_builtin) {
        ("default", "绕过大陆", Some(true)) => "routeBypassChina",
        ("global", "全局代理", Some(true)) => "routeGlobal",
        ("direct", "全局直连", Some(true)) => "routeDirect",
        ("blocklist", "黑名单模式", Some(true)) => "routeBlocklist",
        _ => return &route.name,
    };
    dictionary
        .get(key)
        .map_or(route.name.as_str(), String::as_str)
}

fn group_of(node: &ServerProfile) -> Option<&str> {
    node.subscription_id.as_deref().or(node.group_id.as_deref())
}

fn node_protocol_label(node: &ServerProfile) -> &'static str {
    if node.custom_raw_yaml.is_some() {
        return "YAML";
    }
    if let Some(comp) = &node.composition {
        return match comp.kind {
            crate::models::ProxyCompositionKind::Chain => "CHAIN",
            crate::models::ProxyCompositionKind::Balance => "BALANCE",
        };
    }
    use crate::models::Protocol;
    match node.protocol {
        Protocol::Vmess => "VMESS",
        Protocol::Vless => "VLESS",
        Protocol::Trojan => "TROJAN",
        Protocol::Shadowsocks => "SS",
        Protocol::Shadowsocksr => "SSR",
        Protocol::Hysteria => "HY",
        Protocol::Hysteria2 => "HY2",
        Protocol::Tuic => "TUIC",
        Protocol::Anytls => "ANYTLS",
        Protocol::Wireguard => "WG",
        Protocol::Socks => "SOCKS",
        Protocol::Http => "HTTP",
        Protocol::Mieru => "MIERU",
        Protocol::Sudoku => "SUDOKU",
        Protocol::Shadowtls => "STLS",
        Protocol::Snell => "SNELL",
        Protocol::Ssh => "SSH",
        Protocol::Masque => "MASQUE",
    }
}

fn profile_groups(store: &ServerStore) -> impl Iterator<Item = (&str, &str)> {
    store
        .local_groups
        .iter()
        .map(|group| (group.id.as_str(), group.name.as_str()))
        .chain(
            store
                .subscriptions
                .iter()
                .map(|group| (group.id.as_str(), group.name.as_str())),
        )
}

fn selected_group(store: &ServerStore) -> Option<(&str, &str)> {
    let selected = store.selected_group_id.as_deref()?;
    profile_groups(store).find(|&(id, _)| id == selected)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrayIconKind {
    Idle,
    Tun,
    Proxy,
    Running,
}

fn icon_kind(status: &RuntimeStatus) -> TrayIconKind {
    if !status.running {
        TrayIconKind::Idle
    } else if status.tun_enabled {
        TrayIconKind::Tun
    } else if matches!(
        status.system_proxy_mode,
        SystemProxyMode::Auto | SystemProxyMode::Pac
    ) {
        TrayIconKind::Proxy
    } else {
        TrayIconKind::Running
    }
}

fn image(status: &RuntimeStatus) -> tauri::Result<Image<'static>> {
    static IDLE: OnceLock<Image<'static>> = OnceLock::new();
    static TUN: OnceLock<Image<'static>> = OnceLock::new();
    static PROXY: OnceLock<Image<'static>> = OnceLock::new();
    static RUNNING: OnceLock<Image<'static>> = OnceLock::new();
    let (slot, bytes): (&OnceLock<Image<'static>>, &[u8]) = match icon_kind(status) {
        TrayIconKind::Idle => (&IDLE, include_bytes!("../../icons/tray-idle.png")),
        TrayIconKind::Tun => (&TUN, include_bytes!("../../icons/tray-tun.png")),
        TrayIconKind::Proxy => (&PROXY, include_bytes!("../../icons/tray-proxy.png")),
        TrayIconKind::Running => (&RUNNING, include_bytes!("../../icons/tray-running.png")),
    };
    if let Some(cached) = slot.get() {
        return Ok(cached.clone());
    }
    let decoded = Image::from_bytes(bytes)?.to_owned();
    let _ = slot.set(decoded.clone());
    Ok(decoded)
}

const MAIN_DESTROY_DELAY: Duration = Duration::from_secs(12);

pub fn create_main_window(app: &AppHandle, visible: bool) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window("main") {
        return Ok(window);
    }
    let main_window = app
        .config()
        .app
        .windows
        .iter()
        .find(|window| window.label == "main")
        .ok_or_else(|| tauri::Error::AssetNotFound("main window config".into()))?;
    // Windows draws its own title bar inside the web UI.
    let builder = WebviewWindowBuilder::from_config(app, main_window)?
        .decorations(!cfg!(windows))
        .shadow(true)
        .visible(visible)
        .disable_drag_drop_handler();
    #[cfg(windows)]
    let builder = builder.additional_browser_args(crate::platform::WEBVIEW_BROWSER_ARGS);
    let webview = builder.build()?;
    crate::platform::apply_webview_memory_target(&webview);
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(settings) = state.database.desktop_settings() {
            sync_window(app, settings.always_on_top);
        }
    }
    Ok(webview)
}

pub fn sync_window(app: &AppHandle, always_on_top: bool) {
    if let Some(window) = app.get_webview_window("main") {
        if window
            .is_always_on_top()
            .is_ok_and(|pinned| pinned != always_on_top)
        {
            let _ = window.set_always_on_top(always_on_top);
        }
    }
}

pub fn show_window(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        state.main_window_gen.fetch_add(1, Ordering::AcqRel);
        state.core.set_ui_visible(true);
    }
    crate::platform::set_process_eco_qos(false);
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let window = handle
            .get_webview_window("main")
            .or_else(|| create_main_window(&handle, true).ok());
        if let Some(window) = window {
            let _ = window.show();
            let _ = window.unminimize();
            crate::platform::set_webview_background(&window, false);
            let _ = window.set_focus();
        }
    });
}

pub fn hide_window(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let generation = state.main_window_gen.fetch_add(1, Ordering::AcqRel) + 1;
    state.core.set_ui_visible(false);
    if let Some(window) = app.get_webview_window("main") {
        if window.hide().is_ok() {
            crate::platform::set_webview_background(&window, true);
        }
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(MAIN_DESTROY_DELAY).await;
        let state = handle.state::<AppState>();
        if state.is_exiting() || state.main_window_gen.load(Ordering::Acquire) != generation {
            return;
        }
        if state.tests.is_running() || state.subscriptions.is_running() {
            return;
        }
        let ui = handle.clone();
        let _ = handle.run_on_main_thread(move || {
            let state = ui.state::<AppState>();
            if state.is_exiting() || state.main_window_gen.load(Ordering::Acquire) != generation {
                return;
            }
            if let Some(window) = ui.get_webview_window("main") {
                let visible = window.is_visible().unwrap_or(false)
                    && !window.is_minimized().unwrap_or(false);
                if !visible {
                    use tauri_plugin_window_state::{AppHandleExt, StateFlags};
                    let _ = ui.save_window_state(
                        StateFlags::all().difference(StateFlags::DECORATIONS),
                    );
                    let _ = window.destroy();
                    if !state.core.is_native_active() {
                        crate::platform::set_process_eco_qos(true);
                    }
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(350)).await;
        if handle.get_webview_window("main").is_none() {
            crate::platform::trim_working_set();
        }
    });
}

pub fn toggle_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false) {
            hide_window(app);
            return;
        }
    }
    show_window(app);
}

fn menu_content(snapshot: &Snapshot, status: &RuntimeStatus) -> TrayMenu {
    let desk = &snapshot.desktop_settings;
    let store = &snapshot.store;
    let AppSettings {
        language,
        theme,
        night_mode,
        text_size,
        ..
    } = snapshot.app_settings;
    let dictionary = labels(language);
    let label = |key: &'static str| dictionary.get(key).map_or(key, String::as_str);
    let item = |id, key, enabled| Entry::item(id, label(key), enabled);

    let proxy = MODES
        .iter()
        .map(|&(mode, id, key)| {
            item(id, key, status.running || mode != SystemProxyMode::Auto)
                .check(status.system_proxy_mode == mode)
        })
        .collect();

    let current_route = desk
        .routing_profiles
        .iter()
        .find(|route| route.id == desk.active_routing_profile_id);
    let routes = item("routes", "routing", !desk.routing_profiles.is_empty())
        .selection(current_route.map_or("—", |route| route_label(route, dictionary)))
        .children(
            desk.routing_profiles
                .iter()
                .map(|route| {
                    Entry::item(
                        format!("route:{}", route.id),
                        route_label(route, dictionary),
                        true,
                    )
                    .check(route.id == desk.active_routing_profile_id)
                })
                .collect(),
        );

    let group = selected_group(store);
    let group_id = group.map(|(id, _)| id);
    let order: HashMap<_, _> = store
        .group_order
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    let mut groups: Vec<_> = profile_groups(store).collect();
    groups.sort_by_key(|(id, _)| order.get(id).copied().unwrap_or(usize::MAX));
    let mut group_choices = vec![item("group:", "all", true).check(group_id.is_none())];
    group_choices.extend(groups.into_iter().map(|(id, name)| {
        Entry::item(format!("group:{id}"), name, true).check(group_id == Some(id))
    }));
    let group_picker = item("groups", "group", group_choices.len() > 1)
        .selection(group.map_or_else(|| label("all"), |(_, name)| name))
        .children(group_choices);

    let selected = status
        .active_server_id
        .as_ref()
        .filter(|_| status.running)
        .or(store.selected_id.as_ref());
    let in_group = |node: &&ServerProfile| group_id.is_none() || group_of(node) == group_id;
    let current = store
        .servers
        .iter()
        .filter(in_group)
        .find(|node| Some(&node.id) == selected);
    let mut quick: Vec<_> = store
        .servers
        .iter()
        .filter(in_group)
        .take(QUICK_NODES)
        .collect();
    if let Some(current) =
        current.filter(|node| !quick.iter().any(|candidate| candidate.id == node.id))
    {
        quick.pop();
        quick.insert(0, current);
    }
    let current_profile = match current {
        Some(node) => node.name.as_str(),
        None if quick.is_empty() && group_id.is_some() => label("emptyGroup"),
        None if quick.is_empty() => label("emptyNodes"),
        None => label("trayChooseNode"),
    };
    let mut choices: Vec<_> = quick
        .into_iter()
        .map(|node| {
            Entry::item(format!("node:{}", node.id), &node.name, status.core_ready)
                .check(Some(&node.id) == selected)
        })
        .collect();
    choices.push(item("choose-node", "trayChooseNode", true));
    let profiles = item("profiles", "trayProfile", true)
        .selection(current_profile)
        .children(choices);

    let has_subscriptions = store
        .subscriptions
        .iter()
        .any(|sub| sub.enabled.unwrap_or(true));
    let terminal_available = super::terminal::available(snapshot);
    let imports = vec![
        item("paste", "paste", true),
        item("scan", "scanScreen", true),
        item("refresh-direct", "updateAll", has_subscriptions),
        item(
            "refresh-proxy",
            "updateAllProxy",
            has_subscriptions && status.running && terminal_available,
        ),
    ];
    let tools = vec![
        item("terminal", "copyTerminalProxy", terminal_available).children(vec![
            Entry::item("terminal:powershell", "PowerShell", true),
            Entry::item("terminal:cmd", "CMD", true),
            Entry::item("terminal:bash", "Bash", true),
        ]),
        item("settings", "settings", true).children(vec![
            item("floating-ball", "floatingBall", true).check(desk.floating_ball_enabled),
            item("pin", "alwaysOnTop", true).check(desk.always_on_top),
            item("autostart", "startOnBoot", cfg!(windows)).check(desk.start_on_boot),
            item(
                "reload",
                "reloadCore",
                store.selected_id.is_some() && status.core_ready,
            ),
            item("stop", "stopCore", status.running),
        ]),
    ];
    let engine_name = if !status.active_engine.is_empty() {
        status.active_engine.clone()
    } else if status
        .core_version
        .as_deref()
        .is_some_and(|v| v.starts_with("IceCore"))
    {
        "IceCore".to_owned()
    } else {
        crate::engine::EngineKind::from_mode(desk.core_engine_mode, false)
            .as_str()
            .to_owned()
    };
    let system_proxy_enabled = matches!(
        status.system_proxy_mode,
        SystemProxyMode::Auto | SystemProxyMode::Pac
    );
    let active_node = store
        .servers
        .iter()
        .find(|node| Some(&node.id) == selected);
    let active_latency_ms = active_node.and_then(|node| node.latency_ms);
    let active_protocol = active_node.map(|node| node_protocol_label(node).to_owned());
    let active_node_name = status
        .active_server_name
        .clone()
        .or_else(|| active_node.map(|node| node.name.clone()));
    let nodes: Vec<TrayNode> = store
        .servers
        .iter()
        .map(|node| TrayNode {
            id: format!("node:{}", node.id),
            name: node.name.clone(),
            protocol: node_protocol_label(node).to_owned(),
            latency_ms: node.latency_ms,
            group_id: group_of(node).map_or_else(|| "group:".to_owned(), |gid| format!("group:{gid}")),
            selected: Some(&node.id) == selected,
        })
        .collect();
    TrayMenu {
        groups: vec![
            proxy,
            vec![routes, group_picker, profiles],
            imports,
            tools,
            vec![item("exit", "exit", true)],
        ],
        nodes,
        core_ready: status.core_ready,
        mihomo_core_ready: status.mihomo_core_ready,
        language,
        theme,
        night_mode,
        text_size,
        running: status.running,
        app_lock_standalone: status.app_lock_standalone,
        app_lock_intercept_active: status.app_lock_intercept_active,
        active_engine: engine_name.clone(),
        engine_name,
        engine_mode: desk.core_engine_mode,
        bridge_active: status.bridge_active,
        bridge_role: status.bridge_role.clone(),
        bridge_reason: status.bridge_reason.clone(),
        system_proxy_enabled,
        tun_enabled: status.running && status.tun_enabled,
        is_admin: false,
        active_node_name,
        active_protocol,
        active_latency_ms,
    }
}

#[cfg(not(windows))]
fn native_menu(app: &AppHandle, content: &TrayMenu) -> tauri::Result<Menu<tauri::Wry>> {
    fn populate(
        app: &AppHandle,
        entries: &[Entry],
        append: &dyn Fn(&dyn tauri::menu::IsMenuItem<tauri::Wry>) -> tauri::Result<()>,
    ) -> tauri::Result<()> {
        for entry in entries {
            let label = native_label(&entry.label);
            if !entry.items.is_empty() {
                let title = entry.current.as_ref().map_or(label.clone(), |value| {
                    format!("{label} · {}", native_label(value))
                });
                let submenu = Submenu::new(app, title, entry.enabled)?;
                populate(app, &entry.items, &|child| submenu.append(child))?;
                append(&submenu)?;
            } else if let Some(checked) = entry.checked {
                append(&CheckMenuItem::with_id(
                    app,
                    &entry.id,
                    label,
                    entry.enabled,
                    checked,
                    None::<&str>,
                )?)?;
            } else {
                append(&MenuItem::with_id(
                    app,
                    &entry.id,
                    label,
                    entry.enabled,
                    None::<&str>,
                )?)?;
            }
        }
        Ok(())
    }

    let menu = Menu::new(app)?;
    for (index, entries) in content.groups.iter().enumerate() {
        if index > 0 {
            menu.append(&PredefinedMenuItem::separator(app)?)?;
        }
        populate(app, entries, &|entry| menu.append(entry))?;
    }
    Ok(menu)
}

pub fn install(app: &AppHandle, snapshot: &Snapshot) -> tauri::Result<()> {
    let status = RuntimeStatus::default();
    let mut content = menu_content(snapshot, &status);
    content.is_admin = app.state::<AppState>().platform.is_elevated();
    #[cfg(windows)]
    popup::install(app, content)?;
    let builder = TrayIconBuilder::with_id(TRAY)
        .icon(image(&status)?)
        .tooltip("IceDesk")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            let app = tray.app_handle();
            match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => {
                    #[cfg(windows)]
                    popup::dismiss(app);
                    toggle_window(app);
                }
                #[cfg(windows)]
                TrayIconEvent::Click {
                    button: MouseButton::Right,
                    button_state: MouseButtonState::Up,
                    position,
                    ..
                } => {
                    if let Err(_error) = popup::show(app, position) {
                        app.state::<AppState>()
                            .core
                            .log("warning", "Could not open the tray menu".into());
                    }
                }
                _ => {}
            }
        });
    #[cfg(not(windows))]
    let builder = builder
        .menu(&native_menu(app, &content)?)
        .on_menu_event(|app, event| {
            dispatch(app, event.id().as_ref().to_owned());
        });
    builder.build(app)?;
    Ok(())
}

pub fn schedule_refresh(app: &AppHandle, snapshot: &Snapshot, status: &RuntimeStatus) {
    static LAST_ICON: std::sync::Mutex<Option<TrayIconKind>> = std::sync::Mutex::new(None);
    let always_on_top = snapshot.desktop_settings.always_on_top;
    let mut content = menu_content(snapshot, status);
    content.is_admin = app
        .try_state::<AppState>()
        .is_some_and(|state| state.platform.is_elevated());
    let next_kind = icon_kind(status);
    let icon_changed = LAST_ICON
        .lock()
        .map(|mut last| {
            let changed = *last != Some(next_kind);
            *last = Some(next_kind);
            changed
        })
        .unwrap_or(true);
    let icon = if icon_changed {
        image(status).ok()
    } else {
        None
    };
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        sync_window(&handle, always_on_top);
        if let Some(tray) = handle.tray_by_id(TRAY) {
            if let Some(icon) = icon {
                let _ = tray.set_icon(Some(icon));
            }
            #[cfg(windows)]
            popup::update(&handle, content);
            #[cfg(not(windows))]
            if let Ok(menu) = native_menu(&handle, &content) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    });
}

fn dispatch(app: &AppHandle, id: String) {
    match id.as_str() {
        "choose-node" => {
            show_window(app);
            let _ = app.emit_to("main", "tray://choose-node", ());
        }
        "exit" => app.state::<AppState>().request_exit(app),
        _ => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(error) = action(&app, &id).await {
                    let state = app.state::<AppState>();
                    state.core.log("warning", error.to_string());
                    if let (Ok(snapshot), Ok(status)) =
                        (state.database.base_snapshot(), state.runtime().await)
                    {
                        schedule_refresh(&app, &snapshot, &status);
                    }
                    show_window(&app);
                    let _ = app.emit_to("main", "app://toast", serde_json::json!({"level":"error", "title":"failed", "detail":error.to_string()}));
                }
            });
        }
    }
}

async fn action(app: &AppHandle, id: &str) -> Result<()> {
    let state = app.state::<AppState>();
    if let Some(node) = id.strip_prefix("node:") {
        let target_group = state
            .database
            .base_snapshot()
            .ok()
            .and_then(|snapshot| {
                let current_group = snapshot.store.selected_group_id.clone();
                let node_group = snapshot
                    .store
                    .servers
                    .iter()
                    .find(|entry| entry.id == node)
                    .and_then(|entry| group_of(entry).map(str::to_owned));
                (current_group.is_some() && current_group != node_group).then_some(node_group)
            });
        state.activate(app, node).await?;
        if let Some(next_group) = target_group {
            state.select_group(app, next_group.as_deref()).await?;
        }
    } else if let Some(route) = id.strip_prefix("route:") {
        routing::set_route(app, &state, route).await?;
    } else if let Some(group) = id.strip_prefix("group:") {
        state
            .select_group(app, Some(group).filter(|id| !id.is_empty()))
            .await?;
    } else if let Some(shell) = id.strip_prefix("terminal:") {
        super::terminal::copy(app, &state.database.base_snapshot()?, shell)?;
        let _ = app.emit_to(
            "main",
            "app://toast",
            serde_json::json!({"level":"success", "title":"copied"}),
        );
    } else if let Some((mode, _, _)) = MODES.iter().find(|(_, action, _)| *action == id) {
        core::set_proxy(app, &state, *mode).await?;
    } else {
        handle_action(app, state, id).await?;
    }
    Ok(())
}

async fn handle_action(app: &AppHandle, state: State<'_, AppState>, id: &str) -> Result<()> {
    match id {
        "open-main" => {
            show_window(app);
        }
        "proxy-toggle" => {
            let mode = state.database.desktop_settings()?.system_proxy_mode;
            let next = if matches!(mode, SystemProxyMode::Auto | SystemProxyMode::Pac) {
                SystemProxyMode::Clear
            } else {
                SystemProxyMode::Auto
            };
            core::set_proxy(app, &state, next).await?;
        }
        "tun-toggle" => {
            match state.toggle_tun(app).await {
                Ok(_) => {}
                Err(Error::NeedElevation) => {
                    match crate::commands::system::restart_as_admin(app.clone(), state, true).await
                    {
                        Ok(()) | Err(Error::Cancelled) => {}
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            }
        }
        "reload" => {
            state.reload(app).await?;
        }
        "core-toggle" => {
            if state.runtime().await?.running {
                state.stop(app).await?;
            } else {
                let snapshot = state.database.base_snapshot()?;
                if let Some(selected_id) = snapshot
                    .store
                    .selected_id
                    .clone()
                    .or_else(|| snapshot.store.servers.first().map(|node| node.id.clone()))
                {
                    state.activate(app, &selected_id).await?;
                } else {
                    show_window(app);
                }
            }
        }
        "stop" => {
            state.stop(app).await?;
        }
        "floating-ball" => {
            let next = state
                .save(app, false, |snapshot| {
                    let desktop = &mut snapshot.desktop_settings;
                    desktop.floating_ball_enabled = !desktop.floating_ball_enabled;
                    Ok(())
                })
                .await?
                .desktop_settings
                .floating_ball_enabled;
            super::floating_ball::sync_from_settings(app, next);
        }
        "pin" => {
            state
                .save(app, false, |snapshot| {
                    let desktop = &mut snapshot.desktop_settings;
                    desktop.always_on_top = !desktop.always_on_top;
                    Ok(())
                })
                .await?;
        }
        "autostart" => {
            state
                .save(app, false, |snapshot| {
                    let desktop = &mut snapshot.desktop_settings;
                    desktop.start_on_boot = !desktop.start_on_boot;
                    Ok(())
                })
                .await?;
        }
        "paste" | "scan" => {
            let kind = if id == "paste" {
                import_export::ImportKind::Clipboard
            } else {
                import_export::ImportKind::Screen
            };
            import_export::import_from_tray(app, kind).await?;
        }
        "refresh-direct" | "refresh-proxy" => {
            subscriptions::update_subscriptions(app.clone(), state, None, id == "refresh-proxy")
                .await?;
        }
        _ => return Err(Error::NotFound),
    }
    Ok(())
}
