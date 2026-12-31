use super::{
    builtin_profiles, AppLockRule, RemoteRoutingRuleSet, RoutingMode, RoutingProfile, RoutingRule,
    TEST_URL,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Theme {
    #[serde(rename = "LIGHT_BLUE")]
    #[default]
    LightBlue,
    #[serde(rename = "MINT_GREEN")]
    MintGreen,
    #[serde(rename = "SAKURA_PINK")]
    SakuraPink,
    #[serde(rename = "PEACH_ORANGE")]
    PeachOrange,
    #[serde(rename = "OBSIDIAN_BLACK")]
    ObsidianBlack,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum NightMode {
    #[serde(rename = "FOLLOW_SYSTEM")]
    #[default]
    FollowSystem,
    #[serde(rename = "ENABLED")]
    Enabled,
    #[serde(rename = "DISABLED")]
    Disabled,
    #[serde(rename = "AUTO")]
    Auto,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum TextSize {
    #[serde(rename = "SMALL")]
    #[default]
    Small,
    #[serde(rename = "MEDIUM")]
    Medium,
    #[serde(rename = "LARGE")]
    Large,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Language {
    #[serde(rename = "zh-CN")]
    #[default]
    ZhCn,
    #[serde(rename = "zh-TW")]
    ZhTw,
    #[serde(rename = "en")]
    En,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum LayoutMode {
    #[serde(rename = "HORIZONTAL")]
    Horizontal,
    #[serde(rename = "VERTICAL")]
    #[default]
    Vertical,
    #[serde(rename = "LIST_ONLY")]
    ListOnly,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum SystemProxyMode {
    #[serde(rename = "CLEAR")]
    #[default]
    Clear,
    #[serde(rename = "AUTO")]
    Auto,
    #[serde(rename = "UNCHANGED")]
    Unchanged,
    #[serde(rename = "PAC")]
    Pac,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum HotkeyAction {
    #[serde(rename = "toggleProxy")]
    #[default]
    ToggleProxy,
    #[serde(rename = "toggleTun")]
    ToggleTun,
    #[serde(rename = "cycleRouting")]
    CycleRouting,
    #[serde(rename = "toggleWindow")]
    ToggleWindow,
    #[serde(rename = "reloadCore")]
    ReloadCore,
    #[serde(rename = "clearProxy")]
    ClearProxy,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum TunStack {
    #[serde(rename = "system")]
    #[default]
    System,
    #[serde(rename = "gvisor")]
    Gvisor,
    #[serde(rename = "mixed")]
    Mixed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum FindProcessMode {
    #[serde(rename = "strict")]
    #[default]
    Strict,
    #[serde(rename = "always")]
    Always,
    #[serde(rename = "off")]
    Off,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum CoreEngineMode {
    #[serde(rename = "RUST", alias = "NATIVE")]
    #[default]
    Rust,
    #[serde(rename = "HYBRID", alias = "AUTO")]
    Hybrid,
    #[serde(rename = "MIHOMO")]
    Mihomo,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum LogLevel {
    #[serde(rename = "debug")]
    #[default]
    Debug,
    #[serde(rename = "info")]
    Info,
    #[serde(rename = "warning")]
    Warning,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "silent")]
    Silent,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WindowBounds {
    pub width: u64,
    pub height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    pub maximized: bool,
}

impl Default for WindowBounds {
    fn default() -> Self {
        Self {
            width: 1240,
            height: 800,
            x: None,
            y: None,
            maximized: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    pub socks_port: u16,
    pub http_port: u16,
    pub socks_enabled: bool,
    pub http_enabled: bool,
    pub socks_udp: bool,
    pub socks_username: String,
    pub socks_password: String,
    pub allow_lan: bool,
    pub remote_dns: String,
    pub domestic_dns: String,
    pub dns_servers: Vec<String>,
    pub dns_proxy_enabled: bool,
    pub fake_dns: bool,
    pub ipv6_enabled: bool,
    pub bypass_lan: bool,
    pub tun_mtu: u16,
    pub routing_mode: RoutingMode,
    pub routing_rules: Vec<RoutingRule>,
    pub remote_rule_sets: Vec<RemoteRoutingRuleSet>,
    pub test_url: String,
    pub theme: Theme,
    pub night_mode: NightMode,
    pub text_size: TextSize,
    pub language: Language,
    pub show_traffic_stats: bool,
    pub show_node_latency: bool,
    pub show_public_ip: bool,
    pub log_retention_days: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            socks_port: 10808,
            http_port: 10809,
            socks_enabled: true,
            http_enabled: true,
            socks_udp: true,
            socks_username: Default::default(),
            socks_password: Default::default(),
            allow_lan: Default::default(),
            remote_dns: "1.1.1.1".into(),
            domestic_dns: "223.5.5.5".into(),
            dns_servers: vec!["1.1.1.1".into()],
            dns_proxy_enabled: true,
            fake_dns: true,
            ipv6_enabled: true,
            bypass_lan: true,
            tun_mtu: 1500,
            routing_mode: Default::default(),
            routing_rules: Default::default(),
            remote_rule_sets: Default::default(),
            test_url: TEST_URL.into(),
            theme: Default::default(),
            night_mode: Default::default(),
            text_size: TextSize::Medium,
            language: Default::default(),
            show_traffic_stats: true,
            show_node_latency: true,
            show_public_ip: Default::default(),
            log_retention_days: 3,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DesktopSettings {
    pub mixed_port_enabled: bool,
    pub system_proxy_mode: SystemProxyMode,
    pub system_proxy_exceptions: String,
    pub system_proxy_not_local: bool,
    pub pac_port: u16,
    pub tun_enabled: bool,
    pub tun_stack: TunStack,
    pub tun_auto_route: bool,
    pub tun_strict_route: bool,
    pub find_process_mode: FindProcessMode,
    pub sniffing_enabled: bool,
    pub log_level: LogLevel,
    pub active_routing_profile_id: String,
    pub routing_profiles: Vec<RoutingProfile>,
    pub layout_mode: LayoutMode,
    pub split_ratio: f64,
    pub vertical_split_ratio: f64,
    pub window_bounds: WindowBounds,
    pub visible_columns: Vec<String>,
    pub column_widths: std::collections::BTreeMap<String, u32>,
    pub start_on_boot: bool,
    pub start_on_boot_as_admin: bool,
    pub auto_hide_on_start: bool,
    pub close_to_tray: bool,
    pub minimize_on_close: bool,
    pub always_on_top: bool,
    pub speed_test_concurrency: u64,
    pub speed_test_timeout_ms: u64,
    pub udp_test_target: String,
    pub speed_download_url: String,
    pub ip_lookup_url: String,
    pub hotkeys: std::collections::HashMap<HotkeyAction, String>,
    pub custom_dns_yaml_enabled: bool,
    pub custom_dns_yaml: String,
    pub config_override_yaml_enabled: bool,
    pub config_override_yaml: String,
    pub geo_source_mirror: String,
    pub geo_update_interval_hours: u64,
    pub auto_check_update: bool,
    pub check_update_via_proxy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_path: Option<String>,
    pub core_engine_mode: CoreEngineMode,
    pub allow_insecure_subscriptions: bool,
    pub fake_ip_range: String,
    pub fake_ip_range6: String,
    pub fake_ip_filter: Vec<String>,
    pub dns_hosts: std::collections::BTreeMap<String, String>,
    pub proxy_server_dns: String,
    pub use_system_hosts: bool,
    pub tun_dns_hijack: Vec<String>,
    pub pac_rules: String,
    pub default_fingerprint: String,
    pub hysteria_default_up: String,
    pub hysteria_default_down: String,
    pub app_locks_enabled: bool,
    pub app_lock_close_connections: bool,
    pub app_lock_strict_unknown: bool,
    #[serde(default = "default_app_lock_bypass_lan")]
    pub app_lock_bypass_lan: bool,
    pub app_locks: Vec<AppLockRule>,
    pub floating_ball_enabled: bool,
    pub floating_ball_opacity: f64,
    pub floating_ball_auto_hide: bool,
    pub nav_shortcuts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floating_ball_x: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floating_ball_y: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floating_ball_docked_edge: Option<String>,
}

pub const VALID_NAV_SHORTCUTS: &[&str] = &[
    "reload",
    "appLock",
    "floatingBall",
    "routing",
    "dns",
    "groups",
    "options",
    "hotkeys",
];

pub fn sanitize_nav_shortcuts(items: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(items.len().min(VALID_NAV_SHORTCUTS.len()));
    for item in items {
        if VALID_NAV_SHORTCUTS.contains(&item.as_str()) && seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutostartMode {
    Off,
    Standard,
    Administrator,
}

impl DesktopSettings {
    pub fn autostart_mode(&self) -> AutostartMode {
        match (self.start_on_boot, self.start_on_boot_as_admin) {
            (false, _) => AutostartMode::Off,
            (true, false) => AutostartMode::Standard,
            (true, true) => AutostartMode::Administrator,
        }
    }
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            mixed_port_enabled: true,
            system_proxy_mode: Default::default(),
            system_proxy_exceptions: "localhost;127.*;10.*;172.16.*;192.168.*;<local>".into(),
            system_proxy_not_local: true,
            pac_port: 10812,
            tun_enabled: Default::default(),
            tun_stack: if cfg!(windows) {
                TunStack::Gvisor
            } else {
                TunStack::Mixed
            },
            tun_auto_route: true,
            tun_strict_route: true,
            find_process_mode: Default::default(),
            sniffing_enabled: true,
            log_level: LogLevel::Info,
            active_routing_profile_id: "default".into(),
            routing_profiles: builtin_profiles(),
            layout_mode: Default::default(),
            split_ratio: 0.58,
            vertical_split_ratio: 0.68,
            window_bounds: Default::default(),
            visible_columns: Default::default(),
            column_widths: Default::default(),
            start_on_boot: Default::default(),
            start_on_boot_as_admin: Default::default(),
            auto_hide_on_start: Default::default(),
            close_to_tray: true,
            minimize_on_close: false,
            always_on_top: false,
            speed_test_concurrency: 16,
            speed_test_timeout_ms: 5000,
            udp_test_target: "dns:1.1.1.1".into(),
            speed_download_url: "https://speed.cloudflare.com/__down?bytes=5000000".into(),
            ip_lookup_url: "https://ipinfo.io/json".into(),
            hotkeys: Default::default(),
            custom_dns_yaml_enabled: Default::default(),
            custom_dns_yaml: Default::default(),
            config_override_yaml_enabled: Default::default(),
            config_override_yaml: Default::default(),
            geo_source_mirror: Default::default(),
            geo_update_interval_hours: 24,
            auto_check_update: true,
            check_update_via_proxy: false,
            core_path: None,
            core_engine_mode: CoreEngineMode::Rust,
            allow_insecure_subscriptions: Default::default(),
            fake_ip_range: "198.18.0.1/16".into(),
            fake_ip_range6: "fc00::/18".into(),
            fake_ip_filter: [
                "*.lan",
                "*.local",
                "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
            ]
            .map(String::from)
            .to_vec(),
            dns_hosts: Default::default(),
            proxy_server_dns: Default::default(),
            use_system_hosts: true,
            tun_dns_hijack: vec!["any:53".into(), "tcp://any:53".into()],
            pac_rules: Default::default(),
            default_fingerprint: Default::default(),
            hysteria_default_up: Default::default(),
            hysteria_default_down: Default::default(),
            app_locks_enabled: true,
            app_lock_close_connections: true,
            app_lock_strict_unknown: false,
            app_lock_bypass_lan: true,
            app_locks: Vec::new(),
            floating_ball_enabled: false,
            floating_ball_opacity: 0.82,
            floating_ball_auto_hide: true,
            nav_shortcuts: vec!["reload".into()],
            floating_ball_x: None,
            floating_ball_y: None,
            floating_ball_docked_edge: None,
        }
    }
}

fn default_app_lock_bypass_lan() -> bool {
    true
}
