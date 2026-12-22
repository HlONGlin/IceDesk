use super::new_id;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum RouteAction {
    #[serde(rename = "PROXY")]
    #[default]
    Proxy,
    #[serde(rename = "DIRECT")]
    Direct,
    #[serde(rename = "BLOCK")]
    Block,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum RoutingMode {
    #[serde(rename = "RULE")]
    #[default]
    Rule,
    #[serde(rename = "GLOBAL")]
    Global,
    #[serde(rename = "DIRECT")]
    Direct,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum RouteNetwork {
    #[serde(rename = "")]
    #[default]
    Any,
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "tcp,udp")]
    TcpUdp,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum RemoteRuleSetFormat {
    #[serde(rename = "DOMAIN_LIST")]
    #[default]
    DomainList,
    #[serde(rename = "IP_LIST")]
    IpList,
    #[serde(rename = "CLASH_CLASSICAL")]
    ClashClassical,
    #[serde(rename = "CLASH_DOMAIN")]
    ClashDomain,
    #[serde(rename = "CLASH_IPCIDR")]
    ClashIpcidr,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: RouteAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_target_id: Option<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub port: String,
    pub source: Vec<String>,
    pub source_port: String,
    pub network: RouteNetwork,
    pub protocols: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_names: Option<Vec<String>>,
}

impl Default for RoutingRule {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            enabled: true,
            action: Default::default(),
            outbound_target_id: None,
            domains: Default::default(),
            ips: Default::default(),
            port: Default::default(),
            source: Default::default(),
            source_port: Default::default(),
            network: Default::default(),
            protocols: Default::default(),
            process_names: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingProfile {
    pub id: String,
    pub name: String,
    pub mode: RoutingMode,
    pub rules: Vec<RoutingRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_builtin: Option<bool>,
    pub sort_order: i32,
}

impl Default for RoutingProfile {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            mode: Default::default(),
            rules: Default::default(),
            is_builtin: None,
            sort_order: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RemoteRoutingRuleSet {
    pub id: String,
    pub name: String,
    pub url: String,
    pub format: RemoteRuleSetFormat,
    pub action: RouteAction,
    pub update_interval_hours: u64,
    pub enabled: bool,
}

impl Default for RemoteRoutingRuleSet {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            url: Default::default(),
            format: Default::default(),
            action: Default::default(),
            update_interval_hours: Default::default(),
            enabled: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum AppLockAction {
    #[serde(rename = "PROXY")]
    #[default]
    Proxy,
    #[serde(rename = "DIRECT")]
    Direct,
    #[serde(rename = "BLOCK")]
    Block,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum AppLockMatchKind {
    #[serde(rename = "PROCESS_PATH")]
    #[default]
    ProcessPath,
    #[serde(rename = "PROCESS_DIR")]
    ProcessDir,
    #[serde(rename = "PROCESS_NAME")]
    ProcessName,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppLockRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: AppLockMatchKind,
    pub target: String,
    pub process_name: String,
    pub action: AppLockAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_target_id: Option<String>,
    pub include_children: bool,
}

impl Default for AppLockRule {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            enabled: true,
            match_kind: Default::default(),
            target: Default::default(),
            process_name: Default::default(),
            action: Default::default(),
            outbound_target_id: None,
            include_children: false,
        }
    }
}

pub fn builtin_profiles() -> Vec<RoutingProfile> {
    let skip_lan = RoutingRule {
        id: "lan".into(),
        name: "LAN".into(),
        action: RouteAction::Direct,
        ips: vec!["geoip:private".into()],
        ..RoutingRule::default()
    };
    let china = RoutingRule {
        id: "china".into(),
        name: "China".into(),
        action: RouteAction::Direct,
        domains: vec!["geosite:cn".into()],
        ..RoutingRule::default()
    };
    let china_ip = RoutingRule {
        id: "china-ip".into(),
        name: "China IP".into(),
        action: RouteAction::Direct,
        ips: vec!["geoip:cn".into()],
        ..RoutingRule::default()
    };
    let blocked = RoutingRule {
        id: "blocked".into(),
        name: "Blocked destinations".into(),
        action: RouteAction::Proxy,
        domains: vec!["geosite:gfw".into()],
        ..RoutingRule::default()
    };
    [
        (
            "default",
            "绕过大陆",
            RoutingMode::Rule,
            vec![china, skip_lan, china_ip],
        ),
        ("global", "全局代理", RoutingMode::Global, vec![]),
        ("direct", "全局直连", RoutingMode::Direct, vec![]),
        ("blocklist", "黑名单模式", RoutingMode::Rule, vec![blocked]),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (id, name, mode, rules))| RoutingProfile {
        id: id.into(),
        name: name.into(),
        mode,
        rules,
        is_builtin: Some(true),
        sort_order: index as i32,
    })
    .collect()
}
