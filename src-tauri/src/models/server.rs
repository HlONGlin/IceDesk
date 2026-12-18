use super::{new_id, TEST_URL};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Protocol {
    #[serde(rename = "VMESS")]
    #[default]
    Vmess,
    #[serde(rename = "VLESS")]
    Vless,
    #[serde(rename = "TROJAN")]
    Trojan,
    #[serde(rename = "SHADOWSOCKS")]
    Shadowsocks,
    #[serde(rename = "HYSTERIA")]
    Hysteria,
    #[serde(rename = "HYSTERIA2")]
    Hysteria2,
    #[serde(rename = "TUIC")]
    Tuic,
    #[serde(rename = "WIREGUARD")]
    Wireguard,
    #[serde(rename = "SHADOWSOCKSR")]
    Shadowsocksr,
    #[serde(rename = "HTTP")]
    Http,
    #[serde(rename = "SOCKS")]
    Socks,
    #[serde(rename = "MIERU")]
    Mieru,
    #[serde(rename = "ANYTLS")]
    Anytls,
    #[serde(rename = "SUDOKU")]
    Sudoku,
    #[serde(rename = "SHADOWTLS")]
    Shadowtls,
    #[serde(rename = "SNELL")]
    Snell,
    #[serde(rename = "SSH")]
    Ssh,
    #[serde(rename = "MASQUE")]
    Masque,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ProxyCompositionKind {
    #[serde(rename = "CHAIN")]
    #[default]
    Chain,
    #[serde(rename = "BALANCE")]
    Balance,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum LoadBalanceStrategy {
    #[serde(rename = "RANDOM")]
    #[default]
    Random,
    #[serde(rename = "ROUND_ROBIN")]
    RoundRobin,
    #[serde(rename = "LEAST_PING")]
    LeastPing,
    #[serde(rename = "LEAST_LOAD")]
    LeastLoad,
    #[serde(rename = "CONSISTENT_HASHING")]
    ConsistentHashing,
    #[serde(rename = "STICKY_SESSIONS")]
    StickySessions,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum GroupSort {
    #[serde(rename = "ORIGINAL")]
    #[default]
    Original,
    #[serde(rename = "NAME")]
    Name,
    #[serde(rename = "LATENCY")]
    Latency,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LatencyKind {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyComposition {
    pub kind: ProxyCompositionKind,
    pub server_ids: Vec<String>,
    pub strategy: LoadBalanceStrategy,
    pub test_url: String,
    pub interval_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<bool>,
}

impl Default for ProxyComposition {
    fn default() -> Self {
        Self {
            kind: Default::default(),
            server_ids: Default::default(),
            strategy: LoadBalanceStrategy::RoundRobin,
            test_url: TEST_URL.into(),
            interval_seconds: 300,
            selector: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub alter_id: u64,
    pub security: String,
    pub flow: String,
    pub encryption: String,
    pub network: String,
    pub header_type: String,
    pub host: String,
    pub path: String,
    pub service_name: String,
    pub tls: String,
    pub sni: String,
    pub alpn: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub support_x25519_mlkem768: bool,
    pub spider_x: String,
    pub allow_insecure: bool,
    pub username: String,
    pub protocol_options: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clash_config: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_latency_ms: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_latency_kind: Option<LatencyKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip_info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub today_upload_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub today_download_bytes: Option<u64>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition: Option<ProxyComposition>,
    pub manually_added: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_raw_yaml: Option<String>,
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            protocol: Default::default(),
            address: Default::default(),
            port: Default::default(),
            uuid: Default::default(),
            password: Default::default(),
            alter_id: Default::default(),
            security: "auto".into(),
            flow: Default::default(),
            encryption: "none".into(),
            network: "tcp".into(),
            header_type: "none".into(),
            host: Default::default(),
            path: Default::default(),
            service_name: Default::default(),
            tls: "none".into(),
            sni: Default::default(),
            alpn: Default::default(),
            fingerprint: Default::default(),
            public_key: Default::default(),
            short_id: Default::default(),
            support_x25519_mlkem768: Default::default(),
            spider_x: Default::default(),
            allow_insecure: Default::default(),
            username: Default::default(),
            protocol_options: Default::default(),
            clash_config: None,
            subscription_id: None,
            group_id: None,
            latency_ms: None,
            udp_latency_ms: None,
            last_latency_kind: None,
            speed_mbps: None,
            exit_ip_info: None,
            today_upload_bytes: None,
            today_download_bytes: None,
            upload_bytes: Default::default(),
            download_bytes: Default::default(),
            composition: None,
            manually_added: Default::default(),
            custom_raw_yaml: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
    pub update_interval_hours: u64,
    pub downloaded_config_bytes: u64,
    pub sort: GroupSort,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landing_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance_strategy: Option<LoadBalanceStrategy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub balance_node_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance_test_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance_interval_seconds: Option<u64>,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            url: Default::default(),
            updated_at: Default::default(),
            upload_bytes: Default::default(),
            download_bytes: Default::default(),
            total_bytes: None,
            expire_at: None,
            update_interval_hours: 24,
            downloaded_config_bytes: Default::default(),
            sort: Default::default(),
            front_node_id: None,
            landing_node_id: None,
            enabled: None,
            user_agent: None,
            request_headers: None,
            include_filter: None,
            exclude_filter: None,
            balance_strategy: None,
            balance_node_ids: Vec::new(),
            balance_test_url: None,
            balance_interval_seconds: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PausedSubscription {
    pub subscription: Subscription,
    pub managed_node_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LocalGroup {
    pub id: String,
    pub name: String,
    pub sort: GroupSort,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landing_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance_strategy: Option<LoadBalanceStrategy>,
    pub balance_node_ids: Vec<String>,
    pub balance_test_url: String,
    pub balance_interval_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_subscription: Option<PausedSubscription>,
}

impl Default for LocalGroup {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: Default::default(),
            sort: Default::default(),
            front_node_id: None,
            landing_node_id: None,
            balance_strategy: None,
            balance_node_ids: Default::default(),
            balance_test_url: TEST_URL.into(),
            balance_interval_seconds: 300,
            paused_subscription: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerStore {
    pub servers: Vec<ServerProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_id: Option<String>,
    pub subscriptions: Vec<Subscription>,
    pub local_groups: Vec<LocalGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_group_id: Option<String>,
    pub group_order: Vec<String>,
    pub local_sort: GroupSort,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_kind_is_optional_for_old_profiles_and_survives_serialization() {
        let mut profile: ServerProfile =
            serde_json::from_str(r#"{"id":"edge","latencyMs":42,"udpLatencyMs":78}"#).unwrap();
        assert_eq!(profile.last_latency_kind, None);
        profile.last_latency_kind = Some(LatencyKind::Udp);
        let saved = serde_json::to_value(&profile).unwrap();
        assert_eq!(saved["lastLatencyKind"], "udp");
        assert_eq!(
            serde_json::from_value::<ServerProfile>(saved).unwrap(),
            profile
        );
    }
}
