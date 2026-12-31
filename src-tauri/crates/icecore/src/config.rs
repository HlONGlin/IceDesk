use std::{collections::BTreeMap, net::IpAddr};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundConfig {
    pub listen: IpAddr,
    pub mixed_port: Option<u16>,
    pub socks_port: Option<u16>,
    #[serde(default = "default_true")]
    pub socks_udp: bool,
    pub http_port: Option<u16>,
    pub auth: Option<InboundAuth>,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub override_destination: bool,
}

impl Default for InboundConfig {
    fn default() -> Self {
        Self {
            listen: std::net::Ipv4Addr::LOCALHOST.into(),
            mixed_port: None,
            socks_port: None,
            socks_udp: true,
            http_port: None,
            auth: None,
            max_connections: None,
            override_destination: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundAuth {
    pub username: String,
    pub password: String,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default = "default_true")]
    pub support_x25519_mlkem768: bool,
    #[serde(default)]
    pub mldsa65_verify: Option<String>,
    #[serde(default)]
    pub spider_x: Option<String>,
}

impl Default for RealityConfig {
    fn default() -> Self {
        Self {
            public_key: String::new(),
            short_id: String::new(),
            support_x25519_mlkem768: true,
            mldsa65_verify: None,
            spider_x: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFragmentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub length_min: u16,
    #[serde(default)]
    pub length_max: u16,
    #[serde(default)]
    pub interval_ms_min: u16,
    #[serde(default)]
    pub interval_ms_max: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    pub server_name: Option<String>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_key_pem: Option<String>,
    #[serde(default)]
    pub ech_config: Option<String>,
    #[serde(default)]
    pub fragment: Option<TlsFragmentConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmuxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub max_connections: u16,
    #[serde(default)]
    pub min_streams: u16,
    #[serde(default)]
    pub max_streams: u16,
    #[serde(default)]
    pub padding: bool,
    #[serde(default)]
    pub brutal_up_mbps: u32,
    #[serde(default)]
    pub brutal_down_mbps: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgConfig {
    #[serde(default)]
    pub jc: u16,
    #[serde(default)]
    pub jmin: u16,
    #[serde(default)]
    pub jmax: u16,
    #[serde(default)]
    pub s1: u16,
    #[serde(default)]
    pub s2: u16,
    #[serde(default)]
    pub h1: u32,
    #[serde(default)]
    pub h2: u32,
    #[serde(default)]
    pub h3: u32,
    #[serde(default)]
    pub h4: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TransportConfig {
    Tcp,
    Ws {
        #[serde(default)]
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        max_early_data: usize,
        #[serde(default)]
        early_data_header_name: Option<String>,
    },
    HttpUpgrade {
        #[serde(default)]
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        fast_open: bool,
    },
    Grpc {
        #[serde(default)]
        service_name: String,
        #[serde(default)]
        multi_mode: bool,
        #[serde(default)]
        authority: Option<String>,
    },
    Xhttp {
        #[serde(default)]
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        no_grpc_header: bool,
        #[serde(default)]
        sc_max_each_post_bytes: Option<usize>,
        #[serde(default)]
        sc_min_posts_interval_ms: Option<u64>,
        #[serde(default)]
        x_padding_bytes: Option<String>,
    },
    H2 {
        #[serde(default)]
        path: String,
        #[serde(default)]
        hosts: Vec<String>,
    },
    Http {
        #[serde(default)]
        path: String,
        #[serde(default)]
        hosts: Vec<String>,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    #[default]
    RoundRobin,
    Random,
    ConsistentHashing,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    pub server: String,
    pub port: u16,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutboundConfig {
    Direct {
        name: String,
    },
    Reject {
        name: String,
    },
    Socks5 {
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        #[serde(default)]
        version: u8,
        #[serde(default)]
        tls: Option<TlsConfig>,
        dialer_proxy: Option<String>,
    },
    Http {
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        tls: Option<TlsConfig>,
        dialer_proxy: Option<String>,
    },
    Shadowsocks {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
        #[serde(default)]
        plugin: Option<String>,
        #[serde(default)]
        plugin_opts: Option<String>,
        #[serde(default)]
        udp_over_tcp: bool,
        #[serde(default)]
        uot_version: u8,
        #[serde(default)]
        smux: Option<SmuxConfig>,
        dialer_proxy: Option<String>,
    },
    ShadowTls {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        version: u8,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
    Snell {
        name: String,
        server: String,
        port: u16,
        psk: String,
        #[serde(default)]
        version: u8,
        #[serde(default)]
        obfs_mode: Option<String>,
        #[serde(default)]
        obfs_host: Option<String>,
        dialer_proxy: Option<String>,
    },
    Trojan {
        name: String,
        server: String,
        port: u16,
        password: String,
        tls: TlsConfig,
        #[serde(default)]
        transport: Option<TransportConfig>,
        #[serde(default)]
        ss_cipher: Option<String>,
        #[serde(default)]
        ss_password: Option<String>,
        #[serde(default)]
        smux: Option<SmuxConfig>,
        dialer_proxy: Option<String>,
    },
    Vless {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        flow: Option<String>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        packet_encoding: Option<String>,
        tls: Option<TlsConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
        #[serde(default)]
        smux: Option<SmuxConfig>,
        dialer_proxy: Option<String>,
    },
    Vmess {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default)]
        security: String,
        #[serde(default)]
        global_padding: bool,
        #[serde(default)]
        authenticated_length: bool,
        #[serde(default)]
        packet_encoding: Option<String>,
        tls: Option<TlsConfig>,
        #[serde(default)]
        transport: Option<TransportConfig>,
        #[serde(default)]
        smux: Option<SmuxConfig>,
        dialer_proxy: Option<String>,
    },
    Hysteria2 {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        ports: Option<String>,
        #[serde(default)]
        hop_interval_secs: Option<u64>,
        #[serde(default)]
        pin_sha256: Option<String>,
        #[serde(default)]
        up_mbps: u32,
        #[serde(default)]
        down_mbps: u32,
        #[serde(default)]
        cwnd: Option<u32>,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
    Tuic {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        password: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        udp_relay_mode: Option<String>,
        #[serde(default)]
        reduce_rtt: bool,
        #[serde(default)]
        disable_sni: bool,
        #[serde(default)]
        heartbeat_interval_ms: Option<u64>,
        #[serde(default)]
        max_open_streams: Option<u32>,
        #[serde(default)]
        max_udp_relay_packet_size: Option<u16>,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
    AnyTls {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        idle_session_check_interval_secs: Option<u64>,
        #[serde(default)]
        idle_session_timeout_secs: Option<u64>,
        #[serde(default)]
        min_idle_session: Option<usize>,
        #[serde(default)]
        padding_scheme: Vec<String>,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
    LoadBalance {
        name: String,
        proxies: Vec<String>,
        #[serde(default)]
        strategy: BalanceStrategy,
    },
    Selector {
        name: String,
        proxies: Vec<String>,
        selected: String,
    },
    UrlTest {
        name: String,
        proxies: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        interval_secs: Option<u64>,
        #[serde(default)]
        tolerance_ms: Option<u32>,
        #[serde(default)]
        lazy: bool,
    },
    Fallback {
        name: String,
        proxies: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        interval_secs: Option<u64>,
        #[serde(default)]
        lazy: bool,
    },
    WireGuard {
        name: String,
        server: String,
        port: u16,
        private_key: String,
        peer_public_key: String,
        #[serde(default)]
        preshared_key: Option<String>,
        local_address: String,
        #[serde(default)]
        local_ipv6: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        reserved: Option<[u8; 3]>,
        #[serde(default)]
        keepalive_secs: Option<u16>,
        #[serde(default)]
        amnezia: Option<AmneziaWgConfig>,
        #[serde(default)]
        peers: Vec<WireGuardPeer>,
        #[serde(default)]
        remote_dns_resolve: bool,
        #[serde(default)]
        dns: Vec<String>,
        dialer_proxy: Option<String>,
    },
    ShadowsocksR {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
        #[serde(default)]
        protocol: String,
        #[serde(default)]
        protocol_param: Option<String>,
        #[serde(default)]
        obfs: String,
        #[serde(default)]
        obfs_param: Option<String>,
        dialer_proxy: Option<String>,
    },
    Hysteria {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        auth: String,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        protocol: Option<String>,
        #[serde(default)]
        ports: Option<String>,
        #[serde(default)]
        hop_interval_secs: Option<u64>,
        #[serde(default)]
        fast_open: bool,
        #[serde(default)]
        up_mbps: u32,
        #[serde(default)]
        down_mbps: u32,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
    Mieru {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        port_range: Option<String>,
        #[serde(default)]
        transport: String,
        username: String,
        password: String,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        multiplexing: Option<String>,
        #[serde(default)]
        handshake_mode: Option<String>,
        #[serde(default)]
        traffic_pattern: Option<String>,
        dialer_proxy: Option<String>,
    },
    Sudoku {
        name: String,
        server: String,
        port: u16,
        key: String,
        #[serde(default)]
        aead_method: String,
        #[serde(default)]
        padding_min: Option<u8>,
        #[serde(default)]
        padding_max: Option<u8>,
        #[serde(default)]
        table_type: Option<String>,
        #[serde(default)]
        http_mask_mode: Option<String>,
        #[serde(default)]
        http_mask_path: Option<String>,
        #[serde(default)]
        custom_tables: Vec<String>,
        dialer_proxy: Option<String>,
    },
    Ssh {
        name: String,
        server: String,
        port: u16,
        user: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        private_key_passphrase: Option<String>,
        #[serde(default)]
        host_key: Vec<String>,
        #[serde(default)]
        host_key_algorithms: Vec<String>,
        #[serde(default)]
        client_version: Option<String>,
        dialer_proxy: Option<String>,
    },
    Masque {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        uri_template: Option<String>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        peer_public_key: Option<String>,
        #[serde(default)]
        local_address: Option<String>,
        #[serde(default)]
        local_ipv6: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        tls: TlsConfig,
        dialer_proxy: Option<String>,
    },
}

impl OutboundConfig {
    pub fn name(&self) -> &str {
        match self {
            Self::Direct { name }
            | Self::Reject { name }
            | Self::Socks5 { name, .. }
            | Self::Http { name, .. }
            | Self::Shadowsocks { name, .. }
            | Self::ShadowTls { name, .. }
            | Self::Snell { name, .. }
            | Self::Trojan { name, .. }
            | Self::Vless { name, .. }
            | Self::Vmess { name, .. }
            | Self::Hysteria2 { name, .. }
            | Self::Tuic { name, .. }
            | Self::AnyTls { name, .. }
            | Self::LoadBalance { name, .. }
            | Self::Selector { name, .. }
            | Self::UrlTest { name, .. }
            | Self::Fallback { name, .. }
            | Self::WireGuard { name, .. }
            | Self::ShadowsocksR { name, .. }
            | Self::Hysteria { name, .. }
            | Self::Mieru { name, .. }
            | Self::Sudoku { name, .. }
            | Self::Ssh { name, .. }
            | Self::Masque { name, .. } => name,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleConfig {
    pub kind: RuleKind,
    pub value: String,
    pub target: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    SrcIpCidr,
    SrcPort,
    DstPort,
    #[serde(alias = "GEOSITE")]
    GeoSite,
    #[serde(alias = "GEOIP")]
    GeoIp,
    ProcessName,
    ProcessPath,
    ProcessDir,
    Network,
    Protocol,
    RuleSet,
    And,
    Or,
    Not,
    Match,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub fallback: Vec<String>,
    #[serde(default)]
    pub fallback_filter_geoip: Option<String>,
    #[serde(default)]
    pub fallback_filter_domains: Vec<String>,
    #[serde(default)]
    pub fake_ip: bool,
    #[serde(default)]
    pub fake_ip_cidr: Option<String>,
    #[serde(default)]
    pub fake_ip_v6_cidr: Option<String>,
    #[serde(default)]
    pub hosts: BTreeMap<String, IpAddr>,
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,
    #[serde(default)]
    pub tcp_buffer_size: Option<usize>,
    #[serde(default)]
    pub wintun_path: Option<String>,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub dns_hijack: bool,
    #[serde(default)]
    pub override_destination: bool,
    /// When `true`, TUN packets that do not match an App Lock rule are sent `DIRECT` instead of
    /// entering the global router. Local explicit proxy inbounds (`SOCKS5`/`HTTP`/`Mixed`) still
    /// follow the global router as usual, decoupling App Lock transparent interception from global
    /// TUN mode.
    #[serde(default)]
    pub app_lock_only: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: String::new(),
            mtu: None,
            ipv4: None,
            ipv6: None,
            ipv6_enabled: true,
            tcp_buffer_size: None,
            wintun_path: None,
            auto_route: false,
            dns_hijack: false,
            override_destination: false,
            app_lock_only: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoreConfig {
    #[serde(default)]
    pub app_lock: Option<AppLockConfig>,
    #[serde(default)]
    pub find_process: bool,
    pub mode: RoutingMode,
    pub inbound: InboundConfig,
    pub default_proxy: String,
    pub outbounds: Vec<OutboundConfig>,
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub rule_sets: BTreeMap<String, Vec<RuleConfig>>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub tun: Option<TunConfig>,
    #[serde(default)]
    pub outbound_interface_index: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<AppLockRule>,
    #[serde(default = "default_true")]
    pub close_connections: bool,
    #[serde(default)]
    pub strict_unknown_process: bool,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
}

impl Default for AppLockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: Vec::new(),
            close_connections: true,
            strict_unknown_process: false,
            bypass_lan: true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: AppMatcher,
    pub action: AppLockAction,
    #[serde(default)]
    pub include_children: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AppMatcher {
    ProcessPath(String),
    ProcessDir(String),
    ProcessName(String),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppLockAction {
    ProxyOnly { outbound: String },
    DirectOnly,
    Block,
}
