use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
};

use icecore::{
    AmneziaWgConfig, AppLockAction as CoreAppLockAction, AppLockConfig as CoreAppLockConfig,
    AppLockRule as CoreAppLockRule, AppMatcher as CoreAppMatcher, BalanceStrategy, CoreConfig,
    DnsConfig, InboundAuth, InboundConfig, OutboundConfig, RealityConfig, RoutingMode as CoreMode,
    RuleConfig, RuleKind, SmuxConfig, TlsConfig, TlsFragmentConfig, TransportConfig, TunConfig,
};

use crate::{
    models::{
        AppLockAction, AppLockMatchKind, FindProcessMode, LoadBalanceStrategy, Protocol,
        ProxyCompositionKind, RouteAction, RouteNetwork, RoutingMode, ServerProfile, ServerStore,
    },
    storage::db::Snapshot,
};

fn build_tls(node: &ServerProfile) -> TlsConfig {
    let alpn = node
        .alpn
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let server_name = if !node.sni.trim().is_empty() {
        Some(node.sni.trim().to_owned())
    } else if !node.address.trim().is_empty() {
        Some(node.address.trim().to_owned())
    } else {
        None
    };
    let raw = node.clash_config.as_ref();
    let ca_pem = node
        .protocol_options
        .get("ca-str")
        .cloned()
        .or_else(|| {
            raw.and_then(|r| r.get("ca-str"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty());
    let client_cert_pem = node
        .protocol_options
        .get("client-cert")
        .cloned()
        .or_else(|| {
            raw.and_then(|r| r.get("client-cert"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty());
    let client_key_pem = node
        .protocol_options
        .get("client-key")
        .cloned()
        .or_else(|| {
            raw.and_then(|r| r.get("client-key"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty());
    let ech_config = node
        .protocol_options
        .get("ech-config")
        .cloned()
        .or_else(|| {
            raw.and_then(|r| r.get("ech-opts"))
                .filter(|e| e.get("enable").and_then(serde_json::Value::as_bool) != Some(false))
                .and_then(|e| e.get("config"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty());
    let fragment = raw
        .and_then(|r| r.get("tls-fragment").or_else(|| r.get("fragment")))
        .and_then(serde_json::Value::as_object)
        .filter(|f| f.get("enabled").and_then(serde_json::Value::as_bool) != Some(false))
        .map(|f| TlsFragmentConfig {
            enabled: true,
            length_min: f
                .get("length-min")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(10),
            length_max: f
                .get("length-max")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(30),
            interval_ms_min: f
                .get("interval-min")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(1),
            interval_ms_max: f
                .get("interval-max")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(5),
        });
    TlsConfig {
        server_name,
        skip_cert_verify: node.allow_insecure,
        alpn,
        reality: None,
        fingerprint: (!node.fingerprint.trim().is_empty())
            .then(|| node.fingerprint.trim().to_owned()),
        ca_pem,
        client_cert_pem,
        client_key_pem,
        ech_config,
        fragment,
    }
}

fn extract_smux(node: &ServerProfile) -> Option<SmuxConfig> {
    let raw = node.clash_config.as_ref()?.get("smux")?.as_object()?;
    if raw.get("enabled").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }
    let brutal = raw
        .get("brutal-opts")
        .and_then(serde_json::Value::as_object);
    let brutal_enabled = brutal
        .and_then(|b| b.get("enabled"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    Some(SmuxConfig {
        enabled: true,
        protocol: raw
            .get("protocol")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("h2mux")
            .to_owned(),
        max_connections: raw
            .get("max-connections")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(4),
        min_streams: raw
            .get("min-streams")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(4),
        max_streams: raw
            .get("max-streams")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0),
        padding: raw
            .get("padding")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        brutal_up_mbps: if brutal_enabled {
            brutal
                .and_then(|b| b.get("up"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0)
        } else {
            0
        },
        brutal_down_mbps: if brutal_enabled {
            brutal
                .and_then(|b| b.get("down"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0)
        } else {
            0
        },
    })
}

fn build_transport(node: &ServerProfile) -> Option<Option<TransportConfig>> {
    let network = node.network.trim().to_ascii_lowercase();
    match network.as_str() {
        "" | "tcp" | "raw" => Some(None),
        "ws" | "websocket" => {
            let mut headers = BTreeMap::new();
            let ws_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("ws-opts"));
            if let Some(raw_headers) = ws_opts
                .and_then(|opts| opts.get("headers"))
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in raw_headers {
                    if let Some(val) = v.as_str() {
                        if !val.trim().is_empty() {
                            headers.insert(k.clone(), val.trim().to_owned());
                        }
                    }
                }
            }
            if !node.host.trim().is_empty()
                && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
            {
                headers.insert("Host".into(), node.host.trim().to_owned());
            }
            let path = if node.path.trim().is_empty() {
                "/".into()
            } else {
                node.path.trim().to_owned()
            };
            let is_http_upgrade = ws_opts
                .and_then(|opts| opts.get("v2ray-http-upgrade"))
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            if is_http_upgrade {
                let fast_open = ws_opts
                    .and_then(|opts| opts.get("v2ray-http-upgrade-fast-open"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                Some(Some(TransportConfig::HttpUpgrade {
                    path,
                    headers,
                    fast_open,
                }))
            } else {
                let max_early_data = node
                    .protocol_options
                    .get("max-early-data")
                    .and_then(|v| v.parse::<usize>().ok())
                    .or_else(|| {
                        ws_opts
                            .and_then(|opts| opts.get("max-early-data"))
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|v| usize::try_from(v).ok())
                    })
                    .unwrap_or(0);
                let early_data_header_name = node
                    .protocol_options
                    .get("early-data-header-name")
                    .cloned()
                    .or_else(|| {
                        ws_opts
                            .and_then(|opts| opts.get("early-data-header-name"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    })
                    .filter(|s| !s.trim().is_empty());
                Some(Some(TransportConfig::Ws {
                    path,
                    headers,
                    max_early_data,
                    early_data_header_name,
                }))
            }
        }
        "h2" => {
            let path = if node.path.trim().is_empty() {
                "/".into()
            } else {
                node.path.trim().to_owned()
            };
            let hosts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("h2-opts"))
                .and_then(|opts| opts.get("host"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| {
                    if !node.host.trim().is_empty() {
                        node.host
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    } else {
                        Vec::new()
                    }
                });
            Some(Some(TransportConfig::H2 { path, hosts }))
        }
        "http" => {
            let path = if node.path.trim().is_empty() {
                "/".into()
            } else {
                node.path.trim().to_owned()
            };
            let hosts = if !node.host.trim().is_empty() {
                node.host
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            } else {
                Vec::new()
            };
            let http_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("http-opts"));
            let method = http_opts
                .and_then(|o| o.get("method"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let mut headers = BTreeMap::new();
            if let Some(raw_headers) = http_opts
                .and_then(|o| o.get("headers"))
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in raw_headers {
                    if let Some(val) = v.as_str() {
                        headers.insert(k.clone(), val.to_owned());
                    } else if let Some(first) = v
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(serde_json::Value::as_str)
                    {
                        headers.insert(k.clone(), first.to_owned());
                    }
                }
            }
            Some(Some(TransportConfig::Http {
                path,
                hosts,
                method,
                headers,
            }))
        }
        "httpupgrade" => {
            let mut headers = BTreeMap::new();
            if !node.host.trim().is_empty() {
                headers.insert("Host".into(), node.host.trim().to_owned());
            }
            Some(Some(TransportConfig::HttpUpgrade {
                path: if node.path.trim().is_empty() {
                    "/".into()
                } else {
                    node.path.trim().to_owned()
                },
                headers,
                fast_open: false,
            }))
        }
        "grpc" => {
            let grpc_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("grpc-opts"));
            let multi_mode = node
                .protocol_options
                .get("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("multi"))
                || grpc_opts
                    .and_then(|o| o.get("multi-mode"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let authority = (!node.host.trim().is_empty()).then(|| node.host.trim().to_owned());
            Some(Some(TransportConfig::Grpc {
                service_name: node.service_name.trim().to_owned(),
                multi_mode,
                authority,
            }))
        }
        "xhttp" | "splithttp" => {
            let xhttp_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("xhttp-opts"));
            let mut headers = BTreeMap::new();
            if let Some(raw_headers) = xhttp_opts
                .and_then(|o| o.get("headers"))
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in raw_headers {
                    if let Some(val) = v.as_str() {
                        headers.insert(k.clone(), val.to_owned());
                    }
                }
            }
            let no_grpc_header = xhttp_opts
                .and_then(|o| o.get("no-grpc-header"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let sc_max_each_post_bytes = xhttp_opts
                .and_then(|o| o.get("sc-max-each-post-bytes"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let sc_min_posts_interval_ms = xhttp_opts
                .and_then(|o| o.get("sc-min-posts-interval-ms"))
                .and_then(serde_json::Value::as_u64);
            let x_padding_bytes = xhttp_opts
                .and_then(|o| o.get("x-padding-bytes"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Some(Some(TransportConfig::Xhttp {
                path: if node.path.trim().is_empty() {
                    "/".into()
                } else {
                    node.path.trim().to_owned()
                },
                host: (!node.host.trim().is_empty()).then(|| node.host.trim().to_owned()),
                mode: node
                    .protocol_options
                    .get("mode")
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty()),
                headers,
                no_grpc_header,
                sc_max_each_post_bytes,
                sc_min_posts_interval_ms,
                x_padding_bytes,
            }))
        }
        _ => None,
    }
}

const HYSTERIA_OPTIONS: &[&str] = &[
    "auth",
    "auth-str",
    "obfs",
    "up",
    "down",
    "protocol",
    "ports",
    "hop-interval",
    "fast-open",
];
const MIERU_OPTIONS: &[&str] = &[
    "transport",
    "port-range",
    "multiplexing",
    "handshake-mode",
    "mtu",
    "traffic-pattern",
];
const SUDOKU_OPTIONS: &[&str] = &[
    "key",
    "aead-method",
    "padding-min",
    "padding-max",
    "table-type",
    "http-mask-mode",
    "http-mask-path",
    "custom-tables",
];

fn clash_profile_unsupported_reason(node: &ServerProfile) -> Option<String> {
    let Some(raw) = &node.clash_config else {
        return None;
    };
    let common = [
        "name",
        "type",
        "server",
        "port",
        "udp",
        "username",
        "password",
        "uuid",
        "cipher",
        "alterId",
        "encryption",
        "flow",
        "network",
        "tls",
        "sni",
        "servername",
        "alpn",
        "skip-cert-verify",
        "client-fingerprint",
        "fingerprint",
        "packet-encoding",
        "xudp",
        "tfo",
        "fast-open",
        "mptcp",
        "ip-version",
        "smux",
        "dialer-proxy",
        "interface-name",
        "routing-mark",
        "plugin",
        "plugin-opts",
        "ws-opts",
        "grpc-opts",
        "xhttp-opts",
        "h2-opts",
        "http-opts",
        "ca-str",
        "client-cert",
        "client-key",
        "ech-opts",
        "tls-fragment",
        "fragment",
        "headers",
    ];
    let protocol_keys: &[&str] = match node.protocol {
        Protocol::Hysteria => HYSTERIA_OPTIONS,
        Protocol::Mieru => MIERU_OPTIONS,
        Protocol::Sudoku => SUDOKU_OPTIONS,
        Protocol::Hysteria2 => &[
            "obfs",
            "obfs-password",
            "ports",
            "hop-interval",
            "up",
            "down",
            "cwnd",
            "disable-mtu-discovery",
        ],
        Protocol::Tuic => &[
            "token",
            "congestion-controller",
            "udp-relay-mode",
            "reduce-rtt",
            "disable-sni",
            "heartbeat-interval",
            "request-timeout",
            "max-open-streams",
            "max-udp-relay-packet-size",
        ],
        Protocol::Anytls => &[
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "padding-scheme",
        ],
        Protocol::Shadowsocks => &["udp-over-tcp", "udp-over-tcp-version"],
        Protocol::Trojan => &["ss-opts", "reality-opts"],
        Protocol::Vmess => &["global-padding", "authenticated-length"],
        Protocol::Wireguard => &[
            "ip",
            "ipv6",
            "private-key",
            "public-key",
            "pre-shared-key",
            "reserved",
            "mtu",
            "peers",
            "allowed-ips",
            "remote-dns-resolve",
            "dns",
            "keepalive",
            "amnezia-wg-option",
        ],
        Protocol::Shadowsocksr => &["protocol", "protocol-param", "obfs", "obfs-param"],
        Protocol::Vless => &["mode", "pqv", "reality-opts"],
        Protocol::Shadowtls => &["version"],
        Protocol::Snell => &["psk", "version", "obfs-opts"],
        Protocol::Socks => &["version"],
        Protocol::Ssh => &[
            "user",
            "private-key",
            "private-key-passphrase",
            "host-key",
            "host-key-algorithms",
            "client-version",
        ],
        Protocol::Masque => &[
            "mode",
            "uri-template",
            "private-key",
            "public-key",
            "ip",
            "ipv6",
            "mtu",
        ],
        _ => &[],
    };
    let raw_port = raw.get("port").and_then(|value| match value {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    });
    if let Some(unknown) = raw
        .keys()
        .find(|key| !common.contains(&key.as_str()) && !protocol_keys.contains(&key.as_str()))
    {
        return Some(format!("unsupported Clash field {unknown:?}"));
    }
    if raw
        .get("plugin")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|plugin| {
            let p = plugin.trim().to_ascii_lowercase();
            !p.is_empty()
                && !matches!(
                    p.as_str(),
                    "obfs"
                        | "obfs-local"
                        | "simple-obfs"
                        | "v2ray-plugin"
                        | "shadow-tls"
                        | "shadowtls"
                )
        })
    {
        return Some("unsupported Shadowsocks SIP003 plugin".into());
    }
    if raw
        .get("server")
        .and_then(serde_json::Value::as_str)
        .map(|server| server.trim_matches(['[', ']']))
        != Some(node.address.as_str())
        || raw_port != Some(u64::from(node.port))
    {
        return Some("Clash server/port mismatch with edited profile".into());
    }
    let type_matches = raw
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| {
            let value = value.to_ascii_lowercase();
            match node.protocol {
                Protocol::Socks => {
                    matches!(value.as_str(), "socks" | "socks5" | "socks4" | "socks4a")
                }
                Protocol::Shadowsocks => matches!(value.as_str(), "ss" | "shadowsocks"),
                Protocol::Trojan => value == "trojan",
                Protocol::Vless => value == "vless",
                Protocol::Vmess => value == "vmess",
                Protocol::Hysteria => matches!(value.as_str(), "hysteria" | "hy"),
                Protocol::Hysteria2 => matches!(value.as_str(), "hysteria2" | "hy2"),
                Protocol::Tuic => value == "tuic",
                Protocol::Anytls => value == "anytls",
                Protocol::Http => value == "http",
                Protocol::Wireguard => value == "wireguard",
                Protocol::Shadowsocksr => matches!(value.as_str(), "ssr" | "shadowsocksr"),
                Protocol::Mieru => matches!(value.as_str(), "mieru" | "mierus"),
                Protocol::Sudoku => value == "sudoku",
                Protocol::Shadowtls => matches!(value.as_str(), "shadowtls" | "shadow-tls"),
                Protocol::Snell => value == "snell",
                Protocol::Ssh => value == "ssh",
                Protocol::Masque => value == "masque",
            }
        });
    if !type_matches {
        return Some("Clash proxy type mismatch".into());
    }
    if raw.get("ws-opts").is_some_and(|value| {
        value.as_object().is_none_or(|options| {
            options.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "path"
                        | "headers"
                        | "max-early-data"
                        | "early-data-header-name"
                        | "v2ray-http-upgrade"
                        | "v2ray-http-upgrade-fast-open"
                )
            }) || value["path"].as_str().unwrap_or_default() != node.path
        })
    }) {
        return Some("unsupported ws-opts field".into());
    }
    if raw.get("grpc-opts").is_some_and(|value| {
        value.as_object().is_none_or(|options| {
            options
                .keys()
                .any(|key| !matches!(key.as_str(), "grpc-service-name" | "multi-mode"))
                || value["grpc-service-name"].as_str().unwrap_or_default() != node.service_name
        })
    }) {
        return Some("unsupported grpc-opts field".into());
    }
    if raw.get("reality-opts").is_some_and(|value| {
        value.as_object().is_none_or(|options| {
            options.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "public-key"
                        | "short-id"
                        | "spiderX"
                        | "support-x25519mlkem768"
                        | "pqv"
                        | "mldsa65-verify"
                )
            })
        })
    }) {
        return Some("unsupported reality-opts field".into());
    }
    if raw.get("xhttp-opts").is_some_and(|value| {
        value.as_object().is_none_or(|options| {
            options.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "path"
                        | "host"
                        | "mode"
                        | "headers"
                        | "extra"
                        | "no-grpc-header"
                        | "sc-max-each-post-bytes"
                        | "sc-min-posts-interval-ms"
                        | "x-padding-bytes"
                )
            })
        })
    }) {
        return Some("unsupported xhttp-opts field".into());
    }
    None
}

fn clash_profile_supported(node: &ServerProfile) -> bool {
    clash_profile_unsupported_reason(node).is_none()
}

/// Convert a single supported IceDesk proxy profile into an IceCore outbound.
pub fn server_to_outbound(
    node: &ServerProfile,
    name: String,
    dialer_proxy: Option<String>,
) -> Option<OutboundConfig> {
    if node.custom_raw_yaml.is_some()
        || !clash_profile_supported(node)
        || node.composition.is_some()
        || node.address.trim().is_empty()
        || node.port == 0
        || !matches!(node.header_type.as_str(), "" | "none")
    {
        return None;
    }
    let options = &node.protocol_options;
    let supported_options: &[&str] = match node.protocol {
        Protocol::Hysteria => HYSTERIA_OPTIONS,
        Protocol::Mieru => MIERU_OPTIONS,
        Protocol::Sudoku => SUDOKU_OPTIONS,
        Protocol::Hysteria2 => &[
            "obfs",
            "obfs-password",
            "obfsPassword",
            "ports",
            "hop-interval",
            "pinSHA256",
            "up",
            "down",
            "upmbps",
            "downmbps",
            "tfo",
            "fast-open",
        ],
        Protocol::Tuic => &[
            "token",
            "congestion-controller",
            "congestion_control",
            "congestion-control",
            "udp-relay-mode",
            "udp_relay_mode",
            "reduce-rtt",
            "reduce_rtt",
            "disable-sni",
            "disable_sni",
            "heartbeat-interval",
            "max-open-streams",
            "max-udp-relay-packet-size",
            "fast-open",
        ],
        Protocol::Wireguard => &[
            "private-key",
            "pre-shared-key",
            "ip",
            "ipv6",
            "mtu",
            "reserved",
            "keepalive",
            "dns",
            "allowed-ips",
            "remote-dns-resolve",
            "amnezia-jc",
            "amnezia-jmin",
            "amnezia-jmax",
            "amnezia-s1",
            "amnezia-s2",
            "amnezia-h1",
            "amnezia-h2",
            "amnezia-h3",
            "amnezia-h4",
        ],
        Protocol::Shadowsocksr => &["protocol", "protocol-param", "obfs", "obfs-param"],
        Protocol::Vless => &[
            "mode",
            "pqv",
            "packetEncoding",
            "packet-encoding",
            "xudp",
            "tfo",
            "extra",
            "max-early-data",
            "early-data-header-name",
            "mldsa65-verify",
            "ca-str",
            "client-cert",
            "client-key",
            "ech-config",
        ],
        Protocol::Vmess | Protocol::Trojan => &[
            "mode",
            "packetEncoding",
            "packet-encoding",
            "xudp",
            "tfo",
            "max-early-data",
            "early-data-header-name",
            "global-padding",
            "authenticated-length",
            "ca-str",
            "client-cert",
            "client-key",
            "ech-config",
        ],
        Protocol::Shadowsocks => &[
            "plugin",
            "plugin-opts",
            "udp-over-tcp",
            "udp-over-tcp-version",
            "tfo",
            "udp",
        ],
        Protocol::Shadowtls => &["version", "ca-str", "ech-config"],
        Protocol::Snell => &["version", "obfs-mode", "obfs-host", "psk"],
        Protocol::Anytls => &[
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "padding-scheme",
            "tfo",
            "ca-str",
        ],
        Protocol::Socks => &["version", "ca-str"],
        Protocol::Ssh => &[
            "user",
            "private-key",
            "private-key-passphrase",
            "host-key",
            "host-key-algorithms",
            "client-version",
        ],
        Protocol::Masque => &[
            "mode",
            "uri-template",
            "private-key",
            "ip",
            "ipv6",
            "mtu",
            "ca-str",
        ],
        _ => &[],
    };
    if options
        .keys()
        .any(|key| !supported_options.contains(&key.as_str()))
    {
        return None;
    }
    let option = |keys: &[&str]| -> Option<Option<String>> {
        let mut resolved = None;
        for key in keys {
            let value = if let Some(value) = options.get(*key) {
                value.clone()
            } else if let Some(value) = node.clash_config.as_ref().and_then(|raw| raw.get(*key)) {
                match value {
                    serde_json::Value::String(text) => text.clone(),
                    serde_json::Value::Number(number) => number.to_string(),
                    serde_json::Value::Null => continue,
                    _ => return None,
                }
            } else {
                continue;
            };
            if !value.is_empty() {
                if resolved.as_ref().is_some_and(|previous| *previous != value) {
                    return None;
                }
                resolved = Some(value);
            }
        }
        Some(resolved)
    };
    let transport = build_transport(node)?;
    let tls_mode = node.tls.trim().to_ascii_lowercase();
    if !matches!(tls_mode.as_str(), "" | "none" | "tls" | "reality") {
        return None;
    }
    if tls_mode == "reality" && !matches!(node.protocol, Protocol::Vless | Protocol::Trojan) {
        return None;
    }
    let smux = extract_smux(node);
    match node.protocol {
        Protocol::Socks => {
            if transport.is_some() {
                return None;
            }
            let version = option(&["version"])?
                .and_then(|v| v.parse::<u8>().ok())
                .or_else(|| {
                    node.clash_config
                        .as_ref()
                        .and_then(|raw| raw.get("type"))
                        .and_then(serde_json::Value::as_str)
                        .and_then(|t| {
                            if t.eq_ignore_ascii_case("socks4") || t.eq_ignore_ascii_case("socks4a")
                            {
                                Some(4)
                            } else {
                                None
                            }
                        })
                })
                .unwrap_or(5);
            Some(OutboundConfig::Socks5 {
                name,
                server: node.address.clone(),
                port: node.port,
                username: (!node.username.is_empty()).then(|| node.username.clone()),
                password: (!node.password.is_empty()).then(|| node.password.clone()),
                version,
                tls: (tls_mode == "tls").then(|| build_tls(node)),
                dialer_proxy,
            })
        }
        Protocol::Http => {
            if transport.is_some() {
                return None;
            }
            let mut headers = BTreeMap::new();
            if let Some(raw_headers) = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("headers"))
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in raw_headers {
                    if let Some(val) = v.as_str() {
                        headers.insert(k.clone(), val.to_owned());
                    }
                }
            }
            Some(OutboundConfig::Http {
                name,
                server: node.address.clone(),
                port: node.port,
                username: (!node.username.is_empty()).then(|| node.username.clone()),
                password: (!node.password.is_empty()).then(|| node.password.clone()),
                headers,
                tls: (tls_mode == "tls").then(|| build_tls(node)),
                dialer_proxy,
            })
        }
        Protocol::Shadowsocks => {
            if transport.is_some() || tls_mode == "tls" || node.password.is_empty() {
                return None;
            }
            let cipher = node.security.trim().to_ascii_lowercase();
            let supported = matches!(
                cipher.as_str(),
                "aes-256-gcm"
                    | "aes-192-gcm"
                    | "aes-128-gcm"
                    | "chacha20-poly1305"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
                    | "aes-128-cfb"
                    | "aes-256-cfb"
                    | "aes-128-ctr"
                    | "aes-256-ctr"
                    | "chacha20-ietf"
                    | "rc4-md5"
                    | "none"
                    | "plain"
            );
            if !supported {
                return None;
            }
            let normalized = match cipher.as_str() {
                "chacha20-ietf-poly1305" => "chacha20-poly1305".to_owned(),
                "plain" => "none".to_owned(),
                _ => cipher,
            };
            let (plugin, plugin_opts) = extract_ss_plugin(node, &option)?;
            let udp_over_tcp = option(&["udp-over-tcp"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("udp-over-tcp"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let uot_version = option(&["udp-over-tcp-version"])?
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(0);
            Some(OutboundConfig::Shadowsocks {
                name,
                server: node.address.clone(),
                port: node.port,
                cipher: normalized,
                password: node.password.clone(),
                plugin,
                plugin_opts,
                udp_over_tcp,
                uot_version,
                smux,
                dialer_proxy,
            })
        }
        Protocol::Shadowtls if transport.is_none() && !node.password.is_empty() => {
            let version = option(&["version"])?
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(3);
            Some(OutboundConfig::ShadowTls {
                name,
                server: node.address.clone(),
                port: node.port,
                password: node.password.clone(),
                version,
                tls: build_tls(node),
                dialer_proxy,
            })
        }
        Protocol::Snell if transport.is_none() && !node.password.is_empty() => {
            let version = option(&["version"])?
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(4);
            let obfs_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("obfs-opts"));
            let obfs_mode = option(&["obfs-mode"])?.or_else(|| {
                obfs_opts
                    .and_then(|o| o.get("mode"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
            let obfs_host = option(&["obfs-host"])?.or_else(|| {
                obfs_opts
                    .and_then(|o| o.get("host"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
            Some(OutboundConfig::Snell {
                name,
                server: node.address.clone(),
                port: node.port,
                psk: node.password.clone(),
                version,
                obfs_mode,
                obfs_host,
                dialer_proxy,
            })
        }
        Protocol::Trojan => {
            let ss_opts = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("ss-opts"))
                .filter(|opts| {
                    opts.get("enabled").and_then(serde_json::Value::as_bool) != Some(false)
                });
            let ss_cipher = ss_opts
                .and_then(|o| o.get("method"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let ss_password = ss_opts
                .and_then(|o| o.get("password"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let mut tls = build_tls(node);
            if tls_mode == "reality" {
                if node.public_key.trim().is_empty() {
                    return None;
                }
                let reality_opts = node
                    .clash_config
                    .as_ref()
                    .and_then(|r| r.get("reality-opts"));
                let mldsa65_verify = option(&["mldsa65-verify", "pqv"])?.or_else(|| {
                    reality_opts
                        .and_then(|o| o.get("mldsa65-verify").or_else(|| o.get("pqv")))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned())
                });
                tls.reality = Some(RealityConfig {
                    public_key: node.public_key.trim().to_owned(),
                    short_id: node.short_id.trim().to_owned(),
                    support_x25519_mlkem768: node.support_x25519_mlkem768,
                    mldsa65_verify,
                    spider_x: (!node.spider_x.trim().is_empty())
                        .then(|| node.spider_x.trim().to_owned()),
                });
            }
            Some(OutboundConfig::Trojan {
                name,
                server: node.address.clone(),
                port: node.port,
                password: node.password.clone(),
                tls,
                transport,
                ss_cipher,
                ss_password,
                smux,
                dialer_proxy,
            })
        }
        Protocol::Hysteria if transport.is_none() => {
            let auth =
                option(&["auth-str", "auth", "password"])?.unwrap_or_else(|| node.password.clone());
            let protocol = option(&["protocol"])?;
            if protocol.as_deref().is_some_and(|value| {
                !matches!(
                    value.to_ascii_lowercase().as_str(),
                    "udp" | "wechat-video" | "faketcp"
                )
            }) {
                return None;
            }
            let bandwidth = |key| option(&[key])?.map_or(Some(0), |value| parse_mbps(&value));
            let ports = option(&["ports"])?;
            let hop_interval_secs = option(&["hop-interval"])?
                .and_then(|v| v.trim_end_matches('s').parse::<u64>().ok());
            let fast_open = option(&["fast-open"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("fast-open"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            Some(OutboundConfig::Hysteria {
                name,
                server: node.address.clone(),
                port: node.port,
                auth,
                obfs: option(&["obfs"])?,
                protocol,
                ports,
                hop_interval_secs,
                fast_open,
                up_mbps: bandwidth("up")?,
                down_mbps: bandwidth("down")?,
                tls: build_tls(node),
                dialer_proxy,
            })
        }
        Protocol::Hysteria2 if transport.is_none() && !node.password.is_empty() => {
            let obfs = option(&["obfs"])?;
            let obfs_password = option(&["obfs-password", "obfsPassword"])?;
            if !matches!(obfs.as_deref(), None | Some("salamander"))
                || obfs.is_some() != obfs_password.is_some()
            {
                return None;
            }
            let ports = option(&["ports"])?;
            let hop_interval_secs = option(&["hop-interval"])?
                .and_then(|v| v.trim_end_matches('s').parse::<u64>().ok());
            let pin_sha256 = option(&["pinSHA256", "fingerprint"])?;
            let up_mbps = option(&["up", "upmbps"])?
                .and_then(|value| parse_mbps(&value))
                .unwrap_or(0);
            let down_mbps = option(&["down", "downmbps"])?
                .and_then(|value| parse_mbps(&value))
                .unwrap_or(0);
            let cwnd = option(&["cwnd"])?.and_then(|v| v.parse::<u32>().ok());
            Some(OutboundConfig::Hysteria2 {
                name,
                server: node.address.clone(),
                port: node.port,
                password: node.password.clone(),
                obfs,
                obfs_password,
                ports,
                hop_interval_secs,
                pin_sha256,
                up_mbps,
                down_mbps,
                cwnd,
                tls: build_tls(node),
                dialer_proxy,
            })
        }
        Protocol::Tuic if transport.is_none() && !node.password.is_empty() => {
            let token = option(&["token"])?
                .or_else(|| node.uuid.trim().is_empty().then(|| node.password.clone()));
            let uuid = if token.is_some() && node.uuid.trim().is_empty() {
                String::new()
            } else {
                uuid::Uuid::parse_str(&node.uuid).ok()?.to_string()
            };
            let congestion_control = option(&[
                "congestion-controller",
                "congestion_control",
                "congestion-control",
            ])?;
            if !matches!(
                congestion_control.as_deref(),
                None | Some("bbr" | "cubic" | "new_reno" | "new-reno" | "reno")
            ) {
                return None;
            }
            let udp_relay_mode = option(&["udp-relay-mode", "udp_relay_mode"])?;
            if !matches!(udp_relay_mode.as_deref(), None | Some("native" | "quic")) {
                return None;
            }
            let reduce_rtt = option(&["reduce-rtt", "reduce_rtt"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("reduce-rtt"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let disable_sni = option(&["disable-sni", "disable_sni"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("disable-sni"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let heartbeat_interval_ms =
                option(&["heartbeat-interval"])?.and_then(|v| v.parse::<u64>().ok());
            let max_open_streams =
                option(&["max-open-streams"])?.and_then(|v| v.parse::<u32>().ok());
            let max_udp_relay_packet_size =
                option(&["max-udp-relay-packet-size"])?.and_then(|v| v.parse::<u16>().ok());
            Some(OutboundConfig::Tuic {
                name,
                server: node.address.clone(),
                port: node.port,
                uuid,
                password: node.password.clone(),
                token,
                congestion_control,
                udp_relay_mode,
                reduce_rtt,
                disable_sni,
                heartbeat_interval_ms,
                max_open_streams,
                max_udp_relay_packet_size,
                tls: build_tls(node),
                dialer_proxy,
            })
        }
        Protocol::Anytls if transport.is_none() && !node.password.is_empty() => {
            let idle_session_check_interval_secs =
                option(&["idle-session-check-interval"])?.and_then(|v| v.parse::<u64>().ok());
            let idle_session_timeout_secs =
                option(&["idle-session-timeout"])?.and_then(|v| v.parse::<u64>().ok());
            let min_idle_session =
                option(&["min-idle-session"])?.and_then(|v| v.parse::<usize>().ok());
            let padding_scheme = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("padding-scheme"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Some(OutboundConfig::AnyTls {
                name,
                server: node.address.clone(),
                port: node.port,
                password: node.password.clone(),
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
                padding_scheme,
                tls: build_tls(node),
                dialer_proxy,
            })
        }
        Protocol::Wireguard if transport.is_none() && tls_mode != "tls" => {
            let private_key = option(&["private-key"])?.unwrap_or_else(|| node.password.clone());
            if private_key.is_empty()
                || (!node.password.is_empty() && node.password != private_key)
                || node.public_key.is_empty()
            {
                return None;
            }
            let mut ipv4_addr = None;
            let mut ipv6_addr = None;
            for key in ["ip", "ipv6"] {
                if let Some(address) = option(&[key])? {
                    let (ip, prefix) = address.split_once('/').unwrap_or((&address, ""));
                    let parsed = ip.parse::<IpAddr>().ok()?;
                    if (key == "ip") != parsed.is_ipv4() {
                        return None;
                    }
                    let normalized = if prefix.is_empty() {
                        if parsed.is_ipv4() {
                            format!("{ip}/32")
                        } else {
                            format!("{ip}/128")
                        }
                    } else {
                        address
                    };
                    if key == "ip" {
                        ipv4_addr = Some(normalized);
                    } else {
                        ipv6_addr = Some(normalized);
                    }
                }
            }
            let (local_address, local_ipv6) = match (ipv4_addr, ipv6_addr) {
                (Some(v4), Some(v6)) => (v4, Some(v6)),
                (Some(v4), None) => (v4, None),
                (None, Some(v6)) => (v6, None),
                (None, None) => return None,
            };
            let preshared_key = option(&["pre-shared-key"])?;
            let mtu = match option(&["mtu"])? {
                Some(value) => Some(value.parse::<u16>().ok()?),
                None => None,
            };
            let reserved = match option(&["reserved"])? {
                Some(value) => Some(parse_wintun_reserved(&value)?),
                None => None,
            };
            let keepalive_secs = option(&["keepalive"])?.and_then(|v| v.parse::<u16>().ok());
            let amnezia = extract_amnezia(node);
            let mut peers = extract_wireguard_peers(node);
            if peers.is_empty() {
                let allowed_ips = extract_wireguard_string_list(node, "allowed-ips");
                if !allowed_ips.is_empty() {
                    peers.push(icecore::WireGuardPeer {
                        server: node.address.clone(),
                        port: node.port,
                        public_key: node.public_key.clone(),
                        preshared_key: preshared_key.clone(),
                        allowed_ips,
                        reserved,
                    });
                }
            }
            let dns = extract_wireguard_string_list(node, "dns");
            let remote_dns_resolve =
                extract_wireguard_bool(node, "remote-dns-resolve").unwrap_or(true);
            Some(OutboundConfig::WireGuard {
                name,
                server: node.address.clone(),
                port: node.port,
                private_key,
                peer_public_key: node.public_key.clone(),
                preshared_key,
                local_address,
                local_ipv6,
                mtu,
                reserved,
                keepalive_secs,
                amnezia,
                peers,
                remote_dns_resolve,
                dns,
                dialer_proxy,
            })
        }
        Protocol::Shadowsocksr if transport.is_none() && tls_mode != "tls" => {
            if node.password.is_empty() {
                return None;
            }
            Some(OutboundConfig::ShadowsocksR {
                name,
                server: node.address.clone(),
                port: node.port,
                cipher: node.security.trim().to_ascii_lowercase(),
                password: node.password.clone(),
                protocol: option(&["protocol"])?.unwrap_or_default(),
                protocol_param: option(&["protocol-param"])?,
                obfs: option(&["obfs"])?.unwrap_or_default(),
                obfs_param: option(&["obfs-param"])?,
                dialer_proxy,
            })
        }
        Protocol::Mieru if transport.is_none() && tls_mode != "tls" => {
            let username = option(&["username"])?.unwrap_or_else(|| node.username.clone());
            let password = option(&["password"])?.unwrap_or_else(|| node.password.clone());
            let transport = option(&["transport"])?.unwrap_or_else(|| "TCP".into());
            let transport = transport.to_ascii_uppercase();
            if username.is_empty()
                || password.is_empty()
                || !matches!(transport.as_str(), "TCP" | "UDP")
            {
                return None;
            }
            let port_range = option(&["port-range"])?;
            if let Some(range) = port_range.as_deref() {
                let (first, last) = range.split_once('-')?;
                let first = first.parse::<u16>().ok()?;
                let last = last.parse::<u16>().ok()?;
                if first == 0 || last < first {
                    return None;
                }
            }
            let mtu = option(&["mtu"])?.and_then(|v| v.parse::<u16>().ok());
            Some(OutboundConfig::Mieru {
                name,
                server: node.address.clone(),
                port: if port_range.is_some() { 0 } else { node.port },
                port_range,
                transport,
                username,
                password,
                mtu,
                multiplexing: option(&["multiplexing"])?,
                handshake_mode: option(&["handshake-mode"])?,
                traffic_pattern: option(&["traffic-pattern"])?,
                dialer_proxy,
            })
        }
        Protocol::Sudoku if transport.is_none() && tls_mode != "tls" => {
            let key = option(&["key", "password"])?.unwrap_or_else(|| node.password.clone());
            if key.is_empty() {
                return None;
            }
            let padding = |key| {
                option(&[key])?.map_or(Some(None), |value| value.parse::<u8>().ok().map(Some))
            };
            let padding_min = padding("padding-min")?;
            let padding_max = padding("padding-max")?;
            if matches!((padding_min, padding_max), (Some(min), Some(max)) if min > max) {
                return None;
            }
            let custom_tables = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("custom-tables"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Some(OutboundConfig::Sudoku {
                name,
                server: node.address.clone(),
                port: node.port,
                key,
                aead_method: option(&["aead-method"])?.unwrap_or_default(),
                padding_min,
                padding_max,
                table_type: option(&["table-type"])?,
                http_mask_mode: option(&["http-mask-mode"])?,
                http_mask_path: option(&["http-mask-path"])?,
                custom_tables,
                dialer_proxy,
            })
        }
        Protocol::Ssh if transport.is_none() => {
            let user = option(&["user"])?.unwrap_or_else(|| node.username.clone());
            let password = (!node.password.is_empty()).then(|| node.password.clone());
            let private_key = option(&["private-key"])?;
            if user.is_empty() || (password.is_none() && private_key.is_none()) {
                return None;
            }
            let host_key = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("host-key"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| {
                    node.protocol_options
                        .get("host-key")
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default()
                });
            let host_key_algorithms = node
                .clash_config
                .as_ref()
                .and_then(|raw| raw.get("host-key-algorithms"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Some(OutboundConfig::Ssh {
                name,
                server: node.address.clone(),
                port: node.port,
                user,
                password,
                private_key,
                private_key_passphrase: option(&["private-key-passphrase"])?,
                host_key,
                host_key_algorithms,
                client_version: option(&["client-version"])?,
                dialer_proxy,
            })
        }
        Protocol::Masque if transport.is_none() => Some(OutboundConfig::Masque {
            name,
            server: node.address.clone(),
            port: node.port,
            mode: option(&["mode"])?,
            uri_template: option(&["uri-template"])?,
            private_key: option(&["private-key"])?
                .or_else(|| (!node.password.is_empty()).then(|| node.password.clone())),
            peer_public_key: (!node.public_key.is_empty()).then(|| node.public_key.clone()),
            local_address: option(&["ip"])?,
            local_ipv6: option(&["ipv6"])?,
            mtu: option(&["mtu"])?.and_then(|v| v.parse::<u16>().ok()),
            tls: build_tls(node),
            dialer_proxy,
        }),
        Protocol::Vless => {
            let flow_str = node.flow.trim();
            if !matches!(
                flow_str,
                "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ) || uuid::Uuid::parse_str(&node.uuid).is_err()
            {
                return None;
            }
            let flow = (!flow_str.is_empty()).then(|| flow_str.to_owned());
            if flow.is_some()
                && (transport.is_some() || !matches!(tls_mode.as_str(), "tls" | "reality"))
            {
                return None;
            }
            let encryption = {
                let raw = node.encryption.trim();
                (!raw.is_empty() && !raw.eq_ignore_ascii_case("none")).then(|| raw.to_owned())
            };
            let packet_encoding = option(&["packet-encoding", "packetEncoding"])?;
            let tls = if tls_mode == "reality" {
                if node.public_key.trim().is_empty() {
                    return None;
                }
                let mut cfg = build_tls(node);
                let reality_opts = node
                    .clash_config
                    .as_ref()
                    .and_then(|r| r.get("reality-opts"));
                let mldsa65_verify = option(&["mldsa65-verify", "pqv"])?.or_else(|| {
                    reality_opts
                        .and_then(|o| o.get("mldsa65-verify").or_else(|| o.get("pqv")))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned())
                });
                cfg.reality = Some(RealityConfig {
                    public_key: node.public_key.trim().to_owned(),
                    short_id: node.short_id.trim().to_owned(),
                    support_x25519_mlkem768: node.support_x25519_mlkem768,
                    mldsa65_verify,
                    spider_x: (!node.spider_x.trim().is_empty())
                        .then(|| node.spider_x.trim().to_owned()),
                });
                Some(cfg)
            } else if tls_mode == "tls" {
                Some(build_tls(node))
            } else {
                None
            };
            Some(OutboundConfig::Vless {
                name,
                server: node.address.clone(),
                port: node.port,
                uuid: node.uuid.clone(),
                flow,
                encryption,
                packet_encoding,
                tls,
                transport,
                smux,
                dialer_proxy,
            })
        }
        Protocol::Vmess => {
            if uuid::Uuid::parse_str(&node.uuid).is_err() {
                return None;
            }
            let security = if node.security.trim().is_empty() {
                "auto".into()
            } else {
                node.security.trim().to_ascii_lowercase()
            };
            if !matches!(
                security.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
            ) {
                return None;
            }
            let global_padding = option(&["global-padding"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("global-padding"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let authenticated_length = option(&["authenticated-length"])?
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                || node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("authenticated-length"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            let packet_encoding = option(&["packet-encoding", "packetEncoding"])?;
            Some(OutboundConfig::Vmess {
                name,
                server: node.address.clone(),
                port: node.port,
                uuid: node.uuid.clone(),
                alter_id: u16::try_from(node.alter_id).ok()?,
                security,
                global_padding,
                authenticated_length,
                packet_encoding,
                tls: (tls_mode == "tls").then(|| build_tls(node)),
                transport,
                smux,
                dialer_proxy,
            })
        }
        _ => None,
    }
}

fn extract_amnezia(node: &ServerProfile) -> Option<AmneziaWgConfig> {
    let raw = node
        .clash_config
        .as_ref()
        .and_then(|r| r.get("amnezia-wg-option"))
        .and_then(serde_json::Value::as_object);
    let get_u16 = |k: &str| -> Option<u16> {
        node.protocol_options
            .get(&format!("amnezia-{k}"))
            .and_then(|v| v.parse::<u16>().ok())
            .or_else(|| {
                raw.and_then(|m| m.get(k))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
            })
    };
    let get_u32 = |k: &str| -> Option<u32> {
        node.protocol_options
            .get(&format!("amnezia-{k}"))
            .and_then(|v| v.parse::<u32>().ok())
            .or_else(|| {
                raw.and_then(|m| m.get(k))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
            })
    };
    let cfg = AmneziaWgConfig {
        jc: get_u16("jc").unwrap_or(0),
        jmin: get_u16("jmin").unwrap_or(0),
        jmax: get_u16("jmax").unwrap_or(0),
        s1: get_u16("s1").unwrap_or(0),
        s2: get_u16("s2").unwrap_or(0),
        h1: get_u32("h1").unwrap_or(0),
        h2: get_u32("h2").unwrap_or(0),
        h3: get_u32("h3").unwrap_or(0),
        h4: get_u32("h4").unwrap_or(0),
    };
    (cfg != AmneziaWgConfig::default()).then_some(cfg)
}

fn extract_ss_plugin(
    node: &ServerProfile,
    option: &impl Fn(&[&str]) -> Option<Option<String>>,
) -> Option<(Option<String>, Option<String>)> {
    if let Some(raw_plugin) = option(&["plugin"])? {
        let raw_plugin = raw_plugin.trim();
        if raw_plugin.is_empty() {
            return Some((None, None));
        }
        if let Some((name, opts)) = raw_plugin.split_once(';') {
            return Some((Some(name.trim().to_owned()), Some(opts.trim().to_owned())));
        }
        let clash_opts = node
            .clash_config
            .as_ref()
            .and_then(|raw| raw.get("plugin-opts"))
            .and_then(serde_json::Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| match v {
                        serde_json::Value::String(s) => Some(format!("{k}={s}")),
                        serde_json::Value::Bool(true) => Some(k.clone()),
                        serde_json::Value::Bool(false) => Some(format!("{k}=false")),
                        serde_json::Value::Number(n) => Some(format!("{k}={n}")),
                        serde_json::Value::Object(_) => Some(format!("{k}={v}")),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(";")
            })
            .filter(|s| !s.is_empty());
        let proto_opts = node
            .protocol_options
            .get("plugin-opts")
            .filter(|s| !s.trim().is_empty())
            .cloned();
        let clash_str_opts = node
            .clash_config
            .as_ref()
            .and_then(|raw| raw.get("plugin-opts"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        let opts = proto_opts.or(clash_str_opts).or(clash_opts);
        return Some((Some(raw_plugin.to_owned()), opts));
    }
    Some((None, None))
}

fn extract_wireguard_peers(node: &ServerProfile) -> Vec<icecore::WireGuardPeer> {
    let Some(peers) = node
        .clash_config
        .as_ref()
        .and_then(|raw| raw.get("peers"))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    peers
        .iter()
        .filter_map(|entry| {
            let server = entry.get("server")?.as_str()?.trim().to_owned();
            let port = u16::try_from(entry.get("port")?.as_u64()?).ok()?;
            let public_key = entry.get("public-key")?.as_str()?.trim().to_owned();
            let preshared_key = entry
                .get("pre-shared-key")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let allowed_ips = entry
                .get("allowed-ips")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let reserved = entry.get("reserved").and_then(|v| {
                let arr = v.as_array()?;
                if arr.len() == 3 {
                    Some([
                        u8::try_from(arr[0].as_u64()?).ok()?,
                        u8::try_from(arr[1].as_u64()?).ok()?,
                        u8::try_from(arr[2].as_u64()?).ok()?,
                    ])
                } else {
                    None
                }
            });
            Some(icecore::WireGuardPeer {
                server,
                port,
                public_key,
                preshared_key,
                allowed_ips,
                reserved,
            })
        })
        .collect()
}

fn extract_wireguard_string_list(node: &ServerProfile, key: &str) -> Vec<String> {
    if let Some(raw) = node.protocol_options.get(key) {
        let trimmed = raw.trim();
        if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
            return items
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        return trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if let Some(arr) = node
        .clash_config
        .as_ref()
        .and_then(|raw| raw.get(key))
        .and_then(serde_json::Value::as_array)
    {
        return arr
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    Vec::new()
}

fn extract_wireguard_bool(node: &ServerProfile, key: &str) -> Option<bool> {
    if let Some(raw) = node.protocol_options.get(key) {
        return match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        };
    }
    node.clash_config
        .as_ref()
        .and_then(|raw| raw.get(key))
        .and_then(serde_json::Value::as_bool)
}

fn parse_mbps(value: &str) -> Option<u32> {
    let value = value.trim().to_ascii_lowercase();
    value
        .strip_suffix("mbps")
        .unwrap_or(&value)
        .trim()
        .parse()
        .ok()
}

/// Compile an IceDesk `Snapshot` into a native `icecore::CoreConfig` when the active node,
/// inbound settings, and routing rules are covered by `icecore`.
pub fn compile_native_config(snapshot: &Snapshot) -> Option<CoreConfig> {
    compile_native_runtime(snapshot).map(|(config, _)| config)
}

/// Compile an IceDesk `Snapshot` into a native `icecore::CoreConfig` plus an outbound-name ->
/// server-id ownership map for accurate per-node traffic attribution.
pub fn compile_native_runtime(
    snapshot: &Snapshot,
) -> Option<(CoreConfig, super::config_builder::ProxyOwners)> {
    compile_native_runtime_with_intercept(snapshot, false)
}

/// Compile an IceDesk `Snapshot` into a native `icecore::CoreConfig`, optionally engaging
/// transparent App-Lock-only Wintun interception even when global TUN mode is turned off.
pub fn compile_native_runtime_with_intercept(
    snapshot: &Snapshot,
    allow_transparent_app_lock: bool,
) -> Option<(CoreConfig, super::config_builder::ProxyOwners)> {
    use crate::models::CoreEngineMode;
    if snapshot.desktop_settings.core_engine_mode == CoreEngineMode::Mihomo {
        return None;
    }
    attach_tun(
        snapshot,
        compile_native_runtime_without_tun(snapshot)?,
        allow_transparent_app_lock,
    )
}

type RuntimeConfig = (CoreConfig, super::config_builder::ProxyOwners);
static SET_DIR: std::sync::OnceLock<std::sync::RwLock<PathBuf>> = std::sync::OnceLock::new();
pub fn set_rule_sets_dir(dir: PathBuf) {
    *SET_DIR
        .get_or_init(Default::default)
        .write()
        .unwrap_or_else(|e| e.into_inner()) = dir;
}

pub fn needs_mihomo_bridge(snapshot: &Snapshot) -> Option<String> {
    let server = selected_server(snapshot)?;
    if uses_raw_clash_yaml(snapshot)
        || compile_native_runtime_for_server(snapshot, server).is_none()
    {
        Some(explain_native_fallback(snapshot))
    } else {
        None
    }
}
fn bridge(port: u16, auth: Option<(String, String)>) -> Option<OutboundConfig> {
    let (username, password) = match auth {
        Some((u, p)) if !u.is_empty() && !p.is_empty() => (Some(u), Some(p)),
        _ => (None, None),
    };
    (port != 0).then(|| OutboundConfig::Socks5 {
        name: "PROXY".into(),
        server: "127.0.0.1".into(),
        port,
        username,
        password,
        version: 5,
        tls: None,
        dialer_proxy: None,
    })
}
pub fn compile_hybrid_bridge_runtime(
    snapshot: &Snapshot,
    bridge_socks_port: u16,
    allow_transparent_app_lock: bool,
) -> Option<RuntimeConfig> {
    let runtime = compile_runtime(
        snapshot,
        selected_server(snapshot)?,
        Some(bridge_socks_port),
    )?;
    attach_tun(snapshot, runtime, allow_transparent_app_lock)
}
pub fn compile_mihomo_applock_companion(
    snapshot: &Snapshot,
    mihomo_socks_port: u16,
) -> Option<RuntimeConfig> {
    compile_guard(snapshot, Some(mihomo_socks_port))
}
fn attach_tun(
    snapshot: &Snapshot,
    (mut config, owners): RuntimeConfig,
    allow_transparent_app_lock: bool,
) -> Option<RuntimeConfig> {
    let app = &snapshot.app_settings;
    let global_tun = snapshot.desktop_settings.tun_enabled;
    let has_active_locks = super::config_builder::has_active_app_locks(&snapshot.desktop_settings);
    let transparent_only = !global_tun && allow_transparent_app_lock && has_active_locks;
    let enabled = global_tun || transparent_only;
    if enabled {
        config.outbound_interface_index = crate::platform::direct_outbound_interface_index();
    }
    config.tun = Some(TunConfig {
        enabled,
        name: "IceDesk".into(),
        mtu: Some(app.tun_mtu.clamp(1280, 9000)),
        ipv4: Some("10.255.255.1/30".into()),
        ipv6_enabled: app.ipv6_enabled,
        wintun_path: wintun_override_path().map(|path| path.to_string_lossy().into_owned()),
        auto_route: snapshot.desktop_settings.tun_auto_route,
        dns_hijack: true,
        override_destination: true,
        app_lock_only: transparent_only,
        ..TunConfig::default()
    });
    Some((config, owners))
}

/// Compile a standalone Proxifier-style native `icecore::CoreConfig` when global proxy mode is
/// stopped: binds no local proxy ports, leaves all unmatched traffic `DIRECT`, and enforces
/// App Lock rules (specific node/group, active proxy, direct, or block) via transparent Wintun.
pub fn compile_native_app_lock_standalone(
    snapshot: &Snapshot,
) -> Option<(CoreConfig, super::config_builder::ProxyOwners)> {
    compile_guard(snapshot, None)
}
fn compile_guard(snapshot: &Snapshot, port: Option<u16>) -> Option<RuntimeConfig> {
    let desktop = &snapshot.desktop_settings;
    let app = &snapshot.app_settings;
    if !desktop.tun_auto_route || !super::config_builder::has_active_app_locks(desktop) {
        return None;
    }
    let mut compiler = OutboundCompiler::new(&snapshot.store);
    if let Some(port) = port {
        let auth = (!app.socks_username.is_empty() && !app.socks_password.is_empty())
            .then(|| (app.socks_username.clone(), app.socks_password.clone()));
        compiler.outbounds.push(bridge(port, auth)?);
    } else if let Some(server) = selected_server(snapshot) {
        let _ = compiler.node_with_hops(server, compiler.hops(server), "PROXY".into());
    }
    let app_lock = compile_native_app_lock(snapshot, &mut compiler)?;
    let needs_proxy = app_lock.as_ref().is_some_and(|policy| {
        policy.enabled && policy.rules.iter().any(|rule| {
            rule.enabled && matches!(&rule.action, CoreAppLockAction::ProxyOnly { outbound } if outbound == "PROXY")
        })
    });
    if needs_proxy
        && !compiler
            .outbounds
            .iter()
            .any(|outbound| outbound.name() == "PROXY")
    {
        return None;
    }
    let dns = build_native_dns(snapshot, &compiler.outbounds)?;
    icecore::DnsResolver::from_config(Some(&dns)).ok()?;
    icecore::Router::new(CoreMode::Direct, "PROXY".into(), &[]).ok()?;
    icecore::OutboundRegistry::from_configs(&compiler.outbounds).ok()?;
    Some((
        CoreConfig {
            mode: CoreMode::Direct,
            inbound: InboundConfig {
                listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
                mixed_port: None,
                socks_port: None,
                http_port: None,
                auth: None,
                max_connections: Some(2048),
                override_destination: true,
                socks_udp: app.socks_udp,
            },
            default_proxy: "PROXY".into(),
            outbounds: compiler.outbounds,
            rules: Vec::new(),
            rule_sets: Default::default(),
            dns: Some(dns),
            tun: Some(TunConfig {
                enabled: true,
                name: "IceDesk".into(),
                mtu: Some(app.tun_mtu.clamp(1280, 9000)),
                ipv4: Some("10.255.255.1/30".into()),
                ipv6_enabled: app.ipv6_enabled,
                wintun_path: wintun_override_path().map(|path| path.to_string_lossy().into_owned()),
                auto_route: desktop.tun_auto_route,
                dns_hijack: true,
                override_destination: true,
                app_lock_only: true,
                ..TunConfig::default()
            }),
            outbound_interface_index: crate::platform::direct_outbound_interface_index(),
            app_lock,
            find_process: true,
        },
        compiler.owners,
    ))
}

pub(super) fn wintun_override_path() -> Option<PathBuf> {
    std::env::var_os("ICEDESK_WINTUN_PATH").map(PathBuf::from)
}

fn parse_wintun_reserved(value: &str) -> Option<[u8; 3]> {
    serde_json::from_str(value).ok().or_else(|| {
        value
            .split(',')
            .map(str::trim)
            .map(str::parse::<u8>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?
            .try_into()
            .ok()
    })
}

pub fn compile_native_config_without_tun(snapshot: &Snapshot) -> Option<CoreConfig> {
    compile_native_runtime_without_tun(snapshot).map(|(config, _)| config)
}

pub fn compile_native_runtime_without_tun(
    snapshot: &Snapshot,
) -> Option<(CoreConfig, super::config_builder::ProxyOwners)> {
    compile_native_runtime_for_server(snapshot, selected_server(snapshot)?)
}

fn selected_server(snapshot: &Snapshot) -> Option<&ServerProfile> {
    let selected_id = snapshot.store.selected_id.as_deref()?;
    snapshot
        .store
        .servers
        .iter()
        .find(|node| node.id == selected_id)
}

pub(super) fn uses_raw_clash_yaml(snapshot: &Snapshot) -> bool {
    (snapshot.desktop_settings.custom_dns_yaml_enabled && dns_override(snapshot).is_none())
        || snapshot.desktop_settings.config_override_yaml_enabled
        || selected_server(snapshot).is_some_and(|node| node.custom_raw_yaml.is_some())
}

pub fn native_mode(mode: RoutingMode) -> CoreMode {
    match mode {
        RoutingMode::Rule => CoreMode::Rule,
        RoutingMode::Global => CoreMode::Global,
        RoutingMode::Direct => CoreMode::Direct,
    }
}

pub fn explain_native_fallback(snapshot: &Snapshot) -> String {
    let app = &snapshot.app_settings;
    let desktop = &snapshot.desktop_settings;
    if desktop.custom_dns_yaml_enabled && dns_override(snapshot).is_none() {
        return "unsupported DNS YAML".into();
    }
    if desktop.config_override_yaml_enabled {
        return "raw Clash config override YAML is enabled".into();
    }
    let Some(server) = selected_server(snapshot) else {
        return "no active server selected".into();
    };
    if server.custom_raw_yaml.is_some() {
        return format!("node {:?} uses custom raw Clash YAML", server.name);
    }
    if !desktop.mixed_port_enabled
        && app.socks_enabled
        && app.http_enabled
        && app.socks_port != 0
        && app.socks_port == app.http_port
    {
        return "SOCKS and HTTP listeners use the same port with mixed mode disabled".into();
    }
    if desktop
        .dns_hosts
        .values()
        .any(|ip| ip.trim().parse::<IpAddr>().is_err())
    {
        return "DNS hosts contains an invalid IP address".into();
    }
    if app.allow_lan
        && (app.socks_username.trim().is_empty()
            || app.socks_password.trim().is_empty()
            || app.socks_username.contains(':')
            || !(app.socks_enabled || app.http_enabled))
    {
        return "LAN listener requires valid username/password and an active port".into();
    }
    let mut compiler = OutboundCompiler::new(&snapshot.store);
    if compiler
        .node_with_hops(server, compiler.hops(server), "PROXY".into())
        .is_none()
    {
        if let Some(detail) = clash_profile_unsupported_reason(server) {
            return format!("node {:?} ({:?}): {detail}", server.name, server.protocol);
        }
        return format!(
            "node {:?} ({:?}) or its hop/group members use unsupported options or invalid references",
            server.name, server.protocol
        );
    }
    "configuration contains options not supported by IceCore native compiler".into()
}

pub fn compile_native_config_for_server(
    snapshot: &Snapshot,
    server: &ServerProfile,
) -> Option<CoreConfig> {
    compile_native_runtime_for_server(snapshot, server).map(|(config, _)| config)
}

pub fn compile_native_runtime_for_server(
    snapshot: &Snapshot,
    server: &ServerProfile,
) -> Option<(CoreConfig, super::config_builder::ProxyOwners)> {
    compile_runtime(snapshot, server, None)
}
fn compile_runtime(
    snapshot: &Snapshot,
    server: &ServerProfile,
    port: Option<u16>,
) -> Option<RuntimeConfig> {
    let desktop = &snapshot.desktop_settings;
    let app = &snapshot.app_settings;
    let mut compiler = OutboundCompiler::new(&snapshot.store);
    if let Some(port) = port {
        compiler.outbounds.push(bridge(port, None)?);
    } else {
        if desktop.config_override_yaml_enabled
            || (desktop.custom_dns_yaml_enabled && dns_override(snapshot).is_none())
        {
            return None;
        }
        compiler.node_with_hops(server, compiler.hops(server), "PROXY".into())?;
    }
    let listen = if snapshot.app_settings.allow_lan {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let auth = if !snapshot.app_settings.socks_username.is_empty()
        && !snapshot.app_settings.socks_password.is_empty()
    {
        Some(InboundAuth {
            username: snapshot.app_settings.socks_username.clone(),
            password: snapshot.app_settings.socks_password.clone(),
        })
    } else {
        None
    };
    if app.allow_lan
        && (app.socks_username.trim().is_empty()
            || app.socks_password.trim().is_empty()
            || app.socks_username.contains(':')
            || !(app.socks_enabled || app.http_enabled))
    {
        return None;
    }

    let (mixed_port, socks_port, http_port) = if desktop.mixed_port_enabled {
        let port = ((app.socks_enabled || app.http_enabled) && app.socks_port != 0)
            .then_some(app.socks_port);
        (port, None, None)
    } else {
        let socks = (app.socks_enabled && app.socks_port != 0).then_some(app.socks_port);
        let http = (app.http_enabled && app.http_port != 0).then_some(app.http_port);
        (None, socks, http)
    };
    if socks_port.is_some() && socks_port == http_port {
        return None;
    }

    let profile = snapshot
        .desktop_settings
        .routing_profiles
        .iter()
        .find(|p| p.id == snapshot.desktop_settings.active_routing_profile_id);

    let mode = native_mode(profile.map_or(app.routing_mode, |profile| profile.mode));

    // Keep these in the compiled table even in GLOBAL for hot mode changes.
    let mut rules = Vec::new();
    for domain in ["msftconnecttest.com", "msftncsi.com"] {
        rules.push(RuleConfig {
            kind: RuleKind::DomainSuffix,
            value: domain.into(),
            target: "DIRECT".into(),
        });
    }
    for rule in profile.map_or(&app.routing_rules, |profile| &profile.rules) {
        if !rule.enabled {
            continue;
        }
        let target = match rule
            .outbound_target_id
            .as_deref()
            .and_then(|target| target.split_once(':'))
        {
            Some((kind @ ("node" | "group"), id)) => compiler.rule_target(kind, id)?,
            _ => match rule.action {
                RouteAction::Proxy => "PROXY",
                RouteAction::Direct => "DIRECT",
                RouteAction::Block => "REJECT",
            }
            .to_owned(),
        };

        let mut groups: Vec<Vec<(RuleKind, String)>> = Vec::new();
        if !rule.protocols.is_empty() {
            groups.push(
                rule.protocols
                    .iter()
                    .map(|v| (RuleKind::Protocol, v.trim().to_owned()))
                    .collect(),
            );
        }
        if let Some(names) = &rule.process_names {
            let procs: Vec<_> = names
                .iter()
                .map(|n| n.trim())
                .filter(|n| !n.is_empty())
                .map(|p| {
                    let kind = if p.contains(['\\', '/']) {
                        RuleKind::ProcessPath
                    } else {
                        RuleKind::ProcessName
                    };
                    (kind, p.to_owned())
                })
                .collect();
            if !procs.is_empty() {
                groups.push(procs);
            }
        }
        if !rule.domains.is_empty() {
            let mut doms = Vec::with_capacity(rule.domains.len());
            for domain in &rule.domains {
                if domain.contains(['\r', '\n']) {
                    return None;
                }
                if let Some(re) = domain.strip_prefix("regexp:") {
                    doms.push((RuleKind::DomainRegex, re.to_owned()));
                } else if domain.contains(['@', ',']) {
                    return None;
                } else if let Some(tag) = domain.strip_prefix("geosite:") {
                    doms.push((RuleKind::GeoSite, tag.to_owned()));
                } else if let Some(exact) = domain.strip_prefix("full:") {
                    doms.push((RuleKind::Domain, exact.to_owned()));
                } else if let Some(kw) = domain.strip_prefix("keyword:") {
                    doms.push((RuleKind::DomainKeyword, kw.to_owned()));
                } else {
                    let suffix = domain.strip_prefix("domain:").unwrap_or(domain);
                    doms.push((RuleKind::DomainSuffix, suffix.to_owned()));
                }
            }
            groups.push(doms);
        }
        if !rule.ips.is_empty() {
            let mut ips = Vec::with_capacity(rule.ips.len());
            for ip in &rule.ips {
                if let Some(tag) = ip.strip_prefix("geoip:") {
                    ips.push((RuleKind::GeoIp, tag.to_owned()));
                } else {
                    ips.push((RuleKind::IpCidr, ip.clone()));
                }
            }
            groups.push(ips);
        }
        if !rule.source.is_empty() {
            let mut srcs = Vec::with_capacity(rule.source.len());
            for source in &rule.source {
                if source.starts_with("geoip:") {
                    return None;
                }
                srcs.push((RuleKind::SrcIpCidr, source.clone()));
            }
            groups.push(srcs);
        }
        let src_ports: Vec<_> = rule
            .source_port
            .split([',', '/'])
            .map(str::trim)
            .filter(|port| !port.is_empty())
            .map(|port| (RuleKind::SrcPort, port.to_owned()))
            .collect();
        if !src_ports.is_empty() {
            groups.push(src_ports);
        }
        let ports: Vec<_> = rule
            .port
            .split([',', '/'])
            .map(str::trim)
            .filter(|port| !port.is_empty())
            .map(|port| (RuleKind::DstPort, port.to_owned()))
            .collect();
        if !ports.is_empty() {
            groups.push(ports);
        }
        match rule.network {
            RouteNetwork::Tcp => groups.push(vec![(RuleKind::Network, "tcp".into())]),
            RouteNetwork::Udp => groups.push(vec![(RuleKind::Network, "udp".into())]),
            RouteNetwork::TcpUdp | RouteNetwork::Any => {}
        }

        match groups.len() {
            0 => {
                if rule.network == RouteNetwork::TcpUdp {
                    rules.push(RuleConfig {
                        kind: RuleKind::Match,
                        value: String::new(),
                        target: target.clone(),
                    });
                }
            }
            1 => {
                for (kind, value) in groups.pop().unwrap() {
                    rules.push(RuleConfig {
                        kind,
                        value,
                        target: target.clone(),
                    });
                }
            }
            _ => {
                let total = groups
                    .iter()
                    .try_fold(1usize, |acc, g| acc.checked_mul(g.len()))?;
                if total > 512 {
                    return None;
                }
                let mut combos: Vec<Vec<(RuleKind, String)>> =
                    vec![Vec::with_capacity(groups.len())];
                for group in groups {
                    let mut next = Vec::with_capacity(combos.len() * group.len());
                    for prefix in &combos {
                        for item in &group {
                            let mut combined = prefix.clone();
                            combined.push(item.clone());
                            next.push(combined);
                        }
                    }
                    combos = next;
                }
                for combo in combos {
                    let value = combo
                        .into_iter()
                        .map(|(k, v)| format!("{}={v}", rule_kind_name(k)))
                        .collect::<Vec<_>>()
                        .join("\n");
                    rules.push(RuleConfig {
                        kind: RuleKind::And,
                        value,
                        target: target.clone(),
                    });
                }
            }
        }
    }
    let rule_sets: std::collections::BTreeMap<_, _> = SET_DIR
        .get()
        .and_then(|lock| lock.read().ok())
        .map(|dir| crate::services::rule_sets::load_cached_rule_sets(&dir, &app.remote_rule_sets))
        .unwrap_or_default()
        .into_iter()
        .collect();
    for set in app
        .remote_rule_sets
        .iter()
        .filter(|s| s.enabled && rule_sets.contains_key(&s.id))
    {
        rules.push(RuleConfig {
            kind: RuleKind::RuleSet,
            value: set.id.clone(),
            target: match set.action {
                RouteAction::Proxy => "PROXY",
                RouteAction::Direct => "DIRECT",
                RouteAction::Block => "REJECT",
            }
            .into(),
        });
    }
    if profile.is_some_and(|profile| profile.id == "blocklist") {
        rules.push(RuleConfig {
            kind: RuleKind::Match,
            value: String::new(),
            target: "DIRECT".into(),
        });
    }

    let app_lock = compile_native_app_lock(snapshot, &mut compiler)?;
    let dns = build_native_dns(snapshot, &compiler.outbounds)?;
    let has_active_app_lock = app_lock
        .as_ref()
        .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));
    let find_process = desktop.find_process_mode != FindProcessMode::Off || has_active_app_lock;

    icecore::DnsResolver::from_config(Some(&dns)).ok()?;
    icecore::Router::with_rule_sets(mode, "PROXY".into(), &rules, &rule_sets).ok()?;

    // A supported configuration must also be constructible by the current data plane.
    icecore::OutboundRegistry::from_configs(&compiler.outbounds).ok()?;

    Some((
        CoreConfig {
            mode,
            inbound: InboundConfig {
                listen,
                mixed_port,
                socks_port,
                http_port,
                auth,
                max_connections: Some(2048),
                override_destination: true,
                socks_udp: app.socks_udp,
            },
            default_proxy: "PROXY".into(),
            outbounds: compiler.outbounds,
            rules,
            rule_sets,
            dns: Some(dns),
            tun: None,
            outbound_interface_index: None,
            app_lock,
            find_process,
        },
        compiler.owners,
    ))
}

fn collect_proxy_server_domains(outbounds: &[OutboundConfig]) -> Vec<String> {
    let mut domains = Vec::new();
    let mut push_domain = |raw: &str| {
        let host = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !host.is_empty()
            && host.parse::<IpAddr>().is_err()
            && !domains.iter().any(|existing| existing == &host)
        {
            domains.push(host);
        }
    };
    for outbound in outbounds {
        match outbound {
            OutboundConfig::Socks5 { server, .. }
            | OutboundConfig::Http { server, .. }
            | OutboundConfig::Shadowsocks { server, .. }
            | OutboundConfig::ShadowTls { server, .. }
            | OutboundConfig::Snell { server, .. }
            | OutboundConfig::Trojan { server, .. }
            | OutboundConfig::Vless { server, .. }
            | OutboundConfig::Vmess { server, .. }
            | OutboundConfig::Hysteria2 { server, .. }
            | OutboundConfig::Tuic { server, .. }
            | OutboundConfig::AnyTls { server, .. }
            | OutboundConfig::ShadowsocksR { server, .. }
            | OutboundConfig::Hysteria { server, .. }
            | OutboundConfig::Mieru { server, .. }
            | OutboundConfig::Sudoku { server, .. }
            | OutboundConfig::Ssh { server, .. }
            | OutboundConfig::Masque { server, .. } => push_domain(server),
            OutboundConfig::WireGuard { server, peers, .. } => {
                push_domain(server);
                for peer in peers {
                    push_domain(&peer.server);
                }
            }
            OutboundConfig::Direct { .. }
            | OutboundConfig::Reject { .. }
            | OutboundConfig::LoadBalance { .. }
            | OutboundConfig::Selector { .. }
            | OutboundConfig::UrlTest { .. }
            | OutboundConfig::Fallback { .. } => {}
        }
    }
    domains
}

fn tag_dns_outbound(server: &str, outbound: Option<&str>) -> String {
    let trimmed = server.trim();
    if trimmed.is_empty() || trimmed.contains('#') {
        return trimmed.to_owned();
    }
    match outbound {
        Some(tag) => format!("{trimmed}#{tag}"),
        None => trimmed.to_owned(),
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct DnsOverride {
    nameserver: Option<Vec<String>>,
    fallback: Option<Vec<String>>,
    fake_ip_filter: Option<Vec<String>>,
    nameserver_policy: Option<std::collections::BTreeMap<String, serde_json::Value>>,
    enhanced_mode: Option<String>,
    fake_ip_range: Option<String>,
    enable: Option<bool>,
}
fn dns_override(snapshot: &Snapshot) -> Option<DnsConfig> {
    let raw: serde_json::Value =
        serde_yaml_ng::from_str(&snapshot.desktop_settings.custom_dns_yaml).ok()?;
    let value = if raw.as_object()?.len() == 1 {
        raw.get("dns").unwrap_or(&raw)
    } else {
        &raw
    };
    if value.as_object()?.is_empty() {
        return None;
    }
    let d: DnsOverride = serde_json::from_value(value.clone()).ok()?;
    if d.enable == Some(false) {
        return None;
    }
    let mut cfg = DnsConfig {
        nameservers: d.nameserver.unwrap_or_default(),
        fallback: d.fallback.unwrap_or_default(),
        fake_ip_filter: d.fake_ip_filter.unwrap_or_default(),
        fake_ip_cidr: d.fake_ip_range,
        ..Default::default()
    };
    cfg.fake_ip = match d.enhanced_mode.as_deref() {
        Some("fake-ip") => true,
        Some("redir-host") => false,
        None => snapshot.app_settings.fake_dns,
        _ => return None,
    };
    for (k, v) in d.nameserver_policy.unwrap_or_default() {
        cfg.nameserver_policy.insert(
            k,
            if let Some(v) = v.as_str() {
                vec![v.into()]
            } else {
                serde_json::from_value(v).ok()?
            },
        );
    }
    Some(cfg)
}
fn build_native_dns(snapshot: &Snapshot, outbounds: &[OutboundConfig]) -> Option<DnsConfig> {
    let desktop = &snapshot.desktop_settings;
    let app = &snapshot.app_settings;
    let mut hosts = BTreeMap::new();
    for (host, value) in &desktop.dns_hosts {
        let host = host.trim().to_ascii_lowercase();
        let ip = value.trim().parse::<IpAddr>().ok()?;
        if !host.is_empty() {
            hosts.insert(host, ip);
        }
    }
    let domestic_dns = app.domestic_dns.trim();
    let remote_dns = app.remote_dns.trim();
    let proxy_server_dns = desktop.proxy_server_dns.trim();
    let has_proxy_outbound = outbounds.iter().any(|o| o.name() == "PROXY");
    let use_proxy_dns =
        app.dns_proxy_enabled && has_proxy_outbound && app.routing_mode != RoutingMode::Direct;
    let proxy_tag = use_proxy_dns.then_some("PROXY");

    let direct_bootstrap: Vec<String> = [proxy_server_dns, domestic_dns]
        .into_iter()
        .filter(|server| !server.is_empty())
        .map(str::to_owned)
        .collect();

    let mut nameserver_policy = BTreeMap::new();
    if !direct_bootstrap.is_empty() {
        // Resolve every proxy server hostname directly so dialing PROXY never loops on #PROXY DNS.
        for domain in collect_proxy_server_domains(outbounds) {
            nameserver_policy.insert(domain, direct_bootstrap.clone());
        }
    }
    if !domestic_dns.is_empty() {
        let cn_servers = vec![domestic_dns.to_owned()];
        nameserver_policy.insert("geosite:cn".into(), cn_servers.clone());
        nameserver_policy.insert("+.cn".into(), cn_servers.clone());
        nameserver_policy.insert("*.lan".into(), cn_servers.clone());
        nameserver_policy.insert("*.local".into(), cn_servers.clone());
        nameserver_policy.insert("+.msftconnecttest.com".into(), cn_servers.clone());
        nameserver_policy.insert("+.msftncsi.com".into(), cn_servers);
    }

    // Default nameservers handle all non-CN domains (both Redir-Host queries and Fake-IP
    // routing lookups). Never put domestic_dns here when remote_dns is configured, or every
    // foreign domain will leak to domestic/ISP DNS first.
    let mut nameservers: Vec<String> = Vec::new();
    if !remote_dns.is_empty() {
        nameservers.push(tag_dns_outbound(remote_dns, proxy_tag));
    }
    for server in &app.dns_servers {
        let server = server.trim();
        if server.is_empty()
            || server.eq_ignore_ascii_case(domestic_dns)
            || server.eq_ignore_ascii_case(proxy_server_dns)
        {
            continue;
        }
        let tagged = tag_dns_outbound(server, proxy_tag);
        if !nameservers.contains(&tagged) {
            nameservers.push(tagged);
        }
    }
    if nameservers.is_empty() {
        for server in [domestic_dns, proxy_server_dns] {
            if !server.is_empty() && !nameservers.iter().any(|s| s == server) {
                nameservers.push(server.to_owned());
            }
        }
    }

    let mut extra_fake_ip_filter: Vec<String> = Vec::new();
    let active_rules = desktop
        .routing_profiles
        .iter()
        .find(|profile| profile.id == desktop.active_routing_profile_id)
        .map_or(app.routing_rules.as_slice(), |profile| profile.rules.as_slice());
    for rule in active_rules.iter().filter(|rule| {
        rule.enabled && rule.action == RouteAction::Direct && rule.outbound_target_id.is_none()
    }) {
        for raw_domain in &rule.domains {
            let trimmed = raw_domain.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let (pattern, exact) = match trimmed.split_once(':') {
                Some(("full", value)) => {
                    let v = value.trim().trim_end_matches('.');
                    if v.is_empty() {
                        continue;
                    }
                    (v.to_ascii_lowercase(), true)
                }
                Some(("domain", value)) => {
                    let v = value.trim().trim_end_matches('.');
                    if v.is_empty() {
                        continue;
                    }
                    (format!("+.{}", v.to_ascii_lowercase()), false)
                }
                Some(_) => continue,
                None => (format!("+.{}", trimmed.to_ascii_lowercase()), false),
            };
            if !exact && !extra_fake_ip_filter.contains(&pattern) {
                extra_fake_ip_filter.push(pattern.clone());
            } else if exact && !extra_fake_ip_filter.contains(&pattern) {
                extra_fake_ip_filter.push(pattern.clone());
            }
            if !domestic_dns.is_empty() {
                nameserver_policy
                    .entry(pattern)
                    .or_insert_with(|| vec![domestic_dns.to_owned()]);
            }
        }
    }

    let fake_ip_v6_cidr = (app.fake_dns && app.ipv6_enabled).then(|| {
        let configured = desktop.fake_ip_range6.trim();
        if configured.is_empty() {
            "fc00::/18".to_owned()
        } else {
            configured.to_owned()
        }
    });
    let mut custom_filters = desktop.fake_ip_filter.clone();
    custom_filters.extend(extra_fake_ip_filter);
    let mut base = DnsConfig {
        nameservers,
        nameserver_policy,
        fallback: Vec::new(),
        fallback_filter_geoip: None,
        fallback_filter_domains: Vec::new(),
        fake_ip: app.fake_dns,
        fake_ip_cidr: app.fake_dns.then(|| desktop.fake_ip_range.clone()),
        fake_ip_v6_cidr,
        hosts,
        fake_ip_filter: merged_fake_ip_filter(&custom_filters),
    };
    if desktop.custom_dns_yaml_enabled {
        if let Some(d) = dns_override(snapshot) {
            if !d.nameservers.is_empty() {
                base.nameservers = d.nameservers;
            }
            base.nameserver_policy.extend(d.nameserver_policy);
            base.fallback = d.fallback;
            base.fake_ip = d.fake_ip;
            base.fake_ip_cidr = d.fake_ip_cidr.or(base.fake_ip_cidr);
            base.fake_ip_filter.extend(d.fake_ip_filter);
        }
    }
    Some(base)
}

fn compile_native_app_lock(
    snapshot: &Snapshot,
    compiler: &mut OutboundCompiler<'_>,
) -> Option<Option<CoreAppLockConfig>> {
    let desktop = &snapshot.desktop_settings;
    if desktop.app_locks.is_empty()
        && !desktop.app_lock_strict_unknown
        && desktop.app_lock_close_connections
    {
        return Some(None);
    }
    let mut rules = Vec::with_capacity(desktop.app_locks.len());
    for lock in &desktop.app_locks {
        let target = lock.target.trim();
        if target.is_empty() {
            continue;
        }
        let matcher = match lock.match_kind {
            AppLockMatchKind::ProcessPath => CoreAppMatcher::ProcessPath(target.to_owned()),
            AppLockMatchKind::ProcessDir => CoreAppMatcher::ProcessDir(target.to_owned()),
            AppLockMatchKind::ProcessName => CoreAppMatcher::ProcessName(target.to_owned()),
        };
        let action = match lock.action {
            AppLockAction::Direct => CoreAppLockAction::DirectOnly,
            AppLockAction::Block => CoreAppLockAction::Block,
            AppLockAction::Proxy => {
                let outbound = match lock
                    .outbound_target_id
                    .as_deref()
                    .and_then(|t| t.split_once(':'))
                {
                    Some((kind @ ("node" | "group"), id)) => {
                        if lock.enabled && desktop.app_locks_enabled {
                            compiler.rule_target(kind, id)?
                        } else {
                            "PROXY".to_owned()
                        }
                    }
                    _ => "PROXY".to_owned(),
                };
                CoreAppLockAction::ProxyOnly { outbound }
            }
        };
        rules.push(CoreAppLockRule {
            id: lock.id.clone(),
            enabled: lock.enabled,
            matcher,
            action,
            include_children: lock.include_children,
        });
    }
    Some(Some(CoreAppLockConfig {
        enabled: desktop.app_locks_enabled,
        rules,
        close_connections: desktop.app_lock_close_connections,
        strict_unknown_process: desktop.app_lock_strict_unknown,
        bypass_lan: desktop.app_lock_bypass_lan,
    }))
}

/// Compile an `AppLockConfig` suitable for lock-free hot update (`IceCoreEngine::update_app_locks`)
/// without rebuilding outbounds or restarting Wintun. Returns `None` if any active rule binds a
/// custom node/group outbound that requires a full config reload.
pub fn compile_hot_native_app_lock(snapshot: &Snapshot) -> Option<Option<CoreAppLockConfig>> {
    let desktop = &snapshot.desktop_settings;
    if desktop.app_locks_enabled
        && desktop.app_locks.iter().any(|lock| {
            lock.enabled && lock.action == AppLockAction::Proxy && lock.outbound_target_id.is_some()
        })
    {
        return None;
    }
    if desktop.app_locks.is_empty()
        && !desktop.app_lock_strict_unknown
        && desktop.app_lock_close_connections
    {
        return Some(None);
    }
    let rules = desktop
        .app_locks
        .iter()
        .filter(|lock| !lock.target.trim().is_empty())
        .map(|lock| {
            let target = lock.target.trim().to_owned();
            let matcher = match lock.match_kind {
                AppLockMatchKind::ProcessPath => CoreAppMatcher::ProcessPath(target),
                AppLockMatchKind::ProcessDir => CoreAppMatcher::ProcessDir(target),
                AppLockMatchKind::ProcessName => CoreAppMatcher::ProcessName(target),
            };
            let action = match lock.action {
                AppLockAction::Direct => CoreAppLockAction::DirectOnly,
                AppLockAction::Block => CoreAppLockAction::Block,
                AppLockAction::Proxy => CoreAppLockAction::ProxyOnly {
                    outbound: "PROXY".to_owned(),
                },
            };
            CoreAppLockRule {
                id: lock.id.clone(),
                enabled: lock.enabled,
                matcher,
                action,
                include_children: lock.include_children,
            }
        })
        .collect();
    Some(Some(CoreAppLockConfig {
        enabled: desktop.app_locks_enabled,
        rules,
        close_connections: desktop.app_lock_close_connections,
        strict_unknown_process: desktop.app_lock_strict_unknown,
        bypass_lan: desktop.app_lock_bypass_lan,
    }))
}

fn rule_kind_name(kind: RuleKind) -> &'static str {
    match kind {
        RuleKind::Domain => "DOMAIN",
        RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
        RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
        RuleKind::DomainRegex => "DOMAIN-REGEX",
        RuleKind::IpCidr => "IP-CIDR",
        RuleKind::SrcIpCidr => "SRC-IP-CIDR",
        RuleKind::SrcPort => "SRC-PORT",
        RuleKind::DstPort => "DST-PORT",
        RuleKind::GeoSite => "GEOSITE",
        RuleKind::GeoIp => "GEOIP",
        RuleKind::ProcessName => "PROCESS-NAME",
        RuleKind::ProcessPath => "PROCESS-PATH",
        RuleKind::ProcessDir => "PROCESS-DIR",
        RuleKind::Network => "NETWORK",
        RuleKind::Protocol => "PROTOCOL",
        RuleKind::RuleSet => "RULE-SET",
        RuleKind::And => "AND",
        RuleKind::Or => "OR",
        RuleKind::Not => "NOT",
        RuleKind::Match => "MATCH",
    }
}

fn merged_fake_ip_filter(custom: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in [
        "*.lan",
        "*.local",
        "localhost.ptlogin2.qq.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        "+.login.live.com",
        "+.account.live.com",
        "+.account.microsoft.com",
        "+.edge.microsoft.com",
        "+.login.microsoftonline.com",
        "+.msauth.net",
        "+.msftauth.net",
        "time.*.com",
        "time.*.gov",
        "time.*.edu.cn",
        "time.*.apple.com",
        "ntp.*.com",
        "stun.*",
        "stun.*.*",
        "+.stun.*.*",
    ]
    .into_iter()
    .chain(custom.iter().map(String::as_str))
    {
        let trimmed = entry.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

struct OutboundCompiler<'a> {
    store: &'a ServerStore,
    profiles: HashMap<&'a str, &'a ServerProfile>,
    outbounds: Vec<OutboundConfig>,
    visiting: HashSet<String>,
    emitted: HashMap<(String, Option<String>), String>,
    targets: HashMap<String, String>,
    owners: HashMap<String, String>,
    next_id: usize,
}

type Hops<'a> = (Option<&'a str>, Option<&'a str>);

impl<'a> OutboundCompiler<'a> {
    fn new(store: &'a ServerStore) -> Self {
        Self {
            store,
            profiles: store
                .servers
                .iter()
                .map(|node| (node.id.as_str(), node))
                .collect(),
            outbounds: vec![
                OutboundConfig::Direct {
                    name: "DIRECT".into(),
                },
                OutboundConfig::Reject {
                    name: "REJECT".into(),
                },
            ],
            visiting: HashSet::new(),
            emitted: HashMap::new(),
            targets: HashMap::new(),
            owners: HashMap::new(),
            next_id: 0,
        }
    }

    fn name(&mut self) -> String {
        self.next_id += 1;
        format!("icecore-{}", self.next_id)
    }

    fn hops(&self, node: &ServerProfile) -> Hops<'a> {
        self.store
            .subscriptions
            .iter()
            .find(|group| node.subscription_id.as_ref() == Some(&group.id))
            .map(|group| {
                (
                    group.front_node_id.as_deref(),
                    group.landing_node_id.as_deref(),
                )
            })
            .or_else(|| {
                self.store
                    .local_groups
                    .iter()
                    .find(|group| node.group_id.as_ref() == Some(&group.id))
                    .map(|group| {
                        (
                            group.front_node_id.as_deref(),
                            group.landing_node_id.as_deref(),
                        )
                    })
            })
            .unwrap_or_default()
    }

    fn node_reusable(&mut self, node: &ServerProfile, dialer: Option<String>) -> Option<String> {
        if self.visiting.contains(&node.id) {
            return None;
        }
        if node.composition.is_none() {
            let key = (node.id.clone(), dialer.clone());
            if let Some(existing) = self.emitted.get(&key) {
                return Some(existing.clone());
            }
        }
        let name = self.name();
        self.node(node, name.clone(), dialer)?;
        Some(name)
    }

    fn node_with_hops(
        &mut self,
        node: &ServerProfile,
        (front, landing): Hops<'_>,
        name: String,
    ) -> Option<()> {
        if node
            .composition
            .as_ref()
            .is_some_and(|group| group.kind == ProxyCompositionKind::Balance)
        {
            if front.is_some() && front == landing
                || front == Some(node.id.as_str())
                || landing == Some(node.id.as_str())
            {
                return None;
            }
            if self.visiting.len() >= 64
                || self.outbounds.len() >= 4096
                || !self.visiting.insert(node.id.clone())
            {
                return None;
            }
            let result = self.balance_members(node, (front, landing), name);
            self.visiting.remove(&node.id);
            return result;
        }
        if front.is_some() && front == landing
            || front == Some(node.id.as_str())
            || landing == Some(node.id.as_str())
        {
            return None;
        }
        let mut dialer = None;
        if let Some(id) = front {
            let front_name = self.node_reusable(self.profiles.get(id).copied()?, None)?;
            dialer = Some(front_name);
        }
        let owner_name = name.clone();
        if let Some(id) = landing {
            let main_name = self.node_reusable(node, dialer)?;
            self.node(self.profiles.get(id).copied()?, name, Some(main_name))?;
        } else {
            self.node(node, name, dialer)?;
        }
        self.owners.insert(owner_name, node.id.clone());
        Some(())
    }

    fn node(&mut self, node: &ServerProfile, name: String, dialer: Option<String>) -> Option<()> {
        const MAX_DEPTH: usize = 64;
        const MAX_OUTBOUNDS: usize = 4096;
        if self.visiting.len() >= MAX_DEPTH
            || self.outbounds.len() >= MAX_OUTBOUNDS
            || !self.visiting.insert(node.id.clone())
        {
            return None;
        }
        if let Some(group) = &node.composition {
            if node.custom_raw_yaml.is_some() || group.server_ids.is_empty() {
                return None;
            }
            match group.kind {
                ProxyCompositionKind::Chain => {
                    let mut dialer = dialer;
                    let mut seen = HashSet::new();
                    let last = group.server_ids.len() - 1;
                    for (index, id) in group.server_ids.iter().enumerate() {
                        if !seen.insert(id) {
                            return None;
                        }
                        let hop = self.profiles.get(id.as_str()).copied()?;
                        if index == last {
                            self.node(hop, name.clone(), dialer)?;
                            dialer = Some(name.clone());
                        } else {
                            let hop_name = self.node_reusable(hop, dialer)?;
                            dialer = Some(hop_name);
                        }
                    }
                }
                ProxyCompositionKind::Balance => {
                    if dialer.is_some() {
                        return None;
                    }
                    self.balance_members(node, (None, None), name)?;
                }
            }
        } else {
            // 1. Resolve native Clash `dialer-proxy` reference if no explicit hop dialer was given.
            let mut effective_dialer = dialer;
            if effective_dialer.is_none() {
                if let Some(target_name) = node
                    .clash_config
                    .as_ref()
                    .and_then(|raw| raw.get("dialer-proxy"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let front = self
                        .store
                        .servers
                        .iter()
                        .find(|candidate| {
                            candidate.name == target_name
                                && candidate.subscription_id == node.subscription_id
                                && candidate.group_id == node.group_id
                        })
                        .or_else(|| {
                            self.store
                                .servers
                                .iter()
                                .find(|candidate| candidate.name == target_name)
                        })?;
                    let front_name = self.node_reusable(front, None)?;
                    effective_dialer = Some(front_name);
                }
            }
            // Reuse an already-emitted WireGuard outbound so multiple routes/chains never spawn
            // competing Noise sessions for the same WireGuard peer key.
            let emit_key = (node.id.clone(), effective_dialer.clone());
            if node.protocol == Protocol::Wireguard {
                if let Some(existing) = self.emitted.get(&emit_key).cloned() {
                    self.outbounds.push(OutboundConfig::Selector {
                        name,
                        selected: existing.clone(),
                        proxies: vec![existing],
                    });
                    self.visiting.remove(&node.id);
                    return Some(());
                }
            }
            // 2. Automatically decompose Clash `type: ss` + `plugin: shadow-tls` into ShadowTls hop + SS.
            let mut outbound = server_to_outbound(node, name.clone(), effective_dialer.clone())?;
            if let OutboundConfig::Shadowsocks {
                ref mut plugin,
                ref mut plugin_opts,
                ref mut dialer_proxy,
                ref server,
                port,
                ..
            } = outbound
            {
                if plugin.as_deref().is_some_and(|p| {
                    matches!(p.to_ascii_lowercase().as_str(), "shadow-tls" | "shadowtls")
                }) {
                    let opts_str = plugin_opts.take().unwrap_or_default();
                    let mut opts_map: HashMap<String, String> = HashMap::new();
                    for pair in opts_str.split(';') {
                        if let Some((k, v)) = pair.split_once('=') {
                            opts_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let raw_opts = node
                        .clash_config
                        .as_ref()
                        .and_then(|r| r.get("plugin-opts"))
                        .and_then(serde_json::Value::as_object);
                    let st_password = opts_map
                        .get("password")
                        .cloned()
                        .or_else(|| {
                            raw_opts
                                .and_then(|o| o.get("password"))
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        })
                        .filter(|s| !s.is_empty())?;
                    let st_host = opts_map.get("host").cloned().or_else(|| {
                        raw_opts
                            .and_then(|o| o.get("host"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    });
                    let st_version = opts_map
                        .get("version")
                        .and_then(|v| v.parse::<u8>().ok())
                        .or_else(|| {
                            raw_opts
                                .and_then(|o| o.get("version"))
                                .and_then(serde_json::Value::as_u64)
                                .and_then(|v| u8::try_from(v).ok())
                        })
                        .unwrap_or(3);
                    let mut st_tls = build_tls(node);
                    if st_host.is_some() {
                        st_tls.server_name = st_host;
                    }
                    let shadow_name = self.name();
                    self.outbounds.push(OutboundConfig::ShadowTls {
                        name: shadow_name.clone(),
                        server: server.clone(),
                        port,
                        password: st_password,
                        version: st_version,
                        tls: st_tls,
                        dialer_proxy: effective_dialer,
                    });
                    *plugin = None;
                    *dialer_proxy = Some(shadow_name);
                }
            }
            self.outbounds.push(outbound);
            self.emitted.entry(emit_key).or_insert(name);
        }
        self.visiting.remove(&node.id);
        Some(())
    }

    fn balance_members(
        &mut self,
        node: &ServerProfile,
        (front, landing): Hops<'_>,
        name: String,
    ) -> Option<()> {
        let group = node.composition.as_ref()?;
        if node.custom_raw_yaml.is_some()
            || group.kind != ProxyCompositionKind::Balance
            || group.server_ids.is_empty()
        {
            return None;
        }

        let mut seen = HashSet::new();
        let mut members = Vec::with_capacity(group.server_ids.len());
        for id in &group.server_ids {
            if !seen.insert(id.as_str()) {
                return None;
            }
            let member = self.profiles.get(id.as_str()).copied()?;
            let (member_front, member_landing) = self.hops(member);
            let member_name = self.name();
            self.node_with_hops(
                member,
                (member_front.or(front), member_landing.or(landing)),
                member_name.clone(),
            )?;
            members.push(member_name);
        }
        self.group(
            name,
            members,
            if group.selector == Some(true) {
                None
            } else {
                Some(group.strategy)
            },
            (!group.test_url.trim().is_empty()).then(|| group.test_url.trim().to_owned()),
            (group.interval_seconds >= 10).then_some(group.interval_seconds),
        )
    }

    fn group(
        &mut self,
        name: String,
        proxies: Vec<String>,
        strategy: Option<LoadBalanceStrategy>,
        test_url: Option<String>,
        interval_secs: Option<u64>,
    ) -> Option<()> {
        let outbound = match strategy {
            None => OutboundConfig::Selector {
                name,
                selected: proxies.first()?.clone(),
                proxies,
            },
            Some(LoadBalanceStrategy::LeastPing) => OutboundConfig::UrlTest {
                name,
                proxies,
                url: test_url,
                interval_secs,
                tolerance_ms: Some(150),
                lazy: true,
            },
            Some(LoadBalanceStrategy::LeastLoad) => OutboundConfig::Fallback {
                name,
                proxies,
                url: test_url,
                interval_secs,
                lazy: true,
            },
            Some(strategy) => OutboundConfig::LoadBalance {
                name,
                proxies,
                strategy: match strategy {
                    LoadBalanceStrategy::Random => BalanceStrategy::Random,
                    LoadBalanceStrategy::RoundRobin => BalanceStrategy::RoundRobin,
                    LoadBalanceStrategy::ConsistentHashing
                    | LoadBalanceStrategy::StickySessions => BalanceStrategy::ConsistentHashing,
                    LoadBalanceStrategy::LeastPing | LoadBalanceStrategy::LeastLoad => {
                        unreachable!()
                    }
                },
            },
        };
        self.outbounds.push(outbound);
        Some(())
    }

    fn rule_target(&mut self, kind: &str, id: &str) -> Option<String> {
        let key = format!("{kind}:{id}");
        if let Some(name) = self.targets.get(&key) {
            return Some(name.clone());
        }
        // Deterministic target-bound name so switching a rule or App Lock from node A -> B
        // always changes the outbound identifier in addition to outbound config fingerprints.
        let name = format!("icecore-{kind}-{id}");
        if kind == "node" {
            let node = self.profiles.get(id).copied()?;
            self.node_with_hops(node, self.hops(node), name.clone())?;
        } else {
            self.routing_group(id, name.clone())?;
        }
        self.targets.insert(key, name.clone());
        Some(name)
    }

    fn routing_group(&mut self, id: &str, name: String) -> Option<()> {
        let (ids, strategy, front, landing) = self
            .store
            .local_groups
            .iter()
            .find(|group| group.id == id)
            .map(|group| {
                (
                    &group.balance_node_ids,
                    group.balance_strategy,
                    group.front_node_id.as_deref(),
                    group.landing_node_id.as_deref(),
                )
            })
            .or_else(|| {
                self.store
                    .subscriptions
                    .iter()
                    .find(|group| group.id == id)
                    .map(|group| {
                        (
                            &group.balance_node_ids,
                            group.balance_strategy,
                            group.front_node_id.as_deref(),
                            group.landing_node_id.as_deref(),
                        )
                    })
            })?;
        let mut members = Vec::new();
        let nodes = if ids.is_empty() {
            self.store
                .servers
                .iter()
                .filter(|node| {
                    node.custom_raw_yaml.is_none()
                        && node.subscription_id.as_deref().or(node.group_id.as_deref()) == Some(id)
                })
                .collect()
        } else {
            ids.iter()
                .map(|id| self.profiles.get(id.as_str()).copied())
                .collect::<Option<Vec<_>>>()?
        };
        let mut seen_ids = HashSet::new();
        for node in nodes {
            if !seen_ids.insert(node.id.as_str()) {
                return None;
            }
            let (member_front, member_landing) = self.hops(node);
            let name = self.name();
            self.node_with_hops(
                node,
                (member_front.or(front), member_landing.or(landing)),
                name.clone(),
            )?;
            members.push(name);
        }
        if members.is_empty() {
            return None;
        }
        self.group(name, members, strategy, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::models::{LocalGroup, ProxyComposition, RoutingRule, Subscription};

    fn parse(link: &str) -> ServerProfile {
        crate::parser::share_links::parse(link).unwrap()
    }

    fn selected(profiles: Vec<ServerProfile>, active: &ServerProfile) -> Snapshot {
        let mut snapshot = Snapshot::default();
        snapshot.store.servers = profiles;
        snapshot.store.selected_id = Some(active.id.clone());
        snapshot.desktop_settings.routing_profiles.clear();
        snapshot
    }

    fn composition(kind: ProxyCompositionKind, nodes: &[&ServerProfile]) -> ServerProfile {
        ServerProfile {
            composition: Some(ProxyComposition {
                kind,
                server_ids: nodes.iter().map(|node| node.id.clone()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn maps_encrypted_proxy_profiles_and_grpc_service() {
        let hy2 = parse(
            "hy2://secret@hy.example:443?sni=edge.example&insecure=1&obfs=salamander&obfs-password=cover",
        );
        assert!(matches!(
            server_to_outbound(&hy2, "hy".into(), None),
            Some(OutboundConfig::Hysteria2 { name, server, port: 443, password, obfs: Some(obfs), obfs_password: Some(obfs_password), tls, .. })
                if name == "hy" && server == "hy.example" && password == "secret" && obfs == "salamander"
                    && obfs_password == "cover" && tls.server_name.as_deref() == Some("edge.example")
                    && tls.skip_cert_verify
        ));

        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let tuic = parse(&format!(
            "tuic://{uuid}:secret@tuic.example:443?congestion-controller=bbr&alpn=h3"
        ));
        assert!(matches!(
            server_to_outbound(&tuic, "tuic".into(), None),
            Some(OutboundConfig::Tuic { uuid: id, password, congestion_control: Some(congestion), tls, .. })
                if id == uuid && password == "secret" && congestion == "bbr" && tls.alpn == ["h3"]
        ));
        let mut token_only = tuic;
        token_only.uuid.clear();
        assert!(matches!(
            server_to_outbound(&token_only, "tuic".into(), None),
            Some(OutboundConfig::Tuic { token: Some(tok), .. }) if tok == "secret"
        ));

        let anytls = parse("anytls://secret@at.example:443");
        assert!(matches!(
            server_to_outbound(&anytls, "at".into(), Some("front".into())),
            Some(OutboundConfig::AnyTls { password, tls, dialer_proxy: Some(front), .. })
                if password == "secret" && tls.server_name.as_deref() == Some("at.example") && front == "front"
        ));

        let grpc = parse(&format!(
            "vless://{uuid}@edge.example:443?security=tls&type=grpc&serviceName=example"
        ));
        assert!(matches!(
            server_to_outbound(&grpc, "grpc".into(), None),
            Some(OutboundConfig::Vless { transport: Some(TransportConfig::Grpc { service_name, .. }), .. })
                if service_name == "example"
        ));
    }

    #[test]
    fn maps_hysteria_v1_auth_bandwidth_obfuscation_and_tls() {
        let link = parse("hysteria://hy.example:443?auth=secret&protocol=udp&obfs=mask&up=20%20Mbps&down=80&sni=edge.example&insecure=1");
        assert!(matches!(
            server_to_outbound(&link, "hy".into(), None),
            Some(OutboundConfig::Hysteria { auth, obfs: Some(obfs), up_mbps: 20, down_mbps: 80, tls, .. })
                if auth == "secret" && obfs == "mask"
                && tls.server_name.as_deref() == Some("edge.example") && tls.skip_cert_verify
        ));
        let yaml = crate::parser::clash_yaml::profile_from_proxy(
            serde_json::json!({"type":"hysteria","server":"hy.example","port":443,"auth-str":"secret",
                "up":20,"down":"80 Mbps","protocol":"udp"}).as_object().unwrap().clone(),
        ).unwrap();
        assert!(matches!(
            server_to_outbound(&yaml, "hy".into(), None),
            Some(OutboundConfig::Hysteria { auth, up_mbps: 20, down_mbps: 80, .. }) if auth == "secret"
        ));
    }

    #[test]
    fn maps_mieru_transport_port_range_and_credentials() {
        let node = parse("mierus://alice:secret@mi.example?port=8200-8205&protocol=UDP&multiplexing=MULTIPLEXING_LOW");
        assert!(matches!(
            server_to_outbound(&node, "mi".into(), None),
            Some(OutboundConfig::Mieru { username, password, transport, port: 0,
                port_range: Some(range), multiplexing: Some(mux), .. })
                if username == "alice" && password == "secret" && transport == "UDP"
                && range == "8200-8205" && mux == "MULTIPLEXING_LOW"
        ));
    }

    #[test]
    fn maps_sudoku_key_aead_padding_and_table() {
        let mut node = parse("sudoku://secret@su.example:443?aead-method=chacha20-poly1305&padding-min=2&padding-max=15&table-type=prefer_ascii");
        assert!(matches!(
            server_to_outbound(&node, "su".into(), Some("front".into())),
            Some(OutboundConfig::Sudoku { key, aead_method, padding_min: Some(2), padding_max: Some(15),
                table_type: Some(table), dialer_proxy: Some(front), .. })
                if key == "secret" && aead_method == "chacha20-poly1305"
                && table == "prefer_ascii" && front == "front"
        ));
        node.protocol_options
            .insert("padding-max".into(), "1".into());
        assert!(server_to_outbound(&node, "su".into(), None).is_none());
    }

    #[test]
    fn auto_compiles_new_protocols_with_the_native_registry_and_tun() {
        for (link, kind) in [
            (
                "hysteria://secret@hy.example:443?up=20&down=80",
                Protocol::Hysteria,
            ),
            (
                "mierus://alice:secret@mi.example?port=8200-8205&protocol=TCP",
                Protocol::Mieru,
            ),
            (
                "sudoku://secret@su.example:443?aead-method=aes-128-gcm",
                Protocol::Sudoku,
            ),
        ] {
            let node = parse(link);
            let mut snapshot = selected(vec![node.clone()], &node);
            snapshot.desktop_settings.tun_enabled = true;
            let config = compile_native_config(&snapshot)
                .unwrap_or_else(|| panic!("failed to compile {kind:?}"));
            assert!(config.tun.unwrap().enabled);
            assert!(matches!(
                (kind, config.outbounds.last().unwrap()),
                (Protocol::Hysteria, OutboundConfig::Hysteria { .. })
                    | (Protocol::Mieru, OutboundConfig::Mieru { .. })
                    | (Protocol::Sudoku, OutboundConfig::Sudoku { .. })
            ));
        }
    }

    #[test]
    fn maps_supported_clash_yaml_protocol_options() {
        use serde_json::json;

        for (raw, matches_outbound) in [
            (
                json!({"name":"hy2", "type":"hysteria2", "server":"hy.example", "port":443,
                    "password":"secret", "sni":"edge.example", "obfs":"salamander", "obfs-password":"cover"}),
                0,
            ),
            (
                json!({"name":"tuic", "type":"tuic", "server":"tuic.example", "port":443,
                    "uuid":"00112233-4455-6677-8899-aabbccddeeff", "password":"secret", "congestion-controller":"bbr"}),
                1,
            ),
            (
                json!({"name":"anytls", "type":"anytls", "server":"at.example", "port":443,
                    "password":"secret"}),
                2,
            ),
        ] {
            let profile =
                crate::parser::clash_yaml::profile_from_proxy(raw.as_object().unwrap().clone())
                    .unwrap();
            let outbound = server_to_outbound(&profile, "mapped".into(), None).unwrap();
            assert!(matches!(
                (matches_outbound, outbound),
                (
                    0,
                    OutboundConfig::Hysteria2 {
                        obfs: Some(_),
                        obfs_password: Some(_),
                        ..
                    }
                ) | (
                    1,
                    OutboundConfig::Tuic {
                        congestion_control: Some(_),
                        ..
                    }
                ) | (2, OutboundConfig::AnyTls { .. })
            ));
        }

        let raw = json!({"name":"grpc", "type":"vless", "server":"edge.example", "port":443,
            "uuid":"00112233-4455-6677-8899-aabbccddeeff", "tls":true, "network":"grpc",
            "grpc-opts":{"grpc-service-name":"Tunnel"}});
        let profile =
            crate::parser::clash_yaml::profile_from_proxy(raw.as_object().unwrap().clone())
                .unwrap();
        assert!(matches!(
            server_to_outbound(&profile, "mapped".into(), None),
            Some(OutboundConfig::Vless {
                transport: Some(TransportConfig::Grpc { service_name, .. }),
                ..
            }) if service_name == "Tunnel"
        ));

        let raw = json!({"name":"unsupported", "type":"hysteria2", "server":"hy.example", "port":443,
            "password":"secret", "mport":"2000-3000"});
        let profile =
            crate::parser::clash_yaml::profile_from_proxy(raw.as_object().unwrap().clone())
                .unwrap();
        assert!(server_to_outbound(&profile, "unsupported".into(), None).is_none());

        let reality_clash = json!({
            "name": "reality-clash",
            "type": "vless",
            "server": "edge.example",
            "port": 44391,
            "uuid": "00112233-4455-6677-8899-aabbccddeeff",
            "tls": true,
            "udp": false,
            "network": "tcp",
            "flow": "xtls-rprx-vision",
            "servername": "www.apple.com",
            "client-fingerprint": "chrome",
            "packet-encoding": "xudp",
            "skip-cert-verify": false,
            "reality-opts": {
                "public-key": "AT8yEAJa2OlKHvXh2HNDCZ1q2AU7BwRimTZmrM2OV0k",
                "short-id": "afb269360c26754e"
            }
        });
        let profile = crate::parser::clash_yaml::profile_from_proxy(
            reality_clash.as_object().unwrap().clone(),
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&profile, "reality".into(), None),
            Some(OutboundConfig::Vless {
                tls: Some(TlsConfig {
                    reality: Some(RealityConfig {
                        support_x25519_mlkem768: false,
                        ..
                    }),
                    fingerprint: Some(ref fp),
                    ..
                }),
                ..
            }) if fp == "chrome"
        ));

        let ss2022_clash = json!({
            "name": "ss2022-clash",
            "type": "ss",
            "server": "edge.example",
            "port": 11855,
            "cipher": "2022-blake3-aes-256-gcm",
            "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "udp": true,
            "ip-version": "ipv4"
        });
        let profile = crate::parser::clash_yaml::profile_from_proxy(
            ss2022_clash.as_object().unwrap().clone(),
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&profile, "ss2022".into(), None),
            Some(OutboundConfig::Shadowsocks { ref cipher, .. }) if cipher == "2022-blake3-aes-256-gcm"
        ));
    }

    #[test]
    fn compiles_two_hop_chain_with_subscription_front_and_landing() {
        let front = parse("socks5://front.example:1080");
        let first = parse("socks5://first.example:1080");
        let second = parse("socks5://second.example:1080");
        let landing = parse("socks5://landing.example:1080");
        let mut active = composition(ProxyCompositionKind::Chain, &[&first, &second]);
        let subscription = Subscription {
            front_node_id: Some(front.id.clone()),
            landing_node_id: Some(landing.id.clone()),
            ..Default::default()
        };
        active.subscription_id = Some(subscription.id.clone());
        let mut snapshot = selected(vec![active.clone(), front, first, second, landing], &active);
        snapshot.store.subscriptions.push(subscription);
        let cfg = compile_native_config(&snapshot).unwrap();
        let mut previous = None;
        for (outbound, server_name) in cfg.outbounds[2..].iter().zip([
            "front.example",
            "first.example",
            "second.example",
            "landing.example",
        ]) {
            let OutboundConfig::Socks5 {
                name,
                server,
                dialer_proxy,
                ..
            } = outbound
            else {
                panic!("expected SOCKS5 hop: {outbound:?}");
            };
            assert_eq!(server, server_name);
            assert_eq!(dialer_proxy.as_deref(), previous);
            previous = Some(name.as_str());
        }
        assert_eq!(cfg.outbounds.len(), 6);
        assert_eq!(previous, Some(cfg.default_proxy.as_str()));
    }

    #[test]
    fn compiles_a_balance_with_nested_chain_and_selector() {
        let first = parse("socks5://first.example:1080");
        let second = parse("socks5://second.example:1080");
        let chain = composition(ProxyCompositionKind::Chain, &[&first, &second]);
        let mut active = composition(ProxyCompositionKind::Balance, &[&chain, &first]);
        active.composition.as_mut().unwrap().strategy = LoadBalanceStrategy::Random;
        let mut snapshot = selected(vec![active.clone(), chain, first, second], &active);

        let cfg = compile_native_config(&snapshot).unwrap();
        let Some(OutboundConfig::LoadBalance {
            name,
            proxies,
            strategy,
        }) = cfg.outbounds.last()
        else {
            panic!("expected an IceCore load balancer");
        };
        assert_eq!(name, "PROXY");
        assert_eq!(*strategy, BalanceStrategy::Random);
        assert_eq!(proxies, &[cfg.outbounds[3].name(), cfg.outbounds[4].name()]);
        assert!(matches!(
            &cfg.outbounds[3],
            OutboundConfig::Socks5 { dialer_proxy: Some(dialer), .. } if dialer == cfg.outbounds[2].name()
        ));

        snapshot.store.servers[0]
            .composition
            .as_mut()
            .unwrap()
            .selector = Some(true);
        let cfg = compile_native_config(&snapshot).unwrap();
        assert!(
            matches!(cfg.outbounds.last(), Some(OutboundConfig::Selector { proxies, selected, .. }) if selected == &proxies[0])
        );
    }

    #[test]
    fn compiles_explicit_group_and_node_routing_targets() {
        let active = parse("socks5://active.example:1080");
        let front = parse("socks5://front.example:1080");
        let mut member = parse("socks5://member.example:1080");
        let group = LocalGroup {
            front_node_id: Some(front.id.clone()),
            balance_node_ids: vec![member.id.clone()],
            balance_strategy: Some(LoadBalanceStrategy::RoundRobin),
            ..Default::default()
        };
        member.group_id = Some(group.id.clone());
        let mut snapshot = selected(vec![active.clone(), member.clone(), front], &active);
        for (pattern, target) in [
            ("group.example", format!("group:{}", group.id)),
            ("node.example", format!("node:{}", member.id)),
        ] {
            snapshot.app_settings.routing_rules.push(RoutingRule {
                domains: vec![pattern.into()],
                outbound_target_id: Some(target),
                ..Default::default()
            });
        }
        snapshot.store.local_groups.push(group);
        let cfg = compile_native_config(&snapshot).unwrap();
        let group = cfg
            .outbounds
            .iter()
            .find(|out| out.name() == cfg.rules[2].target)
            .unwrap();
        assert!(
            matches!(group, OutboundConfig::LoadBalance { proxies, strategy: BalanceStrategy::RoundRobin, .. } if proxies.len() == 1)
        );
        let node = cfg
            .outbounds
            .iter()
            .find(|out| out.name() == cfg.rules[3].target)
            .unwrap();
        assert!(
            matches!(node, OutboundConfig::Socks5 { server, dialer_proxy: Some(_), .. } if server == "member.example")
        );
    }

    #[test]
    fn rejects_cycles_unsupported_members_and_unavailable_strategies() {
        let proxy = parse("socks5://proxy.example:1080");
        let duplicate_balance = composition(ProxyCompositionKind::Balance, &[&proxy, &proxy]);
        let snapshot = selected(
            vec![proxy.clone(), duplicate_balance.clone()],
            &duplicate_balance,
        );
        assert!(compile_native_config(&snapshot).is_none());

        let mut chain = composition(ProxyCompositionKind::Chain, &[&proxy]);
        let balance = composition(ProxyCompositionKind::Balance, &[&chain]);
        chain
            .composition
            .as_mut()
            .unwrap()
            .server_ids
            .push(balance.id.clone());
        let snapshot = selected(vec![proxy.clone(), chain.clone(), balance], &chain);
        assert!(compile_native_config(&snapshot).is_none());

        let unsupported = ServerProfile {
            id: "wireguard".into(),
            protocol: Protocol::Wireguard,
            ..proxy.clone()
        };
        let chain = composition(ProxyCompositionKind::Chain, &[&proxy, &unsupported]);
        let snapshot = selected(vec![proxy.clone(), chain.clone(), unsupported], &chain);
        assert!(compile_native_config(&snapshot).is_none());

        let mut balance = composition(ProxyCompositionKind::Balance, &[&proxy]);
        balance.composition.as_mut().unwrap().strategy = LoadBalanceStrategy::LeastPing;
        let snapshot = selected(vec![proxy.clone(), balance.clone()], &balance);
        let compiled = compile_native_config(&snapshot).unwrap();
        assert!(matches!(
            compiled.outbounds.last(),
            Some(OutboundConfig::UrlTest { proxies, lazy: true, .. }) if proxies.len() == 1
        ));

        let mut fallback_balance = composition(ProxyCompositionKind::Balance, &[&proxy]);
        fallback_balance.composition.as_mut().unwrap().strategy = LoadBalanceStrategy::LeastLoad;
        let snapshot = selected(
            vec![proxy.clone(), fallback_balance.clone()],
            &fallback_balance,
        );
        let compiled = compile_native_config(&snapshot).unwrap();
        assert!(matches!(
            compiled.outbounds.last(),
            Some(OutboundConfig::Fallback { proxies, lazy: true, .. }) if proxies.len() == 1
        ));

        let mut hash_balance = composition(ProxyCompositionKind::Balance, &[&proxy]);
        hash_balance.composition.as_mut().unwrap().strategy =
            LoadBalanceStrategy::ConsistentHashing;
        let snapshot = selected(vec![proxy, hash_balance.clone()], &hash_balance);
        let compiled = compile_native_config(&snapshot).unwrap();
        assert!(matches!(
            compiled.outbounds.last(),
            Some(OutboundConfig::LoadBalance {
                strategy: BalanceStrategy::ConsistentHashing,
                ..
            })
        ));

        let mut active = parse("socks5://active.example:1080");
        let hop = parse("socks5://hop.example:1080");
        let subscription = Subscription {
            front_node_id: Some(hop.id.clone()),
            landing_node_id: Some(hop.id.clone()),
            ..Default::default()
        };
        active.subscription_id = Some(subscription.id.clone());
        let mut snapshot = selected(vec![active.clone(), hop], &active);
        snapshot.store.subscriptions.push(subscription);
        assert!(compile_native_config(&snapshot).is_none());
    }

    #[test]
    fn compiles_front_and_landing_hops_around_each_balance_member() {
        let first = parse("socks5://first.example:1080");
        let second = parse("socks5://second.example:1080");
        let front = parse("socks5://front.example:1080");
        let landing = parse("socks5://landing.example:1080");
        let mut active = composition(ProxyCompositionKind::Balance, &[&first, &second]);
        let subscription = Subscription {
            front_node_id: Some(front.id.clone()),
            landing_node_id: Some(landing.id.clone()),
            ..Default::default()
        };
        active.subscription_id = Some(subscription.id.clone());
        let mut snapshot = selected(vec![active.clone(), first, second, front, landing], &active);
        snapshot.store.subscriptions.push(subscription);

        let config = compile_native_config(&snapshot).unwrap();
        let Some(OutboundConfig::LoadBalance { proxies, .. }) = config.outbounds.last() else {
            panic!("expected a load balancer");
        };
        assert_eq!(proxies.len(), 2);
        for name in proxies {
            let landing = config
                .outbounds
                .iter()
                .find(|outbound| outbound.name() == name)
                .unwrap();
            let OutboundConfig::Socks5 {
                server,
                dialer_proxy: Some(main_name),
                ..
            } = landing
            else {
                panic!("expected a landing hop: {landing:?}");
            };
            assert_eq!(server, "landing.example");
            let main = config
                .outbounds
                .iter()
                .find(|outbound| outbound.name() == main_name)
                .unwrap();
            let OutboundConfig::Socks5 {
                server,
                dialer_proxy: Some(front_name),
                ..
            } = main
            else {
                panic!("expected a routed balance member: {main:?}");
            };
            assert!(server == "first.example" || server == "second.example");
            let front = config
                .outbounds
                .iter()
                .find(|outbound| outbound.name() == front_name)
                .unwrap();
            assert!(matches!(
                front,
                OutboundConfig::Socks5 {
                    server,
                    dialer_proxy: None,
                    ..
                } if server == "front.example"
            ));
        }
    }

    #[test]
    fn compiles_shadowsocks_snapshot_into_native_icecore_config() {
        let mut snapshot = Snapshot::default();
        let node = ServerProfile {
            id: "ss-1".into(),
            name: "HK SS".into(),
            protocol: Protocol::Shadowsocks,
            address: "127.0.0.1".into(),
            port: 8388,
            security: "chacha20-ietf-poly1305".into(),
            password: "secret".into(),
            ..Default::default()
        };
        snapshot.store.servers.push(node);
        snapshot.store.selected_id = Some("ss-1".into());
        snapshot.desktop_settings.routing_profiles.clear();

        let config = compile_native_config(&snapshot).expect("SS node should compile to icecore");
        assert_eq!(config.default_proxy, "PROXY");
        assert_eq!(config.outbounds.len(), 3);
        assert!(matches!(
            &config.outbounds[2],
            OutboundConfig::Shadowsocks { cipher, .. } if cipher == "chacha20-poly1305"
        ));
    }

    #[test]
    fn compiles_vmess_ws_and_geo_rules_into_native_icecore_config() {
        let mut snapshot = Snapshot::default();
        let node = ServerProfile {
            id: "vmess-1".into(),
            name: "JP VMess WS".into(),
            protocol: Protocol::Vmess,
            address: "edge.example.com".into(),
            port: 443,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            security: "aes-128-gcm".into(),
            network: "ws".into(),
            host: "cdn.example.com".into(),
            path: "/ray".into(),
            tls: "tls".into(),
            ..Default::default()
        };
        snapshot.store.servers.push(node);
        snapshot.store.selected_id = Some("vmess-1".into());

        let config =
            compile_native_config(&snapshot).expect("VMess WS + default Geo rules should compile");
        assert!(matches!(
            &config.outbounds[2],
            OutboundConfig::Vmess {
                transport: Some(TransportConfig::Ws { path, .. }),
                tls: Some(_),
                ..
            } if path == "/ray"
        ));
        assert!(config.rules.iter().any(|r| r.kind == RuleKind::GeoSite));
        assert!(config.rules.iter().any(|r| r.kind == RuleKind::GeoIp));
    }

    #[test]
    fn compiles_wireguard_and_shadowsocksr_outbounds() {
        let mut wireguard = ServerProfile {
            id: "wg".into(),
            protocol: Protocol::Wireguard,
            address: "wg.example".into(),
            port: 51820,
            password: "private-key".into(),
            public_key: "peer-public-key".into(),
            ..Default::default()
        };
        wireguard
            .protocol_options
            .insert("ip".into(), "10.0.0.2/32".into());
        wireguard
            .protocol_options
            .insert("mtu".into(), "1280".into());
        assert!(matches!(
            server_to_outbound(&wireguard, "wg".into(), None),
            Some(OutboundConfig::WireGuard {
                name,
                server,
                port: 51820,
                private_key,
                peer_public_key,
                local_address,
                mtu: Some(1280),
                ..
            }) if name == "wg" && server == "wg.example" && private_key == "private-key"
                && peer_public_key == "peer-public-key" && local_address == "10.0.0.2/32"
        ));

        let pasted_wg = crate::parser::share_links::parse(
            "wireguard://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@wg.example:13606?publickey=CAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJic%3D&address=10.66.0.2%2F32&dns=1.1.1.1%2C+8.8.8.8&mtu=1420&keepalive=25&allowedips=0.0.0.0%2F0#JP-WG",
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&pasted_wg, "wg-pasted".into(), None),
            Some(OutboundConfig::WireGuard {
                name,
                server,
                port: 13606,
                local_address,
                local_ipv6: None,
                mtu: Some(1420),
                keepalive_secs: Some(25),
                peers,
                ..
            }) if name == "wg-pasted"
                && server == "wg.example"
                && local_address == "10.66.0.2/32"
                && peers.len() == 1
                && peers[0].allowed_ips == vec!["0.0.0.0/0"]
        ));

        let bare_dual_wg = crate::parser::share_links::parse(
            "wireguard://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@wg.example:13606?publickey=CAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJic%3D&address=10.66.0.2,fd00::2",
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&bare_dual_wg, "wg-dual".into(), None),
            Some(OutboundConfig::WireGuard {
                local_address,
                local_ipv6: Some(v6),
                ..
            }) if local_address == "10.66.0.2/32" && v6 == "fd00::2/128"
        ));

        let mut wg_hop = pasted_wg;
        wg_hop.id = "wg-hop".into();
        let mut landing = parse("socks5://landing.example:1080");
        landing.id = "landing-hop".into();
        let mut chain = composition(ProxyCompositionKind::Chain, &[&wg_hop, &landing]);
        chain.id = "wg-chain".into();
        let mut snapshot = selected(
            vec![wg_hop.clone(), landing.clone(), chain.clone()],
            &wg_hop,
        );
        snapshot.app_settings.routing_rules.push(RoutingRule {
            domains: vec!["example.com".into()],
            outbound_target_id: Some(format!("node:{}", chain.id)),
            ..Default::default()
        });
        let compiled = compile_native_config(&snapshot).unwrap();
        let wg_count = compiled
            .outbounds
            .iter()
            .filter(|o| matches!(o, OutboundConfig::WireGuard { .. }))
            .count();
        assert_eq!(
            wg_count, 1,
            "WireGuard outbound must be shared across PROXY and chains"
        );
        assert!(compiled.outbounds.iter().any(|o| matches!(
            o,
            OutboundConfig::Socks5 {
                server,
                dialer_proxy: Some(dialer),
                ..
            } if server == "landing.example" && dialer == "PROXY"
        )));

        let mut ssr = ServerProfile {
            id: "ssr".into(),
            protocol: Protocol::Shadowsocksr,
            address: "ssr.example".into(),
            port: 8388,
            security: "aes-128-ctr".into(),
            password: "secret".into(),
            ..Default::default()
        };
        ssr.protocol_options
            .insert("protocol".into(), "origin".into());
        ssr.protocol_options
            .insert("protocol-param".into(), "auth-key".into());
        ssr.protocol_options.insert("obfs".into(), "plain".into());
        assert!(matches!(
            server_to_outbound(&ssr, "ssr".into(), Some("front".into())),
            Some(OutboundConfig::ShadowsocksR {
                name,
                server,
                port: 8388,
                cipher,
                password,
                protocol,
                protocol_param: Some(protocol_param),
                obfs,
                dialer_proxy: Some(dialer),
                ..
            }) if name == "ssr" && server == "ssr.example" && cipher == "aes-128-ctr"
                && password == "secret" && protocol == "origin" && protocol_param == "auth-key"
                && obfs == "plain" && dialer == "front"
        ));
    }

    #[test]
    fn ncsi_precedes_user_rules_and_unused_unsupported_nodes_do_not_block_native() {
        let node = parse("socks5://active.example:1080");
        let mut unused = parse("socks5://unused.example:1080");
        unused.network = "unsupported-transport".into();
        let mut snapshot = selected(vec![node.clone(), unused], &node);
        snapshot.desktop_settings.core_engine_mode = crate::models::CoreEngineMode::Rust;
        snapshot.app_settings.routing_rules.push(RoutingRule {
            domains: vec!["msftncsi.com".into()],
            action: RouteAction::Proxy,
            ..Default::default()
        });
        let config = compile_native_config(&snapshot).unwrap();
        for (index, domain) in ["msftconnecttest.com", "msftncsi.com"].iter().enumerate() {
            let rule = &config.rules[index];
            assert!(matches!(rule.kind, RuleKind::DomainSuffix));
            assert_eq!(rule.value, *domain);
            assert_eq!(rule.target, "DIRECT");
        }
        assert_eq!(config.rules[2].target, "PROXY");
        let dns = config.dns.unwrap();
        for pattern in [
            "+.msftconnecttest.com",
            "+.msftncsi.com",
            "+.login.live.com",
            "+.login.microsoftonline.com",
            "+.account.live.com",
            "+.account.microsoft.com",
            "+.edge.microsoft.com",
        ] {
            assert!(dns.fake_ip_filter.iter().any(|entry| entry == pattern));
        }
    }

    #[test]
    fn auto_and_native_compile_tun_settings() {
        use crate::models::CoreEngineMode;
        let node = parse("socks5://127.0.0.1:1080");
        let mut snapshot = selected(vec![node.clone()], &node);
        snapshot.desktop_settings.tun_enabled = true;

        for mode in [CoreEngineMode::Hybrid, CoreEngineMode::Rust] {
            snapshot.desktop_settings.core_engine_mode = mode;
            let config = compile_native_config(&snapshot).unwrap();
            let tun = config.tun.unwrap();
            assert!(tun.enabled && tun.dns_hijack);
            assert_eq!(tun.name, "IceDesk");
            assert_eq!(tun.ipv4.as_deref(), Some("10.255.255.1/30"));
            assert_eq!(tun.auto_route, snapshot.desktop_settings.tun_auto_route);
        }
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Mihomo;
        assert!(compile_native_config(&snapshot).is_none());
    }

    #[test]
    fn preserves_listener_and_rule_settings_or_defers_to_mihomo() {
        let mut snapshot = Snapshot::default();
        let mut node = crate::parser::share_links::parse("socks5://127.0.0.1:1080").unwrap();
        snapshot.store.selected_id = Some(node.id.clone());
        snapshot.store.servers.push(node.clone());
        snapshot.desktop_settings.routing_profiles.clear();
        snapshot.app_settings.routing_mode = RoutingMode::Direct;
        let config = compile_native_config(&snapshot).unwrap();
        assert_eq!(
            config.inbound.mixed_port,
            Some(snapshot.app_settings.socks_port)
        );
        assert_eq!(config.mode, CoreMode::Direct);

        snapshot.desktop_settings.tun_enabled = true;
        assert!(
            compile_native_config(&snapshot)
                .unwrap()
                .tun
                .unwrap()
                .enabled
        );
        assert!(compile_native_config_without_tun(&snapshot).is_some());
        snapshot.desktop_settings.tun_enabled = false;
        snapshot.desktop_settings.custom_dns_yaml_enabled = true;
        assert!(compile_native_config(&snapshot).is_none());
        snapshot.desktop_settings.custom_dns_yaml = "dns:\n  nameserver: [1.1.1.1]\n  fallback: [8.8.8.8]\n  nameserver-policy:\n    example.org: 9.9.9.9".into();
        let dns = compile_native_config(&snapshot).unwrap().dns.unwrap();
        assert_eq!(dns.nameservers, ["1.1.1.1"]);
        assert_eq!(dns.nameserver_policy["example.org"], ["9.9.9.9"]);
        snapshot.desktop_settings.custom_dns_yaml_enabled = false;

        snapshot
            .app_settings
            .routing_rules
            .push(crate::models::RoutingRule {
                action: RouteAction::Block,
                domains: vec!["example.test".into()],
                port: "443".into(),
                ..Default::default()
            });
        let compiled = compile_native_config(&snapshot).expect("compound AND rule compiles");
        assert!(compiled.rules.iter().any(|r| {
            r.kind == RuleKind::And
                && r.value == "DOMAIN-SUFFIX=example.test\nDST-PORT=443"
                && r.target == "REJECT"
        }));
        snapshot.app_settings.routing_rules.clear();

        snapshot
            .desktop_settings
            .fake_ip_filter
            .push("+.corp.internal".into());
        let with_filter = compile_native_config(&snapshot).expect("custom fake_ip_filter compiles");
        let dns = with_filter.dns.expect("dns config present");
        assert!(dns.fake_ip_filter.iter().any(|p| p == "+.corp.internal"));
        assert!(dns
            .fake_ip_filter
            .iter()
            .any(|p| p == "+.msftconnecttest.com"));
        snapshot.desktop_settings.fake_ip_filter.clear();

        snapshot
            .app_settings
            .routing_rules
            .push(crate::models::RoutingRule {
                action: RouteAction::Block,
                source_port: "12345".into(),
                ..Default::default()
            });
        let with_src_port = compile_native_config(&snapshot).expect("SRC-PORT rule compiles");
        assert!(with_src_port
            .rules
            .iter()
            .any(|r| r.kind == RuleKind::SrcPort && r.value == "12345" && r.target == "REJECT"));
        snapshot.app_settings.routing_rules.clear();

        snapshot
            .app_settings
            .routing_rules
            .push(crate::models::RoutingRule {
                action: RouteAction::Block,
                protocols: vec!["bittorrent".into()],
                ..Default::default()
            });
        assert!(compile_native_config(&snapshot)
            .unwrap()
            .rules
            .iter()
            .any(|r| r.kind == RuleKind::Protocol));
        let (cfg, _) = compile_hybrid_bridge_runtime(&snapshot, 10888, false).unwrap();
        assert!(matches!(
            cfg.outbounds.iter().find(|o| o.name()=="PROXY"),
            Some(OutboundConfig::Socks5 { port: 10888, server, username:None,password:None,.. }) if server=="127.0.0.1"
        ));
        snapshot.app_settings.routing_rules.clear();

        let group = crate::models::LocalGroup {
            front_node_id: Some("hop".into()),
            ..Default::default()
        };
        node.group_id = Some(group.id.clone());
        snapshot.store.local_groups.push(group);
        assert!(compile_native_config_for_server(&snapshot, &node).is_none());
        node.group_id = None;
        node.tls = "tls".into();
        assert!(compile_native_config_for_server(&snapshot, &node).is_some());
        node.tls = "reality".into();
        assert!(compile_native_config_for_server(&snapshot, &node).is_none());
    }

    #[test]
    fn compiles_clash_dialer_proxy_and_ss_shadowtls_and_new_variants() {
        use serde_json::json;

        // 1. Clash native dialer-proxy resolution
        let front = crate::parser::clash_yaml::profile_from_proxy(
            json!({"name": "HK-Front", "type": "socks5", "server": "front.example", "port": 1080})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        let landing = crate::parser::clash_yaml::profile_from_proxy(
            json!({
                "name": "US-Land",
                "type": "ss",
                "server": "land.example",
                "port": 8388,
                "cipher": "aes-256-gcm",
                "password": "secret",
                "dialer-proxy": "HK-Front"
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        let snapshot = selected(vec![front.clone(), landing.clone()], &landing);
        let mut compiler = OutboundCompiler::new(&snapshot.store);
        compiler.node(&landing, "PROXY".into(), None).unwrap();
        assert!(compiler.outbounds.iter().any(|o| matches!(
            o,
            OutboundConfig::Socks5 { server, .. } if server == "front.example"
        )));
        assert!(compiler.outbounds.iter().any(|o| matches!(
            o,
            OutboundConfig::Shadowsocks { name, dialer_proxy: Some(_), .. } if name == "PROXY"
        )));

        // 2. Clash type: ss + plugin: shadow-tls auto decomposition
        let ss_st = crate::parser::clash_yaml::profile_from_proxy(
            json!({
                "name": "SS-ST",
                "type": "ss",
                "server": "st.example",
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": "AAAAAAAAAAAAAAAAAAAAAA==",
                "plugin": "shadow-tls",
                "plugin-opts": { "host": "www.microsoft.com", "password": "st-secret", "version": 3 }
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        let snapshot = selected(vec![ss_st.clone()], &ss_st);
        let mut compiler = OutboundCompiler::new(&snapshot.store);
        compiler.node(&ss_st, "PROXY".into(), None).unwrap();
        assert!(compiler.outbounds.iter().any(|o| matches!(
            o,
            OutboundConfig::ShadowTls { password, version: 3, tls, .. }
                if password == "st-secret" && tls.server_name.as_deref() == Some("www.microsoft.com")
        )));
        assert!(compiler.outbounds.iter().any(|o| matches!(
            o,
            OutboundConfig::Shadowsocks { name, plugin: None, dialer_proxy: Some(_), .. } if name == "PROXY"
        )));

        // 3. Multi-header ws-opts + smux + Hy2 Brutal + SSH + MASQUE + AmneziaWG
        let ws_multi = crate::parser::clash_yaml::profile_from_proxy(
            json!({
                "name": "WS-Multi",
                "type": "vless",
                "server": "ws.example",
                "port": 443,
                "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                "tls": true,
                "network": "ws",
                "ws-opts": { "path": "/chat", "headers": { "Host": "cdn.example", "User-Agent": "CustomUA/1.0" } },
                "smux": { "enabled": true, "protocol": "h2mux", "max-connections": 2 }
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&ws_multi, "ws".into(), None),
            Some(OutboundConfig::Vless {
                transport: Some(TransportConfig::Ws { headers, .. }),
                smux: Some(SmuxConfig { enabled: true, protocol, max_connections: 2, .. }),
                ..
            }) if headers.get("User-Agent").map(String::as_str) == Some("CustomUA/1.0")
                && protocol == "h2mux"
        ));

        let ssh = crate::parser::clash_yaml::profile_from_proxy(
            json!({"name": "SSH-1", "type": "ssh", "server": "ssh.example", "port": 22, "username": "root", "password": "pw"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&ssh, "ssh".into(), None),
            Some(OutboundConfig::Ssh { user, password: Some(pw), .. }) if user == "root" && pw == "pw"
        ));

        let masque = crate::parser::clash_yaml::profile_from_proxy(
            json!({"name": "MQ-1", "type": "masque", "server": "mq.example", "port": 443, "mode": "connect-udp"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert!(matches!(
            server_to_outbound(&masque, "mq".into(), None),
            Some(OutboundConfig::Masque { mode: Some(m), .. }) if m == "connect-udp"
        ));
    }

    #[test]
    fn native_runtime_maps_tun_inbound_owners_and_app_lock_close_preference() {
        let active = parse("socks5://active.example:1080");
        let custom = parse("socks5://custom.example:1080");
        let mut snapshot = selected(vec![active.clone(), custom.clone()], &active);
        snapshot.app_settings.tun_mtu = 1400;
        snapshot.app_settings.ipv6_enabled = false;
        snapshot.app_settings.socks_udp = false;
        snapshot.desktop_settings.tun_enabled = true;
        snapshot.desktop_settings.app_locks_enabled = true;
        snapshot.desktop_settings.app_lock_close_connections = false;
        snapshot.desktop_settings.app_locks = vec![crate::models::AppLockRule {
            id: "lock-1".into(),
            name: "CustomApp".into(),
            enabled: true,
            match_kind: AppLockMatchKind::ProcessName,
            target: "custom.exe".into(),
            process_name: "custom.exe".into(),
            action: AppLockAction::Proxy,
            outbound_target_id: Some(format!("node:{}", custom.id)),
            include_children: false,
        }];

        let (cfg, owners) = compile_native_runtime(&snapshot).unwrap();
        let tun = cfg.tun.unwrap();
        assert_eq!(tun.mtu, Some(1400));
        assert!(!tun.ipv6_enabled);
        assert!(!cfg.inbound.socks_udp);

        let expected_outbound = format!("icecore-node-{}", custom.id);
        assert_eq!(owners.get(&expected_outbound), Some(&custom.id));
        assert_eq!(owners.get("PROXY"), Some(&active.id));
        let lock = cfg.app_lock.unwrap();
        assert!(!lock.close_connections);
        assert!(matches!(
            &lock.rules[0].action,
            CoreAppLockAction::ProxyOnly { outbound } if outbound == &expected_outbound
        ));

        // Clearing the last App Lock while close_connections == false must still emit an explicit
        // AppLockConfig so IceCore does not fall back to close_connections = true.
        snapshot.desktop_settings.app_locks.clear();
        let hot = compile_hot_native_app_lock(&snapshot).unwrap().unwrap();
        assert!(!hot.close_connections);
        assert!(hot.rules.is_empty());
    }

    #[test]
    fn raw_guard_requires_a_bridge_only_for_default_proxy_locks() {
        let mut node = parse("socks5://node.example:1080");
        node.custom_raw_yaml = Some("proxies: []".into());
        let mut snapshot = selected(vec![node.clone()], &node);
        snapshot.desktop_settings.core_engine_mode = crate::models::CoreEngineMode::Mihomo;
        snapshot.desktop_settings.app_locks_enabled = true;
        snapshot.desktop_settings.tun_auto_route = true;
        snapshot.desktop_settings.app_locks = vec![crate::models::AppLockRule {
            enabled: true,
            match_kind: AppLockMatchKind::ProcessName,
            target: "test.exe".into(),
            action: AppLockAction::Proxy,
            outbound_target_id: None,
            ..Default::default()
        }];
        assert!(compile_native_app_lock_standalone(&snapshot).is_none());
        snapshot.app_settings.socks_username = "user".into();
        snapshot.app_settings.socks_password = "pass".into();
        let (guard, _) = compile_mihomo_applock_companion(&snapshot, 10888).unwrap();
        assert!(guard.outbounds.iter().any(|o| matches!(o,
            OutboundConfig::Socks5 { name, server, port: 10888, username: Some(u), password: Some(p), .. }
            if name == "PROXY" && server == "127.0.0.1" && u == "user" && p == "pass"
        )));
        snapshot.desktop_settings.app_locks[0].action = AppLockAction::Block;
        assert!(compile_native_app_lock_standalone(&snapshot).is_some());
    }

    #[test]
    fn decoupled_transparent_intercept_and_standalone_proxifier_mode() {
        let node_a = parse("socks5://node-a.example:1080");
        let node_b = parse("socks5://node-b.example:1080");
        let mut snapshot = selected(vec![node_a.clone(), node_b.clone()], &node_a);
        snapshot.desktop_settings.tun_enabled = false;
        snapshot.desktop_settings.app_locks_enabled = true;
        snapshot.desktop_settings.app_locks = vec![
            crate::models::AppLockRule {
                id: "lock-node-b".into(),
                name: "Cursor".into(),
                enabled: true,
                match_kind: AppLockMatchKind::ProcessName,
                target: "cursor.exe".into(),
                process_name: "cursor.exe".into(),
                action: AppLockAction::Proxy,
                outbound_target_id: Some(format!("node:{}", node_b.id)),
                include_children: true,
            },
            crate::models::AppLockRule {
                id: "lock-block".into(),
                name: "Telemetry".into(),
                enabled: true,
                match_kind: AppLockMatchKind::ProcessName,
                target: "telemetry.exe".into(),
                process_name: "telemetry.exe".into(),
                action: AppLockAction::Block,
                outbound_target_id: None,
                include_children: false,
            },
        ];

        // 1. Global Proxy ON + Global TUN OFF + transparent intercept allowed -> app_lock_only TUN!
        let (cfg, owners) = compile_native_runtime_with_intercept(&snapshot, true).unwrap();
        let tun = cfg.tun.unwrap();
        assert!(tun.enabled);
        assert!(tun.app_lock_only);
        assert_eq!(
            owners.get(&format!("icecore-node-{}", node_b.id)),
            Some(&node_b.id)
        );
        let lock = cfg.app_lock.unwrap();
        assert!(matches!(lock.rules[1].action, CoreAppLockAction::Block));

        // 2. Global Proxy OFF (even with selected_id = None) -> Proxifier Standalone Mode!
        snapshot.store.selected_id = None;
        let (standalone, standalone_owners) =
            compile_native_app_lock_standalone(&snapshot).unwrap();
        assert_eq!(standalone.mode, CoreMode::Direct);
        let (guard, _) = compile_mihomo_applock_companion(&snapshot, 10889).unwrap();
        assert!(guard
            .tun
            .as_ref()
            .is_some_and(|tun| tun.enabled && tun.app_lock_only));
        assert_eq!(guard.inbound.mixed_port, None);
        assert!(guard.app_lock.is_some());
        assert_eq!(standalone.inbound.mixed_port, None);
        assert_eq!(standalone.inbound.socks_port, None);
        assert_eq!(standalone.inbound.http_port, None);
        let stun = standalone.tun.unwrap();
        assert!(stun.enabled && stun.app_lock_only);
        assert!(standalone.find_process);
        assert_eq!(
            standalone_owners.get(&format!("icecore-node-{}", node_b.id)),
            Some(&node_b.id)
        );

        // 3. Disabling auto_route prevents standalone Wintun from starting without routing.
        snapshot.desktop_settings.tun_auto_route = false;
        assert!(compile_native_app_lock_standalone(&snapshot).is_none());
    }
}
