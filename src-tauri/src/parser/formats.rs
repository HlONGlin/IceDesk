use serde_json::Value;

use crate::{
    error::{Error, Result},
    models::{Protocol, ServerProfile},
};

use super::ParsedNodes;

/// Parse sing-box JSON (`outbounds` with `"type"`) or Xray/V2Ray JSON (`outbounds` with `"protocol"`).
pub fn parse_json_outbounds(object: &Value) -> Option<ParsedNodes> {
    let outbounds = object.get("outbounds").and_then(Value::as_array)?;
    let mut nodes = Vec::new();
    let mut invalid = 0;
    let mut recognized = false;
    for entry in outbounds {
        let Some(map) = entry.as_object() else {
            continue;
        };
        if let Some(kind) = map.get("type").and_then(Value::as_str) {
            recognized = true;
            if matches!(
                kind,
                "direct" | "block" | "dns" | "selector" | "urltest" | "fallback"
            ) {
                continue;
            }
            match parse_singbox_outbound(kind, map) {
                Some(profile) => nodes.push(profile),
                None => invalid += 1,
            }
        } else if let Some(proto) = map.get("protocol").and_then(Value::as_str) {
            recognized = true;
            if matches!(proto, "freedom" | "blackhole" | "dns" | "loopback") {
                continue;
            }
            match parse_xray_outbound(proto, map) {
                Some(profile) => nodes.push(profile),
                None => invalid += 1,
            }
        }
    }
    recognized.then_some(ParsedNodes {
        nodes,
        invalid,
        custom_yaml: None,
    })
}

fn str_val(map: &serde_json::Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn u16_val(map: &serde_json::Map<String, Value>, key: &str) -> u16 {
    map.get(key)
        .and_then(|v| match v {
            Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
            Value::String(s) => s.parse().ok(),
            _ => None,
        })
        .unwrap_or(0)
}

fn apply_singbox_tls(profile: &mut ServerProfile, tls: &serde_json::Map<String, Value>) {
    if tls.get("enabled").and_then(Value::as_bool) != Some(true) {
        return;
    }
    profile.tls = "tls".into();
    let sni = str_val(tls, "server_name");
    if !sni.is_empty() {
        profile.sni = sni;
    }
    if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
        profile.allow_insecure = true;
    }
    if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
        profile.alpn = alpn
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
    }
    if let Some(utls) = tls.get("utls").and_then(Value::as_object) {
        let fp = str_val(utls, "fingerprint");
        if !fp.is_empty() {
            profile.fingerprint = fp;
        }
    }
    if let Some(reality) = tls.get("reality").and_then(Value::as_object) {
        if reality.get("enabled").and_then(Value::as_bool) == Some(true) {
            profile.tls = "reality".into();
            profile.public_key = str_val(reality, "public_key");
            profile.short_id = str_val(reality, "short_id");
            profile.support_x25519_mlkem768 = reality
                .get("support_x25519mlkem768")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| super::share_links::default_reality_mlkem768(profile));
        }
    }
}

fn apply_singbox_transport(profile: &mut ServerProfile, tr: &serde_json::Map<String, Value>) {
    let kind = str_val(tr, "type").to_ascii_lowercase();
    match kind.as_str() {
        "ws" => {
            profile.network = "ws".into();
            profile.path = str_val(tr, "path");
            if let Some(host) = tr
                .get("headers")
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                .and_then(Value::as_str)
            {
                profile.host = host.to_owned();
            }
            if let Some(max_ed) = tr.get("max_early_data").and_then(Value::as_u64) {
                profile
                    .protocol_options
                    .insert("max-early-data".into(), max_ed.to_string());
            }
            let ed_header = str_val(tr, "early_data_header_name");
            if !ed_header.is_empty() {
                profile
                    .protocol_options
                    .insert("early-data-header-name".into(), ed_header);
            }
        }
        "httpupgrade" => {
            profile.network = "httpupgrade".into();
            profile.path = str_val(tr, "path");
            profile.host = str_val(tr, "host");
        }
        "grpc" => {
            profile.network = "grpc".into();
            profile.service_name = str_val(tr, "service_name");
        }
        "http" => {
            profile.network = "http".into();
            profile.path = str_val(tr, "path");
            if let Some(hosts) = tr.get("host").and_then(Value::as_array) {
                if let Some(first) = hosts.first().and_then(Value::as_str) {
                    profile.host = first.to_owned();
                }
            }
        }
        "xhttp" | "splithttp" => {
            profile.network = "xhttp".into();
            profile.path = str_val(tr, "path");
            profile.host = str_val(tr, "host");
            let mode = str_val(tr, "mode");
            if !mode.is_empty() {
                profile.protocol_options.insert("mode".into(), mode);
            }
        }
        _ => {}
    }
}

fn parse_singbox_outbound(
    kind: &str,
    map: &serde_json::Map<String, Value>,
) -> Option<ServerProfile> {
    let protocol = match kind {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        "hysteria" => Protocol::Hysteria,
        "hysteria2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "wireguard" => Protocol::Wireguard,
        "anytls" => Protocol::Anytls,
        "shadowtls" => Protocol::Shadowtls,
        "snell" => Protocol::Snell,
        "ssh" => Protocol::Ssh,
        "masque" => Protocol::Masque,
        "socks" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => return None,
    };
    let address = str_val(map, "server").trim_matches(['[', ']']).to_owned();
    let port = u16_val(map, "server_port");
    if address.is_empty() || port == 0 {
        return None;
    }
    let tag = str_val(map, "tag");
    let mut profile = ServerProfile {
        name: if tag.is_empty() { address.clone() } else { tag },
        protocol,
        address,
        port,
        uuid: str_val(map, "uuid"),
        password: str_val(map, "password"),
        username: str_val(map, "username"),
        flow: str_val(map, "flow"),
        network: "tcp".into(),
        tls: if matches!(
            protocol,
            Protocol::Trojan
                | Protocol::Hysteria
                | Protocol::Hysteria2
                | Protocol::Tuic
                | Protocol::Anytls
                | Protocol::Shadowtls
                | Protocol::Masque
        ) {
            "tls".into()
        } else {
            "none".into()
        },
        ..ServerProfile::default()
    };

    match protocol {
        Protocol::Shadowsocks => {
            profile.security = str_val(map, "method");
            if profile.security.is_empty() || profile.password.is_empty() {
                return None;
            }
            let plugin = str_val(map, "plugin");
            if !plugin.is_empty() {
                let opts = str_val(map, "plugin_opts");
                profile.protocol_options.insert(
                    "plugin".into(),
                    if opts.is_empty() {
                        plugin
                    } else {
                        format!("{plugin};{opts}")
                    },
                );
            }
            if map.get("udp_over_tcp").and_then(Value::as_bool) == Some(true)
                || map
                    .get("udp_over_tcp")
                    .and_then(|v| v.get("enabled"))
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                profile
                    .protocol_options
                    .insert("udp-over-tcp".into(), "true".into());
            }
        }
        Protocol::Vmess => {
            if profile.uuid.is_empty() {
                return None;
            }
            profile.security = str_val(map, "security");
            if profile.security.is_empty() {
                profile.security = "auto".into();
            }
            profile.alter_id = map.get("alter_id").and_then(Value::as_u64).unwrap_or(0);
        }
        Protocol::Vless => {
            if profile.uuid.is_empty() {
                return None;
            }
        }
        Protocol::Hysteria2 => {
            if profile.password.is_empty() {
                return None;
            }
            if let Some(obfs) = map.get("obfs").and_then(Value::as_object) {
                let kind = str_val(obfs, "type");
                let pw = str_val(obfs, "password");
                if !kind.is_empty() {
                    profile.protocol_options.insert("obfs".into(), kind);
                }
                if !pw.is_empty() {
                    profile.protocol_options.insert("obfs-password".into(), pw);
                }
            }
            if let Some(ports) = map.get("server_ports").and_then(Value::as_array) {
                let joined: Vec<_> = ports
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|p| p.replace(':', "-"))
                    .collect();
                if !joined.is_empty() {
                    profile
                        .protocol_options
                        .insert("ports".into(), joined.join(","));
                }
            }
            let hop = str_val(map, "hop_interval");
            if !hop.is_empty() {
                let secs = hop.trim_end_matches('s').to_owned();
                profile.protocol_options.insert("hop-interval".into(), secs);
            }
        }
        Protocol::Tuic => {
            let cc = str_val(map, "congestion_control");
            if !cc.is_empty() {
                profile
                    .protocol_options
                    .insert("congestion-controller".into(), cc);
            }
            let relay = str_val(map, "udp_relay_mode");
            if !relay.is_empty() {
                profile
                    .protocol_options
                    .insert("udp-relay-mode".into(), relay);
            }
            if map.get("zero_rtt_handshake").and_then(Value::as_bool) == Some(true) {
                profile
                    .protocol_options
                    .insert("reduce-rtt".into(), "true".into());
            }
        }
        Protocol::Wireguard => {
            profile.password = str_val(map, "private_key");
            profile.public_key = str_val(map, "peer_public_key");
            if profile.password.is_empty() || profile.public_key.is_empty() {
                return None;
            }
            if let Some(addrs) = map.get("local_address").and_then(Value::as_array) {
                for addr in addrs.iter().filter_map(Value::as_str) {
                    if addr.contains(':') {
                        profile
                            .protocol_options
                            .insert("ipv6".into(), addr.to_owned());
                    } else {
                        profile
                            .protocol_options
                            .insert("ip".into(), addr.to_owned());
                    }
                }
            }
            let psk = str_val(map, "pre_shared_key");
            if !psk.is_empty() {
                profile
                    .protocol_options
                    .insert("pre-shared-key".into(), psk);
            }
            if let Some(mtu) = map.get("mtu").and_then(Value::as_u64) {
                profile
                    .protocol_options
                    .insert("mtu".into(), mtu.to_string());
            }
            if let Some(res) = map.get("reserved").and_then(Value::as_array) {
                let bytes: Vec<_> = res
                    .iter()
                    .filter_map(Value::as_u64)
                    .map(|n| n.to_string())
                    .collect();
                if bytes.len() == 3 {
                    profile
                        .protocol_options
                        .insert("reserved".into(), bytes.join(","));
                }
            }
        }
        Protocol::Shadowtls => {
            if let Some(ver) = map.get("version").and_then(Value::as_u64) {
                profile
                    .protocol_options
                    .insert("version".into(), ver.to_string());
            }
        }
        Protocol::Ssh => {
            if profile.username.is_empty() {
                profile.username = str_val(map, "user");
            }
            let pk = str_val(map, "private_key");
            if !pk.is_empty() {
                profile.protocol_options.insert("private-key".into(), pk);
            }
            let pass = str_val(map, "private_key_passphrase");
            if !pass.is_empty() {
                profile
                    .protocol_options
                    .insert("private-key-passphrase".into(), pass);
            }
            if let Some(hks) = map.get("host_key").and_then(Value::as_array) {
                let joined: Vec<_> = hks.iter().filter_map(Value::as_str).collect();
                if !joined.is_empty() {
                    profile
                        .protocol_options
                        .insert("host-key".into(), joined.join(","));
                }
            }
        }
        Protocol::Masque => {
            let mode = str_val(map, "mode");
            if !mode.is_empty() {
                profile.protocol_options.insert("mode".into(), mode);
            }
            let uri = str_val(map, "uri_template");
            if !uri.is_empty() {
                profile.protocol_options.insert("uri-template".into(), uri);
            }
            let pk = str_val(map, "private_key");
            if !pk.is_empty() {
                profile.password = pk.clone();
                profile.protocol_options.insert("private-key".into(), pk);
            }
            let pubk = str_val(map, "peer_public_key");
            if !pubk.is_empty() {
                profile.public_key = pubk;
            }
            if let Some(addrs) = map.get("local_address").and_then(Value::as_array) {
                for addr in addrs.iter().filter_map(Value::as_str) {
                    if addr.contains(':') {
                        profile
                            .protocol_options
                            .insert("ipv6".into(), addr.to_owned());
                    } else {
                        profile
                            .protocol_options
                            .insert("ip".into(), addr.to_owned());
                    }
                }
            }
        }
        _ => {}
    }

    if let Some(tls) = map.get("tls").and_then(Value::as_object) {
        apply_singbox_tls(&mut profile, tls);
    }
    if let Some(tr) = map.get("transport").and_then(Value::as_object) {
        apply_singbox_transport(&mut profile, tr);
    }
    Some(profile)
}

fn parse_xray_outbound(
    proto: &str,
    map: &serde_json::Map<String, Value>,
) -> Option<ServerProfile> {
    let settings = map.get("settings").and_then(Value::as_object)?;
    let tag = str_val(map, "tag");
    let mut profile = match proto {
        "vless" | "vmess" => {
            let vnext = settings
                .get("vnext")
                .and_then(Value::as_array)?
                .first()?
                .as_object()?;
            let user = vnext
                .get("users")
                .and_then(Value::as_array)?
                .first()?
                .as_object()?;
            let address = str_val(vnext, "address");
            let port = u16_val(vnext, "port");
            if address.is_empty() || port == 0 {
                return None;
            }
            ServerProfile {
                name: if tag.is_empty() { address.clone() } else { tag },
                protocol: if proto == "vless" {
                    Protocol::Vless
                } else {
                    Protocol::Vmess
                },
                address,
                port,
                uuid: str_val(user, "id"),
                flow: str_val(user, "flow"),
                encryption: str_val(user, "encryption"),
                security: {
                    let s = str_val(user, "security");
                    if s.is_empty() {
                        "auto".into()
                    } else {
                        s
                    }
                },
                alter_id: user.get("alterId").and_then(Value::as_u64).unwrap_or(0),
                network: "tcp".into(),
                tls: "none".into(),
                ..ServerProfile::default()
            }
        }
        "trojan" | "shadowsocks" | "socks" | "http" => {
            let server = settings
                .get("servers")
                .and_then(Value::as_array)?
                .first()?
                .as_object()?;
            let address = str_val(server, "address");
            let port = u16_val(server, "port");
            if address.is_empty() || port == 0 {
                return None;
            }
            let protocol = match proto {
                "trojan" => Protocol::Trojan,
                "shadowsocks" => Protocol::Shadowsocks,
                "socks" => Protocol::Socks,
                _ => Protocol::Http,
            };
            let mut p = ServerProfile {
                name: if tag.is_empty() { address.clone() } else { tag },
                protocol,
                address,
                port,
                password: str_val(server, "password"),
                security: str_val(server, "method"),
                network: "tcp".into(),
                tls: if protocol == Protocol::Trojan {
                    "tls".into()
                } else {
                    "none".into()
                },
                ..ServerProfile::default()
            };
            if let Some(user) = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|u| u.first())
                .and_then(Value::as_object)
            {
                p.username = str_val(user, "user");
                p.password = str_val(user, "pass");
            }
            p
        }
        _ => return None,
    };

    if let Some(stream) = map.get("streamSettings").and_then(Value::as_object) {
        let net = str_val(stream, "network").to_ascii_lowercase();
        if !net.is_empty() {
            profile.network = if net == "raw" { "tcp".into() } else { net };
        }
        let sec = str_val(stream, "security").to_ascii_lowercase();
        if sec == "tls" {
            profile.tls = "tls".into();
            if let Some(tls) = stream.get("tlsSettings").and_then(Value::as_object) {
                profile.sni = str_val(tls, "serverName");
                profile.fingerprint = str_val(tls, "fingerprint");
                profile.allow_insecure = tls
                    .get("allowInsecure")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                    profile.alpn = alpn
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",");
                }
            }
        } else if sec == "reality" {
            profile.tls = "reality".into();
            if let Some(r) = stream.get("realitySettings").and_then(Value::as_object) {
                profile.sni = str_val(r, "serverName");
                profile.fingerprint = str_val(r, "fingerprint");
                profile.public_key = str_val(r, "publicKey");
                profile.short_id = str_val(r, "shortId");
                profile.spider_x = str_val(r, "spiderX");
                profile.support_x25519_mlkem768 =
                    super::share_links::default_reality_mlkem768(&profile);
            }
        }
        if let Some(ws) = stream.get("wsSettings").and_then(Value::as_object) {
            profile.path = str_val(ws, "path");
            profile.host = str_val(ws, "host");
            if profile.host.is_empty() {
                if let Some(h) = ws
                    .get("headers")
                    .and_then(|hdr| hdr.get("Host"))
                    .and_then(Value::as_str)
                {
                    profile.host = h.to_owned();
                }
            }
        }
        if let Some(hu) = stream.get("httpupgradeSettings").and_then(Value::as_object) {
            profile.path = str_val(hu, "path");
            profile.host = str_val(hu, "host");
        }
        if let Some(xh) = stream
            .get("xhttpSettings")
            .or_else(|| stream.get("splithttpSettings"))
            .and_then(Value::as_object)
        {
            profile.path = str_val(xh, "path");
            profile.host = str_val(xh, "host");
            let mode = str_val(xh, "mode");
            if !mode.is_empty() {
                profile.protocol_options.insert("mode".into(), mode);
            }
        }
        if let Some(grpc) = stream.get("grpcSettings").and_then(Value::as_object) {
            profile.service_name = str_val(grpc, "serviceName");
        }
        if let Some(h2) = stream.get("httpSettings").and_then(Value::as_object) {
            profile.path = str_val(h2, "path");
            if let Some(hosts) = h2.get("host").and_then(Value::as_array) {
                if let Some(first) = hosts.first().and_then(Value::as_str) {
                    profile.host = first.to_owned();
                }
            }
        }
    }
    Some(profile)
}

/// Parse WireGuard `.conf` INI format (`[Interface]` + `[Peer]`).
pub fn parse_wireguard_conf(text: &str) -> Option<ParsedNodes> {
    if !text.contains("[Interface]") || !text.contains("[Peer]") {
        return None;
    }
    let mut section = "";
    let mut private_key = String::new();
    let mut ipv4 = String::new();
    let mut ipv6 = String::new();
    let mut mtu = String::new();
    let mut keepalive = String::new();
    let mut amnezia_opts: Vec<(String, String)> = Vec::new();
    let mut public_key = String::new();
    let mut psk = String::new();
    let mut endpoint = String::new();

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section, key.as_str()) {
            ("[Interface]", "privatekey") => private_key = val.to_owned(),
            ("[Interface]", "address") => {
                for addr in val.split(',').map(str::trim) {
                    if addr.contains(':') && ipv6.is_empty() {
                        ipv6 = addr.to_owned();
                    } else if !addr.contains(':') && ipv4.is_empty() {
                        ipv4 = addr.to_owned();
                    }
                }
            }
            ("[Interface]", "mtu") => mtu = val.to_owned(),
            (
                "[Interface]",
                "jc" | "jmin" | "jmax" | "s1" | "s2" | "h1" | "h2" | "h3" | "h4",
            ) => amnezia_opts.push((key, val.to_owned())),
            ("[Peer]", "publickey") if public_key.is_empty() => public_key = val.to_owned(),
            ("[Peer]", "presharedkey") if psk.is_empty() => psk = val.to_owned(),
            ("[Peer]", "endpoint") if endpoint.is_empty() => endpoint = val.to_owned(),
            ("[Peer]", "persistentkeepalive") if keepalive.is_empty() => {
                keepalive = val.to_owned()
            }
            _ => {}
        }
    }
    let (host, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split_once("]:")?
    } else {
        endpoint.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    if host.is_empty() || port == 0 || private_key.is_empty() || public_key.is_empty() {
        return None;
    }
    let mut profile = ServerProfile {
        name: format!("WireGuard {host}"),
        protocol: Protocol::Wireguard,
        address: host.to_owned(),
        port,
        password: private_key.clone(),
        public_key,
        network: "tcp".into(),
        tls: "none".into(),
        ..ServerProfile::default()
    };
    profile
        .protocol_options
        .insert("private-key".into(), private_key);
    if !ipv4.is_empty() {
        profile.protocol_options.insert("ip".into(), ipv4);
    }
    if !ipv6.is_empty() {
        profile.protocol_options.insert("ipv6".into(), ipv6);
    }
    if !psk.is_empty() {
        profile.protocol_options.insert("pre-shared-key".into(), psk);
    }
    if !mtu.is_empty() {
        profile.protocol_options.insert("mtu".into(), mtu);
    }
    if !keepalive.is_empty() {
        profile
            .protocol_options
            .insert("keepalive".into(), keepalive);
    }
    for (k, v) in amnezia_opts {
        profile
            .protocol_options
            .insert(format!("amnezia-{k}"), v);
    }
    Some(ParsedNodes {
        nodes: vec![profile],
        invalid: 0,
        custom_yaml: None,
    })
}

/// Parse Surge / Loon / Quantumult X proxy lines.
pub fn parse_surge_or_qx(text: &str) -> Result<Option<ParsedNodes>> {
    let mut nodes = Vec::new();
    let mut invalid = 0;
    let mut saw_candidate = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        let lower_lhs = lhs.to_ascii_lowercase();
        // Quantumult X style: shadowsocks=host:port, method=..., password=..., tag=...
        if matches!(
            lower_lhs.as_str(),
            "shadowsocks" | "trojan" | "vmess" | "vless" | "http" | "socks5"
        ) {
            saw_candidate = true;
            match parse_qx_line(&lower_lhs, rhs) {
                Some(profile) => nodes.push(profile),
                None => invalid += 1,
            }
            continue;
        }
        // Surge / Loon style: Name = ss/snell/trojan/vmess/hysteria2/tuic, server, port, ...
        let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
        if parts.len() >= 3 {
            let kind = parts[0].to_ascii_lowercase();
            if matches!(
                kind.as_str(),
                "ss" | "custom"
                    | "snell"
                    | "trojan"
                    | "vmess"
                    | "vless"
                    | "hysteria2"
                    | "tuic"
                    | "tuic-v5"
                    | "http"
                    | "https"
                    | "socks5"
                    | "socks5-tls"
            ) {
                saw_candidate = true;
                match parse_surge_line(lhs, &kind, &parts[1..]) {
                    Some(profile) => nodes.push(profile),
                    None => invalid += 1,
                }
            }
        }
    }

    if !saw_candidate {
        return Ok(None);
    }
    if nodes.is_empty() {
        return Err(Error::NoNodes);
    }
    Ok(Some(ParsedNodes {
        nodes,
        invalid,
        custom_yaml: None,
    }))
}

fn parse_surge_line(name: &str, kind: &str, args: &[&str]) -> Option<ServerProfile> {
    let address = args.first()?.trim_matches(['[', ']']).to_owned();
    let port: u16 = args.get(1)?.parse().ok()?;
    if address.is_empty() || port == 0 {
        return None;
    }
    let protocol = match kind {
        "ss" | "custom" => Protocol::Shadowsocks,
        "snell" => Protocol::Snell,
        "trojan" => Protocol::Trojan,
        "vmess" => Protocol::Vmess,
        "vless" => Protocol::Vless,
        "hysteria2" => Protocol::Hysteria2,
        "tuic" | "tuic-v5" => Protocol::Tuic,
        "http" | "https" => Protocol::Http,
        "socks5" | "socks5-tls" => Protocol::Socks,
        _ => return None,
    };
    let mut profile = ServerProfile {
        name: name.to_owned(),
        protocol,
        address,
        port,
        network: "tcp".into(),
        tls: if matches!(
            kind,
            "trojan" | "hysteria2" | "tuic" | "tuic-v5" | "https" | "socks5-tls"
        ) {
            "tls".into()
        } else {
            "none".into()
        },
        ..ServerProfile::default()
    };
    let mut obfs_mode = String::new();
    let mut obfs_host = String::new();
    for field in &args[2..] {
        let Some((k, v)) = field.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"');
        match key.as_str() {
            "encrypt-method" | "cipher" => profile.security = val.to_owned(),
            "password" | "psk" => profile.password = val.to_owned(),
            "username" => {
                if matches!(protocol, Protocol::Vmess | Protocol::Vless | Protocol::Tuic) {
                    profile.uuid = val.to_owned();
                } else {
                    profile.username = val.to_owned();
                }
            }
            "uuid" => profile.uuid = val.to_owned(),
            "sni" => profile.sni = val.to_owned(),
            "tls" if val.eq_ignore_ascii_case("true") => profile.tls = "tls".into(),
            "skip-cert-verify" if val.eq_ignore_ascii_case("true") => {
                profile.allow_insecure = true;
            }
            "ws" if val.eq_ignore_ascii_case("true") => profile.network = "ws".into(),
            "ws-path" => profile.path = val.to_owned(),
            "ws-headers" => {
                if let Some(host) = val.strip_prefix("Host:").or_else(|| val.strip_prefix("host:")) {
                    profile.host = host.trim().to_owned();
                }
            }
            "version" if protocol == Protocol::Snell => {
                profile
                    .protocol_options
                    .insert("version".into(), val.to_owned());
            }
            "obfs" => obfs_mode = val.to_owned(),
            "obfs-host" => obfs_host = val.to_owned(),
            "obfs-password" => {
                profile
                    .protocol_options
                    .insert("obfs-password".into(), val.to_owned());
            }
            "port-hopping" => {
                profile
                    .protocol_options
                    .insert("ports".into(), val.replace(';', ","));
            }
            "token" if protocol == Protocol::Tuic => {
                profile
                    .protocol_options
                    .insert("token".into(), val.to_owned());
            }
            _ => {}
        }
    }
    if !obfs_mode.is_empty() {
        match protocol {
            Protocol::Shadowsocks => {
                let mut opts = format!("obfs;obfs={obfs_mode}");
                if !obfs_host.is_empty() {
                    opts.push_str(&format!(";obfs-host={obfs_host}"));
                }
                profile.protocol_options.insert("plugin".into(), opts);
            }
            Protocol::Snell => {
                profile
                    .protocol_options
                    .insert("obfs-mode".into(), obfs_mode);
                if !obfs_host.is_empty() {
                    profile
                        .protocol_options
                        .insert("obfs-host".into(), obfs_host);
                }
            }
            Protocol::Hysteria2 => {
                profile.protocol_options.insert("obfs".into(), obfs_mode);
            }
            _ => {}
        }
    }
    Some(profile)
}

fn parse_qx_line(kind: &str, rhs: &str) -> Option<ServerProfile> {
    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
    let endpoint = parts.first()?;
    let (host, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split_once("]:")?
    } else {
        endpoint.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    let protocol = match kind {
        "shadowsocks" => Protocol::Shadowsocks,
        "trojan" => Protocol::Trojan,
        "vmess" => Protocol::Vmess,
        "vless" => Protocol::Vless,
        "http" => Protocol::Http,
        "socks5" => Protocol::Socks,
        _ => return None,
    };
    let mut profile = ServerProfile {
        name: host.to_owned(),
        protocol,
        address: host.to_owned(),
        port,
        network: "tcp".into(),
        tls: if protocol == Protocol::Trojan {
            "tls".into()
        } else {
            "none".into()
        },
        ..ServerProfile::default()
    };
    let mut obfs = String::new();
    let mut obfs_host = String::new();
    let mut obfs_uri = String::new();
    for field in &parts[1..] {
        let Some((k, v)) = field.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"');
        match key.as_str() {
            "method" => profile.security = val.to_owned(),
            "password" => {
                if matches!(protocol, Protocol::Vmess | Protocol::Vless) {
                    profile.uuid = val.to_owned();
                } else {
                    profile.password = val.to_owned();
                }
            }
            "tag" if !val.is_empty() => profile.name = val.to_owned(),
            "tls-host" => profile.sni = val.to_owned(),
            "over-tls" if val.eq_ignore_ascii_case("true") => profile.tls = "tls".into(),
            "tls-verification" if val.eq_ignore_ascii_case("false") => {
                profile.allow_insecure = true;
            }
            "obfs" => obfs = val.to_owned(),
            "obfs-host" => obfs_host = val.to_owned(),
            "obfs-uri" => obfs_uri = val.to_owned(),
            _ => {}
        }
    }
    match obfs.as_str() {
        "ws" | "wss" => {
            if obfs == "wss" {
                profile.tls = "tls".into();
            }
            if protocol == Protocol::Shadowsocks {
                let mut opts = format!(
                    "v2ray-plugin;mode=websocket{}",
                    if obfs == "wss" { ";tls" } else { "" }
                );
                if !obfs_host.is_empty() {
                    opts.push_str(&format!(";host={obfs_host}"));
                }
                if !obfs_uri.is_empty() {
                    opts.push_str(&format!(";path={obfs_uri}"));
                }
                profile.protocol_options.insert("plugin".into(), opts);
            } else {
                profile.network = "ws".into();
                profile.host = obfs_host;
                profile.path = obfs_uri;
            }
        }
        "http" | "tls" if protocol == Protocol::Shadowsocks => {
            let mut opts = format!("obfs;obfs={obfs}");
            if !obfs_host.is_empty() {
                opts.push_str(&format!(";obfs-host={obfs_host}"));
            }
            profile.protocol_options.insert("plugin".into(), opts);
        }
        _ => {}
    }
    Some(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_singbox_and_xray_json_outbounds() {
        let singbox = r#"{
            "outbounds": [
                {"type":"direct","tag":"direct"},
                {
                    "type": "vless",
                    "tag": "sb-reality",
                    "server": "edge.example",
                    "server_port": 443,
                    "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.apple.com",
                        "utls": {"enabled": true, "fingerprint": "chrome"},
                        "reality": {"enabled": true, "public_key": "abc", "short_id": "0102"}
                    }
                },
                {
                    "type": "hysteria2",
                    "tag": "sb-hy2",
                    "server": "hy.example",
                    "server_port": 8443,
                    "server_ports": ["20000:20010"],
                    "hop_interval": "30s",
                    "password": "secret"
                }
            ]
        }"#;
        let parsed = parse_json_outbounds(&serde_json::from_str(singbox).unwrap()).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0].protocol, Protocol::Vless);
        assert_eq!(parsed.nodes[0].tls, "reality");
        assert_eq!(parsed.nodes[1].protocol, Protocol::Hysteria2);
        assert_eq!(
            parsed.nodes[1].protocol_options.get("ports").map(String::as_str),
            Some("20000-20010")
        );

        let xray = r#"{
            "outbounds": [
                {
                    "tag": "xr-vless",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "x.example", "port": 443, "users": [{"id": "00112233-4455-6677-8899-aabbccddeeff"}]}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {"serverName": "x.example"},
                        "xhttpSettings": {"path": "/x", "mode": "packet-up"}
                    }
                }
            ]
        }"#;
        let parsed = parse_json_outbounds(&serde_json::from_str(xray).unwrap()).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].network, "xhttp");
        assert_eq!(
            parsed.nodes[0].protocol_options.get("mode").map(String::as_str),
            Some("packet-up")
        );
    }

    #[test]
    fn parses_wireguard_conf_and_surge_qx_lines() {
        let wg = "[Interface]\nPrivateKey = privkey=\nAddress = 10.0.0.2/32, fd00::2/128\nMTU = 1280\n\n[Peer]\nPublicKey = pubkey=\nEndpoint = wg.example:51820\n";
        let parsed = parse_wireguard_conf(wg).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].protocol, Protocol::Wireguard);
        assert_eq!(
            parsed.nodes[0].protocol_options.get("ipv6").map(String::as_str),
            Some("fd00::2/128")
        );

        let lines = "HK Snell = snell, snell.example, 6160, psk=secret, version=4, obfs=http, obfs-host=bing.com\nshadowsocks=ss.example:8388, method=aes-128-gcm, password=pass, obfs=tls, obfs-host=apple.com, tag=QX-SS\n";
        let parsed = parse_surge_or_qx(lines).unwrap().unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0].protocol, Protocol::Snell);
        assert_eq!(parsed.nodes[1].protocol, Protocol::Shadowsocks);
        assert!(parsed.nodes[1]
            .protocol_options
            .get("plugin")
            .is_some_and(|p| p.contains("obfs=tls")));
    }
}
