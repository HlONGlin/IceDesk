use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde_json::{json, Map, Value};
use url::Url;

use crate::{
    error::{Error, Result},
    models::*,
    parser::{clash_yaml::checked_value, share_links},
    services::updater,
    storage::db::Snapshot,
};

pub type Object = Map<String, Value>;
pub type TestNodes = HashMap<String, u16>;
pub type ProxyOwners = HashMap<String, String>;

pub struct RuntimeConfig {
    pub config: Value,
    pub owners: ProxyOwners,
    pub selector_targets: HashMap<String, String>,
    pub logical_mode: RoutingMode,
}

pub fn test_config(
    snapshot: &Snapshot,
    nodes: &[(&str, u16)],
    udp_target: Option<&str>,
    outbound_interface: Option<&str>,
) -> Result<(Value, TestNodes)> {
    let mut compiler = Compiler::new(&snapshot.store);
    let mut mappings = HashMap::new();
    let mut listeners = Vec::new();
    for (id, port) in nodes {
        let checkpoint = (compiler.proxies.len(), compiler.groups.len());
        if !compiler.profiles.contains_key(id) {
            continue;
        }
        if let Ok(name) = compiler.node_with_hops(id) {
            let mut listener = json!({"name":format!("test-{port}"),"type":"http","listen":"127.0.0.1","port":port,"proxy":name});
            if let Some(target) = udp_target {
                listener["type"] = json!("tunnel");
                listener["network"] = json!(["udp"]);
                listener["target"] = json!(target);
            }
            listeners.push(listener);
            mappings.insert((*id).into(), *port);
        } else {
            compiler.rollback(checkpoint);
        }
    }
    if mappings.is_empty() {
        return Err(Error::NoNodes);
    }
    let mut default_dns = Vec::new();
    for server in &snapshot.app_settings.dns_servers {
        let clean = dns_address(server, None);
        let clean = clean.trim();
        if !clean.is_empty()
            && clean.parse::<IpAddr>().is_ok()
            && !default_dns.iter().any(|existing| existing == clean)
        {
            default_dns.push(clean.to_owned());
        }
    }
    for fallback in ["223.5.5.5", "119.29.29.29"] {
        if !default_dns.iter().any(|existing| existing == fallback) {
            default_dns.push(fallback.into());
        }
    }
    let mut direct_dns = Vec::new();
    let mut push_direct_dns = |entry: &str| {
        let clean = dns_address(entry, None);
        let clean = clean.trim();
        if !clean.is_empty() && !direct_dns.iter().any(|existing| existing == clean) {
            direct_dns.push(clean.to_owned());
        }
    };
    if !snapshot.desktop_settings.proxy_server_dns.trim().is_empty() {
        push_direct_dns(&snapshot.desktop_settings.proxy_server_dns);
    }
    push_direct_dns(&snapshot.app_settings.domestic_dns);
    push_direct_dns("https://223.5.5.5/dns-query");
    push_direct_dns("https://1.12.12.12/dns-query");
    let mut config = json!({
        "mode": "rule",
        "log-level": "silent",
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "ipv6": snapshot.app_settings.ipv6_enabled,
        "dns": {
            "enable": true,
            "ipv6": snapshot.app_settings.ipv6_enabled,
            "enhanced-mode": "redir-host",
            "default-nameserver": default_dns,
            "proxy-server-nameserver": direct_dns,
            "nameserver": direct_dns,
        },
        "proxies": compiler.proxies,
        "proxy-groups": compiler.groups,
        "listeners": listeners,
        "rules": ["MATCH,REJECT"],
    });
    if let Some(interface) = outbound_interface
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        config["interface-name"] = json!(interface);
    }
    Ok((config, mappings))
}

pub fn check_settings(app: &AppSettings, desktop: &DesktopSettings) -> Result<()> {
    runtime_settings(app, desktop, 0, "")?;
    if desktop.config_override_yaml_enabled {
        yaml_object(&desktop.config_override_yaml)?;
    }
    Ok(())
}

pub fn has_active_app_locks(desktop: &DesktopSettings) -> bool {
    desktop.app_locks_enabled
        && desktop
            .app_locks
            .iter()
            .any(|rule| rule.enabled && !rule.target.trim().is_empty())
}

pub fn build(snapshot: &Snapshot, port: u16, secret: &str) -> Result<Value> {
    compile(snapshot, port, secret).map(|runtime| runtime.config)
}

pub fn compile(snapshot: &Snapshot, port: u16, secret: &str) -> Result<RuntimeConfig> {
    compile_with_mode(snapshot, port, secret, None)
}

pub fn compile_with_mode(
    snapshot: &Snapshot,
    port: u16,
    secret: &str,
    mode_override: Option<RoutingMode>,
) -> Result<RuntimeConfig> {
    let active = snapshot
        .store
        .selected_id
        .as_deref()
        .ok_or(Error::NoActiveServer)?;
    let active = snapshot
        .store
        .servers
        .iter()
        .find(|node| node.id == active)
        .ok_or(Error::NoActiveServer)?;
    let app = &snapshot.app_settings;
    let desktop = &snapshot.desktop_settings;
    let route = desktop
        .routing_profiles
        .iter()
        .find(|route| route.id == desktop.active_routing_profile_id);
    let mode = mode_override.unwrap_or_else(|| route.map_or(app.routing_mode, |route| route.mode));
    let mut runtime = runtime_settings(app, desktop, port, secret)?;
    if let Some(raw) = active.custom_raw_yaml.as_deref() {
        let mut raw = yaml_object(raw)?;
        protect_host(&mut raw);
        // Preserve the author's routing, DNS, providers and native proxy groups.
        for (key, value) in runtime {
            if MANAGED_KEYS.contains(&key.as_str()) || !raw.contains_key(&key) {
                raw.insert(key, value);
            }
        }
        if let Some(proxies) = raw.get_mut("proxies").and_then(Value::as_array_mut) {
            for proxy in proxies.iter_mut() {
                normalize_proxy(proxy.as_object_mut().ok_or(Error::InvalidYaml)?)?;
            }
            check_dialers(proxies)?;
        }
        let mut raw_logical_mode = mode;
        if has_active_app_locks(desktop) {
            if desktop.app_locks.iter().any(|r| {
                r.enabled && r.action == AppLockAction::Proxy && r.outbound_target_id.is_some()
            }) {
                return Err(Error::Mapping(
                    "App Lock custom node targets are not supported with raw Clash YAML profiles",
                ));
            }
            let mut dummy_compiler = Compiler::new(&snapshot.store);
            let app_lock_rules = compile_app_locks(&desktop.app_locks, &mut dummy_compiler)?;
            if desktop.app_locks.iter().any(|r| r.enabled && r.action == AppLockAction::Proxy)
                && !object_defines_outbound(&raw, "PROXY")
            {
                return Err(Error::Mapping(
                    "App Lock Proxy-Only requires a PROXY group or proxy in custom Clash YAML",
                ));
            }
            raw_logical_mode = enforce_app_lock_on_object(
                &mut raw,
                &app_lock_rules,
                mode_override,
                desktop.app_lock_bypass_lan,
            );
            validate_proxy_only_outbounds(&raw, &app_lock_rules)?;
        }
        return Ok(RuntimeConfig {
            config: Value::Object(raw),
            owners: ProxyOwners::new(),
            selector_targets: HashMap::new(),
            logical_mode: raw_logical_mode,
        });
    }
    const MAX_FAST_SELECTORS: usize = 256;
    let mut compiler = Compiler::new(&snapshot.store);
    let active_name = compiler.node_with_hops(&active.id)?;
    let fast_selection = matches!(mode, RoutingMode::Rule | RoutingMode::Global)
        && !desktop.config_override_yaml_enabled;
    let mut selector_targets = HashMap::new();
    if fast_selection {
        selector_targets.insert(active.id.clone(), active_name.clone());
    }
    let mut candidate_names = HashSet::from([active_name.clone()]);
    let mut candidates = vec![active_name];
    let group = active
        .subscription_id
        .as_deref()
        .or(active.group_id.as_deref());
    let same_group = snapshot.store.servers.iter().filter(|item| {
        item.id != active.id
            && item.custom_raw_yaml.is_none()
            && item.subscription_id.as_deref().or(item.group_id.as_deref()) == group
    });
    let other_groups = snapshot.store.servers.iter().filter(|item| {
        item.id != active.id
            && item.custom_raw_yaml.is_none()
            && item.subscription_id.as_deref().or(item.group_id.as_deref()) != group
    });
    for other in same_group.chain(other_groups) {
        if candidates.len() >= MAX_FAST_SELECTORS {
            break;
        }
        // A malformed inactive profile needs repair when explicitly selected. Keep it out of PROXY.
        let checkpoint = (compiler.proxies.len(), compiler.groups.len());
        match compiler.node_with_hops(&other.id) {
            Ok(outbound) => {
                if fast_selection {
                    selector_targets.insert(other.id.clone(), outbound.clone());
                }
                if candidate_names.insert(outbound.clone()) {
                    candidates.push(outbound);
                }
            }
            Err(_) => compiler.rollback(checkpoint),
        }
    }
    for id in snapshot
        .store
        .local_groups
        .iter()
        .filter(|group| group.balance_strategy.is_some() || !group.balance_node_ids.is_empty())
        .map(|group| group.id.as_str())
        .chain(
            snapshot
                .store
                .subscriptions
                .iter()
                .filter(|group| {
                    group.balance_strategy.is_some() || !group.balance_node_ids.is_empty()
                })
                .map(|group| group.id.as_str()),
        )
    {
        let checkpoint = (compiler.proxies.len(), compiler.groups.len());
        if compiler.group(id).is_err() {
            compiler.rollback(checkpoint);
        }
    }
    let app_lock_rules = if desktop.app_locks_enabled {
        compile_app_locks(&desktop.app_locks, &mut compiler)?
    } else {
        Vec::new()
    };
    let has_app_locks = !app_lock_rules.is_empty();
    let mut rules = Vec::new();
    if has_app_locks && desktop.app_lock_bypass_lan {
        rules.extend(app_lock_lan_bypass_rules().iter().map(|r| (*r).to_owned()));
    }
    rules.extend(app_lock_rules.iter().cloned());

    let mut dns_policy = Object::new();
    let mut direct_fake_ip_filters: Vec<String> = Vec::new();
    let domestic = dns_address(&app.domestic_dns, Some("DIRECT"));
    let mut providers = Object::new();
    if mode == RoutingMode::Rule {
        for rule in route
            .map_or(&app.routing_rules, |profile| &profile.rules)
            .iter()
            .filter(|rule| rule.enabled)
        {
            if let Some(compiled) = compile_rule(rule, &mut compiler)? {
                rules.push(compiled);
            }
            if rule.action == RouteAction::Direct && rule.outbound_target_id.is_none() {
                for domain in &rule.domains {
                    let (kind, domain) = domain_parts(domain);
                    let key = match kind {
                        "DOMAIN" => domain.to_owned(),
                        "DOMAIN-SUFFIX" => format!("+.{domain}"),
                        "GEOSITE" => format!("geosite:{domain}"),
                        _ => continue,
                    };
                    if matches!(kind, "DOMAIN" | "DOMAIN-SUFFIX")
                        && !direct_fake_ip_filters.contains(&key)
                    {
                        direct_fake_ip_filters.push(key.clone());
                    }
                    dns_policy.insert(key, json!([domestic]));
                }
            }
        }
        let (remote_prov, provider_rules) = remote_providers(&app.remote_rule_sets)?;
        providers = remote_prov;
        rules.extend(provider_rules);
    }
    rules.push(format!(
        "MATCH,{}",
        if mode == RoutingMode::Direct
            || (mode == RoutingMode::Rule && route.is_some_and(|profile| profile.id == "blocklist"))
        {
            "DIRECT"
        } else {
            "PROXY"
        }
    ));
    let effective_mode = if has_app_locks && mode != RoutingMode::Rule {
        RoutingMode::Rule
    } else {
        mode
    };
    runtime.insert("mode".into(), json!(mode_text(effective_mode)));
    if has_app_locks {
        runtime.insert("find-process-mode".into(), json!("always"));
    }
    runtime.insert("geox-url".into(), geo_urls(&desktop.geo_source_mirror));
    runtime.insert("proxies".into(), json!(compiler.proxies));
    let mut groups = vec![json!({"name":"PROXY", "type":"select", "proxies":candidates})];
    groups.extend(compiler.groups);
    // Mihomo's implicit GLOBAL starts at DIRECT. Follow the active IceDesk selector instead.
    groups.push(json!({"name":"GLOBAL", "type":"select", "proxies":["PROXY"]}));
    runtime.insert("proxy-groups".into(), Value::Array(groups));
    runtime.insert("rules".into(), json!(rules));
    if !providers.is_empty() {
        runtime.insert("rule-providers".into(), Value::Object(providers));
    }
    if let Some(dns) = runtime.get_mut("dns").and_then(Value::as_object_mut) {
        if !desktop.custom_dns_yaml_enabled {
            dns.insert("nameserver-policy".into(), Value::Object(dns_policy));
            if !direct_fake_ip_filters.is_empty() {
                let filters = dns
                    .entry("fake-ip-filter")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = filters.as_array_mut() {
                    for entry in direct_fake_ip_filters {
                        if !arr.iter().any(|v| v.as_str() == Some(entry.as_str())) {
                            arr.push(json!(entry));
                        }
                    }
                }
            }
        }
    }
    if desktop.config_override_yaml_enabled {
        let mut overrides = yaml_object(&desktop.config_override_yaml)?;
        protect_host(&mut overrides);
        for key in MANAGED_KEYS {
            overrides.remove(*key);
        }
        merge(&mut runtime, overrides);
        if let Some(proxies) = runtime.get_mut("proxies").and_then(Value::as_array_mut) {
            for proxy in proxies.iter_mut() {
                normalize_proxy(proxy.as_object_mut().ok_or(Error::InvalidYaml)?)?;
            }
            check_dialers(proxies)?;
        }
        if has_app_locks {
            enforce_app_lock_on_object(
                &mut runtime,
                &app_lock_rules,
                Some(mode),
                desktop.app_lock_bypass_lan,
            );
            validate_proxy_only_outbounds(&runtime, &app_lock_rules)?;
        }
    }
    let owners = compiler
        .emitted
        .into_iter()
        .map(|((id, _), name)| (name, id))
        .collect();
    Ok(RuntimeConfig {
        config: Value::Object(runtime),
        owners,
        selector_targets,
        logical_mode: mode,
    })
}

pub(super) fn geo_urls(mirror: &str) -> Value {
    json!({
        "geosite": updater::geo_url("geosite.dat", mirror),
        "geoip": updater::geo_url("geoip.dat", mirror),
        "mmdb": updater::geo_url("country.mmdb", mirror),
    })
}

const MANAGED_KEYS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "authentication",
    "skip-auth-prefixes",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "listeners",
    "tun",
    "log-level",
    "external-controller",
    "secret",
];

fn protect_host(object: &mut Object) {
    for key in [
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-cors",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "tunnels",
        "interface-name",
    ] {
        object.remove(key);
    }
    for key in MANAGED_KEYS {
        object.remove(*key);
    }
}

fn yaml_object(text: &str) -> Result<Object> {
    serde_json::to_value(checked_value(text)?)?
        .as_object()
        .cloned()
        .ok_or(Error::InvalidYaml)
}

fn merge(base: &mut Object, updates: Object) {
    for (key, value) in updates {
        if let (Some(existing), Some(updates)) = (
            base.get_mut(&key).and_then(Value::as_object_mut),
            value.as_object(),
        ) {
            merge(existing, updates.clone());
        } else {
            base.insert(key, value);
        }
    }
}

pub fn mode_text(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

fn dns_address(value: &str, via: Option<&str>) -> String {
    let text = value.split('#').next().unwrap_or(value);
    match via {
        Some(via) => format!("{text}#{via}"),
        None => text.into(),
    }
}

fn runtime_settings(
    app: &AppSettings,
    desk: &DesktopSettings,
    port: u16,
    secret: &str,
) -> Result<Object> {
    if app.allow_lan
        && (app.socks_username.trim().is_empty()
            || app.socks_password.trim().is_empty()
            || app.socks_username.contains(':')
            || !(app.socks_enabled || app.http_enabled))
    {
        return Err(Error::Mapping(
            "LAN access requires an enabled listener, a username and a password",
        ));
    }
    if !desk.mixed_port_enabled
        && app.socks_enabled
        && app.http_enabled
        && app.socks_port == app.http_port
    {
        return Err(Error::Mapping("The SOCKS and HTTP ports must be different"));
    }
    let mut settings = json!({
        "allow-lan": app.allow_lan,
        "bind-address": if app.allow_lan { "*" } else { "127.0.0.1" },
        "mode": mode_text(app.routing_mode), "external-controller": format!("127.0.0.1:{port}"), "secret": secret,
        "log-level": desk.log_level, "find-process-mode": desk.find_process_mode, "ipv6": app.ipv6_enabled,
        "unified-delay": true, "tcp-concurrent": true, "geodata-mode": true, "geodata-loader":"memconservative",
        "profile": {"store-selected":false, "store-fake-ip":true},
        "tun": {"enable":desk.tun_enabled, "stack":desk.tun_stack, "mtu":app.tun_mtu, "auto-route":desk.tun_auto_route,
            "auto-detect-interface":desk.tun_auto_route, "strict-route":desk.tun_strict_route, "dns-hijack":desk.tun_dns_hijack},
    }).as_object().cloned().unwrap_or_default();
    let mut listeners = Vec::new();
    if desk.mixed_port_enabled && (app.socks_enabled || app.http_enabled) {
        settings.insert("mixed-port".into(), json!(app.socks_port));
    } else {
        let listen = if app.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        if app.socks_enabled {
            listeners.push(json!({"name":"local-socks", "type":"socks", "listen":listen, "port":app.socks_port, "udp":app.socks_udp}));
        }
        if app.http_enabled {
            listeners.push(
                json!({"name":"local-http", "type":"http", "listen":listen, "port":app.http_port}),
            );
        }
        if !listeners.is_empty() {
            settings.insert("listeners".into(), Value::Array(listeners));
        }
    }
    if !app.socks_username.is_empty() && !app.socks_password.is_empty() {
        settings.insert(
            "authentication".into(),
            json!([format!("{}:{}", app.socks_username, app.socks_password)]),
        );
        settings.insert(
            "skip-auth-prefixes".into(),
            json!(["127.0.0.1/32", "::1/128"]),
        );
    }
    if desk.sniffing_enabled {
        settings.insert("sniffer".into(), json!({"enable":true,"parse-pure-ip":true,"sniff":{
            "HTTP":{"ports":[80,"8080-8880"], "override-destination":true},"TLS":{"ports":[443,8443]},"QUIC":{"ports":[443,8443]}
        }}));
    }
    let domestic = dns_address(&app.domestic_dns, None);
    let proxy_server = if desk.proxy_server_dns.trim().is_empty() {
        domestic.clone()
    } else {
        dns_address(&desk.proxy_server_dns, None)
    };
    let remote = dns_address(&app.remote_dns, app.dns_proxy_enabled.then_some("PROXY"));
    let dns = if desk.custom_dns_yaml_enabled {
        let mut value = yaml_object(&desk.custom_dns_yaml)?;
        if let Some(dns) = value.remove("dns") {
            dns
        } else {
            Value::Object(value)
        }
    } else {
        json!({"enable":true,"ipv6":app.ipv6_enabled,"enhanced-mode":if app.fake_dns {"fake-ip"} else {"redir-host"},
            "fake-ip-range":desk.fake_ip_range,"fake-ip-range6":desk.fake_ip_range6,"fake-ip-filter":desk.fake_ip_filter,
            "default-nameserver":app.dns_servers,"proxy-server-nameserver":[proxy_server],"direct-nameserver":[domestic],
            "nameserver":[remote],"nameserver-policy":{"geosite:cn":[domestic],"+.cn":[domestic]},
            "use-system-hosts":desk.use_system_hosts,"use-hosts":true})
    };
    if !dns.is_object() {
        return Err(Error::InvalidYaml);
    }
    settings.insert("dns".into(), dns);
    if !desk.dns_hosts.is_empty() {
        settings.insert("hosts".into(), json!(desk.dns_hosts));
    }
    Ok(settings)
}

fn object_child<'a>(node: &'a mut Object, key: &str) -> Result<&'a mut Object> {
    node.entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(Error::InvalidYaml)
}

pub fn normalize_proxy(node: &mut Object) -> Result<()> {
    let kind = node
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if let Some(host) = node.get_mut("server") {
        if let Some(bare) = host
            .as_str()
            .and_then(|value| value.strip_prefix('[')?.strip_suffix(']'))
        {
            *host = json!(bare);
        }
    }
    if kind == "anytls" && node.get("tls").is_some_and(Value::is_boolean) {
        node.remove("tls");
    }
    if node.get("network").and_then(Value::as_str) == Some("httpupgrade") {
        if !matches!(kind.as_str(), "vmess" | "vless" | "trojan") {
            return Err(Error::Mapping(
                "HTTP Upgrade is supported only for VMess, VLESS and Trojan",
            ));
        }
        node.insert("network".into(), json!("ws"));
        object_child(node, "ws-opts")?.insert("v2ray-http-upgrade".into(), json!(true));
    }
    if kind == "vless" {
        if let Some(legacy) = node.remove("ws-headers") {
            let values = legacy.as_object().ok_or(Error::InvalidYaml)?;
            let headers = object_child(object_child(node, "ws-opts")?, "headers")?;
            for (key, value) in values {
                headers.entry(key).or_insert_with(|| value.clone());
            }
        }
    }
    if kind == "wireguard"
        && !node.contains_key("peers")
        && node
            .get("allowed-ips")
            .and_then(Value::as_array)
            .is_some_and(|ips| !ips.is_empty())
    {
        let mut peer = Object::new();
        for key in [
            "server",
            "port",
            "public-key",
            "pre-shared-key",
            "allowed-ips",
        ] {
            if let Some(value) = node.remove(key) {
                peer.insert(key.into(), value);
            }
        }
        node.insert("peers".into(), json!([peer]));
    }
    for key in ["spiderX", "spider-x", "spx"] {
        guard_spider(node.remove(key).as_ref())?;
        if let Some(options) = node.get_mut("reality-opts").and_then(Value::as_object_mut) {
            guard_spider(options.remove(key).as_ref())?;
        }
    }
    if kind == "vmess"
        && node
            .get("alterId")
            .is_some_and(|id| id.as_u64().or_else(|| id.as_str()?.parse().ok()) != Some(0))
    {
        return Err(Error::Mapping(
            "Mihomo supports only AEAD VMess (alterId must be 0)",
        ));
    }
    Ok(())
}

fn guard_spider(path: Option<&Value>) -> Result<()> {
    if path.is_some_and(|path| !matches!(path.as_str(), Some("" | "/"))) {
        return Err(Error::Mapping(
            "Mihomo does not support non-root spiderX paths",
        ));
    }
    Ok(())
}

fn option_value(key: &str, value: &str) -> Value {
    if matches!(
        key,
        "ports"
            | "port-range"
            | "private-key"
            | "password"
            | "auth"
            | "auth-str"
            | "public-key"
            | "short-id"
            | "psk"
    ) {
        return json!(value);
    }
    if let Ok(data) = serde_json::from_str::<Value>(value) {
        return data;
    }
    json!(value)
}

fn put_text(object: &mut Object, key: &str, value: &str) {
    if !value.is_empty() {
        object.insert(key.into(), json!(value));
    }
}

pub fn build_proxy(profile: &ServerProfile, name: &str) -> Result<Object> {
    guard_spider(Some(&json!(profile.spider_x)))?;
    if profile.protocol == Protocol::Vmess && profile.alter_id != 0 {
        return Err(Error::Mapping(
            "Mihomo supports only AEAD VMess (alterId must be 0)",
        ));
    }
    if let Some(mut raw) = profile.clash_config.clone() {
        raw.insert("name".into(), json!(name));
        normalize_proxy(&mut raw)?;
        return Ok(raw);
    }
    let kind = match profile.protocol {
        Protocol::Socks => "socks5",
        other => share_links::scheme(other),
    };
    let mut node =
        json!({"name":name,"type":kind,"server":profile.address,"port":profile.port,"udp":true})
            .as_object()
            .cloned()
            .unwrap_or_default();
    match profile.protocol {
        Protocol::Vmess | Protocol::Vless => {
            if profile.uuid.is_empty() {
                return Err(Error::Mapping("This protocol requires a UUID"));
            }
            put_text(&mut node, "uuid", &profile.uuid);
            if profile.protocol == Protocol::Vmess {
                node.insert("alterId".into(), json!(0));
                put_text(&mut node, "cipher", &profile.security);
            } else {
                put_text(&mut node, "flow", &profile.flow);
                if profile.encryption != "none" {
                    put_text(&mut node, "encryption", &profile.encryption);
                }
            }
        }
        Protocol::Tuic => {
            if profile.uuid.is_empty() {
                put_text(&mut node, "token", &profile.password);
            } else {
                put_text(&mut node, "uuid", &profile.uuid);
                put_text(&mut node, "password", &profile.password);
            }
        }
        Protocol::Shadowsocks | Protocol::Shadowsocksr => {
            if profile.security.is_empty()
                || profile.security == "auto"
                || profile.password.is_empty()
            {
                return Err(Error::Mapping(
                    "Shadowsocks requires a cipher and a password",
                ));
            }
            put_text(&mut node, "cipher", &profile.security);
            put_text(&mut node, "password", &profile.password);
            if profile.protocol == Protocol::Shadowsocksr {
                node.insert("protocol".into(), json!("origin"));
                node.insert("obfs".into(), json!("plain"));
            }
        }
        Protocol::Wireguard => {
            node.insert("udp".into(), json!(true));
            put_text(&mut node, "public-key", &profile.public_key);
            if !profile.protocol_options.contains_key("private-key") {
                put_text(&mut node, "private-key", &profile.password);
            }
            if !profile.protocol_options.contains_key("remote-dns-resolve") {
                node.insert("remote-dns-resolve".into(), json!(true));
            }
        }
        Protocol::Hysteria => {
            put_text(&mut node, "auth-str", &profile.password);
        }
        Protocol::Http => {
            node.remove("udp");
            put_text(&mut node, "username", &profile.username);
            put_text(&mut node, "password", &profile.password);
        }
        Protocol::Socks | Protocol::Mieru => {
            put_text(&mut node, "username", &profile.username);
            put_text(&mut node, "password", &profile.password);
        }
        _ => put_text(&mut node, "password", &profile.password),
    }
    if matches!(
        profile.protocol,
        Protocol::Vmess | Protocol::Vless | Protocol::Http | Protocol::Socks
    ) && profile.tls != "none"
        && !profile.tls.is_empty()
    {
        node.insert("tls".into(), json!(true));
    }
    if !profile.sni.is_empty() {
        let key = if matches!(profile.protocol, Protocol::Vmess | Protocol::Vless) {
            "servername"
        } else {
            "sni"
        };
        put_text(&mut node, key, &profile.sni);
    }
    if !profile.alpn.is_empty() {
        node.insert(
            "alpn".into(),
            json!(profile.alpn.split(',').map(str::trim).collect::<Vec<_>>()),
        );
    }
    if profile.allow_insecure {
        node.insert("skip-cert-verify".into(), json!(true));
    }
    put_text(&mut node, "client-fingerprint", &profile.fingerprint);
    if profile.tls == "reality" {
        if profile.public_key.is_empty() {
            return Err(Error::Mapping("Reality requires a public key"));
        }
        let options = object_child(&mut node, "reality-opts")?;
        put_text(options, "public-key", &profile.public_key);
        put_text(options, "short-id", &profile.short_id);
        if profile.support_x25519_mlkem768 {
            options.insert("support-x25519mlkem768".into(), json!(true));
        }
    }
    if !matches!(profile.network.as_str(), "" | "tcp") {
        put_text(&mut node, "network", &profile.network);
        match profile.network.as_str() {
            "ws" | "httpupgrade" => {
                let ws = object_child(&mut node, "ws-opts")?;
                put_text(ws, "path", &profile.path);
                if !profile.host.is_empty() {
                    object_child(ws, "headers")?.insert("Host".into(), json!(profile.host));
                }
            }
            "grpc" => put_text(
                object_child(&mut node, "grpc-opts")?,
                "grpc-service-name",
                &profile.service_name,
            ),
            "xhttp" => {
                let xhttp = object_child(&mut node, "xhttp-opts")?;
                put_text(xhttp, "host", &profile.host);
                put_text(xhttp, "path", &profile.path);
            }
            _ => {}
        }
    }
    for (key, value) in &profile.protocol_options {
        match key.as_str() {
            "plugin" if profile.protocol == Protocol::Shadowsocks => {
                let mut parts = value.split(';');
                put_text(&mut node, "plugin", parts.next().unwrap_or_default());
                let mut options = Object::new();
                for part in parts.filter(|part| !part.is_empty()) {
                    let (key, value) = part.split_once('=').unwrap_or((part, "true"));
                    options.insert(key.into(), option_value(key, value));
                }
                if !options.is_empty() {
                    node.insert("plugin-opts".into(), Value::Object(options));
                }
            }
            "type" | "server" | "port" | "name" => {
                return Err(Error::Mapping(
                    "Protocol options cannot replace the node identity",
                ))
            }
            "mport" if matches!(profile.protocol, Protocol::Hysteria | Protocol::Hysteria2) => {
                node.insert("ports".into(), json!(value));
            }
            "auth" if profile.protocol == Protocol::Hysteria => {
                node.insert("auth-str".into(), json!(value));
            }
            "obfs-password" | "obfsPassword" if profile.protocol == Protocol::Hysteria2 => {
                node.insert("obfs-password".into(), json!(value));
            }
            "profile" if profile.protocol == Protocol::Mieru => {}
            "mode" if profile.network == "xhttp" => {
                object_child(&mut node, "xhttp-opts")?.insert("mode".into(), json!(value));
            }
            key => {
                node.insert(key.into(), option_value(key, value));
            }
        }
    }
    normalize_proxy(&mut node)?;
    Ok(node)
}

fn check_dialers(proxies: &[Value]) -> Result<()> {
    let by_name: HashMap<_, _> = proxies
        .iter()
        .filter_map(|node| Some((node["name"].as_str()?, node["dialer-proxy"].as_str()?)))
        .collect();
    for name in by_name.keys() {
        let mut trail = HashSet::new();
        let mut current = *name;
        while let Some(next) = by_name.get(current) {
            if !trail.insert(current) {
                return Err(Error::Mapping("The proxy chain contains a cycle"));
            }
            current = next;
        }
    }
    Ok(())
}

struct Compiler<'a> {
    store: &'a ServerStore,
    profiles: HashMap<&'a str, &'a ServerProfile>,
    aliases: HashMap<&'a str, &'a str>,
    emitted: HashMap<(String, Option<String>), String>,
    proxies: Vec<Value>,
    groups: Vec<Value>,
}

impl<'a> Compiler<'a> {
    fn new(store: &'a ServerStore) -> Self {
        let profiles = store
            .servers
            .iter()
            .map(|item| (item.id.as_str(), item))
            .collect();
        let aliases = store
            .servers
            .iter()
            .filter_map(|item| {
                Some((
                    item.clash_config.as_ref()?.get("name")?.as_str()?,
                    item.id.as_str(),
                ))
            })
            .collect();
        Self {
            store,
            profiles,
            aliases,
            emitted: HashMap::new(),
            proxies: Vec::new(),
            groups: Vec::new(),
        }
    }

    fn rollback(&mut self, checkpoint: (usize, usize)) {
        self.proxies.truncate(checkpoint.0);
        self.groups.truncate(checkpoint.1);
        let existing: HashSet<_> = self
            .proxies
            .iter()
            .chain(&self.groups)
            .filter_map(|node| node["name"].as_str())
            .collect();
        self.emitted
            .retain(|_, name| existing.contains(name.as_str()));
    }

    fn hops(&self, active: &ServerProfile) -> (Option<&'a str>, Option<&'a str>) {
        if let Some(sub) = self
            .store
            .subscriptions
            .iter()
            .find(|sub| Some(&sub.id) == active.subscription_id.as_ref())
        {
            (sub.front_node_id.as_deref(), sub.landing_node_id.as_deref())
        } else if let Some(group) = self
            .store
            .local_groups
            .iter()
            .find(|group| Some(&group.id) == active.group_id.as_ref())
        {
            (
                group.front_node_id.as_deref(),
                group.landing_node_id.as_deref(),
            )
        } else {
            (None, None)
        }
    }

    fn node_with_hops(&mut self, id: &str) -> Result<String> {
        let profile = *self
            .profiles
            .get(id)
            .ok_or(Error::Mapping("A referenced proxy node is missing"))?;
        let (front, landing) = self.hops(profile);
        self.node_with_explicit_hops(id, front, landing)
    }

    fn node_with_explicit_hops(
        &mut self,
        id: &str,
        front: Option<&'a str>,
        landing: Option<&'a str>,
    ) -> Result<String> {
        let is_balance = self
            .profiles
            .get(id)
            .and_then(|profile| profile.composition.as_ref())
            .is_some_and(|composition| composition.kind == ProxyCompositionKind::Balance);
        let front = (!is_balance)
            .then_some(front)
            .flatten()
            .filter(|&hop| hop != id);
        let landing = (!is_balance)
            .then_some(landing)
            .flatten()
            .filter(|&hop| hop != id && Some(hop) != front);
        if front.is_some() || landing.is_some() {
            let hops: Vec<_> = front
                .into_iter()
                .chain(std::iter::once(id))
                .chain(landing)
                .collect();
            self.chain(&hops, None, &mut Vec::new())
        } else {
            self.node(id, None, &mut Vec::new())
        }
    }

    fn node(
        &mut self,
        id: &str,
        upstream: Option<String>,
        stack: &mut Vec<String>,
    ) -> Result<String> {
        if stack.len() >= 64 || stack.iter().any(|existing| existing == id) {
            return Err(Error::Mapping("The proxy chain contains a cycle"));
        }
        let key = (id.into(), upstream.clone());
        if let Some(name) = self.emitted.get(&key) {
            return Ok(name.clone());
        }
        let profile = *self
            .profiles
            .get(id)
            .ok_or(Error::Mapping("A referenced proxy node is missing"))?;
        if profile.custom_raw_yaml.is_some() {
            return Err(Error::Mapping(
                "A complete YAML configuration cannot be nested in a proxy chain or group",
            ));
        }
        let name = format!(
            "{} · {}",
            profile.name.replace([',', '\n', '\r'], " "),
            self.proxies.len() + self.groups.len() + stack.len() + 1
        );
        stack.push(id.into());
        let name = if let Some(composition) = &profile.composition {
            let ids: Vec<_> = composition.server_ids.iter().map(String::as_str).collect();
            match composition.kind {
                ProxyCompositionKind::Chain => self.chain(&ids, upstream, stack)?,
                ProxyCompositionKind::Balance => {
                    if upstream.is_some() {
                        return Err(Error::Mapping(
                            "A balance group cannot follow another proxy hop",
                        ));
                    }
                    let mut members = Vec::new();
                    for entry in ids {
                        members.push(self.node(entry, None, stack)?);
                    }
                    let name = format!(
                        "{} · Group {}",
                        profile.name.replace([',', '\n', '\r'], " "),
                        self.groups.len() + 1
                    );
                    let group = if composition.selector == Some(true) {
                        json!({"name":name, "type":"select", "proxies":members})
                    } else {
                        balance_group(
                            &name,
                            &members,
                            composition.strategy,
                            &composition.test_url,
                            composition.interval_seconds,
                        )?
                    };
                    self.groups.push(group);
                    name
                }
            }
        } else {
            let mut proxy = build_proxy(profile, &name)?;
            let native = proxy.get("dialer-proxy").and_then(Value::as_str);
            let dialer = match (upstream, native) {
                (Some(_), Some(_)) => {
                    return Err(Error::Mapping(
                        "A proxy already has a dialer; remove it before composing a new chain",
                    ))
                }
                (Some(hop), None) => Some(hop),
                (None, Some("DIRECT")) => Some("DIRECT".into()),
                (None, Some(dialer)) => {
                    let id = *self.aliases.get(dialer).ok_or(Error::Mapping(
                        "A native dialer proxy could not be resolved",
                    ))?;
                    Some(self.node(id, None, stack)?)
                }
                (None, None) => None,
            };
            if let Some(dialer) = dialer {
                proxy.insert("dialer-proxy".into(), json!(dialer));
            }
            let name = format!(
                "{} · Node {}",
                profile.name.replace([',', '\n', '\r'], " "),
                self.proxies.len() + 1
            );
            proxy.insert("name".into(), json!(name));
            self.proxies.push(Value::Object(proxy));
            name
        };
        stack.pop();
        self.emitted.insert(key, name.clone());
        Ok(name)
    }

    fn chain(
        &mut self,
        ids: &[&str],
        mut upstream: Option<String>,
        stack: &mut Vec<String>,
    ) -> Result<String> {
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(*id) {
                return Err(Error::Mapping("A proxy chain contains a duplicate hop"));
            }
            upstream = Some(self.node(id, upstream, stack)?);
        }
        upstream.ok_or(Error::Mapping("A proxy chain requires at least one hop"))
    }

    fn group(&mut self, id: &str) -> Result<String> {
        let name = format!("GROUP-{}", id.replace([',', '\n', '\r'], "-"));
        if self.groups.iter().any(|group| group["name"] == name) {
            return Ok(name);
        }
        let group = self.store.local_groups.iter().find(|group| group.id == id);
        let subscription = self.store.subscriptions.iter().find(|group| group.id == id);
        let member_ids = group
            .map(|group| &group.balance_node_ids)
            .or_else(|| subscription.map(|group| &group.balance_node_ids));
        let ids: Vec<_> = match member_ids.filter(|ids| !ids.is_empty()) {
            Some(ids) => ids.iter().map(String::as_str).collect(),
            None => self
                .store
                .servers
                .iter()
                .filter(|node| {
                    node.custom_raw_yaml.is_none()
                        && node.subscription_id.as_deref().or(node.group_id.as_deref()) == Some(id)
                })
                .map(|node| node.id.as_str())
                .collect(),
        };
        if ids.is_empty() {
            return Err(Error::Mapping(
                "A routing rule references an empty or missing group",
            ));
        }
        let group_hops = group
            .map(|group| (group.front_node_id.as_deref(), group.landing_node_id.as_deref()))
            .or_else(|| {
                subscription.map(|group| {
                    (group.front_node_id.as_deref(), group.landing_node_id.as_deref())
                })
            })
            .unwrap_or((None, None));
        let mut members = Vec::new();
        for member_id in ids {
            let member_hops = self
                .profiles
                .get(member_id)
                .copied()
                .map(|profile| self.hops(profile))
                .unwrap_or((None, None));
            let front = member_hops.0.or(group_hops.0);
            let landing = member_hops.1.or(group_hops.1);
            members.push(self.node_with_explicit_hops(member_id, front, landing)?);
        }
        let balance = group
            .and_then(|group| {
                group.balance_strategy.map(|strategy| {
                    (
                        strategy,
                        group.balance_test_url.as_str(),
                        group.balance_interval_seconds,
                    )
                })
            })
            .or_else(|| {
                subscription.and_then(|group| {
                    group.balance_strategy.map(|strategy| {
                        (
                            strategy,
                            group.balance_test_url.as_deref().unwrap_or(TEST_URL),
                            group.balance_interval_seconds.unwrap_or(300),
                        )
                    })
                })
            });
        let value = match balance {
            Some((strategy, url, interval)) => {
                balance_group(&name, &members, strategy, url, interval)?
            }
            None => json!({"name":name, "type":"select", "proxies":members}),
        };
        self.groups.push(value);
        Ok(name)
    }
}

fn balance_group(
    name: &str,
    members: &[String],
    strategy: LoadBalanceStrategy,
    url: &str,
    interval: u64,
) -> Result<Value> {
    if members.is_empty() || !(10..=86400).contains(&interval) {
        return Err(Error::Mapping(
            "A balance group requires members and a test interval from 10 to 86400 seconds",
        ));
    }
    let (kind, strategy) = match strategy {
        LoadBalanceStrategy::LeastPing => ("url-test", None),
        LoadBalanceStrategy::LeastLoad => ("fallback", None),
        LoadBalanceStrategy::ConsistentHashing => ("load-balance", Some("consistent-hashing")),
        LoadBalanceStrategy::StickySessions => ("load-balance", Some("sticky-sessions")),
        LoadBalanceStrategy::Random | LoadBalanceStrategy::RoundRobin => {
            ("load-balance", Some("round-robin"))
        }
    };
    let url = if url.is_empty() { TEST_URL } else { url };
    let mut group =
        json!({"name":name, "type":kind, "proxies":members,"url":url,"interval":interval});
    if let Some(strategy) = strategy {
        group["strategy"] = json!(strategy);
    }
    Ok(group)
}

fn action(action: RouteAction) -> &'static str {
    match action {
        RouteAction::Proxy => "PROXY",
        RouteAction::Direct => "DIRECT",
        RouteAction::Block => "REJECT",
    }
}

fn domain_parts(domain: &str) -> (&'static str, &str) {
    match domain.split_once(':') {
        Some(("full", value)) => ("DOMAIN", value),
        Some(("domain", value)) => ("DOMAIN-SUFFIX", value),
        Some(("keyword", value)) => ("DOMAIN-KEYWORD", value),
        Some(("regexp", value)) => ("DOMAIN-REGEX", value),
        Some(("geosite", value)) => ("GEOSITE", value),
        _ => ("DOMAIN-SUFFIX", domain),
    }
}

fn criterion(kind: &str, value: &str) -> Result<String> {
    if value.trim().is_empty() || value.contains([',', '\r', '\n']) {
        return Err(Error::Mapping("Invalid routing rule operand"));
    }
    Ok(format!("{kind},{value}"))
}

fn ip_rule(value: &str, source: bool) -> Result<String> {
    if let Some(value) = value.strip_prefix("geoip:") {
        return criterion(if source { "SRC-GEOIP" } else { "GEOIP" }, value);
    }
    let (ip, prefix) = value.split_once('/').unwrap_or((value, ""));
    let parsed: IpAddr = ip
        .parse()
        .map_err(|_| Error::Mapping("Invalid address in routing rule"))?;
    let bits = if parsed.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() {
        bits
    } else {
        prefix
            .parse::<u8>()
            .ok()
            .filter(|prefix| *prefix <= bits)
            .ok_or(Error::Mapping("Invalid routing CIDR prefix"))?
    };
    let kind = if source {
        "SRC-IP-CIDR"
    } else if parsed.is_ipv4() {
        "IP-CIDR"
    } else {
        "IP-CIDR6"
    };
    Ok(format!("{kind},{parsed}/{prefix}"))
}

fn logical(operator: &str, values: Vec<String>) -> Option<String> {
    match values.len() {
        0 => None,
        1 => values.into_iter().next(),
        _ => Some(format!("{operator},(({}))", values.join("),("))),
    }
}

pub fn export_rules(store: &ServerStore, rules: &[RoutingRule]) -> Result<String> {
    let mut compiler = Compiler::new(store);
    let mut targets = Object::new();
    let mut compiled = Vec::new();
    for rule in rules.iter().filter(|rule| rule.enabled) {
        if let Some(line) = compile_rule(rule, &mut compiler)? {
            if let Some(target) = &rule.outbound_target_id {
                targets.insert(line.clone(), json!(target));
            }
            compiled.push(line);
        }
    }
    let mut document =
        json!({"rules": compiled, "proxies": compiler.proxies, "proxy-groups": compiler.groups});
    if !targets.is_empty() {
        document["x-icedesk-outbounds"] = Value::Object(targets);
    }
    serde_yaml_ng::to_string(&document).map_err(|_| Error::InvalidYaml)
}

fn object_defines_outbound(object: &Object, name: &str) -> bool {
    let has_named = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item.get("name").and_then(Value::as_str) == Some(name))
            })
    };
    has_named("proxy-groups") || has_named("proxies")
}

fn is_builtin_non_proxy(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

fn validate_proxy_only_graph(
    name: &str,
    proxies: &HashMap<&str, &Object>,
    groups: &HashMap<&str, &Object>,
    visiting: &mut HashSet<String>,
    verified: &mut HashSet<String>,
) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || is_builtin_non_proxy(trimmed) {
        return Err(Error::Mapping(
            "App Lock Proxy-Only target cannot resolve to DIRECT or REJECT",
        ));
    }
    if verified.contains(trimmed) {
        return Ok(());
    }
    if !visiting.insert(trimmed.to_owned()) {
        return Err(Error::Mapping(
            "App Lock Proxy-Only outbound graph contains a cycle",
        ));
    }
    if let Some(proxy) = proxies.get(trimmed) {
        let kind = proxy
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if matches!(kind.as_str(), "direct" | "reject" | "pass") {
            return Err(Error::Mapping(
                "App Lock Proxy-Only target cannot use a direct or reject proxy",
            ));
        }
        if let Some(dialer) = proxy
            .get("dialer-proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            validate_proxy_only_graph(dialer, proxies, groups, visiting, verified)?;
        }
    } else if let Some(group) = groups.get(trimmed) {
        let members = group
            .get("proxies")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let has_providers = group
            .get("use")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty());
        let includes_all = group
            .get("include-all")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || group
                .get("include-all-proxies")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || group
                .get("include-all-providers")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if members.is_empty() && !has_providers && !includes_all {
            return Err(Error::Mapping(
                "App Lock Proxy-Only proxy group has no proxy members",
            ));
        }
        for member in members {
            validate_proxy_only_graph(member, proxies, groups, visiting, verified)?;
        }
    } else {
        return Err(Error::Mapping(
            "App Lock Proxy-Only target outbound does not exist in final configuration",
        ));
    }
    visiting.remove(trimmed);
    verified.insert(trimmed.to_owned());
    Ok(())
}

/// Recursively verifies that every Proxy-Only App Lock rule target in the final Mihomo
/// configuration resolves exclusively to proxy outbounds (never `DIRECT` or `REJECT`).
fn validate_proxy_only_outbounds(object: &Object, app_lock_rules: &[String]) -> Result<()> {
    let mut proxies: HashMap<&str, &Object> = HashMap::new();
    if let Some(items) = object.get("proxies").and_then(Value::as_array) {
        for item in items {
            if let Some(obj) = item.as_object() {
                if let Some(name) = obj.get("name").and_then(Value::as_str) {
                    proxies.insert(name, obj);
                }
            }
        }
    }
    let mut groups: HashMap<&str, &Object> = HashMap::new();
    if let Some(items) = object.get("proxy-groups").and_then(Value::as_array) {
        for item in items {
            if let Some(obj) = item.as_object() {
                if let Some(name) = obj.get("name").and_then(Value::as_str) {
                    groups.insert(name, obj);
                }
            }
        }
    }
    let mut visiting = HashSet::new();
    let mut verified = HashSet::new();
    for rule in app_lock_rules {
        let Some(target) = rule.rsplit(',').next().map(str::trim) else {
            continue;
        };
        if target.eq_ignore_ascii_case("DIRECT") || target.eq_ignore_ascii_case("REJECT") {
            continue;
        }
        validate_proxy_only_graph(target, &proxies, &groups, &mut visiting, &mut verified)?;
    }
    Ok(())
}

const APP_LOCK_LAN_BYPASS_RULES: &[&str] = &[
    "DOMAIN,localhost,DIRECT",
    "DOMAIN-SUFFIX,localhost,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,home.arpa,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
];

fn app_lock_lan_bypass_rules() -> &'static [&'static str] {
    APP_LOCK_LAN_BYPASS_RULES
}

/// Ensures App Lock rules always sit at the top of `rules` (optionally preceded
/// by LAN/private DIRECT bypass rules), `find-process-mode` stays `always`,
/// and `mode` stays `rule` even after raw YAML or override YAML merging.
fn enforce_app_lock_on_object(
    object: &mut Object,
    app_lock_rules: &[String],
    forced_logical_mode: Option<RoutingMode>,
    bypass_lan: bool,
) -> RoutingMode {
    let existing_mode = object
        .get("mode")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let logical = forced_logical_mode.unwrap_or(match existing_mode.as_deref() {
        Some("global") => RoutingMode::Global,
        Some("direct") => RoutingMode::Direct,
        _ => RoutingMode::Rule,
    });
    if app_lock_rules.is_empty() {
        return logical;
    }
    object.insert("mode".into(), json!("rule"));
    object.insert("find-process-mode".into(), json!("always"));

    let mut merged_rules: Vec<Value> = Vec::new();
    let mut lock_set: HashSet<&str> = app_lock_rules.iter().map(String::as_str).collect();
    if bypass_lan {
        for rule in app_lock_lan_bypass_rules() {
            lock_set.insert(*rule);
            merged_rules.push(json!(*rule));
        }
    }
    merged_rules.extend(app_lock_rules.iter().map(|r| json!(r)));
    if logical == RoutingMode::Rule {
        if let Some(existing) = object.get("rules").and_then(Value::as_array) {
            for item in existing {
                if item
                    .as_str()
                    .is_some_and(|rule| lock_set.contains(rule))
                {
                    continue;
                }
                merged_rules.push(item.clone());
            }
        }
    } else {
        merged_rules.push(json!(if logical == RoutingMode::Direct {
            "MATCH,DIRECT"
        } else {
            "MATCH,PROXY"
        }));
    }
    object.insert("rules".into(), Value::Array(merged_rules));
    logical
}

fn compile_app_locks(
    locks: &[AppLockRule],
    compiler: &mut Compiler<'_>,
) -> Result<Vec<String>> {
    let mut active: Vec<(usize, &AppLockRule)> = locks
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.enabled && !rule.target.trim().is_empty())
        .collect();
    // Match IceCore priority: exact path -> longest directory -> process name -> user order.
    active.sort_by(|(idx_a, a), (idx_b, b)| {
        let rank = |kind: AppLockMatchKind| match kind {
            AppLockMatchKind::ProcessPath => 0u8,
            AppLockMatchKind::ProcessDir => 1u8,
            AppLockMatchKind::ProcessName => 2u8,
        };
        rank(a.match_kind)
            .cmp(&rank(b.match_kind))
            .then_with(|| {
                if a.match_kind == AppLockMatchKind::ProcessDir {
                    b.target.trim().len().cmp(&a.target.trim().len())
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| idx_a.cmp(idx_b))
    });
    let mut rules = Vec::with_capacity(active.len());
    for (_, lock) in active {
        let raw_target = lock.target.trim();
        let matcher = match lock.match_kind {
            AppLockMatchKind::ProcessPath => criterion("PROCESS-PATH", raw_target)?,
            AppLockMatchKind::ProcessName => criterion("PROCESS-NAME", raw_target)?,
            AppLockMatchKind::ProcessDir => {
                let normalized = raw_target
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_owned();
                if normalized.is_empty() {
                    continue;
                }
                let escaped = regex::escape(&normalized);
                // Enforce component boundary so C:\Apps\Foo never matches C:\Apps\Foo2.
                let pattern = format!(r"(?i)^{escaped}\\");
                criterion("PROCESS-PATH-REGEX", &pattern)?
            }
        };
        let outbound = match lock.action {
            AppLockAction::Direct => "DIRECT".to_owned(),
            AppLockAction::Block => "REJECT".to_owned(),
            AppLockAction::Proxy => match lock
                .outbound_target_id
                .as_deref()
                .and_then(|target| target.split_once(':'))
            {
                Some(("node", id)) => compiler.node_with_hops(id)?,
                Some(("group", id)) => compiler.group(id)?,
                _ => "PROXY".to_owned(),
            },
        };
        rules.push(format!("{matcher},{outbound}"));
    }
    Ok(rules)
}

fn compile_rule(rule: &RoutingRule, compiler: &mut Compiler<'_>) -> Result<Option<String>> {
    let domains = rule
        .domains
        .iter()
        .map(|domain| {
            let (kind, value) = domain_parts(domain);
            criterion(kind, value)
        })
        .collect::<Result<Vec<_>>>()?;
    let ips = rule
        .ips
        .iter()
        .map(|ip| ip_rule(ip, false))
        .collect::<Result<Vec<_>>>()?;
    let source = rule
        .source
        .iter()
        .map(|ip| ip_rule(ip, true))
        .collect::<Result<Vec<_>>>()?;
    let process = rule
        .process_names
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|process| {
            criterion(
                if process.contains(['/', '\\']) {
                    "PROCESS-PATH"
                } else {
                    "PROCESS-NAME"
                },
                process,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mut conditions: Vec<_> = [domains, ips, source, process]
        .into_iter()
        .filter_map(|items| logical("OR", items))
        .collect();
    for (kind, ports) in [("DST-PORT", &rule.port), ("SRC-PORT", &rule.source_port)] {
        if !ports.is_empty() {
            conditions.push(criterion(kind, &ports.replace(',', "/"))?);
        }
    }
    match rule.network {
        RouteNetwork::Tcp => conditions.push("NETWORK,tcp".into()),
        RouteNetwork::Udp => conditions.push("NETWORK,udp".into()),
        RouteNetwork::TcpUdp => {
            conditions.push("OR,((NETWORK,tcp),(NETWORK,udp))".into());
        }
        RouteNetwork::Any => {}
    }
    let Some(condition) = logical("AND", conditions) else {
        return Ok(None);
    };
    let target = match rule
        .outbound_target_id
        .as_deref()
        .and_then(|target| target.split_once(':'))
    {
        Some(("node", id)) => compiler.node_with_hops(id)?,
        Some(("group", id)) => compiler.group(id)?,
        _ => action(rule.action).into(),
    };
    Ok(Some(format!("{condition},{target}")))
}

fn remote_providers(sets: &[RemoteRoutingRuleSet]) -> Result<(Object, Vec<String>)> {
    let mut providers = Object::new();
    let mut rules = Vec::new();
    for set in sets.iter().filter(|set| set.enabled) {
        let url = Url::parse(&set.url)
            .map_err(|_| Error::Mapping("A remote rule set requires a valid HTTPS URL"))?;
        if url.scheme() != "https" || url.host().is_none() {
            return Err(Error::Mapping(
                "A remote rule set requires a valid HTTPS URL",
            ));
        }
        let suffix = url.path().rsplit('.').next();
        let (behavior, format) = match set.format {
            RemoteRuleSetFormat::DomainList => ("domain", "text"),
            RemoteRuleSetFormat::IpList => ("ipcidr", "text"),
            other => {
                let format = if suffix == Some("mrs") {
                    "mrs"
                } else if suffix == Some("txt") {
                    "text"
                } else {
                    "yaml"
                };
                (
                    match other {
                        RemoteRuleSetFormat::ClashDomain => "domain",
                        RemoteRuleSetFormat::ClashIpcidr => "ipcidr",
                        _ => "classical",
                    },
                    format,
                )
            }
        };
        let id = format!("managed-{}", providers.len() + 1);
        providers.insert(id.clone(), json!({"type":"http", "behavior":behavior,"format":format,"url":set.url,
            "path":format!("./rules/{id}.{format}"),"interval":set.update_interval_hours.saturating_mul(3600)}));
        rules.push(format!("RULE-SET,{id},{}", action(set.action)));
    }
    Ok((providers, rules))
}

#[cfg(test)]
mod tests;
