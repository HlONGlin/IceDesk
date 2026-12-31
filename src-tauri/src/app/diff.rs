use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde_json::Value;

use crate::{
    error::Result,
    mihomo::{config_builder, icecore_adapter, process::RuntimeStatus},
    models::{ServerProfile, SystemProxyMode},
    storage::db::Snapshot,
};

/// Returns `true` when every field affecting the compiled proxy engine
/// configuration is identical between `before` and `after`.
///
/// UI-only settings (theme, layout, floating ball placement, hotkeys, test
/// URLs, etc.) intentionally return `true` so saving them never restarts the
/// active kernel.
pub fn core_inputs_unchanged(before: &Snapshot, after: &Snapshot) -> bool {
    if before.store != after.store {
        return false;
    }
    let mut app_a = before.app_settings.clone();
    let app_b = &after.app_settings;
    app_a.theme = app_b.theme;
    app_a.night_mode = app_b.night_mode;
    app_a.text_size = app_b.text_size;
    app_a.language = app_b.language;
    app_a.test_url.clone_from(&app_b.test_url);
    app_a.show_public_ip = app_b.show_public_ip;
    app_a.show_traffic_stats = app_b.show_traffic_stats;
    app_a.show_node_latency = app_b.show_node_latency;
    app_a.log_retention_days = app_b.log_retention_days;
    if &app_a != app_b {
        return false;
    }

    let mut desk_a = before.desktop_settings.clone();
    let desk_b = &after.desktop_settings;
    desk_a.layout_mode = desk_b.layout_mode;
    desk_a.split_ratio = desk_b.split_ratio;
    desk_a.vertical_split_ratio = desk_b.vertical_split_ratio;
    desk_a.window_bounds = desk_b.window_bounds.clone();
    desk_a.visible_columns.clone_from(&desk_b.visible_columns);
    desk_a.column_widths.clone_from(&desk_b.column_widths);
    desk_a.always_on_top = desk_b.always_on_top;
    desk_a.close_to_tray = desk_b.close_to_tray;
    desk_a.minimize_on_close = desk_b.minimize_on_close;
    desk_a.auto_hide_on_start = desk_b.auto_hide_on_start;
    desk_a.start_on_boot = desk_b.start_on_boot;
    desk_a.start_on_boot_as_admin = desk_b.start_on_boot_as_admin;
    desk_a.auto_check_update = desk_b.auto_check_update;
    desk_a.check_update_via_proxy = desk_b.check_update_via_proxy;
    desk_a.allow_insecure_subscriptions = desk_b.allow_insecure_subscriptions;
    desk_a.speed_test_concurrency = desk_b.speed_test_concurrency;
    desk_a.speed_test_timeout_ms = desk_b.speed_test_timeout_ms;
    desk_a
        .speed_download_url
        .clone_from(&desk_b.speed_download_url);
    desk_a.udp_test_target.clone_from(&desk_b.udp_test_target);
    desk_a.ip_lookup_url.clone_from(&desk_b.ip_lookup_url);
    desk_a.hotkeys.clone_from(&desk_b.hotkeys);
    desk_a.system_proxy_not_local = desk_b.system_proxy_not_local;
    desk_a
        .system_proxy_exceptions
        .clone_from(&desk_b.system_proxy_exceptions);
    desk_a.pac_port = desk_b.pac_port;
    desk_a.pac_rules.clone_from(&desk_b.pac_rules);
    desk_a.geo_update_interval_hours = desk_b.geo_update_interval_hours;
    desk_a.default_fingerprint.clone_from(&desk_b.default_fingerprint);
    desk_a
        .hysteria_default_up
        .clone_from(&desk_b.hysteria_default_up);
    desk_a
        .hysteria_default_down
        .clone_from(&desk_b.hysteria_default_down);
    desk_a.floating_ball_enabled = desk_b.floating_ball_enabled;
    desk_a.floating_ball_opacity = desk_b.floating_ball_opacity;
    desk_a.floating_ball_auto_hide = desk_b.floating_ball_auto_hide;
    desk_a.nav_shortcuts.clone_from(&desk_b.nav_shortcuts);
    desk_a.floating_ball_x = desk_b.floating_ball_x;
    desk_a.floating_ball_y = desk_b.floating_ball_y;
    desk_a
        .floating_ball_docked_edge
        .clone_from(&desk_b.floating_ball_docked_edge);
    &desk_a == desk_b
}

/// Returns `true` when the active proxy engine's effective compiled config
/// actually differs between `before` and `after`.
///
/// For IceCore this compares the compiled `CoreConfig` directly (ignoring
/// transient `outbound_interface_index` queries). For Mihomo this compares
/// non-proxy top-level keys plus the reachable outbound/group graph rooted at
/// the active `PROXY` selection and rules, so adding/editing/deleting unused
/// fast-switch nodes never triggers a disruptive full reload.
pub fn runtime_config_changed(
    before: &Snapshot,
    after: &Snapshot,
    native_active: bool,
    can_transparent_app_lock: bool,
) -> Result<bool> {
    if core_inputs_unchanged(before, after) {
        return Ok(false);
    }
    if before.desktop_settings.core_path != after.desktop_settings.core_path
        || before.desktop_settings.core_engine_mode != after.desktop_settings.core_engine_mode
        || before.desktop_settings.app_locks_enabled != after.desktop_settings.app_locks_enabled
        || before.desktop_settings.app_lock_close_connections
            != after.desktop_settings.app_lock_close_connections
        || before.desktop_settings.app_lock_strict_unknown
            != after.desktop_settings.app_lock_strict_unknown
        || before.desktop_settings.app_lock_bypass_lan
            != after.desktop_settings.app_lock_bypass_lan
        || before.desktop_settings.app_locks != after.desktop_settings.app_locks
    {
        return Ok(true);
    }
    if native_active {
        let before_native =
            icecore_adapter::compile_native_runtime_with_intercept(before, can_transparent_app_lock);
        let after_native =
            icecore_adapter::compile_native_runtime_with_intercept(after, can_transparent_app_lock);
        match (before_native, after_native) {
            (Some((a, _)), Some((b, _))) => return Ok(!native_core_config_equal(&a, &b)),
            (None, None) => {}
            _ => return Ok(true),
        }
    }
    let before_mihomo = config_builder::build(before, 0, "").ok();
    let after_mihomo = config_builder::build(after, 0, "")?;
    let Some(before_mihomo) = before_mihomo.as_ref() else {
        return Ok(true);
    };
    Ok(mihomo_effective_config_changed(before_mihomo, &after_mihomo))
}

/// Deterministic comparison of two `icecore::CoreConfig` values ignoring
/// `outbound_interface_index` (which is re-queried from the OS on each compile).
pub fn native_core_config_equal(a: &icecore::CoreConfig, b: &icecore::CoreConfig) -> bool {
    let (Ok(mut va), Ok(mut vb)) = (serde_json::to_value(a), serde_json::to_value(b)) else {
        return false;
    };
    if let (Some(oa), Some(ob)) = (va.as_object_mut(), vb.as_object_mut()) {
        oa.remove("outbound_interface_index");
        ob.remove("outbound_interface_index");
    }
    va == vb
}

/// Returns `true` when an IceCore reload changes routing mode, rules, rule
/// sets, or the `PROXY` outbound definition (including chained hop/group
/// targets), meaning existing connections should be closed so traffic switches
/// immediately.
pub fn native_proxy_or_routing_changed(
    before: &icecore::CoreConfig,
    after: &icecore::CoreConfig,
) -> bool {
    if before.mode != after.mode {
        return true;
    }
    let (Ok(va), Ok(vb)) = (serde_json::to_value(before), serde_json::to_value(after)) else {
        return true;
    };
    if va.get("rules") != vb.get("rules") || va.get("rule_sets") != vb.get("rule_sets") {
        return true;
    }
    native_reachable_outbounds(&va, "PROXY") != native_reachable_outbounds(&vb, "PROXY")
}

fn native_reachable_outbounds(cfg: &Value, root: &str) -> BTreeMap<String, Value> {
    let mut by_name: HashMap<&str, &Value> = HashMap::new();
    if let Some(list) = cfg.get("outbounds").and_then(Value::as_array) {
        for item in list {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                by_name.insert(name, item);
            }
        }
    }
    let mut queue = VecDeque::from([root.to_owned()]);
    let mut visited = HashSet::new();
    let mut out = BTreeMap::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let Some(item) = by_name.get(name.as_str()) else {
            continue;
        };
        out.insert(name, (*item).clone());
        for key in ["dialer_proxy", "detour"] {
            if let Some(dep) = item.get(key).and_then(Value::as_str) {
                queue.push_back(dep.to_owned());
            }
        }
        if let Some(members) = item.get("proxies").and_then(Value::as_array) {
            for member in members.iter().filter_map(Value::as_str) {
                queue.push_back(member.to_owned());
            }
        }
    }
    out
}

/// Returns `true` when two compiled Mihomo configs differ in any key other
/// than unused fast-selector `proxies` / `PROXY` candidate entries.
pub fn mihomo_effective_config_changed(before: &Value, after: &Value) -> bool {
    let (Some(obj_a), Some(obj_b)) = (before.as_object(), after.as_object()) else {
        return before != after;
    };
    for key in obj_a
        .keys()
        .chain(obj_b.keys().filter(|k| !obj_a.contains_key(*k)))
    {
        if key == "proxies" || key == "proxy-groups" {
            continue;
        }
        if obj_a.get(key) != obj_b.get(key) {
            return true;
        }
    }
    mihomo_reachable_graph(before) != mihomo_reachable_graph(after)
}

/// Returns `true` when a Mihomo reload changes `mode`, `rules`, `rule-providers`,
/// or the active `PROXY` target definition so existing sockets should be closed.
pub fn mihomo_proxy_or_routing_changed(before: &Value, after: &Value) -> bool {
    if before.get("mode") != after.get("mode")
        || before.get("rules") != after.get("rules")
        || before.get("rule-providers") != after.get("rule-providers")
    {
        return true;
    }
    mihomo_reachable_graph(before) != mihomo_reachable_graph(after)
}

fn mihomo_reachable_graph(config: &Value) -> (BTreeMap<String, Value>, BTreeMap<String, Value>) {
    let mut proxies_by_name: HashMap<&str, &Value> = HashMap::new();
    if let Some(list) = config.get("proxies").and_then(Value::as_array) {
        for item in list {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                proxies_by_name.insert(name, item);
            }
        }
    }
    let mut groups_by_name: HashMap<&str, &Value> = HashMap::new();
    if let Some(list) = config.get("proxy-groups").and_then(Value::as_array) {
        for item in list {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                groups_by_name.insert(name, item);
            }
        }
    }

    let mut queue = VecDeque::<String>::new();
    let mut visited = HashSet::<String>::new();
    let mut used_proxies = BTreeMap::<String, Value>::new();
    let mut used_groups = BTreeMap::<String, Value>::new();

    if let Some(proxy_group) = groups_by_name.get("PROXY") {
        let is_managed_select = proxy_group.get("type").and_then(Value::as_str) == Some("select");
        if is_managed_select {
            if let Some(active_name) = proxy_group
                .get("proxies")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
            {
                let mut normalized = (*proxy_group).clone();
                if let Some(obj) = normalized.as_object_mut() {
                    obj.insert(
                        "proxies".into(),
                        Value::Array(vec![Value::String(active_name.to_owned())]),
                    );
                }
                used_groups.insert("PROXY".into(), normalized);
                queue.push_back(active_name.to_owned());
            } else {
                used_groups.insert("PROXY".into(), (*proxy_group).clone());
            }
        } else {
            used_groups.insert("PROXY".into(), (*proxy_group).clone());
            if let Some(members) = proxy_group.get("proxies").and_then(Value::as_array) {
                for member in members.iter().filter_map(Value::as_str) {
                    queue.push_back(member.to_owned());
                }
            }
        }
    }

    if let Some(rules) = config.get("rules").and_then(Value::as_array) {
        for rule in rules.iter().filter_map(Value::as_str) {
            if let Some(target) = rule_target_name(rule) {
                queue.push_back(target.to_owned());
            }
        }
    }

    while let Some(name) = queue.pop_front() {
        if matches!(
            name.as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "PROXY" | "GLOBAL"
        ) {
            continue;
        }
        if !visited.insert(name.clone()) {
            continue;
        }
        if let Some(proxy) = proxies_by_name.get(name.as_str()) {
            used_proxies.insert(name, (*proxy).clone());
            if let Some(dialer) = proxy.get("dialer-proxy").and_then(Value::as_str) {
                queue.push_back(dialer.to_owned());
            }
            if let Some(detour) = proxy.get("detour").and_then(Value::as_str) {
                queue.push_back(detour.to_owned());
            }
        } else if let Some(group) = groups_by_name.get(name.as_str()) {
            used_groups.insert(name, (*group).clone());
            if let Some(members) = group.get("proxies").and_then(Value::as_array) {
                for member in members.iter().filter_map(Value::as_str) {
                    queue.push_back(member.to_owned());
                }
            }
        }
    }
    (used_proxies, used_groups)
}

fn rule_target_name(rule: &str) -> Option<&str> {
    let trimmed = rule.trim();
    let target = trimmed.rsplit(',').next()?.trim();
    // Skip rule modifiers like `no-resolve` or `src` at the end.
    let target = if target.eq_ignore_ascii_case("no-resolve") || target.eq_ignore_ascii_case("src") {
        let mut iter = trimmed.rsplit(',');
        iter.next()?;
        let prev = iter.next()?.trim();
        if prev.eq_ignore_ascii_case("no-resolve") || prev.eq_ignore_ascii_case("src") {
            iter.next()?.trim()
        } else {
            prev
        }
    } else {
        target
    };
    (!target.is_empty()).then_some(target)
}

/// Returns `true` when two `ServerProfile` values have identical proxy
/// configuration (ignoring traffic counters, latency/speed results, and UI
/// metadata).
pub fn server_proxy_config_equal(a: &ServerProfile, b: &ServerProfile) -> bool {
    let mut a = a.clone();
    a.upload_bytes = b.upload_bytes;
    a.download_bytes = b.download_bytes;
    a.latency_ms = b.latency_ms;
    a.udp_latency_ms = b.udp_latency_ms;
    a.last_latency_kind = b.last_latency_kind;
    a.speed_mbps = b.speed_mbps;
    a.exit_ip_info.clone_from(&b.exit_ip_info);
    a.manually_added = b.manually_added;
    a.group_id.clone_from(&b.group_id);
    a.subscription_id.clone_from(&b.subscription_id);
    &a == b
}

/// Returns `true` when the proxy engine has stopped but the OS system proxy is
/// still pointing at our local port (or PAC server).
pub fn needs_proxy_recovery(status: &RuntimeStatus) -> bool {
    !status.running
        && matches!(
            status.system_proxy_mode,
            SystemProxyMode::Auto | SystemProxyMode::Pac
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, RoutingRule};

    fn sample_node(id: &str, name: &str, port: u16) -> ServerProfile {
        ServerProfile {
            id: id.into(),
            name: name.into(),
            protocol: Protocol::Socks,
            address: "127.0.0.1".into(),
            port,
            ..ServerProfile::default()
        }
    }

    #[test]
    fn floating_ball_ui_changes_never_trigger_core_reload() {
        let before = Snapshot::default();
        let mut after = Snapshot::default();
        after.desktop_settings.floating_ball_enabled = !before.desktop_settings.floating_ball_enabled;
        after.desktop_settings.floating_ball_opacity = 0.55;
        after.desktop_settings.floating_ball_auto_hide =
            !before.desktop_settings.floating_ball_auto_hide;
        after.desktop_settings.nav_shortcuts = vec!["routing".into(), "reload".into()];
        after.desktop_settings.floating_ball_x = Some(120);
        after.desktop_settings.floating_ball_y = Some(240);
        after.desktop_settings.floating_ball_docked_edge = Some("left".into());
        after.desktop_settings.window_bounds.x = Some(300);
        assert!(core_inputs_unchanged(&before, &after));
    }

    #[test]
    fn inactive_node_add_edit_delete_never_triggers_reload_on_either_engine() {
        let mut before = Snapshot::default();
        let active = sample_node("active", "HK-1", 1080);
        let spare = sample_node("spare", "JP-1", 1081);
        before.store.selected_id = Some(active.id.clone());
        before.store.servers = vec![active.clone(), spare.clone()];

        // Adding another inactive node
        let mut added = before.clone();
        added.store.servers.push(sample_node("new", "SG-1", 1082));
        assert!(!runtime_config_changed(&before, &added, true, false).unwrap());
        assert!(!runtime_config_changed(&before, &added, false, false).unwrap());

        // Editing an inactive node
        let mut edited = before.clone();
        edited.store.servers[1].port = 9999;
        assert!(!runtime_config_changed(&before, &edited, true, false).unwrap());
        assert!(!runtime_config_changed(&before, &edited, false, false).unwrap());

        // Deleting an inactive node
        let mut deleted = before.clone();
        deleted.store.servers.retain(|n| n.id != "spare");
        assert!(!runtime_config_changed(&before, &deleted, true, false).unwrap());
        assert!(!runtime_config_changed(&before, &deleted, false, false).unwrap());

        // Editing the active node MUST reload on both engines
        let mut active_edited = before.clone();
        active_edited.store.servers[0].port = 2080;
        assert!(runtime_config_changed(&before, &active_edited, true, false).unwrap());
        assert!(runtime_config_changed(&before, &active_edited, false, false).unwrap());
    }

    #[test]
    fn editing_inactive_routing_profile_never_triggers_reload() {
        let mut before = Snapshot::default();
        before.store.selected_id = Some("active".into());
        before.store.servers = vec![sample_node("active", "HK-1", 1080)];
        let mut inactive_profile = before.desktop_settings.routing_profiles[0].clone();
        inactive_profile.id = "custom-inactive".into();
        inactive_profile.name = "Inactive".into();
        before.desktop_settings.routing_profiles.push(inactive_profile);

        let mut after = before.clone();
        after.desktop_settings.routing_profiles[1].rules.push(RoutingRule {
            name: "Extra".into(),
            domains: vec!["example.com".into()],
            ..RoutingRule::default()
        });
        assert!(!runtime_config_changed(&before, &after, true, false).unwrap());
        assert!(!runtime_config_changed(&before, &after, false, false).unwrap());
    }

    #[test]
    fn native_proxy_or_routing_changed_ignores_unrelated_fields() {
        let mut before = Snapshot::default();
        let active = sample_node("active", "HK-1", 1080);
        before.store.selected_id = Some(active.id.clone());
        before.store.servers = vec![active];
        let base_cfg = icecore_adapter::compile_native_config_without_tun(&before).unwrap();

        // Identical config -> false
        assert!(!native_proxy_or_routing_changed(&base_cfg, &base_cfg));

        // Changing inbound port only -> false (no need to drop established sockets)
        let mut inbound_cfg = base_cfg.clone();
        inbound_cfg.inbound.socks_port = Some(10888);
        assert!(!native_proxy_or_routing_changed(&base_cfg, &inbound_cfg));

        // Changing PROXY outbound -> true
        let mut after = before.clone();
        after.store.servers[0].port = 2080;
        let proxy_cfg = icecore_adapter::compile_native_config_without_tun(&after).unwrap();
        assert!(native_proxy_or_routing_changed(&base_cfg, &proxy_cfg));
    }

    #[test]
    fn proxy_recovery_triggers_only_when_stopped_with_active_proxy_mode() {
        let mut status = RuntimeStatus::default();
        status.running = false;
        status.system_proxy_mode = SystemProxyMode::Auto;
        assert!(needs_proxy_recovery(&status));

        status.system_proxy_mode = SystemProxyMode::Pac;
        assert!(needs_proxy_recovery(&status));

        status.system_proxy_mode = SystemProxyMode::Clear;
        assert!(!needs_proxy_recovery(&status));

        status.running = true;
        status.system_proxy_mode = SystemProxyMode::Auto;
        assert!(!needs_proxy_recovery(&status));
    }
}
