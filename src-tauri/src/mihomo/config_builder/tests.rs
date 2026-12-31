use super::*;

fn raw(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn snapshot() -> Snapshot {
    let mut snapshot = Snapshot::default();
    let node = share_links::parse("socks://localhost:9876#Test").unwrap();
    snapshot.store.selected_id = Some(node.id.clone());
    snapshot.store.servers.push(node);
    snapshot
}

#[test]
fn strips_ipv6_brackets() {
    let mut node = raw(json!({"type":"socks5","server":"[2001:db8::1]"}));
    normalize_proxy(&mut node).unwrap();
    assert_eq!(node["server"], "2001:db8::1");
}

#[test]
fn removes_anytls_boolean_tls_only() {
    let mut node = raw(json!({"type":"anytls","tls":false,"foo":"retained"}));
    normalize_proxy(&mut node).unwrap();
    assert!(!node.contains_key("tls"));
    assert_eq!(node["foo"], "retained");
}

#[test]
fn maps_httpupgrade_only_for_supported_protocols() {
    let mut node = raw(json!({"type":"vless","network":"httpupgrade","ws-opts":{"path":"/foo"}}));
    normalize_proxy(&mut node).unwrap();
    assert_eq!(node["network"], "ws");
    assert_eq!(node["ws-opts"]["path"], "/foo");
    assert_eq!(node["ws-opts"]["v2ray-http-upgrade"], true);
    let mut node = raw(json!({"type":"ss","network":"httpupgrade"}));
    assert!(normalize_proxy(&mut node).is_err());
}

#[test]
fn merges_legacy_vless_websocket_headers() {
    let mut node = raw(
        json!({"type":"vless","ws-headers":{"Host":"legacy","X-Custom":"value"},"ws-opts":{"headers":{"Host":"native"}}}),
    );
    normalize_proxy(&mut node).unwrap();
    assert!(!node.contains_key("ws-headers"));
    assert_eq!(
        node["ws-opts"]["headers"],
        json!({"Host":"native","X-Custom":"value"})
    );
}

#[test]
fn migrates_wireguard_peer_configuration() {
    let mut node = raw(
        json!({"type":"wireguard","server":"[2001:db8::1]","port":51820,"public-key":"public","pre-shared-key":"psk","allowed-ips":["0.0.0.0/0"],"ip":"10.0.0.2"}),
    );
    normalize_proxy(&mut node).unwrap();
    assert_eq!(node["peers"][0]["server"], "2001:db8::1");
    assert_eq!(node["peers"][0]["pre-shared-key"], "psk");
    assert_eq!(node["ip"], "10.0.0.2");
    assert!(!node.contains_key("allowed-ips"));
}

#[test]
fn only_root_spider_x_is_accepted() {
    for (path, valid) in [
        ("", true),
        ("/", true),
        ("/private", false),
        ("/?q=x", false),
    ] {
        let mut node = raw(json!({"type":"vless","reality-opts":{"spiderX":path}}));
        assert_eq!(normalize_proxy(&mut node).is_ok(), valid);
    }
}

#[test]
fn rejects_legacy_vmess_alter_id() {
    let mut node = raw(json!({"type":"vmess","alterId":4}));
    assert!(normalize_proxy(&mut node).is_err());
    node.insert("alterId".into(), json!(0));
    assert!(normalize_proxy(&mut node).is_ok());
}

#[test]
fn builds_chain_and_rejects_repeated_or_cyclic_hops() {
    let mut snapshot = snapshot();
    let first_id = snapshot.store.servers[0].id.clone();
    let second = share_links::parse("socks://localhost:8765#Second").unwrap();
    let second_id = second.id.clone();
    let combined = ServerProfile {
        name: "Chain".into(),
        composition: Some(ProxyComposition {
            server_ids: vec![first_id.clone(), second_id],
            ..ProxyComposition::default()
        }),
        ..ServerProfile::default()
    };
    snapshot.store.selected_id = Some(combined.id.clone());
    snapshot.store.servers.extend([second, combined]);
    let config = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(
        config["proxies"][1]["dialer-proxy"],
        config["proxies"][0]["name"]
    );
    snapshot.store.servers[2]
        .composition
        .as_mut()
        .unwrap()
        .server_ids
        .push(first_id);
    assert!(build(&snapshot, 22022, "secret").is_err());
    let id = snapshot.store.servers[2].id.clone();
    snapshot.store.servers[2]
        .composition
        .as_mut()
        .unwrap()
        .server_ids = vec![id];
    assert!(build(&snapshot, 22022, "secret").is_err());
}

#[test]
fn lan_listener_requires_credentials() {
    let mut snapshot = snapshot();
    snapshot.app_settings.allow_lan = true;
    assert!(build(&snapshot, 22022, "secret").is_err());
    snapshot.app_settings.socks_username = "node".into();
    snapshot.app_settings.socks_password = "pass".into();
    let config = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(config["authentication"], json!(["node:pass"]));
}

#[test]
fn names_proxy_owners_and_emits_configured_subscription_policy() {
    let mut snapshot = snapshot();
    let subscription = Subscription {
        name: "Region".into(),
        balance_strategy: Some(LoadBalanceStrategy::StickySessions),
        ..Subscription::default()
    };
    snapshot.store.servers[0].subscription_id = Some(subscription.id.clone());
    let second = ServerProfile {
        subscription_id: Some(subscription.id.clone()),
        ..share_links::parse("socks5://localhost:8765#Second").unwrap()
    };
    snapshot.store.servers.push(second);
    snapshot.store.subscriptions.push(subscription);
    let RuntimeConfig { config, owners, .. } = compile(&snapshot, 22022, "secret").unwrap();
    assert_eq!(config["proxy-groups"][1]["strategy"], "sticky-sessions");
    for (index, node) in config["proxies"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            owners[node["name"].as_str().unwrap()],
            snapshot.store.servers[index].id
        );
    }
}

#[test]
fn custom_yaml_preserves_rules_and_seals_control_plane() {
    let mut snapshot = snapshot();
    snapshot.store.servers[0].custom_raw_yaml = Some("external-controller: 0.0.0.0:99\nexternal-controller-pipe: bad\nsecret: override\nallow-lan: true\nrules: ['DOMAIN,example.test,DIRECT', 'MATCH,DIRECT']\nproxies: []\n".into());
    let config = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(config["external-controller"], "127.0.0.1:22022");
    assert_eq!(config["secret"], "secret");
    assert!(config.get("external-controller-pipe").is_none());
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["rules"][0], "DOMAIN,example.test,DIRECT");
}

#[test]
fn mainland_bypass_checks_domains_before_address_rules() {
    let config = build(&snapshot(), 22022, "secret").unwrap();
    assert_eq!(
        config["rules"],
        json!([
            "GEOSITE,cn,DIRECT",
            "GEOIP,private,DIRECT",
            "GEOIP,cn,DIRECT",
            "MATCH,PROXY"
        ])
    );
    assert_eq!(
        config["dns"]["nameserver-policy"]["geosite:cn"],
        json!(["223.5.5.5#DIRECT"])
    );
}

#[test]
fn routing_compiles_or_lists_and_and_dimensions() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.routing_profiles[0].rules = vec![RoutingRule {
        domains: vec!["full:example.test".into(), "domain:example.net".into()],
        ips: vec!["2001:db8::1".into()],
        port: "80,443".into(),
        action: RouteAction::Direct,
        ..RoutingRule::default()
    }];
    let config = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(config["rules"][0], "AND,((OR,((DOMAIN,example.test),(DOMAIN-SUFFIX,example.net))),(IP-CIDR6,2001:db8::1/128),(DST-PORT,80/443)),DIRECT");
    assert_eq!(
        config["dns"]["nameserver-policy"]["+.example.net"][0],
        "223.5.5.5#DIRECT"
    );
}

#[test]
fn merges_user_overrides_and_protects_controller() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.config_override_yaml_enabled = true;
    snapshot.desktop_settings.config_override_yaml =
        "secret: malicious\nprofile: {store-fake-ip: false}\nexternal-controller-unix: hidden"
            .into();
    let config = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(config["secret"], "secret");
    assert!(config.get("external-controller-unix").is_none());
    assert_eq!(
        config["profile"],
        json!({"store-selected":false,"store-fake-ip":false})
    );
}

#[test]
fn custom_native_dialer_cycle_is_rejected() {
    let mut snapshot = snapshot();
    snapshot.store.servers[0].custom_raw_yaml =
        Some("proxies: [{name: A, dialer-proxy: B}, {name: B, dialer-proxy: A}]".into());
    assert!(build(&snapshot, 22022, "secret").is_err());
}

#[test]
fn routing_rules_and_groups_apply_front_and_landing_hops() {
    let mut snapshot = snapshot();
    let front_id = snapshot.store.servers[0].id.clone();
    let group = LocalGroup {
        name: "Landing".into(),
        front_node_id: Some(front_id.clone()),
        ..LocalGroup::default()
    };
    let mut landing = share_links::parse("socks5://198.51.100.10:1080#US-Landing").unwrap();
    landing.group_id = Some(group.id.clone());
    let landing_id = landing.id.clone();
    let group_id = group.id.clone();
    snapshot.store.local_groups.push(group);
    snapshot.store.servers.push(landing);
    snapshot.desktop_settings.routing_profiles[0].rules = vec![
        RoutingRule {
            name: "Single landing".into(),
            domains: vec!["example.com".into()],
            outbound_target_id: Some(format!("node:{landing_id}")),
            ..RoutingRule::default()
        },
        RoutingRule {
            name: "Landing group".into(),
            domains: vec!["example.org".into()],
            outbound_target_id: Some(format!("group:{group_id}")),
            ..RoutingRule::default()
        },
    ];

    let config = build(&snapshot, 22022, "secret").unwrap();
    let proxies = config["proxies"].as_array().unwrap();
    let front_proxy = proxies
        .iter()
        .find(|p| p["name"].as_str().unwrap().starts_with("Test ·"))
        .unwrap();
    let landing_proxy = proxies
        .iter()
        .find(|p| p["name"].as_str().unwrap().starts_with("US-Landing ·"))
        .unwrap();
    assert_eq!(landing_proxy["dialer-proxy"], front_proxy["name"]);
    assert_eq!(
        config["rules"][0],
        format!("DOMAIN-SUFFIX,example.com,{}", landing_proxy["name"].as_str().unwrap())
    );
    let group_entry = config["proxy-groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == format!("GROUP-{group_id}"))
        .unwrap();
    assert_eq!(group_entry["proxies"], json!([landing_proxy["name"]]));
}

#[test]
fn active_node_with_front_hop_does_not_emit_orphan_and_chains_siblings() {
    let mut snapshot = snapshot();
    let front_id = snapshot.store.servers[0].id.clone();
    let group = LocalGroup {
        name: "Landing".into(),
        front_node_id: Some(front_id),
        ..LocalGroup::default()
    };
    let mut first = share_links::parse("socks5://198.51.100.11:1080#Land-A").unwrap();
    first.group_id = Some(group.id.clone());
    let mut second = share_links::parse("socks5://198.51.100.12:1080#Land-B").unwrap();
    second.group_id = Some(group.id.clone());
    snapshot.store.selected_id = Some(first.id.clone());
    snapshot.store.local_groups.push(group);
    snapshot.store.servers.extend([first, second]);

    let config = build(&snapshot, 22022, "secret").unwrap();
    let proxies = config["proxies"].as_array().unwrap();
    assert_eq!(proxies.len(), 3);
    let front_name = proxies[0]["name"].as_str().unwrap();
    assert!(front_name.starts_with("Test ·"));
    assert_eq!(proxies[1]["dialer-proxy"], front_name);
    assert_eq!(proxies[2]["dialer-proxy"], front_name);
}

#[test]
fn self_front_hop_is_ignored_in_runtime_and_probe_configs() {
    let mut snapshot = snapshot();
    let id = snapshot.store.servers[0].id.clone();
    let group = LocalGroup {
        name: "SelfFront".into(),
        front_node_id: Some(id.clone()),
        ..LocalGroup::default()
    };
    snapshot.store.servers[0].group_id = Some(group.id.clone());
    snapshot.store.local_groups.push(group);

    let config = build(&snapshot, 22022, "secret").unwrap();
    assert!(config["proxies"][0].get("dialer-proxy").is_none());

    let (probe, map) = test_config(&snapshot, &[(&id, 30001)], None, Some("Ethernet")).unwrap();
    assert_eq!(map.get(&id), Some(&30001));
    assert_eq!(probe["interface-name"], "Ethernet");
    assert_eq!(probe["dns"]["enable"], true);
    assert_eq!(probe["dns"]["enhanced-mode"], "redir-host");
    assert!(probe["dns"]["proxy-server-nameserver"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry == "https://223.5.5.5/dns-query"));
}

#[test]
fn fast_selector_covers_cross_group_front_hop_and_chain_nodes() {
    let mut snapshot = snapshot();
    let front_id = snapshot.store.servers[0].id.clone();
    let landing_group = LocalGroup {
        name: "Landing".into(),
        front_node_id: Some(front_id.clone()),
        ..LocalGroup::default()
    };
    let chain_group = LocalGroup {
        name: "Chains".into(),
        ..LocalGroup::default()
    };
    let mut landing = share_links::parse("socks5://198.51.100.20:1080#Land-US").unwrap();
    landing.group_id = Some(landing_group.id.clone());
    let landing_id = landing.id.clone();
    let chain = ServerProfile {
        name: "US-Chain".into(),
        group_id: Some(chain_group.id.clone()),
        composition: Some(ProxyComposition {
            server_ids: vec![front_id.clone(), landing_id.clone()],
            ..ProxyComposition::default()
        }),
        ..ServerProfile::default()
    };
    let chain_id = chain.id.clone();
    snapshot.store.local_groups.extend([landing_group, chain_group]);
    snapshot.store.servers.extend([landing, chain]);
    snapshot.store.selected_id = Some(landing_id.clone());

    let RuntimeConfig {
        config,
        selector_targets,
        ..
    } = compile(&snapshot, 22022, "secret").unwrap();

    assert!(selector_targets.contains_key(&front_id));
    assert!(selector_targets.contains_key(&landing_id));
    assert!(selector_targets.contains_key(&chain_id));
    let proxy_group = config["proxy-groups"][0]["proxies"].as_array().unwrap();
    for id in [&front_id, &landing_id, &chain_id] {
        let target = &selector_targets[id];
        assert!(proxy_group.iter().any(|entry| entry == target));
    }
}

#[test]
fn app_locks_prepend_rules_enforce_priority_and_override_global_and_direct_modes() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.find_process_mode = FindProcessMode::Off;
    snapshot.desktop_settings.app_locks_enabled = true;
    snapshot.desktop_settings.app_locks = vec![
        AppLockRule {
            id: "by-name".into(),
            name: "Chrome".into(),
            enabled: true,
            match_kind: AppLockMatchKind::ProcessName,
            target: "chrome.exe".into(),
            process_name: "chrome.exe".into(),
            action: AppLockAction::Proxy,
            outbound_target_id: None,
            include_children: false,
        },
        AppLockRule {
            id: "by-dir".into(),
            name: "Games".into(),
            enabled: true,
            match_kind: AppLockMatchKind::ProcessDir,
            target: r"D:\Games\Example".into(),
            process_name: String::new(),
            action: AppLockAction::Direct,
            outbound_target_id: None,
            include_children: false,
        },
        AppLockRule {
            id: "by-path".into(),
            name: "Launcher".into(),
            enabled: true,
            match_kind: AppLockMatchKind::ProcessPath,
            target: r"D:\Games\Example\launcher.exe".into(),
            process_name: "launcher.exe".into(),
            action: AppLockAction::Proxy,
            outbound_target_id: None,
            include_children: true,
        },
    ];

    // Direct mode still evaluates App Lock rules at top, falling back to MATCH,DIRECT.
    snapshot.desktop_settings.active_routing_profile_id = "direct".into();
    let direct_cfg = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(direct_cfg["mode"], "rule");
    assert_eq!(direct_cfg["find-process-mode"], "always");
    let rules: Vec<&str> = direct_cfg["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let prefix = super::app_lock_lan_bypass_rules().len();
    assert_eq!(&rules[..prefix], super::app_lock_lan_bypass_rules());
    assert_eq!(
        rules[prefix],
        r"PROCESS-PATH,D:\Games\Example\launcher.exe,PROXY"
    );
    assert_eq!(
        rules[prefix + 1],
        r"PROCESS-PATH-REGEX,(?i)^D:\\Games\\Example\\,DIRECT"
    );
    assert_eq!(rules[prefix + 2], "PROCESS-NAME,chrome.exe,PROXY");
    assert_eq!(rules[prefix + 3], "MATCH,DIRECT");

    // Global mode falls back to MATCH,PROXY without executing Rule-mode rules.
    snapshot.desktop_settings.active_routing_profile_id = "global".into();
    let global_cfg = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(global_cfg["mode"], "rule");
    let global_rules: Vec<&str> = global_cfg["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(global_rules.last().copied(), Some("MATCH,PROXY"));
    assert_eq!(global_rules.len(), prefix + 4);

    // Disabling LAN bypass removes the private DIRECT prefix so App Lock is strictly enforced.
    snapshot.desktop_settings.app_lock_bypass_lan = false;
    let strict_cfg = build(&snapshot, 22022, "secret").unwrap();
    let strict_rules: Vec<&str> = strict_cfg["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(strict_rules.len(), 4);
    assert_eq!(
        strict_rules[0],
        r"PROCESS-PATH,D:\Games\Example\launcher.exe,PROXY"
    );
}

#[test]
fn app_locks_survive_override_yaml_custom_yaml_and_runtime_mode_override() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.app_locks_enabled = true;
    snapshot.desktop_settings.app_locks = vec![AppLockRule {
        id: "lock-chrome".into(),
        name: "Chrome".into(),
        enabled: true,
        match_kind: AppLockMatchKind::ProcessName,
        target: "chrome.exe".into(),
        process_name: "chrome.exe".into(),
        action: AppLockAction::Proxy,
        outbound_target_id: None,
        include_children: false,
    }];
    // Override YAML tries to force direct mode, disable find-process-mode, and replace rules.
    snapshot.desktop_settings.config_override_yaml_enabled = true;
    snapshot.desktop_settings.config_override_yaml =
        "mode: direct\nfind-process-mode: \"off\"\nrules:\n  - DOMAIN,example.com,DIRECT\n  - MATCH,DIRECT\n".into();

    let cfg = compile_with_mode(&snapshot, 22022, "secret", Some(RoutingMode::Direct))
        .unwrap()
        .config;
    assert_eq!(cfg["mode"], "rule");
    assert_eq!(cfg["find-process-mode"], "always");
    let rules: Vec<&str> = cfg["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let prefix = super::app_lock_lan_bypass_rules().len();
    assert_eq!(&rules[..prefix], super::app_lock_lan_bypass_rules());
    assert_eq!(
        &rules[prefix..],
        &["PROCESS-NAME,chrome.exe,PROXY", "MATCH,DIRECT"]
    );

    // Custom raw YAML defining a PROXY group receives prepended App Lock rules and forced rule/process mode.
    snapshot.desktop_settings.config_override_yaml_enabled = false;
    snapshot.store.servers[0].custom_raw_yaml = Some(
        "mode: global\nfind-process-mode: \"off\"\nproxies:\n  - name: NodeA\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [NodeA]\nrules:\n  - MATCH,PROXY\n".into(),
    );
    let raw_cfg = build(&snapshot, 22022, "secret").unwrap();
    assert_eq!(raw_cfg["mode"], "rule");
    assert_eq!(raw_cfg["find-process-mode"], "always");
    assert_eq!(raw_cfg["rules"][prefix], "PROCESS-NAME,chrome.exe,PROXY");

    // Custom raw YAML without PROXY group explicitly errors instead of silently dropping Proxy-Only App Lock.
    snapshot.store.servers[0].custom_raw_yaml = Some(
        "proxies:\n  - name: NodeA\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\nrules:\n  - MATCH,DIRECT\n".into(),
    );
    assert!(build(&snapshot, 22022, "secret").is_err());

    // Custom raw YAML whose PROXY group transitively includes DIRECT or REJECT must fail closed.
    snapshot.store.servers[0].custom_raw_yaml = Some(
        "proxies:\n  - name: NodeA\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\nproxy-groups:\n  - name: SUB\n    type: select\n    proxies: [NodeA, DIRECT]\n  - name: PROXY\n    type: select\n    proxies: [SUB]\nrules:\n  - MATCH,PROXY\n".into(),
    );
    assert!(build(&snapshot, 22022, "secret").is_err());

    // Override YAML attempting to inject DIRECT into PROXY must also fail closed under App Lock.
    snapshot.store.servers[0].custom_raw_yaml = None;
    snapshot.desktop_settings.config_override_yaml_enabled = true;
    snapshot.desktop_settings.config_override_yaml =
        "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [DIRECT]\n".into();
    assert!(build(&snapshot, 22022, "secret").is_err());
}

#[test]
fn blocklist_profile_under_global_mode_override_routes_to_proxy() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.active_routing_profile_id = "blocklist".into();
    snapshot.desktop_settings.app_locks_enabled = true;
    snapshot.desktop_settings.app_locks = vec![AppLockRule {
        id: "lock-direct".into(),
        name: "LocalApp".into(),
        enabled: true,
        match_kind: AppLockMatchKind::ProcessName,
        target: "localapp.exe".into(),
        process_name: "localapp.exe".into(),
        action: AppLockAction::Direct,
        outbound_target_id: None,
        include_children: false,
    }];
    let compiled = compile_with_mode(&snapshot, 22022, "secret", Some(RoutingMode::Global)).unwrap();
    assert_eq!(compiled.logical_mode, RoutingMode::Global);
    let rules: Vec<&str> = compiled.config["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let prefix = super::app_lock_lan_bypass_rules().len();
    assert_eq!(&rules[..prefix], super::app_lock_lan_bypass_rules());
    assert_eq!(
        &rules[prefix..],
        &["PROCESS-NAME,localapp.exe,DIRECT", "MATCH,PROXY"]
    );
}

#[test]
fn app_lock_block_action_compiles_to_reject_and_passes_proxy_validation() {
    let mut snapshot = snapshot();
    snapshot.desktop_settings.app_locks_enabled = true;
    snapshot.desktop_settings.app_locks = vec![
        AppLockRule {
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
        AppLockRule {
            id: "lock-proxy".into(),
            name: "Chrome".into(),
            enabled: true,
            match_kind: AppLockMatchKind::ProcessName,
            target: "chrome.exe".into(),
            process_name: "chrome.exe".into(),
            action: AppLockAction::Proxy,
            outbound_target_id: None,
            include_children: false,
        },
    ];
    let cfg = build(&snapshot, 22022, "secret").unwrap();
    let rules: Vec<&str> = cfg["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let prefix = super::app_lock_lan_bypass_rules().len();
    assert_eq!(&rules[..prefix], super::app_lock_lan_bypass_rules());
    assert_eq!(rules[prefix], "PROCESS-NAME,telemetry.exe,REJECT");
    assert_eq!(rules[prefix + 1], "PROCESS-NAME,chrome.exe,PROXY");
}
