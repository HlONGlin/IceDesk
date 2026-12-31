use super::*;
use crate::{
    app_lock::{AppLockPolicy, Context, Dial},
    inbound::tests::config,
    process::Identity,
    AppLockAction::*,
    AppLockConfig, AppLockRule,
    AppMatcher::*,
    Network, Outbound, RouteDecision,
};
use tokio::time::{timeout, Instant};

fn policy(action: crate::AppLockAction) -> AppLockConfig {
    AppLockConfig {
        enabled: true,
        close_connections: true,
        strict_unknown_process: false,
        bypass_lan: true,
        rules: vec![AppLockRule {
            id: "app".into(),
            enabled: true,
            action,
            matcher: ProcessPath(r"C:\App\browser.exe".into()),
            include_children: true,
        }],
    }
}
fn identity(path: &str) -> Identity {
    Identity {
        pid: 10,
        #[cfg(windows)]
        created: 0,
        path: path.into(),
        ancestors: vec![],
    }
}
fn session(id: &str, network: Network) -> SessionMeta {
    SessionMeta {
        protocol: None,
        id: id.into(),
        source: "127.0.0.1:0".parse().unwrap(),
        target: TargetAddr::Domain("example.test".into(), 443),
        network,
        inbound: InboundKind::Mixed,
    }
}

#[test]
fn ancestry_only_for_enabled_child_rules() {
    for enabled in [true, false] {
        for rule_enabled in [true, false] {
            for children in [true, false] {
                let mut cfg = policy(DirectOnly);
                cfg.enabled = enabled;
                cfg.rules[0].enabled = rule_enabled;
                cfg.rules[0].include_children = children;
                let p = AppLockPolicy::compile(Some(cfg)).unwrap();
                assert_eq!(p.needs_ancestors, enabled && rule_enabled && children);
            }
        }
    }
    assert!(!AppLockPolicy::compile(None).unwrap().needs_ancestors);
}

#[test]
fn config_wire_contract_and_priority() {
    let wire = serde_json::json!({"enabled":true,"rules":[{"id":"one","matcher":{"type":"process_dir","value":"C:/app"},"action":{"type":"proxy_only","outbound":"PROXY"},"includeChildren":true}]});
    let mut config: AppLockConfig = serde_json::from_value(wire).unwrap();
    assert!(config.close_connections && config.rules[0].enabled);
    assert_eq!(
        serde_json::to_value(&config).unwrap()["rules"][0]["includeChildren"],
        true
    );
    assert_eq!(
        serde_json::to_string(&crate::RuleKind::ProcessDir).unwrap(),
        "\"PROCESS-DIR\""
    );
    let name = AppLockRule {
        id: "name".into(),
        matcher: ProcessName("BROWSER.exe".into()),
        ..config.rules[0].clone()
    };
    config.rules.insert(0, name);
    config.rules.extend(policy(DirectOnly).rules);
    let compiled = AppLockPolicy::compile(Some(config.clone())).unwrap();
    for (path, id) in [
        ("c:/APP/browser.EXE", "app"),
        ("C:/App/bin/x.exe", "one"),
        ("D:/browser.exe", "name"),
    ] {
        assert_eq!(compiled.select(Some(&identity(path))).unwrap().id, id);
    }
    let mut child = identity("c:/app2/worker.exe");
    assert!(compiled.select(Some(&child)).is_none());
    child.ancestors.push("C:/App/browser.exe".into());
    assert_eq!(compiled.select(Some(&child)).unwrap().id, "app");
    config.rules.push(config.rules[0].clone());
    assert!(AppLockPolicy::compile(Some(config)).is_err());
}

#[cfg(feature = "proto-socks")]
#[test]
fn nested_groups_cannot_fall_back_to_direct() {
    let group = |name: &str, member: &str| OutboundConfig::Selector {
        name: name.into(),
        proxies: vec![member.into()],
        selected: member.into(),
    };
    let mut configs = vec![
        group("outer", "inner"),
        group("inner", "alias"),
        OutboundConfig::Direct {
            name: "alias".into(),
        },
    ];
    assert!(!OutboundRegistry::from_configs(&configs)
        .unwrap()
        .proxy_only("outer"));
    assert!(!OutboundRegistry::from_configs(&configs)
        .unwrap()
        .proxy_only("missing"));
    configs[2] = OutboundConfig::Socks5 {
        name: "alias".into(),
        server: "localhost".into(),
        port: 2345,
        username: None,
        password: None,
        version: 0,
        tls: None,
        dialer_proxy: None,
    };
    assert!(OutboundRegistry::from_configs(&configs)
        .unwrap()
        .proxy_only("outer"));
    configs.push(OutboundConfig::Direct {
        name: "DIRECT".into(),
    });
    if let OutboundConfig::Selector { proxies, .. } = &mut configs[1] {
        proxies.push("DIRECT".into())
    }
    assert!(!OutboundRegistry::from_configs(&configs)
        .unwrap()
        .proxy_only("outer"));
}

#[tokio::test]
async fn strict_unknown_and_unmapped_fake_ip_reject() {
    let mut cfg = config();
    cfg.mode = RoutingMode::Direct;
    let engine = IceCoreEngine::start(cfg).await.unwrap();
    let mut meta = session("stale", Network::Tcp);
    meta.target = TargetAddr::Ip("198.18.0.7:80".parse().unwrap());
    let (_, (d, o, _)) = engine.runtime.route_async(meta, None, true).await;
    assert_eq!(d.payload, "UNMAPPED-FAKE-IP");
    assert!(matches!(
        o.unwrap().dial_udp().await,
        Err(CoreError::Rejected)
    ));
    let mut lock = policy(DirectOnly);
    lock.strict_unknown_process = true;
    engine.update_app_locks(Some(lock)).await.unwrap();
    let (_, (d, o, _)) = engine
        .runtime
        .route_async(session("strict", Network::Tcp), None, true)
        .await;
    assert_eq!(d.payload, "UNKNOWN-PROCESS");
    assert_eq!(engine.app_lock_diagnostics().locked_proxy_blocked, 1);
    assert!(matches!(
        o.unwrap().dial_udp().await,
        Err(CoreError::Rejected)
    ));
    assert_eq!(engine.app_lock_diagnostics().locked_proxy_blocked, 1);
    engine.update_app_locks(None).await.unwrap();
    let (_, (d, _, _)) = engine
        .runtime
        .route_async(session("normal", Network::Tcp), None, true)
        .await;
    assert_eq!(d.target, "DIRECT");
    assert_eq!(engine.app_lock_diagnostics().locked_proxy_blocked, 1);
    engine.stop().await;
}

#[cfg(windows)]
#[tokio::test]
async fn live_mode_matrix_and_blocked_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _accepted = listener.accept().await.unwrap();
    let engine = IceCoreEngine::start(config()).await.unwrap();
    let mut meta = session("matrix", Network::Tcp);
    meta.source = client.local_addr().unwrap();
    for action in [
        DirectOnly,
        ProxyOnly {
            outbound: "DIRECT".into(),
        },
    ] {
        let mut lock = policy(action.clone());
        lock.rules[0].matcher = ProcessPath(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        engine.update_app_locks(Some(lock)).await.unwrap();
        for mode in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
            engine.set_mode(mode);
            let (_, (d, o, ctx)) = engine
                .runtime
                .route_flow(meta.clone(), None, false, Some(addr))
                .await;
            assert_eq!(
                d.rule,
                if action == DirectOnly {
                    "APP-LOCK"
                } else {
                    "APP-LOCK-BLOCKED"
                }
            );
            assert_eq!(ctx.lock_id.as_deref(), Some("app"));
            assert_eq!(ctx.identity.unwrap().pid, std::process::id());
            let o = o.unwrap();
            if action == DirectOnly {
                assert_eq!(o.kind(), "DIRECT");
            } else {
                assert!(matches!(
                    o.dial_tcp(&meta.target).await,
                    Err(CoreError::Rejected)
                ));
            }
        }
    }
    let diag = engine.app_lock_diagnostics();
    assert_eq!(
        (
            diag.locked_proxy_hits,
            diag.locked_direct_hits,
            diag.locked_proxy_blocked
        ),
        (3, 3, 3)
    );
    engine.stop().await;
}

#[tokio::test]
async fn selective_tcp_udp_close_and_late_registration() {
    let engine = IceCoreEngine::start(config()).await.unwrap();
    let register = |id: &str, network, path: &str| {
        let ctx = Context {
            identity: Some(identity(path)),
            visible: true,
            ..Default::default()
        };
        engine.telemetry().register_routed(
            &session(id, network),
            RouteDecision {
                target: "PROXY".into(),
                rule: "MATCH".into(),
                payload: String::new(),
            },
            ctx,
        )
    };
    let tcp = register("tcp", Network::Tcp, "c:/app/browser.exe");
    let udp = register("udp", Network::Udp, "c:/app/browser.exe");
    let other = register("other", Network::Tcp, "d:/other.exe");
    let active = engine.telemetry().connections_snapshot();
    assert!(active.iter().all(|s| s.process_id == Some(10)));
    let release = async move {
        tcp.cancellation().cancelled().await;
        udp.cancellation().cancelled().await;
        drop((tcp, udp));
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(engine.update_app_locks(Some(policy(DirectOnly))), release)
    })
    .await
    .unwrap();
    let result = result.unwrap();
    assert_eq!(result.policy_generation, 1);
    assert_eq!(
        result.closed,
        CloseConnectionsResult {
            matched: 2,
            cancelled: 2,
            remaining: 0
        }
    );
    assert!(!other.cancellation().is_cancelled());
    let late = register("late", Network::Tcp, "c:/app/browser.exe");
    assert!(late.cancellation().is_cancelled());
    drop(late);
    let (result, ()) = tokio::join!(
        engine.close_connections(ConnectionFilter::ProcessPath("D:/OTHER.exe".into())),
        async move {
            other.cancellation().cancelled().await;
            drop(other)
        }
    );
    assert_eq!(result.cancelled, 1);
    assert_eq!(result.remaining, 0);
    engine.stop().await;
}

#[tokio::test]
async fn shared_deadline_expires_and_stale_dial_is_cancelled() {
    let mut dial = Dial {
        deadline: Instant::now() + Duration::from_millis(10),
        generation: 0,
        current: Default::default(),
        locked_proxy: None,
        token: Default::default(),
        outbound: crate::inbound::tests::MockResolver.resolve("PROXY"),
    };
    let target = TargetAddr::Domain("pending.test".into(), 80);
    assert!(
        matches!(timeout(Duration::from_secs(1),dial.dial_tcp(&target)).await.unwrap(),Err(CoreError::Io(e)) if e.kind()==std::io::ErrorKind::TimedOut)
    );
    dial.generation = 1;
    assert!(matches!(
        dial.dial_tcp(&target).await,
        Err(CoreError::Closed)
    ));
}

#[cfg(all(windows, feature = "proto-socks"))]
#[tokio::test]
async fn loopback_proxy_only_is_enforced_and_live_tunnel_is_closed() {
    use crate::inbound::tests::connect_tunnel;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    timeout(Duration::from_secs(5), async {
        let mut proxy_cfg = config();
        proxy_cfg.mode = RoutingMode::Direct;
        let proxy = IceCoreEngine::start(proxy_cfg).await.unwrap();
        let mut cfg = config();
        cfg.mode = RoutingMode::Direct;
        cfg.find_process = true;
        cfg.outbounds.push(OutboundConfig::Socks5 {
            name: "forced".into(),
            server: "127.0.0.1".into(),
            port: proxy.bound_ports().mixed_port.unwrap(),
            username: None,
            password: None,
            version: 0,
            tls: None,
            dialer_proxy: None,
        });
        let mut lock = policy(ProxyOnly {
            outbound: "forced".into(),
        });
        lock.bypass_lan = false;
        lock.rules[0].matcher = ProcessPath(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        cfg.app_lock = Some(lock.clone());
        let engine = IceCoreEngine::start(cfg).await.unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = connect_tunnel(
            engine.bound_ports().mixed_port.unwrap(),
            &origin.local_addr().unwrap().to_string(),
        )
        .await;
        let (mut server, _) = origin.accept().await.unwrap();
        server.write_all(b"x").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        assert_eq!(proxy.telemetry().active_connection_count(), 1);
        let s = engine.telemetry().connections_snapshot().pop().unwrap();
        assert_eq!(s.process_id, Some(std::process::id()));
        assert_eq!(s.app_lock_id.as_deref(), Some("app"));
        assert_eq!(s.outbound, "forced");
        assert_eq!(
            engine
                .update_app_locks(Some(lock.clone()))
                .await
                .unwrap()
                .closed
                .matched,
            0
        );
        lock.rules[0].action = DirectOnly;
        let report = engine.update_app_locks(Some(lock)).await.unwrap();
        assert_eq!(report.closed.cancelled, 1);
        assert_eq!(report.closed.remaining, 0);
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        engine.stop().await;
        proxy.stop().await;
    })
    .await
    .unwrap()
}

#[test]
fn ordinary_process_dir_matches_components_only() {
    let rules = [crate::RuleConfig {
        kind: crate::RuleKind::ProcessDir,
        value: "C:/Apps/Foo/".into(),
        target: "DIRECT".into(),
    }];
    let router = Router::new(RoutingMode::Rule, "PROXY".into(), &rules).unwrap();
    assert!(router.has_process_rules());
    for (path, target) in [
        (r"c:\apps\foo\bin\a.exe", "DIRECT"),
        (r"c:\apps\foobar\a.exe", "PROXY"),
    ] {
        let d = router.route_with_context(
            RoutingMode::Rule,
            &session("dir", Network::Tcp),
            (None, Some(path)),
            None,
            None,
            &[],
        );
        assert_eq!(d.target, target);
    }
}

#[cfg(windows)]
#[tokio::test]
async fn udp_association_stops_using_direct_on_proxy_lock_failure() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UdpSocket,
    };
    timeout(Duration::from_secs(5), async {
        let mut cfg = config();
        cfg.mode = RoutingMode::Global;
        let mut lock = policy(DirectOnly);
        lock.bypass_lan = false;
        lock.rules[0].matcher = ProcessPath(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        cfg.app_lock = Some(lock.clone());
        let engine = IceCoreEngine::start(cfg).await.unwrap();
        let mut control =
            crate::inbound::tests::connect(engine.bound_ports().mixed_port.unwrap()).await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, port[0], port[1]])
            .await
            .unwrap();
        let mut response = [0; 12];
        control.read_exact(&mut response).await.unwrap();
        udp.connect((
            "127.0.0.1",
            u16::from_be_bytes([response[10], response[11]]),
        ))
        .await
        .unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend(origin.local_addr().unwrap().port().to_be_bytes());
        packet.push(42);
        udp.send(&packet).await.unwrap();
        let mut buf = [0; 32];
        assert_eq!(origin.recv(&mut buf).await.unwrap(), 1);
        assert_eq!(
            engine.telemetry().connections_snapshot()[0]
                .app_lock_id
                .as_deref(),
            Some("app")
        );
        lock.rules[0].action = ProxyOnly {
            outbound: "missing".into(),
        };
        let result = engine.update_app_locks(Some(lock)).await.unwrap();
        assert_eq!(result.closed.cancelled, 1);
        assert_eq!(result.closed.remaining, 0);
        udp.send(&packet).await.unwrap();
        while engine.app_lock_diagnostics().locked_proxy_blocked == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(origin.try_recv(&mut buf).is_err());
        engine.stop().await;
    })
    .await
    .unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn enabling_first_child_rule_rechecks_existing_flow() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut meta = session("child", Network::Udp);
    meta.source = udp.local_addr().unwrap();
    let engine = IceCoreEngine::start(config()).await.unwrap();
    let (meta, (decision, _, ctx)) = engine.runtime.route_async(meta, None, true).await;
    let owner = ctx.identity.as_ref().unwrap();
    assert!(owner.ancestors.is_empty());
    let ancestors = crate::process::live_ancestors(owner.pid, owner.created);
    // Standalone test binaries can outlive their launcher. Only live,
    // distinguishable parents can be verified.
    let Some(parent) = ancestors.first().filter(|p| **p != owner.path) else {
        engine.stop().await;
        return;
    };
    let mut lock = policy(DirectOnly);
    lock.rules[0].matcher = ProcessPath(parent.clone());
    let active = engine.telemetry().register_routed(&meta, decision, ctx);
    let (report, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(engine.update_app_locks(Some(lock)), async move {
            active.cancellation().cancelled().await;
            drop(active)
        })
    })
    .await
    .unwrap();
    assert_eq!(
        report.unwrap().closed,
        CloseConnectionsResult {
            matched: 1,
            cancelled: 1,
            remaining: 0
        }
    );
    engine.stop().await;
}

#[cfg(feature = "proto-socks")]
#[tokio::test]
async fn same_name_proxy_change_invalidates_only_dependent_locks() {
    let socks = |name: &str, port, hop: Option<&str>| OutboundConfig::Socks5 {
        name: name.into(),
        server: "127.0.0.1".into(),
        port,
        username: None,
        password: None,
        version: 5,
        tls: None,
        dialer_proxy: hop.map(str::to_owned),
    };
    let mut cfg = config();
    cfg.outbounds = vec![
        OutboundConfig::Selector {
            name: "PROXY".into(),
            proxies: vec!["leaf".into()],
            selected: "leaf".into(),
        },
        socks("leaf", 1080, Some("hop")),
        socks("hop", 1081, None),
        socks("custom", 1082, None),
        socks("unused", 1083, None),
    ];
    let mut locks = policy(ProxyOnly {
        outbound: "PROXY".into(),
    });
    locks.rules.push(AppLockRule {
        id: "other".into(),
        matcher: ProcessPath("c:/app/other.exe".into()),
        action: ProxyOnly {
            outbound: "custom".into(),
        },
        enabled: true,
        include_children: false,
    });
    cfg.app_lock = Some(locks);
    let engine = IceCoreEngine::start(cfg.clone()).await.unwrap();
    let register = |id: &str, path: &str, outbound: &str, network| {
        engine.telemetry().register_routed(
            &session(id, network),
            RouteDecision {
                target: outbound.into(),
                rule: "APP-LOCK".into(),
                payload: id.into(),
            },
            Context {
                identity: Some(identity(path)),
                lock_id: Some(id.into()),
                generation: engine.telemetry().policy_generation(),
                ..Default::default()
            },
        )
    };
    let browser = register("app", "c:/app/browser.exe", "PROXY", Network::Tcp);
    let other = register("other", "c:/app/other.exe", "custom", Network::Udp);
    cfg.outbounds[4] = socks("unused", 2083, None);
    engine.reload(cfg.clone()).await.unwrap();
    assert_eq!(engine.telemetry().policy_generation(), 0);
    cfg.outbounds[2] = socks("hop", 2081, None);
    engine.reload(cfg.clone()).await.unwrap();
    assert_eq!(engine.telemetry().policy_generation(), 1);
    assert!(browser.cancellation().is_cancelled());
    assert!(!other.cancellation().is_cancelled());
    drop(browser);
    cfg.outbounds[3] = socks("custom", 2082, None);
    engine.reload(cfg.clone()).await.unwrap();
    assert_eq!(engine.telemetry().policy_generation(), 2);
    assert!(other.cancellation().is_cancelled());
    drop(other);
    let kept = register("other", "c:/app/other.exe", "custom", Network::Udp);
    cfg.app_lock.as_mut().unwrap().close_connections = false;
    engine.reload(cfg.clone()).await.unwrap();
    cfg.outbounds[3] = socks("custom", 3082, None);
    engine.reload(cfg).await.unwrap();
    assert_eq!(engine.telemetry().policy_generation(), 4);
    assert!(!kept.cancellation().is_cancelled());
    drop(kept);
    engine.stop().await;
}

#[tokio::test]
async fn block_action_rejects_and_invalidates_and_app_lock_only_tun_bypasses_unmatched() {
    let mut cfg = config();
    cfg.mode = RoutingMode::Global;
    cfg.tun = Some(TunConfig {
        enabled: true,
        app_lock_only: true,
        ..Default::default()
    });
    cfg.app_lock = Some(AppLockConfig {
        enabled: true,
        rules: vec![AppLockRule {
            id: "block-app".into(),
            enabled: true,
            matcher: ProcessPath("c:/app/blocked.exe".into()),
            action: crate::AppLockAction::Block,
            include_children: false,
        }],
        close_connections: true,
        strict_unknown_process: false,
        bypass_lan: true,
    });
    let compiled = AppLockPolicy::compile(cfg.app_lock.clone()).unwrap();
    let stats = crate::app_lock::Stats::default();
    let matched = compiled.select(Some(&identity("c:/app/blocked.exe")));
    let decision = compiled.decide(false, matched, &stats).unwrap();
    assert_eq!(decision.target, "REJECT");
    assert_eq!(decision.rule, "APP-LOCK-BLOCKED");
    assert_eq!(decision.payload, "block-app");
    assert_eq!(stats.blocked.load(std::sync::atomic::Ordering::Relaxed), 1);

    let (device, _peer) = crate::tun::InMemoryTunDevice::pair(1500);
    let engine = IceCoreEngine::start_with_resolver_and_tun_device(
        cfg.clone(),
        Arc::new(crate::inbound::tests::MockResolver),
        Some(Box::new(device)),
    )
    .await
    .unwrap();
    let meta = session("unmatched", Network::Tcp);
    // Unmatched TUN traffic bypasses Global mode and goes DIRECT under app_lock_only=true.
    let (_, (tun_decision, _, _)) = engine.runtime.route_async(meta.clone(), None, true).await;
    assert_eq!(tun_decision.target, "DIRECT");
    assert_eq!(tun_decision.rule, "APP-LOCK-BYPASS");
    // Unmatched explicit proxy traffic still follows Global mode (PROXY).
    let (_, (proxy_decision, _, _)) = engine.runtime.route_async(meta, None, false).await;
    assert_eq!(proxy_decision.target, "PROXY");

    // Existing connection of an app transitions to cancelled when a Block rule targets it.
    let active = engine.telemetry().register_routed(
        &session("existing", Network::Tcp),
        RouteDecision {
            target: "DIRECT".into(),
            rule: "APP-LOCK-BYPASS".into(),
            payload: String::new(),
        },
        Context {
            identity: Some(identity("c:/app/blocked.exe")),
            lock_id: None,
            generation: engine.telemetry().policy_generation(),
            ..Default::default()
        },
    );
    let update = engine.update_app_locks(cfg.app_lock.clone()).await.unwrap();
    assert!(active.cancellation().is_cancelled());
    assert!(update.closed.cancelled >= 1);
    drop(active);
    engine.stop().await;
}

#[test]
fn lan_ip_and_local_domain_classifiers_cover_private_cgnat_and_ula() {
    use crate::app_lock::{is_lan_ip, is_local_domain, AppLockPolicy};
    for raw in [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.8.1",
        "192.168.1.50",
        "100.64.0.10",
        "169.254.1.2",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:192.168.1.50",
    ] {
        assert!(is_lan_ip(raw.parse().unwrap()), "expected LAN IP: {raw}");
    }
    for raw in [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "2606:4700:4700::1111",
    ] {
        assert!(!is_lan_ip(raw.parse().unwrap()), "expected public IP: {raw}");
    }
    for host in ["localhost", "nas.lan", "pc.local", "router.home.arpa", "BOX.LOCAL."] {
        assert!(is_local_domain(host), "expected local domain: {host}");
    }
    for host in ["example.com", "my-local.example.com", "ddns.org"] {
        assert!(!is_local_domain(host), "expected non-local domain: {host}");
    }

    // Default serde deserialization keeps bypass_lan enabled for backwards compatibility.
    let decoded: AppLockConfig =
        serde_json::from_str(r#"{"enabled":true,"rules":[]}"#).expect("AppLockConfig serde default");
    assert!(decoded.bypass_lan);

    let on = AppLockPolicy::compile(Some(AppLockConfig {
        enabled: true,
        strict_unknown_process: true,
        bypass_lan: true,
        ..Default::default()
    }))
    .unwrap();
    let off = AppLockPolicy::compile(Some(AppLockConfig {
        enabled: true,
        strict_unknown_process: true,
        bypass_lan: false,
        ..Default::default()
    }))
    .unwrap();
    assert!(on.changed(&off, None));
}

#[tokio::test]
async fn bypass_lan_allows_locked_app_to_reach_lan_ip_and_ddns_domain() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let client = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
    let source = client.local_addr().unwrap();
    let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();

    let mut cfg = config();
    cfg.outbounds.push(OutboundConfig::Socks5 {
        name: "forced-proxy".into(),
        server: "127.0.0.1".into(),
        port: 10808,
        username: None,
        password: None,
        version: 0,
        tls: None,
        dialer_proxy: None,
    });
    cfg.dns = Some(crate::DnsConfig {
        hosts: [("pc.ddns.example".into(), "192.168.1.88".parse().unwrap())]
            .into_iter()
            .collect(),
        ..Default::default()
    });
    cfg.app_lock = Some(AppLockConfig {
        enabled: true,
        close_connections: true,
        strict_unknown_process: false,
        bypass_lan: true,
        rules: vec![AppLockRule {
            id: "proxy-app".into(),
            enabled: true,
            matcher: ProcessPath(exe.clone()),
            action: ProxyOnly {
                outbound: "forced-proxy".into(),
            },
            include_children: false,
        }],
    });
    let engine = IceCoreEngine::start(cfg).await.unwrap();
    let rt = engine.runtime.clone();

    let lan_meta = SessionMeta {
        id: "lan-ip".into(),
        network: Network::Tcp,
        inbound: InboundKind::Socks5,
        source,
        target: TargetAddr::Ip("192.168.1.50:445".parse().unwrap()),
        protocol: None,
    };
    let (_, (lan_decision, _, _)) = rt.route_flow(lan_meta, None, false, Some(listen_addr)).await;
    assert_eq!(lan_decision.target, "DIRECT");
    assert_eq!(lan_decision.rule, "APP-LOCK-LAN-BYPASS");

    let ddns_meta = SessionMeta {
        id: "lan-ddns".into(),
        network: Network::Tcp,
        inbound: InboundKind::Socks5,
        source,
        target: TargetAddr::Domain("pc.ddns.example".into(), 3389),
        protocol: None,
    };
    let (_, (ddns_decision, _, _)) = rt.route_flow(ddns_meta, None, false, Some(listen_addr)).await;
    assert_eq!(ddns_decision.target, "DIRECT");
    assert_eq!(ddns_decision.rule, "APP-LOCK-LAN-BYPASS");

    let public_meta = SessionMeta {
        id: "pub-ip".into(),
        network: Network::Tcp,
        inbound: InboundKind::Socks5,
        source,
        target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
        protocol: None,
    };
    let (_, (pub_decision, _, _)) = rt.route_flow(public_meta, None, false, Some(listen_addr)).await;
    assert_eq!(pub_decision.target, "forced-proxy");
    assert_eq!(pub_decision.rule, "APP-LOCK");

    // Turning bypass_lan off restores strict App Lock enforcement even for LAN IPs.
    engine
        .update_app_locks(Some(AppLockConfig {
            enabled: true,
            close_connections: true,
            strict_unknown_process: false,
            bypass_lan: false,
            rules: vec![AppLockRule {
                id: "proxy-app".into(),
                enabled: true,
                matcher: ProcessPath(exe),
                action: ProxyOnly {
                    outbound: "forced-proxy".into(),
                },
                include_children: false,
            }],
        }))
        .await
        .unwrap();
    let strict_lan = SessionMeta {
        id: "strict-lan".into(),
        network: Network::Tcp,
        inbound: InboundKind::Socks5,
        source,
        target: TargetAddr::Ip("192.168.1.50:445".parse().unwrap()),
        protocol: None,
    };
    let (_, (strict_decision, _, _)) = rt.route_flow(strict_lan, None, false, Some(listen_addr)).await;
    assert_eq!(strict_decision.target, "forced-proxy");
    assert_eq!(strict_decision.rule, "APP-LOCK");

    drop(client);
    drop(listener);
    engine.stop().await;
}
