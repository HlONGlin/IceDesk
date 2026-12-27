use super::*;
use crate::types::{InboundKind, Network, TargetAddr};

#[test]
fn network_rule_matches_tcp_and_udp_in_order() {
    let rules = [
        rule(RuleKind::Network, "UDP", "UDP"),
        rule(RuleKind::Network, "tcp", "TCP"),
        rule(RuleKind::Match, "", "FALLBACK"),
    ];
    let router = Router::new(RoutingMode::Rule, "DEFAULT".into(), &rules).unwrap();
    let mut meta = domain("example.test", 443);
    assert_eq!(router.route(&meta).target, "TCP");
    meta.network = Network::Udp;
    assert_eq!(router.route(&meta).target, "UDP");
    assert!(Router::new(
        RoutingMode::Rule,
        "DEFAULT".into(),
        &[rule(RuleKind::Network, "quic", "UDP")]
    )
    .is_err());
}

#[test]
fn and_requires_every_condition_and_respects_indexed_rule_order() {
    let rules = [
        rule(RuleKind::Domain, "allow.example.com", "ALLOW"),
        rule(RuleKind::And, "NETWORK=udp\nDST-PORT=443", "QUIC"),
        rule(
            RuleKind::And,
            "DOMAIN-SUFFIX=+.example.com\nDST-PORT=8000-9000\nPROCESS-NAME=chrome.exe",
            "BROWSER",
        ),
        rule(RuleKind::DomainSuffix, "example.com", "SITE"),
    ];
    let router = Router::new(RoutingMode::Rule, "DEFAULT".into(), &rules).unwrap();
    assert_eq!(router.predicates.capacity(), router.predicates.len());
    let Predicate::And(conditions) = &router.predicates[1].1 else {
        panic!("expected compiled AND conditions");
    };
    assert_eq!(conditions.capacity(), conditions.len());
    assert!(router.has_domain_rules());
    assert!(router.has_process_rules());
    let mut meta = domain("cdn.example.com", 443);
    assert_eq!(router.route(&meta).target, "SITE");
    meta.network = Network::Udp;
    assert_eq!(router.route(&meta).target, "QUIC");
    meta.target = TargetAddr::Domain("allow.example.com".into(), 443);
    assert_eq!(router.route(&meta).target, "ALLOW");
    meta.target = TargetAddr::Domain("cdn.example.com".into(), 8443);
    assert_eq!(router.route(&meta).target, "SITE");
    assert_eq!(
        router.route_with_process(&meta, Some("CHROME.EXE")).target,
        "BROWSER"
    );
    assert_eq!(
        router.route_with_process(&meta, Some("curl.exe")).target,
        "SITE"
    );
}

#[test]
fn regex_and_domain_wildcards_match_normalized_names() {
    let rules = [
        rule(RuleKind::Domain, "*.example.com", "WILDCARD"),
        rule(RuleKind::Domain, "+.example.com", "SUFFIX"),
        rule(
            RuleKind::DomainRegex,
            r"regexp:^VIDEO[0-9]+\.test$",
            "VIDEO",
        ),
        rule(RuleKind::DomainRegex, r"^api\.test$", "API"),
    ];
    let router = Router::new(RoutingMode::Rule, "DEFAULT".into(), &rules).unwrap();
    for (host, target) in [
        ("WWW.EXAMPLE.COM.", "WILDCARD"),
        ("example.com", "SUFFIX"),
        ("a.b.example.com", "SUFFIX"),
        ("badexample.com", "DEFAULT"),
        ("video42.TEST.", "VIDEO"),
        ("video42.test.invalid", "DEFAULT"),
        ("api.test", "API"),
    ] {
        assert_eq!(router.route(&domain(host, 443)).target, target, "{host}");
    }
    assert_eq!(
        router
            .route_with_context(
                RoutingMode::Rule,
                &ip("192.0.2.1:443"),
                (None, None),
                None,
                Some("api.test"),
                &[],
            )
            .target,
        "API",
    );
}

#[test]
fn regex_and_and_reject_malformed_rules_at_compile_time() {
    for (kind, value) in [
        (RuleKind::DomainRegex, "regexp:["),
        (RuleKind::And, ""),
        (RuleKind::And, "NETWORK=udp\nDST-PORT"),
        (RuleKind::And, "NETWORK=udp\nDST-PORT=bad"),
        (RuleKind::And, "NETWORK=udp\nMISPELLED=443"),
        (RuleKind::And, "NETWORK=udp\nAND=NETWORK"),
    ] {
        assert!(
            matches!(
                Router::new(RoutingMode::Rule, "DEFAULT".into(), &[rule(kind, value, "REJECT")]),
                Err(CoreError::InvalidConfig(message)) if message.contains("rule 1:")
            ),
            "{kind:?}: {value:?}"
        );
    }
}

#[test]
fn geo_and_process_rules_participate_in_first_match_order() {
    use crate::geo::GeoDomainKind;

    let mut geo = GeoMatcher::new();
    geo.add_geosite_domain("WEB", GeoDomainKind::Domain, "example.test");
    geo.add_geoip_cidr("NET", "192.0.2.0".parse().unwrap(), 24)
        .unwrap();
    let rules = [
        rule(RuleKind::Domain, "override.example.test", "DOMAIN"),
        rule(RuleKind::ProcessName, "Browser.EXE", "PROCESS"),
        rule(RuleKind::GeoSite, "wEb", "SITE"),
        rule(RuleKind::DomainSuffix, "test", "SUFFIX"),
        rule(RuleKind::DomainKeyword, "keyword", "KEYWORD"),
        rule(RuleKind::IpCidr, "192.0.2.7/32", "CIDR"),
        rule(RuleKind::GeoIp, "nEt", "GEO"),
        rule(RuleKind::SrcIpCidr, "10.0.0.0/8", "SOURCE"),
        rule(RuleKind::DstPort, "443", "PORT"),
        rule(RuleKind::Match, "", "FINAL"),
    ];
    let router =
        Router::with_geo(RoutingMode::Rule, "FALLBACK".into(), &rules, Arc::new(geo)).unwrap();
    let host = domain("api.Example.Test.", 443);
    assert_eq!(router.route(&host).target, "SITE");
    assert_eq!(
        router.route_with_process(&host, Some("browser.exe")).target,
        "PROCESS"
    );
    assert_eq!(
        router
            .route_with_process(&domain("override.example.test", 80), Some("BROWSER.EXE"))
            .target,
        "DOMAIN"
    );
    assert_eq!(router.route(&domain("other.test", 80)).target, "SUFFIX");
    assert_eq!(
        router.route(&domain("keyword.example", 80)).target,
        "KEYWORD"
    );
    assert_eq!(router.route(&ip("192.0.2.7:443")).target, "CIDR");
    assert_eq!(router.route(&ip("192.0.2.8:443")).rule, "GEOIP");
    let mut from = ip("198.51.100.1:443");
    assert_eq!(router.route(&from).target, "PORT");
    from.source = "10.99.0.1:1000".parse().unwrap();
    assert_eq!(router.route(&from).target, "SOURCE");
    assert_eq!(router.route(&domain("other.example", 80)).target, "FINAL");

    let no_geo = Router::new(RoutingMode::Rule, "FALLBACK".into(), &rules).unwrap();
    assert_eq!(no_geo.route(&host).target, "SUFFIX");
    assert_eq!(no_geo.route(&ip("192.0.2.8:443")).target, "PORT");
}

fn rule(kind: RuleKind, value: &str, target: &str) -> RuleConfig {
    RuleConfig {
        kind,
        value: value.into(),
        target: target.into(),
    }
}

fn session(target: TargetAddr) -> SessionMeta {
    SessionMeta {
        protocol: None,
        id: "session".into(),
        network: Network::Tcp,
        inbound: InboundKind::Mixed,
        source: "[fd00::abcd]:12345".parse().unwrap(),
        target,
    }
}

fn domain(host: &str, port: u16) -> SessionMeta {
    session(TargetAddr::Domain(host.into(), port))
}

fn ip(address: &str) -> SessionMeta {
    session(TargetAddr::Ip(address.parse().unwrap()))
}

#[test]
fn all_rule_types_preserve_order_across_indexes() {
    let router = Router::new(
        RoutingMode::Rule,
        "FALLBACK".into(),
        &[
            rule(RuleKind::DomainKeyword, "Special", "KEYWORD"),
            rule(RuleKind::DomainSuffix, ".Example.COM", "SUFFIX"),
            rule(RuleKind::Domain, "deep.example.com", "LATE"),
            rule(RuleKind::Domain, "Single.Example", "EXACT"),
            rule(RuleKind::Domain, "single.example", "LATE"),
            rule(RuleKind::IpCidr, "10.1.4.3/16", "V4"),
            rule(RuleKind::IpCidr, "2001:db8:1::/48", "V6"),
            rule(RuleKind::DstPort, "443", "TLS"),
            rule(RuleKind::DstPort, "8000-9000", "RANGE"),
            rule(RuleKind::SrcIpCidr, "fd00::/8", "SOURCE"),
            rule(RuleKind::Match, "", "CATCHALL"),
            rule(RuleKind::Domain, "late.example", "UNREACHABLE"),
        ],
    )
    .unwrap();

    for (meta, target, name, payload) in [
        (
            domain("SpeCial.Example.COM.", 80),
            "KEYWORD",
            "DOMAIN-KEYWORD",
            "Special",
        ),
        (
            domain("EXAMPLE.com", 443),
            "SUFFIX",
            "DOMAIN-SUFFIX",
            ".Example.COM",
        ),
        (
            domain("deep.example.com", 80),
            "SUFFIX",
            "DOMAIN-SUFFIX",
            ".Example.COM",
        ),
        (
            domain("single.example.", 80),
            "EXACT",
            "DOMAIN",
            "Single.Example",
        ),
        (ip("10.1.255.255:443"), "V4", "IP-CIDR", "10.1.4.3/16"),
        (
            ip("[2001:db8:1:ffff::1]:80"),
            "V6",
            "IP-CIDR",
            "2001:db8:1::/48",
        ),
        (ip("10.2.0.1:443"), "TLS", "DST-PORT", "443"),
        (
            domain("badexample.com", 8000),
            "RANGE",
            "DST-PORT",
            "8000-9000",
        ),
        (
            domain("badexample.com", 9000),
            "RANGE",
            "DST-PORT",
            "8000-9000",
        ),
        (
            domain("sub.single.example", 9001),
            "SOURCE",
            "SRC-IP-CIDR",
            "fd00::/8",
        ),
    ] {
        assert_eq!(
            router.route(&meta),
            RouteDecision {
                target: target.into(),
                rule: name.into(),
                payload: payload.into()
            }
        );
    }
    let mut meta = domain("late.example", 80);
    meta.source = "127.0.0.1:1000".parse().unwrap();
    assert_eq!(router.route(&meta).target, "CATCHALL");
}

#[test]
fn suffix_priority_follows_config_and_respects_label_boundaries() {
    let router = Router::new(
        RoutingMode::Rule,
        "FALLBACK".into(),
        &[
            rule(RuleKind::DomainSuffix, "com", "TLD"),
            rule(RuleKind::DomainSuffix, "example.com", "DOMAIN"),
            rule(RuleKind::DomainSuffix, "example.net", "NET"),
        ],
    )
    .unwrap();
    assert_eq!(router.route(&domain("a.example.com", 80)).target, "TLD");
    assert_eq!(
        router.route(&domain("badexample.net", 80)).target,
        "FALLBACK"
    );
    assert_eq!(router.route(&domain("b.example.net", 80)).target, "NET");
}

#[test]
fn modes_and_rule_fallback() {
    let rules = [rule(RuleKind::Domain, "example.test", "RULE")];
    for (mode, expected) in [
        (RoutingMode::Rule, "RULE"),
        (RoutingMode::Direct, "DIRECT"),
        (RoutingMode::Global, "PROXY"),
    ] {
        let router = Router::new(mode, "PROXY".into(), &rules).unwrap();
        assert_eq!(router.mode(), mode);
        assert_eq!(router.route(&domain("example.test", 80)).target, expected);
    }
    let router = Router::new(RoutingMode::Rule, "PROXY".into(), &rules).unwrap();
    assert_eq!(router.route(&domain("other.test", 80)).target, "PROXY");
}

#[test]
fn cidr_handles_zero_and_full_width_masks() {
    let router = Router::new(
        RoutingMode::Rule,
        "FALLBACK".into(),
        &[
            rule(RuleKind::IpCidr, "::1/128", "V6_HOST"),
            rule(RuleKind::IpCidr, "255.255.255.255/32", "V4_HOST"),
            rule(RuleKind::IpCidr, "::1/0", "V6_ANY"),
            rule(RuleKind::SrcIpCidr, "10.0.0.1/32", "V4_SOURCE"),
            rule(RuleKind::IpCidr, "1.2.3.4/0", "V4_ANY"),
        ],
    )
    .unwrap();
    assert_eq!(router.route(&ip("[::1]:80")).target, "V6_HOST");
    assert_eq!(router.route(&ip("[::2]:80")).target, "V6_ANY");
    assert_eq!(router.route(&ip("255.255.255.255:80")).target, "V4_HOST");
    let mut meta = ip("1.2.3.5:80");
    assert_eq!(router.route(&meta).target, "V4_ANY");
    meta.source = "10.0.0.1:12345".parse().unwrap();
    assert_eq!(router.route(&meta).target, "V4_SOURCE");
}

#[test]
fn rejects_malformed_rules() {
    for (kind, value) in [
        (RuleKind::Domain, "."),
        (RuleKind::DomainSuffix, ""),
        (RuleKind::DomainKeyword, " "),
        (RuleKind::IpCidr, "127.0.0.1/33"),
        (RuleKind::SrcIpCidr, "::/129"),
        (RuleKind::DstPort, "9000-8000"),
        (RuleKind::DstPort, "65536"),
        (RuleKind::DstPort, "80-"),
    ] {
        assert!(matches!(
            Router::new(
                RoutingMode::Rule,
                "PROXY".into(),
                &[rule(kind, value, "DIRECT")]
            ),
            Err(CoreError::InvalidConfig(_))
        ));
    }
}

#[test]
fn composite_rules_match_ports_process_paths_and_named_sets_in_order() {
    let sets = [(
        "browser".into(),
        vec![
            rule(RuleKind::ProcessPath, r"C:\Apps\Browser.exe", ""),
            rule(RuleKind::DomainSuffix, "example.test", ""),
        ],
    )]
    .into();
    let router = Router::with_rule_sets(
        RoutingMode::Rule,
        "DEFAULT".into(),
        &[
            rule(
                RuleKind::And,
                "RULE-SET=browser\nSRC-PORT=5000-6000",
                "BROWSER",
            ),
            rule(RuleKind::Or, "SRC-PORT=4000\nNETWORK=udp", "EITHER"),
            rule(RuleKind::Not, "DST-PORT=80", "NOT_HTTP"),
        ],
        &sets,
    )
    .unwrap();
    let mut meta = domain("elsewhere.test", 443);
    meta.source.set_port(5500);
    let route = |meta: &SessionMeta, path| {
        router
            .route_with_context(RoutingMode::Rule, meta, (None, path), None, None, &[])
            .target
    };
    assert_eq!(route(&meta, Some("c:/apps/BROWSER.EXE")), "BROWSER");
    assert_eq!(route(&meta, None), "NOT_HTTP");
    meta.source.set_port(4000);
    assert_eq!(route(&meta, Some("c:/apps/BROWSER.EXE")), "EITHER");
    meta.target = TargetAddr::Domain("api.example.test".into(), 80);
    meta.source.set_port(6000);
    assert_eq!(route(&meta, None), "BROWSER");
    meta.source.set_port(6001);
    assert_eq!(route(&meta, None), "DEFAULT");
}

#[test]
fn rejects_unknown_and_cyclic_rule_sets() {
    let rule = rule(RuleKind::RuleSet, "recursive", "PROXY");
    assert!(Router::with_rule_sets(
        RoutingMode::Rule,
        "DIRECT".into(),
        std::slice::from_ref(&rule),
        &Default::default()
    )
    .is_err());
    let sets = [("recursive".into(), vec![rule.clone()])].into();
    assert!(Router::with_rule_sets(RoutingMode::Rule, "DIRECT".into(), &[rule], &sets).is_err());
}

#[test]
fn compiled_indexes_preserve_full_first_match_decisions_against_linear_rules() {
    use rand::{rngs::StdRng, Rng, SeedableRng};

    let candidates = [
        (RuleKind::Domain, "API.Example.Test."),
        (RuleKind::Domain, "2001:db8::1"),
        (RuleKind::DomainSuffix, "+.example.test"),
        (RuleKind::DomainSuffix, "api.example.test"),
        (RuleKind::Domain, "*.example.test"),
        (RuleKind::DomainKeyword, "api"),
        (RuleKind::DomainRegex, "^foo"),
        (RuleKind::IpCidr, "0.0.0.0/0"),
        (RuleKind::IpCidr, "192.0.2.127/25"),
        (RuleKind::IpCidr, "192.0.2.128/25"),
        (RuleKind::IpCidr, "255.255.255.255/32"),
        (RuleKind::IpCidr, "::/0"),
        (RuleKind::IpCidr, "2001:db8::/32"),
        (RuleKind::IpCidr, "2001:db8::1/128"),
        (
            RuleKind::IpCidr,
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ),
        (RuleKind::And, "NETWORK=udp\nDST-PORT=443"),
        (RuleKind::DstPort, "80"),
        (RuleKind::Not, "NETWORK=tcp"),
    ];
    let mut rng = StdRng::seed_from_u64(0x7746_a83e);
    for _ in 0..64 {
        let rules: Vec<_> = (0..rng.random_range(1..=80))
            .map(|i| {
                let (kind, value) = candidates[rng.random_range(0..candidates.len())];
                // Reuse targets across neighboring and disjoint rule segments.
                rule(kind, value, ["DIRECT", "PROXY", "REJECT"][(i / 4) % 3])
            })
            .collect();
        let router = Router::new(RoutingMode::Rule, "DEFAULT".into(), &rules).unwrap();
        let configs = BTreeMap::new();
        let mut sets = RuleSets {
            configs: &configs,
            active: Vec::new(),
            compiled: HashMap::new(),
        };
        let linear: Vec<_> = rules
            .iter()
            .map(|r| {
                Predicate::compile(r.kind, &r.value, &mut sets, 0)
                    .unwrap()
                    .1
            })
            .collect();
        for _ in 0..100 {
            let port = if rng.random::<bool>() { 80 } else { 443 };
            let mut meta = match rng.random_range(0..4) {
                0 => domain(
                    [
                        "EXAMPLE.TEST.",
                        "Api.Example.Test",
                        "foo..example.test",
                        "elsewhere.test",
                        "2001:db8::1",
                    ][rng.random_range(0..5)],
                    port,
                ),
                1 => ip(&format!("192.0.2.{}:{port}", rng.random::<u8>())),
                2 => ip(&format!("[2001:db8::{}]:{port}", rng.random_range(0..10))),
                _ => ip([
                    "255.255.255.255:80",
                    "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:443",
                ][rng.random_range(0..2)]),
            };
            if rng.random::<bool>() {
                meta.network = Network::Udp;
            }
            let sniffed = rng.random::<bool>().then_some("API.EXAMPLE.TEST.");
            let normalized = meta
                .target
                .domain()
                .or(sniffed)
                .map(|domain| domain.trim_end_matches('.').to_ascii_lowercase());
            let mut context = MatchContext {
                meta: &meta,
                domain: normalized.as_deref(),
                geo: None,
                process_name: None,
                process_path: None,
                cached_ips: &[],
                set_matches: [None; 32],
            };
            let first = linear.iter().position(|rule| rule.matches(&mut context));
            assert_eq!(
                router.match_rule(&meta, (None, None), None, sniffed, &[]),
                first
            );
            let actual = router.route_with_context(
                RoutingMode::Rule,
                &meta,
                (None, None),
                None,
                sniffed,
                &[],
            );
            if let Some(first) = first {
                assert_eq!(actual, router.decisions[first]);
            } else {
                assert_eq!(
                    actual,
                    RouteDecision {
                        target: "DEFAULT".into(),
                        rule: "MATCH".into(),
                        payload: String::new()
                    }
                );
            }
        }
    }
}

#[test]
fn negated_destination_rules_defer_on_cache_miss_but_respect_earlier_matches() {
    let meta = domain("resolve.test", 443);
    for operand in ["IP-CIDR=192.0.2.0/24", "GEOIP=CN"] {
        let router = Router::new(
            RoutingMode::Rule,
            "DEFAULT".into(),
            &[
                rule(RuleKind::Domain, "early.test", "EARLY"),
                rule(RuleKind::Not, operand, "NEGATED"),
            ],
        )
        .unwrap();
        let lookup = |meta: &SessionMeta, ips: &[IpAddr]| {
            router.route_or_need_ip(RoutingMode::Rule, meta, (None, None), None, None, ips)
        };
        assert!(matches!(lookup(&meta, &[]), RouteLookup::NeedIp));
        assert!(matches!(lookup(&domain("early.test", 443), &[]),
            RouteLookup::Matched(d) if d.target == "EARLY"));
        assert!(matches!(
            lookup(&ip("192.0.2.1:443"), &[]),
            RouteLookup::Matched(_)
        ));
        if operand.starts_with("IP-CIDR") {
            assert!(matches!(lookup(&meta, &["192.0.2.1".parse().unwrap()]),
                RouteLookup::Matched(d) if d.target == "DEFAULT"));
            assert!(matches!(lookup(&meta, &["198.51.100.1".parse().unwrap()]),
                RouteLookup::Matched(d) if d.target == "NEGATED"));
        }
    }
}

#[test]
fn protocol_requires_sniffed_match() {
    let router = Router::new(
        RoutingMode::Rule,
        "DEFAULT".into(),
        &[rule(RuleKind::And, "NETWORK=tcp\nPROTOCOL=TLS", "MATCHED")],
    )
    .unwrap();
    let mut meta = domain("example.test", 443);
    assert_ne!(router.route(&meta).target, "MATCHED");
    meta.protocol = Some("tls".into());
    assert_eq!(router.route(&meta).target, "MATCHED");
}
