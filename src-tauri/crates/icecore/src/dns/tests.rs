use tokio::net::UdpSocket;

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use super::*;

#[test]
fn cache_bounds_both_record_types_and_evicts_by_expiration() {
    let now = Instant::now();
    let answer = |seconds| CacheEntry {
        addresses: vec![Ipv4Addr::LOCALHOST.into()],
        expires: now + Duration::from_secs(seconds),
        refresh_after: now + Duration::from_secs(seconds),
    };
    let mut cache = Cache::default();
    let mut expired = answer(0);
    expired.expires -= STALE_GRACE + Duration::from_secs(1);
    cache.insert("expired", RecordType::A, expired, now);
    cache.insert("earliest", RecordType::Aaaa, answer(5), now);
    for index in 2..MAX_CACHE_ENTRIES {
        let kind = if index % 2 == 0 {
            RecordType::A
        } else {
            RecordType::Aaaa
        };
        cache.insert(&format!("{index}.test"), kind, answer(60), now);
    }
    assert_eq!(cache.a.len() + cache.aaaa.len(), MAX_CACHE_ENTRIES);

    cache.insert("first", RecordType::A, answer(60), now);
    assert!(cache.get("expired", RecordType::A).is_none());
    assert!(cache.get("earliest", RecordType::Aaaa).is_some());
    cache.insert("second", RecordType::Aaaa, answer(60), now);
    assert!(cache.get("earliest", RecordType::Aaaa).is_none());
    assert!(cache.get("first", RecordType::A).is_some());
    assert!(cache.get("second", RecordType::Aaaa).is_some());

    cache.insert("second", RecordType::Aaaa, answer(30), now);
    assert_eq!(
        cache.get("second", RecordType::Aaaa).unwrap().expires,
        now + Duration::from_secs(30)
    );
    assert_eq!(cache.a.len() + cache.aaaa.len(), MAX_CACHE_ENTRIES);
    assert_eq!(cache.expiry.len(), MAX_CACHE_ENTRIES);
    cache.remove("second", RecordType::Aaaa);
    assert_eq!(cache.expiry.len(), MAX_CACHE_ENTRIES - 1);
}

fn with_servers(nameservers: Vec<String>) -> DnsResolver {
    with_interface(nameservers, None)
}

fn with_interface(nameservers: Vec<String>, interface: Option<u32>) -> DnsResolver {
    DnsResolver::from_config_with_interface(
        Some(&DnsConfig {
            nameservers,
            ..DnsConfig::default()
        }),
        interface,
    )
    .unwrap()
}

#[cfg(windows)]
fn loopback_interface() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;

    let address = socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    let mut index = 0;
    let status = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) };
    assert_eq!(status, 0);
    assert_ne!(index, 0);
    Some(index)
}

#[cfg(not(windows))]
fn loopback_interface() -> Option<u32> {
    None
}

fn fake_pool(cidr: Option<&str>) -> DnsResolver {
    DnsResolver::from_config(Some(&DnsConfig {
        fake_ip: true,
        fake_ip_cidr: cidr.map(str::to_owned),
        ..DnsConfig::default()
    }))
    .unwrap()
}

#[test]
fn fake_ip_filter_normalizes_patterns_and_honors_label_boundaries() {
    let resolver = DnsResolver::from_config(Some(&DnsConfig {
        fake_ip: true,
        fake_ip_filter: vec![
            "Exact.Example.".into(),
            "+.suffix.example".into(),
            "*.wild.example".into(),
            "keyword:PROBE".into(),
        ],
        ..DnsConfig::default()
    }))
    .unwrap();
    for host in [
        "EXACT.EXAMPLE.",
        "suffix.example",
        "a.b.suffix.example",
        "a.wild.example",
        "health-probe.example",
        "printer.room.LOCAL.",
        "msftconnecttest.com",
        "www.msftncsi.com",
        "time.windows.com",
        "stun.l.google.com",
        "localhost.ptlogin2.qq.com",
    ] {
        assert_eq!(resolver.allocate_fake_ip(host), None, "{host}");
    }
    for host in [
        "www.exact.example",
        "notsuffix.example",
        "wild.example",
        "a.b.wild.example",
        "notstun.example.com",
        "ordinary.example",
    ] {
        assert!(resolver.allocate_fake_ip(host).is_some(), "{host}");
    }
}

fn response(request: &[u8], ttl: u32) -> Vec<u8> {
    let mut response = request.to_vec();
    response[2..4].copy_from_slice(&[0x81, 0x80]);
    response[6..8].copy_from_slice(&2_u16.to_be_bytes());
    let qtype = &request[request.len() - 4..request.len() - 2];
    // CNAME target is alias.<original question>, using the question's compression offset.
    response.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1]);
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&[0, 8]);
    let alias = response.len() as u8;
    response.extend_from_slice(b"\x05alias\xc0\x0c");
    // Use a pointer to a name that itself ends in a compression pointer.
    response.extend_from_slice(&[0xc0, alias]);
    response.extend_from_slice(qtype);
    response.extend_from_slice(&[0, 1]);
    response.extend_from_slice(&(ttl + 20).to_be_bytes());
    if qtype == [0, 1] {
        response.extend_from_slice(&[0, 4, 192, 0, 2, 10]);
    } else {
        response.extend_from_slice(&[0, 16]);
        response.extend_from_slice(
            &"2001:db8::10"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
    }
    response
}

#[tokio::test]
async fn udp_answers_validate_id_and_question_and_cache_until_the_alias_ttl() {
    timeout(Duration::from_secs(8), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_interface(
            vec![socket.local_addr().unwrap().to_string()],
            loopback_interface(),
        );
        let count = Arc::new(AtomicUsize::new(0));
        let server_count = count.clone();
        let server = tokio::spawn(async move {
            let mut packet = [0; 512];
            for ttl in [1, 1, 30, 30] {
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                let answer = response(&packet[..len], ttl);
                let mut wrong_id = answer.clone();
                wrong_id[1] ^= 1;
                socket.send_to(&wrong_id, peer).await.unwrap();
                let mut wrong_question = answer.clone();
                wrong_question[13] = b'z';
                socket.send_to(&wrong_question, peer).await.unwrap();
                server_count.fetch_add(1, Relaxed);
                socket.send_to(&answer, peer).await.unwrap();
            }
        });

        let expected = vec![
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "2001:db8::10".parse::<IpAddr>().unwrap(),
        ];
        assert_eq!(
            resolver.resolve_ip("Example.Test.").await.unwrap(),
            expected
        );
        assert_eq!(resolver.resolve_ip("example.test").await.unwrap(), expected);
        assert_eq!(count.load(Relaxed), 2);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(resolver.resolve_ip("example.test").await.unwrap(), expected);
        server.await.unwrap();
        assert_eq!(count.load(Relaxed), 4);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn races_upstreams_and_follows_an_alias_in_a_second_query() {
    timeout(Duration::from_secs(5), async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responding = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![
            silent.local_addr().unwrap().to_string(),
            format!("udp://{}", responding.local_addr().unwrap()),
        ]);
        let server = tokio::spawn(async move {
            let mut packet = [0; 512];
            for _ in 0..4 {
                let (len, peer) = responding.recv_from(&mut packet).await.unwrap();
                let mut answer = packet[..len].to_vec();
                answer[2..4].copy_from_slice(&[0x81, 0x80]);
                answer[6..8].copy_from_slice(&[0, 1]);
                if packet[13] == b'e' {
                    answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 8]);
                    answer.extend_from_slice(b"\x05alias\xc0\x0c");
                } else {
                    assert_eq!(&packet[13..18], b"alias");
                    let qtype = &packet[len - 4..len - 2];
                    answer.extend_from_slice(&[0xc0, 12]);
                    answer.extend_from_slice(qtype);
                    answer.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                    if qtype == [0, 1] {
                        answer.extend_from_slice(&[0, 4, 203, 0, 113, 20]);
                    } else {
                        answer.extend_from_slice(&[0, 16]);
                        answer.extend_from_slice(
                            &"2001:db8::20"
                                .parse::<std::net::Ipv6Addr>()
                                .unwrap()
                                .octets(),
                        );
                    }
                }
                responding.send_to(&answer, peer).await.unwrap();
            }
        });
        let result = timeout(Duration::from_secs(1), resolver.resolve_ip("example.test"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result,
            vec![
                "203.0.113.20".parse::<IpAddr>().unwrap(),
                "2001:db8::20".parse::<IpAddr>().unwrap()
            ]
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn fake_ip_exhaustion_preserves_recent_reverse_mappings() {
    let resolver = fake_pool(Some("198.18.0.2/30"));
    let a = resolver.allocate_fake_ip("A.example.").unwrap();
    let b = resolver.allocate_fake_ip("b.example").unwrap();
    assert_eq!(a, Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(b, Ipv4Addr::new(198, 18, 0, 2));
    assert_eq!(resolver.allocate_fake_ip("a.example"), Some(a));
    assert_eq!(resolver.lookup_fake_ip(a).as_deref(), Some("a.example"));
    assert_eq!(resolver.lookup_fake_ip(Ipv4Addr::new(198, 18, 0, 3)), None);
    assert_eq!(resolver.allocate_fake_ip("c.example"), None);
    assert_eq!(resolver.lookup_fake_ip(a).as_deref(), Some("a.example"));
    assert_eq!(resolver.lookup_fake_ip(b).as_deref(), Some("b.example"));
    assert_eq!(resolver.allocate_fake_ip("127.0.0.1"), None);
    assert_eq!(resolver.allocate_fake_ip("bad..example"), None);
}

#[test]
fn validates_nameservers_and_ranges_and_supports_single_address_pools() {
    assert!(matches!(
        DnsResolver::from_config_with_interface(None, Some(0)),
        Err(CoreError::InvalidConfig(_))
    ));
    assert_eq!(
        DnsResolver::default().allocate_fake_ip("example.test"),
        None
    );
    assert_eq!(
        fake_pool(None).allocate_fake_ip("example.test"),
        Some(Ipv4Addr::new(198, 18, 0, 1))
    );
    let singleton = fake_pool(Some("198.18.0.10/32"));
    let first = singleton.allocate_fake_ip("a.test").unwrap();
    assert_eq!(singleton.allocate_fake_ip("b.test"), None);
    assert_eq!(singleton.lookup_fake_ip(first).as_deref(), Some("a.test"));
    assert_eq!(
        with_servers(vec![
            "127.0.0.1".into(),
            "::1".into(),
            "[::1]:5300".into(),
            "127.0.0.1:53".into()
        ])
        .upstream
        .nameservers,
        vec![
            Upstream::parse("127.0.0.1:53").unwrap(),
            Upstream::parse("[::1]:53").unwrap(),
            Upstream::parse("[::1]:5300").unwrap()
        ]
    );
    for config in [
        DnsConfig {
            nameservers: vec!["example.test:53".into()],
            ..DnsConfig::default()
        },
        DnsConfig {
            nameservers: vec!["127.0.0.1:0".into()],
            ..DnsConfig::default()
        },
        DnsConfig {
            fake_ip_cidr: Some("::1/32".into()),
            ..DnsConfig::default()
        },
        DnsConfig {
            fake_ip_cidr: Some("198.18.0.0/33".into()),
            ..DnsConfig::default()
        },
    ] {
        assert!(matches!(
            DnsResolver::from_config(Some(&config)),
            Err(CoreError::InvalidConfig(_))
        ));
    }
}

#[cfg(windows)]
#[tokio::test]
async fn upstream_hostnames_bootstrap_through_the_bound_literal_resolver() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = with_interface(
        vec![
            bootstrap.local_addr().unwrap().to_string(),
            format!(
                "udp://bootstrap.invalid:{}",
                upstream.local_addr().unwrap().port()
            ),
        ],
        loopback_interface(),
    );
    let bootstrap_server = async {
        let mut packet = [0; 512];
        let mut bootstrapped = 0;
        let mut original = 0;
        while bootstrapped < 2 || original < 2 {
            let (len, peer) = bootstrap.recv_from(&mut packet).await.unwrap();
            if packet[13] != b'b' {
                original += 1;
                continue;
            }
            bootstrapped += 1;
            let mut reply = packet[..len].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            if packet[len - 3] == 1 {
                reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            bootstrap.send_to(&reply, peer).await.unwrap();
        }
    };
    let nameserver = async {
        let mut packet = [0; 512];
        for _ in 0..2 {
            let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
            upstream
                .send_to(&response(&packet[..len], 60), peer)
                .await
                .unwrap();
        }
    };
    let (answer, _, _) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            resolver.resolve_ip("example.test"),
            bootstrap_server,
            nameserver
        )
    })
    .await
    .unwrap();
    assert_eq!(
        answer.unwrap(),
        vec![
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "2001:db8::10".parse().unwrap()
        ]
    );
}

#[test]
fn rejects_truncation_and_invalid_compression() {
    let request = wire::encode_query(0x1020, "example.test", RecordType::A);
    let good = response(&request, 10);
    assert!(matches!(
        wire::decode_response(&good, 0x1020, "example.test", RecordType::A),
        Ok(Some(Answer::Addresses { ttl: 10, .. }))
    ));
    assert!(wire::decode_response(
        &good[..good.len() - 1],
        0x1020,
        "example.test",
        RecordType::A
    )
    .is_err());
    let mut invalid = good;
    let offset = request.len();
    invalid[offset + 1] = offset as u8;
    assert!(wire::decode_response(&invalid, 0x1020, "example.test", RecordType::A).is_err());
    let mut truncated = response(&request, 10);
    truncated[2] |= 0x02;
    assert!(wire::decode_response(&truncated, 0x1020, "example.test", RecordType::A).is_err());
}

mod encrypted;
#[tokio::test]
async fn hosts_override_dns_and_are_exempt_from_fake_ip() {
    let ip = "192.0.2.53".parse().unwrap();
    let config = DnsConfig {
        nameservers: vec!["127.0.0.1:9".into()],
        fake_ip: true,
        hosts: [("Local.Example.".into(), ip)].into(),
        ..DnsConfig::default()
    };
    let resolver = DnsResolver::from_config(Some(&config)).unwrap();
    assert_eq!(resolver.resolve_ip("local.example").await.unwrap(), [ip]);
    assert_eq!(resolver.resolve_ip("LOCAL.EXAMPLE.").await.unwrap(), [ip]);
    assert_eq!(resolver.allocate_fake_ip("local.example"), None);
}

async fn policy_server(octet: u8) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let received = count.clone();
    let task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
            received.fetch_add(1, Relaxed);
            let mut reply = buffer[..length].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            if buffer[length - 3] == 1 {
                reply[7] = 1;
                reply.extend_from_slice(&[
                    0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, octet, 10,
                ]);
            }
            socket.send_to(&reply, client).await.unwrap();
        }
    });
    (address, count, task)
}

#[tokio::test]
async fn dns_policy_selects_upstreams_and_geoip_fallback_replaces_primary_answers() {
    let (main, _, main_task) = policy_server(2).await;
    let (policy, _, policy_task) = policy_server(3).await;
    let (fallback, _, fallback_task) = policy_server(4).await;
    let dns = DnsResolver::from_config(Some(&DnsConfig {
        nameservers: vec![main],
        nameserver_policy: [
            ("+.policy.test".into(), vec![policy.clone()]),
            ("*.wild.test".into(), vec![policy.clone()]),
            ("exact.test".into(), vec![policy.clone()]),
            ("geosite:local-policy".into(), vec![policy]),
        ]
        .into(),
        fallback: vec![fallback],
        fallback_filter_geoip: Some("CN".into()),
        fallback_filter_domains: vec!["forced.test".into()],
        ..DnsConfig::default()
    }))
    .unwrap();
    let mut geo = GeoMatcher::new();
    geo.add_geosite_domain("local-policy", crate::geo::GeoDomainKind::Full, "geo.test");
    geo.add_geoip_cidr("CN", "192.0.3.0".parse().unwrap(), 24)
        .unwrap();
    dns.set_geo(Arc::new(geo));
    for (domain, expected) in [
        ("api.policy.test", "192.0.3.10"),
        ("api.wild.test", "192.0.3.10"),
        ("exact.test", "192.0.3.10"),
        ("geo.test", "192.0.3.10"),
        ("ordinary.test", "192.0.4.10"),
        ("forced.test", "192.0.4.10"),
    ] {
        assert_eq!(
            dns.resolve_ip(domain).await.unwrap(),
            [expected.parse::<IpAddr>().unwrap()]
        );
    }
    dns.set_geo(Arc::new(GeoMatcher::new()));
    assert_eq!(
        dns.resolve_ip("geo.test").await.unwrap(),
        ["192.0.4.10".parse::<IpAddr>().unwrap()]
    );
    for task in [main_task, policy_task, fallback_task] {
        task.abort();
    }
}

#[tokio::test]
async fn network_change_rebuilds_dns_and_registry_and_preserves_fake_ips_and_selection() {
    use crate::{config::OutboundConfig, inbound::tests::config, IceCoreEngine};
    let (server, count, task) = policy_server(2).await;
    let mut config = config();
    config.dns = Some(DnsConfig {
        nameservers: vec![server],
        fake_ip: true,
        fake_ip_v6_cidr: Some("fc00::/18".into()),
        ..DnsConfig::default()
    });
    config.outbounds = vec![
        OutboundConfig::Reject {
            name: "REJECT".into(),
        },
        OutboundConfig::Selector {
            name: "PROXY".into(),
            proxies: vec!["DIRECT".into(), "REJECT".into()],
            selected: "DIRECT".into(),
        },
    ];
    let engine = IceCoreEngine::start(config).await.unwrap();
    engine.select_proxy("PROXY", "REJECT").unwrap();
    let original = engine.dns();
    let v4 = original.allocate_fake_ip("fake.test").unwrap();
    let v6 = original.allocate_fake_ipv6("fake.test").unwrap();
    original.resolve_ip("cache.test").await.unwrap();
    assert_eq!(count.load(Relaxed), 2);
    let interface = loopback_interface();
    engine.on_network_change(interface).unwrap();
    let updated = engine.dns();
    assert!(!Arc::ptr_eq(&original, &updated));
    assert_eq!(updated.upstream.interface.map(NonZeroU32::get), interface);
    assert_eq!(updated.lookup_fake_ip(v4).as_deref(), Some("fake.test"));
    assert_eq!(
        updated.lookup_fake_ip_addr(v6.into()).as_deref(),
        Some("fake.test")
    );
    assert_eq!(engine.group_states()[0].now.as_deref(), Some("REJECT"));
    updated.resolve_ip("cache.test").await.unwrap();
    assert_eq!(count.load(Relaxed), 4);
    engine.stop().await;
    task.abort();
}

#[cfg(not(feature = "dns-doq"))]
#[test]
fn doq_configuration_reports_the_disabled_feature() {
    let result = Upstream::parse("quic://127.0.0.1");
    assert!(
        matches!(result, Err(CoreError::Unsupported(message)) if message == "DoQ is not enabled in this build")
    );
}

#[tokio::test]
async fn sixteen_dns_waiters_share_a_query_after_the_first_caller_is_cancelled() {
    timeout(Duration::from_secs(5), async {
        use futures_util::poll;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![server.local_addr().unwrap().to_string()]);
        let mut first = resolver.resolve_type("coalesce.test", RecordType::A);
        assert!(poll!(&mut first).is_pending());
        let mut request = [0; 512];
        let (size, peer) = server.recv_from(&mut request).await.unwrap();
        drop(first);

        let mut queries: Vec<_> = (0..16)
            .map(|_| resolver.resolve_type("coalesce.test", RecordType::A))
            .collect();
        for query in &mut queries {
            assert!(poll!(query).is_pending());
        }
        // Check the held flight and ensure that completing it wakes every waiter.
        assert_eq!(resolver.lookup.load().flights.lock().unwrap().len(), 1);
        server
            .send_to(&response(&request[..size], 60), peer)
            .await
            .unwrap();
        for query in queries {
            assert_eq!(
                query.await.unwrap(),
                vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
            );
        }
        assert!(poll!(Box::pin(server.recv_from(&mut request))).is_pending());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dns_serves_near_expiry_and_stale_answers_while_one_refresh_runs() {
    timeout(Duration::from_secs(5), async {
        use futures_util::poll;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![server.local_addr().unwrap().to_string()]);
        let kind = RecordType::A;
        let domain = "refresh.test";
        let old = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let new = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let state = resolver.lookup.load_full();
        let mut request = [0; 512];
        for remaining in [5_i64, -10] {
            let now = Instant::now();
            let expires = if remaining > 0 {
                now + Duration::from_secs(remaining as u64)
            } else {
                now - Duration::from_secs(remaining.unsigned_abs())
            };
            state.cache.write().unwrap().insert(domain, kind, CacheEntry {
                addresses: vec![old],
                expires,
                refresh_after: expires - Duration::from_secs(6),
            }, now);
            for _ in 0..16 {
                // The server has yet to answer: completion must be immediate.
                assert!(matches!(poll!(resolver.resolve_type(domain, kind)), std::task::Poll::Ready(Ok(ips)) if ips == vec![old]));
            }
            let (size, peer) = server.recv_from(&mut request).await.unwrap();
            let mut refresh = state.flights.lock().unwrap().get(&(domain.into(), kind)).unwrap().clone();
            server.send_to(&response(&request[..size], 60), peer).await.unwrap();
            refresh.wait_for(Option::is_some).await.unwrap();
            assert_eq!(resolver.resolve_type(domain, kind).await.unwrap(), vec![new]);
            assert!(poll!(Box::pin(server.recv_from(&mut request))).is_pending());
        }
    }).await.unwrap();
}

#[tokio::test]
async fn dns_waits_for_the_upstream_when_the_stale_grace_has_elapsed() {
    timeout(Duration::from_secs(5), async {
        use futures_util::poll;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![server.local_addr().unwrap().to_string()]);
        let now = Instant::now();
        let expires = now - STALE_GRACE - Duration::from_secs(1);
        let kind = RecordType::A;
        let domain = "expired.test";
        resolver.lookup.load().cache.write().unwrap().insert(
            domain,
            kind,
            CacheEntry {
                addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))],
                expires,
                refresh_after: expires,
            },
            now,
        );
        let mut query = resolver.resolve_type(domain, kind);
        assert!(poll!(&mut query).is_pending());
        let mut request = [0; 512];
        let (size, peer) = server.recv_from(&mut request).await.unwrap();
        server
            .send_to(&response(&request[..size], 60), peer)
            .await
            .unwrap();
        assert_eq!(
            query.await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dns_caps_concurrent_unique_domain_flights_and_serves_stale_under_saturation() {
    timeout(Duration::from_secs(8), async {
        use futures_util::poll;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = with_servers(vec![server.local_addr().unwrap().to_string()]);
        let now = Instant::now();
        let stale_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        resolver.lookup.load().cache.write().unwrap().insert(
            "stale-under-load.test",
            RecordType::A,
            CacheEntry {
                addresses: vec![stale_ip],
                expires: now - Duration::from_secs(5),
                refresh_after: now - Duration::from_secs(10),
            },
            now,
        );

        let mut pending = Vec::with_capacity(MAX_IN_FLIGHT_FLIGHTS);
        for index in 0..MAX_IN_FLIGHT_FLIGHTS {
            let mut query = resolver.resolve_type(
                Box::leak(format!("unique-{index}.flood.test").into_boxed_str()),
                RecordType::A,
            );
            assert!(poll!(&mut query).is_pending());
            pending.push(query);
        }
        assert_eq!(resolver.active_flights(), MAX_IN_FLIGHT_FLIGHTS);
        assert_eq!(resolver.flight_rejections(), 0);

        // Stale cache entries still succeed immediately under saturation without spawning a refresh.
        assert_eq!(
            resolver
                .resolve_type("stale-under-load.test", RecordType::A)
                .await
                .unwrap(),
            vec![stale_ip]
        );
        assert_eq!(resolver.flight_rejections(), 0);

        // Additional uncached unique domains are rejected immediately with WouldBlock.
        for extra in 0..32 {
            let domain = format!("overflow-{extra}.flood.test");
            let err = resolver
                .resolve_type(&domain, RecordType::A)
                .await
                .unwrap_err();
            assert!(
                matches!(err, CoreError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::WouldBlock),
                "unexpected overload error: {err:?}"
            );
        }
        assert_eq!(resolver.active_flights(), MAX_IN_FLIGHT_FLIGHTS);
        assert_eq!(resolver.flight_rejections(), 32);

        // Answer all in-flight queries and confirm flights drain completely back to zero.
        let mut request = [0; 512];
        for _ in 0..MAX_IN_FLIGHT_FLIGHTS {
            let (size, peer) = server.recv_from(&mut request).await.unwrap();
            server
                .send_to(&response(&request[..size], 60), peer)
                .await
                .unwrap();
        }
        for query in pending {
            assert_eq!(
                query.await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
            );
        }
        assert_eq!(resolver.active_flights(), 0);
    })
    .await
    .unwrap();
}

#[test]
fn fake_ip_leases_survive_resolver_updates_for_both_families() {
    let config = DnsConfig {
        fake_ip: true,
        fake_ip_cidr: Some("192.0.2.7/32".into()),
        fake_ip_v6_cidr: Some("fd10::7/128".into()),
        ..Default::default()
    };
    let original = DnsResolver::from_config(Some(&config)).unwrap();
    let v4 = original.allocate_fake_ip("sample.test").unwrap();
    let v6 = original.allocate_fake_ipv6("sample.test").unwrap();
    let mut next = DnsResolver::from_config(Some(&config)).unwrap();
    next.preserve_fake_ips(&original);
    for ip in [IpAddr::V6(v4.to_ipv6_mapped()), IpAddr::V6(v6)] {
        assert!(next.is_fake_ip(ip));
        let (name, _guard) = next.lease_fake_ip(ip).unwrap();
        assert_eq!(name, "sample.test");
        assert_eq!(
            original.lookup_fake_ip_addr(ip).as_deref(),
            Some("sample.test")
        );
    }
    assert!(next.lease_fake_ip(Ipv4Addr::LOCALHOST.into()).is_none());
}
