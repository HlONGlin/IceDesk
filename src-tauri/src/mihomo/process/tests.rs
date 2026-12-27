    use super::*;
    use super::external_helpers::wait_for_tun;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    async fn echo_listener(marker: u8, socks: bool) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                if socks {
                    let mut greeting = [0; 3];
                    socket.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    socket.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0; 10];
                    socket.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
                    socket
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                }
                let mut byte = [0; 1];
                socket.read_exact(&mut byte).await.unwrap();
                socket.write_all(&[marker, byte[0]]).await.unwrap();
                assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
            }
        });
        (port, task)
    }

    async fn through_native_socks(port: u16, target: u16, marker: u8) -> TcpStream {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        socket.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend(target.to_be_bytes());
        socket.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        socket.write_all(b"x").await.unwrap();
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [marker, b'x']);
        socket
    }

    fn socks_snapshot(proxy_port: u16) -> Snapshot {
        let node =
            crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{proxy_port}#Test"))
                .unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.store.selected_id = Some(node.id.clone());
        snapshot.store.servers.push(node);
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.desktop_settings.active_routing_profile_id = "global".into();
        snapshot
    }

    #[tokio::test]
    async fn reports_embedded_core_ready_without_an_external_executable() {
        let directory = tempfile::tempdir().unwrap();
        let core = CoreManager::new(
            directory.path().join("core"),
            directory.path().join("assets"),
        )
        .unwrap();
        let missing = directory.path().join(CORE);
        let path = missing.to_str().unwrap();
        assert!(!core.has_executable(None));
        assert!(core.status(None).await.core_ready);
        assert!(core.try_status(Some(path)).unwrap().core_ready);

        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.core_path = Some(path.into());
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Rust;
        let started = core.start(&snapshot).await.unwrap();
        assert!(started.core_ready);
        assert_eq!(started.engine_mode, CoreEngineMode::Rust);
        assert_eq!(started.active_engine, "IceCore");
        assert!(!started.bridge_active);
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Mihomo;
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::CoreMissing)
        ));
        let preserved = core.status(Some(path)).await;
        assert!(preserved.running && preserved.core_ready && core.is_native_active());
        core.stop().await;
        assert!(!core.is_native_active());
        assert!(core.status(Some(path)).await.core_ready);
        core.set_engine_mode(CoreEngineMode::Mihomo).await;
        assert!(!core.status(Some(path)).await.core_ready);

        let external = directory.path().join("custom-core.exe");
        std::fs::write(&external, []).unwrap();
        let configured = external.to_str().unwrap();
        assert!(core.status(Some(configured)).await.core_ready);
        assert_eq!(
            core.executable(Some(configured)),
            Some(external.canonicalize().unwrap())
        );
    }

    #[cfg(windows)]
    #[test]
    fn invalid_local_wintun_does_not_shadow_matching_resource() {
        if icecore_adapter::wintun_override_path().is_some() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let local = root.path().join("core");
        let assets = root.path().join("resources");
        std::fs::create_dir(&assets).unwrap();
        let core = CoreManager::new(local.clone(), assets.clone()).unwrap();
        std::fs::write(local.join("wintun.dll"), b"truncated").unwrap();
        let mut header = [0u8; 70];
        header[..2].copy_from_slice(b"MZ");
        header[60] = 64;
        header[64..66].copy_from_slice(b"PE");
        header[68] = 0x64;
        header[69] = if cfg!(target_arch = "aarch64") { 0xaa } else { 0x86 };
        let bundled = assets.join("wintun.dll");
        std::fs::write(&bundled, header).unwrap();
        assert_eq!(core.asset_path("wintun.dll"), Some(bundled));
        std::fs::write(local.join("wintun.dll"), header).unwrap();
        assert_eq!(core.asset_path("wintun.dll"), Some(local.join("wintun.dll")));
    }

    #[test]
    fn native_tun_errors_keep_actionable_causes() {
        for (detail, expected) in [
            ("Wintun permission denied: access denied (os error 5)", Error::NeedElevation),
            ("Wintun library unavailable: could not load Wintun library", Error::WintunMissing),
            ("route conflict", Error::NativeTun("route conflict".into())),
        ] {
            let error = native_error(CoreError::Tun(detail.into()));
            assert!(error.is_tun_setup_failure());
            assert_eq!(error.to_string(), expected.to_string());
        }
        assert!(!native_error(CoreError::InvalidConfig("rule".into())).is_tun_setup_failure());
    }

    #[tokio::test]
    async fn three_engine_modes_report_clear_status_and_bridge_requirements() {
        let directory = tempfile::tempdir().unwrap();
        let core = CoreManager::new(
            directory.path().join("core"),
            directory.path().join("assets"),
        )
        .unwrap();
        // Hybrid mode runs pure IceCore fast path with Mihomo compat pool on standby for standard nodes.
        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Hybrid;
        let hybrid_status = core.start(&snapshot).await.unwrap();
        assert_eq!(hybrid_status.engine_mode, CoreEngineMode::Hybrid);
        assert_eq!(hybrid_status.active_engine, "Hybrid");
        assert!(!hybrid_status.bridge_active);
        core.stop().await;

        // Raw YAML override in Hybrid mode attempts Mihomo compat pool / fallback when mihomo is absent.
        snapshot.desktop_settings.config_override_yaml_enabled = true;
        snapshot.desktop_settings.config_override_yaml = "log-level: warning".into();
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::CoreMissing)
        ));
        assert!(core.status(None).await.core_ready);

        // Rust default mode explicitly explains why Mihomo compatibility bridge is needed when missing.
        snapshot.desktop_settings.core_engine_mode = CoreEngineMode::Rust;
        assert!(matches!(
            core.start(&snapshot).await,
            Err(Error::NativeConfig(_))
        ));
    }

    #[test]
    fn loopback_socks_port_parses_top_level_and_split_listeners() {
        let mixed = serde_json::json!({ "mixed-port": 10808 });
        assert_eq!(mihomo_loopback_socks_port(&mixed), Some(10808));

        let split = serde_json::json!({
            "listeners": [
                { "name": "local-http", "type": "http", "port": 10809 },
                { "name": "local-socks", "type": "socks", "port": 10810 }
            ]
        });
        assert_eq!(mihomo_loopback_socks_port(&split), Some(10810));

        let http_only = serde_json::json!({
            "listeners": [{ "name": "local-http", "type": "http", "port": 10809 }]
        });
        assert_eq!(mihomo_loopback_socks_port(&http_only), None);
    }

    #[test]
    fn bridge_sidecar_config_seals_listeners_dns_and_prevents_double_routing() {
        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.mixed_port_enabled = false;
        snapshot.desktop_settings.tun_enabled = true;
        snapshot.app_settings.allow_lan = true;
        snapshot.app_settings.socks_username = "u".into();
        snapshot.app_settings.socks_password = "p".into();

        let cfg =
            MihomoBridgeSidecar::build_config(&snapshot, 19090, 19091, "sec", false).unwrap();
        assert_eq!(cfg["bind-address"], serde_json::json!("127.0.0.1"));
        assert_eq!(cfg["allow-lan"], serde_json::json!(false));
        assert_eq!(cfg["tun"]["enable"], serde_json::json!(false));
        assert!(cfg.get("socks-port").is_none());
        assert!(cfg.get("mixed-port").is_none());
        assert!(cfg.get("authentication").is_none());
        assert!(cfg["dns"].get("listen").is_none());
        let listeners = cfg["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0]["type"], serde_json::json!("socks"));
        assert_eq!(listeners[0]["port"], serde_json::json!(19091));
        assert_eq!(listeners[0]["proxy"], serde_json::json!("PROXY"));
        assert_eq!(cfg["rules"], serde_json::json!(["MATCH,PROXY"]));
    }

    #[tokio::test]
    async fn native_groups_report_members_and_switch_the_live_selector() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let directory = tempfile::tempdir().unwrap();
            let core = CoreManager::new(directory.path().into(), directory.path().into()).unwrap();
            let (first_port, first) = echo_listener(b'A', true).await;
            let (next_port, next) = echo_listener(b'B', true).await;
            let snapshot = socks_snapshot(first_port);
            let mut config = icecore_adapter::compile_native_config_without_tun(&snapshot).unwrap();
            config.inbound.socks_port = Some(0);
            config
                .outbounds
                .retain(|outbound| outbound.name() != "PROXY");
            for (name, port) in [("First", first_port), ("Second", next_port)] {
                config.outbounds.push(
                    icecore_adapter::server_to_outbound(
                        &socks_snapshot(port).store.servers[0],
                        name.into(),
                        None,
                    )
                    .unwrap(),
                );
            }
            let members = vec!["First".into(), "Second".into()];
            config.outbounds.extend([
                OutboundConfig::Selector {
                    name: "PROXY".into(),
                    proxies: vec!["Regional".into(), "Balanced".into()],
                    selected: "Regional".into(),
                },
                OutboundConfig::Selector {
                    name: "Regional".into(),
                    proxies: members.clone(),
                    selected: "First".into(),
                },
                OutboundConfig::LoadBalance {
                    name: "Balanced".into(),
                    proxies: members,
                    strategy: icecore::BalanceStrategy::RoundRobin,
                },
            ]);
            let cancel = CancellationToken::new();
            {
                let mut state = core.state.lock().await;
                core.start_native(&mut state, &snapshot, config, &cancel)
                    .await
                    .unwrap();
            }
            let port = core
                .state
                .lock()
                .await
                .native()
                .unwrap()
                .engine
                .bound_ports()
                .socks_port
                .unwrap();
            let proxies = core.native_proxies().await.unwrap();
            let proxies = &proxies["proxies"];
            assert_eq!(proxies["PROXY"]["now"], "Regional");
            assert_eq!(proxies["PROXY"]["all"], json!(["Regional", "Balanced"]));
            assert_eq!(proxies["Regional"]["type"], "Selector");
            assert_eq!(proxies["Regional"]["now"], "First");
            assert_eq!(proxies["Balanced"]["type"], "LoadBalance");
            assert_eq!(proxies["Balanced"]["all"], json!(["First", "Second"]));
            assert!(proxies["Balanced"].get("now").is_none());
            assert_eq!(proxies["Second"]["type"], "Socks5");
            drop(through_native_socks(port, 80, b'A').await);
            assert!(!core.select_native_proxy("Regional", "missing").await);
            assert!(!core.select_native_proxy("Balanced", "Second").await);
            assert!(core.select_native_proxy("Regional", "Second").await);
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Regional"]["now"],
                "Second"
            );
            drop(through_native_socks(port, 80, b'B').await);
            assert!(core.flush_native_fakeip().await);
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Regional"]["now"],
                "Second"
            );
            core.stop().await;
            first.abort();
            next.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn native_core_forwards_reloads_switches_modes_and_stops() {
        tokio::time::timeout(Duration::from_secs(12), async {
            let directory = tempfile::tempdir().unwrap();
            let core = CoreManager::new(directory.path().into(), directory.path().into()).unwrap();
            let (first_port, first) = echo_listener(b'A', true).await;
            let (next_port, next) = echo_listener(b'B', true).await;
            let (target, direct) = echo_listener(b'D', false).await;
            let mut snapshot = socks_snapshot(first_port);
            let port = snapshot.app_settings.socks_port;
            let cancel = CancellationToken::new();
            assert!(!core.has_executable(None));
            let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
            assert!(
                matches!(core.start_with_selection(&snapshot, &cancel, true).await,
                Err(Error::ProxyPortUnavailable(unavailable)) if unavailable == port)
            );
            drop(occupied);
            let started = core
                .start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap();
            assert!(started.running && started.core_ready && !started.tun_enabled);
            assert_eq!(started.core_version.as_deref(), Some("IceCore 0.1.0"));
            assert!(!started.mihomo_core_ready);
            assert_eq!(started.bridge_version, None);
            assert_eq!(started.controller_port, None);
            assert_eq!(core.status(None).await, started);
            assert_eq!(core.try_status(None), Some(started.clone()));
            assert!(!core.is_tun_active().await);
            assert!(matches!(
                core.controller().await,
                Err(Error::CoreUnavailable)
            ));
            assert_eq!(
                core.switch_tun(false, &cancel, false).await.unwrap(),
                Some(started.clone())
            );
            assert_eq!(
                core.native_proxies().await.unwrap()["proxies"]["Test"]["type"],
                "Socks5"
            );
            assert!(core.select_native_proxy("PROXY", "Test").await);

            let engine = core.state.lock().await.native().unwrap().engine.clone();
            let mut events = core.subscribe();
            core.set_connections_visible(true);
            let mut socket = through_native_socks(port, target, b'A').await;
            let id = loop {
                if let StreamEvent::Connections {
                    port,
                    payload,
                    visible: true,
                } = events.recv().await.unwrap()
                {
                    if payload["uploadTotal"] != 1 || payload["downloadTotal"] != 2 {
                        continue;
                    }
                    if let Some(connection) = payload["connections"]
                        .as_array()
                        .and_then(|rows| rows.first())
                    {
                        assert_eq!(port, NATIVE_STREAM_PORT);
                        assert_eq!(
                            connection["metadata"]["destinationPort"],
                            target.to_string()
                        );
                        assert_eq!(connection["chains"], json!(["PROXY"]));
                        assert_eq!(
                            core.traffic_context(port).unwrap().active_id,
                            started.active_server_id
                        );
                        break connection["id"].as_str().unwrap().to_owned();
                    }
                }
            };
            assert!(matches!(
                events.recv().await.unwrap(),
                StreamEvent::Traffic(_)
            ));
            assert!(core.close_native_connection(&id).await);
            assert!(!core.close_native_connection(&id).await);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            core.set_routing_mode(RoutingMode::Direct).await.unwrap();
            assert_eq!(core.native_routing_mode().await, Some(RoutingMode::Direct));
            let mut socket = through_native_socks(port, target, b'D').await;
            assert!(core.close_all_native_connections().await);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            let node =
                crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{next_port}#Next"))
                    .unwrap();
            snapshot.store.selected_id = Some(node.id.clone());
            snapshot.store.servers.push(node);
            let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            snapshot.app_settings.socks_port = blocked.local_addr().unwrap().port();
            assert!(matches!(
                core.start_with_selection(&snapshot, &cancel, true).await,
                Err(Error::ProxyPortUnavailable(_))
            ));
            assert_eq!(core.status(None).await, started);
            assert_eq!(core.native_routing_mode().await, Some(RoutingMode::Direct));
            snapshot.app_settings.socks_port = port;
            let reloaded = core
                .start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap();
            assert_eq!(reloaded.active_server_id, snapshot.store.selected_id);
            assert_eq!(reloaded.active_server_name.as_deref(), Some("Next"));
            assert!(Arc::ptr_eq(
                &engine,
                &core.state.lock().await.native().unwrap().engine
            ));
            let mut socket = through_native_socks(port, target, b'B').await;
            assert!(!core.stop().await.running);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err());
            assert!(core.traffic_context(NATIVE_STREAM_PORT).is_none());
            assert!(!core.close_all_native_connections().await);
            for server in [first, next, direct] {
                server.abort();
                assert!(server.await.unwrap_err().is_cancelled());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn runtime_status_exposes_separate_mihomo_and_bridge_versions() {
        let status = RuntimeStatus {
            mihomo_core_ready: true,
            bridge_version: Some("1.2.3".into()),
            app_lock_intercept_active: true,
            ..Default::default()
        };
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["mihomoCoreReady"], true);
        assert_eq!(value["bridgeVersion"], "1.2.3");
        assert_eq!(value["appLockInterceptActive"], true);
    }

    #[tokio::test]
    async fn native_geo_prefers_local_data_and_reuses_the_matcher() {
        let directory = tempfile::tempdir().unwrap();
        let assets = tempfile::tempdir().unwrap();
        let core = CoreManager::new(directory.path().into(), assets.path().into()).unwrap();
        let mut snapshot = socks_snapshot(1080);
        snapshot.desktop_settings.active_routing_profile_id = "default".into();
        let config = icecore_adapter::compile_native_config(&snapshot).unwrap();
        std::fs::write(
            assets.path().join("geosite.dat"),
            b"\x0a\x15\x0a\x02CN\x12\x0f\x08\x02\x12\x0bassets.test",
        )
        .unwrap();
        let asset = core.load_native_geo(&config).await.unwrap().unwrap();
        assert!(asset.match_geosite("CN", "assets.test"));
        std::fs::write(
            directory.path().join("geosite.dat"),
            b"\x0a\x14\x0a\x02CN\x12\x0e\x08\x02\x12\x0alocal.test",
        )
        .unwrap();
        std::fs::write(
            assets.path().join("geoip.dat"),
            b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\x7f\x00\x00\x00\x10\x08",
        )
        .unwrap();
        let local = core.load_native_geo(&config).await.unwrap().unwrap();
        assert!(local.match_geosite("CN", "local.test"));
        assert!(local.match_geoip("CN", Ipv4Addr::LOCALHOST.into()));
        assert!(!local.match_geosite("CN", "assets.test"));
        assert!(Arc::ptr_eq(
            &local,
            &core.load_native_geo(&config).await.unwrap().unwrap()
        ));

        let cancel = CancellationToken::new();
        core.start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &local,
            &core.state.lock().await.native().unwrap().engine.geo()
        ));
        core.stop().await;
    }

    #[tokio::test]
    #[ignore = "requires the bundled Mihomo"]
    async fn switches_between_native_and_mihomo_on_the_same_port() {
        let directory = tempfile::tempdir().unwrap();
        let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), assets).unwrap();
        let mut snapshot = socks_snapshot(1080);
        let cancel = CancellationToken::new();
        let port = snapshot.app_settings.socks_port;
        assert_eq!(
            core.start_with_selection(&snapshot, &cancel, true)
                .await
                .unwrap()
                .controller_port,
            None
        );
        snapshot.desktop_settings.config_override_yaml_enabled = true;
        snapshot.desktop_settings.config_override_yaml = "log-level: warning".into();
        let mihomo = core
            .start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(mihomo.running && mihomo.controller_port.is_some());
        let controller = core.controller().await.unwrap();
        assert!(controller.version().await.is_ok());
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok());
        snapshot.desktop_settings.config_override_yaml_enabled = false;
        snapshot.desktop_settings.active_routing_profile_id = "default".into();
        let native = core
            .start_with_selection(&snapshot, &cancel, true)
            .await
            .unwrap();
        assert!(native.running && native.controller_port.is_none());
        assert!(controller.version().await.is_err());
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok());
        let geo = core.state.lock().await.native().unwrap().engine.geo();
        assert!(geo.match_geosite("cn", "baidu.com"));
        assert!(geo.match_geoip("private", Ipv4Addr::LOCALHOST.into()));
        assert!(!core.stop().await.running);
    }

    #[tokio::test]
    async fn tun_readiness_retries_until_the_adapter_is_enabled() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let controller =
            Controller::new(listener.local_addr().unwrap().port(), secret().unwrap()).unwrap();
        let server = tokio::spawn(async move {
            for (status, body) in [
                ("503 Service Unavailable", ""),
                ("200 OK", r#"{"tun":{"enable":false}}"#),
                ("200 OK", r#"{"tun":{"enable":true}}"#),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                socket.read_line(&mut request).await.unwrap();
                assert!(request.starts_with("GET /configs "));
                loop {
                    let mut header = String::new();
                    if socket.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(5), wait_for_tun(&controller))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a downloaded official Mihomo binary and Geo assets"]
    async fn real_mihomo_geo_refresh_replaces_live_rules_and_rejects_invalid_data() {
        let directory = tempfile::tempdir().unwrap();
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), resources.clone()).unwrap();
        core.prepare_assets_async().await.unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let upstream = listener.local_addr().unwrap();
        let valid = Arc::new(AtomicBool::new(false));
        let server = tokio::spawn({
            let valid = valid.clone();
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let mut socket = BufReader::new(socket);
                    let mut request = String::new();
                    socket.read_line(&mut request).await.unwrap();
                    loop {
                        let mut header = String::new();
                        if socket.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                            break;
                        }
                    }
                    assert!(request.starts_with("GET /geosite.dat "));
                    // GeoSiteList with one CN entry and one suffix domain (update.test).
                    let body: &[u8] = if valid.load(Ordering::Relaxed) {
                        b"\x0a\x15\x0a\x02CN\x12\x0f\x08\x02\x12\x0bupdate.test"
                    } else {
                        b"invalid GeoSite data"
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(header.as_bytes()).await.unwrap();
                    socket.write_all(body).await.unwrap();
                }
            }
        });
        let config = serde_json::json!({
            "mode": "rule",
            "geodata-mode": true,
            "geodata-loader": "standard",
            "geox-url": {"geosite": format!("http://{upstream}/geosite.dat")},
            "rules": ["GEOSITE,cn,DIRECT", "MATCH,DIRECT"],
        });
        core.start_test(resources.join(CORE), config).await.unwrap();
        let api = core.controller().await.unwrap();
        let mut logs = core.subscribe();
        let cn_count = || async {
            let rules: Value = api.json(&["rules"], &[]).await.unwrap();
            assert_eq!(rules["rules"][0]["payload"], "cn");
            rules["rules"][0]["size"].as_u64().unwrap()
        };
        let bundled_count = cn_count().await;
        assert!(bundled_count > 1);
        assert!(api.refresh_geo().await.is_err());
        assert_eq!(cn_count().await, bundled_count);
        valid.store(true, Ordering::Relaxed);
        if let Err(error) = api.refresh_geo().await {
            while let Ok(event) = logs.try_recv() {
                if let StreamEvent::Log(lines) = event {
                    for line in lines {
                        eprintln!("{line:?}");
                    }
                }
            }
            panic!("Geo refresh failed: {error}");
        }
        assert_eq!(cn_count().await, 1);
        core.stop().await;
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires a downloaded official Mihomo binary and Geo assets"]
    async fn real_mihomo_start_hot_reload_and_stop() {
        let directory = tempfile::tempdir().unwrap();
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        assert!(
            resources.join(CORE).is_file(),
            "Run the Mihomo fetch script first"
        );
        let core = CoreManager::new(directory.path().into(), resources).unwrap();
        let mut snapshot = Snapshot::default();
        let first = crate::parser::share_links::parse("socks5://127.0.0.1:4567#Test").unwrap();
        let second = crate::parser::share_links::parse("socks5://127.0.0.1:4568#Next").unwrap();
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.store.selected_id = Some(first.id.clone());
        snapshot
            .store
            .servers
            .extend([first.clone(), second.clone()]);
        snapshot.store.servers.extend((4600..4798).map(|port| {
            crate::parser::share_links::parse(&format!("socks5://127.0.0.1:{port}#Fixture-{port}"))
                .unwrap()
        }));
        let occupied =
            TcpListener::bind((Ipv4Addr::LOCALHOST, snapshot.app_settings.socks_port)).unwrap();
        assert!(
            matches!(core.start_with_selection(&snapshot, &CancellationToken::new(), false).await, Err(Error::ProxyPortUnavailable(port)) if port == snapshot.app_settings.socks_port)
        );
        drop(occupied);
        let started = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        assert!(started.running);
        assert!(!core
            .controller()
            .await
            .unwrap()
            .version()
            .await
            .unwrap()
            .is_empty());
        let api = core.controller().await.unwrap();
        let before_config = core.state.lock().await.mihomo().unwrap().config.0.clone();
        let started_at = Instant::now();
        let switched = core
            .switch_server(&second.id, &second.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .unwrap();
        let switch_time = started_at.elapsed();
        assert_eq!(
            switched.active_server_id.as_deref(),
            Some(second.id.as_str())
        );
        assert_eq!(switched.controller_port, started.controller_port);
        let group: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert!(group["now"].as_str().unwrap().starts_with("Next"));
        assert_eq!(
            core.state.lock().await.mihomo().unwrap().config.0,
            before_config
        );

        // A failed TUN reload restores the live selection along with the previous file.
        snapshot.desktop_settings.tun_enabled = true;
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await,
            Err(Error::TunApplyFailed)
        ));
        let restored: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert_eq!(restored["now"], group["now"]);
        snapshot.desktop_settings.tun_enabled = false;
        snapshot.desktop_settings.tun_dns_hijack = Vec::new();

        core.set_routing_mode(crate::models::RoutingMode::Global)
            .await
            .unwrap();
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let global: Value = api.json(&["proxies", "GLOBAL"], &[]).await.unwrap();
        assert_eq!(global["now"], "PROXY");
        let proxy: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert_eq!(proxy["now"], group["now"]);
        assert!(core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .is_none());
        snapshot.store.selected_id = Some(second.id.clone());
        let started_at = Instant::now();
        core.start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        eprintln!(
            "200 nodes: selector {switch_time:?}, validated reload {:?}",
            started_at.elapsed()
        );
        assert!(core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .is_some());

        snapshot.desktop_settings.active_routing_profile_id = "global".into();
        assert_eq!(
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await
                .unwrap()
                .controller_port,
            started.controller_port
        );
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let global: Value = api.json(&["proxies", "GLOBAL"], &[]).await.unwrap();
        assert_eq!(global["now"], "PROXY");
        let switched = core
            .switch_server(&first.id, &first.name, false, SystemProxyMode::Unchanged)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(switched.controller_port, started.controller_port);
        let proxy: Value = api.json(&["proxies", "PROXY"], &[]).await.unwrap();
        assert!(proxy["now"].as_str().unwrap().starts_with("Test"));

        snapshot.desktop_settings.active_routing_profile_id = "direct".into();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            core.start_with_selection(&snapshot, &cancel, false).await,
            Err(Error::Cancelled)
        ));
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        let reloaded = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        assert_eq!(started.controller_port, reloaded.controller_port);
        let config: Value = api.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "direct");
        assert!(!core.stop().await.running);
        assert!(api.version().await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires the bundled Mihomo"]
    async fn real_mihomo_rejected_tun_preserves_the_running_core() {
        let directory = tempfile::tempdir().unwrap();
        let assets = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core = CoreManager::new(directory.path().into(), assets).unwrap();
        let mut snapshot = Snapshot::default();
        let node = crate::parser::share_links::parse("socks5://127.0.0.1:4567#Test").unwrap();
        snapshot.app_settings.socks_port = free_port().unwrap();
        snapshot.store.selected_id = Some(node.id.clone());
        snapshot.store.servers.push(node);
        snapshot.desktop_settings.active_routing_profile_id = "direct".into();
        snapshot.desktop_settings.tun_auto_route = false;
        snapshot.desktop_settings.tun_strict_route = false;

        let previous = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        snapshot.desktop_settings.tun_enabled = true;
        // Listener initialization rejects this before touching a real network adapter.
        snapshot.desktop_settings.tun_dns_hijack = vec!["invalid-address:53".into()];
        assert!(matches!(
            core.start_with_selection(&snapshot, &CancellationToken::new(), false)
                .await,
            Err(Error::TunApplyFailed)
        ));
        assert_eq!(core.status(None).await, previous);
        core.controller()
            .await
            .unwrap()
            .verify_tun(false)
            .await
            .unwrap();

        snapshot.desktop_settings.tun_enabled = false;
        let before_patch = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        let controller = core.controller().await.unwrap();
        controller
            .change(
                reqwest::Method::PATCH,
                &["configs"],
                &[],
                Some(&serde_json::json!({"mode": "global"})),
            )
            .await
            .unwrap();
        assert!(matches!(
            core.switch_tun(true, &CancellationToken::new(), false).await,
            Err(Error::TunApplyFailed)
        ));
        // A TUN-only toggle preserves live changes made to the current core.
        assert_eq!(core.status(None).await, before_patch);
        let config: Value = controller.json(&["configs"], &[]).await.unwrap();
        assert_eq!(config["mode"], "global");
        assert_eq!(config["tun"]["enable"], false);
        core.stop().await;

        snapshot.desktop_settings.tun_enabled = true;
        assert!(matches!(
            tokio::time::timeout(
                Duration::from_secs(15),
                core.start_with_selection(&snapshot, &CancellationToken::new(), false)
            )
            .await,
            Ok(Err(Error::TunApplyFailed))
        ));
        assert!(!core.status(None).await.running);
        snapshot.desktop_settings.tun_enabled = false;
        let recovered = core
            .start_with_selection(&snapshot, &CancellationToken::new(), false)
            .await
            .unwrap();
        assert!(recovered.running);
        assert!(!recovered.tun_enabled);
        core.stop().await;
    }
