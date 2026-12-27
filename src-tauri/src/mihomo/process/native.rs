use super::*;

impl CoreManager {
    #[cfg(test)]
    pub(super) async fn start_native(
        &self,
        state: &mut CoreState,
        snapshot: &Snapshot,
        config: CoreConfig,
        cancel: &CancellationToken,
    ) -> Result<RuntimeStatus> {
        self.start_native_with_options(
            state,
            snapshot,
            config,
            HashMap::new(),
            cancel,
            NativeStartOptions::default(),
        )
        .await
    }

    pub(super) async fn start_native_with_options(
        &self,
        state: &mut CoreState,
        snapshot: &Snapshot,
        mut config: CoreConfig,
        owners: config_builder::ProxyOwners,
        cancel: &CancellationToken,
        options: NativeStartOptions,
    ) -> Result<RuntimeStatus> {
        if let Some(tun) = config.tun.as_mut() {
            if tun.enabled && tun.wintun_path.is_none() {
                tun.wintun_path = Some(self.asset_path("wintun.dll")
                    .ok_or(Error::WintunMissing)?.to_string_lossy().into_owned());
            }
        }
        let inbound = &config.inbound;
        let ports = [inbound.mixed_port, inbound.socks_port, inbound.http_port]
            .into_iter()
            .flatten()
            .filter(|&port| port != 0)
            .collect();
        check_ports(state, &ports, inbound.listen, None)?;

        let geo = cancel
            .run_until_cancelled(self.load_native_geo(&config))
            .await
            .ok_or(Error::Cancelled)??;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let owners = Arc::new(owners);
        let app_lock_only = config.tun.as_ref().is_some_and(|t| t.app_lock_only);
        let has_locks = config
            .app_lock
            .as_ref()
            .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));

        let mut options = options;
        let has_bridge = options.bridge.is_some();
        let bridge_version = options.bridge.as_ref().map(|b| b.version.clone());

        // Like the controller reload, once applied this transaction must update the manager state.
        let (reloaded, actual_tun) = if let Some(Backend::Native(active)) = state.active.as_mut() {
            let result = active.engine.reload(config.clone()).await;
            active.inbound_ports = native_ports(&active.engine);
            if let Err(err) = result {
                if let Some(mut next_bridge) = options.bridge.take() {
                    next_bridge.stop().await;
                }
                return Err(native_error(err));
            }
            if let Some(geo) = geo {
                active.engine.set_geo(geo);
            }
            let bridge_changed = options.bridge.is_some() || active.bridge.is_some();
            let should_close_connections = !options.app_lock_reload
                && (bridge_changed
                    || crate::app::diff::native_proxy_or_routing_changed(&active.config, &config));
            if should_close_connections {
                active.engine.telemetry().close_all();
            }
            let live_tun = active.engine.is_tun_running();
            active
                .tun_active
                .store(live_tun, std::sync::atomic::Ordering::Relaxed);
            active.config = config;
            active.owners = owners;
            active.standalone = options.standalone;
            active.hybrid_mode = options.hybrid_mode;
            if let Some(mut stale_bridge) = std::mem::replace(&mut active.bridge, options.bridge.take()) {
                stale_bridge.stop().await;
            }
            (true, live_tun)
        } else {
            let previous_mihomo = state.mihomo().map(|active| {
                (
                    active.executable.clone(),
                    active.config_value.clone(),
                    active.managed_geo,
                    active.selector_targets.clone(),
                    active.live_selection.clone(),
                    active.logical_mode,
                    active.app_lock_active,
                    state.status.clone(),
                    self.traffic
                        .read()
                        .ok()
                        .and_then(|t| t.as_ref().map(|ctx| ctx.owners.clone()))
                        .unwrap_or_default(),
                )
            });
            if previous_mihomo.is_some() {
                icecore::OutboundRegistry::from_configs(&config.outbounds).map_err(native_error)?;
                self.stop_backend(state).await;
            }
            let engine = match IceCoreEngine::start(config.clone()).await {
                Ok(engine) => Arc::new(engine),
                Err(error) => {
                    if let Some(mut bridge) = options.bridge.take() {
                        bridge.stop().await;
                    }
                    self.log("error", format!("IceCore start failed: {error}"));
                    let mapped = native_error(error);
                    if let Some((
                        executable,
                        mut prev_config,
                        managed_geo,
                        selector_targets,
                        live_selection,
                        logical_mode,
                        app_lock_active,
                        prev_status,
                        prev_owners,
                    )) = previous_mihomo
                    {
                        if let (Ok(port), Ok(secret)) = (free_port(), secret()) {
                            prev_config["external-controller"] =
                                serde_json::json!(format!("127.0.0.1:{port}"));
                            prev_config["secret"] = serde_json::json!(&*secret);
                            if let Ok(file) =
                                write_config_async(self.directory.clone(), prev_config.clone())
                                    .await
                            {
                                if new_active(
                                    self,
                                    state,
                                    executable,
                                    file,
                                    prev_config,
                                    port,
                                    secret,
                                )
                                .await
                                .is_ok()
                                {
                                    state.status = RuntimeStatus {
                                        controller_port: Some(port),
                                        ..prev_status
                                    };
                                    if let Some(active) = state.mihomo_mut() {
                                        active.managed_geo = managed_geo;
                                        active.selector_targets = selector_targets;
                                        active.live_selection = live_selection.clone();
                                        active.logical_mode = logical_mode;
                                        active.app_lock_active = app_lock_active;
                                        if let Some(sel) = live_selection.as_deref() {
                                            let _ =
                                                active.controller.select_proxy("PROXY", sel).await;
                                        }
                                        self.set_live_controller(Some((
                                            active.controller.clone(),
                                            managed_geo,
                                        )));
                                    }
                                    self.set_traffic_context(Some(TrafficContext {
                                        port,
                                        active_id: state.status.active_server_id.clone(),
                                        owners: prev_owners,
                                    }));
                                }
                            }
                        }
                    }
                    return Err(mapped);
                }
            };
            if let Some(geo) = geo {
                engine.set_geo(geo);
            }
            let live_tun = engine.is_tun_running();
            self.install_native(
                state,
                engine,
                config,
                owners,
                options.standalone,
                options.hybrid_mode,
                options.bridge.take(),
            );
            (false, live_tun)
        };
        let engine_mode = snapshot.desktop_settings.core_engine_mode;
        state.engine_mode = engine_mode;
        state.set_active_server(snapshot);
        self.set_native_traffic_context(state);
        state.status.running = !options.standalone;
        state.status.core_ready = true;
        state.status.engine_mode = engine_mode;
        state.status.active_engine = if options.standalone {
            "IceCore".into()
        } else if options.hybrid_mode {
            "Hybrid".into()
        } else {
            "IceCore".into()
        };
        state.status.core_version = Some(format!("IceCore {}", icecore::VERSION));
        state.status.bridge_version = bridge_version;
        state.status.mihomo_core_ready = self.has_executable(snapshot.desktop_settings.core_path.as_deref());
        state.status.bridge_active =
            has_bridge || (options.standalone && engine_mode == CoreEngineMode::Mihomo);
        state.status.bridge_role = if has_bridge {
            Some(
                if options.hybrid_mode {
                    crate::engine::BridgeRole::HybridCompatPool.as_str()
                } else {
                    crate::engine::BridgeRole::MihomoOutboundBridge.as_str()
                }
                .into(),
            )
        } else if options.standalone && engine_mode == CoreEngineMode::Mihomo {
            Some(crate::engine::BridgeRole::IceCoreAppLockCompanion.as_str().into())
        } else {
            None
        };
        state.status.bridge_reason = options.bridge_reason;
        state.status.tun_enabled = !options.standalone && actual_tun && !app_lock_only;
        state.status.app_lock_standalone = options.standalone;
        state.status.app_lock_active = has_locks;
        state.status.app_lock_intercept_active = has_locks && actual_tun && snapshot.desktop_settings.tun_auto_route;
        state.status.controller_port = None;
        state.status.last_error = None;
        self.log(
            "info",
            if options.standalone {
                "IceCore App Routing engine is active (standalone Proxifier mode)"
            } else if options.hybrid_mode {
                if reloaded {
                    "Hybrid engine (IceCore + Mihomo pool) configuration reloaded"
                } else {
                    "Hybrid engine (IceCore + Mihomo pool) is ready"
                }
            } else if has_bridge {
                if reloaded {
                    "IceCore + Mihomo outbound bridge reloaded"
                } else {
                    "IceCore + Mihomo outbound bridge is ready"
                }
            } else if reloaded {
                "IceCore configuration reloaded"
            } else {
                "IceCore is ready"
            }
            .into(),
        );
        Ok(state.status.clone())
    }

    pub(super) fn install_native(
        &self,
        state: &mut CoreState,
        engine: Arc<IceCoreEngine>,
        config: CoreConfig,
        owners: Arc<config_builder::ProxyOwners>,
        standalone: bool,
        hybrid_mode: bool,
        bridge: Option<MihomoBridgeSidecar>,
    ) {
        let cancel = CancellationToken::new();
        let logs = engine.subscribe_logs();
        let tun_active = Arc::new(std::sync::atomic::AtomicBool::new(
            engine.is_tun_running(),
        ));
        let pump = tokio::spawn(pump_native_telemetry(
            engine.clone(),
            logs,
            self.stream_mode.subscribe(),
            self.events.clone(),
            tun_active.clone(),
            config.outbound_interface_index,
            cancel.clone(),
        ));
        state.active = Some(Backend::Native(Box::new(NativeActive {
            active_flag: self.native_active.clone(),
            inbound_ports: native_ports(&engine),
            engine,
            cancel,
            config,
            owners,
            tun_active,
            standalone,
            hybrid_mode,
            bridge,
            pump: Some(pump),
        })));
        // Publish before returning, independently of the telemetry task's first poll.
        self.native_active.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn set_native_traffic_context(&self, state: &CoreState) {
        let owners = state
            .native()
            .map(|active| active.owners.clone())
            .unwrap_or_default();
        self.set_traffic_context(Some(TrafficContext {
            port: NATIVE_STREAM_PORT,
            active_id: state.status.active_server_id.clone(),
            owners,
        }));
    }

    /// Hot-reloads `geosite.dat` / `geoip.dat` into the running native IceCore engine without
    /// restarting listeners or Wintun. Returns `Ok(true)` if native IceCore was updated.
    pub async fn reload_native_geo(&self) -> Result<bool> {
        let config = {
            let state = self.state.lock().await;
            let Some(active) = state.native() else {
                return Ok(false);
            };
            active.config.clone()
        };
        let geo = self.load_native_geo(&config).await?;
        let state = self.state.lock().await;
        let Some(active) = state.native() else {
            return Ok(false);
        };
        if let Some(geo) = geo {
            active.engine.set_geo(geo);
        }
        Ok(true)
    }

    pub(super) async fn load_native_geo(&self, config: &CoreConfig) -> Result<Option<Arc<GeoMatcher>>> {
        let all_rules = config
            .rules
            .iter()
            .chain(config.rule_sets.values().flat_map(|rules| rules.iter()));
        let mut site = config.dns.as_ref().is_some_and(|dns| {
            dns.nameserver_policy
                .keys()
                .any(|key| key.to_ascii_lowercase().starts_with("geosite:"))
        });
        let mut ip = config
            .dns
            .as_ref()
            .is_some_and(|dns| dns.fallback_filter_geoip.is_some());
        for rule in all_rules {
            match rule.kind {
                RuleKind::GeoSite => site = true,
                RuleKind::GeoIp => ip = true,
                RuleKind::And | RuleKind::Or | RuleKind::Not => {
                    let upper = rule.value.to_ascii_uppercase();
                    if upper.contains("GEOSITE=") {
                        site = true;
                    }
                    if upper.contains("GEOIP=") {
                        ip = true;
                    }
                }
                _ => {}
            }
            if site && ip {
                break;
            }
        }
        if !site && !ip {
            return Ok(None);
        }
        let directory = self.directory.clone();
        let assets = self.assets.clone();
        let cache = self.native_geo.clone();
        let (geo, errors) = tokio::task::spawn_blocking(move || {
            let sites = site
                .then(|| geo_file(&directory, &assets, "geosite.dat"))
                .flatten();
            let ips = ip
                .then(|| geo_file(&directory, &assets, "geoip.dat"))
                .flatten();
            let mut cache = cache.lock().unwrap();
            if let Some(entry) = cache.get(&(site, ip)) {
                if entry.sites == sites && entry.ips == ips {
                    return (entry.matcher.clone(), Vec::new());
                }
            }
            let mut geo = GeoMatcher::new();
            let mut errors = Vec::new();
            for (file, load) in [
                (
                    sites.as_ref(),
                    GeoMatcher::load_geosite_bytes as fn(&mut GeoMatcher, &[u8]) -> _,
                ),
                (ips.as_ref(), GeoMatcher::load_geoip_bytes),
            ] {
                if let Some(file) = file {
                    let result = std::fs::read(&file.path)
                        .map_err(CoreError::Io)
                        .and_then(|bytes| load(&mut geo, &bytes));
                    if let Err(error) = result {
                        errors.push(format!(
                            "IceCore could not load {}: {error}",
                            file.path.display()
                        ));
                    }
                }
            }
            let matcher = Arc::new(geo);
            cache.insert(
                (site, ip),
                GeoCacheEntry {
                    sites,
                    ips,
                    matcher: matcher.clone(),
                },
            );
            (matcher, errors)
        })
        .await
        .map_err(|_| Error::Mapping("IceCore Geo data loading failed"))?;
        for error in errors {
            self.log("warning", error);
        }
        crate::platform::trim_working_set();
        Ok(Some(geo))
    }

    pub async fn close_native_connection(&self, id: &str) -> bool {
        self.state
            .lock()
            .await
            .native()
            .is_some_and(|active| active.engine.telemetry().close_connection(id))
    }

    pub async fn close_all_native_connections(&self) -> bool {
        self.state.lock().await.native().is_some_and(|active| {
            active.engine.telemetry().close_all();
            true
        })
    }

    pub async fn apply_native_app_locks(
        &self,
        snapshot: &Snapshot,
        can_transparent_intercept: bool,
    ) -> Result<Option<icecore::AppLockUpdateResult>> {
        let mut state = self.state.lock().await;
        let global_tun = state.status.tun_enabled;
        let has_next_locks = config_builder::has_active_app_locks(&snapshot.desktop_settings);
        // For Mihomo mode (even when an IceCore guard companion is attached), return Ok(None)
        // so both Mihomo's compiled process rules and the companion guard reload in sync.
        let Some(Backend::Native(active)) = state.active.as_mut() else {
            return Ok(None);
        };
        if active.standalone && !has_next_locks {
            return Ok(None);
        }
        if !active.standalone && !global_tun {
            let desired_transparent = can_transparent_intercept && has_next_locks;
            let current_transparent = active
                .config
                .tun
                .as_ref()
                .is_some_and(|t| t.enabled && t.app_lock_only);
            if desired_transparent != current_transparent {
                return Ok(None);
            }
        }
        let Some(app_lock) = icecore_adapter::compile_hot_native_app_lock(snapshot) else {
            return Ok(None);
        };
        let result = active
            .engine
            .update_app_locks(app_lock.clone())
            .await
            .map_err(native_error)?;
        active.config.app_lock = app_lock;
        let has_active = active
            .config
            .app_lock
            .as_ref()
            .is_some_and(|cfg| cfg.enabled && cfg.rules.iter().any(|r| r.enabled));
        active.config.find_process =
            snapshot.desktop_settings.find_process_mode != crate::models::FindProcessMode::Off
                || has_active;
        active.engine.set_find_process(active.config.find_process);
        let live_tun = active.engine.is_tun_running();
        state.status.app_lock_active = has_active;
        state.status.app_lock_intercept_active = has_active && live_tun && snapshot.desktop_settings.tun_auto_route;
        self.log(
            "info",
            format!(
                "IceCore app locks updated (gen {}, closed {} connection(s))",
                result.policy_generation, result.closed.cancelled
            ),
        );
        Ok(Some(result))
    }

    pub async fn native_app_lock_diagnostics(&self) -> Option<icecore::AppLockDiagnostics> {
        let state = self.state.lock().await;
        if let Some(active) = state.native() {
            return Some(active.engine.app_lock_diagnostics());
        }
        state
            .mihomo()
            .and_then(|active| active.companion.as_ref())
            .map(AppLockCompanionHandle::diagnostics)
    }

    pub async fn native_routing_mode(&self) -> Option<RoutingMode> {
        let state = self.state.lock().await;
        Some(match state.native()?.config.mode {
            icecore::RoutingMode::Rule => RoutingMode::Rule,
            icecore::RoutingMode::Global => RoutingMode::Global,
            icecore::RoutingMode::Direct => RoutingMode::Direct,
        })
    }

    pub async fn flush_native_fakeip(&self) -> bool {
        let state = self.state.lock().await;
        let Some(active) = state.native() else {
            return false;
        };
        let result = active.engine.flush_fake_ip();
        self.log(
            "info",
            format!(
                "Flushed IceCore FakeIP cache (removed {} IPv4, {} IPv6; retained {} active)",
                result.removed_v4, result.removed_v6, result.retained_active
            ),
        );
        true
    }

    pub async fn native_proxies(&self) -> Option<Value> {
        let state = self.state.lock().await;
        let active = state.native()?;
        let mut proxies = serde_json::Map::new();
        proxies.insert("DIRECT".into(), native_proxy_entry("DIRECT", "Direct"));
        for outbound in &active.config.outbounds {
            let name = outbound.name();
            proxies.insert(
                name.to_owned(),
                native_proxy_entry(name, native_proxy_kind(outbound)),
            );
        }
        for group in active.engine.group_states() {
            let mut proxy = native_proxy_entry(&group.name, group.kind);
            proxy["all"] = json!(group.all);
            if let Some(now) = group.now {
                proxy["now"] = json!(now);
            }
            proxies.insert(group.name, proxy);
        }
        if let Some((name, outbound)) = native_legacy_proxy(active, &state.status) {
            proxies.insert(
                name.to_owned(),
                native_proxy_entry(name, native_proxy_kind(outbound)),
            );
            proxies.insert(
                "PROXY".into(),
                json!({
                    "name": "PROXY", "type": "Selector", "now": name,
                    "all": [name], "alive": true, "history": []
                }),
            );
        }
        icecore::engine::fill_delay_history(&mut proxies);
        Some(json!({"proxies": proxies}))
    }

    pub async fn select_native_proxy(&self, group: &str, name: &str) -> bool {
        let mut state = self.state.lock().await;
        let status = state.status.clone();
        let Some(Backend::Native(active)) = state.active.as_mut() else {
            return false;
        };
        if active.engine.select_proxy(group, name).is_ok() {
            for outbound in &mut active.config.outbounds {
                if let OutboundConfig::Selector {
                    name: candidate,
                    selected,
                    ..
                } = outbound
                {
                    if candidate == group {
                        name.clone_into(selected);
                        break;
                    }
                }
            }
            return true;
        }
        group == "PROXY"
            && native_legacy_proxy(active, &status)
                .is_some_and(|(legacy_name, _)| name == legacy_name)
    }
}
