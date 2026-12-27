use super::*;

pub(super) fn native_error(error: CoreError) -> Error {
    match error {
        CoreError::Io(error) => Error::Io(error),
        CoreError::Tun(message)
            if message == "Wintun auto_route requires a nonzero physical outbound_interface_index" =>
        {
            Error::NativeTun(
                "TUN 自动路由无法启动：未找到有效的物理出站网卡索引。请检查网络连接后重试。"
                    .into(),
            )
        }
        CoreError::Tun(message) if message.starts_with("Wintun permission denied:") => {
            Error::NeedElevation
        }
        CoreError::Tun(message) if message.starts_with("Wintun library unavailable:") => {
            Error::WintunMissing
        }
        CoreError::Tun(message) => Error::NativeTun(message),
        _ => Error::Mapping("IceCore rejected the runtime configuration"),
    }
}

pub(super) fn native_legacy_proxy<'a>(
    active: &'a NativeActive,
    status: &'a RuntimeStatus,
) -> Option<(&'a str, &'a OutboundConfig)> {
    let outbound = active.config.outbounds.iter().find(|outbound| {
        outbound.name() == active.config.default_proxy
            && !matches!(
                outbound,
                OutboundConfig::Selector { .. }
                    | OutboundConfig::LoadBalance { .. }
                    | OutboundConfig::UrlTest { .. }
                    | OutboundConfig::Fallback { .. }
            )
    })?;
    if outbound.name() != "PROXY" {
        return Some((outbound.name(), outbound));
    }
    let name = status
        .active_server_name
        .as_deref()
        .filter(|name| {
            !matches!(*name, "" | "PROXY" | "DIRECT")
                && !active
                    .config
                    .outbounds
                    .iter()
                    .any(|outbound| outbound.name() == *name)
        })
        .or_else(|| {
            (!active
                .config
                .outbounds
                .iter()
                .any(|outbound| outbound.name() == "IceCore"))
            .then_some("IceCore")
        })?;
    Some((name, outbound))
}

pub(super) fn native_proxy_entry(name: &str, kind: &str) -> Value {
    json!({"name": name, "type": kind, "alive": true, "history": []})
}

pub(super) fn native_proxy_kind(outbound: &OutboundConfig) -> &'static str {
    match outbound {
        OutboundConfig::Direct { .. } => "Direct",
        OutboundConfig::Reject { .. } => "Reject",
        OutboundConfig::Socks5 { .. } => "Socks5",
        OutboundConfig::Http { .. } => "Http",
        OutboundConfig::Shadowsocks { .. } => "Shadowsocks",
        OutboundConfig::ShadowTls { .. } => "ShadowTLS",
        OutboundConfig::Snell { .. } => "Snell",
        OutboundConfig::Trojan { .. } => "Trojan",
        OutboundConfig::Vless { .. } => "Vless",
        OutboundConfig::Vmess { .. } => "Vmess",
        OutboundConfig::Hysteria2 { .. } => "Hysteria2",
        OutboundConfig::Tuic { .. } => "Tuic",
        OutboundConfig::AnyTls { .. } => "AnyTls",
        OutboundConfig::LoadBalance { .. } => "LoadBalance",
        OutboundConfig::Selector { .. } => "Selector",
        OutboundConfig::UrlTest { .. } => "URLTest",
        OutboundConfig::Fallback { .. } => "Fallback",
        OutboundConfig::WireGuard { .. } => "WireGuard",
        OutboundConfig::ShadowsocksR { .. } => "ShadowsocksR",
        OutboundConfig::Hysteria { .. } => "Hysteria",
        OutboundConfig::Mieru { .. } => "Mieru",
        OutboundConfig::Sudoku { .. } => "Sudoku",
        OutboundConfig::Ssh { .. } => "SSH",
        OutboundConfig::Masque { .. } => "MASQUE",
    }
}

pub(super) type GeoCache = HashMap<(bool, bool), GeoCacheEntry>;

pub(super) struct GeoCacheEntry {
    pub(super) sites: Option<GeoFile>,
    pub(super) ips: Option<GeoFile>,
    pub(super) matcher: Arc<GeoMatcher>,
}

#[derive(PartialEq, Eq)]
pub(super) struct GeoFile {
    pub(super) path: PathBuf,
    pub(super) modified: Option<SystemTime>,
    pub(super) len: u64,
}

pub(super) fn geo_file(directory: &Path, assets: &Path, name: &str) -> Option<GeoFile> {
    [directory.join(name), assets.join(name)]
        .into_iter()
        .find_map(|path| {
            let metadata = path.metadata().ok()?;
            metadata.is_file().then(|| GeoFile {
                path,
                modified: metadata.modified().ok(),
                len: metadata.len(),
            })
        })
}

pub(super) fn native_ports(engine: &IceCoreEngine) -> HashSet<u16> {
    let ports = engine.bound_ports();
    [ports.mixed_port, ports.socks_port, ports.http_port]
        .into_iter()
        .flatten()
        .collect()
}

pub(super) async fn pump_native_telemetry(
    engine: Arc<IceCoreEngine>,
    mut logs: broadcast::Receiver<icecore::CoreLog>,
    mut mode: watch::Receiver<StreamMode>,
    events: broadcast::Sender<StreamEvent>,
    tun_active: Arc<std::sync::atomic::AtomicBool>,
    mut last_ifindex: Option<u32>,
    cancel: CancellationToken,
) {
    const ECO_BURST_OFF_BPS: u64 = 512 * 1024;
    const ECO_IDLE_ON_BPS: u64 = 128 * 1024;
    const ECO_IDLE_DELAY: Duration = Duration::from_secs(10);
    const ECO_GOVERNOR_TICK: Duration = Duration::from_secs(2);
    const NET_DEBOUNCE: Duration = Duration::from_millis(300);
    const FALLBACK_NET_POLL: Duration = Duration::from_secs(15);
    const MAX_ROAM_RETRIES: u32 = 5;

    let telemetry = engine.telemetry().clone();
    let net_notify = Arc::new(tokio::sync::Notify::new());
    let net_watcher = crate::platform::watch_network_changes(net_notify.clone());
    let has_os_watcher = net_watcher.is_some();

    let mut pending_logs = Vec::with_capacity(32);
    let mut log_deadline: Option<tokio::time::Instant> = None;
    let mut net_debounce: Option<tokio::time::Instant> = None;
    let mut roam_retry_deadline: Option<tokio::time::Instant> = None;
    let mut roam_retry_attempts: u32 = 0;
    let mut next_fallback_poll =
        (!has_os_watcher).then(|| tokio::time::Instant::now() + FALLBACK_NET_POLL);
    let mut last_fingerprint =
        tokio::task::spawn_blocking(crate::platform::direct_outbound_network_fingerprint)
            .await
            .ok()
            .flatten();
    let mut last_totals: Option<(u64, u64, usize)> = None;
    let mut idle_since: Option<tokio::time::Instant> = None;
    let mut eco_armed = false;

    let base_tick_period = |current: StreamMode, eco_active: bool| -> Option<Duration> {
        if current.traffic_visible() {
            Some(Duration::from_secs(1))
        } else if current.track_traffic {
            Some(Duration::from_secs(5))
        } else if eco_active {
            Some(ECO_GOVERNOR_TICK)
        } else {
            None
        }
    };
    let mut current_mode = *mode.borrow_and_update();
    if !current_mode.ui_visible {
        eco_armed = true;
    }
    let mut next_tick = base_tick_period(current_mode, eco_armed)
        .map(|period| tokio::time::Instant::now() + period);

    loop {
        let log_sleep = async {
            match log_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let net_sleep = async {
            let earliest = match (net_debounce, roam_retry_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            match earliest {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let tick_sleep = async {
            match next_tick {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let fallback_sleep = async {
            match next_fallback_poll {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let watch_activity = next_tick.is_none() && !current_mode.traffic_visible();

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                if !pending_logs.is_empty() {
                    let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                }
                break;
            }
            changed = mode.changed() => {
                if changed.is_err() { break; }
                current_mode = *mode.borrow_and_update();
                if current_mode.ui_visible {
                    idle_since = None;
                    eco_armed = false;
                    crate::platform::set_process_eco_qos(false);
                } else {
                    idle_since = Some(tokio::time::Instant::now());
                    eco_armed = true;
                }
                next_tick = base_tick_period(current_mode, eco_armed)
                    .map(|period| tokio::time::Instant::now() + period);
                continue;
            }
            _ = telemetry.wait_for_activity(), if watch_activity => {
                idle_since = None;
                eco_armed = true;
                let traffic = telemetry.traffic_snapshot();
                if traffic.upload_rate.saturating_add(traffic.download_rate) >= ECO_BURST_OFF_BPS {
                    crate::platform::set_process_eco_qos(false);
                }
                next_tick = Some(tokio::time::Instant::now() + ECO_GOVERNOR_TICK);
                continue;
            }
            received = logs.recv() => {
                match received {
                    Ok(entry) => {
                        pending_logs.push(streams::log_entry("core", entry.level, entry.message));
                        if pending_logs.len() >= 32 {
                            let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                            log_deadline = None;
                        } else if log_deadline.is_none() {
                            log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        pending_logs.push(streams::log_entry(
                            "core",
                            "warning",
                            format!("dropped {skipped} core log lines under burst load"),
                        ));
                        if log_deadline.is_none() {
                            log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {}
                }
                continue;
            }
            _ = log_sleep => {
                log_deadline = None;
                if !pending_logs.is_empty() {
                    let _ = events.send(StreamEvent::Log(std::mem::take(&mut pending_logs)));
                }
                continue;
            }
            _ = net_notify.notified(), if has_os_watcher => {
                roam_retry_attempts = 0;
                roam_retry_deadline = None;
                net_debounce = Some(tokio::time::Instant::now() + NET_DEBOUNCE);
                continue;
            }
            _ = net_sleep => {
                net_debounce = None;
                roam_retry_deadline = None;
                if let Ok(next_fp) = tokio::task::spawn_blocking(
                    crate::platform::direct_outbound_network_fingerprint,
                )
                .await
                {
                    let next_ifindex = next_fp.as_ref().map(|(index, _)| *index);
                    if next_fp != last_fingerprint || last_ifindex != next_ifindex {
                        let next_bind = tun_active
                            .load(std::sync::atomic::Ordering::Relaxed)
                            .then_some(next_ifindex)
                            .flatten();
                        match engine.on_network_change(next_bind) {
                            Ok(()) => {
                                last_fingerprint = next_fp;
                                last_ifindex = next_ifindex;
                                roam_retry_attempts = 0;
                            }
                            Err(error) => {
                                roam_retry_attempts = roam_retry_attempts.saturating_add(1);
                                if roam_retry_attempts <= MAX_ROAM_RETRIES {
                                    let backoff = Duration::from_secs(
                                        (1u64 << (roam_retry_attempts - 1).min(4)).min(15),
                                    );
                                    roam_retry_deadline = Some(tokio::time::Instant::now() + backoff);
                                }
                                pending_logs.push(streams::log_entry(
                                    "core",
                                    "warning",
                                    format!("network roaming rebind failed (attempt {roam_retry_attempts}): {error}"),
                                ));
                                if log_deadline.is_none() {
                                    log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                                }
                            }
                        }
                    } else {
                        roam_retry_attempts = 0;
                    }
                }
                continue;
            }
            _ = fallback_sleep => {
                next_fallback_poll = Some(tokio::time::Instant::now() + FALLBACK_NET_POLL);
                if let Ok(next_fp) = tokio::task::spawn_blocking(
                    crate::platform::direct_outbound_network_fingerprint,
                )
                .await
                {
                    let next_ifindex = next_fp.as_ref().map(|(index, _)| *index);
                    if next_fp != last_fingerprint || last_ifindex != next_ifindex {
                        let next_bind = tun_active
                            .load(std::sync::atomic::Ordering::Relaxed)
                            .then_some(next_ifindex)
                            .flatten();
                        match engine.on_network_change(next_bind) {
                            Ok(()) => {
                                last_fingerprint = next_fp;
                                last_ifindex = next_ifindex;
                                roam_retry_attempts = 0;
                                roam_retry_deadline = None;
                            }
                            Err(error) => {
                                roam_retry_attempts = roam_retry_attempts.saturating_add(1);
                                if roam_retry_attempts <= MAX_ROAM_RETRIES {
                                    let backoff = Duration::from_secs(
                                        (1u64 << (roam_retry_attempts - 1).min(4)).min(15),
                                    );
                                    roam_retry_deadline = Some(tokio::time::Instant::now() + backoff);
                                }
                                pending_logs.push(streams::log_entry(
                                    "core",
                                    "warning",
                                    format!("network roaming rebind failed (attempt {roam_retry_attempts}): {error}"),
                                ));
                                if log_deadline.is_none() {
                                    log_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(80));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            _ = tick_sleep => {}
        }

        let visible = current_mode.ui_visible && current_mode.show_connections;
        let traffic = telemetry.traffic_snapshot();

        // Single authoritative EcoQoS governor while native IceCore runs:
        // unthrottle immediately on background bursts (including when track_traffic == false);
        // re-enable EcoQoS and park timer at 0 wakeups/s once idle for 10s with 0 active flows.
        if !current_mode.ui_visible {
            let total_rate = traffic.upload_rate.saturating_add(traffic.download_rate);
            if total_rate >= ECO_BURST_OFF_BPS {
                idle_since = None;
                eco_armed = true;
                crate::platform::set_process_eco_qos(false);
            } else if total_rate < ECO_IDLE_ON_BPS {
                let since = *idle_since.get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= ECO_IDLE_DELAY {
                    crate::platform::set_process_eco_qos(true);
                    if !current_mode.track_traffic && telemetry.active_connection_count() == 0 {
                        eco_armed = false;
                    }
                }
            }
        }

        next_tick = base_tick_period(current_mode, eco_armed)
            .map(|period| tokio::time::Instant::now() + period);

        if current_mode.ui_visible || current_mode.track_traffic {
            let snapshot_needed = visible
                || last_totals.is_none_or(|(up, down, conns)| {
                    up != traffic.upload_total || down != traffic.download_total || conns != 0
                });
            if snapshot_needed {
                let raw_connections = telemetry.connections_snapshot();
                let conn_count = raw_connections.len();
                let connections = raw_connections
                    .into_iter()
                    .map(|conn| {
                        let source = conn.source.parse::<SocketAddr>().ok();
                        let destination_ip = conn.host.parse::<IpAddr>().ok();
                        json!({
                            "id": conn.id,
                            "metadata": {
                                "host": destination_ip.is_none().then_some(&conn.host),
                                "destinationIP": destination_ip,
                                "destinationPort": conn.port.to_string(),
                                "sourceIP": source.map(|addr| addr.ip()),
                                "sourcePort": source.map(|addr| addr.port().to_string()),
                                "network": conn.network,
                                "type": conn.inbound,
                                "process": conn.process_name,
                                "processPath": conn.process_path,
                                "processId": conn.process_id,
                                "appLockId": conn.app_lock_id,
                                "policyGeneration": conn.policy_generation,
                            },
                            "chains": [conn.outbound],
                            "rule": conn.rule,
                            "rulePayload": conn.rule_payload,
                            "upload": conn.upload,
                            "download": conn.download,
                            "start": conn.start,
                        })
                    })
                    .collect::<Vec<_>>();
                last_totals = Some((traffic.upload_total, traffic.download_total, conn_count));
                let _ = events.send(StreamEvent::Connections {
                    port: NATIVE_STREAM_PORT,
                    payload: json!({
                        "uploadTotal": traffic.upload_total,
                        "downloadTotal": traffic.download_total,
                        "connections": connections,
                    }),
                    visible,
                });
            }
        }
        if current_mode.traffic_visible() {
            let _ = events.send(StreamEvent::Traffic(
                json!({"up": traffic.upload_rate, "down": traffic.download_rate}),
            ));
        }
    }
    drop(net_watcher);
}
