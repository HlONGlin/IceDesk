//! Complementary dual-engine bridge sidecars and guard companions.
//!
//! - [`MihomoBridgeSidecar`]: lightweight loopback-only `mihomo` sidecar spawned on demand
//!   when `CoreEngineMode::Rust` or `CoreEngineMode::Hybrid` encounters raw Clash YAML,
//!   config overrides, or legacy plugins that are better served by Mihomo while `IceCore`
//!   retains sole ownership of system listeners, Wintun TUN, DNS, App Lock, and telemetry.
//! - [`AppLockCompanionHandle`]: lightweight in-process `IceCore` Wintun guard spawned when
//!   `CoreEngineMode::Mihomo` runs without global TUN but has active App Lock rules, forwarding
//!   matched locked-app traffic over loopback SOCKS5 into Mihomo.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

pub(super) struct MihomoBridgeSidecar {
    child: Child,
    #[cfg(windows)]
    _job: Job,
    _config_file: ConfigFile,
    pub(super) socks_port: u16,
    pub(super) reason: String,
    pub(super) version: String,
}

fn pick_distinct_ports() -> Result<(u16, u16)> {
    let first = free_port()?;
    for _ in 0..8 {
        let second = free_port()?;
        if second != first {
            return Ok((first, second));
        }
    }
    Err(Error::CoreStartFailed)
}

async fn probe_loopback_socks(port: u16) -> bool {
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        Duration::from_millis(600),
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await
    else {
        return false;
    };
    if stream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    matches!(
        tokio::time::timeout(Duration::from_millis(600), stream.read_exact(&mut reply)).await,
        Ok(Ok(_)) if reply == [0x05, 0x00]
    )
}

fn has_proxy_target(config: &Value) -> bool {
    let in_groups = config
        .get("proxy-groups")
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups
                .iter()
                .any(|g| g.get("name").and_then(Value::as_str) == Some("PROXY"))
        });
    let in_proxies = config
        .get("proxies")
        .and_then(Value::as_array)
        .is_some_and(|proxies| {
            proxies
                .iter()
                .any(|p| p.get("name").and_then(Value::as_str) == Some("PROXY"))
        });
    in_groups || in_proxies
}

impl MihomoBridgeSidecar {
    pub(super) fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub(super) async fn stop(&mut self) {
        stop_child(&mut self.child).await;
    }

    pub(super) fn build_config(
        snapshot: &Snapshot,
        controller_port: u16,
        socks_port: u16,
        secret: &str,
        bind_direct_interface: bool,
    ) -> Result<Value> {
        let mut bridge_snap = snapshot.clone();
        bridge_snap.desktop_settings.tun_enabled = false;
        bridge_snap.desktop_settings.mixed_port_enabled = true;
        bridge_snap.desktop_settings.app_locks_enabled = false;
        bridge_snap.app_settings.allow_lan = false;
        bridge_snap.app_settings.socks_enabled = true;
        bridge_snap.app_settings.http_enabled = false;
        bridge_snap.app_settings.socks_port = socks_port;
        bridge_snap.app_settings.http_port = 0;
        bridge_snap.app_settings.socks_username.clear();
        bridge_snap.app_settings.socks_password.clear();

        let mut compiled = config_builder::compile(&bridge_snap, controller_port, secret)?.config;

        // Enforce strict loopback-only, TUN-free isolation and eliminate duplicate listeners
        // even when user raw YAML / config overrides declare global ports, listeners, or dns.listen.
        compiled["bind-address"] = json!("127.0.0.1");
        compiled["allow-lan"] = json!(false);
        if let Some(obj) = compiled.as_object_mut() {
            obj.remove("mixed-port");
            obj.remove("port");
            obj.remove("socks-port");
            obj.remove("redir-port");
            obj.remove("tproxy-port");
            obj.remove("authentication");
            obj.remove("skip-auth-prefixes");
            obj.remove("listeners");
        }
        if let Some(dns) = compiled.get_mut("dns").and_then(Value::as_object_mut) {
            dns.remove("listen");
        }
        compiled["tun"] = json!({ "enable": false });
        compiled["external-controller"] = json!(format!("127.0.0.1:{controller_port}"));
        compiled["secret"] = json!(secret);

        // Bind a single dedicated loopback SOCKS5 listener with UDP always enabled so TUN UDP
        // traffic works independently of the public SOCKS UDP toggle.
        let mut listener = json!({
            "name": "icedesk-bridge",
            "type": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "udp": true,
        });
        let has_custom_yaml = snapshot.desktop_settings.config_override_yaml_enabled
            || snapshot
                .store
                .selected_id
                .as_deref()
                .and_then(|id| snapshot.store.servers.iter().find(|n| n.id == id))
                .is_some_and(|n| n.custom_raw_yaml.is_some());
        if has_proxy_target(&compiled) && !has_custom_yaml {
            listener["proxy"] = json!("PROXY");
            compiled["rules"] = json!(["MATCH,PROXY"]);
        }
        compiled["listeners"] = json!([listener]);

        // Always bind the direct physical outbound interface when available so hot-enabling
        // IceCore Wintun TUN later can never recapture sidecar egress traffic into a loop.
        let _ = bind_direct_interface;
        if let Some(iface) = crate::platform::direct_outbound_interface() {
            if !iface.trim().is_empty() {
                compiled["interface-name"] = json!(iface);
            }
        }
        Ok(compiled)
    }

    pub(super) async fn start(
        manager: &CoreManager,
        executable: PathBuf,
        snapshot: &Snapshot,
        reason: String,
        bind_direct_interface: bool,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let (controller_port, socks_port) = pick_distinct_ports()?;
        let secret = secret()?;
        let config = Self::build_config(
            snapshot,
            controller_port,
            socks_port,
            &secret,
            bind_direct_interface,
        )?;
        let config_file = write_config_async(manager.directory.clone(), config).await?;
        cancel
            .run_until_cancelled(validate(&executable, &manager.directory, &config_file.0))
            .await
            .ok_or(Error::Cancelled)??;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let controller = Controller::new(controller_port, secret)?;
        let mut child = command(&executable, &manager.directory, &config_file.0).spawn()?;
        #[cfg(windows)]
        let job = Job::attach(&child)?;

        let ready = cancel
            .run_until_cancelled(tokio::time::timeout(Duration::from_secs(10), async {
                let mut backoff = Duration::from_millis(15);
                let mut version: Option<String> = None;
                loop {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return Err(Error::CoreStartFailed);
                    }
                    if version.is_none() {
                        if let Ok(v) = controller.version().await {
                            version = Some(v);
                        }
                    }
                    if let Some(ref v) = version {
                        if probe_loopback_socks(socks_port).await {
                            return Ok(v.clone());
                        }
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_millis(100));
                }
            }))
            .await;

        let version = match ready {
            Some(Ok(Ok(version))) => version,
            None => {
                stop_child(&mut child).await;
                return Err(Error::Cancelled);
            }
            _ => {
                stop_child(&mut child).await;
                return Err(Error::CoreStartFailed);
            }
        };

        Ok(Self {
            child,
            #[cfg(windows)]
            _job: job,
            _config_file: config_file,
            socks_port,
            reason,
            version,
        })
    }
}

pub(super) struct AppLockCompanionHandle {
    pub(super) engine: Arc<IceCoreEngine>,
    pub(super) config: CoreConfig,
    pub(super) reason: String,
}

impl AppLockCompanionHandle {
    pub(super) async fn start(
        manager: &CoreManager,
        snapshot: &Snapshot,
        mihomo_socks_port: u16,
    ) -> Result<Self> {
        let (mut config, _owners) =
            icecore_adapter::compile_mihomo_applock_companion(snapshot, mihomo_socks_port)
                .ok_or(Error::Mapping(
                    "IceCore App-Lock companion requires active App Lock rules",
                ))?;
        if let Some(tun) = config.tun.as_mut() {
            if tun.enabled && tun.wintun_path.is_none() {
                tun.wintun_path = Some(
                    manager
                        .asset_path("wintun.dll")
                        .ok_or(Error::WintunMissing)?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        let engine = Arc::new(
            IceCoreEngine::start(config.clone())
                .await
                .map_err(native_error)?,
        );
        Ok(Self {
            engine,
            config,
            reason: format!(
                "Transparent App Lock guard forwarding matched apps to Mihomo loopback :{mihomo_socks_port}"
            ),
        })
    }

    pub(super) async fn reload(
        &mut self,
        manager: &CoreManager,
        snapshot: &Snapshot,
        mihomo_socks_port: u16,
    ) -> Result<()> {
        let (mut config, _owners) =
            icecore_adapter::compile_mihomo_applock_companion(snapshot, mihomo_socks_port)
                .ok_or(Error::Mapping(
                    "IceCore App-Lock companion requires active App Lock rules",
                ))?;
        if let Some(tun) = config.tun.as_mut() {
            if tun.enabled && tun.wintun_path.is_none() {
                tun.wintun_path = Some(
                    manager
                        .asset_path("wintun.dll")
                        .ok_or(Error::WintunMissing)?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        self.engine
            .reload(config.clone())
            .await
            .map_err(native_error)?;
        self.config = config;
        self.reason = format!(
            "Transparent App Lock guard forwarding matched apps to Mihomo loopback :{mihomo_socks_port}"
        );
        Ok(())
    }

    pub(super) fn is_tun_running(&self) -> bool {
        self.engine.is_tun_running()
    }

    pub(super) fn diagnostics(&self) -> icecore::AppLockDiagnostics {
        self.engine.app_lock_diagnostics()
    }

    pub(super) async fn stop(&mut self) {
        self.engine.stop().await;
    }
}
