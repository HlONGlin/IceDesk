use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as SyncMutex},
};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
#[cfg(test)]
#[path = "app_lock_tests.rs"]
mod app_lock_tests;
#[path = "policy_api.rs"]
mod policy_api;
pub use policy_api::*;
use tokio::{
    net::TcpListener,
    sync::{broadcast, watch, Mutex, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{sleep, Duration},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{CoreConfig, InboundConfig, OutboundConfig, RoutingMode, TunConfig},
    dns::DnsResolver,
    error::{CoreError, Result},
    geo::GeoMatcher,
    inbound,
    outbound::{GroupState, OutboundRegistry},
    router::{RouteLookup, Router},
    telemetry::{CoreLog, Telemetry},
    traits::OutboundResolver,
    tun::{TunHandle, TunPacketDevice},
    types::{InboundKind, SessionMeta, TargetAddr},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FakeIpFlushResult {
    pub removed_v4: usize,
    pub removed_v6: usize,
    pub retained_active: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BoundPorts {
    pub mixed_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
}

#[derive(Clone, Copy)]
struct Binding {
    requested: SocketAddr,
    actual: SocketAddr,
    kind: InboundKind,
}

#[derive(Clone)]
struct Routing {
    policy: Arc<crate::app_lock::AppLockPolicy>,
    generation: u64,
    find_process: bool,
    network_interface: Option<u32>,
    router: Arc<Router>,
    mode: RoutingMode,
    resolver: Arc<dyn OutboundResolver>,
    registry: Option<Arc<OutboundRegistry>>,
    dns: Arc<DnsResolver>,
    geo: Arc<GeoMatcher>,
    inbound: Arc<InboundConfig>,
    max_connections: usize,
    dns_config: Option<crate::config::DnsConfig>,
    outbounds: Arc<[OutboundConfig]>,
    tun: Option<TunConfig>,
    bindings: Vec<Binding>,
}

struct Runtime {
    network_generation: std::sync::atomic::AtomicU64,
    tun_status: arc_swap::ArcSwapOption<CancellationToken>,
    #[cfg(windows)]
    injected_device: std::sync::atomic::AtomicBool,
    routing: ArcSwap<Routing>,
    routing_update: SyncMutex<()>,
    admission: Arc<Semaphore>,
    admission_capacity: SyncMutex<usize>,
    telemetry: Arc<Telemetry>,
    stop: CancellationToken,
    // Each session holds a receiver until its sockets and telemetry guard are dropped.
    sessions: watch::Sender<()>,
}

impl Runtime {
    fn admit(&self) -> Option<OwnedSemaphorePermit> {
        // Resize the shared semaphore without retiring permits held by sessions
        // from earlier configurations. A reduced limit takes effect at once.
        let mut capacity = self
            .admission_capacity
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let limit = self.routing.load().max_connections;
        if limit > *capacity {
            self.admission.add_permits(limit - *capacity);
            *capacity = limit;
        } else if limit < *capacity {
            *capacity -= self.admission.forget_permits(*capacity - limit);
            if limit < *capacity {
                return None;
            }
        }
        self.admission.clone().try_acquire_owned().ok()
    }

    fn overrides_destination(routing: &Routing, tun: bool) -> bool {
        if tun {
            routing
                .tun
                .as_ref()
                .is_some_and(|config| config.override_destination)
        } else {
            routing.inbound.override_destination
        }
    }

    fn should_sniff(&self, target: &TargetAddr, tun: bool) -> bool {
        let routing = self.routing.load();
        (routing.mode == RoutingMode::Rule && routing.router.has_protocol_rules)
            || target.ip().is_some_and(|ip| {
                routing.dns.lookup_fake_ip_addr(ip).is_none()
                    && (routing.dns.is_fake_ip(ip)
                        || Self::overrides_destination(&routing, tun)
                        || (routing.mode == RoutingMode::Rule && routing.router.has_domain_rules()))
            })
    }

    #[cfg(any(feature = "tun", test))]
    async fn route_async(
        &self,
        meta: SessionMeta,
        domain: Option<String>,
        tun: bool,
    ) -> (SessionMeta, inbound::Route) {
        self.route_flow(meta, domain, tun, None).await
    }

    async fn route_flow(
        &self,
        mut meta: SessionMeta,
        domain: Option<String>,
        tun: bool,
        listener: Option<SocketAddr>,
    ) -> (SessionMeta, inbound::Route) {
        use crate::{
            app_lock::{self, Context},
            process::Lookup,
        };
        use std::sync::atomic::Ordering::Relaxed;
        let deadline = tokio::time::Instant::now() + app_lock::BUDGET;
        let routing = self.routing.load_full();
        let remote = if tun {
            match &meta.target {
                TargetAddr::Ip(addr) => Some(*addr),
                _ => None,
            }
        } else {
            listener
        };
        let mut context = Context {
            generation: routing.generation,
            ..Default::default()
        };
        let mut unmapped = false;
        let mut sniffed = domain.as_deref();
        let mut destination_override = None;
        if let Some(ip) = meta.target.ip() {
            if let Some((fake_domain, lease)) = routing.dns.lease_fake_ip(ip) {
                context._lease = Some(lease);
                meta.target = TargetAddr::Domain(fake_domain, meta.target.port());
                sniffed = None;
            } else if routing.dns.is_fake_ip(ip) {
                // Recover stale or foreign FakeIPs (e.g. OS/browser DNS cache surviving a core
                // restart or upstream FakeIP resolvers) from sniffed TLS SNI / HTTP Host so we
                // never dial an unroutable FakeIP literal to the remote proxy.
                if let Some(host) = sniffed {
                    meta.target = TargetAddr::Domain(host.to_owned(), meta.target.port());
                    sniffed = None;
                } else {
                    unmapped = true;
                }
            } else if Self::overrides_destination(&routing, tun) {
                destination_override = sniffed;
            }
        }
        let stats = &self.telemetry.stats;
        context.visible = routing.find_process
            || routing.policy.config.enabled
            || routing.router.has_process_rules();
        // Keep private attribution for selective closure when the first lock is added.
        // A remote explicit-proxy client has no local owner.
        let local = tun
            || meta.source.ip().to_canonical().is_loopback()
            || listener.is_some_and(|a| a.ip().to_canonical() == meta.source.ip().to_canonical());
        if local {
            let (lookup, hit) = tokio::time::timeout_at(
                deadline,
                crate::process::identify(
                    meta.network,
                    meta.source,
                    remote,
                    routing.policy.needs_ancestors,
                ),
            )
            .await
            .unwrap_or((Lookup::NotFound, false));
            if hit { &stats.hits } else { &stats.misses }.fetch_add(1, Relaxed);
            let counter = match lookup {
                Lookup::Found(i) => {
                    context.identity = Some(i);
                    &stats.found
                }
                Lookup::AccessDenied => &stats.denied,
                Lookup::NotFound => &stats.missing,
                Lookup::Ambiguous => &stats.ambiguous,
            };
            counter.fetch_add(1, Relaxed);
        }
        let identity = context.identity.as_ref();
        let matched = local.then(|| routing.policy.select(identity)).flatten();
        context.lock_id = matched.map(|r| r.id.clone());
        let proxy =
            matched.is_some_and(|r| matches!(r.action, crate::AppLockAction::ProxyOnly { .. }));
        let forced = local
            .then(|| routing.policy.decide(identity.is_none(), matched, stats))
            .flatten();
        let lan_bypass = if !unmapped
            && local
            && routing.policy.bypass_lan()
            && forced.is_some()
        {
            if let Some(ip) = meta.target.ip() {
                app_lock::is_lan_ip(ip)
            } else if let Some(host) = meta.target.domain().or(sniffed) {
                if app_lock::is_local_domain(host) {
                    true
                } else {
                    let mut ips = routing.dns.cached_ips(host);
                    if ips.is_empty() && routing.dns_config.is_some() {
                        ips = tokio::time::timeout_at(
                            deadline,
                            routing.dns.resolve_for_routing(host),
                        )
                        .await
                        .unwrap_or_default();
                    }
                    !ips.is_empty() && ips.iter().all(|ip| app_lock::is_lan_ip(*ip))
                }
            } else {
                false
            }
        } else {
            false
        };
        let process_path = identity.map(|i| i.path.as_str());
        let process_name = process_path.and_then(|path| path.rsplit(['\\', '/']).next());
        let mut decision = if unmapped {
            app_lock::reject("UNMAPPED-FAKE-IP")
        } else if lan_bypass {
            app_lock::lan_bypass()
        } else if let Some(lock) = forced {
            lock
        } else if tun && routing.tun.as_ref().is_some_and(|t| t.app_lock_only) {
            crate::RouteDecision {
                target: "DIRECT".into(),
                rule: "APP-LOCK-BYPASS".into(),
                payload: String::new(),
            }
        } else {
            let mut cached_ips = if routing.mode == RoutingMode::Rule {
                meta.target
                    .domain()
                    .map_or_else(Vec::new, |host| routing.dns.cached_ips(host))
            } else {
                Vec::new()
            };
            match routing.router.route_or_need_ip(
                routing.mode,
                &meta,
                (process_name, process_path),
                Some(&routing.geo),
                sniffed,
                &cached_ips,
            ) {
                RouteLookup::Matched(decision) => decision,
                RouteLookup::NeedIp => {
                    if routing.dns_config.is_some() {
                        if let Some(host) = meta.target.domain().or(sniffed) {
                            cached_ips = tokio::time::timeout_at(
                                deadline,
                                routing.dns.resolve_for_routing(host),
                            )
                            .await
                            .unwrap_or_default();
                        }
                    }
                    routing.router.route_with_context(
                        routing.mode,
                        &meta,
                        (process_name, process_path),
                        Some(&routing.geo),
                        sniffed,
                        &cached_ips,
                    )
                }
            }
        };
        if let Some(host) = destination_override {
            meta.target = TargetAddr::Domain(host.to_owned(), meta.target.port());
        }
        let mut outbound = routing.resolver.resolve(&decision.target);
        if decision.rule == "APP-LOCK-BLOCKED"
            || (decision.rule != "APP-LOCK-LAN-BYPASS"
                && matched.is_some()
                && (if proxy {
                    !routing
                        .registry
                        .as_ref()
                        .is_some_and(|registry| registry.proxy_only(&decision.target))
                } else {
                    !outbound.as_ref().is_some_and(|o| o.kind() == "DIRECT")
                }))
        {
            if decision.rule == "APP-LOCK" {
                decision = app_lock::reject("INVALID-LOCK-OUTBOUND");
            }
            outbound = None;
        }
        if outbound.is_none() && matched.is_none() && decision.rule != "APP-LOCK-BLOCKED" {
            return (meta, (decision, None, context));
        }
        let dial = app_lock::Dial {
            outbound,
            deadline,
            token: context.cancellation.clone(),
            generation: routing.generation,
            current: self.telemetry.generation.clone(),
            locked_proxy: proxy.then(|| stats.clone()),
        };
        (meta, (decision, Some(Arc::new(dial)), context))
    }

    fn update_routing(&self, update: impl FnOnce(&mut Routing)) {
        let _writer = self
            .routing_update
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut routing = (**self.routing.load()).clone();
        update(&mut routing);
        self.routing.store(Arc::new(routing));
    }

    #[cfg(feature = "tun")]
    fn tun_services(self: &Arc<Self>) -> crate::tun::TunServices {
        let route_runtime = self.clone();
        let dns_runtime = self.clone();
        let sniff_runtime = self.clone();
        crate::tun::TunServices {
            telemetry: self.telemetry.clone(),
            route: Arc::new(move |meta, domain| {
                let runtime = route_runtime.clone();
                Box::pin(async move { runtime.route_async(meta, domain, true).await })
            }),
            should_sniff: Arc::new(move |target| sniff_runtime.should_sniff(target, true)),
            dns: Arc::new(move || dns_runtime.routing.load().dns.clone()),
        }
    }
}

struct Listener {
    binding: Binding,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Listener {
    fn spawn(runtime: Arc<Runtime>, binding: Binding, listener: TcpListener) -> Self {
        let stop = runtime.stop.child_token();
        let listener_stop = stop.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = listener_stop.cancelled() => break,
                    accepted = listener.accept() => accepted,
                };
                let (stream, source) = match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::select! {
                            _ = listener_stop.cancelled() => break,
                            _ = sleep(Duration::from_millis(50)) => continue,
                        }
                    }
                };
                let (kind, inbound, permit) = {
                    let routing = runtime.routing.load();
                    let Some(binding) = routing
                        .bindings
                        .iter()
                        .find(|entry| entry.actual == binding.actual)
                    else {
                        continue;
                    };
                    let Some(permit) = runtime.admit() else {
                        runtime.telemetry.record_inbound_rejected();
                        continue;
                    };
                    (binding.kind, routing.inbound.clone(), permit)
                };
                let listener_addr = stream.local_addr().ok();
                let session = runtime.clone();
                let session_guard = runtime.sessions.subscribe();
                tokio::spawn(async move {
                    let _session_guard = session_guard;
                    let _permit = permit;
                    let _ = inbound::serve(
                        stream,
                        source,
                        kind,
                        &inbound,
                        &session.telemetry,
                        &session.stop,
                        (
                            |meta, domain| {
                                let runtime = session.clone();
                                Box::pin(async move {
                                    runtime.route_flow(meta, domain, false, listener_addr).await
                                })
                            },
                            |target| session.should_sniff(target, false),
                        ),
                    )
                    .await;
                });
            }
        });
        Self {
            binding,
            stop,
            task,
        }
    }
}

#[derive(Default)]
struct Lifecycle {
    listeners: Vec<Listener>,
    sampler: Option<JoinHandle<()>>,
    tun: Option<TunHandle>,
    tun_config: Option<TunConfig>,
    external_tun: bool,
}

/// Owns the listening sockets, routing configuration and active proxy sessions.
pub struct IceCoreEngine {
    runtime: Arc<Runtime>,
    lifecycle: Arc<Mutex<Lifecycle>>,
}

impl IceCoreEngine {
    pub async fn start(config: CoreConfig) -> Result<Self> {
        Self::start_with_geo(config, None).await
    }

    pub async fn start_with_geo(config: CoreConfig, geo: Option<Arc<GeoMatcher>>) -> Result<Self> {
        Self::start_compiled(config, None, None, geo).await
    }

    pub async fn start_with_tun_device(
        mut config: CoreConfig,
        device: Box<dyn TunPacketDevice>,
    ) -> Result<Self> {
        config.tun.get_or_insert_with(TunConfig::default).enabled = true;
        Self::start_compiled(config, None, Some(device), None).await
    }

    /// Checks the compiled configuration without binding sockets or starting tasks.
    pub fn validate_config(config: &CoreConfig) -> Result<()> {
        validate_auto_routes(config.tun.as_ref(), config.outbound_interface_index)?;
        endpoints(&config.inbound)?;
        compile(config, None, None, &Telemetry::new().logs)?;
        Ok(())
    }

    pub async fn start_with_resolver(
        config: CoreConfig,
        resolver: Arc<dyn OutboundResolver>,
    ) -> Result<Self> {
        Self::start_with_resolver_and_tun_device(config, resolver, None).await
    }

    pub(crate) async fn start_with_resolver_and_tun_device(
        config: CoreConfig,
        resolver: Arc<dyn OutboundResolver>,
        tun_device: Option<Box<dyn TunPacketDevice>>,
    ) -> Result<Self> {
        Self::start_compiled(config, Some(resolver), tun_device, None).await
    }

    async fn start_compiled(
        config: CoreConfig,
        resolver: Option<Arc<dyn OutboundResolver>>,
        tun_device: Option<Box<dyn TunPacketDevice>>,
        geo: Option<Arc<GeoMatcher>>,
    ) -> Result<Self> {
        let external_tun = !cfg!(windows) || tun_device.is_some();
        // Validate before compiling, binding listeners, or touching either an injected device
        // or Wintun. Every startup entry point must reject an invalid split-route config here.
        validate_auto_routes(config.tun.as_ref(), config.outbound_interface_index)?;
        let telemetry = Arc::new(Telemetry::new());
        let mut routing = compile(&config, resolver, None, &telemetry.logs)?;
        if let Some(geo) = geo {
            routing.dns.set_geo(geo.clone());
            routing.geo = geo;
        }
        let tun_config = routing.tun.clone();
        #[cfg(not(feature = "tun"))]
        let tun = {
            let _ = tun_device;
            None
        };
        let mut listeners = Vec::new();
        for (requested, kind) in endpoints(&config.inbound)? {
            let (binding, listener) = bind(requested, kind).await?;
            telemetry.log(
                "info",
                format_args!("[TCP] {kind:?} inbound listening on {}", binding.actual),
            );
            routing.bindings.push(binding);
            listeners.push((binding, listener));
        }

        let max_connections = routing.max_connections;
        let runtime = Arc::new(Runtime {
            network_generation: Default::default(),
            tun_status: arc_swap::ArcSwapOption::empty(),
            #[cfg(windows)]
            injected_device: std::sync::atomic::AtomicBool::new(external_tun),
            routing: ArcSwap::from_pointee(routing),
            routing_update: SyncMutex::new(()),
            admission: Arc::new(Semaphore::new(max_connections)),
            admission_capacity: SyncMutex::new(max_connections),
            telemetry,
            stop: CancellationToken::new(),
            sessions: watch::Sender::new(()),
        });
        #[cfg(feature = "tun")]
        let tun = match tun_config.as_ref().filter(|config| config.enabled) {
            Some(config) => {
                let services = runtime.tun_services();
                match tun_device {
                    Some(device) => Some(
                        TunHandle::start_with_device(config, device, &runtime.stop, services)
                            .await?,
                    ),
                    None if !external_tun => {
                        Some(TunHandle::start(config, &runtime.stop, services).await?)
                    }
                    None => None,
                }
            }
            None => None,
        };
        runtime.publish_tun(tun.as_ref());
        let sampler = {
            let runtime = runtime.clone();
            tokio::spawn(async move { runtime.telemetry.sample_rates(&runtime.stop).await })
        };
        let listeners = listeners
            .into_iter()
            .map(|(binding, listener)| Listener::spawn(runtime.clone(), binding, listener))
            .collect();
        Ok(Self {
            runtime,
            lifecycle: Arc::new(Mutex::new(Lifecycle {
                listeners,
                sampler: Some(sampler),
                tun,
                tun_config,
                external_tun,
            })),
        })
    }

    pub async fn attach_tun_device(
        &self,
        config: TunConfig,
        device: Box<dyn TunPacketDevice>,
    ) -> Result<()> {
        #[cfg(not(feature = "tun"))]
        {
            let _ = (config, device);
            Err(CoreError::Unsupported(
                "TUN support is not enabled in this build".into(),
            ))
        }
        #[cfg(feature = "tun")]
        {
            let mut lifecycle = self.lifecycle.lock().await;
            if self.runtime.stop.is_cancelled() {
                return Err(CoreError::Closed);
            }
            if lifecycle.tun.as_ref().is_some_and(TunHandle::is_running) {
                return Err(CoreError::InvalidConfig(
                    "a TUN device is already attached".into(),
                ));
            }
            if let Some(mut stale) = lifecycle.tun.take() {
                stale.stop().await;
            }
            let tun = TunHandle::start_with_device(
                &config,
                device,
                &self.runtime.stop,
                self.runtime.tun_services(),
            )
            .await?;
            #[cfg(windows)]
            self.runtime
                .injected_device
                .store(true, std::sync::atomic::Ordering::Release);
            self.runtime
                .update_routing(|routing| routing.tun = Some(config.clone()));
            self.runtime.publish_tun(Some(&tun));
            lifecycle.tun_config = Some(config);
            lifecycle.external_tun = true;
            lifecycle.tun = Some(tun);
            Ok(())
        }
    }

    pub async fn detach_tun(&self) {
        let runtime = self.runtime.clone();
        let lifecycle = self.lifecycle.clone();
        if let Err(error) = tokio::spawn(async move {
            let mut lifecycle = lifecycle.lock().await;
            if let Some(mut tun) = lifecycle.tun.take() {
                tun.stop().await;
            }
            runtime.publish_tun(None);
            lifecycle.tun_config = None;
            runtime.update_routing(|routing| routing.tun = None);
        })
        .await
        {
            self.runtime
                .telemetry
                .log("error", format_args!("[TUN] detach failed: {error}"));
        }
    }

    pub fn is_tun_running(&self) -> bool {
        self.runtime
            .tun_status
            .load()
            .as_ref()
            .is_some_and(|token| !token.is_cancelled())
    }

    pub fn telemetry(&self) -> &Arc<Telemetry> {
        &self.runtime.telemetry
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<CoreLog> {
        self.runtime.telemetry.subscribe_logs()
    }

    pub fn dns(&self) -> Arc<DnsResolver> {
        self.runtime.routing.load().dns.clone()
    }

    /// Forget idle mappings without disturbing active leases or rebuilding the resolver.
    pub fn flush_fake_ip(&self) -> FakeIpFlushResult {
        self.dns().flush_fake_ip()
    }

    pub fn group_states(&self) -> Vec<GroupState> {
        self.runtime
            .routing
            .load()
            .registry
            .as_ref()
            .map_or_else(Vec::new, |registry| registry.group_states())
    }

    pub fn select_proxy(&self, group: &str, target: &str) -> Result<()> {
        let _writer = self
            .runtime
            .routing_update
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.runtime.stop.is_cancelled() {
            return Err(CoreError::Closed);
        }
        self.runtime
            .routing
            .load()
            .registry
            .as_ref()
            .ok_or_else(|| CoreError::OutboundNotFound(group.to_owned()))?
            .select(group, target)
    }

    pub fn geo(&self) -> Arc<GeoMatcher> {
        self.runtime.routing.load().geo.clone()
    }

    pub fn set_geo(&self, geo: Arc<GeoMatcher>) {
        self.runtime.update_routing(|routing| {
            routing.dns.set_geo(geo.clone());
            routing.geo = geo;
        });
    }

    pub fn on_network_change(&self, outbound_interface_index: Option<u32>) -> Result<()> {
        let _writer = self
            .runtime
            .routing_update
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.runtime.stop.is_cancelled() {
            return Err(CoreError::Closed);
        }
        let mut routing = (**self.runtime.routing.load()).clone();
        validate_auto_routes(routing.tun.as_ref(), outbound_interface_index)?;
        rebind_network(&self.runtime, &mut routing, outbound_interface_index)?;
        self.runtime.routing.store(Arc::new(routing));
        self.runtime
            .network_generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.runtime.telemetry.log("info", format_args!(
            "[Core] network changed; refreshed DNS and outbound interface {outbound_interface_index:?}",
        ));
        Ok(())
    }

    pub fn bound_ports(&self) -> BoundPorts {
        let routing = self.runtime.routing.load();
        let mut ports = BoundPorts::default();
        for binding in &routing.bindings {
            let port = Some(binding.actual.port());
            match binding.kind {
                InboundKind::Mixed => ports.mixed_port = port,
                InboundKind::Socks5 => ports.socks_port = port,
                InboundKind::Http => ports.http_port = port,
            }
        }
        ports
    }

    pub fn set_mode(&self, mode: RoutingMode) {
        self.runtime.update_routing(|routing| routing.mode = mode);
        self.runtime
            .telemetry
            .log("info", format_args!("[Core] routing mode set to {mode:?}"));
    }

    pub async fn reload(&self, config: CoreConfig) -> Result<()> {
        self.logged_reload(config, None).await
    }

    pub async fn reload_with_resolver(
        &self,
        config: CoreConfig,
        resolver: Arc<dyn OutboundResolver>,
    ) -> Result<()> {
        self.logged_reload(config, Some(resolver)).await
    }

    async fn logged_reload(
        &self,
        config: CoreConfig,
        resolver: Option<Arc<dyn OutboundResolver>>,
    ) -> Result<()> {
        let result = self.reload_config(config, resolver).await;
        match &result {
            Ok(()) => self
                .runtime
                .telemetry
                .log("info", format_args!("[Core] configuration reloaded")),
            Err(error) => self.runtime.telemetry.log(
                "warning",
                format_args!("[Core] configuration reload failed: {error}"),
            ),
        }
        result
    }

    async fn reload_config(
        &self,
        config: CoreConfig,
        resolver: Option<Arc<dyn OutboundResolver>>,
    ) -> Result<()> {
        // Include time queued behind an earlier lifecycle operation.
        let network_generation = self
            .runtime
            .network_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let endpoints = endpoints(&config.inbound)?;
        let runtime = self.runtime.clone();
        let lifecycle = self.lifecycle.clone();
        // The socket handover must finish even if the caller drops its reload future.
        tokio::spawn(async move {
            let mut lifecycle = lifecycle.lock().await;
            if runtime.stop.is_cancelled() {
                return Err(CoreError::Closed);
            }
            // This must run before compile or apply_tun_reload so a rejected reload cannot
            // create, start, stop, or reconfigure a TUN device.
            validate_auto_routes(config.tun.as_ref(), config.outbound_interface_index)?;
            let previous_dns = runtime.routing.load().dns.clone();
            let mut routing = compile(
                &config,
                resolver,
                Some(&previous_dns),
                &runtime.telemetry.logs,
            )?;
            if lifecycle.external_tun {
                // The device owner controls the packet stack through attach/detach.
                routing.tun = lifecycle.tun_config.clone();
            }
            apply_reload(
                &runtime,
                &mut lifecycle,
                routing,
                endpoints,
                network_generation,
            )
            .await
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub async fn stop(&self) {
        self.runtime.stop.cancel();
        let runtime = self.runtime.clone();
        let lifecycle = self.lifecycle.clone();
        if let Err(error) = tokio::spawn(async move {
            let mut lifecycle = lifecycle.lock().await;
            runtime.update_routing(|routing| routing.bindings.clear());
            let workers = runtime
                .routing
                .load()
                .registry
                .as_ref()
                .map(|registry| registry.stop_health_checks())
                .unwrap_or_default();
            for task in workers {
                join_worker(&runtime, "health check", task).await;
            }
            for listener in lifecycle.listeners.drain(..) {
                join_worker(&runtime, "listener", listener.task).await;
            }
            if let Some(mut tun) = lifecycle.tun.take() {
                tun.stop().await;
            }
            runtime.telemetry.close_all();
            runtime.sessions.closed().await;
            if let Some(sampler) = lifecycle.sampler.take() {
                join_worker(&runtime, "sampler", sampler).await;
            }
        })
        .await
        {
            self.runtime
                .telemetry
                .log("error", format_args!("[Core] shutdown failed: {error}"));
        }
    }
}

impl Drop for IceCoreEngine {
    fn drop(&mut self) {
        self.runtime.stop.cancel();
    }
}

pub(crate) fn registry(
    configs: &[OutboundConfig],
    interface: Option<u32>,
    dns: Arc<DnsResolver>,
) -> Result<Arc<OutboundRegistry>> {
    if configs
        .iter()
        .any(|config| config.name() == "DIRECT" && !matches!(config, OutboundConfig::Direct { .. }))
    {
        return Err(CoreError::InvalidConfig(
            "DIRECT is reserved for a direct outbound".into(),
        ));
    }
    if configs.iter().any(|config| config.name() == "DIRECT") {
        return OutboundRegistry::from_configs_with_context(configs, interface, Some(dns));
    }
    let mut configs = configs.to_vec();
    configs.push(OutboundConfig::Direct {
        name: "DIRECT".into(),
    });
    OutboundRegistry::from_configs_with_context(&configs, interface, Some(dns))
}

fn compile(
    config: &CoreConfig,
    resolver: Option<Arc<dyn OutboundResolver>>,
    previous_dns: Option<&DnsResolver>,
    logs: &broadcast::Sender<CoreLog>,
) -> Result<Routing> {
    #[cfg(not(feature = "tun"))]
    if config.tun.as_ref().is_some_and(|config| config.enabled) {
        return Err(CoreError::Unsupported(
            "TUN support is not enabled in this build".into(),
        ));
    }
    let max_connections = config.inbound.max_connections.unwrap_or(2048);
    if max_connections > Semaphore::MAX_PERMITS {
        return Err(CoreError::InvalidConfig(
            "inbound connection limit is too large".into(),
        ));
    }
    let mut dns = DnsResolver::from_config_with_interface(
        config.dns.as_ref(),
        config.outbound_interface_index,
    )?;
    if let Some(previous) = previous_dns {
        dns.preserve_state(previous);
    }
    dns.set_logs(logs);
    let dns = Arc::new(dns);
    let (resolver, registry) = match resolver {
        Some(resolver) => (resolver, None),
        None => {
            let registry = registry(
                &config.outbounds,
                config.outbound_interface_index,
                dns.clone(),
            )?;
            (
                registry.clone() as Arc<dyn OutboundResolver>,
                Some(registry),
            )
        }
    };
    dns.attach_outbounds(&resolver);
    Ok(Routing {
        policy: Arc::new(crate::app_lock::AppLockPolicy::compile(
            config.app_lock.clone(),
        )?),
        generation: 0,
        find_process: config.find_process,
        network_interface: config.outbound_interface_index,
        router: Arc::new(Router::with_rule_sets(
            config.mode,
            config.default_proxy.clone(),
            &config.rules,
            &config.rule_sets,
        )?),
        mode: config.mode,
        resolver,
        registry,
        dns,
        geo: Arc::new(GeoMatcher::new()),
        inbound: Arc::new(config.inbound.clone()),
        max_connections,
        dns_config: config.dns.clone(),
        outbounds: config.outbounds.clone().into(),
        tun: config.tun.clone(),
        bindings: Vec::new(),
    })
}

fn endpoints(config: &InboundConfig) -> Result<Vec<(SocketAddr, InboundKind)>> {
    let mut endpoints = Vec::new();
    for (port, kind) in [
        (config.mixed_port, InboundKind::Mixed),
        (config.socks_port, InboundKind::Socks5),
        (config.http_port, InboundKind::Http),
    ] {
        if let Some(port) = port {
            let address = SocketAddr::new(config.listen, port);
            if port != 0 && endpoints.iter().any(|&(other, _)| address == other) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate inbound address {address}"
                )));
            }
            endpoints.push((address, kind));
        }
    }
    // Reserve fixed ports before the OS chooses ephemeral ports.
    endpoints.sort_by_key(|(address, _)| address.port() == 0);
    Ok(endpoints)
}

impl Runtime {
    fn publish_tun(&self, tun: Option<&TunHandle>) {
        self.tun_status
            .store(tun.map(|handle| Arc::new(handle.status_token())));
    }
}

async fn join_worker(runtime: &Runtime, name: &str, task: JoinHandle<()>) {
    if let Err(error) = task.await {
        runtime
            .telemetry
            .log("error", format_args!("[Core] {name} task failed: {error}"));
    }
}

fn validate_auto_routes(tun: Option<&TunConfig>, interface: Option<u32>) -> Result<()> {
    if tun.is_some_and(|t| t.enabled && t.auto_route) && interface.unwrap_or_default() == 0 {
        return Err(CoreError::Tun(
            "Wintun auto_route requires a nonzero physical outbound_interface_index".into(),
        ));
    }
    Ok(())
}

fn rebind_network(runtime: &Runtime, routing: &mut Routing, interface: Option<u32>) -> Result<()> {
    let mut dns = DnsResolver::from_config_with_interface(routing.dns_config.as_ref(), interface)?;
    dns.preserve_fake_ips(&routing.dns);
    dns.set_geo(routing.geo.clone());
    dns.set_logs(&runtime.telemetry.logs);
    let dns = Arc::new(dns);
    if let Some(old_registry) = &routing.registry {
        let new_registry = registry(&routing.outbounds, interface, dns.clone())?;
        for group in old_registry.group_states() {
            if group.kind == "Selector" {
                if let Some(target) = group.now {
                    new_registry.select(&group.name, &target)?;
                }
            }
        }
        // Only retire the previous workers after the replacement is fully usable.
        // Network change is synchronous, so signal cancellation without waiting.
        drop(old_registry.stop_health_checks());
        routing.resolver = new_registry.clone();
        routing.registry = Some(new_registry);
    }
    dns.attach_outbounds(&routing.resolver);
    routing.dns = dns;
    routing.network_interface = interface;
    Ok(())
}

async fn apply_reload(
    runtime: &Arc<Runtime>,
    lifecycle: &mut Lifecycle,
    mut routing: Routing,
    endpoints: Vec<(SocketAddr, InboundKind)>,
    network_generation: u64,
) -> Result<()> {
    let external_tun = lifecycle.external_tun;
    let Lifecycle {
        listeners,
        tun,
        tun_config,
        ..
    } = lifecycle;
    let mut reused = Vec::new();
    let mut prepared = Vec::new();
    let mut overlapping = Vec::new();

    for (requested, kind) in endpoints {
        let existing = listeners.iter().find(|listener| {
            let binding = listener.binding;
            !reused
                .iter()
                .any(|previous: &Binding| previous.actual == binding.actual)
                && if requested.port() == 0 {
                    binding.requested == requested && binding.kind == kind
                } else {
                    binding.actual == requested
                }
        });
        if let Some(listener) = existing {
            reused.push(Binding {
                requested,
                kind,
                ..listener.binding
            });
        } else if listeners
            .iter()
            .any(|listener| overlaps(requested, listener.binding.actual))
        {
            overlapping.push((requested, kind));
        } else {
            prepared.push(bind(requested, kind).await?);
        }
    }

    let mut released = Vec::new();
    let mut index = 0;
    while index < listeners.len() {
        if overlapping
            .iter()
            .any(|&(address, _)| overlaps(address, listeners[index].binding.actual))
        {
            let listener = listeners.swap_remove(index);
            listener.stop.cancel();
            join_worker(runtime, "released listener", listener.task).await;
            released.push(listener.binding);
        } else {
            index += 1;
        }
    }

    for (requested, kind) in overlapping {
        match bind(requested, kind).await {
            Ok(entry) => prepared.push(entry),
            Err(error) => {
                drop(prepared);
                for binding in released {
                    match TcpListener::bind(binding.actual).await {
                        Ok(listener) => {
                            listeners.push(Listener::spawn(runtime.clone(), binding, listener))
                        }
                        Err(_) => runtime.update_routing(|routing| {
                            routing
                                .bindings
                                .retain(|entry| entry.actual != binding.actual);
                        }),
                    }
                }
                return Err(error);
            }
        }
    }

    #[cfg(not(feature = "tun"))]
    let _ = (tun, tun_config);
    #[cfg(feature = "tun")]
    let previous_tun = tun_config.clone();
    #[cfg(feature = "tun")]
    if let Err(error) =
        apply_tun_reload(runtime, tun, tun_config, routing.tun.as_ref(), external_tun).await
    {
        drop(prepared);
        for binding in released {
            match TcpListener::bind(binding.actual).await {
                Ok(listener) => listeners.push(Listener::spawn(runtime.clone(), binding, listener)),
                Err(_) => runtime.update_routing(|routing| {
                    routing
                        .bindings
                        .retain(|entry| entry.actual != binding.actual);
                }),
            }
        }
        return Err(error);
    }

    // Keep network changes serialized through publication, never across an await.
    let mut closing = policy_api::PolicyClosures::default();
    let mut retired_health = Vec::new();
    let commit = (|| -> Result<()> {
        let _writer = runtime
            .routing_update
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = runtime.routing.load();
        if runtime
            .network_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != network_generation
        {
            let interface = current.network_interface;
            validate_auto_routes(routing.tun.as_ref(), interface)?;
            rebind_network(runtime, &mut routing, interface)?;
        }
        routing.bindings.extend(reused.iter().copied());
        routing
            .bindings
            .extend(prepared.iter().map(|&(binding, _)| binding));
        routing.geo = current.geo.clone();
        routing.dns.set_geo(routing.geo.clone());
        closing = runtime.publish_policy(&current, &mut routing, false);
        runtime.routing.store(Arc::new(routing));
        if let Some(registry) = &current.registry {
            retired_health = registry.stop_health_checks();
        }
        Ok(())
    })();
    if let Err(error) = commit {
        drop(prepared);
        for binding in released {
            match TcpListener::bind(binding.actual).await {
                Ok(socket) => listeners.push(Listener::spawn(runtime.clone(), binding, socket)),
                Err(_) => runtime.update_routing(|routing| {
                    routing
                        .bindings
                        .retain(|entry| entry.actual != binding.actual);
                }),
            }
        }
        #[cfg(feature = "tun")]
        if !external_tun && !same_tun_config(tun_config.as_ref(), previous_tun.as_ref()) {
            // Never restart the rejected configuration if restoring the previous one fails.
            if let Some(mut rejected) = tun.take() {
                rejected.stop().await;
            }
            runtime.publish_tun(None);
            *tun_config = previous_tun;
            if let Some(previous) = tun_config.as_ref().filter(|config| config.enabled) {
                let restored = TunHandle::start(previous, &runtime.stop, runtime.tun_services())
                    .await
                    .map_err(|rollback| {
                        CoreError::Tun(format!(
                            "network rebind failed: {error}; TUN rollback failed: {rollback}"
                        ))
                    })?;
                *tun = Some(restored);
                runtime.publish_tun(tun.as_ref());
            }
        }
        return Err(error);
    }
    let mut retired = Vec::new();
    for mut listener in std::mem::take(listeners) {
        if let Some(&binding) = reused
            .iter()
            .find(|entry| entry.actual == listener.binding.actual)
        {
            listener.binding = binding;
            listeners.push(listener);
        } else {
            listener.stop.cancel();
            retired.push(listener.task);
        }
    }
    for (binding, socket) in prepared {
        listeners.push(Listener::spawn(runtime.clone(), binding, socket));
    }
    closing.finish(&runtime.telemetry).await;
    for task in retired_health {
        join_worker(runtime, "retired health check", task).await;
    }
    for task in retired {
        join_worker(runtime, "retired listener", task).await;
    }
    Ok(())
}

#[cfg(feature = "tun")]
async fn apply_tun_reload(
    runtime: &Arc<Runtime>,
    tun: &mut Option<TunHandle>,
    current_config: &mut Option<TunConfig>,
    next_config: Option<&TunConfig>,
    external_tun: bool,
) -> Result<()> {
    if external_tun {
        return Ok(());
    }
    let enabled = next_config.is_some_and(|config| config.enabled);
    if same_tun_config(current_config.as_ref(), next_config)
        && if enabled {
            tun.as_ref().is_some_and(TunHandle::is_running)
        } else {
            tun.is_none()
        }
    {
        return Ok(());
    }

    let previous_config = current_config.clone();
    if let Some(mut active_tun) = tun.take() {
        active_tun.stop().await;
    }
    runtime.publish_tun(None);
    *current_config = next_config.cloned();

    if let Some(config) = next_config.filter(|config| config.enabled) {
        match TunHandle::start(config, &runtime.stop, runtime.tun_services()).await {
            Ok(active_tun) => *tun = Some(active_tun),
            Err(error) => {
                *current_config = previous_config.clone();
                if let Some(previous) = previous_config.as_ref().filter(|config| config.enabled) {
                    match TunHandle::start(previous, &runtime.stop, runtime.tun_services()).await {
                        Ok(restored) => {
                            *tun = Some(restored);
                            runtime.publish_tun(tun.as_ref());
                        }
                        Err(rollback) => {
                            let message =
                                format!("TUN start failed: {error}; rollback failed: {rollback}");
                            runtime
                                .telemetry
                                .log("error", format_args!("[TUN] {message}"));
                            return Err(CoreError::Tun(message));
                        }
                    }
                }
                return Err(error);
            }
        }
    }
    runtime.publish_tun(tun.as_ref());
    Ok(())
}

#[cfg(feature = "tun")]
fn same_tun_config(left: Option<&TunConfig>, right: Option<&TunConfig>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.enabled == right.enabled
                && left.name == right.name
                && left.mtu == right.mtu
                && left.ipv4 == right.ipv4
                && left.ipv6 == right.ipv6
                && left.ipv6_enabled == right.ipv6_enabled
                && left.tcp_buffer_size == right.tcp_buffer_size
                && left.wintun_path == right.wintun_path
                && left.auto_route == right.auto_route
                && left.dns_hijack == right.dns_hijack
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "tun"))]
mod tun_lifecycle_tests {
    use super::*;
    use crate::inbound::tests::{config, MockResolver};
    use crate::tun::{InMemoryTunDevice, TunFuture, TunPacketDevice};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct TouchTrackingTunDevice {
        touches: Arc<AtomicUsize>,
    }

    impl TunPacketDevice for TouchTrackingTunDevice {
        fn recv_packet<'a>(&'a mut self, _buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>> {
            self.touches.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Err(CoreError::Closed) })
        }

        fn send_packet<'a>(&'a mut self, _packet: &'a [u8]) -> TunFuture<'a, Result<()>> {
            self.touches.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Err(CoreError::Closed) })
        }

        fn mtu(&self) -> usize {
            self.touches.fetch_add(1, Ordering::Relaxed);
            1500
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn missing_wintun_library_is_a_tun_failure() {
        let mut cfg = config();
        cfg.tun = Some(TunConfig {
            enabled: true,
            wintun_path: Some(
                std::env::temp_dir()
                    .join(uuid::Uuid::new_v4().to_string())
                    .join("missing.dll")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ..Default::default()
        });
        let error = IceCoreEngine::start(cfg).await.err().unwrap();
        assert!(error.is_tun_error(), "{error}");
        assert!(!CoreError::InvalidConfig("bad rule".into()).is_tun_error());
    }

    #[tokio::test]
    async fn invalid_tun_address_fails_before_publication() {
        let mut cfg = config();
        cfg.tun = Some(TunConfig {
            enabled: true,
            ipv6: Some("invalid".into()),
            ..Default::default()
        });
        let (device, _peer) = InMemoryTunDevice::pair(1500);
        let error = IceCoreEngine::start_with_tun_device(cfg, Box::new(device))
            .await
            .err()
            .unwrap();
        assert!(error.is_tun_error(), "{error}");
    }

    #[tokio::test]
    async fn invalid_auto_route_fails_before_starting_the_tun_device() {
        let mut cfg = config();
        cfg.tun = Some(TunConfig {
            enabled: true,
            auto_route: true,
            ..Default::default()
        });
        cfg.outbound_interface_index = None;
        let touches = Arc::new(AtomicUsize::new(0));
        let device = TouchTrackingTunDevice {
            touches: touches.clone(),
        };

        let error = IceCoreEngine::start_with_resolver_and_tun_device(
            cfg,
            Arc::new(MockResolver),
            Some(Box::new(device)),
        )
        .await
        .err()
        .unwrap();

        assert!(
            matches!(error, CoreError::Tun(message) if message.contains("outbound_interface_index"))
        );
        assert_eq!(touches.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn native_split_routes_require_an_interface() {
        let mut tun = TunConfig {
            enabled: true,
            auto_route: true,
            ..Default::default()
        };
        assert!(validate_auto_routes(Some(&tun), None).is_err());
        assert!(validate_auto_routes(Some(&tun), Some(0)).is_err());
        assert!(validate_auto_routes(Some(&tun), Some(7)).is_ok());
        tun.enabled = false;
        assert!(validate_auto_routes(Some(&tun), None).is_ok());
    }

    #[tokio::test]
    async fn status_survives_lock_contention_and_tracks_device_exit_and_reattach() {
        let (device, peer) = InMemoryTunDevice::pair(1500);
        let mut cfg = config();
        let tun = TunConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.tun = Some(tun.clone());
        let engine = IceCoreEngine::start_with_resolver_and_tun_device(
            cfg,
            Arc::new(MockResolver),
            Some(Box::new(device)),
        )
        .await
        .unwrap();
        let lifecycle = engine.lifecycle.lock().await;
        assert!(engine.is_tun_running());
        drop(peer);
        tokio::time::timeout(Duration::from_secs(3), async {
            while engine.is_tun_running() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(lifecycle);
        let (replacement, _peer) = InMemoryTunDevice::pair(1500);
        engine
            .attach_tun_device(tun, Box::new(replacement))
            .await
            .unwrap();
        assert!(engine.is_tun_running());
        engine.detach_tun().await;
        assert!(!engine.is_tun_running());
        engine.stop().await;
    }

    #[tokio::test]
    async fn stale_reload_uses_the_new_network_interface() {
        let cfg = config();
        let engine = IceCoreEngine::start_with_resolver(cfg.clone(), Arc::new(MockResolver))
            .await
            .unwrap();
        let runtime = &engine.runtime;
        let prepared = compile(
            &cfg,
            Some(Arc::new(MockResolver)),
            None,
            &runtime.telemetry.logs,
        )
        .unwrap();
        engine.on_network_change(Some(17)).unwrap();
        {
            let mut lifecycle = engine.lifecycle.lock().await;
            lifecycle.external_tun = true;
            apply_reload(
                runtime,
                &mut lifecycle,
                prepared,
                endpoints(&cfg.inbound).unwrap(),
                0,
            )
            .await
            .unwrap();
        }
        assert_eq!(runtime.routing.load().network_interface, Some(17));
        engine.stop().await;
    }

    #[tokio::test]
    async fn failed_recovery_reports_both_failures_without_opening_a_device() {
        let engine = IceCoreEngine::start_with_resolver(config(), Arc::new(MockResolver))
            .await
            .unwrap();
        let invalid = TunConfig {
            enabled: true,
            ipv4: Some("invalid".into()),
            ..Default::default()
        };
        let mut previous = Some(invalid.clone());
        let mut missing = None;
        let error = apply_tun_reload(
            &engine.runtime,
            &mut missing,
            &mut previous,
            Some(&invalid),
            false,
        )
        .await
        .unwrap_err();
        assert!(error.is_tun_error());
        assert!(error.to_string().contains("rollback failed"));
        assert!(!engine.is_tun_running());
        engine.stop().await;
    }
}

async fn bind(requested: SocketAddr, kind: InboundKind) -> Result<(Binding, TcpListener)> {
    let listener = TcpListener::bind(requested).await?;
    let actual = listener.local_addr()?;
    Ok((
        Binding {
            requested,
            actual,
            kind,
        },
        listener,
    ))
}

fn overlaps(requested: SocketAddr, actual: SocketAddr) -> bool {
    requested.port() == actual.port()
        && match (requested.ip(), actual.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
            (IpAddr::V6(a), IpAddr::V6(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
            (IpAddr::V6(a), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(a)) => a.is_unspecified(),
        }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{sleep, timeout},
    };

    use super::*;
    use crate::{
        config::{DnsConfig, InboundAuth, OutboundConfig, RuleConfig, RuleKind},
        inbound::tests::{config, connect, connect_tunnel, read_head, MockResolver},
    };

    async fn expect_bytes(client: &mut TcpStream, expected: &[u8]) {
        let mut result = vec![0; expected.len()];
        client.read_exact(&mut result).await.unwrap();
        assert_eq!(result, expected);
    }

    #[tokio::test]
    async fn flush_removes_idle_mappings_without_reloading_or_reusing_leased_addresses() {
        let mut cfg = config();
        cfg.dns = Some(DnsConfig {
            fake_ip: true,
            fake_ip_cidr: Some("198.18.0.0/30".into()),
            fake_ip_v6_cidr: Some("fd10::/127".into()),
            ..Default::default()
        });
        let engine = IceCoreEngine::start(cfg).await.unwrap();
        let routing = engine.runtime.routing.load_full();
        let dns = &routing.dns;
        let v4 = dns.allocate_fake_ip("active.test").unwrap();
        let v6 = dns.allocate_fake_ipv6("active.test").unwrap();
        let idle4 = dns.allocate_fake_ip("idle.test").unwrap();
        let idle6 = dns.allocate_fake_ipv6("idle.test").unwrap();
        let a = dns.lease_fake_ip(v4.into()).unwrap();
        let b = dns.lease_fake_ip(v4.into()).unwrap();
        let c = dns.lease_fake_ip(v6.into()).unwrap();
        let result: crate::FakeIpFlushResult = engine.flush_fake_ip();
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({"removedV4":1, "removedV6":1, "retainedActive":2})
        );
        assert!(Arc::ptr_eq(&routing, &engine.runtime.routing.load_full()));
        assert_eq!(dns.lookup_fake_ip(idle4), None);
        assert_eq!(dns.lookup_fake_ip_addr(idle6.into()), None);
        assert_eq!(dns.lookup_fake_ip(v4).as_deref(), Some("active.test"));
        assert_eq!(
            dns.lookup_fake_ip_addr(v6.into()).as_deref(),
            Some("active.test")
        );
        assert_eq!(dns.allocate_fake_ip("new.test"), Some(idle4));
        assert_eq!(dns.allocate_fake_ipv6("new.test"), Some(idle6));
        drop((a, c));
        assert_eq!(
            engine.flush_fake_ip(),
            FakeIpFlushResult {
                removed_v4: 1,
                removed_v6: 2,
                retained_active: 1,
            }
        );
        drop(b);
        assert_eq!(engine.flush_fake_ip().removed_v4, 1);
        assert_eq!(engine.flush_fake_ip(), FakeIpFlushResult::default());
        engine.stop().await;
    }

    #[tokio::test]
    async fn health_workers_retire_on_reload_rebind_and_stop_even_with_live_snapshots() {
        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let url = format!("http://{}/probe", listener.local_addr().unwrap());
            let mut cfg = config();
            cfg.outbounds = vec![
                OutboundConfig::UrlTest {
                    name: "test".into(),
                    proxies: vec!["DIRECT".into()],
                    url: Some(url.clone()),
                    interval_secs: None,
                    tolerance_ms: None,
                    lazy: false,
                },
                OutboundConfig::Fallback {
                    name: "fallback".into(),
                    proxies: vec!["DIRECT".into()],
                    url: Some(url),
                    interval_secs: None,
                    lazy: false,
                },
            ];
            let engine = IceCoreEngine::start(cfg.clone()).await.unwrap();
            for operation in 0..3 {
                // Hold both probes open and retain the old registry beyond publication.
                let previous = engine.runtime.routing.load_full();
                let mut probes = Vec::new();
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    assert!(read_head(&mut stream).await.starts_with("GET /probe "));
                    probes.push(stream);
                }
                match operation {
                    0 => engine.reload(cfg.clone()).await.unwrap(),
                    1 => engine.on_network_change(None).unwrap(),
                    _ => engine.stop().await,
                }
                // The probe timeout is four seconds. Both must close by cancellation.
                timeout(Duration::from_secs(2), async {
                    for mut stream in probes {
                        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                    }
                })
                .await
                .unwrap();
                drop(previous);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn socks_udp_switch_applies_to_both_listeners_on_reload() {
        timeout(Duration::from_secs(5), async {
            let mut cfg = config();
            cfg.inbound.socks_port = Some(0);
            let mut legacy = serde_json::to_value(&cfg.inbound).unwrap();
            legacy.as_object_mut().unwrap().remove("socks_udp");
            assert!(
                serde_json::from_value::<InboundConfig>(legacy)
                    .unwrap()
                    .socks_udp
            );
            assert!(cfg.inbound.socks_udp);
            let engine = IceCoreEngine::start(cfg.clone()).await.unwrap();
            let ports = engine.bound_ports();
            for enabled in [false, true] {
                cfg.inbound.socks_udp = enabled;
                engine.reload(cfg.clone()).await.unwrap();
                for port in [ports.socks_port.unwrap(), ports.mixed_port.unwrap()] {
                    let mut client = connect(port).await;
                    client
                        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    let mut reply = [0; 12];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply[..4], [5, 0, 5, if enabled { 0 } else { 7 }]);
                }
            }
            engine.stop().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routing_preserves_original_ip_and_checks_cached_dns_addresses() {
        let mut config = config();
        config.mode = RoutingMode::Rule;
        config.inbound.override_destination = true;
        config.dns = Some(DnsConfig {
            fake_ip: true,
            hosts: [("cached.test".into(), "203.0.113.1".parse().unwrap())].into(),
            ..DnsConfig::default()
        });
        config.rules = vec![
            RuleConfig {
                kind: RuleKind::GeoIp,
                value: "TEST".into(),
                target: "ORIGINAL".into(),
            },
            RuleConfig {
                kind: RuleKind::IpCidr,
                value: "203.0.113.0/24".into(),
                target: "CACHED".into(),
            },
        ];
        let mut geo = GeoMatcher::new();
        geo.add_geoip_cidr("test", "192.0.2.0".parse().unwrap(), 24)
            .unwrap();
        let engine = IceCoreEngine::start_with_geo(config, Some(Arc::new(geo)))
            .await
            .unwrap();
        let meta = SessionMeta {
            protocol: None,
            id: "routing-test".into(),
            network: crate::Network::Tcp,
            inbound: InboundKind::Mixed,
            source: "127.0.0.1:1234".parse().unwrap(),
            target: TargetAddr::Ip("192.0.2.3:443".parse().unwrap()),
        };
        let (mut meta, (decision, _, _)) = engine
            .runtime
            .route_async(meta, Some("cached.test".into()), false)
            .await;
        assert_eq!(decision.target, "ORIGINAL");
        assert_eq!(meta.target.domain(), Some("cached.test"));

        meta.target = TargetAddr::Domain("cached.test".into(), 443);
        let (meta, (decision, _, _)) = engine.runtime.route_async(meta, None, false).await;
        assert_eq!(decision.target, "CACHED");
        assert_eq!(meta.target.domain(), Some("cached.test"));
        engine.stop().await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn external_tun_survives_reload_and_can_be_reattached() {
        let mut config = config();
        let engine = IceCoreEngine::start(config.clone()).await.unwrap();
        let tun = TunConfig {
            enabled: true,
            ipv6_enabled: false,
            ..Default::default()
        };
        let (device, mut peer) = crate::tun::InMemoryTunDevice::pair(1500);
        assert!(!engine.is_tun_running());
        engine
            .attach_tun_device(tun.clone(), Box::new(device))
            .await
            .unwrap();
        assert!(engine.is_tun_running());
        config.tun = Some(TunConfig {
            enabled: true,
            mtu: Some(1400),
            ..Default::default()
        });
        engine.reload(config).await.unwrap();
        assert!(engine.is_tun_running());
        engine.detach_tun().await;
        assert!(!engine.is_tun_running());
        assert!(peer.recv_packet().await.is_err());
        let (device, _peer) = crate::tun::InMemoryTunDevice::pair(1500);
        engine
            .attach_tun_device(tun, Box::new(device))
            .await
            .unwrap();
        assert!(engine.is_tun_running());
        engine.stop().await;
        assert!(!engine.is_tun_running());
    }

    #[tokio::test]
    async fn inbound_admission_limit_is_shared_and_permits_return_after_disconnect() {
        timeout(Duration::from_secs(5), async {
            let mut config = config();
            config.inbound.http_port = Some(0);
            config.inbound.max_connections = Some(1);
            let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
                .await
                .unwrap();
            let ports = engine.bound_ports();
            let mut first = connect_tunnel(ports.mixed_port.unwrap(), "first.test:443").await;
            expect_bytes(&mut first, b"PROXY").await;
            let mut rejected = connect(ports.http_port.unwrap()).await;
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(engine.telemetry().drop_metrics().0, 1);
            drop(first);
            while engine.runtime.admission.available_permits() != 1 {
                sleep(Duration::from_millis(1)).await;
            }
            let mut next = connect_tunnel(ports.http_port.unwrap(), "next.test:443").await;
            expect_bytes(&mut next, b"PROXY").await;
            engine.stop().await;
        })
        .await
        .unwrap();
    }

    #[cfg(not(feature = "tun"))]
    #[tokio::test]
    async fn disabled_tun_build_rejects_start_and_leaves_existing_listeners_on_reload() {
        let original = config();
        let mut requested = original.clone();
        requested.tun = Some(TunConfig {
            enabled: true,
            ..TunConfig::default()
        });
        let result =
            IceCoreEngine::start_with_resolver(requested.clone(), Arc::new(MockResolver)).await;
        assert!(
            matches!(result, Err(CoreError::Unsupported(message)) if message == "TUN support is not enabled in this build")
        );

        let engine = IceCoreEngine::start_with_resolver(original, Arc::new(MockResolver))
            .await
            .unwrap();
        let ports = engine.bound_ports();
        let result = engine
            .reload_with_resolver(requested, Arc::new(MockResolver))
            .await;
        assert!(
            matches!(result, Err(CoreError::Unsupported(message)) if message == "TUN support is not enabled in this build")
        );
        assert_eq!(engine.bound_ports(), ports);
        engine.stop().await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn starts_and_stops_an_injected_tun_device_with_the_engine() {
        let mut config = config();
        config.tun = Some(TunConfig {
            enabled: true,
            name: "engine-tun-test".into(),
            mtu: Some(1500),
            ipv4: Some("10.255.255.1/30".into()),
            wintun_path: None,
            auto_route: false,
            dns_hijack: false,
            override_destination: true,
            ..TunConfig::default()
        });
        let (device, _peer) = crate::tun::InMemoryTunDevice::pair(1500);
        let engine = IceCoreEngine::start_with_resolver_and_tun_device(
            config,
            Arc::new(MockResolver),
            Some(Box::new(device)),
        )
        .await
        .unwrap();
        assert!(engine.bound_ports().mixed_port.is_some());
        engine.stop().await;
        assert_eq!(engine.bound_ports(), BoundPorts::default());
        assert!(engine.telemetry().connections_snapshot().is_empty());
    }

    #[tokio::test]
    async fn fake_ip_restores_the_dial_target_and_observes_geo_updates() {
        use crate::{config::DnsConfig, geo::GeoDomainKind};

        timeout(Duration::from_secs(5), async {
            let mut config = config();
            config.dns = Some(DnsConfig {
                fake_ip: true,
                ..DnsConfig::default()
            });
            config.rules = vec![
                RuleConfig {
                    kind: RuleKind::GeoSite,
                    value: "custom".into(),
                    target: "GEO".into(),
                },
                RuleConfig {
                    kind: RuleKind::Domain,
                    value: "example.test".into(),
                    target: "DOMAIN".into(),
                },
                RuleConfig {
                    kind: RuleKind::IpCidr,
                    value: "198.18.0.0/15".into(),
                    target: "IP".into(),
                },
            ];
            let engine = IceCoreEngine::start_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            let port = engine.bound_ports().mixed_port.unwrap();
            let dns = engine.dns();
            let ip = dns.allocate_fake_ip("Example.Test.").unwrap();
            let authority = format!("{ip}:443");
            // The mock opens TCP for IP targets and sends its rule target for domains.
            let mut first = connect_tunnel(port, &authority).await;
            expect_bytes(&mut first, b"DOMAIN").await;

            let mut geo = GeoMatcher::new();
            geo.add_geosite_domain("CUSTOM", GeoDomainKind::Full, "example.test");
            let geo = Arc::new(geo);
            engine.set_geo(geo.clone());
            assert!(Arc::ptr_eq(&engine.geo(), &geo));
            let mut second = connect_tunnel(port, &authority).await;
            expect_bytes(&mut second, b"GEO").await;

            config.dns.as_mut().unwrap().nameservers = vec!["127.0.0.1:5353".into()];
            engine
                .reload_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            assert_eq!(
                engine.dns().lookup_fake_ip(ip).as_deref(),
                Some("example.test")
            );
            assert!(Arc::ptr_eq(&engine.geo(), &geo));
            let mut third = connect_tunnel(port, &authority).await;
            expect_bytes(&mut third, b"GEO").await;

            config.dns.as_mut().unwrap().fake_ip = false;
            engine
                .reload_with_resolver(config, Arc::new(MockResolver))
                .await
                .unwrap();
            assert!(engine.dns().lookup_fake_ip(ip).is_none());
            first.write_all(b"original").await.unwrap();
            expect_bytes(&mut first, b"original").await;
            engine.stop().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn start_and_reload_use_the_configured_outbound_registry() {
        timeout(Duration::from_secs(5), async {
            let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let target = origin.local_addr().unwrap();
            let mut config = config();
            config.dns = Some(DnsConfig {
                fake_ip: true,
                ..DnsConfig::default()
            });
            config.default_proxy = "DIRECT".into();
            let engine = IceCoreEngine::start(config.clone()).await.unwrap();
            let fake = engine.dns().allocate_fake_ip("preserved.test").unwrap();
            let port = engine.bound_ports().mixed_port.unwrap();
            let mut existing = connect_tunnel(port, &target.to_string()).await;
            let (mut accepted, _) = origin.accept().await.unwrap();

            config.outbounds.push(OutboundConfig::Reject {
                name: "DENIED".into(),
            });
            config.default_proxy = "DENIED".into();
            engine.reload(config).await.unwrap();
            assert_eq!(
                engine.dns().lookup_fake_ip(fake).as_deref(),
                Some("preserved.test")
            );
            let mut denied = connect(port).await;
            denied
                .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            assert!(read_head(&mut denied).await.starts_with("HTTP/1.1 403 "));
            accepted.write_all(b"existing").await.unwrap();
            expect_bytes(&mut existing, b"existing").await;
            engine.stop().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn switches_modes_and_cancels_active_connections() {
        timeout(Duration::from_secs(5), async {
            let mut config = config();
            config.rules.extend([
                RuleConfig {
                    kind: RuleKind::ProcessName,
                    value: "never-matches.exe".into(),
                    target: "UNEXPECTED".into(),
                },
                RuleConfig {
                    kind: RuleKind::Domain,
                    value: "example.test".into(),
                    target: "RULE".into(),
                },
            ]);
            let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
                .await
                .unwrap();
            let port = engine.bound_ports().mixed_port.unwrap();

            let mut existing = connect_tunnel(port, "example.test:443").await;
            expect_bytes(&mut existing, b"RULE").await;
            let connection = engine.telemetry().connections_snapshot().pop().unwrap();
            assert_eq!(connection.rule, "DOMAIN");

            for (mode, outbound) in [
                (RoutingMode::Global, "PROXY"),
                (RoutingMode::Direct, "DIRECT"),
                (RoutingMode::Rule, "RULE"),
            ] {
                engine.set_mode(mode);
                let mut client = connect_tunnel(port, "example.test:443").await;
                expect_bytes(&mut client, outbound.as_bytes()).await;
                assert_eq!(engine.bound_ports().mixed_port, Some(port));
            }
            existing.write_all(b"still connected").await.unwrap();
            expect_bytes(&mut existing, b"still connected").await;
            assert!(engine.telemetry().close_connection(&connection.id));
            assert_eq!(existing.read(&mut [0; 1]).await.unwrap(), 0);

            let mut pending = connect(port).await;
            pending
                .write_all(b"CONNECT pending.test:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let id = loop {
                if let Some(entry) = engine
                    .telemetry()
                    .connections_snapshot()
                    .into_iter()
                    .find(|entry| entry.host == "pending.test")
                {
                    break entry.id;
                }
                sleep(Duration::from_millis(1)).await;
            };
            assert!(engine.telemetry().close_connection(&id));
            assert_eq!(pending.read(&mut [0; 1]).await.unwrap(), 0);

            let mut idle = connect(port).await;
            engine.stop().await;
            engine.stop().await;
            assert_eq!(engine.bound_ports(), BoundPorts::default());
            assert!(engine.telemetry().connections_snapshot().is_empty());
            assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err());
            assert!(matches!(idle.read(&mut [0; 1]).await, Ok(0) | Err(_)));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reload_reuses_sockets_preserves_sessions_and_rolls_back_failed_bind() {
        timeout(Duration::from_secs(5), async {
            let mut config = config();
            let engine = IceCoreEngine::start_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            let mixed = engine.bound_ports().mixed_port.unwrap();
            let mut established = connect_tunnel(mixed, "example.test:443").await;
            expect_bytes(&mut established, b"PROXY").await;

            config.default_proxy = "RELOADED".into();
            config.inbound.http_port = Some(0);
            engine
                .reload_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            let ports = engine.bound_ports();
            assert_eq!(ports.mixed_port, Some(mixed));
            let http = ports.http_port.unwrap();
            let mut client = connect_tunnel(http, "example.test:443").await;
            expect_bytes(&mut client, b"RELOADED").await;

            let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut rejected = config.clone();
            rejected.default_proxy = "FAILED".into();
            rejected.inbound.socks_port = Some(occupied.local_addr().unwrap().port());
            assert!(matches!(
                engine
                    .reload_with_resolver(rejected, Arc::new(MockResolver))
                    .await,
                Err(CoreError::Io(_))
            ));
            assert_eq!(engine.bound_ports(), ports);
            let mut client = connect_tunnel(mixed, "example.test:443").await;
            expect_bytes(&mut client, b"RELOADED").await;

            config.inbound.mixed_port = None;
            config.inbound.http_port = Some(mixed);
            engine
                .reload_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            assert_eq!(engine.bound_ports().http_port, Some(mixed));
            assert!(engine.bound_ports().mixed_port.is_none());
            assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, http))
                .await
                .is_err());
            let mut client = connect_tunnel(mixed, "example.test:443").await;
            expect_bytes(&mut client, b"RELOADED").await;
            established.write_all(b"echo").await.unwrap();
            expect_bytes(&mut established, b"echo").await;

            config.inbound.listen = std::net::Ipv4Addr::UNSPECIFIED.into();
            config.inbound.auth = Some(InboundAuth {
                username: "user".into(),
                password: "pass".into(),
            });
            engine
                .reload_with_resolver(config.clone(), Arc::new(MockResolver))
                .await
                .unwrap();
            let mut client = connect(mixed).await;
            client
                .write_all(b"CONNECT example.test:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 407 "));
            established.write_all(b"echo").await.unwrap();
            expect_bytes(&mut established, b"echo").await;
            engine.stop().await;
            assert!(matches!(
                engine
                    .reload_with_resolver(config, Arc::new(MockResolver))
                    .await,
                Err(CoreError::Closed)
            ));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unmapped_fake_ip_recovers_domain_via_sniffing() {
        let mut config = config();
        config.mode = RoutingMode::Global;
        config.inbound.override_destination = false;
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        for addr in [
            TargetAddr::Ip("198.18.99.99:443".parse().unwrap()),
            TargetAddr::Ip("[fc00::99]:443".parse().unwrap()),
        ] {
            assert!(
                engine.runtime.should_sniff(&addr, true),
                "stale FakeIP {addr} must trigger sniffing"
            );
            let meta = SessionMeta {
                protocol: None,
                id: "stale-fake-ip".into(),
                network: crate::types::Network::Tcp,
                inbound: InboundKind::Mixed,
                source: "10.255.255.1:12345".parse().unwrap(),
                target: addr,
            };
            let (meta, (decision, _, _)) = engine
                .runtime
                .route_async(meta, Some("recovered.example.test".into()), true)
                .await;
            assert_eq!(decision.target, "PROXY");
            assert_eq!(
                meta.target,
                TargetAddr::Domain("recovered.example.test".into(), 443)
            );
        }
        engine.stop().await;
    }

    #[tokio::test]
    async fn geoip_and_cidr_rules_resolve_uncached_domains_on_demand_and_skip_early_matches() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        // Local mock UDP DNS server returning 1.2.3.4 for cn-site.test and 8.8.8.8 for foreign.test.
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let query_count = Arc::new(AtomicUsize::new(0));
        let queries = query_count.clone();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, peer)) = dns_sock.recv_from(&mut buf).await {
                if len < 12 {
                    continue;
                }
                queries.fetch_add(1, Ordering::SeqCst);
                let mut pos = 12;
                let mut labels = Vec::new();
                while pos < len && buf[pos] != 0 {
                    let n = buf[pos] as usize;
                    pos += 1;
                    if pos + n > len {
                        break;
                    }
                    labels.push(String::from_utf8_lossy(&buf[pos..pos + n]).to_lowercase());
                    pos += n;
                }
                let qend = (pos + 5).min(len);
                let qtype = if pos + 3 <= len {
                    u16::from_be_bytes([buf[pos + 1], buf[pos + 2]])
                } else {
                    0
                };
                let name = labels.join(".");
                let mut resp = Vec::with_capacity(qend + 16);
                resp.extend_from_slice(&buf[..2]);
                resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
                let ip: Option<[u8; 4]> = if qtype == 1 {
                    match name.as_str() {
                        "cn-site.test" => Some([1, 2, 3, 4]),
                        "cidr-site.test" => Some([203, 0, 113, 9]),
                        "foreign.test" => Some([8, 8, 8, 8]),
                        _ => None,
                    }
                } else {
                    None
                };
                resp.extend_from_slice(&[0x00, if ip.is_some() { 1 } else { 0 }, 0, 0, 0, 0]);
                resp.extend_from_slice(&buf[12..qend]);
                if let Some(ip) = ip {
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                    ]);
                    resp.extend_from_slice(&ip);
                }
                let _ = dns_sock.send_to(&resp, peer).await;
            }
        });

        let mut geo = GeoMatcher::new();
        // GeoIP CN entry: 1.2.3.0/24
        geo.load_geoip_bytes(b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\x01\x02\x03\x00\x10\x18")
            .unwrap();

        let mut config = config();
        config.mode = RoutingMode::Rule;
        config.dns = Some(crate::config::DnsConfig {
            nameservers: vec![dns_addr.to_string()],
            ..crate::config::DnsConfig::default()
        });
        config.rules = vec![
            RuleConfig {
                kind: RuleKind::DomainSuffix,
                value: "early.test".into(),
                target: "EARLY".into(),
            },
            RuleConfig {
                kind: RuleKind::GeoIp,
                value: "cn".into(),
                target: "DIRECT".into(),
            },
            RuleConfig {
                kind: RuleKind::IpCidr,
                value: "203.0.113.0/24".into(),
                target: "CIDR-DIRECT".into(),
            },
            RuleConfig {
                kind: RuleKind::Match,
                value: String::new(),
                target: "PROXY".into(),
            },
        ];
        let engine = IceCoreEngine::start_with_resolver(config, Arc::new(MockResolver))
            .await
            .unwrap();
        engine.set_geo(Arc::new(geo));

        let make_meta = |host: &str| SessionMeta {
            protocol: None,
            id: host.into(),
            network: crate::types::Network::Tcp,
            inbound: InboundKind::Mixed,
            source: "127.0.0.1:50000".parse().unwrap(),
            target: TargetAddr::Domain(host.into(), 443),
        };

        // 1. Rule before GEOIP/IP-CIDR matches with ZERO DNS queries.
        let (_, (decision, _, _)) = engine
            .runtime
            .route_async(make_meta("early.test"), None, false)
            .await;
        assert_eq!(decision.target, "EARLY");
        assert_eq!(query_count.load(Ordering::SeqCst), 0);

        // 2. Uncached CN domain resolves on demand and matches GEOIP -> DIRECT.
        let (_, (decision, _, _)) = engine
            .runtime
            .route_async(make_meta("cn-site.test"), None, false)
            .await;
        assert_eq!(decision.target, "DIRECT");
        assert_eq!(decision.rule, "GEOIP");
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        // 3. Repeated request hits DNS cache without another upstream query.
        let (_, (decision, _, _)) = engine
            .runtime
            .route_async(make_meta("cn-site.test"), None, false)
            .await;
        assert_eq!(decision.target, "DIRECT");
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        // 4. Uncached CIDR domain resolves on demand and matches IP-CIDR -> CIDR-DIRECT.
        let (_, (decision, _, _)) = engine
            .runtime
            .route_async(make_meta("cidr-site.test"), None, false)
            .await;
        assert_eq!(decision.target, "CIDR-DIRECT");
        assert_eq!(decision.rule, "IP-CIDR");

        // 5. Foreign domain resolves to non-CN IP and falls through to MATCH -> PROXY.
        let (_, (decision, _, _)) = engine
            .runtime
            .route_async(make_meta("foreign.test"), None, false)
            .await;
        assert_eq!(decision.target, "PROXY");
        assert_eq!(decision.rule, "MATCH");

        dns_task.abort();
        engine.stop().await;
    }
}

type DelayLog = std::collections::HashMap<String, std::collections::VecDeque<serde_json::Value>>;
static DELAYS: std::sync::OnceLock<std::sync::Mutex<DelayLog>> = std::sync::OnceLock::new();

pub fn record_delay(name: &str, delay: i32) {
    let mut log = DELAYS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if log.len() >= 4096 && !log.contains_key(name) {
        if let Some(key) = log.keys().next().cloned() {
            log.remove(&key);
        }
    }
    let history = log.entry(name.to_owned()).or_default();
    if history.len() == 8 {
        history.pop_front();
    }
    history.push_back(serde_json::json!({"time":chrono::Utc::now(),"delay":delay}));
}
pub fn fill_delay_history(proxies: &mut serde_json::Map<String, serde_json::Value>) {
    let log = DELAYS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (name, proxy) in proxies {
        if let Some(history) = log.get(name) {
            proxy["history"] = serde_json::json!(history);
        }
    }
}

#[test]
fn delay_log_retains_eight() {
    for n in 1..=10 {
        record_delay("history-test", n);
    }
    let mut proxies = serde_json::json!({"history-test":{}});
    fill_delay_history(proxies.as_object_mut().unwrap());
    assert_eq!(proxies["history-test"]["history"][0]["delay"], 3);
}
