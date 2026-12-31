use crate::{
    process::{in_dir, normalize_path, Identity},
    AppLockAction, AppLockConfig, AppLockRule, AppMatcher, BoxFuture, BoxedStream, BoxedUdpSocket,
    CoreError, Outbound, Result, RouteDecision, TargetAddr,
};
use std::{
    collections::HashSet,
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(crate) struct Stats {
    pub found: AtomicU64,
    pub missing: AtomicU64,
    pub denied: AtomicU64,
    pub ambiguous: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub proxy: AtomicU64,
    pub direct: AtomicU64,
    pub blocked: AtomicU64,
}

#[derive(Default)]
pub(crate) struct Context {
    pub identity: Option<Identity>,
    pub visible: bool,
    pub generation: u64,
    pub lock_id: Option<String>,
    pub cancellation: CancellationToken,
    pub _lease: Option<Arc<dyn Send + Sync>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AppLockPolicy {
    pub config: AppLockConfig,
    pub needs_ancestors: bool,
}

impl AppLockPolicy {
    pub fn compile(config: Option<AppLockConfig>) -> Result<Self> {
        let mut config = config.unwrap_or_else(|| AppLockConfig {
            close_connections: true,
            ..Default::default()
        });
        let mut ids = HashSet::new();
        if !config.enabled {
            config.rules.clear();
        }
        config.rules.retain(|r| r.enabled);
        for rule in &mut config.rules {
            let value = match &mut rule.matcher {
                AppMatcher::ProcessPath(s) | AppMatcher::ProcessDir(s) => {
                    *s = normalize_path(s);
                    s
                }
                AppMatcher::ProcessName(s) => {
                    *s = s.to_lowercase();
                    s
                }
            };
            if rule.id.trim().is_empty()
                || !ids.insert(rule.id.clone())
                || value.trim().is_empty()
                || value.contains('\0')
                || matches!(&rule.action,AppLockAction::ProxyOnly{outbound} if outbound.trim().is_empty())
            {
                return Err(CoreError::InvalidConfig(
                    "invalid or duplicate app lock rule".into(),
                ));
            }
        }
        // Disabled policies and rules were removed above. Compute once per publication.
        let needs_ancestors = config.rules.iter().any(|r| r.include_children);
        Ok(Self {
            config,
            needs_ancestors,
        })
    }
    pub fn strict(&self) -> bool {
        self.config.enabled && self.config.strict_unknown_process
    }
    pub fn bypass_lan(&self) -> bool {
        self.config.enabled && self.config.bypass_lan
    }
    pub fn select(&self, identity: Option<&Identity>) -> Option<&AppLockRule> {
        if self.config.rules.is_empty() {
            return None;
        }
        let identity = identity?;
        std::iter::once(&identity.path)
            .chain(identity.ancestors.iter().take(8))
            .enumerate()
            .find_map(|(depth, path)| {
                let path = normalize_path(path);
                let name = path.rsplit(['\\', '/']).next()?;
                self.config
                    .rules
                    .iter()
                    .enumerate()
                    .filter(|(_, rule)| depth == 0 || rule.include_children)
                    .filter_map(|(i, rule)| {
                        let rank = match &rule.matcher {
                            AppMatcher::ProcessPath(p) if p == &path => (3, 0),
                            AppMatcher::ProcessDir(p) if in_dir(&path, p) => (2, p.len()),
                            AppMatcher::ProcessName(n) if n == name => (1, 0),
                            _ => return None,
                        };
                        Some((rank, std::cmp::Reverse(i), rule))
                    })
                    .max_by_key(|(rank, i, _)| (*rank, *i))
                    .map(|(_, _, r)| r)
            })
    }
    pub fn changed(&self, next: &Self, identity: Option<&Identity>) -> bool {
        if identity.is_none() {
            return self.strict() != next.strict()
                || ((self.strict() || next.strict()) && self.bypass_lan() != next.bypass_lan());
        }
        let prev_rule = self.select(identity);
        let next_rule = next.select(identity);
        let key = |r: &AppLockRule| (r.id.clone(), r.action.clone());
        if prev_rule.map(key) != next_rule.map(key) {
            return true;
        }
        (prev_rule.is_some() || next_rule.is_some()) && self.bypass_lan() != next.bypass_lan()
    }
    pub fn decide(
        &self,
        unknown: bool,
        matched: Option<&AppLockRule>,
        stats: &Stats,
    ) -> Option<RouteDecision> {
        if self.strict() && unknown {
            // No proxy rule matched, so Dial will not count this rejection again.
            stats.blocked.fetch_add(1, Relaxed);
            return Some(reject("UNKNOWN-PROCESS"));
        }
        let rule = matched?;
        let target = match &rule.action {
            AppLockAction::DirectOnly => {
                stats.direct.fetch_add(1, Relaxed);
                "DIRECT".to_string()
            }
            AppLockAction::ProxyOnly { outbound } => {
                stats.proxy.fetch_add(1, Relaxed);
                outbound.clone()
            }
            AppLockAction::Block => {
                stats.blocked.fetch_add(1, Relaxed);
                return Some(RouteDecision {
                    target: "REJECT".into(),
                    rule: "APP-LOCK-BLOCKED".into(),
                    payload: rule.id.clone(),
                });
            }
        };
        Some(RouteDecision {
            target,
            rule: "APP-LOCK".into(),
            payload: rule.id.clone(),
        })
    }
}

pub(crate) fn reject(reason: &str) -> RouteDecision {
    RouteDecision {
        target: "REJECT".into(),
        rule: "APP-LOCK-BLOCKED".into(),
        payload: reason.into(),
    }
}

pub(crate) fn lan_bypass() -> RouteDecision {
    RouteDecision {
        target: "DIRECT".into(),
        rule: "APP-LOCK-LAN-BYPASS".into(),
        payload: String::new(),
    }
}

/// Returns `true` when `ip` is a loopback, private (RFC1918 / ULA), CGNAT
/// (RFC6598 / Tailscale / ZeroTier), link-local, or unspecified address.
pub(crate) fn is_lan_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            let cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || cgnat
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
        }
    }
}

/// Returns `true` for reserved local hostnames and suffixes that should always
/// bypass App Lock when LAN bypass is enabled.
pub(crate) fn is_local_domain(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".lan")
        || host.ends_with(".local")
        || host.ends_with(".home.arpa")
}

pub(crate) const BUDGET: Duration = Duration::from_secs(20);
pub(crate) struct Dial {
    pub outbound: Option<Arc<dyn Outbound>>,
    pub deadline: Instant,
    pub token: CancellationToken,
    pub generation: u64,
    pub current: Arc<AtomicU64>,
    pub locked_proxy: Option<Arc<Stats>>,
}
impl Dial {
    async fn run<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        if self.current.load(std::sync::atomic::Ordering::Acquire) != self.generation {
            return Err(CoreError::Closed);
        }
        let result = if Instant::now() >= self.deadline {
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
        } else {
            tokio::select! {
            biased;
            _=self.token.cancelled()=>return Err(CoreError::Closed),
            result=timeout_at(self.deadline,f)=>result.unwrap_or_else(|_|Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())),
            }
        };
        if result.is_err() {
            if let Some(stats) = &self.locked_proxy {
                stats.blocked.fetch_add(1, Relaxed);
            }
        }
        result
    }
}
impl Outbound for Dial {
    fn name(&self) -> &str {
        self.outbound.as_ref().map_or("REJECT", |o| o.name())
    }
    fn kind(&self) -> &'static str {
        self.outbound.as_ref().map_or("REJECT", |o| o.kind())
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(self.run(async move {
            self.outbound
                .as_ref()
                .ok_or(CoreError::Rejected)?
                .dial_tcp(target)
                .await
        }))
    }
    fn dial_udp(&self) -> BoxFuture<'_, Result<BoxedUdpSocket>> {
        Box::pin(async move {
            let inner = self
                .run(async move {
                    self.outbound
                        .as_ref()
                        .ok_or(CoreError::Rejected)?
                        .dial_udp()
                        .await
                })
                .await?;
            Ok(Box::new(BudgetUdp {
                inner,
                deadline: self.deadline,
                opened: Default::default(),
                stats: self.locked_proxy.clone(),
            }) as BoxedUdpSocket)
        })
    }
}

// Some groups open their actual UDP transport lazily in send_to. Charge
// that first send to the original deadline, never to the session lifetime.
struct BudgetUdp {
    inner: BoxedUdpSocket,
    deadline: Instant,
    opened: std::sync::atomic::AtomicBool,
    stats: Option<Arc<Stats>>,
}
impl crate::UdpPacketSocket for BudgetUdp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let deadline = if self.opened.load(Relaxed) {
                Instant::now() + BUDGET
            } else {
                self.deadline
            };
            let result = if Instant::now() >= deadline {
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
            } else {
                timeout_at(deadline, self.inner.send_to(payload, target))
                    .await
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
                    })
            };
            if result.is_ok() {
                self.opened.store(true, Relaxed)
            } else if let Some(stats) = &self.stats {
                stats.blocked.fetch_add(1, Relaxed);
            }
            result
        })
    }
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, TargetAddr)>> {
        self.inner.recv_from(buf)
    }
}
