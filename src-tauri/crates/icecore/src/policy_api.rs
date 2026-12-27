use super::{IceCoreEngine, Routing, Runtime};
use crate::{app_lock::AppLockPolicy, AppLockConfig, CoreError, Result};
use serde::{Deserialize, Serialize};
use std::sync::{atomic::Ordering::Relaxed, Arc};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionFilter {
    All,
    ProcessId(u32),
    ProcessPath(String),
    AppLockId(String),
    OlderPolicy(u64),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseConnectionsResult {
    pub matched: usize,
    pub cancelled: usize,
    pub remaining: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockUpdateResult {
    pub policy_generation: u64,
    pub closed: CloseConnectionsResult,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockDiagnostics {
    pub policy_generation: u64,
    pub enabled: bool,
    pub active_rule_count: usize,
    pub tun_running: bool,
    pub lookup_found: u64,
    pub lookup_not_found: u64,
    pub lookup_access_denied: u64,
    pub lookup_ambiguous: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub locked_proxy_hits: u64,
    pub locked_direct_hits: u64,
    pub locked_proxy_blocked: u64,
}

type Closing = (usize, Vec<String>);
#[derive(Default)]
pub(super) struct PolicyClosures {
    immediate: Closing,
    inherited: Option<tokio::task::JoinHandle<Closing>>,
}

impl PolicyClosures {
    pub(super) async fn finish(mut self, telemetry: &crate::Telemetry) -> Closing {
        if let Some(task) = self.inherited {
            match task.await {
                Ok((count, ids)) => {
                    self.immediate.0 += count;
                    self.immediate.1.extend(ids);
                }
                Err(error) => telemetry.log(
                    "error",
                    format_args!("[AppLock] parent lookup failed: {error}"),
                ),
            }
        }
        self.immediate
    }
}

impl Runtime {
    // Caller holds routing_update. A stale registration is cancelled even if
    // it arrives after the old connections were collected.
    pub(super) fn publish_policy(
        &self,
        old: &Routing,
        next: &mut Routing,
        explicit: bool,
    ) -> PolicyClosures {
        next.generation = old.generation;
        // An adapter may reuse the same outbound name for a different node.
        // Compare compiled dependency graphs once per target, outside the
        // telemetry lock. Unrelated outbounds do not invalidate locked flows.
        let changed_targets: std::collections::HashSet<&str> = next
            .policy
            .config
            .rules
            .iter()
            .filter_map(|rule| match &rule.action {
                crate::AppLockAction::ProxyOnly { outbound } => Some(outbound.as_str()),
                crate::AppLockAction::DirectOnly | crate::AppLockAction::Block => None,
            })
            .chain(std::iter::once("PROXY"))
            .filter(|name| {
                let definition = |routing: &Routing| {
                    routing
                        .registry
                        .as_ref()
                        .map(|registry| (registry.proxy_only(name), registry.fingerprint(name)))
                };
                definition(old) != definition(next)
            })
            .collect();
        if !explicit && old.policy == next.policy && changed_targets.is_empty() {
            return Default::default();
        }
        next.generation = old.generation.wrapping_add(1);
        #[cfg(windows)]
        let mut pending = std::collections::HashMap::new();
        let immediate = self.telemetry.invalidate(Some(next.generation), |s, i| {
            if !next.policy.config.close_connections {
                return false;
            }
            let selected = next.policy.select(i);
            #[cfg(windows)]
            if next.policy.needs_ancestors && selected.is_none() && s.app_lock_id.is_none() {
                if let Some(owner) = i.filter(|owner| owner.ancestors.is_empty()) {
                    pending
                        .entry((owner.pid, owner.created))
                        .or_insert_with(|| owner.clone());
                }
            }
            s.app_lock_id.as_deref() != selected.map(|r| r.id.as_str())
                || old.policy.changed(&next.policy, i)
                || selected.is_some_and(|r| match &r.action {
                    crate::AppLockAction::ProxyOnly { outbound } => {
                        s.outbound != *outbound
                            || changed_targets.contains(outbound.as_str())
                            || !next
                                .registry
                                .as_ref()
                                .is_some_and(|r| r.proxy_only(outbound))
                    }
                    crate::AppLockAction::DirectOnly => s.outbound != "DIRECT",
                    crate::AppLockAction::Block => true,
                })
        });
        // Recheck pre-existing flows once per process instance, outside the
        // telemetry lock. A later registration cannot be part of this batch.
        #[cfg(windows)]
        let inherited = (!pending.is_empty()).then(|| {
            let generation = next.generation;
            let policy = next.policy.clone();
            let telemetry = self.telemetry.clone();
            tokio::task::spawn_blocking(move || {
                let affected = pending
                    .into_iter()
                    .filter_map(|(key, mut owner)| {
                        owner.ancestors = crate::process::live_ancestors(owner.pid, owner.created);
                        policy.select(Some(&owner)).map(|_| key)
                    })
                    .collect::<std::collections::HashSet<_>>();
                if affected.is_empty() {
                    return Closing::default();
                }
                telemetry.invalidate(None, |s, i| {
                    telemetry.policy_generation() == generation
                        && s.policy_generation < generation
                        && s.app_lock_id.is_none()
                        && i.is_some_and(|owner| {
                            owner.ancestors.is_empty()
                                && affected.contains(&(owner.pid, owner.created))
                        })
                })
            })
        });
        #[cfg(not(windows))]
        let inherited = None;
        PolicyClosures {
            immediate,
            inherited,
        }
    }
}

impl IceCoreEngine {
    pub async fn update_app_locks(
        &self,
        config: Option<AppLockConfig>,
    ) -> Result<AppLockUpdateResult> {
        let policy = Arc::new(AppLockPolicy::compile(config)?);
        let lifecycle = self.lifecycle.lock().await;
        let (policy_generation, closing) = {
            let _writer = self
                .runtime
                .routing_update
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.runtime.stop.is_cancelled() {
                return Err(CoreError::Closed);
            }
            let old = self.runtime.routing.load_full();
            let mut next = (*old).clone();
            next.policy = policy;
            let closing = self.runtime.publish_policy(&old, &mut next, true);
            let generation = next.generation;
            self.runtime.routing.store(Arc::new(next));
            (generation, closing)
        };
        let closing = closing.finish(&self.runtime.telemetry).await;
        drop(lifecycle);
        Ok(AppLockUpdateResult {
            policy_generation,
            closed: self.runtime.telemetry.wait_closed(closing).await,
        })
    }
    pub async fn close_connections(&self, filter: ConnectionFilter) -> CloseConnectionsResult {
        use crate::process::normalize_path;
        let closing = self
            .runtime
            .telemetry
            .invalidate(None, |s, i| match &filter {
                ConnectionFilter::All => true,
                ConnectionFilter::ProcessId(pid) => i.is_some_and(|i| i.pid == *pid),
                ConnectionFilter::ProcessPath(path) => {
                    i.is_some_and(|i| normalize_path(&i.path) == normalize_path(path))
                }
                ConnectionFilter::AppLockId(id) => s.app_lock_id.as_ref() == Some(id),
                ConnectionFilter::OlderPolicy(n) => s.policy_generation < *n,
            });
        self.runtime.telemetry.wait_closed(closing).await
    }
    pub fn set_find_process(&self, enabled: bool) {
        self.runtime
            .update_routing(|routing| routing.find_process = enabled);
    }

    pub fn app_lock_diagnostics(&self) -> AppLockDiagnostics {
        let routing = self.runtime.routing.load();
        let s = &self.runtime.telemetry.stats;
        AppLockDiagnostics {
            policy_generation: routing.generation,
            enabled: routing.policy.config.enabled,
            active_rule_count: routing.policy.config.rules.len(),
            tun_running: self.is_tun_running(),
            lookup_found: s.found.load(Relaxed),
            lookup_not_found: s.missing.load(Relaxed),
            lookup_access_denied: s.denied.load(Relaxed),
            lookup_ambiguous: s.ambiguous.load(Relaxed),
            cache_hits: s.hits.load(Relaxed),
            cache_misses: s.misses.load(Relaxed),
            locked_proxy_hits: s.proxy.load(Relaxed),
            locked_direct_hits: s.direct.load(Relaxed),
            locked_proxy_blocked: s.blocked.load(Relaxed),
        }
    }
}
