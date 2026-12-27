//! Unified three-engine proxy abstraction and complementary bridge contract.
//!
//! IceDesk supports three explicit proxy engine modes under a single control plane:
//! - [`CoreEngineMode::Rust`] (default): built-in pure Rust in-process `IceCore`
//!   kernel with on-demand Mihomo outbound bridge for raw Clash YAML/plugins.
//! - [`CoreEngineMode::Hybrid`]: dual-engine fusion combining `IceCore` L1
//!   inbound/TUN/DNS/App Lock & fast path with an on-demand Mihomo compat pool.
//! - [`CoreEngineMode::Mihomo`]: classic external `mihomo.exe` data plane
//!   paired with an `IceCore` App-Lock guard companion for transparent/standalone
//!   process routing and targeted disconnect.

use crate::models::{CoreEngineMode, RoutingMode, SystemProxyMode};

pub use crate::mihomo::process::{CoreManager, RuntimeStatus, ASSETS, CORE};

/// Concrete proxy engine currently executing or selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineKind {
    IceCore,
    Hybrid,
    Mihomo,
}

impl EngineKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IceCore => "IceCore",
            Self::Hybrid => "Hybrid",
            Self::Mihomo => "Mihomo",
        }
    }

    pub const fn from_mode(mode: CoreEngineMode, native_active: bool) -> Self {
        match mode {
            CoreEngineMode::Rust => Self::IceCore,
            CoreEngineMode::Hybrid => Self::Hybrid,
            CoreEngineMode::Mihomo => {
                if native_active {
                    Self::IceCore
                } else {
                    Self::Mihomo
                }
            }
        }
    }
}

/// Active complementary bridge role connecting Rust IceCore and Mihomo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeRole {
    /// Rust mode on-demand loopback Mihomo sidecar for Raw YAML / unsupported plugins.
    MihomoOutboundBridge,
    /// Hybrid mode managed Mihomo compatibility pool behind IceCore L1 ingress.
    HybridCompatPool,
    /// Mihomo mode lightweight IceCore Wintun guard for transparent/standalone App Lock.
    IceCoreAppLockCompanion,
}

impl BridgeRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MihomoOutboundBridge => "mihomo-outbound-bridge",
            Self::HybridCompatPool => "hybrid-compat-pool",
            Self::IceCoreAppLockCompanion => "icecore-applock-companion",
        }
    }
}

/// Capabilities exposed by a proxy engine mode (including complementary bridges).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineCapabilities {
    pub in_process: bool,
    pub supports_raw_yaml_override: bool,
    pub supports_standalone_app_lock: bool,
    pub supports_targeted_connection_close: bool,
    pub supports_child_process_app_lock: bool,
    pub supports_hybrid_split_path: bool,
}

impl EngineKind {
    pub const fn capabilities(self) -> EngineCapabilities {
        match self {
            Self::IceCore => EngineCapabilities {
                in_process: true,
                supports_raw_yaml_override: true, // via on-demand MihomoOutboundBridge
                supports_standalone_app_lock: true,
                supports_targeted_connection_close: true,
                supports_child_process_app_lock: true,
                supports_hybrid_split_path: false,
            },
            Self::Hybrid => EngineCapabilities {
                in_process: true,
                supports_raw_yaml_override: true, // via managed HybridCompatPool
                supports_standalone_app_lock: true,
                supports_targeted_connection_close: true,
                supports_child_process_app_lock: true,
                supports_hybrid_split_path: true,
            },
            Self::Mihomo => EngineCapabilities {
                in_process: false,
                supports_raw_yaml_override: true,
                supports_standalone_app_lock: true, // via IceCoreAppLockCompanion
                supports_targeted_connection_close: true, // via Rust process-tree targeted close
                supports_child_process_app_lock: true, // via IceCoreAppLockCompanion / tree matcher
                supports_hybrid_split_path: false,
            },
        }
    }
}

/// Snapshot of runtime flags relevant to orchestration decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeSnapshotFlags {
    pub running: bool,
    pub tun_enabled: bool,
    pub system_proxy_mode: SystemProxyMode,
    pub routing_mode: Option<RoutingMode>,
    pub engine: EngineKind,
    pub bridge_active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_engine_modes_provide_full_capability_parity() {
        for kind in [EngineKind::IceCore, EngineKind::Hybrid, EngineKind::Mihomo] {
            let caps = kind.capabilities();
            assert!(caps.supports_raw_yaml_override);
            assert!(caps.supports_standalone_app_lock);
            assert!(caps.supports_targeted_connection_close);
            assert!(caps.supports_child_process_app_lock);
        }
        assert!(EngineKind::Hybrid.capabilities().supports_hybrid_split_path);
        assert!(EngineKind::IceCore.capabilities().in_process);
        assert!(!EngineKind::Mihomo.capabilities().in_process);
    }

    #[test]
    fn engine_kind_and_legacy_serde_aliases_map_cleanly() {
        assert_eq!(CoreEngineMode::default(), CoreEngineMode::Rust);
        assert_eq!(
            serde_json::from_str::<CoreEngineMode>("\"NATIVE\"").unwrap(),
            CoreEngineMode::Rust
        );
        assert_eq!(
            serde_json::from_str::<CoreEngineMode>("\"AUTO\"").unwrap(),
            CoreEngineMode::Hybrid
        );
        assert_eq!(
            serde_json::from_str::<CoreEngineMode>("\"HYBRID\"").unwrap(),
            CoreEngineMode::Hybrid
        );
        assert_eq!(
            serde_json::from_str::<CoreEngineMode>("\"MIHOMO\"").unwrap(),
            CoreEngineMode::Mihomo
        );
        assert_eq!(
            EngineKind::from_mode(CoreEngineMode::Rust, true),
            EngineKind::IceCore
        );
        assert_eq!(
            EngineKind::from_mode(CoreEngineMode::Hybrid, true),
            EngineKind::Hybrid
        );
        assert_eq!(
            EngineKind::from_mode(CoreEngineMode::Mihomo, false),
            EngineKind::Mihomo
        );
    }
}
