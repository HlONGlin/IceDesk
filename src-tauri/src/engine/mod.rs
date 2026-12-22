//! Unified multi-engine proxy abstraction layer.
//!
//! IceDesk supports multiple interchangeable proxy data-plane engines under a
//! single typed contract:
//! - [`EngineKind::IceCore`]: built-in pure Rust in-process kernel (default).
//! - [`EngineKind::Mihomo`]: external `mihomo.exe` sidecar for raw Clash YAML
//!   overrides and legacy compatibility.
//!
//! During the incremental architecture migration, [`CoreManager`] and
//! [`RuntimeStatus`] are re-exported here so callers can migrate from
//! `crate::mihomo::process` to `crate::engine` without breaking existing code.

use crate::models::{CoreEngineMode, RoutingMode, SystemProxyMode};

pub use crate::mihomo::process::{CoreManager, RuntimeStatus, ASSETS, CORE};

/// Concrete proxy engine currently executing or selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineKind {
    IceCore,
    Mihomo,
}

impl EngineKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IceCore => "IceCore",
            Self::Mihomo => "Mihomo",
        }
    }

    pub const fn from_mode(mode: CoreEngineMode, native_active: bool) -> Self {
        if native_active {
            Self::IceCore
        } else if matches!(mode, CoreEngineMode::Mihomo) {
            Self::Mihomo
        } else {
            Self::IceCore
        }
    }
}

/// Capabilities exposed by a proxy engine backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineCapabilities {
    pub in_process: bool,
    pub supports_raw_yaml_override: bool,
    pub supports_standalone_app_lock: bool,
    pub supports_targeted_connection_close: bool,
    pub supports_child_process_app_lock: bool,
}

impl EngineKind {
    pub const fn capabilities(self) -> EngineCapabilities {
        match self {
            Self::IceCore => EngineCapabilities {
                in_process: true,
                supports_raw_yaml_override: false,
                supports_standalone_app_lock: true,
                supports_targeted_connection_close: true,
                supports_child_process_app_lock: true,
            },
            Self::Mihomo => EngineCapabilities {
                in_process: false,
                supports_raw_yaml_override: true,
                supports_standalone_app_lock: false,
                supports_targeted_connection_close: false,
                supports_child_process_app_lock: false,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_capabilities_reflect_backend_contract() {
        let ice = EngineKind::IceCore.capabilities();
        assert!(ice.in_process);
        assert!(ice.supports_standalone_app_lock);
        assert!(!ice.supports_raw_yaml_override);

        let mihomo = EngineKind::Mihomo.capabilities();
        assert!(!mihomo.in_process);
        assert!(mihomo.supports_raw_yaml_override);
        assert!(!mihomo.supports_standalone_app_lock);
    }

    #[test]
    fn engine_kind_prefers_active_native_engine() {
        assert_eq!(
            EngineKind::from_mode(CoreEngineMode::Auto, true),
            EngineKind::IceCore
        );
        assert_eq!(
            EngineKind::from_mode(CoreEngineMode::Mihomo, false),
            EngineKind::Mihomo
        );
        assert_eq!(EngineKind::IceCore.as_str(), "IceCore");
        assert_eq!(EngineKind::Mihomo.as_str(), "Mihomo");
    }
}
