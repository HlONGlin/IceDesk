use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("NeedElevation")]
    NeedElevation,
    #[error("IceCore TUN: {0}")]
    NativeTun(String),
    #[error("IceCore: {0}")]
    NativeConfig(String),
    #[error("TunApplyFailed")]
    TunApplyFailed,
    #[error("TunStartupTimeout")]
    TunStartupTimeout,
    #[cfg(windows)]
    #[error("AutostartCancelled")]
    AutostartCancelled,
    #[cfg(windows)]
    #[error("AutostartAccountMismatch")]
    AutostartAccountMismatch,
    #[cfg(windows)]
    #[error("AutostartFailed")]
    AutostartFailed,
    #[error("An architecture-matched Wintun DLL is required")]
    WintunMissing,
    #[error("This operation is unavailable on your platform")]
    Unsupported,
    #[error("The operation was cancelled")]
    Cancelled,
    #[error("A task is already running")]
    Busy,
    #[error("The network request failed")]
    Network,
    #[error("The operation could not be applied to Windows")]
    Platform,
    #[error("{0}")]
    Mapping(&'static str),
    #[error("No Mihomo executable was found")]
    CoreMissing,
    #[error("Mihomo is stopped or its controller is unavailable")]
    CoreUnavailable,
    #[error("Mihomo rejected the generated configuration")]
    CoreConfigRejected,
    #[error("Mihomo did not start successfully")]
    CoreStartFailed,
    #[error("Local proxy port {0} is unavailable. Choose another port in Preferences.")]
    ProxyPortUnavailable(u16),
    #[error("No active server has been selected")]
    NoActiveServer,
    #[error("Import exceeds the permitted size")]
    TooLarge,
    #[error("Invalid share link or unsupported scheme")]
    InvalidLink,
    #[error("Invalid Clash YAML or excessive YAML nesting or aliases")]
    InvalidYaml,
    #[error("No supported nodes were found")]
    NoNodes,
    #[error("Invalid data or unsupported backup format")]
    InvalidData,
    #[error("An object with that identifier was not found")]
    NotFound,
    #[error("Local database operation failed")]
    Database(#[from] rusqlite::Error),
    #[error("Local file operation failed")]
    Io(#[from] std::io::Error),
    #[error("Invalid JSON data")]
    Json(#[from] serde_json::Error),
}

impl Error {
    pub fn is_tun_setup_failure(&self) -> bool {
        matches!(
            self,
            Self::NeedElevation
                | Self::NativeTun(_)
                | Self::WintunMissing
                | Self::TunApplyFailed
                | Self::TunStartupTimeout
        )
    }
}

impl Serialize for Error {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
