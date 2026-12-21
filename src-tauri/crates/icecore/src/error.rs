use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("unsupported protocol or cipher: {0}")]
    Unsupported(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("authentication failed")]
    AuthFailed,
    #[error("tls error: {0}")]
    Tls(String),
    #[error("outbound not found: {0}")]
    OutboundNotFound(String),
    #[error("connection rejected by rule")]
    Rejected,
    #[error("connection closed")]
    Closed,
    #[error("tun error: {0}")]
    Tun(String),
}

impl CoreError {
    pub fn is_tun_error(&self) -> bool {
        matches!(self, Self::Tun(_))
    }
}
