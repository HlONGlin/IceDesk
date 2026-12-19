use std::{
    io,
    os::fd::{AsRawFd, RawFd},
    sync::{Arc, RwLock},
};

pub type SocketProtector = Arc<dyn Fn(RawFd) -> io::Result<()> + Send + Sync>;
static PROTECTOR: RwLock<Option<SocketProtector>> = RwLock::new(None);

/// Installs or clears the callback used for new Android outbound sockets.
pub fn set_socket_protector(protector: Option<SocketProtector>) {
    *PROTECTOR.write().unwrap_or_else(|e|e.into_inner()) = protector;
}

pub(crate) fn protect(socket: &impl AsRawFd) -> io::Result<()> {
    let protector = PROTECTOR.read().unwrap_or_else(|e|e.into_inner()).clone();
    match protector {
        Some(protector) => protector(socket.as_raw_fd()),
        None => Ok(()),
    }
}
