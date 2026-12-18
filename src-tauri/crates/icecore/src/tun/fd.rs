use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
};
use tokio::io::unix::AsyncFd;

use super::{TunFuture, TunPacketDevice, TunReader, TunWriter};
use crate::Result;

/// A nonblocking TUN packet device owning a duplicate of the supplied descriptor.
pub struct FdTunDevice {
    fd: Arc<AsyncFd<OwnedFd>>,
    mtu: usize,
}

impl FdTunDevice {
    /// Call from an I/O-enabled Tokio runtime. The caller keeps its descriptor open
    /// during this call. Nonblocking mode is shared with the original descriptor.
    pub fn from_borrowed_fd(fd: RawFd, mtu: usize) -> Result<Self> {
        let duplicate = syscall(|| unsafe { libc::dup(fd) })?;
        // dup returned a new, owned descriptor.
        let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let fd = duplicate.as_raw_fd();
        syscall(|| unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
        let flags = syscall(|| unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        syscall(|| unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        // The OwnedFd stays open and refers to the same descriptor until AsyncFd drops it.
        let fd = unsafe { AsyncFd::register(duplicate) }.map_err(io::Error::from)?;
        Ok(Self {
            fd: Arc::new(fd),
            mtu,
        })
    }
}

fn syscall<T>(mut call: impl FnMut() -> T) -> io::Result<T>
where
    T: PartialOrd + Default,
{
    loop {
        let result = call();
        if result >= T::default() {
            return Ok(result);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

async fn read_packet(fd: &AsyncFd<OwnedFd>, buffer: &mut [u8]) -> Result<usize> {
    loop {
        let mut ready = fd.readable().await?;
        if let Ok(result) = ready.try_io(|fd| {
            syscall(|| unsafe {
                libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
            })
        }) {
            let size = result? as usize;
            if size == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            return Ok(size);
        }
    }
}

async fn write_packet(fd: &AsyncFd<OwnedFd>, mtu: usize, packet: &[u8]) -> Result<()> {
    if packet.len() > mtu {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds the TUN MTU").into(),
        );
    }
    loop {
        let mut ready = fd.writable().await?;
        if let Ok(result) = ready.try_io(|fd| {
            syscall(|| unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) })
        }) {
            if result? as usize != packet.len() {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            return Ok(());
        }
    }
}

impl TunPacketDevice for FdTunDevice {
    fn recv_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>> {
        Box::pin(read_packet(&self.fd, buffer))
    }

    fn send_packet<'a>(&'a mut self, packet: &'a [u8]) -> TunFuture<'a, Result<()>> {
        Box::pin(write_packet(&self.fd, self.mtu, packet))
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn split_io(&mut self) -> Option<(TunReader, TunWriter)> {
        let reader = self.fd.clone();
        let writer = self.fd.clone();
        let mtu = self.mtu;
        Some((
            Box::new(move |buffer| {
                let fd = reader.clone();
                Box::pin(async move { read_packet(&fd, buffer).await })
            }),
            Box::new(move |packet| {
                let fd = writer.clone();
                Box::pin(async move { write_packet(&fd, mtu, packet).await })
            }),
        ))
    }
}
