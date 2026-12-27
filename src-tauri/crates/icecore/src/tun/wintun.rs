use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr,
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

use libloading::Library;
use sha2::{Digest, Sha256};
use tokio::{
    sync::{oneshot, Mutex},
    time::sleep,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0},
    System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE},
};

use crate::{
    config::TunConfig,
    error::{CoreError, Result},
};

use super::{stack, TunFuture, TunPacketDevice};

mod routes;
use routes::AutoRoutes;

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;
type CreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> AdapterHandle;
type StartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type GetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> HANDLE;
type ReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type ReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
type AllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(SessionHandle, *const u8);
type EndSession = unsafe extern "system" fn(SessionHandle);
type CloseAdapter = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuid = unsafe extern "system" fn(AdapterHandle, *mut u64);
const ERROR_NO_MORE_ITEMS: i32 = 259;
const ERROR_BUFFER_OVERFLOW: i32 = 111;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

pub(super) struct WintunDevice(Arc<WintunSession>);

struct WintunSession {
    _library: Library,
    adapter: usize,
    session: usize,
    receive_packet: ReceivePacket,
    release_receive_packet: ReleaseReceivePacket,
    allocate_send_packet: AllocateSendPacket,
    send_packet: SendPacket,
    end_session: EndSession,
    close_adapter: CloseAdapter,
    read_wait: Option<ReadWait>,
    mtu: usize,
    routes: Option<AutoRoutes>,
}

impl WintunDevice {
    pub(super) async fn open(config: &TunConfig, telemetry: &crate::Telemetry) -> Result<Self> {
        let path = config
            .wintun_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .unwrap_or("wintun.dll");
        WintunSession::open_library(Path::new(path), config, telemetry)
            .await
            .map(|session| Self(Arc::new(session)))
            .map_err(wintun_setup_error)
    }
}

fn wintun_setup_error(error: CoreError) -> CoreError {
    let stage = match &error {
        CoreError::Io(e)
            if e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1314) =>
        {
            "Wintun permission denied"
        }
        CoreError::Tun(_) => return error,
        _ => "Wintun initialization failed",
    };
    CoreError::Tun(format!("{stage}: {error}"))
}

impl WintunSession {
    async fn open_library(
        path: &Path,
        config: &TunConfig,
        telemetry: &crate::Telemetry,
    ) -> Result<Self> {
        let address = stack::parse_ipv4_config(config.ipv4.as_deref())?;
        let ipv6 = config
            .ipv6_enabled
            .then(|| stack::parse_ipv6_config(config.ipv6.as_deref()))
            .transpose()?;
        if config.mtu.is_some_and(|mtu| mtu < 1280) {
            return Err(CoreError::InvalidConfig(
                "Wintun requires an MTU of at least 1280".into(),
            ));
        }
        // Windows may still be retiring the previous adapter after CloseAdapter.
        let mut delays = [100, 250, 500].into_iter();
        let (mut device, luid) = loop {
            match Self::create(path, config) {
                Err(CoreError::Io(error))
                    if matches!(error.raw_os_error(), Some(183 | 1072 | 32)) =>
                {
                    let Some(delay) = delays.next() else {
                        return Err(CoreError::Io(error));
                    };
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                result => break result?,
            }
        };
        if let Some(luid) = luid {
            device.routes = Some(
                AutoRoutes::install(
                    luid,
                    address,
                    ipv6,
                    config.dns_hijack,
                    telemetry.logs.clone(),
                )
                .await?,
            );
        }
        Ok(device)
    }

    fn create(path: &Path, config: &TunConfig) -> Result<(Self, Option<u64>)> {
        let library = unsafe { Library::new(path) }.map_err(|error| {
            CoreError::Tun(format!(
                "Wintun library unavailable: {}: {error}",
                path.display()
            ))
        })?;
        let create_adapter = *unsafe { library.get::<CreateAdapter>(b"WintunCreateAdapter\0") }
            .map_err(load_error)?;
        let start_session =
            *unsafe { library.get::<StartSession>(b"WintunStartSession\0") }.map_err(load_error)?;
        let receive_packet = *unsafe { library.get::<ReceivePacket>(b"WintunReceivePacket\0") }
            .map_err(load_error)?;
        let release_receive_packet =
            *unsafe { library.get::<ReleaseReceivePacket>(b"WintunReleaseReceivePacket\0") }
                .map_err(load_error)?;
        let allocate_send_packet =
            *unsafe { library.get::<AllocateSendPacket>(b"WintunAllocateSendPacket\0") }
                .map_err(load_error)?;
        let send_packet =
            *unsafe { library.get::<SendPacket>(b"WintunSendPacket\0") }.map_err(load_error)?;
        let end_session =
            *unsafe { library.get::<EndSession>(b"WintunEndSession\0") }.map_err(load_error)?;
        let close_adapter =
            *unsafe { library.get::<CloseAdapter>(b"WintunCloseAdapter\0") }.map_err(load_error)?;
        let get_read_wait_event =
            unsafe { library.get::<GetReadWaitEvent>(b"WintunGetReadWaitEvent\0") }
                .ok()
                .map(|symbol| *symbol);

        let get_luid = config
            .auto_route
            .then(|| {
                unsafe { library.get::<GetAdapterLuid>(b"WintunGetAdapterLUID\0") }
                    .map(|symbol| *symbol)
                    .map_err(load_error)
            })
            .transpose()?;

        let canonical_name = if config.name.trim().is_empty() {
            "IceDesk"
        } else {
            config.name.trim()
        };
        let adapter_name = wide_string(canonical_name);
        let tunnel_type = wide_string("IceDesk");
        let guid = deterministic_adapter_guid(canonical_name);
        let adapter = unsafe { create_adapter(adapter_name.as_ptr(), tunnel_type.as_ptr(), &guid) };
        if adapter.is_null() {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }

        const SESSION_CAPACITY: u32 = 0x4_00000;
        let session = unsafe { start_session(adapter, SESSION_CAPACITY) };
        if session.is_null() {
            let error = io::Error::last_os_error();
            unsafe { close_adapter(adapter) };
            return Err(CoreError::Io(error));
        }

        let luid = get_luid.map(|get_luid| {
            let mut luid = 0;
            unsafe { get_luid(adapter, &mut luid) };
            luid
        });
        let mut device = Self {
            _library: library,
            adapter: adapter as usize,
            session: session as usize,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
            end_session,
            close_adapter,
            read_wait: None,
            mtu: config.mtu.map(usize::from).unwrap_or(1500),
            routes: None,
        };
        if let Some(get_read_wait_event) = get_read_wait_event {
            let read_event = unsafe { get_read_wait_event(session) };
            if !read_event.is_null() {
                device.read_wait = Some(ReadWait::new(read_event)?);
            }
        }
        Ok((device, luid))
    }
}

impl WintunSession {
    fn recv_packet<'a>(&'a self, buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>> {
        Box::pin(async move {
            let mut fallback_delay = Duration::from_millis(1);
            loop {
                let mut packet_size = 0u32;
                let packet = unsafe {
                    (self.receive_packet)(self.session as SessionHandle, &mut packet_size)
                };
                if !packet.is_null() {
                    let size = packet_size as usize;
                    let result = if size <= buffer.len() {
                        unsafe { ptr::copy_nonoverlapping(packet, buffer.as_mut_ptr(), size) };
                        Ok(size)
                    } else {
                        Err(CoreError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Wintun packet exceeds the receive buffer",
                        )))
                    };
                    unsafe { (self.release_receive_packet)(self.session as SessionHandle, packet) };
                    return result;
                }
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_NO_MORE_ITEMS) {
                    return Err(CoreError::Io(error));
                }
                if let Some(read_wait) = &self.read_wait {
                    read_wait.wait().await?;
                } else {
                    sleep(fallback_delay).await;
                    fallback_delay = next_poll_backoff(fallback_delay);
                }
            }
        })
    }

    fn send_packet<'a>(&'a self, packet: &'a [u8]) -> TunFuture<'a, Result<()>> {
        Box::pin(async move {
            if packet.len() > self.mtu || packet.len() > u32::MAX as usize {
                return Err(CoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "packet exceeds the Wintun MTU",
                )));
            }
            let session = self.session;
            let destination = loop {
                let destination = unsafe {
                    (self.allocate_send_packet)(session as SessionHandle, packet.len() as u32)
                };
                if !destination.is_null() {
                    break destination;
                }
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_BUFFER_OVERFLOW) {
                    return Err(CoreError::Io(error));
                }
                sleep(Duration::from_millis(1)).await;
            };
            unsafe {
                ptr::copy_nonoverlapping(packet.as_ptr(), destination, packet.len());
                (self.send_packet)(session as SessionHandle, destination);
            }
            Ok(())
        })
    }
}

impl TunPacketDevice for WintunDevice {
    fn recv_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> TunFuture<'a, Result<usize>> {
        self.0.recv_packet(buffer)
    }

    fn send_packet<'a>(&'a mut self, packet: &'a [u8]) -> TunFuture<'a, Result<()>> {
        self.0.send_packet(packet)
    }

    fn split_io(&mut self) -> Option<(super::TunReader, super::TunWriter)> {
        let reader = self.0.clone();
        let writer = reader.clone();
        Some((
            Box::new(move |buffer| {
                let reader = reader.clone();
                Box::pin(async move { reader.recv_packet(buffer).await })
            }),
            Box::new(move |packet| {
                let writer = writer.clone();
                Box::pin(async move { writer.send_packet(packet).await })
            }),
        ))
    }

    fn mtu(&self) -> usize {
        self.0.mtu
    }
}

impl Drop for WintunSession {
    fn drop(&mut self) {
        // The worker borrows the read event, which WintunEndSession closes.
        drop(self.read_wait.take());
        if let Some(mut routes) = self.routes.take() {
            // Drop retries only failed entries, before the adapter handle is closed.
            let _ = routes.cleanup();
        }
        unsafe {
            (self.end_session)(self.session as SessionHandle);
            (self.close_adapter)(self.adapter as AdapterHandle);
        }
    }
}

struct ReadWait {
    cancel: OwnedHandle,
    requests: Option<mpsc::Sender<oneshot::Sender<io::Result<()>>>>,
    pending: Mutex<Option<oneshot::Receiver<io::Result<()>>>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl ReadWait {
    fn new(read_event: HANDLE) -> io::Result<Self> {
        let cancel = create_event(true)?;
        let cancel_event = cancel.as_raw_handle() as usize;
        let read_event = read_event as usize;
        let (requests, receiver) = mpsc::channel::<oneshot::Sender<io::Result<()>>>();
        let worker = thread::Builder::new()
            .name("icecore-wintun-read".into())
            .spawn(move || {
                // The caller keeps both handles alive until the worker joins.
                let handles = [cancel_event as HANDLE, read_event as HANDLE];
                const READ_READY: u32 = WAIT_OBJECT_0 + 1;
                while let Ok(reply) = receiver.recv() {
                    let result =
                        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
                            READ_READY => Ok(()),
                            WAIT_OBJECT_0 => Err(io::ErrorKind::Interrupted.into()),
                            WAIT_FAILED => Err(io::Error::last_os_error()),
                            status => Err(io::Error::other(format!(
                                "unexpected Wintun wait status {status}"
                            ))),
                        };
                    let _ = reply.send(result);
                }
            })?;
        Ok(Self {
            cancel,
            requests: Some(requests),
            pending: Mutex::new(None),
            worker: Some(worker),
        })
    }

    async fn wait(&self) -> io::Result<()> {
        let mut pending = self.pending.lock().await;
        // A dropped caller signaled cancellation. Let that wait exit before rearming.
        if let Some(previous) = pending.as_mut() {
            let result = previous.await;
            *pending = None;
            match result.map_err(|_| io::ErrorKind::BrokenPipe)? {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // The worker may have consumed the read event before seeing
                // cancellation. Retry the receive rather than waiting again.
                result => return result,
            }
        }
        if unsafe { ResetEvent(self.cancel.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (reply, arrived) = oneshot::channel();
        self.requests
            .as_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(reply)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let mut guard = CancelReadWait(Some(&self.cancel));
        let result = pending.insert(arrived).await;
        guard.0 = None;
        *pending = None;
        result.map_err(|_| io::ErrorKind::BrokenPipe)?
    }
}

impl Drop for ReadWait {
    fn drop(&mut self) {
        unsafe { SetEvent(self.cancel.as_raw_handle()) };
        drop(self.requests.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct CancelReadWait<'a>(Option<&'a OwnedHandle>);

impl Drop for CancelReadWait<'_> {
    fn drop(&mut self) {
        if let Some(cancel) = self.0 {
            unsafe { SetEvent(cancel.as_raw_handle()) };
        }
    }
}

fn create_event(manual_reset: bool) -> io::Result<OwnedHandle> {
    let event = unsafe { CreateEventW(ptr::null(), manual_reset.into(), 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // CreateEventW gives this code ownership of the cancel event.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

fn load_error(error: libloading::Error) -> CoreError {
    CoreError::Tun(format!(
        "Wintun library unavailable: missing required entry point: {error}"
    ))
}

fn next_poll_backoff(current: Duration) -> Duration {
    const MAX_FALLBACK_POLL: Duration = Duration::from_millis(50);
    current.saturating_mul(2).min(MAX_FALLBACK_POLL)
}

fn wide_string(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn deterministic_adapter_guid(name: &str) -> Guid {
    let mut hasher = Sha256::new();
    hasher.update(b"icedesk-wintun-adapter-v1:");
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Guid {
        data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_be_bytes([bytes[4], bytes[5]]),
        data3: u16::from_be_bytes([bytes[6], bytes[7]]),
        data4: [
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Waker},
    };
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn read_event_wakes_waiter() {
        let read_event = create_event(false).unwrap();
        let waiter = ReadWait::new(read_event.as_raw_handle()).unwrap();
        let mut wait = pin!(waiter.wait());
        assert!(wait
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());

        assert_ne!(unsafe { SetEvent(read_event.as_raw_handle()) }, 0);
        timeout(TEST_TIMEOUT, wait).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn canceled_wait_can_be_rearmed_immediately() {
        let read_event = create_event(false).unwrap();
        let waiter = ReadWait::new(read_event.as_raw_handle()).unwrap();
        {
            let mut wait = pin!(waiter.wait());
            assert!(wait
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }

        let mut next = pin!(waiter.wait());
        assert!(next
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        assert_ne!(unsafe { SetEvent(read_event.as_raw_handle()) }, 0);
        timeout(TEST_TIMEOUT, next).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn abandoned_read_notification_is_preserved() {
        let read_event = create_event(false).unwrap();
        let waiter = ReadWait::new(read_event.as_raw_handle()).unwrap();
        let (reply, completion) = oneshot::channel();
        // Model a wait dropped after the worker consumed the auto-reset event.
        reply.send(Ok(())).unwrap();
        *waiter.pending.lock().await = Some(completion);

        timeout(TEST_TIMEOUT, waiter.wait()).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_joins_worker_with_abandoned_wait() {
        let read_event = create_event(false).unwrap();
        let waiter = ReadWait::new(read_event.as_raw_handle()).unwrap();
        {
            let mut wait = pin!(waiter.wait());
            assert!(wait
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }

        let (done, finished) = oneshot::channel();
        let shutdown = thread::spawn(move || {
            drop(waiter);
            drop(read_event);
            let _ = done.send(());
        });
        timeout(TEST_TIMEOUT, finished).await.unwrap().unwrap();
        shutdown.join().unwrap();
    }

    #[test]
    fn legacy_poll_backoff_grows_and_caps_at_fifty_ms() {
        let mut delay = Duration::from_millis(1);
        let expected = [2, 4, 8, 16, 32, 50, 50];
        for ms in expected {
            delay = next_poll_backoff(delay);
            assert_eq!(delay, Duration::from_millis(ms));
        }
    }

    #[test]
    fn setup_error_identifies_permission_denial_without_localized_text() {
        for code in [5, 1314] {
            let error = wintun_setup_error(CoreError::Io(io::Error::from_raw_os_error(code)));
            assert!(
                matches!(error, CoreError::Tun(detail) if detail.starts_with("Wintun permission denied:"))
            );
        }
    }

    #[test]
    fn deterministic_adapter_guid_is_stable_per_name() {
        let first = deterministic_adapter_guid("IceDesk");
        let second = deterministic_adapter_guid("IceDesk");
        let other = deterministic_adapter_guid("IceDesk-Alt");
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.data3 >> 12, 5);
        assert_eq!(first.data4[0] >> 6, 0b10);
    }
}
