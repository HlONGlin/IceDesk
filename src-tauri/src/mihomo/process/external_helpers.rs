use super::*;

pub(super) fn check_ports(
    state: &CoreState,
    desired_ports: &HashSet<u16>,
    listen: IpAddr,
    controller_port: Option<u16>,
) -> Result<()> {
    let current_ports = state.active.as_ref().map(Backend::inbound_ports);
    for &port in desired_ports {
        if controller_port == Some(port)
            || (!current_ports.is_some_and(|ports| ports.contains(&port))
                && TcpListener::bind((listen, port)).is_err())
        {
            return Err(Error::ProxyPortUnavailable(port));
        }
    }
    Ok(())
}

pub(super) fn inbound_ports(config: &Value) -> HashSet<u16> {
    ["mixed-port", "port", "socks-port"]
        .into_iter()
        .map(|key| &config[key])
        .chain(
            config["listeners"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|listener| &listener["port"]),
        )
        .filter_map(Value::as_u64)
        .filter_map(|port| u16::try_from(port).ok())
        .filter(|&port| port > 0)
        .collect()
}

pub(super) async fn new_active(
    manager: &CoreManager,
    state: &mut CoreState,
    executable: PathBuf,
    config_file: ConfigFile,
    config: Value,
    port: u16,
    secret: Arc<str>,
) -> Result<()> {
    state.status.running = false;
    state.status.tun_enabled = false;
    state.status.controller_port = None;
    let controller = Controller::new(port, secret.clone())?;
    let mut command = command(&executable, &manager.directory, &config_file.0);
    if config["tun"]["enable"] == true {
        command.stdout(Stdio::piped());
    }
    let mut child = command.spawn()?;
    #[cfg(windows)]
    let job = Job::attach(&child)?;
    let redactor = Arc::new(RwLock::new(Redactor::from_config(&config)));
    let tun_failure = child.stdout.take().map(|stdout| {
        let (sender, receiver) = oneshot::channel();
        let mut sender = Some(sender);
        let redactor = redactor.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                // Startup errors can occur before the logs WebSocket is connected.
                if line.contains("level=error") && line.contains("msg=\"Start TUN listening error:")
                {
                    if let Some(sender) = sender.take() {
                        let _ = sender.send(redactor.read().await.redact(&line));
                    }
                }
            }
        });
        receiver
    });
    let ready = tokio::time::timeout(Duration::from_secs(12), async {
        let mut backoff = Duration::from_millis(15);
        loop {
            if !matches!(child.try_wait(), Ok(None)) {
                return Err(Error::CoreStartFailed);
            }
            if let Ok(version) = controller.version().await {
                return Ok(version);
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_millis(100));
        }
    })
    .await;
    let version = match ready {
        Ok(Ok(version)) => version,
        _ => {
            stop_child(&mut child).await;
            return Err(Error::CoreStartFailed);
        }
    };
    if let Some(tun_failure) = tun_failure {
        let started = Instant::now();
        let result = tokio::select! {
            result = wait_for_tun(&controller) => result,
            _ = child.wait() => Err(Error::CoreStartFailed),
            failure = async {
                match tun_failure.await {
                    Ok(failure) => failure,
                    Err(_) => std::future::pending().await,
                }
            } => {
                let _ = manager.events.send(StreamEvent::Log(vec![streams::log_entry(
                    "error", "mihomo", failure,
                )]));
                Err(Error::TunApplyFailed)
            }
        };
        if let Err(error) = result {
            stop_child(&mut child).await;
            return Err(error);
        }
        manager.log(
            "info",
            format!(
                "Mihomo TUN ready in {} ms after controller startup",
                started.elapsed().as_millis()
            ),
        );
    }
    let cancel = CancellationToken::new();
    if let Some(pid) = child.id() {
        watch_child_exit(pid, cancel.clone(), manager.core_exit.clone());
    }
    streams::start(
        controller.clone(),
        port,
        cancel.clone(),
        manager.events.clone(),
        redactor.clone(),
        manager.stream_mode.subscribe(),
    );
    let inbound = inbound_ports(&config);
    manager.set_live_controller(Some((controller.clone(), false)));
    state.active = Some(Backend::Mihomo(Box::new(Active {
        child,
        managed_geo: false,
        #[cfg(windows)]
        _job: job,
        executable,
        config: config_file,
        config_value: config,
        controller,
        port,
        secret,
        cancel,
        redactor,
        inbound_ports: inbound,
        selector_targets: HashMap::new(),
        live_selection: None,
        logical_mode: RoutingMode::Rule,
        app_lock_active: false,
        companion: None,
    })));
    state.status.running = true;
    state.status.core_ready = true;
    state.status.mihomo_core_ready = true;
    state.status.core_version = Some(version);
    state.status.bridge_version = None;
    state.status.controller_port = Some(port);
    Ok(())
}

pub(super) async fn wait_for_tun(controller: &Controller) -> Result<()> {
    // /version can respond before Mihomo finishes applying the TUN configuration.
    tokio::time::timeout(TUN_APPLY_TIMEOUT, async {
        while controller.verify_tun(true).await.is_err() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::TunStartupTimeout)
}

pub(super) async fn stop_child(child: &mut Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
}

pub fn free_port() -> Result<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}

pub fn secret() -> Result<Arc<str>> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::CoreStartFailed)?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into())
}

pub(super) fn prepare_assets_in(assets: &Path, directory: &Path) -> Result<()> {
    for asset in ASSETS {
        let from = assets.join(asset);
        let destination = directory.join(asset);
        if from.is_file() && !destination.exists() {
            std::fs::copy(from, destination)?;
        }
    }
    Ok(())
}

pub(super) async fn write_config_async(directory: PathBuf, config: Value) -> Result<ConfigFile> {
    tokio::task::spawn_blocking(move || write_config(&directory, &config))
        .await
        .map_err(|_| Error::CoreStartFailed)?
}

pub(super) fn write_config(directory: &Path, config: &Value) -> Result<ConfigFile> {
    use std::io::Write;
    let data = serde_yaml_ng::to_string(config).map_err(|_| Error::InvalidYaml)?;
    let path = directory.join(format!("runtime-config-{}.yaml", new_id()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let config = ConfigFile(path);
    file.write_all(data.as_bytes())?;
    Ok(config)
}

pub(super) fn command(executable: &Path, directory: &Path, config: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .arg("-d")
        .arg(directory)
        .arg("-f")
        .arg(config)
        .current_dir(directory)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if std::env::var_os("GOGC").is_none() {
        command.env("GOGC", "30");
    }
    if std::env::var_os("GOMEMLIMIT").is_none() {
        command.env("GOMEMLIMIT", "48MiB");
    }
    #[cfg(windows)]
    command.creation_flags(0x00000008); // DETACHED_PROCESS: avoids spawning a ~6-10 MB conhost.exe
    command
}

pub(super) fn watch_child_exit(pid: u32, cancel: CancellationToken, notify: Arc<Notify>) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{
            CreateEventW, OpenProcess, SetEvent, WaitForMultipleObjects, INFINITE,
            PROCESS_SYNCHRONIZE,
        };
        let (proc_raw, event_raw) = unsafe {
            let proc_handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if proc_handle.is_null() {
                notify.notify_one();
                return;
            }
            let stop_event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if stop_event.is_null() {
                CloseHandle(proc_handle);
                return;
            }
            (proc_handle as usize, stop_event as usize)
        };
        let event_slot = Arc::new(std::sync::Mutex::new(Some(event_raw)));
        let event_wait = event_slot.clone();
        tokio::task::spawn_blocking(move || {
            let handles = [
                proc_raw as windows_sys::Win32::Foundation::HANDLE,
                event_raw as windows_sys::Win32::Foundation::HANDLE,
            ];
            let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            unsafe {
                CloseHandle(handles[0]);
            }
            if let Ok(mut slot) = event_wait.lock() {
                if let Some(raw) = slot.take() {
                    unsafe {
                        CloseHandle(raw as windows_sys::Win32::Foundation::HANDLE);
                    }
                }
            }
            if result == WAIT_OBJECT_0 {
                notify.notify_one();
            }
        });
        tokio::spawn(async move {
            cancel.cancelled().await;
            if let Ok(slot) = event_slot.lock() {
                if let Some(raw) = *slot {
                    unsafe {
                        SetEvent(raw as windows_sys::Win32::Foundation::HANDLE);
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = interval.tick() => notify.notify_one(),
                }
            }
        });
    }
}

pub(super) async fn validate(executable: &Path, directory: &Path, config: &Path) -> Result<()> {
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        command(executable, directory, config).arg("-t").status(),
    )
    .await
    .map_err(|_| Error::CoreConfigRejected)??;
    if !result.success() {
        return Err(Error::CoreConfigRejected);
    }
    Ok(())
}

#[cfg(windows)]
pub(super) struct Job(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl Job {
    pub(super) fn attach(child: &Child) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let process = child.raw_handle().ok_or(Error::CoreStartFailed)?;
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let job = Self(std::os::windows::io::OwnedHandle::from_raw_handle(handle));
            use std::os::windows::io::AsRawHandle;
            let handle = job.0.as_raw_handle();
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
                || AssignProcessToJobObject(handle, process) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(job)
        }
    }
}
