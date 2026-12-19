use super::{FlowTuple, Identity, Lookup, Network, Row};
use std::{
    collections::HashMap,
    ffi::c_void,
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    ptr,
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, FALSE, FILETIME,
        HANDLE, INVALID_HANDLE_VALUE,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

fn failure(code: u32) -> Lookup {
    if code == ERROR_ACCESS_DENIED {
        Lookup::AccessDenied
    } else {
        Lookup::NotFound
    }
}

// The four OWNER_PID row structures consist exclusively of DWORDs and byte
// arrays, with a DWORD count immediately preceding the first row.
// SAFETY: Implementors must be nonempty, plain integer records for which
// every bit pattern is valid.
unsafe trait TableRow: Copy {}
unsafe impl TableRow for MIB_TCPROW_OWNER_PID {}
unsafe impl TableRow for MIB_TCP6ROW_OWNER_PID {}
unsafe impl TableRow for MIB_UDPROW_OWNER_PID {}
unsafe impl TableRow for MIB_UDP6ROW_OWNER_PID {}
#[cfg(test)]
unsafe impl TableRow for u32 {}

fn query_rows<T: TableRow>(
    mut query: impl FnMut(*mut c_void, *mut u32) -> u32,
) -> Result<Vec<T>, Lookup> {
    let mut bytes = 0;
    let status = query(ptr::null_mut(), &mut bytes);
    if status == 0 && bytes == 0 {
        return Ok(vec![]);
    }
    if status != ERROR_INSUFFICIENT_BUFFER && status != 0 {
        return Err(failure(status));
    }
    let mut storage = Vec::<u32>::new();
    for _ in 0..4 {
        if !(4..=64 * 1024 * 1024).contains(&bytes) {
            return Err(Lookup::NotFound);
        }
        let capacity = bytes.saturating_add(1024).min(64 * 1024 * 1024);
        storage.resize((capacity as usize).div_ceil(4), 0);
        bytes = capacity;
        let status = query(storage.as_mut_ptr().cast(), &mut bytes);
        if status == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if status != 0 {
            return Err(failure(status));
        }
        if bytes < 4 || bytes > capacity {
            return Err(Lookup::NotFound);
        }
        let count = storage[0] as usize;
        if count > (bytes as usize - 4) / size_of::<T>() {
            return Err(Lookup::NotFound);
        }
        let rows = storage[1..].as_ptr().cast::<T>();
        return Ok((0..count)
            .map(|i| unsafe { rows.add(i).read_unaligned() })
            .collect());
    }
    Err(Lookup::NotFound)
}
fn v4(ip: u32, port: u32) -> SocketAddr {
    (Ipv4Addr::from(ip.to_ne_bytes()), u16::from_be(port as u16)).into()
}
fn v6(ip: [u8; 16], port: u32, scope: u32) -> SocketAddr {
    SocketAddrV6::new(
        Ipv6Addr::from(ip),
        u16::from_be(port as u16),
        0,
        u32::from_be(scope),
    )
    .into()
}
struct Table {
    at: Instant,
    stamp: u64,
    ports: HashMap<u16, Vec<Row>>,
}
impl Table {
    fn read(network: Network, ipv6: bool) -> Result<Self, Lookup> {
        let at = Instant::now();
        // FILETIME is measured in 100 ns intervals since 1601. A newer
        // process cannot be the owner recorded in this snapshot.
        let stamp = 116444736000000000
            + (SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                / 100) as u64;
        let family = if ipv6 { AF_INET6 } else { AF_INET } as u32;
        let tcp = |table, size| unsafe {
            GetExtendedTcpTable(table, size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        let udp = |table, size| unsafe {
            GetExtendedUdpTable(table, size, FALSE, family, UDP_TABLE_OWNER_PID, 0)
        };
        let mut ports = HashMap::<u16, Vec<Row>>::new();
        let mut add = |local: SocketAddr, peer, pid| {
            ports
                .entry(local.port())
                .or_default()
                .push(Row { local, peer, pid })
        };
        match (network, ipv6) {
            (Network::Tcp, false) => {
                for r in query_rows::<MIB_TCPROW_OWNER_PID>(tcp)? {
                    if (3..=10).contains(&r.dwState) {
                        add(
                            v4(r.dwLocalAddr, r.dwLocalPort),
                            Some(v4(r.dwRemoteAddr, r.dwRemotePort)),
                            r.dwOwningPid,
                        )
                    }
                }
            }
            (Network::Tcp, true) => {
                for r in query_rows::<MIB_TCP6ROW_OWNER_PID>(tcp)? {
                    if (3..=10).contains(&r.dwState) {
                        add(
                            v6(r.ucLocalAddr, r.dwLocalPort, r.dwLocalScopeId),
                            Some(v6(r.ucRemoteAddr, r.dwRemotePort, r.dwRemoteScopeId)),
                            r.dwOwningPid,
                        )
                    }
                }
            }
            (Network::Udp, false) => {
                for r in query_rows::<MIB_UDPROW_OWNER_PID>(udp)? {
                    add(v4(r.dwLocalAddr, r.dwLocalPort), None, r.dwOwningPid)
                }
            }
            (Network::Udp, true) => {
                for r in query_rows::<MIB_UDP6ROW_OWNER_PID>(udp)? {
                    add(
                        v6(r.ucLocalAddr, r.dwLocalPort, r.dwLocalScopeId),
                        None,
                        r.dwOwningPid,
                    )
                }
            }
        }
        Ok(Self { at, stamp, ports })
    }
    fn owner(&self, flow: FlowTuple) -> Result<u32, Lookup> {
        flow.owner(
            self.ports
                .get(&flow.source.port())
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )
    }
}

fn owner(flow: FlowTuple, refresh: bool) -> Result<(u32, u64, bool), Lookup> {
    static TABLES: [Mutex<Option<Table>>; 4] = [const { Mutex::new(None) }; 4];
    let ipv6 = flow.source.is_ipv6();
    let slot = usize::from(ipv6) + 2 * usize::from(flow.network == Network::Udp);
    let mut cache = TABLES[slot].lock().unwrap_or_else(|e| e.into_inner());
    if let Some(table) = cache
        .as_ref()
        .filter(|t| !refresh && t.at.elapsed() < Duration::from_millis(50))
    {
        // A new connection may not be in the previous snapshot yet.
        if let Ok(pid) = table.owner(flow) {
            return Ok((pid, table.stamp, true));
        }
    }
    let table = cache.insert(Table::read(flow.network, ipv6)?);
    Ok((table.owner(flow)?, table.stamp, false))
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn parents() -> std::sync::Arc<HashMap<u32, u32>> {
    type Snapshot = (Instant, std::sync::Arc<HashMap<u32, u32>>);
    static CACHE: Mutex<Option<Snapshot>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, map)) = cache
        .as_ref()
        .filter(|(at, _)| at.elapsed() < Duration::from_millis(100))
    {
        return map.clone();
    }
    let map = std::sync::Arc::new(scan_parents());
    *cache = Some((Instant::now(), map.clone()));
    map
}
fn scan_parents() -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if h == INVALID_HANDLE_VALUE {
        return map;
    }
    let snapshot = Handle(h);
    let mut e = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Process32FirstW(snapshot.0, &mut e) };
    while ok != 0 {
        map.insert(e.th32ProcessID, e.th32ParentProcessID);
        ok = unsafe { Process32NextW(snapshot.0, &mut e) };
    }
    map
}

fn ancestors(
    mut pid: u32,
    mut created: u64,
    parents: &HashMap<u32, u32>,
    mut resolve: impl FnMut(u32) -> Option<(u64, String)>,
) -> Vec<String> {
    let mut paths = Vec::new();
    let mut seen = vec![pid];
    for _ in 0..8 {
        let Some(&parent) = parents.get(&pid) else {
            break;
        };
        if parent == 0 || seen.contains(&parent) {
            break;
        }
        let Some((time, path)) = resolve(parent) else {
            break;
        };
        if time >= created {
            break;
        }
        seen.push(parent);
        paths.push(path);
        created = time;
        pid = parent;
    }
    paths
}

fn resolve_ancestors(pid: u32, created: u64) -> Vec<String> {
    ancestors(pid, created, &parents(), |parent| {
        image(parent, created).ok().map(|(t, p, _)| (t, p))
    })
}

type Images = HashMap<(u32, u64), (Instant, String)>;
fn image(pid: u32, stamp: u64) -> Result<(u64, String, bool), Lookup> {
    static IMAGES: std::sync::LazyLock<Mutex<Images>> = std::sync::LazyLock::new(Default::default);
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if h.is_null() {
        return Err(failure(unsafe { GetLastError() }));
    }
    let process = Handle(h);
    let [mut start, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(process.0, &mut start, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(failure(unsafe { GetLastError() }));
    }
    let created = (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime);
    if created > stamp || exit.dwLowDateTime != 0 || exit.dwHighDateTime != 0 {
        return Err(Lookup::NotFound);
    }
    let key = (pid, created);
    let ttl = Duration::from_secs(3);
    if let Some((_, path)) = IMAGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .filter(|(at, _)| at.elapsed() < ttl)
    {
        return Ok((created, path.clone(), true));
    }
    let mut buffer = vec![0u16; 512];
    loop {
        let mut len = buffer.len() as u32;
        if unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut len) } != 0 {
            let units = buffer
                .get(..len as usize)
                .filter(|s| !s.is_empty())
                .ok_or(Lookup::NotFound)?;
            let path = String::from_utf16(units).map_err(|_| Lookup::NotFound)?;
            let mut images = IMAGES.lock().unwrap_or_else(|e| e.into_inner());
            if images.len() >= 2048 {
                images.retain(|_, (at, _)| at.elapsed() < ttl)
            }
            if images.len() < 2048 {
                images.insert(key, (Instant::now(), path.clone()));
            }
            return Ok((created, path, false));
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER || buffer.len() >= 32768 {
            return Err(failure(code));
        }
        buffer.resize(buffer.len() * 2, 0);
    }
}

// A previously registered flow may predate the first child rule. Revalidate
// its process instance before consulting the parent table on a policy change.
pub(crate) fn live_ancestors(pid: u32, created: u64) -> Vec<String> {
    if !matches!(image(pid,created),Ok((actual,_,_)) if actual==created) {
        return vec![];
    }
    resolve_ancestors(pid, created)
}

pub(super) fn lookup(flow: FlowTuple, children: bool) -> (Lookup, bool) {
    for refresh in [false, true] {
        let (pid, stamp, cached) = match owner(flow, refresh) {
            Ok(x) => x,
            Err(e) => return (e, false),
        };
        match image(pid, stamp) {
            Ok((created, path, hit)) => {
                let ancestors = if children {
                    resolve_ancestors(pid, created)
                } else {
                    vec![]
                };
                return (
                    Lookup::Found(Identity {
                        pid,
                        created,
                        path,
                        ancestors,
                    }),
                    cached || hit,
                );
            }
            Err(_) if cached => continue,
            Err(e) => return (e, false),
        }
    }
    (Lookup::NotFound, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn table_growth_and_invalid_length() {
        let mut calls = 0;
        let rows = query_rows::<u32>(|p, n| unsafe {
            calls += 1;
            if calls < 3 {
                *n = 8 * calls;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            *p.cast::<u32>() = 1;
            *p.cast::<u32>().add(1) = 42;
            *n = 8;
            0
        })
        .unwrap();
        assert_eq!(rows, [42]);
        assert_eq!(calls, 3);
        let mut attempts = 0;
        assert!(query_rows::<u32>(|_, n| {
            attempts += 1;
            unsafe { *n = 8 };
            ERROR_INSUFFICIENT_BUFFER
        })
        .is_err());
        assert_eq!(attempts, 5);
        assert!(query_rows::<u32>(|p, n| unsafe {
            *n = 4;
            if p.is_null() {
                return ERROR_INSUFFICIENT_BUFFER;
            }
            *p.cast::<u32>() = u32::MAX;
            0
        })
        .is_err());
        assert_eq!(
            query_rows::<u32>(|_, _| ERROR_ACCESS_DENIED),
            Err(Lookup::AccessDenied)
        );
    }
    #[test]
    fn ancestors_are_ordered_bounded_and_checked() {
        let mut map = (1..=10).map(|n| (n, n + 1)).collect::<HashMap<_, _>>();
        let list = ancestors(1, 100, &map, |p| Some((100 - p as u64, p.to_string())));
        assert_eq!(list, ["2", "3", "4", "5", "6", "7", "8", "9"]);
        assert!(ancestors(1, 100, &map, |_| Some((101, "reused".into()))).is_empty());
        map.insert(2, 1);
        assert_eq!(
            ancestors(1, 100, &map, |_| Some((90, "parent".into()))),
            ["parent"]
        );
    }
    #[test]
    fn stale_snapshot_cannot_use_cached_image() {
        let pid = std::process::id();
        let (created, _, _) = image(pid, u64::MAX).unwrap();
        assert_eq!(image(pid, created - 1), Err(Lookup::NotFound));
        assert!(live_ancestors(pid, created - 1).is_empty());
    }
}
