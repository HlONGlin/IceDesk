//! Native OS process name lookup for `RuleKind::ProcessName` routing.

use std::net::SocketAddr;

use crate::types::Network;

/// Resolve the executable name owning the local socket endpoint in `source`.
#[cfg(windows)]
pub fn lookup_process_name(network: Network, source: SocketAddr) -> Option<String> {
    lookup_process_path(network, source).and_then(|path| {
        path.rsplit(['\\', '/'])
            .next()
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    })
}

/// Process ownership tables are only available on Windows.
#[cfg(not(windows))]
pub fn lookup_process_name(_network: Network, _source: SocketAddr) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn lookup_process_path(network: Network, source: SocketAddr) -> Option<String> {
    windows::lookup(network, source).and_then(windows::process_path)
}

#[cfg(not(windows))]
pub fn lookup_process_path(_network: Network, _source: SocketAddr) -> Option<String> {
    None
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        mem::size_of,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        ptr,
    };

    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FALSE, HANDLE},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
            MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
            UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };

    use crate::types::Network;

    pub(super) fn lookup(network: Network, source: SocketAddr) -> Option<u32> {
        match (network, source.ip()) {
            (Network::Tcp, IpAddr::V4(address)) => tcp4(source.port(), address),
            (Network::Tcp, IpAddr::V6(address)) => tcp6(source.port(), address, source),
            (Network::Udp, IpAddr::V4(address)) => udp4(source.port(), address),
            (Network::Udp, IpAddr::V6(address)) => udp6(source.port(), address, source),
        }
    }

    fn tcp4(port: u16, address: Ipv4Addr) -> Option<u32> {
        let rows = query_rows(|table, size| unsafe {
            GetExtendedTcpTable(
                table,
                size,
                FALSE,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        })?;
        rows.into_iter().find_map(|row: MIB_TCPROW_OWNER_PID| {
            let local_address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (socket_port(row.dwLocalPort) == port
                && (local_address.is_unspecified() || local_address == address)
                && row.dwState != 2)
                .then_some(row.dwOwningPid)
        })
    }

    fn tcp6(port: u16, address: Ipv6Addr, source: SocketAddr) -> Option<u32> {
        let rows = query_rows(|table, size| unsafe {
            GetExtendedTcpTable(
                table,
                size,
                FALSE,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        })?;
        rows.into_iter().find_map(|row: MIB_TCP6ROW_OWNER_PID| {
            let local_address = Ipv6Addr::from(row.ucLocalAddr);
            let scope_matches = match source {
                SocketAddr::V6(source) => {
                    row.dwLocalScopeId == 0 || row.dwLocalScopeId == source.scope_id()
                }
                SocketAddr::V4(_) => false,
            };
            (socket_port(row.dwLocalPort) == port
                && scope_matches
                && (local_address.is_unspecified() || local_address == address)
                && row.dwState != 2)
                .then_some(row.dwOwningPid)
        })
    }

    fn udp4(port: u16, address: Ipv4Addr) -> Option<u32> {
        let rows = query_rows(|table, size| unsafe {
            GetExtendedUdpTable(table, size, FALSE, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        rows.into_iter().find_map(|row: MIB_UDPROW_OWNER_PID| {
            let local_address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (socket_port(row.dwLocalPort) == port
                && (local_address.is_unspecified() || local_address == address))
                .then_some(row.dwOwningPid)
        })
    }

    fn udp6(port: u16, address: Ipv6Addr, source: SocketAddr) -> Option<u32> {
        let rows = query_rows(|table, size| unsafe {
            GetExtendedUdpTable(table, size, FALSE, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        rows.into_iter().find_map(|row: MIB_UDP6ROW_OWNER_PID| {
            let local_address = Ipv6Addr::from(row.ucLocalAddr);
            let scope_matches = match source {
                SocketAddr::V6(source) => {
                    row.dwLocalScopeId == 0 || row.dwLocalScopeId == source.scope_id()
                }
                SocketAddr::V4(_) => false,
            };
            (socket_port(row.dwLocalPort) == port
                && scope_matches
                && (local_address.is_unspecified() || local_address == address))
                .then_some(row.dwOwningPid)
        })
    }

    fn socket_port(port: u32) -> u16 {
        u16::from_be(port as u16)
    }

    fn query_rows<T: Copy>(mut query: impl FnMut(*mut c_void, *mut u32) -> u32) -> Option<Vec<T>> {
        let mut byte_count = 0;
        let status = query(ptr::null_mut(), &mut byte_count);
        if status != ERROR_INSUFFICIENT_BUFFER && status != 0 {
            return None;
        }
        if byte_count == 0 {
            return Some(Vec::new());
        }

        let word_count = (byte_count as usize).div_ceil(size_of::<usize>());
        let mut storage = vec![0usize; word_count];
        let table = storage.as_mut_ptr().cast::<c_void>();
        if query(table, &mut byte_count) != 0 || (byte_count as usize) < size_of::<u32>() {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(table.cast::<u8>(), byte_count as usize) };
        let count = unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<u32>()) } as usize;
        let rows_size = count.checked_mul(size_of::<T>())?;
        if size_of::<u32>().checked_add(rows_size)? > bytes.len() {
            return None;
        }
        Some(
            (0..count)
                .map(|index| unsafe {
                    ptr::read_unaligned(
                        bytes
                            .as_ptr()
                            .add(size_of::<u32>() + index * size_of::<T>())
                            .cast::<T>(),
                    )
                })
                .collect(),
        )
    }

    pub(super) fn process_path(pid: u32) -> Option<String> {
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if process.is_null() {
            return None;
        }
        let mut path = vec![0u16; 32_768];
        let mut length = path.len() as u32;
        let success =
            unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) } != 0;
        unsafe { CloseHandle(process as HANDLE) };
        if !success || length == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&path[..length as usize]))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::{
        net::{TcpListener, TcpStream},
        path::Path,
    };

    use super::{lookup_process_name, lookup_process_path};
    use crate::types::Network;

    #[test]
    fn looks_up_the_process_owning_a_local_tcp_port() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let process_name = lookup_process_name(Network::Tcp, client.local_addr().unwrap()).unwrap();
        let current = std::env::current_exe().unwrap();
        let image = lookup_process_path(Network::Tcp, client.local_addr().unwrap()).unwrap();
        assert!(image.eq_ignore_ascii_case(&current.to_string_lossy()));
        assert_eq!(
            process_name,
            Path::new(&current).file_name().unwrap().to_string_lossy()
        );
    }
}
