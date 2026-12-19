use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use windows_sys::Win32::Networking::WinSock::{
    IpDadStateDuplicate, IpDadStateInvalid, IpDadStatePreferred, IpPrefixOriginManual,
    IpSuffixOriginManual, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
    MIB_IPPROTO_NETMGMT, SCOPE_ID, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};

use tokio::time::{sleep, timeout, Duration};

use crate::error::Result;

const SPLIT_ROUTES: [(IpAddr, u8); 4] = [
    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
];

// windows-sys gates these netioapi.h declarations behind its NDIS feature.
// NET_LUID is a union with a 64-bit Value member.
#[repr(C)]
struct UnicastRow {
    address: SOCKADDR_INET,
    luid: u64,
    index: u32,
    prefix_origin: i32,
    suffix_origin: i32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    prefix_len: u8,
    skip_as_source: u8,
    dad_state: i32,
    scope: SCOPE_ID,
    creation_timestamp: i64,
}

#[repr(C)]
struct AddressPrefix {
    prefix: SOCKADDR_INET,
    length: u8,
}

#[repr(C)]
struct RouteRow {
    luid: u64,
    index: u32,
    destination: AddressPrefix,
    next_hop: SOCKADDR_INET,
    site_prefix_length: u8,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    metric: u32,
    protocol: i32,
    loopback: u8,
    autoconfigure: u8,
    publish: u8,
    immortal: u8,
    age: u32,
    origin: i32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn InitializeUnicastIpAddressEntry(row: *mut UnicastRow);
    fn CreateUnicastIpAddressEntry(row: *const UnicastRow) -> u32;
    fn DeleteUnicastIpAddressEntry(row: *const UnicastRow) -> u32;
    fn GetUnicastIpAddressEntry(row: *mut UnicastRow) -> u32;
    fn InitializeIpForwardEntry(row: *mut RouteRow);
    fn CreateIpForwardEntry2(row: *const RouteRow) -> u32;
    fn DeleteIpForwardEntry2(row: *const RouteRow) -> u32;
}

#[derive(Default)]
pub(super) struct AutoRoutes {
    logs: Option<tokio::sync::broadcast::Sender<crate::CoreLog>>,
    addresses: Vec<UnicastRow>,
    routes: Vec<RouteRow>,
}

impl AutoRoutes {
    pub(super) async fn install(
        luid: u64,
        ipv4: (Ipv4Addr, u8),
        ipv6: Option<(Ipv6Addr, u8)>,
        logs: tokio::sync::broadcast::Sender<crate::CoreLog>,
    ) -> Result<Self> {
        let mut guard = Self {
            logs: Some(logs),
            routes: vec![],
            addresses: vec![],
        };
        guard.add_address(luid, ipv4.0.into(), ipv4.1)?;
        if let Some((ip, prefix)) = ipv6 {
            guard.add_address(luid, ip.into(), prefix)?;
            tokio::try_join!(
                wait_for_address(luid, ipv4.0.into()),
                wait_for_address(luid, ip.into()),
            )?;
        } else {
            wait_for_address(luid, ipv4.0.into()).await?;
        }

        for (destination, prefix) in SPLIT_ROUTES
            .into_iter()
            .filter(|(destination, _)| destination.is_ipv4() || ipv6.is_some())
        {
            let route = split_route(luid, destination, prefix);
            check(unsafe { CreateIpForwardEntry2(&route) })?;
            guard.routes.push(route);
        }
        Ok(guard)
    }

    fn add_address(&mut self, luid: u64, ip: IpAddr, prefix: u8) -> io::Result<()> {
        // The native initializers set lifetimes, flag defaults and reserved fields.
        let mut address: UnicastRow = unsafe { std::mem::zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut address) };
        address.address = socket_address(ip);
        address.luid = luid;
        address.prefix_origin = IpPrefixOriginManual;
        address.suffix_origin = IpSuffixOriginManual;
        address.prefix_len = prefix;
        check(unsafe { CreateUnicastIpAddressEntry(&address) })?;
        self.addresses.push(address);
        Ok(())
    }
}

async fn wait_for_address(luid: u64, ip: IpAddr) -> io::Result<()> {
    // Windows cannot select the address as a source during duplicate address detection.
    timeout(Duration::from_secs(5), async {
        loop {
            let mut state: UnicastRow = unsafe { std::mem::zeroed() };
            state.address = socket_address(ip);
            state.luid = luid;
            check(unsafe { GetUnicastIpAddressEntry(&mut state) })?;
            if state.dad_state == IpDadStatePreferred {
                return Ok(());
            }
            if state.dad_state == IpDadStateDuplicate || state.dad_state == IpDadStateInvalid {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("Wintun address {ip} failed duplicate address detection"),
                ));
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("Wintun address {ip} is unavailable"),
        )
    })?
}

fn split_route(luid: u64, destination: IpAddr, prefix: u8) -> RouteRow {
    let mut route: RouteRow = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut route) };
    route.luid = luid;
    route.destination = AddressPrefix {
        prefix: socket_address(destination),
        length: prefix,
    };
    route.next_hop = socket_address(if destination.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    });
    route.site_prefix_length = prefix;
    route.metric = 0;
    route.protocol = MIB_IPPROTO_NETMGMT;
    route
}

fn remove_owned<T>(rows: &mut Vec<T>, mut delete: impl FnMut(&T) -> u32) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    let mut failure = None;
    for index in (0..rows.len()).rev() {
        let status = delete(&rows[index]);
        if status == 0 || status == ERROR_NOT_FOUND {
            rows.remove(index);
        } else {
            failure = Some(status);
        }
    }
    failure
}

impl AutoRoutes {
    pub(super) fn cleanup(&mut self) -> io::Result<()> {
        let route = remove_owned(&mut self.routes, |row| unsafe {
            DeleteIpForwardEntry2(row)
        });
        let address = remove_owned(&mut self.addresses, |row| unsafe {
            DeleteUnicastIpAddressEntry(row)
        });
        check(route.or(address).unwrap_or_default())
    }
}

impl Drop for AutoRoutes {
    fn drop(&mut self) {
        // Also covers partially completed installs, including cancellation during DAD.
        let Err(error) = self.cleanup().or_else(|_| self.cleanup()) else {
            return;
        };
        if let Some(logs) = &self.logs {
            crate::telemetry::emit_log(
                logs,
                "error",
                format_args!(
                    "[TUN] failed to remove {} routes and {} addresses after retries: {error}",
                    self.routes.len(),
                    self.addresses.len()
                ),
            );
        }
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!(
                "[TUN] failed to remove {} routes and {} addresses: {error}\n",
                self.routes.len(),
                self.addresses.len()
            ),
        );
    }
}

fn socket_address(ip: IpAddr) -> SOCKADDR_INET {
    let mut address = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(ip) => {
            address.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..SOCKADDR_IN::default()
            }
        }
        IpAddr::V6(ip) => {
            address.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..SOCKADDR_IN6::default()
            }
        }
    }
    address
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_retries_only_failed_entries_in_reverse_order() {
        let mut rows = vec![1, 2, 3];
        let mut seen = Vec::new();
        let failure = remove_owned(&mut rows, |row| {
            seen.push(*row);
            match row {
                1 => windows_sys::Win32::Foundation::ERROR_NOT_FOUND,
                2 => 5,
                _ => 0,
            }
        });
        assert_eq!(failure, Some(5));
        assert_eq!(seen, [3, 2, 1]);
        assert_eq!(rows, [2]);
        assert_eq!(remove_owned(&mut rows, |_| 0), None);
        assert!(rows.is_empty());
    }

    #[test]
    fn split_routes_cover_both_families_and_use_on_link_next_hops() {
        let [v4_low, v4_high, v6_low, v6_high] =
            SPLIT_ROUTES.map(|(destination, prefix)| split_route(42, destination, prefix));
        for route in [&v4_low, &v4_high, &v6_low, &v6_high] {
            assert_eq!(route.luid, 42);
            assert_eq!(route.destination.length, 1);
            assert_eq!(route.metric, 0);
        }
        unsafe {
            for (route, destination) in [(v4_low, [0; 4]), (v4_high, [128, 0, 0, 0])] {
                assert_eq!(route.destination.prefix.Ipv4.sin_family, AF_INET);
                assert_eq!(
                    route
                        .destination
                        .prefix
                        .Ipv4
                        .sin_addr
                        .S_un
                        .S_addr
                        .to_ne_bytes(),
                    destination
                );
                assert_eq!(route.next_hop.Ipv4.sin_family, AF_INET);
                assert_eq!(route.next_hop.Ipv4.sin_addr.S_un.S_addr, 0);
            }
            for (route, destination) in [
                (v6_low, Ipv6Addr::UNSPECIFIED),
                (v6_high, "8000::".parse().unwrap()),
            ] {
                assert_eq!(route.destination.prefix.Ipv6.sin6_family, AF_INET6);
                assert_eq!(
                    route.destination.prefix.Ipv6.sin6_addr.u.Byte,
                    destination.octets()
                );
                assert_eq!(route.next_hop.Ipv6.sin6_family, AF_INET6);
                assert_eq!(route.next_hop.Ipv6.sin6_addr.u.Byte, [0; 16]);
            }
        }
    }
}
