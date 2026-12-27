use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

use libloading::Library;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStateDuplicate, IpDadStateInvalid, IpDadStatePreferred, IpPrefixOriginManual,
    IpSuffixOriginManual, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
    MIB_IPPROTO_NETMGMT, SCOPE_ID, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};

use tokio::time::{sleep, timeout, Duration};

use crate::error::Result;

const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
const DNS_SETTING_IPV6: u64 = 0x0001;
const DNS_SETTING_NAMESERVER: u64 = 0x0002;

const SPLIT_ROUTES: [(IpAddr, u8); 4] = [
    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InterfaceGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct DnsInterfaceSettings {
    version: u32,
    flags: u64,
    domain: *mut u16,
    name_server: *mut u16,
    search_list: *mut u16,
    registration_enabled: u32,
    register_adapter_name: u32,
    enable_llmnr: u32,
    query_adapter_name: u32,
    profile_name_server: *mut u16,
}

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(InterfaceGuid, *const DnsInterfaceSettings) -> u32;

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
    fn ConvertInterfaceLuidToGuid(
        interface_luid: *const u64,
        interface_guid: *mut InterfaceGuid,
    ) -> u32;
}

#[derive(Default)]
pub(super) struct AutoRoutes {
    logs: Option<tokio::sync::broadcast::Sender<crate::CoreLog>>,
    dns_guid: Option<(InterfaceGuid, [bool; 2])>,
    addresses: Vec<UnicastRow>,
    routes: Vec<RouteRow>,
}

impl AutoRoutes {
    pub(super) async fn install(
        luid: u64,
        ipv4: (Ipv4Addr, u8),
        ipv6: Option<(Ipv6Addr, u8)>,
        dns_hijack: bool,
        logs: tokio::sync::broadcast::Sender<crate::CoreLog>,
    ) -> Result<Self> {
        let mut guard = Self {
            logs: Some(logs),
            dns_guid: None,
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
        if dns_hijack {
            guard.configure_dns(luid, ipv4, ipv6);
        }
        Ok(guard)
    }

    fn configure_dns(&mut self, luid: u64, ipv4: (Ipv4Addr, u8), ipv6: Option<(Ipv6Addr, u8)>) {
        let mut guid = InterfaceGuid::default();
        if let Err(error) = check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) }) {
            self.log_warn(format_args!(
                "[TUN] could not resolve adapter GUID for DNS setup: {error}"
            ));
            return;
        }
        let v4_dns = dns_peer_ipv4(ipv4.0, ipv4.1).to_string();
        let v6_dns = ipv6
            .map(|(ip, prefix)| dns_peer_ipv6(ip, prefix).to_string())
            .unwrap_or_default();
        // Track IPv4 independently so a failed IPv6 write cannot prevent cleanup.
        if let Err(error) = set_interface_dns(guid, &v4_dns, false) {
            self.log_warn(format_args!(
                "[TUN] could not configure Wintun DNS servers ({v4_dns}): {error}"
            ));
            return;
        }
        self.dns_guid = Some((guid, [true, false]));
        if ipv6.is_some() {
            match set_interface_dns(guid, &v6_dns, true) {
                Ok(()) => self.dns_guid = Some((guid, [true, true])),
                Err(error) => self.log_warn(format_args!("[TUN] IPv6 DNS setup failed: {error}")),
            }
        }
    }

    fn log_warn(&self, args: std::fmt::Arguments<'_>) {
        if let Some(logs) = &self.logs {
            crate::telemetry::emit_log(logs, "warning", args);
        }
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
        let dns = self.clear_dns(|guid, v6| set_interface_dns(guid, "", v6));
        let route = remove_owned(&mut self.routes, |row| unsafe {
            DeleteIpForwardEntry2(row)
        });
        let address = remove_owned(&mut self.addresses, |row| unsafe {
            DeleteUnicastIpAddressEntry(row)
        });
        dns.and(check(route.or(address).unwrap_or_default()))
    }

    fn clear_dns(
        &mut self,
        mut clear: impl FnMut(InterfaceGuid, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some((guid, pending)) = &mut self.dns_guid else {
            return Ok(());
        };
        let mut result = Ok(());
        for (index, dirty) in pending.iter_mut().enumerate() {
            if *dirty {
                match clear(*guid, index == 1) {
                    Ok(()) => *dirty = false,
                    Err(error) => result = Err(error),
                }
            }
        }
        if !pending.iter().any(|dirty| *dirty) {
            self.dns_guid = None;
        }
        result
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

fn dns_peer_ipv4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let raw = u32::from(ip);
    if prefix < 31 {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = raw & mask;
        let broadcast = network | !mask;
        if let Some(next) = raw
            .checked_add(1)
            .filter(|&candidate| candidate < broadcast)
        {
            return Ipv4Addr::from(next);
        }
        if let Some(prev) = raw.checked_sub(1).filter(|&candidate| candidate > network) {
            return Ipv4Addr::from(prev);
        }
    }
    if raw == u32::from(Ipv4Addr::new(10, 255, 255, 2)) {
        Ipv4Addr::new(10, 255, 255, 1)
    } else {
        Ipv4Addr::new(10, 255, 255, 2)
    }
}

fn dns_peer_ipv6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let raw = u128::from(ip);
    if prefix < 127 {
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        let network = raw & mask;
        let last = network | !mask;
        if let Some(next) = raw.checked_add(1).filter(|&candidate| candidate < last) {
            return Ipv6Addr::from(next);
        }
        if let Some(prev) = raw.checked_sub(1).filter(|&candidate| candidate > network) {
            return Ipv6Addr::from(prev);
        }
    }
    Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2)
}

fn set_interface_dns(guid: InterfaceGuid, servers: &str, ipv6: bool) -> io::Result<()> {
    let library = unsafe { Library::new("iphlpapi.dll") }
        .map_err(|error| io::Error::new(io::ErrorKind::NotFound, error.to_string()))?;
    let set_dns =
        *unsafe { library.get::<SetInterfaceDnsSettingsFn>(b"SetInterfaceDnsSettings\0") }
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error.to_string()))?;

    let mut wide: Vec<u16> = servers.encode_utf16().chain(std::iter::once(0)).collect();
    let settings = DnsInterfaceSettings {
        version: DNS_INTERFACE_SETTINGS_VERSION1,
        flags: DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 },
        domain: ptr::null_mut(),
        name_server: wide.as_mut_ptr(),
        search_list: ptr::null_mut(),
        registration_enabled: 0,
        register_adapter_name: 0,
        enable_llmnr: 0,
        query_adapter_name: 0,
        profile_name_server: ptr::null_mut(),
    };
    check(unsafe { set_dns(guid, &settings) })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_cleanup_retries_only_failed_family() {
        let mut guard = AutoRoutes {
            logs: None,
            routes: vec![],
            addresses: vec![],
            dns_guid: Some((InterfaceGuid::default(), [true, true])),
        };
        assert!(guard
            .clear_dns(|_, v6| if v6 {
                Err(io::Error::other("busy"))
            } else {
                Ok(())
            })
            .is_err());
        assert!(matches!(guard.dns_guid, Some((_, [false, true]))));
        guard
            .clear_dns(|_, v6| {
                assert!(v6);
                Ok(())
            })
            .unwrap();
        assert!(guard.dns_guid.is_none());
    }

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

    #[test]
    fn dns_peer_addresses_pick_in_subnet_peer() {
        assert_eq!(
            dns_peer_ipv4(Ipv4Addr::new(10, 255, 255, 1), 30),
            Ipv4Addr::new(10, 255, 255, 2)
        );
        assert_eq!(
            dns_peer_ipv4(Ipv4Addr::new(10, 255, 255, 2), 30),
            Ipv4Addr::new(10, 255, 255, 1)
        );
        assert_eq!(
            dns_peer_ipv4(Ipv4Addr::new(172, 19, 0, 1), 30),
            Ipv4Addr::new(172, 19, 0, 2)
        );
        assert_eq!(
            dns_peer_ipv6("fdfe:dcba:9876::1".parse().unwrap(), 64),
            "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn dns_interface_settings_matches_win32_abi_size() {
        assert_eq!(std::mem::size_of::<DnsInterfaceSettings>(), 64);
    }
}
