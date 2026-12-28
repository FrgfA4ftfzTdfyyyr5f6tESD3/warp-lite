#![cfg(windows)]

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
};
use windows_sys::core::GUID;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn ip_to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    unsafe {
        let mut sa: SOCKADDR_INET = std::mem::zeroed();
        match ip {
            IpAddr::V4(v4) => {
                sa.Ipv4 = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
            }
            IpAddr::V6(v6) => {
                sa.Ipv6 = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                };
            }
        }
        sa
    }
}

/// Resolves an adapter alias (e.g. `"warp0"`) to its `NET_LUID_LH` and interface `GUID`.
pub fn interface_luid_and_guid(alias: &str) -> Result<(NET_LUID_LH, GUID), String> {
    unsafe {
        let wide = to_wide_null(alias);
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let err = ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid);
        if err != 0 {
            return Err(format!(
                "ConvertInterfaceAliasToLuid({alias}) failed: {err}"
            ));
        }
        let mut guid: GUID = std::mem::zeroed();
        let err = ConvertInterfaceLuidToGuid(&luid, &mut guid);
        if err != 0 {
            return Err(format!("ConvertInterfaceLuidToGuid({alias}) failed: {err}"));
        }
        Ok((luid, guid))
    }
}

/// Detects the lowest-metric default IPv4 and IPv6 gateways (`(InterfaceLuid, NextHop)`) from the kernel routing table.
pub fn detect_default_gateways(
) -> Result<(Option<(NET_LUID_LH, Ipv4Addr)>, Option<(NET_LUID_LH, Ipv6Addr)>), String> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        let err = GetIpForwardTable2(AF_UNSPEC, &mut table);
        if err != 0 {
            return Err(format!("GetIpForwardTable2 failed: {err}"));
        }
        if table.is_null() {
            return Err("GetIpForwardTable2 returned null".into());
        }

        let num = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), num);

        let mut best_v4: Option<(u32, NET_LUID_LH, Ipv4Addr)> = None;
        let mut best_v6: Option<(u32, NET_LUID_LH, Ipv6Addr)> = None;

        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let family = row.DestinationPrefix.Prefix.si_family;
            if family == AF_INET && row.NextHop.si_family == AF_INET {
                let addr = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                if addr.is_unspecified() {
                    continue;
                }
                if best_v4.as_ref().is_none_or(|(m, _, _)| row.Metric < *m) {
                    best_v4 = Some((row.Metric, row.InterfaceLuid, addr));
                }
            } else if family == AF_INET6 && row.NextHop.si_family == AF_INET6 {
                let addr = Ipv6Addr::from(row.NextHop.Ipv6.sin6_addr.u.Byte);
                if addr.is_unspecified() {
                    continue;
                }
                if best_v6.as_ref().is_none_or(|(m, _, _)| row.Metric < *m) {
                    best_v6 = Some((row.Metric, row.InterfaceLuid, addr));
                }
            }
        }

        FreeMibTable(table as *const _);
        Ok((
            best_v4.map(|(_, luid, ip)| (luid, ip)),
            best_v6.map(|(_, luid, ip)| (luid, ip)),
        ))
    }
}

/// Adds a route entry directly via `CreateIpForwardEntry2` and returns the row for later deletion.
pub fn add_route_row(
    luid: NET_LUID_LH,
    dst_ip: IpAddr,
    prefix_len: u8,
    next_hop: IpAddr,
    metric: u32,
) -> Result<MIB_IPFORWARD_ROW2, String> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: ip_to_sockaddr(dst_ip),
            PrefixLength: prefix_len,
        };
        row.NextHop = ip_to_sockaddr(next_hop);
        row.Metric = metric;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;

        let err = CreateIpForwardEntry2(&row);
        if err != 0 && err != 5010 {
            return Err(format!("CreateIpForwardEntry2 failed: {err}"));
        }
        Ok(row)
    }
}

/// Deletes a previously added route entry via `DeleteIpForwardEntry2`.
pub fn delete_route_row(row: &MIB_IPFORWARD_ROW2) -> Result<(), String> {
    unsafe {
        let err = DeleteIpForwardEntry2(row);
        if err != 0 {
            return Err(format!("DeleteIpForwardEntry2 failed: {err}"));
        }
        Ok(())
    }
}

/// Configures (or clears when `servers` is empty) static DNS servers on `guid` via `SetInterfaceDnsSettings`.
pub fn set_interface_dns(guid: &GUID, ipv6: bool, servers: &[String]) -> Result<(), String> {
    unsafe {
        let joined = servers.join(",");
        let mut wide = to_wide_null(&joined);
        let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = DNS_SETTING_NAMESERVER as u64
            | if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0 };
        settings.NameServer = wide.as_mut_ptr();

        let err = SetInterfaceDnsSettings(*guid, &settings);
        if err != 0 {
            return Err(format!("SetInterfaceDnsSettings failed: {err}"));
        }
        Ok(())
    }
}

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

/// Flushes the Windows DNS resolver cache natively via `dnsapi.dll` (`DnsFlushResolverCache`).
pub fn flush_dns_cache() {
    let ok = unsafe { DnsFlushResolverCache() } != 0;
    if ok {
        println!("[ROUTE] * OK  | Flush DNS cache (native dnsapi)");
    } else {
        println!("[ROUTE] * ERR | Flush DNS cache (native dnsapi) failed");
    }
}
