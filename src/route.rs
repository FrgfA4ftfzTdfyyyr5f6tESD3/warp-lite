use std::net::IpAddr;

#[cfg(target_os = "windows")]
#[derive(Clone, Copy)]
enum CidrNet {
    V4(std::net::Ipv4Addr, u8),
    V6(std::net::Ipv6Addr, u8),
}

#[cfg(target_os = "windows")]
impl CidrNet {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4, 32),
            IpAddr::V6(v6) => Self::V6(v6, 128),
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        let (addr_str, prefix_str) = raw.split_once('/')?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        match addr_str.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if prefix <= 32 => Some(Self::V4(v4, prefix)),
            IpAddr::V6(v6) if prefix <= 128 => Some(Self::V6(v6, prefix)),
            _ => None,
        }
    }
}

#[cfg(target_os = "windows")]
use crate::route_windows::{
    add_route_row, delete_route_row, detect_default_gateways, flush_dns_cache,
    interface_luid_and_guid, set_interface_dns,
};
#[cfg(target_os = "windows")]
use crate::wfp_windows::WfpDnsGuard;
#[cfg(target_os = "windows")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "windows")]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
#[cfg(target_os = "windows")]
use std::thread;
#[cfg(target_os = "windows")]
use std::time::Duration;
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2;
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
#[cfg(target_os = "windows")]
use windows_sys::core::GUID;

#[cfg(target_os = "windows")]
#[allow(dead_code)]
const FW_DELAY_SECS: u64 = 20;

/// Guards system routes, DNS settings, and dynamic WFP DNS-leak rules, restoring them on drop.
pub struct RouteGuard {
    #[cfg(target_os = "windows")]
    routes: Vec<(String, MIB_IPFORWARD_ROW2)>,
    #[cfg(target_os = "windows")]
    dns_reset: Option<(GUID, bool, bool)>,
    #[cfg(target_os = "windows")]
    wfp_guard: Arc<Mutex<Option<WfpDnsGuard>>>,
    #[cfg(target_os = "windows")]
    fw_cancel: Arc<AtomicBool>,
}

impl RouteGuard {
    /// Applies system routes, DNS, and delayed firewall rules (used by QUIC/H3).
    #[cfg(target_os = "windows")]
    #[allow(dead_code)]
    pub fn apply(
        tun_name: &str,
        endpoint_ip: IpAddr,
        exclude_list: &[String],
        enable_fw: bool,
    ) -> Result<Self, String> {
        let fw_delay = if enable_fw { Some(FW_DELAY_SECS) } else { None };
        Self::apply_with_fw(tun_name, endpoint_ip, exclude_list, fw_delay)
    }

    /// Applies system routes, DNS, and optional immediate or delayed firewall rules for WARP.
    #[cfg(target_os = "windows")]
    pub fn apply_with_fw(
        tun_name: &str,
        endpoint_ip: IpAddr,
        exclude_list: &[String],
        fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        let dns_v4 = ["1.1.1.1".to_string(), "1.0.0.1".to_string()];
        let dns_v6 = ["2606:4700:4700::1111".to_string()];
        Self::apply_custom(
            tun_name,
            endpoint_ip,
            exclude_list,
            true,
            true,
            &dns_v4,
            &dns_v6,
            fw_delay_secs,
        )
    }

    /// Applies system routes, custom DNS servers, and optional firewall rules for any tunnel profile.
    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    pub fn apply_custom(
        tun_name: &str,
        endpoint_ip: IpAddr,
        exclude_list: &[String],
        enable_v4: bool,
        enable_v6: bool,
        dns_v4: &[String],
        dns_v6: &[String],
        fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        let mut routes: Vec<(String, MIB_IPFORWARD_ROW2)> = Vec::new();
        let (gw_v4, gw_v6) = detect_default_gateways()?;
        let gw_v4 = gw_v4.ok_or_else(|| "Could not detect default IPv4 gateway".to_string())?;
        let (tun_luid, tun_guid) = interface_luid_and_guid(tun_name)?;

        println!(
            "[ROUTE] Native IPHelper: gw_v4={}, gw_v6={:?}",
            gw_v4.1,
            gw_v6.as_ref().map(|(_, ip)| ip)
        );

        let mut push_route = |label: String,
                              luid: NET_LUID_LH,
                              dst: IpAddr,
                              prefix: u8,
                              nh: IpAddr,
                              metric: u32|
         -> Result<(), String> {
            match add_route_row(luid, dst, prefix, nh, metric) {
                Ok(row) => {
                    println!("[ROUTE] + OK  | {label}");
                    routes.push((label, row));
                    Ok(())
                }
                Err(e) => {
                    println!("[ROUTE] + ERR | {label} -> {e}");
                    Err(e)
                }
            }
        };

        add_bypass_net(CidrNet::from_ip(endpoint_ip), gw_v4, gw_v6, &mut push_route)?;

        for entry in exclude_list {
            let s = entry.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(net) = CidrNet::parse(s) {
                add_bypass_net(net, gw_v4, gw_v6, &mut push_route)?;
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                add_bypass_net(CidrNet::from_ip(ip), gw_v4, gw_v6, &mut push_route)?;
            } else {
                eprintln!("[ROUTE] Warning: invalid exclude entry ignored: {s}");
            }
        }

        if enable_v4 {
            for (dst, label) in [
                (
                    Ipv4Addr::new(0, 0, 0, 0),
                    format!("IPv4 route 0.0.0.0/1 -> {tun_name}"),
                ),
                (
                    Ipv4Addr::new(128, 0, 0, 0),
                    format!("IPv4 route 128.0.0.0/1 -> {tun_name}"),
                ),
            ] {
                push_route(
                    label,
                    tun_luid,
                    IpAddr::V4(dst),
                    1,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    5,
                )?;
            }
        }

        if enable_v6 {
            for (dst, label) in [
                (Ipv6Addr::UNSPECIFIED, format!("IPv6 route ::/1 -> {tun_name}")),
                (
                    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
                    format!("IPv6 route 8000::/1 -> {tun_name}"),
                ),
            ] {
                let _ = push_route(
                    label,
                    tun_luid,
                    IpAddr::V6(dst),
                    1,
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    5,
                );
            }
        }

        let has_v4_dns = !dns_v4.is_empty();
        if has_v4_dns {
            match set_interface_dns(&tun_guid, false, dns_v4) {
                Ok(()) => println!(
                    "[ROUTE] + OK  | IPv4 DNS on {tun_name} ({})",
                    dns_v4.join(", ")
                ),
                Err(e) => {
                    println!("[ROUTE] + ERR | IPv4 DNS on {tun_name} -> {e}");
                    return Err(e);
                }
            }
        }

        let has_v6_dns = !dns_v6.is_empty();
        if has_v6_dns {
            match set_interface_dns(&tun_guid, true, dns_v6) {
                Ok(()) => println!(
                    "[ROUTE] + OK  | IPv6 DNS on {tun_name} ({})",
                    dns_v6.join(", ")
                ),
                Err(e) => println!("[ROUTE] + ERR | IPv6 DNS on {tun_name} -> {e}"),
            }
        }

        println!("[ROUTE] System routes & DNS configured natively on `{tun_name}`");

        let allowed_dns: Vec<IpAddr> = dns_v4
            .iter()
            .chain(dns_v6.iter())
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();

        let fw_cancel = Arc::new(AtomicBool::new(false));
        let wfp_guard = Arc::new(Mutex::new(None));
        match fw_delay_secs {
            Some(0) => apply_wfp_rules(&wfp_guard, &allowed_dns),
            Some(delay_secs) => spawn_delayed_fw_rules(
                Arc::clone(&fw_cancel),
                Arc::clone(&wfp_guard),
                allowed_dns,
                delay_secs,
            ),
            None => println!("[FW] Skipping DNS leak firewall rules."),
        }

        Ok(Self {
            routes,
            dns_reset: Some((tun_guid, has_v4_dns, has_v6_dns)),
            wfp_guard,
            fw_cancel,
        })
    }

    /// Stub route configuration for non-Windows targets.
    #[cfg(not(target_os = "windows"))]
    #[allow(dead_code)]
    pub fn apply(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _enable_fw: bool,
    ) -> Result<Self, String> {
        Ok(Self {})
    }

    /// Stub route configuration with firewall delay for non-Windows targets.
    #[cfg(not(target_os = "windows"))]
    pub fn apply_with_fw(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        Ok(Self {})
    }

    /// Stub custom route configuration for non-Windows targets.
    #[cfg(not(target_os = "windows"))]
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn apply_custom(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _enable_v4: bool,
        _enable_v6: bool,
        _dns_v4: &[String],
        _dns_v6: &[String],
        _fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        Ok(Self {})
    }
}

impl Drop for RouteGuard {
    /// Cancels pending firewall tasks, drops the dynamic WFP session, and reverts routes and DNS.
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.fw_cancel.store(true, Ordering::SeqCst);
            println!("[ROUTE] Cleaning up WFP firewall rules and native routes...");

            if let Ok(mut guard) = self.wfp_guard.lock() {
                if guard.take().is_some() {
                    println!("[ROUTE] - OK  | WFP dynamic DNS leak session closed");
                }
            }

            if let Some((guid, reset_v4, reset_v6)) = self.dns_reset.take() {
                if reset_v6 {
                    let _ = set_interface_dns(&guid, true, &[]);
                }
                if reset_v4 {
                    let _ = set_interface_dns(&guid, false, &[]);
                }
            }

            for (label, row) in self.routes.iter().rev() {
                match delete_route_row(row) {
                    Ok(()) => println!("[ROUTE] - OK  | {label}"),
                    Err(e) => println!("[ROUTE] - ERR | {label} -> {e}"),
                }
            }

            flush_dns_cache();
            println!("[ROUTE] Cleanup complete.");
        }
    }
}

/// Adds an IPv4 or IPv6 bypass route via the original physical gateway.
#[cfg(target_os = "windows")]
fn add_bypass_net<F>(
    net: CidrNet,
    gw_v4: (NET_LUID_LH, Ipv4Addr),
    gw_v6: Option<(NET_LUID_LH, Ipv6Addr)>,
    push_route: &mut F,
) -> Result<(), String>
where
    F: FnMut(String, NET_LUID_LH, IpAddr, u8, IpAddr, u32) -> Result<(), String>,
{
    match net {
        CidrNet::V4(ip, prefix) => {
            let mask_bits: u32 = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let net_ip = Ipv4Addr::from(u32::from(ip) & mask_bits);
            push_route(
                format!("Bypass IPv4 {net_ip}/{prefix}"),
                gw_v4.0,
                IpAddr::V4(net_ip),
                prefix,
                IpAddr::V4(gw_v4.1),
                1,
            )
        }
        CidrNet::V6(ip, prefix) => {
            if let Some((iface_luid, nh)) = gw_v6 {
                let mask_bits: u128 = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                let net_ip = Ipv6Addr::from(u128::from(ip) & mask_bits);
                let _ = push_route(
                    format!("Bypass IPv6 {net_ip}/{prefix}"),
                    iface_luid,
                    IpAddr::V6(net_ip),
                    prefix,
                    IpAddr::V6(nh),
                    1,
                );
            }
            Ok(())
        }
    }
}

/// Spawns a background thread that activates the dynamic WFP DNS-leak guard after `delay_secs`.
#[cfg(target_os = "windows")]
fn spawn_delayed_fw_rules(
    fw_cancel: Arc<AtomicBool>,
    wfp_guard: Arc<Mutex<Option<WfpDnsGuard>>>,
    allowed_dns: Vec<IpAddr>,
    delay_secs: u64,
) {
    thread::spawn(move || {
        println!(
            "[FW] DNS leak protection rules will be applied in {}s (safe window for tunnel migration)...",
            delay_secs
        );
        for _ in 0..(delay_secs * 5) {
            if fw_cancel.load(Ordering::SeqCst) {
                println!("[FW] Cancelled before applying firewall rules.");
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
        if fw_cancel.load(Ordering::SeqCst) {
            return;
        }
        apply_wfp_rules(&wfp_guard, &allowed_dns);
    });
}

/// Activates the dynamic WFP DNS-leak guard and flushes DNS cache.
#[cfg(target_os = "windows")]
fn apply_wfp_rules(wfp_guard: &Arc<Mutex<Option<WfpDnsGuard>>>, allowed_dns: &[IpAddr]) {
    match WfpDnsGuard::enable(allowed_dns) {
        Ok(guard) => {
            if let Ok(mut slot) = wfp_guard.lock() {
                *slot = Some(guard);
            }
            flush_dns_cache();
            println!("[FW] WFP dynamic DNS leak protection is now ACTIVE.");
        }
        Err(e) => {
            println!("[FW] ERR | Failed to enable WFP DNS leak guard: {e}");
        }
    }
}
