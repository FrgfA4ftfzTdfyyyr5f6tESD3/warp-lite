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
use std::process::Command;
#[cfg(target_os = "windows")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[cfg(target_os = "windows")]
use std::thread;
#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
#[allow(dead_code)]
const FW_DELAY_SECS: u64 = 20;

#[cfg(target_os = "windows")]
const FW_RULES: [(&str, &str, &str); 4] = [
    (
        "WarpLite-BlockDNS-UDP",
        "UDP",
        "0.0.0.0-1.0.0.0,1.0.0.2-1.1.1.0,1.1.1.2-255.255.255.255",
    ),
    (
        "WarpLite-BlockDNS-TCP",
        "TCP",
        "0.0.0.0-1.0.0.0,1.0.0.2-1.1.1.0,1.1.1.2-255.255.255.255",
    ),
    (
        "WarpLite-BlockDNS-v6-UDP",
        "UDP",
        "::-2606:4700:4700::1110,2606:4700:4700::1112-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ),
    (
        "WarpLite-BlockDNS-v6-TCP",
        "TCP",
        "::-2606:4700:4700::1110,2606:4700:4700::1112-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ),
];

/// Guards system routes, DNS settings, and firewall rules, restoring them on drop.
pub struct RouteGuard {
    #[cfg(target_os = "windows")]
    undo_cmds: Vec<(String, Vec<String>)>,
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
        let mut undo_cmds: Vec<(String, Vec<String>)> = Vec::new();
        let gw_v4 = get_default_gateway_v4()?;
        let tun_idx = get_interface_index(tun_name)?;
        let gw_v6 = get_default_gateway_v6();

        println!(
            "[ROUTE] Detected gw_v4={}, tun_idx={}, gw_v6={:?}",
            gw_v4, tun_idx, gw_v6
        );

        let mut run_and_track =
            |label: &str, add_args: Vec<String>, del_args: Vec<String>| -> Result<(), String> {
                if run_logged("+", label, &add_args) {
                    undo_cmds.push((label.to_string(), del_args));
                }
                Ok(())
            };

        add_bypass_net(CidrNet::from_ip(endpoint_ip), &gw_v4, gw_v6.as_ref(), &mut run_and_track)?;

        for entry in exclude_list {
            let s = entry.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(net) = CidrNet::parse(s) {
                add_bypass_net(net, &gw_v4, gw_v6.as_ref(), &mut run_and_track)?;
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                add_bypass_net(CidrNet::from_ip(ip), &gw_v4, gw_v6.as_ref(), &mut run_and_track)?;
            } else {
                eprintln!("[ROUTE] Warning: invalid exclude entry ignored: {}", s);
            }
        }

        if enable_v4 {
            let idx_str = tun_idx.to_string();
            for prefix in ["0.0.0.0", "128.0.0.0"] {
                run_and_track(
                    &format!("IPv4 route {prefix}/1 -> {tun_name}"),
                    strs(&[
                        "route", "add", prefix, "mask", "128.0.0.0", "0.0.0.0", "if", &idx_str,
                        "metric", "5",
                    ]),
                    strs(&["route", "delete", prefix, "mask", "128.0.0.0"]),
                )?;
            }
        }

        if enable_v6 {
            let iface_arg = format!("interface={tun_name}");
            for prefix in ["::/1", "8000::/1"] {
                run_and_track(
                    &format!("IPv6 route {prefix} -> {tun_name}"),
                    strs(&[
                        "netsh", "interface", "ipv6", "add", "route", prefix, &iface_arg, "metric=5",
                    ]),
                    strs(&["netsh", "interface", "ipv6", "delete", "route", prefix, &iface_arg]),
                )?;
            }
        }

        let dns_name_arg = format!("name={tun_name}");
        if let Some((first_v4, rest_v4)) = dns_v4.split_first() {
            let addr_arg = format!("address={first_v4}");
            run_and_track(
                &format!("IPv4 DNS on {tun_name} ({first_v4})"),
                strs(&[
                    "netsh", "interface", "ipv4", "set", "dns", &dns_name_arg, "source=static",
                    &addr_arg, "register=none", "validate=no",
                ]),
                strs(&["netsh", "interface", "ipv4", "set", "dns", &dns_name_arg, "source=dhcp"]),
            )?;
            for (idx, extra) in rest_v4.iter().enumerate() {
                let extra_arg = format!("address={extra}");
                let idx_arg = format!("index={}", idx + 2);
                run_logged(
                    "+",
                    &format!("IPv4 DNS #{} on {tun_name} ({extra})", idx + 2),
                    &strs(&[
                        "netsh", "interface", "ipv4", "add", "dns", &dns_name_arg, &extra_arg,
                        &idx_arg, "validate=no",
                    ]),
                );
            }
        }

        if let Some((first_v6, rest_v6)) = dns_v6.split_first() {
            let addr_arg = format!("address={first_v6}");
            run_and_track(
                &format!("IPv6 DNS on {tun_name} ({first_v6})"),
                strs(&[
                    "netsh", "interface", "ipv6", "set", "dns", &dns_name_arg, "source=static",
                    &addr_arg, "register=none", "validate=no",
                ]),
                strs(&["netsh", "interface", "ipv6", "set", "dns", &dns_name_arg, "source=dhcp"]),
            )?;
            for (idx, extra) in rest_v6.iter().enumerate() {
                let extra_arg = format!("address={extra}");
                let idx_arg = format!("index={}", idx + 2);
                run_logged(
                    "+",
                    &format!("IPv6 DNS #{} on {tun_name} ({extra})", idx + 2),
                    &strs(&[
                        "netsh", "interface", "ipv6", "add", "dns", &dns_name_arg, &extra_arg,
                        &idx_arg, "validate=no",
                    ]),
                );
            }
        }

        println!(
            "[ROUTE] System routes & DNS configured on `{}` (ifIndex {})",
            tun_name, tun_idx
        );

        let fw_cancel = Arc::new(AtomicBool::new(false));
        match fw_delay_secs {
            Some(0) => apply_fw_rules(),
            Some(delay_secs) => spawn_delayed_fw_rules(Arc::clone(&fw_cancel), delay_secs),
            None => println!("[FW] Skipping DNS leak firewall rules."),
        }

        Ok(Self {
            undo_cmds,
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
    #[allow(clippy::too_many_arguments)]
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
    /// Cancels pending firewall tasks and reverts all applied firewall rules, routes, and DNS settings.
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.fw_cancel.store(true, Ordering::SeqCst);
            println!("[ROUTE] Cleaning up firewall rules and routes...");

            for (rule_name, _, _) in FW_RULES {
                let name_arg = format!("name={rule_name}");
                run_logged(
                    "-",
                    &format!("FW {rule_name}"),
                    &strs(&["netsh", "advfirewall", "firewall", "delete", "rule", &name_arg]),
                );
            }

            for (label, cmd) in self.undo_cmds.iter().rev() {
                run_logged("-", label, cmd);
            }

            run_logged("-", "Flush DNS cache", &strs(&["ipconfig", "/flushdns"]));
            println!("[ROUTE] Cleanup complete.");
        }
    }
}

/// Converts a slice of string slices into owned `String` arguments for `Command`.
#[cfg(target_os = "windows")]
fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Adds an IPv4 or IPv6 bypass route via the original physical gateway and records its undo command.
#[cfg(target_os = "windows")]
fn add_bypass_net<F>(
    net: CidrNet,
    gw_v4: &str,
    gw_v6: Option<&(String, String)>,
    run_and_track: &mut F,
) -> Result<(), String>
where
    F: FnMut(&str, Vec<String>, Vec<String>) -> Result<(), String>,
{
    match net {
        CidrNet::V4(ip, prefix) => {
            let mask_bits: u32 = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let net_ip = std::net::Ipv4Addr::from(u32::from(ip) & mask_bits);
            let mask_ip = std::net::Ipv4Addr::from(mask_bits);
            let addr = net_ip.to_string();
            let mask = mask_ip.to_string();
            run_and_track(
                &format!("Bypass IPv4 {addr}/{prefix}"),
                strs(&["route", "add", &addr, "mask", &mask, gw_v4, "metric", "1"]),
                strs(&["route", "delete", &addr, "mask", &mask]),
            )
        }
        CidrNet::V6(ip, prefix) => {
            if let Some((iface, nh)) = gw_v6 {
                let mask_bits: u128 = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                let net_ip = std::net::Ipv6Addr::from(u128::from(ip) & mask_bits);
                let prefix = format!("{net_ip}/{prefix}");
                let iface_arg = format!("interface={iface}");
                let nh_arg = format!("nexthop={nh}");
                for store in ["store=persistent", "store=active"] {
                    let _ = Command::new("netsh")
                        .args(["interface", "ipv6", "delete", "route", &prefix, &iface_arg, store])
                        .output();
                }

                run_and_track(
                    &format!("Bypass IPv6 {prefix}"),
                    strs(&[
                        "netsh", "interface", "ipv6", "add", "route", &prefix, &iface_arg,
                        &nh_arg, "metric=1", "store=active",
                    ]),
                    strs(&[
                        "netsh", "interface", "ipv6", "delete", "route", &prefix, &iface_arg,
                        "store=active",
                    ]),
                )?;
            }
            Ok(())
        }
    }
}

/// Spawns a background thread that applies DNS-leak firewall rules after `delay_secs` unless cancelled.
#[cfg(target_os = "windows")]
fn spawn_delayed_fw_rules(fw_cancel: Arc<AtomicBool>, delay_secs: u64) {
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
        apply_fw_rules();
    });
}

/// Applies outbound port-53 Windows Firewall rules allowing only Cloudflare DNS and flushes DNS cache.
#[cfg(target_os = "windows")]
fn apply_fw_rules() {
    for (rule_name, proto, remote_ip) in FW_RULES {
        let name_arg = format!("name={rule_name}");
        let _ = Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &name_arg])
            .output();

        let proto_arg = format!("protocol={proto}");
        let ip_arg = format!("remoteip={remote_ip}");
        run_logged(
            "+",
            &format!("FW {rule_name}"),
            &strs(&[
                "netsh", "advfirewall", "firewall", "add", "rule", &name_arg, "dir=out",
                "action=block", &proto_arg, "remoteport=53", &ip_arg,
            ]),
        );
    }
    run_logged("+", "Flush DNS cache", &strs(&["ipconfig", "/flushdns"]));
    println!("[FW] DNS leak protection is now ACTIVE.");
}

/// Looks up the Windows IPv4 interface index for the named network adapter.
#[cfg(target_os = "windows")]
fn get_interface_index(name: &str) -> Result<u32, String> {
    let out = Command::new("netsh")
        .args(["interface", "ipv4", "show", "interfaces"])
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.trim_end().ends_with(name) {
            if let Some(first) = line.split_whitespace().next() {
                if let Ok(idx) = first.parse::<u32>() {
                    return Ok(idx);
                }
            }
        }
    }
    Err(format!("Interface `{}` not found", name))
}

/// Detects the current default IPv4 gateway via PowerShell `Get-NetRoute`.
#[cfg(target_os = "windows")]
fn get_default_gateway_v4() -> Result<String, String> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    let gw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if gw.is_empty() {
        Err("Could not detect default IPv4 gateway".into())
    } else {
        Ok(gw)
    }
}

/// Detects the current default IPv6 interface alias and next-hop gateway via PowerShell.
#[cfg(target_os = "windows")]
fn get_default_gateway_v6() -> Option<(String, String)> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "$r = Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1; if ($r) { \"$($r.InterfaceAlias)|$($r.NextHop)\" }",
        ])
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut parts = line.split('|');
    let iface = parts.next()?.to_string();
    let nh = parts.next()?.to_string();
    if iface.is_empty() || nh.is_empty() {
        None
    } else {
        Some((iface, nh))
    }
}

/// Executes a system command and prints a formatted status line.
#[cfg(target_os = "windows")]
fn run_logged(op: &str, label: &str, args: &[String]) -> bool {
    match Command::new(&args[0]).args(&args[1..]).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout)
                .trim()
                .replace(['\r', '\n'], " ");
            let stderr = String::from_utf8_lossy(&out.stderr)
                .trim()
                .replace(['\r', '\n'], " ");
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            if out.status.success() {
                if detail.is_empty() {
                    println!("[ROUTE] {} OK  | {}", op, label);
                } else {
                    println!("[ROUTE] {} OK  | {} -> {}", op, label, detail);
                }
                true
            } else {
                println!("[ROUTE] {} ERR | {} -> {}", op, label, detail);
                false
            }
        }
        Err(e) => {
            println!("[ROUTE] {} ERR | {} -> failed to spawn: {}", op, label, e);
            false
        }
    }
}
