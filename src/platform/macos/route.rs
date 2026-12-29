use std::net::IpAddr;
use std::process::Command;

const FW_DELAY_SECS: u64 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct MacGateway {
    gateway: String,
    interface: String,
}

#[derive(Debug, Clone)]
struct AppliedMacRoute {
    is_v6: bool,
    target: String,
    via_gw: Option<String>,
    interface: Option<String>,
}

/// Guards macOS `utun` routes and `networksetup` DNS settings, restoring them cleanly on drop.
pub struct RouteGuard {
    routes: Vec<AppliedMacRoute>,
    dns_backup: Option<(String, Vec<String>)>, // (service_name, previous_dns_or_empty)
}

impl RouteGuard {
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

    #[allow(clippy::too_many_arguments)]
    pub fn apply_custom(
        tun_name: &str,
        endpoint_ip: IpAddr,
        exclude_list: &[String],
        enable_v4: bool,
        enable_v6: bool,
        dns_v4: &[String],
        dns_v6: &[String],
        _fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        let eff_tun = if tun_name == "warp0" {
            crate::tun_dev::active_tun_name()
        } else {
            tun_name.to_string()
        };

        let gw_v4 = query_default_gateway(false);
        let gw_v6 = query_default_gateway(true);
        if gw_v4.is_none() && gw_v6.is_none() {
            return Err("Could not detect default IPv4 or IPv6 gateway via `route -n get`".to_string());
        }
        println!(
            "[ROUTE] macOS gateways: v4={:?}, v6={:?} (tun={eff_tun})",
            gw_v4.as_ref().map(|g| format!("{}@{}", g.gateway, g.interface)),
            gw_v6.as_ref().map(|g| format!("{}@{}", g.gateway, g.interface)),
        );

        let _ = Command::new("ifconfig").args([&eff_tun, "up"]).status();

        let mut guard = Self {
            routes: Vec::new(),
            dns_backup: None,
        };

        // 1. Bypass routes for tunnel endpoint + exclude_list.
        let mut bypass_targets = vec![match endpoint_ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        }];
        for item in exclude_list {
            let trimmed = item.trim();
            if trimmed.is_empty() || trimmed == "0.0.0.0/0" || trimmed == "::/0" {
                continue;
            }
            if !bypass_targets.iter().any(|c| c == trimmed) {
                bypass_targets.push(trimmed.to_string());
            }
        }

        for target in bypass_targets {
            if target.contains(':') {
                if let Some(ref g6) = gw_v6 {
                    guard.add_route(true, &target, Some(&g6.gateway), None)?;
                    println!("[ROUTE] + OK  | Bypass IPv6 {target}");
                }
            } else if let Some(ref g4) = gw_v4 {
                guard.add_route(false, &target, Some(&g4.gateway), None)?;
                println!("[ROUTE] + OK  | Bypass IPv4 {target}");
            }
        }

        // 2. Split-default routes into utunX.
        if enable_v4 && gw_v4.is_some() {
            guard.add_route(false, "0.0.0.0/1", None, Some(&eff_tun))?;
            println!("[ROUTE] + OK  | IPv4 route 0.0.0.0/1 -> {eff_tun}");
            guard.add_route(false, "128.0.0.0/1", None, Some(&eff_tun))?;
            println!("[ROUTE] + OK  | IPv4 route 128.0.0.0/1 -> {eff_tun}");
        }
        if enable_v6 && gw_v6.is_some() {
            guard.add_route(true, "::/1", None, Some(&eff_tun))?;
            println!("[ROUTE] + OK  | IPv6 route ::/1 -> {eff_tun}");
            guard.add_route(true, "8000::/1", None, Some(&eff_tun))?;
            println!("[ROUTE] + OK  | IPv6 route 8000::/1 -> {eff_tun}");
        }

        // 3. Configure DNS on primary hardware service via networksetup.
        let mut all_dns = Vec::new();
        if enable_v4 {
            all_dns.extend(dns_v4.iter().cloned());
        }
        if enable_v6 {
            all_dns.extend(dns_v6.iter().cloned());
        }
        if !all_dns.is_empty() {
            let primary_dev = gw_v4
                .as_ref()
                .map(|g| g.interface.as_str())
                .or_else(|| gw_v6.as_ref().map(|g| g.interface.as_str()));
            if let Some(dev) = primary_dev {
                if let Some(service) = find_network_service_for_device(dev) {
                    let prev = get_dns_servers(&service);
                    if set_dns_servers(&service, &all_dns).is_ok() {
                        guard.dns_backup = Some((service.clone(), prev));
                        flush_macos_dns_cache();
                        println!("[ROUTE] + OK  | DNS on '{service}' ({})", all_dns.join(", "));
                    }
                }
            }
        }

        Ok(guard)
    }

    fn add_route(
        &mut self,
        is_v6: bool,
        target: &str,
        via_gw: Option<&str>,
        interface: Option<&str>,
    ) -> Result<(), String> {
        let mut args = vec!["-n", "add"];
        if is_v6 {
            args.push("-inet6");
        }
        args.push("-net");
        args.push(target);
        if let Some(gw) = via_gw {
            args.push(gw);
        } else if let Some(iface) = interface {
            args.push("-interface");
            args.push(iface);
        }
        run_route(&args)?;
        self.routes.push(AppliedMacRoute {
            is_v6,
            target: target.to_string(),
            via_gw: via_gw.map(str::to_string),
            interface: interface.map(str::to_string),
        });
        Ok(())
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        println!("[ROUTE] Cleaning up macOS routes and DNS...");
        for r in self.routes.iter().rev() {
            let mut args = vec!["-n", "delete"];
            if r.is_v6 {
                args.push("-inet6");
            }
            args.push("-net");
            args.push(r.target.as_str());
            if let Some(ref gw) = r.via_gw {
                args.push(gw.as_str());
            } else if let Some(ref iface) = r.interface {
                args.push("-interface");
                args.push(iface.as_str());
            }
            let _ = run_route(&args);
            println!("[ROUTE] - OK  | route {}", r.target);
        }
        if let Some((ref service, ref prev)) = self.dns_backup {
            if prev.is_empty() {
                let _ = Command::new("networksetup")
                    .args(["-setdnsservers", service, "empty"])
                    .status();
            } else {
                let _ = set_dns_servers(service, prev);
            }
            flush_macos_dns_cache();
            println!("[ROUTE] - OK  | Restored DNS on '{service}'");
        }
        println!("[ROUTE] Cleanup complete.");
    }
}

fn run_route(args: &[&str]) -> Result<(), String> {
    let out = Command::new("route")
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute `route {}`: {e}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("`route {}` failed: {}", args.join(" "), stderr.trim()));
    }
    Ok(())
}

fn query_default_gateway(is_v6: bool) -> Option<MacGateway> {
    let args = if is_v6 {
        vec!["-n", "get", "-inet6", "default"]
    } else {
        vec!["-n", "get", "default"]
    };
    let out = Command::new("route").args(&args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_macos_route_get(&String::from_utf8_lossy(&out.stdout))
}

fn parse_macos_route_get(stdout: &str) -> Option<MacGateway> {
    let mut gateway = None;
    let mut interface = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("gateway:") {
            gateway = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("interface:") {
            interface = Some(val.trim().to_string());
        }
    }
    Some(MacGateway {
        gateway: gateway?,
        interface: interface?,
    })
}

fn find_network_service_for_device(device: &str) -> Option<String> {
    let out = Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_networksetup_service_for_device(&String::from_utf8_lossy(&out.stdout), device)
}

fn parse_networksetup_service_for_device(stdout: &str, device: &str) -> Option<String> {
    let needle = format!("Device: {device})");
    let mut last_service: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('(') {
            if let Some((_, name)) = rest.split_once(')') {
                let svc = name.trim();
                if !svc.is_empty() && !svc.starts_with('*') {
                    last_service = Some(svc.to_string());
                }
            }
        }
        if trimmed.contains(&needle) {
            return last_service;
        }
    }
    None
}

fn get_dns_servers(service: &str) -> Vec<String> {
    let Ok(out) = Command::new("networksetup")
        .args(["-getdnsservers", service])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("There aren't any DNS Servers") {
        return Vec::new();
    }
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

fn set_dns_servers(service: &str, servers: &[String]) -> Result<(), String> {
    let mut args = vec!["-setdnsservers", service];
    for s in servers {
        args.push(s.as_str());
    }
    let out = Command::new("networksetup")
        .args(&args)
        .output()
        .map_err(|e| format!("networksetup failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn flush_macos_dns_cache() {
    let _ = Command::new("dscacheutil").arg("-flushcache").status();
    let _ = Command::new("killall").args(["-HUP", "mDNSResponder"]).status();
}
