use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

const FW_DELAY_SECS: u64 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxGateway {
    via: Option<String>,
    dev: String,
    metric: u32,
    onlink: bool,
}

#[derive(Debug, Clone)]
struct AppliedRoute {
    family: &'static str, // "-4" or "-6"
    cidr: String,
    via: Option<String>,
    dev: String,
    onlink: bool,
}

/// Guards Linux system routes and DNS settings (`ip` + `resolvectl` / `/etc/resolv.conf`),
/// restoring them cleanly on drop.
pub struct RouteGuard {
    tun_name: String,
    routes: Vec<AppliedRoute>,
    used_resolvectl: bool,
    resolv_backup: Option<(PathBuf, Vec<u8>)>,
}

impl RouteGuard {
    /// Applies system routes and DNS (compatible with Windows `RouteGuard::apply`).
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

    /// Applies system routes and Cloudflare DNS for WARP.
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

    /// Applies system routes and custom DNS servers on Linux (`x86_64` & `aarch64`).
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
        let (gw_v4, gw_v6) = detect_default_gateways()?;
        let clean = crate::ui::is_clean_mode();
        if !clean {
            println!(
                "[ROUTE] Linux gateways: v4={:?}, v6={:?}",
                gw_v4.as_ref().map(|g| format!("{}@{}", g.via.as_deref().unwrap_or("link"), g.dev)),
                gw_v6.as_ref().map(|g| format!("{}@{}", g.via.as_deref().unwrap_or("link"), g.dev)),
            );
        }

        run_ip(&["link", "set", "dev", tun_name, "up"])?;

        let mut guard = Self {
            tun_name: tun_name.to_string(),
            routes: Vec::new(),
            used_resolvectl: false,
            resolv_backup: None,
        };

        // 1. Bypass routes for the active tunnel endpoint and any explicit excludes.
        let mut bypass_cidrs = vec![match endpoint_ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        }];
        for item in exclude_list {
            let trimmed = item.trim();
            if trimmed.is_empty() || trimmed == "0.0.0.0/0" || trimmed == "::/0" {
                continue;
            }
            if !bypass_cidrs.iter().any(|c| c == trimmed) {
                bypass_cidrs.push(trimmed.to_string());
            }
        }

        for cidr in bypass_cidrs {
            if cidr.contains(':') {
                if let Some(ref g6) = gw_v6 {
                    guard.add_route("-6", &cidr, g6.via.as_deref(), &g6.dev, g6.onlink)?;
                    if !clean {
                        println!("[ROUTE] + OK  | Bypass IPv6 {cidr}");
                    }
                }
            } else if let Some(ref g4) = gw_v4 {
                guard.add_route("-4", &cidr, g4.via.as_deref(), &g4.dev, g4.onlink)?;
                if !clean {
                    println!("[ROUTE] + OK  | Bypass IPv4 {cidr}");
                }
            }
        }

        // 2. Split-default routes into the TUN interface (0/1 + 128/1).
        if enable_v4 && gw_v4.is_some() {
            guard.add_route("-4", "0.0.0.0/1", None, tun_name, false)?;
            if !clean {
                println!("[ROUTE] + OK  | IPv4 route 0.0.0.0/1 -> {tun_name}");
            }
            guard.add_route("-4", "128.0.0.0/1", None, tun_name, false)?;
            if !clean {
                println!("[ROUTE] + OK  | IPv4 route 128.0.0.0/1 -> {tun_name}");
            }
        }
        if enable_v6 && gw_v6.is_some() {
            guard.add_route("-6", "::/1", None, tun_name, false)?;
            if !clean {
                println!("[ROUTE] + OK  | IPv6 route ::/1 -> {tun_name}");
            }
            guard.add_route("-6", "8000::/1", None, tun_name, false)?;
            if !clean {
                println!("[ROUTE] + OK  | IPv6 route 8000::/1 -> {tun_name}");
            }
        }

        // 3. Configure DNS (prefer systemd-resolved when /etc/resolv.conf is not foreign; fallback to /etc/resolv.conf).
        let mut all_dns = Vec::new();
        if enable_v4 {
            all_dns.extend(dns_v4.iter().cloned());
        }
        if enable_v6 {
            all_dns.extend(dns_v6.iter().cloned());
        }
        if !all_dns.is_empty() {
            if is_systemd_resolved_active() && configure_resolvectl(tun_name, &all_dns).is_ok() {
                guard.used_resolvectl = true;
                if !clean {
                    println!("[ROUTE] + OK  | DNS via systemd-resolved on {tun_name} ({})", all_dns.join(", "));
                }
            } else if let Ok(backup) = write_resolv_conf(Path::new("/etc/resolv.conf"), &all_dns) {
                guard.resolv_backup = Some((PathBuf::from("/etc/resolv.conf"), backup));
                if !clean {
                    println!("[ROUTE] + OK  | DNS via /etc/resolv.conf ({})", all_dns.join(", "));
                }
            } else {
                eprintln!("[ROUTE] ! WARN | Could not configure Linux DNS automatically");
            }
        }

        Ok(guard)
    }

    fn add_route(
        &mut self,
        family: &'static str,
        cidr: &str,
        via: Option<&str>,
        dev: &str,
        onlink: bool,
    ) -> Result<(), String> {
        let mut args = vec![family, "route", "replace", cidr];
        if let Some(gw) = via {
            args.push("via");
            args.push(gw);
        }
        args.push("dev");
        args.push(dev);
        if onlink {
            args.push("onlink");
        }
        run_ip(&args)?;
        self.routes.push(AppliedRoute {
            family,
            cidr: cidr.to_string(),
            via: via.map(str::to_string),
            dev: dev.to_string(),
            onlink,
        });
        Ok(())
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let clean = crate::ui::is_clean_mode();
        if !clean {
            println!("[ROUTE] Cleaning up Linux routes and DNS...");
        }
        for r in self.routes.iter().rev() {
            let mut args = vec![r.family, "route", "del", r.cidr.as_str()];
            if let Some(ref gw) = r.via {
                args.push("via");
                args.push(gw.as_str());
            }
            args.push("dev");
            args.push(r.dev.as_str());
            if r.onlink {
                args.push("onlink");
            }
            let _ = run_ip(&args);
            if !clean {
                println!("[ROUTE] - OK  | {} route {} -> {}", r.family, r.cidr, r.dev);
            }
        }
        if self.used_resolvectl {
            let _ = Command::new("resolvectl").args(["revert", &self.tun_name]).status();
            let _ = Command::new("resolvectl").arg("flush-caches").status();
            if !clean {
                println!("[ROUTE] - OK  | Reverted systemd-resolved on {}", self.tun_name);
            }
        }
        if let Some((ref path, ref orig)) = self.resolv_backup {
            let _ = std::fs::write(path, orig);
            if !clean {
                println!("[ROUTE] - OK  | Restored {}", path.display());
            }
        }
        if !clean {
            println!("[ROUTE] Cleanup complete.");
        }
    }
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute `ip {}`: {e}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("`ip {}` failed: {}", args.join(" "), stderr.trim()));
    }
    Ok(())
}

fn detect_default_gateways() -> Result<(Option<LinuxGateway>, Option<LinuxGateway>), String> {
    let v4 = query_default_gateway("-4");
    let v6 = query_default_gateway("-6");
    if v4.is_none() && v6.is_none() {
        return Err("Could not detect default IPv4 or IPv6 gateway via `ip route`".to_string());
    }
    Ok((v4, v6))
}

fn query_default_gateway(family: &str) -> Option<LinuxGateway> {
    let out = Command::new("ip")
        .args([family, "route", "show", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .filter_map(parse_default_route_line)
        .min_by_key(|g| g.metric)
}

/// Parses a single line of `ip -4/-6 route show default` output.
fn parse_default_route_line(line: &str) -> Option<LinuxGateway> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("default") {
        return None;
    }
    let mut via = None;
    let mut dev = None;
    let mut metric = 0u32;
    let mut onlink = false;
    let mut i = 1;
    while i < tokens.len() {
        match tokens[i] {
            "via" => {
                if let Some(v) = tokens.get(i + 1) {
                    via = Some((*v).to_string());
                    i += 2;
                    continue;
                }
            }
            "dev" => {
                if let Some(d) = tokens.get(i + 1) {
                    dev = Some((*d).to_string());
                    i += 2;
                    continue;
                }
            }
            "metric" => {
                if let Some(m) = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    metric = m;
                    i += 2;
                    continue;
                }
            }
            "onlink" => {
                onlink = true;
            }
            _ => {}
        }
        i += 1;
    }
    Some(LinuxGateway {
        via,
        dev: dev?,
        metric,
        onlink,
    })
}

fn is_systemd_resolved_active() -> bool {
    if let Ok(resolved_path) = std::fs::canonicalize("/etc/resolv.conf") {
        if resolved_path.to_string_lossy().contains("systemd") {
            return true;
        }
    }
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| s.lines().any(|l| l.trim() == "nameserver 127.0.0.53"))
        .unwrap_or(false)
}

fn configure_resolvectl(tun_name: &str, dns_servers: &[String]) -> Result<(), String> {
    let mut args = vec!["dns", tun_name];
    for d in dns_servers {
        args.push(d.as_str());
    }
    let st1 = Command::new("resolvectl")
        .args(&args)
        .output()
        .map_err(|e| format!("resolvectl dns failed: {e}"))?;
    if !st1.status.success() {
        return Err(String::from_utf8_lossy(&st1.stderr).trim().to_string());
    }
    let st2 = Command::new("resolvectl")
        .args(["domain", tun_name, "~."])
        .output()
        .map_err(|e| format!("resolvectl domain failed: {e}"))?;
    if !st2.status.success() {
        return Err(String::from_utf8_lossy(&st2.stderr).trim().to_string());
    }
    let _ = Command::new("resolvectl").arg("flush-caches").status();
    Ok(())
}

fn write_resolv_conf(path: &Path, dns_servers: &[String]) -> Result<Vec<u8>, String> {
    let backup = std::fs::read(path).unwrap_or_default();
    let mut content = String::from("# Configured by warp-lite\n");
    for d in dns_servers {
        content.push_str("nameserver ");
        content.push_str(d);
        content.push('\n');
    }
    std::fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_route_default_lines_and_picks_lowest_metric() {
        let g1 = parse_default_route_line("default via 192.168.1.1 dev eth0 proto dhcp metric 100").unwrap();
        assert_eq!(g1.via.as_deref(), Some("192.168.1.1"));
        assert_eq!(g1.dev, "eth0");
        assert_eq!(g1.metric, 100);
        assert!(!g1.onlink);

        let g2 = parse_default_route_line("default via fe80::306a:f1ff:fe79:7b6a dev eth1 proto kernel metric 4151 onlink pref medium").unwrap();
        assert_eq!(g2.via.as_deref(), Some("fe80::306a:f1ff:fe79:7b6a"));
        assert_eq!(g2.dev, "eth1");
        assert_eq!(g2.metric, 4151);
        assert!(g2.onlink);

        let g3 = parse_default_route_line("default dev ppp0 scope link").unwrap();
        assert_eq!(g3.via, None);
        assert_eq!(g3.dev, "ppp0");
        assert_eq!(g3.metric, 0);

        assert!(parse_default_route_line("192.168.1.0/24 dev eth0").is_none());
    }

    #[test]
    fn resolv_conf_backup_and_restore_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "warp_lite_linux_resolv_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        std::fs::write(&path, "nameserver 8.8.8.8\n").unwrap();

        let backup = write_resolv_conf(&path, &["1.1.1.1".into(), "2606:4700:4700::1111".into()]).unwrap();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("nameserver 1.1.1.1\n"));
        assert!(updated.contains("nameserver 2606:4700:4700::1111\n"));

        std::fs::write(&path, backup).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "nameserver 8.8.8.8\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
