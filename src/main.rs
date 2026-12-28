use crate::error::{Context, Result};
use socket2::SockRef;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tokio::net::UdpSocket;

mod bridge;
mod cli;
mod config;
mod datagram;
mod dpi_bypass;
mod error;
mod icmp;
mod json;
mod lab;
mod masque_h2;
mod masque_h3;
mod net_raw;
mod packet;
mod platform;
mod providers;
mod register;
mod route;
mod scan;
mod tls;
mod tun_dev;
mod util;
mod wireguard;

const CONFIG_PATH: &str = "config.json";
//const MASQUE_SERVER_NAME: &str = "consumer-masque.cloudflareclient.com";
const MASQUE_SERVER_NAME: &str = "speed.cloudflare.com";
const MASQUE_AUTHORITY: &str = "cloudflareaccess.com";
const DEFAULT_ENDPOINT_PORT: u16 = 443;

/// Runs the `warp-lite` MASQUE client entry point.
#[tokio::main]
async fn main() -> Result<()> {
    let _timer_guard = platform::TimerResolutionGuard::new();
    let Some(args) = cli::handle_cli(CONFIG_PATH).await? else {
        return Ok(());
    };
    let cover_replay = args
        .cover_file
        .as_deref()
        .map(|p| dpi_bypass::cover::CoverReplay::load(Path::new(p)).map(Arc::new))
        .transpose()?;

    if args.nat64 && (args.proton || args.wg_conf.is_some()) {
        if !args.roam {
            bail!(
                "3-tunnel NAT64 migration requires --roam (e.g. `connect --h2 --roam --proton --nat64 --h3`)"
            );
        }
        if !args.h3 {
            bail!(
                "--nat64 with --wg-conf/--proton requires --h3 (Mode 3: H2 -> WG2 -> NAT64 -> WARP H3, then migrate onto H2 -> NAT64)"
            );
        }
    }

    let prefer_ipv6_override = if args.ipv4 {
        Some(false)
    } else if args.ipv6 {
        Some(true)
    } else {
        None
    };

    let proton_conf_path = if args.proton && args.wg_conf.is_none() {
        Some(
            providers::proton::ensure_wg_conf_file(
                args.proton_country.as_deref(),
                args.mtu.unwrap_or(1280),
                args.h2,
                prefer_ipv6_override,
            )
            .await?,
        )
    } else {
        None
    };
    let effective_wg_conf = args
        .wg_conf
        .as_deref()
        .or_else(|| proton_conf_path.as_deref().and_then(Path::to_str));

    if let Some(conf_path) = effective_wg_conf {
        if args.h2 {
            let mut cfg = config::Config::load_from_file(CONFIG_PATH)?;
            let sni = resolve_and_persist_sni(&mut cfg, args.sni.as_deref())?;
            let tls_material = tls::prepare_tls_material(&cfg)?;
            let h2_remote_addr = resolve_warp_endpoint(
                args.endpoint.as_deref(),
                cfg.endpoint.as_deref(),
                &cfg.endpoint_v4,
                &cfg.endpoint_v6,
                false,
                args.ipv4,
                args.ipv6,
                DEFAULT_ENDPOINT_PORT,
            )?;
            let pq_enabled = !args.no_pq;
            if args.nat64 {
                if !args.roam {
                    bail!("3-tunnel NAT64 migration requires --roam (e.g. `connect --h2 --roam --proton --nat64 --h3`)");
                }
                if !args.h3 {
                    bail!("--nat64 with --wg-conf/--proton requires --h3 (Mode 3: H2 -> WG2 -> NAT64 -> WARP H3, then migrate onto H2 -> NAT64)");
                }
                return lab::nat64_chain::run_nat64_h3_migrate(
                    h2_remote_addr,
                    &sni,
                    MASQUE_AUTHORITY,
                    &mut cfg,
                    &tls_material,
                    &args,
                    Path::new(conf_path),
                    pq_enabled,
                )
                .await;
            }
            if args.h3 {
                if !args.roam {
                    bail!("3-tunnel migration to WARP H3 requires --roam (e.g. `connect --h2 --roam --proton --h3`)");
                }
                return lab::warp_h3_migrate::run_warp_h3_migrate_over_h2_chain(
                    h2_remote_addr,
                    &sni,
                    MASQUE_AUTHORITY,
                    &cfg,
                    &tls_material,
                    &args,
                    Path::new(conf_path),
                    pq_enabled,
                    cover_replay,
                )
                .await;
            }
            if args.wg_legacy {
                bail!("--wg-legacy is only supported in single-tunnel mode (`warp-lite connect --wg --wg-legacy`), not in 3-tunnel roaming");
            }
            if args.wg {
                if !args.roam {
                    bail!("3-tunnel migration to WARP WG requires --roam (e.g. `connect --h2 --roam --proton --wg`)");
                }
                return lab::warp_wg_roam::run_warp_wg_roam_over_h2_chain(
                    h2_remote_addr,
                    &sni,
                    MASQUE_AUTHORITY,
                    &cfg,
                    &tls_material,
                    &args,
                    Path::new(conf_path),
                    pq_enabled,
                    cover_replay,
                )
                .await;
            }
            if args.roam {
                return lab::wg_roam::run_wg_roam_over_h2(
                    h2_remote_addr,
                    &sni,
                    MASQUE_AUTHORITY,
                    &cfg,
                    &tls_material,
                    &args,
                    Path::new(conf_path),
                    pq_enabled,
                    cover_replay,
                )
                .await;
            }
            return lab::h2_wg_chain::run_h2_wg_chain(
                h2_remote_addr,
                &sni,
                MASQUE_AUTHORITY,
                &cfg,
                &tls_material,
                &args,
                Path::new(conf_path),
                pq_enabled,
            )
            .await;
        }
        let profile =
            wireguard::WireGuardProfile::from_conf_file(Path::new(conf_path), args.mtu)?;
        println!("[CONNECT] Connecting via WireGuard (.conf) to {} ...", profile.endpoint);
        return wireguard::run_wireguard_mode(profile, &[], cover_replay).await;
    }

    if args.nat64 {
        if !args.h2 || (args.wg == args.h3) {
            bail!("--nat64 requires --h2 together with either --wg or --h3");
        }
        if args.roam {
            bail!("2-tunnel `--h2 --nat64 --wg/--h3` is permanent and does not use `--roam`");
        }
        let mut cfg = config::Config::load_from_file(CONFIG_PATH)?;
        let sni = resolve_and_persist_sni(&mut cfg, args.sni.as_deref())?;
        let tls_material = tls::prepare_tls_material(&cfg)?;
        let h2_remote_addr = resolve_warp_endpoint(
            args.endpoint.as_deref(),
            cfg.endpoint.as_deref(),
            &cfg.endpoint_v4,
            &cfg.endpoint_v6,
            false,
            args.ipv4,
            args.ipv6,
            DEFAULT_ENDPOINT_PORT,
        )?;
        let pq_enabled = !args.no_pq;
        return lab::nat64_chain::run_nat64_chain(
            h2_remote_addr,
            &sni,
            MASQUE_AUTHORITY,
            &mut cfg,
            &tls_material,
            &args,
            pq_enabled,
        )
        .await;
    }

    let mtu = args.mtu.unwrap_or(tun_dev::TUN_MTU);
    let mut cfg = config::Config::load_from_file(CONFIG_PATH)?;
    let sni = resolve_and_persist_sni(&mut cfg, args.sni.as_deref())?;
    if args.wg || args.wg_legacy {
        let wg_cfg = cfg.wireguard.as_ref().context(
            "config.json has no `wireguard` profile; run `warp-lite register --force` first",
        )?;
        let wg_ep_sock = resolve_warp_endpoint(
            args.endpoint.as_deref(),
            wg_cfg.endpoint.as_deref(),
            &wg_cfg.endpoint_v4,
            &wg_cfg.endpoint_v6,
            true,
            args.ipv4,
            args.ipv6,
            2408,
        )?;
        let wg_ep_str = wg_ep_sock.to_string();
        let profile = wireguard::WireGuardProfile::from_warp_config(
            wg_cfg,
            Some(&wg_ep_str),
            args.ipv6,
            args.wg_legacy,
            mtu,
        )?;
        println!("[CONNECT] Connecting via WireGuard (WARP) to {} ...", profile.endpoint);
        return wireguard::run_wireguard_mode(profile, &cfg.exclude_ips, cover_replay).await;
    }

    let tls_material = tls::prepare_tls_material(&cfg)?;
    let src_ip: Ipv4Addr = parse_config_ip(&cfg.ipv4, "ipv4")?;
    let _: Ipv6Addr = parse_config_ip(&cfg.ipv6, "ipv6")?;

    let remote_addr = resolve_warp_endpoint(
        args.endpoint.as_deref(),
        cfg.endpoint.as_deref(),
        &cfg.endpoint_v4,
        &cfg.endpoint_v6,
        false,
        args.ipv4,
        args.ipv6,
        DEFAULT_ENDPOINT_PORT,
    )?;

    let pq_enabled = !args.no_pq;
    if args.h2 {
        println!("[CONNECT] Connecting via HTTP/2 (MASQUE/BoringSSL) to {remote_addr} ...");
        return run_h2_mode(remote_addr, &sni, &cfg, &tls_material, &args, mtu, pq_enabled).await;
    }

    masque_h3::run_h3_mode(
        remote_addr,
        &sni,
        MASQUE_AUTHORITY,
        src_ip,
        &cfg,
        &tls_material,
        mtu,
        pq_enabled,
        args.insecure,
        cover_replay,
    )
    .await
}

/// Resolves a WARP endpoint, preferring `endpoints.json` when no `-e` override is given.
#[allow(clippy::too_many_arguments)]
fn resolve_warp_endpoint(
    cli_ep: Option<&str>,
    saved_ep: Option<&str>,
    v4_ep: &str,
    v6_ep: &str,
    is_wg: bool,
    force_v4: bool,
    force_v6: bool,
    default_port: u16,
) -> Result<SocketAddr> {
    if cli_ep.is_none() {
        let scanned = scan::ScanEndpointsStore::scanned_candidates(is_wg, force_v4, force_v6);
        if let Some(&first) = scanned.first() {
            return Ok(first);
        }
    }
    let raw = select_primary_endpoint(cli_ep, saved_ep, v4_ep, v6_ep, force_v4, force_v6);
    parse_endpoint(raw, default_port)
}

/// Selects the primary endpoint while honoring `-4` / `-6` family constraints over saved `cfg.endpoint`.
fn select_primary_endpoint<'a>(
    cli_ep: Option<&'a str>,
    saved_ep: Option<&'a str>,
    v4_ep: &'a str,
    v6_ep: &'a str,
    force_v4: bool,
    force_v6: bool,
) -> &'a str {
    if let Some(ep) = cli_ep {
        return ep;
    }
    if let Some(ep) = saved_ep {
        if let Ok(sock) = parse_endpoint(ep, DEFAULT_ENDPOINT_PORT) {
            if (force_v6 && sock.is_ipv4()) || (force_v4 && sock.is_ipv6()) {
                return if force_v6 { v6_ep } else { v4_ep };
            }
        }
        return ep;
    }
    if force_v6 {
        v6_ep
    } else {
        v4_ep
    }
}

/// Resolves the effective TLS SNI and persists `--sni` changes to `config.json`.
fn resolve_and_persist_sni(cfg: &mut config::Config, cli_sni: Option<&str>) -> Result<String> {
    if let Some(raw) = cli_sni {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("default")
            || trimmed.eq_ignore_ascii_case("reset")
        {
            cfg.sni = None;
            cfg.save(CONFIG_PATH)?;
            println!("[CONFIG] Reset default SNI to {MASQUE_SERVER_NAME}");
            return Ok(MASQUE_SERVER_NAME.to_string());
        }
        cfg.sni = Some(trimmed.to_string());
        cfg.save(CONFIG_PATH)?;
        println!("[CONFIG] Saved default SNI: {trimmed}");
        return Ok(trimmed.to_string());
    }
    Ok(cfg
        .sni
        .clone()
        .unwrap_or_else(|| MASQUE_SERVER_NAME.to_string()))
}

/// Runs the MASQUE tunnel over TCP/BoringSSL and HTTP/2.
async fn run_h2_mode(
    remote_addr: SocketAddr,
    sni: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    mtu: u16,
    pq_enabled: bool,
) -> Result<()> {
    let client_cert_der = &tls_material.cert_der;
    let client_key_der = &tls_material.key_der;
    let expected_spki_der = if args.insecure {
        Vec::new()
    } else {
        read_first_pem_der(Path::new("endpoint_pub_key.pem"))
            .unwrap_or_else(|_| tls_material.endpoint_pub_key_spki_der.clone())
    };

    let connect_uri = format!("https://{MASQUE_AUTHORITY}/");
    let mut candidates = vec![remote_addr];
    if args.endpoint.is_none() {
        for c in scan::ScanEndpointsStore::scanned_candidates(false, args.ipv4, args.ipv6) {
            if !candidates.contains(&c) {
                candidates.push(c);
            }
        }
        let mut ports = if cfg.endpoint_ports.is_empty() {
            vec![443, 8443, 8095, 4443, 4500, 1701, 500]
        } else {
            cfg.endpoint_ports.clone()
        };
        if !ports.contains(&remote_addr.port()) {
            ports.insert(0, remote_addr.port());
        }
        let mut ips = vec![remote_addr.ip()];
        if !args.ipv6 && !args.ipv4 {
            if let Ok(ip) = cfg.endpoint_v6.parse::<IpAddr>() {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if let Ok(ip) = cfg.endpoint_v4.parse::<IpAddr>() {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        for p in ports {
            for &ip in &ips {
                let c = SocketAddr::new(ip, p);
                if !candidates.contains(&c) {
                    candidates.push(c);
                }
            }
        }
        candidates.truncate(6);
    }

    let mut connected_addr = remote_addr;
    let mut h2_tunnel_opt = None;
    let mut last_err = None;

    for try_pq in if pq_enabled { vec![true, false] } else { vec![false] } {
        if candidates.len() == 1 {
            match masque_h2::connect_h2(
                candidates[0],
                sni,
                &connect_uri,
                client_cert_der,
                client_key_der,
                &expected_spki_der,
                args.insecure,
                try_pq,
            )
            .await
            {
                Ok(tunnel) => {
                    connected_addr = candidates[0];
                    h2_tunnel_opt = Some(tunnel);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
            continue;
        }

        // Staggered parallel Happy Eyeballs race across all candidates (150ms stagger).
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, &cand) in candidates.iter().enumerate() {
            let sni = sni.to_string();
            let uri = connect_uri.clone();
            let cert = client_cert_der.to_vec();
            let key = client_key_der.to_vec();
            let spki = expected_spki_der.to_vec();
            let insecure = args.insecure;
            join_set.spawn(async move {
                if idx > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis((idx as u64) * 150)).await;
                    eprintln!("[H2][EYEBALLS] Racing {cand} (pq={try_pq}) ...");
                }
                let res = masque_h2::connect_h2(
                    cand, &sni, &uri, &cert, &key, &spki, insecure, try_pq,
                )
                .await;
                (cand, res)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((cand, Ok(tunnel))) => {
                    connected_addr = cand;
                    h2_tunnel_opt = Some(tunnel);
                    join_set.abort_all();
                    break;
                }
                Ok((_, Err(err))) => last_err = Some(err),
                Err(_) => {}
            }
        }
        if h2_tunnel_opt.is_some() {
            break;
        }
    }

    let h2_tunnel = h2_tunnel_opt.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow!("all H2 Happy Eyeballs candidates failed"))
    })?;

    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
        Some(cfg.ipv4.as_str()),
        Some(cfg.ipv6.as_str()),
        mtu,
    )?);
    let (tx_to_h2, rx_from_bridge) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let (tx_to_bridge, rx_from_h2) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);

    let _route_guard =
        route::RouteGuard::apply_with_fw("warp0", connected_addr.ip(), &cfg.exclude_ips, Some(0))
            .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    let tun_bridge = Arc::clone(&tun);
    tokio::spawn(async move {
        if let Err(err) =
            bridge::run_tunnel_bridge_with_mtu(tun_bridge, "H2/TCP", mtu, tx_to_h2, rx_from_h2)
                .await
        {
            eprintln!("[BRIDGE] exited with error: {err}");
        }
    });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
        }
        res = masque_h2::run_h2_io(h2_tunnel, rx_from_bridge, tx_to_bridge) => {
            if let Err(err) = res {
                eprintln!("[H2] tunnel exited with error: {err}");
            }
        }
    }

    drop(_route_guard);
    drop(tun);
    Ok(())
}

/// Connects a local UDP socket via Tokio and tunes its send/receive buffers.
pub async fn build_connected_udp_socket(
    remote_addr: SocketAddr,
    buffer_bytes: usize,
) -> Result<UdpSocket> {
    let local_bind = if remote_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp = UdpSocket::bind(local_bind)
        .await
        .with_context(|| format!("failed to bind local UDP socket on {local_bind}"))?;
    let sock_ref = SockRef::from(&udp);
    let _ = sock_ref.set_recv_buffer_size(buffer_bytes);
    let _ = sock_ref.set_send_buffer_size(buffer_bytes);
    udp.connect(remote_addr)
        .await
        .with_context(|| format!("failed to connect UDP socket to {remote_addr}"))?;
    Ok(udp)
}

/// Parses an endpoint string supporting IPv4, IPv6, IPv4:port, and [IPv6]:port.
pub fn parse_endpoint(raw: &str, default_port: u16) -> Result<SocketAddr> {
    let s = raw.trim();
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Ok(sock);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    bail!("Invalid endpoint '{raw}'. Use IP, IP:PORT, or [IPv6]:PORT")
}

/// Extracts and parses a bare IP address from a config string that may include CIDR notation.
pub(crate) fn parse_config_ip<T: std::str::FromStr>(raw: &str, field: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    let ip = raw.split('/').next().unwrap_or(raw).trim();
    if ip.is_empty() {
        bail!("missing required `{field}` in config.json");
    }
    ip.parse::<T>()
        .map_err(|err| anyhow!("invalid `{field}` in config.json ({ip}): {err}"))
}

/// Reads the first PEM block from a file and returns its decoded DER bytes.
pub(crate) fn read_first_pem_der(path: &Path) -> Result<Vec<u8>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read PEM file: {}", path.display()))?;
    config::parse_pem_der(&raw).context("failed to parse PEM block")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_primary_endpoint_enforces_ip_family() {
        let v4 = "162.159.192.7";
        let v6 = "2606:4700:d0::a29f:c007";
        let saved_v4 = Some("162.159.198.2:4500");
        let saved_v6 = Some("[2606:4700:103::2]:8095");

        // -6 must ignore saved IPv4 endpoint and return v6
        assert_eq!(select_primary_endpoint(None, saved_v4, v4, v6, false, true), v6);
        // -4 must ignore saved IPv6 endpoint and return v4
        assert_eq!(select_primary_endpoint(None, saved_v6, v4, v6, true, false), v4);
        // -6 keeps saved IPv6 endpoint when it's already IPv6
        assert_eq!(select_primary_endpoint(None, saved_v6, v4, v6, false, true), saved_v6.unwrap());
        // -e always wins
        assert_eq!(select_primary_endpoint(Some("1.2.3.4:443"), saved_v6, v4, v6, false, true), "1.2.3.4:443");
    }
}
