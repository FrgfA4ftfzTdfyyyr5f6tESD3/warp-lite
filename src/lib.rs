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
pub mod error;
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
mod turn;
mod tun_dev;
mod ui;
mod util;
mod wireguard;
mod ws_worker;

const CONFIG_PATH: &str = "config.json";
//const MASQUE_SERVER_NAME: &str = "consumer-masque.cloudflareclient.com";
const MASQUE_SERVER_NAME: &str = "speed.cloudflare.com";
const MASQUE_AUTHORITY: &str = "cloudflareaccess.com";

/// Runs the `warp-lite` MASQUE/WireGuard CLI & TUI entry point.
pub async fn run_cli_main() -> Result<()> {
    let _timer_guard = platform::TimerResolutionGuard::new();
    let Some(args) = cli::handle_cli(CONFIG_PATH).await? else {
        return Ok(());
    };
    run_connect(args).await
}

pub(crate) async fn run_connect(args: cli::ConnectArgs) -> Result<()> {
    if args
        .ws_country
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("list"))
    {
        ws_worker::print_ws_countries();
        return Ok(());
    }

    let cover_replay = args
        .cover_file
        .as_deref()
        .map(|p| dpi_bypass::cover::CoverReplay::load(Path::new(p)).map(Arc::new))
        .transpose()?;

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
                args.has_turn_flags(),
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
            let h2_remote_addr = scan::pick_scanned_endpoint(
                false,
                args.ipv4,
                args.ipv6,
                false,
            )?;
            let pq_enabled = !args.no_pq;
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
        let mut profile =
            wireguard::WireGuardProfile::from_conf_file(Path::new(conf_path), args.mtu)?;
        if args.has_turn_flags() {
            let turn_path = Path::new(turn::TURN_CONFIG_PATH);
            let saved = if turn_path.exists() {
                Some(turn::TurnConfig::load_from_file(turn_path)?)
            } else {
                None
            };
            let base = profile.turn.take().or(saved);
            let raw_server = args
                .turn_server
                .clone()
                .or_else(|| base.as_ref().map(|b| b.server.clone()))
                .context(
                    "no TURN server specified and turn.json not found; pass --turn <HOST:PORT> --turn-user ... --turn-pass ... --turn-save once",
                )?;
            let proto = args
                .turn_proto
                .or_else(|| base.as_ref().map(|b| b.proto))
                .unwrap_or(turn::TurnProto::Udp);
            let server = if let Some(port) = args.turn_port {
                turn::apply_port_override(&raw_server, port)
            } else if args.turn_server.is_none() && args.turn_proto.is_some() {
                turn::auto_port_for_cloudflare_proto(&raw_server, proto)
            } else {
                raw_server
            };
            let merged = turn::TurnConfig {
                server,
                sni: args.turn_sni.clone().or_else(|| base.as_ref().and_then(|b| b.sni.clone())),
                username: args
                    .turn_user
                    .clone()
                    .or_else(|| base.as_ref().map(|b| b.username.clone()))
                    .unwrap_or_default(),
                password: args
                    .turn_pass
                    .clone()
                    .or_else(|| base.as_ref().map(|b| b.password.clone()))
                    .unwrap_or_default(),
                realm: args.turn_realm.clone().or_else(|| base.as_ref().and_then(|b| b.realm.clone())),
                proto,
            };
            if args.turn_save {
                merged.save(turn_path)?;
                println!("[TURN] Saved TURN credentials to {}", turn_path.display());
            }
            profile.turn = Some(merged);
        }
        if let Some(ref turn_cfg) = profile.turn {
            println!(
                "[CONNECT] Connecting via WireGuard over TURN ({} {} -> {}) ...",
                turn_cfg.proto.label(),
                turn_cfg.server,
                profile.endpoint
            );
        } else {
            println!("[CONNECT] Connecting via WireGuard (.conf) to {} ...", profile.endpoint);
        }
        return wireguard::run_wireguard_mode(profile, &[], cover_replay).await;
    }

    let mtu = args.mtu.unwrap_or(tun_dev::TUN_MTU);
    let mut cfg = config::Config::load_from_file(CONFIG_PATH)?;
    let sni = resolve_and_persist_sni(&mut cfg, args.sni.as_deref())?;
    if args.wg || args.wg_legacy {
        let wg_cfg = cfg.wireguard.as_ref().context(
            "config.json has no `wireguard` profile; run `warp-lite register --force` first",
        )?;
        let mut wg_candidates = scan::scanned_endpoint_list(
            true,
            args.ipv4,
            args.ipv6,
            false,
        )?;
        wg_candidates.truncate(12);
        let profile = wireguard::WireGuardProfile::from_warp_config(
            wg_cfg,
            wg_candidates[0],
            args.wg_legacy,
            mtu,
        )?;
        println!(
            "[CONNECT] Connecting via WireGuard (WARP, {} candidate(s), first={}) ...",
            wg_candidates.len(),
            profile.endpoint
        );
        return wireguard::run_wireguard_with_candidates(
            wg_candidates,
            profile,
            &cfg.exclude_ips,
            cover_replay,
        )
        .await;
    }

    let tls_material = tls::prepare_tls_material(&cfg)?;
    let src_ip: Ipv4Addr = parse_config_ip(&cfg.ipv4, "ipv4")?;
    let _: Ipv6Addr = parse_config_ip(&cfg.ipv6, "ipv6")?;

    let pq_enabled = !args.no_pq;
    if args.h2 {
        let candidates = scan::scanned_endpoint_list(false, args.ipv4, args.ipv6, false)?;
        let remote_addr = candidates[0];
        println!("[CONNECT] Connecting via HTTP/2 (MASQUE/BoringSSL) to {remote_addr} ...");
        return run_h2_mode(remote_addr, &sni, &cfg, &tls_material, &args, mtu, pq_enabled).await;
    }

    let mut candidates = scan::scanned_quic_endpoint_list(
        args.ipv4,
        args.ipv6,
        false,
    )?;
    candidates.truncate(16);
    masque_h3::run_h3_mode(
        candidates,
        &sni,
        MASQUE_AUTHORITY,
        src_ip,
        &cfg,
        &tls_material,
        mtu,
        pq_enabled,
        cover_replay,
    )
    .await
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

/// Starts `WsSplitRouter` when `--ws` is supplied in `--h2` mode.
async fn start_ws_router_if_enabled(
    args: &cli::ConnectArgs,
    cfg: &config::Config,
    exclude_h2_ip: IpAddr,
) -> Result<Option<Arc<ws_worker::WsSplitRouter>>> {
    if !args.ws {
        return Ok(None);
    }
    let mut vless_cfg = if let Some(ref ws_uri) = args.ws_uri {
        let parsed = ws_worker::VlessWsConfig::parse(ws_uri)?;
        ws_worker::save_ws_uri(Path::new(ws_worker::WS_CONFIG_PATH), ws_uri)?;
        println!("[WS-SPLIT] Saved --ws config to {}", ws_worker::WS_CONFIG_PATH);
        parsed
    } else {
        let saved_uri = ws_worker::load_ws_uri(Path::new(ws_worker::WS_CONFIG_PATH))?;
        ws_worker::VlessWsConfig::parse(&saved_uri)?
    };
    if let Some(ref country) = args.ws_country {
        vless_cfg.apply_country_override(country)?;
    }
    let matcher = match args.ws_domains {
        Some(ref path) => ws_worker::DomainMatcher::from_file(Path::new(path))?,
        None => {
            ws_worker::DomainMatcher::load_or_sync_default(
                Path::new(ws_worker::DEFAULT_WS_DOMAINS_PATH),
                args.ws_sync,
            )
            .await?
        }
    };
    let tun_v4 = parse_config_ip(&cfg.ipv4, "ipv4")?;
    let router = ws_worker::WsSplitRouter::start(vless_cfg, matcher, tun_v4, exclude_h2_ip).await?;
    Ok(Some(router))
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

    let connect_uri = format!("https://{MASQUE_AUTHORITY}/");
    let mut candidates = vec![remote_addr];
    if let Ok(scanned) = scan::scanned_endpoint_list(false, args.ipv4, args.ipv6, false) {
        for c in scanned {
            if !candidates.contains(&c) {
                candidates.push(c);
            }
        }
        candidates.truncate(12);
    }

    if args.h2_verify {
        let src_v4: Ipv4Addr = parse_config_ip(&cfg.ipv4, "ipv4")?;
        let mut failed_pairs: Vec<(SocketAddr, String)> = Vec::new();
        loop {
            let verified = dpi_bypass::h2_verify::connect_verified_h2_excluding(
                &candidates,
                sni,
                &connect_uri,
                src_v4,
                client_cert_der,
                client_key_der,
                pq_enabled,
                &failed_pairs,
            )
            .await?;
            let ep = verified.endpoint;
            let chosen_sni = verified.sni.clone();
            let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
                Some(cfg.ipv4.as_str()),
                Some(cfg.ipv6.as_str()),
                mtu,
            )?);
            let _route_guard =
                route::RouteGuard::apply_with_fw("warp0", ep.ip(), &cfg.exclude_ips, Some(0))
                    .map_err(|err| anyhow!("failed to configure routes: {err}"))?;
            let ws_router = start_ws_router_if_enabled(args, cfg, ep.ip()).await?;
            let tun_bridge = Arc::clone(&tun);
            let tx_to_h2 = verified.tx_to_h2;
            let rx_from_h2 = verified.rx_from_h2;
            let mut h2_task = verified.h2_task;
            let bridge_task = tokio::spawn(async move {
                if let Err(err) = bridge::run_tunnel_bridge_with_mtu_and_ws(
                    tun_bridge,
                    "H2/TCP",
                    mtu,
                    tx_to_h2,
                    rx_from_h2,
                    ws_router,
                )
                .await
                {
                    eprintln!("[BRIDGE] exited with error: {err}");
                }
            });
            let mut user_exit = false;
            tokio::select! {
                _ = crate::platform::wait_for_shutdown() => {
                    println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                    h2_task.abort();
                    user_exit = true;
                }
                _ = &mut h2_task => {}
            }
            bridge_task.abort();
            drop(_route_guard);
            drop(tun);
            if user_exit {
                return Ok(());
            }
            eprintln!(
                "[H2-VERIFY] Tunnel {ep} (SNI: {chosen_sni}) dropped after connect; switching to next healthy (IP, SNI) ..."
            );
            failed_pairs.push((ep, chosen_sni));
        }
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
            join_set.spawn(async move {
                if idx > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis((idx as u64) * 150)).await;
                    if !ui::is_clean_mode() {
                        eprintln!("[H2][EYEBALLS] Racing {cand} (pq={try_pq}) ...");
                    }
                }
                let res = masque_h2::connect_h2(cand, &sni, &uri, &cert, &key, try_pq).await;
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
    let ws_router = start_ws_router_if_enabled(args, cfg, connected_addr.ip()).await?;

    let tun_bridge = Arc::clone(&tun);
    tokio::spawn(async move {
        if let Err(err) = bridge::run_tunnel_bridge_with_mtu_and_ws(
            tun_bridge,
            "H2/TCP",
            mtu,
            tx_to_h2,
            rx_from_h2,
            ws_router,
        )
        .await
        {
            eprintln!("[BRIDGE] exited with error: {err}");
        }
    });

    tokio::select! {
        _ = crate::platform::wait_for_shutdown() => {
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
    crate::platform::protect_socket(&udp);
    let sock_ref = SockRef::from(&udp);
    let _ = sock_ref.set_recv_buffer_size(buffer_bytes);
    let _ = sock_ref.set_send_buffer_size(buffer_bytes);
    udp.connect(remote_addr)
        .await
        .with_context(|| format!("failed to connect UDP socket to {remote_addr}"))?;
    Ok(udp)
}

/// Connects a TCP stream after calling `platform::protect_socket` so Android VPN tunnels do not loop.
pub(crate) async fn connect_protected_tcp(
    remote_addr: SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    let sock = if remote_addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    crate::platform::protect_socket(&sock);
    sock.connect(remote_addr).await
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


