//! Permanent H2 -> NAT64 -> WARP (WireGuard 0xC0 or QUIC/H3) chaining lab.
//!
//! Keeps Tunnel 1 (H2) permanently open so NAT64 /96 prefixes remain reachable even when filtered on
//! the host's direct ISP, and synthesizes IPv6 destinations (RFC 6052) for IPv4 WARP endpoints.

use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use quiche::h3::NameValue;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::{cli, config, datagram, icmp, masque_h3, route, tls, tun_dev, wireguard};

const NAT64_WG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const NAT64_H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const NAT64_WARP_MTU_MIN: u16 = 1200;
const NAT64_WARP_MTU_MAX: u16 = 1280;

/// Public NAT64 /96 providers from `nat64.xyz` (RFC 6052).
pub const NAT64_PROVIDERS: &[(&str, &str)] = &[
    ("Kasper Dupont #4 (DE/UK/FI)", "2a01:4f9:c010:3f02:64::/96"),
    ("Kasper Dupont #1 (DE/UK/FI)", "2a00:1098:2b::/96"),
    ("Kasper Dupont #2 (DE/UK/FI)", "2a00:1098:2c:1::/96"),
    ("Kasper Dupont #3 (DE/UK/FI)", "2a01:4f8:c2c:123f:64::/96"),
    ("level66.network (DE Anycast)", "2001:67c:2960:6464::/96"),
    ("Trex (FI Tampere)", "2001:67c:2b0:db32:0:1::/96"),
    ("ZTVI (US Fremont)", "2602:fc59:b0:64::/96"),
    ("ZTVI (US Chicago)", "2602:fc59:11:64::/96"),
];

/// Parses a NAT64 /96 IPv6 prefix (accepts `prefix` or `prefix/96`).
pub fn parse_nat64_prefix(raw: &str) -> Result<Ipv6Addr> {
    let trimmed = raw.trim();
    let addr_part = if let Some((ip_str, mask_str)) = trimmed.split_once('/') {
        let mask: u8 = mask_str
            .trim()
            .parse()
            .map_err(|_| anyhow!("invalid NAT64 prefix mask '{mask_str}'"))?;
        if mask != 96 {
            bail!("NAT64 prefix must be /96 (got /{mask})");
        }
        ip_str.trim()
    } else {
        trimmed
    };
    addr_part
        .parse::<Ipv6Addr>()
        .map_err(|_| anyhow!("invalid NAT64 IPv6 prefix '{raw}'"))
}

/// Embeds an IPv4 address into the bottom 32 bits of a `/96` NAT64 IPv6 prefix (RFC 6052).
pub fn embed_ipv4_in_nat64(prefix: Ipv6Addr, v4: Ipv4Addr) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[12..16].copy_from_slice(&v4.octets());
    Ipv6Addr::from(octets)
}

fn resolve_nat64_candidates(
    custom: Option<&str>,
    saved: Option<&str>,
) -> Result<Vec<(String, String, Ipv6Addr)>> {
    if let Some(raw) = custom {
        let trimmed = raw.trim();
        if let Ok(idx) = trimmed.parse::<usize>() {
            if (1..=NAT64_PROVIDERS.len()).contains(&idx) {
                let (name, prefix_str) = NAT64_PROVIDERS[idx - 1];
                let prefix = parse_nat64_prefix(prefix_str)?;
                return Ok(vec![(
                    format!("#{idx} {name}"),
                    prefix_str.to_string(),
                    prefix,
                )]);
            }
            bail!(
                "invalid --nat64-prefix index '{idx}' (valid range: 1..={})",
                NAT64_PROVIDERS.len()
            );
        }
        let prefix = parse_nat64_prefix(trimmed)?;
        return Ok(vec![(
            format!("Custom ({trimmed})"),
            trimmed.to_string(),
            prefix,
        )]);
    }
    let mut out = Vec::with_capacity(NAT64_PROVIDERS.len());
    for &(name, raw) in NAT64_PROVIDERS {
        out.push((name.to_string(), raw.to_string(), parse_nat64_prefix(raw)?));
    }
    if let Some(saved_raw) = saved
        && let Ok(saved_ip) = parse_nat64_prefix(saved_raw)
    {
        if let Some(pos) = out.iter().position(|(_, _, ip)| *ip == saved_ip) {
            let item = out.remove(pos);
            out.insert(0, item);
        } else {
            out.insert(
                0,
                (
                    format!("Last Working ({saved_raw})"),
                    saved_raw.trim().to_string(),
                    saved_ip,
                ),
            );
        }
    }
    Ok(out)
}

fn persist_working_nat64_prefix(cfg: &mut config::Config, raw_prefix: &str) {
    if cfg.nat64_prefix.as_deref() == Some(raw_prefix) {
        return;
    }
    cfg.nat64_prefix = Some(raw_prefix.to_string());
    if let Err(err) = cfg.save(crate::CONFIG_PATH) {
        eprintln!("[NAT64-LAB] Warning: failed to persist nat64_prefix to config.json: {err}");
    } else {
        println!("[NAT64-LAB] Saved '{raw_prefix}' as top default NAT64 prefix.");
    }
}

fn resolve_ipv4_warp_target(raw_ep: &str, default_port: u16) -> Result<(Ipv4Addr, u16)> {
    let sa = crate::parse_endpoint(raw_ep, default_port)?;
    match sa.ip() {
        IpAddr::V4(v4) => Ok((v4, sa.port())),
        IpAddr::V6(_) => bail!(
            "NAT64 requires an IPv4 WARP target endpoint (got IPv6 '{sa}'); use an IPv4 --warp-endpoint or omit it"
        ),
    }
}

/// Runs permanent `H2 -> NAT64 -> WARP (0xC0 or H3)` without closing Tunnel 1.
pub async fn run_nat64_chain(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &mut config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    pq_enabled: bool,
) -> Result<()> {
    let candidates = if args.nat64_test {
        resolve_nat64_candidates(None, None)?
    } else {
        resolve_nat64_candidates(args.nat64_prefix.as_deref(), cfg.nat64_prefix.as_deref())?
    };
    let h2_v6: Ipv6Addr = crate::parse_config_ip(&cfg.ipv6, "ipv6")?;
    let raw_mtu = args
        .mtu
        .unwrap_or(tun_dev::TUN_MTU)
        .clamp(NAT64_WARP_MTU_MIN, NAT64_WARP_MTU_MAX);

    let mode_name = if args.h3 { "WARP-H3" } else { "WARP-0xC0" };
    println!(
        "[NAT64-LAB] Permanent H2 ({}, RAM MTU={}) -> NAT64 ({} candidate(s)) -> {} (TUN MTU={})",
        h2_remote_addr,
        super::CHAIN_H2_MTU,
        candidates.len(),
        mode_name,
        raw_mtu
    );

    let mut transport = super::open_h2_netstack(
        h2_remote_addr,
        sni,
        authority,
        cfg,
        tls_material,
        args,
        pq_enabled,
    )
    .await?;
    println!(
        "[NAT64-LAB][H2] Tunnel 1 established! Waiting {}s before NAT64 hop ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    if args.h3 {
        run_nat64_h3(
            &mut transport,
            h2_remote_addr,
            sni,
            authority,
            h2_v6,
            &candidates,
            cfg,
            tls_material,
            args,
            pq_enabled,
            raw_mtu,
        )
        .await
    } else {
        run_nat64_wg(
            &mut transport,
            h2_remote_addr,
            h2_v6,
            &candidates,
            cfg,
            args,
            raw_mtu,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_nat64_wg(
    transport: &mut super::H2NetstackTransport,
    h2_remote_addr: SocketAddr,
    h2_v6: Ipv6Addr,
    candidates: &[(String, String, Ipv6Addr)],
    cfg: &mut config::Config,
    args: &cli::ConnectArgs,
    raw_mtu: u16,
) -> Result<()> {
    let (target_v4, target_port, wg_cfg) = {
        let wg_cfg = cfg.wireguard.as_ref().context(
            "config.json has no `wireguard` profile; run `warp-lite register --force` first",
        )?;
        let raw_target = args
            .warp_endpoint
            .as_deref()
            .unwrap_or(&wg_cfg.endpoint_v4);
        let (target_v4, target_port) = resolve_ipv4_warp_target(raw_target, 2408)?;
        (target_v4, target_port, wg_cfg.clone())
    };

    let mut last_err = None;
    let mut test_results: Vec<(usize, String, String, std::result::Result<u128, String>)> =
        Vec::new();
    for (idx, (name, raw_prefix, prefix)) in candidates.iter().enumerate() {
        let started = Instant::now();
        let nat64_ip = embed_ipv4_in_nat64(*prefix, target_v4);
        let nat64_ep = SocketAddr::new(IpAddr::V6(nat64_ip), target_port);
        let local_port = crate::util::rand_u16_range(49152, 65535);
        let local_addr = SocketAddr::new(IpAddr::V6(h2_v6), local_port);

        let warp_profile = wireguard::WireGuardProfile::from_warp_config(
            &wg_cfg,
            Some(&nat64_ep.to_string()),
            true,
            false,
            raw_mtu,
        )?;
        let mut tunn = Tunn::new(
            StaticSecret::from(warp_profile.private_key),
            PublicKey::from(warp_profile.peer_public_key),
            warp_profile.preshared_key,
            Some(warp_profile.keepalive_secs),
            0,
            None,
        );

        println!(
            "[NAT64-LAB][WG] Trying {}/{} '{name}': {local_addr} -> {nat64_ep} (for {target_v4}:{target_port}) ...",
            idx + 1,
            candidates.len()
        );

        let mut encap_buf = vec![0u8; 2048];
        let mut decap_buf = vec![0u8; 2048];
        match handshake_warp_0xc0_over_h2(
            &mut tunn,
            &mut transport.udp_read,
            &mut transport.udp_write,
            local_addr,
            nat64_ep,
            &mut encap_buf,
            &mut decap_buf,
        )
        .await
        {
            Ok(session_tag) => {
                let elapsed_ms = started.elapsed().as_millis();
                if args.nat64_test {
                    println!(
                        "[NAT64-TEST][WG] #{}/{} OK: '{name}' ({raw_prefix}) in {elapsed_ms}ms (tag={session_tag:02x?})",
                        idx + 1,
                        candidates.len()
                    );
                    test_results.push((idx + 1, name.clone(), raw_prefix.clone(), Ok(elapsed_ms)));
                    continue;
                }
                println!(
                    "[NAT64-LAB][WG] Handshake succeeded via '{name}' (tag={session_tag:02x?})! Creating warp0 (MTU={raw_mtu}) ..."
                );
                if args.nat64_prefix.is_none() {
                    persist_working_nat64_prefix(cfg, raw_prefix);
                }
                let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
                    warp_profile.ipv4.as_deref(),
                    warp_profile.ipv6.as_deref(),
                    raw_mtu,
                )?);
                let _route_guard = route::RouteGuard::apply_with_fw(
                    "warp0",
                    h2_remote_addr.ip(),
                    &cfg.exclude_ips,
                    Some(0),
                )
                .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

                let res = run_warp_0xc0_netstack_loop(
                    tunn,
                    tun.clone(),
                    &mut transport.udp_read,
                    &mut transport.udp_write,
                    local_addr,
                    nat64_ep,
                    session_tag,
                    raw_mtu,
                )
                .await;
                drop(_route_guard);
                drop(tun);
                return res;
            }
            Err(err) => {
                if args.nat64_test {
                    println!(
                        "[NAT64-TEST][WG] #{}/{} FAIL: '{name}' ({raw_prefix}): {err}",
                        idx + 1,
                        candidates.len()
                    );
                    test_results.push((idx + 1, name.clone(), raw_prefix.clone(), Err(err.to_string())));
                } else {
                    eprintln!("[NAT64-LAB][WG] Provider '{name}' failed: {err}");
                }
                last_err = Some(err);
            }
        }
    }

    if args.nat64_test {
        print_nat64_test_summary("WG", &test_results);
        return Ok(());
    }

    Err(last_err.unwrap_or_else(|| anyhow!("all NAT64 providers failed for WARP-0xC0")))
}

async fn handshake_warp_0xc0_over_h2(
    tunn: &mut Tunn,
    udp_read: &mut mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    udp_write: &mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    encap_buf: &mut [u8],
    decap_buf: &mut [u8],
) -> Result<[u8; 4]> {
    let mut session_tag = [0u8; 4];
    let mut retry_tick = tokio::time::interval(Duration::from_secs(2));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let deadline = tokio::time::sleep(NAT64_WG_HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);

    match tunn.format_handshake_initiation(encap_buf, false) {
        TunnResult::WriteToNetwork(init) => {
            let framed = super::frame_warp_0xc0_tx(init, session_tag, false);
            udp_write
                .send((framed, local_addr, remote_addr))
                .await
                .map_err(|_| anyhow!("H2 netstack TX closed"))?;
        }
        TunnResult::Err(err) => bail!("WARP-0xC0 init build failed: {err:?}"),
        _ => {}
    }

    loop {
        tokio::select! {
            _ = &mut deadline => bail!("WARP-0xC0 handshake via NAT64 timed out after {}s", NAT64_WG_HANDSHAKE_TIMEOUT.as_secs()),
            _ = retry_tick.tick() => {
                if let TunnResult::WriteToNetwork(out) = tunn.format_handshake_initiation(encap_buf, false) {
                    let framed = super::frame_warp_0xc0_tx(out, session_tag, false);
                    let _ = udp_write.send((framed, local_addr, remote_addr)).await;
                }
            }
            maybe_pkt = udp_read.recv() => {
                let Some((mut payload, _src, _dst)) = maybe_pkt else {
                    bail!("H2 netstack RX closed during NAT64 WG handshake");
                };
                if let Some(wg_pkt) = super::unframe_warp_0xc0_rx(&mut payload, &mut session_tag) {
                    match tunn.decapsulate(None, wg_pkt, decap_buf) {
                        TunnResult::WriteToNetwork(reply) => {
                            let framed = super::frame_warp_0xc0_tx(reply, session_tag, false);
                            let _ = udp_write.send((framed, local_addr, remote_addr)).await;
                            return Ok(session_tag);
                        }
                        TunnResult::Done => {
                            if session_tag != [0u8; 4] {
                                return Ok(session_tag);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_warp_0xc0_netstack_loop(
    mut tunn: Tunn,
    tun: Arc<tun_rs::AsyncDevice>,
    udp_read: &mut mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    udp_write: &mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    mut session_tag: [u8; 4],
    mtu: u16,
) -> Result<()> {
    let mut timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut encap_buf = vec![0u8; 2048];
    let mut decap_buf = vec![0u8; 2048];
    let mut tun_buf = vec![0u8; 2048];

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(out) = tunn.update_timers(&mut encap_buf) {
                    let framed = super::frame_warp_0xc0_tx(out, session_tag, true);
                    if udp_write.send((framed, local_addr, remote_addr)).await.is_err() {
                        break;
                    }
                }
            }
            recv_res = tun.recv(&mut tun_buf) => {
                let n = recv_res.context("TUN recv failed")?;
                let pkt = &tun_buf[..n];
                if pkt.len() > mtu as usize {
                    if let Some(icmp_pkt) = icmp::compose_icmp_too_large(pkt, mtu) {
                        let _ = tun.send(&icmp_pkt).await;
                    }
                    continue;
                }
                if let TunnResult::WriteToNetwork(out) = tunn.encapsulate(pkt, &mut encap_buf) {
                    let framed = super::frame_warp_0xc0_tx(out, session_tag, false);
                    if udp_write.send((framed, local_addr, remote_addr)).await.is_err() {
                        break;
                    }
                }
            }
            maybe_pkt = udp_read.recv() => {
                let Some((mut payload, _src, _dst)) = maybe_pkt else {
                    println!("[NAT64-LAB][WG] H2 netstack RX closed.");
                    break;
                };
                if let Some(wg_pkt) = super::unframe_warp_0xc0_rx(&mut payload, &mut session_tag) {
                    match tunn.decapsulate(None, wg_pkt, &mut decap_buf) {
                        TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                            let _ = tun.send(ip).await;
                        }
                        TunnResult::WriteToNetwork(reply) => {
                            let framed = super::frame_warp_0xc0_tx(reply, session_tag, false);
                            let _ = udp_write.send((framed, local_addr, remote_addr)).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_nat64_h3(
    transport: &mut super::H2NetstackTransport,
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    h2_v6: Ipv6Addr,
    candidates: &[(String, String, Ipv6Addr)],
    cfg: &mut config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    pq_enabled: bool,
    raw_mtu: u16,
) -> Result<()> {
    let quic_cfg = cfg.quic_migration.as_deref().unwrap_or(cfg).clone();
    let quic_tls_owned = if cfg.quic_migration.is_some() {
        Some(tls::prepare_tls_material(&quic_cfg)?)
    } else {
        None
    };
    let quic_tls = quic_tls_owned.as_ref().unwrap_or(tls_material);

    let raw_target = args
        .warp_endpoint
        .as_deref()
        .or(quic_cfg.endpoint.as_deref())
        .unwrap_or(&quic_cfg.endpoint_v4);
    let (target_v4, target_port) = resolve_ipv4_warp_target(raw_target, crate::DEFAULT_ENDPOINT_PORT)?;

    let mut last_err = None;
    let mut test_results: Vec<(usize, String, String, std::result::Result<u128, String>)> =
        Vec::new();
    for (idx, (name, raw_prefix, prefix)) in candidates.iter().enumerate() {
        let started = Instant::now();
        let nat64_ip = embed_ipv4_in_nat64(*prefix, target_v4);
        let nat64_ep = SocketAddr::new(IpAddr::V6(nat64_ip), target_port);
        let local_port = crate::util::rand_u16_range(49152, 65535);
        let local_addr = SocketAddr::new(IpAddr::V6(h2_v6), local_port);

        println!(
            "[NAT64-LAB][H3] Trying {}/{} '{name}': {local_addr} -> {nat64_ep} (for {target_v4}:{target_port}) ...",
            idx + 1,
            candidates.len()
        );

        let mut quic_cfg_b = masque_h3::build_quiche_config(quic_tls, raw_mtu, args.insecure)?;
        let scid = masque_h3::random_scid();
        let mut conn = quiche::connect(
            Some(sni),
            &scid,
            local_addr,
            nat64_ep,
            &mut quic_cfg_b,
        )
        .map_err(|e| anyhow!("quiche::connect failed: {e}"))?;

        let mut out_buf = [0u8; 1500];
        let mut body_buf = [0u8; 4096];
        let mut dgram_buf = [0u8; 2048];

        flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await?;

        let deadline = Instant::now() + NAT64_H3_HANDSHAKE_TIMEOUT;
        let mut h3_conn: Option<quiche::h3::Connection> = None;
        let mut connect_stream_id = None;
        let mut connect_flow_id = None;
        let mut established = false;
        let mut colo_tag: Option<String> = None;

        while Instant::now() < deadline {
            if conn.is_closed() {
                break;
            }
            let wait = conn.timeout().unwrap_or(Duration::from_millis(200)).min(Duration::from_millis(200));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {
                    conn.on_timeout();
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                }
                maybe_pkt = transport.udp_read.recv() => {
                    let Some((mut pkt, _src, _dst)) = maybe_pkt else {
                        bail!("H2 netstack RX closed during NAT64 H3 handshake");
                    };
                    let recv_info = quiche::RecvInfo { from: nat64_ep, to: local_addr };
                    let _ = conn.recv(&mut pkt, recv_info);

                    if conn.is_established() && h3_conn.is_none() {
                        let h3_c = masque_h3::build_h3_config()?;
                        let mut h3 = quiche::h3::Connection::with_transport(&mut conn, &h3_c)
                            .map_err(|e| anyhow!("h3 init: {e}"))?;
                        let sid = h3
                            .send_request(
                                &mut conn,
                                &masque_h3::connect_ip_headers(authority, pq_enabled),
                                false,
                            )
                            .map_err(|e| anyhow!("CONNECT-IP send: {e}"))?;
                        connect_stream_id = Some(sid);
                        connect_flow_id = Some(sid / 4);
                        h3_conn = Some(h3);
                    }

                    if let Some(ref mut h3) = h3_conn {
                        loop {
                            match h3.poll(&mut conn) {
                                Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                                    let formatted: Vec<String> = list
                                        .iter()
                                        .map(|h| format!("{}: {}", String::from_utf8_lossy(h.name()), String::from_utf8_lossy(h.value())))
                                        .collect();
                                    println!("[NAT64-LAB][H3] Stream {sid} headers: {formatted:?}");
                                    if Some(sid) == connect_stream_id
                                        && list.iter().any(|h| h.name() == b":status" && h.value().starts_with(b"2"))
                                    {
                                        colo_tag = list
                                            .iter()
                                            .find(|h| h.name() == b"cf-warp-colo")
                                            .map(|h| String::from_utf8_lossy(h.value()).into_owned());
                                        established = true;
                                        break;
                                    }
                                }
                                Ok((sid, quiche::h3::Event::Data)) => {
                                    while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                                }
                                Ok(_) => {}
                                Err(quiche::h3::Error::Done) => break,
                                Err(e) => bail!("H3 poll error: {e}"),
                            }
                        }
                    }
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                    if established {
                        break;
                    }
                }
            }
        }

        if !established {
            let err = anyhow!("NAT64 H3 handshake/CONNECT-IP timed out via '{name}'");
            if args.nat64_test {
                println!(
                    "[NAT64-TEST][H3] #{}/{} FAIL: '{name}' ({raw_prefix}): {err}",
                    idx + 1,
                    candidates.len()
                );
                test_results.push((idx + 1, name.clone(), raw_prefix.clone(), Err(err.to_string())));
            } else {
                eprintln!("[NAT64-LAB][H3] {err}");
            }
            last_err = Some(err);
            continue;
        }

        if args.nat64_test {
            let elapsed_ms = started.elapsed().as_millis();
            let colo = colo_tag.as_deref().unwrap_or("?");
            println!(
                "[NAT64-TEST][H3] #{}/{} OK: '{name}' ({raw_prefix}) in {elapsed_ms}ms (colo={colo})",
                idx + 1,
                candidates.len()
            );
            test_results.push((
                idx + 1,
                format!("{name} [colo={colo}]"),
                raw_prefix.clone(),
                Ok(elapsed_ms),
            ));
            let _ = conn.close(true, 0x00, b"nat64-test");
            let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
            continue;
        }

        let flow_id = connect_flow_id.unwrap_or(0);
        println!(
            "[NAT64-LAB][H3] CONNECT-IP established via '{name}' (flow_id={flow_id})! Creating warp0 (MTU={raw_mtu}) ..."
        );
        if args.nat64_prefix.is_none() {
            persist_working_nat64_prefix(cfg, raw_prefix);
        }
        let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
            Some(quic_cfg.ipv4.as_str()),
            Some(quic_cfg.ipv6.as_str()),
            raw_mtu,
        )?);
        let _route_guard = route::RouteGuard::apply_with_fw(
            "warp0",
            h2_remote_addr.ip(),
            &cfg.exclude_ips,
            Some(0),
        )
        .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

        let (tx_to_quic, mut rx_from_tun) = mpsc::channel::<Vec<u8>>(1024);
        let tun_tx = Arc::clone(&tun);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match tun_tx.recv(&mut buf).await {
                    Ok(n) if n > 0 => {
                        let pkt = &buf[..n];
                        if pkt.len() > raw_mtu as usize {
                            if let Some(icmp_pkt) = icmp::compose_icmp_too_large(pkt, raw_mtu) {
                                let _ = tun_tx.send(&icmp_pkt).await;
                            }
                            continue;
                        }
                        if tx_to_quic.send(datagram::wrap_h3_dgram(flow_id, pkt)).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });

        let mut h3 = h3_conn.expect("h3_conn established");
        loop {
            if conn.is_closed() {
                break;
            }
            if conn.timeout() == Some(Duration::ZERO) {
                conn.on_timeout();
                let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
            }
            let sleep_dur = conn.timeout().unwrap_or(Duration::from_secs(30));
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                    let _ = conn.close(true, 0x00, b"shutdown");
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                    break;
                }
                _ = tokio::time::sleep(sleep_dur) => {
                    conn.on_timeout();
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                }
                maybe_pkt = transport.udp_read.recv() => {
                    let Some((mut pkt, _src, _dst)) = maybe_pkt else {
                        println!("[NAT64-LAB][H3] H2 netstack RX closed.");
                        break;
                    };
                    let recv_info = quiche::RecvInfo { from: nat64_ep, to: local_addr };
                    for _ in 0..64 {
                        let _ = conn.recv(&mut pkt, recv_info);
                        match transport.udp_read.try_recv() {
                            Ok((next_pkt, _, _)) => pkt = next_pkt,
                            Err(_) => break,
                        }
                    }
                    loop {
                        match h3.poll(&mut conn) {
                            Ok((sid, quiche::h3::Event::Data)) => {
                                while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                    while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                        if let Some((_fid, ip_pkt)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                            let _ = tun.send(ip_pkt).await;
                        }
                    }
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                }
                maybe_dgram = rx_from_tun.recv() => {
                    let Some(first) = maybe_dgram else { break; };
                    let _ = conn.dgram_send(&first);
                    for _ in 0..32 {
                        match rx_from_tun.try_recv() {
                            Ok(more) => if conn.dgram_send(&more).is_err() { break; },
                            Err(_) => break,
                        }
                    }
                    let _ = flush_h3_to_h2(&mut conn, &transport.udp_write, local_addr, nat64_ep, &mut out_buf).await;
                }
            }
        }
        drop(_route_guard);
        drop(tun);
        return Ok(());
    }

    if args.nat64_test {
        print_nat64_test_summary("H3", &test_results);
        return Ok(());
    }

    Err(last_err.unwrap_or_else(|| anyhow!("all NAT64 providers failed for WARP H3")))
}

struct Nat64MigrateRelay<'a> {
    use_direct_h2: bool,
    direct_rx_seen: bool,
    wg2_tx: mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    wg2_rx: mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    h2_tx: &'a mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    h2_rx: &'a mut mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    wg2_local_addr: SocketAddr,
    h2_local_addr: SocketAddr,
    phase1_target: SocketAddr,
    nat64_ep: SocketAddr,
}

impl<'a> Nat64MigrateRelay<'a> {
    fn local_addr(&self) -> SocketAddr {
        // Keep quiche's observed local address constant for passive NAT rebinding.
        self.wg2_local_addr
    }

    fn peer_addr(&self) -> SocketAddr {
        self.phase1_target
    }

    async fn send_pkt(&self, pkt: &[u8]) -> Result<()> {
        let (tx, src, dst) = if self.use_direct_h2 {
            (self.h2_tx, self.h2_local_addr, self.nat64_ep)
        } else {
            (&self.wg2_tx, self.wg2_local_addr, self.phase1_target)
        };
        tx.send((pkt.to_vec(), src, dst))
            .await
            .map_err(|_| anyhow!("NAT64 relay TX channel closed"))
    }

    async fn recv_pkt(&mut self) -> Result<Vec<u8>> {
        if self.use_direct_h2 {
            loop {
                let (pkt, src, _dst) = self
                    .h2_rx
                    .recv()
                    .await
                    .context("H2 netstack RX closed during NAT64 H3 migration")?;
                if src != self.nat64_ep {
                    continue;
                }
                if !self.direct_rx_seen {
                    self.direct_rx_seen = true;
                    println!(
                        "[NAT64-MIGRATE] Verified RX on permanent H2 -> NAT64 ({} bytes from {}); migration confirmed!",
                        pkt.len(),
                        self.nat64_ep
                    );
                }
                return Ok(pkt);
            }
        } else {
            let (pkt, _src, _dst) = self
                .wg2_rx
                .recv()
                .await
                .context("WG2 RX channel closed during NAT64 H3 handshake")?;
            Ok(pkt)
        }
    }

    fn try_recv_pkt(&mut self) -> Option<Vec<u8>> {
        if self.use_direct_h2 {
            while let Ok((pkt, src, _dst)) = self.h2_rx.try_recv() {
                if src == self.nat64_ep {
                    return Some(pkt);
                }
            }
            None
        } else {
            self.wg2_rx.try_recv().ok().map(|(pkt, _, _)| pkt)
        }
    }
}

async fn flush_nat64_migrate_relay(
    conn: &mut quiche::Connection,
    relay: &Nat64MigrateRelay<'_>,
    out_buf: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out_buf) {
            Ok((len, _)) => relay.send_pkt(&out_buf[..len]).await?,
            Err(quiche::Error::Done) => break,
            Err(err) => bail!("quiche send error: {err}"),
        }
    }
    Ok(())
}

/// Mode 3: `H2 (permanent) -> WG2 (.conf, temporary) -> NAT64 -> WARP H3`, then closes `WG2` and migrates onto `H2 -> NAT64 -> WARP H3`.
#[allow(clippy::too_many_arguments)]
pub async fn run_nat64_h3_migrate(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &mut config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    wg_conf_path: &Path,
    pq_enabled: bool,
) -> Result<()> {
    let candidates =
        resolve_nat64_candidates(args.nat64_prefix.as_deref(), cfg.nat64_prefix.as_deref())?;
    let (nat64_name, nat64_raw, nat64_prefix) = candidates
        .into_iter()
        .next()
        .context("no NAT64 providers configured")?;

    let wg2_profile = wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(1350))?;
    let wg2_inner_v4 = wg2_profile
        .ipv4
        .as_deref()
        .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok());
    let wg2_inner_v6 = wg2_profile
        .ipv6
        .as_deref()
        .and_then(|s| s.split('/').next()?.trim().parse::<Ipv6Addr>().ok());

    let quic_cfg = cfg.quic_migration.as_deref().unwrap_or(cfg).clone();
    let quic_tls_owned = if cfg.quic_migration.is_some() {
        Some(tls::prepare_tls_material(&quic_cfg)?)
    } else {
        None
    };
    let quic_tls = quic_tls_owned.as_ref().unwrap_or(tls_material);

    let raw_target = args
        .warp_endpoint
        .as_deref()
        .or(quic_cfg.endpoint.as_deref())
        .unwrap_or(&quic_cfg.endpoint_v4);
    let (target_v4, target_port) = resolve_ipv4_warp_target(raw_target, crate::DEFAULT_ENDPOINT_PORT)?;
    let nat64_ep = SocketAddr::new(
        IpAddr::V6(embed_ipv4_in_nat64(nat64_prefix, target_v4)),
        target_port,
    );
    let quic_port = crate::util::rand_u16_range(49152, 65535);
    let (wg2_local_addr, phase1_target) = if let Some(v4) = wg2_inner_v4 {
        (
            SocketAddr::new(IpAddr::V4(v4), quic_port),
            SocketAddr::new(IpAddr::V4(target_v4), target_port),
        )
    } else if let Some(v6) = wg2_inner_v6 {
        let target_v6 = crate::parse_endpoint(&quic_cfg.endpoint_v6, target_port)?;
        (
            SocketAddr::new(IpAddr::V6(v6), quic_port),
            SocketAddr::new(target_v6.ip(), target_port),
        )
    } else {
        bail!("Tunnel 2 .conf has neither IPv4 nor IPv6 Address");
    };

    let h2_v4: Ipv4Addr = crate::parse_config_ip(&cfg.ipv4, "ipv4")?;
    let h2_v6: Ipv6Addr = crate::parse_config_ip(&cfg.ipv6, "ipv6")?;
    let raw_mtu = args
        .mtu
        .unwrap_or(tun_dev::TUN_MTU)
        .clamp(NAT64_WARP_MTU_MIN, NAT64_WARP_MTU_MAX);

    println!(
        "[NAT64-MIGRATE] Mode 3: H2 ({}, permanent) -> WG2 (.conf {}, temp) -> WARP H3 ({phase1_target}), then close WG2 & migrate onto H2 -> NAT64 ('{nat64_name}' {nat64_ep}) (TUN MTU={raw_mtu})",
        h2_remote_addr, wg2_profile.endpoint
    );

    let mut h2_transport = super::open_h2_netstack(
        h2_remote_addr,
        sni,
        authority,
        cfg,
        tls_material,
        args,
        pq_enabled,
    )
    .await?;
    println!(
        "[NAT64-MIGRATE][H2] Tunnel 1 established! Waiting {}s before chaining WG2 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    let wg2_outer_port = crate::util::rand_u16_range(49152, 65535);
    let wg2_outer_local = match wg2_profile.endpoint.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(h2_v4), wg2_outer_port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(h2_v6), wg2_outer_port),
    };
    let mut wg2_tunn = Tunn::new(
        StaticSecret::from(wg2_profile.private_key),
        PublicKey::from(wg2_profile.peer_public_key),
        wg2_profile.preshared_key,
        Some(wg2_profile.keepalive_secs),
        0,
        None,
    );
    let mut encap_buf = vec![0u8; 2048];
    let mut decap_buf = vec![0u8; 2048];
    super::handshake_wg_over_netstack(
        &mut wg2_tunn,
        &mut h2_transport.udp_read,
        &mut h2_transport.udp_write,
        wg2_outer_local,
        wg2_profile.endpoint,
        &mut encap_buf,
        &mut decap_buf,
    )
    .await?;
    println!(
        "[NAT64-MIGRATE][WG2] Tunnel 2 established over H2! Waiting {}s before chaining WARP H3 via NAT64 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    let (wg2_in_tx, wg2_in_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let (wg2_out_tx, mut wg2_out_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let wg2_ep = wg2_profile.endpoint;

    // Split h2_transport channels for the WG2 bridge vs direct H2 fallback after WG2 closes.
    let (h2_direct_tx, mut h2_direct_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let mut h2_udp_write = h2_transport.udp_write.clone();
    let mut h2_udp_read = h2_transport.udp_read;
    let h2_router_task = tokio::spawn(async move {
        let mut wg2_active = true;
        let mut wg2_timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
        wg2_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut wg2_encap = vec![0u8; 2048];
        let mut wg2_decap = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = stop_rx.recv(), if wg2_active => {
                    wg2_active = false;
                    println!("[NAT64-MIGRATE] WG2 helper closed; H2 stays permanently open.");
                }
                _ = wg2_timer.tick(), if wg2_active => {
                    if super::flush_netstack_wg_timers(&mut wg2_tunn, &mut h2_udp_write, wg2_outer_local, wg2_ep, &mut wg2_encap).await.is_err() {
                        break;
                    }
                }
                maybe_out = wg2_out_rx.recv(), if wg2_active => {
                    let Some((pkt, src, dst)) = maybe_out else { break; };
                    let Ok(ip_pkt) = crate::net_raw::build_udp_packet(src, dst, &pkt) else { continue; };
                    if let TunnResult::WriteToNetwork(out) = wg2_tunn.encapsulate(&ip_pkt, &mut wg2_encap) {
                        if h2_udp_write.send((out.to_vec(), wg2_outer_local, wg2_ep)).await.is_err() {
                            break;
                        }
                    }
                }
                maybe_udp = h2_udp_read.recv() => {
                    let Some((payload, src, dst)) = maybe_udp else { break; };
                    if !wg2_active {
                        let _ = h2_direct_tx.send((payload, src, dst)).await;
                        continue;
                    }
                    match wg2_tunn.decapsulate(None, &payload, &mut wg2_decap) {
                        TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            if let Some(parsed) = crate::net_raw::parse_udp_packet(ip_pkt) {
                                let _ = wg2_in_tx.send((parsed.payload.to_vec(), parsed.src, parsed.dst)).await;
                            }
                        }
                        TunnResult::WriteToNetwork(reply) => {
                            let _ = h2_udp_write.send((reply.to_vec(), wg2_outer_local, wg2_ep)).await;
                            super::drain_netstack_wg_queue(&mut wg2_tunn, &mut h2_udp_write, wg2_outer_local, wg2_ep, &mut wg2_decap).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let h2_local_addr = SocketAddr::new(IpAddr::V6(h2_v6), quic_port);

    let mut relay = Nat64MigrateRelay {
        use_direct_h2: false,
        direct_rx_seen: false,
        wg2_tx: wg2_out_tx,
        wg2_rx: wg2_in_rx,
        h2_tx: &h2_transport.udp_write,
        h2_rx: &mut h2_direct_rx,
        wg2_local_addr,
        h2_local_addr,
        phase1_target,
        nat64_ep,
    };

    let mut quic_cfg_b = masque_h3::build_quiche_config(quic_tls, raw_mtu, args.insecure)?;
    let scid = masque_h3::random_scid();
    let mut conn = quiche::connect(Some(sni), &scid, wg2_local_addr, phase1_target, &mut quic_cfg_b)
        .map_err(|e| anyhow!("quiche::connect failed: {e}"))?;

    let mut out_buf = [0u8; 1500];
    let mut body_buf = [0u8; 4096];
    let mut dgram_buf = [0u8; 2048];
    flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;

    let deadline = Instant::now() + NAT64_H3_HANDSHAKE_TIMEOUT;
    let mut h3_conn: Option<quiche::h3::Connection> = None;
    let mut connect_stream_id = None;
    let mut connect_flow_id = None;
    let mut established = false;

    while Instant::now() < deadline {
        if conn.is_closed() {
            break;
        }
        let wait = conn.timeout().unwrap_or(Duration::from_millis(200)).min(Duration::from_millis(200));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
                flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
            }
            res = relay.recv_pkt() => {
                let mut pkt = res?;
                let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                let _ = conn.recv(&mut pkt, recv_info);

                if conn.is_established() && h3_conn.is_none() {
                    let h3_c = masque_h3::build_h3_config()?;
                    let mut h3 = quiche::h3::Connection::with_transport(&mut conn, &h3_c)
                        .map_err(|e| anyhow!("h3 init: {e}"))?;
                    let sid = h3
                        .send_request(&mut conn, &masque_h3::connect_ip_headers(authority, pq_enabled), false)
                        .map_err(|e| anyhow!("CONNECT-IP send: {e}"))?;
                    connect_stream_id = Some(sid);
                    connect_flow_id = Some(sid / 4);
                    h3_conn = Some(h3);
                }
                if let Some(ref mut h3) = h3_conn {
                    loop {
                        match h3.poll(&mut conn) {
                            Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                                let formatted: Vec<String> = list
                                    .iter()
                                    .map(|h| format!("{}: {}", String::from_utf8_lossy(h.name()), String::from_utf8_lossy(h.value())))
                                    .collect();
                                println!("[NAT64-MIGRATE][H3] Stream {sid} headers: {formatted:?}");
                                if Some(sid) == connect_stream_id
                                    && list.iter().any(|h| h.name() == b":status" && h.value().starts_with(b"2"))
                                {
                                    established = true;
                                    break;
                                }
                            }
                            Ok((sid, quiche::h3::Event::Data)) => {
                                while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                            }
                            Ok(_) => {}
                            Err(quiche::h3::Error::Done) => break,
                            Err(e) => bail!("H3 poll error: {e}"),
                        }
                    }
                }
                flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
                if established {
                    break;
                }
            }
        }
    }

    if !established {
        h2_router_task.abort();
        bail!("NAT64 Mode 3 H3 handshake timed out via '{nat64_name}'");
    }

    if args.nat64_prefix.is_none() {
        persist_working_nat64_prefix(cfg, &nat64_raw);
    }

    let mut h3 = h3_conn.expect("h3_conn established");
    let flow_id = connect_flow_id.unwrap_or(0);
    let src_v4: Ipv4Addr = crate::parse_config_ip(&quic_cfg.ipv4, "ipv4")?;
    let mut seq = 1u16;

    println!("[NAT64-MIGRATE][PHASE 1] 200 OK! Settling 3s + 5 pings (1s interval) on H2 -> WG2 -> NAT64 ...");
    let settle_until = Instant::now() + Duration::from_millis(3000);
    while Instant::now() < settle_until {
        let wait = conn
            .timeout()
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
                flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
            }
            res = relay.recv_pkt() => {
                let mut pkt = res?;
                let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                let _ = conn.recv(&mut pkt, recv_info);
                while let Ok(ev) = h3.poll(&mut conn) {
                    if let (sid, quiche::h3::Event::Data) = ev {
                        while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                    }
                }
                while conn.dgram_recv(&mut dgram_buf).is_ok() {}
                flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
            }
        }
    }

    let mut p1_dgram_count = 0u64;
    let mut p1_tick = tokio::time::interval(Duration::from_secs(1));
    for _ in 0..5 {
        let p = crate::net_raw::build_icmpv4_echo(src_v4, Ipv4Addr::new(1, 1, 1, 1), 0x4e36, seq, b"nat64p1");
        seq = seq.wrapping_add(1);
        let _ = conn.dgram_send(&datagram::wrap_h3_dgram(flow_id, &p));
        flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
        let tick_end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < tick_end {
            let wait = conn
                .timeout()
                .unwrap_or(Duration::from_millis(100))
                .min(Duration::from_millis(100));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {
                    conn.on_timeout();
                    flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
                }
                _ = p1_tick.tick() => {}
                res = relay.recv_pkt() => {
                    let mut pkt = res?;
                    let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                    if let Err(err) = conn.recv(&mut pkt, recv_info) {
                        if err != quiche::Error::Done {
                            eprintln!("[NAT64-MIGRATE][P1] quiche recv err: {err}");
                        }
                    }
                    while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                        if datagram::unwrap_h3_dgram(&dgram_buf[..len]).is_some() {
                            p1_dgram_count += 1;
                        }
                    }
                    flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
                }
            }
        }
    }
    println!("[NAT64-MIGRATE][PHASE 1 STATS] dgram_rx={p1_dgram_count}/5");

    // Freeze Tunnel 3 TX briefly while cleanly closing WG2 helper and switching relay to H2 -> NAT64.
    let _ = stop_tx.send(()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    relay.use_direct_h2 = true;
    println!("[NAT64-MIGRATE][PHASE 2] Switched to permanent H2 -> NAT64; sending 5 direct pings (1s interval) ...");

    let mut p2_udp_rx = 0u64;
    let mut p2_dgram_count = 0u64;
    for _ in 0..5 {
        let p = crate::net_raw::build_icmpv4_echo(src_v4, Ipv4Addr::new(1, 1, 1, 1), 0x4e36, seq, b"nat64p2");
        seq = seq.wrapping_add(1);
        let _ = conn.dgram_send(&datagram::wrap_h3_dgram(flow_id, &p));
        flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
        let tick_end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < tick_end {
            let wait = conn
                .timeout()
                .unwrap_or(Duration::from_millis(100))
                .min(Duration::from_millis(100));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {
                    conn.on_timeout();
                    flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
                }
                res = relay.recv_pkt() => {
                    let mut pkt = res?;
                    p2_udp_rx += 1;
                    let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                    if let Err(err) = conn.recv(&mut pkt, recv_info) {
                        if err != quiche::Error::Done {
                            eprintln!("[NAT64-MIGRATE][P2] quiche recv err: {err}");
                        }
                    }
                    while let Ok(ev) = h3.poll(&mut conn) {
                        if let (sid, quiche::h3::Event::Data) = ev {
                            while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                        }
                    }
                    while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                        if datagram::unwrap_h3_dgram(&dgram_buf[..len]).is_some() {
                            p2_dgram_count += 1;
                        }
                    }
                    flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await?;
                }
            }
        }
    }

    let st = conn.stats();
    println!(
        "[NAT64-MIGRATE][PHASE 2 STATS] udp_rx={p2_udp_rx}, dgram_rx={p2_dgram_count}/5, closed={}, sent={}, recv={}, lost={}",
        conn.is_closed(),
        st.sent,
        st.recv,
        st.lost
    );

    if !relay.direct_rx_seen || p2_dgram_count == 0 {
        h2_router_task.abort();
        bail!(
            "NAT64 Mode 3 migration did not stabilize (direct_rx_seen={}, dgram_rx={})",
            relay.direct_rx_seen,
            p2_dgram_count
        );
    }

    println!(
        "[NAT64-MIGRATE][PHASE 3] Migration stabilized (dgram_rx={p2_dgram_count}/5)! Creating warp0 (MTU={raw_mtu}) + 1s settle ..."
    );
    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
        Some(quic_cfg.ipv4.as_str()),
        Some(quic_cfg.ipv6.as_str()),
        raw_mtu,
    )?);

    let (tx_to_quic, mut rx_from_tun) = mpsc::channel::<Vec<u8>>(1024);
    let tun_tx = Arc::clone(&tun);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match tun_tx.recv(&mut buf).await {
                Ok(n) if n > 0 => {
                    let pkt = &buf[..n];
                    if pkt.len() > raw_mtu as usize {
                        if let Some(icmp_pkt) = icmp::compose_icmp_too_large(pkt, raw_mtu) {
                            let _ = tun_tx.send(&icmp_pkt).await;
                        }
                        continue;
                    }
                    if tx_to_quic.send(datagram::wrap_h3_dgram(flow_id, pkt)).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    });

    let route_wait_until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < route_wait_until {
        let wait = conn
            .timeout()
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
                let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
            }
            res = relay.recv_pkt() => {
                if let Ok(mut pkt) = res {
                    let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                    let _ = conn.recv(&mut pkt, recv_info);
                    while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                        if let Some((_fid, ip_pkt)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                            let _ = tun.send(ip_pkt).await;
                        }
                    }
                    let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
                }
            }
        }
    }

    let _route_guard = route::RouteGuard::apply_with_fw(
        "warp0",
        h2_remote_addr.ip(),
        &cfg.exclude_ips,
        Some(0),
    )
    .map_err(|err| anyhow!("failed to configure routes: {err}"))?;
    println!("[NAT64-MIGRATE][PHASE 3] Routes & DNS active! Tunnel is ready.");
    loop {
        if conn.is_closed() {
            break;
        }
        if conn.timeout() == Some(Duration::ZERO) {
            conn.on_timeout();
            let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
        }
        let sleep_dur = conn.timeout().unwrap_or(Duration::from_secs(30));
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                let _ = conn.close(true, 0x00, b"shutdown");
                let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
                break;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                conn.on_timeout();
                let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
            }
            res = relay.recv_pkt() => {
                let mut pkt = match res {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let recv_info = quiche::RecvInfo { from: relay.peer_addr(), to: relay.local_addr() };
                for _ in 0..64 {
                    let _ = conn.recv(&mut pkt, recv_info);
                    match relay.try_recv_pkt() {
                        Some(next_pkt) => pkt = next_pkt,
                        None => break,
                    }
                }
                loop {
                    match h3.poll(&mut conn) {
                        Ok((sid, quiche::h3::Event::Data)) => {
                            while h3.recv_body(&mut conn, sid, &mut body_buf).is_ok_and(|n| n > 0) {}
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                    if let Some((_fid, ip_pkt)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        let _ = tun.send(ip_pkt).await;
                    }
                }
                let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
            }
            maybe_dgram = rx_from_tun.recv() => {
                let Some(first) = maybe_dgram else { break; };
                let _ = conn.dgram_send(&first);
                for _ in 0..32 {
                    match rx_from_tun.try_recv() {
                        Ok(more) => if conn.dgram_send(&more).is_err() { break; },
                        Err(_) => break,
                    }
                }
                let _ = flush_nat64_migrate_relay(&mut conn, &relay, &mut out_buf).await;
            }
        }
    }

    h2_router_task.abort();
    drop(_route_guard);
    drop(tun);
    Ok(())
}

fn print_nat64_test_summary(
    mode: &str,
    results: &[(usize, String, String, std::result::Result<u128, String>)],
) {
    println!("\n[NAT64-TEST][{mode}] Summary:");
    for (idx, name, prefix, res) in results {
        match res {
            Ok(ms) => println!("  [{idx}] OK   ({ms}ms) | {name} | {prefix}"),
            Err(err) => println!("  [{idx}] FAIL | {name} | {prefix} -> {err}"),
        }
    }
    println!(
        "Use `--nat64-prefix <INDEX_OR_PREFIX>` (e.g. `--nat64-prefix 1`) to select a provider."
    );
}

async fn flush_h3_to_h2(
    conn: &mut quiche::Connection,
    udp_write: &mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    out_buf: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out_buf) {
            Ok((len, _send_info)) => {
                if udp_write
                    .send((out_buf[..len].to_vec(), local_addr, remote_addr))
                    .await
                    .is_err()
                {
                    bail!("H2 netstack TX closed");
                }
            }
            Err(quiche::Error::Done) => break,
            Err(err) => bail!("quiche send error: {err}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{embed_ipv4_in_nat64, parse_nat64_prefix, resolve_nat64_candidates, NAT64_PROVIDERS};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn nat64_rfc6052_embedding_and_prefix_validation() {
        let p1 = parse_nat64_prefix("2a00:1098:2b::/96").unwrap();
        let p2 = parse_nat64_prefix("2001:67c:2960:6464::").unwrap();
        let v4 = Ipv4Addr::new(162, 159, 192, 1);

        assert_eq!(
            embed_ipv4_in_nat64(p1, v4),
            "2a00:1098:2b::a29f:c001".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            embed_ipv4_in_nat64(p2, v4),
            "2001:67c:2960:6464::a29f:c001".parse::<Ipv6Addr>().unwrap()
        );
        assert!(parse_nat64_prefix("2a00:1098:2b::/64").is_err());
        assert!(parse_nat64_prefix("not-an-ip").is_err());

        let defaults = resolve_nat64_candidates(None, None).unwrap();
        assert_eq!(defaults.len(), NAT64_PROVIDERS.len());

        let prioritized = resolve_nat64_candidates(None, Some("2001:67c:2b0:db32:0:1::/96")).unwrap();
        assert_eq!(prioritized[0].1, "2001:67c:2b0:db32:0:1::/96");
        assert_eq!(prioritized.len(), NAT64_PROVIDERS.len());

        let by_idx = resolve_nat64_candidates(Some("1"), None).unwrap();
        assert_eq!(by_idx.len(), 1);
        assert_eq!(by_idx[0].1, NAT64_PROVIDERS[0].1);
        assert!(resolve_nat64_candidates(Some("99"), None).is_err());
    }

    #[test]
    fn local_nat64_wg_0xc0_translation_roundtrip() {
        use crate::lab::{frame_warp_0xc0_tx, unframe_warp_0xc0_rx};
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};

        let prefix = parse_nat64_prefix("2001:67c:2960:6464::/96").unwrap();
        let srv_v4 = Ipv4Addr::new(162, 159, 192, 1);
        let nat64_dst = embed_ipv4_in_nat64(prefix, srv_v4);
        assert_eq!(nat64_dst.octets()[12..16], srv_v4.octets());

        let mut cli_raw = [0u8; 32];
        let mut srv_raw = [0u8; 32];
        crate::util::rand_bytes(&mut cli_raw);
        crate::util::rand_bytes(&mut srv_raw);
        let cli_sk = StaticSecret::from(cli_raw);
        let srv_sk = StaticSecret::from(srv_raw);
        let mut cli = Tunn::new(cli_sk.clone(), PublicKey::from(&srv_sk), None, None, 0, None);
        let mut srv = Tunn::new(srv_sk, PublicKey::from(&cli_sk), None, None, 0, None);

        let mut cbuf = [0u8; 2048];
        let mut sbuf = [0u8; 2048];
        let tag = [0x01, 0x02, 0x03, 0x04];
        let mut cli_tag = [0u8; 4];
        let mut srv_tag = [0u8; 4];

        let TunnResult::WriteToNetwork(init) = cli.format_handshake_initiation(&mut cbuf, false) else {
            panic!("expected WG init");
        };
        let mut framed_init = frame_warp_0xc0_tx(init, [0; 4], false);
        let unframed_init = unframe_warp_0xc0_rx(&mut framed_init, &mut srv_tag).unwrap();

        let TunnResult::WriteToNetwork(resp) = srv.decapsulate(None, &unframed_init[..148], &mut sbuf) else {
            panic!("expected WG resp");
        };
        let mut framed_resp = frame_warp_0xc0_tx(resp, tag, false);
        let unframed_resp = unframe_warp_0xc0_rx(&mut framed_resp, &mut cli_tag).unwrap();
        assert_eq!(cli_tag, tag);
        assert!(matches!(cli.decapsulate(None, unframed_resp, &mut cbuf), TunnResult::WriteToNetwork(_)));
    }
}
