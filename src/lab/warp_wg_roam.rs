use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::{cli, config, tls, wireguard};

const CHAIN_WG2_MTU: usize = 1350;
const ROAM_WARP_MTU_MIN: u16 = 1280;
const ROAM_WARP_MTU_MAX: u16 = 1420;

/// Runs Mode 3 (WARP-0xC0): 3-tunnel handshake (`H2 -> WG .conf -> WARP 0xC0`), then roams directly onto OS UDP.
#[allow(clippy::too_many_arguments)]
pub async fn run_warp_wg_roam_over_h2_chain(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    wg_conf_path: &Path,
    pq_enabled: bool,
    cover: Option<Arc<crate::dpi_bypass::cover::CoverReplay>>,
) -> Result<()> {
    let raw_warp_mtu = args.mtu.unwrap_or(ROAM_WARP_MTU_MIN);
    if !(ROAM_WARP_MTU_MIN..=ROAM_WARP_MTU_MAX).contains(&raw_warp_mtu) {
        bail!(
            "3-tunnel WARP WG roaming MTU must be between {} and {} (got {})",
            ROAM_WARP_MTU_MIN,
            ROAM_WARP_MTU_MAX,
            raw_warp_mtu
        );
    }

    let wg_cfg = cfg.wireguard.as_ref().context(
        "config.json has no `wireguard` profile; run `warp-lite register --force` first",
    )?;
    let wg2_profile =
        wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(CHAIN_WG2_MTU as u16))?;
    let t3_use_v6 = super::resolve_strict_chain_ipv6(
        "WARP-ROAM-LAB",
        h2_remote_addr,
        wg2_profile.endpoint,
        wg2_profile.ipv6.is_some(),
        wg2_profile.ipv4.is_some(),
    )?;
    let mut wg_candidates = crate::scan::scanned_endpoint_list(
        true,
        !t3_use_v6,
        t3_use_v6,
        true,
    )?;
    wg_candidates.truncate(12);
    for &ep in &wg_candidates {
        super::validate_t3_endpoint_family("WARP-ROAM-LAB", t3_use_v6, ep)?;
    }
    let mut warp_profile = wireguard::WireGuardProfile::from_warp_config(
        wg_cfg,
        wg_candidates[0],
        false,
        raw_warp_mtu,
    )?;
    let warp_mtu = warp_profile.mtu.clamp(ROAM_WARP_MTU_MIN, ROAM_WARP_MTU_MAX);

    println!(
        "[WARP-ROAM-LAB] Mode 3 (WARP-0xC0): H2 ({}, RAM MTU={}) -> WG2 (.conf {}, RAM MTU={}) -> WARP-0xC0 ({}), then direct roam (TUN MTU={})",
        h2_remote_addr,
        super::CHAIN_H2_MTU,
        wg2_profile.endpoint,
        CHAIN_WG2_MTU,
        warp_profile.endpoint,
        warp_mtu
    );

    let h2_v4: Ipv4Addr = crate::parse_config_ip(&cfg.ipv4, "ipv4")?;
    let h2_v6: Ipv6Addr = crate::parse_config_ip(&cfg.ipv6, "ipv6")?;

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
        "[WARP-ROAM-LAB][H2] Tunnel 1 established! Waiting {}s before chaining WG2 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(std::time::Duration::from_secs(
        super::INTER_TUNNEL_SETTLE_SECS,
    ))
    .await;

    let wg2_local_port: u16 = crate::util::rand_u16_range(49152, 65535);
    let wg2_local_addr = match wg2_profile.endpoint.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(h2_v4), wg2_local_port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(h2_v6), wg2_local_port),
    };

    let mut wg2_tunn = Tunn::new(
        StaticSecret::from(wg2_profile.private_key),
        PublicKey::from(wg2_profile.peer_public_key),
        wg2_profile.preshared_key,
        Some(wg2_profile.keepalive_secs),
        0,
        None,
    );

    println!(
        "[WARP-ROAM-LAB][WG2] Handshaking tunnel 2 through H2 ({} -> {}) ...",
        wg2_local_addr, wg2_profile.endpoint
    );

    let mut encap_buf = vec![0u8; 2048];
    let mut decap_buf = vec![0u8; 2048];

    super::handshake_wg_over_netstack(
        &mut wg2_tunn,
        &mut h2_transport.udp_read,
        &mut h2_transport.udp_write,
        wg2_local_addr,
        wg2_profile.endpoint,
        &mut encap_buf,
        &mut decap_buf,
    )
    .await?;
    println!(
        "[WARP-ROAM-LAB][WG2] Tunnel 2 established over H2! Waiting {}s before chaining WARP-0xC0 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(std::time::Duration::from_secs(
        super::INTER_TUNNEL_SETTLE_SECS,
    ))
    .await;

    let warp_local_ip = match warp_profile.endpoint.ip() {
        IpAddr::V4(_) => wg2_profile
            .ipv4
            .as_deref()
            .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
            .map(IpAddr::V4)
            .context("Tunnel 2 .conf has no IPv4 Address, cannot reach IPv4 WARP endpoint")?,
        IpAddr::V6(_) => wg2_profile
            .ipv6
            .as_deref()
            .and_then(|s| s.split('/').next()?.trim().parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
            .context("Tunnel 2 .conf has no IPv6 Address, cannot reach IPv6 WARP endpoint")?,
    };
    let warp_local_port: u16 = crate::util::rand_u16_range(49152, 65535);
    let warp_local_addr = SocketAddr::new(warp_local_ip, warp_local_port);

    let (udp2_write, mut udp2_out_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let (udp2_in_tx, mut udp2_read) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);

    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let wg2_endpoint = wg2_profile.endpoint;
    let wg2_bridge_task = tokio::spawn(async move {
        let mut wg2_timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
        wg2_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut wg2_encap = vec![0u8; 2048];
        let mut wg2_decap = vec![0u8; 2048];

        loop {
            tokio::select! {
                _ = stop_rx.recv() => break,
                _ = wg2_timer.tick() => {
                    if super::flush_netstack_wg_timers(
                        &mut wg2_tunn,
                        &mut h2_transport.udp_write,
                        wg2_local_addr,
                        wg2_endpoint,
                        &mut wg2_encap,
                    ).await.is_err() {
                        break;
                    }
                }
                maybe_out = udp2_out_rx.recv() => {
                    let Some((pkt, src, dst)) = maybe_out else { break; };
                    let Ok(ip_pkt) = crate::net_raw::build_udp_packet(src, dst, &pkt) else { continue; };
                    match wg2_tunn.encapsulate(&ip_pkt, &mut wg2_encap) {
                        TunnResult::WriteToNetwork(out) => {
                            if h2_transport.udp_write.send((out.to_vec(), wg2_local_addr, wg2_endpoint)).await.is_err() {
                                break;
                            }
                        }
                        TunnResult::Err(err) => {
                            eprintln!("[WARP-ROAM-LAB][WG2] encapsulate error: {err:?}");
                        }
                        _ => {}
                    }
                }
                maybe_udp = h2_transport.udp_read.recv() => {
                    let Some((payload, _src, _dst)) = maybe_udp else { break; };
                    match wg2_tunn.decapsulate(None, &payload, &mut wg2_decap) {
                        TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            if let Some(parsed) = crate::net_raw::parse_udp_packet(ip_pkt) {
                                if udp2_in_tx.send((parsed.payload.to_vec(), parsed.src, parsed.dst)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        TunnResult::WriteToNetwork(reply) => {
                            let _ = h2_transport.udp_write.send((reply.to_vec(), wg2_local_addr, wg2_endpoint)).await;
                            super::drain_netstack_wg_queue(
                                &mut wg2_tunn,
                                &mut h2_transport.udp_write,
                                wg2_local_addr,
                                wg2_endpoint,
                                &mut wg2_decap,
                            ).await;
                        }
                        TunnResult::Err(err) => {
                            eprintln!("[WARP-ROAM-LAB][WG2] decapsulate error: {err:?}");
                        }
                        TunnResult::Done => {}
                    }
                }
            }
        }
        h2_transport.close();
    });

    const MAX_ROAM_ATTEMPTS: usize = 4;
    let mut failed_roam_eps: Vec<SocketAddr> = Vec::new();

    for roam_attempt in 1..=MAX_ROAM_ATTEMPTS {
        let mut attempt_candidates = if roam_attempt == 1 {
            wg_candidates.clone()
        } else {
            crate::scan::scanned_endpoint_list(true, !t3_use_v6, t3_use_v6, true)?
        };
        if !failed_roam_eps.is_empty() {
            let filtered: Vec<SocketAddr> = attempt_candidates
                .iter()
                .copied()
                .filter(|ep| !failed_roam_eps.contains(ep))
                .collect();
            if !filtered.is_empty() {
                attempt_candidates = filtered;
            }
        }
        attempt_candidates.truncate(12);
        for &ep in &attempt_candidates {
            super::validate_t3_endpoint_family("WARP-ROAM-LAB", t3_use_v6, ep)?;
        }

        let total_wg = attempt_candidates.len();
        let mut established_wg: Option<(Tunn, [u8; 4])> = None;
        let mut last_wg_err = None;
        for (idx, &cand_ep) in attempt_candidates.iter().enumerate() {
            while udp2_read.try_recv().is_ok() {}
            warp_profile.endpoint = cand_ep;
            let mut warp_tunn = Tunn::new(
                StaticSecret::from(warp_profile.private_key),
                PublicKey::from(warp_profile.peer_public_key),
                warp_profile.preshared_key,
                Some(warp_profile.keepalive_secs),
                0,
                None,
            );
            let mut session_tag = [0u8; 4];

            println!(
                "[WARP-ROAM-LAB][WARP-0xC0] Handshaking {}/{} through Tunnel 2 -> H2 ({} -> {}) ...",
                idx + 1,
                total_wg,
                warp_local_addr,
                cand_ep
            );

            if let TunnResult::WriteToNetwork(init_pkt) =
                warp_tunn.format_handshake_initiation(&mut encap_buf, false)
            {
                let framed = super::frame_warp_0xc0_tx(init_pkt, session_tag, true);
                udp2_write
                    .send((framed, warp_local_addr, cand_ep))
                    .await
                    .map_err(|e| anyhow!("failed to send WARP handshake init over Tunnel 2: {e}"))?;
            }

            let mut warp_timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
            warp_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let hs_res: Result<()> = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    tokio::select! {
                        _ = warp_timer.tick() => {
                            if let TunnResult::WriteToNetwork(pkt) = warp_tunn.update_timers(&mut encap_buf) {
                                let framed = super::frame_warp_0xc0_tx(pkt, session_tag, true);
                                udp2_write
                                    .send((framed, warp_local_addr, cand_ep))
                                    .await
                                    .map_err(|e| anyhow!("failed to send WARP timer packet over Tunnel 2: {e}"))?;
                            }
                        }
                        maybe_udp = udp2_read.recv() => {
                            let Some((mut payload, _src, _dst)) = maybe_udp else {
                                bail!("Tunnel 2 UDP stream closed during WARP handshake");
                            };
                            let Some(pkt_slice) = super::unframe_warp_0xc0_rx(&mut payload, &mut session_tag) else {
                                continue;
                            };
                            match warp_tunn.decapsulate(None, pkt_slice, &mut decap_buf) {
                                TunnResult::WriteToNetwork(reply) => {
                                    let framed = super::frame_warp_0xc0_tx(reply, session_tag, false);
                                    udp2_write
                                        .send((framed, warp_local_addr, cand_ep))
                                        .await
                                        .map_err(|e| anyhow!("failed to send WARP handshake ack over Tunnel 2: {e}"))?;
                                    while let TunnResult::WriteToNetwork(q) = warp_tunn.decapsulate(None, &[], &mut decap_buf) {
                                        let framed = super::frame_warp_0xc0_tx(q, session_tag, false);
                                        let _ = udp2_write.send((framed, warp_local_addr, cand_ep)).await;
                                    }
                                    return Ok(());
                                }
                                TunnResult::WriteToTunnelV4(_, _)
                                | TunnResult::WriteToTunnelV6(_, _)
                                | TunnResult::Done => {
                                    if warp_tunn.stats().0.is_some() {
                                        return Ok(());
                                    }
                                }
                                TunnResult::Err(err) => {
                                    eprintln!("[WARP-ROAM-LAB][WARP-0xC0] handshake RX error: {err:?}");
                                }
                            }
                        }
                    }
                }
            })
            .await
            .unwrap_or_else(|_| Err(anyhow!("WARP WG handshake timed out after 5s")));

            match hs_res {
                Ok(()) => {
                    established_wg = Some((warp_tunn, session_tag));
                    break;
                }
                Err(err) => {
                    eprintln!(
                        "[WARP-ROAM-LAB][WARP-0xC0] Candidate {}/{} ({}) failed ({err:#}); trying next ...",
                        idx + 1,
                        total_wg,
                        cand_ep
                    );
                    last_wg_err = Some(err);
                }
            }
        }

        let (mut warp_tunn, mut session_tag) = match established_wg {
            Some(v) => v,
            None => {
                let _ = stop_tx.send(()).await;
                wg2_bridge_task.abort();
                return Err(last_wg_err.unwrap_or_else(|| anyhow!("all WARP WG candidates failed handshake")));
            }
        };

        println!(
            "[WARP-ROAM-LAB][WARP-0xC0] Handshake completed via Tunnel 2 (tag={:02x?})! Waiting {}s before switching to direct OS UDP socket ({}) ...",
            session_tag,
            super::POST_HANDSHAKE_SETTLE_SECS,
            warp_profile.endpoint
        );
        let udp = crate::build_connected_udp_socket(warp_profile.endpoint, super::WG_UDP_BUFFER_BYTES)
            .await?;

        let settle = tokio::time::sleep(std::time::Duration::from_secs(
            super::POST_HANDSHAKE_SETTLE_SECS,
        ));
        let prewarm = async {
            if let Some(ref replay) = cover {
                crate::dpi_bypass::cover::send_lead_in(&udp, replay, "WARP-ROAM-LAB").await
            } else {
                Ok(())
            }
        };
        let (_, prewarm_res) = tokio::join!(settle, prewarm);
        prewarm_res?;

        let src_v4: Ipv4Addr = warp_profile
            .ipv4
            .as_deref()
            .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

        let mut sent_probe_len = 0usize;
        let mut verified_direct_rx = false;
        let mut rx_verify_buf = vec![0u8; 2048];
        let mut probe_tick = tokio::time::interval(std::time::Duration::from_secs(1));
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Keep H2 & WG2 on standby for up to 3s while verifying direct UDP RX before creating TUN/routes.
        let verify_deadline = tokio::time::sleep(std::time::Duration::from_secs(3));
        tokio::pin!(verify_deadline);

        loop {
            tokio::select! {
                _ = crate::platform::wait_for_shutdown() => {
                    println!("\n[SHUTDOWN] Ctrl+C received during direct roam verify.");
                    let _ = stop_tx.send(()).await;
                    wg2_bridge_task.abort();
                    return Ok(());
                }
                _ = &mut verify_deadline => break,
                _ = probe_tick.tick() => {
                    let ping = super::build_roam_icmp_probe(src_v4);
                    let probe_len = match warp_tunn.encapsulate(&ping, &mut encap_buf) {
                        TunnResult::WriteToNetwork(out) => {
                            let framed = super::frame_warp_0xc0_tx(out, session_tag, false);
                            let _ = udp.send(&framed).await;
                            framed.len()
                        }
                        _ => 0,
                    };
                    if sent_probe_len == 0 && probe_len > 0 {
                        sent_probe_len = probe_len;
                        println!(
                            "[WARP-ROAM-LAB] Sent roaming 0xC4 probe ({sent_probe_len}B, tag={session_tag:02x?}) on direct socket; keeping H2 & WG2 on standby while verifying RX ..."
                        );
                    }
                }
                res = udp.recv(&mut rx_verify_buf) => {
                    if let Ok(n) = res {
                        if let Some(pkt_slice) = super::unframe_warp_0xc0_rx(&mut rx_verify_buf[..n], &mut session_tag) {
                            if !matches!(warp_tunn.decapsulate(None, pkt_slice, &mut decap_buf), TunnResult::Err(_)) {
                                println!(
                                    "[WARP-ROAM-LAB] Verified RX on direct UDP socket ({n} bytes from {}); closing Tunnel 1 (H2) & Tunnel 2 (WG).",
                                    warp_profile.endpoint
                                );
                                verified_direct_rx = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if !verified_direct_rx {
            failed_roam_eps.push(warp_profile.endpoint);
            if roam_attempt < MAX_ROAM_ATTEMPTS {
                eprintln!(
                    "[WARP-ROAM-LAB] Direct socket received no RX from {}; keeping H2 & WG2 open and retrying Tunnel 3 only (attempt {}/{MAX_ROAM_ATTEMPTS}) ...",
                    warp_profile.endpoint,
                    roam_attempt + 1
                );
                continue;
            }
            let _ = stop_tx.send(()).await;
            wg2_bridge_task.abort();
            bail!(
                "no valid WireGuard RX received on direct UDP socket after {MAX_ROAM_ATTEMPTS} attempts"
            );
        }

        let _ = stop_tx.send(()).await;
        drop(udp2_write);
        drop(udp2_read);
        wg2_bridge_task.abort();

        return super::run_direct_roam_loop(
            "WARP-ROAM-LAB",
            warp_tunn,
            udp,
            warp_profile.endpoint,
            warp_profile.ipv4.as_deref(),
            warp_profile.ipv6.as_deref(),
            warp_mtu,
            &cfg.exclude_ips,
            Some(session_tag),
        )
        .await;
    }

    Ok(())
}
