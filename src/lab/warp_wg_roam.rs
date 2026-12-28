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
    let warp_profile = wireguard::WireGuardProfile::from_warp_config(
        wg_cfg,
        args.warp_endpoint.as_deref(),
        t3_use_v6,
        false,
        raw_warp_mtu,
    )?;
    super::validate_t3_endpoint_family("WARP-ROAM-LAB", t3_use_v6, warp_profile.endpoint)?;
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
        "[WARP-ROAM-LAB][WARP-0xC0] Handshaking tunnel 3 through Tunnel 2 -> H2 ({} -> {}) ...",
        warp_local_addr, warp_profile.endpoint
    );

    if let TunnResult::WriteToNetwork(init_pkt) =
        warp_tunn.format_handshake_initiation(&mut encap_buf, false)
    {
        let framed = super::frame_warp_0xc0_tx(init_pkt, session_tag, true);
        udp2_write
            .send((framed, warp_local_addr, warp_profile.endpoint))
            .await
            .map_err(|e| anyhow!("failed to send WARP handshake init over Tunnel 2: {e}"))?;
    }

    let mut warp_timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
    warp_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    tokio::time::timeout(super::WG_HANDSHAKE_TIMEOUT, async {
        loop {
            tokio::select! {
                _ = warp_timer.tick() => {
                    if let TunnResult::WriteToNetwork(pkt) = warp_tunn.update_timers(&mut encap_buf) {
                        let framed = super::frame_warp_0xc0_tx(pkt, session_tag, true);
                        udp2_write
                            .send((framed, warp_local_addr, warp_profile.endpoint))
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
                                .send((framed, warp_local_addr, warp_profile.endpoint))
                                .await
                                .map_err(|e| anyhow!("failed to send WARP handshake ack over Tunnel 2: {e}"))?;
                            while let TunnResult::WriteToNetwork(q) = warp_tunn.decapsulate(None, &[], &mut decap_buf) {
                                let framed = super::frame_warp_0xc0_tx(q, session_tag, false);
                                let _ = udp2_write.send((framed, warp_local_addr, warp_profile.endpoint)).await;
                            }
                            return Ok::<(), crate::error::Error>(());
                        }
                        TunnResult::WriteToTunnelV4(_, _)
                        | TunnResult::WriteToTunnelV6(_, _)
                        | TunnResult::Done => {
                            if warp_tunn.stats().0.is_some() {
                                return Ok::<(), crate::error::Error>(());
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
    .map_err(|_| anyhow!("WARP WG handshake over Tunnel 2 -> H2 timed out after 15s"))??;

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

    let sent_probe_len = match warp_tunn.encapsulate(&[], &mut encap_buf) {
        TunnResult::WriteToNetwork(keepalive) => {
            let framed = super::frame_warp_0xc0_tx(keepalive, session_tag, false);
            let _ = udp.send(&framed).await;
            framed.len()
        }
        _ => {
            let src_v4: Ipv4Addr = warp_profile
                .ipv4
                .as_deref()
                .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
            let ping = super::build_roam_icmp_probe(src_v4);
            if let TunnResult::WriteToNetwork(out) = warp_tunn.encapsulate(&ping, &mut encap_buf) {
                let framed = super::frame_warp_0xc0_tx(out, session_tag, false);
                let _ = udp.send(&framed).await;
                framed.len()
            } else {
                0
            }
        }
    };

    let _ = stop_tx.send(()).await;
    drop(udp2_write);
    drop(udp2_read);
    wg2_bridge_task.abort();
    println!(
        "[WARP-ROAM-LAB] Sent roaming 0xC4 probe ({sent_probe_len}B, tag={session_tag:02x?}) on direct socket; Tunnel 1 (H2) & Tunnel 2 (WG) closed."
    );

    super::run_direct_roam_loop(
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
    .await
}
