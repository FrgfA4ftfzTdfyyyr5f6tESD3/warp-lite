use anyhow::{Context, anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::{SinkExt, StreamExt};
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crate::{cli, config, icmp, route, tls, tun_dev, wireguard};

const CHAIN_WG_MTU_MIN: u16 = 1280;
const CHAIN_WG_MTU_MAX: u16 = 1370;

/// Runs Mode 2: permanent `H2 (1450B RAM) -> WireGuard (.conf)` chaining via `netstack-smoltcp`.
#[allow(clippy::too_many_arguments)]
pub async fn run_h2_wg_chain(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    wg_conf_path: &Path,
    pq_enabled: bool,
) -> anyhow::Result<()> {
    let raw_wg_mtu = args.mtu.unwrap_or(CHAIN_WG_MTU_MIN);
    if !(CHAIN_WG_MTU_MIN..=CHAIN_WG_MTU_MAX).contains(&raw_wg_mtu) {
        bail!(
            "chained mode WG MTU must be between {} and {} (got {})",
            CHAIN_WG_MTU_MIN,
            CHAIN_WG_MTU_MAX,
            raw_wg_mtu
        );
    }

    let wg_profile = wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(raw_wg_mtu))?;
    let wg_mtu = wg_profile.mtu.clamp(CHAIN_WG_MTU_MIN, CHAIN_WG_MTU_MAX);

    println!(
        "[CHAIN-LAB] Mode 2: H2 ({}, RAM MTU={}) -> WG (.conf {}, TUN MTU={})",
        h2_remote_addr,
        super::CHAIN_H2_MTU,
        wg_profile.endpoint,
        wg_mtu
    );

    let h2_v4: Ipv4Addr = crate::parse_config_ip(&cfg.ipv4, "ipv4")?;
    let h2_v6: Ipv6Addr = crate::parse_config_ip(&cfg.ipv6, "ipv6")?;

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
        "[CHAIN-LAB][H2] Tunnel 1 established! Waiting {}s before chaining WG ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(std::time::Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    let local_port: u16 = rand::thread_rng().gen_range(49152..=65535);
    let local_udp_addr = match wg_profile.endpoint.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(h2_v4), local_port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(h2_v6), local_port),
    };

    let static_secret = StaticSecret::from(wg_profile.private_key);
    let peer_public = PublicKey::from(wg_profile.peer_public_key);
    let mut tunn = Tunn::new(
        static_secret,
        peer_public,
        wg_profile.preshared_key,
        Some(wg_profile.keepalive_secs),
        0,
        None,
    );

    println!(
        "[CHAIN-LAB][WG] Handshaking through H2 ({} -> {}) ...",
        local_udp_addr, wg_profile.endpoint
    );

    let mut encap_buf = vec![0u8; 2048];
    let mut decap_buf = vec![0u8; 2048];

    super::handshake_wg_over_netstack(
        &mut tunn,
        &mut transport.udp_read,
        &mut transport.udp_write,
        local_udp_addr,
        wg_profile.endpoint,
        &mut encap_buf,
        &mut decap_buf,
    )
    .await?;

    println!(
        "[CHAIN-LAB][WG] Handshake completed over H2! Waiting {}s before creating warp0 (MTU: {}) ...",
        super::POST_HANDSHAKE_SETTLE_SECS,
        wg_mtu
    );
    tokio::time::sleep(std::time::Duration::from_secs(super::POST_HANDSHAKE_SETTLE_SECS)).await;

    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
        wg_profile.ipv4.as_deref(),
        wg_profile.ipv6.as_deref(),
        wg_mtu,
    )?);
    let _route_guard =
        route::RouteGuard::apply_with_fw("warp0", h2_remote_addr.ip(), &cfg.exclude_ips, Some(0))
            .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    let mut timer = tokio::time::interval(super::WG_TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut tun_buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            _ = timer.tick() => {
                if let Err(err) = super::flush_netstack_wg_timers(
                    &mut tunn,
                    &mut transport.udp_write,
                    local_udp_addr,
                    wg_profile.endpoint,
                    &mut encap_buf,
                ).await {
                    eprintln!("[CHAIN-LAB][WG] timer send error: {err}");
                    break;
                }
            }
            recv_res = tun.recv(&mut tun_buf) => {
                let n = recv_res.context("TUN recv failed")?;
                let pkt = &tun_buf[..n];
                if pkt.len() > wg_mtu as usize {
                    if let Some(icmp_pkt) = icmp::compose_icmp_too_large(pkt, wg_mtu) {
                        let _ = tun.send(&icmp_pkt).await;
                    }
                    continue;
                }
                match tunn.encapsulate(pkt, &mut encap_buf) {
                    TunnResult::WriteToNetwork(out) => {
                        if transport.udp_write.send((out.to_vec(), local_udp_addr, wg_profile.endpoint)).await.is_err() {
                            break;
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[CHAIN-LAB][WG] encapsulate error: {err:?}");
                    }
                    _ => {}
                }
            }
            maybe_udp = transport.udp_read.next() => {
                let Some((payload, _src, _dst)) = maybe_udp else {
                    println!("[CHAIN-LAB] H2/netstack channel closed.");
                    break;
                };
                match tunn.decapsulate(None, &payload, &mut decap_buf) {
                    TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                        let _ = tun.send(ip_pkt).await;
                    }
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = transport.udp_write.send((reply.to_vec(), local_udp_addr, wg_profile.endpoint)).await;
                        super::drain_netstack_wg_queue(
                            &mut tunn,
                            &mut transport.udp_write,
                            local_udp_addr,
                            wg_profile.endpoint,
                            &mut decap_buf,
                        ).await;
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[CHAIN-LAB][WG] decapsulate error: {err:?}");
                    }
                    TunnResult::Done => {}
                }
            }
        }
    }

    drop(_route_guard);
    drop(tun);
    transport.close();
    Ok(())
}
