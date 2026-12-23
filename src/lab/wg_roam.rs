use anyhow::bail;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use crate::{cli, config, tls, wireguard};

const ROAM_WG_MTU_MIN: u16 = 1280;
const ROAM_WG_MTU_MAX: u16 = 1420;

/// Runs Mode 4: `H2 (1450B RAM)` handshake for non-WARP WireGuard `.conf`, then roams directly onto OS UDP and closes H2.
#[allow(clippy::too_many_arguments)]
pub async fn run_wg_roam_over_h2(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    wg_conf_path: &Path,
    pq_enabled: bool,
) -> anyhow::Result<()> {
    let raw_wg_mtu = args.mtu.unwrap_or(ROAM_WG_MTU_MIN);
    if !(ROAM_WG_MTU_MIN..=ROAM_WG_MTU_MAX).contains(&raw_wg_mtu) {
        bail!(
            "roaming mode WG MTU must be between {} and {} (got {})",
            ROAM_WG_MTU_MIN,
            ROAM_WG_MTU_MAX,
            raw_wg_mtu
        );
    }

    let wg_profile = wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(raw_wg_mtu))?;
    let wg_mtu = wg_profile.mtu.clamp(ROAM_WG_MTU_MIN, ROAM_WG_MTU_MAX);

    println!(
        "[ROAM-LAB] Mode 4: H2 ({}, RAM MTU={}) -> WG (.conf {}) handshake, then direct roam (TUN MTU={})",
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
        "[ROAM-LAB][H2] Tunnel 1 established! Waiting {}s before chaining WG ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(std::time::Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    let local_port: u16 = rand::thread_rng().gen_range(49152..=65535);
    let local_udp_addr = match wg_profile.endpoint.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(h2_v4), local_port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(h2_v6), local_port),
    };

    let mut tunn = Tunn::new(
        StaticSecret::from(wg_profile.private_key),
        PublicKey::from(wg_profile.peer_public_key),
        wg_profile.preshared_key,
        Some(wg_profile.keepalive_secs),
        0,
        None,
    );

    println!(
        "[ROAM-LAB][WG] Handshaking through H2 ({} -> {}) ...",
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
        "[ROAM-LAB][WG] Handshake completed over H2! Waiting {}s before switching to direct OS UDP socket ({}) ...",
        super::POST_HANDSHAKE_SETTLE_SECS,
        wg_profile.endpoint
    );
    tokio::time::sleep(std::time::Duration::from_secs(super::POST_HANDSHAKE_SETTLE_SECS)).await;

    let udp =
        crate::build_connected_udp_socket(wg_profile.endpoint, super::WG_UDP_BUFFER_BYTES).await?;
    if let TunnResult::WriteToNetwork(keepalive) = tunn.encapsulate(&[], &mut encap_buf) {
        let _ = udp.send(keepalive).await;
    }

    transport.close();
    println!("[ROAM-LAB] Sent roaming keepalive on direct socket; H2 transport closed & dropped.");

    super::run_direct_roam_loop(
        "ROAM-LAB",
        tunn,
        udp,
        wg_profile.endpoint,
        wg_profile.ipv4.as_deref(),
        wg_profile.ipv6.as_deref(),
        wg_mtu,
        &cfg.exclude_ips,
        None,
    )
    .await
}
