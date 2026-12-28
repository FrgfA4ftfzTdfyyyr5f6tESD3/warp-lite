use crate::bail;
use crate::error::Result;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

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
    cover: Option<Arc<crate::dpi_bypass::cover::CoverReplay>>,
) -> Result<()> {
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
    if !h2_remote_addr.is_ipv6() && wg_profile.endpoint.is_ipv6() {
        println!(
            "[ROAM-LAB] Warning: Tunnel 1 (H2) is IPv4, but .conf endpoint {} is IPv6; direct roam will fail if this host lacks IPv6.",
            wg_profile.endpoint
        );
    }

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

    let local_port: u16 = crate::util::rand_u16_range(49152, 65535);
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
    let udp =
        crate::build_connected_udp_socket(wg_profile.endpoint, super::WG_UDP_BUFFER_BYTES).await?;

    let settle = tokio::time::sleep(std::time::Duration::from_secs(
        super::POST_HANDSHAKE_SETTLE_SECS,
    ));
    let prewarm = async {
        if let Some(ref replay) = cover {
            crate::dpi_bypass::cover::send_lead_in(&udp, replay, "ROAM-LAB").await
        } else {
            Ok(())
        }
    };
    let (_, prewarm_res) = tokio::join!(settle, prewarm);
    prewarm_res?;

    let sent_probe_len = match tunn.encapsulate(&[], &mut encap_buf) {
        TunnResult::WriteToNetwork(keepalive) => {
            let _ = udp.send(keepalive).await;
            keepalive.len()
        }
        _ => {
            let src_v4: Ipv4Addr = wg_profile
                .ipv4
                .as_deref()
                .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::new(10, 0, 0, 2));
            let ping = super::build_roam_icmp_probe(src_v4);
            if let TunnResult::WriteToNetwork(out) = tunn.encapsulate(&ping, &mut encap_buf) {
                let _ = udp.send(out).await;
                out.len()
            } else {
                0
            }
        }
    };

    transport.close();
    println!("[ROAM-LAB] Sent roaming Type 4 probe ({sent_probe_len}B) on direct socket; H2 transport closed & dropped.");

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
