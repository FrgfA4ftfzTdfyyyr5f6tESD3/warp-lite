pub mod h2_wg_chain;
pub mod warp_h3_migrate;
pub mod warp_wg_roam;
pub mod wg_roam;

use crate::error::{Context, Error, Result};
use crate::{anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{cli, config, icmp, masque_h2, route, tls, tun_dev};

pub(crate) const CHAIN_H2_MTU: usize = 1480;
pub(crate) const WG_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const WG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const INTER_TUNNEL_SETTLE_SECS: u64 = 2;
pub(crate) const POST_HANDSHAKE_SETTLE_SECS: u64 = 1;
const WG_WARP_TYPE_MASK: u8 = 0xC0;
const WG_WARP_CONTROL_PACKET: u8 = 0xCF;
const WG_HANDSHAKE_INIT_LEN: usize = 148;
const WG_HANDSHAKE_RESP_LEN: usize = 92;
const WG_COOKIE_REPLY_LEN: usize = 64;
const WG_INIT_TAIL_MIN: usize = 80;
const WG_INIT_TAIL_MAX: usize = 260;

/// Holds the active in-memory `H2 -> net_raw` UDP transport tasks.
pub(crate) struct H2NetstackGuard {
    h2_task: JoinHandle<()>,
    stack_in_task: JoinHandle<()>,
    stack_out_task: JoinHandle<()>,
}

impl Drop for H2NetstackGuard {
    fn drop(&mut self) {
        self.stack_in_task.abort();
        self.stack_out_task.abort();
        self.h2_task.abort();
    }
}

pub(crate) struct H2NetstackTransport {
    pub udp_read: mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    pub udp_write: mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    _guard: H2NetstackGuard,
}

impl H2NetstackTransport {
    /// Closes the background H2 and netstack tasks.
    pub fn close(self) {
        drop(self);
    }
}

/// Connects H2 in RAM with a custom MTU and wraps it with a Dual-Stack `netstack-smoltcp` UDP socket.
pub(crate) async fn open_h2_netstack_with_mtu(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    pq_enabled: bool,
    mtu: usize,
) -> Result<H2NetstackTransport> {
    let client_cert_der = &tls_material.cert_der;
    let client_key_der = &tls_material.key_der;

    let connect_uri = format!("https://{authority}/");
    let mut candidates = vec![h2_remote_addr];
    if let Ok(scanned) = crate::scan::scanned_endpoint_list(
        false,
        args.ipv4,
        args.ipv6,
        false,
    ) {
        for ep in scanned {
            if !candidates.contains(&ep) {
                candidates.push(ep);
            }
        }
        candidates.truncate(12);
    }

    let (tx_to_h2, mut rx_from_h2, h2_task) = if args.h2_verify {
        let src_v4: std::net::Ipv4Addr = crate::parse_config_ip(&cfg.ipv4, "ipv4")?;
        let verified = crate::dpi_bypass::h2_verify::connect_verified_h2(
            &candidates,
            sni,
            &connect_uri,
            src_v4,
            client_cert_der,
            client_key_der,
            pq_enabled,
        )
        .await?;
        (verified.tx_to_h2, verified.rx_from_h2, verified.h2_task)
    } else {
        let mut last_err = None;
        let mut h2_tunnel_opt = None;
        if candidates.len() == 1 {
            for attempt in 1..=3 {
                match masque_h2::connect_h2_once(
                    candidates[0],
                    sni,
                    &connect_uri,
                    client_cert_der,
                    client_key_der,
                    pq_enabled,
                )
                .await
                {
                    Ok(tunnel) => {
                        h2_tunnel_opt = Some(tunnel);
                        break;
                    }
                    Err(err) => {
                        if attempt < 3 {
                            eprintln!("[LAB][H2] Attempt {attempt}/3 on {} failed ({err:#}); retrying ...", candidates[0]);
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        last_err = Some(err);
                    }
                }
            }
        } else {
            let total = candidates.len();
            for (idx, &cand) in candidates.iter().enumerate() {
                match masque_h2::connect_h2_once(
                    cand,
                    sni,
                    &connect_uri,
                    client_cert_der,
                    client_key_der,
                    pq_enabled,
                )
                .await
                {
                    Ok(tunnel) => {
                        h2_tunnel_opt = Some(tunnel);
                        break;
                    }
                    Err(err) => {
                        eprintln!("[LAB][H2] Candidate {}/{total} ({cand}) failed ({err:#}); trying next ...", idx + 1);
                        last_err = Some(err);
                    }
                }
            }
        }
        let h2_tunnel = match h2_tunnel_opt {
            Some(t) => t,
            None => return Err(last_err.unwrap_or_else(|| anyhow!("H2 connect failed"))),
        };

        let (tx_to_h2, rx_from_stack) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_to_stack, rx_from_h2) = mpsc::channel::<Vec<u8>>(1024);
        let h2_task = tokio::spawn(async move {
            if let Err(err) = masque_h2::run_h2_io(h2_tunnel, rx_from_stack, tx_to_stack).await {
                eprintln!("[LAB][H2] tunnel exited with error: {err}");
            }
        });
        (tx_to_h2, rx_from_h2, h2_task)
    };

    let (udp_in_tx, udp_read) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let (udp_write, mut udp_out_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);

    let stack_in_task = tokio::spawn(async move {
        while let Some(pkt) = rx_from_h2.recv().await {
            let ip_pkt = crate::datagram::unwrap_context_only(&pkt).unwrap_or(&pkt);
            if let Some(parsed) = crate::net_raw::parse_udp_packet(ip_pkt) {
                if udp_in_tx
                    .send((parsed.payload.to_vec(), parsed.src, parsed.dst))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    let stack_out_task = tokio::spawn(async move {
        while let Some((payload, src, dst)) = udp_out_rx.recv().await {
            match crate::net_raw::build_udp_packet(src, dst, &payload) {
                Ok(ip_pkt) => {
                    if tx_to_h2.send(ip_pkt).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("[LAB][RAW-UDP] build_udp_packet error: {err}");
                }
            }
        }
    });

    let _ = (cfg, mtu);

    Ok(H2NetstackTransport {
        udp_read,
        udp_write,
        _guard: H2NetstackGuard {
            h2_task,
            stack_in_task,
            stack_out_task,
        },
    })
}

/// Connects H2 in RAM (MTU 1450) and wraps it with a Dual-Stack `netstack-smoltcp` UDP socket.
pub(crate) async fn open_h2_netstack(
    h2_remote_addr: SocketAddr,
    sni: &str,
    authority: &str,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    args: &cli::ConnectArgs,
    pq_enabled: bool,
) -> Result<H2NetstackTransport> {
    open_h2_netstack_with_mtu(
        h2_remote_addr,
        sni,
        authority,
        cfg,
        tls_material,
        args,
        pq_enabled,
        CHAIN_H2_MTU,
    )
    .await
}

/// Performs a WireGuard handshake over the in-memory raw UDP channel.
pub(crate) async fn handshake_wg_over_netstack(
    tunn: &mut Tunn,
    udp_read: &mut mpsc::Receiver<(Vec<u8>, SocketAddr, SocketAddr)>,
    udp_write: &mut mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local_udp_addr: SocketAddr,
    remote_udp_addr: SocketAddr,
    encap_buf: &mut [u8],
    decap_buf: &mut [u8],
) -> Result<()> {
    match tunn.format_handshake_initiation(encap_buf, false) {
        TunnResult::WriteToNetwork(pkt) => {
            udp_write
                .send((pkt.to_vec(), local_udp_addr, remote_udp_addr))
                .await
                .map_err(|e| anyhow!("failed to send WG handshake init over H2: {e}"))?;
        }
        TunnResult::Err(err) => bail!("WG handshake init error: {err:?}"),
        _ => {}
    }

    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    tokio::time::timeout(WG_HANDSHAKE_TIMEOUT, async {
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    flush_netstack_wg_timers(
                        tunn,
                        udp_write,
                        local_udp_addr,
                        remote_udp_addr,
                        encap_buf,
                    ).await?;
                }
                maybe_udp = udp_read.recv() => {
                    let Some((payload, _src, _dst)) = maybe_udp else {
                        bail!("netstack UDP stream closed during WG handshake");
                    };
                    match tunn.decapsulate(None, &payload, decap_buf) {
                        TunnResult::WriteToNetwork(reply) => {
                            udp_write
                                .send((reply.to_vec(), local_udp_addr, remote_udp_addr))
                                .await
                                .map_err(|e| anyhow!("failed to send WG handshake ack over H2: {e}"))?;
                            drain_netstack_wg_queue(
                                tunn,
                                udp_write,
                                local_udp_addr,
                                remote_udp_addr,
                                decap_buf,
                            ).await;
                            return Ok::<(), Error>(());
                        }
                        TunnResult::WriteToTunnelV4(_, _)
                        | TunnResult::WriteToTunnelV6(_, _)
                        | TunnResult::Done => {
                            if tunn.stats().0.is_some() {
                                return Ok::<(), Error>(());
                            }
                        }
                        TunnResult::Err(err) => {
                            eprintln!("[LAB][WG] handshake RX error: {err:?}");
                        }
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("WireGuard handshake over H2 timed out after 15s"))??;

    Ok(())
}

pub(crate) async fn flush_netstack_wg_timers(
    tunn: &mut Tunn,
    udp_write: &mut mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local: SocketAddr,
    remote: SocketAddr,
    encap_buf: &mut [u8],
) -> Result<()> {
    match tunn.update_timers(encap_buf) {
        TunnResult::WriteToNetwork(pkt) => {
            udp_write
                .send((pkt.to_vec(), local, remote))
                .await
                .map_err(|e| anyhow!("failed to send WG timer packet over H2: {e}"))?;
        }
        TunnResult::Err(err) => bail!("WG timer error: {err:?}"),
        _ => {}
    }
    Ok(())
}

pub(crate) async fn drain_netstack_wg_queue(
    tunn: &mut Tunn,
    udp_write: &mut mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    local: SocketAddr,
    remote: SocketAddr,
    decap_buf: &mut [u8],
) {
    while let TunnResult::WriteToNetwork(queued) = tunn.decapsulate(None, &[], decap_buf) {
        if udp_write
            .send((queued.to_vec(), local, remote))
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Frames an outgoing WireGuard packet with WARP `0xC0` header, `session_tag`, random `mac2`, and init tail.
pub(crate) fn frame_warp_0xc0_tx(pkt: &mut [u8], session_tag: [u8; 4], log_init: bool) -> Vec<u8> {
    let orig_type = pkt.first().copied().unwrap_or(0);
    if pkt.len() >= 8 {
        if pkt.len() == WG_HANDSHAKE_INIT_LEN && orig_type == 1 {
            let tail_len = crate::util::rand_range_usize(WG_INIT_TAIL_MIN, WG_INIT_TAIL_MAX);
            let total_len = WG_HANDSHAKE_INIT_LEN + tail_len;
            let mut framed = vec![0u8; total_len];
            framed[..WG_HANDSHAKE_INIT_LEN].copy_from_slice(pkt);
            framed[0] |= WG_WARP_TYPE_MASK;
            framed[7] = framed[4];
            framed[1..5].copy_from_slice(&session_tag);
            if framed[132..148] == [0u8; 16] {
                crate::util::rand_bytes(&mut framed[132..148]);
            }
            crate::util::rand_bytes(&mut framed[WG_HANDSHAKE_INIT_LEN..total_len]);
            if log_init {
                println!(
                    "[WARP-ROAM-LAB] Sent WARP-0xC0 init ({}B, tag={:02x?})",
                    total_len, session_tag
                );
            }
            return framed;
        }
        pkt[0] |= WG_WARP_TYPE_MASK;
        pkt[7] = pkt[4];
        pkt[1..5].copy_from_slice(&session_tag);
    }
    pkt.to_vec()
}

/// Unframes an incoming WARP `0xC0` packet, updating `session_tag` on `0xc2` and trimming junk tails.
pub(crate) fn unframe_warp_0xc0_rx<'a>(
    pkt: &'a mut [u8],
    session_tag: &mut [u8; 4],
) -> Option<&'a [u8]> {
    if pkt.len() < 8 || pkt[0] == WG_WARP_CONTROL_PACKET {
        return None;
    }
    let msg_type = pkt[0] & 0x0F;
    if msg_type == 2 {
        *session_tag = [pkt[1], pkt[2], pkt[3], pkt[4]];
        println!(
            "[WARP-ROAM-LAB] Received WARP-0xC0 response (tag={:02x?})",
            session_tag
        );
    }
    pkt[0] = msg_type;
    pkt[4] = pkt[7];
    pkt[1..4].fill(0);
    pkt[7] = 0;

    let used_len = match msg_type {
        2 if pkt.len() > WG_HANDSHAKE_RESP_LEN => WG_HANDSHAKE_RESP_LEN,
        3 if pkt.len() > WG_COOKIE_REPLY_LEN => WG_COOKIE_REPLY_LEN,
        _ => pkt.len(),
    };
    Some(&pkt[..used_len])
}

/// Runs the shared direct `warp0 <-> UdpSocket` loop after roaming (Standard when `session_tag` is `None`, WARP-0xC0 when `Some`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_direct_roam_loop(
    label: &str,
    mut tunn: Tunn,
    udp: UdpSocket,
    endpoint: SocketAddr,
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    mtu: u16,
    exclude_ips: &[String],
    mut session_tag: Option<[u8; 4]>,
) -> Result<()> {
    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(ipv4, ipv6, mtu)?);
    let _route_guard =
        route::RouteGuard::apply_with_fw("warp0", endpoint.ip(), exclude_ips, Some(0))
            .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut encap_buf = vec![0u8; 2048];
    let mut decap_buf = vec![0u8; 2048];
    let mut tun_buf = vec![0u8; 2048];
    let mut udp_buf = vec![0u8; 4096];
    let mut verified_direct_rx = false;

    loop {
        tokio::select! {
            _ = crate::platform::wait_for_shutdown() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(out) = tunn.update_timers(&mut encap_buf) {
                    let send_res = if let Some(tag) = session_tag {
                        let framed = frame_warp_0xc0_tx(out, tag, true);
                        udp.send(&framed).await
                    } else {
                        udp.send(out).await
                    };
                    if let Err(err) = send_res {
                        if crate::util::is_transient_udp_error(&err) {
                            continue;
                        }
                        eprintln!("[{label}] timer UDP send error: {err}");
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
                match tunn.encapsulate(pkt, &mut encap_buf) {
                    TunnResult::WriteToNetwork(out) => {
                        let send_res = if let Some(tag) = session_tag {
                            let framed = frame_warp_0xc0_tx(out, tag, false);
                            udp.send(&framed).await
                        } else {
                            udp.send(out).await
                        };
                        if let Err(err) = send_res {
                            if crate::util::is_transient_udp_error(&err) {
                                continue;
                            }
                            eprintln!("[{label}] UDP send error: {err}");
                            break;
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[{label}] encapsulate error: {err:?}");
                    }
                    _ => {}
                }
            }
            recv_res = udp.recv(&mut udp_buf) => {
                let n = match recv_res {
                    Ok(n) => n,
                    Err(err) => {
                        eprintln!("[{label}] UDP recv error: {err}");
                        break;
                    }
                };
                if !verified_direct_rx {
                    verified_direct_rx = true;
                    println!(
                        "[{label}] Verified RX on direct UDP socket ({} bytes from {}); roaming confirmed!",
                        n, endpoint
                    );
                }
                let mut candidate_tag = session_tag;
                let pkt_slice = if let Some(ref mut tag) = candidate_tag {
                    match unframe_warp_0xc0_rx(&mut udp_buf[..n], tag) {
                        Some(slice) => slice,
                        None => continue,
                    }
                } else {
                    &udp_buf[..n]
                };
                let decap_res = tunn.decapsulate(None, pkt_slice, &mut decap_buf);
                if !matches!(decap_res, TunnResult::Err(_)) {
                    session_tag = candidate_tag;
                }
                match decap_res {
                    TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                        let _ = tun.send(ip_pkt).await;
                    }
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = if let Some(tag) = session_tag {
                            let framed = frame_warp_0xc0_tx(reply, tag, false);
                            udp.send(&framed).await
                        } else {
                            udp.send(reply).await
                        };
                        while let TunnResult::WriteToNetwork(queued) = tunn.decapsulate(None, &[], &mut decap_buf) {
                            let res = if let Some(tag) = session_tag {
                                let framed = frame_warp_0xc0_tx(queued, tag, false);
                                udp.send(&framed).await
                            } else {
                                udp.send(queued).await
                            };
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[{label}] decapsulate error: {err:?}");
                    }
                    TunnResult::Done => {}
                }
            }
        }
    }

    let (hs_age, tx_bytes, rx_bytes, loss, rtt) = tunn.stats();
    println!(
        "[{label}] Session stats: tx={}B, rx={}B, loss={:.2}%, rtt={:?}, handshake_age={:?}",
        tx_bytes,
        rx_bytes,
        loss * 100.0,
        rtt,
        hs_age
    );

    drop(_route_guard);
    drop(tun);
    Ok(())
}

/// Builds a minimal IPv4 ICMP Echo Request packet to `1.1.1.1` for forcing a guaranteed Type 4 roaming probe.
pub(crate) fn build_roam_icmp_probe(src_v4: std::net::Ipv4Addr) -> Vec<u8> {
    crate::net_raw::build_icmpv4_echo(
        src_v4,
        std::net::Ipv4Addr::new(1, 1, 1, 1),
        0x4d4c,
        1,
        b"roam",
    )
}

/// Enforces strict IP family alignment across all 3 tunnels (all IPv6 or all IPv4) based on Tunnel 1 (`H2`).
pub(super) fn resolve_strict_chain_ipv6(
    label: &str,
    h2_remote_addr: SocketAddr,
    wg2_endpoint: SocketAddr,
    wg2_has_ipv6: bool,
    wg2_has_ipv4: bool,
) -> Result<bool> {
    let want_v6 = h2_remote_addr.is_ipv6();
    let family = if want_v6 { "IPv6" } else { "IPv4" };

    if wg2_endpoint.is_ipv6() != want_v6 {
        crate::bail!(
            "[{label}] Tunnel 1 (H2={h2_remote_addr}) is {family}, so Tunnel 2 .conf Endpoint ({wg2_endpoint}) must also be {family}"
        );
    }

    let has_addr = if want_v6 { wg2_has_ipv6 } else { wg2_has_ipv4 };
    if !has_addr {
        crate::bail!(
            "[{label}] Tunnel 1 (H2={h2_remote_addr}) is {family}, so Tunnel 2 .conf must have an {family} Address"
        );
    }

    Ok(want_v6)
}

/// Validates that the resolved Tunnel 3 endpoint matches the chain's IP family.
pub(super) fn validate_t3_endpoint_family(
    label: &str,
    want_v6: bool,
    t3_endpoint: SocketAddr,
) -> Result<()> {
    if t3_endpoint.is_ipv6() != want_v6 {
        let family = if want_v6 { "IPv6" } else { "IPv4" };
        crate::bail!(
            "[{label}] Tunnel 3 endpoint ({t3_endpoint}) must be {family} to match Tunnel 1 and Tunnel 2"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{resolve_strict_chain_ipv6, validate_t3_endpoint_family};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn strict_3tunnel_family_enforces_all_v4_or_all_v6() {
        let v4_ep = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 198, 2)), 443);
        let v6_ep = SocketAddr::new(
            IpAddr::V6("2606:4700:103::2".parse::<Ipv6Addr>().unwrap()),
            443,
        );

        // All IPv6 / All IPv4 succeed
        assert!(resolve_strict_chain_ipv6("TEST", v6_ep, v6_ep, true, true).unwrap());
        assert!(!resolve_strict_chain_ipv6("TEST", v4_ep, v4_ep, true, true).unwrap());
        assert!(validate_t3_endpoint_family("TEST", true, v6_ep).is_ok());
        assert!(validate_t3_endpoint_family("TEST", false, v4_ep).is_ok());

        // Mismatched Tunnel 2 endpoint fails
        assert!(resolve_strict_chain_ipv6("TEST", v6_ep, v4_ep, true, true).is_err());
        assert!(resolve_strict_chain_ipv6("TEST", v4_ep, v6_ep, true, true).is_err());

        // Missing matching Tunnel 2 Address fails
        assert!(resolve_strict_chain_ipv6("TEST", v6_ep, v6_ep, false, true).is_err());
        assert!(resolve_strict_chain_ipv6("TEST", v4_ep, v4_ep, true, false).is_err());

        // Mismatched Tunnel 3 endpoint fails
        assert!(validate_t3_endpoint_family("TEST", true, v4_ep).is_err());
        assert!(validate_t3_endpoint_family("TEST", false, v6_ep).is_err());
    }
}
