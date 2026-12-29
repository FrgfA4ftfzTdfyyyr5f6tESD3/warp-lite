use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use quiche::h3::NameValue;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::{cli, config, datagram, masque_h3, packet, route, tls, tun_dev, wireguard};

const CHAIN_WG2_MTU: usize = 1400;
const MIGRATE_H3_MTU_MIN: u16 = 1280;
const MIGRATE_H3_MTU_MAX: u16 = 1420;
const H3_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_UDP_PACKET_SIZE: usize = 65_535;
const PHASE1_INITIAL_WAIT_MS: u64 = 1500;
const PHASE1_PING_COUNT: u8 = 5;
const PHASE2_PING_COUNT: u8 = 5;
const PHASE3_ROUTE_DELAY_SECS: u64 = 1;
const PHASE_PING_INTERVAL_MS: u64 = 1000;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const PING_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

struct SwitchableRelay {
    use_direct: bool,
    tx_tunnel2: mpsc::Sender<(Vec<u8>, SocketAddr, SocketAddr)>,
    rx_tunnel2: mpsc::Receiver<Vec<u8>>,
    direct_udp: Arc<UdpSocket>,
    direct_tx_count: usize,
    direct_rx_seen: bool,
    tunnel2_local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl SwitchableRelay {
    fn local_addr(&self) -> SocketAddr {
        self.tunnel2_local_addr
    }

    async fn send_pkt(&mut self, buf: &[u8]) -> Result<()> {
        if self.use_direct {
            match self.direct_udp.send(buf).await {
                Ok(n) => {
                    self.direct_tx_count += 1;
                    if self.direct_tx_count <= 5 {
                        println!(
                            "[H3-MIGRATE-LAB][TX->DIRECT] packet #{} ({n}B)",
                            self.direct_tx_count
                        );
                    }
                }
                Err(err) if crate::util::is_transient_udp_error(&err) => {}
                Err(err) => return Err(err).context("direct UDP send failed"),
            }
        } else if let Err(err) = self
            .tx_tunnel2
            .try_send((buf.to_vec(), self.tunnel2_local_addr, self.peer_addr))
        {
            eprintln!("[H3-MIGRATE-LAB][TX->WG2] channel drop: {err}");
        }
        Ok(())
    }

    async fn recv_pkt(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.use_direct {
            let got = self.direct_udp.recv(buf).await.context("direct UDP recv failed")?;
            if got > 0 && !self.direct_rx_seen {
                self.direct_rx_seen = true;
                println!(
                    "[H3-MIGRATE-LAB] Verified RX on direct UDP socket ({got} bytes from {}); H3 migration stabilized!",
                    self.peer_addr
                );
            }
            Ok(got)
        } else {
            let pkt = self
                .rx_tunnel2
                .recv()
                .await
                .context("tunnel 2 RX channel closed")?;
            let copy_len = pkt.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&pkt[..copy_len]);
            Ok(copy_len)
        }
    }

    fn try_recv_pkt(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.use_direct {
            self.direct_udp.try_recv(buf).ok().filter(|&n| n > 0)
        } else {
            let pkt = self.rx_tunnel2.try_recv().ok()?;
            let copy_len = pkt.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&pkt[..copy_len]);
            Some(copy_len)
        }
    }
}

async fn flush_quic_relay(
    conn: &mut quiche::Connection,
    relay: &mut SwitchableRelay,
    out_buf: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out_buf) {
            Ok((write, _send_info)) => {
                relay.send_pkt(&out_buf[..write]).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(err) => bail!("quiche conn.send failed: {err}"),
        }
    }
    Ok(())
}

enum MigratePhase {
    Idle,
    Phase1WaitInitial {
        flow_id: u64,
        until: tokio::time::Instant,
    },
    Phase1Pinging {
        flow_id: u64,
        remaining: u8,
    },
    Phase2DirectPinging {
        flow_id: u64,
        remaining: u8,
    },
    Phase3WaitRoutes {
        until: tokio::time::Instant,
    },
    Active,
}

impl MigratePhase {
    fn is_ticking(&self) -> bool {
        !matches!(self, Self::Idle | Self::Active)
    }
}

/// Runs Mode 3 (WARP H3): 3-tunnel QUIC/H3 handshake (`H2 -> WG .conf -> WARP H3`), then migrates directly onto OS UDP.
#[allow(clippy::too_many_arguments)]
pub async fn run_warp_h3_migrate_over_h2_chain(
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
    let raw_h3_mtu = args.mtu.unwrap_or(MIGRATE_H3_MTU_MIN);
    if !(MIGRATE_H3_MTU_MIN..=MIGRATE_H3_MTU_MAX).contains(&raw_h3_mtu) {
        bail!(
            "3-tunnel WARP H3 migration MTU must be between {} and {} (got {})",
            MIGRATE_H3_MTU_MIN,
            MIGRATE_H3_MTU_MAX,
            raw_h3_mtu
        );
    }

    let (quic_cfg, quic_tls_owned): (&config::Config, Option<tls::TlsMaterial>) =
        if let Some(mig) = cfg.quic_migration.as_deref() {
            println!("[H3-MIGRATE-LAB] Using independent `quic_migration` MASQUE profile (id={}) for Tunnel 3.", mig.id);
            (mig, Some(tls::prepare_tls_material(mig)?))
        } else {
            println!("[H3-MIGRATE-LAB] Warning: no `quic_migration` profile in config.json (run `register --force`); reusing primary MASQUE profile.");
            (cfg, None)
        };
    let quic_tls = quic_tls_owned.as_ref().unwrap_or(tls_material);

    let wg2_profile =
        wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(CHAIN_WG2_MTU as u16))?;
    let t3_use_v6 = super::resolve_strict_chain_ipv6(
        "H3-MIGRATE-LAB",
        h2_remote_addr,
        wg2_profile.endpoint,
        wg2_profile.ipv6.is_some(),
        wg2_profile.ipv4.is_some(),
    )?;

    let mut h3_candidates = crate::scan::scanned_quic_endpoint_list(
        !t3_use_v6,
        t3_use_v6,
        true,
    )?;
    h3_candidates.truncate(12);
    for &ep in &h3_candidates {
        super::validate_t3_endpoint_family("H3-MIGRATE-LAB", t3_use_v6, ep)?;
    }
    let mut h3_remote_addr = h3_candidates[0];
    let src_ip: Ipv4Addr = crate::parse_config_ip(&quic_cfg.ipv4, "ipv4")?;

    let mut direct_udp = Arc::new(
        crate::build_connected_udp_socket(h3_remote_addr, H3_UDP_BUFFER_BYTES).await?,
    );
    let mut direct_local_addr = direct_udp.local_addr()?;
    println!(
        "[H3-MIGRATE-LAB] Pre-bound fixed direct UDP socket: {} -> {}",
        direct_local_addr, h3_remote_addr
    );

    println!(
        "[H3-MIGRATE-LAB] Mode 3 (WARP-H3): H2 ({}, RAM MTU={}) -> WG2 (.conf {}, RAM MTU={}) -> WARP H3 ({} candidate(s), first={}), then direct migrate (TUN MTU={})",
        h2_remote_addr,
        super::CHAIN_H2_MTU,
        wg2_profile.endpoint,
        CHAIN_WG2_MTU,
        h3_candidates.len(),
        h3_remote_addr,
        raw_h3_mtu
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
        "[H3-MIGRATE-LAB][H2] Tunnel 1 established! Waiting {}s before chaining WG2 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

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
        "[H3-MIGRATE-LAB][WG2] Handshaking tunnel 2 through H2 ({} -> {}) ...",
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
        "[H3-MIGRATE-LAB][WG2] Tunnel 2 established over H2! Waiting {}s before chaining WARP H3 ...",
        super::INTER_TUNNEL_SETTLE_SECS
    );
    tokio::time::sleep(Duration::from_secs(super::INTER_TUNNEL_SETTLE_SECS)).await;

    let h3_local_ip = match h3_remote_addr.ip() {
        IpAddr::V4(_) => wg2_profile
            .ipv4
            .as_deref()
            .and_then(|s| s.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
            .map(IpAddr::V4)
            .context("Tunnel 2 .conf has no IPv4 Address, cannot reach IPv4 H3 endpoint")?,
        IpAddr::V6(_) => wg2_profile
            .ipv6
            .as_deref()
            .and_then(|s| s.split('/').next()?.trim().parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
            .context("Tunnel 2 .conf has no IPv6 Address, cannot reach IPv6 H3 endpoint")?,
    };
    let h3_local_addr = SocketAddr::new(h3_local_ip, direct_local_addr.port());

    let (tx_quic_out, mut rx_quic_out) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);
    let (tx_quic_in, rx_quic_in) = mpsc::channel::<Vec<u8>>(1024);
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
                maybe_quic = rx_quic_out.recv() => {
                    let Some((pkt, src_l, dst_r)) = maybe_quic else { break; };
                    let Ok(ip_pkt) = crate::net_raw::build_udp_packet(src_l, dst_r, &pkt) else { continue; };
                    match wg2_tunn.encapsulate(&ip_pkt, &mut wg2_encap) {
                        TunnResult::WriteToNetwork(out) => {
                            if h2_transport.udp_write.send((out.to_vec(), wg2_local_addr, wg2_endpoint)).await.is_err() {
                                break;
                            }
                        }
                        TunnResult::Err(err) => {
                            eprintln!("[H3-MIGRATE-LAB][WG2] encapsulate error: {err:?}");
                        }
                        _ => {}
                    }
                }
                maybe_udp1 = h2_transport.udp_read.recv() => {
                    let Some((payload, _src, _dst)) = maybe_udp1 else { break; };
                    match wg2_tunn.decapsulate(None, &payload, &mut wg2_decap) {
                        TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            if let Some(parsed) = crate::net_raw::parse_udp_packet(ip_pkt) {
                                if tx_quic_in.send(parsed.payload.to_vec()).await.is_err() {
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
                            eprintln!("[H3-MIGRATE-LAB][WG2] decapsulate error: {err:?}");
                        }
                        TunnResult::Done => {}
                    }
                }
            }
        }
        h2_transport.close();
    });

    let mut relay = SwitchableRelay {
        use_direct: false,
        tx_tunnel2: tx_quic_out,
        rx_tunnel2: rx_quic_in,
        direct_udp: Arc::clone(&direct_udp),
        direct_tx_count: 0,
        direct_rx_seen: false,
        tunnel2_local_addr: h3_local_addr,
        peer_addr: h3_remote_addr,
    };

    let mut out_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut recv_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut body_buf = vec![0u8; 4096];

    const MAX_PHASE2_ATTEMPTS: usize = 4;
    let mut failed_phase2_eps: Vec<SocketAddr> = Vec::new();
    let mut skipped_ips: Vec<std::net::IpAddr> = Vec::new();
    let mut need_rebind_direct = false;

    'phase2_loop: for phase2_attempt in 1..=MAX_PHASE2_ATTEMPTS {
        let mut attempt_candidates = if phase2_attempt == 1 {
            h3_candidates.clone()
        } else {
            crate::scan::scanned_quic_endpoint_list(!t3_use_v6, t3_use_v6, true)?
        };
        let filtered: Vec<SocketAddr> = attempt_candidates
            .iter()
            .copied()
            .filter(|ep| !failed_phase2_eps.contains(ep) && !skipped_ips.contains(&ep.ip()))
            .collect();
        if !filtered.is_empty() {
            attempt_candidates = filtered;
        }
        attempt_candidates.truncate(12);
        for &ep in &attempt_candidates {
            super::validate_t3_endpoint_family("H3-MIGRATE-LAB", t3_use_v6, ep)?;
        }

        relay.use_direct = false;
        relay.direct_rx_seen = false;
        relay.direct_tx_count = 0;
        while relay.try_recv_pkt(&mut recv_buf).is_some() {}

        let total_h3 = attempt_candidates.len();
        let mut established_conn = None;
        let mut last_h3_err = None;
        let mut tried_count = 0usize;
        for (idx, &cand_ep) in attempt_candidates.iter().enumerate() {
            if skipped_ips.contains(&cand_ep.ip()) {
                continue;
            }
            if need_rebind_direct || tried_count > 0 || h3_remote_addr != cand_ep {
                // Drain any stale UDP packets from previous candidate/attempt before trying next.
                while relay.try_recv_pkt(&mut recv_buf).is_some() {}
                direct_udp = Arc::new(
                    crate::build_connected_udp_socket(cand_ep, H3_UDP_BUFFER_BYTES).await?,
                );
                direct_local_addr = direct_udp.local_addr()?;
                let next_local = SocketAddr::new(h3_local_ip, direct_local_addr.port());
                relay.direct_udp = Arc::clone(&direct_udp);
                relay.tunnel2_local_addr = next_local;
                relay.peer_addr = cand_ep;
                h3_remote_addr = cand_ep;
                need_rebind_direct = false;
            }
            tried_count += 1;

        let mut quic_params = masque_h3::build_quiche_config(&quic_tls, raw_h3_mtu, pq_enabled)?;
        let scid = masque_h3::random_scid();
        let mut conn = quiche::connect(
            Some(sni),
            &scid,
            relay.tunnel2_local_addr,
            cand_ep,
            &mut quic_params,
        )
        .map_err(|err| anyhow!("quiche::connect failed: {err}"))?;

        println!(
            "[H3-MIGRATE-LAB][H3] Handshaking {}/{} through Tunnel 2 -> H2 ({} -> {}) ...",
            idx + 1,
            total_h3,
            relay.tunnel2_local_addr,
            cand_ep
        );
        flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;

        let hs_res: Result<()> = tokio::time::timeout(Duration::from_secs(5), async {
            while !conn.is_established() {
                if conn.is_closed() {
                    bail!(
                        "QUIC connection closed during handshake (local={:?}, peer={:?})",
                        conn.local_error(),
                        conn.peer_error()
                    );
                }
                let timeout = conn.timeout().unwrap_or(Duration::from_millis(250));
                tokio::select! {
                    _ = crate::platform::wait_for_shutdown() => {
                        bail!("Ctrl+C received during handshake");
                    }
                    res = relay.recv_pkt(&mut recv_buf) => {
                        let n = res?;
                        let recv_info = quiche::RecvInfo {
                            from: cand_ep,
                            to: relay.local_addr(),
                        };
                        match conn.recv(&mut recv_buf[..n], recv_info) {
                            Ok(_) | Err(quiche::Error::Done) => {}
                            Err(err) => bail!("quiche recv during handshake failed: {err}"),
                        }
                    }
                    _ = tokio::time::sleep(timeout) => {
                        conn.on_timeout();
                    }
                }
                flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(anyhow!("QUIC handshake timed out after 5s")));

        match hs_res {
            Ok(()) => {
                established_conn = Some(conn);
                break;
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.contains("Ctrl+C") {
                    println!("\n[SHUTDOWN] Ctrl+C received during handshake.");
                    let _ = stop_tx.send(()).await;
                    wg2_bridge_task.abort();
                    return Ok(());
                }
                if msg.contains("error_code: 296") {
                    eprintln!(
                        "[H3-MIGRATE-LAB][H3] Candidate {}/{} ({}) rejected TLS (error_code: 296); skipping remaining ports on {}",
                        idx + 1,
                        total_h3,
                        cand_ep,
                        cand_ep.ip()
                    );
                    if !skipped_ips.contains(&cand_ep.ip()) {
                        skipped_ips.push(cand_ep.ip());
                    }
                } else {
                    eprintln!(
                        "[H3-MIGRATE-LAB][H3] Candidate {}/{} ({}) failed ({}); trying next ...",
                        idx + 1,
                        total_h3,
                        cand_ep,
                        msg
                    );
                }
                last_h3_err = Some(err);
            }
        }
    }

    let mut conn = match established_conn {
        Some(c) => c,
        None => return Err(last_h3_err.unwrap_or_else(|| anyhow!("all H3 candidates failed handshake"))),
    };

    let h3_config = masque_h3::build_h3_config()?;
    let mut h3_conn = quiche::h3::Connection::with_transport(&mut conn, &h3_config)
        .map_err(|err| anyhow!("quiche::h3::Connection::with_transport failed: {err}"))?;
    let headers = masque_h3::connect_ip_headers(authority, pq_enabled);
    let connect_stream_id = h3_conn
        .send_request(&mut conn, &headers, false)
        .map_err(|err| anyhow!("failed to send CONNECT-IP request: {err}"))?;
    let connect_flow_id = connect_stream_id / 4;
    flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;

    let (tx_to_quic, mut rx_from_tun) = mpsc::channel::<Vec<u8>>(1024);
    let mut tx_to_tun: Option<mpsc::Sender<Vec<u8>>> = None;

    let mut phase = MigratePhase::Idle;
    let mut ping_seq: u16 = 1;
    let mut phase_tick = tokio::time::interval(Duration::from_millis(PHASE_PING_INTERVAL_MS));
    phase_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut prewarm_task: Option<tokio::task::JoinHandle<Result<()>>> = None;
    let mut phase2_dgram_rx_seen = false;
    let mut rx_tun_dropped: u64 = 0;
    let mut _route_guard: Option<route::RouteGuard> = None;
    let mut _tun_keep: Option<Arc<tun_rs::AsyncDevice>> = None;

    loop {
        if conn.is_closed() {
            println!(
                "[H3-MIGRATE-LAB] QUIC connection closed (local={:?}, peer={:?}).",
                conn.local_error(),
                conn.peer_error()
            );
            break;
        }
        if conn.timeout() == Some(Duration::ZERO) {
            conn.on_timeout();
            flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;
        }
        let sleep_dur = conn.timeout().unwrap_or(Duration::from_secs(30));

        tokio::select! {
            _ = crate::platform::wait_for_shutdown() => {
                let st = conn.stats();
                println!(
                    "\n[SHUTDOWN] Ctrl+C received (quic_sent={}, quic_recv={}, lost={}, rx_tun_dropped={}), cleaning up routes and exiting...",
                    st.sent, st.recv, st.lost, rx_tun_dropped
                );
                let _ = conn.close(true, 0x00, b"shutdown");
                let _ = flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await;
                break;
            }
            _ = phase_tick.tick(), if phase.is_ticking() => {
                let now = tokio::time::Instant::now();
                let current = std::mem::replace(&mut phase, MigratePhase::Idle);
                phase = match current {
                    MigratePhase::Phase1WaitInitial { flow_id, until } => {
                        if now >= until {
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 1] Sending {PHASE1_PING_COUNT} pings (1s interval) on 3-tunnel chain ..."
                            );
                            if let Some(replay) = cover.clone() {
                                let prewarm_udp = Arc::clone(&direct_udp);
                                prewarm_task = Some(tokio::spawn(async move {
                                    crate::dpi_bypass::cover::send_lead_in(
                                        &prewarm_udp,
                                        &replay,
                                        "H3-MIGRATE-LAB",
                                    )
                                    .await?;
                                    crate::dpi_bypass::cover::send_quic_v2_probe_with_count(
                                        &prewarm_udp,
                                        "H3-MIGRATE-LAB",
                                        replay.options.quic_probes,
                                    )
                                    .await;
                                    Ok(())
                                }));
                            }
                            MigratePhase::Phase1Pinging {
                                flow_id,
                                remaining: PHASE1_PING_COUNT,
                            }
                        } else {
                            MigratePhase::Phase1WaitInitial { flow_id, until }
                        }
                    }
                    MigratePhase::Phase1Pinging { flow_id, remaining } => {
                        if remaining > 0 {
                            let _ = send_probe_ping(&tx_to_quic, flow_id, src_ip, PING_TARGET, ping_seq);
                            ping_seq = ping_seq.wrapping_add(1);
                            MigratePhase::Phase1Pinging {
                                flow_id,
                                remaining: remaining - 1,
                            }
                        } else if prewarm_task.as_ref().is_some_and(|t| !t.is_finished()) {
                            MigratePhase::Phase1Pinging { flow_id, remaining: 0 }
                        } else {
                            if let Some(task) = prewarm_task.take() {
                                task.await.context("direct UDP pre-warm task panicked")??;
                            }
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 2] Switching relay to pre-bound direct UDP ({} -> {}); keeping H2 & WG2 on standby. Sending {PHASE2_PING_COUNT} direct pings (1s interval, no TUN/routes yet) ...",
                                direct_local_addr, h3_remote_addr
                            );
                            relay.use_direct = true;
                            let _ = send_probe_ping(&tx_to_quic, flow_id, src_ip, PING_TARGET, ping_seq);
                            ping_seq = ping_seq.wrapping_add(1);
                            MigratePhase::Phase2DirectPinging {
                                flow_id,
                                remaining: PHASE2_PING_COUNT.saturating_sub(1),
                            }
                        }
                    }
                    MigratePhase::Phase2DirectPinging { flow_id, remaining } => {
                        if remaining > 0 {
                            let _ = send_probe_ping(&tx_to_quic, flow_id, src_ip, PING_TARGET, ping_seq);
                            ping_seq = ping_seq.wrapping_add(1);
                            MigratePhase::Phase2DirectPinging {
                                flow_id,
                                remaining: remaining - 1,
                            }
                        } else {
                            if !relay.direct_rx_seen || !phase2_dgram_rx_seen {
                                if !failed_phase2_eps.contains(&h3_remote_addr) {
                                    failed_phase2_eps.push(h3_remote_addr);
                                }
                                let _ = conn.close(false, 0x00, b"phase2 retry");
                                if phase2_attempt < MAX_PHASE2_ATTEMPTS {
                                    eprintln!(
                                        "[H3-MIGRATE-LAB] Phase 2 received no direct RX from {h3_remote_addr}; keeping H2 & WG2 open and retrying Tunnel 3 only (attempt {}/{MAX_PHASE2_ATTEMPTS}) ...",
                                        phase2_attempt + 1
                                    );
                                    need_rebind_direct = true;
                                    continue 'phase2_loop;
                                }
                                let _ = stop_tx.send(()).await;
                                wg2_bridge_task.abort();
                                bail!(
                                    "no decrypted QUIC DATAGRAM received on direct UDP socket during Phase 2 ({PHASE2_PING_COUNT} pings) after {MAX_PHASE2_ATTEMPTS} attempts"
                                );
                            }
                            let _ = stop_tx.send(()).await;
                            wg2_bridge_task.abort();
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 3] Direct QUIC path verified! H2 & WG2 closed. Creating warp0 (MTU={raw_h3_mtu}) and waiting {PHASE3_ROUTE_DELAY_SECS}s before applying routes ..."
                            );
                            let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
                                Some(quic_cfg.ipv4.as_str()),
                                Some(quic_cfg.ipv6.as_str()),
                                raw_h3_mtu,
                            )?);
                            let (tun_rx_tx, tun_rx_rx) = mpsc::channel::<Vec<u8>>(1024);
                            tx_to_tun = Some(tun_rx_tx);

                            let tun_tx = Arc::clone(&tun);
                            let dgram_send_tx = tx_to_quic.clone();
                            tokio::spawn(async move {
                                masque_h3::run_h3_tx(tun_tx, dgram_send_tx, flow_id, raw_h3_mtu).await;
                            });
                            let tun_rx = Arc::clone(&tun);
                            tokio::spawn(async move {
                                run_h3_rx(tun_rx, tun_rx_rx).await;
                            });
                            _tun_keep = Some(tun);
                            spawn_keepalive_task(tx_to_quic.clone(), flow_id, src_ip, PING_TARGET);
                            MigratePhase::Phase3WaitRoutes {
                                until: now + Duration::from_secs(PHASE3_ROUTE_DELAY_SECS),
                            }
                        }
                    }
                    MigratePhase::Phase3WaitRoutes { until } => {
                        if now >= until {
                            println!("[H3-MIGRATE-LAB][PHASE 3] Applying system routes & DNS on warp0 ...");
                            let guard = route::RouteGuard::apply_with_fw(
                                "warp0",
                                h3_remote_addr.ip(),
                                &cfg.exclude_ips,
                                Some(0),
                            )
                            .map_err(|err| anyhow!("failed to configure routes: {err}"))?;
                            _route_guard = Some(guard);
                            println!("[H3-MIGRATE-LAB][PHASE 3] Routes & DNS active! Tunnel is ready.");
                            MigratePhase::Active
                        } else {
                            MigratePhase::Phase3WaitRoutes { until }
                        }
                    }
                    other => other,
                };
            }
            res = relay.recv_pkt(&mut recv_buf) => {
                let mut n = res?;
                let recv_info = quiche::RecvInfo {
                    from: h3_remote_addr,
                    to: relay.local_addr(),
                };
                for _ in 0..32 {
                    match conn.recv(&mut recv_buf[..n], recv_info) {
                        Ok(_) | Err(quiche::Error::Done) => {}
                        Err(err) => {
                            eprintln!("[H3-MIGRATE-LAB] quiche recv error: {err}");
                            break;
                        }
                    }
                    match relay.try_recv_pkt(&mut recv_buf) {
                        Some(more) => n = more,
                        None => break,
                    }
                }

                loop {
                    match h3_conn.poll(&mut conn) {
                        Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                            let formatted: Vec<String> = list
                                .iter()
                                .map(|h| {
                                    format!(
                                        "{}: {}",
                                        String::from_utf8_lossy(h.name()),
                                        String::from_utf8_lossy(h.value())
                                    )
                                })
                                .collect();
                            println!("[H3-MIGRATE-LAB] Stream {stream_id} headers: {formatted:?}");
                            if stream_id != connect_stream_id {
                                continue;
                            }
                            let is_2xx = list
                                .iter()
                                .any(|h| h.name() == b":status" && h.value().starts_with(b"2"));
                            if !is_2xx {
                                bail!("CONNECT-IP rejected on stream {stream_id}: {formatted:?}");
                            }
                            if matches!(phase, MigratePhase::Idle) {
                                let _ = send_probe_ping(
                                    &tx_to_quic,
                                    connect_flow_id,
                                    src_ip,
                                    PING_TARGET,
                                    ping_seq,
                                );
                                ping_seq = ping_seq.wrapping_add(1);
                                println!(
                                    "[H3-MIGRATE-LAB][PHASE 1] 200 OK + DatagramFlowInfo received! Settling {PHASE1_INITIAL_WAIT_MS}ms on 3-tunnel chain before {PHASE1_PING_COUNT} pings (no TUN/routes yet) ..."
                                );
                                phase = MigratePhase::Phase1WaitInitial {
                                    flow_id: connect_flow_id,
                                    until: tokio::time::Instant::now()
                                        + Duration::from_millis(PHASE1_INITIAL_WAIT_MS),
                                };
                            }
                        }
                        Ok((stream_id, quiche::h3::Event::Data)) => {
                            while let Ok(read) = h3_conn.recv_body(&mut conn, stream_id, &mut body_buf) {
                                if read == 0 {
                                    break;
                                }
                            }
                        }
                        Ok((stream_id, quiche::h3::Event::Finished)) => {
                            if stream_id == connect_stream_id {
                                println!("[H3-MIGRATE-LAB] Control stream closed by server.");
                                let _ = stop_tx.send(()).await;
                                wg2_bridge_task.abort();
                                drop(_route_guard);
                                drop(_tun_keep);
                                return Ok(());
                            }
                        }
                        Ok((stream_id, quiche::h3::Event::Reset(err))) => {
                            if stream_id == connect_stream_id {
                                bail!("MASQUE control stream {stream_id} reset by server ({err})");
                            }
                        }
                        Ok(_) => {}
                        Err(quiche::h3::Error::Done) => break,
                        Err(err) => {
                            eprintln!("[H3-MIGRATE-LAB] h3_conn.poll error: {err}");
                            break;
                        }
                    }
                }

                while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                    if let Some((fid, ip_pkt)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        if fid == connect_flow_id {
                            if let Some(ref sender) = tx_to_tun {
                                if sender.try_send(ip_pkt.to_vec()).is_err() {
                                    rx_tun_dropped += 1;
                                }
                            } else if matches!(phase, MigratePhase::Phase2DirectPinging { .. }) {
                                phase2_dgram_rx_seen = true;
                            }
                        }
                    }
                }

                flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;
            }
            maybe_dgram = rx_from_tun.recv(), if !conn.is_dgram_send_queue_full() => {
                let Some(first) = maybe_dgram else {
                    break;
                };
                let _ = conn.dgram_send(&first);
                for _ in 0..32 {
                    if conn.is_dgram_send_queue_full() {
                        break;
                    }
                    match rx_from_tun.try_recv() {
                        Ok(more) => {
                            if conn.dgram_send(&more).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                conn.on_timeout();
                flush_quic_relay(&mut conn, &mut relay, &mut out_buf).await?;
            }
        }
    }

    let _ = stop_tx.send(()).await;
    wg2_bridge_task.abort();
    drop(_route_guard);
    drop(_tun_keep);
    return Ok(());
    }
    Ok(())
}

pub(super) async fn run_h3_rx(tun: Arc<tun_rs::AsyncDevice>, mut dgram_recv: mpsc::Receiver<Vec<u8>>) {
    let mut rx_count = 0u64;
    while let Some(ip_pkt) = dgram_recv.recv().await {
        rx_count += 1;
        if rx_count <= 5 {
            println!("[H3-MIGRATE-LAB][RX->TUN] packet #{rx_count} ({}B)", ip_pkt.len());
        }
        let _ = tun.send(&ip_pkt).await;
    }
    println!("[H3-MIGRATE-LAB][BRIDGE] H3 RX flow closed (total={rx_count})");
}

pub(super) fn spawn_keepalive_task(
    dgram_send: mpsc::Sender<Vec<u8>>,
    flow_id: u64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        let mut seq: u16 = 2;
        loop {
            interval.tick().await;
            match send_probe_ping(&dgram_send, flow_id, src_ip, dst_ip, seq) {
                Ok(len) => println!("[H3-MIGRATE-LAB][PING] seq={seq} ({len}B)"),
                Err(err) => {
                    println!("[H3-MIGRATE-LAB][PING] err={err}");
                    break;
                }
            }
            seq = seq.wrapping_add(1);
        }
    });
}

pub(super) fn send_probe_ping(
    sender: &mpsc::Sender<Vec<u8>>,
    flow_id: u64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    seq: u16,
) -> Result<usize> {
    let mut icmp_pkt =
        crate::net_raw::build_icmpv4_echo(src_ip, dst_ip, 0x1234, seq, b"warp-lite-ping");
    packet::prepare_outgoing(&mut icmp_pkt)
        .map_err(|err| anyhow!("prepare_outgoing failed: {err}"))?;
    let len = icmp_pkt.len();
    let dgram_buf = datagram::wrap_h3_dgram(flow_id, &icmp_pkt);
    sender
        .try_send(dgram_buf)
        .map_err(|err| anyhow!("failed to send datagram: {err}"))?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_switchable_relay_nat_rebinding_simulation() {
        let (tx_t2_out, mut rx_t2_srv) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(16);
        let (tx_t2_srv, rx_t2_in) = mpsc::channel::<Vec<u8>>(16);
        let direct_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = direct_srv.local_addr().unwrap();
        direct_udp.connect(peer_addr).await.unwrap();

        let t2_local: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let mut relay = SwitchableRelay {
            use_direct: false,
            tx_tunnel2: tx_t2_out,
            rx_tunnel2: rx_t2_in,
            direct_udp: Arc::clone(&direct_udp),
            direct_tx_count: 0,
            direct_rx_seen: false,
            tunnel2_local_addr: t2_local,
            peer_addr,
        };

        // Phase 1: send/recv via Tunnel 2 channel
        relay.send_pkt(b"via-t2").await.unwrap();
        assert_eq!(rx_t2_srv.recv().await.unwrap().0, b"via-t2");
        tx_t2_srv.send(b"ack-t2".to_vec()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = relay.recv_pkt(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ack-t2");
        assert!(!relay.direct_rx_seen);
        assert_eq!(relay.local_addr(), t2_local);

        // Phase 2: switch to direct UDP (simulating NAT rebinding); local_addr() must stay t2_local
        relay.use_direct = true;
        assert_eq!(relay.local_addr(), t2_local);
        relay.send_pkt(b"via-direct").await.unwrap();
        let (sn, from) = direct_srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..sn], b"via-direct");

        direct_srv.send_to(b"ack-direct", from).await.unwrap();
        let dn = relay.recv_pkt(&mut buf).await.unwrap();
        assert_eq!(&buf[..dn], b"ack-direct");
        assert!(relay.direct_rx_seen);
        assert_eq!(relay.direct_tx_count, 1);
    }

    #[tokio::test]
    async fn local_quiche_full_migration_with_switchable_relay() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = boring::pkey::PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let tls_mat = tls::TlsMaterial {
            cert_der: cert.to_der().unwrap(),
            key_der: pkey.private_key_to_der_pkcs8().unwrap(),
            cert_pem: cert.to_pem().unwrap(),
            key_pem: pkey.private_key_to_pem_pkcs8().unwrap(),
            endpoint_pub_key_spki_der: pkey.public_key_to_der().unwrap(),
        };

        let (tx_t2_out, mut rx_t2_srv) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(64);
        let (tx_t2_srv, rx_t2_in) = mpsc::channel::<Vec<u8>>(64);
        let direct_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        direct_udp.connect(srv_addr).await.unwrap();

        let t2_local: SocketAddr = "10.0.0.2:55555".parse().unwrap();
        let mut relay = SwitchableRelay {
            use_direct: false,
            tx_tunnel2: tx_t2_out,
            rx_tunnel2: rx_t2_in,
            direct_udp: Arc::clone(&direct_udp),
            direct_tx_count: 0,
            direct_rx_seen: false,
            tunnel2_local_addr: t2_local,
            peer_addr: srv_addr,
        };

        let mut cli_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let mut srv_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let scid = masque_h3::random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &scid, t2_local, srv_addr, &mut cli_cfg).unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut phase1_echoes = 0usize;
        let mut phase2_echoes = 0usize;
        let mut switched = false;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let sample_ip = vec![0x45u8; 64];

        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while phase2_echoes < 10 && tokio::time::Instant::now() < deadline {
            flush_quic_relay(&mut cli_conn, &mut relay, &mut out).await.unwrap();

            // Server receives from Tunnel 2 OR direct UDP
            while let Ok((pkt, _, _)) = rx_t2_srv.try_recv() {
                if srv_conn.is_none() {
                    let s_scid = masque_h3::random_scid();
                    srv_conn = Some(quiche::accept(&s_scid, None, srv_addr, t2_local, &mut srv_cfg).unwrap());
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut pkt.clone(), quiche::RecvInfo { from: t2_local, to: srv_addr });
                }
            }
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(2), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &masque_h3::build_h3_config().unwrap()).unwrap());
                }
                if let Some(sh3) = srv_h3.as_mut() {
                    while let Ok((sid, ev)) = sh3.poll(sc) {
                        if let quiche::h3::Event::Headers { .. } = ev {
                            let resp = vec![quiche::h3::Header::new(b":status", b"200")];
                            sh3.send_response(sc, sid, &resp, false).unwrap();
                        }
                    }
                }
                while let Ok(len) = sc.dgram_recv(&mut dgram_buf) {
                    if let Some((fid, ip)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        let _ = sc.dgram_send(&datagram::wrap_h3_dgram(fid, ip));
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    if si.to == t2_local {
                        let _ = tx_t2_srv.try_send(out[..w].to_vec());
                    } else {
                        let _ = srv_udp.send_to(&out[..w], si.to).await;
                    }
                }
            }

            if let Ok(n) = tokio::time::timeout(Duration::from_millis(3), relay.recv_pkt(&mut buf)).await.unwrap_or(Ok(0)) {
                if n > 0 {
                    let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: relay.local_addr() });
                }
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &masque_h3::build_h3_config().unwrap()).unwrap();
                connect_sid = Some(ch3.send_request(&mut cli_conn, &masque_h3::connect_ip_headers("cloudflareaccess.com", true), false).unwrap());
                cli_h3 = Some(ch3);
            }
            if let Some(ch3) = cli_h3.as_mut() {
                while let Ok((sid, ev)) = ch3.poll(&mut cli_conn) {
                    if Some(sid) == connect_sid {
                        if let quiche::h3::Event::Headers { list, .. } = ev {
                            if list.iter().any(|h| h.name() == b":status" && h.value() == b"200") {
                                cli_got_200 = true;
                            }
                        }
                    }
                }
            }
            if cli_got_200 {
                let flow_id = connect_sid.unwrap() / 4;
                let _ = cli_conn.dgram_send(&datagram::wrap_h3_dgram(flow_id, &sample_ip));
            }
            while let Ok(len) = cli_conn.dgram_recv(&mut dgram_buf) {
                if datagram::unwrap_h3_dgram(&dgram_buf[..len]).is_some() {
                    if switched {
                        phase2_echoes += 1;
                    } else {
                        phase1_echoes += 1;
                    }
                }
            }
            if !switched && phase1_echoes >= 5 {
                relay.use_direct = true;
                switched = true;
            }
        }
        assert!(switched, "never switched to direct");
        assert!(relay.direct_rx_seen, "direct_rx_seen remained false");
        assert!(phase2_echoes >= 10, "expected >=10 post-migration echoes, got {phase2_echoes}");
    }

    #[tokio::test]
    async fn local_quiche_migration_under_loss_and_abrupt_t2_close() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = boring::pkey::PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let tls_mat = tls::TlsMaterial {
            cert_der: cert.to_der().unwrap(),
            key_der: pkey.private_key_to_der_pkcs8().unwrap(),
            cert_pem: cert.to_pem().unwrap(),
            key_pem: pkey.private_key_to_pem_pkcs8().unwrap(),
            endpoint_pub_key_spki_der: pkey.public_key_to_der().unwrap(),
        };

        let (tx_t2_out, rx_t2_srv) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(64);
        let (tx_t2_srv, rx_t2_in) = mpsc::channel::<Vec<u8>>(64);
        let mut rx_t2_srv_opt = Some(rx_t2_srv);
        let mut tx_t2_srv_opt = Some(tx_t2_srv);
        let direct_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        direct_udp.connect(srv_addr).await.unwrap();

        let t2_local: SocketAddr = "10.0.0.2:55556".parse().unwrap();
        let mut relay = SwitchableRelay {
            use_direct: false,
            tx_tunnel2: tx_t2_out,
            rx_tunnel2: rx_t2_in,
            direct_udp: Arc::clone(&direct_udp),
            direct_tx_count: 0,
            direct_rx_seen: false,
            tunnel2_local_addr: t2_local,
            peer_addr: srv_addr,
        };

        let mut cli_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let mut srv_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let scid = masque_h3::random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &scid, t2_local, srv_addr, &mut cli_cfg).unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut phase1_echoes = 0usize;
        let mut phase2_echoes = 0usize;
        let mut switched = false;
        let mut drop_counter = 0usize;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let sample_ip = vec![0x45u8; 64];

        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while phase2_echoes < 15 && tokio::time::Instant::now() < deadline {
            flush_quic_relay(&mut cli_conn, &mut relay, &mut out).await.unwrap();

            if let Some(rx_t2) = rx_t2_srv_opt.as_mut() {
                while let Ok((pkt, _, _)) = rx_t2.try_recv() {
                    if srv_conn.is_none() {
                        let s_scid = masque_h3::random_scid();
                        srv_conn = Some(quiche::accept(&s_scid, None, srv_addr, t2_local, &mut srv_cfg).unwrap());
                    }
                    if let Some(sc) = srv_conn.as_mut() {
                        let _ = sc.recv(&mut pkt.clone(), quiche::RecvInfo { from: t2_local, to: srv_addr });
                    }
                }
            }
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(2), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                drop_counter += 1;
                // Drop ~15% of direct packets mid-migration!
                if drop_counter % 7 == 0 {
                    continue;
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &masque_h3::build_h3_config().unwrap()).unwrap());
                }
                if let Some(sh3) = srv_h3.as_mut() {
                    while let Ok((sid, ev)) = sh3.poll(sc) {
                        if let quiche::h3::Event::Headers { .. } = ev {
                            let resp = vec![quiche::h3::Header::new(b":status", b"200")];
                            sh3.send_response(sc, sid, &resp, false).unwrap();
                        }
                    }
                }
                while let Ok(len) = sc.dgram_recv(&mut dgram_buf) {
                    if let Some((fid, ip)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        let _ = sc.dgram_send(&datagram::wrap_h3_dgram(fid, ip));
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    if si.to == t2_local {
                        if let Some(tx_t2) = tx_t2_srv_opt.as_ref() {
                            let _ = tx_t2.try_send(out[..w].to_vec());
                        }
                    } else {
                        let _ = srv_udp.send_to(&out[..w], si.to).await;
                    }
                }
                if sc.timeout() == Some(Duration::ZERO) {
                    sc.on_timeout();
                }
            }

            if let Ok(n) = tokio::time::timeout(Duration::from_millis(3), relay.recv_pkt(&mut buf)).await.unwrap_or(Ok(0)) {
                if n > 0 {
                    let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: relay.local_addr() });
                }
            }
            if cli_conn.timeout() == Some(Duration::ZERO) {
                cli_conn.on_timeout();
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &masque_h3::build_h3_config().unwrap()).unwrap();
                connect_sid = Some(ch3.send_request(&mut cli_conn, &masque_h3::connect_ip_headers("cloudflareaccess.com", true), false).unwrap());
                cli_h3 = Some(ch3);
            }
            if let Some(ch3) = cli_h3.as_mut() {
                while let Ok((sid, ev)) = ch3.poll(&mut cli_conn) {
                    if Some(sid) == connect_sid {
                        if let quiche::h3::Event::Headers { list, .. } = ev {
                            if list.iter().any(|h| h.name() == b":status" && h.value() == b"200") {
                                cli_got_200 = true;
                            }
                        }
                    }
                }
            }
            if cli_got_200 {
                let flow_id = connect_sid.unwrap() / 4;
                let _ = cli_conn.dgram_send(&datagram::wrap_h3_dgram(flow_id, &sample_ip));
            }
            while let Ok(len) = cli_conn.dgram_recv(&mut dgram_buf) {
                if datagram::unwrap_h3_dgram(&dgram_buf[..len]).is_some() {
                    if switched {
                        phase2_echoes += 1;
                    } else {
                        phase1_echoes += 1;
                    }
                }
            }
            if !switched && phase1_echoes >= 5 {
                // Abruptly drop Tunnel 2 channels AND switch to lossy direct_udp!
                relay.use_direct = true;
                rx_t2_srv_opt = None;
                tx_t2_srv_opt = None;
                switched = true;
            }
        }
        assert!(switched, "never switched to direct");
        assert!(relay.direct_rx_seen, "direct_rx_seen remained false under loss");
        assert!(phase2_echoes >= 15, "expected >=15 post-migration echoes under loss, got {phase2_echoes}");
    }

    #[tokio::test]
    async fn local_quiche_migration_blackhole_100ms_then_burst() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = boring::pkey::PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let tls_mat = tls::TlsMaterial {
            cert_der: cert.to_der().unwrap(),
            key_der: pkey.private_key_to_der_pkcs8().unwrap(),
            cert_pem: cert.to_pem().unwrap(),
            key_pem: pkey.private_key_to_pem_pkcs8().unwrap(),
            endpoint_pub_key_spki_der: pkey.public_key_to_der().unwrap(),
        };

        let (tx_t2_out, rx_t2_srv) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(64);
        let (tx_t2_srv, rx_t2_in) = mpsc::channel::<Vec<u8>>(64);
        let mut rx_t2_srv_opt = Some(rx_t2_srv);
        let mut tx_t2_srv_opt = Some(tx_t2_srv);
        let direct_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        direct_udp.connect(srv_addr).await.unwrap();

        let t2_local: SocketAddr = "10.0.0.2:55557".parse().unwrap();
        let mut relay = SwitchableRelay {
            use_direct: false,
            tx_tunnel2: tx_t2_out,
            rx_tunnel2: rx_t2_in,
            direct_udp: Arc::clone(&direct_udp),
            direct_tx_count: 0,
            direct_rx_seen: false,
            tunnel2_local_addr: t2_local,
            peer_addr: srv_addr,
        };

        let mut cli_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let mut srv_cfg = masque_h3::build_quiche_config(&tls_mat, 1280, true).unwrap();
        let scid = masque_h3::random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &scid, t2_local, srv_addr, &mut cli_cfg).unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut phase1_echoes = 0usize;
        let mut phase2_echoes = 0usize;
        let mut blackhole_until: Option<tokio::time::Instant> = None;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let sample_ip = vec![0x45u8; 64];

        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while phase2_echoes < 10 && tokio::time::Instant::now() < deadline {
            flush_quic_relay(&mut cli_conn, &mut relay, &mut out).await.unwrap();

            if let Some(rx_t2) = rx_t2_srv_opt.as_mut() {
                while let Ok((pkt, _, _)) = rx_t2.try_recv() {
                    if srv_conn.is_none() {
                        let s_scid = masque_h3::random_scid();
                        srv_conn = Some(quiche::accept(&s_scid, None, srv_addr, t2_local, &mut srv_cfg).unwrap());
                    }
                    if let Some(sc) = srv_conn.as_mut() {
                        let _ = sc.recv(&mut pkt.clone(), quiche::RecvInfo { from: t2_local, to: srv_addr });
                    }
                }
            }
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(2), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                // Intentionally blackhole ALL packets (ACKs + PATH_RESPONSE) for 100ms after switch!
                if blackhole_until.is_some_and(|u| tokio::time::Instant::now() < u) {
                    continue;
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &masque_h3::build_h3_config().unwrap()).unwrap());
                }
                if let Some(sh3) = srv_h3.as_mut() {
                    while let Ok((sid, ev)) = sh3.poll(sc) {
                        if let quiche::h3::Event::Headers { .. } = ev {
                            let resp = vec![quiche::h3::Header::new(b":status", b"200")];
                            sh3.send_response(sc, sid, &resp, false).unwrap();
                        }
                    }
                }
                while let Ok(len) = sc.dgram_recv(&mut dgram_buf) {
                    if let Some((fid, ip)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        let _ = sc.dgram_send(&datagram::wrap_h3_dgram(fid, ip));
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    if si.to == t2_local {
                        if let Some(tx_t2) = tx_t2_srv_opt.as_ref() {
                            let _ = tx_t2.try_send(out[..w].to_vec());
                        }
                    } else if !blackhole_until.is_some_and(|u| tokio::time::Instant::now() < u) {
                        let _ = srv_udp.send_to(&out[..w], si.to).await;
                    }
                }
                if sc.timeout() == Some(Duration::ZERO) {
                    sc.on_timeout();
                }
            }

            if let Ok(n) = tokio::time::timeout(Duration::from_millis(3), relay.recv_pkt(&mut buf)).await.unwrap_or(Ok(0)) {
                if n > 0 {
                    let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: relay.local_addr() });
                }
            }
            if cli_conn.timeout() == Some(Duration::ZERO) {
                cli_conn.on_timeout();
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &masque_h3::build_h3_config().unwrap()).unwrap();
                connect_sid = Some(ch3.send_request(&mut cli_conn, &masque_h3::connect_ip_headers("cloudflareaccess.com", true), false).unwrap());
                cli_h3 = Some(ch3);
            }
            if let Some(ch3) = cli_h3.as_mut() {
                while let Ok((sid, ev)) = ch3.poll(&mut cli_conn) {
                    if Some(sid) == connect_sid {
                        if let quiche::h3::Event::Headers { list, .. } = ev {
                            if list.iter().any(|h| h.name() == b":status" && h.value() == b"200") {
                                cli_got_200 = true;
                            }
                        }
                    }
                }
            }
            if cli_got_200 {
                let flow_id = connect_sid.unwrap() / 4;
                let _ = cli_conn.dgram_send(&datagram::wrap_h3_dgram(flow_id, &sample_ip));
            }
            while let Ok(len) = cli_conn.dgram_recv(&mut dgram_buf) {
                if datagram::unwrap_h3_dgram(&dgram_buf[..len]).is_some() {
                    if blackhole_until.is_some() {
                        phase2_echoes += 1;
                    } else {
                        phase1_echoes += 1;
                    }
                }
            }
            if blackhole_until.is_none() && phase1_echoes >= 3 {
                relay.use_direct = true;
                rx_t2_srv_opt = None;
                tx_t2_srv_opt = None;
                blackhole_until = Some(tokio::time::Instant::now() + Duration::from_millis(100));
            }
        }
        assert!(relay.direct_rx_seen, "direct_rx_seen remained false after 100ms blackhole");
        assert!(phase2_echoes >= 10, "expected >=10 echoes after 100ms blackhole, got {phase2_echoes}");
    }
}
