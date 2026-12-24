use anyhow::{Context, anyhow, bail};
use boring::ssl::{SslContextBuilder, SslFiletype, SslInfoCallbackMode, SslMethod};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use datagram_socket::{DatagramSocketRecv, DatagramSocketSend};
use etherparse::PacketBuilder;
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use rand::Rng;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};

use crate::{cli, config, datagram, icmp, packet, route, tls, tun_dev, wireguard};

const CHAIN_WG2_MTU: usize = 1350;
const MIGRATE_H3_MTU_MIN: u16 = 1280;
const MIGRATE_H3_MTU_MAX: u16 = 1420;
const H3_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const PHASE1_INITIAL_WAIT_MS: u64 = 1500;
const PHASE1_PING_COUNT: u8 = 5;
const PHASE2_PING_COUNT: u8 = 5;
const PHASE3_ROUTE_DELAY_SECS: u64 = 1;
const PHASE_PING_INTERVAL_MS: u64 = 1000;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const PING_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

struct SwitchableTx {
    tx_tunnel2: mpsc::Sender<Vec<u8>>,
    direct_udp: Arc<UdpSocket>,
    use_direct: Arc<AtomicBool>,
    direct_tx_count: Arc<AtomicUsize>,
}

impl DatagramSocketSend for SwitchableTx {
    fn poll_send(&self, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.use_direct.load(Ordering::Acquire) {
            let res = self.direct_udp.poll_send(cx, buf);
            if let Poll::Ready(Ok(n)) = &res {
                let c = self.direct_tx_count.fetch_add(1, Ordering::Relaxed) + 1;
                if c <= 5 {
                    println!("[H3-MIGRATE-LAB][TX->DIRECT] packet #{c} ({n}B)");
                }
            }
            res
        } else {
            if let Err(err) = self.tx_tunnel2.try_send(buf.to_vec()) {
                eprintln!("[H3-MIGRATE-LAB][TX->WG2] channel drop: {err}");
            }
            Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
        _addr: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, buf)
    }
}

struct SwitchableRx {
    rx_tunnel2: mpsc::Receiver<Vec<u8>>,
    direct_udp: Arc<UdpSocket>,
    use_direct: Arc<AtomicBool>,
    rx_waker: Arc<Mutex<Option<Waker>>>,
    direct_rx_seen: Arc<AtomicBool>,
    direct_rx_notify: Arc<Notify>,
    peer_addr: SocketAddr,
}

impl SwitchableRx {
    fn poll_direct_udp(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = self.direct_udp.poll_recv(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let got = buf.filled().len().saturating_sub(before);
            if got > 0 && !self.direct_rx_seen.swap(true, Ordering::SeqCst) {
                println!(
                    "[H3-MIGRATE-LAB] Verified RX on direct UDP socket ({} bytes from {}); H3 migration stabilized!",
                    got, self.peer_addr
                );
                self.direct_rx_notify.notify_waiters();
            }
        }
        res
    }
}

impl DatagramSocketRecv for SwitchableRx {
    fn poll_recv(&mut self, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.use_direct.load(Ordering::Acquire) {
            return self.poll_direct_udp(cx, buf);
        }

        *self.rx_waker.lock().unwrap() = Some(cx.waker().clone());
        if self.use_direct.load(Ordering::Acquire) {
            return self.poll_direct_udp(cx, buf);
        }

        match Pin::new(&mut self.rx_tunnel2).poll_recv(cx) {
            Poll::Ready(Some(pkt)) => {
                let copy_len = pkt.len().min(buf.remaining());
                buf.put_slice(&pkt[..copy_len]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel 2 RX channel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_recv_from(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.poll_recv(cx, buf).map_ok(|()| self.peer_addr)
    }
}

struct LabH3TlsHook {
    pq_enabled: bool,
}

impl tokio_quiche::quic::ConnectionHook for LabH3TlsHook {
    fn create_custom_ssl_context_builder(
        &self,
        settings: tokio_quiche::settings::TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).ok()?;
        builder.set_certificate_chain_file(settings.cert).ok()?;
        builder
            .set_private_key_file(settings.private_key, SslFiletype::PEM)
            .ok()?;
        if !self.pq_enabled {
            builder
                .set_curves_list("X25519:P-256:P-384:P-521")
                .ok()?;
        }
        builder.set_info_callback(|ssl, mode, _| {
            if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                tls::log_negotiated_tls("H3", ssl);
            }
        });
        Some(builder)
    }
}

enum MigratePhase {
    Idle,
    Phase1WaitInitial {
        flow: tokio_quiche::http3::driver::DatagramFlowInfo,
        until: tokio::time::Instant,
    },
    Phase1Pinging {
        flow: tokio_quiche::http3::driver::DatagramFlowInfo,
        remaining: u8,
    },
    Phase2DirectPinging {
        flow: tokio_quiche::http3::driver::DatagramFlowInfo,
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
) -> anyhow::Result<()> {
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

    let raw_h3_ep = args
        .warp_endpoint
        .as_deref()
        .or(quic_cfg.endpoint.as_deref())
        .unwrap_or(if args.ipv6 {
            &quic_cfg.endpoint_v6
        } else {
            &quic_cfg.endpoint_v4
        });
    let h3_remote_addr = crate::parse_endpoint(raw_h3_ep, crate::DEFAULT_ENDPOINT_PORT)?;
    let src_ip: Ipv4Addr = crate::parse_config_ip(&quic_cfg.ipv4, "ipv4")?;

    let direct_udp = Arc::new(
        crate::build_connected_udp_socket(h3_remote_addr, H3_UDP_BUFFER_BYTES).await?,
    );
    let direct_local_addr = direct_udp.local_addr()?;
    println!(
        "[H3-MIGRATE-LAB] Pre-bound fixed direct UDP socket: {} -> {}",
        direct_local_addr, h3_remote_addr
    );

    let wg2_profile =
        wireguard::WireGuardProfile::from_conf_file(wg_conf_path, Some(CHAIN_WG2_MTU as u16))?;

    println!(
        "[H3-MIGRATE-LAB] Mode 3 (WARP-H3): H2 ({}, RAM MTU={}) -> WG2 (.conf {}, RAM MTU={}) -> WARP H3 ({}), then direct migrate (TUN MTU={})",
        h2_remote_addr,
        super::CHAIN_H2_MTU,
        wg2_profile.endpoint,
        CHAIN_WG2_MTU,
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

    let wg2_local_port: u16 = rand::thread_rng().gen_range(49152..=65535);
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

    let (stack2, _runner2, udp2_opt, _tcp2) = StackBuilder::default()
        .enable_udp(true)
        .mtu(CHAIN_WG2_MTU)
        .build()
        .context("failed to build netstack-smoltcp #2 for Tunnel 2")?;
    let (mut stack2_sink, mut stack2_stream) = stack2.split();
    let (mut udp2_read, mut udp2_write) = udp2_opt
        .context("netstack #2 did not return UdpSocket")?
        .split();

    let (tx_quic_out, mut rx_quic_out) = mpsc::channel::<Vec<u8>>(1024);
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
                    let Some(pkt) = maybe_quic else { break; };
                    if udp2_write.send((pkt, h3_local_addr, h3_remote_addr)).await.is_err() {
                        break;
                    }
                }
                maybe_udp2 = udp2_read.next() => {
                    let Some((payload, _src, _dst)) = maybe_udp2 else { break; };
                    if tx_quic_in.send(payload).await.is_err() {
                        break;
                    }
                }
                maybe_ip = stack2_stream.next() => {
                    let Some(Ok(ip_pkt)) = maybe_ip else { break; };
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
                maybe_udp1 = h2_transport.udp_read.next() => {
                    let Some((payload, _src, _dst)) = maybe_udp1 else { break; };
                    match wg2_tunn.decapsulate(None, &payload, &mut wg2_decap) {
                        TunnResult::WriteToTunnelV4(ip_pkt, _) | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            if stack2_sink.send(ip_pkt.to_vec()).await.is_err() {
                                break;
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

    let use_direct = Arc::new(AtomicBool::new(false));
    let rx_waker = Arc::new(Mutex::new(None));
    let direct_rx_seen = Arc::new(AtomicBool::new(false));
    let direct_rx_notify = Arc::new(Notify::new());

    let socket = tokio_quiche::socket::Socket {
        send: SwitchableTx {
            tx_tunnel2: tx_quic_out,
            direct_udp: Arc::clone(&direct_udp),
            use_direct: Arc::clone(&use_direct),
            direct_tx_count: Arc::new(AtomicUsize::new(0)),
        },
        recv: SwitchableRx {
            rx_tunnel2: rx_quic_in,
            direct_udp,
            use_direct: Arc::clone(&use_direct),
            rx_waker: Arc::clone(&rx_waker),
            direct_rx_seen: Arc::clone(&direct_rx_seen),
            direct_rx_notify: Arc::clone(&direct_rx_notify),
            peer_addr: h3_remote_addr,
        },
        local_addr: direct_local_addr,
        peer_addr: h3_remote_addr,
        capabilities: Default::default(),
    };

    let cert_path = quic_tls
        .cert_pem_file
        .path()
        .to_str()
        .context("temporary certificate path is not valid UTF-8")?;
    let key_path = quic_tls
        .key_pem_file
        .path()
        .to_str()
        .context("temporary private key path is not valid UTF-8")?;

    let udp_payload_size = (raw_h3_mtu as usize).saturating_add(70).max(1350);
    let mut quic_settings = tokio_quiche::settings::QuicSettings::default();
    quic_settings.enable_dgram = true;
    quic_settings.dgram_recv_max_queue_len = 512;
    quic_settings.dgram_send_max_queue_len = 512;
    quic_settings.max_send_udp_payload_size = udp_payload_size;
    quic_settings.max_recv_udp_payload_size = udp_payload_size;
    quic_settings.initial_congestion_window_packets = 32;
    quic_settings.enable_relaxed_loss_threshold = true;
    quic_settings.disable_active_migration = false;
    quic_settings.max_idle_timeout = Some(Duration::from_secs(60));
    quic_settings.discover_path_mtu = false;
    quic_settings.grease = false;

    let tls_paths = tokio_quiche::settings::TlsCertificatePaths {
        cert: cert_path,
        private_key: key_path,
        kind: tokio_quiche::settings::CertificateKind::X509,
    };
    let hooks = tokio_quiche::settings::Hooks {
        connection_hook: Some(Arc::new(LabH3TlsHook { pq_enabled })),
    };
    let params =
        tokio_quiche::settings::ConnectionParams::new_client(quic_settings, Some(tls_paths), hooks);

    let (driver, mut controller) = tokio_quiche::http3::driver::ClientH3Driver::new(
        tokio_quiche::http3::settings::Http3Settings::default(),
    );

    println!(
        "[H3-MIGRATE-LAB][H3] Handshaking QUIC/H3 through Tunnel 2 -> H2 ({} -> {}) ...",
        h3_local_addr, h3_remote_addr
    );
    let _conn = tokio_quiche::quic::connect_with_config(socket, Some(sni), &params, driver)
        .await
        .map_err(|err| anyhow!("H3 connect_with_config over Tunnel 2 failed: {err}"))?;

    controller
        .request_sender()
        .send(tokio_quiche::http3::driver::NewClientRequest {
            request_id: 0,
            headers: vec![
                tokio_quiche::quiche::h3::Header::new(b":method", b"CONNECT"),
                tokio_quiche::quiche::h3::Header::new(b":protocol", b"cf-connect-ip"),
                tokio_quiche::quiche::h3::Header::new(b":scheme", b"http"),
                tokio_quiche::quiche::h3::Header::new(b":authority", authority.as_bytes()),
                tokio_quiche::quiche::h3::Header::new(b":path", b"/"),
                tokio_quiche::quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                tokio_quiche::quiche::h3::Header::new(
                    b"pq-enabled",
                    if pq_enabled { b"true" } else { b"false" },
                ),
                tokio_quiche::quiche::h3::Header::new(b"user-agent", b""),
            ],
            body_writer: None,
        })
        .map_err(|err| anyhow!("failed to send CONNECT-IP request: {err}"))?;

    let mut connect_stream_id: Option<u64> = None;
    let mut phase = MigratePhase::Idle;
    let mut ping_seq: u16 = 1;
    let mut phase_tick = tokio::time::interval(Duration::from_millis(PHASE_PING_INTERVAL_MS));
    phase_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut _route_guard: Option<route::RouteGuard> = None;
    let mut _tun_keep: Option<Arc<tun_rs::AsyncDevice>> = None;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            _ = phase_tick.tick(), if phase.is_ticking() => {
                let now = tokio::time::Instant::now();
                let current = std::mem::replace(&mut phase, MigratePhase::Idle);
                phase = match current {
                    MigratePhase::Phase1WaitInitial { flow, until } => {
                        if now >= until {
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 1] Sending {PHASE1_PING_COUNT} pings (1s interval) on 3-tunnel chain ..."
                            );
                            MigratePhase::Phase1Pinging {
                                flow,
                                remaining: PHASE1_PING_COUNT,
                            }
                        } else {
                            MigratePhase::Phase1WaitInitial { flow, until }
                        }
                    }
                    MigratePhase::Phase1Pinging { flow, remaining } => {
                        if remaining > 0 {
                            if let Some(sender) = flow.send.get_ref() {
                                let _ = send_probe_ping(sender, flow.flow_id, src_ip, PING_TARGET, ping_seq);
                                ping_seq = ping_seq.wrapping_add(1);
                            }
                            MigratePhase::Phase1Pinging {
                                flow,
                                remaining: remaining - 1,
                            }
                        } else {
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 2] Switching relay to pre-bound direct UDP ({} -> {}); closing H2 & WG2. Sending {PHASE2_PING_COUNT} direct pings (1s interval, no TUN/routes yet) ...",
                                direct_local_addr, h3_remote_addr
                            );
                            use_direct.store(true, Ordering::Release);
                            if let Some(w) = rx_waker.lock().unwrap().take() {
                                w.wake();
                            }
                            let _ = stop_tx.send(()).await;
                            wg2_bridge_task.abort();
                            MigratePhase::Phase2DirectPinging {
                                flow,
                                remaining: PHASE2_PING_COUNT,
                            }
                        }
                    }
                    MigratePhase::Phase2DirectPinging { flow, remaining } => {
                        if remaining > 0 {
                            if let Some(sender) = flow.send.get_ref() {
                                let _ = send_probe_ping(sender, flow.flow_id, src_ip, PING_TARGET, ping_seq);
                                ping_seq = ping_seq.wrapping_add(1);
                            }
                            MigratePhase::Phase2DirectPinging {
                                flow,
                                remaining: remaining - 1,
                            }
                        } else {
                            if !direct_rx_seen.load(Ordering::SeqCst) {
                                bail!(
                                    "no QUIC response received on direct UDP socket during Phase 2 ({PHASE2_PING_COUNT} pings)"
                                );
                            }
                            println!(
                                "[H3-MIGRATE-LAB][PHASE 3] Direct QUIC path verified! Creating warp0 (MTU={raw_h3_mtu}) and waiting {PHASE3_ROUTE_DELAY_SECS}s before applying routes ..."
                            );
                            let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
                                Some(quic_cfg.ipv4.as_str()),
                                Some(quic_cfg.ipv6.as_str()),
                                raw_h3_mtu,
                            )?);
                            let tun_tx = Arc::clone(&tun);
                            let dgram_send_tx = flow.send.clone();
                            let flow_id = flow.flow_id;
                            tokio::spawn(async move {
                                run_h3_tx(tun_tx, dgram_send_tx, flow_id, raw_h3_mtu).await;
                            });
                            let tun_rx = Arc::clone(&tun);
                            let dgram_recv = flow.recv;
                            tokio::spawn(async move {
                                run_h3_rx(tun_rx, dgram_recv).await;
                            });
                            _tun_keep = Some(tun);
                            spawn_keepalive_task(flow.send, flow.flow_id, src_ip, PING_TARGET);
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
            maybe_event = controller.event_receiver_mut().recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                match event {
                    tokio_quiche::http3::driver::ClientH3Event::NewOutboundRequest {
                        stream_id,
                        request_id,
                    } => {
                        if request_id == 0 {
                            connect_stream_id = Some(stream_id);
                        }
                    }
                    tokio_quiche::http3::driver::ClientH3Event::Core(
                        tokio_quiche::http3::driver::H3Event::IncomingHeaders(inc)
                    ) => {
                        println!("[H3-MIGRATE-LAB] Stream {} headers: {:?}", inc.stream_id, inc.headers);
                        if Some(inc.stream_id) != connect_stream_id {
                            continue;
                        }
                        let is_2xx = inc.headers.iter().any(|h| {
                            tokio_quiche::quiche::h3::NameValue::name(h) == b":status"
                                && tokio_quiche::quiche::h3::NameValue::value(h).starts_with(b"2")
                        });
                        if !is_2xx {
                            bail!("CONNECT-IP rejected on stream {}: {:?}", inc.stream_id, inc.headers);
                        }
                        let flow = inc
                            .dgram_flow
                            .context("CONNECT-IP response did not include dgram_flow")?;

                        if let Some(sender) = flow.send.get_ref() {
                            let _ = send_probe_ping(sender, flow.flow_id, src_ip, PING_TARGET, ping_seq);
                            ping_seq = ping_seq.wrapping_add(1);
                        }
                        println!(
                            "[H3-MIGRATE-LAB][PHASE 1] 200 OK + DatagramFlowInfo received! Settling {PHASE1_INITIAL_WAIT_MS}ms on 3-tunnel chain before {PHASE1_PING_COUNT} pings (no TUN/routes yet) ..."
                        );
                        phase = MigratePhase::Phase1WaitInitial {
                            flow,
                            until: tokio::time::Instant::now()
                                + Duration::from_millis(PHASE1_INITIAL_WAIT_MS),
                        };
                    }
                    tokio_quiche::http3::driver::ClientH3Event::Core(
                        tokio_quiche::http3::driver::H3Event::BodyBytesReceived { stream_id, fin, .. }
                    ) => {
                        if fin && Some(stream_id) == connect_stream_id {
                            println!("[H3-MIGRATE-LAB] Control stream closed by server.");
                            break;
                        }
                    }
                    other => {
                        println!("[H3-MIGRATE-LAB][EVENT] {other:?}");
                    }
                }
            }
        }
    }

    drop(_route_guard);
    drop(_tun_keep);
    Ok(())
}

pub(super) async fn run_h3_tx(
    tun: Arc<tun_rs::AsyncDevice>,
    dgram_send: tokio_quiche::http3::driver::OutboundFrameSender,
    flow_id: tokio_quiche::http3::driver::DgramFlowId,
    mtu: u16,
) {
    let mut tun_buf = vec![0u8; 2048];
    println!("[H3-MIGRATE-LAB][BRIDGE] H3 TX task started (MTU: {mtu})");
    loop {
        match tun.recv(&mut tun_buf).await {
            Ok(n) if n > 0 => {
                let ip_pkt = &tun_buf[..n];
                if ip_pkt.len() > usize::from(mtu) {
                    if let Some(icmp_resp) = icmp::compose_icmp_too_large(ip_pkt, mtu) {
                        let _ = tun.send(&icmp_resp).await;
                    }
                    continue;
                }
                let Some(sender) = dgram_send.get_ref() else {
                    break;
                };
                let frame = tokio_quiche::http3::driver::OutboundFrame::Datagram(
                    datagram::wrap_context_only(ip_pkt).into(),
                    flow_id,
                );
                if sender.send(frame).await.is_err() {
                    break;
                }
            }
            Ok(_) => continue,
            Err(err) => {
                eprintln!("[H3-MIGRATE-LAB][BRIDGE] TUN recv error: {err}");
                break;
            }
        }
    }
}

pub(super) async fn run_h3_rx(
    tun: Arc<tun_rs::AsyncDevice>,
    mut dgram_recv: mpsc::Receiver<tokio_quiche::http3::driver::InboundFrame>,
) {
    let mut rx_count = 0u64;
    while let Some(frame) = dgram_recv.recv().await {
        let tokio_quiche::http3::driver::InboundFrame::Datagram(buf) = frame else {
            continue;
        };
        if let Some(ip_pkt) = datagram::unwrap_context_only(buf.as_slice()) {
            rx_count += 1;
            if rx_count <= 5 {
                println!("[H3-MIGRATE-LAB][RX->TUN] packet #{rx_count} ({}B)", ip_pkt.len());
            }
            let _ = tun.send(ip_pkt).await;
        }
    }
    println!("[H3-MIGRATE-LAB][BRIDGE] H3 RX flow closed (total={rx_count})");
}

pub(super) fn spawn_keepalive_task(
    dgram_send: tokio_quiche::http3::driver::OutboundFrameSender,
    flow_id: tokio_quiche::http3::driver::DgramFlowId,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        let mut seq: u16 = 2;
        loop {
            interval.tick().await;
            let Some(sender) = dgram_send.get_ref() else {
                break;
            };
            match send_probe_ping(sender, flow_id, src_ip, dst_ip, seq) {
                Ok(len) => println!("[H3-MIGRATE-LAB][PING] seq={seq} ({len}B)"),
                Err(err) => println!("[H3-MIGRATE-LAB][PING] err={err}"),
            }
            seq = seq.wrapping_add(1);
        }
    });
}

pub(super) fn send_probe_ping(
    sender: &mpsc::Sender<tokio_quiche::http3::driver::OutboundFrame>,
    flow_id: tokio_quiche::http3::driver::DgramFlowId,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    seq: u16,
) -> anyhow::Result<usize> {
    const PAYLOAD: &[u8] = b"warp-lite-ping";
    let builder = PacketBuilder::ipv4(src_ip.octets(), dst_ip.octets(), 64)
        .icmpv4_echo_request(0x1234, seq);
    let mut icmp_pkt = Vec::with_capacity(builder.size(PAYLOAD.len()));
    builder
        .write(&mut icmp_pkt, PAYLOAD)
        .context("failed to build ICMP echo request")?;
    packet::prepare_outgoing(&mut icmp_pkt)
        .map_err(|err| anyhow!("prepare_outgoing failed: {err}"))?;
    let len = icmp_pkt.len();
    let dgram_buf = datagram::wrap_context_only(&icmp_pkt).into();
    sender
        .try_send(tokio_quiche::http3::driver::OutboundFrame::Datagram(
            dgram_buf, flow_id,
        ))
        .map_err(|err| anyhow!("failed to send datagram: {err}"))?;
    Ok(len)
}
