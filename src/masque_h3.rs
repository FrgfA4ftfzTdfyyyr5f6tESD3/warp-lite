use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boring::pkey::PKey;
use boring::ssl::{SslContextBuilder, SslInfoCallbackMode, SslMethod};
use boring::x509::X509;
use quiche::h3::NameValue;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::{config, datagram, icmp, packet, route, tls, tun_dev};

const PING_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_UDP_PACKET_SIZE: usize = 65_535;

/// Builds a tuned `quiche::Config` with in-memory BoringSSL mTLS credentials.
pub(crate) fn build_quiche_config(
    tls_material: &tls::TlsMaterial,
    mtu: u16,
    pq_enabled: bool,
) -> Result<quiche::Config> {
    let cert = X509::from_der(&tls_material.cert_der)
        .context("failed to parse in-memory client certificate DER")?;
    let pkey = PKey::private_key_from_der(&tls_material.key_der)
        .context("failed to parse in-memory client private key DER")?;

    let mut builder = SslContextBuilder::new(SslMethod::tls())?;
    builder.set_certificate(&cert)?;
    builder.set_private_key(&pkey)?;
    if !pq_enabled {
        builder.set_curves_list("X25519:P-256:P-384:P-521")?;
    }
    builder.set_info_callback(|ssl, mode, _| {
        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            tls::log_negotiated_tls("H3", ssl);
        }
    });

    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder)
        .map_err(|err| anyhow!("quiche::Config::with_boring_ssl_ctx_builder failed: {err}"))?;

    let udp_payload_size = usize::from(mtu).saturating_add(70).max(1350);
    config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
    config.set_max_idle_timeout(60_000);
    config.set_max_recv_udp_payload_size(udp_payload_size);
    config.set_max_send_udp_payload_size(udp_payload_size);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(false);
    config.enable_dgram(true, 1024, 1024);
    config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    config.enable_pacing(false);
    config.set_initial_congestion_window_packets(32);
    config.discover_pmtu(false);
    config.grease(false);
    config.verify_peer(false);

    Ok(config)
}

/// Builds an HTTP/3 configuration with RFC 9220 Extended CONNECT enabled.
pub(crate) fn build_h3_config() -> Result<quiche::h3::Config> {
    let mut h3_config = quiche::h3::Config::new()
        .map_err(|err| anyhow!("quiche::h3::Config::new failed: {err}"))?;
    h3_config.enable_extended_connect(true);
    Ok(h3_config)
}

/// Builds the MASQUE `CONNECT-IP` request headers.
pub(crate) fn connect_ip_headers(authority: &str, pq_enabled: bool) -> Vec<quiche::h3::Header> {
    vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"cf-connect-ip"),
        quiche::h3::Header::new(b":scheme", b"http"),
        quiche::h3::Header::new(b":authority", authority.as_bytes()),
        quiche::h3::Header::new(b":path", b"/"),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        quiche::h3::Header::new(b"pq-enabled", if pq_enabled { b"true" } else { b"false" }),
        quiche::h3::Header::new(b"user-agent", b""),
    ]
}

/// Generates a random 16-byte QUIC source connection ID.
pub(crate) fn random_scid() -> quiche::ConnectionId<'static> {
    let mut scid = [0u8; 16];
    crate::util::rand_bytes(&mut scid);
    quiche::ConnectionId::from_vec(scid.to_vec())
}

/// Flushes all pending QUIC packets from `conn` over a connected `UdpSocket`.
async fn flush_quic_udp(
    conn: &mut quiche::Connection,
    udp: &UdpSocket,
    out_buf: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(out_buf) {
            Ok((write, _send_info)) => {
                if let Err(err) = udp.send(&out_buf[..write]).await {
                    if crate::util::is_transient_udp_error(&err) {
                        break;
                    }
                    return Err(err).context("QUIC UDP send failed");
                }
            }
            Err(quiche::Error::Done) => break,
            Err(err) => bail!("quiche conn.send failed: {err}"),
        }
    }
    Ok(())
}

/// Runs the MASQUE tunnel over QUIC and HTTP/3 directly using raw `quiche` (`sans-io`).
#[allow(clippy::too_many_arguments)]
pub async fn run_h3_mode(
    candidates: Vec<SocketAddr>,
    server_name: &str,
    authority: &str,
    src_ip: Ipv4Addr,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    mtu: u16,
    pq_enabled: bool,
    cover: Option<Arc<crate::dpi_bypass::cover::CoverReplay>>,
) -> Result<()> {
    let mut out_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut recv_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
    let mut body_buf = vec![0u8; 4096];

    let total = candidates.len();
    let mut skipped_ips: Vec<std::net::IpAddr> = Vec::new();
    let mut established = None;
    let mut last_err = None;

    for (idx, &cand_ep) in candidates.iter().enumerate() {
        if skipped_ips.contains(&cand_ep.ip()) {
            continue;
        }
        println!("[CONNECT] Connecting to endpoint {}/{} {cand_ep} ...", idx + 1, total);

        let udp = crate::build_connected_udp_socket(cand_ep, UDP_SOCKET_BUFFER_BYTES).await?;
        let local_addr = udp.local_addr().context("UDP local_addr failed")?;
        if let Some(ref replay) = cover {
            crate::dpi_bypass::cover::send_lead_in(&udp, replay, "H3").await?;
            crate::dpi_bypass::cover::send_quic_v2_probe_with_count(&udp, "H3", replay.options.quic_probes).await;
        }

        let mut quic_cfg = build_quiche_config(tls_material, mtu, pq_enabled)?;
        let scid = random_scid();
        let mut conn = quiche::connect(Some(server_name), &scid, local_addr, cand_ep, &mut quic_cfg)
            .map_err(|err| anyhow!("quiche::connect failed: {err}"))?;

        // 1. Drive QUIC + TLS handshake to completion (5s timeout per candidate).
        flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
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
                    res = udp.recv(&mut recv_buf) => {
                        let n = res.context("QUIC UDP recv during handshake failed")?;
                        let recv_info = quiche::RecvInfo { from: cand_ep, to: local_addr };
                        match conn.recv(&mut recv_buf[..n], recv_info) {
                            Ok(_) | Err(quiche::Error::Done) => {}
                            Err(err) => bail!("quiche recv during handshake failed: {err}"),
                        }
                    }
                    _ = tokio::time::sleep(timeout) => {
                        conn.on_timeout();
                    }
                }
                flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(anyhow!("QUIC handshake timed out after 5s")));

        match hs_res {
            Ok(()) => {
                established = Some((cand_ep, local_addr, udp, conn));
                break;
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.contains("Ctrl+C") {
                    println!("\n[SHUTDOWN] Ctrl+C received during handshake.");
                    return Ok(());
                }
                if msg.contains("error_code: 296") {
                    eprintln!(
                        "[H3] Candidate {}/{} ({}) rejected TLS (error_code: 296); skipping remaining ports on {}",
                        idx + 1,
                        total,
                        cand_ep,
                        cand_ep.ip()
                    );
                    if !skipped_ips.contains(&cand_ep.ip()) {
                        skipped_ips.push(cand_ep.ip());
                    }
                } else {
                    eprintln!(
                        "[H3] Candidate {}/{} ({}) failed ({}); trying next ...",
                        idx + 1,
                        total,
                        cand_ep,
                        msg
                    );
                }
                last_err = Some(err);
            }
        }
    }

    let (remote_addr, local_addr, udp, mut conn) = match established {
        Some(v) => v,
        None => return Err(last_err.unwrap_or_else(|| anyhow!("all H3 candidates failed handshake"))),
    };

    println!("Connected via raw quiche with mTLS!");

    // 2. Establish HTTP/3 and send MASQUE CONNECT-IP request.
    let h3_config = build_h3_config()?;
    let mut h3_conn = quiche::h3::Connection::with_transport(&mut conn, &h3_config)
        .map_err(|err| anyhow!("quiche::h3::Connection::with_transport failed: {err}"))?;

    let headers = connect_ip_headers(authority, pq_enabled);
    let connect_stream_id = h3_conn
        .send_request(&mut conn, &headers, false)
        .map_err(|err| anyhow!("failed to send CONNECT-IP request: {err}"))?;
    let flow_id = connect_stream_id / 4;
    println!("[H3] New outbound request: stream_id={connect_stream_id}, flow_id={flow_id}");
    flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;

    let (tx_to_quic, mut rx_from_tun) = mpsc::channel::<Vec<u8>>(1024);
    let mut tx_to_tun: Option<mpsc::Sender<Vec<u8>>> = None;
    let mut rx_tun_dropped: u64 = 0;
    let mut _route_guard: Option<route::RouteGuard> = None;
    let mut _tun_keep: Option<Arc<tun_rs::AsyncDevice>> = None;

    // 3. Main sans-io QUIC/H3 + DATAGRAM loop.
    loop {
        if conn.is_closed() {
            println!(
                "[H3] QUIC connection closed (local={:?}, peer={:?}).",
                conn.local_error(),
                conn.peer_error()
            );
            break;
        }

        if conn.timeout() == Some(Duration::ZERO) {
            conn.on_timeout();
            flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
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
                let _ = flush_quic_udp(&mut conn, &udp, &mut out_buf).await;
                break;
            }
            res = udp.recv(&mut recv_buf) => {
                let mut n = res.context("QUIC UDP recv failed")?;
                let recv_info = quiche::RecvInfo { from: remote_addr, to: local_addr };
                for _ in 0..64 {
                    match conn.recv(&mut recv_buf[..n], recv_info) {
                        Ok(_) | Err(quiche::Error::Done) => {}
                        Err(err) => {
                            eprintln!("[H3] quiche recv error: {err}");
                            break;
                        }
                    }
                    match udp.try_recv(&mut recv_buf) {
                        Ok(more) if more > 0 => n = more,
                        _ => break,
                    }
                }

                // Poll HTTP/3 events on control/request streams.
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
                            println!("[H3] Stream {stream_id} headers: {formatted:?}");

                            if stream_id == connect_stream_id && tx_to_tun.is_none() {
                                let is_2xx = list
                                    .iter()
                                    .any(|h| h.name() == b":status" && h.value().starts_with(b"2"));
                                if !is_2xx {
                                    bail!("CONNECT-IP rejected on stream {stream_id}: {formatted:?}");
                                }
                                println!("[MASQUE] CONNECT-IP established on stream {stream_id} (flow_id={flow_id})!");

                                let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
                                    Some(cfg.ipv4.as_str()),
                                    Some(cfg.ipv6.as_str()),
                                    mtu,
                                )?);
                                let (tun_rx_tx, tun_rx_rx) = mpsc::channel::<Vec<u8>>(1024);
                                tx_to_tun = Some(tun_rx_tx);

                                let tun_tx = Arc::clone(&tun);
                                let dgram_tx = tx_to_quic.clone();
                                tokio::spawn(async move {
                                    run_h3_tx(tun_tx, dgram_tx, flow_id, mtu).await;
                                });

                                let tun_rx = Arc::clone(&tun);
                                tokio::spawn(async move {
                                    run_h3_rx(tun_rx, tun_rx_rx).await;
                                });

                                _tun_keep = Some(tun);
                                let guard = route::RouteGuard::apply_with_fw(
                                    "warp0",
                                    remote_addr.ip(),
                                    &cfg.exclude_ips,
                                    Some(0),
                                )
                                .map_err(|err| anyhow!("failed to configure routes: {err}"))?;
                                _route_guard = Some(guard);

                                spawn_keepalive_task(tx_to_quic.clone(), flow_id, src_ip, PING_TARGET);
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
                                println!("[MASQUE] Control stream closed by server.");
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
                            eprintln!("[H3] h3_conn.poll error: {err}");
                            break;
                        }
                    }
                }

                // Drain inbound QUIC DATAGRAM frames -> TUN (only matching our CONNECT-IP flow_id).
                while let Ok(len) = conn.dgram_recv(&mut dgram_buf) {
                    if let Some((fid, ip_pkt)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                        if fid == flow_id {
                            if let Some(ref sender) = tx_to_tun {
                                if sender.try_send(ip_pkt.to_vec()).is_err() {
                                    rx_tun_dropped += 1;
                                }
                            }
                        }
                    }
                }

                flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
            }
            maybe_dgram = rx_from_tun.recv(), if !conn.is_dgram_send_queue_full() => {
                let Some(first) = maybe_dgram else {
                    break;
                };
                let _ = conn.dgram_send(&first);
                for _ in 0..64 {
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
                flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
            }
            _ = tokio::time::sleep(sleep_dur) => {
                conn.on_timeout();
                flush_quic_udp(&mut conn, &udp, &mut out_buf).await?;
            }
        }
    }

    drop(_route_guard);
    drop(_tun_keep);
    Ok(())
}

/// Forwards outbound IP packets from the TUN device to the QUIC datagram channel.
pub(crate) async fn run_h3_tx(
    tun: Arc<tun_rs::AsyncDevice>,
    dgram_send: mpsc::Sender<Vec<u8>>,
    flow_id: u64,
    mtu: u16,
) {
    let buf_len = usize::from(mtu).saturating_add(256).max(2048);
    let mut tun_buf = vec![0u8; buf_len];
    println!("[BRIDGE] H3 TX task started (MTU: {mtu})");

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
                let framed = datagram::wrap_h3_dgram(flow_id, ip_pkt);
                if dgram_send.send(framed).await.is_err() {
                    eprintln!("[DGRAM BRIDGE TX] channel closed");
                    break;
                }
            }
            Ok(_) => continue,
            Err(err) => {
                eprintln!("[BRIDGE] Error reading from TUN device: {err}");
                break;
            }
        }
    }
}

/// Forwards inbound IP packets from the QUIC datagram channel to the TUN device.
async fn run_h3_rx(tun: Arc<tun_rs::AsyncDevice>, mut dgram_recv: mpsc::Receiver<Vec<u8>>) {
    while let Some(ip_pkt) = dgram_recv.recv().await {
        if let Err(err) = tun.send(&ip_pkt).await {
            eprintln!("[BRIDGE] Error writing to TUN device: {err}");
        }
    }
    println!("[DGRAM BRIDGE RX] flow closed");
}

/// Spawns a periodic keepalive task that keeps the datagram flow and NAT mapping open.
fn spawn_keepalive_task(
    dgram_send: mpsc::Sender<Vec<u8>>,
    flow_id: u64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        let mut seq: u16 = 1;

        loop {
            interval.tick().await;
            match send_icmp_ping(&dgram_send, flow_id, src_ip, dst_ip, seq) {
                Ok(len) => println!(
                    "[DGRAM TX] Sent ICMP Echo Request seq={seq} ({src_ip} -> {dst_ip}, {len} bytes)"
                ),
                Err(err) => {
                    println!("[DGRAM TX] {err}");
                    break;
                }
            }
            seq = seq.wrapping_add(1);
        }
    });
}

/// Prepares, wraps, and transmits an ICMP Echo Request over the given datagram sender.
fn send_icmp_ping(
    sender: &mpsc::Sender<Vec<u8>>,
    flow_id: u64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    seq: u16,
) -> Result<usize> {
    let mut icmp_pkt = crate::net_raw::build_icmpv4_echo(
        src_ip,
        dst_ip,
        0x1234,
        seq,
        b"warp-lite-ping",
    );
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

    fn make_test_tls_material() -> tls::TlsMaterial {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        tls::TlsMaterial {
            cert_der: cert.to_der().unwrap(),
            key_der: pkey.private_key_to_der_pkcs8().unwrap(),
            cert_pem: cert.to_pem().unwrap(),
            key_pem: pkey.private_key_to_pem_pkcs8().unwrap(),
            endpoint_pub_key_spki_der: pkey.public_key_to_der().unwrap(),
        }
    }

    #[tokio::test]
    async fn local_quiche_h3_connect_ip_and_dgram_roundtrip() {
        let tls_mat = make_test_tls_material();

        // Server socket + config
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let mut srv_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let mut cli_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_scid = random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &cli_scid, cli_addr, srv_addr, &mut cli_cfg)
                .unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut cli_sent_dgram = false;
        let mut cli_got_echo = false;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let sample_ip = crate::net_raw::build_icmpv4_echo(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1,
            1,
            b"h3-sim",
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !cli_got_echo && tokio::time::Instant::now() < deadline {
            // Flush client -> server
            while let Ok((w, _)) = cli_conn.send(&mut out) {
                cli_udp.send(&out[..w]).await.unwrap();
            }
            // Deliver to server
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(5), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                let _hdr = quiche::Header::from_slice(&mut buf[..n], quiche::MAX_CONN_ID_LEN).unwrap();
                if srv_conn.is_none() {
                    let scid = random_scid();
                    srv_conn = Some(quiche::accept(&scid, None, srv_addr, from, &mut srv_cfg).unwrap());
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &build_h3_config().unwrap()).unwrap());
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
                        let echo = datagram::wrap_h3_dgram(fid, ip);
                        sc.dgram_send(&echo).unwrap();
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    srv_udp.send_to(&out[..w], si.to).await.unwrap();
                }
            }

            // Deliver server -> client
            while let Ok(n) = tokio::time::timeout(Duration::from_millis(5), cli_udp.recv(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: cli_addr });
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &build_h3_config().unwrap()).unwrap();
                let sid = ch3.send_request(&mut cli_conn, &connect_ip_headers("cloudflareaccess.com", true), false).unwrap();
                connect_sid = Some(sid);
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
            if cli_got_200 && !cli_sent_dgram {
                let flow_id = connect_sid.unwrap() / 4;
                let framed = datagram::wrap_h3_dgram(flow_id, &sample_ip);
                cli_conn.dgram_send(&framed).unwrap();
                cli_sent_dgram = true;
            }
            while let Ok(len) = cli_conn.dgram_recv(&mut dgram_buf) {
                if let Some((_fid, ip)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                    assert_eq!(ip, sample_ip.as_slice());
                    cli_got_echo = true;
                }
            }
        }
        assert!(cli_got_200, "client did not receive 200 OK");
        assert!(cli_got_echo, "client did not receive echoed H3 datagram");
    }

    #[tokio::test]
    async fn local_quiche_h3_loss_reorder_and_burst_stress() {
        let tls_mat = make_test_tls_material();
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let mut srv_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let mut cli_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_scid = random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &cli_scid, cli_addr, srv_addr, &mut cli_cfg)
                .unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut sent_burst = 0usize;
        let mut echoed_count = 0usize;
        let mut pkt_seq = 0usize;
        let mut reorder_hold: Option<(Vec<u8>, SocketAddr)> = None;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut dgram_buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let sample_ip = vec![0x45u8; 512];

        let start = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        const TARGET_ECHOES: usize = 60;

        while echoed_count < TARGET_ECHOES && tokio::time::Instant::now() < deadline {
            while let Ok((w, _)) = cli_conn.send(&mut out) {
                pkt_seq += 1;
                // After handshake, simulate 10% drop and occasional reorder on client->server packets
                if cli_got_200 && pkt_seq % 10 == 0 {
                    continue;
                }
                if cli_got_200 && pkt_seq % 7 == 0 && reorder_hold.is_none() {
                    reorder_hold = Some((out[..w].to_vec(), srv_addr));
                    continue;
                }
                cli_udp.send(&out[..w]).await.unwrap();
                if let Some((held, _)) = reorder_hold.take() {
                    cli_udp.send(&held).await.unwrap();
                }
            }

            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(3), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                if srv_conn.is_none() {
                    let scid = random_scid();
                    srv_conn = Some(quiche::accept(&scid, None, srv_addr, from, &mut srv_cfg).unwrap());
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &build_h3_config().unwrap()).unwrap());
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
                        let echo = datagram::wrap_h3_dgram(fid, ip);
                        let _ = sc.dgram_send(&echo);
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    srv_udp.send_to(&out[..w], si.to).await.unwrap();
                }
            }

            while let Ok(n) = tokio::time::timeout(Duration::from_millis(3), cli_udp.recv(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: cli_addr });
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &build_h3_config().unwrap()).unwrap();
                let sid = ch3.send_request(&mut cli_conn, &connect_ip_headers("cloudflareaccess.com", true), false).unwrap();
                connect_sid = Some(sid);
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

            if cli_got_200 && sent_burst < 100 {
                let flow_id = connect_sid.unwrap() / 4;
                let framed = datagram::wrap_h3_dgram(flow_id, &sample_ip);
                for _ in 0..10 {
                    if sent_burst >= 100 || cli_conn.dgram_send(&framed).is_err() {
                        break;
                    }
                    sent_burst += 1;
                }
            }
            while let Ok(len) = cli_conn.dgram_recv(&mut dgram_buf) {
                if let Some((_fid, ip)) = datagram::unwrap_h3_dgram(&dgram_buf[..len]) {
                    assert_eq!(ip.len(), sample_ip.len());
                    echoed_count += 1;
                }
            }
            if cli_conn.timeout() == Some(Duration::ZERO) {
                cli_conn.on_timeout();
            }
            if let Some(sc) = srv_conn.as_mut() {
                if sc.timeout() == Some(Duration::ZERO) {
                    sc.on_timeout();
                }
            }
        }
        assert!(echoed_count >= TARGET_ECHOES, "only echoed {echoed_count}/{TARGET_ECHOES}");
        println!("[STRESS-H3] Echoed {echoed_count}x512B datagrams under 10% drop + reorder in {:?}", start.elapsed());
    }

    #[tokio::test]
    async fn local_quiche_h3_reset_stream_and_dgram_queue_full() {
        let tls_mat = make_test_tls_material();
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let mut srv_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let mut cli_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_scid = random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &cli_scid, cli_addr, srv_addr, &mut cli_cfg)
                .unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut cli_got_200 = false;
        let mut cli_saw_reset_or_fin = false;
        let mut srv_reset_sent = false;
        let mut queue_full_hit = false;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        while !cli_saw_reset_or_fin && tokio::time::Instant::now() < deadline {
            while let Ok((w, _)) = cli_conn.send(&mut out) {
                cli_udp.send(&out[..w]).await.unwrap();
            }
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(3), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                if srv_conn.is_none() {
                    let scid = random_scid();
                    srv_conn = Some(quiche::accept(&scid, None, srv_addr, from, &mut srv_cfg).unwrap());
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }

            if let Some(sc) = srv_conn.as_mut() {
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &build_h3_config().unwrap()).unwrap());
                }
                if let Some(sh3) = srv_h3.as_mut() {
                    while let Ok((sid, ev)) = sh3.poll(sc) {
                        if let quiche::h3::Event::Headers { .. } = ev {
                            let resp = vec![quiche::h3::Header::new(b":status", b"200")];
                            sh3.send_response(sc, sid, &resp, false).unwrap();
                            // Close stream cleanly with FIN after 200 OK
                            let _ = sh3.send_body(sc, sid, b"", true);
                            srv_reset_sent = true;
                        }
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    srv_udp.send_to(&out[..w], si.to).await.unwrap();
                }
            }

            while let Ok(n) = tokio::time::timeout(Duration::from_millis(3), cli_udp.recv(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: cli_addr });
            }

            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &build_h3_config().unwrap()).unwrap();
                connect_sid = Some(ch3.send_request(&mut cli_conn, &connect_ip_headers("cloudflareaccess.com", true), false).unwrap());
                cli_h3 = Some(ch3);
            }
            if let Some(ch3) = cli_h3.as_mut() {
                while let Ok((sid, ev)) = ch3.poll(&mut cli_conn) {
                    if Some(sid) == connect_sid {
                        match ev {
                            quiche::h3::Event::Headers { list, .. } => {
                                if list.iter().any(|h| h.name() == b":status" && h.value() == b"200") {
                                    cli_got_200 = true;
                                    // Saturate dgram_send queue (1024) to verify graceful Err(Done)
                                    let framed = datagram::wrap_h3_dgram(sid / 4, &[0x45; 64]);
                                    for _ in 0..1200 {
                                        if let Err(quiche::Error::Done) = cli_conn.dgram_send(&framed) {
                                            queue_full_hit = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            quiche::h3::Event::Finished | quiche::h3::Event::Reset(_) => {
                                cli_saw_reset_or_fin = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        assert!(cli_got_200 && srv_reset_sent);
        assert!(queue_full_hit, "expected dgram_send queue full (Error::Done)");
        assert!(cli_saw_reset_or_fin, "client did not observe stream Finished/Reset");
    }

    #[tokio::test]
    async fn local_quiche_h3_dirty_concurrency_goaway_and_zero_timeout() {
        let tls_mat = make_test_tls_material();
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let mut srv_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let mut cli_cfg = build_quiche_config(&tls_mat, 1280, true).unwrap();

        let cli_scid = random_scid();
        let mut cli_conn =
            quiche::connect(Some("speed.cloudflare.com"), &cli_scid, cli_addr, srv_addr, &mut cli_cfg)
                .unwrap();

        let mut srv_conn: Option<quiche::Connection> = None;
        let mut srv_h3: Option<quiche::h3::Connection> = None;
        let mut cli_h3: Option<quiche::h3::Connection> = None;
        let mut connect_sid: Option<u64> = None;
        let mut saw_goaway = false;
        let mut sent_goaway = false;

        let mut out = vec![0u8; MAX_UDP_PACKET_SIZE];
        let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);

        while !saw_goaway && tokio::time::Instant::now() < deadline {
            // Hammer on_timeout() even when timer hasn't expired yet
            cli_conn.on_timeout();
            while let Ok((w, _)) = cli_conn.send(&mut out) {
                cli_udp.send(&out[..w]).await.unwrap();
            }
            while let Ok((n, from)) = tokio::time::timeout(Duration::from_millis(2), srv_udp.recv_from(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                if srv_conn.is_none() {
                    let scid = random_scid();
                    srv_conn = Some(quiche::accept(&scid, None, srv_addr, from, &mut srv_cfg).unwrap());
                }
                if let Some(sc) = srv_conn.as_mut() {
                    let _ = sc.recv(&mut buf[..n], quiche::RecvInfo { from, to: srv_addr });
                }
            }
            if let Some(sc) = srv_conn.as_mut() {
                sc.on_timeout();
                if sc.is_established() && srv_h3.is_none() {
                    srv_h3 = Some(quiche::h3::Connection::with_transport(sc, &build_h3_config().unwrap()).unwrap());
                }
                if let Some(sh3) = srv_h3.as_mut() {
                    while let Ok((sid, ev)) = sh3.poll(sc) {
                        if let quiche::h3::Event::Headers { .. } = ev {
                            let resp = vec![quiche::h3::Header::new(b":status", b"200")];
                            sh3.send_response(sc, sid, &resp, false).unwrap();
                            if !sent_goaway {
                                let _ = sh3.send_goaway(sc, sid);
                                sent_goaway = true;
                            }
                        }
                    }
                }
                while let Ok((w, si)) = sc.send(&mut out) {
                    srv_udp.send_to(&out[..w], si.to).await.unwrap();
                }
            }
            while let Ok(n) = tokio::time::timeout(Duration::from_millis(2), cli_udp.recv(&mut buf))
                .await
                .unwrap_or(Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")))
            {
                let _ = cli_conn.recv(&mut buf[..n], quiche::RecvInfo { from: srv_addr, to: cli_addr });
            }
            if cli_conn.is_established() && cli_h3.is_none() {
                let mut ch3 = quiche::h3::Connection::with_transport(&mut cli_conn, &build_h3_config().unwrap()).unwrap();
                connect_sid = Some(ch3.send_request(&mut cli_conn, &connect_ip_headers("cloudflareaccess.com", true), false).unwrap());
                cli_h3 = Some(ch3);
            }
            if let Some(ch3) = cli_h3.as_mut() {
                while let Ok((_sid, ev)) = ch3.poll(&mut cli_conn) {
                    if let quiche::h3::Event::GoAway = ev {
                        saw_goaway = true;
                    }
                }
            }
        }
        assert!(connect_sid.is_some());
        assert!(saw_goaway, "client did not observe H3 GoAway");
    }
}
