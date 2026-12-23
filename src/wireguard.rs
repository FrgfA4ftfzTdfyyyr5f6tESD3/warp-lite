use anyhow::{Context, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand::{Rng, RngCore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::{config, icmp, route, tun_dev};

const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
const WG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WG_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const WG_DEFAULT_PORT: u16 = 2408;
const WG_DEFAULT_KEEPALIVE_SECS: u16 = 25;
const WG_WARP_TYPE_MASK: u8 = 0xC0;
const WG_WARP_CONTROL_PACKET: u8 = 0xCF;
const WG_HANDSHAKE_INIT_LEN: usize = 148;
const WG_HANDSHAKE_RESP_LEN: usize = 92;
const WG_COOKIE_REPLY_LEN: usize = 64;
const WG_INIT_TAIL_MIN: usize = 80;
const WG_INIT_TAIL_MAX: usize = 260;

/// Selects the on-wire WireGuard framing mode.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WireGuardTransport {
    WarpModern,
    Standard,
}

/// Holds all parameters required to establish a WireGuard tunnel session.
pub struct WireGuardProfile {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub dns_v4: Vec<String>,
    pub dns_v6: Vec<String>,
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub is_warp: bool,
    pub transport: WireGuardTransport,
}

impl WireGuardProfile {
    /// Builds a `WireGuardProfile` from a Cloudflare WARP `WireGuardConfig`.
    pub fn from_warp_config(
        wg: &config::WireGuardConfig,
        endpoint_override: Option<&str>,
        use_ipv6: bool,
        legacy: bool,
        mtu: u16,
    ) -> Result<Self, anyhow::Error> {
        let raw_endpoint = endpoint_override.unwrap_or(if use_ipv6 {
            &wg.endpoint_v6
        } else {
            &wg.endpoint_v4
        });
        let endpoint = crate::parse_endpoint(raw_endpoint, WG_DEFAULT_PORT)?;
        let ipv4 = parse_required_ip::<Ipv4Addr>(&wg.ipv4, "wireguard.ipv4")?;
        let ipv6 = parse_required_ip::<Ipv6Addr>(&wg.ipv6, "wireguard.ipv6")?;

        Ok(Self {
            private_key: decode_key_32(&wg.private_key, "private_key")?,
            peer_public_key: decode_key_32(&wg.endpoint_pub_key, "endpoint_pub_key")?,
            preshared_key: None,
            endpoint,
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
            dns_v4: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
            dns_v6: vec!["2606:4700:4700::1111".to_string()],
            mtu,
            keepalive_secs: WG_DEFAULT_KEEPALIVE_SECS,
            is_warp: true,
            transport: if legacy {
                WireGuardTransport::Standard
            } else {
                WireGuardTransport::WarpModern
            },
        })
    }

    /// Parses a standard WireGuard `.conf` file into a `WireGuardProfile`.
    pub fn from_conf_file(path: &Path, mtu_override: Option<u16>) -> Result<Self, anyhow::Error> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read WireGuard config {}", path.display()))?;

        let mut private_key = None;
        let mut peer_public_key = None;
        let mut preshared_key = None;
        let mut endpoint = None;
        let mut addresses = Vec::new();
        let mut dns_entries = Vec::new();
        let mut mtu = None;
        let mut keepalive = None;

        for line in raw.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if clean.is_empty() || clean.starts_with('[') {
                continue;
            }
            let Some((k, v)) = clean.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();

            match key.as_str() {
                "privatekey" => private_key = Some(decode_key_32(val, "PrivateKey")?),
                "publickey" => peer_public_key = Some(decode_key_32(val, "PublicKey")?),
                "presharedkey" => preshared_key = Some(decode_key_32(val, "PresharedKey")?),
                "endpoint" => endpoint = Some(crate::parse_endpoint(val, 51820)?),
                "address" => addresses.extend(val.split(',').map(str::trim).map(String::from)),
                "dns" => dns_entries.extend(val.split(',').map(str::trim).map(String::from)),
                "mtu" => mtu = val.parse::<u16>().ok(),
                "persistentkeepalive" => keepalive = val.parse::<u16>().ok(),
                _ => {}
            }
        }

        let (v4_addrs, v6_addrs) = split_v4_v6(&addresses);
        let (dns_v4, dns_v6) = split_v4_v6(&dns_entries);

        Ok(Self {
            private_key: private_key.context("missing PrivateKey in WireGuard .conf")?,
            peer_public_key: peer_public_key.context("missing PublicKey in WireGuard .conf")?,
            preshared_key,
            endpoint: endpoint.context("missing Endpoint in WireGuard .conf")?,
            ipv4: v4_addrs.into_iter().next(),
            ipv6: v6_addrs.into_iter().next(),
            dns_v4,
            dns_v6,
            mtu: mtu_override.unwrap_or_else(|| mtu.unwrap_or(tun_dev::TUN_MTU)),
            keepalive_secs: keepalive.unwrap_or(WG_DEFAULT_KEEPALIVE_SECS),
            is_warp: false,
            transport: WireGuardTransport::Standard,
        })
    }
}

/// Completes the WireGuard handshake first, then initializes TUN, routes, and the packet loop.
pub async fn run_wireguard_mode(
    profile: WireGuardProfile,
    exclude_ips: &[String],
) -> anyhow::Result<()> {
    let mtu = profile.mtu;
    let buf_len = usize::from(mtu).saturating_add(256).max(2048);
    let endpoint_ip = profile.endpoint.ip();
    let transport = profile.transport;

    let mut tunn = Tunn::new(
        StaticSecret::from(profile.private_key),
        PublicKey::from(profile.peer_public_key),
        profile.preshared_key,
        Some(profile.keepalive_secs),
        0,
        None,
    );

    let udp = crate::build_connected_udp_socket(profile.endpoint, WG_UDP_BUFFER_BYTES).await?;
    let mut udp_buf = vec![0u8; buf_len];
    let mut enc_buf = vec![0u8; buf_len];
    let mut dec_buf = vec![0u8; buf_len];

    let mode_label = match transport {
        WireGuardTransport::WarpModern => "WARP-0xC0",
        WireGuardTransport::Standard => "Standard",
    };
    println!(
        "[WG] Handshaking ({mode_label}) with {} (MTU: {}) ...",
        profile.endpoint, mtu
    );

    let session_tag = tokio::time::timeout(
        WG_HANDSHAKE_TIMEOUT,
        complete_handshake(
            &mut tunn,
            &udp,
            endpoint_ip,
            transport,
            &mut udp_buf,
            &mut enc_buf,
            &mut dec_buf,
        ),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "WireGuard handshake timed out after {}s with {}",
            WG_HANDSHAKE_TIMEOUT.as_secs(),
            profile.endpoint
        )
    })??;

    println!(
        "[WG] Handshake completed with {} (tag={session_tag:02x?})",
        profile.endpoint
    );

    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
        profile.ipv4.as_deref(),
        profile.ipv6.as_deref(),
        mtu,
    )?);

    let (tx_to_wg, rx_from_tun) = mpsc::channel::<Vec<u8>>(1024);
    let (tx_to_tun, mut rx_from_wg) = mpsc::channel::<Vec<u8>>(1024);

    let tun_tx = Arc::clone(&tun);
    tokio::spawn(async move {
        let mut buf = vec![0u8; buf_len];
        while let Ok(n) = tun_tx.recv(&mut buf).await {
            if n == 0 {
                continue;
            }
            let ip_pkt = &buf[..n];
            if ip_pkt.len() > usize::from(mtu) {
                if let Some(icmp_resp) = icmp::compose_icmp_too_large(ip_pkt, mtu) {
                    let _ = tun_tx.send(&icmp_resp).await;
                }
                continue;
            }
            if tx_to_wg.send(ip_pkt.to_vec()).await.is_err() {
                break;
            }
        }
    });

    let tun_rx = Arc::clone(&tun);
    tokio::spawn(async move {
        while let Some(ip_pkt) = rx_from_wg.recv().await {
            if let Err(err) = tun_rx.send(&ip_pkt).await {
                eprintln!("[WG] Error writing to TUN device: {err}");
            }
        }
    });

    let fw_delay = profile.is_warp.then_some(0);
    let _route_guard = route::RouteGuard::apply_custom(
        tun_dev::TUN_NAME,
        endpoint_ip,
        exclude_ips,
        profile.ipv4.is_some(),
        profile.ipv6.is_some(),
        &profile.dns_v4,
        &profile.dns_v6,
        fw_delay,
    )
    .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    if let Err(err) = run_wg_io_loop(
        tunn,
        udp,
        endpoint_ip,
        transport,
        session_tag,
        buf_len,
        rx_from_tun,
        tx_to_tun,
    )
    .await
    {
        eprintln!("[WG] tunnel exited with error: {err}");
    }

    drop(_route_guard);
    Ok(())
}

/// Sends the initial Noise handshake and waits until `boringtun` confirms session establishment.
async fn complete_handshake(
    tunn: &mut Tunn,
    udp: &UdpSocket,
    endpoint_ip: IpAddr,
    transport: WireGuardTransport,
    udp_buf: &mut [u8],
    enc_buf: &mut [u8],
    dec_buf: &mut [u8],
) -> anyhow::Result<[u8; 4]> {
    let mut session_tag = [0u8; 4];

    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(enc_buf, false) {
        send_wg_packet(udp, pkt, session_tag, transport).await?;
    }

    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);
    let dummy_tx = mpsc::channel::<Vec<u8>>(1).0;

    loop {
        tokio::select! {
            recv_res = udp.recv(udp_buf) => {
                let n = recv_res.context("UDP receive error during handshake")?;
                handle_decapsulate(
                    tunn,
                    udp,
                    endpoint_ip,
                    &mut udp_buf[..n],
                    dec_buf,
                    &dummy_tx,
                    &mut session_tag,
                    transport,
                ).await?;
                if tunn.time_since_last_handshake().is_some() {
                    return Ok(session_tag);
                }
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(enc_buf) {
                    send_wg_packet(udp, pkt, session_tag, transport).await?;
                }
            }
        }
    }
}

/// Runs the bidirectional WireGuard packet and timer loop after handshake completion.
#[allow(clippy::too_many_arguments)]
async fn run_wg_io_loop(
    mut tunn: Tunn,
    udp: UdpSocket,
    endpoint_ip: IpAddr,
    transport: WireGuardTransport,
    mut session_tag: [u8; 4],
    buf_len: usize,
    mut rx_from_tun: mpsc::Receiver<Vec<u8>>,
    tx_to_tun: mpsc::Sender<Vec<u8>>,
) -> anyhow::Result<()> {
    let mut udp_buf = vec![0u8; buf_len];
    let mut enc_buf = vec![0u8; buf_len];
    let mut dec_buf = vec![0u8; buf_len];
    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            maybe_pkt = rx_from_tun.recv() => {
                let Some(ip_pkt) = maybe_pkt else {
                    break;
                };
                if let TunnResult::WriteToNetwork(pkt) = tunn.encapsulate(&ip_pkt, &mut enc_buf) {
                    send_wg_packet(&udp, pkt, session_tag, transport).await?;
                }
            }
            recv_res = udp.recv(&mut udp_buf) => {
                let n = recv_res.context("UDP receive error")?;
                handle_decapsulate(
                    &mut tunn,
                    &udp,
                    endpoint_ip,
                    &mut udp_buf[..n],
                    &mut dec_buf,
                    &tx_to_tun,
                    &mut session_tag,
                    transport,
                ).await?;
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut enc_buf) {
                    send_wg_packet(&udp, pkt, session_tag, transport).await?;
                }
            }
        }
    }

    let (handshake_age, tx_bytes, rx_bytes, loss, rtt) = tunn.stats();
    println!(
        "[WG] Stats: tx={}B rx={}B loss={:.2}% rtt={:?}ms last_handshake={:?}",
        tx_bytes,
        rx_bytes,
        loss * 100.0,
        rtt,
        handshake_age
    );
    Ok(())
}

/// Restores WARP framing if needed, trims handshake tails, and processes via `decapsulate`.
#[allow(clippy::too_many_arguments)]
async fn handle_decapsulate(
    tunn: &mut Tunn,
    udp: &UdpSocket,
    endpoint_ip: IpAddr,
    src: &mut [u8],
    dst: &mut [u8],
    tx_to_tun: &mpsc::Sender<Vec<u8>>,
    session_tag: &mut [u8; 4],
    transport: WireGuardTransport,
) -> anyhow::Result<()> {
    let raw_len = src.len();
    let (msg_type, pkt_slice) = if transport == WireGuardTransport::WarpModern {
        if raw_len < 8 || src[0] == WG_WARP_CONTROL_PACKET {
            return Ok(());
        }
        let (msg_type, maybe_tag) = clear_session_affinity_tag(src);
        if let Some(tag) = maybe_tag {
            *session_tag = tag;
        }
        let slice_len = match msg_type {
            2 if raw_len > WG_HANDSHAKE_RESP_LEN => WG_HANDSHAKE_RESP_LEN,
            3 if raw_len > WG_COOKIE_REPLY_LEN => WG_COOKIE_REPLY_LEN,
            _ => raw_len,
        };
        (msg_type, &src[..slice_len])
    } else {
        (src.first().copied().unwrap_or(0), &src[..])
    };

    if msg_type == 2 || msg_type == 3 {
        let kind = if msg_type == 2 {
            "handshake response"
        } else {
            "cookie reply"
        };
        println!("[WG] Received {kind} (tag={session_tag:02x?})");
    }

    let mut res = tunn.decapsulate(Some(endpoint_ip), pkt_slice, dst);
    while let TunnResult::WriteToNetwork(pkt) = res {
        send_wg_packet(udp, pkt, *session_tag, transport).await?;
        res = tunn.decapsulate(Some(endpoint_ip), &[], dst);
    }

    match res {
        TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
            let _ = tx_to_tun.send(pkt.to_vec()).await;
        }
        TunnResult::Err(err) => {
            eprintln!("[WG] decapsulate error: {err:?} (len={})", pkt_slice.len());
        }
        _ => {}
    }
    Ok(())
}

/// Applies WARP `0xC0` framing and random initiation tail when `WarpModern` is active, then sends.
async fn send_wg_packet(
    udp: &UdpSocket,
    pkt: &mut [u8],
    session_tag: [u8; 4],
    transport: WireGuardTransport,
) -> anyhow::Result<()> {
    let orig_type = pkt.first().copied().unwrap_or(0);
    if transport == WireGuardTransport::WarpModern && pkt.len() >= 8 {
        if pkt.len() == WG_HANDSHAKE_INIT_LEN && orig_type == 1 {
            let tail_len = rand::thread_rng().gen_range(WG_INIT_TAIL_MIN..=WG_INIT_TAIL_MAX);
            let total_len = WG_HANDSHAKE_INIT_LEN + tail_len;
            let mut framed = [0u8; WG_HANDSHAKE_INIT_LEN + WG_INIT_TAIL_MAX];
            framed[..WG_HANDSHAKE_INIT_LEN].copy_from_slice(pkt);
            add_session_affinity_tag(session_tag, &mut framed[..WG_HANDSHAKE_INIT_LEN]);
            if framed[132..148] == [0u8; 16] {
                rand::thread_rng().fill_bytes(&mut framed[132..148]);
            }
            rand::thread_rng().fill_bytes(&mut framed[WG_HANDSHAKE_INIT_LEN..total_len]);
            println!("[WG] Sent handshake initiation ({total_len}B, tag={session_tag:02x?})");
            udp.send(&framed[..total_len])
                .await
                .context("UDP send error")?;
            return Ok(());
        }
        add_session_affinity_tag(session_tag, pkt);
    } else if orig_type == 1 {
        println!("[WG] Sent handshake initiation ({}B)", pkt.len());
    }

    udp.send(pkt).await.context("UDP send error")?;
    Ok(())
}

/// Sets `0xC0` mask, relocates byte `4` to `7`, and writes the 4-byte `session_affinity_tag` into `[1..5]`.
fn add_session_affinity_tag(tag: [u8; 4], pkt: &mut [u8]) {
    pkt[0] |= WG_WARP_TYPE_MASK;
    pkt[7] = pkt[4];
    pkt[1..5].copy_from_slice(&tag);
}

/// Extracts `session_affinity_tag` on `0xc2`, restores byte `4` from `7`, and clears WARP bits.
fn clear_session_affinity_tag(pkt: &mut [u8]) -> (u8, Option<[u8; 4]>) {
    let msg_type = pkt[0] & 0x0F;
    let extracted_tag = if msg_type == 2 {
        Some([pkt[1], pkt[2], pkt[3], pkt[4]])
    } else {
        None
    };
    pkt[0] = msg_type;
    pkt[4] = pkt[7];
    pkt[1..4].fill(0);
    pkt[7] = 0;
    (msg_type, extracted_tag)
}

/// Decodes a Base64-encoded 32-byte WireGuard key.
fn decode_key_32(raw: &str, field: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(raw.trim())
        .with_context(|| format!("failed to decode WireGuard {field} from base64"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte WireGuard {field}"))
}

/// Splits raw IP/CIDR entries into separate normalized IPv4 and IPv6 lists using `IpAddr`.
fn split_v4_v6(entries: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in entries {
        let bare = strip_cidr(entry);
        match bare.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => v4.push(bare),
            Ok(IpAddr::V6(_)) => v6.push(bare),
            Err(_) => {}
        }
    }
    (v4, v6)
}

/// Strips any CIDR prefix length suffix from an IP address string.
fn strip_cidr(raw: &str) -> String {
    raw.split('/').next().unwrap_or(raw).trim().to_string()
}

/// Validates a required IP address field (stripping optional CIDR) and returns its normalized string.
fn parse_required_ip<T: std::str::FromStr>(raw: &str, field: &str) -> anyhow::Result<String>
where
    T::Err: std::fmt::Display,
{
    let ip = strip_cidr(raw);
    if ip.is_empty() {
        bail!("missing required `{field}` in config.json");
    }
    ip.parse::<T>()
        .map_err(|err| anyhow!("invalid `{field}` in config.json ({ip}): {err}"))?;
    Ok(ip)
}
