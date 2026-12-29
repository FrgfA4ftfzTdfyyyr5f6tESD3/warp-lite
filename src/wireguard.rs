use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::{config, icmp, route, tun_dev};

const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
const WG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WG_MULTI_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const WG_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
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
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub transport: WireGuardTransport,
    pub turn: Option<crate::turn::TurnConfig>,
}

impl WireGuardProfile {
    /// Builds a `WireGuardProfile` from a Cloudflare WARP `WireGuardConfig`.
    pub fn from_warp_config(
        wg: &config::WireGuardConfig,
        endpoint: SocketAddr,
        legacy: bool,
        mtu: u16,
    ) -> Result<Self> {
        let ipv4 = parse_required_ip::<Ipv4Addr>(&wg.ipv4, "wireguard.ipv4")?;
        let ipv6 = parse_required_ip::<Ipv6Addr>(&wg.ipv6, "wireguard.ipv6")?;

        Ok(Self {
            private_key: decode_key_32(&wg.private_key, "private_key")?,
            peer_public_key: decode_key_32(&wg.endpoint_pub_key, "endpoint_pub_key")?,
            preshared_key: None,
            endpoint,
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
            mtu,
            keepalive_secs: WG_DEFAULT_KEEPALIVE_SECS,
            transport: if legacy {
                WireGuardTransport::Standard
            } else {
                WireGuardTransport::WarpModern
            },
            turn: None,
        })
    }

    /// Parses a standard WireGuard `.conf` file into a `WireGuardProfile`.
    pub fn from_conf_file(path: &Path, mtu_override: Option<u16>) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read WireGuard config {}", path.display()))?;

        let mut private_key = None;
        let mut peer_public_key = None;
        let mut preshared_key = None;
        let mut endpoint = None;
        let mut addresses = Vec::new();
        let mut mtu = None;
        let mut keepalive = None;
        let mut turn_server = None;
        let mut turn_proto = None;
        let mut turn_username = None;
        let mut turn_password = None;
        let mut turn_realm = None;
        let mut turn_sni = None;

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
                "mtu" => mtu = val.parse::<u16>().ok(),
                "persistentkeepalive" => keepalive = val.parse::<u16>().ok(),
                "turnserver" => turn_server = (!val.is_empty()).then(|| val.to_string()),
                "turnproto" => turn_proto = (!val.is_empty()).then(|| val.to_string()),
                "turnusername" => turn_username = Some(val.to_string()),
                "turnpassword" => turn_password = Some(val.to_string()),
                "turnrealm" => turn_realm = (!val.is_empty()).then(|| val.to_string()),
                "turnsni" => turn_sni = (!val.is_empty()).then(|| val.to_string()),
                _ => {}
            }
        }

        let turn = if let Some(server) = turn_server {
            let proto = match turn_proto.as_deref() {
                Some(raw_proto) => crate::turn::TurnProto::parse(raw_proto)?,
                None => crate::turn::TurnProto::Udp,
            };
            Some(crate::turn::TurnConfig {
                server,
                sni: turn_sni,
                username: turn_username.unwrap_or_default(),
                password: turn_password.unwrap_or_default(),
                realm: turn_realm,
                proto,
            })
        } else {
            None
        };

        let (v4_addrs, v6_addrs) = split_v4_v6(&addresses);

        Ok(Self {
            private_key: private_key.context("missing PrivateKey in WireGuard .conf")?,
            peer_public_key: peer_public_key.context("missing PublicKey in WireGuard .conf")?,
            preshared_key,
            endpoint: endpoint.context("missing Endpoint in WireGuard .conf")?,
            ipv4: v4_addrs.into_iter().next(),
            ipv6: v6_addrs.into_iter().next(),
            mtu: mtu_override.unwrap_or_else(|| mtu.unwrap_or(tun_dev::TUN_MTU)),
            keepalive_secs: keepalive.unwrap_or(WG_DEFAULT_KEEPALIVE_SECS),
            transport: WireGuardTransport::Standard,
            turn,
        })
    }
}

/// Completes the WireGuard handshake first, then initializes TUN, routes, and the packet loop.
pub async fn run_wireguard_mode(
    profile: WireGuardProfile,
    exclude_ips: &[String],
    cover: Option<Arc<crate::dpi_bypass::cover::CoverReplay>>,
) -> Result<()> {
    let ep = profile.endpoint;
    run_wireguard_with_candidates(vec![ep], profile, exclude_ips, cover).await
}

/// Tries WireGuard handshakes across `candidates` (`3s` timeout each when multiple exist),
/// then initializes TUN, routes, and the packet loop on the first connected endpoint.
pub async fn run_wireguard_with_candidates(
    candidates: Vec<SocketAddr>,
    mut profile: WireGuardProfile,
    exclude_ips: &[String],
    cover: Option<Arc<crate::dpi_bypass::cover::CoverReplay>>,
) -> Result<()> {
    let mtu = profile.mtu;
    let buf_len = usize::from(mtu).saturating_add(256).max(2048);
    let transport = profile.transport;
    let hs_timeout = if candidates.len() > 1 {
        WG_MULTI_CANDIDATE_TIMEOUT
    } else {
        WG_HANDSHAKE_TIMEOUT
    };
    let mode_label = match transport {
        WireGuardTransport::WarpModern => "WARP-0xC0",
        WireGuardTransport::Standard => "Standard",
    };

    let mut udp_buf = vec![0u8; buf_len];
    let mut enc_buf = vec![0u8; buf_len];
    let mut dec_buf = vec![0u8; buf_len];
    let total = candidates.len();
    let mut connected = None;
    let mut last_err = None;

    if profile.turn.is_some() && cover.is_some() {
        println!("[WG] Ignoring --cover-file because TURN relay handles outer transport framing.");
    }

    for (idx, &cand_ep) in candidates.iter().enumerate() {
        let mut tunn = Tunn::new(
            StaticSecret::from(profile.private_key),
            PublicKey::from(profile.peer_public_key),
            profile.preshared_key,
            Some(profile.keepalive_secs),
            0,
            None,
        );
        let link = if let Some(ref turn_cfg) = profile.turn {
            WgLink::Turn(crate::turn::TurnRelay::connect(turn_cfg, cand_ep).await?)
        } else {
            let udp = crate::build_connected_udp_socket(cand_ep, WG_UDP_BUFFER_BYTES).await?;
            if let Some(ref replay) = cover {
                crate::dpi_bypass::cover::send_lead_in(&udp, replay, "WG").await?;
            }
            WgLink::Udp(udp)
        };
        println!(
            "[WG] Handshaking ({mode_label}) {}/{} with {} (MTU: {}) ...",
            idx + 1,
            total,
            cand_ep,
            mtu
        );
        let res = tokio::time::timeout(
            hs_timeout,
            complete_handshake(
                &mut tunn,
                &link,
                cand_ep.ip(),
                transport,
                &mut udp_buf,
                &mut enc_buf,
                &mut dec_buf,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!(
                "WireGuard handshake timed out after {}s with {}",
                hs_timeout.as_secs(),
                cand_ep
            ))
        });

        match res {
            Ok(session_tag) => {
                profile.endpoint = cand_ep;
                connected = Some((tunn, link, session_tag));
                break;
            }
            Err(err) => {
                eprintln!(
                    "[WG] Candidate {}/{} ({}) failed ({err:#}); trying next ...",
                    idx + 1,
                    total,
                    cand_ep
                );
                last_err = Some(err);
            }
        }
    }

    let (tunn, link, session_tag) = match connected {
        Some(v) => v,
        None => return Err(last_err.unwrap_or_else(|| anyhow!("all WireGuard candidates failed"))),
    };
    let endpoint_ip = profile.endpoint.ip();
    let bypass_ip = link.bypass_ip(endpoint_ip);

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

    let fw_delay = Some(0);
    let _route_guard = if profile.ipv6.is_some() {
        route::RouteGuard::apply_with_fw(tun_dev::TUN_NAME, bypass_ip, exclude_ips, fw_delay)
    } else {
        let dns_v4 = ["1.1.1.1".to_string(), "1.0.0.1".to_string()];
        route::RouteGuard::apply_custom(
            tun_dev::TUN_NAME,
            bypass_ip,
            exclude_ips,
            profile.ipv4.is_some(),
            true,
            &dns_v4,
            &[],
            fw_delay,
        )
    }
    .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    if let Err(err) = run_wg_io_loop(
        tunn,
        link,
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

/// Outer packet transport used by WireGuard: direct UDP socket or TURN relay.
enum WgLink {
    Udp(UdpSocket),
    Turn(crate::turn::TurnRelay),
}

impl WgLink {
    fn bypass_ip(&self, peer_ip: IpAddr) -> IpAddr {
        match self {
            Self::Udp(_) => peer_ip,
            Self::Turn(relay) => relay.server_ip(),
        }
    }

    async fn send_raw(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Udp(udp) => {
                if let Err(err) = udp.send(data).await {
                    if crate::util::is_transient_udp_error(&err) {
                        return Ok(());
                    }
                    return Err(err).context("UDP send error");
                }
                Ok(())
            }
            Self::Turn(relay) => relay.send(data).await,
        }
    }

    async fn recv_raw(&self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Udp(udp) => udp.recv(buf).await.context("UDP receive error"),
            Self::Turn(relay) => relay.recv(buf).await,
        }
    }

    fn try_recv_raw(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self {
            Self::Udp(udp) => match udp.try_recv(buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e).context("UDP receive error"),
            },
            Self::Turn(relay) => Ok(relay.try_recv(buf)),
        }
    }
}

/// Sends the initial Noise handshake and waits until `boringtun` confirms session establishment.
async fn complete_handshake(
    tunn: &mut Tunn,
    link: &WgLink,
    endpoint_ip: IpAddr,
    transport: WireGuardTransport,
    udp_buf: &mut [u8],
    enc_buf: &mut [u8],
    dec_buf: &mut [u8],
) -> Result<[u8; 4]> {
    let mut session_tag = [0u8; 4];

    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(enc_buf, false) {
        send_wg_packet(link, pkt, session_tag, transport).await?;
    }

    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);
    let dummy_tx = mpsc::channel::<Vec<u8>>(1).0;

    loop {
        tokio::select! {
            recv_res = link.recv_raw(udp_buf) => {
                let n = recv_res.context("WireGuard receive error during handshake")?;
                handle_decapsulate(
                    tunn,
                    link,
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
                    send_wg_packet(link, pkt, session_tag, transport).await?;
                }
            }
        }
    }
}

/// Runs the bidirectional WireGuard packet and timer loop after handshake completion.
#[allow(clippy::too_many_arguments)]
async fn run_wg_io_loop(
    mut tunn: Tunn,
    link: WgLink,
    endpoint_ip: IpAddr,
    transport: WireGuardTransport,
    mut session_tag: [u8; 4],
    buf_len: usize,
    mut rx_from_tun: mpsc::Receiver<Vec<u8>>,
    tx_to_tun: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut udp_buf = vec![0u8; buf_len];
    let mut enc_buf = vec![0u8; buf_len];
    let mut dec_buf = vec![0u8; buf_len];
    let mut timer = tokio::time::interval(WG_TIMER_INTERVAL);

    loop {
        tokio::select! {
            biased;
            _ = crate::platform::wait_for_shutdown() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut enc_buf) {
                    send_wg_packet(&link, pkt, session_tag, transport).await?;
                }
            }
            maybe_pkt = rx_from_tun.recv() => {
                let Some(ip_pkt) = maybe_pkt else {
                    break;
                };
                if let TunnResult::WriteToNetwork(pkt) = tunn.encapsulate(&ip_pkt, &mut enc_buf) {
                    send_wg_packet(&link, pkt, session_tag, transport).await?;
                }
                for _ in 0..64 {
                    match rx_from_tun.try_recv() {
                        Ok(more) => {
                            if let TunnResult::WriteToNetwork(pkt) = tunn.encapsulate(&more, &mut enc_buf) {
                                send_wg_packet(&link, pkt, session_tag, transport).await?;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            recv_res = link.recv_raw(&mut udp_buf) => {
                let mut n = recv_res?;
                handle_decapsulate(
                    &mut tunn,
                    &link,
                    endpoint_ip,
                    &mut udp_buf[..n],
                    &mut dec_buf,
                    &tx_to_tun,
                    &mut session_tag,
                    transport,
                ).await?;
                for _ in 0..64 {
                    let Some(more) = link.try_recv_raw(&mut udp_buf)? else {
                        break;
                    };
                    n = more;
                    handle_decapsulate(
                        &mut tunn,
                        &link,
                        endpoint_ip,
                        &mut udp_buf[..n],
                        &mut dec_buf,
                        &tx_to_tun,
                        &mut session_tag,
                        transport,
                    ).await?;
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
    link: &WgLink,
    endpoint_ip: IpAddr,
    src: &mut [u8],
    dst: &mut [u8],
    tx_to_tun: &mpsc::Sender<Vec<u8>>,
    session_tag: &mut [u8; 4],
    transport: WireGuardTransport,
) -> Result<()> {
    let raw_len = src.len();
    let (msg_type, candidate_tag, pkt_slice) = if transport == WireGuardTransport::WarpModern {
        if raw_len < 8 || src[0] == WG_WARP_CONTROL_PACKET {
            return Ok(());
        }
        let (msg_type, maybe_tag) = clear_session_affinity_tag(src);
        let slice_len = match msg_type {
            2 if raw_len > WG_HANDSHAKE_RESP_LEN => WG_HANDSHAKE_RESP_LEN,
            3 if raw_len > WG_COOKIE_REPLY_LEN => WG_COOKIE_REPLY_LEN,
            _ => raw_len,
        };
        (msg_type, maybe_tag, &src[..slice_len])
    } else {
        (src.first().copied().unwrap_or(0), None, &src[..])
    };

    let mut res = tunn.decapsulate(Some(endpoint_ip), pkt_slice, dst);
    if !matches!(res, TunnResult::Err(_)) {
        if let Some(tag) = candidate_tag {
            *session_tag = tag;
        }
        if msg_type == 2 || msg_type == 3 {
            let kind = if msg_type == 2 {
                "handshake response"
            } else {
                "cookie reply"
            };
            println!("[WG] Received {kind} (tag={session_tag:02x?})");
        }
    }
    while let TunnResult::WriteToNetwork(pkt) = res {
        send_wg_packet(link, pkt, *session_tag, transport).await?;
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

/// Builds a WARP `0xC0` obfuscated handshake initiation packet (`0xC1`, `[4]->[7]`, tag, random mac2, tail).
pub(crate) fn build_warp_0xc0_handshake_init(pkt: &[u8], session_tag: [u8; 4]) -> Vec<u8> {
    let tail_len = crate::util::rand_range_usize(WG_INIT_TAIL_MIN, WG_INIT_TAIL_MAX);
    let total_len = WG_HANDSHAKE_INIT_LEN + tail_len;
    let mut framed = vec![0u8; total_len];
    framed[..WG_HANDSHAKE_INIT_LEN].copy_from_slice(&pkt[..WG_HANDSHAKE_INIT_LEN]);
    add_session_affinity_tag(session_tag, &mut framed[..WG_HANDSHAKE_INIT_LEN]);
    if framed[132..148] == [0u8; 16] {
        crate::util::rand_bytes(&mut framed[132..148]);
    }
    crate::util::rand_bytes(&mut framed[WG_HANDSHAKE_INIT_LEN..total_len]);
    framed
}

/// Applies WARP `0xC0` framing and random initiation tail when `WarpModern` is active, then sends.
async fn send_wg_packet(
    link: &WgLink,
    pkt: &mut [u8],
    session_tag: [u8; 4],
    transport: WireGuardTransport,
) -> Result<()> {
    let orig_type = pkt.first().copied().unwrap_or(0);
    if transport == WireGuardTransport::WarpModern && pkt.len() >= 8 {
        if pkt.len() == WG_HANDSHAKE_INIT_LEN && orig_type == 1 {
            let framed = build_warp_0xc0_handshake_init(pkt, session_tag);
            println!("[WG] Sent handshake initiation ({}B, tag={session_tag:02x?})", framed.len());
            return link.send_raw(&framed).await;
        }
        add_session_affinity_tag(session_tag, pkt);
    } else if orig_type == 1 {
        println!("[WG] Sent handshake initiation ({}B)", pkt.len());
    }

    link.send_raw(pkt).await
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
fn decode_key_32(raw: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = crate::util::b64_decode(raw.trim())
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
fn parse_required_ip<T: std::str::FromStr>(raw: &str, field: &str) -> Result<String>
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_wg_0xc0_handshake_and_data_roundtrip() {
        let mut c_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        crate::util::rand_bytes(&mut c_bytes);
        crate::util::rand_bytes(&mut s_bytes);
        let c_priv = StaticSecret::from(c_bytes);
        let c_pub = PublicKey::from(&c_priv);
        let s_priv = StaticSecret::from(s_bytes);
        let s_pub = PublicKey::from(&s_priv);

        let mut client = Tunn::new(c_priv, s_pub, None, None, 0, None);
        let mut server = Tunn::new(s_priv, c_pub, None, None, 1, None);

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();

        let mut out = [0u8; 2048];
        let mut srv_out = [0u8; 2048];
        let mut recv = [0u8; 2048];
        let mut session_tag = [0u8; 4];

        // 1. Client sends 0xC0-framed handshake init
        let cli_link = WgLink::Udp(cli_udp);
        let TunnResult::WriteToNetwork(init) = client.format_handshake_initiation(&mut out, false) else {
            panic!("expected handshake init");
        };
        send_wg_packet(&cli_link, init, session_tag, WireGuardTransport::WarpModern)
            .await
            .unwrap();

        // 2. Server receives, strips 0xC0 + init tail, decapsulates, and responds with 0xC2 + tag
        let (n, from) = srv_udp.recv_from(&mut recv).await.unwrap();
        assert_eq!(from, cli_addr);
        assert_eq!(recv[0] & 0xF0, WG_WARP_TYPE_MASK);
        assert!(n >= WG_HANDSHAKE_INIT_LEN + WG_INIT_TAIL_MIN);
        let mut init_plain = recv[..WG_HANDSHAKE_INIT_LEN].to_vec();
        let (mtype, _) = clear_session_affinity_tag(&mut init_plain);
        assert_eq!(mtype, 1);

        let TunnResult::WriteToNetwork(resp) = server.decapsulate(None, &init_plain, &mut srv_out) else {
            panic!("expected handshake response");
        };
        let srv_tag = [0x02, 0x47, 0x05, 0xAA];
        add_session_affinity_tag(srv_tag, resp);
        srv_udp.send_to(resp, from).await.unwrap();

        // 3. Client receives 0xC2, extracts tag, completes handshake
        let n = cli_link.recv_raw(&mut recv).await.unwrap();
        let (rtype, extracted) = clear_session_affinity_tag(&mut recv[..n]);
        assert_eq!(rtype, 2);
        assert_eq!(extracted, Some(srv_tag));
        session_tag = extracted.unwrap();
        let _ = client.decapsulate(None, &recv[..n], &mut out);

        // 4. Client sends an encrypted IPv4 packet with 0xC0 framing -> server decrypts exact payload
        let ip_pkt = crate::net_raw::build_icmpv4_echo(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1,
            1,
            b"wg-sim",
        );
        let TunnResult::WriteToNetwork(enc) = client.encapsulate(&ip_pkt, &mut out) else {
            panic!("expected encrypted WG packet");
        };
        send_wg_packet(&cli_link, enc, session_tag, WireGuardTransport::WarpModern)
            .await
            .unwrap();

        let (n, _) = srv_udp.recv_from(&mut recv).await.unwrap();
        assert_eq!(&recv[1..5], &session_tag);
        let (_, _) = clear_session_affinity_tag(&mut recv[..n]);
        match server.decapsulate(None, &recv[..n], &mut srv_out) {
            TunnResult::WriteToTunnelV4(dec, _) => assert_eq!(dec, ip_pkt.as_slice()),
            other => panic!("expected WriteToTunnelV4, got {other:?}"),
        }

        // 5. Adversarial: 200-packet burst + duplicate/replay rejection
        for seq in 2u16..=201 {
            let pkt = crate::net_raw::build_icmpv4_echo(
                Ipv4Addr::new(172, 16, 0, 2),
                Ipv4Addr::new(1, 1, 1, 1),
                1,
                seq,
                b"wg-burst",
            );
            let TunnResult::WriteToNetwork(enc) = client.encapsulate(&pkt, &mut out) else {
                panic!("expected encrypted WG packet");
            };
            let wire = enc.to_vec();
            send_wg_packet(&cli_link, enc, session_tag, WireGuardTransport::WarpModern)
                .await
                .unwrap();
            let (n, _) = srv_udp.recv_from(&mut recv).await.unwrap();
            let (_, _) = clear_session_affinity_tag(&mut recv[..n]);
            match server.decapsulate(None, &recv[..n], &mut srv_out) {
                TunnResult::WriteToTunnelV4(dec, _) => assert_eq!(dec, pkt.as_slice()),
                other => panic!("expected WriteToTunnelV4 on seq={seq}, got {other:?}"),
            }
            // Replay of the exact same ciphertext must be rejected (Err or Done, never WriteToTunnelV4)
            let mut replay = wire;
            if matches!(
                server.decapsulate(None, &mut replay, &mut srv_out),
                TunnResult::WriteToTunnelV4(_, _)
            ) {
                panic!("replayed WireGuard packet was accepted!");
            }
        }

        // 6. Adversarial: large counter jump (>2050 packets dropped) + stale packet outside replay window
        let mut stale_wire = Vec::new();
        for i in 0..2100u16 {
            let pkt = crate::net_raw::build_icmpv4_echo(
                Ipv4Addr::new(172, 16, 0, 2),
                Ipv4Addr::new(1, 1, 1, 1),
                2,
                i,
                b"jump",
            );
            let TunnResult::WriteToNetwork(enc) = client.encapsulate(&pkt, &mut out) else {
                panic!("expected enc");
            };
            if i == 0 {
                stale_wire = enc.to_vec();
            } else if i == 2099 {
                // Deliver only packet #2099 after a 2099-packet gap
                match server.decapsulate(None, enc, &mut srv_out) {
                    TunnResult::WriteToTunnelV4(dec, _) => assert_eq!(dec, pkt.as_slice()),
                    other => panic!("expected WriteToTunnelV4 after counter jump, got {other:?}"),
                }
            }
        }
        // Now stale packet #0 must be outside the 2000-packet replay window and rejected!
        assert!(
            !matches!(
                server.decapsulate(None, &mut stale_wire, &mut srv_out),
                TunnResult::WriteToTunnelV4(_, _)
            ),
            "stale packet outside replay window was accepted!"
        );
    }

    #[test]
    fn conf_file_parses_turn_fields() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("warp_lite_turn_test_{}.conf", std::process::id()));
        let content = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.2.0.2/32
MTU = 1280
TurnServer = 141.101.90.1:443
TurnProto = tls
TurnUsername = user123
TurnPassword = pass456
TurnRealm = cloudflare
TurnSni = turn.cloudflare.com

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 1.2.3.4:51820
";
        std::fs::write(&path, content).unwrap();
        let profile = WireGuardProfile::from_conf_file(&path, None).unwrap();
        let _ = std::fs::remove_file(&path);
        let turn = profile.turn.expect("expected TurnConfig");
        assert_eq!(turn.server, "141.101.90.1:443");
        assert_eq!(turn.proto, crate::turn::TurnProto::Tls);
        assert_eq!(turn.username, "user123");
        assert_eq!(turn.password, "pass456");
        assert_eq!(turn.realm.as_deref(), Some("cloudflare"));
        assert_eq!(turn.sni.as_deref(), Some("turn.cloudflare.com"));
        assert_eq!(profile.endpoint, "1.2.3.4:51820".parse::<SocketAddr>().unwrap());
    }
}
