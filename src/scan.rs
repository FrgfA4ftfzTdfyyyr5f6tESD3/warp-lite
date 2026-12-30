use crate::config::Config;
use crate::error::Result;
use crate::json::JsonValue;
use crate::{anyhow, bail, masque_h2, tls, util, wireguard};
use boring::ssl::{SslConnector, SslMethod};
use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

const WARP_WG_PEER_PUB: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const DEFAULT_SNI: &str = "speed.cloudflare.com";
const CONNECT_AUTHORITY: &str = "https://cloudflareaccess.com/";
const MAX_SCAN_CONCURRENCY: usize = 24;
const DEFAULT_SCAN_LIMIT: usize = 40;
pub const SCAN_ENDPOINTS_PATH: &str = "endpoints.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProto {
    H2,
    H3,
    Wg,
    All,
}

#[derive(Debug, Clone)]
pub struct ScanArgs {
    pub proto: ScanProto,
    pub limit: Option<usize>,
    pub timeout_ms: u64,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            proto: ScanProto::H2,
            limit: None,
            timeout_ms: 2500,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanEndpointsStore {
    pub limit: usize,
    pub h2: Vec<String>,
    pub quic: Vec<String>,
    pub wireguard: Vec<String>,
}

impl ScanEndpointsStore {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self {
                limit: DEFAULT_SCAN_LIMIT,
                ..Default::default()
            };
        };
        let Ok(v) = JsonValue::parse(&raw) else {
            return Self {
                limit: DEFAULT_SCAN_LIMIT,
                ..Default::default()
            };
        };
        let limit = v
            .get("limit")
            .and_then(JsonValue::as_i64)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SCAN_LIMIT);
        let read_list = |key: &str| -> Vec<String> {
            v.get(key)
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            limit,
            h2: read_list("h2"),
            quic: read_list("quic"),
            wireguard: read_list("wireguard"),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let obj = JsonValue::Object(vec![
            ("limit".into(), JsonValue::Number(self.limit as f64)),
            (
                "h2".into(),
                JsonValue::Array(self.h2.iter().cloned().map(JsonValue::String).collect()),
            ),
            (
                "quic".into(),
                JsonValue::Array(self.quic.iter().cloned().map(JsonValue::String).collect()),
            ),
            (
                "wireguard".into(),
                JsonValue::Array(
                    self.wireguard
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
        ]);
        std::fs::write(path, obj.to_string_pretty())
            .map_err(|e| anyhow!("failed to write '{}': {e}", path.display()))
    }

    /// Returns parsed scanned endpoints from `endpoints.json` matching the protocol and IP family.
    pub fn scanned_candidates(is_wg: bool, force_v4: bool, force_v6: bool) -> Vec<SocketAddr> {
        let path = Path::new(SCAN_ENDPOINTS_PATH);
        if !path.exists() {
            return Vec::new();
        }
        let store = Self::load(path);
        let list = if is_wg { &store.wireguard } else { &store.h2 };
        list.iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| (!force_v4 || addr.is_ipv4()) && (!force_v6 || addr.is_ipv6()))
            .collect()
    }

    /// Returns parsed scanned QUIC/H3 endpoints from `endpoints.json["quic"]` matching the IP family.
    pub fn scanned_quic_candidates(force_v4: bool, force_v6: bool) -> Vec<SocketAddr> {
        let path = Path::new(SCAN_ENDPOINTS_PATH);
        if !path.exists() {
            return Vec::new();
        }
        let store = Self::load(path);
        store
            .quic
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| (!force_v4 || addr.is_ipv4()) && (!force_v6 || addr.is_ipv6()))
            .collect()
    }
}

const MASQUE_STANDARD_PORTS: &[u16] = &[443, 8443, 8095, 4443, 4500, 1701, 500];
const WG_STANDARD_PORTS: &[u16] = &[2408, 500, 1701, 4500];

/// Keeps scanned `IP:port` entries first, then expands each unique IP across standard ports.
pub(crate) fn expand_endpoints_with_standard_ports(
    scanned: Vec<SocketAddr>,
    is_wg: bool,
) -> Vec<SocketAddr> {
    let ports = if is_wg {
        WG_STANDARD_PORTS
    } else {
        MASQUE_STANDARD_PORTS
    };
    let mut expanded = Vec::with_capacity(scanned.len().saturating_mul(ports.len()));
    let mut unique_ips = Vec::new();
    for addr in scanned {
        if !unique_ips.contains(&addr.ip()) {
            unique_ips.push(addr.ip());
        }
        if !expanded.contains(&addr) {
            expanded.push(addr);
        }
    }
    for ip in unique_ips {
        for &port in ports {
            let cand = SocketAddr::new(ip, port);
            if !expanded.contains(&cand) {
                expanded.push(cand);
            }
        }
    }
    expanded
}

/// Resolves candidate endpoints strictly from `endpoints.json` (never `config.json`)
/// and expands unique IPs across standard protocol ports.
pub(crate) fn scanned_endpoint_list(
    is_wg: bool,
    force_v4: bool,
    force_v6: bool,
    shuffle: bool,
) -> Result<Vec<SocketAddr>> {
    let mut scanned = ScanEndpointsStore::scanned_candidates(is_wg, force_v4, force_v6);
    if scanned.is_empty() {
        let proto = if is_wg { "WireGuard" } else { "H2/H3" };
        let scan_flag = if is_wg { "--wg" } else { "--h2" };
        let family = if force_v6 {
            "IPv6 "
        } else if force_v4 {
            "IPv4 "
        } else {
            ""
        };
        bail!(
            "no {family}{proto} endpoints found in '{SCAN_ENDPOINTS_PATH}'; run `warp-lite scan {scan_flag}` first"
        );
    }
    if shuffle && scanned.len() > 1 {
        for i in (1..scanned.len()).rev() {
            let j = crate::util::rand_range_usize(0, i);
            scanned.swap(i, j);
        }
    }
    Ok(expand_endpoints_with_standard_ports(scanned, is_wg))
}

/// Resolves QUIC/H3 candidate endpoints from `endpoints.json["quic"]` (falling back to `"h2"` if `"quic"` is empty).
pub(crate) fn scanned_quic_endpoint_list(
    force_v4: bool,
    force_v6: bool,
    shuffle: bool,
) -> Result<Vec<SocketAddr>> {
    let mut quic_list = ScanEndpointsStore::scanned_quic_candidates(force_v4, force_v6);
    if !quic_list.is_empty() {
        if shuffle && quic_list.len() > 1 {
            for i in (1..quic_list.len()).rev() {
                let j = crate::util::rand_range_usize(0, i);
                quic_list.swap(i, j);
            }
        }
        return Ok(quic_list);
    }
    scanned_endpoint_list(false, force_v4, force_v6, shuffle)
}

/// Resolves an endpoint strictly from `endpoints.json` (never `config.json`).
pub(crate) fn pick_scanned_endpoint(
    is_wg: bool,
    force_v4: bool,
    force_v6: bool,
    random_pick: bool,
) -> Result<SocketAddr> {
    let list = scanned_endpoint_list(is_wg, force_v4, force_v6, random_pick)?;
    Ok(list[0])
}

/// Scans Cloudflare Anycast endpoints (both IPv4 & IPv6) for H2/TLS and/or WireGuard 0xC0
/// and saves all passing endpoints into `endpoints.json`.
pub async fn run_scan(config_path: &str, args: ScanArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms.max(400));
    let existing_cfg = if Path::new(config_path).exists() {
        Config::load_from_file(config_path).ok()
    } else {
        None
    };
    let tls_material = existing_cfg
        .as_ref()
        .and_then(|c| tls::prepare_tls_material(c).ok())
        .map(Arc::new);
    let scan_sni = existing_cfg
        .as_ref()
        .and_then(|c| c.sni.clone())
        .unwrap_or_else(|| DEFAULT_SNI.to_string());

    let store_path = Path::new(SCAN_ENDPOINTS_PATH);
    let mut store = ScanEndpointsStore::load(store_path);
    let effective_limit = args.limit.unwrap_or(store.limit).max(10);
    store.limit = effective_limit;

    if matches!(args.proto, ScanProto::H2 | ScanProto::All) {
        let mut targets = Vec::new();
        let masque_ports = existing_cfg
            .as_ref()
            .map(|c| merge_ports(&c.endpoint_ports, &[443, 8443, 8095, 4443, 4500, 1701, 500]))
            .unwrap_or_else(|| vec![443, 8443, 8095, 4443, 4500, 1701, 500]);

        if let Some(ref cfg) = existing_cfg {
            for ip_str in [&cfg.endpoint_v6, &cfg.endpoint_v4] {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    for &p in &masque_ports {
                        let cand = SocketAddr::new(ip, p);
                        if !targets.contains(&cand) {
                            targets.push(cand);
                        }
                    }
                }
            }
        }
        let per_family_limit = (effective_limit / 2).max(5);
        let v6_targets = build_masque_scan_targets(true, per_family_limit, &masque_ports);
        let v4_targets = build_masque_scan_targets(false, per_family_limit, &masque_ports);
        let max_len = v6_targets.len().max(v4_targets.len());
        for i in 0..max_len {
            if let Some(&addr) = v6_targets.get(i) {
                if !targets.contains(&addr) {
                    targets.push(addr);
                }
            }
            if let Some(&addr) = v4_targets.get(i) {
                if !targets.contains(&addr) {
                    targets.push(addr);
                }
            }
        }
        targets.truncate(effective_limit);

        let mode_label = if tls_material.is_some() {
            "deep mTLS+H2 CONNECT-IP"
        } else {
            "TLS+ALPN h2 (no config.json)"
        };
        println!(
            "[SCAN] Probing {} H2 endpoints (IPv4+IPv6, {mode_label}, sni={scan_sni}, timeout={}ms) ...",
            targets.len(),
            timeout.as_millis()
        );
        let results = scan_h2_targets(targets, timeout, &scan_sni, tls_material.clone()).await;
        if results.is_empty() {
            println!("[SCAN-H2] No working H2/TLS endpoints found.");
        } else {
            store.h2 = results.iter().map(|(a, _, _)| a.to_string()).collect();
            println!(
                "[SCAN-H2] {} working H2/TLS endpoints (sorted by RTT):",
                results.len()
            );
            for (addr, alpn, rtt) in results.iter().take(15) {
                println!(
                    "  OK | {:<32} | alpn={:<4} | rtt={:.1}ms",
                    addr.to_string(),
                    alpn,
                    rtt.as_secs_f64() * 1000.0
                );
            }
        }
    }

    let wg_creds = existing_cfg
        .as_ref()
        .and_then(|c| c.wireguard.as_ref())
        .and_then(|w| {
            let priv_b = util::b64_decode(w.private_key.trim()).ok()?;
            let pub_b = util::b64_decode(w.endpoint_pub_key.trim()).ok()?;
            let priv_arr: [u8; 32] = priv_b.try_into().ok()?;
            let pub_arr: [u8; 32] = pub_b.try_into().ok()?;
            Some((priv_arr, pub_arr))
        });

    if matches!(args.proto, ScanProto::Wg | ScanProto::All) {
        let mut targets = Vec::new();
        let wg_ports = existing_cfg
            .as_ref()
            .and_then(|c| c.wireguard.as_ref())
            .map(|w| merge_ports(&w.endpoint_ports, &[2408, 500, 1701, 4500, 3581]))
            .unwrap_or_else(|| vec![2408, 500, 1701, 4500, 3581]);
        if let Some(ref cfg) = existing_cfg {
            if let Some(ref wg) = cfg.wireguard {
                for ip_str in [&wg.endpoint_v6, &wg.endpoint_v4] {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        for &p in &wg_ports {
                            let cand = SocketAddr::new(ip, p);
                            if !targets.contains(&cand) {
                                targets.push(cand);
                            }
                        }
                    }
                }
            }
        }
        // Also include engage.cloudflareclient.com DNS resolution as fallback candidate.
        if let Ok(resolved) = tokio::net::lookup_host(("engage.cloudflareclient.com", 2408)).await {
            for addr in resolved {
                for &p in &wg_ports {
                    let cand = SocketAddr::new(addr.ip(), p);
                    if !targets.contains(&cand) {
                        targets.push(cand);
                    }
                }
            }
        }
        let per_family_limit = (effective_limit / 2).max(5);
        for addr in build_wg_scan_targets(true, per_family_limit, &wg_ports) {
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
        for addr in build_wg_scan_targets(false, per_family_limit, &wg_ports) {
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
        targets.truncate(effective_limit);

        println!(
            "[SCAN] Probing {} WireGuard 0xC0 endpoints (IPv4+IPv6, timeout={}ms) ...",
            targets.len(),
            timeout.as_millis()
        );
        let results = scan_wg_targets(targets, timeout, wg_creds).await;
        if results.is_empty() {
            println!("[SCAN-WG] No working WireGuard 0xC0 endpoints found.");
        } else {
            store.wireguard = results.iter().map(|(a, _)| a.to_string()).collect();
            println!(
                "[SCAN-WG] {} working WireGuard 0xC0 endpoints (sorted by RTT):",
                results.len()
            );
            for (addr, rtt) in results.iter().take(15) {
                println!(
                    "  OK | {:<32} | rtt={:.1}ms",
                    addr.to_string(),
                    rtt.as_secs_f64() * 1000.0
                );
            }
        }
    }

    if matches!(args.proto, ScanProto::H3 | ScanProto::All) {
        let (Some(cfg_ref), Some(tls_mat)) = (existing_cfg.as_ref(), tls_material.as_ref()) else {
            println!("[SCAN-QUIC] Skipping H3/QUIC scan: `config.json` with mTLS credentials is required (`warp-lite register`).");
            if args.proto == ScanProto::H3 {
                bail!("`warp-lite scan --h3` requires `config.json` (run `warp-lite register` first)");
            }
            // Fall through to WG / save if All.
            store.save(store_path)?;
            return Ok(());
        };
        let quic_ports = merge_ports(&cfg_ref.endpoint_ports, MASQUE_STANDARD_PORTS);
        let per_family_limit = (effective_limit / 2).max(10);
        let h2_v6: Vec<SocketAddr> = store
            .h2
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .filter(|a| a.is_ipv6())
            .collect();
        let h2_v4: Vec<SocketAddr> = store
            .h2
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .filter(|a| a.is_ipv4())
            .collect();
        if h2_v6.is_empty() && h2_v4.is_empty() {
            println!("[SCAN-QUIC] Skipping H3/QUIC scan: no H2 endpoints in '{SCAN_ENDPOINTS_PATH}' (run `warp-lite scan --h2` or `--all` first).");
        } else {
            let targets_v6 = build_masque_scan_targets(true, per_family_limit, &quic_ports);
            let targets_v4 = build_masque_scan_targets(false, per_family_limit, &quic_ports);
            let mut all_targets = Vec::with_capacity(targets_v6.len() + targets_v4.len());
            let max_len = targets_v6.len().max(targets_v4.len());
            for i in 0..max_len {
                if let Some(&ep) = targets_v6.get(i) {
                    all_targets.push(ep);
                }
                if let Some(&ep) = targets_v4.get(i) {
                    all_targets.push(ep);
                }
            }

            let quic_timeout = timeout.max(Duration::from_millis(3000));
            let mut all_quic: Vec<(SocketAddr, Duration)> = Vec::new();
            let mut h2_groups = Vec::new();
            if !h2_v6.is_empty() {
                h2_groups.push(("IPv6", h2_v6));
            }
            if !h2_v4.is_empty() {
                h2_groups.push(("IPv4", h2_v4));
            }

            for (family_label, h2_list) in h2_groups {
                let remaining: Vec<SocketAddr> = all_targets
                    .iter()
                    .copied()
                    .filter(|t| !all_quic.iter().any(|(ok, _)| ok == t))
                    .collect();
                if remaining.is_empty() {
                    break;
                }
                println!(
                    "[SCAN-QUIC] Opening in-RAM {family_label} H2 tunnel (MTU=1450) to probe {} QUIC/H3 endpoints (IPv4+IPv6) ...",
                    remaining.len()
                );
                let (res, completed_cleanly) = scan_quic_via_h2(
                    h2_list,
                    remaining,
                    quic_timeout,
                    &scan_sni,
                    cfg_ref,
                    Arc::clone(tls_mat),
                )
                .await;
                for item in res {
                    if !all_quic.iter().any(|(ok, _)| *ok == item.0) {
                        all_quic.push(item);
                    }
                }
                if completed_cleanly {
                    break;
                }
                eprintln!("[SCAN-QUIC] {family_label} H2 tunnel did not complete; trying next H2 family ...");
            }

            all_quic.sort_by_key(|(_, rtt)| *rtt);
            if all_quic.is_empty() {
                println!("[SCAN-QUIC] No working QUIC/H3 endpoints found.");
            } else {
                store.quic = all_quic.iter().map(|(a, _)| a.to_string()).collect();
                println!(
                    "[SCAN-QUIC] {} working QUIC/H3 endpoints (sorted by RTT):",
                    all_quic.len()
                );
                for (addr, rtt) in all_quic.iter().take(15) {
                    println!(
                        "  OK | {:<32} | rtt={:.1}ms",
                        addr.to_string(),
                        rtt.as_secs_f64() * 1000.0
                    );
                }
            }
        }
    }

    store.save(store_path)?;
    println!(
        "[SCAN] Saved results to '{SCAN_ENDPOINTS_PATH}' (limit={}, h2={}, quic={}, wireguard={}).",
        store.limit,
        store.h2.len(),
        store.quic.len(),
        store.wireguard.len()
    );

    Ok(())
}

async fn scan_quic_via_h2(
    h2_candidates: Vec<SocketAddr>,
    targets: Vec<SocketAddr>,
    timeout: Duration,
    sni: &str,
    cfg: &Config,
    tls_arc: Arc<tls::TlsMaterial>,
) -> (Vec<(SocketAddr, Duration)>, bool) {
    let Ok(local_v6) = cfg.ipv6.trim().parse::<Ipv6Addr>() else {
        return (Vec::new(), false);
    };
    let Ok(local_v4) = cfg.ipv4.trim().parse::<Ipv4Addr>() else {
        return (Vec::new(), false);
    };

    let mut h2_tunnel_opt = None;
    for &cand in h2_candidates.iter().take(6) {
        if let Ok(t) = masque_h2::connect_h2_once(
            cand,
            sni,
            CONNECT_AUTHORITY,
            &tls_arc.cert_der,
            &tls_arc.key_der,
            true,
        )
        .await
        {
            h2_tunnel_opt = Some(t);
            break;
        }
    }
    let Some(h2_tunnel) = h2_tunnel_opt else {
        eprintln!("[SCAN-QUIC] Failed to open in-RAM H2 tunnel for QUIC scan.");
        return (Vec::new(), false);
    };

    let (tx_to_h2, rx_from_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let (tx_to_stack, mut rx_from_h2) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);

    let h2_task = tokio::spawn(async move {
        let _ = masque_h2::run_h2_io(h2_tunnel, rx_from_stack, tx_to_stack).await;
    });

    type DemuxMap = std::sync::Mutex<
        std::collections::HashMap<u16, tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>>,
    >;
    let demux: Arc<DemuxMap> = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let demux_rx = Arc::clone(&demux);
    let rx_task = tokio::spawn(async move {
        while let Some(pkt) = rx_from_h2.recv().await {
            let ip_pkt = crate::datagram::unwrap_context_only(&pkt).unwrap_or(&pkt);
            if let Some(parsed) = crate::net_raw::parse_udp_packet(ip_pkt) {
                let tx_opt = demux_rx
                    .lock()
                    .ok()
                    .and_then(|g| g.get(&parsed.dst.port()).cloned());
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send((parsed.payload.to_vec(), parsed.src));
                }
            }
        }
    });

    let sem = Arc::new(Semaphore::new(MAX_SCAN_CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    let sni_owned = sni.to_string();

    for (idx, target) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let demux = Arc::clone(&demux);
        let tx_h2 = tx_to_h2.clone();
        let tls_mat = Arc::clone(&tls_arc);
        let sni_str = sni_owned.clone();
        let local_ip = if target.is_ipv6() {
            IpAddr::V6(local_v6)
        } else {
            IpAddr::V4(local_v4)
        };
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            let local_port = 50000u16.wrapping_add((idx % 10000) as u16);
            let local_addr = SocketAddr::new(local_ip, local_port);
            let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(32);
            if let Ok(mut g) = demux.lock() {
                g.insert(local_port, pkt_tx);
            }

            let res = probe_quic_over_h2(
                target,
                local_addr,
                &sni_str,
                &tls_mat,
                timeout,
                &tx_h2,
                &mut pkt_rx,
            )
            .await;

            if let Ok(mut g) = demux.lock() {
                g.remove(&local_port);
            }
            res.map(|rtt| (target, rtt))
        });
    }

    let mut ok_list = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(item)) = joined {
            ok_list.push(item);
        }
    }

    let completed_cleanly = !tx_to_h2.is_closed() && !h2_task.is_finished();
    rx_task.abort();
    h2_task.abort();
    ok_list.sort_by_key(|(_, rtt)| *rtt);
    (ok_list, completed_cleanly)
}

async fn probe_quic_over_h2(
    target: SocketAddr,
    local_addr: SocketAddr,
    sni: &str,
    tls_material: &tls::TlsMaterial,
    timeout: Duration,
    tx_to_h2: &tokio::sync::mpsc::Sender<Vec<u8>>,
    pkt_rx: &mut tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>,
) -> Option<Duration> {
    let mut quic_cfg = crate::masque_h3::build_quiche_config(tls_material, 1280, true).ok()?;
    let scid = crate::masque_h3::random_scid();
    let mut conn = quiche::connect(Some(sni), &scid, local_addr, target, &mut quic_cfg).ok()?;
    let mut out_buf = [0u8; 1450];
    let start = Instant::now();

    let res = tokio::time::timeout(timeout, async {
        loop {
            loop {
                match conn.send(&mut out_buf) {
                    Ok((len, _)) => {
                        let ip_pkt = crate::net_raw::build_udp_packet(
                            local_addr,
                            target,
                            &out_buf[..len],
                        )
                        .ok()?;
                        if ip_pkt.len() <= 1450 {
                            let _ = tx_to_h2.send(ip_pkt).await;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => return None,
                }
            }
            if conn.is_established() {
                return Some(start.elapsed());
            }
            if conn.is_closed() {
                return None;
            }
            let wait = conn.timeout().unwrap_or(Duration::from_millis(250));
            tokio::select! {
                maybe_pkt = pkt_rx.recv() => {
                    let (mut payload, from) = maybe_pkt?;
                    let recv_info = quiche::RecvInfo { from, to: local_addr };
                    let _ = conn.recv(&mut payload, recv_info);
                }
                _ = tokio::time::sleep(wait) => {
                    conn.on_timeout();
                }
            }
        }
    })
    .await;
    res.ok().flatten()
}

fn merge_ports(primary: &[u16], defaults: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(primary.len() + defaults.len());
    for &p in primary.iter().chain(defaults.iter()) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn random_u8_in(min: u8, max: u8) -> u8 {
    let mut b = [0u8; 1];
    util::rand_bytes(&mut b);
    min + (b[0] % (max - min + 1))
}

/// Builds candidate Consumer MASQUE Anycast endpoints across Cloudflare's MASQUE CIDRs and ports.
pub(crate) fn build_masque_scan_targets(
    ipv6: bool,
    limit: usize,
    ports: &[u16],
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if ipv6 {
        let mut ips = Vec::new();
        for last in 1u16..=8 {
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, last));
        }
        for _ in 0..limit.max(24) {
            let last = u16::from(random_u8_in(9, 254));
            let ip = Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, last);
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        'outer6: for ip in ips {
            for &p in ports {
                out.push(SocketAddr::new(IpAddr::V6(ip), p));
                if out.len() >= limit {
                    break 'outer6;
                }
            }
        }
    } else {
        let mut ips = Vec::new();
        for host in 1u8..=5 {
            ips.push(Ipv4Addr::new(162, 159, 198, host));
        }
        for _ in 0..limit.max(24) {
            let ip = Ipv4Addr::new(162, 159, 198, random_u8_in(6, 254));
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        'outer4: for ip in ips {
            for &p in ports {
                out.push(SocketAddr::new(IpAddr::V4(ip), p));
                if out.len() >= limit {
                    break 'outer4;
                }
            }
        }
    }
    out
}

/// Builds candidate Consumer WireGuard Anycast endpoints across Cloudflare's WARP WG CIDRs and ports.
pub(crate) fn build_wg_scan_targets(ipv6: bool, limit: usize, ports: &[u16]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if ipv6 {
        let mut ips = Vec::new();
        for host in 1u16..=8 {
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x00d0, 0, 0, 0, 0xa29f, 0xc000 + host));
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x00d1, 0, 0, 0, 0xa29f, 0xc300 + host));
        }
        for _ in 0..limit.max(24) {
            let host = u16::from(random_u8_in(9, 254));
            let ip = if host % 2 == 0 {
                Ipv6Addr::new(0x2606, 0x4700, 0x00d0, 0, 0, 0, 0xa29f, 0xc000 + host)
            } else {
                Ipv6Addr::new(0x2606, 0x4700, 0x00d1, 0, 0, 0, 0xa29f, 0xc300 + host)
            };
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        'outer6: for ip in ips {
            for &p in ports {
                out.push(SocketAddr::new(IpAddr::V6(ip), p));
                if out.len() >= limit {
                    break 'outer6;
                }
            }
        }
    } else {
        let mut ips = Vec::new();
        for host in 1u8..=5 {
            ips.push(Ipv4Addr::new(162, 159, 192, host));
            ips.push(Ipv4Addr::new(162, 159, 195, host));
            ips.push(Ipv4Addr::new(188, 114, 96, host));
        }
        for _ in 0..limit.max(24) {
            let host = random_u8_in(6, 254);
            let ip = match host % 4 {
                0 => Ipv4Addr::new(162, 159, 192, host),
                1 => Ipv4Addr::new(162, 159, 193, host),
                2 => Ipv4Addr::new(162, 159, 195, host),
                _ => Ipv4Addr::new(188, 114, 96 + (host % 4), host),
            };
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        'outer4: for ip in ips {
            for &p in ports {
                out.push(SocketAddr::new(IpAddr::V4(ip), p));
                if out.len() >= limit {
                    break 'outer4;
                }
            }
        }
    }
    out
}

async fn scan_h2_targets(
    targets: Vec<SocketAddr>,
    timeout: Duration,
    sni: &str,
    tls_material: Option<Arc<tls::TlsMaterial>>,
) -> Vec<(SocketAddr, String, Duration)> {
    let sem = Arc::new(Semaphore::new(MAX_SCAN_CONCURRENCY));
    let mut handles = Vec::with_capacity(targets.len());
    for addr in targets {
        let permit = Arc::clone(&sem);
        let sni = sni.to_string();
        let mat = tls_material.clone();
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok()?;
            if let Some(m) = mat {
                let rtt = probe_h2_deep(addr, &sni, &m, timeout).await.ok()?;
                Some((addr, "h2+mtls".to_string(), rtt))
            } else {
                let (rtt, alpn) = probe_h2_tls(addr, &sni, timeout).await.ok()?;
                Some((addr, alpn, rtt))
            }
        }));
    }
    let mut ok = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            ok.push(item);
        }
    }
    ok.sort_by_key(|(_, _, rtt)| *rtt);
    ok
}

async fn probe_h2_deep(
    addr: SocketAddr,
    sni: &str,
    tls_material: &tls::TlsMaterial,
    timeout: Duration,
) -> Result<Duration> {
    let start = Instant::now();
    let tunnel = tokio::time::timeout(
        timeout,
        masque_h2::connect_h2_once(
            addr,
            sni,
            CONNECT_AUTHORITY,
            &tls_material.cert_der,
            &tls_material.key_der,
            true,
        ),
    )
    .await
    .map_err(|_| anyhow!("H2 CONNECT-IP timeout"))??;
    drop(tunnel);
    Ok(start.elapsed())
}

async fn scan_wg_targets(
    targets: Vec<SocketAddr>,
    timeout: Duration,
    wg_creds: Option<([u8; 32], [u8; 32])>,
) -> Vec<(SocketAddr, Duration)> {
    let sem = Arc::new(Semaphore::new(MAX_SCAN_CONCURRENCY));
    let mut handles = Vec::with_capacity(targets.len());
    for addr in targets {
        let permit = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok()?;
            let rtt = probe_wg_0xc0(addr, timeout, wg_creds).await.ok()?;
            Some((addr, rtt))
        }));
    }
    let mut ok = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            ok.push(item);
        }
    }
    ok.sort_by_key(|(_, rtt)| *rtt);
    ok
}

async fn probe_h2_tls(
    addr: SocketAddr,
    sni: &str,
    timeout: Duration,
) -> Result<(Duration, String)> {
    let start = Instant::now();
    let tcp = tokio::time::timeout(timeout, crate::connect_protected_tcp(addr))
        .await
        .map_err(|_| anyhow!("TCP timeout"))?
        .map_err(|e| anyhow!("TCP error: {e}"))?;

    let mut connector = SslConnector::builder(SslMethod::tls())?;
    connector.set_verify(boring::ssl::SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x02h2\x08http/1.1")?;
    let ssl_cfg = connector.build().configure()?;

    let tls = tokio::time::timeout(timeout, tokio_boring::connect(ssl_cfg, sni, tcp))
        .await
        .map_err(|_| anyhow!("TLS timeout"))?
        .map_err(|e| anyhow!("TLS error: {e}"))?;

    let alpn = tls
        .ssl()
        .selected_alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "<none>".to_string());
    if alpn != "h2" {
        bail!("ALPN={alpn}");
    }
    Ok((start.elapsed(), alpn))
}

async fn probe_wg_0xc0(
    addr: SocketAddr,
    timeout: Duration,
    wg_creds: Option<([u8; 32], [u8; 32])>,
) -> Result<Duration> {
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await?;
    crate::platform::protect_socket(&sock);
    sock.connect(addr).await?;

    let (priv_key, peer_pub) = if let Some((priv_arr, pub_arr)) = wg_creds {
        (StaticSecret::from(priv_arr), PublicKey::from(pub_arr))
    } else {
        let mut secret_bytes = [0u8; 32];
        util::rand_bytes(&mut secret_bytes);
        let peer_bytes = util::b64_decode(WARP_WG_PEER_PUB)?;
        let peer_arr: [u8; 32] = peer_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid peer key len"))?;
        (StaticSecret::from(secret_bytes), PublicKey::from(peer_arr))
    };

    let mut tunn = Tunn::new(priv_key, peer_pub, None, None, 1, None);
    let mut buf = [0u8; 256];
    let boringtun::noise::TunnResult::WriteToNetwork(init_pkt) =
        tunn.format_handshake_initiation(&mut buf, false)
    else {
        bail!("failed to build WG handshake init");
    };
    let pkt = wireguard::build_warp_0xc0_handshake_init(init_pkt, [0u8; 4]);

    let start = Instant::now();
    sock.send(&pkt).await?;

    let mut rx = [0u8; 256];
    let n = tokio::time::timeout(timeout, sock.recv(&mut rx))
        .await
        .map_err(|_| anyhow!("UDP timeout"))??;
    if n < 64 {
        bail!("short WG reply ({n}B)");
    }
    let msg_type = rx[0] & 0x0F;
    if msg_type != 2 && msg_type != 3 {
        bail!("unexpected WG reply type 0x{:02x}", rx[0]);
    }
    Ok(start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_targets_respect_family_and_limit() {
        let mq_ports = [443, 8443, 8095];
        let h2_v4 = build_masque_scan_targets(false, 10, &mq_ports);
        assert_eq!(h2_v4.len(), 10);
        assert!(h2_v4.iter().all(|a| a.is_ipv4()));

        let h2_v6 = build_masque_scan_targets(true, 10, &mq_ports);
        assert_eq!(h2_v6.len(), 10);
        assert!(h2_v6.iter().all(|a| a.is_ipv6()));

        let wg_ports = [2408, 500, 1701, 4500, 3581];
        let wg_v4 = build_wg_scan_targets(false, 8, &wg_ports);
        assert_eq!(wg_v4.len(), 8);
        assert!(wg_v4.iter().all(|a| a.is_ipv4()));

        let wg_v6 = build_wg_scan_targets(true, 8, &wg_ports);
        assert_eq!(wg_v6.len(), 8);
        assert!(wg_v6.iter().all(|a| a.is_ipv6()));

        assert_eq!(merge_ports(&[443, 500], &[443, 8443, 500]), vec![443, 500, 8443]);

        let ip1: SocketAddr = "162.159.198.2:443".parse().unwrap();
        let ip2: SocketAddr = "162.159.198.3:8443".parse().unwrap();
        let expanded_mq = expand_endpoints_with_standard_ports(vec![ip1, ip2], false);
        assert_eq!(expanded_mq[0], ip1);
        assert_eq!(expanded_mq[1], ip2);
        assert_eq!(expanded_mq.len(), 2 * MASQUE_STANDARD_PORTS.len());

        let wg1: SocketAddr = "162.159.192.8:2408".parse().unwrap();
        let expanded_wg = expand_endpoints_with_standard_ports(vec![wg1], true);
        assert_eq!(expanded_wg[0], wg1);
        assert_eq!(expanded_wg.len(), WG_STANDARD_PORTS.len());
    }
}
