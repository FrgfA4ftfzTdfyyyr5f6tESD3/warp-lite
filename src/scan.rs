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
use tokio::net::{TcpStream, UdpSocket};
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

    store.save(store_path)?;
    println!(
        "[SCAN] Saved results to '{SCAN_ENDPOINTS_PATH}' (limit={}, h2={}, wireguard={}).",
        store.limit,
        store.h2.len(),
        store.wireguard.len()
    );

    Ok(())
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
        masque_h2::connect_h2(
            addr,
            sni,
            CONNECT_AUTHORITY,
            &tls_material.cert_der,
            &tls_material.key_der,
            &[],
            true,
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
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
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
    }
}
