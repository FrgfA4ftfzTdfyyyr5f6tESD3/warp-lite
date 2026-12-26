use crate::config::Config;
use crate::error::Result;
use crate::{anyhow, bail, util};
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
const MAX_SCAN_CONCURRENCY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProto {
    H2,
    Wg,
    All,
}

#[derive(Debug, Clone)]
pub struct ScanArgs {
    pub proto: ScanProto,
    pub ipv6: bool,
    pub limit: usize,
    pub save: bool,
    pub timeout_ms: u64,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            proto: ScanProto::H2,
            ipv6: false,
            limit: 40,
            save: false,
            timeout_ms: 1500,
        }
    }
}

/// Scans Cloudflare Anycast endpoints for H2/TLS and/or WireGuard 0xC0 and optionally saves the fastest to `config.json`.
pub async fn run_scan(config_path: &str, args: ScanArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms.max(200));
    let existing_cfg = if Path::new(config_path).exists() {
        Config::load_from_file(config_path).ok()
    } else {
        None
    };

    let mut best_h2: Option<SocketAddr> = None;

    if matches!(args.proto, ScanProto::H2 | ScanProto::All) {
        let mut targets = Vec::new();
        if let Some(ref cfg) = existing_cfg {
            let ip_str = if args.ipv6 { &cfg.endpoint_v6 } else { &cfg.endpoint_v4 };
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                let ports = if cfg.endpoint_ports.is_empty() {
                    vec![443, 500, 1701, 4500, 4443, 8443, 8095]
                } else {
                    cfg.endpoint_ports.clone()
                };
                for p in ports {
                    targets.push(SocketAddr::new(ip, p));
                }
            }
        }
        for addr in build_masque_scan_targets(args.ipv6, args.limit) {
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
        targets.truncate(args.limit.max(7));

        println!(
            "[SCAN] Probing {} H2/TLS endpoints (ipv6={}, timeout={}ms) ...",
            targets.len(),
            args.ipv6,
            timeout.as_millis()
        );
        let results = scan_h2_targets(targets, timeout).await;
        if results.is_empty() {
            println!("[SCAN-H2] No working H2/TLS endpoints found.");
        } else {
            best_h2 = Some(results[0].0);
            println!("[SCAN-H2] Top working H2/TLS endpoints (sorted by RTT):");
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

    if matches!(args.proto, ScanProto::Wg | ScanProto::All) {
        let mut targets = Vec::new();
        if let Some(ref cfg) = existing_cfg {
            if let Some(ref wg) = cfg.wireguard {
                let ip_str = if args.ipv6 { &wg.endpoint_v6 } else { &wg.endpoint_v4 };
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let ports = if wg.endpoint_ports.is_empty() {
                        vec![2408, 500, 1701, 4500]
                    } else {
                        wg.endpoint_ports.clone()
                    };
                    for p in ports {
                        targets.push(SocketAddr::new(ip, p));
                    }
                }
            }
        }
        for addr in build_wg_scan_targets(args.ipv6, args.limit) {
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
        targets.truncate(args.limit.max(4));

        println!(
            "[SCAN] Probing {} WireGuard 0xC0 endpoints (ipv6={}, timeout={}ms) ...",
            targets.len(),
            args.ipv6,
            timeout.as_millis()
        );
        let results = scan_wg_targets(targets, timeout).await;
        if results.is_empty() {
            println!("[SCAN-WG] No working WireGuard 0xC0 endpoints found.");
        } else {
            println!("[SCAN-WG] Top working WireGuard 0xC0 endpoints (sorted by RTT):");
            for (addr, rtt) in results.iter().take(15) {
                println!(
                    "  OK | {:<32} | rtt={:.1}ms",
                    addr.to_string(),
                    rtt.as_secs_f64() * 1000.0
                );
            }
        }
    }

    if args.save {
        if let Some(best) = best_h2 {
            let mut cfg = Config::load_from_file(config_path)?;
            cfg.endpoint = Some(best.to_string());
            cfg.save(config_path)?;
            println!("[SCAN] Saved fastest H2 endpoint `{best}` into {config_path}.");
        } else {
            println!("[SCAN] --save skipped: no working H2 endpoint found to save.");
        }
    }

    Ok(())
}

/// Builds candidate MASQUE Anycast endpoints across Cloudflare's MASQUE CIDRs and ports.
pub(crate) fn build_masque_scan_targets(ipv6: bool, limit: usize) -> Vec<SocketAddr> {
    let ports = [443u16, 8443, 4443, 8095, 500, 1701, 4500];
    let mut out = Vec::new();
    if ipv6 {
        let mut ips = Vec::new();
        for last in 1u16..=24 {
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, last));
        }
        'outer6: for ip in ips {
            for p in ports {
                out.push(SocketAddr::new(IpAddr::V6(ip), p));
                if out.len() >= limit {
                    break 'outer6;
                }
            }
        }
    } else {
        let mut ips = Vec::new();
        for host in [1u8, 2, 3, 4, 5, 10, 20, 50, 100] {
            ips.push(Ipv4Addr::new(162, 159, 198, host));
            ips.push(Ipv4Addr::new(162, 159, 197, host));
        }
        'outer4: for ip in ips {
            for p in ports {
                out.push(SocketAddr::new(IpAddr::V4(ip), p));
                if out.len() >= limit {
                    break 'outer4;
                }
            }
        }
    }
    out
}

/// Builds candidate WireGuard Anycast endpoints across Cloudflare's WARP WG CIDRs and ports.
pub(crate) fn build_wg_scan_targets(ipv6: bool, limit: usize) -> Vec<SocketAddr> {
    let ports = [2408u16, 500, 1701, 4500];
    let mut out = Vec::new();
    if ipv6 {
        let mut ips = Vec::new();
        for host in 1u16..=16 {
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x00d0, 0, 0, 0, 0xa29f, 0xc000 + host));
            ips.push(Ipv6Addr::new(0x2606, 0x4700, 0x00d1, 0, 0, 0, 0xa29f, 0xc300 + host));
        }
        'outer6: for ip in ips {
            for p in ports {
                out.push(SocketAddr::new(IpAddr::V6(ip), p));
                if out.len() >= limit {
                    break 'outer6;
                }
            }
        }
    } else {
        let mut ips = Vec::new();
        for host in 1u8..=12 {
            ips.push(Ipv4Addr::new(162, 159, 192, host));
            ips.push(Ipv4Addr::new(162, 159, 193, host));
            ips.push(Ipv4Addr::new(162, 159, 195, host));
            ips.push(Ipv4Addr::new(188, 114, 96, host));
        }
        'outer4: for ip in ips {
            for p in ports {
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
) -> Vec<(SocketAddr, String, Duration)> {
    let sem = Arc::new(Semaphore::new(MAX_SCAN_CONCURRENCY));
    let mut handles = Vec::with_capacity(targets.len());
    for addr in targets {
        let permit = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok()?;
            let (rtt, alpn) = probe_h2_tls(addr, DEFAULT_SNI, timeout).await.ok()?;
            Some((addr, alpn, rtt))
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

async fn scan_wg_targets(targets: Vec<SocketAddr>, timeout: Duration) -> Vec<(SocketAddr, Duration)> {
    let sem = Arc::new(Semaphore::new(MAX_SCAN_CONCURRENCY));
    let mut handles = Vec::with_capacity(targets.len());
    for addr in targets {
        let permit = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok()?;
            let rtt = probe_wg_0xc0(addr, timeout).await.ok()?;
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

async fn probe_wg_0xc0(addr: SocketAddr, timeout: Duration) -> Result<Duration> {
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(addr).await?;

    let mut secret_bytes = [0u8; 32];
    util::rand_bytes(&mut secret_bytes);
    let priv_key = StaticSecret::from(secret_bytes);
    let peer_bytes = util::b64_decode(WARP_WG_PEER_PUB)?;
    let peer_arr: [u8; 32] = peer_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid peer key len"))?;
    let peer_pub = PublicKey::from(peer_arr);

    let mut tunn = Tunn::new(priv_key, peer_pub, None, None, 1, None);
    let mut buf = [0u8; 256];
    let boringtun::noise::TunnResult::WriteToNetwork(init_pkt) =
        tunn.format_handshake_initiation(&mut buf, false)
    else {
        bail!("failed to build WG handshake init");
    };
    let mut pkt = init_pkt.to_vec();
    pkt[0] = (pkt[0] & 0x3F) | 0xC0;

    let start = Instant::now();
    sock.send(&pkt).await?;

    let mut rx = [0u8; 256];
    let n = tokio::time::timeout(timeout, sock.recv(&mut rx))
        .await
        .map_err(|_| anyhow!("UDP timeout"))??;
    if n < 64 {
        bail!("short WG reply ({n}B)");
    }
    Ok(start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_targets_respect_family_and_limit() {
        let h2_v4 = build_masque_scan_targets(false, 10);
        assert_eq!(h2_v4.len(), 10);
        assert!(h2_v4.iter().all(|a| a.is_ipv4()));

        let h2_v6 = build_masque_scan_targets(true, 10);
        assert_eq!(h2_v6.len(), 10);
        assert!(h2_v6.iter().all(|a| a.is_ipv6()));

        let wg_v4 = build_wg_scan_targets(false, 8);
        assert_eq!(wg_v4.len(), 8);
        assert!(wg_v4.iter().all(|a| a.is_ipv4()));

        let wg_v6 = build_wg_scan_targets(true, 8);
        assert_eq!(wg_v6.len(), 8);
        assert!(wg_v6.iter().all(|a| a.is_ipv6()));
    }
}
