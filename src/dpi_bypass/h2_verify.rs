use crate::error::Result;
use crate::{anyhow, masque_h2, net_raw};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const VERIFY_PACKET_COUNT: u16 = 40;
const VERIFY_PACKET_INTERVAL: Duration = Duration::from_millis(25);
const VERIFY_SETTLE_WAIT: Duration = Duration::from_millis(2500);
const VERIFY_BATCH_SIZE: usize = 6;
const VERIFY_DST_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// Curated list of Cloudflare-backed SNIs for `--h2-verify` DPI evasion.
pub const CLOUDFLARE_VERIFY_SNIS: &[&str] = &[
    "speed.cloudflare.com",
    "www.cloudflare.com",
    "chatgpt.com",
    "discord.com",
    "medium.com",
    "canva.com",
    "shopify.com",
    "udemy.com",
    "www.speedtest.net",
    "cdnjs.cloudflare.com",
    "dash.cloudflare.com",
    "developers.cloudflare.com",
];

/// Holds an already-opened, burst-verified HTTP/2 `CONNECT-IP` tunnel.
pub struct VerifiedH2 {
    pub endpoint: SocketAddr,
    pub sni: String,
    pub tx_to_h2: mpsc::Sender<Vec<u8>>,
    pub rx_from_h2: mpsc::Receiver<Vec<u8>>,
    pub h2_task: JoinHandle<()>,
}

struct AbortGuard(Option<JoinHandle<()>>);
impl Drop for AbortGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// Builds a deduplicated SNI list starting with `preferred_sni` followed by `CLOUDFLARE_VERIFY_SNIS`.
pub fn build_sni_candidates(preferred_sni: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(CLOUDFLARE_VERIFY_SNIS.len() + 1);
    let trimmed = preferred_sni.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    for &sni in CLOUDFLARE_VERIFY_SNIS {
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(sni)) {
            out.push(sni.to_string());
        }
    }
    out
}

/// Connects and verifies an H2 tunnel using parallel batches of `(IP:port, SNI)` pairs.
#[allow(clippy::too_many_arguments)]
pub async fn connect_verified_h2(
    candidates: &[SocketAddr],
    preferred_sni: &str,
    connect_uri: &str,
    src_v4: Ipv4Addr,
    client_cert_der: &[u8],
    client_key_der: &[u8],
    pq_enabled: bool,
) -> Result<VerifiedH2> {
    connect_verified_h2_excluding(
        candidates,
        preferred_sni,
        connect_uri,
        src_v4,
        client_cert_der,
        client_key_der,
        pq_enabled,
        &[],
    )
    .await
}

/// Parallel batch H2 verification excluding previously failed `(endpoint, sni)` pairs.
#[allow(clippy::too_many_arguments)]
pub async fn connect_verified_h2_excluding(
    candidates: &[SocketAddr],
    preferred_sni: &str,
    connect_uri: &str,
    src_v4: Ipv4Addr,
    client_cert_der: &[u8],
    client_key_der: &[u8],
    pq_enabled: bool,
    excluded: &[(SocketAddr, String)],
) -> Result<VerifiedH2> {
    let sni_list = build_sni_candidates(preferred_sni);
    let ep_pool: Vec<SocketAddr> = candidates.iter().copied().take(8).collect();
    if ep_pool.is_empty() {
        return Err(anyhow!("no H2 candidates available for --h2-verify"));
    }

    // Build diverse (endpoint, sni) pairs so each parallel batch tests different IPs and SNIs.
    let mut pairs: Vec<(SocketAddr, String)> = Vec::new();
    let max_rounds = ep_pool.len().max(sni_list.len());
    for r in 0..max_rounds {
        for (i, &ep) in ep_pool.iter().enumerate() {
            let sni = &sni_list[(i + r) % sni_list.len()];
            let is_excl = excluded
                .iter()
                .any(|(e, s)| *e == ep && s.eq_ignore_ascii_case(sni));
            if !is_excl && !pairs.iter().any(|(e, s)| *e == ep && s == sni) {
                pairs.push((ep, sni.clone()));
            }
        }
    }
    if pairs.is_empty() {
        return Err(anyhow!("all (endpoint, SNI) pairs exhausted for --h2-verify"));
    }

    let mut last_err = None;
    for batch in pairs.chunks(VERIFY_BATCH_SIZE) {
        println!(
            "[H2-VERIFY] Parallel probing {} (IP, SNI) pairs with {VERIFY_PACKET_COUNT} x ~1.1KB UDP burst (~3.5s) ...",
            batch.len()
        );
        let mut join_set = tokio::task::JoinSet::new();
        for (cand, sni) in batch {
            let cand = *cand;
            let sni = sni.clone();
            let uri = connect_uri.to_string();
            let cert = client_cert_der.to_vec();
            let key = client_key_der.to_vec();
            join_set.spawn(async move {
                let res =
                    probe_single_h2(cand, &sni, &uri, src_v4, &cert, &key, pq_enabled).await;
                (cand, sni, res)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_, _, Ok(verified))) => {
                    join_set.abort_all();
                    return Ok(verified);
                }
                Ok((cand, sni, Err(err))) => {
                    eprintln!("[H2-VERIFY] {cand} (SNI: {sni}) failed ({err:#})");
                    last_err = Some(err);
                }
                Err(_) => {}
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("all parallel H2-VERIFY batches failed")))
}

async fn probe_single_h2(
    cand: SocketAddr,
    sni: &str,
    connect_uri: &str,
    src_v4: Ipv4Addr,
    client_cert_der: &[u8],
    client_key_der: &[u8],
    pq_enabled: bool,
) -> Result<VerifiedH2> {
    let tunnel = masque_h2::connect_h2_once(
        cand,
        sni,
        connect_uri,
        client_cert_der,
        client_key_der,
        pq_enabled,
    )
    .await?;

    let (tx_to_h2, rx_from_app) = mpsc::channel::<Vec<u8>>(1024);
    let (tx_to_app, mut rx_from_h2) = mpsc::channel::<Vec<u8>>(1024);
    let h2_task = tokio::spawn(async move {
        if let Err(err) = masque_h2::run_h2_io(tunnel, rx_from_app, tx_to_app).await {
            eprintln!("[H2-VERIFY] tunnel exited during verify: {err}");
        }
    });
    let mut guard = AbortGuard(Some(h2_task));
    let task_ref = guard.0.as_ref().expect("h2_task guard");

    let rx_seen = run_burst_survival_check(&tx_to_h2, &mut rx_from_h2, task_ref, src_v4).await?;
    println!(
        "[H2-VERIFY] Verified stable H2 path on {cand} (SNI: {sni}) after {VERIFY_PACKET_COUNT} burst packets (rx_replies={rx_seen})!"
    );
    Ok(VerifiedH2 {
        endpoint: cand,
        sni: sni.to_string(),
        tx_to_h2,
        rx_from_h2,
        h2_task: guard.0.take().expect("h2_task take"),
    })
}

async fn run_burst_survival_check(
    tx_to_h2: &mpsc::Sender<Vec<u8>>,
    rx_from_h2: &mut mpsc::Receiver<Vec<u8>>,
    h2_task: &JoinHandle<()>,
    src_v4: Ipv4Addr,
) -> Result<usize> {
    let large_payload = vec![0x61u8; 1150];
    let dst_udp = SocketAddr::new(IpAddr::V4(VERIFY_DST_V4), 53);
    let mut rx_count = 0usize;

    for seq in 1..=VERIFY_PACKET_COUNT {
        if h2_task.is_finished() {
            return Err(anyhow!("H2 task terminated before packet {seq}"));
        }
        let src_udp = SocketAddr::new(IpAddr::V4(src_v4), 54000u16.wrapping_add(seq));
        let payload = &large_payload[..1060 + ((usize::from(seq) * 17) % 80)];
        let pkt = net_raw::build_udp_packet(src_udp, dst_udp, payload)?;
        if tx_to_h2.send(pkt).await.is_err() {
            return Err(anyhow!("H2 TX channel closed at packet {seq}"));
        }
        tokio::time::sleep(VERIFY_PACKET_INTERVAL).await;
        loop {
            match rx_from_h2.try_recv() {
                Ok(_) => rx_count += 1,
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(anyhow!("H2 RX channel disconnected at packet {seq}"));
                }
            }
        }
    }

    tokio::time::sleep(VERIFY_SETTLE_WAIT).await;
    loop {
        match rx_from_h2.try_recv() {
            Ok(_) => rx_count += 1,
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                return Err(anyhow!("H2 RX channel disconnected during settle"));
            }
        }
    }
    if h2_task.is_finished() {
        return Err(anyhow!("H2 task terminated during settle"));
    }
    Ok(rx_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_sni_candidates_prepends_preferred_without_dups() {
        let list = build_sni_candidates("chatgpt.com");
        assert_eq!(list[0], "chatgpt.com");
        assert_eq!(
            list.iter().filter(|s| s.eq_ignore_ascii_case("chatgpt.com")).count(),
            1
        );
        assert!(list.len() == CLOUDFLARE_VERIFY_SNIS.len());
    }
}
