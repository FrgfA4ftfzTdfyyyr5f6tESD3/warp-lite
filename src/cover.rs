use crate::error::{Context, Result};
use crate::{anyhow, bail};
use std::path::Path;
use std::time::Duration;
use tokio::net::UdpSocket;

const DEFAULT_HEX_DELTA_MS: u64 = 30;
const DEFAULT_BIN_DELTA_MS: u64 = 25;
const HANDSHAKE_RELEASE_GAP_MS: u64 = 30;
const MIN_TOTAL_PREWARM_MS: u64 = 3800;
const QUIC_V1: u32 = 0x0000_0001;
// RFC 9000 Section 15 GREASE version (0x?a?a?a?a): guaranteed unsupported by all servers,
// forcing Cloudflare to reply with Version Negotiation (listing supported versions e.g. v1/v2).
const QUIC_VN_PROBE_VER: u32 = 0x1a2a_3a4a;
const QUIC_VN_PROBE_COUNT: usize = 4;
const QUIC_VN_GAP_MS: u64 = 120;
const QUIC_VN_WAIT_MS: u64 = 500;

/// A single pre-recorded cover packet with its inter-packet delay.
#[derive(Debug, Clone)]
pub struct CoverPacket {
    pub data: Vec<u8>,
    pub delta: Duration,
}

/// Loaded Protocol 19 (Custom Hex / Binary Replay) sequence for Pre-Warm `LEAD-IN`.
#[derive(Debug, Clone)]
pub struct CoverReplay {
    pub packets: Vec<CoverPacket>,
}

impl CoverReplay {
    /// Loads and parses a `.hex` (`delta_t<TAB>hex` or raw hex lines) or `.bin` replay file.
    pub fn load(path: &Path) -> Result<Self> {
        let raw_bytes = std::fs::read(path)
            .with_context(|| format!("failed to read cover replay file: {}", path.display()))?;
        if raw_bytes.is_empty() {
            bail!("cover replay file is empty: {}", path.display());
        }

        let is_bin = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("bin"));

        let mut packets = if is_bin {
            parse_bin_packets(&raw_bytes)
        } else {
            let text = String::from_utf8_lossy(&raw_bytes);
            let hex_pkts = parse_hex_packets(&text);
            if hex_pkts.is_empty() {
                parse_bin_packets(&raw_bytes)
            } else {
                hex_pkts
            }
        };

        if packets.is_empty() {
            bail!(
                "no valid packets found in cover replay file: {}",
                path.display()
            );
        }

        normalize_prewarm_pacing(&mut packets);
        let total_ms: u128 = packets.iter().skip(1).map(|p| p.delta.as_millis()).sum();
        println!(
            "[COVER-19] Loaded {} pre-warm packets from '{}' (total_pace={}ms)",
            packets.len(),
            path.display(),
            total_ms
        );
        Ok(Self { packets })
    }
}

/// Sends all `LEAD-IN` pre-warm packets on the exact bound/connected `UdpSocket`, preserving 4-tuple & timing.
pub async fn send_lead_in(udp: &UdpSocket, replay: &CoverReplay, label: &str) -> Result<()> {
    let total = replay.packets.len();
    for (idx, pkt) in replay.packets.iter().enumerate() {
        if idx > 0 && !pkt.delta.is_zero() {
            tokio::time::sleep(pkt.delta).await;
        }
        udp.send(&pkt.data)
            .await
            .map_err(|err| anyhow!("[{label}][COVER-19] pre-warm packet {}/{} failed: {err}", idx + 1, total))?;
    }
    tokio::time::sleep(Duration::from_millis(HANDSHAKE_RELEASE_GAP_MS)).await;
    println!(
        "[{label}][COVER-19] Pre-warmed UDP path with {total} packets (+{HANDSHAKE_RELEASE_GAP_MS}ms gap); releasing real traffic."
    );
    Ok(())
}

/// Sends `QUIC_VN_PROBE_COUNT` (4) 1200-byte QUIC GREASE (`0x1a2a3a4a`) Initial probes on the active
/// UDP socket and waits for the server's Version Negotiation replies (`0x00000001`) to establish
/// bidirectional QUIC state before launching the real QUIC v1 handshake (H3 modes only).
pub async fn send_quic_v2_probe(udp: &UdpSocket, label: &str) {
    let mut recv_buf = [0u8; 2048];
    let mut vn_replies = 0usize;

    for idx in 1..=QUIC_VN_PROBE_COUNT {
        let (_dcid, scid, pkt) = build_quic_v2_initial_probe();
        if let Err(err) = udp.send(&pkt).await {
            eprintln!("[{label}][COVER-19][QUIC-VN] probe {idx}/{QUIC_VN_PROBE_COUNT} send failed: {err}");
            return;
        }
        println!(
            "[{label}][COVER-19][QUIC-VN] Sent probe {idx}/{QUIC_VN_PROBE_COUNT} (1200B, ver=0x{QUIC_VN_PROBE_VER:08x}); awaiting Version Negotiation ..."
        );

        match tokio::time::timeout(Duration::from_millis(QUIC_VN_WAIT_MS), udp.recv(&mut recv_buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if let Some(versions) = parse_quic_version_negotiation(&recv_buf[..n], &scid) {
                    vn_replies += 1;
                    let supports_v1 = versions.contains(&QUIC_V1);
                    let hex_vers: Vec<String> = versions.iter().map(|v| format!("0x{v:08x}")).collect();
                    println!(
                        "[{label}][COVER-19][QUIC-VN] Reply {idx}/{QUIC_VN_PROBE_COUNT}: Version Negotiation ({n}B, versions={}, supports_v1={supports_v1})",
                        hex_vers.join(",")
                    );
                } else {
                    println!(
                        "[{label}][COVER-19][QUIC-VN] Reply {idx}/{QUIC_VN_PROBE_COUNT}: {n}B QUIC response on 4-tuple."
                    );
                }
            }
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
                println!(
                    "[{label}][COVER-19][QUIC-VN] Probe {idx}/{QUIC_VN_PROBE_COUNT}: no VN reply within {QUIC_VN_WAIT_MS}ms."
                );
            }
        }

        if idx < QUIC_VN_PROBE_COUNT {
            tokio::time::sleep(Duration::from_millis(QUIC_VN_GAP_MS)).await;
        }
    }

    println!(
        "[{label}][COVER-19][QUIC-VN] Completed {QUIC_VN_PROBE_COUNT} probes ({vn_replies} VN replies); starting QUIC v1."
    );
}

/// Builds a 1200-byte RFC 9000 GREASE (`0x1a2a3a4a`) Initial packet with random DCID/SCID.
pub(crate) fn build_quic_v2_initial_probe() -> ([u8; 8], [u8; 8], Vec<u8>) {
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    crate::util::rand_bytes(&mut dcid);
    crate::util::rand_bytes(&mut scid);

    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0; // Long header (0x80) | Fixed bit (0x40) | Initial
    pkt[1..5].copy_from_slice(&QUIC_VN_PROBE_VER.to_be_bytes());
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    pkt[23] = 0; // Token length = 0
    let rem_len = (1200 - 26) as u16;
    pkt[24..26].copy_from_slice(&(0x4000 | rem_len).to_be_bytes());
    crate::util::rand_bytes(&mut pkt[26..]);
    (dcid, scid, pkt)
}

/// Parses a QUIC Version Negotiation packet (`version == 0`) matching `expected_scid` as its DCID.
pub(crate) fn parse_quic_version_negotiation(pkt: &[u8], expected_scid: &[u8]) -> Option<Vec<u32>> {
    if pkt.len() < 7 || (pkt[0] & 0x80) == 0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if version != 0 {
        return None;
    }
    let dcid_len = pkt[5] as usize;
    let scid_len_idx = 6usize.checked_add(dcid_len)?;
    let dcid = pkt.get(6..scid_len_idx)?;
    if dcid != expected_scid {
        return None;
    }
    let scid_len = *pkt.get(scid_len_idx)? as usize;
    let vers_start = scid_len_idx + 1 + scid_len;
    let vers_bytes = pkt.get(vers_start..)?;
    if vers_bytes.is_empty() || vers_bytes.len() % 4 != 0 {
        return None;
    }
    Some(
        vers_bytes
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    )
}

fn parse_hex_packets(content: &str) -> Vec<CoverPacket> {
    let mut packets = Vec::new();
    let mut has_any_ts = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with("--")
        {
            continue;
        }

        let mut parts = line.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or("");
        let rest = parts.next().map(str::trim).unwrap_or("");

        let (delta, hex_part) = if !rest.is_empty() {
            if let Ok(secs) = first.parse::<f64>() {
                if secs.is_finite() && secs >= 0.0 {
                    has_any_ts = true;
                    (Duration::from_secs_f64(secs), rest)
                } else {
                    (Duration::ZERO, line)
                }
            } else {
                (Duration::ZERO, line)
            }
        } else {
            (Duration::ZERO, line)
        };

        let clean_hex: String = hex_part
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
            .collect();
        if clean_hex.is_empty() {
            continue;
        }
        if let Some(data) = decode_hex(&clean_hex) {
            if !data.is_empty() {
                packets.push(CoverPacket { data, delta });
            }
        }
    }

    if !has_any_ts {
        for (i, pkt) in packets.iter_mut().enumerate() {
            pkt.delta = if i == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(DEFAULT_HEX_DELTA_MS)
            };
        }
    } else if let Some(first) = packets.first_mut() {
        first.delta = Duration::ZERO;
    }

    packets
}

fn parse_bin_packets(content: &[u8]) -> Vec<CoverPacket> {
    if content.len() > 4 {
        let mut pos = 0usize;
        let mut multi = Vec::new();
        let mut valid = true;
        while pos < content.len() {
            if pos + 2 > content.len() {
                valid = false;
                break;
            }
            let plen = u16::from_be_bytes([content[pos], content[pos + 1]]) as usize;
            if plen == 0 || plen > 1500 || pos + 2 + plen > content.len() {
                valid = false;
                break;
            }
            let delta = if multi.is_empty() {
                Duration::ZERO
            } else {
                Duration::from_millis(DEFAULT_BIN_DELTA_MS)
            };
            multi.push(CoverPacket {
                data: content[pos + 2..pos + 2 + plen].to_vec(),
                delta,
            });
            pos += 2 + plen;
        }
        if valid && !multi.is_empty() && pos == content.len() {
            return multi;
        }
    }

    vec![CoverPacket {
        data: content.to_vec(),
        delta: Duration::ZERO,
    }]
}

/// Ensures multi-packet pre-warm sequences span at least `MIN_TOTAL_PREWARM_MS` while preserving relative ratios.
fn normalize_prewarm_pacing(packets: &mut [CoverPacket]) {
    if packets.len() <= 1 {
        return;
    }
    let total_secs: f64 = packets.iter().skip(1).map(|p| p.delta.as_secs_f64()).sum();
    let min_secs = (MIN_TOTAL_PREWARM_MS as f64) / 1000.0;
    if total_secs >= min_secs {
        return;
    }
    if total_secs <= 0.0 {
        let step = Duration::from_millis(MIN_TOTAL_PREWARM_MS / (packets.len() as u64 - 1));
        for pkt in packets.iter_mut().skip(1) {
            pkt.delta = step;
        }
        return;
    }
    let scale = min_secs / total_secs;
    for pkt in packets.iter_mut().skip(1) {
        pkt.delta = Duration::from_secs_f64(pkt.delta.as_secs_f64() * scale);
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_udp_prewarm_simulation() {
        let content = "\
# comment line
0.005\tdeadbeef
0.005\tcafebabe0102
";
        let packets = parse_hex_packets(content);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(packets[1].data, vec![0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02]);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();

        let replay = CoverReplay { packets };
        send_lead_in(&client, &replay, "TEST").await.unwrap();

        let mut buf = [0u8; 64];
        let (n1, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], &[0xde, 0xad, 0xbe, 0xef]);
        let (n2, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], &[0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02]);
    }

    #[tokio::test]
    async fn local_quic_v2_probe_triggers_quiche_version_negotiation() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(srv_addr).await.unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            for _ in 0..QUIC_VN_PROBE_COUNT {
                let (n, from) = srv.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, 1200);
                let hdr = quiche::Header::from_slice(&mut buf[..n], quiche::MAX_CONN_ID_LEN).unwrap();
                assert_eq!(hdr.version, QUIC_VN_PROBE_VER);
                assert!(!quiche::version_is_supported(hdr.version));
                let vn_len = quiche::negotiate_version(&hdr.scid, &hdr.dcid, &mut out).unwrap();
                srv.send_to(&out[..vn_len], from).await.unwrap();
            }
        });

        send_quic_v2_probe(&cli, "TEST-H3").await;
        srv_task.await.unwrap();

        assert!(parse_quic_version_negotiation(&[], &[1; 8]).is_none());
        assert!(parse_quic_version_negotiation(&[0xC0, 0, 0, 0, 1, 0, 0], &[]).is_none());
    }
}
