use crate::error::{Context, Result};
use crate::{anyhow, bail};
use std::path::Path;
use std::time::Duration;
use tokio::net::UdpSocket;

const DEFAULT_HEX_DELTA_MS: u64 = 30;
const DEFAULT_BIN_DELTA_MS: u64 = 25;
const HANDSHAKE_RELEASE_GAP_MS: u64 = 30;
const QUIC_V1: u32 = 0x0000_0001;
// RFC 9000 Section 15 GREASE version (0x?a?a?a?a): guaranteed unsupported by all servers,
// forcing Cloudflare to reply with Version Negotiation (listing supported versions e.g. v1/v2).
const QUIC_VN_PROBE_VER: u32 = 0x1a2a_3a4a;
const QUIC_VN_PROBE_COUNT: usize = 4;
const QUIC_VN_GAP_MS: u64 = 120;
const QUIC_VN_WAIT_MS: u64 = 500;

/// A single pre-recorded cover packet with its exact recorded inter-packet delay.
#[derive(Debug, Clone)]
pub struct CoverPacket {
    pub data: Vec<u8>,
    pub delta: Duration,
}

/// Optional settings parsed from `key = value` or `# key = value` lines in a cover file.
#[derive(Debug, Clone)]
pub struct CoverOptions {
    pub repeat: usize,
    pub quic_probes: usize,
    /// `0..=0` = send all packets; `N..=N` = fixed sample; `min..=max` = random count per run.
    pub sample_min: usize,
    pub sample_max: usize,
}

impl Default for CoverOptions {
    fn default() -> Self {
        Self {
            repeat: 1,
            quic_probes: 0,
            sample_min: 0,
            sample_max: 0,
        }
    }
}

/// Loaded Protocol 19 (Custom Hex / Binary Replay) sequence for Pre-Warm `LEAD-IN`.
#[derive(Debug, Clone)]
pub struct CoverReplay {
    pub packets: Vec<CoverPacket>,
    pub options: CoverOptions,
}

impl CoverReplay {
    /// Loads and parses a `.hex` (`delta_t<TAB>hex` or any standard hex format) or `.bin` replay file.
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

        let (packets, options) = if is_bin {
            (parse_bin_packets(&raw_bytes), CoverOptions::default())
        } else {
            let text = decode_cover_text(&raw_bytes);
            let (hex_pkts, opts) = parse_hex_packets(&text);
            if hex_pkts.is_empty() {
                (parse_bin_packets(&raw_bytes), CoverOptions::default())
            } else {
                (hex_pkts, opts)
            }
        };

        if packets.is_empty() {
            bail!(
                "no valid packets found in cover replay file: {}",
                path.display()
            );
        }

        let total_ms: u128 = packets.iter().skip(1).map(|p| p.delta.as_millis()).sum();
        let sample_desc = if options.sample_min == options.sample_max {
            format!("{}", options.sample_min)
        } else {
            format!("{}-{}", options.sample_min, options.sample_max)
        };
        println!(
            "[COVER-19] Loaded {} pre-warm packets from '{}' (total_pace={}ms, repeat={}, sample={}, quic_probes={})",
            packets.len(),
            path.display(),
            total_ms,
            options.repeat,
            sample_desc,
            options.quic_probes
        );
        Ok(Self { packets, options })
    }
}

fn select_packets_for_run(
    packets: &[CoverPacket],
    sample_min: usize,
    sample_max: usize,
) -> Vec<CoverPacket> {
    if sample_max == 0 {
        return packets.to_vec();
    }
    let lo = sample_min.min(sample_max);
    let hi = sample_max.max(sample_min);
    let count = crate::util::rand_range_usize(lo, hi);
    if count == 0 || count >= packets.len() {
        return packets.to_vec();
    }
    let mut indices: Vec<usize> = (0..packets.len()).collect();
    for i in 0..count {
        let j = crate::util::rand_range_usize(i, indices.len() - 1);
        indices.swap(i, j);
    }
    indices.truncate(count);
    indices.sort_unstable();
    indices.into_iter().map(|i| packets[i].clone()).collect()
}

/// Sends `LEAD-IN` pre-warm packets on the exact bound/connected `UdpSocket`, preserving 4-tuple & exact timing.
pub async fn send_lead_in(udp: &UdpSocket, replay: &CoverReplay, label: &str) -> Result<()> {
    let chosen = select_packets_for_run(
        &replay.packets,
        replay.options.sample_min,
        replay.options.sample_max,
    );
    let total = chosen.len();
    let repeat = replay.options.repeat.max(1);
    let run_ms: u128 = chosen.iter().skip(1).map(|p| p.delta.as_millis()).sum();
    println!(
        "[{label}][COVER-19] Sending {total} pre-warm packets (repeat={repeat}, ~{}ms) ...",
        run_ms.saturating_mul(repeat as u128)
    );
    for round in 0..repeat {
        for (idx, pkt) in chosen.iter().enumerate() {
            if (round > 0 || idx > 0) && !pkt.delta.is_zero() {
                tokio::time::sleep(pkt.delta).await;
            }
            if let Err(err) = udp.send(&pkt.data).await {
                if err.kind() == std::io::ErrorKind::ConnectionRefused {
                    continue;
                }
                return Err(anyhow!(
                    "[{label}][COVER-19] pre-warm packet {}/{} failed: {err}",
                    idx + 1,
                    total
                ));
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(HANDSHAKE_RELEASE_GAP_MS)).await;
    println!(
        "[{label}][COVER-19] Pre-warmed UDP path with {} packets (+{HANDSHAKE_RELEASE_GAP_MS}ms gap); releasing real traffic.",
        total * repeat
    );
    Ok(())
}

/// Sends `QUIC_VN_PROBE_COUNT` (4) 1200-byte QUIC GREASE (`0x1a2a3a4a`) Initial probes.
#[allow(dead_code)]
pub async fn send_quic_v2_probe(udp: &UdpSocket, label: &str) {
    send_quic_v2_probe_with_count(udp, label, QUIC_VN_PROBE_COUNT).await;
}

/// Sends `count` 1200-byte QUIC GREASE (`0x1a2a3a4a`) Initial probes (0 disables probes).
pub async fn send_quic_v2_probe_with_count(udp: &UdpSocket, label: &str, count: usize) {
    if count == 0 {
        println!("[{label}][COVER-19][QUIC-VN] Disabled (quic_probes=0); starting QUIC v1.");
        return;
    }

    let mut recv_buf = [0u8; 2048];
    let mut vn_replies = 0usize;

    for idx in 1..=count {
        let (_dcid, scid, pkt) = build_quic_v2_initial_probe();
        if let Err(err) = udp.send(&pkt).await {
            eprintln!("[{label}][COVER-19][QUIC-VN] probe {idx}/{count} send failed: {err}");
            return;
        }
        println!(
            "[{label}][COVER-19][QUIC-VN] Sent probe {idx}/{count} (1200B, ver=0x{QUIC_VN_PROBE_VER:08x}); awaiting Version Negotiation ..."
        );

        match tokio::time::timeout(Duration::from_millis(QUIC_VN_WAIT_MS), udp.recv(&mut recv_buf))
            .await
        {
            Ok(Ok(n)) if n > 0 => {
                if let Some(versions) = parse_quic_version_negotiation(&recv_buf[..n], &scid) {
                    vn_replies += 1;
                    let supports_v1 = versions.contains(&QUIC_V1);
                    let hex_vers: Vec<String> =
                        versions.iter().map(|v| format!("0x{v:08x}")).collect();
                    println!(
                        "[{label}][COVER-19][QUIC-VN] Reply {idx}/{count}: Version Negotiation ({n}B, versions={}, supports_v1={supports_v1})",
                        hex_vers.join(",")
                    );
                } else {
                    println!(
                        "[{label}][COVER-19][QUIC-VN] Reply {idx}/{count}: {n}B QUIC response on 4-tuple."
                    );
                }
            }
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
                println!(
                    "[{label}][COVER-19][QUIC-VN] Probe {idx}/{count}: no VN reply within {QUIC_VN_WAIT_MS}ms."
                );
            }
        }

        if idx < count {
            tokio::time::sleep(Duration::from_millis(QUIC_VN_GAP_MS)).await;
        }
    }

    println!(
        "[{label}][COVER-19][QUIC-VN] Completed {count} probes ({vn_replies} VN replies); starting QUIC v1."
    );
}

/// Builds a 1200-byte RFC 9000 GREASE (`0x1a2a3a4a`) Initial packet with random DCID/SCID.
pub(crate) fn build_quic_v2_initial_probe() -> ([u8; 8], [u8; 8], Vec<u8>) {
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    crate::util::rand_bytes(&mut dcid);
    crate::util::rand_bytes(&mut scid);

    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0;
    pkt[1..5].copy_from_slice(&QUIC_VN_PROBE_VER.to_be_bytes());
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    pkt[23] = 0;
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

fn parse_hex_packets(content: &str) -> (Vec<CoverPacket>, CoverOptions) {
    let mut packets = Vec::new();
    let mut options = CoverOptions::default();
    let mut has_any_ts = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment_body) = trimmed
            .strip_prefix('#')
            .or_else(|| trimmed.strip_prefix("//"))
            .or_else(|| trimmed.strip_prefix(';'))
        {
            parse_cover_option(comment_body.trim(), &mut options);
            continue;
        }
        if trimmed.starts_with("--") {
            continue;
        }
        if parse_cover_option(trimmed, &mut options) {
            continue;
        }

        let line = trimmed
            .split(" #")
            .next()
            .unwrap_or(trimmed)
            .split(" //")
            .next()
            .unwrap_or(trimmed)
            .trim();

        let mut parts = line.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or("");
        let rest = parts.next().map(str::trim).unwrap_or("");

        let (delta, hex_part) = if !rest.is_empty() {
            if let Some(d) = parse_single_duration(first) {
                has_any_ts = true;
                (d, rest)
            } else {
                (Duration::ZERO, line)
            }
        } else {
            (Duration::ZERO, line)
        };

        if let Some(data) = decode_flexible_hex(hex_part) {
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

    (packets, options)
}

fn parse_cover_option(line: &str, options: &mut CoverOptions) -> bool {
    let sep = if line.contains('=') {
        '='
    } else if line.contains(':') {
        ':'
    } else {
        return false;
    };
    let Some((k, v)) = line.split_once(sep) else {
        return false;
    };
    let key = k.trim().to_ascii_lowercase().replace('-', "_");
    let val = v.trim();
    match key.as_str() {
        "repeat" => {
            if let Ok(r) = val.parse::<usize>() {
                options.repeat = r.clamp(1, 50);
                return true;
            }
        }
        "quic_probes" => {
            if let Ok(q) = val.parse::<usize>() {
                options.quic_probes = q.min(16);
                return true;
            }
        }
        "sample" | "max_packets" | "send_count" => {
            if let Some((lo, hi)) = parse_sample_range(val) {
                options.sample_min = lo;
                options.sample_max = hi;
                return true;
            }
        }
        _ => {}
    }
    false
}

fn parse_sample_range(raw: &str) -> Option<(usize, usize)> {
    let s = raw.trim();
    for sep in ["..=", "..", "-"] {
        if let Some((a, b)) = s.split_once(sep) {
            let lo: usize = a.trim().parse().ok()?;
            let hi: usize = b.trim().parse().ok()?;
            return Some((lo.min(hi), lo.max(hi)));
        }
    }
    let n: usize = s.parse().ok()?;
    Some((n, n))
}

fn parse_single_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(ms_str) = s.strip_suffix("ms") {
        let ms: f64 = ms_str.trim().parse().ok()?;
        if ms.is_finite() && ms >= 0.0 {
            return Some(Duration::from_secs_f64(ms / 1000.0));
        }
        return None;
    }
    let s_str = s.strip_suffix('s').unwrap_or(&s);
    let secs: f64 = s_str.trim().parse().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(Duration::from_secs_f64(secs))
    } else {
        None
    }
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

/// Decodes UTF-8 (with optional BOM) or UTF-16 LE/BE (e.g. from Windows PowerShell `>`).
fn decode_cover_text(raw: &[u8]) -> String {
    if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    String::from_utf8_lossy(trimmed).into_owned()
}

/// Decodes hex with spaces, `:`, `-`, `,`, `;`, and `0x` prefixes.
fn decode_flexible_hex(raw: &str) -> Option<Vec<u8>> {
    let mut cleaned = String::with_capacity(raw.len());
    for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = token
            .trim()
            .strip_prefix("0x")
            .or_else(|| token.trim().strip_prefix("0X"))
            .unwrap_or(token.trim());
        for ch in t.chars() {
            if ch != ':' && ch != '-' {
                cleaned.push(ch);
            }
        }
    }

    let bytes = cleaned.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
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
        let (packets, options) = parse_hex_packets(content);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(packets[1].data, vec![0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02]);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();

        let replay = CoverReplay { packets, options };
        send_lead_in(&client, &replay, "TEST").await.unwrap();

        let mut buf = [0u8; 64];
        let (n1, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], &[0xde, 0xad, 0xbe, 0xef]);
        let (n2, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], &[0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02]);
    }

    #[test]
    fn parses_flexible_hex_and_preserves_recorded_timestamps() {
        let sample = "\
# repeat = 2
# quic_probes = 0
0.005013100\t00010064
5ms\t0xde, 0xad, 0xbe, 0xef # inline comment
0.002\tca:fe:ba:be
";
        let (pkts, opts) = parse_hex_packets(sample);
        assert_eq!(opts.repeat, 2);
        assert_eq!(opts.quic_probes, 0);
        assert_eq!(pkts.len(), 3);
        assert_eq!(pkts[1].data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(pkts[1].delta, Duration::from_millis(5));
        assert_eq!(pkts[2].delta, Duration::from_millis(2));
    }

    #[test]
    fn decodes_powershell_utf16le_cover_text() {
        let sample = "\tdeadbeef\r\n0.067540000\tcafebabe\r\n";
        let mut utf16 = vec![0xFFu8, 0xFE];
        for u in sample.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_cover_text(&utf16);
        let (pkts, _) = parse_hex_packets(&decoded);
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0].data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(pkts[1].data, vec![0xca, 0xfe, 0xba, 0xbe]);
    }

    #[test]
    fn sample_option_picks_subset_in_chronological_order() {
        let content = "\
# sample = 3
0.01\t01
0.02\t02
0.03\t03
0.04\t04
0.05\t05
0.06\t06
0.07\t07
0.08\t08
";
        let (pkts, opts) = parse_hex_packets(content);
        assert_eq!((opts.sample_min, opts.sample_max), (3, 3));
        let chosen = select_packets_for_run(&pkts, opts.sample_min, opts.sample_max);
        assert_eq!(chosen.len(), 3);
        // Selected payloads must be strictly increasing (chronological order preserved).
        assert!(chosen[0].data[0] < chosen[1].data[0]);
        assert!(chosen[1].data[0] < chosen[2].data[0]);
    }

    #[test]
    fn sample_range_picks_count_within_bounds() {
        let content = "\
sample = 4-6
0.01\t01
0.02\t02
0.03\t03
0.04\t04
0.05\t05
0.06\t06
0.07\t07
0.08\t08
";
        let (pkts, opts) = parse_hex_packets(content);
        assert_eq!((opts.sample_min, opts.sample_max), (4, 6));
        for _ in 0..20 {
            let chosen = select_packets_for_run(&pkts, opts.sample_min, opts.sample_max);
            assert!((4..=6).contains(&chosen.len()));
            for w in chosen.windows(2) {
                assert!(w[0].data[0] < w[1].data[0]);
            }
        }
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
