# Empirical Findings: Cloudflare WARP MASQUE H3 (QUIC) & H2 (TCP) Connection Routing

This document summarizes empirical protocol analysis of Cloudflare's official client binary (`/usr/bin/warp-svc`, `2026.9.3927.0`) and live testing on `warp-lite`, focusing exclusively on **MASQUE H3 (QUIC)** and **MASQUE H2 (TCP)**.

---

## 1. TLS Session Resumption & `0-RTT` Behavior

WARP does **not** use TLS session resumption or `0-RTT` to skip handshakes on either MASQUE transport:

* **MASQUE H3 (QUIC):** Does not advertise or use `session_ticket` (`0x0023`), `pre_shared_key` (`0x0029`), or `early_data` / `0-RTT` (`0x002a`). Every new connection performs a full TLS 1.3 + mTLS handshake (`P256Kyber768Draft00`).
  * Binary inspection of `warp-svc` shows zero calls from `warp_edge` modules (`h3_tun`, `h2_tun`, `masque`) to `quiche::Config::enable_early_data`, `quiche::tls::Handshake::set_session`, `set_new_session_callback`, or `set_session_cache_mode`.
  * Empirically, `warp-edge` does not reliably return `:status: 200` for `cf-connect-ip` on resumed (`is_resumed: true`) sessions.
* **MASQUE H2 (TCP):** Only advertises `session_ticket` (`0x0023`) as a default TLS 1.2 `ClientHello` extension, with no `0-RTT` / `early_data`. Every new H2 connection performs a full handshake.

**Takeaway:** Attempting to optimize reconnects with TLS session tickets or `0-RTT` is ineffective on `warp-edge`. Session persistence across path changes relies on **live `1-RTT` NAT rebinding** instead.

---

## 2. Routing Affinity: H3 (`CfConnectionId`) vs. H2 (`MetalInfo`)

| Property | MASQUE H3 (QUIC) | MASQUE H2 (TCP) |
| :--- | :--- | :--- |
| **Persistent L4 routing ID** | Yes (`ConnectionIdCache` + 20-byte `CfConnectionId`) | No (none exists at TCP layer) |
| **Source of routing ID** | Binary 20-byte QUIC `SCID` / `NEW_CONNECTION_ID` | N/A (`TCP 4-tuple` only) |
| **HTTP `200 OK` headers** | `cf-warp-colo`, `cf-warp-metal` *(logging/metadata only)* | `cf-warp-colo`, `cf-warp-metal` *(logging/metadata only)* |
| **Can H2 headers build an H3 `DCID`?** | No | No |

### Why H2 Cannot Construct an H3 `DCID`
* In `warp-svc`, `warp_edge::masque::metal_info_from_headers` reads `cf-warp-colo` (e.g., `AMS`) and `cf-warp-metal` (e.g., `522f64`) solely to populate `MetalInfo` for logging and telemetry.
* There is **no lookup table** converting string colo/metal headers into the numeric `(colo_id: u16, metal_number: u16)` values required by QUIC routing.
* In `H2` (TCP), `cf-warp-colo` is only useful for verifying which datacenter the tunnel landed in; each new TCP connection can land on a different physical server (`metal`) behind the same Anycast colo.

---

## 3. Binary Format of the 20-Byte `CfConnectionId` in QUIC `DCID`

Disassembly of `<warp_edge::connection_id::CfConnectionId>::into_connection_id` and `TryFrom<&[u8]>::try_from` in `warp-svc` shows how routing metadata is embedded in the unencrypted QUIC `Initial` `DCID` (20 bytes):

| Byte Range | Length | Value / Formula | Purpose |
| :--- | :--- | :--- | :--- |
| `0` | 1 byte | `0x01` (fixed) | Format version |
| `1..3` | 2 bytes | `colo_id.to_be_bytes() ^ bytes[9..11]` | Masked datacenter ID (`u16` BE) |
| `3..5` | 2 bytes | `metal_number.to_be_bytes() ^ bytes[11..13]` | Masked physical server ID (`u16` BE) |
| `5..9` | 4 bytes | `bytes[5..9] ^ bytes[13..17]` | Masked with subsequent random bytes |
| `9..20` | 11 bytes | `RAND_bytes` | XOR mask key and anti-fingerprint randomness |

Because the outer `DCID` header in a QUIC `Initial` packet is unencrypted, Cloudflare's L4 edge load balancer can extract `colo_id` and `metal_number` via a simple XOR (`DCID[1..5] ^ DCID[9..13]`) without decrypting TLS, and forward the packet to the owning colo/metal.

> **Purpose:** `CfConnectionId` does **not** skip the handshake. It acts as reconnect/migration affinity so subsequent `H3` connections or live migrations hit the same `(colo_id, metal_number)` rather than landing on a random server behind Anycast.

---

## 4. Reference Rust Implementation

```rust
/// Extract (colo_id, metal_number) from a server-issued 20-byte QUIC SCID.
pub fn decode_cf_cid(cid: &[u8]) -> Option<(u16, u16)> {
    if cid.len() < 20 || cid[0] != 0x01 {
        return None;
    }

    let c0 = cid[1] ^ cid[9];
    let c1 = cid[2] ^ cid[10];
    let m0 = cid[3] ^ cid[11];
    let m1 = cid[4] ^ cid[12];

    Some((u16::from_be_bytes([c0, c1]), u16::from_be_bytes([m0, m1])))
}

/// Build a masked 20-byte Initial DCID targeting a specific (colo_id, metal_number).
pub fn encode_cf_dcid(colo_id: u16, metal_number: u16) -> [u8; 20] {
    let mut dcid = [0u8; 20];
    boring::rand::rand_bytes(&mut dcid).expect("RAND_bytes failed");

    dcid[0] = 0x01;
    let colo = colo_id.to_be_bytes();
    let metal = metal_number.to_be_bytes();

    dcid[1] = colo[0] ^ dcid[9];
    dcid[2] = colo[1] ^ dcid[10];
    dcid[3] = metal[0] ^ dcid[11];
    dcid[4] = metal[1] ^ dcid[12];

    for i in 0..4 {
        dcid[5 + i] ^= dcid[13 + i];
    }

    dcid
}
