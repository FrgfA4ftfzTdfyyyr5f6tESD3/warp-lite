# Empirical Findings: Cloudflare WARP MASQUE H3 (QUIC) & H2 (TCP) Connection Routing

This document summarizes empirical protocol analysis of Cloudflare's official client binary (`/usr/bin/warp-svc`, `2026.9.3927.0`) and live testing on `warp-lite`, focusing exclusively on **MASQUE H3 (QUIC)** and **MASQUE H2 (TCP)**.

---

## 1. TLS Session Resumption & `0-RTT` Behavior

WARP does **not** use TLS session resumption or `0-RTT` to skip handshakes on either MASQUE transport:

- **MASQUE H3 (QUIC):** Does not advertise or use `session_ticket` (`0x0023`), `pre_shared_key` (`0x0029`), or `early_data` / `0-RTT` (`0x002a`). Every new connection performs a full TLS 1.3 + mTLS handshake (`P256Kyber768Draft00`).
  - Binary disassembly of `warp-svc` confirms **zero** calls from `warp_edge` modules (`h3_tun`, `h2_tun`, `masque`) to `quiche::Config::enable_early_data`, `quiche::tls::Handshake::set_session`, `set_new_session_callback`, or `set_session_cache_mode`.
  - The only `SSL_set_session` references reside inside BoringSSL's internal library code (`0x2fff...`–`0x301a...`).
  - Empirically, `warp-edge` does not reliably return `:status: 200` for `cf-connect-ip` on resumed (`is_resumed: true`) sessions.
- **MASQUE H2 (TCP):** Only advertises `session_ticket` (`0x0023`) as a default TLS 1.2 `ClientHello` extension, with no `0-RTT` / `early_data`. Every new H2 connection performs a full handshake.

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
- In `warp-svc`, `warp_edge::masque::metal_info_from_headers` (`0x2dda4e0`) reads only two strings from the HTTP `200 OK` response: `cf-warp-colo` (e.g., `AMS`) and `cf-warp-metal` (e.g., `522f64`), passing them to `MetalInfo::new` for `H2CapsuleEdgeConnection::metal_info` (`0x2e6f450`) purely for logging and telemetry.
- There is **no lookup table** converting string colo/metal headers into the numeric `(colo_id: u16, metal_number: u16)` values required by QUIC routing.
- In `H2` (TCP), `cf-warp-colo` only verifies which datacenter the tunnel landed in; each new TCP connection can hit a different physical server (`metal`) behind the same Anycast colo.

---

## 3. Binary Format of the 20-Byte `CfConnectionId` in QUIC `DCID`

Disassembly of `<warp_edge::connection_id::CfConnectionId>::into_connection_id` (`0x2e7e9b0`) and `<CfConnectionId as TryFrom<&[u8]>>::try_from` (`0x2e7eac0`) in `warp-svc` shows how routing metadata is encoded in the unencrypted QUIC `Initial` `DCID` (20 bytes):

| Byte Range | Length | Value / Formula | Purpose |
| :--- | :--- | :--- | :--- |
| `0` | 1 byte | `0x01` (fixed) | Format version |
| `1..3` | 2 bytes | `colo_id.to_be_bytes() ^ bytes[9..11]` | Masked datacenter ID (`u16` BE) |
| `3..5` | 2 bytes | `metal_number.to_be_bytes() ^ bytes[11..13]` | Masked physical server ID (`u16` BE) |
| `5..9` | 4 bytes | `bytes[5..9] ^ bytes[13..17]` | Masked with subsequent random bytes |
| `9..20` | 11 bytes | `RAND_bytes` | XOR mask key and anti-fingerprint randomness |

Because the outer `DCID` header in a QUIC `Initial` packet is unencrypted, Cloudflare's L4 edge load balancer can extract `colo_id` and `metal_number` via a simple XOR (`DCID[1..5] ^ DCID[9..13]`) without decrypting TLS, and forward the packet to the owning colo/metal. Because `bytes[9..20]` are freshly randomized each time, every encoded `DCID` appears random on the wire except for byte `0` (`0x01`).

### `ConnectionIdCache` Lifecycle in `warp-svc`
- Module: `warp_edge::session_tracker::ConnectionIdCache`
- Methods: `update_or_insert_connection`, `update_id`, `get`, `refresh`, `clear`, and `ConnectionIdCacheEntry::local_addr_for_peer`.
- Stored `KeyedEntry` fields: `CfConnectionId (colo_id, metal_number)`, `RoutingTagDcidMetadata`, `source_address`, `pubkey`, `lease`, and `expiry_time`.
- On reconnect, `MasqueTunnel::perform_happy_eyalls_race` reads `(SocketAddr, CfConnectionId)` from the cache and passes `CfConnectionId::into_connection_id` as the 20-byte `Initial` `DCID`.

> **Purpose:** `CfConnectionId` does **not** skip the handshake. It acts as reconnect/migration affinity so subsequent `H3` connections or live migrations hit the same `(colo_id, metal_number)` rather than landing on a random physical server behind Anycast (e.g., jumping between `522f64` and `1179f7` inside `AMS`).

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
```

### Critical `quiche` Integration Note (RFC 9001)
Under **RFC 9001**, QUIC `Initial` packet protection keys are derived directly from the client-sent `Initial` **Destination Connection ID (`DCID`)**. Do **not** overwrite `DCID` bytes after `quiche::connect` generates the `Initial` packet. The encoded 20-byte `DCID` must be supplied *before* `Initial` secret derivation (e.g., via `connect_with_dcid` / setting `odcid`).

---

## 5. Single-Colo Anchoring & Obtaining Any Country's `exit_ip` via `H2 -> H3`

### A. Why Origin Matters (`Unimog` Two-Hop Constraint)
Cloudflare's XDP L4 load balancer (**Unimog**) runs on every edge server and forwards packets using a **two-hop forwarding limit** (first-hop -> second-hop) to keep established connections alive across forwarding-table updates inside a single datacenter.

- **External origin (e.g., `H2 -> WG2 -> H3` migrating to direct OS UDP):**
  Traffic re-enters Cloudflare's edge from outside Cloudflare's network and can be forwarded to the owning colo without requiring a pinned `DCID`.
- **Cloudflare-internal origin (`H2 -> H3` permanent chain, or `H2 -> WG2 -> H3` migrating back onto `H2`):**
  Both the inner and outer paths terminate inside Cloudflare's edge network. Cross-colo migration fails (`rx_pkts=0`) due to Unimog's local two-hop boundary.

### B. One Datacenter (`colo:metal`), Any Exit Country
A single Cloudflare edge datacenter/metal (for example, a pinned German colo `FRA`) can serve **multiple different exit-country IPs (`exit_ip`)** when the initial `H3` handshake originates from a helper VPN located in the desired country:

1. **Pin one compatible `(colo_id, metal_number)` matching `H2`'s entry colo:**
   Obtain a `(colo_id, metal_number)` from a prior `H2 -> H3` `SCID` and cache it via `--pin-cid` (`cf_cid.json`) or pass it explicitly via `--cid <colo>:<metal>` (e.g., a German `FRA` server ID).
2. **Choose any exit country by switching only the helper VPN (`WG2`):**
   Keep the **same** pinned `(colo_id, metal_number)` for `H3`, and simply point the middle helper VPN (`WG2`) to the target country (e.g., `US`, `NL`, `UK`, etc.). When `H3` completes its initial `1-RTT` handshake through `WG2` while carrying the pinned `DCID`, Cloudflare anchors the QUIC session to that single datacenter/metal while assigning the target country's **`exit_ip`** based on the helper VPN's egress location.
3. **Drop `WG2` and migrate back onto `H2` (`--keep-h2`):**
   Close the middle helper VPN and shift the live `1-RTT` `H3` session back onto `H2` via **NAT rebinding**. Because `H3` is already anchored to `H2`'s entry colo, Unimog continues forwarding packets locally to the owning server—keeping the chosen country's `exit_ip` alive over `H2` without cross-colo migration.

> **Practical takeaway:** You do **not** need a separate `(colo_id, metal_number)` per target country. One valid `DCID` anchored to `H2`'s entry colo (e.g., Germany / `FRA`) can be reused across different countries simply by changing the helper VPN country during the initial handshake.

### C. Additional Client Mechanisms Observed in `warp-svc`
- **`UpdateSourceAddress`:** Supports updating the source address on an active session (client-initiated active migration is skipped if the server sets `disable_active_migration = true`).
- **`RejectLowIpv6PathMtuPreferIpv4`:** Automatically falls back from IPv6 to IPv4 if IPv6 path MTU drops below `1280` bytes (`Ipv6PathMtuTooLow`).

---

## References
- [RFC 9001: Using TLS to Secure QUIC](https://www.rfc-editor.org/info/rfc9001/)
- [QUIC-LB: Generating Routable QUIC Connection IDs](https://quicwg.org/load-balancers/draft-ietf-quic-load-balancers.html)
- [Unimog - Cloudflare's Edge Load Balancer](https://blog.cloudflare.com/unimog-cloudflares-edge-load-balancer/)
