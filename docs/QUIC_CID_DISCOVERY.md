# Empirical Findings: Cloudflare WARP MASQUE H3 (QUIC) & H2 (TCP) Connection Routing, Affinity, and Single-Colo Multi-Country Egress

**Scope:** This technical reference documents empirical reverse-engineering of Cloudflare's official WARP client binary (`/usr/bin/warp-svc`, `2026.9.3927.0`) alongside live packet and tunnel testing on `warp-lite`. It focuses strictly on **MASQUE H3 (QUIC / HTTP/3 `CONNECT-IP`)** and **MASQUE H2 (TCP / HTTP/2 `CONNECT-IP`)**—specifically addressing handshake resumption, Layer 4 routing affinity, the binary wire format of Cloudflare's 20-byte `CfConnectionId`, `quiche` / RFC 9001 constraints, Cloudflare's **Unimog** two-hop load-balancing architecture, and the mechanism for serving arbitrary country `exit_ip` addresses through a single pinned edge datacenter.

---

## Executive Summary

1. **No `0-RTT` or TLS Session Resumption:** Neither MASQUE H3 nor MASQUE H2 uses TLS session tickets or `0-RTT` (`early_data`) to skip handshakes. Every new tunnel performs a full TLS 1.3 + mTLS handshake. Optimizing reconnects with session tickets does not work reliably on `warp-edge`; preserving active state across path changes requires **live `1-RTT` NAT rebinding**.
2. **Layer 4 Affinity Exists Only in H3 (`CfConnectionId`), Not H2 (`MetalInfo`):** Only MASQUE H3 carries a routable binary `DCID` in its outer transport header. H2 operates over TCP and exposes only text headers (`cf-warp-colo`, `cf-warp-metal`) in the HTTP `200 OK` response, which are strictly informational and cannot be converted into an H3 `DCID`.
3. **20-Byte `CfConnectionId` Uses XOR-Masked Routing Metadata:** Cloudflare encodes `colo_id` (`u16` BE) and `metal_number` (`u16` BE) inside the unencrypted outer `DCID` of QUIC `Initial` packets using an 11-byte random XOR mask (`bytes[9..20]`), allowing edge Layer 4 load balancers to steer packets to the owning server without decrypting TLS.
4. **RFC 9001 Constraint for `quiche`:** Because QUIC `Initial` packet protection keys are derived directly from the client-sent `Initial DCID`, custom `DCID` values must be injected *before* `Initial` secret derivation (`connect_with_dcid` / `odcid`), never patched after packet serialization.
5. **Single Datacenter, Multiple Exit Countries (`H2 -> H3`):** Under Cloudflare's **Unimog** two-hop XDP forwarding architecture, chaining two WARP tunnels (`H2 -> H3` or returning a migrated `H3` session back onto `H2`) requires anchoring `H3` to `H2`'s entry datacenter (`--pin-cid` / `--cid`). However, a **single pinned datacenter/metal** (e.g., Germany / `FRA`) can assign **any target country's `exit_ip`** simply by establishing the initial `1-RTT` `H3` handshake through a helper VPN in that country before migrating the live session back onto `H2`.

---

## 1. TLS Session Resumption & `0-RTT` Analysis

A common hypothesis when optimizing reconnects or path migrations is that reusing a cached TLS session ticket (`0-RTT` / `pre_shared_key`) can eliminate the handshake or preserve an existing tunnel across network transitions. Direct binary inspection of `/usr/bin/warp-svc` (`2026.9.3927.0`) and empirical testing against `warp-edge` refute this for both MASQUE transports.

### 1.1 Transport-by-Transport Comparison

| Property | MASQUE H3 (QUIC) | MASQUE H2 (TCP) |
| :--- | :--- | :--- |
| **Advertises `session_ticket` (`0x0023`)** | No | Yes (default TLS 1.2 `ClientHello` extension only) |
| **Advertises `pre_shared_key` (`0x0029`)** | No | No |
| **Advertises `early_data` / `0-RTT` (`0x002a`)** | No | No |
| **Handshake on reconnect** | Full TLS 1.3 + mTLS (`P256Kyber768Draft00`) | Full TLS + mTLS |
| **Accepts `cf-connect-ip` on resumed session** | Unreliable / fails to return `:status: 200` | N/A (not used) |

### 1.2 Binary Disassembly Evidence (`warp-svc`)
Full symbol and call-graph inspection across the `warp_edge` modules (`h3_tun`, `h2_tun`, `masque`) confirms zero usage of session-resumption APIs:
* Calls to `quiche::Config::enable_early_data`: **0**
* Calls to `quiche::tls::Handshake::set_session`: **0**
* Calls to `set_new_session_callback` / `set_session_cache_mode`: **0**
* The only `SSL_set_session` references in the binary reside entirely inside BoringSSL's internal library address range (`0x2fff...`–`0x301a...`).

### 1.3 Empirical Behavior on `warp-edge`
When forcing a resumed TLS session (`is_resumed: true`) in `warp-lite` testing:
* The transport handshake completes and HTTP/3 control frames (`SETTINGS`, `peer_streams_left_bidi=25000`, `dgram_max=Some(1426)`) are exchanged normally.
* However, `warp-edge` does not reliably return `:status: 200` for the `CONNECT-IP` (`cf-connect-ip`) request on the resumed session.

**Conclusion:** Session ticket resumption and `0-RTT` should be omitted from `warp-lite`. Preserving an active session and its assigned `exit_ip` across path changes relies strictly on **live `1-RTT` NAT rebinding** of an already-established QUIC session.

---

## 2. Routing Affinity: H3 (`CfConnectionId`) vs. H2 (`MetalInfo`)

Although both MASQUE H3 and MASQUE H2 return similar HTTP `200 OK` headers when establishing a `CONNECT-IP` tunnel, their underlying Layer 4 routing capabilities are fundamentally different.

| Property | MASQUE H3 (QUIC) | MASQUE H2 (TCP) |
| :--- | :--- | :--- |
| **Persistent L4 routing ID** | Yes (`ConnectionIdCache` + 20-byte `CfConnectionId`) | No (none exists at the TCP layer) |
| **Source of routing ID** | Binary 20-byte QUIC `SCID` / `NEW_CONNECTION_ID` | N/A (routed solely by `TCP 4-tuple`) |
| **HTTP `200 OK` headers** | `cf-warp-colo`, `cf-warp-metal` *(logging/telemetry only)* | `cf-warp-colo`, `cf-warp-metal` *(logging/telemetry only)* |
| **Can H2 headers construct an H3 `DCID`?** | No | No |
| **Server pinning on reconnect** | Yes (targets specific `colo_id` + `metal_number`) | No (any server behind the Anycast colo) |

### 2.1 Why `H2` Headers Cannot Construct an `H3` `DCID`
In `warp-svc`:
* `warp_edge::masque::metal_info_from_headers` (`0x2dda4e0`) extracts only two text strings from the HTTP `200 OK` response:
  * `cf-warp-colo` (e.g., `"AMS"`, `"FRA"`)
  * `cf-warp-metal` (e.g., `"522f64"`, `"1179f7"`)
* These strings are passed directly to `MetalInfo::new` for `H2CapsuleEdgeConnection::metal_info` (`0x2e6f450`) exclusively for logging, statistics, and display.
* `H2Tunnel::finish_connection` (`0x2e67900`) contains **no** calls to `CfConnectionId` and **no** lookup table mapping string datacenter/metal names (like `"AMS"` or `"522f64"`) to the numeric `(colo_id: u16, metal_number: u16)` integers required by QUIC Layer 4 routing.
* Because TCP headers carry no opaque Connection ID field analogous to QUIC's `DCID`, an edge load balancer cannot inspect a target server identifier without terminating TLS.

### 2.2 Practical Implications in `warp-lite`
* In **`h2.rs`**, decoding the full HPACK header block (rather than stopping immediately after `:status: 200`) lets you log `cf-warp-colo` and `cf-warp-metal` to confirm which datacenter `H2` landed in.
* No hidden RFC 9297 capsule (`CAPSULE_DATAGRAM = 0x00`) or HTTP/2 frame carries a binary `CfConnectionId`.
* Even when two consecutive connections land in the **same Anycast datacenter** (e.g., `cf-warp-colo: AMS` on both attempts), they routinely hit **different physical servers**:
  * Attempt 1 (port `4500`): `cf-warp-colo: AMS`, `cf-warp-metal: 522f64`
  * Attempt 2 (port `8443`): `cf-warp-colo: AMS`, `cf-warp-metal: 1179f7`

---

## 3. Binary Format of the 20-Byte `CfConnectionId` in QUIC `DCID`

Cloudflare's MASQUE H3 edge follows the architectural concept of **QUIC-LB** (routable Connection IDs), encoding routing metadata inside the unencrypted outer `DCID` of QUIC packets.

Disassembly of two functions in `/usr/bin/warp-svc` (`2026.9.3927.0`) reveals the exact byte-for-byte layout:
* **Encoder:** `<warp_edge::connection_id::CfConnectionId>::into_connection_id` (`0x2e7e9b0`)
* **Decoder:** `<CfConnectionId as TryFrom<&[u8]>>::try_from` (`0x2e7eac0`)

### 3.1 Byte-by-Byte Structure (20 Bytes / `0x14`)

| Byte Range | Length | Encoding Formula | Purpose |
| :--- | :--- | :--- | :--- |
| **`0`** | 1 byte | `0x01` (constant) | Format version identifier |
| **`1..3`** | 2 bytes | `colo_id.to_be_bytes() ^ bytes[9..11]` | Masked datacenter ID (`u16` Big-Endian) |
| **`3..5`** | 2 bytes | `metal_number.to_be_bytes() ^ bytes[11..13]` | Masked physical server ID (`u16` Big-Endian) |
| **`5..9`** | 4 bytes | `bytes[5..9] ^ bytes[13..17]` | Masked with subsequent random bytes |
| **`9..20`** | 11 bytes | `RAND_bytes` | XOR mask key and anti-fingerprint randomness |

### 3.2 How Encoding and Decoding Work
1. **Encoding (`into_connection_id`):**
   * Allocates a 20-byte buffer (`0x14`) and fills all 20 bytes with cryptographically random data via `RAND_bytes`.
   * Sets byte `0` to `0x01`.
   * Writes `colo_id` (Big-Endian `u16`) XORed with `bytes[9..11]` into `bytes[1..3]`.
   * Writes `metal_number` (Big-Endian `u16`) XORed with `bytes[11..13]` into `bytes[3..5]`.
   * XORs `bytes[5..9]` with `bytes[13..17]`.
2. **Decoding (`try_from`):**
   * Verifies `cid.len() >= 20` and `cid[0] == 0x01`.
   * XORs `bytes[1..9]` with `bytes[9..17]`.
   * Parses `colo_id = u16::from_be_bytes([c0, c1])` from `bytes[1..3]`.
   * Parses `metal_number = u16::from_be_bytes([m0, m1])` from `bytes[3..5]`.

### 3.3 Why XOR Masking Is Used
Because the `DCID` field in a QUIC `Initial` packet is **unencrypted** on the wire:
* Cloudflare's edge Layer 4 load balancer extracts `(colo_id, metal_number)` with a single stateless XOR (`DCID[1..5] ^ DCID[9..13]`) without decrypting TLS.
* Because `bytes[9..20]` are freshly randomized on every call to `encode_cf_dcid`, every encoded `DCID` appears completely different on the wire (aside from byte `0` being `0x01`), preventing passive observers or DPI from linking repeated reconnects by static Connection ID bytes.

### 3.4 `ConnectionIdCache` Lifecycle in `warp-svc`
In the official client, `warp_edge::session_tracker::ConnectionIdCache` manages these identifiers across reconnects:
* **Key methods:** `update_or_insert_connection`, `update_id`, `get`, `refresh`, `clear`, and `ConnectionIdCacheEntry::local_addr_for_peer`.
* **Stored `KeyedEntry` fields:** `CfConnectionId (colo_id, metal_number)`, `RoutingTagDcidMetadata`, `source_address`, `pubkey`, `lease`, and `expiry_time`.
* **Reconnect flow:** `MasqueTunnel::perform_happy_eyeballs_race` fetches `(SocketAddr, CfConnectionId)` from the cache and passes `CfConnectionId::into_connection_id` as the 20-byte `Initial DCID`.

> **Key Distinction:** `CfConnectionId` does **not** eliminate the handshake. Its sole role is **routing affinity**—steering reconnects and path migrations back to the owning `(colo_id, metal_number)` instead of rolling a random server behind Anycast.

---

## 4. Reference Rust Implementation & `quiche` Integration

### 4.1 Complete `decode_cf_cid` and `encode_cf_dcid` Implementation

```rust
/// Extract (colo_id, metal_number) from a server-issued 20-byte QUIC SCID / NEW_CONNECTION_ID.
pub fn decode_cf_cid(cid: &[u8]) -> Option<(u16, u16)> {
    if cid.len() < 20 || cid[0] != 0x01 {
        return None;
    }

    let c0 = cid[1] ^ cid[9];
    let c1 = cid[2] ^ cid[10];
    let m0 = cid[3] ^ cid[11];
    let m1 = cid[4] ^ cid[12];

    let colo_id = u16::from_be_bytes([c0, c1]);
    let metal_number = u16::from_be_bytes([m0, m1]);
    Some((colo_id, metal_number))
}

/// Build a masked 20-byte QUIC Initial DCID targeting a specific (colo_id, metal_number).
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

### 4.2 Extracting `SCID` During the `H3` Handshake
Before passing incoming UDP packets to `conn.recv`, inspect the unencrypted outer QUIC header with `quiche::Header::from_slice`:

```rust
let mut parsed_cf_cid: Option<(u16, u16)> = None;

// Inside the handshake loop, immediately before conn.recv:
if parsed_cf_cid.is_none() {
    if let Ok(hdr) = quiche::Header::from_slice(&mut recv_buf[..n], quiche::MAX_CONN_ID_LEN) {
        if let Some((colo_id, metal_number)) = decode_cf_cid(hdr.scid.as_ref()) {
            println!(
                "[H3] Server SCID decoded: colo_id={colo_id}, metal_number={metal_number} (raw={:02x?})",
                hdr.scid.as_ref()
            );
            parsed_cf_cid = Some((colo_id, metal_number));
        }
    }
}
```

### 4.3 Critical RFC 9001 Requirement for `quiche`
Under **RFC 9001**, QUIC `Initial` packet protection secrets are derived directly from the client-sent `Initial` **Destination Connection ID (`DCID`)**.
* **Never** overwrite `DCID` bytes in the serialized packet buffer *after* `quiche::connect` creates the `Initial` packet; the server will fail to derive the matching decryption key and silently drop the packet.
* Standard `quiche::connect(server_name, scid, local, peer, config)` generates a random `Initial DCID` internally and does not expose a `dcid` argument.
* To inject `encode_cf_dcid(colo_id, metal_number)`, the custom 20-byte `DCID` must be passed *before* `Initial` secret derivation (via a `connect_with_dcid` helper / setting `odcid` in `quiche`).

---

## 5. Chaining Two WARP Tunnels (`H2 -> H3`) & Unimog's Two-Hop Architecture

Cloudflare's Layer 4 load balancer (**Unimog**) runs as an XDP program on every edge server. When forwarding tables update, Unimog preserves active connections using at most **two hops** (first-hop server → second-hop server) inside a datacenter.

### 5.1 Why Origin Determines Whether `DCID` Pinning Is Required

| Scenario | Outer Path Origin After Migration | Behavior Without Pinned `DCID` | Behavior With Pinned `DCID` (`cf_cid.json`) |
| :--- | :--- | :--- | :--- |
| **`H2 -> WG2 -> H3` → migrate to direct OS UDP** | **External** (outside Cloudflare's network) | Succeeds; packets re-enter Cloudflare's edge and reach the owning colo | Optional; can improve metal stickiness |
| **`H2 -> H3` permanent chain** | **Internal** (inside Cloudflare's network) | Can fail if `H3` lands on a different colo than `H2` | Succeeds; anchors `H3` to `H2`'s entry colo |
| **`H2 -> WG2 -> H3` → migrate back onto `H2` (`--keep-h2`)** | **Internal** (inside Cloudflare's network) | Fails (`rx_pkts=0`) on cross-colo mismatch due to Unimog's two-hop limit | Succeeds; preserves `exit_ip` locally on `H2`'s colo |

### 5.2 Empirical Proof from Cross-Colo Testing
In testing when `H2` terminated in one datacenter (e.g., `FRA`) and `H3` was forced to a mismatched colo ID (e.g., `(995, 49)` in `AMS`), migrating the session back onto `H2` resulted in `rx_pkts=0` because Unimog does not perform arbitrary cross-datacenter forwarding between two internal edge paths.

---

## 6. One Datacenter (`colo:metal`), Any Exit Country

A central operational discovery from this research is that **every pinned Cloudflare edge datacenter/metal can serve multiple different exit-country IPs (`exit_ip`)** without requiring cross-colo migration or a separate `colo:metal` ID for each target country.

### 6.1 How It Works Step-by-Step
1. **Anchor `H3` to `H2`'s entry datacenter (one time):**
   * Cache a compatible `(colo_id, metal_number)` discovered from an `H2 -> H3` `SCID` in `cf_cid.json` (via `--pin-cid`), or supply it explicitly with `--cid <colo>:<metal>` (for example, a German `FRA` node).
2. **Select the target exit country using only the helper VPN (`WG2`):**
   * Keep the **exact same** pinned `(colo_id, metal_number)` in `H3`'s `Initial DCID`.
   * Point the intermediate helper VPN (`WG2`) to whichever country you want (e.g., `US`, `NL`, `UK`, `DE`, etc.).
   * When `H3` completes its initial `1-RTT` handshake through `WG2`, Cloudflare:
     1. Steers the QUIC session to the **pinned German (`FRA`) datacenter/metal** specified in the `DCID`.
     2. Assigns the **`exit_ip`** corresponding to the **helper VPN's egress country**.
3. **Drop the helper VPN (`WG2`) and migrate back onto `H2` (`--keep-h2`):**
   * Close `WG2` and shift the live `1-RTT` `H3` session directly onto `H2` via **NAT rebinding** (no new handshake).
   * Because the `H3` session is already anchored to `H2`'s own entry datacenter (`FRA`), Unimog forwards packets locally to the owning server—keeping the **foreign country's `exit_ip`** alive directly over `H2`.

### 6.2 Practical Takeaway
You do **not** need to hunt for or maintain a separate `colo_id:metal_number` for every country you want to exit from. **One** valid `(colo_id, metal_number)` anchored to `H2`'s entry colo (e.g., Germany / `FRA`) can serve **any** target country's `exit_ip` simply by switching the helper VPN's country during the initial `H3` handshake.

---

## 7. Additional Client Mechanisms Observed in `warp-svc`

* **`UpdateSourceAddress`:** Supports updating the source IP/port on an active session. However, if the server sends the QUIC transport parameter `disable_active_migration = true`, the client refrains from initiating active migration on its own unless the underlying socket/path updates.
* **`RejectLowIpv6PathMtuPreferIpv4`:** Monitors for `Ipv6PathMtuTooLow`; if the IPv6 path MTU drops below the RFC minimum of `1280` bytes, `warp-svc` automatically abandons IPv6 and falls back to IPv4.

---

## 8. Recommended Architecture for `warp-lite`

To apply these findings cleanly without bloating the binary or retaining dead experimental code:
1. **`src/lab/cf_cid.rs`:** Unified module for `decode_cf_cid`, `encode_cf_dcid`, `cf_cid.json` persistence (`load` / `save` / `reset`), parsing user input (`--cid 470:431` or `470f431`), and logging `[H3] Server CID: <colo>:<metal>` across all H3 modes.
2. **`src/lab/h2_h3_chain.rs`:** Handles both permanent 2-tunnel chaining (`connect --h2 --h3`) and 3-tunnel migration returning onto `H2` (`--keep-h2`) with optional `--pin-cid` / `--cid`.
3. **`src/lab/warp_h3_migrate.rs`:** Keeps external-origin migration (`H2 -> WG2 -> H3` → direct OS UDP) working with random `DCID` by default, while accepting optional `--pin-cid` / `--cid` overrides.
4. **Update cache only after verified RX:** In multi-tunnel migrations, persist `(colo_id, metal_number)` to `cf_cid.json` only after receiving confirmed `RX` traffic in `PHASE 2`, preventing a blocked or degraded metal from being locked into the cache.

---

## References
* [RFC 9001: Using TLS to Secure QUIC](https://www.rfc-editor.org/info/rfc9001/)
* [QUIC-LB: Generating Routable QUIC Connection IDs](https://quicwg.org/load-balancers/draft-ietf-quic-load-balancers.html)
* [Unimog - Cloudflare's Edge Load Balancer](https://blog.cloudflare.com/unimog-cloudflares-edge-load-balancer/)
