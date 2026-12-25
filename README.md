# warp-lite

A lightweight, userspace Cloudflare WARP client in Rust supporting **MASQUE (HTTP/3 & HTTP/2)**, **WireGuard (Modern `0xC0` & Legacy)**, and **multi-tunnel handshake chaining / migration over HTTP/2**.

---

## Core Stack

Minimal **7-crate** dependency footprint (`quiche`, `boring`, `tokio-boring`, `boringtun`, `tun-rs`, `tokio`, `socket2`) with hand-written protocol and utility layers in `std`:

- **QUIC / HTTP/3 (MASQUE `CONNECT-IP`)**: raw [`quiche`](https://crates.io/crates/quiche) (`sans-io`) + in-memory BoringSSL mTLS & Post-Quantum (`X25519MLKEM768`)
- **HTTP/2 over TLS/TCP (MASQUE)**: hand-written RFC 9113 HTTP/2 + RFC 9297 `DATAGRAM` capsule client over [`boring`](https://crates.io/crates/boring) / [`tokio-boring`](https://crates.io/crates/tokio-boring)
- **Userspace WireGuard**: [`boringtun`](https://crates.io/crates/boringtun) (`0xC0` modern & legacy)
- **In-Memory Chaining & Raw Packets**: hand-written `net_raw` IPv4/IPv6/UDP/ICMP stack (zero extra OS TUN adapters)
- **Pure-`std` Infrastructure**: custom JSON DOM, Base64, CLI parser, HTTP/1.1 registration (with Windows `crypt32.dll` ROOT store CA loading), and error handling
- **TUN & System Routing**: [`tun-rs`](https://crates.io/crates/tun-rs) + automated Windows routes/DNS & firewall rules

---

## Supported Transport Modes

### 1. Direct Modes
- **MASQUE HTTP/3 (default)**: `warp-lite connect` — QUIC/H3 with mTLS and Post-Quantum key exchange (`--no-pq` to disable).
- **MASQUE HTTP/2 (`--h2`)**: TCP + BoringSSL `CONNECT-IP` (useful when UDP/QUIC is blocked).
  - *Conditional ALPN*: sends empty ALPN (`[]`) for the 4 official WARP SNIs (`consumer-masque.cloudflareclient.com`, `consumer-masque-proxy.cloudflareclient.com`, `zt-masque.cloudflareclient.com`, `zt-masque-proxy.cloudflareclient.com`) and `h2` ALPN for custom DPI-bypass SNIs (with automatic retry on `frame with invalid size`).
- **WARP WireGuard (`--wg`)**:
  - **Modern `0xC0` mode (default)**: implements Cloudflare's modern WireGuard wire format (`0xc1`/`0xc2`/`0xc4` message-type mask, 4-byte dynamic `session_affinity_tag` with `[4] -> [7]` relocation, random `mac2`, unauthenticated adaptive handshake tail padding, and unpadded `0xc4` data packets).
  - **Legacy mode (`--wg --wg-legacy`)**: standard `0x01`–`0x04` WireGuard framing for compatibility.
- **Standard WireGuard (`--wg-conf <PATH>`)**: connects using any standard `.conf` file via `boringtun`.

### 2. Chaining, Roaming & Migration over HTTP/2 (`--h2` Base)
Because `H2` over TCP is resilient to UDP/WireGuard handshake filtering, all multi-tunnel chaining and migration modes bootstrap through `H2` (`RAM MTU = 1450`) with staged inter-tunnel settle pauses:

- **Mode 2 — Permanent 2-Tunnel Chain (`--h2 --wg-conf <PATH>`)**:
  - Permanently tunnels a `.conf` WireGuard connection inside `H2` (`H2 -> WG .conf -> warp0`).
- **Mode 4 — 2-Tunnel WireGuard Roaming (`--h2 --wg-conf <PATH> --roam`)**:
  - Performs the `.conf` WireGuard handshake inside `H2`, then roams onto a direct OS UDP socket and closes `H2`.
- **Mode 3 (WG) — 3-Tunnel WARP `0xC0` Roaming (`--h2 --wg-conf <PATH> --wg`)**:
  - Chains `H2 (1450) -> WG2 .conf (1350) -> WARP-0xC0` (`0xc1/0xc2` preserving the assigned 4-byte `session_affinity_tag`), then roams `WARP-0xC0` onto a direct OS UDP socket and closes `H2` & `WG2`.
- **Mode 3 (H3) — 3-Tunnel WARP QUIC/H3 Migration (`--h2 --wg-conf <PATH> --h3`)**:
  - Chains `H2 (1450) -> WG2 .conf (1350) -> WARP H3` using an independent `quic_migration` profile in `config.json`.
  - Uses a **pre-bound fixed OS `UdpSocket`** with a `SwitchableRelay` keeping `quiche`'s `local_addr` constant so the switch is handled as seamless passive NAT rebinding without changing the source port.
  - Runs 3 staged phases (pre-switch chain pings -> direct-path probe -> `warp0` creation & system routes) with `udp_payload_size = 1350` for `MTU = 1280`.

---

## Empirical Protocol Notes

The modern Cloudflare WARP WireGuard format (`0xC0` bitmask, dynamic 4-byte `session_affinity_tag`, adaptive tail padding, and unpadded `0xc4` data packets) along with MASQUE H3/H2 wire fingerprints were empirically reverse-engineered and verified in our companion research repository:
- **[warp-ram-router](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router)** — full byte-level captures, controlled handshake proofs, and MASQUE H3/H2 parameter documentation.

---

## CLI Usage

```text
warp-lite register [--force]   # Register MASQUE, WireGuard, and `quic_migration` profiles in config.json
warp-lite reset                # Remove config.json
warp-lite connect [OPTIONS]    # Connect (default subcommand)
```

### Common Flags
- `-e, --endpoint <IP[:PORT]>` — Override primary endpoint (`IPv4:PORT` or `[IPv6]:PORT`)
- `-6, --ipv6` — Use IPv6 endpoint from `config.json`
- `--h2` — Use MASQUE HTTP/2 over TCP/BoringSSL
- `--h3` — 3-tunnel QUIC/H3 migration (with `--h2 --wg-conf`)
- `--wg` — Use WARP WireGuard (`0xC0` modern by default; add `--wg-legacy` for standard `0x01..0x04`)
- `--wg-conf <PATH>` — Standard WireGuard `.conf` path
- `--roam` — Roam 2-tunnel `.conf` WireGuard to direct UDP after H2 handshake
- `--warp-endpoint <IP[:PORT]>` — Override WARP WireGuard/H3 endpoint in 3-tunnel mode
- `--sni <HOST>` — Override and persist TLS SNI in `config.json` across H2, H3, and chaining modes
- `--cover-file <PATH>` — Pre-warm direct UDP sockets using a `.hex` / `.bin` packet sequence (Protocol 19)
- `--mtu <576..=9000>` — Override TUN MTU (default `1280`)
- `--insecure` — Skip SPKI public key pinning in H2 mode
- `--no-pq` — Disable Post-Quantum TLS curves (`X25519MLKEM768`)

### Examples
```powershell
# Register profiles
.\warp-lite.exe register --force

# Direct H3 / H2
.\warp-lite.exe connect
.\warp-lite.exe connect --h2 --insecure -e [2606:4700:103::2]:443

# 2-tunnel H2 -> WG .conf (permanent or roaming)
.\warp-lite.exe connect --h2 --wg-conf wg0.conf --insecure -e [2606:4700:103::2]:443
.\warp-lite.exe connect --h2 --wg-conf wg0.conf --roam --insecure -e [2606:4700:103::2]:443

# 3-tunnel WARP WireGuard (0xC0) roaming
.\warp-lite.exe connect --h2 --wg-conf wg0.conf --wg -6 --insecure -e [2606:4700:103::2]:443

# 3-tunnel WARP QUIC/H3 migration
.\warp-lite.exe connect --h2 --wg-conf wg0.conf --h3 --warp-endpoint [2606:4700:103::2]:8095 --insecure -e [2606:4700:103::2]:443
```

---

## Building from Source

```bash
# Linux
cargo build --release

# Windows cross-compile from Linux (x86_64-pc-windows-gnu)
cargo build --release --target x86_64-pc-windows-gnu
```

---

## References & License

- Empirical Cloudflare WARP protocol research: **[warp-ram-router](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router)** (MIT License)
- Inspired by MASQUE / WARP client concepts from **usque** / **[usque-rs](https://github.com/Diniboy1123)** (MIT License)

Distributed under the **Apache-2.0 License**. See [LICENSE](LICENSE) for details.
