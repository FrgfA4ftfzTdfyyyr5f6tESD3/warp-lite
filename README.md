# warp-lite

A lightweight, userspace Cloudflare WARP & Proton VPN client in Rust supporting **MASQUE (HTTP/3 & HTTP/2)**, **WireGuard (WARP `0xC0` & Standard)**, **clean-room Proton VPN SRP auth + offline server cache**, **Anycast endpoint scanning (`endpoints.json`)**, and **multi-tunnel chaining / NAT64 / migration over HTTP/2**.

---

## Core Stack

Minimal **7-crate** dependency footprint (`quiche`, `boring`, `tokio-boring`, `boringtun`, `tun-rs`, `tokio`, `socket2`) with hand-written protocol and utility layers in `std`:

- **QUIC / HTTP/3 (MASQUE `CONNECT-IP`)**: raw [`quiche`](https://crates.io/crates/quiche) (`sans-io`) + in-memory BoringSSL mTLS & Post-Quantum (`X25519MLKEM768`)
- **HTTP/2 over TLS/TCP (MASQUE)**: hand-written RFC 9113 HTTP/2 + RFC 9297 `DATAGRAM` capsule client over [`boring`](https://crates.io/crates/boring) / [`tokio-boring`](https://crates.io/crates/tokio-boring)
- **Userspace WireGuard**: [`boringtun`](https://crates.io/crates/boringtun) (WARP `0xC0` modern & standard `0x01..0x04`)
- **Proton VPN (Clean-Room Apache-2.0)**: pure-Rust 2048-bit SRP-6a + `$2y$10$` bcrypt auth, Ed25519→X25519 keygen, 365-day persistent WG certificate, and Cloudflare/Google DoH (`A` + `AAAA`) resolution
- **In-Memory Chaining & Raw Packets**: hand-written `net_raw` IPv4/IPv6/UDP/ICMP stack (zero extra OS TUN adapters)
- **Pure-`std` Infrastructure**: custom JSON DOM, Base64, CLI parser, HTTP/1.1 registration (with Windows `crypt32.dll` ROOT store CA loading), and error handling
- **TUN & System Routing**: [`tun-rs`](https://crates.io/crates/tun-rs) + automated Windows routes, unified Cloudflare DNS (`1.1.1.1`, `1.0.0.1`, `2606:4700:4700::1111`), and DNS leak firewall rules

---

## Supported Transport Modes

### 1. Direct Modes (Explicit Protocol Flag Required)
- **MASQUE HTTP/3 (`--h3`)**: QUIC/H3 with mTLS and Post-Quantum key exchange (`--no-pq` to disable).
- **MASQUE HTTP/2 (`--h2`)**: TCP + BoringSSL `CONNECT-IP` (resilient when UDP/QUIC is blocked).
  - *Conditional ALPN*: sends empty ALPN (`[]`) for the 4 official WARP SNIs (`consumer-masque.cloudflareclient.com`, `consumer-masque-proxy.cloudflareclient.com`, `zt-masque.cloudflareclient.com`, `zt-masque-proxy.cloudflareclient.com`) and `h2` ALPN for custom DPI-bypass SNIs.
- **WARP WireGuard (`--wg`)**: implements Cloudflare's modern `0xC0` WireGuard format (`0xc1`/`0xc2`/`0xc4` message-type mask, 4-byte dynamic `session_affinity_tag`, random `mac2`, adaptive handshake tail padding, and unpadded `0xc4` data packets).
- **Standard WireGuard (`--wg-legacy`, `--proton [CC]`, `--wg-conf <PATH>`)**:
  - `--wg-legacy`: standard `0x01..0x04` WireGuard framing against WARP.
  - `--proton [CC]`: connects directly using the offline cache in `proton.json` (randomly picks from `[CC]` if provided, or uses the active/saved server).
  - `--wg-conf <PATH>`: connects using any standard `.conf` file via `boringtun`.

### 2. Chaining, NAT64 & Migration over HTTP/2 (`--h2` Base)
Without `--roam`, chained modes are **permanent** (`H2` stays open). With `--roam`, `H2` bootstraps the handshake and migrates/roams to the direct path:

- **Permanent 2-Tunnel Chain (`--h2 --proton [CC]` or `--h2 --wg-conf <PATH>`)**:
  - Permanently tunnels Proton or `.conf` WireGuard inside `H2` (`H2 -> WG -> warp0`).
- **2-Tunnel WireGuard Roaming (`--h2 --roam --proton [CC]` or `--h2 --roam --wg-conf <PATH>`)**:
  - Performs the WireGuard handshake inside `H2`, then roams onto a direct OS UDP socket and closes `H2`.
- **3-Tunnel WARP `0xC0` Roaming (`--h2 --roam --proton [CC] --wg`)**:
  - Chains `H2 (1450) -> WG2 (1350) -> WARP-0xC0`, then roams `WARP-0xC0` onto a direct OS UDP socket and closes `H2` & `WG2`.
- **3-Tunnel WARP QUIC/H3 Migration (`--h2 --roam --proton [CC] --h3`)**:
  - Chains `H2 (1450) -> WG2 (1350) -> WARP H3` using `quic_migration` in `config.json` and a pre-bound `SwitchableRelay` OS `UdpSocket` for seamless passive NAT rebinding.
- **NAT64 Chains (`--nat64 [IDX|CIDR]`)**:
  - Permanent 2-tunnel: `--h2 --nat64 [IDX|CIDR] --wg` or `--h2 --nat64 [IDX|CIDR] --h3` (`H2 -> NAT64 -> WARP`).
  - 3-tunnel migration: `--h2 --roam --proton [CC] --nat64 [IDX|CIDR] --h3` (`H2 -> WG2 -> NAT64 -> WARP H3`, migrating onto `H2 -> NAT64`).
  - Omitting `[IDX|CIDR]` auto-tests all 6 built-in NAT64 providers and persists the working prefix in `config.json`.

---

## Endpoint Scanning (`endpoints.json`) & Proton Offline Cache

- **`warp-lite scan [--h2 | --wg | --all] [--limit <N>]`**:
  - Scans both **IPv4 and IPv6** Cloudflare Anycast ranges concurrently and automatically saves **all** passing endpoints (sorted by RTT) to `endpoints.json` under `"h2"` and `"wireguard"` (persisting `"limit"`).
  - When `connect` runs without `-e`, `warp-lite` automatically picks the fastest matching endpoint from `endpoints.json` (and races scanned H2 candidates in Happy Eyeballs), falling back to `config.json` if `endpoints.json` is absent.
- **`warp-lite proton <login|sync|select|logout>`**:
  - `proton login`: SRP auth + 365-day persistent certificate saved to `proton.json`.
  - `proton sync`: fetches all online free servers across all countries, resolves both `A` (IPv4) and `AAAA` (IPv6 for `v4+v6` nodes) via Cloudflare/Google DoH, and caches everything in `proton.json`.
  - `proton select [CC] [-4 | -6]`: 100% offline random server selection (globally or within `[CC]`) and persistent IPv4/IPv6 priority (`prefer_ipv6`) for Proton connections.
  - `proton logout`: revokes the certificate on Proton API and removes `proton.json` / `proton_wg.conf`.

---

## DPI Resilience & UDP Cover

- **TCP / TLS (`--sni`, `Conditional ALPN`, BoringSSL PQ)**: bypasses SNI-based DPI on HTTP/2 (`--h2`) using real BoringSSL (`X25519MLKEM768`) without requiring external kernel drivers like WinDivert.
- **UDP Pre-Warming (`--cover-file <PATH>`)**: replays a clean captured `.hex` / `.bin` packet sequence (Protocol 19) with realistic timing on the direct UDP socket before real WireGuard/QUIC traffic (`--wg`, `--wg-legacy`, `--h3`, or `--roam`) to open NAT/stateful paths and mask initial handshake packet sizes.
- **Handshake Shielding (`--roam`)**: runs the sensitive WireGuard or QUIC handshake inside the encrypted `H2` tunnel first, then migrates/roams to direct OS UDP.

---

## CLI Usage

```text
warp-lite register [--force]                 # Register MASQUE, WireGuard & quic_migration in config.json
warp-lite refresh                            # Refresh endpoints & keys from Cloudflare API
warp-lite rotate-keys                        # Rotate P-256 & X25519 keys in-place
warp-lite reset                              # Delete devices on Cloudflare and remove config.json
warp-lite scan [--h2 | --wg | --all] [--limit <N>]
warp-lite proton <login | sync | select [CC] [-4|-6] | logout>
warp-lite connect <PROTOCOL_FLAG> [OPTIONS]
```

### Connect Options
- `-e, --endpoint <IP[:PORT]>` — Override Tunnel 1 endpoint (`IPv4:PORT` or `[IPv6]:PORT`)
- `-4, --ipv4` / `-6, --ipv6` — Force IPv4 or IPv6 for Tunnel 1 / WARP
- `--h3` / `--h2` / `--wg` / `--wg-legacy` — Select WARP transport protocol (or exit hop in 3-tunnel/NAT64)
- `--proton [CC]` / `--wg-conf <PATH>` — Use Proton VPN (`proton.json`) or a standard `.conf` file
- `--roam` — Enable migration/roaming in chained modes (without `--roam`, chains stay permanent)
- `--nat64 [IDX|CIDR]` — Enable NAT64 chain (auto-tests all 6 providers if no index/CIDR is given)
- `--warp-endpoint <IP[:PORT]>` — Override WARP endpoint in 3-tunnel mode
- `--sni <HOST>` — Set and persist custom TLS SNI in `config.json`
- `--cover-file <PATH>` — Replay Protocol 19 `.hex` / `.bin` cover traffic on direct UDP
- `--mtu <576..=9000>` — Override TUN MTU (default `1280`)
- `--insecure` — Skip SPKI public key pinning in H2 mode
- `--no-pq` — Disable Post-Quantum TLS key exchange (`X25519MLKEM768`)

### Examples
```powershell
# 1) WARP account + endpoint scan
.\warp-lite.exe register --force
.\warp-lite.exe scan --all --limit 60

# 2) Direct WARP modes
.\warp-lite.exe connect --h3
.\warp-lite.exe connect --h2 --insecure
.\warp-lite.exe connect --wg

# 3) Proton setup (one-time login & sync, then offline)
.\warp-lite.exe proton login
.\warp-lite.exe proton sync
.\warp-lite.exe proton select NL -6

# 4) Proton direct, 2-tunnel permanent, or roaming/3-tunnel migration
.\warp-lite.exe connect --proton
.\warp-lite.exe connect --h2 --proton NL --insecure
.\warp-lite.exe connect --h2 --roam --proton NL --insecure
.\warp-lite.exe connect --h2 --roam --proton NL --h3 --insecure
.\warp-lite.exe connect --h2 --roam --proton NL --wg --insecure

# 5) NAT64 chains
.\warp-lite.exe connect --h2 --nat64 --wg --insecure
.\warp-lite.exe connect --h2 --roam --proton --nat64 2 --h3 --insecure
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

## Empirical Protocol Notes & References

- Empirical Cloudflare WARP protocol research: **[warp-ram-router](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router)** (MIT License)
- Inspired by MASQUE / WARP client concepts from **usque** / **[usque-rs](https://github.com/Diniboy1123)** (MIT License)

Distributed under the **Apache-2.0 License**. See [LICENSE](LICENSE) for details.
