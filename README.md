# warp-lite

A lightweight, userspace Cloudflare WARP & Proton VPN client in Rust supporting **MASQUE (HTTP/3 & HTTP/2)**, **WireGuard (WARP `0xC0` & Standard)**, **WireGuard-over-TURN (`udp`/`tcp`/`tls`)**, **VLESS/Trojan WebSocket split-tunneling (`--ws`, `--ws-country`, `--ws-sync`)**, **clean-room Proton VPN SRP auth + offline server cache**, **Anycast endpoint scanning (`endpoints.json`)**, and **multi-tunnel chaining / migration over HTTP/2**.

<table>
  <tr>
    <td align="center">
      <b>Desktop Terminal Menu</b><br/>
      <img src="assets/tui-menu.png" alt="warp-lite Interactive Terminal Menu" width="600"/>
    </td>
    <td align="center">
      <b>Android App (Light & Dark)</b><br/>
      <img src="assets/screenshots/android-light.png" alt="warp-lite Android UI" width="230"/>
    </td>
  </tr>
</table>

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

| Flag | Protocol / Target | Details |
|---|---|---|
| `--h3` | **WARP MASQUE HTTP/3** | QUIC/H3 with mTLS + Post-Quantum (`X25519MLKEM768`, disable with `--no-pq`) |
| `--h2` | **WARP MASQUE HTTP/2** | TCP + BoringSSL `CONNECT-IP`; conditional ALPN (`[]` for the 4 official WARP SNIs, `h2` for custom SNIs) |
| `--wg` | **WARP WireGuard (`0xC0`)** | Modern `0xc1`/`0xc2`/`0xc4` framing, 4-byte `session_affinity_tag`, random `mac2`, adaptive handshake padding |
| `--wg-legacy` | **WARP WireGuard (Legacy)** | Standard `0x01..0x04` WireGuard framing against WARP |
| `--proton [CC]` | **Proton WireGuard** | Direct connection from offline `proton.json` (rotates servers in `[CC]` if given, else active/saved server) |
| `--wg-conf <PATH>` | **Custom `.conf` WireGuard** | Direct connection using any standard WireGuard `.conf` file via `boringtun` |

### 2. Chained & Roaming Modes (`--h2` Base)

> Without `--roam`, chained modes stay **permanent** (`H2` remains open). With `--roam`, `H2` shields the handshake and migrates/roams to the direct path.

| Flags | Tunnel Path | Behavior |
|---|---|---|
| `--h2 --proton [CC]` *(or `--wg-conf`)* | `H2 (1480) -> WG -> warp0` | **Permanent 2-tunnel chain**: all traffic stays inside `H2` |
| `--h2 --roam --proton [CC]` *(or `--wg-conf`)* | `H2 -> WG -> Direct UDP` | **2-tunnel WG roaming**: handshakes over `H2`, then roams to direct OS UDP and closes `H2` |
| `--h2 --roam --proton [CC] --wg` | `H2 (1480) -> WG2 (1350) -> WARP-0xC0 -> Direct UDP` | **3-tunnel WARP WG roaming**: keeps `H2 & WG2` on standby until direct RX is verified (auto-retries Tunnel 3 on failure), then closes them |
| `--h2 --roam --proton [CC] --h3` | `H2 (1480) -> WG2 (1400) -> WARP H3 -> Direct UDP` | **3-tunnel QUIC/H3 migration**: keeps `H2 & WG2` on standby until direct RX is verified (auto-retries Tunnel 3 on failure), then closes them |

---

## Endpoint Scanning (`endpoints.json`) & Proton Offline Cache

- **`warp-lite scan [--h2 | --h3 | --wg | --all] [--limit <N>]`**:
  - `--h2`: scans both **IPv4 and IPv6** Cloudflare Anycast ranges concurrently for `H2/TLS` (`endpoints.json["h2"]`).
  - `--h3`: opens an in-RAM `H2` tunnel (`MTU=1450`, IPv6 with IPv4 fallback) to probe **both IPv4 and IPv6** `QUIC/H3` endpoints (`endpoints.json["quic"]`).
  - `--wg`: scans `WireGuard 0xC0` endpoints across IPv4 & IPv6 (`endpoints.json["wireguard"]`).
  - Endpoint selection during `connect` is **100% automatic** from `endpoints.json` (with standard-port expansion and `5s` multi-candidate handshake retry; `H3` skips IPs returning TLS `error_code: 296`).
- **`warp-lite proton <login|sync|select|logout>`**:
  - `proton login`: SRP auth + 365-day persistent certificate saved to `proton.json`.
  - `proton sync`: fetches all online free servers across all countries, resolves both `A` (IPv4) and `AAAA` (IPv6 for `v4+v6` nodes) via Cloudflare/Google DoH, and caches everything in `proton.json`.
  - `proton select [CC] [-4 | -6]`: 100% offline rotating server selection (globally or within `[CC]`) and persistent IPv4/IPv6 priority (`prefer_ipv6`) for Proton connections.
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
warp-lite scan [--h2 | --h3 | --wg | --all] [--limit <N>]
warp-lite proton <login | sync | select [CC] [-4|-6] | logout>
warp-lite connect <PROTOCOL_FLAG> [OPTIONS]
```

### Connect Options
- `-4, --ipv4` / `-6, --ipv6` — Force IPv4 or IPv6 for Tunnel 1 / WARP
- `--h3` / `--h2` / `--wg` / `--wg-legacy` — Select WARP transport protocol (or exit hop in 3-tunnel mode)
- `--proton [CC]` / `--wg-conf <PATH>` — Use Proton VPN (`proton.json`) or a standard `.conf` file
- `--turn [HOST:PORT]` (`--turn-proto`, `--turn-port`, `--turn-user`, `--turn-pass`, `--turn-realm`, `--turn-sni`, `--turn-save`) — Relay non-WARP WireGuard (`--proton` or `--wg-conf`) through a TURN server. Pass `--turn-save` once to store credentials in `turn.json`, then run `--turn` without arguments on subsequent connects (use `-6` with `--proton --turn` to select dual-stack `4+6` Proton servers, or `-4` for IPv4-only; Cloudflare TURN blocks Cloudflare WARP endpoints)
- `--roam` — Enable migration/roaming in chained modes (without `--roam`, chains stay permanent)
- `--sni <HOST>` — Set and persist custom TLS SNI in `config.json`
- `--h2-verify` — Verify H2 stability across Cloudflare SNIs before chaining/bridging
- `--ws [URI]` / `--ws-country <CODE|list>` / `--ws-domains <PATH>` / `--ws-sync` — (`--h2` only) Transparent Shecan-style split-tunneling for sanctioned domains via a Cloudflare Worker (`edgetunnel` `vless://` or `trojan://` over RFC 6455 WebSocket + TLS). Saves/loads `ws.json` automatically, normalizes static IPs to dynamic Cloudflare domains, supports 18 ProxyIP country resolvers (`--ws-country`), and auto-syncs `ws_domains.txt` from `doctor-dns` (`--ws-sync`, excluding `cloudflare.com`) with automatic DNS failover on timeout
- `--cover-file <PATH>` — Replay Protocol 19 `.hex` / `.bin` cover traffic on direct UDP
- `--mtu <576..=9000>` — Override TUN MTU (default `1280`)
- `--no-pq` — Disable Post-Quantum TLS key exchange (`X25519MLKEM768`)

### Examples
```powershell
# 1) WARP account + endpoint scan
.\warp-lite.exe register --force
.\warp-lite.exe scan --all --limit 60

# 2) Direct WARP modes
.\warp-lite.exe connect --h3
.\warp-lite.exe connect --h2
.\warp-lite.exe connect --h2 -6 --ws "trojan://<PASS>@www.cloudflare.com:443?security=tls&type=ws&host=<WORKER_HOST>&sni=<WORKER_HOST>&path=%2F"
.\warp-lite.exe connect --h2 -6 --ws-country us
.\warp-lite.exe connect --h2 -6 --ws-sync
.\warp-lite.exe connect --ws-country list
.\warp-lite.exe connect --wg

# 3) Proton setup (one-time login & sync, then offline)
.\warp-lite.exe proton login
.\warp-lite.exe proton sync
.\warp-lite.exe proton select NL -6

# 4) Proton direct, over TURN (save once with --turn-save, then reuse --turn), 2-tunnel, or roaming
.\warp-lite.exe connect --proton
.\warp-lite.exe connect --proton NL --turn turn.cloudflare.com:3478 --turn-proto udp --turn-user <USER> --turn-pass <PASS> --turn-save
.\warp-lite.exe connect --proton NL --turn
.\warp-lite.exe connect --wg-conf my.conf --turn
.\warp-lite.exe connect --h2 --proton NL
.\warp-lite.exe connect --h2 --roam --proton NL
.\warp-lite.exe connect --h2 --roam --proton NL --h3
.\warp-lite.exe connect --h2 --roam --proton NL --wg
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
