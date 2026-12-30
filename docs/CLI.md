# warp-lite CLI & Protocol Reference

Complete command-line reference, transport modes, endpoint scanning, Proton offline cache, TURN relaying, Cloudflare Worker WS split-tunneling, and UDP cover options.

---

## Global & Core Commands

```text
warp-lite [COMMAND] [OPTIONS]

  menu                                         Launch interactive TUI menu (default when no args)
  connect <PROTOCOL_FLAG> [OPTIONS]            Connect to the tunnel
  register [-f | --force]                      Register MASQUE, WireGuard & quic_migration in config.json
  refresh                                      Fetch latest endpoints, peer keys & policy (GET /v0/reg/{id})
  rotate-keys                                  Rotate P-256 & X25519 keys in-place (PATCH /v0/reg/{id})
  scan [--h2 | --h3 | --wg | --all] [--limit <N>]
  proton <login | sync | select [CC] [-4|-6] | logout>
  reset                                        Delete device registrations on Cloudflare and remove config.json
  -h, --help                                   Print help
  -V, --version                                Print version
```

---

## Transport Modes (`connect`)

### 1. Direct Modes (Explicit Protocol Flag Required)

| Flag | Protocol / Target | Details |
|---|---|---|
| `--h3` | **WARP MASQUE HTTP/3** | QUIC/H3 (`quiche` sans-io) with mTLS + Post-Quantum (`X25519MLKEM768`, disable with `--no-pq`) |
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

## Connect Options

- `-4, --ipv4` / `-6, --ipv6` — Force IPv4 or IPv6 endpoint for Tunnel 1 / WARP (mutually exclusive)
- `--h3` / `--h2` / `--wg` / `--wg-legacy` — Select WARP transport protocol (or exit hop in 3-tunnel mode)
- `--proton [CC]` / `--wg-conf <PATH>` — Use Proton VPN (`proton.json`) or a standard `.conf` file
- `--turn [HOST:PORT]` — Relay non-WARP WireGuard (`--proton` or `--wg-conf`) through a TURN server (omit value to reuse saved `turn.json`)
  - `--turn-server <HOST:PORT>` — Explicit TURN server `HOST:PORT` (alias for `--turn HOST:PORT`)
  - `--turn-proto <PROTO>` — TURN transport: `udp|udp4|udp6|tcp|tcp4|tcp6|tls|tls4|tls6` (default: `udp`)
  - `--turn-port <PORT>` — Override TURN server port (e.g. `443`, `5349`, `3478`, `80`)
  - `--turn-user <USER>` / `--turn-pass <PASS>` / `--turn-realm <REALM>` — TURN authentication credentials
  - `--turn-sni <HOST>` — TURN TLS SNI override (defaults to `turn.cloudflare.com` for Cloudflare IPs)
  - `--turn-save` — Save TURN settings to `turn.json` for future bare `--turn` runs
  - *Note:* `--turn` cannot be combined with WARP or chained modes (`--h2`, `--h3`, `--wg`, `--wg-legacy`, `--roam`), because Cloudflare TURN blocks relaying to Cloudflare WARP endpoints. Use `-6` with `--proton --turn` to select dual-stack `4+6` Proton servers.
- `--roam` — Enable migration/roaming in chained modes (without `--roam`, chains stay permanent)
- `--sni <HOSTNAME>` — Set and persist custom TLS SNI hostname in `config.json`
- `--h2-verify` — Verify H2 stability (20 packets) across Cloudflare SNIs before chaining/bridging
- `--ws [VLESS_OR_TROJAN_URI]` — (`--h2` standalone only) Transparent Shecan-style split-tunneling for sanctioned domains via a Cloudflare Worker (`edgetunnel` `vless://` or `trojan://` over RFC 6455 WebSocket + TLS). Saves/loads `ws.json` automatically and normalizes static IPs to dynamic Cloudflare domains
  - `--ws-country <CODE|list>` — Override `--ws` resolver with one of 18 country ProxyIP domains (e.g. `us`, `nl`, `gb`, `tw`), or run `warp-lite connect --ws-country list` to print all supported codes
  - `--ws-domains <PATH>` — Custom domain list file for `--ws` (requires `--ws`; default: auto-synced `ws_domains.txt`)
  - `--ws-sync` — Re-download `ws_domains.txt` from `doctor-dns` GitHub/jsDelivr (excluding `cloudflare.com`) with automatic DNS failover on timeout
  - *Note:* `--ws` is only supported in standalone `--h2` mode (cannot combine with `--proton`, `--wg-conf`, `--h3`, `--wg`, `--wg-legacy`, or `--roam`).
- `--cover-file <PATH>` — Replay Protocol 19 `.hex` / `.bin` cover traffic on direct UDP before WireGuard/QUIC handshakes (`--wg`, `--wg-legacy`, `--h3`, or `--roam`)
- `--mtu <576..=9000>` — Override TUN interface MTU (default `1280`)
- `--no-pq` — Disable Post-Quantum TLS key exchange (`X25519MLKEM768`)

---

## Endpoint Scanning (`endpoints.json`) & Proton Offline Cache

- **`warp-lite scan [--h2 | --h3 | --wg | --all] [--limit <N>]`**:
  - `--h2`: scans both **IPv4 and IPv6** Cloudflare Anycast ranges concurrently for `H2/TLS` (`endpoints.json["h2"]`; default when no protocol flag is given).
  - `--h3`: opens an in-RAM `H2` tunnel (`MTU=1450`, IPv6 with IPv4 fallback) to probe **both IPv4 and IPv6** `QUIC/H3` endpoints (`endpoints.json["quic"]`).
  - `--wg`: scans `WireGuard 0xC0` endpoints across IPv4 & IPv6 (`endpoints.json["wireguard"]`).
  - `--all`: scans `H2/TLS`, `QUIC/H3`, and `WireGuard 0xC0` endpoints together.
  - `--limit <N>`: maximum candidate endpoints per protocol (persisted in `endpoints.json`).
  - Endpoint selection during `connect` is **100% automatic** from `endpoints.json` (with standard-port expansion and `5s` multi-candidate handshake retry; `H3` skips IPs returning TLS `error_code: 296`).
- **`warp-lite proton <login|sync|select|logout>`**:
  - `proton login [--user <U> --pass <P> [--totp <CODE>]]`: 2048-bit SRP-6a + `$2y$10$` bcrypt auth & 365-day persistent WireGuard certificate saved to `proton.json` (interactive prompt if credentials are omitted; supports 2FA TOTP).
  - `proton sync`: fetches all online free servers across all countries, resolves both `A` (IPv4) and `AAAA` (IPv6 for `v4+v6` nodes) via Cloudflare/Google DoH, and caches everything in `proton.json`.
  - `proton select [CC] [-4 | -6]`: 100% offline rotating server selection (globally or within `[CC]`) and persistent IPv4/IPv6 priority (`prefer_ipv6`) for Proton connections.
  - `proton logout`: revokes the certificate on Proton API and removes `proton.json` / `proton_wg.conf`.

---

## Examples

```powershell
# 1) WARP account + endpoint scan
.\warp-lite.exe register --force
.\warp-lite.exe scan --all --limit 60

# 2) Direct WARP modes
.\warp-lite.exe connect --h3
.\warp-lite.exe connect --h2 -6
.\warp-lite.exe connect --h2 -6 --ws "trojan://<PASS>@www.cloudflare.com:443?security=tls&type=ws&host=<WORKER_HOST>&sni=<WORKER_HOST>&path=%2F"
.\warp-lite.exe connect --h2 -6 --ws-country us
.\warp-lite.exe connect --h2 -6 --ws-sync
.\warp-lite.exe connect --ws-country list
.\warp-lite.exe connect --wg --cover-file meet_new.hex

# 3) Proton setup (interactive or non-interactive, then offline)
.\warp-lite.exe proton login
.\warp-lite.exe proton login --user <USER> --pass <PASS> --totp <CODE>
.\warp-lite.exe proton sync
.\warp-lite.exe proton select NL -6

# 4) Proton direct, over TURN (save once with --turn-save, then reuse --turn), 2-tunnel, or roaming
.\warp-lite.exe connect --proton
.\warp-lite.exe connect --proton NL --turn turn.cloudflare.com:3478 --turn-proto udp --turn-user <USER> --turn-pass <PASS> --turn-save
.\warp-lite.exe connect --proton NL --turn
.\warp-lite.exe connect --wg-conf my.conf --turn 141.101.90.1:443 --turn-proto tls --turn-user <USER> --turn-pass <PASS>
.\warp-lite.exe connect --h2 --proton NL
.\warp-lite.exe connect --h2 --roam --proton NL
.\warp-lite.exe connect --h2 --roam --proton NL --h3
.\warp-lite.exe connect --h2 --roam --proton NL --wg
```
