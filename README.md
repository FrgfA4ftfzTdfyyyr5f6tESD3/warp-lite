<div align="center">

<img src="assets/logo/warp-lite.svg" alt="warp-lite logo" width="88" />

# warp-lite

**Zero-bloat Rust Cloudflare WARP & Proton VPN client** featuring **UDP Handshake Migration (`--roam`)** for both **QUIC (`H3`)** and **WireGuard**, in-memory multi-tunnel chaining, WireGuard-over-TURN, and driverless DPI bypass.

[![Release](https://img.shields.io/github/v/release/FrgfA4ftfzTdfyyyr5f6tESD3/warp-lite?style=flat-square)](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-lite/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Android%20%7C%20OpenWrt%20%7C%20Windows%20%7C%20Linux%20%7C%20macOS-informational?style=flat-square)](#platforms--downloads)

<br/>
<img src="assets/tui-menu.png" alt="warp-lite Windows TUI" width="780" />
<br/><br/>
<img src="assets/screenshots/android-light.png" alt="warp-lite Android App (Light Theme)" width="280" />

</div>

---

## What Makes `warp-lite` Different

- **UDP Handshake Migration for Both WireGuard & QUIC (`--roam`)**: Bypasses UDP handshake blocking by running the sensitive initial **WireGuard** (`0xC0` / Proton / `.conf`) or **QUIC (`H3`)** handshake inside an encrypted `H2` tunnel, verifying real direct RX, and migrating the live session seamlessly to direct OS UDP (`H2 & WG2` remain on standby until direct RX is confirmed).
- **In-Memory 2 & 3-Tunnel Chaining (`net_raw`)**: Chains `H2 -> WG2 -> WARP H3/0xC0` entirely in RAM via a hand-written IPv4/IPv6/UDP/ICMP stack with **zero extra OS TUN adapters**.
- **Driverless TLS/DPI Bypass (`H2` + `BoringSSL` PQ)**: Hand-written RFC 9113/9297 HTTP/2 `CONNECT-IP` over `boring` (`X25519MLKEM768`) with **Conditional ALPN** (`[]` for official WARP SNIs, `h2` for custom SNIs) and `--h2-verify` — no WinDivert or kernel drivers required.
- **WARP Modern `0xC0` + Protocol 19 UDP Cover (`--cover-file`)**: Full `0xc1`/`0xc2`/`0xc4` framing (`session_affinity_tag`, random `mac2`, adaptive handshake padding) plus timed `.hex`/`.bin` cover-packet pre-warming on direct UDP before WireGuard/QUIC handshakes.
- **WireGuard-over-TURN (`--turn`)**: Relays `--proton` and `--wg-conf` WireGuard traffic over TURN (`UDP`/`TCP`/`TLS`, IPv4/IPv6) with one-time credential persistence (`turn.json`).
- **Clean-Room Apache-2.0 Proton VPN (`proton.json`)**: Pure-Rust 2048-bit SRP-6a + `$2y$10$` bcrypt auth, persistent 365-day keys, DoH (`A`+`AAAA`) resolution, and 100% offline server/country rotation (`proton select`).
- **Transparent Worker WS Split-Tunneling (`--ws`)**: Routes sanctioned domains inside standalone `--h2` through Cloudflare Workers (`edgetunnel` `vless://`/`trojan://` over RFC 6455 WebSocket + TLS) with 18 ProxyIP country resolvers and `doctor-dns` auto-sync.
- **Pure-`std` Core, One Codebase**: Custom JSON DOM, Base64, HTTP/1.1, and `net_raw` powering Android (`VpnService` + `protect(fd)`), static `musl` OpenWrt routers, and Windows/Linux/macOS.

---

## Platforms & Downloads

Prebuilt binaries and APKs are published on [**GitHub Releases**](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-lite/releases):

| Platform | Variants / Architectures | Notes |
|---|---|---|
| **Android** | `user` (`arm64-v8a`, `armeabi-v7a`) · `dev` (`arm64-v8a-debug`) | `user` is the clean end-user APK; `dev` includes ADB `DebugReceiver` & verbose native logs |
| **OpenWrt / Router** | Static `musl`: `aarch64`, `armv7`, `x86_64` | Single static binary (`warp-lite-router-*-musl.tar.gz`), zero libc dependencies |
| **Windows** | `x86_64`, `arm64` | Embedded app icon, automated routes & DNS leak firewall |
| **Linux / macOS** | Linux (`x86_64`, `aarch64`, `armv7`) · macOS (`arm64`, `x86_64`) | Full CLI + interactive TUI (`warp-lite menu`) |

---

## Quick Start

```bash
# 1) Register WARP keys & scan endpoints (IPv4 + IPv6)
warp-lite register --force
warp-lite scan --all --limit 60

# 2) Direct WARP (HTTP/3, HTTP/2 + Worker WS, or WireGuard 0xC0 + UDP cover)
warp-lite connect --h3
warp-lite connect --h2 -6 --ws-country us
warp-lite connect --wg --cover-file meet_new.hex

# 3) Multi-tunnel H2 -> Proton -> Direct UDP/QUIC roaming (or WireGuard over TURN)
warp-lite proton login && warp-lite proton sync
warp-lite connect --h2 --roam --proton NL --h3
warp-lite connect --proton NL --turn
```

> Full flag reference (`--turn*`, `--ws*`, `--cover-file`, `--h2-verify`, `--sni`, `--wg-conf`, `proton login --totp`, etc.) and protocol tables: [**`docs/CLI.md`**](docs/CLI.md).

---

## Building from Source

```bash
# Desktop (Linux / macOS)
cargo build --release

# Windows cross-compile from Linux
cargo build --release --target x86_64-pc-windows-gnu

# OpenWrt / Static Router (musl via cargo-zigbuild)
cargo zigbuild --release --target aarch64-unknown-linux-musl

# Android (.so via cargo-ndk + Gradle userRelease / devDebug)
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release
```

---
## Empirical Protocol Notes & References

- MASQUE H3/H2 routing, `CfConnectionId` wire format, `Unimog` two-hop limits & single-colo multi-country egress: [**`docs/QUIC_CID_DISCOVERY.md`**](docs/QUIC_CID_DISCOVERY.md)
- Empirical Cloudflare WARP protocol research: **[warp-ram-router](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router)** (MIT License)
- Inspired by MASQUE / WARP client concepts from **usque** / **[usque-rs](https://github.com/Diniboy1123)** (MIT License)

Distributed under the **Apache-2.0 License**. See [LICENSE](LICENSE) for details.
