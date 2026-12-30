<div align="center">

<img src="assets/logo/warp-lite.svg" alt="warp-lite logo" width="88" />

# warp-lite

**Cross-platform Rust Cloudflare WARP & Proton VPN client** — MASQUE (`H3`/`H2` BoringSSL PQ), WireGuard (`0xC0` & over TURN), multi-tunnel `H2` chaining/roaming, Worker WS split-tunneling, and DPI bypass.

[![Release](https://img.shields.io/github/v/release/FrgfA4ftfzTdfyyyr5f6tESD3/warp-lite?style=flat-square)](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-lite/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Android%20%7C%20OpenWrt%20%7C%20Windows%20%7C%20Linux%20%7C%20macOS-informational?style=flat-square)](#platforms--downloads)

<br/>
<img src="assets/tui-menu.png" alt="warp-lite Windows TUI" width="780" />
<br/><br/>
<img src="assets/screenshots/android-light.png" alt="warp-lite Android App (Light Theme)" width="280" />

</div>

---

## Key Capabilities

- **MASQUE & WireGuard (`0xC0`)**: HTTP/3 (`quiche` sans-io) and HTTP/2 (`CONNECT-IP` over `boring` PQ `X25519MLKEM768`) + `boringtun` modern `0xC0` & legacy WireGuard.
- **In-Memory Chaining & Roaming (`--roam`)**: 2-tunnel & 3-tunnel (`H2 -> WG2 -> WARP H3/0xC0`) handshake shielding and QUIC/WG migration via a custom `net_raw` stack with zero extra OS TUN adapters.
- **Proton VPN & WireGuard-over-TURN**: Clean-room Apache-2.0 SRP-6a auth + offline `proton.json` server cache, plus TURN relay (`UDP`/`TCP`/`TLS`) for `--proton` and `--wg-conf`.
- **Worker WS Split-Tunneling & DPI Bypass**: Transparent `H2` split-tunneling via Cloudflare Workers (`edgetunnel` `vless://`/`trojan://`, 18 ProxyIP countries, `--ws-sync`), Conditional ALPN, `--h2-verify`, and Protocol 19 UDP cover replay (`--cover-file`).
- **Android & Router Ready**: Native Android app (`VpnService`, Light/Dark theme, 4-tab settings, live Cloudflare Trace flag/colo, `tun0` self-routing) and static `musl` binaries for OpenWrt/Linux routers.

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

# 2) Direct WARP (HTTP/3, HTTP/2, or WireGuard 0xC0)
warp-lite connect --h3
warp-lite connect --h2 -6 --ws-country us
warp-lite connect --wg

# 3) Multi-tunnel H2 -> Proton -> Direct UDP/QUIC roaming
warp-lite proton login && warp-lite proton sync
warp-lite connect --h2 --roam --proton NL --h3
```

> Full flag reference (`--turn`, `--ws*`, `--cover-file`, `--h2-verify`, `--sni`, `--wg-conf`, `proton select`, etc.) and detailed protocol tables are in [**`docs/CLI.md`**](docs/CLI.md).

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

- Empirical Cloudflare WARP protocol research: **[warp-ram-router](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router)** (MIT License)
- Inspired by MASQUE / WARP client concepts from **usque** / **[usque-rs](https://github.com/Diniboy1123)** (MIT License)

Distributed under the **Apache-2.0 License**. See [LICENSE](LICENSE) for details.
