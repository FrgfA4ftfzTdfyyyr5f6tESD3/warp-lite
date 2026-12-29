use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boring::hash::{hash, MessageDigest};
use boring::rand::rand_bytes;
use boring::ssl::{SslConnector, SslMethod};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_boring::SslStream;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_HEADER_LEN: usize = 20;
const TURN_CHANNEL_WG: u16 = 0x4000;

const STUN_ALLOCATE_REQ: u16 = 0x0003;
const STUN_ALLOCATE_RESP: u16 = 0x0103;
const STUN_ALLOCATE_ERR: u16 = 0x0113;
const STUN_REFRESH_REQ: u16 = 0x0004;
const STUN_REFRESH_RESP: u16 = 0x0104;
const STUN_CREATE_PERM_REQ: u16 = 0x0008;
const STUN_CREATE_PERM_RESP: u16 = 0x0108;
const STUN_CREATE_PERM_ERR: u16 = 0x0118;
const STUN_CHANNEL_BIND_REQ: u16 = 0x0009;
const STUN_CHANNEL_BIND_RESP: u16 = 0x0109;
const STUN_CHANNEL_BIND_ERR: u16 = 0x0119;
const STUN_SEND_INDICATION: u16 = 0x0016;
const STUN_DATA_INDICATION: u16 = 0x0017;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_FINGERPRINT: u16 = 0x8028;
const FINGERPRINT_XOR_VALUE: u32 = 0x5354_554e;

const TURN_DEFAULT_LIFETIME_SECS: u32 = 600;
const TURN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Client-to-TURN transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnProto {
    Udp,
    Udp4,
    Udp6,
    Tcp,
    Tcp4,
    Tcp6,
    Tls,
    Tls4,
    Tls6,
}

impl TurnProto {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "udp" => Ok(Self::Udp),
            "udp4" => Ok(Self::Udp4),
            "udp6" => Ok(Self::Udp6),
            "tcp" => Ok(Self::Tcp),
            "tcp4" => Ok(Self::Tcp4),
            "tcp6" => Ok(Self::Tcp6),
            "tls" => Ok(Self::Tls),
            "tls4" => Ok(Self::Tls4),
            "tls6" => Ok(Self::Tls6),
            other => bail!("unsupported TurnProto '{other}' (expected udp/udp4/udp6/tcp/tcp4/tcp6/tls/tls4/tls6)"),
        }
    }

    pub fn is_stream(self) -> bool {
        !matches!(self, Self::Udp | Self::Udp4 | Self::Udp6)
    }

    pub fn is_tls(self) -> bool {
        matches!(self, Self::Tls | Self::Tls4 | Self::Tls6)
    }

    pub fn force_v4(self) -> bool {
        matches!(self, Self::Udp4 | Self::Tcp4 | Self::Tls4)
    }

    pub fn force_v6(self) -> bool {
        matches!(self, Self::Udp6 | Self::Tcp6 | Self::Tls6)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
            Self::Tcp => "tcp",
            Self::Tcp4 => "tcp4",
            Self::Tcp6 => "tcp6",
            Self::Tls => "tls",
            Self::Tls4 => "tls4",
            Self::Tls6 => "tls6",
        }
    }
}

pub const TURN_CONFIG_PATH: &str = "turn.json";

/// Replaces the port in a `host:port` or `[ipv6]:port` TURN server string.
pub fn apply_port_override(server: &str, new_port: u16) -> String {
    let host = split_host_port(server, new_port)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| server.trim().to_string());
    if host.contains(':') {
        format!("[{host}]:{new_port}")
    } else {
        format!("{host}:{new_port}")
    }
}

/// Adjusts the default Cloudflare TURN port (`3478`/`80` <-> `443`) when `--turn-proto`
/// is overridden without `--turn <HOST:PORT>` or `--turn-port`.
pub fn auto_port_for_cloudflare_proto(server: &str, proto: TurnProto) -> String {
    let Ok((host, cur_port)) = split_host_port(server, default_turn_port(proto)) else {
        return server.to_string();
    };
    let is_cf = host.eq_ignore_ascii_case("turn.cloudflare.com")
        || matches!(
            host.as_str(),
            "141.101.90.1" | "162.159.207.1" | "2a06:98c1:3200::1" | "2606:4700:48::1"
        );
    if !is_cf {
        return server.to_string();
    }
    if proto.is_tls() && (cur_port == 3478 || cur_port == 80) {
        return apply_port_override(server, 443);
    }
    if !proto.is_tls() && (cur_port == 5349 || cur_port == 443 && !matches!(proto, TurnProto::Udp | TurnProto::Udp4 | TurnProto::Udp6)) {
        return apply_port_override(server, 3478);
    }
    server.to_string()
}

/// TURN relay configuration parsed from WireGuard `.conf`, CLI flags, or `turn.json`.
#[derive(Debug, Clone)]
pub struct TurnConfig {
    pub server: String,
    pub sni: Option<String>,
    pub username: String,
    pub password: String,
    pub realm: Option<String>,
    pub proto: TurnProto,
}

impl TurnConfig {
    pub fn load_from_file(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let val = crate::json::JsonValue::parse(&raw)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let server = val
            .get_str("server")
            .ok_or_else(|| anyhow!("missing 'server' in {}", path.display()))?
            .to_string();
        let proto = match val.get_str("proto") {
            Some(p) => TurnProto::parse(p)?,
            None => TurnProto::Udp,
        };
        Ok(Self {
            server,
            sni: val.get_str("sni").map(str::to_string),
            username: val.get_str("username").unwrap_or_default().to_string(),
            password: val.get_str("password").unwrap_or_default().to_string(),
            realm: val.get_str("realm").map(str::to_string),
            proto,
        })
    }

    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        let mut fields = vec![
            (
                "server".to_string(),
                crate::json::JsonValue::String(self.server.clone()),
            ),
            (
                "proto".to_string(),
                crate::json::JsonValue::String(self.proto.label().to_string()),
            ),
            (
                "username".to_string(),
                crate::json::JsonValue::String(self.username.clone()),
            ),
            (
                "password".to_string(),
                crate::json::JsonValue::String(self.password.clone()),
            ),
        ];
        if let Some(ref realm) = self.realm {
            fields.push((
                "realm".to_string(),
                crate::json::JsonValue::String(realm.clone()),
            ));
        }
        if let Some(ref sni) = self.sni {
            fields.push((
                "sni".to_string(),
                crate::json::JsonValue::String(sni.clone()),
            ));
        }
        let body = crate::json::JsonValue::Object(fields).to_string_pretty();
        std::fs::write(path, body)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }
}

/// Active TURN relay handle used by `wireguard.rs` in place of a raw `UdpSocket`.
pub struct TurnRelay {
    server_ip: IpAddr,
    tx_to_turn: mpsc::Sender<Vec<u8>>,
    rx_from_turn: Mutex<mpsc::Receiver<Vec<u8>>>,
    rx_task: JoinHandle<()>,
    tx_task: JoinHandle<()>,
}

impl Drop for TurnRelay {
    fn drop(&mut self) {
        self.rx_task.abort();
        self.tx_task.abort();
    }
}

struct PreparedTurn {
    server_addr: SocketAddr,
    transport: TurnTransport,
    relayed_addr: SocketAddr,
    realm: String,
    nonce: String,
    lifetime: u32,
}

impl TurnRelay {
    /// Connects to the TURN server using a parallel Happy Eyeballs race across resolved
    /// candidates (preferred IP family first, fallback family second), allocates an IPv4
    /// UDP relay, binds channel `0x4000` to `peer_addr`, and spawns the background
    /// relay + refresh task.
    pub async fn connect(cfg: &TurnConfig, peer_addr: SocketAddr) -> Result<Self> {
        if !peer_addr.is_ipv4() {
            bail!(
                "TURN relay egress supports IPv4 UDP peers only; [Peer] Endpoint ({peer_addr}) must be IPv4"
            );
        }

        let (host, port) = split_host_port(&cfg.server, default_turn_port(cfg.proto))?;
        if cfg.proto.is_stream()
            && !cfg.proto.is_tls()
            && port == 443
            && host.eq_ignore_ascii_case("turn.cloudflare.com")
        {
            println!(
                "[TURN] Warning: Cloudflare TURN over TCP listens on ports 3478/80 (port 443 is TLS/UDP only)"
            );
        }

        let (preferred, fallback) = resolve_turn_candidates(&host, port, cfg.proto).await?;
        let prepared = if !preferred.is_empty() {
            match Self::race_turn_pool(cfg, peer_addr, &host, &preferred).await {
                Ok(p) => p,
                Err(err) if !fallback.is_empty() => {
                    println!(
                        "[TURN] Preferred pool failed ({err:#}); racing fallback endpoints ..."
                    );
                    Self::race_turn_pool(cfg, peer_addr, &host, &fallback).await?
                }
                Err(err) => return Err(err),
            }
        } else {
            Self::race_turn_pool(cfg, peer_addr, &host, &fallback).await?
        };

        let server_ip = prepared.server_addr.ip();
        println!(
            "[TURN] Allocated relay {} via {} ({server_ip})",
            prepared.relayed_addr,
            cfg.proto.label()
        );
        let realm = prepared.realm;
        let nonce = prepared.nonce;
        let lifetime = prepared.lifetime;
        let transport = prepared.transport;

        let (tx_to_turn, mut rx_out) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_in, rx_from_turn) = mpsc::channel::<Vec<u8>>(1024);

        let refresh_secs = u64::from((lifetime / 2).clamp(30, 240));
        let username = cfg.username.clone();
        let password = cfg.password.clone();
        let auth_state = Arc::new(Mutex::new((realm, nonce, lifetime)));
        let auth_rx = Arc::clone(&auth_state);
        let channel_bound = Arc::new(AtomicBool::new(true));
        let bound_rx = Arc::clone(&channel_bound);
        let bound_tx = Arc::clone(&channel_bound);
        let stale_nonce_notify = Arc::new(Notify::new());
        let stale_rx = Arc::clone(&stale_nonce_notify);
        let (mut reader, mut writer) = transport.into_split();

        let rx_task = tokio::spawn(async move {
            loop {
                match reader.recv_frame().await {
                    Ok(frame) => {
                        if let Some(wg_pkt) = unwrap_turn_rx_frame(&frame, Some(peer_addr)) {
                            let _ = tx_in.try_send(wg_pkt);
                        } else if let Ok(msg) = parse_stun_message(&frame) {
                            if msg.has_fingerprint && !msg.fingerprint_ok {
                                continue;
                            }
                            if msg.msg_type == STUN_CHANNEL_BIND_RESP {
                                bound_rx.store(true, Ordering::Relaxed);
                            }
                            if msg.msg_type == STUN_REFRESH_RESP {
                                if let Some(lt) = msg.lifetime {
                                    if lt > 0 {
                                        auth_rx.lock().await.2 = lt;
                                    }
                                }
                            }
                            if msg.nonce.is_some() || msg.realm.is_some() {
                                let mut guard = auth_rx.lock().await;
                                if let Some(new_realm) = msg.realm {
                                    guard.0 = new_realm;
                                }
                                if let Some(new_nonce) = msg.nonce {
                                    guard.1 = new_nonce;
                                }
                            }
                            if msg.error_code == Some(438) {
                                bound_rx.store(false, Ordering::Relaxed);
                                stale_rx.notify_one();
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("[TURN] receive error: {err}");
                        break;
                    }
                }
            }
        });

        let tx_task = tokio::spawn(async move {
            let mut refresh_tick = tokio::time::interval(Duration::from_secs(refresh_secs));
            refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            refresh_tick.tick().await;
            let mut stale_retries = 0u8;

            loop {
                tokio::select! {
                    maybe_out = rx_out.recv() => {
                        let Some(wg_pkt) = maybe_out else { break; };
                        let frame = if bound_tx.load(Ordering::Relaxed) {
                            encode_channel_data(TURN_CHANNEL_WG, &wg_pkt, true)
                        } else {
                            build_send_indication(peer_addr, &wg_pkt)
                        };
                        if let Err(err) = writer.send_frame(&frame).await {
                            eprintln!("[TURN] send error: {err}");
                            break;
                        }
                    }
                    _ = refresh_tick.tick() => {
                        stale_retries = 0;
                        send_refresh_and_bind(
                            &mut writer,
                            &auth_state,
                            &username,
                            &password,
                            peer_addr,
                        ).await;
                    }
                    _ = stale_nonce_notify.notified() => {
                        if stale_retries < 3 {
                            stale_retries += 1;
                            send_refresh_and_bind(
                                &mut writer,
                                &auth_state,
                                &username,
                                &password,
                                peer_addr,
                            ).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            server_ip,
            tx_to_turn,
            rx_from_turn: Mutex::new(rx_from_turn),
            rx_task,
            tx_task,
        })
    }

    pub fn server_ip(&self) -> IpAddr {
        self.server_ip
    }

    pub async fn send(&self, pkt: &[u8]) -> Result<()> {
        self.tx_to_turn
            .send(pkt.to_vec())
            .await
            .map_err(|_| anyhow!("TURN relay TX channel closed"))
    }

    async fn race_turn_pool(
        cfg: &TurnConfig,
        peer_addr: SocketAddr,
        host: &str,
        pool: &[SocketAddr],
    ) -> Result<PreparedTurn> {
        if pool.len() == 1 {
            return Self::handshake_candidate(cfg.clone(), peer_addr, host.to_string(), pool[0])
                .await;
        }
        let mut set = tokio::task::JoinSet::new();
        for &addr in pool.iter().take(8) {
            let cfg_c = cfg.clone();
            let host_c = host.to_string();
            set.spawn(async move { Self::handshake_candidate(cfg_c, peer_addr, host_c, addr).await });
        }
        let mut last_err = None;
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(prepared)) => {
                    set.abort_all();
                    return Ok(prepared);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(join_err) => last_err = Some(anyhow!("TURN race task failed: {join_err}")),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("all TURN candidates failed")))
    }

    async fn handshake_candidate(
        cfg: TurnConfig,
        peer_addr: SocketAddr,
        host: String,
        server_addr: SocketAddr,
    ) -> Result<PreparedTurn> {
        let cfg = &cfg;
        let server_ip = server_addr.ip();

        let mut transport = TurnTransport::connect(server_addr, &host, cfg).await?;
        let is_stream = transport.is_stream();

        let mut realm = cfg.realm.clone().unwrap_or_default();
        let mut nonce = String::new();

        let mut relayed_addr: Option<SocketAddr> = None;
        let mut lifetime: u32 = TURN_DEFAULT_LIFETIME_SECS;

        // Step 1 & 2: Allocate with up to 3 auth/stale-nonce (401/438) attempts,
        // matching rtc-turn MAX_RETRY_ATTEMPTS = 3.
        for attempt in 0..3u8 {
            let tx_id = random_tx_id();
            let (req, integrity_key) = if attempt == 0
                && (cfg.username.is_empty() || realm.is_empty() || nonce.is_empty())
            {
                (
                    build_stun_request(
                        STUN_ALLOCATE_REQ,
                        tx_id,
                        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
                        None,
                    )?,
                    None,
                )
            } else {
                if cfg.username.is_empty() || cfg.password.is_empty() {
                    bail!("TURN server requires authentication (missing TurnUsername / TurnPassword)");
                }
                let auth = TurnAuth {
                    username: &cfg.username,
                    realm: &realm,
                    nonce: &nonce,
                    password: &cfg.password,
                };
                let key = compute_long_term_key(auth.username, auth.realm, auth.password)?;
                (
                    build_stun_request(
                        STUN_ALLOCATE_REQ,
                        tx_id,
                        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
                        Some(&auth),
                    )?,
                    Some(key),
                )
            };

            let resp = perform_stun_transaction(
                &mut transport,
                &req,
                STUN_ALLOCATE_REQ,
                tx_id,
                integrity_key.as_deref(),
                is_stream,
                TURN_HANDSHAKE_TIMEOUT,
            )
            .await
            .context("TURN Allocate failed")?;

            match resp.msg_type {
                STUN_ALLOCATE_RESP => {
                    if resp.lifetime == Some(0) {
                        bail!("TURN Allocate returned invalid LIFETIME=0");
                    }
                    relayed_addr = resp.relayed_addr;
                    if let Some(lt) = resp.lifetime {
                        lifetime = lt;
                    }
                    break;
                }
                STUN_ALLOCATE_ERR => {
                    let code = resp.error_code.unwrap_or(0);
                    if (code == 401 || code == 438) && attempt < 2 {
                        let Some(r) = resp.realm else {
                            bail!("TURN Allocate {code} missing REALM");
                        };
                        let Some(n) = resp.nonce else {
                            bail!("TURN Allocate {code} missing NONCE");
                        };
                        realm = r;
                        nonce = n;
                        continue;
                    }
                    bail!(
                        "TURN Allocate rejected with error {code}: {}",
                        resp.error_reason.as_deref().unwrap_or("unknown")
                    );
                }
                other => bail!("unexpected STUN response 0x{other:04x} during Allocate"),
            }
        }

        let relayed_addr = relayed_addr.unwrap_or_else(|| SocketAddr::new(server_ip, 0));

        // Step 3: CreatePermission + ChannelBind (0x4000) with 438 stale-nonce retries.
        for attempt in 0..3u8 {
            let tx_id = random_tx_id();
            let (perm_req, key) = if !cfg.username.is_empty() {
                let auth = TurnAuth {
                    username: &cfg.username,
                    realm: &realm,
                    nonce: &nonce,
                    password: &cfg.password,
                };
                let k = compute_long_term_key(auth.username, auth.realm, auth.password)?;
                (
                    build_stun_request(
                        STUN_CREATE_PERM_REQ,
                        tx_id,
                        &[(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id))],
                        Some(&auth),
                    )?,
                    Some(k),
                )
            } else {
                (
                    build_stun_request(
                        STUN_CREATE_PERM_REQ,
                        tx_id,
                        &[(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id))],
                        None,
                    )?,
                    None,
                )
            };
            let perm_resp = perform_stun_transaction(
                &mut transport,
                &perm_req,
                STUN_CREATE_PERM_REQ,
                tx_id,
                key.as_deref(),
                is_stream,
                TURN_HANDSHAKE_TIMEOUT,
            )
            .await
            .context("TURN CreatePermission failed")?;
            match perm_resp.msg_type {
                STUN_CREATE_PERM_RESP => break,
                STUN_CREATE_PERM_ERR => {
                    let code = perm_resp.error_code.unwrap_or(0);
                    if code == 438 && attempt < 2 {
                        if let Some(r) = perm_resp.realm {
                            realm = r;
                        }
                        if let Some(n) = perm_resp.nonce {
                            nonce = n;
                        }
                        continue;
                    }
                    bail!(
                        "TURN CreatePermission for {peer_addr} failed (error {code}: {})",
                        perm_resp.error_reason.as_deref().unwrap_or("forbidden")
                    );
                }
                other => bail!("unexpected STUN response 0x{other:04x} to CreatePermission"),
            }
        }

        for attempt in 0..3u8 {
            let tx_id = random_tx_id();
            let mut ch_attr = Vec::with_capacity(4);
            ch_attr.extend_from_slice(&TURN_CHANNEL_WG.to_be_bytes());
            ch_attr.extend_from_slice(&[0, 0]);
            let (bind_req, key) = if !cfg.username.is_empty() {
                let auth = TurnAuth {
                    username: &cfg.username,
                    realm: &realm,
                    nonce: &nonce,
                    password: &cfg.password,
                };
                let k = compute_long_term_key(auth.username, auth.realm, auth.password)?;
                (
                    build_stun_request(
                        STUN_CHANNEL_BIND_REQ,
                        tx_id,
                        &[
                            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id)),
                            (ATTR_CHANNEL_NUMBER, ch_attr),
                        ],
                        Some(&auth),
                    )?,
                    Some(k),
                )
            } else {
                (
                    build_stun_request(
                        STUN_CHANNEL_BIND_REQ,
                        tx_id,
                        &[
                            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id)),
                            (ATTR_CHANNEL_NUMBER, ch_attr),
                        ],
                        None,
                    )?,
                    None,
                )
            };
            let bind_resp = perform_stun_transaction(
                &mut transport,
                &bind_req,
                STUN_CHANNEL_BIND_REQ,
                tx_id,
                key.as_deref(),
                is_stream,
                TURN_HANDSHAKE_TIMEOUT,
            )
            .await
            .context("TURN ChannelBind failed")?;
            match bind_resp.msg_type {
                STUN_CHANNEL_BIND_RESP => break,
                STUN_CHANNEL_BIND_ERR => {
                    let code = bind_resp.error_code.unwrap_or(0);
                    if code == 438 && attempt < 2 {
                        if let Some(r) = bind_resp.realm {
                            realm = r;
                        }
                        if let Some(n) = bind_resp.nonce {
                            nonce = n;
                        }
                        continue;
                    }
                    bail!(
                        "TURN ChannelBind for {peer_addr} failed (error {code}: {})",
                        bind_resp.error_reason.as_deref().unwrap_or("failed")
                    );
                }
                other => bail!("unexpected STUN response 0x{other:04x} to ChannelBind"),
            }
        }

        Ok(PreparedTurn {
            server_addr,
            transport,
            relayed_addr,
            realm,
            nonce,
            lifetime,
        })
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut rx = self.rx_from_turn.lock().await;
        let pkt = rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("TURN relay RX channel closed"))?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    pub fn try_recv(&self, buf: &mut [u8]) -> Option<usize> {
        let mut rx = self.rx_from_turn.try_lock().ok()?;
        let pkt = rx.try_recv().ok()?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Some(n)
    }
}

enum TurnTransport {
    Udp(UdpSocket, Vec<u8>),
    Tcp(TcpStream),
    Tls(SslStream<TcpStream>),
}

impl TurnTransport {
    fn is_stream(&self) -> bool {
        !matches!(self, Self::Udp(_, _))
    }

    async fn connect(server_addr: SocketAddr, host: &str, cfg: &TurnConfig) -> Result<Self> {
        if !cfg.proto.is_stream() {
            let udp = crate::build_connected_udp_socket(server_addr, 2 * 1024 * 1024).await?;
            return Ok(Self::Udp(udp, vec![0u8; 65535]));
        }

        let tcp = TcpStream::connect(server_addr)
            .await
            .with_context(|| format!("TURN TCP connect to {server_addr} failed"))?;
        let _ = tcp.set_nodelay(true);

        if !cfg.proto.is_tls() {
            return Ok(Self::Tcp(tcp));
        }

        let sni = resolve_turn_sni(cfg.sni.as_deref(), host);
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        builder.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_2))?;
        #[cfg(windows)]
        crate::register::load_windows_root_certs(&mut builder);
        builder.set_alpn_protos(b"\x09stun.turn")?;
        let connector = builder.build();
        let ssl_cfg = connector.configure()?;
        let stream = tokio_boring::connect(ssl_cfg, &sni, tcp)
            .await
            .map_err(|e| anyhow!("TURN TLS handshake to {server_addr} (SNI={sni}) failed: {e}"))?;
        Ok(Self::Tls(stream))
    }

    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            Self::Udp(udp, _) => {
                udp.send(frame).await.context("TURN UDP send failed")?;
            }
            Self::Tcp(tcp) => {
                tcp.write_all(frame).await.context("TURN TCP write failed")?;
            }
            Self::Tls(tls) => {
                tls.write_all(frame).await.context("TURN TLS write failed")?;
                tls.flush().await.context("TURN TLS flush failed")?;
            }
        }
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Udp(udp, buf) => {
                let n = udp.recv(buf).await.context("TURN UDP recv failed")?;
                Ok(buf[..n].to_vec())
            }
            Self::Tcp(tcp) => read_stream_turn_frame(tcp).await,
            Self::Tls(tls) => read_stream_turn_frame(tls).await,
        }
    }

    fn into_split(self) -> (TurnReader, TurnWriter) {
        match self {
            Self::Udp(udp, buf) => {
                let shared = Arc::new(udp);
                (TurnReader::Udp(Arc::clone(&shared), buf), TurnWriter::Udp(shared))
            }
            Self::Tcp(tcp) => {
                let (rd, wr) = tokio::io::split(tcp);
                (TurnReader::Tcp(rd), TurnWriter::Tcp(wr))
            }
            Self::Tls(tls) => {
                let (rd, wr) = tokio::io::split(tls);
                (TurnReader::Tls(rd), TurnWriter::Tls(wr))
            }
        }
    }
}

enum TurnReader {
    Udp(Arc<UdpSocket>, Vec<u8>),
    Tcp(ReadHalf<TcpStream>),
    Tls(ReadHalf<SslStream<TcpStream>>),
}

impl TurnReader {
    async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Udp(udp, buf) => {
                let n = udp.recv(buf).await.context("TURN UDP recv failed")?;
                Ok(buf[..n].to_vec())
            }
            Self::Tcp(rd) => read_stream_turn_frame(rd).await,
            Self::Tls(rd) => read_stream_turn_frame(rd).await,
        }
    }
}

enum TurnWriter {
    Udp(Arc<UdpSocket>),
    Tcp(WriteHalf<TcpStream>),
    Tls(WriteHalf<SslStream<TcpStream>>),
}

impl TurnWriter {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            Self::Udp(udp) => {
                if let Err(err) = udp.send(frame).await {
                    if crate::util::is_transient_udp_error(&err) {
                        return Ok(());
                    }
                    return Err(err).context("TURN UDP send failed");
                }
            }
            Self::Tcp(wr) => {
                wr.write_all(frame).await.context("TURN TCP write failed")?;
            }
            Self::Tls(wr) => {
                wr.write_all(frame).await.context("TURN TLS write failed")?;
                wr.flush().await.context("TURN TLS flush failed")?;
            }
        }
        Ok(())
    }
}

/// Executes a STUN transaction with pion/turn-style UDP RTO retransmission
/// (`500ms -> 1000ms -> 1600ms` cap) or single-shot wait on TCP/TLS streams.
async fn perform_stun_transaction(
    transport: &mut TurnTransport,
    req: &[u8],
    req_type: u16,
    tx_id: [u8; 12],
    integrity_key: Option<&[u8]>,
    is_stream: bool,
    total_timeout: Duration,
) -> Result<StunMessage> {
    transport.send_frame(req).await?;
    if is_stream {
        return tokio::time::timeout(
            total_timeout,
            recv_stun_for_tx(transport, req_type, tx_id, integrity_key),
        )
        .await
        .map_err(|_| anyhow!("STUN transaction timed out"))?;
    }

    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut rto = Duration::from_millis(500);
    let max_rto = Duration::from_millis(1600);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!("STUN UDP transaction timed out");
        }
        let wait = rto.min(deadline - now);
        match tokio::time::timeout(
            wait,
            recv_stun_for_tx(transport, req_type, tx_id, integrity_key),
        )
        .await
        {
            Ok(res) => return res,
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    bail!("STUN UDP transaction timed out");
                }
                let _ = transport.send_frame(req).await;
                rto = (rto * 2).min(max_rto);
            }
        }
    }
}

async fn send_refresh_and_bind(
    writer: &mut TurnWriter,
    auth_state: &Mutex<(String, String, u32)>,
    username: &str,
    password: &str,
    peer_addr: SocketAddr,
) {
    let (cur_realm, cur_nonce, cur_lifetime) = {
        let guard = auth_state.lock().await;
        (guard.0.clone(), guard.1.clone(), guard.2)
    };
    let auth_ref = if !username.is_empty() {
        Some(TurnAuth {
            username,
            realm: &cur_realm,
            nonce: &cur_nonce,
            password,
        })
    } else {
        None
    };
    let r_tx = random_tx_id();
    if let Ok(req) = build_stun_request(
        STUN_REFRESH_REQ,
        r_tx,
        &[(ATTR_LIFETIME, cur_lifetime.to_be_bytes().to_vec())],
        auth_ref.as_ref(),
    ) {
        let _ = writer.send_frame(&req).await;
    }
    let p_tx = random_tx_id();
    if let Ok(req) = build_stun_request(
        STUN_CREATE_PERM_REQ,
        p_tx,
        &[(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, p_tx))],
        auth_ref.as_ref(),
    ) {
        let _ = writer.send_frame(&req).await;
    }
    let b_tx = random_tx_id();
    let mut ch_attr = Vec::with_capacity(4);
    ch_attr.extend_from_slice(&TURN_CHANNEL_WG.to_be_bytes());
    ch_attr.extend_from_slice(&[0, 0]);
    if let Ok(req) = build_stun_request(
        STUN_CHANNEL_BIND_REQ,
        b_tx,
        &[
            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, b_tx)),
            (ATTR_CHANNEL_NUMBER, ch_attr),
        ],
        auth_ref.as_ref(),
    ) {
        let _ = writer.send_frame(&req).await;
    }
}

async fn read_stream_turn_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    reader
        .read_exact(&mut hdr)
        .await
        .context("TURN stream read header failed")?;
    let msg_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    let first_bits = hdr[0] & 0xC0;
    if first_bits == 0x00 {
        // STUN message: 4B header read, 16B remaining header + msg_len body.
        let mut frame = vec![0u8; STUN_HEADER_LEN + msg_len];
        frame[..4].copy_from_slice(&hdr);
        reader
            .read_exact(&mut frame[4..])
            .await
            .context("TURN stream read STUN body failed")?;
        Ok(frame)
    } else if first_bits == 0x40 {
        // ChannelData: 4B header + msg_len padded up to 4-byte boundary on TCP/TLS.
        let padded_len = (msg_len + 3) & !3;
        let mut frame = vec![0u8; 4 + padded_len];
        frame[..4].copy_from_slice(&hdr);
        reader
            .read_exact(&mut frame[4..])
            .await
            .context("TURN stream read ChannelData body failed")?;
        frame.truncate(4 + msg_len);
        Ok(frame)
    } else {
        bail!("invalid TURN stream frame prefix 0x{:02x}", hdr[0]);
    }
}

async fn recv_stun_for_tx(
    transport: &mut TurnTransport,
    req_type: u16,
    expected_tx: [u8; 12],
    integrity_key: Option<&[u8]>,
) -> Result<StunMessage> {
    let expected_method = req_type & 0x3EEF;
    loop {
        let frame = transport.recv_frame().await?;
        if let Ok(msg) = parse_stun_message_with_key(&frame, integrity_key) {
            if msg.tx_id != expected_tx {
                continue;
            }
            if msg.has_fingerprint && !msg.fingerprint_ok {
                continue;
            }
            let resp_method = msg.msg_type & 0x3EEF;
            let resp_class = msg.msg_type & 0x0110;
            if resp_method != expected_method || (resp_class != 0x0100 && resp_class != 0x0110) {
                continue;
            }
            if resp_class == 0x0100 && integrity_key.is_some() && msg.has_integrity && !msg.integrity_ok {
                bail!("STUN response failed MESSAGE-INTEGRITY verification");
            }
            return Ok(msg);
        }
    }
}

fn default_turn_port(proto: TurnProto) -> u16 {
    if proto.is_tls() {
        5349
    } else {
        3478
    }
}

fn resolve_turn_sni(explicit: Option<&str>, host: &str) -> String {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return s.to_string();
    }
    match host {
        "141.101.90.1" | "162.159.207.1" | "2a06:98c1:3200::1" | "2606:4700:48::1" => {
            "turn.cloudflare.com".to_string()
        }
        other => other.to_string(),
    }
}

fn split_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok((sock.ip().to_string(), sock.port()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, port_part)) = rest.split_once("]:") {
            let port: u16 = port_part
                .parse()
                .map_err(|_| anyhow!("invalid TURN port in '{raw}'"))?;
            return Ok((ip.to_string(), port));
        }
        if let Some(ip) = rest.strip_suffix(']') {
            return Ok((ip.to_string(), default_port));
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow!("invalid TURN port in '{raw}'"))?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((trimmed.to_string(), default_port))
}

const CF_TURN_V4_IPS: &[&str] = &["141.101.90.1", "162.159.207.1"];
const CF_TURN_V6_IPS: &[&str] = &["2a06:98c1:3200::1", "2606:4700:48::1"];

fn shuffle_addrs(addrs: &mut [SocketAddr]) {
    if addrs.len() <= 1 {
        return;
    }
    for i in (1..addrs.len()).rev() {
        let mut r = [0u8; 1];
        let _ = rand_bytes(&mut r);
        let j = usize::from(r[0]) % (i + 1);
        addrs.swap(i, j);
    }
}

async fn resolve_turn_candidates(
    host: &str,
    port: u16,
    proto: TurnProto,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>)> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if proto.force_v4() && !ip.is_ipv4() {
            bail!("TurnProto '{}' requires an IPv4 TurnServer (got {ip})", proto.label());
        }
        if proto.force_v6() && !ip.is_ipv6() {
            bail!("TurnProto '{}' requires an IPv6 TurnServer (got {ip})", proto.label());
        }
        return Ok((vec![SocketAddr::new(ip, port)], Vec::new()));
    }

    let mut candidates: Vec<SocketAddr> = Vec::new();
    if let Ok(iter) = tokio::net::lookup_host((host, port)).await {
        for addr in iter {
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
    }
    if host.eq_ignore_ascii_case("turn.cloudflare.com") {
        for ip_str in CF_TURN_V4_IPS.iter().chain(CF_TURN_V6_IPS.iter()) {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, port);
                if !candidates.contains(&addr) {
                    candidates.push(addr);
                }
            }
        }
    }

    let filtered: Vec<SocketAddr> = candidates
        .into_iter()
        .filter(|addr| {
            (!proto.force_v4() || addr.is_ipv4()) && (!proto.force_v6() || addr.is_ipv6())
        })
        .collect();
    if filtered.is_empty() {
        bail!("no matching address found for TurnServer '{host}:{port}'");
    }

    // Prefer IPv6 for stream protocols (TCP/TLS, avoids ISP IPv4 RSTs) and IPv4 for UDP
    // (avoids ISP IPv6 UDP drops), racing each pool in parallel with fallback to the other.
    let prefer_v6 = proto.is_stream() && !proto.force_v4();
    let (mut preferred, mut fallback): (Vec<SocketAddr>, Vec<SocketAddr>) = filtered
        .into_iter()
        .partition(|a| if prefer_v6 { a.is_ipv6() } else { a.is_ipv4() });
    shuffle_addrs(&mut preferred);
    shuffle_addrs(&mut fallback);
    Ok((preferred, fallback))
}

struct TurnAuth<'a> {
    username: &'a str,
    realm: &'a str,
    nonce: &'a str,
    password: &'a str,
}

#[derive(Debug, Default)]
struct StunMessage {
    msg_type: u16,
    tx_id: [u8; 12],
    realm: Option<String>,
    nonce: Option<String>,
    lifetime: Option<u32>,
    error_code: Option<u16>,
    error_reason: Option<String>,
    peer_addr: Option<SocketAddr>,
    relayed_addr: Option<SocketAddr>,
    data: Option<Vec<u8>>,
    has_integrity: bool,
    integrity_ok: bool,
    has_fingerprint: bool,
    fingerprint_ok: bool,
}

fn random_tx_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    let _ = rand_bytes(&mut id);
    id
}

fn encode_channel_data(channel: u16, payload: &[u8], pad_to_4: bool) -> Vec<u8> {
    let len = payload.len();
    let padded_len = if pad_to_4 { (len + 3) & !3 } else { len };
    let mut out = vec![0u8; 4 + padded_len];
    out[0..2].copy_from_slice(&channel.to_be_bytes());
    out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    out[4..4 + len].copy_from_slice(payload);
    out
}

fn build_send_indication(peer_addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let tx_id = random_tx_id();
    build_stun_request(
        STUN_SEND_INDICATION,
        tx_id,
        &[
            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id)),
            (ATTR_DATA, payload.to_vec()),
        ],
        None,
    )
    .unwrap_or_default()
}

fn unwrap_turn_rx_frame(frame: &[u8], expected_peer: Option<SocketAddr>) -> Option<Vec<u8>> {
    if frame.len() >= 4 && (frame[0] & 0xC0) == 0x40 {
        let ch = u16::from_be_bytes([frame[0], frame[1]]);
        let len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        if ch == TURN_CHANNEL_WG && frame.len() >= 4 + len {
            return Some(frame[4..4 + len].to_vec());
        }
        return None;
    }
    if let Ok(msg) = parse_stun_message(frame) {
        if msg.msg_type == STUN_DATA_INDICATION {
            if let (Some(exp), Some(got)) = (expected_peer, msg.peer_addr) {
                if exp != got {
                    return None;
                }
            }
            return msg.data;
        }
    }
    None
}

fn encode_xor_addr(addr: SocketAddr, tx_id: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::new();
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    out.push(0);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from_be_bytes(v4.octets()) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let oct = v6.octets();
            for i in 0..16 {
                out.push(oct[i] ^ mask[i]);
            }
        }
    }
    out
}

fn decode_xor_addr(val: &[u8], tx_id: [u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match val[1] {
        0x01 if val.len() == 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), port))
        }
        0x02 if val.len() == 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

fn append_stun_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    for _ in 0..pad {
        buf.push(0);
    }
}

fn compute_long_term_key(username: &str, realm: &str, password: &str) -> Result<Vec<u8>> {
    let cred_str = format!("{username}:{realm}:{password}");
    let key = hash(MessageDigest::md5(), cred_str.as_bytes())
        .map_err(|e| anyhow!("MD5 failed: {e}"))?;
    Ok(key.to_vec())
}

fn build_stun_request(
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: &[(u16, Vec<u8>)],
    auth: Option<&TurnAuth<'_>>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&msg_type.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    buf.extend_from_slice(&tx_id);

    for (t, v) in attrs {
        append_stun_attr(&mut buf, *t, v);
    }

    if let Some(a) = auth {
        append_stun_attr(&mut buf, ATTR_USERNAME, a.username.as_bytes());
        append_stun_attr(&mut buf, ATTR_REALM, a.realm.as_bytes());
        append_stun_attr(&mut buf, ATTR_NONCE, a.nonce.as_bytes());

        // Set STUN length to include MESSAGE-INTEGRITY (24 bytes) before computing HMAC-SHA1.
        let len_with_integrity = (buf.len() - STUN_HEADER_LEN + 24) as u16;
        buf[2..4].copy_from_slice(&len_with_integrity.to_be_bytes());

        let key = compute_long_term_key(a.username, a.realm, a.password)?;
        let hmac_bytes = hmac_sha1(&key, &buf)?;
        append_stun_attr(&mut buf, ATTR_MESSAGE_INTEGRITY, &hmac_bytes);
    }

    // RFC 5389 §15.5: FINGERPRINT covers header (with length including FINGERPRINT = 8 bytes)
    // and all attributes up to (excluding) FINGERPRINT, XORed with 0x5354554e ("STUN").
    let len_with_fp = (buf.len() - STUN_HEADER_LEN + 8) as u16;
    buf[2..4].copy_from_slice(&len_with_fp.to_be_bytes());
    let fp = crc32_ieee(&buf) ^ FINGERPRINT_XOR_VALUE;
    append_stun_attr(&mut buf, ATTR_FINGERPRINT, &fp.to_be_bytes());

    Ok(buf)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Computes RFC 2104 HMAC-SHA1 using BoringSSL's SHA-1 digest.
fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20]> {
    const BLOCK: usize = 64;
    let mut k_pad = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = hash(MessageDigest::sha1(), key).map_err(|e| anyhow!("SHA-1 failed: {e}"))?;
        k_pad[..20].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    for b in k_pad {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash =
        hash(MessageDigest::sha1(), &inner).map_err(|e| anyhow!("SHA-1 failed: {e}"))?;

    let mut outer = [0u8; BLOCK + 20];
    for (i, b) in k_pad.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[BLOCK..].copy_from_slice(&inner_hash);
    let final_hash =
        hash(MessageDigest::sha1(), &outer).map_err(|e| anyhow!("SHA-1 failed: {e}"))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&final_hash);
    Ok(out)
}

fn parse_stun_message(raw: &[u8]) -> Result<StunMessage> {
    parse_stun_message_with_key(raw, None)
}

fn parse_stun_message_with_key(raw: &[u8], integrity_key: Option<&[u8]>) -> Result<StunMessage> {
    if raw.len() < STUN_HEADER_LEN {
        bail!("STUN message too short");
    }
    if (raw[0] & 0xC0) != 0x00 {
        bail!("not a STUN message");
    }
    let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        bail!("invalid STUN magic cookie");
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if msg_len % 4 != 0 {
        bail!("STUN message length {msg_len} is not a multiple of 4");
    }
    if raw.len() < STUN_HEADER_LEN + msg_len {
        bail!("truncated STUN message");
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&raw[8..20]);

    let mut out = StunMessage {
        msg_type,
        tx_id,
        ..Default::default()
    };

    let mut pos = STUN_HEADER_LEN;
    let end = STUN_HEADER_LEN + msg_len;
    while pos + 4 <= end {
        let attr_start = pos;
        let attr_type = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let attr_len = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        let padded = (attr_len + 3) & !3;
        if pos + attr_len > end || pos + padded > end {
            bail!("truncated STUN attribute");
        }
        let val = &raw[pos..pos + attr_len];
        match attr_type {
            ATTR_REALM => out.realm = Some(String::from_utf8_lossy(val).to_string()),
            ATTR_NONCE => out.nonce = Some(String::from_utf8_lossy(val).to_string()),
            ATTR_LIFETIME if val.len() == 4 => {
                out.lifetime = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            ATTR_ERROR_CODE if val.len() >= 4 => {
                let class = u16::from(val[2] & 0x07);
                let number = u16::from(val[3]);
                if (3..=6).contains(&class) && number < 100 {
                    out.error_code = Some(class * 100 + number);
                    out.error_reason = Some(String::from_utf8_lossy(&val[4..]).to_string());
                }
            }
            ATTR_XOR_PEER_ADDRESS => out.peer_addr = decode_xor_addr(val, tx_id),
            ATTR_XOR_RELAYED_ADDRESS => out.relayed_addr = decode_xor_addr(val, tx_id),
            ATTR_DATA => out.data = Some(val.to_vec()),
            ATTR_MESSAGE_INTEGRITY if val.len() == 20 => {
                out.has_integrity = true;
                if let Some(key) = integrity_key {
                    let mut check_buf = raw[..attr_start].to_vec();
                    let len_to_mi = (attr_start - STUN_HEADER_LEN + 24) as u16;
                    check_buf[2..4].copy_from_slice(&len_to_mi.to_be_bytes());
                    if let Ok(expected_hmac) = hmac_sha1(key, &check_buf) {
                        out.integrity_ok = expected_hmac == val;
                    }
                }
            }
            ATTR_FINGERPRINT if val.len() == 4 => {
                out.has_fingerprint = true;
                let got = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                let expected = crc32_ieee(&raw[..attr_start]) ^ FINGERPRINT_XOR_VALUE;
                out.fingerprint_ok = got == expected;
            }
            _ => {}
        }
        pos += padded;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_request_auth_and_xor_addr_roundtrip() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let peer: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let xaddr = encode_xor_addr(peer, tx_id);
        assert_eq!(decode_xor_addr(&xaddr, tx_id), Some(peer));

        let auth = TurnAuth {
            username: "u1",
            realm: "cloudflare.com",
            nonce: "n1",
            password: "p1",
        };
        let req = build_stun_request(
            STUN_CREATE_PERM_REQ,
            tx_id,
            &[(ATTR_XOR_PEER_ADDRESS, xaddr)],
            Some(&auth),
        )
        .unwrap();
        let key = compute_long_term_key("u1", "cloudflare.com", "p1").unwrap();
        let parsed = parse_stun_message_with_key(&req, Some(&key)).unwrap();
        assert_eq!(parsed.msg_type, STUN_CREATE_PERM_REQ);
        assert_eq!(parsed.tx_id, tx_id);
        assert_eq!(parsed.realm.as_deref(), Some("cloudflare.com"));
        assert_eq!(parsed.nonce.as_deref(), Some("n1"));
        assert!(parsed.has_integrity && parsed.integrity_ok);
        assert!(parsed.has_fingerprint && parsed.fingerprint_ok);

        let ind = build_send_indication(peer, b"WG-PAYLOAD");
        let parsed_ind = parse_stun_message(&ind).unwrap();
        assert_eq!(parsed_ind.msg_type, STUN_SEND_INDICATION);
        assert_eq!(parsed_ind.peer_addr, Some(peer));
        assert_eq!(parsed_ind.data.as_deref(), Some(&b"WG-PAYLOAD"[..]));
        assert!(parsed_ind.has_fingerprint && parsed_ind.fingerprint_ok);

        // Verify trailing RFC 5389 FINGERPRINT attribute (8 bytes: type=0x8028, len=4, crc32^0x5354554e)
        let fp_off = req.len() - 8;
        assert_eq!(u16::from_be_bytes([req[fp_off], req[fp_off + 1]]), ATTR_FINGERPRINT);
        assert_eq!(u16::from_be_bytes([req[fp_off + 2], req[fp_off + 3]]), 4);
        let got_fp = u32::from_be_bytes([req[fp_off + 4], req[fp_off + 5], req[fp_off + 6], req[fp_off + 7]]);
        let expected_fp = crc32_ieee(&req[..fp_off]) ^ FINGERPRINT_XOR_VALUE;
        assert_eq!(got_fp, expected_fp);
    }

    #[tokio::test]
    async fn channel_data_tcp_stream_padding_and_fragmented_read() {
        let payload = b"wg-hello-13by"; // 13 bytes -> padded to 16 on stream
        let frame = encode_channel_data(TURN_CHANNEL_WG, payload, true);
        assert_eq!(frame.len(), 4 + 16);

        let (mut tx, mut rx) = tokio::io::duplex(64);
        tokio::spawn(async move {
            // Write fragmented chunks to simulate TCP/TLS splits.
            tx.write_all(&frame[..3]).await.unwrap();
            tx.write_all(&frame[3..11]).await.unwrap();
            tx.write_all(&frame[11..]).await.unwrap();
        });

        let got = read_stream_turn_frame(&mut rx).await.unwrap();
        assert_eq!(unwrap_turn_rx_frame(&got, None).as_deref(), Some(payload.as_slice()));
    }

    #[tokio::test]
    #[ignore = "requires live TURN credentials via TURN_TEST_SERVER/TURN_TEST_USER/TURN_TEST_PASS"]
    async fn live_turn_relay_smoke() {
        let server = std::env::var("TURN_TEST_SERVER").expect("TURN_TEST_SERVER");
        let proto = TurnProto::parse(
            &std::env::var("TURN_TEST_PROTO").unwrap_or_else(|_| "tls".to_string()),
        )
        .unwrap();
        let username = std::env::var("TURN_TEST_USER").expect("TURN_TEST_USER");
        let password = std::env::var("TURN_TEST_PASS").expect("TURN_TEST_PASS");
        let peer: SocketAddr = std::env::var("TURN_TEST_PEER")
            .unwrap_or_else(|_| "1.1.1.1:51820".to_string())
            .parse()
            .unwrap();

        let cfg = TurnConfig {
            server,
            sni: std::env::var("TURN_TEST_SNI").ok(),
            username,
            password,
            realm: None,
            proto,
        };
        let relay = TurnRelay::connect(&cfg, peer).await.expect("TurnRelay::connect");
        relay
            .send(&[1u8; 148])
            .await
            .expect("ChannelData TX on live TURN relay");
        println!("Live TURN relay connected & ChannelData TX ok! server_ip={}", relay.server_ip());
    }

    fn build_stun_response_with_attrs(
        msg_type: u16,
        tx_id: [u8; 12],
        attrs: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&msg_type.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&tx_id);
        for (t, v) in attrs {
            append_stun_attr(&mut buf, *t, v);
        }
        let len = (buf.len() - STUN_HEADER_LEN) as u16;
        buf[2..4].copy_from_slice(&len.to_be_bytes());
        buf
    }

    fn encode_xor_addr_v4(ip: Ipv4Addr, port: u16, tx_id: [u8; 12]) -> Vec<u8> {
        let mut out = vec![0u8, 0x01];
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        out.extend_from_slice(&xport.to_be_bytes());
        let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;
        let _ = tx_id;
        out.extend_from_slice(&xip.to_be_bytes());
        out
    }

    #[tokio::test]
    async fn local_turn_tcp_end_to_end_with_boringtun() {
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};

        let turn_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let turn_addr = turn_listener.local_addr().unwrap();

        let wg_srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wg_srv_addr = wg_srv_udp.local_addr().unwrap();

        let cli_secret = StaticSecret::from([1u8; 32]);
        let srv_secret = StaticSecret::from([2u8; 32]);
        let cli_pub = PublicKey::from(&cli_secret);
        let srv_pub = PublicKey::from(&srv_secret);

        let mut client = Tunn::new(cli_secret, srv_pub, None, None, 0, None);
        let mut server = Tunn::new(srv_secret, cli_pub, None, None, 1, None);

        // Mock TURN TCP server + relay bridge to wg_srv_udp.
        let srv_task = tokio::spawn(async move {
            let (mut tcp, _) = turn_listener.accept().await.unwrap();
            let relay_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            relay_udp.connect(wg_srv_addr).await.unwrap();

            // 1. Unauthenticated Allocate -> 401 challenge
            let m1 = read_stream_turn_frame(&mut tcp).await.unwrap();
            let p1 = parse_stun_message(&m1).unwrap();
            assert_eq!(p1.msg_type, STUN_ALLOCATE_REQ);
            let mut err_val = vec![0, 0, 4, 1]; // 401 Unauthorized
            err_val.extend_from_slice(b"Unauthorized");
            let r1 = build_stun_response_with_attrs(
                STUN_ALLOCATE_ERR,
                p1.tx_id,
                &[
                    (ATTR_ERROR_CODE, err_val),
                    (ATTR_REALM, b"local.turn".to_vec()),
                    (ATTR_NONCE, b"nonce123".to_vec()),
                ],
            );
            tcp.write_all(&r1).await.unwrap();

            // 2. Authenticated Allocate -> Allocate OK
            let m2 = read_stream_turn_frame(&mut tcp).await.unwrap();
            let p2 = parse_stun_message(&m2).unwrap();
            assert_eq!(p2.msg_type, STUN_ALLOCATE_REQ);
            let r2 = build_stun_response_with_attrs(
                STUN_ALLOCATE_RESP,
                p2.tx_id,
                &[(
                    ATTR_XOR_RELAYED_ADDRESS,
                    encode_xor_addr_v4(Ipv4Addr::LOCALHOST, 45000, p2.tx_id),
                )],
            );
            tcp.write_all(&r2).await.unwrap();

            // 3. CreatePermission -> OK
            let m3 = read_stream_turn_frame(&mut tcp).await.unwrap();
            let p3 = parse_stun_message(&m3).unwrap();
            assert_eq!(p3.msg_type, STUN_CREATE_PERM_REQ);
            tcp.write_all(&build_stun_response_with_attrs(0x0108, p3.tx_id, &[]))
                .await
                .unwrap();

            // 4. ChannelBind -> OK
            let m4 = read_stream_turn_frame(&mut tcp).await.unwrap();
            let p4 = parse_stun_message(&m4).unwrap();
            assert_eq!(p4.msg_type, STUN_CHANNEL_BIND_REQ);
            tcp.write_all(&build_stun_response_with_attrs(0x0109, p4.tx_id, &[]))
                .await
                .unwrap();

            // 5. Bidirectional ChannelData <-> UDP relay loop
            let mut udp_buf = [0u8; 2048];
            loop {
                tokio::select! {
                    res = read_stream_turn_frame(&mut tcp) => {
                        let Ok(frame) = res else { break; };
                        if let Some(payload) = unwrap_turn_rx_frame(&frame, None) {
                            let _ = relay_udp.send(&payload).await;
                        }
                    }
                    res = relay_udp.recv(&mut udp_buf) => {
                        let Ok(n) = res else { break; };
                        let cd = encode_channel_data(TURN_CHANNEL_WG, &udp_buf[..n], true);
                        if tcp.write_all(&cd).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let cfg = TurnConfig {
            server: turn_addr.to_string(),
            sni: None,
            username: "u1".to_string(),
            password: "p1".to_string(),
            realm: None,
            proto: TurnProto::Tcp,
        };
        let relay = TurnRelay::connect(&cfg, wg_srv_addr).await.unwrap();
        assert_eq!(relay.server_ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // WireGuard handshake over TURN ChannelData
        let mut out = [0u8; 2048];
        let mut srv_out = [0u8; 2048];
        let mut recv = [0u8; 2048];

        let TunnResult::WriteToNetwork(init) = client.format_handshake_initiation(&mut out, false)
        else {
            panic!("expected WG handshake initiation");
        };
        relay.send(init).await.unwrap();

        let (n, peer_addr) = wg_srv_udp.recv_from(&mut recv).await.unwrap();
        let TunnResult::WriteToNetwork(resp) = server.decapsulate(None, &recv[..n], &mut srv_out)
        else {
            panic!("expected WG handshake response");
        };
        wg_srv_udp.send_to(resp, peer_addr).await.unwrap();

        let n = relay.recv(&mut recv).await.unwrap();
        let _ = client.decapsulate(None, &recv[..n], &mut out);
        assert!(client.time_since_last_handshake().is_some());

        // Encrypted IPv4 packet roundtrip over TURN
        let ip_pkt = crate::net_raw::build_icmpv4_echo(
            Ipv4Addr::new(10, 2, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1,
            7,
            b"turn-wg-e2e",
        );
        let TunnResult::WriteToNetwork(enc) = client.encapsulate(&ip_pkt, &mut out) else {
            panic!("expected encrypted WG packet");
        };
        relay.send(enc).await.unwrap();

        let (n, _) = wg_srv_udp.recv_from(&mut recv).await.unwrap();
        match server.decapsulate(None, &recv[..n], &mut srv_out) {
            TunnResult::WriteToTunnelV4(dec, _) => assert_eq!(dec, ip_pkt.as_slice()),
            other => panic!("expected WriteToTunnelV4, got {other:?}"),
        }

        srv_task.abort();
    }
}
