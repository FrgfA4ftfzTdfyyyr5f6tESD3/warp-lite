use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boring::hash::{hash, MessageDigest};
use boring::rand::rand_bytes;
use boring::ssl::{SslConnector, SslMethod};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
const STUN_CREATE_PERM_REQ: u16 = 0x0008;
const STUN_CREATE_PERM_ERR: u16 = 0x0118;
const STUN_CHANNEL_BIND_REQ: u16 = 0x0009;
const STUN_CHANNEL_BIND_ERR: u16 = 0x0119;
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

impl TurnRelay {
    /// Connects to the TURN server, allocates an IPv4 UDP relay, binds channel `0x4000`
    /// to `peer_addr`, and spawns the background relay + refresh task.
    pub async fn connect(cfg: &TurnConfig, peer_addr: SocketAddr) -> Result<Self> {
        if !peer_addr.is_ipv4() {
            bail!(
                "TURN relay egress supports IPv4 UDP peers only; [Peer] Endpoint ({peer_addr}) must be IPv4"
            );
        }

        let (host, port) = split_host_port(&cfg.server, default_turn_port(cfg.proto))?;
        let server_addr = resolve_turn_server(&host, port, cfg.proto).await?;
        let server_ip = server_addr.ip();

        let mut transport = TurnTransport::connect(server_addr, &host, cfg).await?;
        let is_stream = transport.is_stream();

        let mut realm = cfg.realm.clone().unwrap_or_default();
        let mut nonce = String::new();

        // Step 1: Initial Allocate to obtain REALM and NONCE if not already known.
        let mut tx_id = random_tx_id();
        let init_req = build_stun_request(
            STUN_ALLOCATE_REQ,
            tx_id,
            &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
            None,
        )?;
        let first_resp = perform_stun_transaction(
            &mut transport,
            &init_req,
            tx_id,
            is_stream,
            TURN_HANDSHAKE_TIMEOUT,
        )
        .await
        .context("TURN Allocate failed waiting for server challenge")?;

        let mut relayed_addr: Option<SocketAddr> = None;
        let mut lifetime: u32 = TURN_DEFAULT_LIFETIME_SECS;

        match first_resp.msg_type {
            STUN_ALLOCATE_RESP => {
                relayed_addr = first_resp.relayed_addr;
                if let Some(lt) = first_resp.lifetime {
                    lifetime = lt;
                }
            }
            STUN_ALLOCATE_ERR => {
                let code = first_resp.error_code.unwrap_or(0);
                if code != 401 && code != 438 {
                    bail!(
                        "TURN Allocate rejected with error {code}: {}",
                        first_resp.error_reason.as_deref().unwrap_or("unknown")
                    );
                }
                if let Some(r) = first_resp.realm {
                    realm = r;
                }
                if let Some(n) = first_resp.nonce {
                    nonce = n;
                }
            }
            other => bail!("unexpected STUN response type 0x{other:04x} during Allocate"),
        }

        // Step 2: Authenticated Allocate.
        if relayed_addr.is_none() {
            if cfg.username.is_empty() || cfg.password.is_empty() {
                bail!("TURN server requires authentication (missing TurnUsername / TurnPassword)");
            }
            tx_id = random_tx_id();
            let auth = TurnAuth {
                username: &cfg.username,
                realm: &realm,
                nonce: &nonce,
                password: &cfg.password,
            };
            let auth_req = build_stun_request(
                STUN_ALLOCATE_REQ,
                tx_id,
                &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
                Some(&auth),
            )?;
            let resp = perform_stun_transaction(
                &mut transport,
                &auth_req,
                tx_id,
                is_stream,
                TURN_HANDSHAKE_TIMEOUT,
            )
            .await
            .context("TURN authenticated Allocate failed")?;
            match resp.msg_type {
                STUN_ALLOCATE_RESP => {
                    relayed_addr = resp.relayed_addr;
                    if let Some(lt) = resp.lifetime {
                        lifetime = lt;
                    }
                }
                STUN_ALLOCATE_ERR => {
                    let code = resp.error_code.unwrap_or(0);
                    bail!(
                        "TURN Allocate auth failed (error {code}: {})",
                        resp.error_reason.as_deref().unwrap_or("unauthorized")
                    );
                }
                other => bail!("unexpected STUN response 0x{other:04x} to authenticated Allocate"),
            }
        }

        let relayed_addr = relayed_addr.unwrap_or_else(|| SocketAddr::new(server_ip, 0));
        println!("[TURN] Allocated relay {relayed_addr} via {} ({server_ip})", cfg.proto.label());

        // Step 3: CreatePermission + ChannelBind (0x4000) for WireGuard peer.
        let auth = if !cfg.username.is_empty() {
            Some(TurnAuth {
                username: &cfg.username,
                realm: &realm,
                nonce: &nonce,
                password: &cfg.password,
            })
        } else {
            None
        };

        tx_id = random_tx_id();
        let perm_req = build_stun_request(
            STUN_CREATE_PERM_REQ,
            tx_id,
            &[(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id))],
            auth.as_ref(),
        )?;
        let perm_resp = perform_stun_transaction(
            &mut transport,
            &perm_req,
            tx_id,
            is_stream,
            TURN_HANDSHAKE_TIMEOUT,
        )
        .await
        .context("TURN CreatePermission failed")?;
        if perm_resp.msg_type == STUN_CREATE_PERM_ERR {
            let code = perm_resp.error_code.unwrap_or(0);
            bail!(
                "TURN CreatePermission for {peer_addr} failed (error {code}: {})",
                perm_resp.error_reason.as_deref().unwrap_or("forbidden")
            );
        }

        tx_id = random_tx_id();
        let mut ch_attr = Vec::with_capacity(4);
        ch_attr.extend_from_slice(&TURN_CHANNEL_WG.to_be_bytes());
        ch_attr.extend_from_slice(&[0, 0]);
        let bind_req = build_stun_request(
            STUN_CHANNEL_BIND_REQ,
            tx_id,
            &[
                (ATTR_CHANNEL_NUMBER, ch_attr),
                (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, tx_id)),
            ],
            auth.as_ref(),
        )?;
        let bind_resp = perform_stun_transaction(
            &mut transport,
            &bind_req,
            tx_id,
            is_stream,
            TURN_HANDSHAKE_TIMEOUT,
        )
        .await
        .context("TURN ChannelBind failed")?;
        if bind_resp.msg_type == STUN_CHANNEL_BIND_ERR {
            let code = bind_resp.error_code.unwrap_or(0);
            bail!(
                "TURN ChannelBind for {peer_addr} failed (error {code}: {})",
                bind_resp.error_reason.as_deref().unwrap_or("failed")
            );
        }

        let (tx_to_turn, mut rx_out) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_in, rx_from_turn) = mpsc::channel::<Vec<u8>>(1024);

        let refresh_secs = u64::from((lifetime / 2).clamp(30, 240));
        let username = cfg.username.clone();
        let password = cfg.password.clone();
        let auth_state = Arc::new(Mutex::new((realm, nonce)));
        let auth_rx = Arc::clone(&auth_state);
        let stale_nonce_notify = Arc::new(Notify::new());
        let stale_rx = Arc::clone(&stale_nonce_notify);
        let (mut reader, mut writer) = transport.into_split();

        let rx_task = tokio::spawn(async move {
            loop {
                match reader.recv_frame().await {
                    Ok(frame) => {
                        if let Some(wg_pkt) = unwrap_turn_rx_frame(&frame) {
                            let _ = tx_in.try_send(wg_pkt);
                        } else if let Ok(msg) = parse_stun_message(&frame) {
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
                        let frame = encode_channel_data(TURN_CHANNEL_WG, &wg_pkt, is_stream);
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
            return Ok(Self::Udp(udp, vec![0u8; 4096]));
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
    tx_id: [u8; 12],
    is_stream: bool,
    total_timeout: Duration,
) -> Result<StunMessage> {
    transport.send_frame(req).await?;
    if is_stream {
        return tokio::time::timeout(total_timeout, recv_stun_for_tx(transport, tx_id))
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
        match tokio::time::timeout(wait, recv_stun_for_tx(transport, tx_id)).await {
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
    auth_state: &Mutex<(String, String)>,
    username: &str,
    password: &str,
    peer_addr: SocketAddr,
) {
    let (cur_realm, cur_nonce) = {
        let guard = auth_state.lock().await;
        (guard.0.clone(), guard.1.clone())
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
        &[(ATTR_LIFETIME, TURN_DEFAULT_LIFETIME_SECS.to_be_bytes().to_vec())],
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
            (ATTR_CHANNEL_NUMBER, ch_attr),
            (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, b_tx)),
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
    expected_tx: [u8; 12],
) -> Result<StunMessage> {
    loop {
        let frame = transport.recv_frame().await?;
        if let Ok(msg) = parse_stun_message(&frame) {
            if msg.tx_id == expected_tx {
                return Ok(msg);
            }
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

async fn resolve_turn_server(host: &str, port: u16, proto: TurnProto) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if proto.force_v4() && !ip.is_ipv4() {
            bail!("TurnProto '{}' requires an IPv4 TurnServer (got {ip})", proto.label());
        }
        if proto.force_v6() && !ip.is_ipv6() {
            bail!("TurnProto '{}' requires an IPv6 TurnServer (got {ip})", proto.label());
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve TurnServer '{host}:{port}'"))?
        .collect();
    resolved
        .into_iter()
        .find(|addr| {
            (!proto.force_v4() || addr.is_ipv4()) && (!proto.force_v6() || addr.is_ipv6())
        })
        .ok_or_else(|| anyhow!("no matching address found for TurnServer '{host}:{port}'"))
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
    relayed_addr: Option<SocketAddr>,
    data: Option<Vec<u8>>,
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

fn unwrap_turn_rx_frame(frame: &[u8]) -> Option<Vec<u8>> {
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
        0x01 if val.len() >= 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), port))
        }
        0x02 if val.len() >= 20 => {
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

        let cred_str = format!("{}:{}:{}", a.username, a.realm, a.password);
        let key = hash(MessageDigest::md5(), cred_str.as_bytes())
            .map_err(|e| anyhow!("MD5 failed: {e}"))?;
        let hmac_bytes = hmac_sha1(&key, &buf)?;
        append_stun_attr(&mut buf, ATTR_MESSAGE_INTEGRITY, &hmac_bytes);
    } else {
        let len = (buf.len() - STUN_HEADER_LEN) as u16;
        buf[2..4].copy_from_slice(&len.to_be_bytes());
    }

    Ok(buf)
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
        let attr_type = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let attr_len = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &raw[pos..pos + attr_len];
        match attr_type {
            ATTR_REALM => out.realm = Some(String::from_utf8_lossy(val).to_string()),
            ATTR_NONCE => out.nonce = Some(String::from_utf8_lossy(val).to_string()),
            ATTR_LIFETIME if val.len() >= 4 => {
                out.lifetime = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            ATTR_ERROR_CODE if val.len() >= 4 => {
                let class = u16::from(val[2] & 0x07);
                let number = u16::from(val[3]);
                out.error_code = Some(class * 100 + number);
                out.error_reason = Some(String::from_utf8_lossy(&val[4..]).to_string());
            }
            ATTR_XOR_RELAYED_ADDRESS => out.relayed_addr = decode_xor_addr(val, tx_id),
            ATTR_DATA => out.data = Some(val.to_vec()),
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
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
        let parsed = parse_stun_message(&req).unwrap();
        assert_eq!(parsed.msg_type, STUN_CREATE_PERM_REQ);
        assert_eq!(parsed.tx_id, tx_id);
        assert_eq!(parsed.realm.as_deref(), Some("cloudflare.com"));
        assert_eq!(parsed.nonce.as_deref(), Some("n1"));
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
        assert_eq!(unwrap_turn_rx_frame(&got).as_deref(), Some(payload.as_slice()));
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
                        if let Some(payload) = unwrap_turn_rx_frame(&frame) {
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
