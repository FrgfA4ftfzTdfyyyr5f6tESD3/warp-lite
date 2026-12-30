use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boring::hash::{hash, MessageDigest};
use boring::rand::rand_bytes;
use boring::ssl::{SslConnector, SslMethod};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const VIRTUAL_NET_PREFIX_A: u8 = 10;
const VIRTUAL_NET_PREFIX_B: u8 = 254;
const WS_TCP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
const WS_TLS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsProtocol {
    Vless([u8; 16]),
    Trojan([u8; 56]),
}

/// Parsed `vless://...` or `trojan://...` WebSocket worker configuration (e.g., `edgetunnel`).
#[derive(Debug, Clone)]
pub struct VlessWsConfig {
    pub proto: WsProtocol,
    pub server_host: String,
    pub server_port: u16,
    pub sni: String,
    pub ws_host: String,
    pub ws_path: String,
    pub early_data: bool,
}

impl VlessWsConfig {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (is_trojan, rest) = if let Some(r) = trimmed.strip_prefix("vless://") {
            (false, r)
        } else if let Some(r) = trimmed.strip_prefix("trojan://") {
            (true, r)
        } else {
            bail!("--ws URI must start with `vless://` or `trojan://`");
        };
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (auth_and_host, query) = match without_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (without_frag, ""),
        };
        let (auth_str, host_port) = auth_and_host
            .split_once('@')
            .ok_or_else(|| anyhow!("missing credential@host in --ws URI"))?;
        let proto = if is_trojan {
            WsProtocol::Trojan(trojan_key_sha224_hex(auth_str)?)
        } else {
            WsProtocol::Vless(parse_uuid_16(auth_str)?)
        };

        let (server_host, server_port) = split_host_port_vless(host_port, 443)?;

        let mut ws_type = String::new();
        let mut security = String::new();
        let mut sni = None;
        let mut ws_host = None;
        let mut ws_path = "/".to_string();

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let decoded = url_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "type" => ws_type = decoded.to_ascii_lowercase(),
                "security" => security = decoded.to_ascii_lowercase(),
                "sni" => {
                    if !decoded.is_empty() {
                        sni = Some(decoded);
                    }
                }
                "host" => {
                    if !decoded.is_empty() {
                        ws_host = Some(decoded);
                    }
                }
                "path" => {
                    if !decoded.is_empty() {
                        ws_path = if decoded.starts_with('/') {
                            decoded
                        } else {
                            format!("/{decoded}")
                        };
                    }
                }
                _ => {}
            }
        }

        if !ws_type.is_empty() && ws_type != "ws" {
            bail!("unsupported vless transport type='{ws_type}' (only `ws` is supported)");
        }
        if !security.is_empty() && security != "tls" {
            bail!("unsupported vless security='{security}' (only `tls` is supported)");
        }

        let eff_host = ws_host.unwrap_or_else(|| sni.clone().unwrap_or_else(|| server_host.clone()));
        let eff_sni = sni.unwrap_or_else(|| eff_host.clone());
        let eff_server_host = if server_host.parse::<IpAddr>().is_ok() {
            if eff_sni.to_ascii_lowercase().ends_with(".workers.dev")
                || eff_sni.parse::<IpAddr>().is_ok()
            {
                "www.cloudflare.com".to_string()
            } else {
                eff_sni.clone()
            }
        } else {
            server_host
        };
        let early_data = ws_path.contains("ed=");

        Ok(Self {
            proto,
            server_host: eff_server_host,
            server_port,
            sni: eff_sni,
            ws_host: eff_host,
            ws_path,
            early_data,
        })
    }

    /// Overrides the TCP/TLS resolver target (`server_host` + port 443) using a country ProxyIP domain,
    /// keeping the Worker's `sni`, `ws_host`, and `ws_path` intact.
    pub fn apply_country_override(&mut self, code: &str) -> Result<()> {
        let (norm, name, domain) = ws_country_proxyip(code).ok_or_else(|| {
            anyhow!("unknown --ws-country '{code}' (run `--ws-country list` to see supported codes)")
        })?;
        self.server_host = domain.to_string();
        self.server_port = 443;
        println!("[WS-SPLIT] Country {norm} ({name}) -> resolver {domain}:443");
        Ok(())
    }
}

pub const WS_CONFIG_PATH: &str = "ws.json";

/// Built-in ProxyIP forwarder domains by ISO country code (port 443).
pub const WS_COUNTRY_PROXYIPS: &[(&str, &str, &str)] = &[
    ("HK", "Hong Kong", "ProxyIP.HK.CMLiussss.net"),
    ("SG", "Singapore", "ProxyIP.SG.CMLiussss.net"),
    ("JP", "Japan", "ProxyIP.JP.CMLiussss.net"),
    ("KR", "South Korea", "ProxyIP.KR.CMLiussss.net"),
    ("IN", "India", "ProxyIP.IN.CMLiussss.net"),
    ("GB", "United Kingdom", "ProxyIP.GB.CMLiussss.net"),
    ("FR", "France", "ProxyIP.FR.CMLiussss.net"),
    ("DE", "Germany", "ProxyIP.DE.CMLiussss.net"),
    ("NL", "Netherlands", "ProxyIP.NL.CMLiussss.net"),
    ("SE", "Sweden", "ProxyIP.SE.CMLiussss.net"),
    ("FI", "Finland", "ProxyIP.FI.CMLiussss.net"),
    ("PL", "Poland", "ProxyIP.PL.CMLiussss.net"),
    ("RU", "Russia", "ProxyIP.RU.CMLiussss.net"),
    ("CH", "Switzerland", "ProxyIP.CH.CMLiussss.net"),
    ("LV", "Latvia", "ProxyIP.LV.CMLiussss.net"),
    ("US", "United States", "ProxyIP.US.CMLiussss.net"),
    ("CA", "Canada", "ProxyIP.CA.CMLiussss.net"),
    ("TW", "Taiwan", "tw.william.us.ci"),
];

pub fn ws_country_proxyip(code: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let trimmed = code.trim();
    let lookup = if trimmed.eq_ignore_ascii_case("uk") {
        "GB"
    } else {
        trimmed
    };
    WS_COUNTRY_PROXYIPS
        .iter()
        .copied()
        .find(|(cc, _, _)| cc.eq_ignore_ascii_case(lookup))
}

pub fn print_ws_countries() {
    println!("Available --ws-country ProxyIP codes (all use port 443):");
    for (cc, name, domain) in WS_COUNTRY_PROXYIPS {
        println!("  {cc:<4} {name:<16} -> {domain}");
    }
}

pub fn save_ws_uri(path: &Path, uri: &str) -> Result<()> {
    let val = crate::json::JsonValue::Object(vec![(
        "uri".to_string(),
        crate::json::JsonValue::String(uri.trim().to_string()),
    )]);
    std::fs::write(path, val.to_string_pretty())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

pub fn load_ws_uri(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path).map_err(|_| {
        anyhow!(
            "no --ws URI provided and '{}' not found; pass `--ws \"vless://...\"` or `--ws \"trojan://...\"` once to save it",
            path.display()
        )
    })?;
    let val = crate::json::JsonValue::parse(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    let uri = val
        .get_str("uri")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing `uri` field in {}", path.display()))?;
    Ok(uri.to_string())
}

pub const DEFAULT_WS_DOMAINS_PATH: &str = "ws_domains.txt";

const DEFAULT_WS_DOMAINS_CONTENT: &str = "\
# Domains routed via --ws Worker (one per line; supports *.domain.com)
# Edit this file freely; it is loaded automatically when --ws-domains is omitted.
whatismyipaddress.com
*.whatismyipaddress.com
ifconfig.co
chatgpt.com
*.openai.com
*.oaistatic.com
*.oaiusercontent.com
claude.ai
*.anthropic.com
gemini.google.com
aistudio.google.com
*.gemini.google.com
perplexity.ai
*.perplexity.ai
grok.com
*.x.ai
copilot.microsoft.com
";

/// Domain matching policy for Shecan-style split-tunneling (`--ws-domains`).
#[derive(Debug, Clone)]
pub enum DomainMatcher {
    #[allow(dead_code)]
    All,
    List {
        exact: HashSet<String>,
        suffix: HashSet<String>,
    },
}

#[derive(Debug, Clone)]
pub enum DomainRule {
    Exact(String),
    Suffix(String),
}

const DOCTOR_DNS_SOURCES: &[(&str, &str)] = &[
    ("cdn.jsdelivr.net", "/gh/mehdi047/doctor-dns@main/domains/domains.txt"),
    ("raw.githubusercontent.com", "/mehdi047/doctor-dns/main/domains/domains.txt"),
];

impl DomainMatcher {
    pub fn from_rules(rules: Vec<DomainRule>) -> Self {
        let mut exact = HashSet::new();
        let mut suffix = HashSet::new();
        for r in rules {
            match r {
                DomainRule::Exact(s) => {
                    exact.insert(s);
                }
                DomainRule::Suffix(s) => {
                    suffix.insert(s);
                }
            }
        }
        Self::List { exact, suffix }
    }

    pub async fn load_or_sync_default(path: &Path, force_sync: bool) -> Result<Self> {
        if force_sync || !path.exists() {
            match fetch_doctor_dns_domains().await {
                Ok(raw) => {
                    let (formatted, count) = format_synced_ws_domains(&raw);
                    std::fs::write(path, formatted)
                        .with_context(|| format!("failed to write synced '{}'", path.display()))?;
                    println!(
                        "[WS-SPLIT] Synced {count} domains from doctor-dns -> '{}'",
                        path.display()
                    );
                }
                Err(e) => {
                    if !path.exists() {
                        eprintln!(
                            "[WS-SPLIT] Warning: could not download doctor-dns list ({e}); using built-in default '{}'",
                            path.display()
                        );
                        std::fs::write(path, DEFAULT_WS_DOMAINS_CONTENT).with_context(|| {
                            format!("failed to create default '{}'", path.display())
                        })?;
                    } else {
                        eprintln!(
                            "[WS-SPLIT] Warning: --ws-sync failed ({e}); keeping existing '{}'",
                            path.display()
                        );
                    }
                }
            }
        }
        Self::from_file(path)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read --ws-domains file '{}'", path.display()))?;
        let mut rules = Vec::new();
        for line in raw.lines() {
            let clean = line.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
            let clean = clean.trim_end_matches('.');
            if clean.is_empty() {
                continue;
            }
            if let Some(suffix) = clean.strip_prefix("*.") {
                if !suffix.is_empty() {
                    rules.push(DomainRule::Suffix(suffix.to_string()));
                }
            } else if let Some(suffix) = clean.strip_prefix('.') {
                if !suffix.is_empty() {
                    rules.push(DomainRule::Suffix(suffix.to_string()));
                }
            } else {
                rules.push(DomainRule::Exact(clean.to_string()));
            }
        }
        if rules.is_empty() {
            bail!("--ws-domains file '{}' contains no domain rules", path.display());
        }
        Ok(Self::from_rules(rules))
    }

    pub fn matches(&self, domain: &str) -> bool {
        match self {
            Self::All => true,
            Self::List { exact, suffix } => {
                let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if d.is_empty() {
                    return false;
                }
                if exact.contains(&d) || suffix.contains(&d) {
                    return true;
                }
                let mut rest = d.as_str();
                while let Some((_, parent)) = rest.split_once('.') {
                    if suffix.contains(parent) {
                        return true;
                    }
                    rest = parent;
                }
                false
            }
        }
    }
}

fn is_excluded_sync_domain(d: &str) -> bool {
    d == "cloudflare.com"
        || d.ends_with(".cloudflare.com")
        || d == "workers.dev"
        || d.ends_with(".workers.dev")
}

/// Formats `doctor-dns/domains/domains.txt` into `ws_domains.txt` lines,
/// converting each domain to `*.domain` and excluding Cloudflare/Workers domains.
pub fn format_synced_ws_domains(raw: &str) -> (String, usize) {
    let mut out = String::from(
        "# Auto-synced from mehdi047/doctor-dns (cloudflare.com excluded to avoid Worker DNS loop)\n\
         whatismyipaddress.com\n\
         *.whatismyipaddress.com\n\
         ifconfig.co\n",
    );
    let mut seen: HashSet<String> = [
        "whatismyipaddress.com".to_string(),
        "ifconfig.co".to_string(),
    ]
    .into_iter()
    .collect();
    let mut count = 2usize;

    for line in raw.lines() {
        let clean = line
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let dom = clean
            .strip_prefix("*.")
            .or_else(|| clean.strip_prefix('.'))
            .unwrap_or(&clean);
        if dom.is_empty() || !dom.contains('.') || is_excluded_sync_domain(dom) {
            continue;
        }
        if seen.insert(dom.to_string()) {
            out.push_str("*.");
            out.push_str(dom);
            out.push('\n');
            count += 1;
        }
    }
    (out, count)
}

async fn fetch_doctor_dns_domains() -> Result<String> {
    let mut last_err = None;
    for &(host, path) in DOCTOR_DNS_SOURCES {
        match https_get_text(host, path).await {
            Ok(body) if !body.trim().is_empty() => return Ok(body),
            Ok(_) => last_err = Some(anyhow!("empty response from {host}")),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to download doctor-dns domains")))
}

async fn https_get_text(host: &str, path: &str) -> Result<String> {
    let addr = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, 443u16)),
    )
    .await
    .map_err(|_| anyhow!("DNS lookup for {host} timed out"))??
    .next()
    .ok_or_else(|| anyhow!("no addresses resolved for {host}"))?;

    let tcp = tokio::time::timeout(std::time::Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("TCP connect to {host} timed out"))??;
    let mut ssl_builder = SslConnector::builder(SslMethod::tls())?;
    ssl_builder.set_default_verify_paths()?;
    crate::register::load_system_root_certs(&mut ssl_builder);
    let connector = ssl_builder.build();
    let ssl_cfg = connector.configure()?;
    let mut tls = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        tokio_boring::connect(ssl_cfg, host, tcp),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake to {host} timed out"))?
    .map_err(|e| anyhow!("TLS handshake to {host} failed: {e}"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: warp-lite\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(32768);
    tokio::time::timeout(std::time::Duration::from_secs(8), tls.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow!("HTTPS read from {host} timed out"))??;

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("invalid HTTP response from {host}"))?;
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let status = hdr_str.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        bail!("HTTP error from {host}: {status}");
    }
    let is_chunked = hdr_str
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body = &raw[hdr_end + 4..];
    if is_chunked {
        Ok(decode_chunked_utf8(body))
    } else {
        Ok(String::from_utf8_lossy(body).into_owned())
    }
}

fn decode_chunked_utf8(mut data: &[u8]) -> String {
    let mut out = Vec::with_capacity(data.len());
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if len == 0 || data.len() < len {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = if data.len() >= len + 2 { &data[len + 2..] } else { &[] };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Action returned by `WsSplitRouter::intercept_tun_packet` for each outbound TUN packet.
pub enum WsPacketAction {
    ForwardToH2,
    Drop,
    InjectToTun(Vec<u8>),
}

struct SplitState {
    next_vip_counter: u16,
    domain_to_vip: HashMap<String, Ipv4Addr>,
    vip_to_domain: HashMap<Ipv4Addr, String>,
    /// Maps `(virtual_ip, client_src_port)` -> original destination port (`443`, `80`, etc.).
    nat_orig_dport: HashMap<(Ipv4Addr, u16), u16>,
    cached_worker_addr: Option<SocketAddr>,
}

impl SplitState {
    fn new() -> Self {
        Self {
            next_vip_counter: 2,
            domain_to_vip: HashMap::new(),
            vip_to_domain: HashMap::new(),
            nat_orig_dport: HashMap::new(),
            cached_worker_addr: None,
        }
    }

    fn alloc_vip(&mut self, domain: &str) -> Ipv4Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&vip) = self.domain_to_vip.get(&key) {
            return vip;
        }
        let c = self.next_vip_counter;
        self.next_vip_counter = if c >= 65500 { 2 } else { c + 1 };
        let vip = Ipv4Addr::new(
            VIRTUAL_NET_PREFIX_A,
            VIRTUAL_NET_PREFIX_B,
            ((c >> 8) & 0xFF) as u8,
            (c & 0xFF) as u8,
        );
        if let Some(old_dom) = self.vip_to_domain.insert(vip, key.clone()) {
            self.domain_to_vip.remove(&old_dom);
        }
        self.domain_to_vip.insert(key, vip);
        vip
    }
}

/// Transparent Shecan-style DNS + Hairpin-NAT split-tunnel router for `--h2 --ws`.
pub struct WsSplitRouter {
    tun_ip: Ipv4Addr,
    listener_port: u16,
    matcher: DomainMatcher,
    excluded_hosts: HashSet<String>,
    state: Arc<Mutex<SplitState>>,
    accept_task: JoinHandle<()>,
}

impl Drop for WsSplitRouter {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl WsSplitRouter {
    /// Starts the local Hairpin-NAT `TcpListener` on `tun_ip` and spawns the WebSocket/VLESS bridge.
    pub async fn start(
        cfg: VlessWsConfig,
        matcher: DomainMatcher,
        tun_ip: Ipv4Addr,
        exclude_h2_ip: IpAddr,
    ) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(tun_ip), 0))
            .await
            .with_context(|| format!("failed to bind WS split listener on {tun_ip}:0"))?;
        let listener_port = listener.local_addr()?.port();
        let state = Arc::new(Mutex::new(SplitState::new()));
        let state_accept = Arc::clone(&state);
        let excluded_hosts: HashSet<String> = [
            cfg.server_host.trim_end_matches('.').to_ascii_lowercase(),
            cfg.sni.trim_end_matches('.').to_ascii_lowercase(),
            cfg.ws_host.trim_end_matches('.').to_ascii_lowercase(),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
        let cfg = Arc::new(cfg);

        let proto_name = match cfg.proto {
            WsProtocol::Vless(_) => "vless",
            WsProtocol::Trojan(_) => "trojan",
        };
        println!(
            "[WS-SPLIT] Active on {tun_ip}:{listener_port} -> {proto_name}://{}:{}{} (SNI={})",
            cfg.server_host, cfg.server_port, cfg.ws_path, cfg.sni
        );

        let mut ssl_builder = SslConnector::builder(SslMethod::tls())?;
        crate::register::load_system_root_certs(&mut ssl_builder);
        ssl_builder.set_alpn_protos(b"\x08http/1.1")?;
        let connector = Arc::new(ssl_builder.build());

        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((local_stream, peer_addr)) = listener.accept().await else {
                    break;
                };
                let cfg_c = Arc::clone(&cfg);
                let state_c = Arc::clone(&state_accept);
                let conn_c = Arc::clone(&connector);
                tokio::spawn(async move {
                    if let Err(err) = handle_accepted_tcp(
                        local_stream,
                        peer_addr,
                        cfg_c,
                        state_c,
                        conn_c,
                        exclude_h2_ip,
                    )
                    .await
                    {
                        let msg = format!("{err:#}");
                        if !msg.contains("10053") && !msg.contains("10054") && !msg.contains("Broken pipe") {
                            eprintln!("[WS-SPLIT] stream {peer_addr} closed: {msg}");
                        }
                    }
                });
            }
        });

        Ok(Arc::new(Self {
            tun_ip,
            listener_port,
            matcher,
            excluded_hosts,
            state,
            accept_task,
        }))
    }

    /// Inspects an outbound IPv4/IPv6 packet from `warp0` and returns whether to forward to H2,
    /// drop it, or inject a synthesized DNS/Hairpin-NAT packet back into `warp0`.
    pub fn intercept_tun_packet(&self, pkt: &[u8]) -> WsPacketAction {
        if pkt.is_empty() {
            return WsPacketAction::ForwardToH2;
        }
        let version = pkt[0] >> 4;
        if version == 6 {
            if pkt.len() >= 48 && pkt[6] == 17 {
                let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
                if dport == 53 {
                    if let Some(dns_resp) = self.build_dns_reply_payload(&pkt[48..]) {
                        let mut s = [0u8; 16];
                        let mut d = [0u8; 16];
                        s.copy_from_slice(&pkt[8..24]);
                        d.copy_from_slice(&pkt[24..40]);
                        let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
                        if let Ok(udp_pkt) = crate::net_raw::build_udp_packet(
                            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(d)), dport),
                            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(s)), sport),
                            &dns_resp,
                        ) {
                            return WsPacketAction::InjectToTun(udp_pkt);
                        }
                    }
                }
            }
            return WsPacketAction::ForwardToH2;
        }
        if pkt.len() < 20 || version != 4 {
            return WsPacketAction::ForwardToH2;
        }
        let ihl = usize::from(pkt[0] & 0x0F) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return WsPacketAction::ForwardToH2;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        // 1. UDP/53 DNS interception (Shecan-style)
        if proto == 17 && pkt.len() >= ihl + 8 {
            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            if dport == 53 {
                if let Some(resp) = self.try_build_dns_response(pkt, ihl) {
                    return WsPacketAction::InjectToTun(resp);
                }
                return WsPacketAction::ForwardToH2;
            }
            // Drop QUIC/UDP to virtual IPs so browsers fall back to TCP/443 immediately.
            if is_virtual_ip(dst_ip) {
                return WsPacketAction::Drop;
            }
            return WsPacketAction::ForwardToH2;
        }

        // 2. TCP Hairpin NAT for Virtual IPs (10.254.x.y) <-> local TcpListener (tun_ip:listener_port)
        if proto == 6 && pkt.len() >= ihl + 20 {
            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

            // Case A: Reply from local TcpListener (src=tun_ip:listener_port, dst=10.254.x.y:cport)
            if src_ip == self.tun_ip && sport == self.listener_port && is_virtual_ip(dst_ip) {
                let orig_dport = {
                    let guard = self.state.lock().unwrap();
                    guard.nat_orig_dport.get(&(dst_ip, dport)).copied()
                };
                if let Some(orig_dport) = orig_dport {
                    let mut out = pkt.to_vec();
                    rewrite_ipv4_tcp_nat(&mut out, ihl, dst_ip, self.tun_ip, orig_dport, dport);
                    return WsPacketAction::InjectToTun(out);
                }
                return WsPacketAction::Drop;
            }

            // Case B: Outbound from browser to Virtual IP (src=tun_ip:cport, dst=10.254.x.y:orig_dport)
            if src_ip == self.tun_ip && is_virtual_ip(dst_ip) {
                {
                    let mut guard = self.state.lock().unwrap();
                    guard.nat_orig_dport.insert((dst_ip, sport), dport);
                }
                let mut out = pkt.to_vec();
                rewrite_ipv4_tcp_nat(&mut out, ihl, dst_ip, self.tun_ip, sport, self.listener_port);
                return WsPacketAction::InjectToTun(out);
            }
        }

        WsPacketAction::ForwardToH2
    }

    fn try_build_dns_response(&self, pkt: &[u8], ihl: usize) -> Option<Vec<u8>> {
        let udp_off = ihl;
        let dns_resp = self.build_dns_reply_payload(&pkt[udp_off + 8..])?;
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let sport = u16::from_be_bytes([pkt[udp_off], pkt[udp_off + 1]]);
        let dport = u16::from_be_bytes([pkt[udp_off + 2], pkt[udp_off + 3]]);
        crate::net_raw::build_udp_packet(
            SocketAddr::new(IpAddr::V4(dst_ip), dport),
            SocketAddr::new(IpAddr::V4(src_ip), sport),
            &dns_resp,
        )
        .ok()
    }

    fn build_dns_reply_payload(&self, dns: &[u8]) -> Option<Vec<u8>> {
        let (qname, qtype, qclass, qend) = parse_dns_question(dns)?;
        let q_norm = qname.trim_end_matches('.').to_ascii_lowercase();
        if qclass != 1 || self.excluded_hosts.contains(&q_norm) || !self.matcher.matches(&qname) {
            return None;
        }
        // Only intercept A (1), AAAA (28), SVCB (64), HTTPS (65)
        let answer_v4 = match qtype {
            1 => {
                let mut guard = self.state.lock().unwrap();
                let is_new = !guard.domain_to_vip.contains_key(&qname.trim_end_matches('.').to_ascii_lowercase());
                let vip = guard.alloc_vip(&qname);
                if is_new && !crate::ui::is_clean_mode() {
                    println!("[WS-SPLIT] DNS {qname} -> {vip}");
                }
                Some(vip)
            }
            28 | 64 | 65 => None,
            _ => return None,
        };

        let mut dns_resp = Vec::with_capacity(dns.len() + 32);
        dns_resp.extend_from_slice(&dns[..2]); // TXID
        let rd = dns[2] & 0x01;
        dns_resp.push(0x81 | rd); // QR=1, Opcode=0, AA=0, TC=0, RD
        dns_resp.push(0x80); // RA=1, Z=0, RCODE=0 (NoError)
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        dns_resp.extend_from_slice(&(if answer_v4.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
        dns_resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        dns_resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        dns_resp.extend_from_slice(&dns[12..qend]); // Question section

        if let Some(vip) = answer_v4 {
            dns_resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to QNAME at offset 12
            dns_resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            dns_resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            dns_resp.extend_from_slice(&30u32.to_be_bytes()); // TTL 30s
            dns_resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
            dns_resp.extend_from_slice(&vip.octets());
        }

        Some(dns_resp)
    }
}

fn is_virtual_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == VIRTUAL_NET_PREFIX_A && o[1] == VIRTUAL_NET_PREFIX_B
}

async fn handle_accepted_tcp(
    local_stream: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<VlessWsConfig>,
    state: Arc<Mutex<SplitState>>,
    connector: Arc<SslConnector>,
    exclude_h2_ip: IpAddr,
) -> Result<()> {
    let _ = local_stream.set_nodelay(true);
    let IpAddr::V4(vip) = peer_addr.ip() else {
        bail!("unexpected non-IPv4 peer {peer_addr}");
    };
    let cport = peer_addr.port();

    let (domain_opt, orig_dport) = {
        let guard = state.lock().unwrap();
        let dom = guard.vip_to_domain.get(&vip).cloned();
        let dp = guard.nat_orig_dport.get(&(vip, cport)).copied().unwrap_or(443);
        (dom, dp)
    };

    // Peek TLS ClientHello SNI on port 443 to confirm/refine destination hostname.
    let mut peek_buf = [0u8; 1536];
    let sni_opt = if orig_dport == 443 {
        if let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(120), local_stream.peek(&mut peek_buf))
                .await
        {
            extract_tls_sni(&peek_buf[..n])
        } else {
            None
        }
    } else {
        None
    };

    let target_host = sni_opt
        .or(domain_opt)
        .ok_or_else(|| anyhow!("unknown destination domain for virtual IP {vip}"))?;

    if !crate::ui::is_clean_mode() {
        println!("[WS-SPLIT] Tunneling {target_host}:{orig_dport} via {}:{}", cfg.server_host, cfg.server_port);
    }
    let tls = connect_worker_with_failover(&cfg, &connector, &state, exclude_h2_ip).await?;
    pump_vless_ws_connection(local_stream, &cfg, tls, &target_host, orig_dport).await
}

async fn connect_worker_tls(
    cfg: &VlessWsConfig,
    connector: &SslConnector,
    worker_addr: SocketAddr,
) -> Result<tokio_boring::SslStream<TcpStream>> {
    let tcp = tokio::time::timeout(WS_TCP_CONNECT_TIMEOUT, crate::connect_protected_tcp(worker_addr))
        .await
        .map_err(|_| anyhow!("Worker TCP connect to {worker_addr} timed out"))?
        .with_context(|| format!("Worker TCP connect to {worker_addr} failed"))?;
    let _ = tcp.set_nodelay(true);

    let ssl_cfg = connector.configure()?;
    tokio::time::timeout(
        WS_TLS_TIMEOUT,
        tokio_boring::connect(ssl_cfg, &cfg.sni, tcp),
    )
    .await
    .map_err(|_| anyhow!("Worker TLS handshake to {worker_addr} timed out"))?
    .map_err(|e| anyhow!("Worker TLS handshake to {worker_addr} (SNI={}) failed: {e}", cfg.sni))
}

async fn connect_worker_with_failover(
    cfg: &VlessWsConfig,
    connector: &SslConnector,
    state: &Arc<Mutex<SplitState>>,
    exclude_h2_ip: IpAddr,
) -> Result<tokio_boring::SslStream<TcpStream>> {
    let cached_addr = state.lock().unwrap().cached_worker_addr;
    let mut tried = Vec::new();
    let mut last_err = None;

    if let Some(addr) = cached_addr {
        match connect_worker_tls(cfg, connector, addr).await {
            Ok(tls) => return Ok(tls),
            Err(e) => {
                println!("[WS-SPLIT] Cached endpoint {addr} failed ({e}); re-resolving {} ...", cfg.server_host);
                let mut guard = state.lock().unwrap();
                if guard.cached_worker_addr == Some(addr) {
                    guard.cached_worker_addr = None;
                }
                tried.push(addr);
                last_err = Some(e);
            }
        }
    }

    // Two DNS resolution passes (handles rotating ProxyIP DNS pools).
    for _pass in 0..2 {
        let addrs = resolve_worker_addrs(&cfg.server_host, cfg.server_port, exclude_h2_ip).await?;
        let candidates: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|a| !tried.contains(a))
            .take(4)
            .collect();
        for addr in candidates {
            tried.push(addr);
            match connect_worker_tls(cfg, connector, addr).await {
                Ok(tls) => {
                    state.lock().unwrap().cached_worker_addr = Some(addr);
                    if tried.len() > 1 {
                        println!("[WS-SPLIT] Failover succeeded on {addr}");
                    }
                    return Ok(tls);
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("no reachable Worker endpoints for {}", cfg.server_host)))
}

async fn pump_vless_ws_connection(
    mut local_stream: TcpStream,
    cfg: &VlessWsConfig,
    mut tls: tokio_boring::SslStream<TcpStream>,
    target_host: &str,
    target_port: u16,
) -> Result<()> {

    // Read initial application chunk from browser (e.g. TLS ClientHello) so we can send it
    // together with the VLESS header (and in Sec-WebSocket-Protocol if ?ed= is enabled).
    let mut init_buf = vec![0u8; 4096];
    let init_n = tokio::time::timeout(
        std::time::Duration::from_millis(250),
        local_stream.read(&mut init_buf),
    )
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .unwrap_or(0);

    let vless_hdr = build_ws_tunnel_header(&cfg.proto, target_host, target_port);
    let mut first_payload = Vec::with_capacity(vless_hdr.len() + init_n);
    first_payload.extend_from_slice(&vless_hdr);
    first_payload.extend_from_slice(&init_buf[..init_n]);

    let tail = ws_handshake(&mut tls, cfg, if cfg.early_data { Some(&first_payload) } else { None }).await?;

    if !cfg.early_data {
        write_ws_frame(&mut tls, 0x02, &first_payload).await?;
    }

    let (tls_rd, tls_wr) = tokio::io::split(tls);
    let mut tls_rd = PrefixedReader::new(tls_rd, tail);
    let tls_wr = Arc::new(tokio::sync::Mutex::new(tls_wr));
    let (mut loc_rd, mut loc_wr) = local_stream.split();
    let expect_vless_resp = matches!(cfg.proto, WsProtocol::Vless(_));

    let c2w_wr = Arc::clone(&tls_wr);
    let c2w = async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = loc_rd.read(&mut buf).await?;
            let mut wr = c2w_wr.lock().await;
            if n == 0 {
                let _ = write_ws_frame(&mut *wr, 0x08, &[]).await;
                break;
            }
            write_ws_frame(&mut *wr, 0x02, &buf[..n]).await?;
        }
        Ok::<(), crate::error::Error>(())
    };

    let w2c_wr = Arc::clone(&tls_wr);
    let w2c = async move {
        let mut got_vless_resp = !expect_vless_resp;
        loop {
            let Some((opcode, payload)) = read_ws_frame(&mut tls_rd).await? else {
                break;
            };
            match opcode {
                0x01 | 0x02 | 0x00 => {
                    let slice = if !got_vless_resp {
                        got_vless_resp = true;
                        if payload.len() >= 2 && payload[0] == 0x00 {
                            let addon_len = usize::from(payload[1]);
                            let off = 2 + addon_len;
                            if payload.len() > off {
                                &payload[off..]
                            } else {
                                continue;
                            }
                        } else {
                            &payload[..]
                        }
                    } else {
                        &payload[..]
                    };
                    if !slice.is_empty() {
                        loc_wr.write_all(slice).await?;
                    }
                }
                0x08 => break, // Close
                0x09 => {
                    let mut wr = w2c_wr.lock().await;
                    write_ws_frame(&mut *wr, 0x0A, &payload).await?;
                }
                0x0A => {} // Pong
                _ => {}
            }
        }
        let _ = loc_wr.shutdown().await;
        Ok::<(), crate::error::Error>(())
    };

    let (r1, r2) = tokio::join!(c2w, w2c);
    r1.and(r2)
}

async fn resolve_worker_addrs(host: &str, port: u16, exclude_ip: IpAddr) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve Worker host '{host}:{port}'"))?
        .collect();
    let mut ordered = Vec::with_capacity(addrs.len());
    for is_v6 in [true, false] {
        for &a in &addrs {
            if a.is_ipv6() == is_v6 && a.ip() != exclude_ip && !ordered.contains(&a) {
                ordered.push(a);
            }
        }
    }
    if ordered.is_empty() {
        for a in addrs {
            if !ordered.contains(&a) {
                ordered.push(a);
            }
        }
    }
    if ordered.is_empty() {
        bail!("no addresses resolved for Worker '{host}:{port}'");
    }
    Ok(ordered)
}

/// Builds either a VLESS or Trojan TCP request header depending on `WsProtocol`.
pub fn build_ws_tunnel_header(proto: &WsProtocol, target_host: &str, target_port: u16) -> Vec<u8> {
    match proto {
        WsProtocol::Vless(uuid) => build_vless_tcp_header(uuid, target_host, target_port),
        WsProtocol::Trojan(key_hex) => build_trojan_tcp_header(key_hex, target_host, target_port),
    }
}

/// Builds a standard Trojan TCP request header (`56B SHA224 hex`, `\r\n`, `cmd=1`, `atyp`, `addr`, `port`, `\r\n`).
pub fn build_trojan_tcp_header(key_hex: &[u8; 56], target_host: &str, target_port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + target_host.len());
    out.extend_from_slice(key_hex);
    out.extend_from_slice(b"\r\n");
    out.push(0x01); // CMD: CONNECT (TCP)
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = target_host.as_bytes();
        let len = bytes.len().min(255);
        out.push(0x03); // Domain
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.extend_from_slice(&target_port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn trojan_key_sha224_hex(password: &str) -> Result<[u8; 56]> {
    let digest = hash(MessageDigest::sha224(), password.as_bytes())
        .map_err(|e| anyhow!("SHA-224 failed: {e}"))?;
    let mut out = [0u8; 56];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    Ok(out)
}

/// Builds a standard VLESS TCP request header (`ver=0`, `uuid`, `addons=0`, `cmd=1`, `port`, `atyp`, `addr`).
pub fn build_vless_tcp_header(uuid: &[u8; 16], target_host: &str, target_port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + target_host.len());
    out.push(0x00); // Version
    out.extend_from_slice(uuid);
    out.push(0x00); // Addons length
    out.push(0x01); // Command: TCP
    out.extend_from_slice(&target_port.to_be_bytes());
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = target_host.as_bytes();
        let len = bytes.len().min(255);
        out.push(0x02);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out
}

struct PrefixedReader<R> {
    tail: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(inner: R, tail: Vec<u8>) -> Self {
        Self { tail, pos: 0, inner }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.tail.len() {
            let avail = &self.tail[self.pos..];
            let to_copy = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..to_copy]);
            self.pos += to_copy;
            if self.pos == self.tail.len() {
                self.tail = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn derive_ws_accept_key(ws_key: &str) -> Result<String> {
    let mut input = Vec::with_capacity(ws_key.len() + 36);
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = hash(MessageDigest::sha1(), &input)?;
    Ok(crate::util::b64_encode(&digest))
}

async fn ws_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    cfg: &VlessWsConfig,
    early_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut key_bytes = [0u8; 16];
    let _ = rand_bytes(&mut key_bytes);
    let ws_key = crate::util::b64_encode(&key_bytes);
    let expected_accept = derive_ws_accept_key(&ws_key)?;

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        cfg.ws_path, cfg.ws_host, ws_key
    );
    if let Some(ed) = early_data {
        req.push_str("Sec-WebSocket-Protocol: ");
        req.push_str(&b64_url_encode_nopad(ed));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16384 {
            bail!("WebSocket upgrade response headers too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("Worker closed connection during WebSocket upgrade");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    if !status_line.contains(" 101 ") {
        bail!("WebSocket upgrade failed: {status_line}");
    }
    let mut accept_ok = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                if val.trim() != expected_accept {
                    bail!("WebSocket upgrade failed: Sec-WebSocket-Accept mismatch");
                }
                accept_ok = true;
                break;
            }
        }
    }
    if !accept_ok {
        bail!("WebSocket upgrade failed: missing Sec-WebSocket-Accept header");
    }

    Ok(buf[hdr_end..].to_vec())
}

async fn write_ws_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<()> {
    let len = payload.len();
    let hdr_len = if len <= 125 {
        6
    } else if len <= 65535 {
        8
    } else {
        14
    };
    let mut frame = Vec::with_capacity(hdr_len + len);
    frame.push(0x80 | (opcode & 0x0F));
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    let _ = rand_bytes(&mut mask);
    frame.extend_from_slice(&mask);
    frame.extend_from_slice(payload);
    for (i, b) in frame[hdr_len..].iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }

    writer.write_all(&frame).await?;
    Ok(())
}

async fn read_ws_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut h2 = [0u8; 2];
    match reader.read_exact(&mut h2).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("WebSocket read header failed"),
    }
    let opcode = h2[0] & 0x0F;
    let masked = (h2[1] & 0x80) != 0;
    let len_code = h2[1] & 0x7F;
    let len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut b = [0u8; 2];
            reader.read_exact(&mut b).await?;
            usize::from(u16::from_be_bytes(b))
        }
        _ => {
            let mut b = [0u8; 8];
            reader.read_exact(&mut b).await?;
            let v = u64::from_be_bytes(b);
            if v > 16 * 1024 * 1024 {
                bail!("WebSocket frame too large ({v} bytes)");
            }
            v as usize
        }
    };
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
    }
    Ok(Some((opcode, payload)))
}

/// Parses a single DNS question (`QNAME`, `QTYPE`, `QCLASS`, `end_offset`).
pub fn parse_dns_question(dns: &[u8]) -> Option<(String, u16, u16, usize)> {
    if dns.len() < 12 {
        return None;
    }
    let qr = (dns[2] & 0x80) != 0;
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qr || qdcount == 0 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *dns.get(idx)? as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        if len >= 64 || idx + len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[idx..idx + len]).ok()?;
        labels.push(label);
        idx += len;
    }
    if idx + 4 > dns.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[idx], dns[idx + 1]]);
    let qclass = u16::from_be_bytes([dns[idx + 2], dns[idx + 3]]);
    Some((labels.join("."), qtype, qclass, idx + 4))
}

/// Extracts the TLS ClientHello SNI hostname without consuming the stream.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    let mut pos = 5 + 4 + 2 + 32; // Record(5) + HandshakeHdr(4) + Version(2) + Random(32)
    let sid_len = *data.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = *data.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = data[pos + 2];
            let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if name_type == 0 && pos + 5 + name_len <= pos + ext_len {
                return std::str::from_utf8(&data[pos + 5..pos + 5 + name_len])
                    .ok()
                    .map(str::to_string);
            }
        }
        pos += ext_len;
    }
    None
}

/// Rewrites IPv4 src/dst and TCP sport/dport and recomputes IPv4 + TCP checksums in-place.
pub fn rewrite_ipv4_tcp_nat(
    pkt: &mut [u8],
    ihl: usize,
    new_src_ip: Ipv4Addr,
    new_dst_ip: Ipv4Addr,
    new_sport: u16,
    new_dport: u16,
) {
    pkt[12..16].copy_from_slice(&new_src_ip.octets());
    pkt[16..20].copy_from_slice(&new_dst_ip.octets());
    pkt[10..12].fill(0);
    let ip_sum = internet_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    pkt[ihl..ihl + 2].copy_from_slice(&new_sport.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dport.to_be_bytes());
    pkt[ihl + 16..ihl + 18].fill(0);

    let tcp_len = pkt.len() - ihl;
    let mut sum: u32 = 0;
    for chunk in new_src_ip.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in new_dst_ip.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 6u32 + (tcp_len as u32);
    sum += checksum_words(&pkt[ihl..]);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let tcp_sum = !(sum as u16);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.to_be_bytes());
}

fn checksum_words(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    sum
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = checksum_words(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_uuid_16(raw: &str) -> Result<[u8; 16]> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        bail!("invalid VLESS UUID '{raw}'");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow!("invalid hex in VLESS UUID '{raw}'"))?;
    }
    Ok(out)
}

fn split_host_port_vless(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, p)) = rest.split_once("]:") {
            return Ok((ip.to_string(), p.parse().map_err(|_| anyhow!("invalid port"))?));
        }
        if let Some(ip) = rest.strip_suffix(']') {
            return Ok((ip.to_string(), default_port));
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            return Ok((h.to_string(), p.parse().map_err(|_| anyhow!("invalid port"))?));
        }
    }
    Ok((trimmed.to_string(), default_port))
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn b64_url_encode_nopad(data: &[u8]) -> String {
    crate::util::b64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_uri_parses_edgetunnel_fields() {
        let uri = "vless://90cd4a77-141a-43c9-991b-08263cfe9c10@edge.example.com:443?encryption=none&security=tls&sni=edge.example.com&type=ws&host=edge.example.com&path=%2F%3Fed%3D2048#my-worker";
        let cfg = VlessWsConfig::parse(uri).unwrap();
        assert_eq!(cfg.server_host, "edge.example.com");
        assert_eq!(cfg.server_port, 443);
        assert_eq!(cfg.sni, "edge.example.com");
        assert_eq!(cfg.ws_host, "edge.example.com");
        assert_eq!(cfg.ws_path, "/?ed=2048");
        assert!(cfg.early_data);
        assert_eq!(
            cfg.proto,
            WsProtocol::Vless([
                0x90, 0xcd, 0x4a, 0x77, 0x14, 0x1a, 0x43, 0xc9, 0x99, 0x1b, 0x08, 0x26, 0x3c, 0xfe,
                0x9c, 0x10
            ])
        );
    }

    #[test]
    fn trojan_uri_and_header_format() {
        let uri = "trojan://60775e88-b6a4-45fc-808a-e81e396bd22d@104.18.35.229:443?security=tls&type=ws&host=edge.example.com&sni=edge.example.com&path=%2F#cf1";
        let cfg = VlessWsConfig::parse(uri).unwrap();
        assert_eq!(cfg.server_host, "edge.example.com");
        assert_eq!(cfg.server_port, 443);
        assert_eq!(cfg.sni, "edge.example.com");
        assert_eq!(cfg.ws_host, "edge.example.com");
        assert_eq!(cfg.ws_path, "/");
        assert!(!cfg.early_data);
        let hdr = build_ws_tunnel_header(&cfg.proto, "chatgpt.com", 443);
        assert_eq!(&hdr[56..59], b"\r\n\x01");
        assert_eq!(hdr[59], 0x03); // Domain
        assert_eq!(hdr[60], 11);
        assert_eq!(&hdr[61..72], b"chatgpt.com");
        assert_eq!(&hdr[72..76], &[0x01, 0xBB, 0x0D, 0x0A]);
    }

    #[test]
    fn domain_matcher_exact_and_wildcard() {
        let matcher = DomainMatcher::from_rules(vec![
            DomainRule::Exact("chatgpt.com".into()),
            DomainRule::Suffix("openai.com".into()),
        ]);
        assert!(matcher.matches("chatgpt.com"));
        assert!(matcher.matches("CHATGPT.COM."));
        assert!(!matcher.matches("api.chatgpt.com"));
        assert!(matcher.matches("openai.com"));
        assert!(matcher.matches("api.openai.com"));
        assert!(!matcher.matches("notopenai.com"));
    }

    #[test]
    fn dns_interception_returns_virtual_ip_for_a_and_nodata_for_aaaa() {
        let router = WsSplitRouter {
            tun_ip: Ipv4Addr::new(172, 16, 0, 2),
            listener_port: 40000,
            matcher: DomainMatcher::from_rules(vec![DomainRule::Exact("chatgpt.com".into())]),
            excluded_hosts: HashSet::new(),
            state: Arc::new(Mutex::new(SplitState::new())),
            accept_task: tokio::runtime::Runtime::new()
                .unwrap()
                .spawn(async {}),
        };

        let build_q = |qtype: u16| -> Vec<u8> {
            let mut dns = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            dns.push(7);
            dns.extend_from_slice(b"chatgpt");
            dns.push(3);
            dns.extend_from_slice(b"com");
            dns.push(0);
            dns.extend_from_slice(&qtype.to_be_bytes());
            dns.extend_from_slice(&1u16.to_be_bytes());
            crate::net_raw::build_udp_packet(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)), 55555),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                &dns,
            )
            .unwrap()
        };

        let WsPacketAction::InjectToTun(a_resp) = router.intercept_tun_packet(&build_q(1)) else {
            panic!("expected DNS A response");
        };
        let dns_a = &a_resp[28..];
        assert_eq!(&dns_a[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([dns_a[6], dns_a[7]]), 1); // ANCOUNT=1
        assert_eq!(&dns_a[dns_a.len() - 4..], &[10, 254, 0, 2]);

        let WsPacketAction::InjectToTun(aaaa_resp) = router.intercept_tun_packet(&build_q(28)) else {
            panic!("expected DNS AAAA NODATA response");
        };
        let dns_aaaa = &aaaa_resp[28..];
        assert_eq!(u16::from_be_bytes([dns_aaaa[6], dns_aaaa[7]]), 0); // ANCOUNT=0
    }

    #[test]
    fn extract_tls_sni_parses_client_hello() {
        let host = b"chatgpt.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // SNI type
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // Random
        body.push(0); // SessionID len
        body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // Compression len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01]; // ClientHello
        let blen = body.len() as u32;
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&rec).as_deref(), Some("chatgpt.com"));
    }

    #[test]
    fn hairpin_nat_rewrites_syn_and_reply_with_valid_checksums() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 254, 0, 2]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5

        rewrite_ipv4_tcp_nat(
            &mut pkt,
            20,
            Ipv4Addr::new(10, 254, 0, 2),
            Ipv4Addr::new(172, 16, 0, 2),
            50000,
            40123,
        );
        assert_eq!(&pkt[12..16], &[10, 254, 0, 2]);
        assert_eq!(&pkt[16..20], &[172, 16, 0, 2]);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 40123);
        assert_eq!(internet_checksum(&pkt[..20]), 0);
    }

    #[tokio::test]
    async fn local_vless_ws_end_to_end_roundtrip() {
        // Test WebSocket frame + VLESS header over duplex stream (simulating TLS tunnel).
        let (mut cli, mut srv) = tokio::io::duplex(8192);
        let uuid = [0x11u8; 16];
        let vless_hdr = build_vless_tcp_header(&uuid, "chatgpt.com", 443);
        let mut first = vless_hdr.clone();
        first.extend_from_slice(b"HELLO-TLS");

        let srv_task = tokio::spawn(async move {
            let Some((op, data)) = read_ws_frame(&mut srv).await.unwrap() else {
                panic!("expected ws frame");
            };
            assert_eq!(op, 0x02);
            assert_eq!(data[0], 0x00);
            assert_eq!(&data[1..17], &uuid);
            assert_eq!(data[18], 0x01); // TCP
            assert_eq!(u16::from_be_bytes([data[19], data[20]]), 443);
            assert_eq!(data[21], 0x02); // Domain
            let dlen = usize::from(data[22]);
            assert_eq!(&data[23..23 + dlen], b"chatgpt.com");
            assert_eq!(&data[23 + dlen..], b"HELLO-TLS");

            // Reply with VLESS 2-byte response header [0, 0] + payload
            write_ws_frame(&mut srv, 0x02, b"\x00\x00WORLD-ACK")
                .await
                .unwrap();
        });

        write_ws_frame(&mut cli, 0x02, &first).await.unwrap();
        let (op, resp) = read_ws_frame(&mut cli).await.unwrap().unwrap();
        assert_eq!(op, 0x02);
        assert_eq!(&resp[..2], &[0x00, 0x00]);
        assert_eq!(&resp[2..], b"WORLD-ACK");
        srv_task.await.unwrap();
    }

    #[test]
    fn derive_ws_accept_key_rfc6455_vector() {
        // RFC 6455 Section 1.3 test vector
        assert_eq!(
            derive_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==").unwrap(),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn ws_handshake_verifies_accept_and_preserves_tail() {
        let cfg = VlessWsConfig::parse(
            "vless://60775e88-b6a4-45fc-808a-e81e396bd22d@example.com:443?type=ws&path=/",
        )
        .unwrap();
        let (mut cli, mut srv) = tokio::io::duplex(4096);

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = srv.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                        .map(|(_, v)| v.trim().to_string())
                })
                .expect("Sec-WebSocket-Key");
            let accept = derive_ws_accept_key(&key).unwrap();
            let mut resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            // Append an immediate WS Ping frame in the same TCP/TLS read as the 101 response.
            resp.extend_from_slice(&[0x89, 0x04, b'p', b'i', b'n', b'g']);
            srv.write_all(&resp).await.unwrap();
        });

        let tail = ws_handshake(&mut cli, &cfg, None).await.unwrap();
        srv_task.await.unwrap();

        let mut prefixed = PrefixedReader::new(cli, tail);
        let (op, payload) = read_ws_frame(&mut prefixed).await.unwrap().unwrap();
        assert_eq!(op, 0x09);
        assert_eq!(payload, b"ping");
    }

    #[test]
    fn ws_country_proxyip_and_override() {
        assert!(ws_country_proxyip("auto").is_none());
        assert!(ws_country_proxyip("zz").is_none());
        assert_eq!(
            ws_country_proxyip("us"),
            Some(("US", "United States", "ProxyIP.US.CMLiussss.net"))
        );
        assert_eq!(
            ws_country_proxyip("uk"),
            Some(("GB", "United Kingdom", "ProxyIP.GB.CMLiussss.net"))
        );
        assert_eq!(
            ws_country_proxyip("tw"),
            Some(("TW", "Taiwan", "tw.william.us.ci"))
        );

        let mut cfg = VlessWsConfig::parse(
            "trojan://pass@www.cloudflare.com:8443?type=ws&host=w.example.workers.dev&sni=w.example.workers.dev&path=%2Fabc",
        )
        .unwrap();
        cfg.apply_country_override("nl").unwrap();
        assert_eq!(cfg.server_host, "ProxyIP.NL.CMLiussss.net");
        assert_eq!(cfg.server_port, 443);
        assert_eq!(cfg.sni, "w.example.workers.dev");
        assert_eq!(cfg.ws_host, "w.example.workers.dev");
        assert_eq!(cfg.ws_path, "/abc");
    }

    #[test]
    fn ws_uri_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "warp_lite_ws_cfg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ws.json");
        let uri = "trojan://secret@www.cloudflare.com:443?type=ws&sni=w.workers.dev&path=%2F";
        save_ws_uri(&path, uri).unwrap();
        assert_eq!(load_ws_uri(&path).unwrap(), uri);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_ip_server_host_normalizes_to_dynamic_domain() {
        let cf_worker = VlessWsConfig::parse(
            "trojan://pass@104.19.46.183:443?type=ws&host=super-bonus.workers.dev&sni=super-bonus.workers.dev&path=%2F",
        )
        .unwrap();
        assert_eq!(cf_worker.server_host, "www.cloudflare.com");
        assert_eq!(cf_worker.sni, "super-bonus.workers.dev");

        let custom = VlessWsConfig::parse(
            "vless://60775e88-b6a4-45fc-808a-e81e396bd22d@104.19.46.183:443?type=ws&sni=cdn.example.com&path=%2F",
        )
        .unwrap();
        assert_eq!(custom.server_host, "cdn.example.com");
    }

    #[test]
    fn format_synced_ws_domains_filters_cloudflare_and_adds_wildcards() {
        let raw = "\
# comment
adobe.com
cloudflare.com
www.cloudflare.com
super-bonus.workers.dev
spotify.com
adobe.com
";
        let (formatted, count) = format_synced_ws_domains(raw);
        assert_eq!(count, 4); // whatismyipaddress.com, ifconfig.co, adobe.com, spotify.com
        assert!(formatted.contains("*.adobe.com\n"));
        assert!(formatted.contains("*.spotify.com\n"));
        assert!(!formatted.contains("cloudflare.com\n"));
        assert!(!formatted.contains("workers.dev"));
    }
}
