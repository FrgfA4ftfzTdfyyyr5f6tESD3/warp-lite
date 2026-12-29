//! Clean-room Proton VPN API client, session persistence (`proton.json`), and WireGuard profile builder.
//! Uses `tokio-boring`, `boring`, `json.rs`, and `proton_srp.rs` with zero extra crates.

use crate::error::{Context, Result};
use crate::json::JsonValue;
use crate::wireguard::{WireGuardProfile, WireGuardTransport};
use crate::bail;
use boring::pkey::{Id, PKey};
use boring::sha::Sha512;
use boring::ssl::{SslConnector, SslMethod};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const PROTON_CONFIG_PATH: &str = "proton.json";
pub const PROTON_WG_CONF_PATH: &str = "proton_wg.conf";
const PROTON_API_HOST: &str = "vpn-api.proton.me";
const PROTON_API_PORT: u16 = 443;
const PROTON_APP_VERSION: &str = "linux-vpn-gui@7.0.0+x86-64";
const PROTON_USER_AGENT: &str = "ProtonVPN/7.0.0 (Linux; ubuntu/26.04)";
const PROTON_WG_PORT: u16 = 51820;
const PROTON_WG_CLIENT_V4: &str = "10.2.0.2/32";
const PROTON_WG_CLIENT_V6: &str = "2a07:b944::2:2/128";
const PROTON_FEATURE_IPV6: i64 = 16;
const PERSISTENT_CERT_DURATION: &str = "525600 min"; // 365 days

#[derive(Debug, Clone)]
pub struct ProtonServer {
    pub name: String,
    pub exit_country: String,
    pub tier: i64,
    pub features: i64,
    pub ipv6: bool,
    pub load: i64,
    pub score: f64,
    pub domain: String,
    pub entry_ip: String,
    pub entry_ipv6: String,
    pub x25519_pubkey: String,
}

impl ProtonServer {
    fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("name".into(), JsonValue::String(self.name.clone())),
            ("exit_country".into(), JsonValue::String(self.exit_country.clone())),
            ("tier".into(), JsonValue::Number(self.tier as f64)),
            ("features".into(), JsonValue::Number(self.features as f64)),
            ("ipv6".into(), JsonValue::Bool(self.ipv6)),
            ("load".into(), JsonValue::Number(self.load as f64)),
            ("score".into(), JsonValue::Number(self.score)),
            ("domain".into(), JsonValue::String(self.domain.clone())),
            ("entry_ip".into(), JsonValue::String(self.entry_ip.clone())),
            ("entry_ipv6".into(), JsonValue::String(self.entry_ipv6.clone())),
            ("x25519_pubkey".into(), JsonValue::String(self.x25519_pubkey.clone())),
        ])
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let req = |k: &str| {
            v.get_str(k)
                .map(str::to_string)
                .with_context(|| format!("missing '{k}' in cached Proton server"))
        };
        Ok(Self {
            name: req("name")?,
            exit_country: req("exit_country")?,
            tier: v.get("tier").and_then(JsonValue::as_i64).unwrap_or(0),
            features: v.get("features").and_then(JsonValue::as_i64).unwrap_or(0),
            ipv6: matches!(v.get("ipv6"), Some(JsonValue::Bool(true))),
            load: v.get("load").and_then(JsonValue::as_i64).unwrap_or(0),
            score: match v.get("score") {
                Some(JsonValue::Number(n)) => *n,
                _ => 0.0,
            },
            domain: v.get_str("domain").unwrap_or("").to_string(),
            entry_ip: req("entry_ip")?,
            entry_ipv6: v.get_str("entry_ipv6").unwrap_or("").to_string(),
            x25519_pubkey: req("x25519_pubkey")?,
        })
    }
}

/// Saved Proton VPN session, 365-day persistent WG certificate, active server, and per-country cache (`proton.json`).
#[derive(Debug, Clone)]
pub struct ProtonSession {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub free_only: bool,
    pub wg_private_key: String,
    pub cert_public_key_pem: String,
    pub cert_serial: String,
    pub cert_expires_at: i64,
    pub server_name: String,
    pub server_country: String,
    pub server_domain: String,
    pub server_entry_ip: String,
    pub server_entry_ipv6: String,
    pub server_pubkey: String,
    pub server_port: u16,
    pub server_ipv6: bool,
    pub prefer_ipv6: bool,
    pub servers: Vec<ProtonServer>,
}

impl ProtonSession {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read Proton session '{}'", path.display()))?;
        let v = JsonValue::parse(&raw).context("invalid proton.json")?;
        let req = |k: &str| {
            v.get_str(k)
                .map(str::to_string)
                .with_context(|| format!("missing '{k}' in proton.json"))
        };
        let mut servers = Vec::new();
        if let Some(arr) = v.get("servers").and_then(JsonValue::as_array) {
            for sv in arr {
                if let Ok(parsed) = ProtonServer::from_json(sv) {
                    servers.push(parsed);
                }
            }
        } else if let Some(JsonValue::Object(entries)) = v.get("servers_by_country") {
            for (_, sv) in entries {
                if let Ok(parsed) = ProtonServer::from_json(sv) {
                    servers.push(parsed);
                }
            }
        }
        Ok(Self {
            uid: req("uid")?,
            access_token: req("access_token")?,
            refresh_token: req("refresh_token")?,
            free_only: matches!(v.get("free_only"), Some(JsonValue::Bool(true))),
            wg_private_key: req("wg_private_key")?,
            cert_public_key_pem: v.get_str("cert_public_key_pem").unwrap_or("").to_string(),
            cert_serial: v.get_str("cert_serial").unwrap_or("").to_string(),
            cert_expires_at: v.get("cert_expires_at").and_then(JsonValue::as_i64).unwrap_or(0),
            server_name: v.get_str("server_name").unwrap_or("").to_string(),
            server_country: v.get_str("server_country").unwrap_or("").to_string(),
            server_domain: v.get_str("server_domain").unwrap_or("").to_string(),
            server_entry_ip: v.get_str("server_entry_ip").unwrap_or("").to_string(),
            server_entry_ipv6: v.get_str("server_entry_ipv6").unwrap_or("").to_string(),
            server_pubkey: v.get_str("server_pubkey").unwrap_or("").to_string(),
            server_port: v
                .get("server_port")
                .and_then(JsonValue::as_i64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(PROTON_WG_PORT),
            server_ipv6: matches!(v.get("server_ipv6"), Some(JsonValue::Bool(true))),
            prefer_ipv6: matches!(v.get("prefer_ipv6"), Some(JsonValue::Bool(true))),
            servers,
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let server_entries: Vec<JsonValue> =
            self.servers.iter().map(ProtonServer::to_json).collect();
        let obj = JsonValue::Object(vec![
            ("uid".into(), JsonValue::String(self.uid.clone())),
            ("access_token".into(), JsonValue::String(self.access_token.clone())),
            ("refresh_token".into(), JsonValue::String(self.refresh_token.clone())),
            ("free_only".into(), JsonValue::Bool(self.free_only)),
            ("wg_private_key".into(), JsonValue::String(self.wg_private_key.clone())),
            (
                "cert_public_key_pem".into(),
                JsonValue::String(self.cert_public_key_pem.clone()),
            ),
            ("cert_serial".into(), JsonValue::String(self.cert_serial.clone())),
            ("cert_expires_at".into(), JsonValue::Number(self.cert_expires_at as f64)),
            ("server_name".into(), JsonValue::String(self.server_name.clone())),
            ("server_country".into(), JsonValue::String(self.server_country.clone())),
            ("server_domain".into(), JsonValue::String(self.server_domain.clone())),
            ("server_entry_ip".into(), JsonValue::String(self.server_entry_ip.clone())),
            ("server_entry_ipv6".into(), JsonValue::String(self.server_entry_ipv6.clone())),
            ("server_pubkey".into(), JsonValue::String(self.server_pubkey.clone())),
            ("server_port".into(), JsonValue::Number(f64::from(self.server_port))),
            ("server_ipv6".into(), JsonValue::Bool(self.server_ipv6)),
            ("prefer_ipv6".into(), JsonValue::Bool(self.prefer_ipv6)),
            ("servers".into(), JsonValue::Array(server_entries)),
        ]);
        std::fs::write(path, obj.to_string_pretty())
            .with_context(|| format!("failed to write '{}'", path.display()))
    }

    fn apply_server(&mut self, srv: &ProtonServer) {
        self.server_name = srv.name.clone();
        self.server_country = srv.exit_country.clone();
        self.server_domain = srv.domain.clone();
        self.server_entry_ip = srv.entry_ip.clone();
        self.server_entry_ipv6 = srv.entry_ipv6.clone();
        self.server_pubkey = srv.x25519_pubkey.clone();
        self.server_ipv6 = srv.ipv6;
    }
}

/// Generates an Ed25519 keypair via BoringSSL and derives the RFC 7748 clamped X25519 private key.
pub fn generate_wg_ed25519_x25519() -> Result<(String, String)> {
    let pkey = PKey::generate(Id::ED25519).context("failed to generate Ed25519 keypair")?;
    let pem_bytes = pkey
        .public_key_to_pem()
        .context("failed to encode Ed25519 public key to PEM")?;
    let pub_pem = String::from_utf8(pem_bytes).context("non-UTF8 Ed25519 PEM")?;
    let mut seed = [0u8; 32];
    let seed_slice = pkey
        .raw_private_key(&mut seed)
        .context("failed to extract Ed25519 private seed")?;
    if seed_slice.len() != 32 {
        bail!("unexpected Ed25519 seed length: {}", seed_slice.len());
    }
    let mut sha = Sha512::new();
    sha.update(seed_slice);
    let digest = sha.finish();
    let mut x25519_priv = [0u8; 32];
    x25519_priv.copy_from_slice(&digest[..32]);
    x25519_priv[0] &= 248;
    x25519_priv[31] &= 127;
    x25519_priv[31] |= 64;
    Ok((pub_pem, crate::util::b64_encode(&x25519_priv)))
}

/// Parses a DoH JSON response (Cloudflare `/dns-query` or Google `/resolve`) for `rr_type` (`1` = A, `28` = AAAA).
fn parse_doh_record_json(json: &JsonValue, rr_type: i64) -> Option<String> {
    if json.get("Status").and_then(JsonValue::as_i64) != Some(0) {
        return None;
    }
    let answers = json.get("Answer")?.as_array()?;
    for ans in answers {
        if ans.get("type").and_then(JsonValue::as_i64) == Some(rr_type) {
            if let Some(data) = ans.get_str("data") {
                let s = data.trim();
                if rr_type == 1 {
                    if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
                        return Some(ip.to_string());
                    }
                } else if rr_type == 28 {
                    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    None
}

async fn doh_query(addr: SocketAddr, host: &str, path: &str, rr_type: i64) -> Option<String> {
    let tcp = tokio::time::timeout(Duration::from_millis(2000), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let mut connector = SslConnector::builder(SslMethod::tls()).ok()?;
    crate::register::load_system_root_certs(&mut connector);
    #[cfg(not(windows))]
    let _ = connector.set_default_verify_paths();
    let ssl_cfg = connector.build().configure().ok()?;
    let mut tls = tokio::time::timeout(
        Duration::from_millis(2000),
        tokio_boring::connect(ssl_cfg, host, tcp),
    )
    .await
    .ok()?
    .ok()?;

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Accept: application/dns-json\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.ok()?;
    tls.flush().await.ok()?;

    let mut raw = Vec::with_capacity(2048);
    tokio::time::timeout(Duration::from_millis(2000), tls.read_to_end(&mut raw))
        .await
        .ok()?
        .ok()?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut body_slice = &raw[split + 4..];
    let chunked_buf;
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        chunked_buf = decode_chunked_body(body_slice).ok()?;
        body_slice = &chunked_buf;
    }
    let text = String::from_utf8_lossy(body_slice);
    let json = JsonValue::parse(&text).ok()?;
    parse_doh_record_json(&json, rr_type)
}

async fn resolve_domain_rr(domain: &str, rr_type: i64) -> String {
    if domain.is_empty() {
        return String::new();
    }
    let qtype = if rr_type == 1 { "A" } else { "AAAA" };
    let cf_path = format!("/dns-query?name={domain}&type={qtype}");
    let gg_path = format!("/resolve?name={domain}&type={qtype}");
    let doh_targets: [(&str, &str, &str); 4] = [
        ("1.1.1.1:443", "cloudflare-dns.com", &cf_path),
        ("[2606:4700:4700::1111]:443", "cloudflare-dns.com", &cf_path),
        ("8.8.8.8:443", "dns.google", &gg_path),
        ("[2001:4860:4860::8888]:443", "dns.google", &gg_path),
    ];
    for (addr_str, host, path) in doh_targets {
        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
            if let Some(ip) = doh_query(addr, host, path, rr_type).await {
                return ip;
            }
        }
    }
    let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(1200),
        tokio::net::lookup_host((domain, PROTON_WG_PORT)),
    )
    .await
    else {
        return String::new();
    };
    addrs
        .filter(|a| if rr_type == 1 { a.is_ipv4() } else { a.is_ipv6() })
        .map(|a| a.ip().to_string())
        .next()
        .unwrap_or_default()
}

/// Resolves an optional `AAAA` (IPv6) record for a `v4+v6` Proton node domain via DoH + system fallback.
async fn resolve_domain_aaaa(domain: &str) -> String {
    resolve_domain_rr(domain, 28).await
}

/// Resolves `A` (IPv4) and optionally `AAAA` (IPv6) for a Proton node domain via DoH + system fallback.
async fn resolve_domain_ips(domain: &str, need_v6: bool) -> (String, String) {
    let v4 = resolve_domain_rr(domain, 1).await;
    let v6 = if need_v6 {
        resolve_domain_rr(domain, 28).await
    } else {
        String::new()
    };
    (v4, v6)
}

async fn resolve_proton_api_addr() -> Result<SocketAddr> {
    tokio::net::lookup_host((PROTON_API_HOST, PROTON_API_PORT))
        .await
        .context("DNS lookup for vpn-api.proton.me failed")?
        .next()
        .context("no IPv4/IPv6 address resolved for vpn-api.proton.me")
}

async fn proton_api_request(
    method: &str,
    path: &str,
    body_json: Option<&str>,
    auth: Option<(&str, &str)>,
) -> Result<(u16, JsonValue)> {
    let addr = resolve_proton_api_addr().await?;
    let connect_res = async {
        let tcp = tokio::time::timeout(Duration::from_secs(7), TcpStream::connect(addr))
            .await
            .context("TCP connect to vpn-api.proton.me timed out")?
            .with_context(|| format!("TCP connect to {addr} failed"))?;

        let mut connector = SslConnector::builder(SslMethod::tls())?;
        crate::register::load_system_root_certs(&mut connector);
        #[cfg(not(windows))]
        let _ = connector.set_default_verify_paths();
        let ssl_cfg = connector.build().configure()?;
        tokio::time::timeout(
            Duration::from_secs(7),
            tokio_boring::connect(ssl_cfg, PROTON_API_HOST, tcp),
        )
        .await
        .context("TLS handshake with vpn-api.proton.me timed out")?
        .context("TLS handshake with vpn-api.proton.me failed")
    }
    .await;

    let mut tls = connect_res.map_err(|err| {
        crate::anyhow!(
            "{err}\n[PROTON] Tip: if vpn-api.proton.me is blocked on your direct ISP, connect WARP H2 first (`warp-lite connect --h2 --sni chatgpt.com`) in another terminal, then run this command."
        )
    })?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {PROTON_API_HOST}\r\n\
         x-pm-appversion: {PROTON_APP_VERSION}\r\n\
         User-Agent: {PROTON_USER_AGENT}\r\n\
         Accept: */*\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n"
    );
    if let Some((uid, token)) = auth {
        req.push_str(&format!("x-pm-uid: {uid}\r\nAuthorization: Bearer {token}\r\n"));
    }
    let body = body_json.unwrap_or("");
    if body_json.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    if body_json.is_some() {
        req.push_str(body);
    }

    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(16384);
    tls.read_to_end(&mut raw).await?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response from vpn-api.proton.me")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .context("missing HTTP status from vpn-api.proton.me")?;

    let mut body_slice = &raw[split + 4..];
    let chunked_buf;
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        chunked_buf = decode_chunked_body(body_slice)?;
        body_slice = &chunked_buf;
    }

    let text = String::from_utf8_lossy(body_slice);
    let json = JsonValue::parse(&text).with_context(|| {
        format!(
            "invalid JSON from Proton API (HTTP {status}): {}",
            text.chars().take(240).collect::<String>()
        )
    })?;
    Ok((status, json))
}

fn decode_chunked_body(mut raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = raw.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = std::str::from_utf8(&raw[..crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        raw = &raw[crlf + 2..];
        if size == 0 || raw.len() < size {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = if raw.len() >= size + 2 {
            &raw[size + 2..]
        } else {
            &[]
        };
    }
    Ok(out)
}

fn check_proton_code(status: u16, json: &JsonValue, context: &str) -> Result<()> {
    let code = json.get("Code").and_then(JsonValue::as_i64).unwrap_or(0);
    if status < 400 && (code == 1000 || code == 1001 || code == 0) {
        return Ok(());
    }
    let err_msg = json.get_str("Error").unwrap_or("unknown Proton API error");
    if code == 9001 {
        let web_url = json
            .get("Details")
            .and_then(|d| d.get_str("WebUrl"))
            .unwrap_or("");
        bail!(
            "{context} requires human verification (Code 9001): {err_msg} {web_url}"
        );
    }
    bail!("{context} failed (HTTP {status}, Code {code}): {err_msg}");
}

fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        unsafe extern "system" {
            fn GetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, lpMode: *mut u32) -> i32;
            fn SetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, dwMode: u32) -> i32;
        }
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        print!("{label}");
        io::stdout().flush()?;
        let handle = io::stdin().as_raw_handle();
        let mut mode: u32 = 0;
        let has_console = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
        if has_console {
            unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) };
        }
        let mut buf = String::new();
        let read_res = io::stdin().read_line(&mut buf);
        if has_console {
            unsafe { SetConsoleMode(handle, mode) };
            println!();
        }
        read_res?;
        return Ok(buf.trim().to_string());
    }
    #[cfg(not(windows))]
    {
        print!("{label}");
        io::stdout().flush()?;
        let disabled = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .is_ok_and(|s| s.success());
        let mut buf = String::new();
        let read_res = io::stdin().read_line(&mut buf);
        if disabled {
            let _ = std::process::Command::new("stty").arg("echo").status();
            println!();
        }
        read_res?;
        Ok(buf.trim().to_string())
    }
}

/// Interactive Proton VPN login (SRP-6a + optional 2FA) and 365-day persistent WireGuard certificate.
pub async fn run_proton_login() -> Result<()> {
    let username = prompt_line("[PROTON] Username / Email: ")?;
    let password = prompt_secret("[PROTON] Password: ")?;
    login_with_credentials_inner(&username, &password, None, true).await
}

/// Non-interactive Proton VPN login (for mobile UI / CLI flags) with optional 2FA code.
pub async fn run_proton_login_with_credentials(
    username: &str,
    password: &str,
    totp: Option<&str>,
) -> Result<()> {
    login_with_credentials_inner(username.trim(), password, totp.map(str::trim), false).await
}

async fn login_with_credentials_inner(
    username: &str,
    password: &str,
    totp: Option<&str>,
    interactive_2fa: bool,
) -> Result<()> {
    if username.is_empty() || password.is_empty() {
        bail!("username and password cannot be empty");
    }

    println!("[PROTON] Requesting SRP parameters (/auth/info) ...");
    let info_req = JsonValue::Object(vec![(
        "Username".into(),
        JsonValue::String(username.to_string()),
    )])
    .to_string_compact();
    let (st, info) = proton_api_request("POST", "/auth/info", Some(&info_req), None).await?;
    check_proton_code(st, &info, "/auth/info")?;

    let salt = info.get_str("Salt").context("missing Salt")?;
    let modulus = info.get_str("Modulus").context("missing Modulus")?;
    let server_eph = info.get_str("ServerEphemeral").context("missing ServerEphemeral")?;
    let srp_session = info.get_str("SRPSession").context("missing SRPSession")?;
    let version = info.get("Version").and_then(JsonValue::as_i64).unwrap_or(4);

    let proof = super::proton_srp::compute_srp_proof(password, salt, modulus, server_eph, version)?;

    println!("[PROTON] Authenticating (/auth) ...");
    let auth_req = JsonValue::Object(vec![
        ("Username".into(), JsonValue::String(username.to_string())),
        ("ClientEphemeral".into(), JsonValue::String(proof.client_ephemeral_b64)),
        ("ClientProof".into(), JsonValue::String(proof.client_proof_b64)),
        ("SRPSession".into(), JsonValue::String(srp_session.to_string())),
    ])
    .to_string_compact();
    let (st, auth) = proton_api_request("POST", "/auth", Some(&auth_req), None).await?;
    check_proton_code(st, &auth, "/auth")?;

    if let Some(sp) = auth.get_str("ServerProof") {
        let got = crate::util::b64_decode(sp).context("invalid ServerProof base64")?;
        if got.as_slice() != proof.expected_server_proof {
            bail!("Proton ServerProof verification failed");
        }
    }

    let uid = auth.get_str("UID").context("missing UID")?.to_string();
    let access_token = auth.get_str("AccessToken").context("missing AccessToken")?.to_string();
    let refresh_token = auth.get_str("RefreshToken").context("missing RefreshToken")?.to_string();

    let tfa_enabled = auth
        .get("2FA")
        .and_then(|t| t.get("Enabled"))
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    if tfa_enabled != 0 {
        let code = match totp.filter(|c| !c.is_empty()) {
            Some(c) => c.to_string(),
            None if interactive_2fa => prompt_line("[PROTON] 2FA Code (6 digits): ")?,
            None => bail!("Proton 2FA code is required"),
        };
        let tfa_req = JsonValue::Object(vec![("TwoFactorCode".into(), JsonValue::String(code))])
            .to_string_compact();
        let (st, tfa_resp) = proton_api_request(
            "POST",
            "/auth/2fa",
            Some(&tfa_req),
            Some((&uid, &access_token)),
        )
        .await?;
        check_proton_code(st, &tfa_resp, "/auth/2fa")?;
    }

    println!("[PROTON] Requesting 365-day persistent WireGuard certificate (/vpn/v1/certificate) ...");
    let (wg_priv, pub_pem, serial, expires) = request_wg_certificate(&uid, &access_token).await?;

    let session = ProtonSession {
        uid,
        access_token,
        refresh_token,
        free_only: true,
        wg_private_key: wg_priv,
        cert_public_key_pem: pub_pem,
        cert_serial: serial,
        cert_expires_at: expires,
        server_name: String::new(),
        server_country: String::new(),
        server_domain: String::new(),
        server_entry_ip: String::new(),
        server_entry_ipv6: String::new(),
        server_pubkey: String::new(),
        server_port: PROTON_WG_PORT,
        server_ipv6: false,
        prefer_ipv6: false,
        servers: Vec::new(),
    };
    session.save(Path::new(PROTON_CONFIG_PATH))?;
    println!("[PROTON] Logged in & saved 365-day certificate to '{PROTON_CONFIG_PATH}'.");
    println!("[PROTON] Next: run `warp-lite proton sync` to fetch & resolve all servers.");
    Ok(())
}

fn available_countries_list(servers: &[ProtonServer]) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for srv in servers {
        set.insert(srv.exit_country.to_ascii_uppercase());
    }
    set.into_iter().collect()
}

fn available_countries_str(servers: &[ProtonServer]) -> String {
    let list = available_countries_list(servers);
    if list.is_empty() {
        "<none>".to_string()
    } else {
        list.join(", ")
    }
}

fn pick_random_server(
    servers: &[ProtonServer],
    country: Option<&str>,
    prefer_ipv6: bool,
    avoid_name: Option<&str>,
) -> Option<ProtonServer> {
    let matching: Vec<&ProtonServer> = servers
        .iter()
        .filter(|s| {
            country
                .map(|cc| s.exit_country.eq_ignore_ascii_case(cc.trim()))
                .unwrap_or(true)
        })
        .collect();
    if matching.is_empty() {
        return None;
    }
    let pool: Vec<&ProtonServer> = if prefer_ipv6 {
        let v6_with_ip: Vec<&ProtonServer> = matching
            .iter()
            .copied()
            .filter(|s| s.ipv6 && !s.entry_ipv6.is_empty())
            .collect();
        if !v6_with_ip.is_empty() {
            v6_with_ip
        } else {
            let v6_any: Vec<&ProtonServer> = matching.iter().copied().filter(|s| s.ipv6).collect();
            if !v6_any.is_empty() {
                v6_any
            } else {
                matching
            }
        }
    } else {
        matching
    };
    let rotated: Vec<&ProtonServer> = if let Some(prev) = avoid_name {
        let others: Vec<&ProtonServer> = pool.iter().copied().filter(|s| s.name != prev).collect();
        if !others.is_empty() {
            others
        } else {
            pool
        }
    } else {
        pool
    };
    let idx = crate::util::rand_range_usize(0, rotated.len() - 1);
    Some(rotated[idx].clone())
}

pub async fn fetch_servers(uid: &str, token: &str) -> Result<Vec<ProtonServer>> {
    let (st, json) = proton_api_request(
        "GET",
        "/vpn/v1/logicals?SecureCoreFilter=all",
        None,
        Some((uid, token)),
    )
    .await?;
    check_proton_code(st, &json, "/vpn/v1/logicals")?;

    let arr = json
        .get("LogicalServers")
        .and_then(JsonValue::as_array)
        .context("missing LogicalServers")?;

    let mut out = Vec::new();
    for item in arr {
        let status = item.get("Status").and_then(JsonValue::as_i64).unwrap_or(0);
        if status != 1 {
            continue;
        }
        let tier = item.get("Tier").and_then(JsonValue::as_i64).unwrap_or(0);
        if tier != 0 {
            continue;
        }
        let exit_country = item.get_str("ExitCountry").unwrap_or("").to_string();
        let Some(servers) = item.get("Servers").and_then(JsonValue::as_array) else {
            continue;
        };
        let Some(phys) = servers
            .iter()
            .find(|s| s.get("Status").and_then(JsonValue::as_i64).unwrap_or(0) == 1)
        else {
            continue;
        };
        let entry_ip = phys.get_str("EntryIP").unwrap_or("").to_string();
        let x25519_pubkey = phys.get_str("X25519PublicKey").unwrap_or("").to_string();
        if entry_ip.is_empty() || x25519_pubkey.is_empty() {
            continue;
        }
        let features = item.get("Features").and_then(JsonValue::as_i64).unwrap_or(0);
        out.push(ProtonServer {
            name: item.get_str("Name").unwrap_or("").to_string(),
            exit_country,
            tier,
            features,
            ipv6: (features & PROTON_FEATURE_IPV6) != 0,
            load: item.get("Load").and_then(JsonValue::as_i64).unwrap_or(100),
            score: match item.get("Score") {
                Some(JsonValue::Number(n)) => *n,
                _ => 9999.0,
            },
            domain: item.get_str("Domain").unwrap_or("").to_string(),
            entry_ip,
            entry_ipv6: String::new(),
            x25519_pubkey,
        });
    }

    // Sort v4+v6 (dual-stack) servers first, then v4-only; within each group, sort by Score ascending.
    out.sort_by(|a, b| {
        b.ipv6
            .cmp(&a.ipv6)
            .then_with(|| a.score.total_cmp(&b.score))
    });
    Ok(out)
}

async fn request_wg_certificate(uid: &str, token: &str) -> Result<(String, String, String, i64)> {
    let (pub_pem, wg_priv) = generate_wg_ed25519_x25519()?;
    let body = JsonValue::Object(vec![
        ("ClientPublicKey".into(), JsonValue::String(pub_pem.clone())),
        ("Mode".into(), JsonValue::String("persistent".into())),
        ("DeviceName".into(), JsonValue::String("warp-lite".into())),
        ("Duration".into(), JsonValue::String(PERSISTENT_CERT_DURATION.into())),
        (
            "Features".into(),
            JsonValue::Object(vec![
                ("NetShieldLevel".into(), JsonValue::Number(0.0)),
                ("RandomNAT".into(), JsonValue::Bool(false)),
                ("PortForwarding".into(), JsonValue::Bool(false)),
                ("SplitTCP".into(), JsonValue::Bool(true)),
            ]),
        ),
    ])
    .to_string_compact();

    let (st, json) =
        proton_api_request("POST", "/vpn/v1/certificate", Some(&body), Some((uid, token))).await?;
    check_proton_code(st, &json, "/vpn/v1/certificate")?;
    let serial = json.get_str("SerialNumber").unwrap_or("").to_string();
    let exp = json
        .get("ExpirationTime")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    Ok((wg_priv, pub_pem, serial, exp))
}

async fn refresh_proton_tokens(session: &mut ProtonSession) -> Result<()> {
    let body = JsonValue::Object(vec![
        ("ResponseType".into(), JsonValue::String("token".into())),
        ("GrantType".into(), JsonValue::String("refresh_token".into())),
        (
            "RefreshToken".into(),
            JsonValue::String(session.refresh_token.clone()),
        ),
        (
            "RedirectURI".into(),
            JsonValue::String("http://protonmail.ch".into()),
        ),
    ])
    .to_string_compact();
    let (st, json) = proton_api_request(
        "POST",
        "/auth/refresh",
        Some(&body),
        Some((&session.uid, &session.access_token)),
    )
    .await?;
    check_proton_code(st, &json, "/auth/refresh")?;
    if let Some(at) = json.get_str("AccessToken") {
        session.access_token = at.to_string();
    }
    if let Some(rt) = json.get_str("RefreshToken") {
        session.refresh_token = rt.to_string();
    }
    Ok(())
}

/// Fetches ALL online free servers across all countries, resolves both IPv4 (`A`) and IPv6 (`AAAA`)
/// via Cloudflare/Google DoH for every server, and saves the complete offline cache to `proton.json`.
pub async fn run_proton_sync() -> Result<()> {
    let mut session = ProtonSession::load(Path::new(PROTON_CONFIG_PATH))?;
    println!("[PROTON] Fetching all free servers (/vpn/v1/logicals) ...");
    let all_servers = match fetch_servers(&session.uid, &session.access_token).await {
        Ok(s) => s,
        Err(_) => {
            refresh_proton_tokens(&mut session).await?;
            fetch_servers(&session.uid, &session.access_token).await?
        }
    };
    session.servers = all_servers;

    let targets: Vec<(usize, String, bool)> = session
        .servers
        .iter()
        .enumerate()
        .map(|(idx, s)| (idx, s.domain.clone(), s.ipv6))
        .collect();

    if !targets.is_empty() {
        println!(
            "[PROTON] Resolving IPv4 (A) + IPv6 (AAAA) via Cloudflare/Google DoH for {} servers ...",
            targets.len()
        );
        let mut v4_ok = 0usize;
        let mut v6_ok = 0usize;
        for chunk in targets.chunks(16) {
            let mut set = tokio::task::JoinSet::new();
            for (idx, domain, need_v6) in chunk {
                let idx = *idx;
                let domain = domain.clone();
                let need_v6 = *need_v6;
                set.spawn(async move {
                    let (v4, v6) = resolve_domain_ips(&domain, need_v6).await;
                    (idx, v4, v6)
                });
            }
            while let Some(res) = set.join_next().await {
                if let Ok((idx, v4, v6)) = res {
                    if !v4.is_empty() {
                        session.servers[idx].entry_ip = v4;
                        v4_ok += 1;
                    }
                    if !v6.is_empty() {
                        session.servers[idx].entry_ipv6 = v6;
                        v6_ok += 1;
                    }
                }
            }
        }
        println!(
            "[PROTON] DoH resolved IPv4 for {}/{} servers and IPv6 for {} v4+v6 servers.",
            v4_ok,
            targets.len(),
            v6_ok
        );
    }

    if let Some(updated_active) = session
        .servers
        .iter()
        .find(|s| s.name == session.server_name)
        .cloned()
    {
        session.apply_server(&updated_active);
    } else if let Some(first) = pick_random_server(&session.servers, None, session.prefer_ipv6, None) {
        session.apply_server(&first);
    }

    session.save(Path::new(PROTON_CONFIG_PATH))?;

    let mut counts: std::collections::BTreeMap<String, (usize, usize)> =
        std::collections::BTreeMap::new();
    for s in &session.servers {
        let e = counts.entry(s.exit_country.to_ascii_uppercase()).or_default();
        e.0 += 1;
        if s.ipv6 && !s.entry_ipv6.is_empty() {
            e.1 += 1;
        }
    }
    let summary: Vec<String> = counts
        .iter()
        .map(|(cc, (tot, v6))| format!("{cc}:{tot}({v6} v6)"))
        .collect();
    println!(
        "[PROTON] Synced {} servers across {} countries to '{PROTON_CONFIG_PATH}': {}",
        session.servers.len(),
        counts.len(),
        summary.join(", ")
    );
    Ok(())
}

/// Randomly picks a server (from all countries or a given country) and/or sets persistent `-4`/`-6` priority (100% offline).
pub async fn run_proton_select(
    country: Option<&str>,
    prefer_ipv6_opt: Option<bool>,
) -> Result<()> {
    let mut session = ProtonSession::load(Path::new(PROTON_CONFIG_PATH))?;
    if let Some(pref) = prefer_ipv6_opt {
        session.prefer_ipv6 = pref;
    }
    if session.servers.is_empty() {
        if country.is_none() && prefer_ipv6_opt.is_some() {
            session.save(Path::new(PROTON_CONFIG_PATH))?;
            println!(
                "[PROTON] Saved IP preference: prefer_ipv6={} (run `warp-lite proton sync` to cache servers).",
                session.prefer_ipv6
            );
            return Ok(());
        }
        bail!("no cached servers in '{PROTON_CONFIG_PATH}'; run `warp-lite proton sync` first");
    }

    if let Some(cc) = country {
        let key = cc.trim().to_ascii_uppercase();
        if !session.servers.iter().any(|s| s.exit_country.eq_ignore_ascii_case(&key)) {
            bail!(
                "country '{}' is not in cached countries. Available countries: {}",
                key,
                available_countries_str(&session.servers)
            );
        }
    }

    let avoid = if !session.server_name.is_empty() {
        Some(session.server_name.as_str())
    } else {
        None
    };
    let chosen = pick_random_server(&session.servers, country, session.prefer_ipv6, avoid)
        .context("no matching Proton VPN server found in cache")?;
    let chosen_load = chosen.load;
    session.apply_server(&chosen);
    session.save(Path::new(PROTON_CONFIG_PATH))?;
    println!(
        "[PROTON] Selected {} [{}] (entry_ip={}, entry_ipv6={}, prefer_ipv6={}, domain={}, load={}%)",
        session.server_name,
        session.server_country,
        session.server_entry_ip,
        if session.server_entry_ipv6.is_empty() {
            "none"
        } else {
            &session.server_entry_ipv6
        },
        session.prefer_ipv6,
        session.server_domain,
        chosen_load
    );
    Ok(())
}

/// Revokes the active Proton WireGuard certificate and deletes `proton.json` and `proton_wg.conf`.
pub async fn run_proton_logout() -> Result<()> {
    let path = Path::new(PROTON_CONFIG_PATH);
    if path.exists() {
        if let Ok(mut session) = ProtonSession::load(path) {
            let body = if !session.cert_serial.is_empty() {
                Some(
                    JsonValue::Object(vec![(
                        "SerialNumber".into(),
                        JsonValue::String(session.cert_serial.clone()),
                    )])
                    .to_string_compact(),
                )
            } else if !session.cert_public_key_pem.is_empty() {
                Some(
                    JsonValue::Object(vec![(
                        "ClientPublicKey".into(),
                        JsonValue::String(session.cert_public_key_pem.clone()),
                    )])
                    .to_string_compact(),
                )
            } else {
                None
            };

            if let Some(ref b) = body {
                let res = proton_api_request(
                    "DELETE",
                    "/vpn/v1/certificate",
                    Some(b),
                    Some((&session.uid, &session.access_token)),
                )
                .await;
                let revoked = match res {
                    Ok((st, j)) => check_proton_code(st, &j, "DELETE /vpn/v1/certificate").is_ok(),
                    Err(_) => {
                        if refresh_proton_tokens(&mut session).await.is_ok() {
                            matches!(
                                proton_api_request(
                                    "DELETE",
                                    "/vpn/v1/certificate",
                                    Some(b),
                                    Some((&session.uid, &session.access_token)),
                                )
                                .await,
                                Ok((st, j)) if check_proton_code(st, &j, "DELETE /vpn/v1/certificate").is_ok()
                            )
                        } else {
                            false
                        }
                    }
                };
                if revoked {
                    println!("[PROTON] Revoked WireGuard certificate on Proton API.");
                } else {
                    eprintln!("[PROTON] Warning: could not revoke certificate remotely; deleting local session anyway.");
                }
            }
        }
        std::fs::remove_file(path)?;
        println!("[PROTON] Removed '{PROTON_CONFIG_PATH}'.");
    }
    let wg_conf = Path::new(PROTON_WG_CONF_PATH);
    if wg_conf.exists() {
        std::fs::remove_file(wg_conf)?;
        println!("[PROTON] Removed '{PROTON_WG_CONF_PATH}'.");
    }
    Ok(())
}

/// Loads a `WireGuardProfile` from `proton.json`, using cached country server when available and enforcing IPv4/IPv6.
pub async fn load_or_refresh_wg_profile(
    country: Option<&str>,
    mtu: u16,
    allow_v4_fallback: bool,
    prefer_ipv6_override: Option<bool>,
    force_v4_endpoint: bool,
) -> Result<WireGuardProfile> {
    let mut session = ProtonSession::load(Path::new(PROTON_CONFIG_PATH))?;
    if !force_v4_endpoint {
        if let Some(pref) = prefer_ipv6_override {
            session.prefer_ipv6 = pref;
        }
    }
    let prefer_ipv6 = if force_v4_endpoint {
        prefer_ipv6_override.unwrap_or(session.prefer_ipv6)
    } else {
        session.prefer_ipv6
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let need_cert = session.cert_expires_at > 0 && now + 300 >= session.cert_expires_at;
    let mut updated = false;

    let need_v6_reswitch =
        force_v4_endpoint && prefer_ipv6_override == Some(true) && !session.server_ipv6;
    let need_v4_reswitch =
        force_v4_endpoint && prefer_ipv6_override == Some(false) && session.server_ipv6;
    if country.is_some() || session.server_entry_ip.is_empty() || need_v6_reswitch || need_v4_reswitch {
        if session.servers.is_empty() {
            bail!("no cached servers in '{PROTON_CONFIG_PATH}'; run `warp-lite proton sync` first");
        }
        let avoid = if country.is_some() && !session.server_name.is_empty() {
            Some(session.server_name.as_str())
        } else {
            None
        };
        let mut chosen = pick_random_server(&session.servers, country, prefer_ipv6, avoid).ok_or_else(|| {
            let key = country.unwrap_or("").trim().to_ascii_uppercase();
            crate::anyhow!(
                "country '{}' is not available. Available countries: {}",
                key,
                available_countries_str(&session.servers)
            )
        })?;
        if force_v4_endpoint && prefer_ipv6_override == Some(false) && chosen.ipv6 {
            let v4_only: Vec<ProtonServer> = session
                .servers
                .iter()
                .filter(|s| {
                    !s.ipv6
                        && country
                            .map(|cc| s.exit_country.eq_ignore_ascii_case(cc.trim()))
                            .unwrap_or(true)
                })
                .cloned()
                .collect();
            if !v4_only.is_empty() {
                let idx = crate::util::rand_range_usize(0, v4_only.len() - 1);
                chosen = v4_only[idx].clone();
            }
        }
        if chosen.name != session.server_name || session.server_entry_ip.is_empty() {
            println!(
                "[PROTON] Selected {} ({}, ipv6={})",
                chosen.name, chosen.exit_country, chosen.ipv6
            );
            session.apply_server(&chosen);
            updated = true;
        }
    }

    if need_cert {
        let (priv_k, pub_pem, serial, exp) =
            match request_wg_certificate(&session.uid, &session.access_token).await {
                Ok(res) => res,
                Err(_) => {
                    refresh_proton_tokens(&mut session).await?;
                    request_wg_certificate(&session.uid, &session.access_token).await?
                }
            };
        session.wg_private_key = priv_k;
        session.cert_public_key_pem = pub_pem;
        session.cert_serial = serial;
        session.cert_expires_at = exp;
        updated = true;
    }

    if !force_v4_endpoint && prefer_ipv6 && session.server_ipv6 && session.server_entry_ipv6.is_empty() {
        let aaaa = resolve_domain_aaaa(&session.server_domain).await;
        if !aaaa.is_empty() {
            session.server_entry_ipv6 = aaaa.clone();
            if let Some(s) = session
                .servers
                .iter_mut()
                .find(|s| s.name == session.server_name)
            {
                s.entry_ipv6 = aaaa;
            }
            updated = true;
        }
    }

    if updated {
        session.save(Path::new(PROTON_CONFIG_PATH))?;
    }

    let ep_ip: IpAddr = if !force_v4_endpoint && prefer_ipv6 {
        if !session.server_entry_ipv6.is_empty() {
            session
                .server_entry_ipv6
                .parse()
                .with_context(|| format!("invalid Proton entry_ipv6 '{}'", session.server_entry_ipv6))?
        } else if allow_v4_fallback {
            println!(
                "[PROTON] Note: '{}' ({}) has IPv4 endpoint {} only; using IPv4 inside H2.",
                session.server_name, session.server_country, session.server_entry_ip
            );
            session
                .server_entry_ip
                .parse()
                .with_context(|| format!("invalid Proton entry_ip '{}'", session.server_entry_ip))?
        } else {
            bail!(
                "Proton server '{}' ({}) has IPv4 endpoint {} only (no AAAA/IPv6); omit -6 for direct `--proton`, or use `-6` with chained `--h2 -6 --proton ...` so H2 runs on IPv6",
                session.server_name,
                session.server_country,
                session.server_entry_ip
            );
        }
    } else {
        session
            .server_entry_ip
            .parse()
            .with_context(|| format!("invalid Proton entry_ip '{}'", session.server_entry_ip))?
    };
    let endpoint = SocketAddr::new(ep_ip, session.server_port);

    let priv_bytes = crate::util::b64_decode(&session.wg_private_key)?;
    let pub_bytes = crate::util::b64_decode(&session.server_pubkey)?;
    if priv_bytes.len() != 32 || pub_bytes.len() != 32 {
        bail!("invalid Proton WireGuard key length in proton.json");
    }
    let mut private_key = [0u8; 32];
    private_key.copy_from_slice(&priv_bytes);
    let mut peer_public_key = [0u8; 32];
    peer_public_key.copy_from_slice(&pub_bytes);

    Ok(WireGuardProfile {
        private_key,
        peer_public_key,
        preshared_key: None,
        endpoint,
        ipv4: Some(PROTON_WG_CLIENT_V4.to_string()),
        ipv6: if session.server_ipv6 && !(force_v4_endpoint && prefer_ipv6_override == Some(false)) {
            Some(PROTON_WG_CLIENT_V6.to_string())
        } else {
            None
        },
        mtu,
        keepalive_secs: 25,
        transport: WireGuardTransport::Standard,
        turn: None,
    })
}

/// Refreshes if needed and writes `proton_wg.conf` for chained modes.
pub async fn ensure_wg_conf_file(
    country: Option<&str>,
    mtu: u16,
    allow_v4_fallback: bool,
    prefer_ipv6_override: Option<bool>,
    force_v4_endpoint: bool,
) -> Result<std::path::PathBuf> {
    let profile = load_or_refresh_wg_profile(
        country,
        mtu,
        allow_v4_fallback,
        prefer_ipv6_override,
        force_v4_endpoint,
    )
    .await?;
    let conf_path = std::path::PathBuf::from(PROTON_WG_CONF_PATH);
    let priv_b64 = crate::util::b64_encode(&profile.private_key);
    let pub_b64 = crate::util::b64_encode(&profile.peer_public_key);
    let (addr_line, dns_line, allowed_line) = if let Some(ref v6) = profile.ipv6 {
        (
            format!("{PROTON_WG_CLIENT_V4}, {v6}"),
            "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111",
            "0.0.0.0/0, ::/0",
        )
    } else {
        (
            PROTON_WG_CLIENT_V4.to_string(),
            "1.1.1.1, 1.0.0.1",
            "0.0.0.0/0",
        )
    };
    let content = format!(
        "[Interface]\nPrivateKey = {priv_b64}\nAddress = {addr_line}\nDNS = {dns_line}\nMTU = {}\n\n[Peer]\nPublicKey = {pub_b64}\nEndpoint = {}\nAllowedIPs = {allowed_line}\n",
        profile.mtu, profile.endpoint
    );
    std::fs::write(&conf_path, content)
        .with_context(|| format!("failed to write '{}'", conf_path.display()))?;
    Ok(conf_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_to_x25519_produces_valid_clamped_32_byte_key() {
        let (pem, priv_b64) = generate_wg_ed25519_x25519().unwrap();
        assert!(pem.contains("BEGIN PUBLIC KEY"));
        let raw = crate::util::b64_decode(&priv_b64).unwrap();
        assert_eq!(raw.len(), 32);
        assert_eq!(raw[0] & 0x07, 0);
        assert_eq!(raw[31] & 0x80, 0);
        assert_eq!(raw[31] & 0x40, 0x40);
    }

    #[test]
    fn decodes_http_chunked_body_cleanly() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).unwrap(), b"hello world");
    }

    #[test]
    fn available_countries_list_dedups_and_sorts() {
        let mk = |name: &str, cc: &str, score: f64| ProtonServer {
            name: name.into(),
            exit_country: cc.into(),
            tier: 0,
            features: PROTON_FEATURE_IPV6,
            ipv6: true,
            load: 20,
            score,
            domain: format!("{name}.protonvpn.net"),
            entry_ip: "1.2.3.4".into(),
            entry_ipv6: String::new(),
            x25519_pubkey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        let list = vec![
            mk("NL#1", "NL", 1.5),
            mk("NL#2", "nl", 2.5),
            mk("US#1", "US", 0.9),
        ];
        assert_eq!(available_countries_list(&list), vec!["NL", "US"]);
        assert_eq!(available_countries_str(&list), "NL, US");
    }

    #[test]
    fn parses_cloudflare_and_google_doh_aaaa_json() {
        let cf = JsonValue::parse(
            r#"{"Status":0,"Answer":[{"name":"node-nl-05.protonvpn.net","type":1,"TTL":300,"data":"89.39.107.113"},{"name":"node-nl-05.protonvpn.net","type":28,"TTL":300,"data":"2a00:7c80:0:3ad::10"}]}"#,
        )
        .unwrap();
        assert_eq!(parse_doh_record_json(&cf, 1).as_deref(), Some("89.39.107.113"));
        assert_eq!(
            parse_doh_record_json(&cf, 28).as_deref(),
            Some("2a00:7c80:0:3ad::10")
        );

        let gg = JsonValue::parse(
            r#"{"Status":0,"Answer":[{"name":"node-nl-74.protonvpn.net.","type":28,"TTL":300,"data":"2a02:6ea0:c041:2243::10"}]}"#,
        )
        .unwrap();
        assert_eq!(
            parse_doh_record_json(&gg, 28).as_deref(),
            Some("2a02:6ea0:c041:2243::10")
        );

        let nx = JsonValue::parse(r#"{"Status":3}"#).unwrap();
        assert_eq!(parse_doh_record_json(&nx, 28), None);
    }
}
