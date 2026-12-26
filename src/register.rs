use crate::error::{Context, Result};
use crate::json::JsonValue;
use crate::{anyhow, bail};
use boring::ssl::{SslConnector, SslMethod};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const API_HOST: &str = "api.cloudflareclient.com";
const API_FALLBACK_HOST: &str = "api.devices.cloudflare.com";
const API_FALLBACK_IPS_V4: &[&str] = &["162.159.137.105", "162.159.138.105"];
const API_FALLBACK_IPS_V6: &[&str] = &["2606:4700:7::a29f:8969", "2606:4700:7::a29f:8a69"];
const API_PORT: u16 = 443;
const API_VERSION: &str = "v0";
const DEFAULT_USER_AGENT: &str = "okhttp/3.12.1";
const CF_CLIENT_VERSION: &str = "linux-2026.9.3927.0";

static USE_FALLBACK_HOST: AtomicBool = AtomicBool::new(false);

/// Controls how `register.rs` connects to Cloudflare's control-plane API (`IPv4`, `IPv6`, or pinned IP).
#[derive(Debug, Clone, Default)]
pub struct ApiTarget {
    pub use_v6: bool,
    pub api_ip: Option<String>,
}

struct Registration {
    key: String,
    tos: String,
    device_type: String,
    model: String,
    locale: String,
    key_type: Option<String>,
    tunnel_type: Option<String>,
}

impl Registration {
    fn to_json_string(&self) -> String {
        let mut fields = vec![
            ("key".into(), JsonValue::String(self.key.clone())),
            ("tos".into(), JsonValue::String(self.tos.clone())),
            ("type".into(), JsonValue::String(self.device_type.clone())),
            ("model".into(), JsonValue::String(self.model.clone())),
            ("locale".into(), JsonValue::String(self.locale.clone())),
        ];
        if let Some(kt) = &self.key_type {
            fields.push(("key_type".into(), JsonValue::String(kt.clone())));
        }
        if let Some(tt) = &self.tunnel_type {
            fields.push(("tunnel_type".into(), JsonValue::String(tt.clone())));
        }
        JsonValue::Object(fields).to_string_compact()
    }
}

struct DeviceUpdate {
    key: String,
    key_type: Option<String>,
    tunnel_type: Option<String>,
    name: Option<String>,
}

impl DeviceUpdate {
    fn to_json_string(&self) -> String {
        let mut fields = vec![("key".into(), JsonValue::String(self.key.clone()))];
        if let Some(kt) = &self.key_type {
            fields.push(("key_type".into(), JsonValue::String(kt.clone())));
        }
        if let Some(tt) = &self.tunnel_type {
            fields.push(("tunnel_type".into(), JsonValue::String(tt.clone())));
        }
        if let Some(name) = &self.name {
            fields.push(("name".into(), JsonValue::String(name.clone())));
        }
        JsonValue::Object(fields).to_string_compact()
    }
}

#[derive(Debug, Clone)]
pub struct AccountData {
    pub id: String,
    pub token: String,
    pub account: Account,
    pub config: WarpConfig,
}

#[derive(Debug, Clone)]
pub struct Account {
    #[allow(dead_code)]
    pub id: String,
    pub license: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WarpConfig {
    pub peers: Vec<Peer>,
    pub interface: Interface,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub public_key: String,
    pub endpoint: Endpoint,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub v4: String,
    pub v6: String,
    #[allow(dead_code)]
    pub host: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct Interface {
    pub addresses: Addresses,
}

#[derive(Debug, Clone)]
pub struct Addresses {
    pub v4: String,
    pub v6: String,
}

#[derive(Debug)]
pub struct ApiError {
    pub errors: Vec<ErrorInfo>,
}

#[derive(Debug)]
pub struct ErrorInfo {
    #[allow(dead_code)]
    pub code: i64,
    pub message: String,
}

impl AccountData {
    fn from_json(raw: &JsonValue) -> Result<Self> {
        let v = raw.get("result").unwrap_or(raw);
        let req_str = |obj: &JsonValue, k: &str| {
            obj.get_str(k)
                .map(str::to_string)
                .with_context(|| format!("missing `{k}` in account JSON"))
        };
        let acc_obj = v.get("account").context("missing `account`")?;
        let cfg_obj = v.get("config").context("missing `config`")?;
        let peers_arr = cfg_obj
            .get("peers")
            .and_then(JsonValue::as_array)
            .context("missing `config.peers`")?;
        let mut peers = Vec::with_capacity(peers_arr.len());
        for p in peers_arr {
            let ep_obj = p.get("endpoint").context("missing `peer.endpoint`")?;
            let ports = ep_obj
                .get("ports")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_i64)
                        .filter_map(|n| u16::try_from(n).ok())
                        .collect()
                })
                .unwrap_or_default();
            peers.push(Peer {
                public_key: req_str(p, "public_key")?,
                endpoint: Endpoint {
                    v4: req_str(ep_obj, "v4")?,
                    v6: req_str(ep_obj, "v6")?,
                    host: ep_obj.get_str("host").unwrap_or("").to_string(),
                    ports,
                },
            });
        }
        let iface_obj = cfg_obj.get("interface").context("missing `config.interface`")?;
        let addr_obj = iface_obj
            .get("addresses")
            .context("missing `config.interface.addresses`")?;

        Ok(Self {
            id: req_str(v, "id")?,
            token: v.get_str("token").unwrap_or("").to_string(),
            account: Account {
                id: req_str(acc_obj, "id")?,
                license: acc_obj.get_str("license").map(str::to_string),
            },
            config: WarpConfig {
                peers,
                interface: Interface {
                    addresses: Addresses {
                        v4: req_str(addr_obj, "v4")?,
                        v6: req_str(addr_obj, "v6")?,
                    },
                },
            },
        })
    }
}

impl ApiError {
    fn from_json(v: &JsonValue) -> Option<Self> {
        let arr = v.get("errors")?.as_array()?;
        let mut errors = Vec::with_capacity(arr.len());
        for item in arr {
            errors.push(ErrorInfo {
                code: item.get("code").and_then(JsonValue::as_i64).unwrap_or(0),
                message: item.get_str("message")?.to_string(),
            });
        }
        Some(Self { errors })
    }
}

/// Registers a new MASQUE WARP device directly via `POST /v0/reg` in one step.
pub async fn register_masque(
    model: &str,
    locale: &str,
    pub_key_der: &[u8],
    jwt: Option<&str>,
    target: &ApiTarget,
) -> Result<AccountData> {
    let reg = Registration {
        key: crate::util::b64_encode(pub_key_der),
        tos: cf_time_string(),
        device_type: "Linux".to_string(),
        model: model.to_string(),
        locale: locale.to_string(),
        key_type: Some("secp256r1".to_string()),
        tunnel_type: Some("masque".to_string()),
    };
    post_registration(&reg, jwt, target).await
}

/// Registers an independent WireGuard WARP device account and returns its account data and X25519 keypair.
pub async fn register_wireguard(
    model: &str,
    locale: &str,
    jwt: Option<&str>,
    target: &ApiTarget,
) -> Result<(AccountData, String, String)> {
    let (priv_b64, pub_b64) = generate_wg_keypair();
    let reg = Registration {
        key: pub_b64.clone(),
        tos: cf_time_string(),
        device_type: "Linux".to_string(),
        model: model.to_string(),
        locale: locale.to_string(),
        key_type: None,
        tunnel_type: None,
    };
    let account = post_registration(&reg, jwt, target).await?;
    Ok((account, priv_b64, pub_b64))
}

async fn post_registration(
    reg: &Registration,
    jwt: Option<&str>,
    target: &ApiTarget,
) -> Result<AccountData> {
    let body = reg.to_json_string();
    let path = format!("/{API_VERSION}/reg");
    let mut extra = Vec::new();
    if let Some(jwt) = jwt {
        extra.push(("CF-Access-Jwt-Assertion", jwt));
    }

    let (status, resp_body) = send_cf_json_request("POST", &path, Some(&body), &extra, target)
        .await
        .context("registration request failed")?;
    parse_account_response(status, &resp_body, "registration")
}

/// Fetches the latest device configuration, endpoints, and policy via `GET /v0/reg/{id}`.
pub async fn get_device(id: &str, token: &str, target: &ApiTarget) -> Result<AccountData> {
    let path = format!("/{API_VERSION}/reg/{id}");
    let auth = format!("Bearer {token}");
    let (status, resp_body) =
        send_cf_json_request("GET", &path, None, &[("Authorization", &auth)], target)
            .await
            .context("config refresh request failed")?;
    parse_account_response(status, &resp_body, "refresh")
}

/// Rotates a MASQUE P-256 public key on an existing registration via `PATCH /v0/reg/{id}`.
pub async fn rotate_masque_key(
    id: &str,
    token: &str,
    pub_key_der: &[u8],
    target: &ApiTarget,
) -> Result<AccountData> {
    let update = DeviceUpdate {
        key: crate::util::b64_encode(pub_key_der),
        key_type: Some("secp256r1".to_string()),
        tunnel_type: Some("masque".to_string()),
        name: None,
    };
    patch_device(id, token, &update, target).await
}

/// Rotates a WireGuard X25519 public key on an existing registration via `PATCH /v0/reg/{id}`.
pub async fn rotate_wireguard_key(
    id: &str,
    token: &str,
    pub_key_b64: &str,
    target: &ApiTarget,
) -> Result<AccountData> {
    let update = DeviceUpdate {
        key: pub_key_b64.to_string(),
        key_type: None,
        tunnel_type: None,
        name: None,
    };
    patch_device(id, token, &update, target).await
}

async fn patch_device(
    id: &str,
    token: &str,
    update: &DeviceUpdate,
    target: &ApiTarget,
) -> Result<AccountData> {
    let body = update.to_json_string();
    let path = format!("/{API_VERSION}/reg/{id}");
    let auth = format!("Bearer {token}");
    let (status, resp_body) = send_cf_json_request(
        "PATCH",
        &path,
        Some(&body),
        &[("Authorization", &auth)],
        target,
    )
    .await
    .context("key rotation request failed")?;
    parse_account_response(status, &resp_body, "key rotation")
}

/// Deletes an existing WARP device registration via `DELETE /v0/reg/{id}`.
pub async fn delete_device(id: &str, token: &str, target: &ApiTarget) -> Result<()> {
    let path = format!("/{API_VERSION}/reg/{id}");
    let auth = format!("Bearer {token}");
    let (status, resp_body) =
        send_cf_json_request("DELETE", &path, None, &[("Authorization", &auth)], target)
            .await
            .context("delete device request failed")?;
    if !(200..300).contains(&status) {
        bail!("DELETE {path} failed: HTTP {status} - {resp_body}");
    }
    Ok(())
}

/// Generates an X25519 keypair and returns Base64-encoded private and public key strings.
pub fn generate_wg_keypair() -> (String, String) {
    let mut secret_bytes = [0u8; 32];
    crate::util::rand_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    let priv_b64 = crate::util::b64_encode(&secret.to_bytes());
    let pub_b64 = crate::util::b64_encode(public.as_bytes());
    (priv_b64, pub_b64)
}

/// Generates a P-256 ECDSA keypair and returns PKCS#8 private DER and SPKI public DER bytes.
pub fn generate_ec_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1)
        .context("failed to select P-256 curve")?;
    let ec_key = boring::ec::EcKey::generate(&group).context("failed to generate P-256 key")?;
    let pkey = boring::pkey::PKey::from_ec_key(ec_key).context("failed to wrap P-256 key")?;
    let priv_key_der = pkey
        .private_key_to_der_pkcs8()
        .context("failed to encode private key to PKCS#8 DER")?;
    let pub_key_spki = pkey
        .public_key_to_der()
        .context("failed to encode public key to SPKI DER")?;
    Ok((priv_key_der, pub_key_spki))
}

/// Resolves candidate socket addresses for the given API host, appending known fallback IPs when appropriate.
async fn resolve_api_candidates(host: &str, target: &ApiTarget) -> Result<Vec<SocketAddr>> {
    if let Some(ref ip_str) = target.api_ip {
        let ip: IpAddr = ip_str
            .parse()
            .with_context(|| format!("invalid --api-ip '{ip_str}'"))?;
        return Ok(vec![SocketAddr::new(ip, API_PORT)]);
    }

    let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, API_PORT)).await {
        Ok(iter) => iter.collect(),
        Err(err) if host == API_FALLBACK_HOST => {
            eprintln!("[API] DNS lookup for {host} failed ({err}); using documented IPs");
            Vec::new()
        }
        Err(err) => return Err(err.into()),
    };

    if host == API_FALLBACK_HOST {
        let static_ips = if target.use_v6 {
            API_FALLBACK_IPS_V6
        } else {
            API_FALLBACK_IPS_V4
        };
        for ip_s in static_ips {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                let sa = SocketAddr::new(ip, API_PORT);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
    }

    if target.use_v6 {
        addrs.retain(SocketAddr::is_ipv6);
        if addrs.is_empty() {
            bail!("no IPv6 AAAA record resolved for {host}");
        }
    } else if addrs.is_empty() {
        bail!("no DNS records resolved for {host}");
    }
    Ok(addrs)
}

/// Attempts a fast TLS connection to `host` over its resolved candidate addresses.
async fn connect_api_tls(
    host: &str,
    target: &ApiTarget,
    tcp_timeout: Duration,
    tls_timeout: Duration,
    max_tries: usize,
) -> Result<tokio_boring::SslStream<TcpStream>> {
    let candidates = resolve_api_candidates(host, target).await?;
    let mut last_err = None;
    let tries = max_tries.min(candidates.len().max(1));

    for attempt in 0..tries {
        let addr = candidates[attempt % candidates.len()];
        let tcp = match tokio::time::timeout(tcp_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                last_err = Some(anyhow!("TCP connect to {addr} failed: {e}"));
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            Err(_) => {
                last_err = Some(anyhow!("TCP connect to {addr} timed out"));
                continue;
            }
        };

        let mut connector = SslConnector::builder(SslMethod::tls())?;
        #[cfg(windows)]
        load_windows_root_certs(&mut connector);
        #[cfg(not(windows))]
        let _ = connector.set_default_verify_paths();
        let ssl_cfg = connector.build().configure()?;

        match tokio::time::timeout(tls_timeout, tokio_boring::connect(ssl_cfg, host, tcp)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => {
                last_err = Some(anyhow!("TLS handshake with {host} ({addr}) failed: {err}"));
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(_) => {
                last_err = Some(anyhow!("TLS handshake with {host} ({addr}) timed out"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("failed to connect to {host}:{API_PORT}")))
}

/// Sends a raw HTTP/1.1 JSON request over `BoringSSL` (`tokio-boring`) and returns `(status_code, body)`.
async fn send_cf_json_request(
    method: &str,
    path: &str,
    json_body: Option<&str>,
    extra_headers: &[(&str, &str)],
    target: &ApiTarget,
) -> Result<(u16, String)> {
    let (active_host, mut tls) = if USE_FALLBACK_HOST.load(Ordering::Relaxed) {
        (
            API_FALLBACK_HOST,
            connect_api_tls(
                API_FALLBACK_HOST,
                target,
                Duration::from_secs(3),
                Duration::from_secs(4),
                4,
            )
            .await?,
        )
    } else {
        match connect_api_tls(
            API_HOST,
            target,
            Duration::from_millis(2500),
            Duration::from_secs(3),
            2,
        )
        .await
        {
            Ok(stream) => (API_HOST, stream),
            Err(primary_err) => {
                eprintln!(
                    "[API] Primary {API_HOST} failed ({primary_err}); falling back to {API_FALLBACK_HOST} ..."
                );
                let stream = connect_api_tls(
                    API_FALLBACK_HOST,
                    target,
                    Duration::from_secs(3),
                    Duration::from_secs(4),
                    4,
                )
                .await
                .with_context(|| format!("fallback {API_FALLBACK_HOST} also failed (primary: {primary_err})"))?;
                USE_FALLBACK_HOST.store(true, Ordering::Relaxed);
                (API_FALLBACK_HOST, stream)
            }
        }
    };

    let body = json_body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {active_host}\r\n\
         User-Agent: {DEFAULT_USER_AGENT}\r\n\
         CF-Client-Version: {CF_CLIENT_VERSION}\r\n\
         Content-Type: application/json; charset=UTF-8\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n"
    );
    if json_body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    if json_body.is_some() {
        req.push_str(body);
    }

    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    tls.read_to_end(&mut raw).await?;

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response (missing header terminator)")?;
    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let body_bytes = &raw[split_pos + 4..];

    let status_line = head.lines().next().context("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("invalid HTTP status line: {status_line}"))?;

    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded_bytes = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };

    Ok((status, String::from_utf8_lossy(&decoded_bytes).into_owned()))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .context("invalid chunked header")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("invalid chunk size '{size_line}'"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            bail!("truncated HTTP chunk");
        }
        out.extend_from_slice(&input[..size]);
        input = input.get(size + 2..).unwrap_or(&[]);
    }
    Ok(out)
}

/// Parses a WARP API response into `AccountData` or formats any returned API error.
fn parse_account_response(status: u16, body: &str, action: &str) -> Result<AccountData> {
    if !(200..300).contains(&status) {
        if let Ok(val) = JsonValue::parse(body) {
            if let Some(api_err) = ApiError::from_json(&val) {
                let msgs: Vec<_> = api_err.errors.iter().map(|e| e.message.as_str()).collect();
                bail!("{action} failed: HTTP {status} - {}", msgs.join("; "));
            }
        }
        bail!("{action} failed: HTTP {status} - {body}");
    }

    let val = JsonValue::parse(body).with_context(|| format!("failed to parse {action} JSON"))?;
    AccountData::from_json(&val).with_context(|| format!("failed to parse {action} response"))
}

/// Formats the current UTC timestamp in the ISO-8601 format expected by Cloudflare.
fn cf_time_string() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();

    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Civil date from Unix epoch days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Loads trusted root CA certificates from the Windows `ROOT` store into BoringSSL.
#[cfg(windows)]
pub(crate) fn load_windows_root_certs(connector: &mut boring::ssl::SslConnectorBuilder) {
    use std::ffi::c_void;

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        _p_cert_info: *const c_void,
        _h_cert_store: *const c_void,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertOpenSystemStoreA(h_prov: usize, sz_subsystem_protocol: *const u8) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            h_cert_store: *mut c_void,
            p_prev_cert_context: *const CertContext,
        ) -> *const CertContext;
        fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
    }

    unsafe {
        let store = CertOpenSystemStoreA(0, b"ROOT\0".as_ptr());
        if store.is_null() {
            return;
        }
        let x509_store = connector.cert_store_mut();
        let mut ctx = CertEnumCertificatesInStore(store, std::ptr::null());
        while !ctx.is_null() {
            let der = std::slice::from_raw_parts(
                (*ctx).pb_cert_encoded,
                (*ctx).cb_cert_encoded as usize,
            );
            if let Ok(cert) = boring::x509::X509::from_der(der) {
                let _ = x509_store.add_cert(cert);
            }
            ctx = CertEnumCertificatesInStore(store, ctx);
        }
        CertCloseStore(store, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fallback_candidates_respect_ipv4_and_ipv6_pinning() {
        let v4 = resolve_api_candidates(
            API_FALLBACK_HOST,
            &ApiTarget {
                use_v6: false,
                api_ip: Some("162.159.137.105".to_string()),
            },
        )
        .await
        .unwrap();
        assert_eq!(v4, vec!["162.159.137.105:443".parse().unwrap()]);

        let v6 = resolve_api_candidates(
            API_FALLBACK_HOST,
            &ApiTarget {
                use_v6: true,
                api_ip: Some("2606:4700:7::a29f:8969".to_string()),
            },
        )
        .await
        .unwrap();
        assert_eq!(v6, vec!["[2606:4700:7::a29f:8969]:443".parse().unwrap()]);
    }
}
