use anyhow::{bail, Context, Result};
use base64::Engine;
use p256::ecdsa::SigningKey;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

const API_URL: &str = "https://api.cloudflareclient.com";
const API_VERSION: &str = "v0a4471";
const DEFAULT_USER_AGENT: &str = "WARP for Android";
const CF_CLIENT_VERSION: &str = "a-6.35-4471";

#[derive(Serialize)]
struct Registration {
    key: String,
    install_id: String,
    fcm_token: String,
    tos: String,
    model: String,
    serial_number: String,
    os_version: String,
    key_type: String,
    tunnel_type: String,
    locale: String,
}

#[derive(Serialize)]
struct DeviceUpdate {
    key: String,
    key_type: String,
    tunnel_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AccountData {
    pub id: String,
    #[serde(default)]
    pub token: String,
    pub account: Account,
    pub config: WarpConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Account {
    #[allow(dead_code)]
    pub id: String,
    pub license: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WarpConfig {
    pub peers: Vec<Peer>,
    pub interface: Interface,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Peer {
    pub public_key: String,
    pub endpoint: Endpoint,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Endpoint {
    pub v4: String,
    pub v6: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Interface {
    pub addresses: Addresses,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Addresses {
    pub v4: String,
    pub v6: String,
}

#[derive(Debug, Deserialize)]
pub struct ApiError {
    pub errors: Vec<ErrorInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ErrorInfo {
    #[allow(dead_code)]
    pub code: i64,
    pub message: String,
}

/// Registers a new WARP device account with Cloudflare's client API for MASQUE enrollment.
pub async fn register(model: &str, locale: &str, jwt: Option<&str>) -> Result<AccountData> {
    register_device(model, locale, &random_wg_pubkey(), jwt).await
}

/// Registers an independent WireGuard WARP device account and returns its account data and X25519 keypair.
pub async fn register_wireguard(
    model: &str,
    locale: &str,
    jwt: Option<&str>,
) -> Result<(AccountData, String, String)> {
    let (priv_b64, pub_b64) = generate_wg_keypair();
    let account = register_device(model, locale, &pub_b64, jwt).await?;
    Ok((account, priv_b64, pub_b64))
}

/// Generates an X25519 keypair and returns Base64-encoded private and public key strings.
pub fn generate_wg_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(rand::thread_rng());
    let public = PublicKey::from(&secret);
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(secret.to_bytes());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(public.as_bytes());
    (priv_b64, pub_b64)
}

/// Sends a device registration request to Cloudflare with the supplied Curve25519 public key.
async fn register_device(
    model: &str,
    locale: &str,
    wg_pubkey_b64: &str,
    jwt: Option<&str>,
) -> Result<AccountData> {
    let client = build_http_client()?;
    let reg = Registration {
        key: wg_pubkey_b64.to_string(),
        install_id: String::new(),
        fcm_token: String::new(),
        tos: cf_time_string(),
        model: model.to_string(),
        serial_number: random_android_serial(),
        os_version: String::new(),
        key_type: "curve25519".to_string(),
        tunnel_type: "wireguard".to_string(),
        locale: locale.to_string(),
    };

    let url = format!("{API_URL}/{API_VERSION}/reg");
    let mut req = client.post(&url).json(&reg);
    if let Some(jwt) = jwt {
        req = req.header("CF-Access-Jwt-Assertion", jwt);
    }

    let resp = req.send().await.context("registration request failed")?;
    parse_account_response(resp, "registration").await
}

/// Generates a P-256 ECDSA keypair and returns PKCS#8 private DER and SPKI public DER bytes.
pub fn generate_ec_keypair() -> Result<(Vec<u8>, Vec<u8>)> {
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let priv_key_der = signing_key
        .to_pkcs8_der()
        .context("failed to encode private key to DER")?;
    let pub_key_spki = signing_key
        .verifying_key()
        .to_public_key_der()
        .context("failed to encode public key to DER")?;

    Ok((
        priv_key_der.as_bytes().to_vec(),
        pub_key_spki.as_bytes().to_vec(),
    ))
}

/// Enrolls a P-256 public key on an existing WARP account for MASQUE tunneling.
pub async fn enroll_key(
    account: &AccountData,
    pub_key_der: &[u8],
    device_name: Option<&str>,
) -> Result<AccountData> {
    let client = build_http_client()?;
    let update = DeviceUpdate {
        key: base64::engine::general_purpose::STANDARD.encode(pub_key_der),
        key_type: "secp256r1".to_string(),
        tunnel_type: "masque".to_string(),
        name: device_name.map(String::from),
    };

    let url = format!("{API_URL}/{API_VERSION}/reg/{}", account.id);
    let resp = client
        .patch(&url)
        .header("Authorization", format!("Bearer {}", account.token))
        .json(&update)
        .send()
        .await
        .context("enrollment request failed")?;

    parse_account_response(resp, "enrollment").await
}

/// Builds an HTTP client preconfigured with Cloudflare WARP API headers.
fn build_http_client() -> Result<reqwest::Client> {
    let mut headers = HeaderMap::new();
    headers.insert("User-Agent", HeaderValue::from_static(DEFAULT_USER_AGENT));
    headers.insert(
        "CF-Client-Version",
        HeaderValue::from_static(CF_CLIENT_VERSION),
    );
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    headers.insert("Connection", HeaderValue::from_static("Keep-Alive"));

    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .context("failed to build HTTP client")
}

/// Parses a WARP API response into `AccountData` or formats any returned API error.
async fn parse_account_response(resp: reqwest::Response, action: &str) -> Result<AccountData> {
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if let Ok(api_err) = serde_json::from_str::<ApiError>(&body) {
            let msgs: Vec<_> = api_err.errors.iter().map(|e| e.message.as_str()).collect();
            bail!("{action} failed: {status} - {}", msgs.join("; "));
        }
        bail!("{action} failed: {status} - {body}");
    }

    resp.json::<AccountData>()
        .await
        .with_context(|| format!("failed to parse {action} response"))
}

/// Generates a random Base64-encoded 32-byte WireGuard placeholder public key.
fn random_wg_pubkey() -> String {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Generates a random 8-byte hex-encoded Android serial number.
fn random_android_serial() -> String {
    let mut serial = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut serial);
    hex::encode(serial)
}

/// Formats the current UTC timestamp in the ISO-8601 format expected by Cloudflare.
fn cf_time_string() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f+00:00")
        .to_string()
}
