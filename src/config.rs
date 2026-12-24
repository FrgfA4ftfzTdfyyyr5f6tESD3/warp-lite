use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use crate::register::AccountData;

/// Holds WireGuard profile credentials and endpoints for dual-protocol support.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub public_key: String,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_pub_key: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
}

/// Holds Cloudflare WARP client configuration loaded from JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub private_key: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_pub_key: String,
    pub license: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
    #[serde(default)]
    pub exclude_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WireGuardConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_migration: Option<Box<Config>>,
}

impl Config {
    /// Loads and deserializes the WARP client configuration from a JSON file.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let data = fs::read_to_string(path_ref)
            .with_context(|| format!("failed to read config from {}", path_ref.display()))?;
        serde_json::from_str(&data).context("failed to parse config JSON")
    }

    /// Serializes and saves the configuration to a JSON file, creating parent directories if needed.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path_ref = path.as_ref();
        let json = serde_json::to_string_pretty(self)?;
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path_ref, json)
            .with_context(|| format!("failed to write config to {}", path_ref.display()))
    }

    /// Builds a clean `Config` from Cloudflare enrollment data, stripping trailing `:0` ports.
    pub fn from_account_data(account: &AccountData, token: &str, priv_key_der: &[u8]) -> Result<Self> {
        let (ep_v4, ep_v6, endpoint_pub_key) = extract_peer_endpoints(account)?;

        Ok(Self {
            private_key: STANDARD.encode(priv_key_der),
            endpoint: None,
            sni: None,
            endpoint_v4: ep_v4,
            endpoint_v6: ep_v6,
            endpoint_pub_key,
            license: account.account.license.clone().unwrap_or_default(),
            id: account.id.clone(),
            access_token: token.to_string(),
            ipv4: account.config.interface.addresses.v4.clone(),
            ipv6: account.config.interface.addresses.v6.clone(),
            exclude_ips: Vec::new(),
            wireguard: None,
            quic_migration: None,
        })
    }

    /// Decodes the Base64-encoded EC private key into DER bytes.
    pub fn decode_private_key_der(&self) -> Result<Vec<u8>> {
        STANDARD
            .decode(self.private_key.trim())
            .context("failed to decode private key from base64")
    }

    /// Parses the PEM-encoded endpoint public key and returns its DER payload.
    pub fn decode_endpoint_pub_key_der(&self) -> Result<Vec<u8>> {
        let parsed = pem::parse(self.endpoint_pub_key.trim())
            .context("failed to parse endpoint public key PEM")?;
        Ok(parsed.into_contents())
    }
}

impl WireGuardConfig {
    /// Builds a `WireGuardConfig` from a WireGuard device registration response.
    pub fn from_account_data(
        account: &AccountData,
        private_key: String,
        public_key: String,
    ) -> Result<Self> {
        let (endpoint_v4, endpoint_v6, endpoint_pub_key) = extract_peer_endpoints(account)?;
        Ok(Self {
            private_key,
            public_key,
            endpoint_v4,
            endpoint_v6,
            endpoint_pub_key,
            id: account.id.clone(),
            access_token: account.token.clone(),
            ipv4: account.config.interface.addresses.v4.clone(),
            ipv6: account.config.interface.addresses.v6.clone(),
        })
    }
}

/// Extracts IPv4, IPv6, and public key fields from the first peer in an account response.
fn extract_peer_endpoints(account: &AccountData) -> Result<(String, String, String)> {
    let peer = account
        .config
        .peers
        .first()
        .context("Cloudflare response did not include any peers")?;

    Ok((
        strip_socket_port(&peer.endpoint.v4),
        strip_socket_port(&peer.endpoint.v6),
        peer.public_key.clone(),
    ))
}

/// Strips the port suffix from a socket address string, falling back to bracket/port trimming.
fn strip_socket_port(raw: &str) -> String {
    let s = raw.trim();
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    s.trim_start_matches('[')
        .trim_end_matches("]:0")
        .trim_end_matches(":0")
        .trim_end_matches(']')
        .to_string()
}
