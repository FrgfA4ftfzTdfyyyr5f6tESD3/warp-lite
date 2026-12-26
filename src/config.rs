use crate::error::{Context, Result};
use crate::json::JsonValue;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use crate::register::AccountData;

/// Holds WireGuard profile credentials and endpoints for dual-protocol support.
#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub public_key: String,
    pub endpoint: Option<String>,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_ports: Vec<u16>,
    pub endpoint_pub_key: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
}

impl WireGuardConfig {
    fn from_json(v: &JsonValue) -> Result<Self> {
        let req = |k: &str| {
            v.get_str(k)
                .map(str::to_string)
                .with_context(|| format!("missing or non-string `{k}` in wireguard config"))
        };
        let opt = |k: &str| match v.get(k) {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => None,
        };
        Ok(Self {
            private_key: req("private_key")?,
            public_key: req("public_key")?,
            endpoint: opt("endpoint"),
            endpoint_v4: req("endpoint_v4")?,
            endpoint_v6: req("endpoint_v6")?,
            endpoint_ports: parse_ports_array(v.get("endpoint_ports")),
            endpoint_pub_key: req("endpoint_pub_key")?,
            id: req("id")?,
            access_token: req("access_token")?,
            ipv4: req("ipv4")?,
            ipv6: req("ipv6")?,
        })
    }

    fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("private_key".into(), JsonValue::String(self.private_key.clone())),
            ("public_key".into(), JsonValue::String(self.public_key.clone())),
        ];
        if let Some(ref ep) = self.endpoint {
            fields.push(("endpoint".into(), JsonValue::String(ep.clone())));
        }
        fields.extend([
            ("endpoint_v4".into(), JsonValue::String(self.endpoint_v4.clone())),
            ("endpoint_v6".into(), JsonValue::String(self.endpoint_v6.clone())),
        ]);
        if !self.endpoint_ports.is_empty() {
            fields.push((
                "endpoint_ports".into(),
                JsonValue::Array(
                    self.endpoint_ports
                        .iter()
                        .map(|p| JsonValue::Number(f64::from(*p)))
                        .collect(),
                ),
            ));
        }
        fields.extend([
            (
                "endpoint_pub_key".into(),
                JsonValue::String(self.endpoint_pub_key.clone()),
            ),
            ("id".into(), JsonValue::String(self.id.clone())),
            ("access_token".into(), JsonValue::String(self.access_token.clone())),
            ("ipv4".into(), JsonValue::String(self.ipv4.clone())),
            ("ipv6".into(), JsonValue::String(self.ipv6.clone())),
        ]);
        JsonValue::Object(fields)
    }
}

/// Holds Cloudflare WARP client configuration loaded from JSON.
#[derive(Debug, Clone)]
pub struct Config {
    pub private_key: String,
    pub endpoint: Option<String>,
    pub sni: Option<String>,
    pub nat64_prefix: Option<String>,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_ports: Vec<u16>,
    pub endpoint_pub_key: String,
    pub license: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
    pub exclude_ips: Vec<String>,
    pub wireguard: Option<WireGuardConfig>,
    pub quic_migration: Option<Box<Config>>,
}

impl Config {
    fn from_json(v: &JsonValue) -> Result<Self> {
        let req = |k: &str| {
            v.get_str(k)
                .map(str::to_string)
                .with_context(|| format!("missing or non-string `{k}` in config JSON"))
        };
        let opt = |k: &str| match v.get(k) {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            _ => None,
        };
        let exclude_ips = match v.get("exclude_ips").and_then(JsonValue::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect(),
            None => Vec::new(),
        };
        let wireguard = match v.get("wireguard") {
            None | Some(JsonValue::Null) => None,
            Some(obj) => Some(WireGuardConfig::from_json(obj)?),
        };
        let quic_migration = match v.get("quic_migration") {
            None | Some(JsonValue::Null) => None,
            Some(obj) => Some(Box::new(Self::from_json(obj)?)),
        };
        Ok(Self {
            private_key: req("private_key")?,
            endpoint: opt("endpoint"),
            sni: opt("sni"),
            nat64_prefix: opt("nat64_prefix"),
            endpoint_v4: req("endpoint_v4")?,
            endpoint_v6: req("endpoint_v6")?,
            endpoint_ports: parse_ports_array(v.get("endpoint_ports")),
            endpoint_pub_key: req("endpoint_pub_key")?,
            license: req("license")?,
            id: req("id")?,
            access_token: req("access_token")?,
            ipv4: req("ipv4")?,
            ipv6: req("ipv6")?,
            exclude_ips,
            wireguard,
            quic_migration,
        })
    }

    fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("private_key".into(), JsonValue::String(self.private_key.clone())),
            (
                "endpoint".into(),
                match &self.endpoint {
                    Some(ep) => JsonValue::String(ep.clone()),
                    None => JsonValue::Null,
                },
            ),
        ];
        if let Some(sni) = &self.sni {
            fields.push(("sni".into(), JsonValue::String(sni.clone())));
        }
        if let Some(nat64_prefix) = &self.nat64_prefix {
            fields.push(("nat64_prefix".into(), JsonValue::String(nat64_prefix.clone())));
        }
        fields.extend([
            ("endpoint_v4".into(), JsonValue::String(self.endpoint_v4.clone())),
            ("endpoint_v6".into(), JsonValue::String(self.endpoint_v6.clone())),
        ]);
        if !self.endpoint_ports.is_empty() {
            fields.push((
                "endpoint_ports".into(),
                JsonValue::Array(
                    self.endpoint_ports
                        .iter()
                        .map(|p| JsonValue::Number(f64::from(*p)))
                        .collect(),
                ),
            ));
        }
        fields.extend([
            (
                "endpoint_pub_key".into(),
                JsonValue::String(self.endpoint_pub_key.clone()),
            ),
            ("license".into(), JsonValue::String(self.license.clone())),
            ("id".into(), JsonValue::String(self.id.clone())),
            ("access_token".into(), JsonValue::String(self.access_token.clone())),
            ("ipv4".into(), JsonValue::String(self.ipv4.clone())),
            ("ipv6".into(), JsonValue::String(self.ipv6.clone())),
            (
                "exclude_ips".into(),
                JsonValue::Array(
                    self.exclude_ips
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            ),
        ]);
        if let Some(wg) = &self.wireguard {
            fields.push(("wireguard".into(), wg.to_json()));
        }
        if let Some(qm) = &self.quic_migration {
            fields.push(("quic_migration".into(), qm.to_json()));
        }
        JsonValue::Object(fields)
    }

    /// Loads and deserializes the WARP client configuration from a JSON file.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let data = fs::read_to_string(path_ref)
            .with_context(|| format!("failed to read config from {}", path_ref.display()))?;
        let val = JsonValue::parse(&data).context("failed to parse config JSON")?;
        Self::from_json(&val)
    }

    /// Serializes and saves the configuration to a JSON file, creating parent directories if needed.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path_ref = path.as_ref();
        let json = self.to_json().to_string_pretty();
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
        let (ep_v4, ep_v6, endpoint_ports, endpoint_pub_key) = extract_peer_endpoints(account)?;

        Ok(Self {
            private_key: crate::util::b64_encode(priv_key_der),
            endpoint: None,
            sni: None,
            nat64_prefix: None,
            endpoint_v4: ep_v4,
            endpoint_v6: ep_v6,
            endpoint_ports,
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

    /// Refreshes endpoints, peer public key, tunnel IPs, and license from a `GET /v0/reg/{id}` response.
    pub fn update_from_account_data(&mut self, account: &AccountData) -> Result<()> {
        let (ep_v4, ep_v6, endpoint_ports, endpoint_pub_key) = extract_peer_endpoints(account)?;
        self.endpoint_v4 = ep_v4;
        self.endpoint_v6 = ep_v6;
        if !endpoint_ports.is_empty() {
            self.endpoint_ports = endpoint_ports;
        }
        self.endpoint_pub_key = endpoint_pub_key;
        if let Some(ref lic) = account.account.license {
            self.license = lic.clone();
        }
        self.ipv4 = account.config.interface.addresses.v4.clone();
        self.ipv6 = account.config.interface.addresses.v6.clone();
        Ok(())
    }

    /// Decodes the Base64-encoded EC private key into DER bytes.
    pub fn decode_private_key_der(&self) -> Result<Vec<u8>> {
        crate::util::b64_decode(self.private_key.trim())
            .context("failed to decode private key from base64")
    }

    /// Parses the PEM-encoded endpoint public key and returns its DER payload.
    pub fn decode_endpoint_pub_key_der(&self) -> Result<Vec<u8>> {
        parse_pem_der(self.endpoint_pub_key.trim())
            .context("failed to parse endpoint public key PEM")
    }
}

/// Parses the first PEM block (`-----BEGIN ...-----`) from text and returns its decoded DER bytes.
pub(crate) fn parse_pem_der(raw: &str) -> Result<Vec<u8>> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        crate::bail!("no PEM block found");
    }
    crate::util::b64_decode(&b64)
        .context("failed to decode base64 inside PEM block")
}

impl WireGuardConfig {
    /// Builds a `WireGuardConfig` from a WireGuard device registration response.
    pub fn from_account_data(
        account: &AccountData,
        private_key: String,
        public_key: String,
    ) -> Result<Self> {
        let (endpoint_v4, endpoint_v6, endpoint_ports, endpoint_pub_key) =
            extract_peer_endpoints(account)?;
        Ok(Self {
            private_key,
            public_key,
            endpoint: None,
            endpoint_v4,
            endpoint_v6,
            endpoint_ports,
            endpoint_pub_key,
            id: account.id.clone(),
            access_token: account.token.clone(),
            ipv4: account.config.interface.addresses.v4.clone(),
            ipv6: account.config.interface.addresses.v6.clone(),
        })
    }

    /// Refreshes endpoints, peer public key, and tunnel IPs from a `GET /v0/reg/{id}` response.
    pub fn update_from_account_data(&mut self, account: &AccountData) -> Result<()> {
        let (endpoint_v4, endpoint_v6, endpoint_ports, endpoint_pub_key) =
            extract_peer_endpoints(account)?;
        self.endpoint_v4 = endpoint_v4;
        self.endpoint_v6 = endpoint_v6;
        if !endpoint_ports.is_empty() {
            self.endpoint_ports = endpoint_ports;
        }
        self.endpoint_pub_key = endpoint_pub_key;
        self.ipv4 = account.config.interface.addresses.v4.clone();
        self.ipv6 = account.config.interface.addresses.v6.clone();
        Ok(())
    }
}

/// Extracts IPv4, IPv6, ports, and public key fields from the first peer in an account response.
fn extract_peer_endpoints(account: &AccountData) -> Result<(String, String, Vec<u16>, String)> {
    let peer = account
        .config
        .peers
        .first()
        .context("Cloudflare response did not include any peers")?;

    Ok((
        strip_socket_port(&peer.endpoint.v4),
        strip_socket_port(&peer.endpoint.v6),
        peer.endpoint.ports.clone(),
        peer.public_key.clone(),
    ))
}

fn parse_ports_array(val: Option<&JsonValue>) -> Vec<u16> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_i64)
                .filter_map(|n| u16::try_from(n).ok())
                .collect()
        })
        .unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_json_roundtrip_and_pem() {
        let mut cfg = Config {
            private_key: "AAAA".into(),
            endpoint: Some("162.159.198.2:443".into()),
            sni: Some("speed.cloudflare.com".into()),
            nat64_prefix: Some("2a01:4f9:c010:3f02:64::/96".into()),
            endpoint_v4: "162.159.192.1".into(),
            endpoint_v6: "2606:4700:d0::a29f:c001".into(),
            endpoint_ports: vec![443, 8443],
            endpoint_pub_key: "-----BEGIN PUBLIC KEY-----\nZm9v\n-----END PUBLIC KEY-----".into(),
            license: "lic".into(),
            id: "id-1".into(),
            access_token: "tok-1".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::2".into(),
            exclude_ips: vec!["10.0.0.0/8".into()],
            wireguard: Some(WireGuardConfig {
                private_key: "wgpriv".into(),
                public_key: "wgpub".into(),
                endpoint: None,
                endpoint_v4: "162.159.192.5:2408".into(),
                endpoint_v6: "[2606:4700:d0::a29f:c005]:2408".into(),
                endpoint_ports: vec![2408, 500],
                endpoint_pub_key: "eppub".into(),
                id: "wg-id".into(),
                access_token: "wg-tok".into(),
                ipv4: "172.16.0.2".into(),
                ipv6: "2606:4700:110::3".into(),
            }),
            quic_migration: None,
        };
        cfg.quic_migration = Some(Box::new(cfg.clone()));

        let text = cfg.to_json().to_string_pretty();
        let parsed = Config::from_json(&JsonValue::parse(&text).unwrap()).unwrap();
        assert_eq!(parsed.sni.as_deref(), Some("speed.cloudflare.com"));
        assert_eq!(
            parsed.nat64_prefix.as_deref(),
            Some("2a01:4f9:c010:3f02:64::/96")
        );
        assert_eq!(parsed.exclude_ips, vec!["10.0.0.0/8"]);
        assert_eq!(parsed.wireguard.as_ref().unwrap().id, "wg-id");
        assert_eq!(parsed.quic_migration.as_ref().unwrap().id, "id-1");
        assert_eq!(parsed.decode_endpoint_pub_key_der().unwrap(), b"foo");
        assert!(parse_pem_der("not a pem").is_err());
    }

    #[test]
    fn config_targeted_mutation_rejects_corrupt() {
        let valid = JsonValue::parse(
            r#"{
                "private_key": "AAAA",
                "endpoint_v4": "162.159.192.1",
                "endpoint_v6": "2606:4700:d0::a29f:c001",
                "endpoint_pub_key": "pub",
                "license": "lic",
                "id": "id-1",
                "access_token": "tok-1",
                "ipv4": "172.16.0.2",
                "ipv6": "2606:4700:110::2"
            }"#,
        )
        .unwrap();
        assert!(Config::from_json(&valid).is_ok());

        // Replace required string field with number -> must return Err
        let mut wrong_type = valid.clone();
        if let JsonValue::Object(ref mut fields) = wrong_type {
            fields[0].1 = JsonValue::Number(123.0);
        }
        assert!(Config::from_json(&wrong_type).is_err());

        // Drop a required field -> must return Err
        let mut missing_field = valid;
        if let JsonValue::Object(ref mut fields) = missing_field {
            fields.retain(|(k, _)| k != "endpoint_v4");
        }
        assert!(Config::from_json(&missing_field).is_err());
    }
}
