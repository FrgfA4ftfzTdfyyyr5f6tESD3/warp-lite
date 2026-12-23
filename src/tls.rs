use anyhow::{Context, Result};
use p256::SecretKey;
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rcgen::{CertificateParams, KeyPair};
use std::io::Write;
use std::time::Duration;
use tempfile::NamedTempFile;

use crate::config::Config;

const CERT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Holds temporary PEM files for `tokio-quiche` mTLS and the pinned endpoint key.
#[allow(dead_code)]
pub struct TlsMaterial {
    pub cert_pem_file: NamedTempFile,
    pub key_pem_file: NamedTempFile,
    pub endpoint_pub_key_spki_der: Vec<u8>,
}

/// Prepares ephemeral PEM files and the pinned SPKI public key required for mTLS.
pub fn prepare_tls_material(config: &Config) -> Result<TlsMaterial> {
    let key_der = config.decode_private_key_der()?;
    let signing_key = parse_ecdsa_signing_key(&key_der)?;
    let key_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .context("failed to encode private key to PKCS#8 PEM")?;
    let cert_pem = generate_self_signed_cert_pem(key_pem.as_ref())?;

    Ok(TlsMaterial {
        cert_pem_file: write_temp_pem_file(cert_pem.as_bytes(), "certificate")?,
        key_pem_file: write_temp_pem_file(key_pem.as_bytes(), "private key")?,
        endpoint_pub_key_spki_der: config.decode_endpoint_pub_key_der()?,
    })
}

/// Parses a DER-encoded ECDSA private key from either PKCS#8 or SEC1 format.
fn parse_ecdsa_signing_key(key_der: &[u8]) -> Result<SigningKey> {
    SigningKey::from_pkcs8_der(key_der).or_else(|_| {
        let secret = SecretKey::from_sec1_der(key_der)
            .context("failed to parse ECDSA private key as PKCS#8 or SEC1")?;
        Ok(SigningKey::from(secret))
    })
}

/// Builds a short-lived self-signed client certificate from the configured private key.
fn generate_self_signed_cert_pem(key_pem: &str) -> Result<String> {
    let key_pair = KeyPair::from_pem(key_pem).context("failed to load key pair into rcgen")?;
    let mut params =
        CertificateParams::new(Vec::new()).context("failed to create certificate params")?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + CERT_TTL;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to generate self-signed certificate")?;
    Ok(cert.pem())
}

/// Writes PEM-encoded material to a temporary file that lives with `TlsMaterial`.
fn write_temp_pem_file(pem_bytes: &[u8], label: &str) -> Result<NamedTempFile> {
    let mut temp_file = NamedTempFile::new()
        .with_context(|| format!("failed to create temporary {label} PEM file"))?;
    temp_file.write_all(pem_bytes)?;
    temp_file.flush()?;
    Ok(temp_file)
}

/// Logs the negotiated TLS cipher suite and key exchange group (marking post-quantum hybrids).
pub fn log_negotiated_tls(proto: &str, ssl: &boring::ssl::SslRef) {
    let cipher = ssl
        .current_cipher()
        .map(|c| c.name())
        .unwrap_or("unknown");
    let group = ssl.curve_name().unwrap_or("unknown");
    let is_pq = group.contains("MLKEM") || group.contains("Kyber") || group.contains("KYBER");
    let tag = if is_pq {
        "post-quantum hybrid"
    } else {
        "classical"
    };
    println!("[{proto}] TLS handshake: cipher={cipher}, group={group} ({tag})");
}

/// Verifies that a peer's DER certificate carries the expected SPKI public key.
#[allow(dead_code)]
pub fn verify_endpoint_key(peer_cert_der: &[u8], expected_spki_der: &[u8]) -> bool {
    x509_parser::parse_x509_certificate(peer_cert_der)
        .map(|(_, cert)| cert.tbs_certificate.subject_pki.raw == expected_spki_der)
        .unwrap_or_else(|_| {
            eprintln!("failed to parse peer certificate for key pinning");
            false
        })
}
