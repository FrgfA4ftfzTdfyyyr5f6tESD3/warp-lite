use crate::error::{Context, Result};

use crate::config::Config;

/// Holds in-memory mTLS credentials and the pinned endpoint SPKI public key.
#[allow(dead_code)]
pub struct TlsMaterial {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub endpoint_pub_key_spki_der: Vec<u8>,
}

/// Prepares in-memory ECDSA certificate/key material and the pinned SPKI public key for mTLS.
pub fn prepare_tls_material(config: &Config) -> Result<TlsMaterial> {
    let raw_key_der = config.decode_private_key_der()?;
    let pkey = boring::pkey::PKey::private_key_from_der(&raw_key_der)
        .or_else(|_| {
            boring::ec::EcKey::private_key_from_der(&raw_key_der)
                .and_then(boring::pkey::PKey::from_ec_key)
        })
        .context("failed to parse ECDSA private key as PKCS#8 or SEC1")?;
    let key_der = pkey
        .private_key_to_der_pkcs8()
        .context("failed to encode private key to PKCS#8 DER")?;
    let key_pem = pkey
        .private_key_to_pem_pkcs8()
        .context("failed to encode private key to PKCS#8 PEM")?;
    let cert = generate_self_signed_cert(&pkey)?;
    let cert_der = cert.to_der()?;
    let cert_pem = cert.to_pem()?;

    Ok(TlsMaterial {
        cert_der,
        key_der,
        cert_pem,
        key_pem,
        endpoint_pub_key_spki_der: config.decode_endpoint_pub_key_der()?,
    })
}

/// Builds a short-lived self-signed client certificate directly using BoringSSL.
fn generate_self_signed_cert(
    pkey: &boring::pkey::PKey<boring::pkey::Private>,
) -> Result<boring::x509::X509> {
    let mut builder = boring::x509::X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_pubkey(pkey)?;
    let not_before = boring::asn1::Asn1Time::days_from_now(0)?;
    let not_after = boring::asn1::Asn1Time::days_from_now(1)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.sign(pkey, boring::hash::MessageDigest::sha256())?;
    Ok(builder.build())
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
    boring::x509::X509::from_der(peer_cert_der)
        .and_then(|cert| cert.public_key())
        .and_then(|pkey| pkey.public_key_to_der())
        .map(|spki| spki == expected_spki_der)
        .unwrap_or_else(|_| {
            eprintln!("failed to parse peer certificate for key pinning");
            false
        })
}
