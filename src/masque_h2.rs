use anyhow::{Context, Result, anyhow};
use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod, SslRef, SslVerifyMode, SslVersion};
use boring::x509::X509;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::client;
use http::{Method, Request, StatusCode};
use std::net::SocketAddr;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::datagram;

const CAPSULE_DATAGRAM: u64 = 0x00;
const OFFICIAL_WARP_SNIS: [&str; 4] = [
    "consumer-masque.cloudflareclient.com",
    "consumer-masque-proxy.cloudflareclient.com",
    "zt-masque.cloudflareclient.com",
    "zt-masque-proxy.cloudflareclient.com",
];

/// Holds the active HTTP/2 MASQUE tunnel streams and background connection driver task.
pub struct H2Tunnel {
    pub send_stream: h2::SendStream<Bytes>,
    pub recv_stream: h2::RecvStream,
    conn_task: JoinHandle<()>,
}

impl H2Tunnel {
    /// Force-aborts the background HTTP/2 TCP/TLS connection driver.
    #[allow(dead_code)]
    pub fn close(self) {
        self.conn_task.abort();
    }
}

/// Connects to Cloudflare MASQUE over TCP/BoringSSL and HTTP/2 (`CONNECT-IP`).
#[allow(clippy::too_many_arguments)]
pub async fn connect_h2(
    endpoint: SocketAddr,
    sni: &str,
    connect_uri: &str,
    client_cert_der: &[u8],
    client_key_der: &[u8],
    expected_spki_der: &[u8],
    insecure: bool,
    pq_enabled: bool,
) -> Result<H2Tunnel> {
    let use_h2_alpn = !OFFICIAL_WARP_SNIS.contains(&sni);
    let connector = build_tls_connector(client_cert_der, client_key_der, pq_enabled, use_h2_alpn)?;
    let mut ssl_cfg = connector.configure().context("configure BoringSSL")?;
    ssl_cfg.set_verify_hostname(false);

    let tcp = TcpStream::connect(endpoint)
        .await
        .with_context(|| format!("TCP connect to {}", endpoint))?;
    let _ = tcp.set_nodelay(true);

    let tls_stream = tokio_boring::connect(ssl_cfg, sni, tcp)
        .await
        .map_err(|e| anyhow!("BoringSSL handshake for H2 failed: {}", e))?;

    if !insecure {
        verify_endpoint_spki(tls_stream.ssl(), expected_spki_der)?;
    }
    crate::tls::log_negotiated_tls("H2", tls_stream.ssl());

    let (send_req, conn) = client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .max_frame_size(65_536)
        .handshake(tls_stream)
        .await
        .context("HTTP/2 handshake failed")?;

    let conn_task = tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("[H2] Connection driver closed: {}", e);
        }
    });

    let mut send_req = send_req.ready().await.context("H2 send_req ready")?;
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(connect_uri)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", if pq_enabled { "true" } else { "false" })
        .body(())
        .context("build H2 CONNECT request")?;

    let (resp_fut, send_stream) = send_req
        .send_request(req, false)
        .context("send H2 CONNECT request")?;

    let resp = resp_fut.await.context("await H2 CONNECT response")?;
    if resp.status() != StatusCode::OK {
        conn_task.abort();
        return Err(anyhow!("H2 CONNECT rejected with status {}", resp.status()));
    }

    println!("[H2] CONNECT-IP established on {} (SNI: {})", endpoint, sni);

    Ok(H2Tunnel {
        send_stream,
        recv_stream: resp.into_body(),
        conn_task,
    })
}

/// Builds a BoringSSL client connector configured with mTLS credentials, TLS 1.2+, and conditional `h2` ALPN.
fn build_tls_connector(
    client_cert_der: &[u8],
    client_key_der: &[u8],
    pq_enabled: bool,
    use_h2_alpn: bool,
) -> Result<SslConnector> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).context("create BoringSSL client connector")?;

    let cert = X509::from_der(client_cert_der).context("parse client cert DER")?;
    let pkey =
        PKey::private_key_from_der(client_key_der).context("parse client private key DER")?;
    builder
        .set_certificate(&cert)
        .context("set mTLS client cert")?;
    builder
        .set_private_key(&pkey)
        .context("set mTLS private key")?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .context("set min TLS 1.2")?;
    if !pq_enabled {
        builder
            .set_curves_list("X25519:P-256:P-384:P-521")
            .context("set non-PQ TLS curves")?;
    }
    if use_h2_alpn {
        builder.set_alpn_protos(b"\x02h2").context("set h2 ALPN")?;
    }
    builder.set_grease_enabled(false);
    builder.set_verify(SslVerifyMode::NONE);

    Ok(builder.build())
}

/// Verifies that the peer certificate's SPKI DER bytes match the pinned endpoint public key.
fn verify_endpoint_spki(ssl: &SslRef, expected_spki_der: &[u8]) -> Result<()> {
    let peer_cert = ssl
        .peer_certificate()
        .ok_or_else(|| anyhow!("endpoint sent no certificate"))?;
    let peer_spki = peer_cert
        .public_key()
        .context("extract peer public key")?
        .public_key_to_der()
        .context("encode peer public key to SPKI DER")?;
    if peer_spki.as_slice() != expected_spki_der {
        return Err(anyhow!(
            "remote endpoint has a different public key than what we trust in config.json"
        ));
    }
    Ok(())
}

/// Adapts an `H2Tunnel` to the `mpsc` channels used by `bridge::run_tunnel_bridge`.
pub async fn run_h2_io(
    tunnel: H2Tunnel,
    mut rx_from_bridge: mpsc::Receiver<Vec<u8>>,
    tx_to_bridge: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut send_stream = tunnel.send_stream;
    let mut recv_stream = tunnel.recv_stream;
    let conn_task = tunnel.conn_task;

    let tx_task = tokio::spawn(async move {
        let mut batch = BytesMut::with_capacity(32 * 1024);
        while let Some(dgram) = rx_from_bridge.recv().await {
            batch.clear();
            append_capsule_from_dgram(&mut batch, &dgram);

            while batch.len() < 32 * 1024 {
                match rx_from_bridge.try_recv() {
                    Ok(next) => append_capsule_from_dgram(&mut batch, &next),
                    Err(_) => break,
                }
            }

            let mut data = batch.split().freeze();
            while !data.is_empty() {
                send_stream.reserve_capacity(data.len());
                let granted = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                    Some(Ok(n)) if n > 0 => n,
                    _ => return,
                };
                let chunk = data.split_to(data.len().min(granted));
                if send_stream.send_data(chunk, false).is_err() {
                    return;
                }
            }
        }
    });

    let rx_task = tokio::spawn(async move {
        let mut decoder = CapsuleDecoder::default();
        let mut flow_control = recv_stream.flow_control().clone();
        while let Some(res) = recv_stream.data().await {
            let chunk = match res {
                Ok(chunk) => chunk,
                Err(err) => {
                    eprintln!("[H2] Receive stream error: {err}");
                    break;
                }
            };
            let len = chunk.len();
            decoder.push(&chunk);
            let _ = flow_control.release_capacity(len);

            while let Some(ip_pkt) = decoder.next_datagram() {
                if tx_to_bridge
                    .send(datagram::wrap_context_only(&ip_pkt))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });

    tokio::select! {
        _ = tx_task => {},
        _ = rx_task => {},
    }

    conn_task.abort();
    Ok(())
}

/// Strips the bridge context-ID prefix and appends an RFC 9297 DATAGRAM capsule to `buf`.
fn append_capsule_from_dgram(buf: &mut BytesMut, dgram: &[u8]) {
    let ip_pkt = datagram::unwrap_context_only(dgram).unwrap_or(dgram);
    put_varint(buf, CAPSULE_DATAGRAM);
    put_varint(buf, ip_pkt.len() as u64);
    buf.put_slice(ip_pkt);
}

/// Incremental decoder for RFC 9297 Capsules arriving over an HTTP/2 DATA stream.
#[derive(Default)]
pub struct CapsuleDecoder {
    buf: BytesMut,
}

impl CapsuleDecoder {
    /// Appends newly received HTTP/2 DATA bytes to the internal capsule buffer.
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Returns the next `DATAGRAM` capsule payload (IP packet), skipping unknown capsule types.
    pub fn next_datagram(&mut self) -> Option<Bytes> {
        loop {
            let (cap_type, off1) = peek_varint(&self.buf)?;
            let (cap_len, off2) = peek_varint(&self.buf[off1..])?;
            let header_len = off1 + off2;
            let payload_len = usize::try_from(cap_len).ok()?;
            let total_len = header_len.checked_add(payload_len)?;
            if self.buf.len() < total_len {
                return None;
            }
            self.buf.advance(header_len);
            let payload = self.buf.split_to(payload_len).freeze();
            if cap_type == CAPSULE_DATAGRAM {
                return Some(payload);
            }
        }
    }
}

/// Encodes a `u64` value as an RFC 9000 variable-length integer into `buf`.
fn put_varint(buf: &mut BytesMut, val: u64) {
    if val < 64 {
        buf.put_u8(val as u8);
    } else if val < 16384 {
        buf.put_u16(0x4000 | (val as u16));
    } else if val < 1_073_741_824 {
        buf.put_u32(0x8000_0000 | (val as u32));
    } else {
        buf.put_u64(0xC000_0000_0000_0000 | val);
    }
}

/// Peeks an RFC 9000 variable-length integer from `buf`, returning its value and byte length.
fn peek_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}
