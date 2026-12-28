use crate::error::{Context, Result};
use crate::{anyhow, bail};
use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod, SslRef, SslVerifyMode, SslVersion};
use boring::x509::X509;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_boring::SslStream;

use crate::datagram;

const CAPSULE_DATAGRAM: u64 = 0x00;
const OFFICIAL_WARP_SNIS: [&str; 4] = [
    "consumer-masque.cloudflareclient.com",
    "consumer-masque-proxy.cloudflareclient.com",
    "zt-masque.cloudflareclient.com",
    "zt-masque-proxy.cloudflareclient.com",
];

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_HDR_LEN: usize = 9;
const H2_TYPE_DATA: u8 = 0x00;
const H2_TYPE_HEADERS: u8 = 0x01;
const H2_TYPE_RST_STREAM: u8 = 0x03;
const H2_TYPE_SETTINGS: u8 = 0x04;
const H2_TYPE_PING: u8 = 0x06;
const H2_TYPE_GOAWAY: u8 = 0x07;
const H2_TYPE_WINDOW_UPDATE: u8 = 0x08;
const H2_FLAG_ACK: u8 = 0x01;
const H2_FLAG_END_STREAM: u8 = 0x01;
const H2_FLAG_END_HEADERS: u8 = 0x04;
const H2_FLAG_PADDED: u8 = 0x08;
const H2_FLAG_PRIORITY: u8 = 0x20;
const H2_DEFAULT_WINDOW: i64 = 65_535;
const H2_LOCAL_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
const H2_LOCAL_CONN_WINDOW: u32 = 8 * 1024 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 65_536;

/// Holds the active raw HTTP/2 MASQUE tunnel stream over `BoringSSL`.
pub struct H2Tunnel {
    tls_read: ReadHalf<SslStream<TcpStream>>,
    tls_write: WriteHalf<SslStream<TcpStream>>,
    peer_max_frame_size: usize,
    peer_conn_window: i64,
    peer_stream_window: i64,
}

impl H2Tunnel {
    /// Drops the underlying TLS/TCP halves to close the HTTP/2 tunnel.
    #[allow(dead_code)]
    pub fn close(self) {
        drop(self.tls_read);
        drop(self.tls_write);
    }
}

/// Connects to Cloudflare MASQUE over TCP/BoringSSL and raw HTTP/2 (`CONNECT-IP`),
/// retrying up to 3 times if an Anycast edge node rejects or returns non-H2 data.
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
    const MAX_ATTEMPTS: usize = 3;
    let mut last_err = None;
    for attempt in 1..=MAX_ATTEMPTS {
        match connect_h2_once(
            endpoint,
            sni,
            connect_uri,
            client_cert_der,
            client_key_der,
            expected_spki_der,
            insecure,
            pq_enabled,
        )
        .await
        {
            Ok(tunnel) => return Ok(tunnel),
            Err(err) => {
                if attempt < MAX_ATTEMPTS {
                    eprintln!(
                        "[H2] Attempt {attempt}/{MAX_ATTEMPTS} failed ({err:#}); retrying in 250ms ..."
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("H2 connect failed")))
}

#[allow(clippy::too_many_arguments)]
async fn connect_h2_once(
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
    let alpn = tls_stream.ssl().selected_alpn_protocol();
    let alpn_str = alpn
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .unwrap_or_else(|| "<none>".to_string());
    println!("[H2] Negotiated ALPN: {}", alpn_str);
    if use_h2_alpn && alpn != Some(b"h2") {
        bail!("ALPN '{alpn_str}' != 'h2' (non-H2 Anycast node)");
    }

    let (mut tls_read, mut tls_write) = tokio::io::split(tls_stream);

    // 1. Send HTTP/2 connection preface + client SETTINGS + connection WINDOW_UPDATE
    let mut init_buf = Vec::with_capacity(64);
    init_buf.extend_from_slice(H2_PREFACE);
    let settings_payload = [
        0x00, 0x04, // SETTINGS_INITIAL_WINDOW_SIZE
        (H2_LOCAL_STREAM_WINDOW >> 24) as u8,
        (H2_LOCAL_STREAM_WINDOW >> 16) as u8,
        (H2_LOCAL_STREAM_WINDOW >> 8) as u8,
        H2_LOCAL_STREAM_WINDOW as u8,
        0x00, 0x05, // SETTINGS_MAX_FRAME_SIZE
        (H2_MAX_FRAME_SIZE >> 24) as u8,
        (H2_MAX_FRAME_SIZE >> 16) as u8,
        (H2_MAX_FRAME_SIZE >> 8) as u8,
        H2_MAX_FRAME_SIZE as u8,
    ];
    append_h2_frame(&mut init_buf, H2_TYPE_SETTINGS, 0, 0, &settings_payload);
    let conn_inc = H2_LOCAL_CONN_WINDOW - (H2_DEFAULT_WINDOW as u32);
    append_h2_frame(
        &mut init_buf,
        H2_TYPE_WINDOW_UPDATE,
        0,
        0,
        &conn_inc.to_be_bytes(),
    );

    tls_write
        .write_all(&init_buf)
        .await
        .context("send HTTP/2 preface & SETTINGS")?;
    tls_write.flush().await?;

    let mut peer_max_frame_size = 16_384usize;
    let mut peer_conn_window = H2_DEFAULT_WINDOW;
    let mut peer_stream_window = H2_DEFAULT_WINDOW;

    // 2. Wait for server's initial SETTINGS frame and ACK it before opening stream 1
    loop {
        let (ftype, flags, stream_id, payload) = read_h2_frame(&mut tls_read)
            .await
            .context("await server HTTP/2 SETTINGS")?;
        match ftype {
            H2_TYPE_SETTINGS if (flags & H2_FLAG_ACK) == 0 => {
                for chunk in payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    match id {
                        0x04 => peer_stream_window = i64::from(val),
                        0x05 if val >= 16_384 => peer_max_frame_size = val as usize,
                        _ => {}
                    }
                }
                let mut ack = Vec::with_capacity(H2_FRAME_HDR_LEN);
                append_h2_frame(&mut ack, H2_TYPE_SETTINGS, H2_FLAG_ACK, 0, &[]);
                tls_write.write_all(&ack).await?;
                break;
            }
            H2_TYPE_WINDOW_UPDATE if payload.len() == 4 => {
                let inc = i64::from(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]) & 0x7FFF_FFFF);
                if stream_id == 0 {
                    peer_conn_window += inc;
                }
            }
            H2_TYPE_GOAWAY => {
                let err_code = if payload.len() >= 8 {
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                } else {
                    0
                };
                bail!("H2 GOAWAY received before CONNECT (error_code={err_code})");
            }
            _ => {}
        }
    }

    // 3. Send standard RFC 9113 CONNECT (:method + :authority only, no :scheme/:path) with cf-connect-proto
    let (_scheme, authority, _path) = parse_connect_uri(connect_uri);
    let mut hpack = Vec::with_capacity(128);
    encode_hpack_literal(&mut hpack, b":method", b"CONNECT");
    encode_hpack_literal(&mut hpack, b":authority", authority.as_bytes());
    encode_hpack_literal(&mut hpack, b"user-agent", b"");
    encode_hpack_literal(&mut hpack, b"cf-connect-proto", b"cf-connect-ip");
    encode_hpack_literal(
        &mut hpack,
        b"pq-enabled",
        if pq_enabled { b"true" } else { b"false" },
    );
    let mut req_frame = Vec::with_capacity(H2_FRAME_HDR_LEN + hpack.len());
    append_h2_frame(&mut req_frame, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS, 1, &hpack);

    tls_write
        .write_all(&req_frame)
        .await
        .context("send H2 CONNECT request")?;
    tls_write.flush().await?;

    // 4. Read frames until stream 1 HEADERS (:status) arrives

    loop {
        let (ftype, flags, stream_id, payload) = read_h2_frame(&mut tls_read)
            .await
            .context("await H2 CONNECT response")?;

        match ftype {
            H2_TYPE_SETTINGS => {
                if (flags & H2_FLAG_ACK) == 0 {
                    for chunk in payload.chunks_exact(6) {
                        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                        match id {
                            0x04 => peer_stream_window = i64::from(val),
                            0x05 if val >= 16_384 => peer_max_frame_size = val as usize,
                            _ => {}
                        }
                    }
                    let mut ack = Vec::with_capacity(H2_FRAME_HDR_LEN);
                    append_h2_frame(&mut ack, H2_TYPE_SETTINGS, H2_FLAG_ACK, 0, &[]);
                    tls_write.write_all(&ack).await?;
                }
            }
            H2_TYPE_PING => {
                if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 {
                    let mut ack = Vec::with_capacity(H2_FRAME_HDR_LEN + 8);
                    append_h2_frame(&mut ack, H2_TYPE_PING, H2_FLAG_ACK, 0, &payload);
                    tls_write.write_all(&ack).await?;
                }
            }
            H2_TYPE_WINDOW_UPDATE if payload.len() == 4 => {
                let inc = i64::from(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]) & 0x7FFF_FFFF);
                if stream_id == 0 {
                    peer_conn_window += inc;
                } else if stream_id == 1 {
                    peer_stream_window += inc;
                }
            }
            H2_TYPE_HEADERS if stream_id == 1 => {
                let status = parse_hpack_status(&payload, flags)
                    .context("failed to decode HTTP/2 response status")?;
                if status != 200 {
                    bail!("H2 CONNECT rejected with status {status}");
                }
                println!("[H2] CONNECT-IP established on {} (SNI: {})", endpoint, sni);
                return Ok(H2Tunnel {
                    tls_read,
                    tls_write,
                    peer_max_frame_size,
                    peer_conn_window,
                    peer_stream_window,
                });
            }
            H2_TYPE_RST_STREAM if stream_id == 1 => {
                let err_code = if payload.len() >= 4 {
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                } else {
                    0
                };
                bail!("H2 stream 1 reset by peer (error_code={err_code})");
            }
            H2_TYPE_GOAWAY => {
                let err_code = if payload.len() >= 8 {
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                } else {
                    0
                };
                bail!("H2 GOAWAY received during CONNECT (error_code={err_code})");
            }
            _ => {}
        }
    }
}

/// Adapts an `H2Tunnel` to the `mpsc` channels used by `bridge::run_tunnel_bridge`.
pub async fn run_h2_io(
    tunnel: H2Tunnel,
    mut rx_from_bridge: mpsc::Receiver<Vec<u8>>,
    tx_to_bridge: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut tls_read = tunnel.tls_read;
    let mut tls_write = tunnel.tls_write;

    let peer_max_frame = Arc::new(AtomicUsize::new(tunnel.peer_max_frame_size));
    let peer_conn_win = Arc::new(AtomicI64::new(tunnel.peer_conn_window));
    let peer_stream_win = Arc::new(AtomicI64::new(tunnel.peer_stream_window));
    let win_notify = Arc::new(Notify::new());
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(64);

    let tx_max_frame = Arc::clone(&peer_max_frame);
    let tx_conn_win = Arc::clone(&peer_conn_win);
    let tx_stream_win = Arc::clone(&peer_stream_win);
    let tx_win_notify = Arc::clone(&win_notify);

    let tx_task = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(32 * 1024);
        let mut frame_buf = Vec::with_capacity(32 * 1024 + H2_FRAME_HDR_LEN);

        loop {
            tokio::select! {
                biased;
                maybe_ctrl = ctrl_rx.recv() => {
                    let Some(ctrl_frame) = maybe_ctrl else { break; };
                    if tls_write.write_all(&ctrl_frame).await.is_err() {
                        break;
                    }
                    while let Ok(more) = ctrl_rx.try_recv() {
                        if tls_write.write_all(&more).await.is_err() {
                            return;
                        }
                    }
                    if tls_write.flush().await.is_err() {
                        break;
                    }
                }
                maybe_dgram = rx_from_bridge.recv() => {
                    let Some(dgram) = maybe_dgram else { break; };
                    batch.clear();
                    append_capsule_from_dgram(&mut batch, &dgram);
                    while batch.len() < 32 * 1024 {
                        match rx_from_bridge.try_recv() {
                            Ok(next) => append_capsule_from_dgram(&mut batch, &next),
                            Err(_) => break,
                        }
                    }

                    let mut offset = 0usize;
                    while offset < batch.len() {
                        let cw = tx_conn_win.load(Ordering::Acquire);
                        let sw = tx_stream_win.load(Ordering::Acquire);
                        let avail = cw.min(sw);
                        if avail <= 0 {
                            tokio::select! {
                                _ = tx_win_notify.notified() => continue,
                                maybe_ctrl = ctrl_rx.recv() => {
                                    let Some(ctrl_frame) = maybe_ctrl else { return; };
                                    if tls_write.write_all(&ctrl_frame).await.is_err() {
                                        return;
                                    }
                                    continue;
                                }
                            }
                        }

                        let max_f = tx_max_frame.load(Ordering::Relaxed);
                        let chunk_len = (batch.len() - offset).min(max_f).min(avail as usize);
                        tx_conn_win.fetch_sub(chunk_len as i64, Ordering::AcqRel);
                        tx_stream_win.fetch_sub(chunk_len as i64, Ordering::AcqRel);

                        frame_buf.clear();
                        append_h2_frame(
                            &mut frame_buf,
                            H2_TYPE_DATA,
                            0,
                            1,
                            &batch[offset..offset + chunk_len],
                        );
                        if tls_write.write_all(&frame_buf).await.is_err() {
                            return;
                        }
                        offset += chunk_len;
                    }
                    if tls_write.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    let rx_max_frame = Arc::clone(&peer_max_frame);
    let rx_conn_win = Arc::clone(&peer_conn_win);
    let rx_stream_win = Arc::clone(&peer_stream_win);
    let rx_win_notify = Arc::clone(&win_notify);

    let rx_task = tokio::spawn(async move {
        let mut decoder = CapsuleDecoder::default();
        let mut unacked_window: u32 = 0;
        let mut payload = Vec::with_capacity(65_536);

        loop {
            let (ftype, flags, stream_id) = match read_h2_frame_into(&mut tls_read, &mut payload).await {
                Ok(frame) => frame,
                Err(err) => {
                    eprintln!("[H2] Receive stream error: {err}");
                    break;
                }
            };

            match ftype {
                H2_TYPE_DATA if stream_id == 1 => {
                    let raw_len = payload.len() as u32;
                    let data = strip_h2_padding(&payload, flags);
                    decoder.push(data);

                    unacked_window = unacked_window.saturating_add(raw_len);
                    if unacked_window >= 256 * 1024 {
                        let mut wu = Vec::with_capacity((H2_FRAME_HDR_LEN + 4) * 2);
                        append_h2_frame(
                            &mut wu,
                            H2_TYPE_WINDOW_UPDATE,
                            0,
                            0,
                            &unacked_window.to_be_bytes(),
                        );
                        append_h2_frame(
                            &mut wu,
                            H2_TYPE_WINDOW_UPDATE,
                            0,
                            1,
                            &unacked_window.to_be_bytes(),
                        );
                        if ctrl_tx.try_send(wu).is_ok() {
                            unacked_window = 0;
                        }
                    }

                    while let Some(dgram) = decoder.next_datagram_with_context() {
                        if tx_to_bridge.send(dgram).await.is_err() {
                            return;
                        }
                    }

                    if (flags & H2_FLAG_END_STREAM) != 0 {
                        break;
                    }
                }
                H2_TYPE_SETTINGS if (flags & H2_FLAG_ACK) == 0 => {
                    for chunk in payload.chunks_exact(6) {
                        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                        if id == 0x05 && val >= 16_384 {
                            rx_max_frame.store(val as usize, Ordering::Relaxed);
                        }
                    }
                    let mut ack = Vec::with_capacity(H2_FRAME_HDR_LEN);
                    append_h2_frame(&mut ack, H2_TYPE_SETTINGS, H2_FLAG_ACK, 0, &[]);
                    let _ = ctrl_tx.send(ack).await;
                }
                H2_TYPE_PING if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 => {
                    let mut ack = Vec::with_capacity(H2_FRAME_HDR_LEN + 8);
                    append_h2_frame(&mut ack, H2_TYPE_PING, H2_FLAG_ACK, 0, &payload);
                    let _ = ctrl_tx.send(ack).await;
                }
                H2_TYPE_WINDOW_UPDATE if payload.len() == 4 => {
                    let inc = i64::from(u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]) & 0x7FFF_FFFF);
                    if stream_id == 0 {
                        rx_conn_win.fetch_add(inc, Ordering::AcqRel);
                        rx_win_notify.notify_one();
                    } else if stream_id == 1 {
                        rx_stream_win.fetch_add(inc, Ordering::AcqRel);
                        rx_win_notify.notify_one();
                    }
                }
                H2_TYPE_RST_STREAM if stream_id == 1 => {
                    eprintln!("[H2] Receive stream error: stream reset by peer");
                    break;
                }
                H2_TYPE_GOAWAY => {
                    eprintln!("[H2] Connection driver closed: GOAWAY received");
                    break;
                }
                _ => {}
            }
        }
    });

    let mut tx_task = tx_task;
    let mut rx_task = rx_task;
    tokio::select! {
        _ = &mut tx_task => rx_task.abort(),
        _ = &mut rx_task => tx_task.abort(),
    }

    Ok(())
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

fn parse_connect_uri(uri: &str) -> (&str, &str, &str) {
    let (scheme, rest) = uri.split_once("://").unwrap_or(("https", uri));
    match rest.find('/') {
        Some(idx) => (scheme, &rest[..idx], &rest[idx..]),
        None => (scheme, rest, "/"),
    }
}

fn append_h2_frame(buf: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    buf.push((len >> 16) as u8);
    buf.push((len >> 8) as u8);
    buf.push(len as u8);
    buf.push(ftype);
    buf.push(flags);
    buf.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    buf.extend_from_slice(payload);
}

async fn read_h2_frame(
    reader: &mut ReadHalf<SslStream<TcpStream>>,
) -> Result<(u8, u8, u32, Vec<u8>)> {
    let mut payload = Vec::new();
    let (ftype, flags, stream_id) = read_h2_frame_into(reader, &mut payload).await?;
    Ok((ftype, flags, stream_id, payload))
}

async fn read_h2_frame_into(
    reader: &mut ReadHalf<SslStream<TcpStream>>,
    payload: &mut Vec<u8>,
) -> Result<(u8, u8, u32)> {
    let mut hdr = [0u8; H2_FRAME_HDR_LEN];
    reader.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7FFF_FFFF;
    if len > 1_048_576 {
        let mut preview = Vec::with_capacity(128);
        preview.extend_from_slice(&hdr);
        let mut extra = [0u8; 119];
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            reader.read(&mut extra),
        )
        .await
        {
            preview.extend_from_slice(&extra[..n]);
        }
        let text = String::from_utf8_lossy(&preview)
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        let hex: String = preview.iter().map(|b| format!("{b:02x}")).collect();
        bail!("frame with invalid size ({len} bytes); preview text=\"{text}\", hex={hex}");
    }
    payload.resize(len, 0);
    if len > 0 {
        reader.read_exact(payload).await?;
    }
    Ok((ftype, flags, stream_id))
}

fn strip_h2_padding(payload: &[u8], flags: u8) -> &[u8] {
    if (flags & H2_FLAG_PADDED) != 0 && !payload.is_empty() {
        let pad_len = payload[0] as usize;
        if 1 + pad_len <= payload.len() {
            return &payload[1..payload.len() - pad_len];
        }
    }
    payload
}

fn encode_hpack_literal(buf: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    buf.push(0x00); // Literal Header Field without Indexing, new name
    encode_hpack_str(buf, name);
    encode_hpack_str(buf, value);
}

fn encode_hpack_str(buf: &mut Vec<u8>, s: &[u8]) {
    encode_hpack_int(buf, 0x00, 7, s.len());
    buf.extend_from_slice(s);
}

fn encode_hpack_int(buf: &mut Vec<u8>, prefix_bits: u8, prefix_len: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_len) - 1;
    if val < max_prefix {
        buf.push(prefix_bits | (val as u8));
    } else {
        buf.push(prefix_bits | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            buf.push(((val % 128) as u8) | 0x80);
            val /= 128;
        }
        buf.push(val as u8);
    }
}

fn parse_hpack_status(raw_payload: &[u8], flags: u8) -> Option<u16> {
    let mut data = strip_h2_padding(raw_payload, flags);
    if (flags & H2_FLAG_PRIORITY) != 0 && data.len() >= 5 {
        data = &data[5..];
    }
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            let (idx, used) = decode_hpack_int(&data[pos..], 7)?;
            pos += used;
            match idx {
                8 => return Some(200),
                9 => return Some(204),
                10 => return Some(206),
                11 => return Some(304),
                12 => return Some(400),
                13 => return Some(404),
                14 => return Some(500),
                _ => {}
            }
        } else if (b & 0x40) != 0 || (b & 0xF0) == 0 || (b & 0xF0) == 0x10 {
            let prefix_len = if (b & 0x40) != 0 { 6 } else { 4 };
            let (name_idx, used) = decode_hpack_int(&data[pos..], prefix_len)?;
            pos += used;
            let is_status = if name_idx == 0 {
                let (name, n_used) = decode_hpack_str(&data[pos..])?;
                pos += n_used;
                name == b":status"
            } else {
                (8..=14).contains(&name_idx)
            };
            let (val, v_used) = decode_hpack_str(&data[pos..])?;
            pos += v_used;
            if is_status {
                if let Ok(code) = std::str::from_utf8(val).ok()?.parse::<u16>() {
                    return Some(code);
                }
            }
        } else if (b & 0x20) != 0 {
            let (_, used) = decode_hpack_int(&data[pos..], 5)?;
            pos += used;
        } else {
            return None;
        }
    }
    None
}

fn decode_hpack_int(buf: &[u8], prefix_len: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let mask = ((1usize << prefix_len) - 1) as u8;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Some((val, 1));
    }
    let mut m = 0usize;
    let mut i = 1usize;
    loop {
        let b = *buf.get(i)?;
        i += 1;
        if m >= usize::BITS as usize {
            return None;
        }
        let shifted = usize::from(b & 0x7F).checked_shl(m as u32)?;
        val = val.checked_add(shifted)?;
        m += 7;
        if (b & 0x80) == 0 {
            return Some((val, i));
        }
    }
}

fn decode_hpack_str(buf: &[u8]) -> Option<(&[u8], usize)> {
    let first = *buf.first()?;
    let is_huffman = (first & 0x80) != 0;
    let (len, used) = decode_hpack_int(buf, 7)?;
    let end = used.checked_add(len)?;
    if buf.len() < end || is_huffman {
        return Some((&[], end.min(buf.len())));
    }
    Some((&buf[used..end], end))
}

/// Strips the bridge context-ID prefix and appends an RFC 9297 DATAGRAM capsule to `buf`.
fn append_capsule_from_dgram(buf: &mut Vec<u8>, dgram: &[u8]) {
    let ip_pkt = datagram::unwrap_context_only(dgram).unwrap_or(dgram);
    put_varint(buf, CAPSULE_DATAGRAM);
    put_varint(buf, ip_pkt.len() as u64);
    buf.extend_from_slice(ip_pkt);
}

/// Incremental decoder for RFC 9297 Capsules arriving over an HTTP/2 DATA stream.
#[derive(Default)]
pub struct CapsuleDecoder {
    buf: Vec<u8>,
    read_pos: usize,
}

impl CapsuleDecoder {
    /// Appends newly received HTTP/2 DATA bytes to the internal capsule buffer.
    pub fn push(&mut self, data: &[u8]) {
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    #[inline]
    fn compact_if_needed(&mut self) {
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 32 * 1024 && self.read_pos * 2 >= self.buf.len() {
            self.buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    fn next_datagram_slice(&mut self) -> Option<(usize, usize)> {
        loop {
            let unread = &self.buf[self.read_pos..];
            let (cap_type, off1) = peek_varint(unread)?;
            let (cap_len, off2) = peek_varint(&unread[off1..])?;
            let header_len = off1 + off2;
            let payload_len = usize::try_from(cap_len).ok()?;
            let total_len = header_len.checked_add(payload_len)?;
            if unread.len() < total_len {
                return None;
            }
            let start = self.read_pos + header_len;
            let end = self.read_pos + total_len;
            self.read_pos = end;
            if cap_type == CAPSULE_DATAGRAM {
                return Some((start, end));
            }
            self.compact_if_needed();
        }
    }

    /// Returns the next `DATAGRAM` capsule payload (IP packet), skipping unknown capsule types.
    #[cfg(test)]
    pub fn next_datagram(&mut self) -> Option<Vec<u8>> {
        let (start, end) = self.next_datagram_slice()?;
        let payload = self.buf[start..end].to_vec();
        self.compact_if_needed();
        Some(payload)
    }

    /// Returns the next `DATAGRAM` capsule payload prefixed with context-ID `0x00` in one allocation.
    pub fn next_datagram_with_context(&mut self) -> Option<Vec<u8>> {
        let (start, end) = self.next_datagram_slice()?;
        let mut out = Vec::with_capacity(1 + (end - start));
        out.push(0x00);
        out.extend_from_slice(&self.buf[start..end]);
        self.compact_if_needed();
        Some(out)
    }
}

/// Encodes a `u64` value as an RFC 9000 variable-length integer into `buf`.
fn put_varint(buf: &mut Vec<u8>, val: u64) {
    if val < 64 {
        buf.push(val as u8);
    } else if val < 16384 {
        buf.extend_from_slice(&(0x4000 | (val as u16)).to_be_bytes());
    } else if val < 1_073_741_824 {
        buf.extend_from_slice(&(0x8000_0000 | (val as u32)).to_be_bytes());
    } else {
        buf.extend_from_slice(&(0xC000_0000_0000_0000 | val).to_be_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;
    use boring::ssl::{SslAcceptor, select_next_proto};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn local_h2_server_alpn_retry_and_capsule_roundtrip() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let cert_der = cert.to_der().unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();
        let spki_der = pkey.public_key_to_der().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // Attempt 1: reject ALPN (return <none>) to test fast-fail + retry.
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut acc1 = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc1.set_certificate(&cert).unwrap();
            acc1.set_private_key(&pkey).unwrap();
            let _ = tokio_boring::accept(&acc1.build(), tcp1).await;

            // Attempt 2: negotiate "h2" ALPN and complete MASQUE CONNECT-IP + capsule echo.
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut acc2 = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc2.set_certificate(&cert).unwrap();
            acc2.set_private_key(&pkey).unwrap();
            acc2.set_alpn_select_callback(|_, client| {
                select_next_proto(b"\x02h2", client).ok_or(boring::ssl::AlpnError::NOACK)
            });
            let mut tls = tokio_boring::accept(&acc2.build(), tcp2).await.unwrap();

            let mut preface = [0u8; H2_PREFACE.len()];
            tls.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, H2_PREFACE);

            // Send server SETTINGS
            let mut srv_settings = Vec::new();
            append_h2_frame(&mut srv_settings, H2_TYPE_SETTINGS, 0, 0, &[]);
            tls.write_all(&srv_settings).await.unwrap();

            // Read until stream 1 HEADERS arrives
            let (mut tls_read, mut tls_write) = tokio::io::split(tls);
            loop {
                let (ftype, flags, sid, _payload) = read_h2_frame(&mut tls_read).await.unwrap();
                if ftype == H2_TYPE_HEADERS && sid == 1 {
                    assert_eq!(flags & H2_FLAG_END_STREAM, 0);
                    // Reply :status 200 (HPACK static index 8 = 0x88)
                    let mut resp = Vec::new();
                    append_h2_frame(&mut resp, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS, 1, &[0x88]);
                    tls_write.write_all(&resp).await.unwrap();
                    break;
                }
            }

            // Read DATA capsule from client and echo it back
            loop {
                let (ftype, _flags, sid, payload) = read_h2_frame(&mut tls_read).await.unwrap();
                if ftype == H2_TYPE_DATA && sid == 1 {
                    let mut echo = Vec::new();
                    append_h2_frame(&mut echo, H2_TYPE_DATA, 0, 1, &payload);
                    tls_write.write_all(&echo).await.unwrap();
                    break;
                }
            }
        });

        let tunnel = connect_h2(
            addr,
            "speed.cloudflare.com",
            "https://cloudflareaccess.com/",
            &cert_der,
            &key_der,
            &spki_der,
            false,
            true,
        )
        .await
        .unwrap();

        let (tx_in, rx_in) = mpsc::channel(8);
        let (tx_out, mut rx_out) = mpsc::channel(8);
        let io_task = tokio::spawn(async move {
            let _ = run_h2_io(tunnel, rx_in, tx_out).await;
        });

        let sample_ip = crate::datagram::wrap_context_only(b"\x45\x00\x00\x14test-payload");
        tx_in.send(sample_ip.clone()).await.unwrap();
        let echoed = tokio::time::timeout(std::time::Duration::from_secs(3), rx_out.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, sample_ip);

        drop(tx_in);
        let _ = server_task.await;
        io_task.abort();
    }

    #[tokio::test]
    async fn local_h2_burst_throughput_and_http11_preview_error() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let cert_der = cert.to_der().unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();
        let spki_der = pkey.public_key_to_der().unwrap();

        // 1. Verify HTTP/1.1 400 Bad Request produces preview text error
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let cert1 = cert.clone();
        let pkey1 = pkey.clone();
        tokio::spawn(async move {
            let (tcp, _) = bad_listener.accept().await.unwrap();
            let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc.set_certificate(&cert1).unwrap();
            acc.set_private_key(&pkey1).unwrap();
            acc.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x02h2", client).ok_or(boring::ssl::AlpnError::NOACK)
            });
            let mut tls = tokio_boring::accept(&acc.build(), tcp).await.unwrap();
            let mut preface = [0u8; H2_PREFACE.len()];
            let _ = tls.read_exact(&mut preface).await;
            let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nServer: test\r\n\r\n").await;
        });
        let err = connect_h2_once(
            bad_addr,
            "speed.cloudflare.com",
            "https://cloudflareaccess.com/",
            &cert_der,
            &key_der,
            &spki_der,
            false,
            true,
        )
        .await
        .err()
        .unwrap();
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP/1.1 400 Bad Request"), "got: {msg}");

        // 2. Verify 200-packet burst (~200 KB) roundtrip through run_h2_io
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = ok_listener.accept().await.unwrap();
            let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc.set_certificate(&cert).unwrap();
            acc.set_private_key(&pkey).unwrap();
            acc.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x02h2", client).ok_or(boring::ssl::AlpnError::NOACK)
            });
            let mut tls = tokio_boring::accept(&acc.build(), tcp).await.unwrap();
            let mut preface = [0u8; H2_PREFACE.len()];
            tls.read_exact(&mut preface).await.unwrap();
            let mut srv_settings = Vec::new();
            append_h2_frame(&mut srv_settings, H2_TYPE_SETTINGS, 0, 0, &[]);
            tls.write_all(&srv_settings).await.unwrap();
            let (mut tls_read, mut tls_write) = tokio::io::split(tls);
            loop {
                let (ftype, _, sid, _) = read_h2_frame(&mut tls_read).await.unwrap();
                if ftype == H2_TYPE_HEADERS && sid == 1 {
                    let mut resp = Vec::new();
                    append_h2_frame(&mut resp, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS, 1, &[0x88]);
                    tls_write.write_all(&resp).await.unwrap();
                    break;
                }
            }
            while let Ok((ftype, _, sid, payload)) = read_h2_frame(&mut tls_read).await {
                if ftype == H2_TYPE_DATA && sid == 1 {
                    let mut echo = Vec::new();
                    let inc = (payload.len() as u32).to_be_bytes();
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 0, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 1, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_DATA, 0, 1, &payload);
                    if tls_write.write_all(&echo).await.is_err() {
                        break;
                    }
                }
            }
        });

        let tunnel = connect_h2_once(
            ok_addr,
            "speed.cloudflare.com",
            "https://cloudflareaccess.com/",
            &cert_der,
            &key_der,
            &spki_der,
            false,
            true,
        )
        .await
        .unwrap();
        let (tx_in, rx_in) = mpsc::channel(256);
        let (tx_out, mut rx_out) = mpsc::channel(256);
        let io_task = tokio::spawn(async move {
            let _ = run_h2_io(tunnel, rx_in, tx_out).await;
        });

        const BURST: usize = 200;
        let payload = crate::datagram::wrap_context_only(&[0x45; 1024]);
        let start = std::time::Instant::now();
        for _ in 0..BURST {
            tx_in.send(payload.clone()).await.unwrap();
        }
        for _ in 0..BURST {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx_out.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got.len(), payload.len());
        }
        let elapsed = start.elapsed();
        let mb_s = ((BURST * payload.len()) as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-6);
        println!("[STRESS-H2] {BURST} x 1KB capsules echoed in {:?} ({mb_s:.2} MB/s)", elapsed);
        drop(tx_in);
        io_task.abort();
    }

    #[test]
    fn capsule_decoder_fragmented_and_unknown_types() {
        let mut dec = CapsuleDecoder::default();
        let mut stream = Vec::new();
        // Unknown capsule type 0x05 with 3-byte payload
        put_varint(&mut stream, 0x05);
        put_varint(&mut stream, 3);
        stream.extend_from_slice(b"abc");
        // Valid DATAGRAM capsule
        let pkt = b"\x45\x00\x00\x1cfragmented-ip";
        put_varint(&mut stream, CAPSULE_DATAGRAM);
        put_varint(&mut stream, pkt.len() as u64);
        stream.extend_from_slice(pkt);

        // Feed 1 byte at a time
        let mut out = Vec::new();
        for b in stream {
            dec.push(&[b]);
            while let Some(got) = dec.next_datagram() {
                out.push(got);
            }
        }
        assert_eq!(out, vec![pkt.to_vec()]);
    }

    #[tokio::test]
    async fn local_h2_tiny_window_flow_control_stress() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let cert_der = cert.to_der().unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();
        let spki_der = pkey.public_key_to_der().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc.set_certificate(&cert).unwrap();
            acc.set_private_key(&pkey).unwrap();
            acc.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x02h2", client).ok_or(boring::ssl::AlpnError::NOACK)
            });
            let mut tls = tokio_boring::accept(&acc.build(), tcp).await.unwrap();
            let mut preface = [0u8; H2_PREFACE.len()];
            tls.read_exact(&mut preface).await.unwrap();
            // Tiny SETTINGS_INITIAL_WINDOW_SIZE = 128 bytes to force constant window exhaustion!
            let mut srv_settings = Vec::new();
            append_h2_frame(&mut srv_settings, H2_TYPE_SETTINGS, 0, 0, &[0x00, 0x04, 0, 0, 0, 128]);
            tls.write_all(&srv_settings).await.unwrap();
            let (mut tls_read, mut tls_write) = tokio::io::split(tls);
            loop {
                let (ftype, _, sid, _) = read_h2_frame(&mut tls_read).await.unwrap();
                if ftype == H2_TYPE_HEADERS && sid == 1 {
                    let mut resp = Vec::new();
                    append_h2_frame(&mut resp, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS, 1, &[0x88]);
                    tls_write.write_all(&resp).await.unwrap();
                    break;
                }
            }
            while let Ok((ftype, _, sid, payload)) = read_h2_frame(&mut tls_read).await {
                if ftype == H2_TYPE_DATA && sid == 1 {
                    let mut echo = Vec::new();
                    let inc = (payload.len() as u32).to_be_bytes();
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 0, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 1, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_DATA, 0, 1, &payload);
                    if tls_write.write_all(&echo).await.is_err() {
                        break;
                    }
                }
            }
        });

        let tunnel = connect_h2_once(
            addr,
            "speed.cloudflare.com",
            "https://cloudflareaccess.com/",
            &cert_der,
            &key_der,
            &spki_der,
            false,
            true,
        )
        .await
        .unwrap();
        let (tx_in, rx_in) = mpsc::channel(64);
        let (tx_out, mut rx_out) = mpsc::channel(64);
        let io_task = tokio::spawn(async move {
            let _ = run_h2_io(tunnel, rx_in, tx_out).await;
        });

        // Send 60 x 512B packets (> 240x the 128B stream window!)
        let pkt = crate::datagram::wrap_context_only(&[0x45; 512]);
        let mut decoder = CapsuleDecoder::default();
        for _ in 0..60 {
            tx_in.send(pkt.clone()).await.unwrap();
        }
        // Note: run_h2_io reassembles capsules per DATA frame via its own CapsuleDecoder, so we receive 60 full packets
        for _ in 0..60 {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx_out.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got.len(), pkt.len());
        }
        let _ = &mut decoder;
        drop(tx_in);
        io_task.abort();
    }

    #[tokio::test]
    #[ignore]
    async fn bench_h2_20mb_sustained_throughput() {
        let group = boring::ec::EcGroup::from_curve_name(boring::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ec = boring::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut x509b = boring::x509::X509Builder::new().unwrap();
        x509b.set_version(2).unwrap();
        x509b.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509b.set_not_before(&nb).unwrap();
        x509b.set_not_after(&na).unwrap();
        x509b.sign(&pkey, boring::hash::MessageDigest::sha256()).unwrap();
        let cert = x509b.build();
        let cert_der = cert.to_der().unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();
        let spki_der = pkey.public_key_to_der().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc.set_certificate(&cert).unwrap();
            acc.set_private_key(&pkey).unwrap();
            acc.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x02h2", client)
                    .ok_or(boring::ssl::AlpnError::NOACK)
            });
            let tls = tokio_boring::accept(&acc.build(), tcp).await.unwrap();
            let (mut tls_read, mut tls_write) = tokio::io::split(tls);
            let mut preface = [0u8; H2_PREFACE.len()];
            tls_read.read_exact(&mut preface).await.unwrap();

            let mut srv_init = Vec::new();
            let settings_payload = [0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00];
            append_h2_frame(&mut srv_init, H2_TYPE_SETTINGS, 0, 0, &settings_payload);
            append_h2_frame(&mut srv_init, H2_TYPE_WINDOW_UPDATE, 0, 0, &(32 * 1024 * 1024u32).to_be_bytes());
            tls_write.write_all(&srv_init).await.unwrap();

            loop {
                let Ok((ftype, flags, sid, payload)) = read_h2_frame(&mut tls_read).await else { break; };
                if ftype == H2_TYPE_SETTINGS && (flags & H2_FLAG_ACK) == 0 {
                    let mut ack = Vec::new();
                    append_h2_frame(&mut ack, H2_TYPE_SETTINGS, H2_FLAG_ACK, 0, &[]);
                    let _ = tls_write.write_all(&ack).await;
                } else if ftype == H2_TYPE_HEADERS && sid == 1 {
                    let mut resp = Vec::new();
                    let mut hpack = Vec::new();
                    encode_hpack_literal(&mut hpack, b":status", b"200");
                    append_h2_frame(&mut resp, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS, 1, &hpack);
                    let _ = tls_write.write_all(&resp).await;
                    let _ = tls_write.flush().await;
                } else if ftype == H2_TYPE_DATA && sid == 1 {
                    let mut echo = Vec::new();
                    let inc = (payload.len() as u32).to_be_bytes();
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 0, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_WINDOW_UPDATE, 0, 1, &inc);
                    append_h2_frame(&mut echo, H2_TYPE_DATA, 0, 1, &payload);
                    if tls_write.write_all(&echo).await.is_err() {
                        break;
                    }
                }
            }
        });

        let tunnel = connect_h2_once(
            addr,
            "speed.cloudflare.com",
            "https://cloudflareaccess.com/",
            &cert_der,
            &key_der,
            &spki_der,
            false,
            true,
        )
        .await
        .unwrap();
        let (tx_in, rx_in) = mpsc::channel(1024);
        let (tx_out, mut rx_out) = mpsc::channel(1024);
        let io_task = tokio::spawn(async move {
            let _ = run_h2_io(tunnel, rx_in, tx_out).await;
        });

        // 16,000 x 1280B packets = 20.48 MB roundtrip (exceeds 16 MiB stream window)
        const COUNT: usize = 16_000;
        let pkt = crate::datagram::wrap_context_only(&[0x45; 1280]);
        let start = std::time::Instant::now();
        let sender = tokio::spawn(async move {
            for _ in 0..COUNT {
                tx_in.send(pkt.clone()).await.unwrap();
            }
            tx_in
        });

        let mut received = 0usize;
        let mut total_bytes = 0usize;
        while received < COUNT {
            let got = tokio::time::timeout(std::time::Duration::from_secs(10), rx_out.recv())
                .await
                .unwrap()
                .unwrap();
            total_bytes += got.len() - 1;
            received += 1;
        }
        let elapsed = start.elapsed();
        let mbps = (total_bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
        println!(
            "[BENCH-H2] Echoed {} pkts ({:.2} MB) in {:?} -> {:.1} Mbps",
            received,
            total_bytes as f64 / 1_000_000.0,
            elapsed,
            mbps
        );
        let _tx_keep = sender.await.unwrap();
        io_task.abort();
        server_task.abort();
    }
}
