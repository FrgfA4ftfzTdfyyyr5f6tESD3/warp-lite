use anyhow::{Context, anyhow, bail};
use boring::ssl::{SslContextBuilder, SslFiletype, SslInfoCallbackMode, SslMethod};
use etherparse::PacketBuilder;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio_quiche::http3::driver::{
    ClientH3Controller, ClientH3Driver, ClientH3Event, DgramFlowId, H3Event, InboundFrame,
    IncomingH3Headers, NewClientRequest, OutboundFrame, OutboundFrameSender,
};
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::quic::{self, ConnectionHook};
use tokio_quiche::quiche::h3::{self, NameValue};
use tokio_quiche::settings::{
    CertificateKind, ConnectionParams, Hooks, QuicSettings, TlsCertificatePaths,
};
use tokio_quiche::socket::Socket;

use crate::{config, datagram, icmp, packet, route, tls, tun_dev};

const PING_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Runs the MASQUE tunnel over QUIC and HTTP/3 using `tokio-quiche`.
#[allow(clippy::too_many_arguments)]
pub async fn run_h3_mode(
    remote_addr: SocketAddr,
    server_name: &str,
    authority: &str,
    src_ip: Ipv4Addr,
    cfg: &config::Config,
    tls_material: &tls::TlsMaterial,
    mtu: u16,
    pq_enabled: bool,
) -> anyhow::Result<()> {
    println!("[CONNECT] Connecting to endpoint {remote_addr} ...");

    let udp = crate::build_connected_udp_socket(remote_addr, UDP_SOCKET_BUFFER_BYTES).await?;
    let socket = Socket::try_from(udp).map_err(|err| anyhow!("socket error: {err}"))?;

    let params = build_mtls_connection_params(tls_material, mtu, pq_enabled)?;
    let (driver, mut controller) = ClientH3Driver::new(Http3Settings::default());

    let _conn = quic::connect_with_config(socket, Some(server_name), &params, driver)
        .await
        .map_err(|err| anyhow!("connect_with_config failed: {err}"))?;

    println!("Connected via tokio-quiche with mTLS!");
    send_connect_ip_request(&mut controller, authority, pq_enabled)?;

    let mut connect_stream_id: Option<u64> = None;
    let mut _route_guard: Option<route::RouteGuard> = None;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[SHUTDOWN] Ctrl+C received, cleaning up routes and exiting...");
                break;
            }
            maybe_event = controller.event_receiver_mut().recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                match event {
                    ClientH3Event::NewOutboundRequest {
                        stream_id,
                        request_id,
                    } => {
                        println!("[H3] New outbound request: req_id={request_id}, stream_id={stream_id}");
                        if request_id == 0 {
                            connect_stream_id = Some(stream_id);
                        }
                    }
                    ClientH3Event::Core(H3Event::IncomingHeaders(inc)) => {
                        if let Some(guard) = handle_incoming_headers(
                            inc,
                            connect_stream_id,
                            src_ip,
                            remote_addr.ip(),
                            cfg,
                            mtu,
                        )? {
                            _route_guard = Some(guard);
                        }
                    }
                    ClientH3Event::Core(H3Event::BodyBytesReceived {
                        stream_id,
                        num_bytes,
                        fin,
                    }) => {
                        println!(
                            "[H3] Stream {stream_id} body/capsule bytes: num_bytes={num_bytes}, fin={fin}"
                        );
                        if fin && Some(stream_id) == connect_stream_id {
                            println!("[MASQUE] Control stream closed by server.");
                            break;
                        }
                    }
                    ClientH3Event::Core(other) => {
                        println!("[H3] Core event: {other:?}");
                    }
                }
            }
        }
    }

    drop(_route_guard);
    Ok(())
}

struct TlsLogHook {
    pq_enabled: bool,
}

impl ConnectionHook for TlsLogHook {
    fn create_custom_ssl_context_builder(
        &self,
        settings: TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).ok()?;
        builder.set_certificate_chain_file(settings.cert).ok()?;
        builder
            .set_private_key_file(settings.private_key, SslFiletype::PEM)
            .ok()?;
        if !self.pq_enabled {
            builder
                .set_curves_list("X25519:P-256:P-384:P-521")
                .ok()?;
        }
        builder.set_info_callback(|ssl, mode, _| {
            if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
                tls::log_negotiated_tls("H3", ssl);
            }
        });
        Some(builder)
    }
}

/// Builds tuned mTLS QUIC connection parameters from ephemeral PEM files.
fn build_mtls_connection_params<'a>(
    tls_material: &'a tls::TlsMaterial,
    mtu: u16,
    pq_enabled: bool,
) -> anyhow::Result<ConnectionParams<'a>> {
    let cert_path = tls_material
        .cert_pem_file
        .path()
        .to_str()
        .context("temporary certificate path is not valid UTF-8")?;
    let key_path = tls_material
        .key_pem_file
        .path()
        .to_str()
        .context("temporary private key path is not valid UTF-8")?;

    let udp_payload_size = (mtu as usize).saturating_add(70).max(1350);

    let mut quic_settings = QuicSettings::default();
    quic_settings.enable_dgram = true;
    quic_settings.dgram_recv_max_queue_len = 512;
    quic_settings.dgram_send_max_queue_len = 512;
    quic_settings.max_send_udp_payload_size = udp_payload_size;
    quic_settings.max_recv_udp_payload_size = udp_payload_size;
    quic_settings.initial_congestion_window_packets = 32;
    quic_settings.enable_relaxed_loss_threshold = true;
    quic_settings.disable_active_migration = false;
    quic_settings.max_idle_timeout = Some(Duration::from_secs(60));
    quic_settings.discover_path_mtu = false;
    quic_settings.grease = false;

    let tls_paths = TlsCertificatePaths {
        cert: cert_path,
        private_key: key_path,
        kind: CertificateKind::X509,
    };

    let hooks = Hooks {
        connection_hook: Some(Arc::new(TlsLogHook { pq_enabled })),
    };

    Ok(ConnectionParams::new_client(
        quic_settings,
        Some(tls_paths),
        hooks,
    ))
}

/// Sends the MASQUE `CONNECT-IP` request over the HTTP/3 control stream.
fn send_connect_ip_request(
    controller: &mut ClientH3Controller,
    authority: &str,
    pq_enabled: bool,
) -> anyhow::Result<()> {
    controller
        .request_sender()
        .send(NewClientRequest {
            request_id: 0,
            headers: vec![
                h3::Header::new(b":method", b"CONNECT"),
                h3::Header::new(b":protocol", b"cf-connect-ip"),
                h3::Header::new(b":scheme", b"http"),
                h3::Header::new(b":authority", authority.as_bytes()),
                h3::Header::new(b":path", b"/"),
                h3::Header::new(b"capsule-protocol", b"?1"),
                h3::Header::new(b"pq-enabled", if pq_enabled { b"true" } else { b"false" }),
                h3::Header::new(b"user-agent", b""),
            ],
            body_writer: None,
        })
        .map_err(|err| anyhow!("failed to send CONNECT-IP request: {err}"))
}

/// Handles response headers for the `CONNECT-IP` stream, starts TUN bridge, and applies routes.
fn handle_incoming_headers(
    inc: IncomingH3Headers,
    connect_stream_id: Option<u64>,
    src_ip: Ipv4Addr,
    endpoint_ip: IpAddr,
    cfg: &config::Config,
    mtu: u16,
) -> anyhow::Result<Option<route::RouteGuard>> {
    println!("[H3] Stream {} headers: {:?}", inc.stream_id, inc.headers);

    if Some(inc.stream_id) != connect_stream_id {
        return Ok(None);
    }

    let is_2xx = inc
        .headers
        .iter()
        .any(|h| h.name() == b":status" && h.value().starts_with(b"2"));
    if !is_2xx {
        bail!(
            "CONNECT-IP rejected on stream {}: {:?}",
            inc.stream_id,
            inc.headers
        );
    }

    println!(
        "[MASQUE] CONNECT-IP established on stream {}!",
        inc.stream_id
    );

    let flow = inc
        .dgram_flow
        .context("CONNECT-IP response did not include dgram_flow")?;
    println!("[MASQUE] Got DatagramFlowInfo for {:?}", flow.flow_id);

    let tun = Arc::new(tun_dev::create_tun_device_with_mtu(
        Some(cfg.ipv4.as_str()),
        Some(cfg.ipv6.as_str()),
        mtu,
    )?);
    let tun_tx = Arc::clone(&tun);
    let dgram_send_tx = flow.send.clone();
    let flow_id = flow.flow_id;

    tokio::spawn(async move {
        run_h3_tx(tun_tx, dgram_send_tx, flow_id, mtu).await;
    });

    let tun_rx = Arc::clone(&tun);
    let dgram_recv = flow.recv;
    tokio::spawn(async move {
        run_h3_rx(tun_rx, dgram_recv).await;
    });

    let guard = route::RouteGuard::apply("warp0", endpoint_ip, &cfg.exclude_ips, true)
        .map_err(|err| anyhow!("failed to configure routes: {err}"))?;

    spawn_keepalive_task(flow.send, flow.flow_id, src_ip, PING_TARGET);

    Ok(Some(guard))
}

/// Forwards outbound IP packets from the TUN device directly to the HTTP/3 datagram sender.
async fn run_h3_tx(
    tun: Arc<tun_rs::AsyncDevice>,
    dgram_send: OutboundFrameSender,
    flow_id: DgramFlowId,
    mtu: u16,
) {
    let buf_len = usize::from(mtu).saturating_add(256).max(2048);
    let mut tun_buf = vec![0u8; buf_len];
    println!("[BRIDGE] H3 TX task started (MTU: {mtu})");

    loop {
        match tun.recv(&mut tun_buf).await {
            Ok(n) if n > 0 => {
                let ip_pkt = &tun_buf[..n];
                if ip_pkt.len() > usize::from(mtu) {
                    if let Some(icmp_resp) = icmp::compose_icmp_too_large(ip_pkt, mtu) {
                        let _ = tun.send(&icmp_resp).await;
                    }
                    continue;
                }
                let Some(sender) = dgram_send.get_ref() else {
                    eprintln!("[DGRAM BRIDGE TX] sender is closed");
                    break;
                };
                let frame =
                    OutboundFrame::Datagram(datagram::wrap_context_only(ip_pkt).into(), flow_id);
                if let Err(err) = sender.send(frame).await {
                    eprintln!("[DGRAM BRIDGE TX] send error: {err}");
                    break;
                }
            }
            Ok(_) => continue,
            Err(err) => {
                eprintln!("[BRIDGE] Error reading from TUN device: {err}");
                break;
            }
        }
    }
}

/// Forwards inbound HTTP/3 datagrams directly to the TUN device without intermediate copies.
async fn run_h3_rx(
    tun: Arc<tun_rs::AsyncDevice>,
    mut dgram_recv: tokio::sync::mpsc::Receiver<InboundFrame>,
) {
    while let Some(frame) = dgram_recv.recv().await {
        let InboundFrame::Datagram(buf) = frame else {
            continue;
        };
        if let Some(ip_pkt) = datagram::unwrap_context_only(buf.as_slice()) {
            if let Err(err) = tun.send(ip_pkt).await {
                eprintln!("[BRIDGE] Error writing to TUN device: {err}");
            }
        }
    }
    println!("[DGRAM BRIDGE RX] flow closed");
}

/// Spawns a periodic keepalive task that keeps the datagram flow and NAT mapping open.
fn spawn_keepalive_task(
    dgram_send: OutboundFrameSender,
    flow_id: DgramFlowId,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        let mut seq: u16 = 1;

        loop {
            interval.tick().await;
            let Some(sender) = dgram_send.get_ref() else {
                println!("[DGRAM TX] sender is closed");
                break;
            };

            match send_icmp_ping(sender, flow_id, src_ip, dst_ip, seq) {
                Ok(len) => println!(
                    "[DGRAM TX] Sent ICMP Echo Request seq={seq} ({src_ip} -> {dst_ip}, {len} bytes)"
                ),
                Err(err) => println!("[DGRAM TX] {err}"),
            }

            seq = seq.wrapping_add(1);
        }
    });
}

/// Prepares, wraps, and transmits an ICMP Echo Request over the given datagram sender.
fn send_icmp_ping(
    sender: &tokio::sync::mpsc::Sender<OutboundFrame>,
    flow_id: DgramFlowId,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    seq: u16,
) -> anyhow::Result<usize> {
    let mut icmp_pkt = build_icmp_echo_request(src_ip, dst_ip, seq)?;
    packet::prepare_outgoing(&mut icmp_pkt)
        .map_err(|err| anyhow!("prepare_outgoing failed: {err}"))?;

    let len = icmp_pkt.len();
    let dgram_buf = datagram::wrap_context_only(&icmp_pkt).into();

    sender
        .try_send(OutboundFrame::Datagram(dgram_buf, flow_id))
        .map_err(|err| anyhow!("failed to send datagram: {err}"))?;

    Ok(len)
}

/// Constructs a raw IPv4 ICMP Echo Request packet using `etherparse`.
fn build_icmp_echo_request(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    seq: u16,
) -> anyhow::Result<Vec<u8>> {
    const PAYLOAD: &[u8] = b"warp-lite-ping";
    let builder = PacketBuilder::ipv4(src_ip.octets(), dst_ip.octets(), 64)
        .icmpv4_echo_request(0x1234, seq);
    let mut pkt = Vec::with_capacity(builder.size(PAYLOAD.len()));
    builder
        .write(&mut pkt, PAYLOAD)
        .context("failed to build ICMP echo request")?;
    Ok(pkt)
}
