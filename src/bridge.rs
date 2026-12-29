
use crate::error::Result;
use std::sync::Arc;
use tokio::sync::mpsc;
use tun_rs::AsyncDevice;

use crate::datagram;
use crate::icmp;

/// Runs the bidirectional async bridge between the TUN device and the transport channels with a custom MTU.
#[allow(dead_code)]
pub async fn run_tunnel_bridge_with_mtu(
    tun: Arc<AsyncDevice>,
    transport_label: &str,
    mtu: u16,
    tx_to_quic: mpsc::Sender<Vec<u8>>,
    rx_from_quic: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    run_tunnel_bridge_with_mtu_and_ws(tun, transport_label, mtu, tx_to_quic, rx_from_quic, None).await
}

/// Runs the bidirectional TUN <-> transport bridge, optionally intercepting DNS + Virtual-IP TCP
/// for Shecan-style WebSocket Worker (`edgetunnel`) split-tunneling in `--h2` mode.
pub async fn run_tunnel_bridge_with_mtu_and_ws(
    tun: Arc<AsyncDevice>,
    transport_label: &str,
    mtu: u16,
    tx_to_quic: mpsc::Sender<Vec<u8>>,
    mut rx_from_quic: mpsc::Receiver<Vec<u8>>,
    ws_router: Option<Arc<crate::ws_worker::WsSplitRouter>>,
) -> Result<()> {
    let buf_len = usize::from(mtu).saturating_add(256).max(2048);
    let mut tun_buf = vec![0u8; buf_len];

    println!(
        "[BRIDGE] Bidirectional TUN <-> {} bridge started (MTU: {})",
        transport_label, mtu
    );

    loop {
        tokio::select! {
            recv_res = tun.recv(&mut tun_buf) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        let ip_pkt = &tun_buf[..n];
                        if ip_pkt.len() > usize::from(mtu) {
                            if let Some(icmp_resp) = icmp::compose_icmp_too_large(ip_pkt, mtu) {
                                let _ = tun.send(&icmp_resp).await;
                            }
                            continue;
                        }

                        if let Some(ref router) = ws_router {
                            match router.intercept_tun_packet(ip_pkt) {
                                crate::ws_worker::WsPacketAction::ForwardToH2 => {}
                                crate::ws_worker::WsPacketAction::Drop => continue,
                                crate::ws_worker::WsPacketAction::InjectToTun(pkt) => {
                                    let _ = tun.send(&pkt).await;
                                    continue;
                                }
                            }
                        }

                        if tx_to_quic.send(datagram::wrap_context_only(ip_pkt)).await.is_err() {
                            eprintln!("[BRIDGE] QUIC outbound channel closed; stopping bridge.");
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        eprintln!("[BRIDGE] Error reading from TUN device: {}", e);
                        break;
                    }
                }
            }
            maybe_dgram = rx_from_quic.recv() => {
                match maybe_dgram {
                    Some(dgram) => {
                        if let Some(ip_pkt) = datagram::unwrap_context_only(&dgram) {
                            if let Err(e) = tun.send(ip_pkt).await {
                                eprintln!("[BRIDGE] Error writing to TUN device: {}", e);
                            }
                        }
                    }
                    None => {
                        eprintln!("[BRIDGE] QUIC inbound channel closed; stopping bridge.");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}
