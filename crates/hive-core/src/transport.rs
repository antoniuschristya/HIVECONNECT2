use crate::crypto::E2eeSession;
use crate::protocol::{WireMessage, decode_wire_message, encode_wire_message};
use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{debug, info, warn};

const UDP_PUNCH_MAGIC: &[u8] = b"HIVEC_PUNCH_V1";
const UDP_PUNCH_ACK: &[u8] = b"HIVEC_PUNCH_ACK";
const UDP_DATA_PREFIX: u8 = 0x48; // 'H'

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    DirectP2pUdp,
    RelayFallback,
}

/// Discovers local outbound IPv4 address for LAN/ICE candidate gathering.
pub fn discover_local_addrs(udp_port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                addrs.push(SocketAddr::new(local.ip(), udp_port));
            }
        }
    }
    addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port));
    addrs
}

pub enum PeerTransport {
    Udp {
        socket: UdpSocket,
        peer_addr: SocketAddr,
        e2ee: E2eeSession,
    },
    Relay {
        ws_tx: futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
        ws_rx: futures_util::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
        e2ee: E2eeSession,
    },
}

impl PeerTransport {
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Udp { .. } => TransportKind::DirectP2pUdp,
            Self::Relay { .. } => TransportKind::RelayFallback,
        }
    }

    pub async fn send_message(&mut self, msg: &WireMessage) -> Result<()> {
        let framed = encode_wire_message(msg)?;
        match self {
            Self::Udp {
                socket,
                peer_addr,
                e2ee,
            } => {
                let encrypted = e2ee.encrypt(&framed)?;
                let mut pkt = Vec::with_capacity(1 + encrypted.len());
                pkt.push(UDP_DATA_PREFIX);
                pkt.extend_from_slice(&encrypted);
                socket.send_to(&pkt, *peer_addr).await?;
                Ok(())
            }
            Self::Relay { ws_tx, e2ee, .. } => {
                let encrypted = e2ee.encrypt(&framed)?;
                ws_tx.send(Message::Binary(encrypted)).await?;
                Ok(())
            }
        }
    }

    pub async fn recv_message(&mut self) -> Result<WireMessage> {
        match self {
            Self::Udp { socket, e2ee, .. } => {
                let mut buf = vec![0u8; 65536];
                loop {
                    let (len, _) = socket.recv_from(&mut buf).await?;
                    if len < 2 || buf[0] != UDP_DATA_PREFIX {
                        continue;
                    }
                    let plaintext = e2ee.decrypt(&buf[1..len])?;
                    return Ok(decode_wire_message(&plaintext)?);
                }
            }
            Self::Relay { ws_rx, e2ee, .. } => {
                while let Some(item) = ws_rx.next().await {
                    let msg = item?;
                    if let Message::Binary(data) = msg {
                        let plaintext = e2ee.decrypt(&data)?;
                        return Ok(decode_wire_message(&plaintext)?);
                    }
                }
                Err(anyhow!("relay stream closed"))
            }
        }
    }
}

/// Attempts UDP hole punching across candidate addresses within `punch_timeout` (< 1.5s per blueprint),
/// automatically falling back to the encrypted HIVE-Relay WebSocket tunnel if UDP fails.
pub async fn punch_udp_or_relay(
    local_udp: Option<UdpSocket>,
    peer_candidates: &[SocketAddr],
    relay_ws_url: &str,
    relay_token: &str,
    role_tag: &str,
    e2ee: E2eeSession,
    punch_timeout: Duration,
) -> Result<PeerTransport> {
    if let Some(socket) = local_udp {
        if !peer_candidates.is_empty() {
            let attempt = tokio::time::timeout(punch_timeout, async {
                let mut buf = [0u8; 256];
                let mut interval = tokio::time::interval(Duration::from_millis(120));
                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            for addr in peer_candidates {
                                let _ = socket.send_to(UDP_PUNCH_MAGIC, addr).await;
                            }
                        }
                        res = socket.recv_from(&mut buf) => {
                            if let Ok((len, src)) = res {
                                let payload = &buf[..len];
                                if payload == UDP_PUNCH_MAGIC {
                                    let _ = socket.send_to(UDP_PUNCH_ACK, src).await;
                                    debug!("UDP hole punch received magic from {src}, sent ACK");
                                    return Ok::<SocketAddr, anyhow::Error>(src);
                                }
                                if payload == UDP_PUNCH_ACK {
                                    debug!("UDP hole punch received ACK from {src}");
                                    return Ok::<SocketAddr, anyhow::Error>(src);
                                }
                            }
                        }
                    }
                }
            })
            .await;

            if let Ok(Ok(peer_addr)) = attempt {
                info!("Direct P2P UDP established with {peer_addr}");
                return Ok(PeerTransport::Udp {
                    socket,
                    peer_addr,
                    e2ee,
                });
            }
            warn!("UDP hole punching timed out after {:?}; falling back to HIVE-Relay", punch_timeout);
        }
    }

    let separator = if relay_ws_url.contains('?') { "&" } else { "?" };
    let full_url = format!("{relay_ws_url}{separator}token={relay_token}&role={role_tag}");
    let (ws_stream, _) = connect_async(&full_url)
        .await
        .with_context(|| format!("failed to connect to HIVE-Relay at {full_url}"))?;
    let (ws_tx, ws_rx) = ws_stream.split();
    info!("Connected via HIVE-Relay fallback ({full_url})");
    Ok(PeerTransport::Relay { ws_tx, ws_rx, e2ee })
}
