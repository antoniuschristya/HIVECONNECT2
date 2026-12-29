use anyhow::{Context, Result, anyhow};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use hive_capture::{ScreenCapturer, now_millis};
use hive_codec::{DecodedFrame, FrameDecoder, FrameEncoder, QualityProfile};
use hive_core::{
    AuthMethod, ConnectionMode, ConsentPolicy, E2eeRole, E2eeSession, InputEvent, NodeId,
    NodeIdentity, NodeRegistration, OsPlatform, QualityPreset, RateLimiter,
    SignalMessage, TransportKind, WireMessage, discover_local_addrs, punch_udp_or_relay,
    verify_password,
};
use hive_input::InputInjector;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, watch};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{debug, info, warn};

pub const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_millis(1200);

#[derive(Debug, Clone)]
pub struct HostRuntimeConfig {
    pub signal_ws_url: String,
    pub pinned_server_pubkey: Option<String>,
    pub unattended_password_hash: Option<String>,
    pub consent: ConsentPolicy,
    pub use_synthetic_capture: bool,
}

#[derive(Debug, Clone)]
pub enum HostEvent {
    Registered {
        node_id: String,
        observed_addr: Option<SocketAddr>,
    },
    SessionStarted {
        peer_node_id: String,
        transport: TransportKind,
    },
    AuthRejected {
        peer_node_id: String,
        reason: String,
    },
    ClipboardReceived {
        text: String,
    },
    SessionEnded {
        peer_node_id: String,
        reason: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct ClientConnectConfig {
    pub signal_ws_url: String,
    pub pinned_server_pubkey: Option<String>,
    pub target_node_id: String,
    pub auth: AuthMethod,
    pub mode: ConnectionMode,
    pub quality: QualityPreset,
}

#[derive(Debug, Clone)]
pub enum ClientEvent {
    Connected {
        host_node_id: String,
        host_platform: OsPlatform,
        transport: TransportKind,
        consent: ConsentPolicy,
    },
    Frame(DecodedFrame),
    ClipboardReceived {
        text: String,
    },
    ConsentUpdated(ConsentPolicy),
    Disconnected {
        reason: String,
    },
}

pub enum ClientCommand {
    SendInput(InputEvent),
    SendClipboard(String),
    SetQuality(QualityPreset),
    Disconnect,
}

/// Verifies that `public_key_hex` hashes to `node_id` and validates `signature` over `payload`.
pub fn verify_peer_signal_identity(
    node_id: &str,
    public_key_hex: &str,
    payload: &[u8],
    signature: &[u8],
) -> Result<()> {
    let raw_pk = hex::decode(public_key_hex).context("invalid peer public key hex")?;
    let pk_arr: [u8; 32] = raw_pk
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 key length"))?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| anyhow!("invalid Ed25519 key"))?;
    let derived_id = NodeId::from_verifying_key(&vk);
    let expected_id = NodeId::parse(node_id)?;
    if derived_id != expected_id {
        return Err(anyhow!(
            "Node ID {} does not match presented Ed25519 key (derived {})",
            expected_id.as_str(),
            derived_id.as_str()
        ));
    }

    let sig_arr: [u8; 64] = signature
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(payload, &sig)
        .map_err(|_| anyhow!("peer X25519 signature verification failed"))?;
    Ok(())
}

/// Verifies HIVE-Signal server Ed25519 identity proof (Public Key Pinning, Blueprint Section 06).
pub fn verify_server_challenge(
    pinned_key: Option<&str>,
    nonce: &str,
    server_public_key: &str,
    signature: &[u8],
) -> Result<()> {
    if let Some(pin) = pinned_key {
        let norm_pin = pin.trim().strip_prefix("ed25519:").unwrap_or(pin.trim());
        let norm_srv = server_public_key
            .trim()
            .strip_prefix("ed25519:")
            .unwrap_or(server_public_key.trim());
        if !norm_pin.is_empty() && norm_pin != norm_srv {
            return Err(anyhow!(
                "HIVE-Signal public key pinning mismatch (expected {}, got {})",
                norm_pin,
                norm_srv
            ));
        }
        NodeIdentity::verify_pinned(pin, nonce.as_bytes(), signature)
            .map_err(|e| anyhow!("HIVE-Signal challenge signature invalid: {e}"))?;
    } else {
        NodeIdentity::verify_pinned(server_public_key, nonce.as_bytes(), signature)
            .map_err(|e| anyhow!("HIVE-Signal self-signed challenge invalid: {e}"))?;
    }
    Ok(())
}

/// Runs the Host daemon loop against HIVE-Signal, serving incoming remote sessions.
pub async fn run_host_loop(
    identity: NodeIdentity,
    otp_rx: watch::Receiver<String>,
    consent_rx: watch::Receiver<ConsentPolicy>,
    unattended_hash_rx: watch::Receiver<Option<String>>,
    config: HostRuntimeConfig,
    event_tx: mpsc::UnboundedSender<HostEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (ws_stream, _) = connect_async(&config.signal_ws_url)
        .await
        .with_context(|| format!("failed to connect host to HIVE-Signal {}", config.signal_ws_url))?;
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // Expect ServerChallenge first
    if let Some(Ok(Message::Text(txt))) = ws_rx.next().await {
        let msg: SignalMessage = serde_json::from_str(&txt)?;
        if let SignalMessage::ServerChallenge {
            nonce,
            server_public_key,
            signature,
        } = msg
        {
            verify_server_challenge(
                config.pinned_server_pubkey.as_deref(),
                &nonce,
                &server_public_key,
                &signature,
            )?;
        }
    }

    let local_probe = UdpSocket::bind("0.0.0.0:0").await?;
    let probe_port = local_probe.local_addr()?.port();
    drop(local_probe);

    let reg = SignalMessage::RegisterNode(NodeRegistration {
        node_id: identity.node_id().as_str().to_string(),
        public_key_hex: identity.public_key_hex(),
        local_addrs: discover_local_addrs(probe_port),
        udp_port: probe_port,
        os_arch: format!("{:?}", OsPlatform::current()),
    });
    ws_tx.send(Message::Text(serde_json::to_string(&reg)?)).await?;

    let rate_limiter = Arc::new(Mutex::new(RateLimiter::default()));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = heartbeat.tick() => {
                let hb = SignalMessage::Heartbeat {
                    node_id: identity.node_id().as_str().to_string(),
                };
                if ws_tx.send(Message::Text(serde_json::to_string(&hb)?)).await.is_err() {
                    break;
                }
            }
            incoming = ws_rx.next() => {
                let Some(frame) = incoming else { break; };
                let Ok(Message::Text(txt)) = frame else { continue; };
                let Ok(sig_msg) = serde_json::from_str::<SignalMessage>(&txt) else { continue; };

                match sig_msg {
                    SignalMessage::Registered { node_id, observed_addr } => {
                        let _ = event_tx.send(HostEvent::Registered { node_id, observed_addr });
                    }
                    SignalMessage::IncomingConnection {
                        request_id,
                        from_node_id,
                        from_public_key_hex,
                        from_x25519_public,
                        from_x25519_sig,
                        from_candidates,
                        relay_addr,
                        relay_token,
                    } => {
                        if let Err(err) = verify_peer_signal_identity(
                            &from_node_id,
                            &from_public_key_hex,
                            &from_x25519_public,
                            &from_x25519_sig,
                        ) {
                            let _ = event_tx.send(HostEvent::Error { message: err.to_string() });
                            continue;
                        }

                        let host_udp = UdpSocket::bind("0.0.0.0:0").await?;
                        let host_udp_port = host_udp.local_addr()?.port();
                        let host_candidates = discover_local_addrs(host_udp_port);

                        let (host_x_sec, host_x_pub) = E2eeSession::generate_ephemeral();
                        let host_x_sig = identity.sign(&host_x_pub);
                        let e2ee = E2eeSession::establish(
                            host_x_sec,
                            from_x25519_public,
                            E2eeRole::Responder,
                            request_id.as_bytes(),
                        );

                        let accept = SignalMessage::ConnectAccept {
                            request_id: request_id.clone(),
                            from_node_id: from_node_id.clone(),
                            target_node_id: identity.node_id().as_str().to_string(),
                            host_public_key_hex: identity.public_key_hex(),
                            host_x25519_public: host_x_pub,
                            host_x25519_sig: host_x_sig,
                            host_candidates,
                            relay_addr: relay_addr.clone(),
                            relay_token: relay_token.clone(),
                        };
                        ws_tx.send(Message::Text(serde_json::to_string(&accept)?)).await?;

                        let otp_rx_c = otp_rx.clone();
                        let consent_rx_c = consent_rx.clone();
                        let unattended_rx_c = unattended_hash_rx.clone();
                        let event_tx_c = event_tx.clone();
                        let rate_limiter_c = rate_limiter.clone();
                        let host_node_id = identity.node_id().as_str().to_string();
                        let use_synth = config.use_synthetic_capture;

                        tokio::spawn(async move {
                            if let Err(e) = handle_host_session(
                                host_node_id,
                                from_node_id.clone(),
                                host_udp,
                                from_candidates,
                                relay_addr,
                                relay_token,
                                e2ee,
                                otp_rx_c,
                                consent_rx_c,
                                unattended_rx_c,
                                rate_limiter_c,
                                use_synth,
                                event_tx_c.clone(),
                            ).await {
                                let _ = event_tx_c.send(HostEvent::SessionEnded {
                                    peer_node_id: from_node_id,
                                    reason: e.to_string(),
                                });
                            }
                        });
                    }
                    SignalMessage::Error { code, message } => {
                        let _ = event_tx.send(HostEvent::Error {
                            message: format!("{code}: {message}"),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_host_session(
    host_node_id: String,
    peer_node_id: String,
    host_udp: UdpSocket,
    from_candidates: Vec<SocketAddr>,
    relay_addr: String,
    relay_token: String,
    e2ee: E2eeSession,
    otp_rx: watch::Receiver<String>,
    mut consent_rx: watch::Receiver<ConsentPolicy>,
    unattended_hash_rx: watch::Receiver<Option<String>>,
    rate_limiter: Arc<Mutex<RateLimiter>>,
    use_synthetic_capture: bool,
    event_tx: mpsc::UnboundedSender<HostEvent>,
) -> Result<()> {
    let mut transport = punch_udp_or_relay(
        Some(host_udp),
        &from_candidates,
        &relay_addr,
        &relay_token,
        "host",
        e2ee,
        DEFAULT_PUNCH_TIMEOUT,
    )
    .await?;

    let init = transport.recv_message().await?;
    let WireMessage::HandshakeInit {
        client_node_id,
        auth,
        ..
    } = init
    else {
        return Err(anyhow!("expected HandshakeInit"));
    };

    // Brute-force check
    {
        let mut rl = rate_limiter.lock().await;
        if let Err(wait) = rl.check_allowed(&client_node_id) {
            let reason = format!("Rate limited; retry in {}s", wait.as_secs().max(1));
            let consent_snapshot = *consent_rx.borrow();
            let _ = transport
                .send_message(&WireMessage::HandshakeAck {
                    host_node_id,
                    host_platform: OsPlatform::current(),
                    x25519_public: [0u8; 32],
                    accepted: false,
                    reason: Some(reason.clone()),
                    consent: consent_snapshot,
                })
                .await;
            let _ = event_tx.send(HostEvent::AuthRejected {
                peer_node_id,
                reason: reason.clone(),
            });
            return Err(anyhow!(reason));
        }
    }

    let current_otp = otp_rx.borrow().clone();
    let unattended_hash = unattended_hash_rx.borrow().clone();
    let auth_ok = match &auth {
        AuthMethod::OneTimePin(pin) => !current_otp.is_empty() && pin == &current_otp,
        AuthMethod::UnattendedPassword(pw) => unattended_hash
            .as_deref()
            .map(|h| verify_password(pw, h))
            .unwrap_or(false),
    };

    if !auth_ok {
        let lockout = {
            let mut rl = rate_limiter.lock().await;
            rl.record_failure(&client_node_id)
        };
        let reason = match lockout {
            Some(d) => format!("Invalid credentials (locked for {}s)", d.as_secs()),
            None => "Invalid PIN or password".to_string(),
        };
        let consent_snapshot = *consent_rx.borrow();
        let _ = transport
            .send_message(&WireMessage::HandshakeAck {
                host_node_id,
                host_platform: OsPlatform::current(),
                x25519_public: [0u8; 32],
                accepted: false,
                reason: Some(reason.clone()),
                consent: consent_snapshot,
            })
            .await;
        let _ = event_tx.send(HostEvent::AuthRejected {
            peer_node_id,
            reason: reason.clone(),
        });
        return Err(anyhow!(reason));
    }

    {
        let mut rl = rate_limiter.lock().await;
        rl.record_success(&client_node_id);
    }

    let consent = *consent_rx.borrow();
    transport
        .send_message(&WireMessage::HandshakeAck {
            host_node_id,
            host_platform: OsPlatform::current(),
            x25519_public: [0u8; 32],
            accepted: true,
            reason: None,
            consent,
        })
        .await?;

    let _ = event_tx.send(HostEvent::SessionStarted {
        peer_node_id: peer_node_id.clone(),
        transport: transport.kind(),
    });

    let mut capturer: Box<dyn ScreenCapturer> = if use_synthetic_capture {
        Box::new(hive_capture::synthetic::SyntheticCapturer::new(960, 540))
    } else {
        hive_capture::create_default_capturer()
    };
    let mut injector: Box<dyn InputInjector> = if use_synthetic_capture {
        Box::new(hive_input::RecordingInputInjector::default())
    } else {
        hive_input::create_default_injector()
    };
    let mut encoder = FrameEncoder::new(QualityPreset::Auto);
    let mut frame_interval = tokio::time::interval(Duration::from_millis(33));

    loop {
        tokio::select! {
            _ = consent_rx.changed() => {
                let updated = *consent_rx.borrow();
                let _ = transport.send_message(&WireMessage::UpdateConsent(updated)).await;
            }
            _ = frame_interval.tick() => {
                let current_consent = *consent_rx.borrow();
                if current_consent.allow_screen_view && !current_consent.privacy_curtain {
                    if let Ok(captured) = capturer.capture_frame() {
                        if let Ok(pkt) = encoder.encode(&captured) {
                            if transport.send_message(&WireMessage::VideoFrame(pkt)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            incoming = transport.recv_message() => {
                let Ok(msg) = incoming else { break; };
                match msg {
                    WireMessage::Input(ev) => {
                        if consent_rx.borrow().allow_input_control {
                            let info = capturer.display_info();
                            if let Err(e) = injector.inject(&ev, info.width, info.height) {
                                debug!("input injection skipped: {e}");
                            }
                        }
                    }
                    WireMessage::ClipboardSync { text, .. } => {
                        if consent_rx.borrow().allow_clipboard_sync {
                            let _ = event_tx.send(HostEvent::ClipboardReceived { text });
                        }
                    }
                    WireMessage::SetQuality(preset) => {
                        encoder.set_preset(preset);
                        let fps = QualityProfile::from_preset(preset).target_fps.max(1);
                        frame_interval = tokio::time::interval(Duration::from_millis((1000 / fps) as u64));
                    }
                    WireMessage::Ping { sent_at_ms } => {
                        let _ = transport.send_message(&WireMessage::Pong { sent_at_ms }).await;
                    }
                    WireMessage::Disconnect { reason } => {
                        let _ = event_tx.send(HostEvent::SessionEnded {
                            peer_node_id: peer_node_id.clone(),
                            reason,
                        });
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = event_tx.send(HostEvent::SessionEnded {
        peer_node_id,
        reason: "Transport closed".to_string(),
    });
    Ok(())
}

/// Connects to a remote Host and runs an interactive encrypted Viewer session.
pub async fn connect_client_session(
    identity: NodeIdentity,
    config: ClientConnectConfig,
    event_tx: mpsc::UnboundedSender<ClientEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<ClientCommand>,
) -> Result<()> {
    let target = NodeId::parse(&config.target_node_id)?;
    let (ws_stream, _) = connect_async(&config.signal_ws_url)
        .await
        .with_context(|| format!("failed to connect client to HIVE-Signal {}", config.signal_ws_url))?;
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    if let Some(Ok(Message::Text(txt))) = ws_rx.next().await {
        if let Ok(SignalMessage::ServerChallenge {
            nonce,
            server_public_key,
            signature,
        }) = serde_json::from_str(&txt)
        {
            verify_server_challenge(
                config.pinned_server_pubkey.as_deref(),
                &nonce,
                &server_public_key,
                &signature,
            )?;
        }
    }

    let client_udp = UdpSocket::bind("0.0.0.0:0").await?;
    let client_port = client_udp.local_addr()?.port();
    let client_candidates = discover_local_addrs(client_port);

    let (client_x_sec, client_x_pub) = E2eeSession::generate_ephemeral();
    let client_x_sig = identity.sign(&client_x_pub);
    let request_id = format!("req-{}-{}", identity.node_id().as_str(), now_millis());

    let req = SignalMessage::ConnectRequest {
        request_id: request_id.clone(),
        from_node_id: identity.node_id().as_str().to_string(),
        target_node_id: target.as_str().to_string(),
        from_public_key_hex: identity.public_key_hex(),
        from_x25519_public: client_x_pub,
        from_x25519_sig: client_x_sig,
        from_candidates: client_candidates,
    };
    ws_tx.send(Message::Text(serde_json::to_string(&req)?)).await?;

    let ready = loop {
        let Some(item) = ws_rx.next().await else {
            return Err(anyhow!("signaling closed before PeerReady"));
        };
        let Message::Text(txt) = item? else { continue; };
        let msg: SignalMessage = serde_json::from_str(&txt)?;
        match msg {
            SignalMessage::PeerReady { .. } => break msg,
            SignalMessage::Error { code, message } => {
                return Err(anyhow!("signaling error {code}: {message}"));
            }
            _ => {}
        }
    };

    let SignalMessage::PeerReady {
        request_id: ready_req_id,
        target_node_id,
        host_public_key_hex,
        host_x25519_public,
        host_x25519_sig,
        host_candidates,
        relay_addr,
        relay_token,
    } = ready
    else {
        unreachable!();
    };

    verify_peer_signal_identity(
        &target_node_id,
        &host_public_key_hex,
        &host_x25519_public,
        &host_x25519_sig,
    )?;

    let e2ee = E2eeSession::establish(
        client_x_sec,
        host_x25519_public,
        E2eeRole::Initiator,
        ready_req_id.as_bytes(),
    );

    let mut transport = punch_udp_or_relay(
        Some(client_udp),
        &host_candidates,
        &relay_addr,
        &relay_token,
        "client",
        e2ee,
        DEFAULT_PUNCH_TIMEOUT,
    )
    .await?;

    transport
        .send_message(&WireMessage::HandshakeInit {
            client_node_id: identity.node_id().as_str().to_string(),
            client_platform: OsPlatform::current(),
            x25519_public: client_x_pub,
            mode: config.mode,
            auth: config.auth,
        })
        .await?;

    let ack = transport.recv_message().await?;
    let WireMessage::HandshakeAck {
        host_node_id,
        host_platform,
        accepted,
        reason,
        consent,
        ..
    } = ack
    else {
        return Err(anyhow!("expected HandshakeAck from host"));
    };

    if !accepted {
        let msg = reason.unwrap_or_else(|| "Host rejected connection".to_string());
        let _ = event_tx.send(ClientEvent::Disconnected {
            reason: msg.clone(),
        });
        return Err(anyhow!(msg));
    }

    if config.quality != QualityPreset::Auto {
        let _ = transport
            .send_message(&WireMessage::SetQuality(config.quality))
            .await;
    }

    info!(
        "Client session active with host {host_node_id} via {:?}",
        transport.kind()
    );
    let _ = event_tx.send(ClientEvent::Connected {
        host_node_id,
        host_platform,
        transport: transport.kind(),
        consent,
    });

    let mut decoder = FrameDecoder::new();

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break; };
                match cmd {
                    ClientCommand::SendInput(ev) => {
                        if transport.send_message(&WireMessage::Input(ev)).await.is_err() {
                            break;
                        }
                    }
                    ClientCommand::SendClipboard(text) => {
                        let _ = transport.send_message(&WireMessage::ClipboardSync {
                            text,
                            timestamp_ms: now_millis(),
                        }).await;
                    }
                    ClientCommand::SetQuality(q) => {
                        let _ = transport.send_message(&WireMessage::SetQuality(q)).await;
                    }
                    ClientCommand::Disconnect => {
                        let _ = transport.send_message(&WireMessage::Disconnect {
                            reason: "Client disconnected".to_string(),
                        }).await;
                        let _ = event_tx.send(ClientEvent::Disconnected {
                            reason: "Disconnected by user".to_string(),
                        });
                        return Ok(());
                    }
                }
            }
            incoming = transport.recv_message() => {
                let Ok(msg) = incoming else {
                    let _ = event_tx.send(ClientEvent::Disconnected {
                        reason: "Connection closed".to_string(),
                    });
                    break;
                };
                match msg {
                    WireMessage::VideoFrame(pkt) => {
                        match decoder.decode(&pkt) {
                            Ok(frame) => {
                                let _ = event_tx.send(ClientEvent::Frame(frame));
                            }
                            Err(e) => warn!("frame decode error: {e}"),
                        }
                    }
                    WireMessage::ClipboardSync { text, .. } => {
                        let _ = event_tx.send(ClientEvent::ClipboardReceived { text });
                    }
                    WireMessage::UpdateConsent(policy) => {
                        let _ = event_tx.send(ClientEvent::ConsentUpdated(policy));
                    }
                    WireMessage::Disconnect { reason } => {
                        let _ = event_tx.send(ClientEvent::Disconnected { reason });
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}
