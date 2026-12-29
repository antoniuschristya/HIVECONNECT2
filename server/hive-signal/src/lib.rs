use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use hive_core::{NodeIdentity, NodeRegistration, RateLimiter, SignalMessage, generate_otp};
use rand::RngCore;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};
use tracing::{info, warn};

#[derive(Clone)]
pub struct SignalState {
    pub identity: NodeIdentity,
    pub relay_ws_url: String,
    pub nodes: Arc<DashMap<String, ConnectedNode>>,
    pub pending_requests: Arc<DashMap<String, String>>,
    pub rate_limiter: Arc<Mutex<RateLimiter>>,
}

pub struct ConnectedNode {
    pub registration: NodeRegistration,
    pub observed_addr: SocketAddr,
    pub tx: mpsc::UnboundedSender<SignalMessage>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    server_public_key: String,
    registered_nodes: usize,
}

impl SignalState {
    pub fn new(identity: NodeIdentity, relay_ws_url: String) -> Self {
        Self {
            identity,
            relay_ws_url,
            nodes: Arc::new(DashMap::new()),
            pending_requests: Arc::new(DashMap::new()),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::default())),
        }
    }
}

pub fn build_router(state: SignalState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/ws", get(ws_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<SignalState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        server_public_key: state.identity.pinned_public_key(),
        registered_nodes: state.nodes.len(),
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<SignalState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, addr, state))
}

async fn handle_socket(socket: WebSocket, remote_addr: SocketAddr, state: SignalState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalMessage>();

    // Send Ed25519 ServerChallenge immediately for Public Key Pinning
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let signature = state.identity.sign(nonce.as_bytes());
    let challenge = SignalMessage::ServerChallenge {
        nonce,
        server_public_key: state.identity.pinned_public_key(),
        signature,
    };
    if let Ok(json) = serde_json::to_string(&challenge) {
        if ws_tx.send(Message::Text(json)).await.is_err() {
            return;
        }
    }

    let send_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Ok(json) = serde_json::to_string(&msg) {
                if ws_tx.send(Message::Text(json)).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut registered_node_id: Option<String> = None;

    while let Some(Ok(frame)) = ws_rx.next().await {
        let Message::Text(txt) = frame else { continue };
        let Ok(msg) = serde_json::from_str::<SignalMessage>(&txt) else {
            let _ = out_tx.send(SignalMessage::Error {
                code: "BAD_JSON".to_string(),
                message: "Malformed signaling payload".to_string(),
            });
            continue;
        };

        match msg {
            SignalMessage::RegisterNode(reg) => {
                let id = reg.node_id.clone();
                registered_node_id = Some(id.clone());
                info!("Registered Node {} from {}", id, remote_addr);
                state.nodes.insert(
                    id.clone(),
                    ConnectedNode {
                        registration: reg,
                        observed_addr: remote_addr,
                        tx: out_tx.clone(),
                    },
                );
                let _ = out_tx.send(SignalMessage::Registered {
                    node_id: id,
                    observed_addr: Some(remote_addr),
                });
            }
            SignalMessage::Heartbeat { node_id } => {
                if !state.nodes.contains_key(&node_id) {
                    let _ = out_tx.send(SignalMessage::Error {
                        code: "NOT_REGISTERED".to_string(),
                        message: "Node must register first".to_string(),
                    });
                }
            }
            SignalMessage::ConnectRequest {
                request_id,
                from_node_id,
                target_node_id,
                from_public_key_hex,
                from_x25519_public,
                from_x25519_sig,
                mut from_candidates,
            } => {
                // Check server-level rate limit
                {
                    let mut rl = state.rate_limiter.lock().await;
                    if let Err(wait) = rl.check_allowed(&remote_addr.ip().to_string()) {
                        let _ = out_tx.send(SignalMessage::Error {
                            code: "RATE_LIMITED".to_string(),
                            message: format!("Too many requests; retry in {}s", wait.as_secs().max(1)),
                        });
                        continue;
                    }
                }

                // Append observed public IP + port candidate if available
                if let Some(first) = from_candidates.first().copied() {
                    let observed = SocketAddr::new(remote_addr.ip(), first.port());
                    if !from_candidates.contains(&observed) {
                        from_candidates.insert(0, observed);
                    }
                }

                if let Some(target_node) = state.nodes.get(&target_node_id) {
                    state
                        .pending_requests
                        .insert(request_id.clone(), from_node_id.clone());
                    // Also keep temporary sender tx mapped by request_id for ConnectAccept routing
                    state.nodes.entry(from_node_id.clone()).or_insert_with(|| ConnectedNode {
                        registration: NodeRegistration {
                            node_id: from_node_id.clone(),
                            public_key_hex: from_public_key_hex.clone(),
                            local_addrs: from_candidates.clone(),
                            udp_port: from_candidates.first().map(|a| a.port()).unwrap_or(0),
                            os_arch: "client".to_string(),
                        },
                        observed_addr: remote_addr,
                        tx: out_tx.clone(),
                    });

                    let relay_token = format!("rel-{}-{}", generate_otp(), generate_otp());
                    let _ = target_node.tx.send(SignalMessage::IncomingConnection {
                        request_id,
                        from_node_id,
                        from_public_key_hex,
                        from_x25519_public,
                        from_x25519_sig,
                        from_candidates,
                        relay_addr: state.relay_ws_url.clone(),
                        relay_token,
                    });
                } else {
                    warn!("Target Node {} not found", target_node_id);
                    let mut rl = state.rate_limiter.lock().await;
                    rl.record_failure(&remote_addr.ip().to_string());
                    let _ = out_tx.send(SignalMessage::Error {
                        code: "NODE_OFFLINE".to_string(),
                        message: format!("Target Node {target_node_id} is offline or unreachable"),
                    });
                }
            }
            SignalMessage::ConnectAccept {
                request_id,
                from_node_id,
                target_node_id,
                host_public_key_hex,
                host_x25519_public,
                host_x25519_sig,
                mut host_candidates,
                relay_addr,
                relay_token,
            } => {
                if let Some(first) = host_candidates.first().copied() {
                    let observed = SocketAddr::new(remote_addr.ip(), first.port());
                    if !host_candidates.contains(&observed) {
                        host_candidates.insert(0, observed);
                    }
                }
                if let Some(client_node) = state.nodes.get(&from_node_id) {
                    let _ = client_node.tx.send(SignalMessage::PeerReady {
                        request_id: request_id.clone(),
                        target_node_id,
                        host_public_key_hex,
                        host_x25519_public,
                        host_x25519_sig,
                        host_candidates,
                        relay_addr,
                        relay_token,
                    });
                }
                state.pending_requests.remove(&request_id);
            }
            _ => {}
        }
    }

    if let Some(id) = registered_node_id {
        state.nodes.remove(&id);
        info!("Node {} disconnected", id);
    }
    send_task.abort();
}
