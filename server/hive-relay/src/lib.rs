use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use tracing::info;

#[derive(Clone, Default)]
pub struct RelayState {
    pub rooms: Arc<DashMap<String, RelayRoom>>,
    pub bytes_relayed: Arc<AtomicU64>,
}

#[derive(Default)]
pub struct RelayRoom {
    pub host_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub client_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pub buffered_for_host: Vec<Vec<u8>>,
    pub buffered_for_client: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
pub struct RelayQuery {
    pub token: String,
    pub role: String,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    active_rooms: usize,
    bytes_relayed: u64,
}

pub fn build_router(state: RelayState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/relay", get(ws_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<RelayState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        active_rooms: state.rooms.len(),
        bytes_relayed: state.bytes_relayed.load(Ordering::Relaxed),
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<RelayQuery>,
    State(state): State<RelayState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_relay_socket(socket, query, state))
}

async fn handle_relay_socket(socket: WebSocket, query: RelayQuery, state: RelayState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let is_host = query.role.eq_ignore_ascii_case("host");

    {
        let mut room = state.rooms.entry(query.token.clone()).or_default();
        if is_host {
            room.host_tx = Some(out_tx.clone());
            for pkt in room.buffered_for_host.drain(..) {
                let _ = out_tx.send(pkt);
            }
        } else {
            room.client_tx = Some(out_tx.clone());
            for pkt in room.buffered_for_client.drain(..) {
                let _ = out_tx.send(pkt);
            }
        }
    }

    info!("Relay peer joined room={} role={}", query.token, query.role);

    let send_task = tokio::spawn(async move {
        while let Some(data) = out_rx.recv().await {
            if ws_tx.send(Message::Binary(data)).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        if let Message::Binary(data) = msg {
            state
                .bytes_relayed
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            if let Some(mut room) = state.rooms.get_mut(&query.token) {
                if is_host {
                    if let Some(client_tx) = &room.client_tx {
                        let _ = client_tx.send(data);
                    } else if room.buffered_for_client.len() < 64 {
                        room.buffered_for_client.push(data);
                    }
                } else if let Some(host_tx) = &room.host_tx {
                    let _ = host_tx.send(data);
                } else if room.buffered_for_host.len() < 64 {
                    room.buffered_for_host.push(data);
                }
            }
        }
    }

    if let Some(mut room) = state.rooms.get_mut(&query.token) {
        if is_host {
            room.host_tx = None;
        } else {
            room.client_tx = None;
        }
        if room.host_tx.is_none() && room.client_tx.is_none() {
            drop(room);
            state.rooms.remove(&query.token);
        }
    }
    send_task.abort();
}
