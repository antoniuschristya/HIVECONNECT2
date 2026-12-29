use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRegistration {
    pub node_id: String,
    pub public_key_hex: String,
    pub local_addrs: Vec<SocketAddr>,
    pub udp_port: u16,
    pub os_arch: String,
}

/// Messages exchanged over WebSocket between Nodes and HIVE-Signal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum SignalMessage {
    /// Sent by HIVE-Signal immediately upon connection so client can verify server Ed25519 identity.
    ServerChallenge {
        nonce: String,
        server_public_key: String,
        signature: Vec<u8>,
    },
    RegisterNode(NodeRegistration),
    Registered {
        node_id: String,
        observed_addr: Option<SocketAddr>,
    },
    Heartbeat {
        node_id: String,
    },
    /// Client requests session setup with target Host Node ID and signed ephemeral X25519 key.
    ConnectRequest {
        request_id: String,
        from_node_id: String,
        target_node_id: String,
        from_public_key_hex: String,
        from_x25519_public: [u8; 32],
        from_x25519_sig: Vec<u8>,
        from_candidates: Vec<SocketAddr>,
    },
    /// Delivered to Host when a Client requests connection.
    IncomingConnection {
        request_id: String,
        from_node_id: String,
        from_public_key_hex: String,
        from_x25519_public: [u8; 32],
        from_x25519_sig: Vec<u8>,
        from_candidates: Vec<SocketAddr>,
        relay_addr: String,
        relay_token: String,
    },
    /// Host responds with its network candidates, signed X25519 key, and relay allocation.
    ConnectAccept {
        request_id: String,
        from_node_id: String,
        target_node_id: String,
        host_public_key_hex: String,
        host_x25519_public: [u8; 32],
        host_x25519_sig: Vec<u8>,
        host_candidates: Vec<SocketAddr>,
        relay_addr: String,
        relay_token: String,
    },
    /// Delivered to Client with Host's endpoints, signed X25519 key, and relay fallback details.
    PeerReady {
        request_id: String,
        target_node_id: String,
        host_public_key_hex: String,
        host_x25519_public: [u8; 32],
        host_x25519_sig: Vec<u8>,
        host_candidates: Vec<SocketAddr>,
        relay_addr: String,
        relay_token: String,
    },
    Error {
        code: String,
        message: String,
    },
}
