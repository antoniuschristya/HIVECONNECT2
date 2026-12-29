pub mod crypto;
pub mod identity;
pub mod protocol;
pub mod rate_limit;
pub mod signaling;
pub mod transport;

pub use crypto::{E2eeRole, E2eeSession, KeyExchangeBundle};
pub use identity::{NodeId, NodeIdentity, generate_otp, hash_password, verify_password};
pub use protocol::{
    AuthMethod, CodecKind, ConnectionMode, ConsentPolicy, InputEvent, KeyCode, ModifierMask,
    MouseButton, OsPlatform, QualityPreset, VideoFramePacket, WireMessage, decode_wire_message,
    encode_wire_message,
};
pub use rate_limit::RateLimiter;
pub use signaling::{NodeRegistration, SignalMessage};
pub use transport::{
    PeerTransport, TransportKind, discover_local_addrs, punch_udp_or_relay,
};
