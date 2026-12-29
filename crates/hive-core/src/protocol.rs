use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("incomplete frame header")]
    IncompleteHeader,
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsPlatform {
    WindowsX64,
    MacOsArm64,
    Linux,
}

impl OsPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::WindowsX64
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOsArm64
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionMode {
    ScreenControl,
    FileTransfer,
    RemoteShell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QualityPreset {
    Auto,
    High60Fps,
    LowBandwidth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodecKind {
    /// Raw or zlib-compressed RGBA/BGRA frames (universal fallback & MVP v0.1 lossless/fast frames)
    ZlibRgba,
    /// H.264 hardware/software NAL units (VideoToolbox / MediaFoundation / OpenH264)
    H264,
    /// HEVC / H.265 hardware bitstream
    Hevc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthMethod {
    OneTimePin(String),
    UnattendedPassword(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifierMask {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

/// Normalized key identifiers mapped to native Win32 virtual keys or macOS CGKeyCodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyCode {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Tab,
    Space,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Delete,
    Home,
    End,
    PageUp,
    PageDown,
    F(u8),
    Named(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove {
        /// Normalized coordinates [0.0, 1.0] across the active display
        x_norm: f32,
        y_norm: f32,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
        x_norm: f32,
        y_norm: f32,
    },
    MouseWheel {
        delta_x: i32,
        delta_y: i32,
    },
    Key {
        key: KeyCode,
        pressed: bool,
        modifiers: ModifierMask,
        source_platform: OsPlatform,
    },
}

/// Host-enforced privacy & consent controls (Blueprint Section 06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentPolicy {
    pub allow_screen_view: bool,
    pub allow_input_control: bool,
    pub allow_clipboard_sync: bool,
    pub privacy_curtain: bool,
}

impl Default for ConsentPolicy {
    fn default() -> Self {
        Self {
            allow_screen_view: true,
            allow_input_control: true,
            allow_clipboard_sync: true,
            privacy_curtain: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoFramePacket {
    pub frame_id: u64,
    pub width: u32,
    pub height: u32,
    pub codec: CodecKind,
    pub is_keyframe: bool,
    pub timestamp_ms: u64,
    pub data: Vec<u8>,
}

/// End-to-End Encrypted application messages exchanged directly between Client and Host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireMessage {
    HandshakeInit {
        client_node_id: String,
        client_platform: OsPlatform,
        x25519_public: [u8; 32],
        mode: ConnectionMode,
        auth: AuthMethod,
    },
    HandshakeAck {
        host_node_id: String,
        host_platform: OsPlatform,
        x25519_public: [u8; 32],
        accepted: bool,
        reason: Option<String>,
        consent: ConsentPolicy,
    },
    VideoFrame(VideoFramePacket),
    Input(InputEvent),
    ClipboardSync {
        text: String,
        timestamp_ms: u64,
    },
    SetQuality(QualityPreset),
    UpdateConsent(ConsentPolicy),
    Ping {
        sent_at_ms: u64,
    },
    Pong {
        sent_at_ms: u64,
    },
    Disconnect {
        reason: String,
    },
}

pub fn encode_wire_message(msg: &WireMessage) -> Result<Vec<u8>, ProtocolError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_wire_message(bytes: &[u8]) -> Result<WireMessage, ProtocolError> {
    if bytes.len() < 4 {
        return Err(ProtocolError::IncompleteHeader);
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_WIRE_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    if bytes.len() < 4 + len {
        return Err(ProtocolError::IncompleteHeader);
    }
    Ok(serde_json::from_slice(&bytes[4..4 + len])?)
}
