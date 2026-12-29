use anyhow::{Result, anyhow};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use hive_capture::CapturedFrame;
use hive_core::{CodecKind, QualityPreset, VideoFramePacket};
use std::io::{Read, Write};

#[derive(Debug, Clone)]
pub struct QualityProfile {
    pub target_fps: u32,
    pub scale_divisor: u32,
    pub compression_level: u32,
}

impl QualityProfile {
    pub fn from_preset(preset: QualityPreset) -> Self {
        match preset {
            QualityPreset::High60Fps => Self {
                target_fps: 60,
                scale_divisor: 1,
                compression_level: 1,
            },
            QualityPreset::Auto => Self {
                target_fps: 30,
                scale_divisor: 1,
                compression_level: 2,
            },
            QualityPreset::LowBandwidth => Self {
                target_fps: 15,
                scale_divisor: 2,
                compression_level: 5,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct HardwareEncoderCapabilities {
    pub backend_name: String,
    pub supports_h264: bool,
    pub supports_hevc: bool,
    pub software_fallback: CodecKind,
}

pub fn probe_hardware_encoder() -> HardwareEncoderCapabilities {
    #[cfg(target_os = "macos")]
    {
        HardwareEncoderCapabilities {
            backend_name: "Apple VideoToolbox (Apple Silicon Media Engine)".to_string(),
            supports_h264: true,
            supports_hevc: true,
            software_fallback: CodecKind::ZlibRgba,
        }
    }
    #[cfg(target_os = "windows")]
    {
        HardwareEncoderCapabilities {
            backend_name: "Windows Media Foundation (NVENC / QuickSync / AMF)".to_string(),
            supports_h264: true,
            supports_hevc: true,
            software_fallback: CodecKind::ZlibRgba,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        HardwareEncoderCapabilities {
            backend_name: "Software Pipeline (ZlibRgba)".to_string(),
            supports_h264: false,
            supports_hevc: false,
            software_fallback: CodecKind::ZlibRgba,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub frame_id: u64,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub timestamp_ms: u64,
}

pub struct FrameEncoder {
    preset: QualityPreset,
    next_frame_id: u64,
    prev_scaled: Option<(u32, u32, Vec<u8>)>,
}

impl FrameEncoder {
    pub fn new(preset: QualityPreset) -> Self {
        Self {
            preset,
            next_frame_id: 1,
            prev_scaled: None,
        }
    }

    pub fn set_preset(&mut self, preset: QualityPreset) {
        self.preset = preset;
        self.prev_scaled = None;
    }

    pub fn preset(&self) -> QualityPreset {
        self.preset
    }

    /// Encodes a captured RGBA frame into a compressed VideoFramePacket.
    /// Uses XOR delta compression against the previous frame for high compression ratio on static desktops.
    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<VideoFramePacket> {
        let profile = QualityProfile::from_preset(self.preset);
        let (sw, sh, scaled) = downscale_rgba(
            frame.width,
            frame.height,
            &frame.rgba,
            profile.scale_divisor,
        );

        let frame_id = self.next_frame_id;
        self.next_frame_id += 1;

        let is_keyframe = match &self.prev_scaled {
            Some((pw, ph, _)) if *pw == sw && *ph == sh && frame_id % 30 != 1 => false,
            _ => true,
        };

        let raw_to_compress: Vec<u8> = if is_keyframe {
            scaled.clone()
        } else {
            let prev = &self.prev_scaled.as_ref().unwrap().2;
            scaled
                .iter()
                .zip(prev.iter())
                .map(|(a, b)| a ^ b)
                .collect()
        };

        self.prev_scaled = Some((sw, sh, scaled));

        let mut encoder =
            ZlibEncoder::new(Vec::new(), Compression::new(profile.compression_level));
        encoder.write_all(&raw_to_compress)?;
        let compressed = encoder.finish()?;

        Ok(VideoFramePacket {
            frame_id,
            width: sw,
            height: sh,
            codec: CodecKind::ZlibRgba,
            is_keyframe,
            timestamp_ms: frame.timestamp_ms,
            data: compressed,
        })
    }
}

pub struct FrameDecoder {
    prev_frame: Option<(u32, u32, Vec<u8>)>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self { prev_frame: None }
    }

    pub fn decode(&mut self, packet: &VideoFramePacket) -> Result<DecodedFrame> {
        if packet.codec != CodecKind::ZlibRgba {
            return Err(anyhow!("unsupported codec in MVP v0.1 software decoder: {:?}", packet.codec));
        }
        let expected_len = (packet.width as usize)
            .checked_mul(packet.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| anyhow!("frame dimensions overflow"))?;

        let mut decoder = ZlibDecoder::new(packet.data.as_slice());
        let mut raw = Vec::with_capacity(expected_len);
        decoder.read_to_end(&mut raw)?;
        if raw.len() != expected_len {
            return Err(anyhow!(
                "decoded pixel buffer size mismatch: got {}, expected {}",
                raw.len(),
                expected_len
            ));
        }

        let rgba = if packet.is_keyframe {
            raw
        } else {
            let (pw, ph, prev) = self
                .prev_frame
                .as_ref()
                .ok_or_else(|| anyhow!("delta frame received before keyframe"))?;
            if *pw != packet.width || *ph != packet.height {
                return Err(anyhow!("delta frame dimensions changed without keyframe"));
            }
            raw.iter().zip(prev.iter()).map(|(d, p)| d ^ p).collect()
        };

        self.prev_frame = Some((packet.width, packet.height, rgba.clone()));

        Ok(DecodedFrame {
            frame_id: packet.frame_id,
            width: packet.width,
            height: packet.height,
            rgba,
            timestamp_ms: packet.timestamp_ms,
        })
    }
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

fn downscale_rgba(width: u32, height: u32, rgba: &[u8], divisor: u32) -> (u32, u32, Vec<u8>) {
    if divisor <= 1 || width < divisor || height < divisor {
        return (width, height, rgba.to_vec());
    }
    let nw = width / divisor;
    let nh = height / divisor;
    let mut out = vec![0u8; (nw * nh * 4) as usize];
    for y in 0..nh {
        let sy = y * divisor;
        for x in 0..nw {
            let sx = x * divisor;
            let src_idx = ((sy * width + sx) * 4) as usize;
            let dst_idx = ((y * nw + x) * 4) as usize;
            out[dst_idx..dst_idx + 4].copy_from_slice(&rgba[src_idx..src_idx + 4]);
        }
    }
    (nw, nh, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_capture::ScreenCapturer;
    use hive_capture::synthetic::SyntheticCapturer;

    #[test]
    fn keyframe_and_delta_roundtrip() {
        let mut cap = SyntheticCapturer::new(128, 72);
        let mut enc = FrameEncoder::new(QualityPreset::Auto);
        let mut dec = FrameDecoder::new();

        let f1 = cap.capture_frame().unwrap();
        let pkt1 = enc.encode(&f1).unwrap();
        assert!(pkt1.is_keyframe);
        let dec1 = dec.decode(&pkt1).unwrap();
        assert_eq!(dec1.rgba, f1.rgba);

        let f2 = cap.capture_frame().unwrap();
        let pkt2 = enc.encode(&f2).unwrap();
        assert!(!pkt2.is_keyframe);
        let dec2 = dec.decode(&pkt2).unwrap();
        assert_eq!(dec2.rgba, f2.rgba);
    }
}
