use crate::{CapturedFrame, DisplayInfo, ScreenCapturer, now_millis};
use anyhow::Result;

/// Software/synthetic virtual screen generator used in headless environments, tests,
/// or when OS screen-recording permission has not yet been granted.
pub struct SyntheticCapturer {
    width: u32,
    height: u32,
    tick: u32,
}

impl SyntheticCapturer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            tick: 0,
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: 0,
            name: "Virtual Display (HIVEConnect)".to_string(),
            width: self.width,
            height: self.height,
            scale_factor: 1.0,
        }
    }

    fn has_permission(&self) -> bool {
        true
    }

    fn request_permission(&self) -> bool {
        true
    }

    fn capture_frame(&mut self) -> Result<CapturedFrame> {
        self.tick = self.tick.wrapping_add(1);
        let w = self.width as usize;
        let h = self.height as usize;
        let mut rgba = vec![0u8; w * h * 4];

        let bar_x = (self.tick as usize * 8) % w.max(1);
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 4;
                let in_bar = x.abs_diff(bar_x) < 18;
                if in_bar {
                    // Amber accent bar matching HIVEConnect branding
                    rgba[idx] = 245;
                    rgba[idx + 1] = 158;
                    rgba[idx + 2] = 11;
                    rgba[idx + 3] = 255;
                } else {
                    let grad_r = ((x * 36) / w.max(1)) as u8 + 18;
                    let grad_g = ((y * 44) / h.max(1)) as u8 + 24;
                    rgba[idx] = grad_r;
                    rgba[idx + 1] = grad_g;
                    rgba[idx + 2] = 48;
                    rgba[idx + 3] = 255;
                }
            }
        }

        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            rgba,
            timestamp_ms: now_millis(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_capturer_produces_valid_rgba_buffer() {
        let mut cap = SyntheticCapturer::new(160, 90);
        let f1 = cap.capture_frame().unwrap();
        let f2 = cap.capture_frame().unwrap();
        assert_eq!(f1.rgba.len(), 160 * 90 * 4);
        assert_ne!(f1.rgba, f2.rgba);
    }
}
