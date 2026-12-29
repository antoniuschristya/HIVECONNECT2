use anyhow::Result;

pub mod synthetic;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

#[derive(Debug, Clone)]
pub struct DisplayInfo {
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f32,
}

#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGBA8 pixel buffer (width * height * 4 bytes).
    pub rgba: Vec<u8>,
    pub timestamp_ms: u64,
}

pub trait ScreenCapturer: Send {
    fn display_info(&self) -> DisplayInfo;
    fn has_permission(&self) -> bool;
    fn request_permission(&self) -> bool;
    fn capture_frame(&mut self) -> Result<CapturedFrame>;
}

/// Creates the best available native screen capturer for the current OS,
/// falling back to synthetic virtual display frames when permissions or headless environment prevent capture.
pub fn create_default_capturer() -> Box<dyn ScreenCapturer> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(cap) = macos::MacOsCapturer::new() {
            if cap.has_permission() {
                return Box::new(cap);
            }
            tracing::warn!("macOS Screen Recording permission not granted; using synthetic fallback until granted");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(cap) = windows::WindowsCapturer::new() {
            return Box::new(cap);
        }
    }
    Box::new(synthetic::SyntheticCapturer::new(960, 540))
}

pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
