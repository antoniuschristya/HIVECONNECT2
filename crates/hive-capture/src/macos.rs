use crate::{CapturedFrame, DisplayInfo, ScreenCapturer, now_millis};
use anyhow::{Result, anyhow};
use std::ffi::c_void;

type CGDirectDisplayID = u32;
type CGImageRef = *mut c_void;
type CGDataProviderRef = *mut c_void;
type CFDataRef = *const c_void;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGDisplayCreateImage(display: CGDirectDisplayID) -> CGImageRef;
    fn CGImageGetWidth(image: CGImageRef) -> usize;
    fn CGImageGetHeight(image: CGImageRef) -> usize;
    fn CGImageGetBytesPerRow(image: CGImageRef) -> usize;
    fn CGImageGetDataProvider(image: CGImageRef) -> CGDataProviderRef;
    fn CGDataProviderCopyData(provider: CGDataProviderRef) -> CFDataRef;
    fn CGImageRelease(image: CGImageRef);
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFDataGetLength(the_data: CFDataRef) -> isize;
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    fn CFRelease(cf: *const c_void);
}

/// Native macOS ARM64 screen capturer using CoreGraphics TCC permissions + display capture
/// (paired with ScreenCaptureKit pipeline in production).
pub struct MacOsCapturer {
    display_id: CGDirectDisplayID,
    width: u32,
    height: u32,
}

impl MacOsCapturer {
    pub fn new() -> Result<Self> {
        unsafe {
            let display_id = CGMainDisplayID();
            let width = CGDisplayPixelsWide(display_id) as u32;
            let height = CGDisplayPixelsHigh(display_id) as u32;
            if width == 0 || height == 0 {
                return Err(anyhow!("no active macOS display detected"));
            }
            Ok(Self {
                display_id,
                width,
                height,
            })
        }
    }

    pub fn preflight_permission() -> bool {
        unsafe { CGPreflightScreenCaptureAccess() }
    }

    pub fn request_tcc_permission() -> bool {
        unsafe { CGRequestScreenCaptureAccess() }
    }
}

impl ScreenCapturer for MacOsCapturer {
    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: self.display_id,
            name: "macOS Built-in Display (ARM64)".to_string(),
            width: self.width,
            height: self.height,
            scale_factor: 2.0,
        }
    }

    fn has_permission(&self) -> bool {
        Self::preflight_permission()
    }

    fn request_permission(&self) -> bool {
        Self::request_tcc_permission()
    }

    fn capture_frame(&mut self) -> Result<CapturedFrame> {
        if !self.has_permission() {
            return Err(anyhow!("macOS Screen Recording TCC permission not granted"));
        }
        unsafe {
            let image = CGDisplayCreateImage(self.display_id);
            if image.is_null() {
                return Err(anyhow!("CGDisplayCreateImage returned null"));
            }
            let w = CGImageGetWidth(image);
            let h = CGImageGetHeight(image);
            let bpr = CGImageGetBytesPerRow(image);
            let provider = CGImageGetDataProvider(image);
            if provider.is_null() {
                CGImageRelease(image);
                return Err(anyhow!("CGImageGetDataProvider returned null"));
            }
            let cf_data = CGDataProviderCopyData(provider);
            if cf_data.is_null() {
                CGImageRelease(image);
                return Err(anyhow!("CGDataProviderCopyData returned null"));
            }

            let len = CFDataGetLength(cf_data) as usize;
            let ptr = CFDataGetBytePtr(cf_data);
            let raw = std::slice::from_raw_parts(ptr, len);

            // Convert BGRA (CoreGraphics native) to RGBA8 tightly packed
            let mut rgba = vec![0u8; w * h * 4];
            for y in 0..h {
                let row_start = y * bpr;
                for x in 0..w {
                    let src = row_start + x * 4;
                    if src + 3 < raw.len() {
                        let dst = (y * w + x) * 4;
                        rgba[dst] = raw[src + 2];     // R
                        rgba[dst + 1] = raw[src + 1]; // G
                        rgba[dst + 2] = raw[src];     // B
                        rgba[dst + 3] = raw[src + 3]; // A
                    }
                }
            }

            CFRelease(cf_data);
            CGImageRelease(image);

            self.width = w as u32;
            self.height = h as u32;

            Ok(CapturedFrame {
                width: self.width,
                height: self.height,
                rgba,
                timestamp_ms: now_millis(),
            })
        }
    }
}
