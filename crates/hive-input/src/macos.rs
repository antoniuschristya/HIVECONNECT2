use crate::{InputInjector, map_modifiers_for_target};
use anyhow::{Result, anyhow};
use hive_core::{InputEvent, KeyCode, ModifierMask, MouseButton, OsPlatform};
use std::ffi::c_void;

type CGEventRef = *mut c_void;
type CGEventSourceRef = *mut c_void;

#[repr(C)]
#[derive(Copy, Clone)]
struct CGPoint {
    x: f64,
    y: f64,
}

const K_CG_HID_EVENT_TAP: u32 = 0;
const K_CG_MOUSE_EVENT_LEFT_DOWN: u32 = 1;
const K_CG_MOUSE_EVENT_LEFT_UP: u32 = 2;
const K_CG_MOUSE_EVENT_RIGHT_DOWN: u32 = 3;
const K_CG_MOUSE_EVENT_RIGHT_UP: u32 = 4;
const K_CG_MOUSE_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_MOUSE_EVENT_OTHER_DOWN: u32 = 25;
const K_CG_MOUSE_EVENT_OTHER_UP: u32 = 26;

const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
    ) -> CGEventRef;
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventPost(tap: u32, event: CGEventRef);
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: *const c_void);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

pub struct MacOsInputInjector;

impl MacOsInputInjector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInjector for MacOsInputInjector {
    fn has_accessibility_permission(&self) -> bool {
        unsafe { AXIsProcessTrusted() }
    }

    fn inject(
        &mut self,
        event: &InputEvent,
        display_width: u32,
        display_height: u32,
    ) -> Result<()> {
        if !self.has_accessibility_permission() {
            return Err(anyhow!("macOS Accessibility TCC permission not granted"));
        }

        let to_point = |x_norm: f32, y_norm: f32| -> CGPoint {
            CGPoint {
                x: (x_norm.clamp(0.0, 1.0) as f64) * (display_width as f64),
                y: (y_norm.clamp(0.0, 1.0) as f64) * (display_height as f64),
            }
        };

        unsafe {
            match event {
                InputEvent::MouseMove { x_norm, y_norm } => {
                    let pt = to_point(*x_norm, *y_norm);
                    let ev = CGEventCreateMouseEvent(
                        std::ptr::null_mut(),
                        K_CG_MOUSE_EVENT_MOUSE_MOVED,
                        pt,
                        0,
                    );
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev);
                    }
                }
                InputEvent::MouseButton {
                    button,
                    pressed,
                    x_norm,
                    y_norm,
                } => {
                    let pt = to_point(*x_norm, *y_norm);
                    let (ev_type, btn_num) = match (button, pressed) {
                        (MouseButton::Left, true) => (K_CG_MOUSE_EVENT_LEFT_DOWN, 0),
                        (MouseButton::Left, false) => (K_CG_MOUSE_EVENT_LEFT_UP, 0),
                        (MouseButton::Right, true) => (K_CG_MOUSE_EVENT_RIGHT_DOWN, 1),
                        (MouseButton::Right, false) => (K_CG_MOUSE_EVENT_RIGHT_UP, 1),
                        (MouseButton::Middle, true) => (K_CG_MOUSE_EVENT_OTHER_DOWN, 2),
                        (MouseButton::Middle, false) => (K_CG_MOUSE_EVENT_OTHER_UP, 2),
                    };
                    let ev = CGEventCreateMouseEvent(std::ptr::null_mut(), ev_type, pt, btn_num);
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev);
                    }
                }
                InputEvent::MouseWheel { delta_x, delta_y } => {
                    let ev = CGEventCreateScrollWheelEvent(
                        std::ptr::null_mut(),
                        0,
                        2,
                        *delta_y,
                        *delta_x,
                    );
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev);
                    }
                }
                InputEvent::Key {
                    key,
                    pressed,
                    modifiers,
                    source_platform,
                } => {
                    let mapped =
                        map_modifiers_for_target(*modifiers, *source_platform, OsPlatform::MacOsArm64);
                    if let Some(vk) = keycode_to_macos_vk(key) {
                        let ev = CGEventCreateKeyboardEvent(std::ptr::null_mut(), vk, *pressed);
                        if !ev.is_null() {
                            CGEventSetFlags(ev, modifiers_to_cg_flags(mapped));
                            CGEventPost(K_CG_HID_EVENT_TAP, ev);
                            CFRelease(ev);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn modifiers_to_cg_flags(m: ModifierMask) -> u64 {
    let mut flags = 0u64;
    if m.shift {
        flags |= K_CG_EVENT_FLAG_MASK_SHIFT;
    }
    if m.ctrl {
        flags |= K_CG_EVENT_FLAG_MASK_CONTROL;
    }
    if m.alt {
        flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE;
    }
    if m.meta {
        flags |= K_CG_EVENT_FLAG_MASK_COMMAND;
    }
    flags
}

fn keycode_to_macos_vk(key: &KeyCode) -> Option<u16> {
    match key {
        KeyCode::Char(c) => match c.to_ascii_lowercase() {
            'a' => Some(0x00),
            's' => Some(0x01),
            'd' => Some(0x02),
            'f' => Some(0x03),
            'h' => Some(0x04),
            'g' => Some(0x05),
            'z' => Some(0x06),
            'x' => Some(0x07),
            'c' => Some(0x08),
            'v' => Some(0x09),
            'b' => Some(0x0B),
            'q' => Some(0x0C),
            'w' => Some(0x0D),
            'e' => Some(0x0E),
            'r' => Some(0x0F),
            'y' => Some(0x10),
            't' => Some(0x11),
            '1' => Some(0x12),
            '2' => Some(0x13),
            '3' => Some(0x14),
            '4' => Some(0x15),
            '6' => Some(0x16),
            '5' => Some(0x17),
            '=' => Some(0x18),
            '9' => Some(0x19),
            '7' => Some(0x1A),
            '-' => Some(0x1B),
            '8' => Some(0x1C),
            '0' => Some(0x1D),
            'o' => Some(0x1F),
            'u' => Some(0x20),
            'i' => Some(0x22),
            'p' => Some(0x23),
            'l' => Some(0x25),
            'j' => Some(0x26),
            'k' => Some(0x28),
            'n' => Some(0x2D),
            'm' => Some(0x2E),
            '/' => Some(0x2C),
            '.' => Some(0x2F),
            ',' => Some(0x2B),
            _ => None,
        },
        KeyCode::Enter => Some(0x24),
        KeyCode::Tab => Some(0x30),
        KeyCode::Space => Some(0x31),
        KeyCode::Backspace => Some(0x33),
        KeyCode::Escape => Some(0x35),
        KeyCode::ArrowLeft => Some(0x7B),
        KeyCode::ArrowRight => Some(0x7C),
        KeyCode::ArrowDown => Some(0x7D),
        KeyCode::ArrowUp => Some(0x7E),
        KeyCode::Delete => Some(0x75),
        KeyCode::Home => Some(0x73),
        KeyCode::End => Some(0x77),
        KeyCode::PageUp => Some(0x74),
        KeyCode::PageDown => Some(0x79),
        _ => None,
    }
}
