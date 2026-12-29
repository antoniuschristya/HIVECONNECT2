use crate::{InputInjector, map_modifiers_for_target};
use anyhow::Result;
use hive_core::{InputEvent, KeyCode, MouseButton, OsPlatform};

const INPUT_MOUSE: u32 = 0;
const INPUT_KEYBOARD: u32 = 1;

const MOUSEEVENTF_MOVE: u32 = 0x0001;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
const MOUSEEVENTF_WHEEL: u32 = 0x0800;
const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

const KEYEVENTF_KEYUP: u32 = 0x0002;

#[repr(C)]
#[derive(Copy, Clone)]
struct MOUSEINPUT {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct KEYBDINPUT {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
union INPUT_UNION {
    mi: MOUSEINPUT,
    ki: KEYBDINPUT,
    _padding: [u8; 32],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct INPUT {
    r#type: u32,
    u: INPUT_UNION,
}

#[link(name = "user32")]
extern "system" {
    fn SendInput(c_inputs: u32, p_inputs: *const INPUT, cb_size: i32) -> u32;
}

pub struct WindowsInputInjector;

impl WindowsInputInjector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInjector for WindowsInputInjector {
    fn has_accessibility_permission(&self) -> bool {
        true
    }

    fn inject(
        &mut self,
        event: &InputEvent,
        _display_width: u32,
        _display_height: u32,
    ) -> Result<()> {
        let send_mouse = |dx: i32, dy: i32, mouse_data: u32, dw_flags: u32| {
            let input = INPUT {
                r#type: INPUT_MOUSE,
                u: INPUT_UNION {
                    mi: MOUSEINPUT {
                        dx,
                        dy,
                        mouse_data,
                        dw_flags,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            };
            unsafe {
                SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
            }
        };

        let send_vk = |vk: u16, pressed: bool| {
            let input = INPUT {
                r#type: INPUT_KEYBOARD,
                u: INPUT_UNION {
                    ki: KEYBDINPUT {
                        w_vk: vk,
                        w_scan: 0,
                        dw_flags: if pressed { 0 } else { KEYEVENTF_KEYUP },
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            };
            unsafe {
                SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
            }
        };

        match event {
            InputEvent::MouseMove { x_norm, y_norm } => {
                let dx = (x_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                let dy = (y_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                send_mouse(dx, dy, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE);
            }
            InputEvent::MouseButton {
                button,
                pressed,
                x_norm,
                y_norm,
            } => {
                let dx = (x_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                let dy = (y_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                let flag = match (button, pressed) {
                    (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
                    (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
                    (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                    (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
                    (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                };
                send_mouse(dx, dy, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | flag);
            }
            InputEvent::MouseWheel { delta_y, .. } => {
                send_mouse(0, 0, (*delta_y * 120) as u32, MOUSEEVENTF_WHEEL);
            }
            InputEvent::Key {
                key,
                pressed,
                modifiers,
                source_platform,
            } => {
                let mapped =
                    map_modifiers_for_target(*modifiers, *source_platform, OsPlatform::WindowsX64);
                if *pressed {
                    if mapped.ctrl {
                        send_vk(0x11, true);
                    }
                    if mapped.shift {
                        send_vk(0x10, true);
                    }
                    if mapped.alt {
                        send_vk(0x12, true);
                    }
                }
                if let Some(vk) = keycode_to_win_vk(key) {
                    send_vk(vk, *pressed);
                }
                if !*pressed {
                    if mapped.alt {
                        send_vk(0x12, false);
                    }
                    if mapped.shift {
                        send_vk(0x10, false);
                    }
                    if mapped.ctrl {
                        send_vk(0x11, false);
                    }
                }
            }
        }
        Ok(())
    }
}

fn keycode_to_win_vk(key: &KeyCode) -> Option<u16> {
    match key {
        KeyCode::Char(c) => {
            let up = c.to_ascii_uppercase();
            if up.is_ascii_alphanumeric() {
                Some(up as u16)
            } else {
                None
            }
        }
        KeyCode::Enter => Some(0x0D),
        KeyCode::Escape => Some(0x1B),
        KeyCode::Backspace => Some(0x08),
        KeyCode::Tab => Some(0x09),
        KeyCode::Space => Some(0x20),
        KeyCode::ArrowLeft => Some(0x25),
        KeyCode::ArrowUp => Some(0x26),
        KeyCode::ArrowRight => Some(0x27),
        KeyCode::ArrowDown => Some(0x28),
        KeyCode::Delete => Some(0x2E),
        KeyCode::Home => Some(0x24),
        KeyCode::End => Some(0x23),
        KeyCode::PageUp => Some(0x21),
        KeyCode::PageDown => Some(0x22),
        _ => None,
    }
}
