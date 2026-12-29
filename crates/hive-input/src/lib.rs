use anyhow::Result;
use hive_core::{InputEvent, ModifierMask, OsPlatform};

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

pub trait InputInjector: Send {
    fn has_accessibility_permission(&self) -> bool;
    fn inject(&mut self, event: &InputEvent, display_width: u32, display_height: u32) -> Result<()>;
}

/// Converts Ctrl <-> Cmd modifiers when controlling across Windows and macOS (Blueprint Section 5.1).
pub fn map_modifiers_for_target(
    modifiers: ModifierMask,
    source: OsPlatform,
    target: OsPlatform,
) -> ModifierMask {
    if source == target {
        return modifiers;
    }

    match (source, target) {
        (OsPlatform::WindowsX64 | OsPlatform::Linux, OsPlatform::MacOsArm64) => ModifierMask {
            shift: modifiers.shift,
            ctrl: modifiers.meta,
            alt: modifiers.alt,
            meta: modifiers.ctrl,
        },
        (OsPlatform::MacOsArm64, OsPlatform::WindowsX64 | OsPlatform::Linux) => ModifierMask {
            shift: modifiers.shift,
            ctrl: modifiers.meta,
            alt: modifiers.alt,
            meta: modifiers.ctrl,
        },
        _ => modifiers,
    }
}

/// In-memory injector used for tests and headless verification.
#[derive(Default)]
pub struct RecordingInputInjector {
    pub events: Vec<InputEvent>,
}

impl InputInjector for RecordingInputInjector {
    fn has_accessibility_permission(&self) -> bool {
        true
    }

    fn inject(
        &mut self,
        event: &InputEvent,
        _display_width: u32,
        _display_height: u32,
    ) -> Result<()> {
        self.events.push(event.clone());
        Ok(())
    }
}

pub fn create_default_injector() -> Box<dyn InputInjector> {
    #[cfg(target_os = "macos")]
    {
        let inj = macos::MacOsInputInjector::new();
        if inj.has_accessibility_permission() {
            return Box::new(inj);
        }
        tracing::warn!("macOS Accessibility TCC permission not granted; using recording dry-run injector");
    }
    #[cfg(target_os = "windows")]
    {
        return Box::new(windows::WindowsInputInjector::new());
    }
    Box::new(RecordingInputInjector::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ctrl_to_cmd_and_cmd_to_ctrl_across_platforms() {
        let win_copy = ModifierMask {
            ctrl: true,
            ..Default::default()
        };
        let mac_mapped =
            map_modifiers_for_target(win_copy, OsPlatform::WindowsX64, OsPlatform::MacOsArm64);
        assert!(mac_mapped.meta);
        assert!(!mac_mapped.ctrl);

        let back_to_win =
            map_modifiers_for_target(mac_mapped, OsPlatform::MacOsArm64, OsPlatform::WindowsX64);
        assert!(back_to_win.ctrl);
        assert!(!back_to_win.meta);
    }
}
