//! The window's size follows the mode.
//!
//! Easy mode is one short column, so the window is locked at its smallest size
//! (`960 x 640`) and cannot be resized or maximized. Advanced mode hands the
//! window back, at the size or maximized state it had before Easy mode locked
//! it.
//!
//! A screen too small for that size (e.g. 1920 x 1080 at 175% leaves about
//! 1097 x 617 logical pixels) gets a maximized window that can be resized in
//! either mode.

/// The smallest window every view fits in (logical pixels).
pub const MIN_SIZE: (f32, f32) = (960.0, 640.0);

/// Room the title bar and the taskbar take from the screen, in logical pixels.
const SCREEN_CHROME: (f32, f32) = (16.0, 90.0);

/// Where the window was, so that leaving Easy mode can put it back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geometry {
    pub size: (f32, f32),
    pub maximized: bool,
    /// The screen the window is on, in logical pixels, once known.
    pub monitor: Option<(f32, f32)>,
    /// Pixels per logical point on that screen: 2.0 at 200% scaling.
    pub scale: f32,
}

/// Toolkit-neutral window commands produced by [`WindowLock::commands`].
/// Phase 2 translates these to Slint/Win32 window calls.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WindowCommand {
    MinInnerSize((f32, f32)),
    InnerSize((f32, f32)),
    Resizable(bool),
    Maximized(bool),
    EnableMaximizeButton(bool),
}

impl Geometry {
    /// Whether [`MIN_SIZE`] fits on the screen. An unknown screen is taken to
    /// fit; the window is set up again once it is known.
    fn min_size_fits(&self) -> bool {
        self.monitor.is_none_or(|(sx, sy)| {
            sx >= MIN_SIZE.0 + SCREEN_CHROME.0 && sy >= MIN_SIZE.1 + SCREEN_CHROME.1
        })
    }

    /// `1600 1000 0`: width, height and whether it was maximized.
    pub fn stored(&self) -> String {
        format!(
            "{} {} {}",
            self.size.0.round(),
            self.size.1.round(),
            u8::from(self.maximized)
        )
    }

    /// What [`Self::stored`] wrote. Anything else, a size no window has
    /// included, is no geometry.
    pub fn from_stored(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        let width: f32 = parts.next()?.parse().ok()?;
        let height: f32 = parts.next()?.parse().ok()?;
        let maximized = match parts.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let sane = |length: f32, least: f32| (least..=16384.0).contains(&length);
        (parts.next().is_none() && sane(width, MIN_SIZE.0) && sane(height, MIN_SIZE.1)).then_some(
            Self {
                size: (width, height),
                maximized,
                monitor: None,
                scale: 1.0,
            },
        )
    }
}

/// Which mode the window was last set up for.
#[derive(Debug, Default)]
pub struct WindowLock {
    applied: Option<(bool, bool, f32)>,
    before_lock: Option<Geometry>,
}

impl WindowLock {
    /// The lock of a window that opens in Easy mode, with the geometry the
    /// Advanced window had when the last session ended in Easy mode.
    pub fn remembering(advanced_window: Option<Geometry>) -> Self {
        Self {
            applied: None,
            before_lock: advanced_window,
        }
    }

    /// The Advanced window's geometry while Easy mode has the window locked,
    /// for the next session.
    pub fn kept(&self) -> Option<Geometry> {
        self.before_lock
    }

    /// What the window has to be told to match `advanced`: nothing while it
    /// already does.
    pub fn commands(&mut self, advanced: bool, current: Option<Geometry>) -> Vec<WindowCommand> {
        let fits = current.is_none_or(|c| c.min_size_fits());
        let scale = current
            .map(|c| c.scale)
            .or(self.applied.map(|(_, _, scale)| scale))
            .unwrap_or(1.0);
        if self.applied == Some((advanced, fits, scale)) {
            return Vec::new();
        }
        let was_advanced = self.applied.map(|(mode, _, _)| mode);
        self.applied = Some((advanced, fits, scale));

        if !fits {
            let (sx, sy) = current.and_then(|c| c.monitor).unwrap_or(MIN_SIZE);
            let smallest = (
                (sx - SCREEN_CHROME.0).min(MIN_SIZE.0),
                (sy - SCREEN_CHROME.1).min(MIN_SIZE.1),
            );
            return vec![
                WindowCommand::MinInnerSize(smallest),
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
                WindowCommand::Maximized(true),
            ];
        }

        if advanced {
            if was_advanced == Some(true) {
                return vec![WindowCommand::MinInnerSize(MIN_SIZE)];
            }
            let mut commands = vec![
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
            ];
            match self.before_lock.take() {
                Some(before) if before.maximized => commands.push(WindowCommand::Maximized(true)),
                Some(before) => commands.push(WindowCommand::InnerSize(before.size)),
                None => {}
            }
            commands
        } else {
            if was_advanced == Some(true) || (was_advanced.is_none() && self.before_lock.is_none())
            {
                self.before_lock = current;
            }
            vec![
                WindowCommand::MinInnerSize(MIN_SIZE),
                WindowCommand::Maximized(false),
                WindowCommand::Resizable(false),
                WindowCommand::EnableMaximizeButton(false),
                WindowCommand::InnerSize(MIN_SIZE),
            ]
        }
    }
}

/// Apply Windows 11 DWM dark-mode titlebar attribute to an HWND.
/// Safe no-op on non-Windows or unsupported builds.
#[cfg(windows)]
pub fn apply_dwm_dark_titlebar(hwnd: isize, dark: bool) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;

    // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Windows 10 2004+ / Windows 11)
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    let value: i32 = i32::from(dark);
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd as HWND,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(width: f32, height: f32) -> Option<Geometry> {
        Some(Geometry {
            size: (width, height),
            maximized: false,
            monitor: Some((1920.0, 1080.0)),
            scale: 1.0,
        })
    }

    fn resizable(commands: &[WindowCommand]) -> Option<bool> {
        commands.iter().find_map(|c| match c {
            WindowCommand::Resizable(on) => Some(*on),
            _ => None,
        })
    }

    #[test]
    fn easy_mode_locks_and_advanced_restores_geometry() {
        let mut lock = WindowLock::default();
        let easy = lock.commands(false, at(1600.0, 1000.0));
        assert_eq!(resizable(&easy), Some(false));
        assert!(easy.contains(&WindowCommand::InnerSize(MIN_SIZE)));
        assert!(easy.contains(&WindowCommand::EnableMaximizeButton(false)));

        let adv = lock.commands(true, at(MIN_SIZE.0, MIN_SIZE.1));
        assert_eq!(resizable(&adv), Some(true));
        assert!(adv.contains(&WindowCommand::InnerSize((1600.0, 1000.0))));
        assert!(adv.contains(&WindowCommand::EnableMaximizeButton(true)));
    }

    #[test]
    fn geometry_storage_round_trips_and_rejects_bad_values() {
        let g = Geometry::from_stored("1600 1000 0").unwrap();
        assert_eq!(g.stored(), "1600 1000 0");
        assert!(!g.maximized);
        assert!(Geometry::from_stored("2560 1400 1").unwrap().maximized);
        for bad in ["", "1600", "10 10 0", "NaN 1000 0", "1600 1000 2"] {
            assert_eq!(Geometry::from_stored(bad), None);
        }
    }
}
