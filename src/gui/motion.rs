//! Motion helpers and live Windows system theme / accessibility detection.
//!
//! - "Animation effects" switched off in Windows (`SPI_GETCLIENTAREAANIMATION`
//!   in Settings -> Accessibility -> Visual effects) yields
//!   [`MotionPreference::Reduced`] and sets `Theme.reduced-motion = true` in
//!   Slint so transitions and progress indicators settle instantaneously.
//! - Windows' app theme (`HKCU\...\Themes\Personalize\AppsUseLightTheme`) is
//!   polled read-only so [`ThemePreference::System`] follows Windows live.

use crate::config::ThemePreference;
use std::time::{Duration, Instant};

/// What follows the pointer: hover tint.
pub const FAST: f32 = 0.083;
/// A control changing state, and a dialog opening.
pub const NORMAL: f32 = 0.167;
/// A page coming in, and navigation indicators gliding.
pub const SLOW: f32 = 0.25;

/// Minimum interval between read-only registry / SPI polls for live system
/// theme and reduced-motion changes.
const SYSTEM_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// User preference for UI animations derived from Windows settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionPreference {
    /// Animations are enabled in Windows.
    Normal,
    /// Animations are disabled ("Animation effects" off or RDP session).
    Reduced,
}

impl MotionPreference {
    /// Detect the current Windows animation preference via
    /// `SPI_GETCLIENTAREAANIMATION`.
    pub fn detect() -> Self {
        Self::from_windows_animates(windows_animates())
    }

    /// Convert a raw `windows_animates` boolean into a [`MotionPreference`].
    pub const fn from_windows_animates(animates: bool) -> Self {
        if animates {
            Self::Normal
        } else {
            Self::Reduced
        }
    }

    /// True when WinMedic should suppress motion and animations.
    pub const fn is_reduced(self) -> bool {
        matches!(self, Self::Reduced)
    }
}

/// Fast at the start, slow into the end: how Windows 11 brings things in.
pub fn decelerate(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(4)
}

/// Whether Windows shows animations ("Animation effects" in Settings). A
/// remote desktop session has them off as well.
pub fn windows_animates() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
        };
        let mut on: i32 = 1;
        let read = unsafe {
            SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0)
        };
        read == 0 || on != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// True when WinMedic should suppress motion and animations.
pub fn reduced_motion() -> bool {
    MotionPreference::detect().is_reduced()
}

/// Read Windows' current `AppsUseLightTheme` registry value (read-only).
///
/// Returns `true` when Windows prefers dark mode (`AppsUseLightTheme == 0`),
/// `false` for light mode, and defaults to `true` (dark) if unavailable.
pub fn system_prefers_dark() -> bool {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            && let Ok(val) = key.get_value::<u32, _>("AppsUseLightTheme")
        {
            return val == 0;
        }
        true
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Returns `true` when `text` contains any CJK Unified Ideographs (including
/// Extension A), used to switch the Windows UI font from `Segoe UI` to
/// `Microsoft YaHei UI` on non-Chinese locales so Simplified/Traditional Han
/// user data (file paths, finding titles, status text) renders without missing
/// glyphs in Slint's software renderer.
pub fn contains_cjk_ideographs(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'))
}

/// Pick the UI font family for a Windows BCP-47 locale tag.
///
/// Defaults to `Segoe UI` for Latin/European locales, and switches to Windows'
/// native Chinese UI font on `zh-*` locales so Simplified/Traditional Han
/// glyphs render without fallback gaps in Slint's software renderer.
pub fn preferred_ui_font_for_locale(locale: &str) -> &'static str {
    let lower = locale.to_ascii_lowercase();
    if lower.starts_with("zh-hant")
        || lower.starts_with("zh-tw")
        || lower.starts_with("zh-hk")
        || lower.starts_with("zh-mo")
    {
        "Microsoft JhengHei UI"
    } else if lower.starts_with("zh") {
        "Microsoft YaHei UI"
    } else {
        "Segoe UI"
    }
}

/// Cached UI font family for the current Windows user locale.
pub fn preferred_ui_font() -> &'static str {
    use std::sync::OnceLock;
    static FONT: OnceLock<&'static str> = OnceLock::new();
    FONT.get_or_init(|| {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
            // LOCALE_NAME_MAX_LENGTH = 85
            let mut buf = [0u16; 85];
            let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
            if len > 1 {
                let locale = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
                return preferred_ui_font_for_locale(&locale);
            }
            "Segoe UI"
        }
        #[cfg(not(windows))]
        {
            "Segoe UI"
        }
    })
}

/// Resolve [`ThemePreference`] using an explicit `system_dark` value.
pub const fn resolve_dark_mode_with(pref: ThemePreference, system_dark: bool) -> bool {
    match pref {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_dark,
    }
}

/// Resolve [`ThemePreference`] to an active dark-mode boolean.
pub fn resolve_dark_mode(pref: ThemePreference) -> bool {
    match pref {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_prefers_dark(),
    }
}

/// Snapshot of resolved OS appearance settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppearanceState {
    pub dark_mode: bool,
    pub motion: MotionPreference,
}

/// Tracks the effective dark/light theme and reduced-motion preference so
/// Windows registry / SPI queries stay throttled and DWM titlebar updates only
/// fire on startup or when the resolved value actually changes.
#[derive(Debug)]
pub struct AppearanceWatcher {
    cached_system_dark: Option<bool>,
    cached_motion: Option<MotionPreference>,
    last_os_check: Option<Instant>,
    applied_dark: Option<bool>,
}

impl Default for AppearanceWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AppearanceWatcher {
    pub fn new() -> Self {
        Self {
            cached_system_dark: None,
            cached_motion: None,
            last_os_check: None,
            applied_dark: None,
        }
    }

    /// Resolve the current appearance, refreshing OS values at most once per
    /// [`SYSTEM_POLL_INTERVAL`] (or immediately on the first call).
    pub fn sample(&mut self, pref: ThemePreference) -> AppearanceState {
        self.sample_with(
            pref,
            Instant::now(),
            system_prefers_dark,
            MotionPreference::detect,
        )
    }

    /// Testable core of [`Self::sample`] with injectable clock and OS readers.
    pub fn sample_with(
        &mut self,
        pref: ThemePreference,
        now: Instant,
        read_system_dark: impl FnOnce() -> bool,
        read_motion: impl FnOnce() -> MotionPreference,
    ) -> AppearanceState {
        let should_poll_os = self
            .last_os_check
            .is_none_or(|last| now.saturating_duration_since(last) >= SYSTEM_POLL_INTERVAL);

        if should_poll_os || self.cached_motion.is_none() {
            self.cached_motion = Some(read_motion());
            if pref == ThemePreference::System || self.cached_system_dark.is_none() {
                self.cached_system_dark = Some(read_system_dark());
            }
            self.last_os_check = Some(now);
        } else if pref == ThemePreference::System && self.cached_system_dark.is_none() {
            self.cached_system_dark = Some(read_system_dark());
        }

        let system_dark = self.cached_system_dark.unwrap_or(true);
        let dark_mode = resolve_dark_mode_with(pref, system_dark);
        let motion = self.cached_motion.unwrap_or(MotionPreference::Normal);

        AppearanceState { dark_mode, motion }
    }

    /// Returns `Some(dark)` when the resolved dark-mode state differs from the
    /// last value applied to the native titlebar (including on the first call).
    pub fn take_dark_mode_change(&mut self, dark: bool) -> Option<bool> {
        if self.applied_dark == Some(dark) {
            return None;
        }
        self.applied_dark = Some(dark);
        Some(dark)
    }

    /// Force the next [`Self::take_dark_mode_change`] to emit (e.g. after a new
    /// HWND becomes available).
    pub fn invalidate_applied(&mut self) {
        self.applied_dark = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decelerate_motion_theme_and_font_helpers() {
        assert_eq!((decelerate(0.0), decelerate(1.0)), (0.0, 1.0));
        assert!(decelerate(0.25) > 0.6);
        let steps: Vec<f32> = (0..=20).map(|i| decelerate(i as f32 / 20.0)).collect();
        assert!(steps.windows(2).all(|p| p[0] < p[1]));

        assert!(MotionPreference::from_windows_animates(false).is_reduced());
        assert!(!MotionPreference::from_windows_animates(true).is_reduced());

        for (pref, sys_dark, expected) in [
            (ThemePreference::Dark, false, true),
            (ThemePreference::Light, true, false),
            (ThemePreference::System, true, true),
            (ThemePreference::System, false, false),
        ] {
            assert_eq!(resolve_dark_mode_with(pref, sys_dark), expected);
        }

        for (locale, font) in [
            ("en-US", "Segoe UI"),
            ("de-DE", "Segoe UI"),
            ("zh-CN", "Microsoft YaHei UI"),
            ("zh-Hans-SG", "Microsoft YaHei UI"),
            ("zh-TW", "Microsoft JhengHei UI"),
            ("zh-Hant-HK", "Microsoft JhengHei UI"),
        ] {
            assert_eq!(preferred_ui_font_for_locale(locale), font);
        }
        assert!(!contains_cjk_ideographs("Systemprüfung ÄÖÜäöüß"));
        assert!(contains_cjk_ideographs("中文测试") && contains_cjk_ideographs("日本語テスト"));
    }

    #[test]
    fn watcher_tracks_live_system_theme_and_preference_switches() {
        let mut watcher = AppearanceWatcher::new();
        let t0 = Instant::now();

        let s0 = watcher.sample_with(
            ThemePreference::System,
            t0,
            || true,
            || MotionPreference::Reduced,
        );
        assert!(s0.dark_mode && s0.motion == MotionPreference::Reduced);
        assert_eq!(watcher.take_dark_mode_change(s0.dark_mode), Some(true));
        assert_eq!(watcher.take_dark_mode_change(s0.dark_mode), None);

        let s1 = watcher.sample_with(
            ThemePreference::Light,
            t0 + Duration::from_millis(100),
            || true,
            || MotionPreference::Normal,
        );
        assert!(!s1.dark_mode);
        assert_eq!(watcher.take_dark_mode_change(s1.dark_mode), Some(false));

        let t2 = t0 + Duration::from_secs(2);
        let s2 = watcher.sample_with(
            ThemePreference::System,
            t2,
            || false,
            || MotionPreference::Normal,
        );
        assert!(!s2.dark_mode && watcher.take_dark_mode_change(s2.dark_mode).is_none());

        let s3 = watcher.sample_with(
            ThemePreference::System,
            t2 + Duration::from_secs(2),
            || true,
            || MotionPreference::Normal,
        );
        assert!(s3.dark_mode && watcher.take_dark_mode_change(s3.dark_mode) == Some(true));
    }
}
