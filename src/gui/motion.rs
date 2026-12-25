//! Motion preference and live Windows system theme / locale-font detection.

use crate::config::ThemePreference;
use std::time::{Duration, Instant};

const SYSTEM_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionPreference {
    Normal,
    Reduced,
}

impl MotionPreference {
    pub fn detect() -> Self {
        Self::from_windows_animates(windows_animates())
    }

    pub const fn from_windows_animates(animates: bool) -> Self {
        if animates {
            Self::Normal
        } else {
            Self::Reduced
        }
    }

    pub const fn is_reduced(self) -> bool {
        matches!(self, Self::Reduced)
    }
}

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

/// Read Windows' `AppsUseLightTheme` value; defaults to `true` (dark) if unavailable.
pub fn system_prefers_dark() -> bool {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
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

pub fn contains_cjk_ideographs(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'))
}

pub fn preferred_ui_font_for_locale(locale: &str) -> &'static str {
    let lower = locale.to_ascii_lowercase();
    if ["zh-hant", "zh-tw", "zh-hk", "zh-mo"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        "Microsoft JhengHei UI"
    } else if lower.starts_with("zh") {
        "Microsoft YaHei UI"
    } else {
        "Segoe UI"
    }
}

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
        }
        "Segoe UI"
    })
}

pub const fn resolve_dark_mode_with(pref: ThemePreference, system_dark: bool) -> bool {
    match pref {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_dark,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppearanceState {
    pub dark_mode: bool,
    pub motion: MotionPreference,
}

/// Throttles OS theme/SPI polls and emits DWM titlebar updates only on change.
#[derive(Debug, Default)]
pub struct AppearanceWatcher {
    cached_system_dark: Option<bool>,
    cached_motion: Option<MotionPreference>,
    last_os_check: Option<Instant>,
    applied_dark: Option<bool>,
}

impl AppearanceWatcher {
    pub fn sample(&mut self, pref: ThemePreference) -> AppearanceState {
        self.sample_with(
            pref,
            Instant::now(),
            system_prefers_dark,
            MotionPreference::detect,
        )
    }

    pub fn sample_with(
        &mut self,
        pref: ThemePreference,
        now: Instant,
        read_system_dark: impl FnOnce() -> bool,
        read_motion: impl FnOnce() -> MotionPreference,
    ) -> AppearanceState {
        let should_poll = self
            .last_os_check
            .is_none_or(|last| now.saturating_duration_since(last) >= SYSTEM_POLL_INTERVAL);
        if should_poll || self.cached_motion.is_none() {
            self.cached_motion = Some(read_motion());
            if pref == ThemePreference::System || self.cached_system_dark.is_none() {
                self.cached_system_dark = Some(read_system_dark());
            }
            self.last_os_check = Some(now);
        } else if pref == ThemePreference::System && self.cached_system_dark.is_none() {
            self.cached_system_dark = Some(read_system_dark());
        }
        AppearanceState {
            dark_mode: resolve_dark_mode_with(pref, self.cached_system_dark.unwrap_or(true)),
            motion: self.cached_motion.unwrap_or(MotionPreference::Normal),
        }
    }

    pub fn take_dark_mode_change(&mut self, dark: bool) -> Option<bool> {
        if self.applied_dark == Some(dark) {
            return None;
        }
        self.applied_dark = Some(dark);
        Some(dark)
    }

    pub fn invalidate_applied(&mut self) {
        self.applied_dark = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watcher_tracks_live_system_theme_and_preference_switches() {
        let mut w = AppearanceWatcher::default();
        let t0 = Instant::now();
        let s0 = w.sample_with(
            ThemePreference::System,
            t0,
            || true,
            || MotionPreference::Reduced,
        );
        assert!(s0.dark_mode && s0.motion.is_reduced());
        assert_eq!(w.take_dark_mode_change(s0.dark_mode), Some(true));
        assert_eq!(w.take_dark_mode_change(s0.dark_mode), None);

        let s1 = w.sample_with(
            ThemePreference::Light,
            t0 + Duration::from_millis(100),
            || true,
            || MotionPreference::Normal,
        );
        assert!(!s1.dark_mode && w.take_dark_mode_change(s1.dark_mode) == Some(false));

        let t2 = t0 + Duration::from_secs(2);
        let s2 = w.sample_with(
            ThemePreference::System,
            t2,
            || false,
            || MotionPreference::Normal,
        );
        assert!(!s2.dark_mode && w.take_dark_mode_change(s2.dark_mode).is_none());

        let s3 = w.sample_with(
            ThemePreference::System,
            t2 + Duration::from_secs(2),
            || true,
            || MotionPreference::Normal,
        );
        assert!(s3.dark_mode && w.take_dark_mode_change(s3.dark_mode) == Some(true));

        assert_eq!(
            preferred_ui_font_for_locale("zh-TW"),
            "Microsoft JhengHei UI"
        );
        assert_eq!(preferred_ui_font_for_locale("zh-CN"), "Microsoft YaHei UI");
        assert!(!contains_cjk_ideographs("ÄÖÜäöüß") && contains_cjk_ideographs("中文"));
    }
}
