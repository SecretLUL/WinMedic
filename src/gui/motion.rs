//! Motion helpers: Windows animation preference and Fluent easing curves.
//!
//! "Animation effects" switched off in Windows (Settings -> Accessibility ->
//! Visual effects) sets `Theme.reduced-motion = true` in Slint so transitions
//! and progress indicators settle instantaneously with zero motion.

/// What follows the pointer: hover tint.
pub const FAST: f32 = 0.083;
/// A control changing state, and a dialog opening.
pub const NORMAL: f32 = 0.167;
/// A page coming in, and navigation indicators gliding.
pub const SLOW: f32 = 0.25;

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
    !windows_animates()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deceleration_starts_fast_and_ends_at_its_end() {
        assert_eq!(decelerate(0.0), 0.0);
        assert_eq!(decelerate(1.0), 1.0);
        assert!(
            decelerate(0.25) > 0.6,
            "most of the way in the first quarter"
        );
        let steps: Vec<f32> = (0..=20).map(|i| decelerate(i as f32 / 20.0)).collect();
        assert!(steps.windows(2).all(|pair| pair[0] < pair[1]));
    }
}
