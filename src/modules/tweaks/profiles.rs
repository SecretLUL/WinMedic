//! Temporary Windows user profile (`.bak` bug) detection.
//!
//! Pure `ProfileList` evaluation lives in [`crate::modules::windows_rules::profiles`]
//! so online tweaks and offline WinRE checks share one implementation.

pub(super) use crate::modules::windows_rules::profiles::PROFILE_LIST_KEY;
pub use crate::modules::windows_rules::profiles::{
    TempProfileFinding, find_temp_profile, is_temp_profile_path,
};

pub const TEMP_PROFILE_ID: &str = "tweak_temp_user_profile";
