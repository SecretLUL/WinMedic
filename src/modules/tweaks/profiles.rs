//! Temporary Windows user profile (`.bak` bug) detection.
//!
//! When Windows cannot load a user's `NTUSER.DAT` hive at sign-in (often after
//! an update or locked file), it renames the user's SID key under `ProfileList`
//! to `<SID>.bak` and signs the user into a temporary profile (`C:\Users\TEMP`).
//!
//! WinMedic NEVER deletes or mutates user profile keys automatically because a
//! mistake risks profile loss. Instead, it raises a clear, reassuring
//! advice-only finding explaining that the user's personal files remain intact
//! in their original profile folder and listing safe recovery steps.

use crate::utils::registry::{RegKeyValues, expand_hive};

pub(super) const PROFILE_LIST_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
pub const TEMP_PROFILE_ID: &str = "tweak_temp_user_profile";

/// `ProfileList\<SID>\State` bit indicating a temporary profile was assigned.
const STATE_TEMP_PROFILE: u64 = 0x0800;
/// `ProfileList\<SID>\State` bit seen on detached/corrupted `.bak` profile keys.
const STATE_DETACHED_BACKUP: u64 = 0x8000;

/// Detected evidence of a temporary user profile or `.bak` profile key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempProfileFinding {
    /// Subkeys ending in `.bak` along with their `ProfileImagePath` if present.
    pub bak_entries: Vec<(String, Option<String>)>,
    /// Active temporary profile subkeys (`\Users\TEMP...` or `State` temp flag).
    pub temp_entries: Vec<(String, Option<String>, Option<u64>)>,
}

impl TempProfileFinding {
    /// Original user profile folders preserved on `.bak` entries, if known.
    pub fn original_folders(&self) -> Vec<&str> {
        self.bak_entries
            .iter()
            .filter_map(|(_, path)| path.as_deref())
            .filter(|path| !path.trim().is_empty())
            .collect()
    }
}

/// Whether `profile_image_path` points to a Windows temporary user profile
/// folder (`...\Users\TEMP` or `...\Users\TEMP.<suffix>`).
pub fn is_temp_profile_path(profile_image_path: &str) -> bool {
    let normalized = profile_image_path.trim().trim_end_matches(['\\', '/']);
    let Some((parent, leaf)) = normalized.rsplit_once(['\\', '/']) else {
        return false;
    };
    let parent_leaf = parent
        .rsplit_once(['\\', '/'])
        .map_or(parent, |(_, tail)| tail);
    if !parent_leaf.eq_ignore_ascii_case("Users") {
        return false;
    }
    leaf.eq_ignore_ascii_case("TEMP")
        || (leaf.len() > 5
            && leaf
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("TEMP."))
            && !leaf[5..].is_empty())
}

/// Inspect `reg query ...ProfileList /s` results for `.bak` profile keys or
/// temporary user profiles.
pub fn find_temp_profile(keys: &[RegKeyValues]) -> Option<TempProfileFinding> {
    let prefix = format!("{}\\", expand_hive(PROFILE_LIST_KEY));
    let mut bak_entries = Vec::new();
    let mut temp_entries = Vec::new();

    for entry in keys {
        let full = expand_hive(&entry.key);
        if full.len() <= prefix.len()
            || !full
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(&prefix))
        {
            continue;
        }
        let subkey = &full[prefix.len()..];
        // Direct child SID keys only (ignore nested subkeys, if any).
        if subkey.contains('\\') || subkey.is_empty() {
            continue;
        }

        let image_path = entry
            .value("ProfileImagePath")
            .map(|v| v.data.trim().to_string())
            .filter(|s| !s.is_empty());
        let state = entry.value("State").and_then(|v| v.number());

        if subkey.len() > 4
            && subkey
                .get(subkey.len() - 4..)
                .is_some_and(|s| s.eq_ignore_ascii_case(".bak"))
        {
            bak_entries.push((subkey.to_string(), image_path));
            continue;
        }

        let path_is_temp = image_path.as_deref().is_some_and(is_temp_profile_path);
        let state_is_temp = state.is_some_and(|bits| {
            (bits & STATE_TEMP_PROFILE) != 0 || (bits & STATE_DETACHED_BACKUP) != 0
        });

        if path_is_temp || state_is_temp {
            temp_entries.push((subkey.to_string(), image_path, state));
        }
    }

    if bak_entries.is_empty() && temp_entries.is_empty() {
        None
    } else {
        Some(TempProfileFinding {
            bak_entries,
            temp_entries,
        })
    }
}
