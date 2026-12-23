//! Shared temporary user profile (`.bak` bug, `Users\TEMP*`, and `State` flag)
//! detection for both online `HKLM\SOFTWARE` and offline mounted `SOFTWARE` hives.

use crate::utils::registry::{RegKeyValues, expand_hive};

/// Subkey path under `HKLM\SOFTWARE` (or an offline mounted `SOFTWARE` hive).
pub const PROFILE_LIST_SUBKEY: &str = r"Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Full online registry key path for `ProfileList`.
pub const PROFILE_LIST_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// `ProfileList\<SID>\State` bit indicating a temporary profile was assigned.
pub const STATE_TEMP_PROFILE: u64 = 0x0800;

/// `ProfileList\<SID>\State` bit seen on detached/corrupted `.bak` profile keys.
pub const STATE_DETACHED_BACKUP: u64 = 0x8000;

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

    /// Format structured evidence lines for offline diagnostics.
    pub fn format_offline_evidence(&self) -> String {
        let mut lines = Vec::new();
        for (sid, path) in &self.bak_entries {
            let shown = path.as_deref().unwrap_or("<unknown>");
            lines.push(format!(
                "Backup profile key: {sid} (ProfileImagePath={shown})"
            ));
        }
        for (sid, path, state) in &self.temp_entries {
            let shown = path.as_deref().unwrap_or("<unknown>");
            if let Some(bits) = state {
                lines.push(format!(
                    "Temporary profile key: {sid} (ProfileImagePath={shown}, State=0x{bits:X})"
                ));
            } else {
                lines.push(format!(
                    "Temporary profile key: {sid} (ProfileImagePath={shown})"
                ));
            }
        }
        lines.join("\n")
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

fn classify_profile_entry(
    subkey: &str,
    entry: &RegKeyValues,
    bak_entries: &mut Vec<(String, Option<String>)>,
    temp_entries: &mut Vec<(String, Option<String>, Option<u64>)>,
) {
    // Direct child SID keys only (ignore nested subkeys, if any).
    if subkey.contains('\\') || subkey.is_empty() {
        return;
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
        return;
    }

    let path_is_temp = image_path.as_deref().is_some_and(is_temp_profile_path);
    let state_is_temp = state.is_some_and(|bits| {
        (bits & STATE_TEMP_PROFILE) != 0 || (bits & STATE_DETACHED_BACKUP) != 0
    });

    if path_is_temp || state_is_temp {
        temp_entries.push((subkey.to_string(), image_path, state));
    }
}

/// Inspect `reg query <profile_list_key> /s` results for `.bak` profile keys,
/// `Users\TEMP*` redirects, or temporary-profile `State` bits (`0x0800`/`0x8000`).
pub fn find_temp_profile_under(
    keys: &[RegKeyValues],
    profile_list_key: &str,
) -> Option<TempProfileFinding> {
    let prefix = format!(r"{}\", expand_hive(profile_list_key));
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
        classify_profile_entry(subkey, entry, &mut bak_entries, &mut temp_entries);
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

/// Inspect online `HKLM\SOFTWARE\...\ProfileList` query results.
pub fn find_temp_profile(keys: &[RegKeyValues]) -> Option<TempProfileFinding> {
    find_temp_profile_under(keys, PROFILE_LIST_KEY)
}

/// Inspect `ProfileList` query results under any hive mount prefix (such as
/// `HKEY_LOCAL_MACHINE\WinMedicOffline_<id>_SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>`).
pub fn find_temp_profile_any_mount(keys: &[RegKeyValues]) -> Option<TempProfileFinding> {
    let marker = format!(r"\{PROFILE_LIST_SUBKEY}\").to_ascii_lowercase();
    let mut bak_entries = Vec::new();
    let mut temp_entries = Vec::new();

    for entry in keys {
        let full = expand_hive(&entry.key);
        let lower = full.to_ascii_lowercase();
        let Some(pos) = lower.find(&marker) else {
            continue;
        };
        let subkey = &full[pos + marker.len()..];
        classify_profile_entry(subkey, entry, &mut bak_entries, &mut temp_entries);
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
