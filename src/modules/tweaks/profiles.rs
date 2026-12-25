//! Temporary Windows user profile (`.bak` bug) re-exports from `windows_rules::profiles`.

use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::Unchecked;
pub(super) use crate::modules::windows_rules::profiles::PROFILE_LIST_KEY;
pub use crate::modules::windows_rules::profiles::{
    TempProfileFinding, find_temp_profile, is_temp_profile_path,
};
use crate::utils::registry::{RegView, SafeRegistry};

pub const TEMP_PROFILE_ID: &str = "tweak_temp_user_profile";
pub(super) const PROFILES_NOT_CHECKED: &str =
    "User profile status was not checked: ProfileList could not be read.";

pub(super) async fn scan(safe: &SafeRegistry, not_checked: &Unchecked) -> Vec<Issue> {
    let Ok(opt) = safe
        .query_key(PROFILE_LIST_KEY, RegView::Default, true)
        .await
    else {
        not_checked.push(PROFILES_NOT_CHECKED);
        return vec![];
    };
    let Some(f) = opt.as_deref().and_then(find_temp_profile) else {
        return vec![];
    };
    let orig = f.original_folders();
    let files_note = if orig.is_empty() {
        "Your personal files remain in your original folder under C:\\Users\\.".into()
    } else {
        format!("Your personal files remain in {}.", orig.join(", "))
    };
    let mut details: Vec<_> = f
        .bak_entries
        .iter()
        .map(|(k, p)| {
            format!(
                "{PROFILE_LIST_KEY}\\{k} -> {}",
                p.as_deref().unwrap_or("(none)")
            )
        })
        .collect();
    details.extend(f.temp_entries.iter().map(|(k, p, s)| {
        format!(
            "{PROFILE_LIST_KEY}\\{k} -> {} (State: {})",
            p.as_deref().unwrap_or("(none)"),
            s.map_or("unknown".into(), |x| format!("0x{x:x}"))
        )
    }));
    vec![
        super::tweak_issue(
            TEMP_PROFILE_ID,
            "Windows signed in with a temporary user profile",
            Severity::Critical,
            RiskScore::Low,
            format!("Temporary profile or '.bak' entry found in ProfileList. {files_note} WinMedic never modifies profile keys automatically."),
            details.join("\n"),
            "Restart Windows first, verify your files in C:\\Users, and back them up before any ProfileList changes",
            vec![
                "By hand: Save new files outside the temporary profile, then restart Windows.".into(),
                format!("By hand: Verify your personal files are still in {}.", if orig.is_empty() { r"C:\Users\<YourUsername>".into() } else { orig.join(", ") }),
                "By hand: If it persists, use another admin account to back up ProfileList, remove the temporary SID key, rename the .bak key back, and set State=0 and RefCount=0.".into(),
            ],
        )
        .with_advice_only(),
    ]
}
