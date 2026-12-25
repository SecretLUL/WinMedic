//! Shell, core tool locks, and orphaned Image File Execution Options (IFEO)
//! `Debugger` entries.
//!
//! Pure `Winlogon\Shell` and tool/privacy policy rules live in
//! [`crate::modules::windows_rules`]. This module retains online IFEO
//! `Debugger` target probing and re-exports the shared rules for `tweaks`.

use crate::modules::registry_startup::{
    CandidateParseConfig, IMPLICIT_EXECUTABLE_EXTENSIONS, PROGRAM_EXTENSIONS,
    all_candidates_missing, is_executable_gone, parse_command_candidates,
};
use crate::modules::windows_rules::expand_system_root;
pub(super) use crate::modules::windows_rules::policies::{
    APP_PRIVACY_POLICY_KEY, HKCU_SYSTEM_POLICY_KEY, HKCU_WINDOWS_SYSTEM_POLICY_KEY,
    HKLM_SYSTEM_POLICY_KEY, HKLM_WINDOWS_SYSTEM_POLICY_KEY, disable_regedit_policy_hit,
};
pub use crate::modules::windows_rules::policies::{
    POLICY_APP_PRIVACY_CAMERA_ID, POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID, tool_and_privacy_policy_hits,
};
pub(super) use crate::modules::windows_rules::winlogon::WINLOGON_KEY;
use crate::modules::windows_rules::winlogon::{
    WinlogonTarget, is_default_winlogon_shell as shared_is_default_winlogon_shell,
};
use crate::utils::pnp::slug;
use crate::utils::system_info::on_fixed_drive;
use std::path::{Path, PathBuf};

pub(super) const IFEO_BASE_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
pub const IFEO_ID_PREFIX: &str = "tweak_ifeo_";

pub const WINLOGON_SHELL_ID: &str = "tweak_winlogon_shell";

/// Core Windows tools whose IFEO `Debugger` hijack breaks troubleshooting or
/// the desktop itself when the target executable is missing.
pub(super) const IFEO_CORE_TOOLS: &[&str] = &[
    "taskmgr.exe",
    "cmd.exe",
    "regedit.exe",
    "msconfig.exe",
    "powershell.exe",
    "explorer.exe",
];

pub fn ifeo_key(tool: &str) -> String {
    format!(r"{IFEO_BASE_KEY}\{tool}")
}

pub fn ifeo_issue_id(tool: &str) -> String {
    format!("{IFEO_ID_PREFIX}{}", slug(tool))
}

pub fn ifeo_tool_for_issue(issue_id: &str) -> Option<&'static str> {
    IFEO_CORE_TOOLS
        .iter()
        .copied()
        .find(|tool| ifeo_issue_id(tool) == issue_id)
}

/// Return the missing target path if `debugger_value` is an orphaned IFEO
/// `Debugger` pointing to an absolute path on a fixed drive that no longer
/// exists. Returns `None` if the target exists, is empty, uses unknown
/// environment variables, lives on a non-fixed/network drive, or is a bare
/// command name resolved via `PATH`.
pub fn orphaned_debugger_target(
    debugger_value: &str,
    windows_root: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> Option<PathBuf> {
    let parsed = parse_command_candidates(
        debugger_value,
        &CandidateParseConfig {
            primary_extensions: &PROGRAM_EXTENSIONS,
            implicit_extensions: &IMPLICIT_EXECUTABLE_EXTENSIONS,
        },
        |s| expand_system_root(s, windows_root),
    )?;
    // Unknown environment variables anywhere in the candidate path(s) cannot be
    // resolved reliably from an elevated session; fail safe rather than
    // producing a false positive (checking all candidates catches `%VAR%` after
    // spaces in unquoted paths such as `C:\Program Files\%MYAPP%\tool.exe`).
    if parsed
        .candidates
        .iter()
        .any(|candidate| candidate.to_string_lossy().contains('%'))
    {
        return None;
    }
    if !parsed.primary.is_absolute() || !on_fixed_drive(&parsed.primary, drive_type) {
        return None;
    }
    all_candidates_missing(&parsed.candidates, is_executable_gone).then_some(parsed.primary)
}

/// Whether `shell_value` is Windows' standard `explorer.exe` desktop shell.
pub fn is_default_winlogon_shell(shell_value: &str, windows_root: &Path) -> bool {
    shared_is_default_winlogon_shell(shell_value, WinlogonTarget::Online { windows_root })
}

/// Classify a non-default `Winlogon\Shell` value: returns `true` when it is
/// empty or points to a missing executable on a fixed drive (desktop cannot
/// load at all).
pub fn is_winlogon_shell_missing_target(
    shell_value: &str,
    windows_root: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> bool {
    let trimmed = shell_value.trim();
    if trimmed.is_empty() {
        return true;
    }
    orphaned_debugger_target(trimmed, windows_root, drive_type).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::system_info::DRIVE_FIXED;
    use crate::utils::test_tmp::TempDir;

    #[test]
    fn unquoted_paths_ignore_dir_prefixes_but_respect_prefix_exes() {
        let dir = TempDir::new("shell_tools_dir_prefix");
        let win = dir.create_dir("Windows");
        let _prefix_dir = dir.create_dir("Program Files");
        let present = dir
            .create_dir(r"Program Files (x86)\PresentApp")
            .join("app.exe");
        std::fs::write(&present, b"MZ").unwrap();
        let missing = dir.join(r"Program Files (x86)\OldApp\old.exe");
        let fixed = |_: char| DRIVE_FIXED;
        let missing_cmd = format!("{} --tray", missing.display());
        let present_cmd = format!("{} --tray", present.display());

        assert_eq!(
            orphaned_debugger_target(&missing_cmd, &win, &fixed),
            Some(missing)
        );
        assert!(is_winlogon_shell_missing_target(&missing_cmd, &win, &fixed));
        assert_eq!(orphaned_debugger_target(&present_cmd, &win, &fixed), None);
        assert!(!is_winlogon_shell_missing_target(
            &present_cmd,
            &win,
            &fixed
        ));

        // Real executable at a space prefix (Program Files.exe) means Windows runs it.
        std::fs::write(dir.join("Program Files.exe"), b"MZ").unwrap();
        assert_eq!(orphaned_debugger_target(&missing_cmd, &win, &fixed), None);
        assert!(!is_winlogon_shell_missing_target(
            &missing_cmd,
            &win,
            &fixed
        ));
    }

    #[test]
    fn env_var_failsafe_applies_across_entire_path() {
        let dir = TempDir::new("shell_tools_env_var");
        let win = dir.create_dir("Windows");
        let _prefix_dir = dir.create_dir("Program Files");
        let fixed = |_: char| DRIVE_FIXED;
        let root = dir.path().display();

        for cmd in [
            format!(r"{root}\Program Files\%CUSTOM_APP%\debugger.exe"),
            format!(r"{root}\Program Files (x86)\My Tools\%LOCALAPPDATA%\shell.exe --minimized"),
            r"%SystemRoot%\System32\%CUSTOM%\missing.exe".to_string(),
            r"%LOCALAPPDATA%\My App\missing.exe".to_string(),
            format!(r#""{root}\Program Files\%CUSTOM%\debugger.exe" /t"#),
        ] {
            assert_eq!(orphaned_debugger_target(&cmd, &win, &fixed), None, "{cmd}");
            assert!(
                !is_winlogon_shell_missing_target(&cmd, &win, &fixed),
                "{cmd}"
            );
        }

        let missing_quoted = dir.join(r"Program Files\OldApp\missing.exe");
        assert_eq!(
            orphaned_debugger_target(
                &format!(r#""{}" %1"#, missing_quoted.display()),
                &win,
                &fixed
            ),
            Some(missing_quoted)
        );
        assert_eq!(
            orphaned_debugger_target(r"%SystemRoot%\System32\missing_debugger.exe", &win, &fixed),
            Some(win.join(r"System32\missing_debugger.exe"))
        );
    }
}
