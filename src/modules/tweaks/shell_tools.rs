//! Shell, core tool locks, and orphaned Image File Execution Options (IFEO)
//! `Debugger` entries.
//!
//! Pure `Winlogon\Shell` and tool/privacy policy rules live in
//! [`crate::modules::windows_rules`]. This module retains online IFEO
//! `Debugger` target probing and re-exports the shared rules for `tweaks`.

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

/// Extensions Windows tries when an executable path omits its extension.
const IMPLICIT_EXTENSIONS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];

/// Extensions used to recognize the executable prefix in an unquoted command.
const PROGRAM_EXTENSIONS: [&str; 5] = [".exe", ".com", ".bat", ".cmd", ".vbs"];

/// Whether Windows says no runnable file exists at `path`.
///
/// Confirmed missing paths (`ErrorKind::NotFound`) and confirmed directories
/// (`meta.is_dir()`) count as absent because Windows `CreateProcessW` skips
/// directories when probing unquoted space-delimited prefixes (for example
/// `C:\Program Files` while resolving `C:\Program Files (x86)\OldApp\old.exe`).
/// Any other metadata error (permission denied, locked BitLocker volume,
/// damaged file system, invalid path syntax, or an App Execution Alias
/// reparse point) fails closed (`false`) so working entries are never falsely
/// flagged.
fn is_executable_gone(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_dir(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

fn has_illegal_path_char(token: &str) -> bool {
    token
        .chars()
        .any(|c| matches!(c, ':' | '?' | '*' | '<' | '>' | '"' | '|'))
}

fn word_ends(command: &str) -> impl Iterator<Item = usize> + '_ {
    command
        .char_indices()
        .filter(|&(at, c)| {
            c.is_whitespace() && !command[..at].ends_with(char::is_whitespace) && at > 0
        })
        .map(|(at, _)| at)
        .chain(std::iter::once(command.len()))
}

/// Primary target path and every candidate executable path Windows could invoke
/// for a command line.
fn debugger_candidates(command: &str, windows_root: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let trimmed = command.trim();
    let (primary, named): (String, Vec<String>) = match trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.split_once('"'))
    {
        Some((quoted, _)) => {
            let expanded = expand_system_root(quoted, windows_root);
            if expanded.is_empty() {
                return None;
            }
            (expanded.clone(), vec![expanded])
        }
        None => {
            let expanded = expand_system_root(trimmed, windows_root);
            let mut prefixes = Vec::new();
            let mut prev_end = 0;
            for (idx, end) in word_ends(&expanded).enumerate() {
                if idx > 0 && has_illegal_path_char(&expanded[prev_end..end]) {
                    break;
                }
                let prefix = expanded[..end].to_string();
                if !prefix.is_empty() {
                    prefixes.push(prefix);
                }
                prev_end = end;
            }
            if prefixes.is_empty() {
                return None;
            }
            // Prefer the first word-delimited prefix ending in a program
            // extension so unquoted paths with spaces and arguments report the
            // actual missing binary (e.g. `C:\Program Files (x86)\Old\app.exe`)
            // rather than the first whitespace-split token (`C:\Program`).
            let primary = prefixes
                .iter()
                .find(|p| {
                    let lower = p.to_ascii_lowercase();
                    PROGRAM_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
                })
                .or_else(|| prefixes.last())
                .cloned()?;
            (primary, prefixes)
        }
    };

    let candidates: Vec<PathBuf> = named
        .into_iter()
        .filter(|name| !name.is_empty())
        .flat_map(|name| {
            let path = PathBuf::from(&name);
            let mut out = vec![path.clone()];
            if path.extension().is_none() {
                for ext in IMPLICIT_EXTENSIONS {
                    out.push(PathBuf::from(format!("{name}{ext}")));
                }
            }
            out
        })
        .collect();

    (!candidates.is_empty()).then(|| (PathBuf::from(primary), candidates))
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
    let trimmed = debugger_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (primary, candidates) = debugger_candidates(trimmed, windows_root)?;
    // Unknown environment variables anywhere in the candidate path(s) cannot be
    // resolved reliably from an elevated session; fail safe rather than
    // producing a false positive (checking all candidates catches `%VAR%` after
    // spaces in unquoted paths such as `C:\Program Files\%MYAPP%\tool.exe`).
    if candidates
        .iter()
        .any(|candidate| candidate.to_string_lossy().contains('%'))
    {
        return None;
    }
    if !primary.is_absolute() || !on_fixed_drive(&primary, drive_type) {
        return None;
    }
    let all_gone = candidates
        .iter()
        .all(|candidate| is_executable_gone(candidate));
    all_gone.then_some(primary)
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
    fn unquoted_orphaned_debugger_and_winlogon_shell_ignore_existing_dir_prefixes() {
        let dir = TempDir::new("shell_tools_dir_prefix");
        let win_root = dir.create_dir("Windows");
        // Mirrors `C:\Program Files` existing as a directory alongside
        // `C:\Program Files (x86)\OldApp\old.exe`.
        let _prefix_dir = dir.create_dir("Program Files");
        let present_dir = dir.create_dir(r"Program Files (x86)\PresentApp");
        let present_exe = present_dir.join("app.exe");
        std::fs::write(&present_exe, b"MZ").unwrap();

        let missing_exe = dir.join(r"Program Files (x86)\OldApp\old.exe");
        let fixed = |_: char| DRIVE_FIXED;

        let missing_cmd = format!("{} --tray", missing_exe.display());
        let present_cmd = format!("{} --tray", present_exe.display());

        assert_eq!(
            orphaned_debugger_target(&missing_cmd, &win_root, &fixed),
            Some(missing_exe.clone()),
            "existing directory prefix must not hide an orphaned unquoted IFEO debugger"
        );
        assert!(
            is_winlogon_shell_missing_target(&missing_cmd, &win_root, &fixed),
            "existing directory prefix must not hide a missing unquoted Winlogon\\Shell"
        );

        assert_eq!(
            orphaned_debugger_target(&present_cmd, &win_root, &fixed),
            None,
            "existing unquoted executable under Program Files (x86) must not be flagged"
        );
        assert!(
            !is_winlogon_shell_missing_target(&present_cmd, &win_root, &fixed),
            "existing unquoted Winlogon\\Shell must not be treated as missing"
        );

        // If an actual file exists at a CreateProcessW space prefix (e.g.
        // `Program Files.exe`), Windows would execute it, so it is NOT orphaned.
        let prefix_exe = dir.join("Program Files.exe");
        std::fs::write(&prefix_exe, b"MZ").unwrap();
        assert_eq!(
            orphaned_debugger_target(&missing_cmd, &win_root, &fixed),
            None,
            "an existing executable file at a space-separated prefix must prevent false orphan detection"
        );
        assert!(
            !is_winlogon_shell_missing_target(&missing_cmd, &win_root, &fixed),
            "an existing executable file at a space-separated prefix must prevent missing-shell classification"
        );
    }

    #[test]
    fn env_var_failsafe_applies_to_entire_unquoted_path_not_only_first_candidate() {
        let dir = TempDir::new("shell_tools_env_var");
        let win_root = dir.create_dir("Windows");
        let _prefix_dir = dir.create_dir("Program Files");
        let fixed = |_: char| DRIVE_FIXED;

        let unquoted_mid_var = format!(
            r"{}\Program Files\%CUSTOM_APP%\debugger.exe",
            dir.path().display()
        );
        assert_eq!(
            orphaned_debugger_target(&unquoted_mid_var, &win_root, &fixed),
            None,
            "unquoted path with %VAR% after spaces must fail safe"
        );
        assert!(
            !is_winlogon_shell_missing_target(&unquoted_mid_var, &win_root, &fixed),
            "unquoted Winlogon\\Shell with %VAR% after spaces must fail safe"
        );

        let unquoted_with_args = format!(
            r"{}\Program Files (x86)\My Tools\%LOCALAPPDATA%\shell.exe --minimized",
            dir.path().display()
        );
        assert_eq!(
            orphaned_debugger_target(&unquoted_with_args, &win_root, &fixed),
            None
        );
        assert!(!is_winlogon_shell_missing_target(
            &unquoted_with_args,
            &win_root,
            &fixed
        ));

        assert_eq!(
            orphaned_debugger_target(
                r"%SystemRoot%\System32\%CUSTOM%\missing.exe",
                &win_root,
                &fixed
            ),
            None
        );
        assert_eq!(
            orphaned_debugger_target(r"%LOCALAPPDATA%\My App\missing.exe", &win_root, &fixed),
            None
        );

        let quoted_var = format!(
            r#""{}\Program Files\%CUSTOM%\debugger.exe" /t"#,
            dir.path().display()
        );
        assert_eq!(
            orphaned_debugger_target(&quoted_var, &win_root, &fixed),
            None
        );

        let missing_quoted_target = dir.join(r"Program Files\OldApp\missing.exe");
        let quoted_with_arg_pct = format!(r#""{}" %1"#, missing_quoted_target.display());
        assert_eq!(
            orphaned_debugger_target(&quoted_with_arg_pct, &win_root, &fixed),
            Some(missing_quoted_target)
        );

        let expected_sysroot_target = win_root.join(r"System32\missing_debugger.exe");
        assert_eq!(
            orphaned_debugger_target(
                r"%SystemRoot%\System32\missing_debugger.exe",
                &win_root,
                &fixed
            ),
            Some(expected_sysroot_target)
        );
    }
}
