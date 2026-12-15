//! Shell, core tool locks, and orphaned Image File Execution Options (IFEO)
//! `Debugger` entries.
//!
//! Covers three distinct classes of damage:
//! 1. Orphaned IFEO `Debugger` values for core Windows tools (`taskmgr.exe`,
//!    `cmd.exe`, `regedit.exe`, `msconfig.exe`, `powershell.exe`, `explorer.exe`)
//!    whose target executable no longer exists on a fixed drive. Legitimate
//!    existing debuggers (such as Sysinternals Process Explorer replacing Task
//!    Manager) are left untouched.
//! 2. Broken `Winlogon\Shell` values not pointing to `explorer.exe`.
//! 3. Non-domain policy locks (`DisableTaskMgr`, `DisableRegistryTools`,
//!    `DisableCMD`, and `AppPrivacy` microphone/camera hard-deny), integrated
//!    into the existing domain/Entra-aware policy pipeline.

use super::policies::{PolicyHit, is_on};
use crate::engine::issue::Severity;
use crate::utils::pnp::slug;
use crate::utils::registry::{self, RegKeyValues};
use crate::utils::system_info::on_fixed_drive;
use std::path::{Path, PathBuf};

pub(super) const IFEO_BASE_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
pub const IFEO_ID_PREFIX: &str = "tweak_ifeo_";

pub(super) const WINLOGON_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
pub const WINLOGON_SHELL_ID: &str = "tweak_winlogon_shell";

pub(super) const HKCU_SYSTEM_POLICY_KEY: &str =
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub(super) const HKLM_SYSTEM_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub(super) const HKCU_WINDOWS_SYSTEM_POLICY_KEY: &str =
    r"HKCU\SOFTWARE\Policies\Microsoft\Windows\System";
pub(super) const HKLM_WINDOWS_SYSTEM_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System";
pub(super) const APP_PRIVACY_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";

pub const POLICY_DISABLE_TASKMGR_ID: &str = "tweak_policy_disable_taskmgr";
pub const POLICY_DISABLE_REGEDIT_ID: &str = "tweak_policy_disable_regedit";
pub const POLICY_DISABLE_CMD_ID: &str = "tweak_policy_disable_cmd";
pub const POLICY_APP_PRIVACY_MIC_ID: &str = "tweak_policy_app_privacy_mic";
pub const POLICY_APP_PRIVACY_CAMERA_ID: &str = "tweak_policy_app_privacy_camera";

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

/// Expand leading `%SystemRoot%` or `%windir%` using `windows_root` so paths
/// like `%SystemRoot%\System32\missing.exe` can be checked reliably without
/// reading arbitrary user environment variables.
fn expand_system_root(raw: &str, windows_root: &Path) -> String {
    let trimmed = raw.trim();
    for var in ["%SystemRoot%", "%windir%"] {
        if trimmed
            .get(..var.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(var))
        {
            let rest = &trimmed[var.len()..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                return format!(
                    "{}{}",
                    windows_root.to_string_lossy().trim_end_matches(['\\', '/']),
                    rest
                );
            }
        }
    }
    trimmed.to_string()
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
    let trimmed = shell_value.trim().trim_matches('"').trim();
    if trimmed.eq_ignore_ascii_case("explorer.exe") || trimmed.eq_ignore_ascii_case("explorer") {
        return true;
    }
    let expanded = expand_system_root(trimmed, windows_root);
    let expected = windows_root.join("explorer.exe");
    expanded.eq_ignore_ascii_case(&expected.to_string_lossy())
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

fn is_nonzero_dword(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    registry::find(keys, key, name)
        .and_then(|v| v.number())
        .is_some_and(|n| n != 0)
}

fn is_dword_eq(keys: &[RegKeyValues], key: &str, name: &str, expected: u64) -> bool {
    registry::find(keys, key, name).and_then(|v| v.number()) == Some(expected)
}

pub(super) fn disable_regedit_policy_hit(keys: &[&'static str]) -> Option<PolicyHit> {
    if keys.is_empty() {
        return None;
    }
    Some(PolicyHit {
        id: POLICY_DISABLE_REGEDIT_ID,
        title: "Registry Editor is disabled by policy",
        severity: Severity::Warning,
        description: "A registry policy (DisableRegistryTools) blocks regedit and registry editing tools. Malware and lockdown tools commonly set this on standalone PCs.",
        values: keys.iter().map(|&k| (k, "DisableRegistryTools")).collect(),
    })
}

/// Non-domain policy locks restricting core tools (`DisableTaskMgr`,
/// `DisableRegistryTools`, `DisableCMD`) and `AppPrivacy` microphone/camera
/// hard-deny (`== 2`).
pub fn tool_and_privacy_policy_hits(
    hkcu_sys: &[RegKeyValues],
    hklm_sys: &[RegKeyValues],
    hkcu_win_sys: &[RegKeyValues],
    hklm_win_sys: &[RegKeyValues],
    app_privacy: &[RegKeyValues],
) -> Vec<PolicyHit> {
    let mut hits = Vec::new();

    let mut taskmgr_vals = Vec::new();
    if is_on(hkcu_sys, HKCU_SYSTEM_POLICY_KEY, "DisableTaskMgr") {
        taskmgr_vals.push((HKCU_SYSTEM_POLICY_KEY, "DisableTaskMgr"));
    }
    if is_on(hklm_sys, HKLM_SYSTEM_POLICY_KEY, "DisableTaskMgr") {
        taskmgr_vals.push((HKLM_SYSTEM_POLICY_KEY, "DisableTaskMgr"));
    }
    if !taskmgr_vals.is_empty() {
        hits.push(PolicyHit {
            id: POLICY_DISABLE_TASKMGR_ID,
            title: "Task Manager is disabled by policy",
            severity: Severity::Warning,
            description: "A registry policy (DisableTaskMgr) blocks Task Manager from opening. Malware and aggressive lockdown scripts commonly set this on standalone PCs.",
            values: taskmgr_vals,
        });
    }

    let mut regedit_keys = Vec::new();
    if is_nonzero_dword(hkcu_sys, HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools") {
        regedit_keys.push(HKCU_SYSTEM_POLICY_KEY);
    }
    if is_nonzero_dword(hklm_sys, HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools") {
        regedit_keys.push(HKLM_SYSTEM_POLICY_KEY);
    }
    if let Some(hit) = disable_regedit_policy_hit(&regedit_keys) {
        hits.push(hit);
    }

    let mut cmd_vals = Vec::new();
    if is_nonzero_dword(hkcu_win_sys, HKCU_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD") {
        cmd_vals.push((HKCU_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD"));
    }
    if is_nonzero_dword(hklm_win_sys, HKLM_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD") {
        cmd_vals.push((HKLM_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD"));
    }
    if !cmd_vals.is_empty() {
        hits.push(PolicyHit {
            id: POLICY_DISABLE_CMD_ID,
            title: "Command Prompt is disabled by policy",
            severity: Severity::Warning,
            description: "A registry policy (DisableCMD) blocks Command Prompt (and optionally batch scripts) from running. Lockdown tools or malware set this on standalone PCs.",
            values: cmd_vals,
        });
    }

    if is_dword_eq(
        app_privacy,
        APP_PRIVACY_POLICY_KEY,
        "LetAppsAccessMicrophone",
        2,
    ) {
        hits.push(PolicyHit {
            id: POLICY_APP_PRIVACY_MIC_ID,
            title: "Microphone access is force-denied for apps by policy",
            severity: Severity::Warning,
            description: "An AppPrivacy policy (LetAppsAccessMicrophone = 2) blocks all apps from using the microphone, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this.",
            values: vec![(APP_PRIVACY_POLICY_KEY, "LetAppsAccessMicrophone")],
        });
    }

    if is_dword_eq(
        app_privacy,
        APP_PRIVACY_POLICY_KEY,
        "LetAppsAccessCamera",
        2,
    ) {
        hits.push(PolicyHit {
            id: POLICY_APP_PRIVACY_CAMERA_ID,
            title: "Camera access is force-denied for apps by policy",
            severity: Severity::Warning,
            description: "An AppPrivacy policy (LetAppsAccessCamera = 2) blocks all apps from using the camera, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this.",
            values: vec![(APP_PRIVACY_POLICY_KEY, "LetAppsAccessCamera")],
        });
    }

    hits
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

        // `%VAR%` appears AFTER a space so `candidates.first()` (`...\Program`)
        // does not contain `%` — fail-safe must still inspect the full path.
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

        // Known `%SystemRoot%` prefix is expanded, while a later unknown `%VAR%`
        // still triggers the fail-safe.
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

        // Quoted path with `%VAR%` inside quotes fails safe, whereas `%1` outside
        // quotes is an argument and still detects the missing executable.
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

        // Known `%SystemRoot%` without any remaining `%VAR%` still detects missing targets.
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
