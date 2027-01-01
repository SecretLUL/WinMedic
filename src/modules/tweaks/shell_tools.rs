//! Shell, core tool locks, and orphaned IFEO `Debugger` probes.

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::registry_startup::{
    CandidateParseConfig, IMPLICIT_EXECUTABLE_EXTENSIONS, PROGRAM_EXTENSIONS,
    all_candidates_missing, is_executable_gone, parse_command_candidates,
};
use crate::modules::windows_rules::expand_system_root;
pub use crate::modules::windows_rules::policies::{
    POLICY_APP_PRIVACY_CAMERA_ID, POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID,
};
pub(super) use crate::modules::windows_rules::winlogon::WINLOGON_KEY;
use crate::modules::windows_rules::winlogon::{
    WinlogonTarget, is_default_winlogon_shell as shared_is_default_winlogon_shell,
};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::pnp::slug;
use crate::utils::registry::{BackupSpec, RegData, RegView, SafeRegistry};
use crate::utils::system_info::on_fixed_drive;
use std::path::{Path, PathBuf};

pub(super) const SHELL_TOOLS_NOT_CHECKED: &str = "Shell and tool locks (IFEO / Winlogon) were not checked: their registry keys could not be read.";

pub(super) const IFEO_BASE_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
pub const IFEO_ID_PREFIX: &str = "tweak_ifeo_";
pub const WINLOGON_SHELL_ID: &str = "tweak_winlogon_shell";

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
        .find(|t| ifeo_issue_id(t) == issue_id)
}

/// Returns the missing fixed-drive target, or `None` for existing/remote/env-var/bare commands.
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
    // Fail safe if any candidate still contains an unexpanded `%VAR%`.
    if parsed
        .candidates
        .iter()
        .any(|c| c.to_string_lossy().contains('%'))
        || !parsed.primary.is_absolute()
        || !on_fixed_drive(&parsed.primary, drive_type)
    {
        return None;
    }
    all_candidates_missing(&parsed.candidates, is_executable_gone).then_some(parsed.primary)
}

pub fn is_default_winlogon_shell(shell_value: &str, windows_root: &Path) -> bool {
    shared_is_default_winlogon_shell(shell_value, WinlogonTarget::Online { windows_root })
}

pub fn is_winlogon_shell_missing_target(
    shell_value: &str,
    windows_root: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> bool {
    let trimmed = shell_value.trim();
    trimmed.is_empty() || orphaned_debugger_target(trimmed, windows_root, drive_type).is_some()
}

pub(super) async fn scan(
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let (mut issues, mut err) = (Vec::new(), false);
    for tool in IFEO_CORE_TOOLS {
        let key = ifeo_key(tool);
        match safe.read_value(&key, "Debugger", RegView::Default).await {
            Ok(Some(v)) => {
                if let Some(missing) = orphaned_debugger_target(&v.data, win, drive_type) {
                    let mut steps = Vec::new();
                    if cfg.auto_backup_registry {
                        steps.push(format!("Back up Debugger of {key} to the registry backups"));
                    }
                    steps.extend([
                        format!("reg delete \"{key}\" /v Debugger /f"),
                        "Read Debugger back and confirm it is gone".into(),
                    ]);
                    issues.push(
                        super::tweak_issue(
                            ifeo_issue_id(tool),
                            format!("Orphaned IFEO debugger blocks '{tool}'"),
                            (
                                if tool.eq_ignore_ascii_case("explorer.exe") { Severity::Critical } else { Severity::Warning },
                                RiskScore::Medium,
                            ),
                            format!(
                                "Image File Execution Options redirects '{tool}' to '{}', which no longer exists.",
                                missing.display()
                            ),
                            format!("{key}\\Debugger = {}\nMissing target: {}", v.data, missing.display()),
                            format!("Back up and remove the orphaned Debugger value for '{tool}'"),
                            steps,
                        )
                        .with_benefit(RepairBenefit::WindowsParts),
                    );
                }
            }
            Ok(None) => {}
            Err(_) => err = true,
        }
    }
    match safe
        .read_value(WINLOGON_KEY, "Shell", RegView::Default)
        .await
    {
        Ok(Some(v)) if !is_default_winlogon_shell(&v.data, win) => {
            let missing = is_winlogon_shell_missing_target(&v.data, win, drive_type);
            let mut steps = Vec::new();
            if cfg.auto_backup_registry {
                steps.push(format!(
                    "Back up Shell of {WINLOGON_KEY} to the registry backups"
                ));
            }
            steps.extend([
                format!("reg add \"{WINLOGON_KEY}\" /v Shell /t REG_SZ /d explorer.exe /f"),
                "Read Winlogon\\Shell back and confirm it is explorer.exe".into(),
                "Sign out or restart Windows".into(),
            ]);
            issues.push(
                super::tweak_issue(
                    WINLOGON_SHELL_ID,
                    "Windows desktop shell (Winlogon\\Shell) is modified",
                    (
                        if missing { Severity::Critical } else { Severity::Warning },
                        RiskScore::High,
                    ),
                    format!(
                        "Winlogon\\Shell is set to '{}' instead of 'explorer.exe'{}.",
                        v.data.trim(),
                        if missing { ", and that target is missing or empty" } else { "; leave unticked if intentional" }
                    ),
                    format!("{WINLOGON_KEY}\\Shell = {}", v.data),
                    "Restore Winlogon\\Shell to explorer.exe after backing up the current value and restart Windows",
                    steps,
                )
                .with_requires_reboot(true)
                .with_benefit(RepairBenefit::WindowsParts),
            );
        }
        Ok(_) => {}
        Err(_) => err = true,
    }
    if err {
        not_checked.push(SHELL_TOOLS_NOT_CHECKED);
    }
    issues
}

pub(super) async fn fix_ifeo(
    issue_id: &str,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
) -> Result<String, String> {
    let tool = ifeo_tool_for_issue(issue_id)
        .ok_or_else(|| format!("Unknown IFEO issue id: {issue_id}"))?;
    let key = ifeo_key(tool);
    let Some(cur) = safe
        .read_value(&key, "Debugger", RegView::Default)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(format!(
            "The IFEO Debugger value for '{tool}' is already gone."
        ));
    };
    if orphaned_debugger_target(&cur.data, win, drive_type).is_none() {
        return Err(format!(
            "The IFEO Debugger for '{tool}' ('{}') points to an existing or non-local target. Nothing was changed.",
            cur.data
        ));
    }
    safe.delete_value_verified(
        &key,
        "Debugger",
        RegView::Default,
        Some(BackupSpec::value(
            &key,
            "Debugger",
            RegView::Default,
            format!("Before removing orphaned IFEO Debugger for '{tool}'"),
        )),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "Removed orphaned IFEO Debugger value for '{tool}'.{}",
        super::backup_note(
            cfg.auto_backup_registry,
            " A registry backup was taken first."
        )
    ))
}

pub(super) async fn fix_winlogon_shell(
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
) -> Result<String, String> {
    let Some(cur) = safe
        .read_value(WINLOGON_KEY, "Shell", RegView::Default)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok("Winlogon\\Shell is not overridden - nothing to change.".into());
    };
    if is_default_winlogon_shell(&cur.data, win) {
        return Ok("Winlogon\\Shell already points to explorer.exe - nothing to change.".into());
    }
    safe.set_value_verified(
        WINLOGON_KEY,
        "Shell",
        &RegData::Sz("explorer.exe".into()),
        RegView::Default,
        Some(BackupSpec::value(
            WINLOGON_KEY,
            "Shell",
            RegView::Default,
            "Before restoring Winlogon\\Shell to explorer.exe",
        )),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "Restored Winlogon\\Shell to explorer.exe. Restart Windows.{}",
        super::backup_note(
            cfg.auto_backup_registry,
            " Its old value is in the registry backups."
        )
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::system_info::DRIVE_FIXED;
    use crate::utils::test_tmp::TempDir;

    #[test]
    fn ifeo_and_shell_respect_prefix_exes_and_env_var_failsafe() {
        let dir = TempDir::new("shell_tools");
        let win = dir.create_dir("Windows");
        let _pfx = dir.create_dir("Program Files");
        let present = dir
            .create_dir(r"Program Files (x86)\PresentApp")
            .join("app.exe");
        std::fs::write(&present, b"MZ").unwrap();
        let missing = dir.join(r"Program Files (x86)\OldApp\old.exe");
        let fixed = |_: char| DRIVE_FIXED;
        let (mc, pc) = (
            format!("{} --tray", missing.display()),
            format!("{} --tray", present.display()),
        );
        assert_eq!(orphaned_debugger_target(&mc, &win, &fixed), Some(missing));
        assert!(is_winlogon_shell_missing_target(&mc, &win, &fixed));
        assert_eq!(orphaned_debugger_target(&pc, &win, &fixed), None);
        assert!(!is_winlogon_shell_missing_target(&pc, &win, &fixed));

        let root = dir.path().display();
        for cmd in [
            format!(r"{root}\Program Files\%CUSTOM%\dbg.exe"),
            format!(r"{root}\Program Files (x86)\Tools\%LOCALAPPDATA%\shell.exe --min"),
            r"%SystemRoot%\System32\%CUSTOM%\missing.exe".into(),
            r"%LOCALAPPDATA%\My App\missing.exe".into(),
            format!(r#""{root}\Program Files\%CUSTOM%\dbg.exe" /t"#),
        ] {
            assert!(
                orphaned_debugger_target(&cmd, &win, &fixed).is_none()
                    && !is_winlogon_shell_missing_target(&cmd, &win, &fixed),
                "{cmd}"
            );
        }

        let mq = dir.join(r"Program Files\OldApp\missing.exe");
        assert_eq!(
            orphaned_debugger_target(&format!(r#""{}" %1"#, mq.display()), &win, &fixed),
            Some(mq)
        );
        assert_eq!(
            orphaned_debugger_target(r"%SystemRoot%\System32\missing_dbg.exe", &win, &fixed),
            Some(win.join(r"System32\missing_dbg.exe"))
        );

        std::fs::write(dir.join("Program Files.exe"), b"MZ").unwrap();
        assert!(
            orphaned_debugger_target(&mc, &win, &fixed).is_none()
                && !is_winlogon_shell_missing_target(&mc, &win, &fixed)
        );
    }
}
