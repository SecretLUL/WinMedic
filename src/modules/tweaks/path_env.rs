//! System `PATH` environment variable integrity check and safe repair.
//!
//! Broken installers and tuning scripts frequently corrupt
//! `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path` in
//! two classic ways:
//! 1. Rewriting `Path` as `REG_SZ` instead of `REG_EXPAND_SZ`, which stops
//!    Windows from expanding `%SystemRoot%` and breaks built-in commands.
//! 2. Overwriting or truncating `Path` so core Windows directories
//!    (`%SystemRoot%\system32`, `%SystemRoot%`, `%SystemRoot%\System32\Wbem`)
//!    are missing.
//!
//! Repair backs up the `Path` value (HKLM-anchored via
//! [`crate::safety::reg_backup::RegBackupManager`]),
//! restores `REG_EXPAND_SZ`, appends only the missing core directories while
//! preserving every existing entry, and reads the value back to verify.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::registry::{BackupSpec, RegData, RegValue, RegView, SafeRegistry};
use std::path::Path;

pub const ENV_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
pub const PATH_VALUE_NAME: &str = "Path";
pub const SYSTEM_PATH_ISSUE_ID: &str = "tweak_system_path_env";
pub const SYSTEM_PATH_NOT_CHECKED: &str = "System PATH environment variable was not checked: the Environment registry value could not be read.";

/// Core Windows directories expected in the machine `PATH` (in canonical
/// unexpanded `%SystemRoot%` form).
pub const CORE_SYSTEM_PATHS: &[&str] = &[
    r"%SystemRoot%\system32",
    r"%SystemRoot%",
    r"%SystemRoot%\System32\Wbem",
];

/// Evaluation of the machine `PATH` registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEnvFinding {
    /// `Path` value did not exist at all under [`ENV_KEY`].
    pub value_missing: bool,
    /// `Path` is stored as `REG_SZ` instead of `REG_EXPAND_SZ`.
    pub wrong_type: bool,
    /// Registry type actually observed (empty if `value_missing`).
    pub observed_kind: String,
    /// Core directories missing from `Path`, in canonical unexpanded form.
    pub missing_core: Vec<&'static str>,
}

impl PathEnvFinding {
    pub fn has_issue(&self) -> bool {
        self.value_missing || self.wrong_type || !self.missing_core.is_empty()
    }
}

fn normalized_windows_root(windows_root: &Path) -> String {
    windows_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string()
}

/// Normalize one `PATH` entry for case-insensitive comparison, expanding
/// `%SystemRoot%` and `%windir%` against `windows_root` and stripping optional
/// quotes and trailing backslashes.
pub fn canonicalize_path_entry(entry: &str, windows_root: &Path) -> String {
    let trimmed = entry.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = trimmed.replace('/', "\\");
    let root = normalized_windows_root(windows_root);

    let expanded = ["%SystemRoot%", "%windir%"]
        .iter()
        .find_map(|var| {
            if normalized
                .get(..var.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(var))
            {
                let rest = &normalized[var.len()..];
                if rest.is_empty() || rest.starts_with('\\') {
                    return Some(format!("{root}{rest}"));
                }
            }
            None
        })
        .unwrap_or(normalized);

    let without_trailing = if expanded.len() > 3 {
        expanded.trim_end_matches('\\')
    } else {
        expanded.as_str()
    };
    without_trailing.to_lowercase()
}

/// Evaluate a machine `PATH` registry value against `windows_root`.
///
/// Returns `Err` if `Path` exists with a non-string registry type (neither
/// `REG_SZ` nor `REG_EXPAND_SZ`) so callers record `Unchecked` instead of
/// clobbering unexpected data.
pub fn evaluate_path_value(
    value: Option<&RegValue>,
    windows_root: &Path,
) -> Result<PathEnvFinding, String> {
    let Some(val) = value else {
        return Ok(PathEnvFinding {
            value_missing: true,
            wrong_type: false,
            observed_kind: String::new(),
            missing_core: CORE_SYSTEM_PATHS.to_vec(),
        });
    };

    let wrong_type = if val.kind.eq_ignore_ascii_case("REG_EXPAND_SZ") {
        false
    } else if val.kind.eq_ignore_ascii_case("REG_SZ") {
        true
    } else {
        return Err(format!(
            "System PATH has unexpected registry type '{}'",
            val.kind
        ));
    };

    let canonical_entries: Vec<String> = val
        .data
        .split(';')
        .map(|entry| canonicalize_path_entry(entry, windows_root))
        .filter(|entry| !entry.is_empty())
        .collect();

    let missing_core: Vec<&'static str> = CORE_SYSTEM_PATHS
        .iter()
        .copied()
        .filter(|core| {
            let wanted = canonicalize_path_entry(core, windows_root);
            !canonical_entries.iter().any(|present| present == &wanted)
        })
        .collect();

    Ok(PathEnvFinding {
        value_missing: false,
        wrong_type,
        observed_kind: val.kind.clone(),
        missing_core,
    })
}

/// Build the repaired `PATH` string, preserving every existing entry untouched
/// and appending only `missing_core`.
pub fn build_repaired_path(existing: &str, missing_core: &[&str]) -> String {
    if missing_core.is_empty() {
        return existing.to_string();
    }
    let appended = missing_core.join(";");
    if existing.trim().is_empty() {
        appended
    } else if existing.ends_with(';') {
        format!("{existing}{appended}")
    } else {
        format!("{existing};{appended}")
    }
}

async fn read_path_value(reg: &SafeRegistry) -> Result<Option<RegValue>, String> {
    reg.read_value(ENV_KEY, PATH_VALUE_NAME, RegView::Default)
        .await
        .map_err(|e| e.to_string())
}

fn build_issue(config: &ModuleConfig, finding: &PathEnvFinding, raw_path: Option<&str>) -> Issue {
    let mut problems = Vec::new();
    if finding.value_missing {
        problems.push("the Path value is missing".to_string());
    } else if finding.wrong_type {
        problems.push("Path is stored as REG_SZ instead of REG_EXPAND_SZ".to_string());
    }
    if !finding.missing_core.is_empty() {
        problems.push(format!(
            "core Windows directories are missing ({})",
            finding.missing_core.join(", ")
        ));
    }

    let title = if finding.wrong_type && finding.missing_core.is_empty() {
        "System PATH uses REG_SZ instead of REG_EXPAND_SZ".to_string()
    } else if !finding.missing_core.is_empty() && !finding.wrong_type && !finding.value_missing {
        "System PATH is missing core Windows directories".to_string()
    } else {
        "System PATH environment variable is corrupted".to_string()
    };

    let description = format!(
        "The machine PATH registry value has a problem: {}. When Path is REG_SZ, Windows cannot expand %SystemRoot%; when core Windows folders are missing, command-line tools, installers, and WMI scripts fail with 'not recognized'.",
        problems.join(" and ")
    );

    let mut details = vec![format!(
        "{ENV_KEY}\\{PATH_VALUE_NAME} ({})",
        if finding.value_missing {
            "missing"
        } else {
            &finding.observed_kind
        }
    )];
    if !finding.missing_core.is_empty() {
        details.push(format!(
            "Missing core entries: {}",
            finding.missing_core.join("; ")
        ));
    }
    if let Some(raw) = raw_path {
        details.push(format!("Current value: {raw}"));
    }

    let mut steps = Vec::new();
    if config.auto_backup_registry {
        steps.push(format!(
            "Back up {PATH_VALUE_NAME} ({ENV_KEY}) to the registry backups"
        ));
    }
    if finding.missing_core.is_empty() {
        steps.push(format!(
            "Rewrite {ENV_KEY}\\{PATH_VALUE_NAME} as REG_EXPAND_SZ preserving all existing entries"
        ));
    } else {
        steps.push(format!(
            "Rewrite {ENV_KEY}\\{PATH_VALUE_NAME} as REG_EXPAND_SZ preserving existing entries and appending {}",
            finding.missing_core.join(";")
        ));
    }
    steps.push(
        "Read System PATH back and verify type REG_EXPAND_SZ and all core Windows entries"
            .to_string(),
    );

    Issue::new(
        SYSTEM_PATH_ISSUE_ID,
        "tweaks",
        title,
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::Medium,
        description,
        details.join("\n"),
        "Back up System PATH, restore REG_EXPAND_SZ, and append any missing core Windows directories",
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts)
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == SYSTEM_PATH_ISSUE_ID
}

/// Scan machine `PATH` for `REG_SZ` corruption or missing core Windows entries.
pub(crate) async fn scan(
    reg: &SafeRegistry,
    config: &ModuleConfig,
    windows_root: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let value = match read_path_value(reg).await {
        Ok(val) => val,
        Err(_) => {
            not_checked.push(SYSTEM_PATH_NOT_CHECKED);
            return Vec::new();
        }
    };
    let finding = match evaluate_path_value(value.as_ref(), windows_root) {
        Ok(f) => f,
        Err(_) => {
            not_checked.push(SYSTEM_PATH_NOT_CHECKED);
            return Vec::new();
        }
    };
    if !finding.has_issue() {
        return Vec::new();
    }
    vec![build_issue(
        config,
        &finding,
        value.as_ref().map(|v| v.data.as_str()),
    )]
}

/// Back up system `PATH`, restore `REG_EXPAND_SZ`, append only missing core
/// paths while preserving existing entries, and read back to verify.
pub(crate) async fn fix(
    reg: &SafeRegistry,
    config: &ModuleConfig,
    windows_root: &Path,
) -> Result<String, String> {
    let current = read_path_value(reg).await?;
    let finding = evaluate_path_value(current.as_ref(), windows_root)?;
    if !finding.has_issue() {
        return Ok(
            "System PATH is already REG_EXPAND_SZ with all core Windows directories - nothing to change."
                .to_string(),
        );
    }

    let existing_data = current.as_ref().map_or("", |v| v.data.as_str());
    let new_path = build_repaired_path(existing_data, &finding.missing_core);

    reg.set_value_verified(
        ENV_KEY,
        PATH_VALUE_NAME,
        &RegData::ExpandSz(new_path),
        RegView::Default,
        Some(BackupSpec::value_or_key(
            ENV_KEY,
            PATH_VALUE_NAME,
            RegView::Default,
            if current.is_some() {
                "Before repairing System PATH environment variable"
            } else {
                "Before recreating missing System PATH environment variable"
            },
        )),
    )
    .await
    .map_err(|e| e.to_string())?;

    let mut summary = Vec::new();
    if finding.wrong_type || finding.value_missing {
        summary.push("restored type REG_EXPAND_SZ".to_string());
    }
    if !finding.missing_core.is_empty() {
        summary.push(format!("appended {}", finding.missing_core.join("; ")));
    }
    Ok(format!(
        "Repaired System PATH ({}) while preserving existing entries.{}",
        summary.join(" and "),
        if config.auto_backup_registry {
            " A registry backup was taken first."
        } else {
            ""
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::RegBackupManager;
    use crate::safety::reg_backup::test_support::{text_of, utf16};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;
    use std::path::PathBuf;
    use std::sync::Arc;

    const REG_ENV_PATH_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_env_path.bin");

    fn reg_for(mock: &MockCommandRunner, cfg: &ModuleConfig, dir: Option<&Path>) -> SafeRegistry {
        let mut reg = SafeRegistry::via_runner(Arc::new(mock.clone()))
            .with_auto_backup(cfg.auto_backup_registry);
        if let Some(d) = dir {
            reg = reg.with_backup_dir(d.to_path_buf());
        }
        reg
    }

    fn path_out(kind: &str, data: &str) -> CmdOutput {
        CmdOutput::ok(format!(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\r\n    Path    {kind}    {data}\r\n\r\n"
        ))
    }

    #[test]
    fn evaluates_core_paths_and_rebuilds_without_double_semicolons() {
        for (case, win, kind, data, expected) in [
            (
                "healthy",
                r"C:\Windows",
                "REG_EXPAND_SZ",
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;C:\Tools",
                Some((false, vec![])),
            ),
            (
                "expanded_mixed_case",
                r"C:\Windows",
                "REG_EXPAND_SZ",
                r#""C:\WINDOWS\System32\";%windir%/;C:\Windows\system32\wbem\"#,
                Some((false, vec![])),
            ),
            (
                "wrong_type",
                r"C:\Windows",
                "REG_SZ",
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
                Some((true, vec![])),
            ),
            (
                "missing_on_d_drive",
                r"D:\WinOS",
                "REG_EXPAND_SZ",
                r"D:\WinOS\System32;C:\Windows;D:\Custom\Bin",
                Some((false, vec![r"%SystemRoot%", r"%SystemRoot%\System32\Wbem"])),
            ),
            ("binary_errors", r"C:\Windows", "REG_BINARY", "0102", None),
        ] {
            let val = RegValue {
                name: "Path".into(),
                kind: kind.into(),
                data: data.into(),
            };
            let got = evaluate_path_value(Some(&val), Path::new(win)).ok();
            match expected {
                Some((wrong, missing)) => {
                    let f = got.unwrap_or_else(|| panic!("{case}"));
                    assert_eq!((f.wrong_type, f.missing_core), (wrong, missing), "{case}");
                }
                None => assert!(got.is_none(), "{case}"),
            }
        }

        for (existing, add, expected) in [
            (
                r"C:\Custom\Bin",
                &[r"%SystemRoot%\System32\Wbem"][..],
                r"C:\Custom\Bin;%SystemRoot%\System32\Wbem",
            ),
            (
                r"C:\Custom\Bin;",
                &[r"%SystemRoot%"][..],
                r"C:\Custom\Bin;%SystemRoot%",
            ),
            (r"%SystemRoot%\system32", &[][..], r"%SystemRoot%\system32"),
            (
                "",
                CORE_SYSTEM_PATHS,
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
            ),
        ] {
            assert_eq!(build_repaired_path(existing, add), expected);
        }
    }

    #[tokio::test]
    async fn scan_covers_broken_healthy_real_fixture_and_error() {
        let win = PathBuf::from(r"C:\Windows");
        let cfg = ModuleConfig::default();
        let real = decode_output_in(REG_ENV_PATH_REAL, CodePage::of("reg.exe"));
        for (case, out, expect_id, expect_unchecked) in [
            (
                "broken",
                path_out("REG_SZ", r"%SystemRoot%\system32;%SystemRoot%;C:\MyApp"),
                Some(SYSTEM_PATH_ISSUE_ID),
                false,
            ),
            (
                "healthy",
                path_out(
                    "REG_EXPAND_SZ",
                    r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
                ),
                None,
                false,
            ),
            ("real_win11_fixture", CmdOutput::ok(real), None, false),
            (
                "access_denied",
                CmdOutput::with_output(1, "", "ERROR: Access is denied."),
                None,
                true,
            ),
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("/v Path", out);
            let unchecked = Unchecked::default();
            let issues = scan(&reg_for(&mock, &cfg, None), &cfg, &win, &unchecked).await;
            match expect_id {
                Some(id) => {
                    assert_eq!(issues.len(), 1, "{case}");
                    assert_eq!(issues[0].id, id);
                    assert_eq!(issues[0].risk_score, RiskScore::Medium);
                    assert!(issues[0].is_selected && !issues[0].requires_reboot);
                    assert_eq!(
                        issues[0].effective_repair_phase(),
                        RepairPhase::PoliciesAndServices
                    );
                    assert!(handles_issue(id));
                }
                None => assert!(issues.is_empty(), "{case}: {issues:?}"),
            }
            let expected_notes = if expect_unchecked {
                vec![SYSTEM_PATH_NOT_CHECKED]
            } else {
                vec![]
            };
            assert_eq!(unchecked.notes(), expected_notes, "{case}");
        }
    }

    #[tokio::test]
    async fn fix_backs_up_single_value_repairs_and_verifies_readback() {
        let dir = TempDir::new("path_env_fix");
        let backup_dir = dir.path().join("backups");
        let win = PathBuf::from(r"C:\Windows");
        let after = r"C:\MyTools;%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem";

        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Path",
            path_out("REG_SZ", r"C:\MyTools;%SystemRoot%\system32"),
        );
        mock.add_response_after("reg.exe add", "/v Path", path_out("REG_EXPAND_SZ", after));
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment]\r\n\"Path\"=\"C:\\\\MyTools;%SystemRoot%\\\\system32\"\r\n\"OS\"=\"Windows_NT\"\r\n\r\n"),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        fix(&reg_for(&mock, &cfg, Some(&backup_dir)), &cfg, &win)
            .await
            .unwrap();
        let add_cmd = mock
            .executed()
            .into_iter()
            .find(|c| c.contains("reg.exe add"))
            .unwrap();
        assert!(
            add_cmd.contains("/t REG_EXPAND_SZ") && add_cmd.contains(after),
            "{add_cmd}"
        );

        // Single-value backup keeps Path only, not sibling OS.
        let backups = RegBackupManager::with_dir(backup_dir).list_backups();
        assert_eq!(backups.len(), 1);
        let text = text_of(&std::fs::read(&backups[0].file_path).unwrap());
        assert!(text.contains("\"Path\"=") && !text.contains("\"OS\"="));

        // Stale REG_SZ read-back must fail honestly.
        let stale = MockCommandRunner::new();
        stale.add_response("/v Path", path_out("REG_SZ", r"%SystemRoot%\system32"));
        stale.add_response("reg.exe add", CmdOutput::ok(""));
        let no_bak = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        assert!(
            fix(&reg_for(&stale, &no_bak, Some(dir.path())), &no_bak, &win)
                .await
                .is_err()
        );
    }
}
