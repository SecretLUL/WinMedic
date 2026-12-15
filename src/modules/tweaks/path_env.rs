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
//! Repair backs up the `Path` value (HKLM-anchored via [`RegBackupManager`]),
//! restores `REG_EXPAND_SZ`, appends only the missing core directories while
//! preserving every existing entry, and reads the value back to verify.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{self, RegValue};
use std::path::Path;
use std::time::Duration;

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

async fn read_path_value(runner: &dyn CommandRunner) -> Result<Option<RegValue>, String> {
    if let Some(res) = runner.registry_string_values(ENV_KEY) {
        let values = res?;
        if let Some(found) = values
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(PATH_VALUE_NAME))
        {
            return Ok(Some(found));
        }
        // Double-check via `reg query` in case `Path` exists with a non-string
        // registry type (skipped by `read_string_values`).
        return registry::query_value(runner, ENV_KEY, PATH_VALUE_NAME).await;
    }
    registry::query_value(runner, ENV_KEY, PATH_VALUE_NAME).await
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

/// Whether `issue_id` belongs to this submodule.
pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == SYSTEM_PATH_ISSUE_ID
}

/// Scan machine `PATH` for `REG_SZ` corruption or missing core Windows entries.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    windows_root: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let value = match read_path_value(runner).await {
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
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
) -> Result<String, String> {
    let current = read_path_value(runner).await?;
    let finding = evaluate_path_value(current.as_ref(), windows_root)?;
    if !finding.has_issue() {
        return Ok(
            "System PATH is already REG_EXPAND_SZ with all core Windows directories - nothing to change."
                .to_string(),
        );
    }

    if config.auto_backup_registry {
        let manager = RegBackupManager::with_dir(backup_dir.to_path_buf());
        let backup_res = if current.is_some() {
            manager
                .export_value_with(
                    runner,
                    ENV_KEY,
                    PATH_VALUE_NAME,
                    "Before repairing System PATH environment variable",
                )
                .await
        } else {
            manager
                .export_key_with(
                    runner,
                    ENV_KEY,
                    "Before recreating missing System PATH environment variable",
                )
                .await
        };
        backup_res.map_err(|e| {
            format!(
                "Aborted: the registry backup of {ENV_KEY}\\{PATH_VALUE_NAME} failed ({e}). Nothing was changed."
            )
        })?;
    }

    let existing_data = current.as_ref().map_or("", |v| v.data.as_str());
    let new_path = build_repaired_path(existing_data, &finding.missing_core);

    let out = runner
        .run(
            "reg.exe",
            &[
                "add",
                ENV_KEY,
                "/v",
                PATH_VALUE_NAME,
                "/t",
                "REG_EXPAND_SZ",
                "/d",
                &new_path,
                "/f",
            ],
            Duration::from_secs(10),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "Could not update {ENV_KEY}\\{PATH_VALUE_NAME} (exit code {:?}): {}",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }

    let after = read_path_value(runner).await?;
    let after_finding = evaluate_path_value(after.as_ref(), windows_root)?;
    if after_finding.has_issue() {
        return Err(format!(
            "{ENV_KEY}\\{PATH_VALUE_NAME} was updated but verification still reports a problem (type: '{}', missing: {}).",
            if after_finding.value_missing {
                "missing"
            } else {
                &after_finding.observed_kind
            },
            if after_finding.missing_core.is_empty() {
                "none".to_string()
            } else {
                after_finding.missing_core.join(", ")
            }
        ));
    }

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
    use crate::safety::reg_backup::test_support::utf16;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;
    use std::path::PathBuf;

    /// Real Windows 11 Pro (German, CP850) `reg query "...\Environment" /v Path` raw pipe bytes.
    const REG_ENV_PATH_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_env_path.bin");

    fn reg_path_output(kind: &str, data: &str) -> CmdOutput {
        CmdOutput::ok(format!(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\r\n    Path    {kind}    {data}\r\n\r\n"
        ))
    }

    fn env_reg_export(path_escaped: &str) -> Vec<u8> {
        utf16(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment]\r\n\
            \"Path\"=\"{path_escaped}\"\r\n\
            \"OS\"=\"Windows_NT\"\r\n\r\n"
        ))
    }

    #[test]
    fn evaluates_unexpanded_and_expanded_core_paths_case_insensitively() {
        let win = PathBuf::from(r"C:\Windows");

        // Healthy unexpanded REG_EXPAND_SZ.
        let healthy = RegValue {
            name: "Path".into(),
            kind: "REG_EXPAND_SZ".into(),
            data: r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;C:\Tools".into(),
        };
        assert!(
            !evaluate_path_value(Some(&healthy), &win)
                .unwrap()
                .has_issue()
        );

        // Healthy expanded & mixed-case/trailing-slash/quoted forms.
        let expanded = RegValue {
            name: "Path".into(),
            kind: "REG_EXPAND_SZ".into(),
            data: r#""C:\WINDOWS\System32\";%windir%/;C:\Windows\system32\wbem\"#.into(),
        };
        assert!(
            !evaluate_path_value(Some(&expanded), &win)
                .unwrap()
                .has_issue()
        );

        // Wrong type (REG_SZ) with all paths present.
        let wrong_type = RegValue {
            name: "Path".into(),
            kind: "REG_SZ".into(),
            data: r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem".into(),
        };
        let f = evaluate_path_value(Some(&wrong_type), &win).unwrap();
        assert!(f.wrong_type);
        assert!(f.missing_core.is_empty());

        // Missing Wbem and SystemRoot on non-C Windows install.
        let d_win = PathBuf::from(r"D:\WinOS");
        let partial = RegValue {
            name: "Path".into(),
            kind: "REG_EXPAND_SZ".into(),
            data: r"D:\WinOS\System32;C:\Windows;D:\Custom\Bin".into(),
        };
        let f2 = evaluate_path_value(Some(&partial), &d_win).unwrap();
        assert!(!f2.wrong_type);
        assert_eq!(
            f2.missing_core,
            vec![r"%SystemRoot%", r"%SystemRoot%\System32\Wbem"]
        );

        // Non-string type errors out cleanly (recorded as Unchecked).
        let binary = RegValue {
            name: "Path".into(),
            kind: "REG_BINARY".into(),
            data: "0102".into(),
        };
        assert!(evaluate_path_value(Some(&binary), &win).is_err());
    }

    #[test]
    fn build_repaired_path_preserves_existing_entries_without_double_semicolons() {
        assert_eq!(
            build_repaired_path(r"C:\Custom\Bin", &[r"%SystemRoot%\System32\Wbem"]),
            r"C:\Custom\Bin;%SystemRoot%\System32\Wbem"
        );
        assert_eq!(
            build_repaired_path(r"C:\Custom\Bin;", &[r"%SystemRoot%"]),
            r"C:\Custom\Bin;%SystemRoot%"
        );
        assert_eq!(
            build_repaired_path(r"%SystemRoot%\system32", &[]),
            r"%SystemRoot%\system32"
        );
        assert_eq!(
            build_repaired_path("", CORE_SYSTEM_PATHS),
            r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem"
        );
    }

    #[tokio::test]
    async fn scan_detects_reg_sz_and_missing_core_paths_and_records_unchecked_on_error() {
        let win = PathBuf::from(r"C:\Windows");

        // Broken: REG_SZ and missing Wbem.
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Path",
            reg_path_output("REG_SZ", r"%SystemRoot%\system32;%SystemRoot%;C:\MyApp"),
        );
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &ModuleConfig::default(), &win, &unchecked).await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, SYSTEM_PATH_ISSUE_ID);
        assert_eq!(issue.risk_score, RiskScore::Medium);
        assert!(issue.is_selected);
        assert!(!issue.requires_reboot);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert!(handles_issue(&issue.id));

        // Healthy: no findings.
        let mock_ok = MockCommandRunner::new();
        mock_ok.add_response(
            "/v Path",
            reg_path_output(
                "REG_EXPAND_SZ",
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
            ),
        );
        let unchecked_ok = Unchecked::default();
        assert!(
            scan(&mock_ok, &ModuleConfig::default(), &win, &unchecked_ok)
                .await
                .is_empty()
        );
        assert!(unchecked_ok.notes().is_empty());

        // Refused query -> Unchecked.
        let mock_err = MockCommandRunner::new();
        mock_err.add_response(
            "/v Path",
            CmdOutput::with_output(1, "", "ERROR: Access is denied."),
        );
        let unchecked_err = Unchecked::default();
        assert!(
            scan(&mock_err, &ModuleConfig::default(), &win, &unchecked_err)
                .await
                .is_empty()
        );
        assert_eq!(unchecked_err.notes(), vec![SYSTEM_PATH_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn fix_backs_up_single_value_restores_expand_sz_appends_missing_and_verifies() {
        let dir = TempDir::new("path_env_fix_ok");
        let backup_dir = dir.path().join("backups");
        let win = PathBuf::from(r"C:\Windows");

        let before_val = r"C:\MyTools;%SystemRoot%\system32";
        let expected_after =
            r"C:\MyTools;%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem";

        let mock = MockCommandRunner::new();
        mock.add_response("/v Path", reg_path_output("REG_SZ", before_val));
        mock.add_response_after(
            "reg.exe add",
            "/v Path",
            reg_path_output("REG_EXPAND_SZ", expected_after),
        );
        mock.add_written_file(
            "reg.exe export",
            2,
            env_reg_export(r"C:\\MyTools;%SystemRoot%\\system32"),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        let msg = fix(&mock, &cfg, &backup_dir, &win).await.unwrap();
        assert!(msg.contains("REG_EXPAND_SZ"), "{msg}");
        assert!(msg.contains("backup"), "{msg}");

        // Verify reg add used REG_EXPAND_SZ and preserved C:\MyTools.
        let add_cmd = mock
            .executed()
            .into_iter()
            .find(|c| c.contains("reg.exe add"))
            .expect("reg add must run");
        assert!(add_cmd.contains("/t REG_EXPAND_SZ"), "{add_cmd}");
        assert!(add_cmd.contains(expected_after), "{add_cmd}");

        // Verify single-value anchored backup exists and only backs up Path (not OS).
        let backups = RegBackupManager::with_dir(backup_dir).list_backups();
        assert_eq!(backups.len(), 1);
        let backup_bytes = std::fs::read(&backups[0].file_path).unwrap();
        let backup_text = crate::safety::reg_backup::test_support::text_of(&backup_bytes);
        assert!(backup_text.contains("\"Path\"="), "{backup_text}");
        assert!(!backup_text.contains("\"OS\"="), "{backup_text}");
    }

    #[tokio::test]
    async fn parses_real_captured_windows11_env_path_as_healthy() {
        let win = PathBuf::from(r"C:\Windows");
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Path",
            CmdOutput::ok(decode_output_in(REG_ENV_PATH_REAL, CodePage::of("reg.exe"))),
        );
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &ModuleConfig::default(), &win, &unchecked).await;
        assert!(issues.is_empty(), "{issues:?}");
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn fix_fails_honestly_when_readback_still_shows_reg_sz_or_missing_entry() {
        let dir = TempDir::new("path_env_fix_verify_fail");
        let win = PathBuf::from(r"C:\Windows");
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Path",
            reg_path_output("REG_SZ", r"%SystemRoot%\system32"),
        );
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let err = fix(&mock, &cfg, dir.path(), &win).await.unwrap_err();
        assert!(
            err.contains("verification still reports a problem"),
            "{err}"
        );
    }
}
