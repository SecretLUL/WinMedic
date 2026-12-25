//! Stuck Windows Installer (`msiexec`) lock detection and safe cleanup.
//!
//! When an MSI installation crashes or is forcibly terminated, Windows Installer
//! can leave behind `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress`.
//! Subsequent `.msi` installations then fail with Error 1618 ("Another
//! installation is already in progress").
//!
//! To avoid ever corrupting a legitimate live installation, this check flags the
//! key ONLY when a language-neutral process query confirms that zero
//! `msiexec.exe` processes are running. Any failed or refused query records an
//! `Unchecked` note and never assumes the installer is idle.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{self, BackupSpec, RegView, SafeRegistry};
use serde::Deserialize;
use std::time::Duration;

pub const INSTALLER_INPROGRESS_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";
pub const INSTALLER_LOCK_ID: &str = "tweak_msi_installer_lock";
pub const INSTALLER_LOCK_NOT_CHECKED: &str = "Windows Installer lock status was not checked: the InProgress registry key or running msiexec.exe processes could not be queried.";

/// Language-neutral query for running `msiexec.exe` processes.
///
/// Primary source is CIM `Win32_Process` filtered by executable name; if WMI is
/// unavailable, falls back to `[System.Diagnostics.Process]::GetProcessesByName`.
/// Emits strict JSON so parsing never depends on display language.
const MSIEXEC_PROCESS_SCRIPT: &str = r#"try {
  $procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction Stop)
  $pids = @($procs | ForEach-Object { [uint32]$_.ProcessId })
  [PSCustomObject]@{ ok = $true; count = $procs.Count; pids = $pids } | ConvertTo-Json -Compress
} catch {
  try {
    $procs = @([System.Diagnostics.Process]::GetProcessesByName('msiexec'))
    $pids = @($procs | ForEach-Object { [uint32]$_.Id })
    [PSCustomObject]@{ ok = $true; count = $procs.Count; pids = $pids } | ConvertTo-Json -Compress
  } catch {
    [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
  }
}"#;

/// Result of querying running `msiexec.exe` processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsiexecProcessState {
    pub count: usize,
    pub pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
struct RawMsiexecResponse {
    ok: bool,
    #[serde(default)]
    count: Option<usize>,
    #[serde(default)]
    pids: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

/// Parse the JSON emitted by `MSIEXEC_PROCESS_SCRIPT`.
pub fn parse_msiexec_processes_json(stdout: &str) -> Result<MsiexecProcessState, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("msiexec.exe process query returned empty output".to_string());
    }
    let resp: RawMsiexecResponse = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse msiexec.exe process JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "msiexec.exe process query failed".to_string()));
    }
    let pids = match resp.pids {
        serde_json::Value::Null => Vec::new(),
        serde_json::Value::Number(n) => {
            let pid = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("Invalid PID number in msiexec JSON: {n}"))?;
            vec![pid]
        }
        serde_json::Value::Array(arr) => {
            let mut parsed = Vec::with_capacity(arr.len());
            for item in arr {
                let pid = item
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| format!("Invalid PID entry in msiexec JSON: {item}"))?;
                parsed.push(pid);
            }
            parsed
        }
        other => {
            return Err(format!("Unexpected pids payload in msiexec JSON: {other}"));
        }
    };
    let count = match resp.count {
        Some(c) => c.max(pids.len()),
        None => pids.len(),
    };
    Ok(MsiexecProcessState { count, pids })
}

async fn query_inprogress_key(
    reg: &SafeRegistry,
) -> Result<Option<Vec<registry::RegKeyValues>>, String> {
    match reg
        .query_key(INSTALLER_INPROGRESS_KEY, RegView::Default, false)
        .await
        .map_err(|e| e.to_string())?
    {
        Some(keys) if !keys.is_empty() => Ok(Some(keys)),
        _ => Ok(None),
    }
}

async fn query_msiexec_processes(
    runner: &dyn CommandRunner,
) -> Result<MsiexecProcessState, String> {
    let out = runner
        .query_powershell(MSIEXEC_PROCESS_SCRIPT, Duration::from_secs(15))
        .await?;
    if !out.success {
        return Err(format!(
            "msiexec.exe process query failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    parse_msiexec_processes_json(&out.stdout)
}

fn build_issue(config: &ModuleConfig, keys: &[registry::RegKeyValues]) -> Issue {
    let value_summary = keys
        .iter()
        .flat_map(|k| k.values.iter())
        .map(|v| format!("{} ({}) = {}", v.name, v.kind, v.data))
        .collect::<Vec<_>>();
    let details = if value_summary.is_empty() {
        format!("{INSTALLER_INPROGRESS_KEY} exists (no values)\nRunning msiexec.exe processes: 0")
    } else {
        format!(
            "{INSTALLER_INPROGRESS_KEY}\n{}\nRunning msiexec.exe processes: 0",
            value_summary.join("\n")
        )
    };

    let mut steps = vec!["Verify no msiexec.exe process is currently running".to_string()];
    if config.auto_backup_registry {
        steps.push(format!(
            "Back up {INSTALLER_INPROGRESS_KEY} to the registry backups"
        ));
    }
    steps.push(format!(r#"reg delete "{INSTALLER_INPROGRESS_KEY}" /f"#));
    steps.push("Read the Installer\\InProgress key back and confirm it is gone".to_string());

    Issue::new(
        INSTALLER_LOCK_ID,
        "tweaks",
        "Windows Installer is stuck in an in-progress state (Error 1618)",
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::Medium,
        "The Windows Installer InProgress registry lock is present even though no msiexec.exe process is running. A crashed or interrupted installer leaves this key behind, causing new .msi installations and updates to fail with Error 1618.",
        details,
        if config.auto_backup_registry {
            "Back up and remove the stale Windows Installer InProgress lock key"
        } else {
            "Remove the stale Windows Installer InProgress lock key"
        },
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts)
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == INSTALLER_LOCK_ID
}

/// Scan for a stale Windows Installer `InProgress` lock while no `msiexec.exe`
/// process is active.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let keys = match query_inprogress_key(reg).await {
        Ok(Some(keys)) => keys,
        Ok(None) => return Vec::new(),
        Err(_) => {
            not_checked.push(INSTALLER_LOCK_NOT_CHECKED);
            return Vec::new();
        }
    };

    match query_msiexec_processes(runner).await {
        Ok(state) if state.count == 0 => vec![build_issue(config, &keys)],
        Ok(_) => Vec::new(),
        Err(_) => {
            not_checked.push(INSTALLER_LOCK_NOT_CHECKED);
            Vec::new()
        }
    }
}

/// Safely remove the stale `Installer\InProgress` key after confirming no
/// `msiexec.exe` process started in the meantime, backing up the key first when
/// `config.auto_backup_registry` is enabled, and reading back to verify removal.
pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
) -> Result<String, String> {
    if query_inprogress_key(reg).await?.is_none() {
        return Ok(
            "The Windows Installer InProgress lock key is already gone - nothing to change."
                .to_string(),
        );
    }

    let procs = query_msiexec_processes(runner).await.map_err(|e| {
        format!(
            "Aborted: could not verify whether msiexec.exe is running ({e}). Nothing was changed."
        )
    })?;
    if procs.count > 0 {
        return Err(format!(
            "Aborted: msiexec.exe is currently running ({} process(es)). Wait for the active installation to finish before clearing the lock. Nothing was changed.",
            procs.count
        ));
    }

    reg.delete_key_verified(
        INSTALLER_INPROGRESS_KEY,
        RegView::Default,
        Some(BackupSpec::key(
            INSTALLER_INPROGRESS_KEY,
            RegView::Default,
            "Before removing stuck Windows Installer InProgress lock key",
        )),
    )
    .await
    .map_err(|e| e.to_string())?;

    Ok(format!(
        "Removed the stuck Windows Installer InProgress lock key.{}",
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
    use crate::safety::reg_backup::test_support::utf16;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_parse_errors};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;
    use std::path::Path;
    use std::sync::Arc;

    const MSIEXEC_IDLE_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_msiexec_processes.bin");
    const INPROGRESS_QUERY: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress\r\n    ProductName    REG_SZ    BrokenApp\r\n\r\n";

    fn reg_for(mock: &MockCommandRunner, cfg: &ModuleConfig, dir: Option<&Path>) -> SafeRegistry {
        let mut reg = SafeRegistry::via_runner(Arc::new(mock.clone()))
            .with_auto_backup(cfg.auto_backup_registry);
        if let Some(d) = dir {
            reg = reg.with_backup_dir(d.to_path_buf());
        }
        reg
    }

    fn missing_key() -> CmdOutput {
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key.",
        )
    }

    #[tokio::test]
    async fn script_parses_and_parser_handles_fixture_and_variants() {
        assert_eq!(powershell_parse_errors(MSIEXEC_PROCESS_SCRIPT).await, 0);
        let decoded = decode_output_in(MSIEXEC_IDLE_REAL, CodePage::of("powershell"));
        assert_eq!(
            parse_msiexec_processes_json(&decoded).unwrap(),
            MsiexecProcessState {
                count: 0,
                pids: vec![]
            }
        );

        for (raw, expected) in [
            (r#"{"ok":true,"count":0,"pids":[]}"#, Some((0, vec![]))),
            (
                r#"{"ok":true,"count":1,"pids":4242}"#,
                Some((1, vec![4242])),
            ),
            (
                r#"{"ok":true,"count":2,"pids":[100,200]}"#,
                Some((2, vec![100, 200])),
            ),
            (r#"{"ok":false,"error":"WMI down"}"#, None),
            ("", None),
            ("not json", None),
        ] {
            let got = parse_msiexec_processes_json(raw)
                .ok()
                .map(|s| (s.count, s.pids));
            assert_eq!(got, expected, "{raw}");
        }
    }

    #[tokio::test]
    async fn scan_gates_on_inprogress_key_and_active_msiexec() {
        let cfg = ModuleConfig::default();
        for (case, reg_out, ps_out, expect_id, expect_unchecked, expect_exec_len) in [
            ("absent_skips_ps", missing_key(), None, None, false, 1),
            (
                "stuck_idle",
                CmdOutput::ok(INPROGRESS_QUERY),
                Some(r#"{"ok":true,"count":0,"pids":[]}"#),
                Some(INSTALLER_LOCK_ID),
                false,
                2,
            ),
            (
                "busy_msiexec",
                CmdOutput::ok(INPROGRESS_QUERY),
                Some(r#"{"ok":true,"count":1,"pids":5120}"#),
                None,
                false,
                2,
            ),
            (
                "ps_error_unchecked",
                CmdOutput::ok(INPROGRESS_QUERY),
                Some(r#"{"ok":false,"error":"Access denied"}"#),
                None,
                true,
                2,
            ),
            (
                "reg_denied_unchecked",
                CmdOutput::with_output(1, "", "ERROR: Access is denied."),
                None,
                None,
                true,
                1,
            ),
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response(r"Installer\InProgress", reg_out);
            if let Some(ps) = ps_out {
                mock.add_response("Win32_Process", CmdOutput::ok(ps));
            }
            let unchecked = Unchecked::default();
            let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &unchecked).await;
            assert_eq!(mock.executed().len(), expect_exec_len, "{case}");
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
            let notes = if expect_unchecked {
                vec![INSTALLER_LOCK_NOT_CHECKED]
            } else {
                vec![]
            };
            assert_eq!(unchecked.notes(), notes, "{case}");
        }
    }

    #[tokio::test]
    async fn fix_backs_up_deletes_and_enforces_safety_aborts() {
        let dir = TempDir::new("installer_lock_fix");
        let backup_dir = dir.path().join("backups");
        let q = r"query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";

        let mock = MockCommandRunner::new();
        mock.add_response(q, CmdOutput::ok(INPROGRESS_QUERY));
        mock.add_response_after("reg.exe delete", q, missing_key());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress]\r\n\"ProductName\"=\"BrokenApp\"\r\n\r\n"),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe delete", CmdOutput::ok(""));
        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        fix(&mock, &reg_for(&mock, &cfg, Some(&backup_dir)), &cfg)
            .await
            .unwrap();
        let backups = RegBackupManager::with_dir(backup_dir).list_backups();
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].key_path, INSTALLER_INPROGRESS_KEY);

        // Busy msiexec, failed backup, and sticky read-back must all fail cleanly.
        for (case, ps_json, export_out, use_backup, expect_delete) in [
            (
                "busy_msiexec",
                r#"{"ok":true,"count":2,"pids":[111,222]}"#,
                CmdOutput::ok(""),
                true,
                false,
            ),
            (
                "backup_failed",
                r#"{"ok":true,"count":0,"pids":[]}"#,
                CmdOutput::failed(1, "export denied"),
                true,
                false,
            ),
            (
                "readback_still_present",
                r#"{"ok":true,"count":0,"pids":[]}"#,
                CmdOutput::ok(""),
                false,
                true,
            ),
        ] {
            let m = MockCommandRunner::new();
            m.add_response(r"Installer\InProgress", CmdOutput::ok(INPROGRESS_QUERY));
            m.add_response("Win32_Process", CmdOutput::ok(ps_json));
            m.add_response("reg.exe export", export_out);
            m.add_response("reg.exe delete", CmdOutput::ok(""));
            let c = ModuleConfig {
                auto_backup_registry: use_backup,
                ..ModuleConfig::default()
            };
            assert!(
                fix(&m, &reg_for(&m, &c, Some(&dir.path().join(case))), &c)
                    .await
                    .is_err(),
                "{case}"
            );
            assert_eq!(
                m.executed()
                    .iter()
                    .any(|cmd| cmd.contains("reg.exe delete")),
                expect_delete,
                "{case}"
            );
        }
    }
}
