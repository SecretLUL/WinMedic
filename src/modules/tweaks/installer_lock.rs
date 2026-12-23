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

/// Parse the JSON emitted by [`MSIEXEC_PROCESS_SCRIPT`].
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

/// Whether `issue_id` belongs to this submodule.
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

    fn reg_for(
        mock: &MockCommandRunner,
        cfg: &ModuleConfig,
        backup_dir: Option<&Path>,
    ) -> SafeRegistry {
        let mut reg = SafeRegistry::via_runner(Arc::new(mock.clone()))
            .with_auto_backup(cfg.auto_backup_registry);
        if let Some(dir) = backup_dir {
            reg = reg.with_backup_dir(dir.to_path_buf());
        }
        reg
    }

    /// Real Windows 11 Pro `MSIEXEC_PROCESS_SCRIPT` raw UTF-8 pipe bytes (0 running msiexec.exe).
    const POWERSHELL_MSIEXEC_IDLE_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_msiexec_processes.bin");

    /// Constructed `reg query` output for a stuck `Installer\InProgress` lock
    /// (healthy host has no stuck `InProgress` key).
    const INPROGRESS_REG_QUERY_CONSTRUCTED: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress\r\n    ProductName    REG_SZ    BrokenApp\r\n\r\n";

    fn inprogress_reg_query_constructed() -> CmdOutput {
        CmdOutput::ok(INPROGRESS_REG_QUERY_CONSTRUCTED)
    }

    fn inprogress_reg_export_constructed() -> Vec<u8> {
        utf16(
            "Windows Registry Editor Version 5.00\r\n\r\n\
            [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress]\r\n\
            \"ProductName\"=\"BrokenApp\"\r\n\r\n",
        )
    }

    #[tokio::test]
    async fn msiexec_process_script_has_zero_powershell_parse_errors() {
        assert_eq!(powershell_parse_errors(MSIEXEC_PROCESS_SCRIPT).await, 0);
    }

    #[test]
    fn parses_real_captured_msiexec_processes_fixture() {
        let decoded = decode_output_in(POWERSHELL_MSIEXEC_IDLE_REAL, CodePage::of("powershell"));
        assert_eq!(
            parse_msiexec_processes_json(&decoded).unwrap(),
            MsiexecProcessState {
                count: 0,
                pids: vec![]
            }
        );
    }

    #[test]
    fn parses_msiexec_process_json_variants() {
        assert_eq!(
            parse_msiexec_processes_json(r#"{"ok":true,"count":0,"pids":[]}"#).unwrap(),
            MsiexecProcessState {
                count: 0,
                pids: vec![]
            }
        );
        assert_eq!(
            parse_msiexec_processes_json(r#"{"ok":true,"count":1,"pids":4242}"#).unwrap(),
            MsiexecProcessState {
                count: 1,
                pids: vec![4242]
            }
        );
        assert_eq!(
            parse_msiexec_processes_json(r#"{"ok":true,"count":2,"pids":[100,200]}"#).unwrap(),
            MsiexecProcessState {
                count: 2,
                pids: vec![100, 200]
            }
        );
        assert!(parse_msiexec_processes_json(r#"{"ok":false,"error":"WMI down"}"#).is_err());
        assert!(parse_msiexec_processes_json("").is_err());
        assert!(parse_msiexec_processes_json("not json").is_err());
    }

    #[tokio::test]
    async fn scan_is_clean_when_inprogress_key_is_absent() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "Installer\\InProgress",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key.",
            ),
        );
        let cfg = ModuleConfig::default();
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &unchecked).await;
        assert!(issues.is_empty());
        assert!(unchecked.notes().is_empty());
        // Should not even invoke PowerShell when no lock key exists.
        assert_eq!(mock.executed().len(), 1);
    }

    #[tokio::test]
    async fn scan_flags_stuck_lock_only_when_no_msiexec_is_running() {
        let mock = MockCommandRunner::new();
        mock.add_response("Installer\\InProgress", inprogress_reg_query_constructed());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        let cfg = ModuleConfig::default();
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &unchecked).await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, INSTALLER_LOCK_ID);
        assert_eq!(issue.risk_score, RiskScore::Medium);
        assert!(issue.is_selected);
        assert!(!issue.requires_reboot);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert!(handles_issue(&issue.id));
    }

    #[tokio::test]
    async fn scan_does_not_flag_when_msiexec_is_actively_running() {
        let mock = MockCommandRunner::new();
        mock.add_response("Installer\\InProgress", inprogress_reg_query_constructed());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":1,"pids":5120}"#),
        );
        let cfg = ModuleConfig::default();
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &unchecked).await;
        assert!(issues.is_empty());
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_process_query_or_reg_query_fails() {
        // Case 1: process query fails while InProgress exists -> MUST record Unchecked, never assume idle.
        let mock = MockCommandRunner::new();
        mock.add_response("Installer\\InProgress", inprogress_reg_query_constructed());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":false,"error":"Access denied"}"#),
        );
        let cfg = ModuleConfig::default();
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &unchecked).await;
        assert!(issues.is_empty());
        assert_eq!(unchecked.notes(), vec![INSTALLER_LOCK_NOT_CHECKED]);

        // Case 2: reg query fails with Access Denied -> Unchecked.
        let mock2 = MockCommandRunner::new();
        mock2.add_response(
            "Installer\\InProgress",
            CmdOutput::with_output(1, "", "ERROR: Access is denied."),
        );
        let cfg2 = ModuleConfig::default();
        let unchecked2 = Unchecked::default();
        let issues2 = scan(&mock2, &reg_for(&mock2, &cfg2, None), &cfg2, &unchecked2).await;
        assert!(issues2.is_empty());
        assert_eq!(unchecked2.notes(), vec![INSTALLER_LOCK_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn fix_backs_up_deletes_and_verifies_removal() {
        let dir = TempDir::new("installer_lock_fix_ok");
        let backup_dir = dir.path().join("backups");
        let mock = MockCommandRunner::new();
        mock.add_response(
            "query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress",
            inprogress_reg_query_constructed(),
        );
        mock.add_response_after(
            "reg.exe delete",
            "query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key.",
            ),
        );
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        mock.add_written_file("reg.exe export", 2, inprogress_reg_export_constructed());
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe delete", CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        let msg = fix(&mock, &reg_for(&mock, &cfg, Some(&backup_dir)), &cfg)
            .await
            .unwrap();
        assert!(msg.contains("Removed"), "{msg}");
        assert!(msg.contains("backup"), "{msg}");

        let backups = RegBackupManager::with_dir(backup_dir).list_backups();
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].key_path, INSTALLER_INPROGRESS_KEY);
    }

    #[tokio::test]
    async fn fix_aborts_if_msiexec_started_before_repair() {
        let dir = TempDir::new("installer_lock_fix_busy");
        let mock = MockCommandRunner::new();
        mock.add_response("Installer\\InProgress", inprogress_reg_query_constructed());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":2,"pids":[111,222]}"#),
        );

        let cfg = ModuleConfig::default();
        let err = fix(&mock, &reg_for(&mock, &cfg, Some(dir.path())), &cfg)
            .await
            .unwrap_err();
        assert!(err.contains("msiexec.exe is currently running"), "{err}");
        assert!(
            !mock.executed().iter().any(|c| c.contains("reg.exe delete")),
            "must not delete key while msiexec is running"
        );
    }

    #[tokio::test]
    async fn fix_aborts_if_backup_fails_and_fails_honestly_if_readback_still_sees_key() {
        // Backup failure aborts before delete.
        let dir = TempDir::new("installer_lock_fix_backup_fail");
        let mock = MockCommandRunner::new();
        mock.add_response("Installer\\InProgress", inprogress_reg_query_constructed());
        mock.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        mock.add_response("reg.exe export", CmdOutput::failed(1, "export denied"));
        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        let err = fix(
            &mock,
            &reg_for(&mock, &cfg, Some(&dir.path().join("backups"))),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(err.contains("backup"), "{err}");
        assert!(!mock.executed().iter().any(|c| c.contains("reg.exe delete")));

        // Read-back failure when key remains after reg delete.
        let mock2 = MockCommandRunner::new();
        mock2.add_response("query", inprogress_reg_query_constructed());
        mock2.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        mock2.add_response("reg.exe delete", CmdOutput::ok(""));
        let cfg2 = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let err2 = fix(&mock2, &reg_for(&mock2, &cfg2, Some(dir.path())), &cfg2)
            .await
            .unwrap_err();
        assert!(err2.contains("still present"), "{err2}");
    }
}
