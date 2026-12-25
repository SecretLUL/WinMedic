//! Stuck Windows Installer (`msiexec`) `InProgress` lock check & cleanup.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{BackupSpec, RegView, SafeRegistry};
use serde::Deserialize;
use std::time::Duration;

pub const INSTALLER_INPROGRESS_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";
pub const INSTALLER_LOCK_ID: &str = "tweak_msi_installer_lock";
pub const INSTALLER_LOCK_NOT_CHECKED: &str = "Windows Installer lock status was not checked: the InProgress registry key or running msiexec.exe processes could not be queried.";

const MSIEXEC_PROCESS_SCRIPT: &str = r#"try {
  $procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction Stop)
  [PSCustomObject]@{ ok = $true; count = $procs.Count; pids = @($procs | ForEach-Object { [uint32]$_.ProcessId }) } | ConvertTo-Json -Compress
} catch {
  try {
    $procs = @([System.Diagnostics.Process]::GetProcessesByName('msiexec'))
    [PSCustomObject]@{ ok = $true; count = $procs.Count; pids = @($procs | ForEach-Object { [uint32]$_.Id }) } | ConvertTo-Json -Compress
  } catch { [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress }
}"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsiexecProcessState {
    pub count: usize,
    pub pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
struct RawMsiexec {
    ok: bool,
    #[serde(default)]
    count: Option<usize>,
    #[serde(default)]
    pids: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

pub fn parse_msiexec_processes_json(stdout: &str) -> Result<MsiexecProcessState, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("msiexec.exe process query returned empty output".into());
    }
    let r: RawMsiexec = serde_json::from_str(t)
        .map_err(|e| format!("Could not parse msiexec.exe process JSON: {e}"))?;
    if !r.ok {
        return Err(r
            .error
            .unwrap_or_else(|| "msiexec.exe process query failed".into()));
    }
    let pids = match r.pids {
        serde_json::Value::Null => vec![],
        serde_json::Value::Number(n) => vec![
            n.as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or("Invalid PID")?,
        ],
        serde_json::Value::Array(a) => a
            .into_iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .ok_or("Invalid PID")
            })
            .collect::<Result<_, _>>()?,
        other => return Err(format!("Unexpected pids payload: {other}")),
    };
    Ok(MsiexecProcessState {
        count: r.count.map_or(pids.len(), |c| c.max(pids.len())),
        pids,
    })
}

async fn query_inprogress(
    reg: &SafeRegistry,
) -> Result<Option<Vec<crate::utils::registry::RegKeyValues>>, String> {
    Ok(reg
        .query_key(INSTALLER_INPROGRESS_KEY, RegView::Default, false)
        .await
        .map_err(|e| e.to_string())?
        .filter(|k| !k.is_empty()))
}

async fn query_msiexec(runner: &dyn CommandRunner) -> Result<MsiexecProcessState, String> {
    let o = runner
        .query_powershell(MSIEXEC_PROCESS_SCRIPT, Duration::from_secs(15))
        .await?;
    if !o.success {
        return Err(format!("msiexec.exe query failed ({:?})", o.exit_code));
    }
    parse_msiexec_processes_json(&o.stdout)
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == INSTALLER_LOCK_ID
}

pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let keys = match query_inprogress(reg).await {
        Ok(Some(k)) => k,
        Ok(None) => return vec![],
        Err(_) => {
            not_checked.push(INSTALLER_LOCK_NOT_CHECKED);
            return vec![];
        }
    };
    match query_msiexec(runner).await {
        Ok(st) if st.count == 0 => {
            let vals: Vec<_> = keys
                .iter()
                .flat_map(|k| &k.values)
                .map(|v| format!("{} ({}) = {}", v.name, v.kind, v.data))
                .collect();
            let details = format!(
                "{INSTALLER_INPROGRESS_KEY}{}\nRunning msiexec.exe processes: 0",
                if vals.is_empty() {
                    " exists (no values)".into()
                } else {
                    format!("\n{}", vals.join("\n"))
                }
            );
            let mut steps = vec!["Verify no msiexec.exe process is currently running".into()];
            if cfg.auto_backup_registry {
                steps.push(format!(
                    "Back up {INSTALLER_INPROGRESS_KEY} to the registry backups"
                ));
            }
            steps.extend([
                format!(r#"reg delete "{INSTALLER_INPROGRESS_KEY}" /f"#),
                "Read the Installer\\InProgress key back and confirm it is gone".into(),
            ]);
            vec![super::tweak_issue(
                INSTALLER_LOCK_ID, "Windows Installer is stuck in an in-progress state (Error 1618)", Severity::Warning, RiskScore::Medium,
                "The Windows Installer InProgress lock key is present while no msiexec.exe process is running, blocking new MSI installs with Error 1618.",
                details, "Back up and remove the stale Windows Installer InProgress lock key", steps,
            ).with_repair_phase(RepairPhase::PoliciesAndServices).with_benefit(RepairBenefit::WindowsParts)]
        }
        Ok(_) => vec![],
        Err(_) => {
            not_checked.push(INSTALLER_LOCK_NOT_CHECKED);
            vec![]
        }
    }
}

pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
) -> Result<String, String> {
    if query_inprogress(reg).await?.is_none() {
        return Ok(
            "The Windows Installer InProgress lock key is already gone - nothing to change.".into(),
        );
    }
    let procs = query_msiexec(runner).await.map_err(|e| {
        format!(
            "Aborted: could not verify whether msiexec.exe is running ({e}). Nothing was changed."
        )
    })?;
    if procs.count > 0 {
        return Err(format!(
            "Aborted: msiexec.exe is currently running ({} process(es)). Nothing was changed.",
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
        if cfg.auto_backup_registry {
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
    use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_parse_errors};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::registry::InMemoryRegistryStore;
    use crate::utils::test_tmp::TempDir;

    const REAL_MSI: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_msiexec_processes.bin");
    const INPROG: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress\r\n    ProductName    REG_SZ    BrokenApp\r\n\r\n";

    #[tokio::test]
    async fn script_fixture_scan_and_fix() {
        assert_eq!(powershell_parse_errors(MSIEXEC_PROCESS_SCRIPT).await, 0);
        assert_eq!(
            parse_msiexec_processes_json(&decode_output_in(REAL_MSI, CodePage::of("powershell")))
                .unwrap()
                .count,
            0
        );
        let cfg = ModuleConfig::default();
        for (has_k, fail_r, ps, id, note) in [
            (false, false, None, None, None),
            (
                true,
                false,
                Some(r#"{"ok":true,"count":0,"pids":[]}"#),
                Some(INSTALLER_LOCK_ID),
                None,
            ),
            (
                true,
                false,
                Some(r#"{"ok":true,"count":1,"pids":9}"#),
                None,
                None,
            ),
            (false, true, None, None, Some(INSTALLER_LOCK_NOT_CHECKED)),
        ] {
            let (m, s, nc) = (
                MockCommandRunner::new(),
                InMemoryRegistryStore::new(),
                Unchecked::default(),
            );
            if has_k {
                s.load_reg_query(INPROG, RegView::Default);
            }
            if fail_r {
                s.fail_reads_matching("InProgress", "denied");
            }
            if let Some(j) = ps {
                m.add_response("Win32_Process", CmdOutput::ok(j));
            }
            assert!(
                scan(&m, &super::super::test_reg(&s, false, None), &cfg, &nc)
                    .await
                    .first()
                    .map(|i| i.id.as_str())
                    == id
                    && nc.notes() == note.into_iter().collect::<Vec<_>>()
            );
        }
        let d = TempDir::new("msi");
        let bak = d.path().join("bak");
        let m = MockCommandRunner::new();
        m.add_response(
            "Win32_Process",
            CmdOutput::ok(r#"{"ok":true,"count":0,"pids":[]}"#),
        );
        let s = InMemoryRegistryStore::new();
        s.load_reg_query(INPROG, RegView::Default);
        fix(&m, &super::super::test_reg(&s, true, Some(&bak)), &cfg)
            .await
            .unwrap();
        assert_eq!(
            RegBackupManager::with_dir(bak).list_backups()[0].key_path,
            INSTALLER_INPROGRESS_KEY
        );
        for (ps, bak_on, exp_del) in [
            (r#"{"ok":true,"count":1,"pids":[1]}"#, true, false),
            (r#"{"ok":true,"count":0,"pids":[]}"#, true, false),
            (r#"{"ok":true,"count":0,"pids":[]}"#, false, true),
        ] {
            let (mm, ss) = (MockCommandRunner::new(), InMemoryRegistryStore::new());
            mm.add_response("Win32_Process", CmdOutput::ok(ps));
            ss.load_reg_query(INPROG, RegView::Default);
            ss.fail_exports_matching("InProgress", "denied");
            if !bak_on {
                ss.make_delete_sticky(INSTALLER_INPROGRESS_KEY, None, RegView::Default);
            }
            assert!(
                fix(
                    &mm,
                    &super::super::test_reg(&ss, bak_on, Some(&d.path().join("x"))),
                    &ModuleConfig {
                        auto_backup_registry: bak_on,
                        ..cfg
                    }
                )
                .await
                .is_err()
                    && !ss.recorded_deletes().is_empty() == exp_del
            );
        }
    }
}
