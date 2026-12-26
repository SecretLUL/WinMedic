//! Offline `SOFTWARE` hive `Winlogon\Shell` and `Winlogon\Userinit` issues and repairs.

use super::OfflineModule;
use super::bcd::is_winre_ramdisk_path;
use super::hive::flush_pending_unloads;
use super::target::{OfflineTarget, strip_verbatim_prefix};
use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
pub use crate::modules::windows_rules::winlogon::{
    DEFAULT_WINLOGON_SHELL, DEFAULT_WINLOGON_USERINIT,
};
use crate::modules::windows_rules::winlogon::{
    WINLOGON_SUBKEY, WinlogonTarget, is_default_winlogon_shell,
    is_valid_winlogon_userinit as shared_valid_userinit,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::registry;
use chrono::Local;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const OFFLINE_WINLOGON_SHELL_ID: &str = "offline_winlogon_shell";
pub const OFFLINE_WINLOGON_USERINIT_ID: &str = "offline_winlogon_userinit";

pub fn is_valid_winlogon_shell(v: &str) -> bool {
    is_default_winlogon_shell(v, WinlogonTarget::Offline)
}
pub fn is_valid_winlogon_userinit(v: &str) -> bool {
    shared_valid_userinit(v, WinlogonTarget::Offline)
}

#[allow(clippy::too_many_arguments)]
fn build_issue(
    id: &'static str,
    val_name: &'static str,
    default_val: &'static str,
    title: &'static str,
    desc: &'static str,
    module_id: &str,
    target: &OfflineTarget,
    raw: &str,
    backup: bool,
) -> Issue {
    let mut steps = vec![format!(
        "Mount offline SOFTWARE hive ({})",
        target.software_hive().display()
    )];
    if backup {
        steps.push("Export offline Winlogon key to a manual-restore .reg backup".into());
    }
    steps.push(format!(
        r"Set {WINLOGON_SUBKEY}\{val_name} (REG_SZ) to '{default_val}'"
    ));
    steps.push(format!(
        "Read Winlogon\\{val_name} back to verify and unload the hive"
    ));
    let mut issue = Issue::new(
        id, module_id, title, "Offline Shell", Severity::Critical, RiskScore::High, desc,
        format!(r"HKLM\SOFTWARE\{WINLOGON_SUBKEY}\{val_name} = '{raw}'"),
        format!("Back up and restore Winlogon\\{val_name} to '{default_val}' in the offline SOFTWARE hive"),
        steps,
    )
    .with_benefit(RepairBenefit::WindowsParts)
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_fix_kind("other");
    issue.is_selected = false;
    issue
}

pub fn offline_winlogon_shell_issue(mid: &str, t: &OfflineTarget, raw: &str, bkp: bool) -> Issue {
    build_issue(
        OFFLINE_WINLOGON_SHELL_ID,
        "Shell",
        DEFAULT_WINLOGON_SHELL,
        "Offline Winlogon Shell is corrupted or modified (desktop may not load)",
        "Winlogon\\Shell in the offline SOFTWARE hive is empty or does not point to explorer.exe.",
        mid,
        t,
        raw,
        bkp,
    )
}

pub fn offline_winlogon_userinit_issue(
    mid: &str,
    t: &OfflineTarget,
    raw: &str,
    bkp: bool,
) -> Issue {
    build_issue(
        OFFLINE_WINLOGON_USERINIT_ID,
        "Userinit",
        DEFAULT_WINLOGON_USERINIT,
        "Offline Winlogon Userinit is missing userinit.exe (sign-in loop risk)",
        "Winlogon\\Userinit in the offline SOFTWARE hive is empty or missing userinit.exe (sign-out loop risk).",
        mid,
        t,
        raw,
        bkp,
    )
}

impl OfflineModule {
    fn cancelled(&self, c: &CancellationToken) -> bool {
        c.is_cancelled() || self.cancel.is_cancelled()
    }

    pub(super) async fn fix_offline_winlogon(
        &self,
        name: &str,
        def: &str,
        valid: fn(&str) -> bool,
    ) -> Result<String, String> {
        let cancel = CancellationToken::new();
        self.fix_offline_winlogon_cancellable(name, def, valid, &cancel)
            .await
            .unwrap_or_else(|| Err(format!("Offline Winlogon\\{name} repair was cancelled.")))
    }

    // Keep guard outside inner select! so cancel drops in-flight `reg.exe` before inline unload.
    pub(super) async fn fix_offline_winlogon_cancellable(
        &self,
        name: &str,
        def: &str,
        valid: fn(&str) -> bool,
        cancel: &CancellationToken,
    ) -> Option<Result<String, String>> {
        if self.cancelled(cancel) {
            return None;
        }
        let hive = self.target.software_hive();
        let mounted = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            _ = self.cancel.cancelled() => None,
            res = self.mount_hive("SOFTWARE", &hive) => Some(res),
        };
        let guard = match mounted {
            None => {
                flush_pending_unloads(Duration::from_secs(5)).await;
                return None;
            }
            Some(Ok(g)) => g,
            Some(Err(e)) => return Some(Err(e)),
        };
        let mk = guard.mount_key().to_string();
        let res = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            _ = self.cancel.cancelled() => None,
            r = self.repair_mounted_winlogon(&mk, name, def, valid, cancel) => r,
        };
        match res {
            None => {
                let _ = guard.unload_after_cancel().await;
                None
            }
            Some(r) => {
                let u = guard.unload().await;
                Some(match (r, u) {
                    (Ok(m), Ok(())) => Ok(m),
                    (Ok(m), Err(ue)) => Err(format!(
                        "{m} However, unloading SOFTWARE hive failed ({ue})."
                    )),
                    (Err(re), Ok(())) => Err(re),
                    (Err(re), Err(ue)) => Err(format!("{re} (unload failed: {ue})")),
                })
            }
        }
    }

    // Standalone `.reg` export; ephemeral `mount_key` cannot register a host rollback anchor.
    async fn export_winlogon_backup(
        &self,
        key: &str,
        mk: &str,
        name: &str,
    ) -> Result<String, String> {
        let stem = format!(
            "offline_winlogon_{}_{}",
            Local::now().format("%Y%m%d_%H%M%S"),
            name.to_ascii_lowercase()
        );
        let reserved = RegBackupManager::with_dir(self.backup_dir.clone())
            .reserve_file_path(&stem, "reg")
            .map_err(|e| format!("Aborted: backup folder failed for Winlogon\\{name} ({e})."))?;
        let path = reserved.path();
        let arg = strip_verbatim_prefix(&path.to_string_lossy());
        let out = self
            .run_ok(
                "reg.exe",
                &["export", key, &arg, "/y"],
                Duration::from_secs(15),
                &format!("backup export for Winlogon\\{name}"),
            )
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(path);
                format!("Aborted: {e}.")
            })?;
        if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) == 0 {
            let _ = std::fs::remove_file(path);
            return Err(format!(
                "Aborted: backup export produced no data for Winlogon\\{name}: {}",
                super::cmd_detail(&out)
            ));
        }
        let hive = self.target.software_hive().display().to_string();
        let ram = if is_winre_ramdisk_path(path) {
            " (X:\\ is volatile WinRE RAM disk.)"
        } else {
            ""
        };
        Ok(format!(
            " Manual-restore backup saved to {} (reg load \"{mk}\" \"{hive}\", reg import \"{arg}\", reg unload \"{mk}\").{ram}",
            path.display()
        ))
    }

    async fn repair_mounted_winlogon(
        &self,
        mk: &str,
        name: &str,
        def: &str,
        valid: fn(&str) -> bool,
        cancel: &CancellationToken,
    ) -> Option<Result<String, String>> {
        let key = format!(r"{mk}\{WINLOGON_SUBKEY}");
        let cur = match registry::query_value(&*self.runner, &key, name).await {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if self.cancelled(cancel) {
            return None;
        }
        if let Some(ref v) = cur
            && valid(&v.data)
        {
            return Some(Ok(format!(
                "Offline Winlogon\\{name} is already valid ('{}').",
                v.data
            )));
        }
        let bkp = if cur.is_some() && self.auto_backup_registry {
            match self.export_winlogon_backup(&key, mk, name).await {
                Ok(n) => n,
                Err(e) => return Some(Err(e)),
            }
        } else {
            String::new()
        };
        if self.cancelled(cancel) {
            return None;
        }
        if let Err(e) = self
            .run_ok(
                "reg.exe",
                &["add", &key, "/v", name, "/t", "REG_SZ", "/d", def, "/f"],
                Duration::from_secs(10),
                &format!("Could not restore Winlogon\\{name}"),
            )
            .await
        {
            return Some(Err(e));
        }
        if self.cancelled(cancel) {
            return None;
        }
        Some(
            match registry::query_value(&*self.runner, &key, name).await {
                Ok(Some(a)) if valid(&a.data) => Ok(format!(
                    "Restored offline Winlogon\\{name} to '{def}' and verified.{bkp}"
                )),
                Ok(Some(a)) => Err(format!(
                    "Offline Winlogon\\{name} still read back as '{}'.",
                    a.data
                )),
                Ok(None) => Err(format!("Offline Winlogon\\{name} missing on read-back.")),
                Err(e) => Err(e),
            },
        )
    }
}
