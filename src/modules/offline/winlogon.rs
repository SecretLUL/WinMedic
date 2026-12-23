//! Offline `SOFTWARE` hive `Winlogon\Shell` and `Winlogon\Userinit` issue
//! builders and cancellation-safe mounted-hive repairs.
//!
//! Validation rules and canonical defaults delegate to
//! [`crate::modules::windows_rules::winlogon`].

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
    is_valid_winlogon_userinit as shared_is_valid_winlogon_userinit,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::registry;
use chrono::Local;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const OFFLINE_WINLOGON_SHELL_ID: &str = "offline_winlogon_shell";
pub const OFFLINE_WINLOGON_USERINIT_ID: &str = "offline_winlogon_userinit";

/// Returns `true` when `shell_value` is the standard Windows desktop shell
/// (`explorer.exe`, optionally qualified as `<Drive>:\Windows\explorer.exe` or
/// `%SystemRoot%\explorer.exe`, with no chained commands or extra executables).
pub fn is_valid_winlogon_shell(shell_value: &str) -> bool {
    is_default_winlogon_shell(shell_value, WinlogonTarget::Offline)
}

/// Returns `true` when `userinit_value` contains the standard Windows
/// `userinit.exe` entry (such as `C:\Windows\system32\userinit.exe,`).
pub fn is_valid_winlogon_userinit(userinit_value: &str) -> bool {
    shared_is_valid_winlogon_userinit(userinit_value, WinlogonTarget::Offline)
}

/// Build the repairable `offline_winlogon_shell` finding (`RiskScore::High`,
/// unticked, [`RepairPhase::PoliciesAndServices`]).
pub fn offline_winlogon_shell_issue(
    module_id: &str,
    target: &OfflineTarget,
    raw_value: &str,
    auto_backup_registry: bool,
) -> Issue {
    let mut steps = vec![format!(
        "Mount offline SOFTWARE hive ({}) under a temporary HKLM key",
        target.software_hive().display()
    )];
    if auto_backup_registry {
        steps.push(
            "Export the existing offline Winlogon key to a manual-restore .reg backup file in WinMedic backups"
                .to_string(),
        );
    }
    steps.push(format!(
        r"Set {WINLOGON_SUBKEY}\Shell (REG_SZ) to '{DEFAULT_WINLOGON_SHELL}'"
    ));
    steps.push(
        "Read Winlogon\\Shell back to verify, then unload the offline SOFTWARE hive".to_string(),
    );

    let mut issue = Issue::new(
        OFFLINE_WINLOGON_SHELL_ID,
        module_id,
        "Offline Winlogon Shell is corrupted or modified (desktop may not load)",
        "Offline Shell",
        Severity::Critical,
        RiskScore::High,
        "Winlogon\\Shell in the offline SOFTWARE hive is empty or does not point to explorer.exe. Windows may boot to a black screen or launch an unintended executable instead of the desktop.",
        format!(r"HKLM\SOFTWARE\{WINLOGON_SUBKEY}\Shell = '{raw_value}'"),
        format!(
            "Back up and restore Winlogon\\Shell to '{DEFAULT_WINLOGON_SHELL}' in the offline SOFTWARE hive"
        ),
        steps,
    )
    .with_benefit(RepairBenefit::WindowsParts)
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

/// Build the repairable `offline_winlogon_userinit` finding (`RiskScore::High`,
/// unticked, [`RepairPhase::PoliciesAndServices`]).
pub fn offline_winlogon_userinit_issue(
    module_id: &str,
    target: &OfflineTarget,
    raw_value: &str,
    auto_backup_registry: bool,
) -> Issue {
    let mut steps = vec![format!(
        "Mount offline SOFTWARE hive ({}) under a temporary HKLM key",
        target.software_hive().display()
    )];
    if auto_backup_registry {
        steps.push(
            "Export the existing offline Winlogon key to a manual-restore .reg backup file in WinMedic backups"
                .to_string(),
        );
    }
    steps.push(format!(
        r"Set {WINLOGON_SUBKEY}\Userinit (REG_SZ) to '{DEFAULT_WINLOGON_USERINIT}'"
    ));
    steps.push(
        "Read Winlogon\\Userinit back to verify, then unload the offline SOFTWARE hive".to_string(),
    );

    let mut issue = Issue::new(
        OFFLINE_WINLOGON_USERINIT_ID,
        module_id,
        "Offline Winlogon Userinit is missing userinit.exe (sign-in loop risk)",
        "Offline Shell",
        Severity::Critical,
        RiskScore::High,
        "Winlogon\\Userinit in the offline SOFTWARE hive is empty or does not include userinit.exe. Without userinit.exe, Windows immediately signs the user back out right after entering the password.",
        format!(r"HKLM\SOFTWARE\{WINLOGON_SUBKEY}\Userinit = '{raw_value}'"),
        format!(
            "Back up and restore Winlogon\\Userinit to '{DEFAULT_WINLOGON_USERINIT}' in the offline SOFTWARE hive"
        ),
        steps,
    )
    .with_benefit(RepairBenefit::WindowsParts)
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

impl OfflineModule {
    pub(super) async fn fix_offline_winlogon(
        &self,
        value_name: &str,
        default_value: &str,
        is_valid: fn(&str) -> bool,
    ) -> Result<String, String> {
        let cancel = CancellationToken::new();
        self.fix_offline_winlogon_cancellable(value_name, default_value, is_valid, &cancel)
            .await
            .unwrap_or_else(|| {
                Err(format!(
                    "Offline Winlogon\\{value_name} repair was cancelled."
                ))
            })
    }

    /// Repair an offline `Winlogon` value while reacting cleanly to `cancel`
    /// (and `self.cancel`).
    ///
    /// Keeps [`super::hive::MountedHiveGuard`] outside the inner `tokio::select!`
    /// so cancelling drops the in-flight `reg.exe` future FIRST and then awaits
    /// `guard.unload_after_cancel().await` inline instead of relying on
    /// `MountedHiveGuard::drop` racing a still-running `reg.exe`.
    pub(super) async fn fix_offline_winlogon_cancellable(
        &self,
        value_name: &str,
        default_value: &str,
        is_valid: fn(&str) -> bool,
        cancel: &CancellationToken,
    ) -> Option<Result<String, String>> {
        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return None;
        }

        let hive_path = self.target.software_hive();
        let mounted = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            _ = self.cancel.cancelled() => None,
            res = self.mount_hive("SOFTWARE", &hive_path) => Some(res),
        };
        let guard = match mounted {
            None => {
                // `self.mount_hive(...)` was dropped when `select!` exited, so
                // any Drop-triggered `reg unload` is already registered in
                // `PENDING_HIVE_UNLOADS`; wait for it before reporting cancel.
                flush_pending_unloads(Duration::from_secs(5)).await;
                return None;
            }
            Some(Ok(guard)) => guard,
            Some(Err(err)) => return Some(Err(err)),
        };
        let mount_key = guard.mount_key().to_string();

        // Capture inner result without `?` so explicit async unload ALWAYS
        // runs on Ok, Err, and cancellation (and `Drop` still catches panics/aborts).
        let repair_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            _ = self.cancel.cancelled() => None,
            res = self.repair_mounted_winlogon_value(
                &mount_key,
                value_name,
                default_value,
                is_valid,
                cancel,
            ) => res,
        };

        match repair_res {
            None => {
                let _ = guard.unload_after_cancel().await;
                None
            }
            Some(res) => {
                let unload_res = guard.unload().await;
                Some(match (res, unload_res) {
                    (Ok(msg), Ok(())) => Ok(msg),
                    (Ok(msg), Err(uerr)) => Err(format!(
                        "{msg} However, unloading the offline SOFTWARE hive failed ({uerr})."
                    )),
                    (Err(rerr), Ok(())) => Err(rerr),
                    (Err(rerr), Err(uerr)) => Err(format!(
                        "{rerr} (additionally, unloading the offline SOFTWARE hive failed: {uerr})"
                    )),
                })
            }
        }
    }

    async fn repair_mounted_winlogon_value(
        &self,
        mount_key: &str,
        value_name: &str,
        default_value: &str,
        is_valid: fn(&str) -> bool,
        cancel: &CancellationToken,
    ) -> Option<Result<String, String>> {
        let winlogon_key = format!(r"{mount_key}\{WINLOGON_SUBKEY}");
        let current = match registry::query_value(&*self.runner, &winlogon_key, value_name).await {
            Ok(val) => val,
            Err(err) => return Some(Err(err)),
        };
        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return None;
        }
        if let Some(ref val) = current
            && is_valid(&val.data)
        {
            return Some(Ok(format!(
                "Offline Winlogon\\{value_name} is already valid ('{}') — nothing to change.",
                val.data
            )));
        }

        // Export the mounted offline Winlogon key to a standalone `.reg` file in
        // WinMedic's admin-only backup directory WITHOUT registering an HKLM
        // one-click rollback anchor: `mount_key` (`HKLM\WinMedicOffline_*`) is
        // ephemeral and cannot be imported via Settings -> Undo changes once the
        // hive is unloaded.
        let backup_note = if current.is_some() && self.auto_backup_registry {
            let stem = format!(
                "offline_winlogon_{}_{}",
                Local::now().format("%Y%m%d_%H%M%S"),
                value_name.to_ascii_lowercase()
            );
            let (_folder, backup_path) = match RegBackupManager::with_dir(self.backup_dir.clone())
                .reserve_file_path(&stem, "reg")
            {
                Ok(pair) => pair,
                Err(e) => {
                    return Some(Err(format!(
                        "Aborted: the registry backup folder for offline Winlogon\\{value_name} could not be prepared ({e}). Nothing was changed."
                    )));
                }
            };
            let backup_arg = strip_verbatim_prefix(&backup_path.to_string_lossy());
            let export_out = match self
                .runner
                .run(
                    "reg.exe",
                    &["export", &winlogon_key, &backup_arg, "/y"],
                    Duration::from_secs(15),
                )
                .await
            {
                Ok(out) => out,
                Err(e) => {
                    let _ = std::fs::remove_file(&backup_path);
                    return Some(Err(format!(
                        "Aborted: the registry backup of offline Winlogon\\{value_name} failed ({e}). Nothing was changed."
                    )));
                }
            };
            if !export_out.success {
                let _ = std::fs::remove_file(&backup_path);
                let detail = [export_out.stderr.trim(), export_out.stdout.trim()].join(" ");
                return Some(Err(format!(
                    "Aborted: the registry backup of offline Winlogon\\{value_name} failed (exit code {:?}): {}. Nothing was changed.",
                    export_out.exit_code,
                    detail.trim()
                )));
            }
            let written_len = std::fs::metadata(&backup_path)
                .map(|m| m.len())
                .unwrap_or(0);
            if written_len == 0 {
                let _ = std::fs::remove_file(&backup_path);
                return Some(Err(format!(
                    "Aborted: reg export of offline Winlogon\\{value_name} produced no backup file at {}. Nothing was changed.",
                    backup_path.display()
                )));
            }
            let hive_display = self.target.software_hive().display().to_string();
            let ramdisk_note = if is_winre_ramdisk_path(&backup_path) {
                " Note: X:\\ is WinRE's volatile RAM disk — copy this backup to a persistent drive before rebooting."
            } else {
                ""
            };
            format!(
                " A manual-restore backup was saved to {} (exported while '{}' was mounted at '{}'; cannot be one-click rolled back on the host — by hand: run `reg load \"{mount_key}\" \"{hive_display}\"`, `reg import \"{backup_arg}\"`, then `reg unload \"{mount_key}\"`).{ramdisk_note}",
                backup_path.display(),
                hive_display,
                mount_key,
            )
        } else {
            String::new()
        };

        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return None;
        }

        let out = match self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    &winlogon_key,
                    "/v",
                    value_name,
                    "/t",
                    "REG_SZ",
                    "/d",
                    default_value,
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await
        {
            Ok(out) => out,
            Err(err) => return Some(Err(err)),
        };
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Some(Err(format!(
                "Could not restore offline Winlogon\\{value_name} (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            )));
        }

        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return None;
        }

        match registry::query_value(&*self.runner, &winlogon_key, value_name).await {
            Ok(Some(after)) if is_valid(&after.data) => Some(Ok(format!(
                "Restored offline Winlogon\\{value_name} to '{default_value}' and verified via read-back.{backup_note}"
            ))),
            Ok(Some(after)) => Some(Err(format!(
                "reg add accepted the change, but offline Winlogon\\{value_name} still read back as '{}'.",
                after.data
            ))),
            Ok(None) => Some(Err(format!(
                "reg add accepted the change, but offline Winlogon\\{value_name} was missing on read-back."
            ))),
            Err(err) => Some(Err(err)),
        }
    }
}
