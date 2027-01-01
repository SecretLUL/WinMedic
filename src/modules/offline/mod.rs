//! Offline / WinRE diagnostic and repair module (`--offline <WindowsDir>`).

pub mod bcd;
pub mod hive;
pub mod servicing;
pub mod software_hive;
pub mod system_hive;
pub mod target;
#[cfg(test)]
mod tests;
pub mod winlogon;

pub use bcd::{
    BcdStoreDiscovery, OFFLINE_BCD_ID_PREFIX, OFFLINE_BCD_NUMPROC_ID, OFFLINE_BCD_REMOVE_MEMORY_ID,
    OFFLINE_BCD_SAFEBOOT_ID, OFFLINE_BCD_TRUNCATE_MEMORY_ID, OfflineBcdState,
    discover_offline_bcd_store, is_on_live_system_volume, is_winre_ramdisk_path,
    offline_bcd_element_for_issue, offline_bcd_element_still_active, offline_bcd_issues,
    parse_bcd_integer, parse_offline_bcd_enum,
};
pub use hive::{MountedHiveGuard, flush_pending_unloads, unload_all_live_hives_sync};
pub use servicing::{
    OFFLINE_PENDING_UPDATES_ID, PendingPackage, PendingUpdateState, dism_get_packages_args,
    dism_revert_deferred_to_boot, dism_revert_pending_args, inspect_pending_xml,
    parse_dism_pending_packages, pending_updates_issue,
};
pub use software_hive::detect_offline_bak_profiles;
pub use system_hive::{
    BOOT_DRIVER_RECENT_WINDOW, ClockFn, FileMtimeFn, OFFLINE_RECENT_BOOT_DRIVERS_ID,
    RecentBootDriver, default_clock, default_file_mtime, find_recent_boot_drivers,
    is_inbox_boot_driver, recent_boot_drivers_issue, resolve_offline_driver_path,
};
pub use target::OfflineTarget;
pub use winlogon::{
    DEFAULT_WINLOGON_SHELL, DEFAULT_WINLOGON_USERINIT, OFFLINE_WINLOGON_SHELL_ID,
    OFFLINE_WINLOGON_USERINIT_ID, is_valid_winlogon_shell, is_valid_winlogon_userinit,
    offline_winlogon_shell_issue, offline_winlogon_userinit_issue,
};

use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, Repaired, Unchecked, console_lines,
    send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CmdOutput, CommandRunner, SystemCommandRunner};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

pub(super) fn offline_issue(
    id: impl Into<String>,
    module_id: &str,
    cat_title: (&str, impl Into<String>),
    level: (Severity, RiskScore),
    desc: impl Into<String>,
    details: impl Into<String>,
    fix: (impl Into<String>, Vec<String>),
) -> Issue {
    Issue::new(
        id,
        module_id,
        cat_title.1,
        cat_title.0,
        level.0,
        level.1,
        desc,
        details,
        fix.0,
        fix.1,
    )
    .with_classified_metadata()
}

pub struct OfflineModule {
    pub(super) target: OfflineTarget,
    pub(super) runner: Arc<dyn CommandRunner>,
    /// `true` only on live OS runs to permit sync Drop fallback outside Tokio.
    live_runner: bool,
    pub(super) not_checked: Unchecked,
    pub(super) cancel: CancellationToken,
    mount_prefix: Option<String>,
    pub(super) sfc_log_dir: PathBuf,
    pub(super) require_admin_sfc_log_dir: bool,
    pub(super) auto_backup_registry: bool,
    pub(super) backup_dir: PathBuf,
    pub(super) bcd_store_override: Option<PathBuf>,
    pub(super) live_windows_root: PathBuf,
    pub(super) clock: ClockFn,
    pub(super) file_mtime: FileMtimeFn,
}

impl OfflineModule {
    pub fn real(target: OfflineTarget, cancel: CancellationToken) -> Self {
        Self::build(
            target,
            Arc::new(SystemCommandRunner::new()),
            true,
            cancel,
            servicing::default_offline_sfc_log_dir(),
            true,
            crate::utils::cmd::windows_root(),
        )
    }

    pub fn with_runner(
        target: OfflineTarget,
        runner: Arc<dyn CommandRunner>,
        cancel: CancellationToken,
    ) -> Self {
        // Sentinel drive prevents TempDir fixtures under C:\ from matching the live volume.
        Self::build(
            target,
            runner,
            false,
            cancel,
            std::env::temp_dir(),
            false,
            PathBuf::from(r"Z:\WinMedicLiveTest"),
        )
    }

    fn build(
        target: OfflineTarget,
        runner: Arc<dyn CommandRunner>,
        live_runner: bool,
        cancel: CancellationToken,
        sfc_log_dir: PathBuf,
        require_admin_sfc_log_dir: bool,
        live_windows_root: PathBuf,
    ) -> Self {
        Self {
            target,
            runner,
            live_runner,
            not_checked: Unchecked::default(),
            cancel,
            mount_prefix: None,
            sfc_log_dir,
            require_admin_sfc_log_dir,
            auto_backup_registry: true,
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            bcd_store_override: None,
            live_windows_root,
            clock: default_clock(),
            file_mtime: default_file_mtime(),
        }
    }

    pub fn with_sfc_log_dir(mut self, dir: PathBuf) -> Self {
        self.sfc_log_dir = dir;
        self
    }
    #[cfg(test)]
    pub fn requiring_admin_sfc_log_dir(mut self, on: bool) -> Self {
        self.require_admin_sfc_log_dir = on;
        self
    }
    pub fn backing_up_registry(mut self, on: bool) -> Self {
        self.auto_backup_registry = on;
        self
    }
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }
    pub fn with_bcd_store(mut self, path: PathBuf) -> Self {
        self.bcd_store_override = Some(path);
        self
    }
    pub fn with_live_windows_root(mut self, path: PathBuf) -> Self {
        self.live_windows_root = path;
        self
    }
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }
    pub fn with_file_mtime(mut self, mt: FileMtimeFn) -> Self {
        self.file_mtime = mt;
        self
    }
    #[cfg(test)]
    pub(super) fn with_mount_prefix(mut self, p: impl Into<String>) -> Self {
        self.mount_prefix = Some(p.into());
        self
    }
    pub fn target(&self) -> &OfflineTarget {
        &self.target
    }

    pub(super) async fn run_ok(
        &self,
        prog: &str,
        args: &[&str],
        timeout: Duration,
        label: &str,
    ) -> Result<CmdOutput, String> {
        let out = self.runner.run(prog, args, timeout).await?;
        if out.success {
            Ok(out)
        } else {
            Err(format!(
                "{label} failed (exit code {:?}): {}",
                out.exit_code,
                out.error_detail()
            ))
        }
    }

    pub(super) async fn mount_hive(
        &self,
        label: &str,
        hive_path: &Path,
    ) -> Result<MountedHiveGuard, String> {
        match &self.mount_prefix {
            Some(p) => {
                MountedHiveGuard::load_at(
                    self.runner.clone(),
                    format!(r"HKLM\{p}_{label}"),
                    hive_path,
                    self.live_runner,
                )
                .await
            }
            None => {
                MountedHiveGuard::load(self.runner.clone(), label, hive_path, self.live_runner)
                    .await
            }
        }
    }

    pub(super) async fn inspect_hive<F, Fut>(
        &self,
        label: &str,
        hive_path: &Path,
        progress_tx: &Option<Sender<ModuleProgress>>,
        pct: u8,
        inspect: F,
    ) -> Vec<Issue>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Vec<Issue>>,
    {
        send_progress(
            progress_tx,
            self.id(),
            pct,
            &format!("Inspecting offline {label} registry hive (read-only)..."),
            Some(&format!("Loading {}...", hive_path.display())),
        )
        .await;
        let guard = match self.mount_hive(label, hive_path).await {
            Ok(g) => g,
            Err(e) => {
                self.not_checked.push(format!(
                    "Offline {label} hive was not checked: could not mount hive ({e})."
                ));
                return Vec::new();
            }
        };
        let mount = guard.mount_key().to_string();
        let res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            found = inspect(mount) => Some(found),
        };
        let (issues, ures) = match res {
            Some(f) => (f, guard.unload().await),
            None => (Vec::new(), guard.unload_after_cancel().await),
        };
        if let Err(e) = ures {
            self.not_checked.push(format!(
                "Warning: offline {label} hive unload failed ({e})."
            ));
        }
        issues
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for OfflineModule {
    fn id(&self) -> &'static str {
        "offline"
    }
    fn name(&self) -> &'static str {
        "Offline Windows Image (WinRE)"
    }
    fn description(&self) -> &'static str {
        "Diagnoses and safely repairs an offline Windows installation via DISM, SFC, and read-only registry hive inspection"
    }
    fn icon(&self) -> &'static str {
        "[OFF]"
    }
    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        let mut issues = Vec::new();
        if self.cancel.is_cancelled() {
            return Ok(issues);
        }
        // Check pending updates before DISM so `/RevertPendingActions` runs before `/RestoreHealth`.
        issues.extend(self.check_pending_updates(&progress_tx).await);
        if self.cancel.is_cancelled() {
            return Ok(issues);
        }
        let dism = self.check_dism(&progress_tx).await;
        let dism_rep = dism
            .as_ref()
            .is_some_and(|i| i.id == "offline_dism_corrupt");
        issues.extend(dism);
        if self.cancel.is_cancelled() {
            return Ok(issues);
        }
        send_progress(
            &progress_tx,
            self.id(),
            40,
            "Checking offline CBS.log...",
            Some(&format!(
                "Inspecting {}...",
                self.target.cbs_log().display()
            )),
        )
        .await;
        issues.extend(self.check_cbs_log(dism_rep));
        if !self.cancel.is_cancelled() {
            issues.extend(self.check_offline_bcd(&progress_tx).await);
        }
        if !self.cancel.is_cancelled() {
            issues.extend(self.check_system_hive(&progress_tx).await);
        }
        if !self.cancel.is_cancelled() {
            issues.extend(self.check_software_hive(&progress_tx).await);
        }
        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Offline diagnostics finished",
            None,
        )
        .await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let log_tx = console_lines(issue_id, progress_tx.as_ref());
        match issue_id {
            "offline_dism_corrupt" => self.fix_dism(log_tx).await,
            "offline_sfc_corrupt" => self.fix_sfc(log_tx).await,
            OFFLINE_PENDING_UPDATES_ID => self.fix_pending_updates(log_tx).await,
            OFFLINE_BCD_SAFEBOOT_ID
            | OFFLINE_BCD_NUMPROC_ID
            | OFFLINE_BCD_TRUNCATE_MEMORY_ID
            | OFFLINE_BCD_REMOVE_MEMORY_ID => self.fix_offline_bcd(issue_id).await,
            OFFLINE_WINLOGON_SHELL_ID => {
                self.fix_offline_winlogon("Shell", DEFAULT_WINLOGON_SHELL, is_valid_winlogon_shell)
                    .await
            }
            OFFLINE_WINLOGON_USERINIT_ID => {
                self.fix_offline_winlogon(
                    "Userinit",
                    DEFAULT_WINLOGON_USERINIT,
                    is_valid_winlogon_userinit,
                )
                .await
            }
            other => Err(format!(
                "Offline finding '{other}' is advisory only and cannot be repaired automatically."
            )),
        }
    }

    async fn repair_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: CancellationToken,
    ) -> Option<Result<Repaired, crate::utils::error::OpError>> {
        if cancel.is_cancelled() || self.cancel.is_cancelled() {
            return None;
        }
        match issue_id {
            OFFLINE_WINLOGON_SHELL_ID => self
                .fix_offline_winlogon_cancellable(
                    "Shell",
                    DEFAULT_WINLOGON_SHELL,
                    is_valid_winlogon_shell,
                    &cancel,
                )
                .await
                .map(|r| {
                    r.map(Repaired::Changed)
                        .map_err(crate::utils::error::OpError::from_message)
                }),
            OFFLINE_WINLOGON_USERINIT_ID => self
                .fix_offline_winlogon_cancellable(
                    "Userinit",
                    DEFAULT_WINLOGON_USERINIT,
                    is_valid_winlogon_userinit,
                    &cancel,
                )
                .await
                .map(|r| {
                    r.map(Repaired::Changed)
                        .map_err(crate::utils::error::OpError::from_message)
                }),
            _ => tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                _ = self.cancel.cancelled() => None,
                res = self.repair(issue_id, progress_tx) => Some(res),
            },
        }
    }
}
