//! Offline / WinRE diagnostic and repair module (`--offline <WindowsDir>`).
//!
//! Organized into vertical domain submodules rather than a horizontal
//! parser/orchestrator split:
//! - [`target`] — `OfflineTarget` validation and path normalization
//! - [`hive`] — `MountedHiveGuard` RAII / drop / cancellation-safe `reg load`/`unload`
//! - [`servicing`] — offline DISM (`/CheckHealth`, `/RestoreHealth`, `/Get-Packages`,
//!   `/RevertPendingActions`), `pending.xml`, `CBS.log`, and pinned-ACL offline SFC
//! - [`bcd`] — offline BCD store discovery, live-volume guard, scan, and repair
//! - [`winlogon`] — offline `Winlogon\Shell` and `Winlogon\Userinit` repairs
//! - [`system_hive`] — offline `SYSTEM` hive disabled services and recent boot drivers
//! - [`software_hive`] — offline `SOFTWARE` hive policies, `ProfileList`, and Winlogon scans
//!
//! Shared Windows diagnostic rules (BCD, Winlogon, Profiles, Policies) live in
//! [`crate::modules::windows_rules`].

pub mod bcd;
pub mod hive;
pub mod servicing;
pub mod software_hive;
pub mod system_hive;
pub mod target;
pub mod winlogon;

#[cfg(test)]
mod tests;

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

use crate::engine::issue::Issue;
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, Repaired, Unchecked, console_lines,
    send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

/// Diagnostic and servicing module for an offline Windows installation.
pub struct OfflineModule {
    pub(super) target: OfflineTarget,
    pub(super) runner: Arc<dyn CommandRunner>,
    /// Whether this module runs against the live OS (allowing sync Drop
    /// fallback if a Tokio runtime is unavailable). Always `false` in tests.
    live_runner: bool,
    pub(super) not_checked: Unchecked,
    pub(super) cancel: CancellationToken,
    /// Optional deterministic mount prefix for unit tests so mocked `reg query`
    /// headers match the exact mounted key path.
    mount_prefix: Option<String>,
    /// Directory where offline `sfc.exe /OFFLOGFILE=...` writes its temporary
    /// verification log (defaults to `%ProgramData%\WinMedic\offline_sfc` in
    /// production so non-administrators cannot pre-create or swap log files).
    pub(super) sfc_log_dir: PathBuf,
    /// Whether `sfc_log_dir` and the temporary `/OFFLOGFILE` must be owned and
    /// modifiable by Administrators/SYSTEM only. Enabled in production
    /// (`OfflineModule::real`), disabled in unit tests using user-owned temp dirs.
    pub(super) require_admin_sfc_log_dir: bool,
    /// Whether to back up offline registry values / BCD stores before mutating.
    pub(super) auto_backup_registry: bool,
    /// Directory used by [`RegBackupManager`] for offline backups.
    pub(super) backup_dir: PathBuf,
    /// Optional explicit offline BCD store file path (overrides boot-root discovery).
    pub(super) bcd_store_override: Option<PathBuf>,
    /// Running host's Windows root used to ensure offline BCD discovery never
    /// touches the live host system volume (e.g. `--offline C:\Windows.old`).
    pub(super) live_windows_root: PathBuf,
    /// Injectable clock for boot-start driver recency checks.
    pub(super) clock: ClockFn,
    /// Injectable file mtime reader for boot-start driver recency checks.
    pub(super) file_mtime: FileMtimeFn,
}

impl OfflineModule {
    /// Production constructor using [`SystemCommandRunner`].
    pub fn real(target: OfflineTarget, cancel: CancellationToken) -> Self {
        Self {
            target,
            runner: Arc::new(SystemCommandRunner::new()),
            live_runner: true,
            not_checked: Unchecked::default(),
            cancel,
            mount_prefix: None,
            sfc_log_dir: servicing::default_offline_sfc_log_dir(),
            require_admin_sfc_log_dir: true,
            auto_backup_registry: true,
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            bcd_store_override: None,
            live_windows_root: crate::utils::cmd::windows_root(),
            clock: default_clock(),
            file_mtime: default_file_mtime(),
        }
    }

    /// Injectable constructor for unit and integration tests (never spawns real
    /// `reg.exe` even on Drop).
    pub fn with_runner(
        target: OfflineTarget,
        runner: Arc<dyn CommandRunner>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            target,
            runner,
            live_runner: false,
            not_checked: Unchecked::default(),
            cancel,
            mount_prefix: None,
            sfc_log_dir: std::env::temp_dir(),
            require_admin_sfc_log_dir: false,
            auto_backup_registry: true,
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            bcd_store_override: None,
            // Inert sentinel drive so TempDir fixtures under C:\Users\...\Temp
            // are not mistaken for the live OS volume unless a test explicitly
            // sets `with_live_windows_root`.
            live_windows_root: PathBuf::from(r"Z:\WinMedicLiveTest"),
            clock: default_clock(),
            file_mtime: default_file_mtime(),
        }
    }

    /// Override the directory used for temporary `/OFFLOGFILE=` logs (tests).
    pub fn with_sfc_log_dir(mut self, dir: PathBuf) -> Self {
        self.sfc_log_dir = dir;
        self
    }

    /// Require admin-only ACL checks on `sfc_log_dir` even in tests.
    #[cfg(test)]
    pub fn requiring_admin_sfc_log_dir(mut self, enabled: bool) -> Self {
        self.require_admin_sfc_log_dir = enabled;
        self
    }

    /// Configure whether offline registry and BCD repairs take backups first.
    pub fn backing_up_registry(mut self, enabled: bool) -> Self {
        self.auto_backup_registry = enabled;
        self
    }

    /// Override the backup directory used by [`RegBackupManager`] (tests).
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// Explicitly point to an offline BCD store file (e.g. a mounted EFI
    /// System Partition's `EFI\Microsoft\Boot\BCD` or a temp file in tests).
    pub fn with_bcd_store(mut self, path: PathBuf) -> Self {
        self.bcd_store_override = Some(path);
        self
    }

    /// Override the running host's Windows root used to guard offline BCD
    /// discovery against touching the live system volume (tests).
    pub fn with_live_windows_root(mut self, path: PathBuf) -> Self {
        self.live_windows_root = path;
        self
    }

    /// Override the wall-clock source used for boot-start driver recency checks.
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    /// Override the file modification-time reader used for boot-start driver
    /// recency checks.
    pub fn with_file_mtime(mut self, file_mtime: FileMtimeFn) -> Self {
        self.file_mtime = file_mtime;
        self
    }

    #[cfg(test)]
    pub(super) fn with_mount_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mount_prefix = Some(prefix.into());
        self
    }

    pub(super) async fn mount_hive(
        &self,
        label: &str,
        hive_path: &Path,
    ) -> Result<MountedHiveGuard, String> {
        match &self.mount_prefix {
            Some(prefix) => {
                MountedHiveGuard::load_at(
                    self.runner.clone(),
                    format!(r"HKLM\{prefix}_{label}"),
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

    pub fn target(&self) -> &OfflineTarget {
        &self.target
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

        // 1. Offline stuck update boot-loop check (WinSxS\pending.xml + DISM /Get-Packages).
        // Discovered before `offline_dism_corrupt` so within `RepairPhase::ComponentStore`,
        // `/RevertPendingActions` runs before `/RestoreHealth`.
        if let Some(pending_issue) = self.check_pending_updates(&progress_tx).await {
            issues.push(pending_issue);
        }

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 2. Offline DISM CheckHealth
        let dism_issue = self.check_dism(&progress_tx).await;
        let dism_repairable = dism_issue
            .as_ref()
            .is_some_and(|i| i.id == "offline_dism_corrupt");
        if let Some(issue) = dism_issue {
            issues.push(issue);
        }

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 3. Offline CBS.log / SFC status
        send_progress(
            &progress_tx,
            self.id(),
            40,
            "Checking offline CBS.log for system file corruption...",
            Some(&format!(
                "Inspecting {}...",
                self.target.cbs_log().display()
            )),
        )
        .await;
        if let Some(sfc_issue) = self.check_cbs_log(dism_repairable) {
            issues.push(sfc_issue);
        }

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 4. Offline BCD boot traps (safeboot, numproc, truncatememory, removememory)
        issues.extend(self.check_offline_bcd(&progress_tx).await);

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 5. Offline SYSTEM hive (critical disabled services + recent Start=0 boot drivers)
        issues.extend(self.check_system_hive(&progress_tx).await);

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 6. Offline SOFTWARE hive (policies, ProfileList .bak, Winlogon\Shell & Userinit)
        issues.extend(self.check_software_hive(&progress_tx).await);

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
    ) -> Option<Result<Repaired, String>> {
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
                .map(|res| res.map(Repaired::Changed)),
            OFFLINE_WINLOGON_USERINIT_ID => self
                .fix_offline_winlogon_cancellable(
                    "Userinit",
                    DEFAULT_WINLOGON_USERINIT,
                    is_valid_winlogon_userinit,
                    &cancel,
                )
                .await
                .map(|res| res.map(Repaired::Changed)),
            _ => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    _ = self.cancel.cancelled() => None,
                    res = self.repair(issue_id, progress_tx) => Some(res),
                }
            }
        }
    }
}
