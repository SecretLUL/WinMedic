//! Offline / WinRE diagnostic and repair module (`--offline <WindowsDir>`).
//!
//! Targets a non-booting Windows installation (e.g. `D:\Windows` from WinRE or
//! a recovery USB stick) without touching the running host OS:
//! - Offline DISM (`/Image:<root> /Cleanup-Image /CheckHealth` and `/RestoreHealth`)
//! - Offline SFC (`sfc /SCANNOW /OFFBOOTDIR=<boot> /OFFWINDIR=<windir>`)
//! - Read-only offline registry hive inspection (`SYSTEM` and `SOFTWARE`) via
//!   temporary `reg load HKLM\WinMedicOffline_<id>` with guaranteed `reg unload`
//!   through both explicit async teardown, a `Drop` guard, and `Ctrl+C`
//!   cancellation handling.

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::offline_rescue::{
    BcdStoreDiscovery, ClockFn, DEFAULT_WINLOGON_SHELL, DEFAULT_WINLOGON_USERINIT, FileMtimeFn,
    OFFLINE_BCD_NUMPROC_ID, OFFLINE_BCD_REMOVE_MEMORY_ID, OFFLINE_BCD_SAFEBOOT_ID,
    OFFLINE_BCD_TRUNCATE_MEMORY_ID, OFFLINE_PENDING_UPDATES_ID, OFFLINE_WINLOGON_SHELL_ID,
    OFFLINE_WINLOGON_USERINIT_ID, OfflineBcdState, PendingUpdateState, default_clock,
    default_file_mtime, discover_offline_bcd_store, dism_get_packages_args,
    dism_revert_deferred_to_boot, dism_revert_pending_args, find_recent_boot_drivers,
    inspect_pending_xml, is_valid_winlogon_userinit, is_winre_ramdisk_path,
    offline_bcd_element_for_issue, offline_bcd_element_still_active, offline_bcd_issues,
    offline_winlogon_shell_issue, offline_winlogon_userinit_issue, parse_dism_pending_packages,
    parse_offline_bcd_enum, pending_updates_issue, recent_boot_drivers_issue,
};
use crate::modules::system_integrity::{
    ComponentStoreHealth, cbs_unrepaired_corruption, last_sfc_run,
};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, Repaired, SERVICING_TIMEOUT, Unchecked,
    console_lines, dism_finished, send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{self, RegKeyValues};
use chrono::Local;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

/// Tail window read from `<WindowsDir>\Logs\CBS\CBS.log` (matches online
/// `SystemIntegrityModule`).
const OFFLINE_CBS_TAIL_BYTES: u64 = 64 * 1024;
const REG_HIVE_TIMEOUT: Duration = Duration::from_secs(30);
const OFFLINE_DISM_CHECK_TIMEOUT: Duration = Duration::from_secs(120);

/// Monotonic sequence number for unique temporary `HKLM\WinMedicOffline_*` mount keys.
static HIVE_MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Active live hive mount keys currently loaded on this OS (never populated by
/// mock/unit-test runners), used as a last-resort safety list for synchronous
/// cleanup.
static ACTIVE_LIVE_HIVES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Tracks background `reg unload` tasks spawned by [`MountedHiveGuard::drop`]
/// when a future is cancelled or unwound before explicit async unload completes.
///
/// Uses an atomic in-flight counter plus [`tokio::sync::Notify`] instead of a
/// drained `Vec<JoinHandle<()>>` so concurrent callers of
/// [`flush_pending_unloads`] all wait until every in-flight unload finishes,
/// newly dropped guards are counted before `tokio::spawn` executes, and a
/// timed-out flush never loses track of still-running unloads.
struct PendingHiveUnloads {
    in_flight: AtomicUsize,
    drained: tokio::sync::Notify,
}

impl PendingHiveUnloads {
    const fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            drained: tokio::sync::Notify::const_new(),
        }
    }

    fn acquire(&self) -> PendingUnloadPermit {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        PendingUnloadPermit
    }

    async fn wait_all(&self) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            // Register as a waiter BEFORE checking `in_flight` so a concurrent
            // `1 -> 0` transition + `notify_waiters()` cannot be missed.
            notified.as_mut().enable();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct PendingUnloadPermit;

impl Drop for PendingUnloadPermit {
    fn drop(&mut self) {
        if PENDING_HIVE_UNLOADS
            .in_flight
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            PENDING_HIVE_UNLOADS.drained.notify_waiters();
        }
    }
}

static PENDING_HIVE_UNLOADS: PendingHiveUnloads = PendingHiveUnloads::new();

/// Wait up to `limit` for any `reg unload` tasks spawned by dropped
/// [`MountedHiveGuard`] instances to complete.
///
/// Safe to call concurrently and after both offline scans and offline repairs.
/// For live OS runs, follow with [`unload_all_live_hives_sync`] so any unload
/// that timed out or failed asynchronously is still retried synchronously.
pub async fn flush_pending_unloads(limit: Duration) {
    if PENDING_HIVE_UNLOADS.in_flight.load(Ordering::Acquire) == 0 {
        return;
    }
    let _ = tokio::time::timeout(limit, PENDING_HIVE_UNLOADS.wait_all()).await;
}

/// Synchronously unload any live offline hives still registered in this
/// process. Safe no-op when no live hives are mounted (including all unit tests).
pub fn unload_all_live_hives_sync() {
    let keys = {
        let mut active = ACTIVE_LIVE_HIVES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *active)
    };
    for key in keys {
        unload_live_key_sync(&key);
    }
}

fn register_live_hive(mount_key: &str) {
    let mut active = ACTIVE_LIVE_HIVES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !active.iter().any(|k| k == mount_key) {
        active.push(mount_key.to_string());
    }
}

fn unregister_live_hive(mount_key: &str) {
    let mut active = ACTIVE_LIVE_HIVES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    active.retain(|k| k != mount_key);
}

fn unload_live_key_sync(mount_key: &str) {
    let Ok(reg_exe) = crate::utils::cmd::system_program("reg.exe") else {
        return;
    };
    let mut cmd = std::process::Command::new(reg_exe);
    cmd.args(["unload", mount_key])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.status();
}

/// Validated paths for an offline Windows installation (e.g. `D:\Windows`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineTarget {
    /// Path to the offline Windows directory (e.g. `D:\Windows`).
    pub windows_dir: PathBuf,
    /// Root volume/mount directory passed to `DISM /Image:<root>` (e.g. `D:\`).
    pub image_root: PathBuf,
    /// Boot drive/directory passed to `sfc /OFFBOOTDIR=<boot>` (e.g. `D:\`).
    pub boot_dir: PathBuf,
}

impl OfflineTarget {
    /// Validate `windows_dir` on disk and derive `image_root` and `boot_dir`.
    ///
    /// Rejects missing directories, the currently running Windows directory,
    /// non-`Windows` leaf folders (such as `Windows.old`, since `DISM /Image:<root>`
    /// always targets `<root>\Windows`), paths whose derived image/boot root is
    /// the live OS root, and paths lacking `System32\config\SYSTEM` or
    /// `System32\config\SOFTWARE`.
    pub fn from_windows_dir(windows_dir: &Path) -> Result<Self, String> {
        Self::from_windows_dir_against(windows_dir, &crate::utils::cmd::windows_root())
    }

    fn from_windows_dir_against(
        windows_dir: &Path,
        live_windows_dir: &Path,
    ) -> Result<Self, String> {
        if windows_dir.as_os_str().is_empty() {
            return Err("Offline Windows directory path cannot be empty.".to_string());
        }
        if !windows_dir.is_dir() {
            return Err(format!(
                "Offline Windows directory '{}' does not exist or is not a directory.",
                windows_dir.display()
            ));
        }
        let canonical = std::fs::canonicalize(windows_dir).map_err(|e| {
            format!(
                "Could not resolve offline Windows directory '{}': {e}",
                windows_dir.display()
            )
        })?;
        if is_live_windows_dir_against(&canonical, live_windows_dir) {
            return Err(format!(
                "'{}' is the currently running Windows installation. Run WinMedic without --offline to diagnose the live OS.",
                windows_dir.display()
            ));
        }

        let cleaned = trim_trailing_separator(&canonical);
        let leaf_is_windows = cleaned
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("windows"));
        if !leaf_is_windows {
            return Err(format!(
                "'{}' must point to a 'Windows' directory (for example D:\\Windows); DISM /Image:<root> always targets <root>\\Windows, so folders such as Windows.old cannot be targeted safely.",
                windows_dir.display()
            ));
        }

        let root = cleaned
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !format_root_arg(p).is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                format!(
                    "Could not derive the volume root from '{}'. Pass the Windows folder (for example D:\\Windows).",
                    windows_dir.display()
                )
            })?;

        if is_live_os_root_against(&root, live_windows_dir) {
            return Err(format!(
                "'{}' derives image/boot root '{}', which is the currently running Windows installation's root. Target an offline volume instead.",
                windows_dir.display(),
                format_root_arg(&root)
            ));
        }

        let config_dir = canonical.join("System32").join("config");
        if !config_dir.is_dir() {
            return Err(format!(
                "'{}' does not look like a Windows installation: '{}' was not found.",
                windows_dir.display(),
                config_dir.display()
            ));
        }
        for hive in ["SYSTEM", "SOFTWARE"] {
            let hive_path = config_dir.join(hive);
            if !hive_path.is_file() {
                return Err(format!(
                    "Offline registry hive '{}' was not found under '{}'.",
                    hive,
                    config_dir.display()
                ));
            }
        }

        Ok(Self {
            windows_dir: cleaned,
            image_root: root.clone(),
            boot_dir: root,
        })
    }

    /// Construct an [`OfflineTarget`] from explicit paths without touching the
    /// filesystem (for deterministic unit tests).
    pub fn from_parts(windows_dir: PathBuf, image_root: PathBuf, boot_dir: PathBuf) -> Self {
        Self {
            windows_dir: trim_trailing_separator(&windows_dir),
            image_root,
            boot_dir,
        }
    }

    /// Formatted `<root>` argument for `DISM /Image:<root>`.
    pub fn image_root_arg(&self) -> String {
        format_root_arg(&self.image_root)
    }

    /// Formatted `<boot>` argument for `sfc /OFFBOOTDIR=<boot>`.
    pub fn boot_dir_arg(&self) -> String {
        format_root_arg(&self.boot_dir)
    }

    /// Formatted `<windir>` argument for `sfc /OFFWINDIR=<windir>`.
    pub fn windows_dir_arg(&self) -> String {
        strip_verbatim_prefix(&self.windows_dir.to_string_lossy())
    }

    pub fn system_hive(&self) -> PathBuf {
        self.windows_dir
            .join("System32")
            .join("config")
            .join("SYSTEM")
    }

    pub fn software_hive(&self) -> PathBuf {
        self.windows_dir
            .join("System32")
            .join("config")
            .join("SOFTWARE")
    }

    pub fn cbs_log(&self) -> PathBuf {
        self.windows_dir.join("Logs").join("CBS").join("CBS.log")
    }

    pub fn winsxs_pending_xml(&self) -> PathBuf {
        self.windows_dir.join("WinSxS").join("pending.xml")
    }

    pub fn drivers_dir(&self) -> PathBuf {
        self.windows_dir.join("System32").join("drivers")
    }
}

fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return rest.to_string();
        }
    }
    raw.to_string()
}

fn trim_trailing_separator(path: &Path) -> PathBuf {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    if raw.len() > 3 {
        let trimmed = raw.trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(raw)
}

/// Normalize a root directory for DISM (`/Image:D:\`) and SFC (`/OFFBOOTDIR=D:\`).
/// Bare drive specs (`D:`) get a trailing backslash (`D:\`); deeper directories
/// drop any redundant trailing backslash. Never returns an empty string for a
/// non-empty root path (such as `\` or `/`).
fn format_root_arg(path: &Path) -> String {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{trimmed}\\");
    }
    if trimmed.is_empty() {
        if !raw.is_empty() {
            return r"\".to_string();
        }
        return String::new();
    }
    trimmed.to_string()
}

fn normalize_for_compare(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_verbatim_prefix(&resolved.to_string_lossy())
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn is_live_windows_dir_against(candidate: &Path, live_windows_dir: &Path) -> bool {
    let a = normalize_for_compare(candidate);
    let b = normalize_for_compare(live_windows_dir);
    !a.is_empty() && a == b
}

fn is_live_os_root_against(candidate_root: &Path, live_windows_dir: &Path) -> bool {
    let resolved_live =
        std::fs::canonicalize(live_windows_dir).unwrap_or_else(|_| live_windows_dir.to_path_buf());
    let cleaned_live = trim_trailing_separator(&resolved_live);
    let Some(live_root) = cleaned_live.parent() else {
        return false;
    };
    let a = normalize_for_compare(candidate_root);
    let b = normalize_for_compare(live_root);
    !a.is_empty() && a == b
}

/// RAII guard for a temporarily mounted offline registry hive
/// (`reg load HKLM\WinMedicOffline_<id> <hive_path>`).
///
/// Call [`Self::unload`] on normal completion or cancellation so the unload
/// runs inline and its errors can be observed. If the guard is dropped early
/// (for instance via panic unwinding or an aborted future), [`Drop`] schedules
/// `reg unload` through the [`CommandRunner`] (and, for live runs outside a
/// Tokio runtime, falls back to a synchronous `reg.exe unload`) so the offline
/// hive file is never left locked.
pub struct MountedHiveGuard {
    runner: Arc<dyn CommandRunner>,
    mount_key: String,
    loaded: bool,
    allow_sync_fallback: bool,
}

impl MountedHiveGuard {
    /// Load `hive_path` under a unique `HKLM\WinMedicOffline_<pid>_<seq>_<label>` key.
    pub async fn load(
        runner: Arc<dyn CommandRunner>,
        label: &str,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let seq = HIVE_MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mount_key = format!(
            r"HKLM\WinMedicOffline_{}_{}_{}",
            std::process::id(),
            seq,
            label
        );
        Self::load_at(runner, mount_key, hive_path, allow_sync_fallback).await
    }

    async fn load_at(
        runner: Arc<dyn CommandRunner>,
        mount_key: String,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let hive_arg = strip_verbatim_prefix(&hive_path.to_string_lossy());

        // Arm the guard and register the live hive key *before* awaiting
        // `reg load`. `run_cmd` has a second `.await` (pipe draining) after
        // `reg.exe load` has already exited 0 and mounted the hive; cancelling
        // mid-await must still drop an armed guard and trigger `reg unload`.
        if allow_sync_fallback {
            register_live_hive(&mount_key);
        }
        let mut guard = Self {
            runner,
            mount_key,
            loaded: true,
            allow_sync_fallback,
        };

        let result = guard
            .runner
            .run(
                "reg.exe",
                &["load", &guard.mount_key, &hive_arg],
                REG_HIVE_TIMEOUT,
            )
            .await;

        match result {
            Ok(out) if out.success => Ok(guard),
            Ok(out) => {
                guard.loaded = false;
                if guard.allow_sync_fallback {
                    unregister_live_hive(&guard.mount_key);
                }
                let detail = out.stderr.trim();
                Err(format!(
                    "reg load {} failed (exit code {:?}): {}",
                    guard.mount_key,
                    out.exit_code,
                    if detail.is_empty() {
                        out.stdout.trim()
                    } else {
                        detail
                    }
                ))
            }
            Err(err) => {
                guard.loaded = false;
                if guard.allow_sync_fallback {
                    unregister_live_hive(&guard.mount_key);
                }
                Err(err)
            }
        }
    }

    /// Mounted registry key root (e.g. `HKLM\WinMedicOffline_1234_1_SYSTEM`).
    pub fn mount_key(&self) -> &str {
        &self.mount_key
    }

    /// Explicitly unload the temporary hive now.
    ///
    /// Keeps `self.loaded = true` and preserves live hive registration across
    /// the `.await` point so an abort mid-unload (e.g. `Ctrl+C` /
    /// `JoinSet::shutdown`) still runs [`Drop`] cleanup and leaves the key
    /// visible to [`unload_all_live_hives_sync`].
    pub async fn unload(self) -> Result<(), String> {
        self.unload_inner(false).await
    }

    /// Explicitly unload after cancelling an in-flight child command on this
    /// hive. On live OS runs, briefly retries if the just-terminated `reg.exe`
    /// is still closing its handle to the hive.
    async fn unload_after_cancel(self) -> Result<(), String> {
        self.unload_inner(true).await
    }

    async fn unload_inner(mut self, retry_on_busy: bool) -> Result<(), String> {
        if !self.loaded {
            return Ok(());
        }
        let max_attempts = if retry_on_busy && self.allow_sync_fallback {
            4
        } else {
            1
        };
        let mut last_result = None;
        for attempt in 0..max_attempts {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50 * (1 << (attempt - 1)))).await;
            }
            let result = self
                .runner
                .run("reg.exe", &["unload", &self.mount_key], REG_HIVE_TIMEOUT)
                .await;
            let succeeded = matches!(&result, Ok(out) if out.success);
            last_result = Some(result);
            if succeeded {
                break;
            }
        }
        self.loaded = false;
        let out = last_result.expect("at least one unload attempt")?;
        if !out.success {
            let detail = out.stderr.trim();
            return Err(format!(
                "reg unload {} failed (exit code {:?}): {}",
                self.mount_key,
                out.exit_code,
                if detail.is_empty() {
                    out.stdout.trim()
                } else {
                    detail
                }
            ));
        }
        if self.allow_sync_fallback {
            unregister_live_hive(&self.mount_key);
        }
        Ok(())
    }
}

impl Drop for MountedHiveGuard {
    fn drop(&mut self) {
        if !self.loaded {
            return;
        }
        self.loaded = false;
        let mount_key = self.mount_key.clone();
        let allow_sync_fallback = self.allow_sync_fallback;
        let runner = self.runner.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // Acquire the tracking permit BEFORE spawning so any concurrent
            // `flush_pending_unloads` call immediately observes the in-flight
            // unload without a spawn-vs-register race.
            let permit = PENDING_HIVE_UNLOADS.acquire();
            handle.spawn(async move {
                let _permit = permit;
                let max_attempts = if allow_sync_fallback { 4 } else { 1 };
                for attempt in 0..max_attempts {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(50 * (1 << (attempt - 1)))).await;
                    }
                    if let Ok(out) = runner
                        .run("reg.exe", &["unload", &mount_key], REG_HIVE_TIMEOUT)
                        .await
                        && out.success
                    {
                        if allow_sync_fallback {
                            unregister_live_hive(&mount_key);
                        }
                        break;
                    }
                }
            });
        } else if allow_sync_fallback {
            unload_live_key_sync(&mount_key);
            unregister_live_hive(&mount_key);
        }
    }
}

/// Critical Windows services checked in the offline `SYSTEM` hive (`Start == 4`).
struct CriticalOfflineService {
    name: &'static str,
    display: &'static str,
    severity: Severity,
    default_start: &'static str,
    impact: &'static str,
}

const CRITICAL_OFFLINE_SERVICES: &[CriticalOfflineService] = &[
    CriticalOfflineService {
        name: "RpcSs",
        display: "Remote Procedure Call (RPC)",
        severity: Severity::Critical,
        default_start: "2 (Automatic)",
        impact: "Core Windows components and boot/logon subsystems depend on RPC; disabling it prevents Windows from functioning.",
    },
    CriticalOfflineService {
        name: "EventLog",
        display: "Windows Event Log",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Windows cannot record crash, boot, or service failures while EventLog is disabled.",
    },
    CriticalOfflineService {
        name: "TrustedInstaller",
        display: "Windows Modules Installer",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "DISM, SFC, and Windows Update servicing operations cannot repair or install components.",
    },
    CriticalOfflineService {
        name: "wuauserv",
        display: "Windows Update",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "Security updates, driver downloads, and online DISM repairs cannot run.",
    },
    CriticalOfflineService {
        name: "VSS",
        display: "Volume Shadow Copy",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "System Restore points and shadow-copy backups cannot be created.",
    },
    CriticalOfflineService {
        name: "Dhcp",
        display: "DHCP Client",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Network adapters cannot obtain IP addresses automatically from a router.",
    },
    CriticalOfflineService {
        name: "Dnscache",
        display: "DNS Client",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Domain name resolution fails across Windows and applications.",
    },
    CriticalOfflineService {
        name: "WinDefend",
        display: "Microsoft Defender Antivirus",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Built-in antivirus protection is disabled in the offline installation.",
    },
    CriticalOfflineService {
        name: "BFE",
        display: "Base Filtering Engine",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Windows Firewall and IPsec networking depend on BFE.",
    },
    CriticalOfflineService {
        name: "CryptSvc",
        display: "Cryptographic Services",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Signature verification, Windows Update, and TLS certificate validation fail.",
    },
];

/// Harmful machine-wide policies checked in the offline `SOFTWARE` hive.
struct OfflinePolicyCheck {
    issue_id: &'static str,
    subkey: &'static str,
    value_name: &'static str,
    trigger_values: &'static [u64],
    severity: Severity,
    title: &'static str,
    description: &'static str,
}

const OFFLINE_POLICY_CHECKS: &[OfflinePolicyCheck] = &[
    OfflinePolicyCheck {
        issue_id: "offline_policy_disable_taskmgr",
        subkey: r"Microsoft\Windows\CurrentVersion\Policies\System",
        value_name: "DisableTaskMgr",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy disables Task Manager (DisableTaskMgr)",
        description: "The offline SOFTWARE hive contains a policy blocking Task Manager from opening.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_disable_regedit",
        subkey: r"Microsoft\Windows\CurrentVersion\Policies\System",
        value_name: "DisableRegistryTools",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy disables Registry Editor (DisableRegistryTools)",
        description: "The offline SOFTWARE hive contains a policy blocking Registry Editor (regedit).",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_disable_cmd",
        subkey: r"Policies\Microsoft\Windows\System",
        value_name: "DisableCMD",
        trigger_values: &[1, 2],
        severity: Severity::Warning,
        title: "Offline policy disables Command Prompt (DisableCMD)",
        description: "The offline SOFTWARE hive contains a policy blocking cmd.exe / batch scripts.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_wu_disabled",
        subkey: r"Policies\Microsoft\Windows\WindowsUpdate\AU",
        value_name: "NoAutoUpdate",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy disables automatic Windows Updates (NoAutoUpdate)",
        description: "The offline SOFTWARE hive disables automatic Windows Updates via Group Policy.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_wu_access_disabled",
        subkey: r"Policies\Microsoft\Windows\WindowsUpdate",
        value_name: "DisableWindowsUpdateAccess",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy blocks Windows Update access (DisableWindowsUpdateAccess)",
        description: "The offline SOFTWARE hive blocks access to Windows Update features.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_defender_disabled",
        subkey: r"Policies\Microsoft\Windows Defender",
        value_name: "DisableAntiSpyware",
        trigger_values: &[1],
        severity: Severity::Critical,
        title: "Offline policy disables Microsoft Defender (DisableAntiSpyware)",
        description: "The offline SOFTWARE hive disables Microsoft Defender Antivirus via policy.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_defender_rtp_disabled",
        subkey: r"Policies\Microsoft\Windows Defender\Real-Time Protection",
        value_name: "DisableRealtimeMonitoring",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy disables Defender real-time protection",
        description: "The offline SOFTWARE hive turns off Microsoft Defender real-time monitoring via policy.",
    },
    OfflinePolicyCheck {
        issue_id: "offline_policy_authroot_disabled",
        subkey: r"Policies\Microsoft\SystemCertificates\AuthRoot",
        value_name: "DisableRootAutoUpdate",
        trigger_values: &[1],
        severity: Severity::Warning,
        title: "Offline policy disables root certificate updates (DisableRootAutoUpdate)",
        description: "The offline SOFTWARE hive prevents Windows from updating trusted root certificates, which breaks HTTPS/TLS connections and Windows Update.",
    },
];

/// Diagnostic and servicing module for an offline Windows installation.
pub struct OfflineModule {
    target: OfflineTarget,
    runner: Arc<dyn CommandRunner>,
    /// Whether this module runs against the live OS (allowing sync Drop
    /// fallback if a Tokio runtime is unavailable). Always `false` in tests.
    live_runner: bool,
    not_checked: Unchecked,
    cancel: CancellationToken,
    /// Optional deterministic mount prefix for unit tests so mocked `reg query`
    /// headers match the exact mounted key path.
    mount_prefix: Option<String>,
    /// Directory where offline `sfc.exe /OFFLOGFILE=...` writes its temporary
    /// verification log (defaults to `%ProgramData%\WinMedic\offline_sfc` in
    /// production so non-administrators cannot pre-create or swap log files).
    sfc_log_dir: PathBuf,
    /// Whether `sfc_log_dir` and the temporary `/OFFLOGFILE` must be owned and
    /// modifiable by Administrators/SYSTEM only. Enabled in production
    /// (`OfflineModule::real`), disabled in unit tests using user-owned temp dirs.
    require_admin_sfc_log_dir: bool,
    /// Whether to back up offline registry values / BCD stores before mutating.
    auto_backup_registry: bool,
    /// Directory used by [`RegBackupManager`] for offline backups.
    backup_dir: PathBuf,
    /// Optional explicit offline BCD store file path (overrides boot-root discovery).
    bcd_store_override: Option<PathBuf>,
    /// Running host's Windows root used to ensure offline BCD discovery never
    /// touches the live host system volume (e.g. `--offline C:\Windows.old`).
    live_windows_root: PathBuf,
    /// Injectable clock for boot-start driver recency checks.
    clock: ClockFn,
    /// Injectable file mtime reader for boot-start driver recency checks.
    file_mtime: FileMtimeFn,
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
            sfc_log_dir: default_offline_sfc_log_dir(),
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
    fn with_mount_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mount_prefix = Some(prefix.into());
        self
    }

    async fn mount_hive(&self, label: &str, hive_path: &Path) -> Result<MountedHiveGuard, String> {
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

    /// DISM CheckHealth arguments for this offline target.
    pub fn dism_check_args(&self) -> Vec<String> {
        vec![
            "/English".to_string(),
            format!("/Image:{}", self.target.image_root_arg()),
            "/Cleanup-Image".to_string(),
            "/CheckHealth".to_string(),
        ]
    }

    /// DISM RestoreHealth arguments for this offline target.
    pub fn dism_restore_args(&self) -> Vec<String> {
        vec![
            "/English".to_string(),
            format!("/Image:{}", self.target.image_root_arg()),
            "/Cleanup-Image".to_string(),
            "/RestoreHealth".to_string(),
        ]
    }

    /// SFC offline repair arguments for this offline target.
    pub fn sfc_scannow_args(&self) -> Vec<String> {
        vec![
            "/SCANNOW".to_string(),
            format!("/OFFBOOTDIR={}", self.target.boot_dir_arg()),
            format!("/OFFWINDIR={}", self.target.windows_dir_arg()),
        ]
    }

    /// SFC offline repair arguments including a dedicated `/OFFLOGFILE=` so the
    /// CBS/SR outcome can be verified reliably instead of trusting exit code 0.
    pub fn sfc_scannow_args_with_log(&self, log_path: &Path) -> Vec<String> {
        let mut args = self.sfc_scannow_args();
        args.push(format!(
            "/OFFLOGFILE={}",
            strip_verbatim_prefix(&log_path.to_string_lossy())
        ));
        args
    }

    async fn check_pending_updates(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        let mut state = PendingUpdateState::default();
        let pending_xml = self.target.winsxs_pending_xml();
        match inspect_pending_xml(&pending_xml) {
            Ok(Some(bytes)) => {
                state.pending_xml_path = Some(pending_xml);
                state.pending_xml_bytes = Some(bytes);
            }
            Ok(None) => {}
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline WinSxS\\pending.xml was not checked ({err})."
                ));
            }
        }

        let args = dism_get_packages_args(&self.target);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            10,
            "Checking offline image for stuck pending updates...",
            Some(&format!("Running dism.exe {}...", args.join(" "))),
        )
        .await;

        match self
            .runner
            .run("dism.exe", &arg_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(out) if dism_finished(&out) => match parse_dism_pending_packages(&out.stdout) {
                Ok(pkgs) => state.pending_packages = pkgs,
                Err(reason) => {
                    self.not_checked.push(format!(
                        "Offline pending packages were not checked: {reason}."
                    ));
                }
            },
            Ok(out) => {
                self.not_checked.push(format!(
                    "Offline pending packages were not checked: DISM /Get-Packages failed (exit code {:?}).",
                    out.exit_code
                ));
            }
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline pending packages were not checked: DISM could not run ({err})."
                ));
            }
        }

        state
            .has_pending()
            .then(|| pending_updates_issue(self.id(), &self.target, &state))
    }

    async fn read_offline_bcd(&self, bcd_path: &Path) -> Result<OfflineBcdState, String> {
        let bcd_arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        let out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/store", &bcd_arg, "/enum", "{default}"],
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "bcdedit /store {bcd_arg} /enum {{default}} failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }
        parse_offline_bcd_enum(&out.stdout)
    }

    async fn check_offline_bcd(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Vec<Issue> {
        let bcd_path = match discover_offline_bcd_store(
            &self.target,
            self.bcd_store_override.as_deref(),
            &self.live_windows_root,
        ) {
            BcdStoreDiscovery::Found(path) => path,
            BcdStoreDiscovery::SkippedLiveVolume(root) => {
                self.not_checked.push(format!(
                    "Offline BCD store was not checked: target boot volume '{}' shares the live host system drive, skipped to avoid modifying the running OS's BCD store.",
                    root.display()
                ));
                return Vec::new();
            }
            BcdStoreDiscovery::NotFound => {
                self.not_checked.push(
                    "Offline BCD store was not checked: no BCD file was found under the target boot volume (EFI\\Microsoft\\Boot\\BCD or Boot\\BCD)."
                        .to_string(),
                );
                return Vec::new();
            }
        };

        send_progress(
            progress_tx,
            self.id(),
            50,
            "Checking offline BCD store for boot traps...",
            Some(&format!("Inspecting {}...", bcd_path.display())),
        )
        .await;

        match self.read_offline_bcd(&bcd_path).await {
            Ok(state) => {
                offline_bcd_issues(self.id(), &bcd_path, &state, self.auto_backup_registry)
            }
            Err(err) => {
                self.not_checked
                    .push(format!("Offline BCD store was not checked: {err}."));
                Vec::new()
            }
        }
    }

    async fn check_dism(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Option<Issue> {
        let args = self.dism_check_args();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            25,
            "Checking offline component store (DISM /CheckHealth)...",
            Some(&format!("Running dism.exe {}...", args.join(" "))),
        )
        .await;

        match self
            .runner
            .run("dism.exe", &arg_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(out) => match ComponentStoreHealth::from_dism(&out) {
                ComponentStoreHealth::Repairable => {
                    let restore_cmd = format!("dism.exe {}", self.dism_restore_args().join(" "));
                    Some(
                        Issue::new(
                            "offline_dism_corrupt",
                            self.id(),
                            "Offline Windows component store is corrupted",
                            "Offline Integrity",
                            Severity::Critical,
                            RiskScore::Low,
                            "DISM reports that the offline Windows component store (WinSxS) is damaged and can be repaired.",
                            out.stdout,
                            format!("Repair the offline component store via {restore_cmd}"),
                            vec![restore_cmd],
                        )
                        .with_benefit(RepairBenefit::SystemFiles)
                        .with_pace(RepairPace::Long)
                        .with_repair_phase(RepairPhase::ComponentStore),
                    )
                }
                ComponentStoreHealth::NotRepairable => Some(
                    Issue::new(
                        "offline_dism_unrepairable",
                        self.id(),
                        "Offline Windows component store cannot be repaired",
                        "Offline Integrity",
                        Severity::Critical,
                        RiskScore::High,
                        "DISM reports that the offline component store is damaged beyond automatic repair. Back up personal files and run an in-place reinstall or clean install from Windows installation media.",
                        out.stdout,
                        "Back up user data and reinstall Windows from installation media",
                        vec![
                            "Back up personal files from the offline drive first".to_string(),
                            "Reinstall Windows from a matching Windows installation USB stick"
                                .to_string(),
                        ],
                    )
                    .with_advice_only(),
                ),
                ComponentStoreHealth::Healthy => None,
                ComponentStoreHealth::Unknown(reason) => {
                    self.not_checked.push(format!(
                        "Offline component store was not checked: DISM gave no verdict ({reason})."
                    ));
                    None
                }
            },
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline component store was not checked: DISM could not run ({err})."
                ));
                None
            }
        }
    }

    fn check_cbs_log(&self, dism_repairable: bool) -> Option<Issue> {
        let sfc_cmd = format!("sfc.exe {}", self.sfc_scannow_args().join(" "));
        let cbs_path = self.target.cbs_log();
        match read_tail_file(&cbs_path, OFFLINE_CBS_TAIL_BYTES) {
            Ok(tail) => {
                let scope = last_sfc_run(&tail).unwrap_or(&tail);
                if let Some(evidence) = cbs_unrepaired_corruption(scope) {
                    return Some(
                        Issue::new(
                            "offline_sfc_corrupt",
                            self.id(),
                            "Offline system files show integrity violations (CBS.log)",
                            "Offline Integrity",
                            Severity::Warning,
                            RiskScore::Low,
                            "The offline Windows CBS.log records unrepaired integrity errors on protected system files.",
                            format!("Found in {}:\n{evidence}", cbs_path.display()),
                            format!("Run offline SFC repair: {sfc_cmd}"),
                            vec![sfc_cmd],
                        )
                        .with_benefit(RepairBenefit::SystemFiles)
                        .with_pace(RepairPace::Long)
                        .with_repair_phase(RepairPhase::SystemFiles),
                    );
                }
            }
            Err(_) if !dism_repairable => {
                self.not_checked.push(
                    "Offline CBS.log was not checked: Logs\\CBS\\CBS.log could not be read."
                        .to_string(),
                );
            }
            Err(_) => {}
        }

        if dism_repairable {
            return Some(
                Issue::new(
                    "offline_sfc_corrupt",
                    self.id(),
                    "Offline system files should be verified after component store repair",
                    "Offline Integrity",
                    Severity::Warning,
                    RiskScore::Low,
                    "Because the offline component store is damaged, running offline System File Checker (SFC) right after DISM restores any corrupted system files.",
                    format!(
                        "Offline component store reported repairable corruption on {}",
                        self.target.windows_dir.display()
                    ),
                    format!("Run offline SFC repair after DISM: {sfc_cmd}"),
                    vec![sfc_cmd],
                )
                .with_benefit(RepairBenefit::SystemFiles)
                .with_pace(RepairPace::Long)
                .with_repair_phase(RepairPhase::SystemFiles),
            );
        }

        None
    }

    async fn check_system_hive(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Vec<Issue> {
        let mut issues = Vec::new();
        let hive_path = self.target.system_hive();
        send_progress(
            progress_tx,
            self.id(),
            65,
            "Inspecting offline SYSTEM registry hive (read-only)...",
            Some(&format!("Loading {}...", hive_path.display())),
        )
        .await;

        let guard = match self.mount_hive("SYSTEM", &hive_path).await {
            Ok(guard) => guard,
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline SYSTEM hive was not checked: could not mount hive ({err})."
                ));
                return issues;
            }
        };

        let mount = guard.mount_key().to_string();
        let inspect_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            res = self.inspect_system_hive_mounted(&mount) => Some(res),
        };

        let unload_res = if let Some(found) = inspect_res {
            issues.extend(found);
            guard.unload().await
        } else {
            guard.unload_after_cancel().await
        };

        if let Err(err) = unload_res {
            self.not_checked.push(format!(
                "Warning: offline SYSTEM hive unload reported an error ({err})."
            ));
        }

        issues
    }

    async fn inspect_system_hive_mounted(&self, mount_key: &str) -> Vec<Issue> {
        let mut issues = Vec::new();
        let control_set = self.resolve_control_set(mount_key).await;

        for svc in CRITICAL_OFFLINE_SERVICES {
            if self.cancel.is_cancelled() {
                break;
            }
            let key = format!(r"{mount_key}\{control_set}\Services\{}", svc.name);
            match registry::query_value(&*self.runner, &key, "Start").await {
                Ok(Some(val)) if val.number() == Some(4) => {
                    issues.push(
                        Issue::new(
                            format!("offline_svc_disabled_{}", svc.name.to_ascii_lowercase()),
                            self.id(),
                            format!(
                                "Offline service '{}' ({}) is disabled",
                                svc.display, svc.name
                            ),
                            "Offline Services",
                            svc.severity,
                            RiskScore::Medium,
                            format!(
                                "In the offline SYSTEM hive ({control_set}), service '{}' has Start = 4 (Disabled). {}",
                                svc.name, svc.impact
                            ),
                            format!(
                                r"HKLM\SYSTEM\{control_set}\Services\{}\Start = 0x4 (Disabled)",
                                svc.name
                            ),
                            format!(
                                "Restore Start to {} in the offline SYSTEM hive or after booting into Safe Mode",
                                svc.default_start
                            ),
                            vec![
                                format!(
                                    "Load {} into HKLM\\OfflineSys in WinRE regedit / reg.exe",
                                    self.target.system_hive().display()
                                ),
                                format!(
                                    r"Set HKLM\OfflineSys\{control_set}\Services\{}\Start to {} and unload the hive",
                                    svc.name, svc.default_start
                                ),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    self.not_checked.push(
                        "One or more offline services could not be read from the SYSTEM hive."
                            .to_string(),
                    );
                }
            }
        }

        if !self.cancel.is_cancelled() {
            let services_key = format!(r"{mount_key}\{control_set}\Services");
            match registry::query(&*self.runner, &services_key, true).await {
                Ok(Some(keys)) => {
                    let now = (self.clock)();
                    let recent = find_recent_boot_drivers(
                        &keys,
                        &services_key,
                        &self.target.windows_dir,
                        now,
                        &*self.file_mtime,
                    );
                    if !recent.is_empty() {
                        issues.push(recent_boot_drivers_issue(
                            self.id(),
                            &self.target,
                            &control_set,
                            &recent,
                            now,
                        ));
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    self.not_checked.push(
                        "Offline boot-start drivers were not checked: could not enumerate Services in the SYSTEM hive."
                            .to_string(),
                    );
                }
            }
        }

        issues
    }

    async fn resolve_control_set(&self, mount_key: &str) -> String {
        let select_key = format!(r"{mount_key}\Select");
        match registry::query_value(&*self.runner, &select_key, "Current").await {
            Ok(Some(val)) => match val.number() {
                Some(n) if (1..=999).contains(&n) => format!("ControlSet{n:03}"),
                _ => "ControlSet001".to_string(),
            },
            _ => "ControlSet001".to_string(),
        }
    }

    async fn check_software_hive(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let mut issues = Vec::new();
        let hive_path = self.target.software_hive();
        send_progress(
            progress_tx,
            self.id(),
            85,
            "Inspecting offline SOFTWARE registry hive (read-only)...",
            Some(&format!("Loading {}...", hive_path.display())),
        )
        .await;

        let guard = match self.mount_hive("SOFTWARE", &hive_path).await {
            Ok(guard) => guard,
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline SOFTWARE hive was not checked: could not mount hive ({err})."
                ));
                return issues;
            }
        };

        let mount = guard.mount_key().to_string();
        let inspect_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            res = self.inspect_software_hive_mounted(&mount) => Some(res),
        };

        let unload_res = if let Some(found) = inspect_res {
            issues.extend(found);
            guard.unload().await
        } else {
            guard.unload_after_cancel().await
        };

        if let Err(err) = unload_res {
            self.not_checked.push(format!(
                "Warning: offline SOFTWARE hive unload reported an error ({err})."
            ));
        }

        issues
    }

    async fn inspect_software_hive_mounted(&self, mount_key: &str) -> Vec<Issue> {
        let mut issues = Vec::new();

        // 1. Harmful machine policies
        for policy in OFFLINE_POLICY_CHECKS {
            if self.cancel.is_cancelled() {
                return issues;
            }
            let key = format!(r"{mount_key}\{}", policy.subkey);
            match registry::query_value(&*self.runner, &key, policy.value_name).await {
                Ok(Some(val))
                    if val
                        .number()
                        .is_some_and(|n| policy.trigger_values.contains(&n)) =>
                {
                    issues.push(
                        Issue::new(
                            policy.issue_id,
                            self.id(),
                            policy.title,
                            "Offline Policies",
                            policy.severity,
                            RiskScore::Medium,
                            policy.description,
                            format!(
                                r"HKLM\SOFTWARE\{}\{} = {}",
                                policy.subkey, policy.value_name, val.data
                            ),
                            format!(
                                "Remove or reset '{}' in the offline SOFTWARE hive after backing up the key",
                                policy.value_name
                            ),
                            vec![
                                format!(
                                    "Load {} into HKLM\\OfflineSoft in WinRE",
                                    self.target.software_hive().display()
                                ),
                                format!(
                                    r"Delete value '{}' under HKLM\OfflineSoft\{} and unload the hive",
                                    policy.value_name, policy.subkey
                                ),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    self.not_checked.push(
                        "One or more offline policies could not be read from the SOFTWARE hive."
                            .to_string(),
                    );
                }
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 2. ProfileList .bak / TEMP profile bug
        let profile_list_key =
            format!(r"{mount_key}\Microsoft\Windows NT\CurrentVersion\ProfileList");
        match registry::query(&*self.runner, &profile_list_key, true).await {
            Ok(Some(keys)) => {
                if let Some(evidence) = detect_offline_bak_profiles(&keys) {
                    issues.push(
                        Issue::new(
                            "offline_profile_bak_temp",
                            self.id(),
                            "Offline Windows has a temporary user profile (.bak bug)",
                            "Offline Profiles",
                            Severity::Warning,
                            RiskScore::High,
                            "ProfileList in the offline SOFTWARE hive contains a .bak profile entry or a TEMP profile redirect. Personal files are still intact in the original user folder under Users\\.",
                            evidence,
                            "Back up the user folder first, then repair ProfileList (.bak) carefully in Registry Editor",
                            vec![
                                "Verify personal files are intact under <Drive>\\Users\\<Username> and back them up".to_string(),
                                "In the offline SOFTWARE hive under Microsoft\\Windows NT\\CurrentVersion\\ProfileList, remove the temporary SID key pointing to Users\\TEMP and rename the matching .bak SID key back (resetting State and RefCount to 0)".to_string(),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
            }
            Ok(None) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline ProfileList could not be read from the SOFTWARE hive.".to_string(),
                );
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 3. Winlogon\Shell hijack / corruption (repairable offline)
        let winlogon_key = format!(r"{mount_key}\Microsoft\Windows NT\CurrentVersion\Winlogon");
        match registry::query_value(&*self.runner, &winlogon_key, "Shell").await {
            Ok(Some(val)) if !is_valid_winlogon_shell(&val.data) => {
                issues.push(offline_winlogon_shell_issue(
                    self.id(),
                    &self.target,
                    &val.data,
                    self.auto_backup_registry,
                ));
            }
            Ok(_) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline Winlogon\\Shell could not be read from the SOFTWARE hive.".to_string(),
                );
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 4. Winlogon\Userinit missing userinit.exe / corruption (repairable offline)
        match registry::query_value(&*self.runner, &winlogon_key, "Userinit").await {
            Ok(Some(val)) if !is_valid_winlogon_userinit(&val.data) => {
                issues.push(offline_winlogon_userinit_issue(
                    self.id(),
                    &self.target,
                    &val.data,
                    self.auto_backup_registry,
                ));
            }
            Ok(_) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline Winlogon\\Userinit could not be read from the SOFTWARE hive."
                        .to_string(),
                );
            }
        }

        issues
    }

    /// Revert stuck pending servicing actions on the offline image.
    ///
    /// NOTE: Exact offline `DISM /Cleanup-Image /RevertPendingActions` output
    /// (whether DISM clears `pending.xml` immediately or defers final cleanup
    /// to the target's next boot) has not yet been captured on a real broken
    /// WinRE image. This handles both outcomes honestly:
    /// - If read-back confirms `pending.xml` is gone and `/Get-Packages` has no
    ///   pending packages -> reports verified revert.
    /// - If DISM finished (`dism_finished`) and signaled deferred next-boot
    ///   completion (exit `3010` or `/English` deferred-boot message) while
    ///   pending state still exists on disk -> reports scheduled next-boot
    ///   revert honestly instead of falsely failing a successful rescue.
    /// - If DISM failed (`!dism_finished`) or exited 0 with no deferred-boot
    ///   indication yet pending state remains -> returns `Err`.
    async fn fix_pending_updates(&self, log_tx: Option<Sender<String>>) -> Result<String, String> {
        let args = dism_revert_pending_args(&self.target);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("dism.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if !dism_finished(&out) {
            let detail = out
                .stderr
                .lines()
                .chain(out.stdout.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("no error detail reported");
            return Err(format!(
                "Offline DISM /RevertPendingActions failed (exit code {:?}): {detail}",
                out.exit_code
            ));
        }

        let deferred_to_boot = out.exit_code == Some(crate::modules::DISM_DONE_RESTART_PENDING)
            || dism_revert_deferred_to_boot(&out.stdout);

        // Read-back verification: inspect WinSxS\pending.xml and DISM /Get-Packages.
        let pending_xml = self.target.winsxs_pending_xml();
        let xml_present = match inspect_pending_xml(&pending_xml) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) if deferred_to_boot => {
                return Ok(format!(
                    "Scheduled pending update revert on {} for the target's next boot (pending.xml could not be re-read: {err}). Boot the target Windows installation and re-scan afterwards.",
                    self.target.image_root_arg()
                ));
            }
            Err(err) => {
                return Err(format!(
                    "DISM /RevertPendingActions completed, but pending.xml could not be verified ({err})."
                ));
            }
        };

        let verify_args = dism_get_packages_args(&self.target);
        let verify_refs: Vec<&str> = verify_args.iter().map(String::as_str).collect();
        let remaining_packages = match self
            .runner
            .run("dism.exe", &verify_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(verify_out) if dism_finished(&verify_out) => {
                match parse_dism_pending_packages(&verify_out.stdout) {
                    Ok(pkgs) => Ok(pkgs),
                    Err(reason) => Err(format!(
                        "read-back verification could not parse DISM /Get-Packages ({reason})"
                    )),
                }
            }
            Ok(verify_out) => Err(format!(
                "read-back verification via DISM /Get-Packages failed (exit code {:?})",
                verify_out.exit_code
            )),
            Err(err) => Err(format!(
                "read-back verification via DISM /Get-Packages failed ({err})"
            )),
        };

        match (xml_present, remaining_packages) {
            (false, Ok(pkgs)) if pkgs.is_empty() => Ok(format!(
                "Reverted stuck pending update actions on {} and verified no pending packages or WinSxS\\pending.xml remain.",
                self.target.image_root_arg()
            )),
            _ if deferred_to_boot => Ok(format!(
                "Scheduled pending update revert on {} for the target's next boot (DISM deferred completion until startup, so WinSxS\\pending.xml or pending packages remain until the target boots). Restart into the target Windows installation and re-scan afterwards.",
                self.target.image_root_arg()
            )),
            (true, _) => Err(format!(
                "DISM /RevertPendingActions completed without scheduling a boot-time revert, but {} is still present on disk — pending actions were not cleared.",
                pending_xml.display()
            )),
            (false, Ok(remaining)) => {
                let list: Vec<String> = remaining
                    .iter()
                    .map(|p| format!("{} [{}]", p.identity, p.state))
                    .collect();
                Err(format!(
                    "DISM /RevertPendingActions completed without scheduling a boot-time revert, but pending packages still remain: {}",
                    list.join(", ")
                ))
            }
            (false, Err(reason)) => Err(format!(
                "DISM /RevertPendingActions completed, but {reason}."
            )),
        }
    }

    async fn fix_offline_bcd(&self, issue_id: &str) -> Result<String, String> {
        let element = offline_bcd_element_for_issue(issue_id)
            .ok_or_else(|| format!("Unknown offline BCD issue id: {issue_id}"))?;
        let bcd_path = match discover_offline_bcd_store(
            &self.target,
            self.bcd_store_override.as_deref(),
            &self.live_windows_root,
        ) {
            BcdStoreDiscovery::Found(path) => path,
            BcdStoreDiscovery::SkippedLiveVolume(root) => {
                return Err(format!(
                    "Refused: offline BCD root '{}' shares the live host system drive. Nothing was changed to avoid modifying the running OS's BCD store.",
                    root.display()
                ));
            }
            BcdStoreDiscovery::NotFound => {
                return Err(
                    "Offline BCD store could not be found under the target boot volume (EFI\\Microsoft\\Boot\\BCD or Boot\\BCD)."
                        .to_string(),
                );
            }
        };

        let before = self.read_offline_bcd(&bcd_path).await?;
        if !offline_bcd_element_still_active(&before, issue_id) {
            return Ok(format!(
                "Offline BCD element '{element}' is already absent from {{default}} — nothing to change."
            ));
        }

        let backup_note = if self.auto_backup_registry {
            let raw = std::fs::read(&bcd_path).map_err(|e| {
                format!(
                    "Aborted: could not read offline BCD store {} for backup ({e}). Nothing was changed.",
                    bcd_path.display()
                )
            })?;
            let backup_name = format!(
                "offline_bcd_{}_{}.bcd",
                Local::now().format("%Y%m%d_%H%M%S"),
                element
            );
            let saved = RegBackupManager::with_dir(self.backup_dir.clone())
                .save_copy(&backup_name, &raw)
                .map_err(|e| {
                    format!(
                        "Aborted: could not save offline BCD backup ({e}). Nothing was changed."
                    )
                })?;
            let ramdisk_note = if is_winre_ramdisk_path(&saved) {
                " Note: X:\\ is WinRE's volatile RAM disk — copy this backup to a persistent drive before rebooting."
            } else {
                ""
            };
            format!(
                " A BCD backup was saved to {}.{ramdisk_note}",
                saved.display()
            )
        } else {
            String::new()
        };

        let bcd_arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        let out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/store", &bcd_arg, "/deletevalue", "{default}", element],
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "bcdedit /store {bcd_arg} /deletevalue {{default}} {element} failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }

        let after = self.read_offline_bcd(&bcd_path).await.map_err(|err| {
            format!(
                "bcdedit removed '{element}', but read-back verification of {bcd_arg} failed ({err})."
            )
        })?;
        if offline_bcd_element_still_active(&after, issue_id) {
            return Err(format!(
                "bcdedit accepted the delete, but '{element}' is still active in the offline BCD {{default}} entry."
            ));
        }

        Ok(format!(
            "Removed '{element}' from the offline BCD {{default}} entry ({bcd_arg}) and verified via read-back.{backup_note}"
        ))
    }

    async fn fix_offline_winlogon(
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
    /// Keeps [`MountedHiveGuard`] outside the inner `tokio::select!` so
    /// cancelling drops the in-flight `reg.exe` future FIRST and then awaits
    /// `guard.unload_after_cancel().await` inline instead of relying on
    /// `MountedHiveGuard::drop` racing a still-running `reg.exe`.
    async fn fix_offline_winlogon_cancellable(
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
        let winlogon_key = format!(r"{mount_key}\Microsoft\Windows NT\CurrentVersion\Winlogon");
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

/// Returns `true` when `shell_value` is the standard Windows desktop shell
/// (`explorer.exe`, optionally qualified as `C:\Windows\explorer.exe` or
/// `%SystemRoot%\explorer.exe`, with no chained commands or extra executables).
pub fn is_valid_winlogon_shell(shell_value: &str) -> bool {
    let trimmed = shell_value.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.contains(',') || trimmed.contains(';') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "explorer.exe"
        || lower == r"%systemroot%\explorer.exe"
        || lower == r"%windir%\explorer.exe"
        || (lower.len() == r"c:\windows\explorer.exe".len()
            && lower.as_bytes()[0].is_ascii_alphabetic()
            && &lower[1..] == r":\windows\explorer.exe")
}

/// Detect `.bak` profile entries or `Users\TEMP*` profile redirects in a parsed
/// `ProfileList` registry query.
pub fn detect_offline_bak_profiles(keys: &[RegKeyValues]) -> Option<String> {
    let mut hits = Vec::new();
    for entry in keys {
        let leaf = entry.key.rsplit('\\').next().unwrap_or("");
        if leaf.to_ascii_lowercase().ends_with(".bak") {
            let path = entry
                .value("ProfileImagePath")
                .map(|v| v.data.as_str())
                .unwrap_or("<unknown>");
            hits.push(format!(
                "Backup profile key: {leaf} (ProfileImagePath={path})"
            ));
        } else if let Some(path_val) = entry.value("ProfileImagePath")
            && is_temp_profile_path(&path_val.data)
        {
            hits.push(format!(
                "Temporary profile key: {leaf} (ProfileImagePath={})",
                path_val.data
            ));
        }
    }
    (!hits.is_empty()).then(|| hits.join("\n"))
}

fn is_temp_profile_path(path: &str) -> bool {
    let lower = path.trim().replace('/', "\\").to_ascii_lowercase();
    lower.ends_with(r"\users\temp") || lower.contains(r"\users\temp.")
}

fn read_tail_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(max_bytes)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
            "offline_dism_corrupt" => {
                let args = self.dism_restore_args();
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = self
                    .runner
                    .run_streaming("dism.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
                    .await?;
                if dism_finished(&out) {
                    Ok(format!(
                        "Offline DISM repaired the component store at {}.",
                        self.target.image_root_arg()
                    ))
                } else {
                    let detail = out
                        .stderr
                        .lines()
                        .chain(out.stdout.lines())
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .unwrap_or("no error detail reported");
                    Err(format!(
                        "Offline DISM /RestoreHealth failed (exit code {:?}): {detail}",
                        out.exit_code
                    ))
                }
            }
            "offline_sfc_corrupt" => {
                let log_guard =
                    prepare_offline_sfc_log(&self.sfc_log_dir, self.require_admin_sfc_log_dir)?;

                let args = self.sfc_scannow_args_with_log(log_guard.path());
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = self
                    .runner
                    .run_streaming("sfc.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
                    .await?;
                if !out.success {
                    let detail = out
                        .stderr
                        .lines()
                        .chain(out.stdout.lines())
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .unwrap_or("SFC reported an execution error");
                    return Err(format!(
                        "Offline SFC failed (exit code {:?}): {detail}",
                        out.exit_code
                    ));
                }

                let read_path = log_guard.path().to_path_buf();
                let require_admin_acl = self.require_admin_sfc_log_dir;
                let run_log = tokio::task::spawn_blocking(move || {
                    read_verified_sfc_log(&read_path, require_admin_acl)
                })
                .await
                .map_err(|e| format!("Could not read offline SFC verification log: {e}"))??;

                use crate::modules::system_integrity::{
                    SfcOutcome, scannow_finished, sfc_message, sfc_outcome,
                };
                match sfc_outcome(&run_log) {
                    SfcOutcome::Intact { .. } if !scannow_finished(&run_log) => Err(format!(
                        "Offline SFC stopped before checking every file on {} (exit code {:?}): {}",
                        self.target.windows_dir_arg(),
                        out.exit_code,
                        sfc_message(&out.stdout)
                    )),
                    SfcOutcome::Intact { repaired } if repaired.is_empty() => Ok(format!(
                        "Offline SFC checked every protected system file on {} and left none damaged.",
                        self.target.windows_dir_arg()
                    )),
                    SfcOutcome::Intact { repaired } => Ok(format!(
                        "Offline SFC repaired {} damaged system file(s) on {}: {}.",
                        repaired.len(),
                        self.target.windows_dir_arg(),
                        repaired
                            .iter()
                            .map(|path| path.rsplit('\\').next().unwrap_or(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
                    SfcOutcome::Unrepaired(evidence) => Err(format!(
                        "Offline SFC could not repair every damaged file on {}. Repair the offline component store first (DISM /RestoreHealth), then run SFC again.\n{evidence}",
                        self.target.windows_dir_arg()
                    )),
                    SfcOutcome::NotRun => Err(format!(
                        "Offline SFC checked no files on {} (exit code {:?}): {}",
                        self.target.windows_dir_arg(),
                        out.exit_code,
                        sfc_message(&out.stdout)
                    )),
                }
            }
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

/// Default directory for temporary offline `sfc.exe /OFFLOGFILE=...` logs in
/// production: `%ProgramData%\WinMedic\offline_sfc`, created with an
/// Administrators/SYSTEM-only ACL so unprivileged users cannot pre-create,
/// redirect, or swap the log file.
fn default_offline_sfc_log_dir() -> PathBuf {
    crate::safety::reg_backup::program_data()
        .join("WinMedic")
        .join("offline_sfc")
}

/// Generate a 128-bit unpredictable hex nonce for temporary `/OFFLOGFILE=` names.
fn random_sfc_log_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    h1.write_u64(seq);
    h1.write_u128(nanos);

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u128(nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h2.write_u64(seq.wrapping_add(1));
    h2.write_u32(std::process::id());

    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

#[cfg(windows)]
fn handle_file_attributes(file: &std::fs::File) -> std::io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.dwFileAttributes)
}

#[cfg(windows)]
fn final_path_of_handle(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buffer = vec![0u16; 512];
    loop {
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        match len {
            0 => return Err(std::io::Error::last_os_error()),
            len if len < buffer.len() => {
                buffer.truncate(len);
                let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer));
                return Ok(crate::utils::acl::plain(&path));
            }
            len => buffer.resize(len, 0),
        }
    }
}

#[cfg(windows)]
fn open_locked_sfc_log_dir(
    dir: &Path,
    label: &str,
    require_admin_acl: bool,
) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    // Omit `FILE_SHARE_DELETE` so nobody can rename or delete `dir` (or any
    // ancestor) while offline SFC runs and while we read/clean up its log.
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .map_err(|e| format!("Could not open {label} folder '{}': {e}", dir.display()))?;

    let attrs = handle_file_attributes(&handle)
        .map_err(|e| format!("Could not inspect {label} folder '{}': {e}", dir.display()))?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "Refusing to use {label} folder '{}': it is a symlink or junction.",
            dir.display()
        ));
    }
    if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(format!(
            "Refusing to use {label} path '{}': it is not a directory.",
            dir.display()
        ));
    }
    if require_admin_acl
        && let Some(who) =
            crate::utils::acl::who_else_can_change_file(&handle, crate::utils::acl::Part::Store)
                .map_err(|e| {
                    format!(
                        "Could not verify permissions on {label} folder '{}': {e}",
                        dir.display()
                    )
                })?
    {
        return Err(format!(
            "Refusing to use {label} folder '{}': {who} can modify it.",
            dir.display()
        ));
    }
    Ok(handle)
}

/// RAII guard for an offline `sfc.exe /OFFLOGFILE=...` path.
///
/// Holds the containing directory (and, under `%ProgramData%\WinMedic`, its
/// parent folder) open without `FILE_SHARE_DELETE` for the duration of the SFC
/// run so no other process can swap the directory for a junction, and removes
/// the temporary log file safely on drop without following reparse points.
struct OfflineSfcLogGuard {
    path: PathBuf,
    #[cfg(windows)]
    _parent_handle: Option<std::fs::File>,
    #[cfg(windows)]
    _dir_handle: std::fs::File,
}

impl OfflineSfcLogGuard {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for OfflineSfcLogGuard {
    fn drop(&mut self) {
        // Refuse to unlink if something turned the path into a reparse point.
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return;
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn prepare_offline_sfc_log(
    dir: &Path,
    require_admin_acl: bool,
) -> Result<OfflineSfcLogGuard, String> {
    // Reject any pre-existing junction/symlink anywhere on the ancestor chain
    // BEFORE creating missing folders so we never create directories beneath a
    // link.
    if let Some(existing_ancestor) = dir.ancestors().find(|p| p.exists())
        && !crate::utils::fs_stats::reached_without_link(existing_ancestor)
    {
        return Err(format!(
            "Refusing to use offline SFC log folder '{}': '{}' is reached through a symlink or junction.",
            dir.display(),
            existing_ancestor.display()
        ));
    }

    #[cfg(windows)]
    let (canonical_dir, parent_handle, dir_handle) = {
        // When admin ACL enforcement is enabled and `dir` sits beneath a
        // non-root parent folder (such as `%ProgramData%\WinMedic\offline_sfc`),
        // create, pin (without FILE_SHARE_DELETE), and ACL-verify that parent
        // BEFORE creating `dir` so an unprivileged user who pre-created the
        // parent cannot race a reparse swap or own the parent of `dir`.
        let program_data = crate::safety::reg_backup::program_data();
        let parent_handle = if require_admin_acl
            && let Some(parent) = dir.parent()
            && parent.parent().is_some()
            && !parent
                .to_string_lossy()
                .eq_ignore_ascii_case(&program_data.to_string_lossy())
        {
            crate::utils::acl::create_admin_only_dir(parent).map_err(|e| {
                format!(
                    "Could not create admin-only offline SFC log parent '{}': {e}",
                    parent.display()
                )
            })?;
            Some(open_locked_sfc_log_dir(
                parent,
                "offline SFC log parent",
                true,
            )?)
        } else {
            None
        };

        if require_admin_acl {
            crate::utils::acl::create_admin_only_dir(dir).map_err(|e| {
                format!(
                    "Could not create admin-only offline SFC log folder '{}': {e}",
                    dir.display()
                )
            })?;
        } else {
            std::fs::create_dir_all(dir).map_err(|e| {
                format!(
                    "Could not create offline SFC log folder '{}': {e}",
                    dir.display()
                )
            })?;
        }

        let dir_handle = open_locked_sfc_log_dir(dir, "offline SFC log", require_admin_acl)?;
        if !crate::utils::fs_stats::reached_without_link(dir) {
            return Err(format!(
                "Refusing to use offline SFC log folder '{}': an ancestor is a symlink or junction.",
                dir.display()
            ));
        }
        let canonical = final_path_of_handle(&dir_handle).map_err(|e| {
            format!(
                "Could not resolve canonical path of offline SFC log folder '{}': {e}",
                dir.display()
            )
        })?;
        (canonical, parent_handle, dir_handle)
    };

    #[cfg(not(windows))]
    let canonical_dir = {
        std::fs::create_dir_all(dir).map_err(|e| {
            format!(
                "Could not create offline SFC log folder '{}': {e}",
                dir.display()
            )
        })?;
        std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
    };

    // Reserve a fresh, unpredictable filename with `create_new(true)` (and
    // `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) so a pre-planted file or link
    // can never be reused.
    let mut reserved: Option<PathBuf> = None;
    for _ in 0..16 {
        let candidate = canonical_dir.join(format!(
            "winmedic_offline_sfc_{}.log",
            random_sfc_log_nonce()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                // Close the handle so `sfc.exe` can write to the reserved file.
                drop(file);
                reserved = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Could not create offline SFC log file '{}': {e}",
                    candidate.display()
                ));
            }
        }
    }

    let path = reserved.ok_or_else(|| {
        format!(
            "Could not allocate a unique offline SFC log file under '{}'.",
            canonical_dir.display()
        )
    })?;

    Ok(OfflineSfcLogGuard {
        path,
        #[cfg(windows)]
        _parent_handle: parent_handle,
        #[cfg(windows)]
        _dir_handle: dir_handle,
    })
}

/// Read back the temporary `/OFFLOGFILE=` without following reparse points and,
/// in production, verify that only Administrators/SYSTEM can modify it.
fn read_verified_sfc_log(path: &Path, require_admin_acl: bool) -> Result<String, String> {
    use std::io::Read;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => {
            return Err(format!(
                "Could not open offline SFC log '{}': {e}",
                path.display()
            ));
        }
    };

    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let attrs = handle_file_attributes(&file).map_err(|e| {
            format!(
                "Could not inspect offline SFC log '{}': {e}",
                path.display()
            )
        })?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "Refusing to read offline SFC log '{}': it is a symlink or reparse point.",
                path.display()
            ));
        }
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(format!(
                "Refusing to read offline SFC log '{}': it is a directory.",
                path.display()
            ));
        }
        if require_admin_acl
            && let Some(who) =
                crate::utils::acl::who_else_can_change_file(&file, crate::utils::acl::Part::File)
                    .map_err(|e| {
                        format!(
                            "Could not verify permissions on offline SFC log '{}': {e}",
                            path.display()
                        )
                    })?
        {
            return Err(format!(
                "Refusing to trust offline SFC log '{}': {who} can modify it.",
                path.display()
            ));
        }
    }
    #[cfg(not(windows))]
    let _ = require_admin_acl;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read offline SFC log '{}': {e}", path.display()))?;
    Ok(crate::utils::decode::decode_output(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;

    fn create_fake_offline_windows(dir: &TempDir) -> PathBuf {
        let win = dir.create_dir("Windows");
        let cfg = dir.create_dir(r"Windows\System32\config");
        std::fs::write(cfg.join("SYSTEM"), b"fake-system-hive").unwrap();
        std::fs::write(cfg.join("SOFTWARE"), b"fake-software-hive").unwrap();
        let logs = dir.create_dir(r"Windows\Logs\CBS");
        std::fs::write(logs.join("CBS.log"), b"Info CBS healthy\n").unwrap();
        win
    }

    #[test]
    fn offline_target_validates_structure_and_derives_roots() {
        let dir = TempDir::new("offline_target_ok");
        let win = create_fake_offline_windows(&dir);

        let expected_win = trim_trailing_separator(&std::fs::canonicalize(&win).unwrap());
        let expected_root = expected_win.parent().unwrap().to_path_buf();

        let target = OfflineTarget::from_windows_dir(&win).expect("valid fake offline Windows");
        assert_eq!(target.windows_dir, expected_win);
        assert_eq!(target.image_root, expected_root);
        assert_eq!(target.boot_dir, expected_root);

        // Drive-root formatting for WinRE paths like D:\Windows -> D:\
        let winre = OfflineTarget::from_parts(
            PathBuf::from(r"D:\Windows\"),
            PathBuf::from(r"D:"),
            PathBuf::from(r"D:\"),
        );
        assert_eq!(winre.windows_dir_arg(), r"D:\Windows");
        assert_eq!(winre.image_root_arg(), r"D:\");
        assert_eq!(winre.boot_dir_arg(), r"D:\");
    }

    #[test]
    fn offline_target_rejects_missing_hives_and_live_windows_dir() {
        let dir = TempDir::new("offline_target_bad");
        assert!(OfflineTarget::from_windows_dir(&dir.join("DoesNotExist")).is_err());

        let incomplete = dir.create_dir(r"incomplete\Windows");
        let err = OfflineTarget::from_windows_dir(&incomplete).unwrap_err();
        assert!(err.contains("System32\\config"), "{err}");

        // The live running Windows directory must be rejected.
        let live = crate::utils::cmd::windows_root();
        let live_err = OfflineTarget::from_windows_dir(&live).unwrap_err();
        assert!(live_err.contains("currently running Windows"), "{live_err}");
    }

    #[test]
    fn offline_target_rejects_non_windows_leaf_and_live_os_root() {
        let dir = TempDir::new("offline_target_windows_old");

        // Complete fake `Windows.old` tree with valid SYSTEM/SOFTWARE hives must
        // still be rejected because DISM /Image:<root> targets <root>\Windows.
        let win_old = dir.create_dir("Windows.old");
        let old_cfg = dir.create_dir(r"Windows.old\System32\config");
        std::fs::write(old_cfg.join("SYSTEM"), b"fake-system-hive").unwrap();
        std::fs::write(old_cfg.join("SOFTWARE"), b"fake-software-hive").unwrap();
        let err = OfflineTarget::from_windows_dir(&win_old).unwrap_err();
        assert!(
            err.contains("'Windows' directory") && err.contains("Windows.old"),
            "{err}"
        );

        // Any other arbitrary leaf folder name is also rejected.
        let custom = dir.create_dir("BackupOS");
        let custom_cfg = dir.create_dir(r"BackupOS\System32\config");
        std::fs::write(custom_cfg.join("SYSTEM"), b"fake-system-hive").unwrap();
        std::fs::write(custom_cfg.join("SOFTWARE"), b"fake-software-hive").unwrap();
        let custom_err = OfflineTarget::from_windows_dir(&custom).unwrap_err();
        assert!(custom_err.contains("'Windows' directory"), "{custom_err}");

        // Volume root without a `Windows` leaf folder is rejected.
        let root_err = OfflineTarget::from_windows_dir(dir.path()).unwrap_err();
        assert!(root_err.contains("'Windows' directory"), "{root_err}");

        // Case-insensitive `WINDOWS` leaf folder succeeds when outside the live OS root.
        let upper_dir = TempDir::new("offline_target_upper");
        let upper_win = upper_dir.create_dir("WINDOWS");
        let upper_cfg = upper_dir.create_dir(r"WINDOWS\System32\config");
        std::fs::write(upper_cfg.join("SYSTEM"), b"fake-system-hive").unwrap();
        std::fs::write(upper_cfg.join("SOFTWARE"), b"fake-software-hive").unwrap();
        assert!(OfflineTarget::from_windows_dir(&upper_win).is_ok());

        // A `Windows` folder whose parent matches the live OS root (e.g. a sibling
        // `Windows` folder on the live system volume when live WINDIR is `C:\WinNT`)
        // must be rejected so DISM / SFC / bcdedit cannot target the live root.
        let sibling_win = create_fake_offline_windows(&dir);
        let fake_live_windir = dir.join("WinNT");
        let root_match_err =
            OfflineTarget::from_windows_dir_against(&sibling_win, &fake_live_windir).unwrap_err();
        assert!(
            root_match_err.contains("currently running Windows installation's root"),
            "{root_match_err}"
        );
    }

    #[test]
    fn winlogon_shell_and_bak_profile_parsers_avoid_false_positives() {
        assert!(is_valid_winlogon_shell("explorer.exe"));
        assert!(is_valid_winlogon_shell("  Explorer.EXE  "));
        assert!(is_valid_winlogon_shell("\"explorer.exe\""));
        assert!(is_valid_winlogon_shell(r"%SystemRoot%\explorer.exe"));
        assert!(is_valid_winlogon_shell(r"%windir%\explorer.exe"));
        assert!(is_valid_winlogon_shell(r"C:\Windows\explorer.exe"));
        assert!(is_valid_winlogon_shell(r"D:\WINDOWS\Explorer.exe"));
        assert!(is_valid_winlogon_shell("\"C:\\Windows\\explorer.exe\""));

        assert!(!is_valid_winlogon_shell(""));
        assert!(!is_valid_winlogon_shell("cmd.exe"));
        assert!(!is_valid_winlogon_shell("explorer.exe, malware.exe"));
        assert!(!is_valid_winlogon_shell(r"C:\Temp\evil.exe"));
        assert!(!is_valid_winlogon_shell(
            r"C:\ProgramData\Windows\explorer.exe"
        ));
        assert!(!is_valid_winlogon_shell(
            r"\\attacker.example\share\windows\explorer.exe"
        ));
        assert!(!is_valid_winlogon_shell(r"1:\windows\explorer.exe"));
        assert!(!is_valid_winlogon_shell(r"\windows\explorer.exe"));
        assert!(!is_valid_winlogon_shell(r":\windows\explorer.exe"));

        let clean = registry::parse_reg_query(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n",
        );
        assert_eq!(detect_offline_bak_profiles(&clean), None);

        let bak = registry::parse_reg_query(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n\r\nHKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.DESKTOP\r\n",
        );
        let found = detect_offline_bak_profiles(&bak).expect("should detect .bak and TEMP profile");
        assert!(found.contains(".bak"));
        assert!(found.contains("TEMP.DESKTOP"));
    }

    #[tokio::test]
    async fn offline_scan_detects_all_findings_and_unloads_both_hives() {
        let dir = TempDir::new("offline_scan_all");
        let win = create_fake_offline_windows(&dir);
        std::fs::write(
            win.join(r"Logs\CBS\CBS.log"),
            "2026-12-12 10:00:00, Info CSI 00000001 Client requests SFP repair object.\n\
             2026-12-12 10:00:01, Info CSI 00000002 [SR] Cannot repair member file [l:10]'kernel.dll'\n",
        )
        .unwrap();

        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        let mock = Arc::new(MockCommandRunner::new());

        // DISM CheckHealth -> Repairable
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok(
                "The component store is repairable.\nThe operation completed successfully.",
            ),
        );
        // reg load & unload succeed
        mock.add_response(
            "reg.exe load ",
            CmdOutput::ok("The operation completed successfully."),
        );
        mock.add_response(
            "reg.exe unload ",
            CmdOutput::ok("The operation completed successfully."),
        );

        // SYSTEM\Select\Current = 0x2 -> ControlSet002
        mock.add_response(
            "\\Select /v Current",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\Select\r\n    Current    REG_DWORD    0x2\r\n",
            ),
        );
        // Critical services: wuauserv and RpcSs disabled (0x4), others normal (0x2/0x3)
        mock.add_response(
            "ControlSet002\\Services\\RpcSs /v Start",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet002\\Services\\RpcSs\r\n    Start    REG_DWORD    0x4\r\n",
            ),
        );
        mock.add_response(
            "ControlSet002\\Services\\wuauserv /v Start",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet002\\Services\\wuauserv\r\n    Start    REG_DWORD    0x4\r\n",
            ),
        );
        mock.add_response(
            "/v Start",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        // SOFTWARE policies: DisableTaskMgr=1 and DisableAntiSpyware=1
        mock.add_response(
            "/v DisableTaskMgr",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableTaskMgr    REG_DWORD    0x1\r\n",
            ),
        );
        mock.add_response(
            "/v DisableAntiSpyware",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n",
            ),
        );
        mock.add_response(
            "ProfileList /s",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-999.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\User\r\n",
            ),
        );
        mock.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Shell    REG_SZ    cmd.exe\r\n",
            ),
        );
        // Any other policy values absent -> exit code 1 (not found)
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module = OfflineModule::with_runner(target, mock.clone(), CancellationToken::new())
            .with_mount_prefix("WinMedicOffline_TEST");
        let issues = module
            .scan(None)
            .await
            .expect("offline scan should succeed");

        let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
        assert!(ids.contains(&"offline_dism_corrupt"), "{ids:?}");
        assert!(ids.contains(&"offline_sfc_corrupt"), "{ids:?}");
        assert!(ids.contains(&"offline_svc_disabled_rpcss"), "{ids:?}");
        assert!(ids.contains(&"offline_svc_disabled_wuauserv"), "{ids:?}");
        assert!(ids.contains(&"offline_policy_disable_taskmgr"), "{ids:?}");
        assert!(ids.contains(&"offline_policy_defender_disabled"), "{ids:?}");
        assert!(ids.contains(&"offline_profile_bak_temp"), "{ids:?}");
        assert!(ids.contains(&"offline_winlogon_shell"), "{ids:?}");

        // Every reg load must have a matching reg unload.
        let executed = mock.executed();
        let loads: Vec<String> = executed
            .iter()
            .filter_map(|cmd| {
                cmd.strip_prefix("reg.exe load ")
                    .map(|rest| rest.split_whitespace().next().unwrap().to_string())
            })
            .collect();
        let unloads: Vec<String> = executed
            .iter()
            .filter_map(|cmd| cmd.strip_prefix("reg.exe unload ").map(str::to_string))
            .collect();
        assert_eq!(
            loads.len(),
            2,
            "expected SYSTEM and SOFTWARE loads: {executed:?}"
        );
        assert_eq!(
            loads, unloads,
            "every mounted hive must be unloaded cleanly"
        );
    }

    #[tokio::test]
    async fn mounted_hive_guard_unloads_on_drop_even_without_explicit_unload() {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));

        let mount_key = {
            let guard = MountedHiveGuard::load(
                mock.clone(),
                "DROP_TEST",
                Path::new(r"D:\Windows\System32\config\SYSTEM"),
                false,
            )
            .await
            .expect("load succeeds");
            guard.mount_key().to_string()
            // Dropped here without calling `guard.unload().await`!
        };

        flush_pending_unloads(Duration::from_secs(5)).await;

        let executed = mock.executed();
        assert!(
            executed
                .iter()
                .any(|c| c == &format!("reg.exe unload {mount_key}")),
            "Drop guard must trigger reg unload for {mount_key}: {executed:?}"
        );
    }

    /// Runner that records commands and writes `sfc_log_bytes` to the
    /// `/OFFLOGFILE=<path>` argument when `sfc.exe` runs.
    struct OfflineSfcLogRunner {
        sfc_log_bytes: Vec<u8>,
        executed: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for OfflineSfcLogRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.executed
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            if program == "sfc.exe"
                && let Some(log_arg) = args.iter().find_map(|a| a.strip_prefix("/OFFLOGFILE="))
                && !self.sfc_log_bytes.is_empty()
            {
                std::fs::write(log_arg, &self.sfc_log_bytes).unwrap();
            }
            Ok(CmdOutput::ok("The operation completed successfully."))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn offline_fix_runs_dism_restorehealth_and_verifies_sfc_offlogfile() {
        let log_dir = TempDir::new("offline_sfc_fix");
        let target = OfflineTarget::from_parts(
            PathBuf::from(r"D:\Windows"),
            PathBuf::from(r"D:\"),
            PathBuf::from(r"D:\"),
        );

        let repaired_runner = Arc::new(OfflineSfcLogRunner {
            sfc_log_bytes: include_bytes!(
                "../../tests/fixtures/files/cbs_sfc_scannow_repaired.bin"
            )
            .to_vec(),
            executed: Mutex::new(Vec::new()),
        });
        let module = OfflineModule::with_runner(
            target.clone(),
            repaired_runner.clone(),
            CancellationToken::new(),
        )
        .with_sfc_log_dir(log_dir.path().to_path_buf());

        let dism_msg = module.fix("offline_dism_corrupt", None).await.unwrap();
        assert!(dism_msg.contains(r"D:\"), "{dism_msg}");

        let sfc_msg = module.fix("offline_sfc_corrupt", None).await.unwrap();
        assert!(sfc_msg.contains(r"D:\Windows"), "{sfc_msg}");

        assert!(
            module
                .fix("offline_policy_disable_taskmgr", None)
                .await
                .is_err()
        );
        assert!(
            module
                .fix("offline_recent_boot_drivers", None)
                .await
                .is_err()
        );

        let executed = repaired_runner.executed.lock().unwrap().clone();
        assert_eq!(
            executed[0],
            r"dism.exe /English /Image:D:\ /Cleanup-Image /RestoreHealth"
        );
        assert!(
            executed[1].starts_with(
                r"sfc.exe /SCANNOW /OFFBOOTDIR=D:\ /OFFWINDIR=D:\Windows /OFFLOGFILE="
            ),
            "{}",
            executed[1]
        );

        // Exit 0 with unrepaired damage in /OFFLOGFILE must return Err (never false Ok).
        let unrepaired_runner = Arc::new(OfflineSfcLogRunner {
            sfc_log_bytes: include_bytes!(
                "../../tests/fixtures/files/cbs_sfc_verifyonly_found_damage.bin"
            )
            .to_vec(),
            executed: Mutex::new(Vec::new()),
        });
        let module_unrepaired =
            OfflineModule::with_runner(target.clone(), unrepaired_runner, CancellationToken::new())
                .with_sfc_log_dir(log_dir.path().to_path_buf());
        let err = module_unrepaired
            .fix("offline_sfc_corrupt", None)
            .await
            .unwrap_err();
        assert!(err.contains("could not repair"), "{err}");

        // Exit 0 with no log written must return Err (SfcOutcome::NotRun).
        let empty_runner = Arc::new(OfflineSfcLogRunner {
            sfc_log_bytes: Vec::new(),
            executed: Mutex::new(Vec::new()),
        });
        let module_empty =
            OfflineModule::with_runner(target, empty_runner, CancellationToken::new())
                .with_sfc_log_dir(log_dir.path().to_path_buf());
        let err = module_empty
            .fix("offline_sfc_corrupt", None)
            .await
            .unwrap_err();
        assert!(err.contains("checked no files"), "{err}");
    }

    #[tokio::test]
    async fn cancelled_offline_scan_unloads_mounted_hive_cleanly() {
        let dir = TempDir::new("offline_cancel_unload");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let cancel = CancellationToken::new();
        let module = OfflineModule::with_runner(target, mock.clone(), cancel.clone());

        // Trigger cancellation before scanning SOFTWARE hive via an explicit guard drop test
        // inside a cancelled task (simulating JoinSet::shutdown on Ctrl+C).
        let guard_mock = mock.clone();
        let task = tokio::spawn(async move {
            let _guard = MountedHiveGuard::load(
                guard_mock,
                "CTRLC_TEST",
                Path::new(r"D:\Windows\System32\config\SOFTWARE"),
                false,
            )
            .await
            .unwrap();
            std::future::pending::<()>().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        let _ = task.await;
        flush_pending_unloads(Duration::from_secs(5)).await;

        let executed = mock.executed();
        let load_key = executed
            .iter()
            .find_map(|c| {
                c.strip_prefix("reg.exe load ")
                    .and_then(|rest| rest.split_whitespace().next())
            })
            .expect("hive must have been loaded");
        assert!(
            executed
                .iter()
                .any(|c| c == &format!("reg.exe unload {load_key}")),
            "aborted task must still unload mounted hive {load_key}: {executed:?}"
        );

        // Pre-cancelled scan must return immediately without loading any hives.
        let mock2 = Arc::new(MockCommandRunner::new());
        cancel.cancel();
        let cancelled_mod =
            OfflineModule::with_runner(module.target().clone(), mock2.clone(), cancel);
        let issues = cancelled_mod.scan(None).await.unwrap();
        assert!(issues.is_empty());
        assert!(mock2.executed().is_empty());
    }

    /// Runner whose first `reg unload` stalls indefinitely (simulating Ctrl+C
    /// aborting `MountedHiveGuard::unload().await` mid-flight) and whose second
    /// `reg unload` succeeds immediately via the `Drop` guard.
    struct StallFirstUnloadRunner {
        unload_attempts: std::sync::atomic::AtomicUsize,
        unloaded_keys: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for StallFirstUnloadRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            if program == "reg.exe" && args.first() == Some(&"unload") {
                let attempt = self.unload_attempts.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    std::future::pending::<()>().await;
                }
                if let Some(key) = args.get(1) {
                    self.unloaded_keys.lock().unwrap().push((*key).to_string());
                }
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn aborting_mid_unload_still_runs_drop_fallback_unload() {
        let runner = Arc::new(StallFirstUnloadRunner {
            unload_attempts: std::sync::atomic::AtomicUsize::new(0),
            unloaded_keys: Mutex::new(Vec::new()),
        });
        let guard = MountedHiveGuard::load(
            runner.clone(),
            "MID_UNLOAD",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .expect("load succeeds");
        let mount_key = guard.mount_key().to_string();

        let task = tokio::spawn(async move {
            let _ = guard.unload().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        let _ = task.await;
        flush_pending_unloads(Duration::from_secs(5)).await;

        assert_eq!(
            *runner.unloaded_keys.lock().unwrap(),
            vec![mount_key],
            "Drop guard must still unload when explicit unload().await is cancelled mid-flight"
        );
    }

    /// Runner whose `reg load` notifies the test and then stalls indefinitely
    /// (simulating cancellation mid-await in `run_cmd` after `reg.exe load`
    /// already mounted the hive) while recording subsequent `reg unload` calls.
    struct StallLoadRunner {
        load_started: tokio::sync::Notify,
        loaded_keys: Mutex<Vec<String>>,
        unloaded_keys: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for StallLoadRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            if program == "reg.exe" {
                match args.first().copied() {
                    Some("load") => {
                        if let Some(key) = args.get(1) {
                            self.loaded_keys.lock().unwrap().push((*key).to_string());
                        }
                        self.load_started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    Some("unload") => {
                        if let Some(key) = args.get(1) {
                            self.unloaded_keys.lock().unwrap().push((*key).to_string());
                        }
                    }
                    _ => {}
                }
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn aborting_mid_load_still_runs_drop_fallback_unload() {
        let runner = Arc::new(StallLoadRunner {
            load_started: tokio::sync::Notify::new(),
            loaded_keys: Mutex::new(Vec::new()),
            unloaded_keys: Mutex::new(Vec::new()),
        });

        let task_runner = runner.clone();
        let task = tokio::spawn(async move {
            let _ = MountedHiveGuard::load(
                task_runner,
                "MID_LOAD",
                Path::new(r"D:\Windows\System32\config\SYSTEM"),
                false,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(5), runner.load_started.notified())
            .await
            .expect("reg load should start promptly");
        task.abort();
        let _ = task.await;
        flush_pending_unloads(Duration::from_secs(5)).await;

        let loaded = runner.loaded_keys.lock().unwrap().clone();
        assert_eq!(loaded.len(), 1, "expected exactly one reg load attempt");
        assert_eq!(
            *runner.unloaded_keys.lock().unwrap(),
            loaded,
            "Drop guard must unload when MountedHiveGuard::load_at is cancelled mid-await"
        );
    }

    struct ErrOnLoadRunner {
        executed: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for ErrOnLoadRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.executed
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            if program == "reg.exe" && args.first() == Some(&"load") {
                return Err("spawn failed".to_string());
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn failed_reg_load_disarms_guard_without_calling_unload() {
        // Non-zero exit code disarms guard.
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response("reg.exe load ", CmdOutput::failed(1, "Access is denied."));
        let err = MountedHiveGuard::load(
            mock.clone(),
            "FAIL_EXIT",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .err()
        .expect("non-zero reg load must return Err");
        assert!(err.contains("Access is denied."), "{err}");
        flush_pending_unloads(Duration::from_secs(5)).await;
        assert!(
            !mock.executed().iter().any(|c| c.contains("unload")),
            "failed reg load must disarm guard instead of unloading: {:?}",
            mock.executed()
        );

        // Runner Err disarms guard.
        let err_runner = Arc::new(ErrOnLoadRunner {
            executed: Mutex::new(Vec::new()),
        });
        let err = MountedHiveGuard::load(
            err_runner.clone(),
            "FAIL_ERR",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .err()
        .expect("runner Err must propagate");
        assert!(err.contains("spawn failed"), "{err}");
        flush_pending_unloads(Duration::from_secs(5)).await;
        let cmds = err_runner.executed.lock().unwrap().clone();
        assert!(
            !cmds.iter().any(|c| c.contains("unload")),
            "Err from reg load must disarm guard instead of unloading: {cmds:?}"
        );
    }

    fn utf16le_reg(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn assert_all_loads_unloaded(executed: &[String], expected_count: usize) {
        let loads: Vec<String> = executed
            .iter()
            .filter_map(|cmd| {
                cmd.strip_prefix("reg.exe load ")
                    .and_then(|rest| rest.split_whitespace().next())
                    .map(str::to_string)
            })
            .collect();
        let unloads: Vec<String> = executed
            .iter()
            .filter_map(|cmd| cmd.strip_prefix("reg.exe unload ").map(str::to_string))
            .collect();
        assert_eq!(
            loads.len(),
            expected_count,
            "expected {expected_count} reg load call(s): {executed:?}"
        );
        assert_eq!(
            loads, unloads,
            "every mounted offline hive must be unloaded: {executed:?}"
        );
    }

    #[tokio::test]
    async fn pending_updates_scan_and_revert_with_readback_verification() {
        let dir = TempDir::new("offline_pending_updates");
        let win = create_fake_offline_windows(&dir);
        let winsxs = dir.create_dir(r"Windows\WinSxS");
        let pending_xml = winsxs.join("pending.xml");
        std::fs::write(&pending_xml, b"<PendingTransaction/>").unwrap();

        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/Get-Packages",
            CmdOutput::with_output(
                crate::modules::DISM_DONE_RESTART_PENDING,
                "Packages listing:\r\nPackage Identity : Package_for_RollupFix~amd64~~22621.3007\r\nState : Install Pending\r\nThe operation completed successfully.\r\n",
                "",
            ),
        );
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module =
            OfflineModule::with_runner(target.clone(), mock.clone(), CancellationToken::new());
        let issues = module.scan(None).await.expect("scan succeeds");

        let pending = issues
            .iter()
            .find(|i| i.id == OFFLINE_PENDING_UPDATES_ID)
            .expect("should detect stuck pending updates");
        assert_eq!(pending.severity, Severity::Critical);
        assert_eq!(pending.risk_score, RiskScore::High);
        assert!(!pending.is_selected, "High-risk revert must start unticked");
        assert!(!pending.advice_only);
        assert_eq!(
            pending.effective_repair_phase(),
            RepairPhase::ComponentStore
        );
        assert!(pending.technical_details.contains("pending.xml"));
        assert!(pending.technical_details.contains("Install Pending"));

        // Verify /English and /NoRestart were passed to DISM /Get-Packages.
        let get_pkg_cmd = mock
            .executed()
            .into_iter()
            .find(|c| c.contains("/Get-Packages"))
            .expect("DISM /Get-Packages must run");
        assert!(get_pkg_cmd.contains("/English"), "{get_pkg_cmd}");
        assert!(get_pkg_cmd.contains("/NoRestart"), "{get_pkg_cmd}");

        // Repair failure: pending.xml still on disk after /RevertPendingActions -> honest Err.
        let fail_mock = Arc::new(MockCommandRunner::new());
        fail_mock.add_response(
            "/RevertPendingActions",
            CmdOutput::ok("The operation completed successfully."),
        );
        let fail_mod =
            OfflineModule::with_runner(target.clone(), fail_mock, CancellationToken::new());
        let err = fail_mod
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("pending.xml is still present"), "{err}");

        // Repair failure: pending.xml removed, but /Get-Packages still shows pending package -> Err.
        let still_pending_mock = Arc::new(MockCommandRunner::new());
        let xml_to_delete = pending_xml.clone();
        still_pending_mock.on_command(move |prog, args| {
            if prog == "dism.exe" && args.contains(&"/RevertPendingActions") {
                let _ = std::fs::remove_file(&xml_to_delete);
                return Some(Ok(CmdOutput::ok("The operation completed successfully.")));
            }
            None
        });
        still_pending_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok(
                "Packages listing:\r\nPackage Identity : Pkg_Stuck\r\nState : Uninstall Pending\r\n",
            ),
        );
        let still_mod = OfflineModule::with_runner(
            target.clone(),
            still_pending_mock,
            CancellationToken::new(),
        );
        let err = still_mod
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("pending packages still remain"), "{err}");

        // Happy path A (immediate clear): /RevertPendingActions deletes pending.xml
        // and read-back reports Installed (constructed sample).
        std::fs::write(&pending_xml, b"<PendingTransaction/>").unwrap();
        let ok_mock = Arc::new(MockCommandRunner::new());
        let xml_to_delete2 = pending_xml.clone();
        ok_mock.on_command(move |prog, args| {
            if prog == "dism.exe" && args.contains(&"/RevertPendingActions") {
                let _ = std::fs::remove_file(&xml_to_delete2);
                return Some(Ok(CmdOutput::ok("The operation completed successfully.")));
            }
            None
        });
        ok_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok(
                "Packages listing:\r\nPackage Identity : Pkg_OK\r\nState : Installed\r\nThe operation completed successfully.\r\n",
            ),
        );
        let ok_mod =
            OfflineModule::with_runner(target.clone(), ok_mock.clone(), CancellationToken::new());
        let msg = ok_mod
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .expect("immediate revert + read-back succeeds");
        assert!(
            msg.contains("Reverted stuck pending update actions"),
            "{msg}"
        );
        let revert_cmd = ok_mock
            .executed()
            .into_iter()
            .find(|c| c.contains("/RevertPendingActions"))
            .expect("RevertPendingActions must run");
        assert!(revert_cmd.contains("/English"), "{revert_cmd}");
        assert!(revert_cmd.contains("/NoRestart"), "{revert_cmd}");

        // Happy path B (deferred to next boot): DISM reports revert deferred until
        // next boot (or exits 3010) while pending.xml / Install Pending remain on disk ->
        // must report scheduled next-boot revert honestly instead of false Err.
        std::fs::write(&pending_xml, b"<PendingTransaction/>").unwrap();
        let deferred_mock = Arc::new(MockCommandRunner::new());
        deferred_mock.add_response(
            "/RevertPendingActions",
            CmdOutput::ok(
                "Reverting pending actions from the image....\r\nThe pending actions will be reverted after the next boot.\r\nThe operation completed successfully.\r\n",
            ),
        );
        deferred_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok(
                "Packages listing:\r\nPackage Identity : Pkg_Pending\r\nState : Install Pending\r\n",
            ),
        );
        let deferred_mod =
            OfflineModule::with_runner(target.clone(), deferred_mock, CancellationToken::new());
        let deferred_msg = deferred_mod
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .expect("deferred next-boot revert must succeed honestly");
        assert!(
            deferred_msg.contains("next boot") && deferred_msg.contains("re-scan afterwards"),
            "{deferred_msg}"
        );

        // Exit 3010 (DISM_DONE_RESTART_PENDING) with remaining pending state also
        // reports scheduled next-boot revert honestly.
        let reboot_code_mock = Arc::new(MockCommandRunner::new());
        reboot_code_mock.add_response(
            "/RevertPendingActions",
            CmdOutput::with_output(
                crate::modules::DISM_DONE_RESTART_PENDING,
                "The operation completed successfully.",
                "",
            ),
        );
        reboot_code_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok(
                "Packages listing:\r\nPackage Identity : Pkg_Pending\r\nState : Install Pending\r\n",
            ),
        );
        let reboot_code_mod =
            OfflineModule::with_runner(target, reboot_code_mock, CancellationToken::new());
        let reboot_msg = reboot_code_mod
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .expect("exit 3010 deferred revert must succeed honestly");
        assert!(reboot_msg.contains("next boot"), "{reboot_msg}");
    }

    #[tokio::test]
    async fn pending_updates_dism_failure_records_unchecked() {
        let dir = TempDir::new("offline_pending_unchecked");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/Get-Packages",
            CmdOutput::failed(740, "Error: 740 Elevated permissions are required."),
        );
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module = OfflineModule::with_runner(target, mock, CancellationToken::new());
        let issues = module.scan(None).await.expect("scan finishes cleanly");
        assert!(
            !issues.iter().any(|i| i.id == OFFLINE_PENDING_UPDATES_ID),
            "must not invent a finding on DISM refusal"
        );
        let unchecked = module.not_checked();
        assert!(
            unchecked
                .iter()
                .any(|n| n.contains("Offline pending packages were not checked")),
            "failed DISM /Get-Packages must record Unchecked: {unchecked:?}"
        );
    }

    #[tokio::test]
    async fn offline_bcd_detects_traps_backs_up_repairs_and_verifies_readback() {
        let dir = TempDir::new("offline_bcd_rescue");
        let win = create_fake_offline_windows(&dir);
        let efi_boot = dir.create_dir(r"EFI\Microsoft\Boot");
        let bcd_file = efi_boot.join("BCD");
        std::fs::write(&bcd_file, b"fake-offline-bcd-hive").unwrap();
        let backup_dir = dir.join("backups");

        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        // Constructed bcdedit /enum {default} samples (live capture requires elevation).
        let bcd_with_traps_constructed = "\
Windows Boot Loader\r\n\
-------------------\r\n\
identifier              {default}\r\n\
device                  partition=D:\r\n\
path                    \\Windows\\system32\\winload.efi\r\n\
safeboot                Minimal\r\n\
numproc                 1\r\n\
truncatememory          0x10000000\r\n\
removememory            1024\r\n";
        let bcd_clean_constructed = "\
Windows Boot Loader\r\n\
-------------------\r\n\
identifier              {default}\r\n\
device                  partition=D:\r\n\
path                    \\Windows\\system32\\winload.efi\r\n";

        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("/enum {default}", CmdOutput::ok(bcd_with_traps_constructed));
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module =
            OfflineModule::with_runner(target.clone(), mock.clone(), CancellationToken::new())
                .with_backup_dir(backup_dir.clone());
        let issues = module.scan(None).await.expect("scan succeeds");

        for id in [
            OFFLINE_BCD_SAFEBOOT_ID,
            OFFLINE_BCD_NUMPROC_ID,
            OFFLINE_BCD_TRUNCATE_MEMORY_ID,
            OFFLINE_BCD_REMOVE_MEMORY_ID,
        ] {
            let issue = issues
                .iter()
                .find(|i| i.id == id)
                .unwrap_or_else(|| panic!("expected {id} in {issues:?}"));
            assert_eq!(issue.risk_score, RiskScore::High);
            assert!(!issue.is_selected, "{id} must start unticked");
            assert!(!issue.advice_only);
            assert_eq!(
                issue.effective_repair_phase(),
                RepairPhase::PoliciesAndServices
            );
        }

        // Repair `safeboot` with backup enabled + read-back clearing safeboot.
        let fix_mock = Arc::new(MockCommandRunner::new());
        fix_mock.add_sequence(
            "/enum {default}",
            [
                Ok(CmdOutput::ok(bcd_with_traps_constructed)),
                Ok(CmdOutput::ok(bcd_clean_constructed)),
            ],
        );
        fix_mock.add_response("/deletevalue {default} safeboot", CmdOutput::ok(""));

        let fix_mod =
            OfflineModule::with_runner(target.clone(), fix_mock.clone(), CancellationToken::new())
                .with_backup_dir(backup_dir.clone())
                .backing_up_registry(true);
        let msg = fix_mod
            .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
            .await
            .expect("BCD safeboot repair succeeds");
        assert!(msg.contains("Removed 'safeboot'"), "{msg}");
        assert!(msg.contains("BCD backup was saved"), "{msg}");
        // Verify backup file was created inside the temp backup dir.
        let backup_files: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bcd"))
            .collect();
        assert_eq!(backup_files.len(), 1, "expected 1 offline BCD backup file");

        // Read-back failure: deletevalue exits 0, but read-back still shows truncatememory -> Err.
        let stuck_mock = Arc::new(MockCommandRunner::new());
        stuck_mock.add_response("/enum {default}", CmdOutput::ok(bcd_with_traps_constructed));
        stuck_mock.add_response("/deletevalue {default} truncatememory", CmdOutput::ok(""));
        let stuck_mod =
            OfflineModule::with_runner(target.clone(), stuck_mock, CancellationToken::new())
                .backing_up_registry(false);
        let err = stuck_mod
            .fix(OFFLINE_BCD_TRUNCATE_MEMORY_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("still active"), "{err}");

        // Live system volume guard: when target shares the live host's drive
        // (e.g. `--offline C:\Windows.old`), scan records Unchecked and never
        // invokes bcdedit, and fix() refuses cleanly.
        let live_guard_mock = Arc::new(MockCommandRunner::new());
        live_guard_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        live_guard_mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        live_guard_mock.add_response("reg.exe load ", CmdOutput::ok(""));
        live_guard_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        live_guard_mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );
        let live_guard_mod = OfflineModule::with_runner(
            target.clone(),
            live_guard_mock.clone(),
            CancellationToken::new(),
        )
        .with_live_windows_root(dir.join("LiveWindows"));
        let _ = live_guard_mod.scan(None).await.unwrap();
        assert!(
            live_guard_mod
                .not_checked()
                .iter()
                .any(|n| n.contains("shares the live host system drive")),
            "live-volume BCD must be skipped with Unchecked: {:?}",
            live_guard_mod.not_checked()
        );
        let refused = live_guard_mod
            .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
            .await
            .unwrap_err();
        assert!(refused.contains("live host system drive"), "{refused}");
        assert!(
            !live_guard_mock
                .executed()
                .iter()
                .any(|c| c.starts_with("bcdedit.exe")),
            "must never run bcdedit against live host volume: {:?}",
            live_guard_mock.executed()
        );

        // Missing BCD store fails safe with Unchecked.
        std::fs::remove_file(&bcd_file).unwrap();
        let no_bcd_mock = Arc::new(MockCommandRunner::new());
        no_bcd_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        no_bcd_mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        no_bcd_mock.add_response("reg.exe load ", CmdOutput::ok(""));
        no_bcd_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        no_bcd_mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );
        let no_bcd_mod =
            OfflineModule::with_runner(target, no_bcd_mock.clone(), CancellationToken::new());
        let _ = no_bcd_mod.scan(None).await.unwrap();
        assert!(
            no_bcd_mod
                .not_checked()
                .iter()
                .any(|n| n.contains("Offline BCD store was not checked")),
            "missing BCD must record Unchecked: {:?}",
            no_bcd_mod.not_checked()
        );
        assert!(
            !no_bcd_mock
                .executed()
                .iter()
                .any(|c| c.starts_with("bcdedit.exe")),
            "must not invoke bcdedit when offline BCD store is missing"
        );
    }

    #[tokio::test]
    async fn offline_winlogon_shell_and_userinit_repair_backup_readback_and_unload() {
        let dir = TempDir::new("offline_winlogon_fix");
        let win = create_fake_offline_windows(&dir);
        let backup_dir = dir.join("backups");
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        let winlogon_key = r"HKEY_LOCAL_MACHINE\WinMedicOffline_WL_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        let reg_export_text = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{winlogon_key}]\r\n\"Shell\"=\"cmd.exe\"\r\n\"Userinit\"=\"\"\r\n"
        );
        let reg_export_bytes = utf16le_reg(&reg_export_text);

        // 1. Scan detects both Shell and Userinit as repairable High-risk unticked findings.
        let scan_mock = Arc::new(MockCommandRunner::new());
        scan_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        scan_mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        scan_mock.add_response("reg.exe load ", CmdOutput::ok(""));
        scan_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        scan_mock.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Shell    REG_SZ    cmd.exe\r\n"
            )),
        );
        scan_mock.add_response(
            "Winlogon /v Userinit",
            CmdOutput::ok(format!("{winlogon_key}\r\n    Userinit    REG_SZ    \r\n")),
        );
        scan_mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let scan_mod =
            OfflineModule::with_runner(target.clone(), scan_mock.clone(), CancellationToken::new())
                .with_mount_prefix("WinMedicOffline_WL");
        let issues = scan_mod.scan(None).await.unwrap();
        for id in [OFFLINE_WINLOGON_SHELL_ID, OFFLINE_WINLOGON_USERINIT_ID] {
            let issue = issues
                .iter()
                .find(|i| i.id == id)
                .unwrap_or_else(|| panic!("expected {id}"));
            assert_eq!(issue.severity, Severity::Critical);
            assert_eq!(issue.risk_score, RiskScore::High);
            assert!(!issue.is_selected, "{id} must start unticked");
            assert!(!issue.advice_only, "{id} must be repairable");
            assert_eq!(
                issue.effective_repair_phase(),
                RepairPhase::PoliciesAndServices
            );
        }
        assert_all_loads_unloaded(&scan_mock.executed(), 2);

        // 2. Repair Winlogon\Shell with anchored backup + read-back + guaranteed reg unload.
        let shell_mock = Arc::new(MockCommandRunner::new());
        shell_mock.add_response("reg.exe load ", CmdOutput::ok(""));
        shell_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        shell_mock.add_written_file("reg.exe export ", 2, reg_export_bytes.clone());
        shell_mock.add_response("reg.exe export ", CmdOutput::ok(""));
        shell_mock.add_response("reg.exe add ", CmdOutput::ok(""));
        shell_mock.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Shell    REG_SZ    cmd.exe\r\n"
            )),
        );
        shell_mock.add_response_after(
            "reg.exe add ",
            "Winlogon /v Shell",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Shell    REG_SZ    explorer.exe\r\n"
            )),
        );

        let shell_mod = OfflineModule::with_runner(
            target.clone(),
            shell_mock.clone(),
            CancellationToken::new(),
        )
        .with_mount_prefix("WinMedicOffline_WL")
        .with_backup_dir(backup_dir.clone())
        .backing_up_registry(true);
        let msg = shell_mod
            .fix(OFFLINE_WINLOGON_SHELL_ID, None)
            .await
            .expect("Shell repair succeeds");
        assert!(msg.contains("explorer.exe"), "{msg}");
        assert!(msg.contains("manual-restore backup"), "{msg}");
        assert!(msg.contains("reg load"), "{msg}");
        assert!(msg.contains("reg import"), "{msg}");
        assert!(msg.contains("reg unload"), "{msg}");
        assert!(msg.contains("WinMedicOffline_WL_SOFTWARE"), "{msg}");
        assert_all_loads_unloaded(&shell_mock.executed(), 1);
        assert!(
            RegBackupManager::with_dir(backup_dir.clone())
                .list_backups()
                .is_empty(),
            "offline hive backup must not create an un-restorable host one-click rollback anchor"
        );
        let reg_backups: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("reg"))
            .collect();
        assert_eq!(
            reg_backups.len(),
            1,
            "Shell repair must write a standalone .reg backup file"
        );

        // 3. Repair Winlogon\Userinit with manual-restore backup + read-back + guaranteed reg unload.
        let userinit_mock = Arc::new(MockCommandRunner::new());
        userinit_mock.add_response("reg.exe load ", CmdOutput::ok(""));
        userinit_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        userinit_mock.add_written_file("reg.exe export ", 2, reg_export_bytes);
        userinit_mock.add_response("reg.exe export ", CmdOutput::ok(""));
        userinit_mock.add_response("reg.exe add ", CmdOutput::ok(""));
        userinit_mock.add_response(
            "Winlogon /v Userinit",
            CmdOutput::ok(format!("{winlogon_key}\r\n    Userinit    REG_SZ    \r\n")),
        );
        userinit_mock.add_response_after(
            "reg.exe add ",
            "Winlogon /v Userinit",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Userinit    REG_SZ    {DEFAULT_WINLOGON_USERINIT}\r\n"
            )),
        );

        let userinit_mod = OfflineModule::with_runner(
            target.clone(),
            userinit_mock.clone(),
            CancellationToken::new(),
        )
        .with_mount_prefix("WinMedicOffline_WL")
        .with_backup_dir(backup_dir.clone())
        .backing_up_registry(true);
        let msg = userinit_mod
            .fix(OFFLINE_WINLOGON_USERINIT_ID, None)
            .await
            .expect("Userinit repair succeeds");
        assert!(msg.contains(DEFAULT_WINLOGON_USERINIT), "{msg}");
        assert!(msg.contains("manual-restore backup"), "{msg}");
        assert_all_loads_unloaded(&userinit_mock.executed(), 1);
        let reg_backups_after: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("reg"))
            .collect();
        assert_eq!(
            reg_backups_after.len(),
            2,
            "Userinit repair must also write a standalone .reg backup file"
        );
    }

    #[tokio::test]
    async fn offline_winlogon_repair_always_unloads_hive_on_every_error_path() {
        let dir = TempDir::new("offline_winlogon_unload_err");
        let win = create_fake_offline_windows(&dir);
        let backup_dir = dir.join("backups");
        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        let winlogon_key = r"HKEY_LOCAL_MACHINE\WinMedicOffline_ERR_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

        // Error path A: backup (reg export) fails -> aborts before reg add AND still unloads hive.
        let mock_backup_err = Arc::new(MockCommandRunner::new());
        mock_backup_err.add_response("reg.exe load ", CmdOutput::ok(""));
        mock_backup_err.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock_backup_err.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Shell    REG_SZ    evil.exe\r\n"
            )),
        );
        mock_backup_err.add_response("reg.exe export ", CmdOutput::failed(1, "Access denied"));

        let mod_a = OfflineModule::with_runner(
            target.clone(),
            mock_backup_err.clone(),
            CancellationToken::new(),
        )
        .with_mount_prefix("WinMedicOffline_ERR")
        .with_backup_dir(backup_dir.clone())
        .backing_up_registry(true);
        let err = mod_a
            .fix(OFFLINE_WINLOGON_SHELL_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("registry backup"), "{err}");
        assert!(
            !mock_backup_err
                .executed()
                .iter()
                .any(|c| c.starts_with("reg.exe add ")),
            "must abort before reg add when backup fails"
        );
        assert_all_loads_unloaded(&mock_backup_err.executed(), 1);

        // Error path B: reg add fails -> returns Err AND still unloads hive.
        let mock_add_err = Arc::new(MockCommandRunner::new());
        mock_add_err.add_response("reg.exe load ", CmdOutput::ok(""));
        mock_add_err.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock_add_err.add_response("reg.exe add ", CmdOutput::failed(1, "Write protected"));
        mock_add_err.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Shell    REG_SZ    evil.exe\r\n"
            )),
        );

        let mod_b = OfflineModule::with_runner(
            target.clone(),
            mock_add_err.clone(),
            CancellationToken::new(),
        )
        .with_mount_prefix("WinMedicOffline_ERR")
        .backing_up_registry(false);
        let err = mod_b
            .fix(OFFLINE_WINLOGON_SHELL_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("Could not restore"), "{err}");
        assert!(
            !mock_add_err
                .executed()
                .iter()
                .any(|c| c.starts_with("reg.exe export ")),
            "auto_backup_registry = false must skip reg export"
        );
        assert_all_loads_unloaded(&mock_add_err.executed(), 1);

        // Error path C: reg add exits 0, but read-back still shows corrupted value -> Err AND unload.
        let mock_readback_err = Arc::new(MockCommandRunner::new());
        mock_readback_err.add_response("reg.exe load ", CmdOutput::ok(""));
        mock_readback_err.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock_readback_err.add_response("reg.exe add ", CmdOutput::ok(""));
        mock_readback_err.add_response(
            "Winlogon /v Userinit",
            CmdOutput::ok(format!(
                "{winlogon_key}\r\n    Userinit    REG_SZ    cmd.exe\r\n"
            )),
        );

        let mod_c =
            OfflineModule::with_runner(target, mock_readback_err.clone(), CancellationToken::new())
                .with_mount_prefix("WinMedicOffline_ERR")
                .backing_up_registry(false);
        let err = mod_c
            .fix(OFFLINE_WINLOGON_USERINIT_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("still read back as 'cmd.exe'"), "{err}");
        assert_all_loads_unloaded(&mock_readback_err.executed(), 1);
    }

    #[tokio::test]
    async fn recent_boot_start_drivers_emits_advice_only_by_hand_and_unloads_system_hive() {
        use crate::engine::issue::BY_HAND;
        use crate::modules::offline_rescue::OFFLINE_RECENT_BOOT_DRIVERS_ID;
        use std::time::SystemTime;

        let dir = TempDir::new("offline_boot_drivers");
        let win = create_fake_offline_windows(&dir);
        let drivers_dir = dir.create_dir(r"Windows\System32\drivers");
        std::fs::write(drivers_dir.join("badboot.sys"), b"fake-sys").unwrap();
        std::fs::write(drivers_dir.join("oldboot.sys"), b"fake-sys").unwrap();
        std::fs::write(drivers_dir.join("ntfs.sys"), b"fake-sys").unwrap();

        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
        let two_days_ago = now - Duration::from_secs(2 * 86_400);
        let fourteen_days_ago = now - Duration::from_secs(14 * 86_400);

        let services_dump = concat!(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\BadBootDrv\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\badboot.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\OldBootDrv\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\oldboot.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\NTFS\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x2\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\ntfs.sys\r\n",
        );

        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "\\Select /v Current",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\Select\r\n    Current    REG_DWORD    0x2\r\n",
            ),
        );
        mock.add_response("ControlSet002\\Services /s", CmdOutput::ok(services_dump));
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module = OfflineModule::with_runner(target, mock.clone(), CancellationToken::new())
            .with_mount_prefix("WinMedicOffline_DRV")
            .with_clock(Arc::new(move || now))
            .with_file_mtime(Arc::new(move |p| match p.file_name()?.to_str()? {
                "badboot.sys" | "ntfs.sys" => Some(two_days_ago),
                "oldboot.sys" => Some(fourteen_days_ago),
                _ => None,
            }));

        let issues = module.scan(None).await.expect("scan succeeds");
        let drv_issue = issues
            .iter()
            .find(|i| i.id == OFFLINE_RECENT_BOOT_DRIVERS_ID)
            .expect("should report recently modified non-inbox Start=0 driver");

        assert_eq!(drv_issue.severity, Severity::Critical);
        assert_eq!(drv_issue.risk_score, RiskScore::High);
        assert!(
            drv_issue.advice_only,
            "must never auto-disable boot drivers"
        );
        assert!(!drv_issue.is_selected);
        assert!(
            drv_issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)),
            "all rescue steps must start with BY_HAND: {:?}",
            drv_issue.fix_steps
        );
        assert!(drv_issue.technical_details.contains("badboot.sys"));
        assert!(drv_issue.technical_details.contains("BadBootDrv"));
        assert!(drv_issue.technical_details.contains("ControlSet002"));
        assert!(!drv_issue.technical_details.contains("oldboot.sys"));
        assert!(!drv_issue.technical_details.contains("ntfs.sys"));

        // fix() must refuse automatic disabling.
        assert!(
            module
                .fix(OFFLINE_RECENT_BOOT_DRIVERS_ID, None)
                .await
                .is_err()
        );
        assert_all_loads_unloaded(&mock.executed(), 2);
    }

    #[tokio::test]
    async fn system_services_query_error_records_unchecked_and_still_unloads_hive() {
        let dir = TempDir::new("offline_services_err_unload");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/Get-Packages",
            CmdOutput::ok("Packages listing:\r\nThe operation completed successfully.\r\n"),
        );
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("No component store corruption detected."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "ControlSet001\\Services /s",
            CmdOutput::with_output(1, "", "ERROR: Access is denied."),
        );
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let module = OfflineModule::with_runner(target, mock.clone(), CancellationToken::new())
            .with_mount_prefix("WinMedicOffline_SVCERR");
        let _ = module.scan(None).await.expect("scan finishes cleanly");

        assert!(
            module
                .not_checked()
                .iter()
                .any(|n| n.contains("Offline boot-start drivers were not checked")),
            "Services /s failure must record Unchecked: {:?}",
            module.not_checked()
        );
        assert_all_loads_unloaded(&mock.executed(), 2);
    }

    /// Runner that stalls during `reg.exe add` (simulating Ctrl+C aborting
    /// `fix_offline_winlogon` mid-write) and records `reg load` / `reg unload`.
    struct StallAddRunner {
        add_started: tokio::sync::Notify,
        loaded_keys: Mutex<Vec<String>>,
        unloaded_keys: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for StallAddRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            if program == "reg.exe" {
                match args.first().copied() {
                    Some("load") => {
                        if let Some(key) = args.get(1) {
                            self.loaded_keys.lock().unwrap().push((*key).to_string());
                        }
                        return Ok(CmdOutput::ok(""));
                    }
                    Some("query") => {
                        let key = args.get(1).copied().unwrap_or_default();
                        let expanded = key.replacen("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1);
                        return Ok(CmdOutput::ok(format!(
                            "{expanded}\r\n    Shell    REG_SZ    cmd.exe\r\n"
                        )));
                    }
                    Some("add") => {
                        self.add_started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    Some("unload") => {
                        if let Some(key) = args.get(1) {
                            self.unloaded_keys.lock().unwrap().push((*key).to_string());
                        }
                        return Ok(CmdOutput::ok(""));
                    }
                    _ => {}
                }
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn aborting_winlogon_repair_mid_write_still_unloads_software_hive() {
        let dir = TempDir::new("offline_winlogon_abort");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        let runner = Arc::new(StallAddRunner {
            add_started: tokio::sync::Notify::new(),
            loaded_keys: Mutex::new(Vec::new()),
            unloaded_keys: Mutex::new(Vec::new()),
        });
        let module = OfflineModule::with_runner(target, runner.clone(), CancellationToken::new())
            .backing_up_registry(false);

        let task = tokio::spawn(async move {
            let _ = module.fix(OFFLINE_WINLOGON_SHELL_ID, None).await;
        });

        tokio::time::timeout(Duration::from_secs(5), runner.add_started.notified())
            .await
            .expect("reg add should start promptly");
        task.abort();
        let _ = task.await;
        flush_pending_unloads(Duration::from_secs(5)).await;

        let loaded = runner.loaded_keys.lock().unwrap().clone();
        assert_eq!(loaded.len(), 1, "expected 1 SOFTWARE hive load");
        assert_eq!(
            *runner.unloaded_keys.lock().unwrap(),
            loaded,
            "Drop guard must unload SOFTWARE hive when Winlogon repair is aborted mid-write"
        );
    }

    #[test]
    fn format_root_arg_never_returns_empty_and_strips_device_prefixes() {
        assert_eq!(format_root_arg(Path::new(r"\")), r"\");
        assert_eq!(format_root_arg(Path::new("/")), r"\");
        assert_eq!(format_root_arg(Path::new(r"D:")), r"D:\");
        assert_eq!(format_root_arg(Path::new(r"D:\")), r"D:\");
        assert_eq!(format_root_arg(Path::new(r"D:/")), r"D:\");
        assert_eq!(format_root_arg(Path::new(r"\\?\D:\")), r"D:\");
        assert_eq!(format_root_arg(Path::new(r"\\.\D:\")), r"D:\");
        assert_eq!(format_root_arg(Path::new(r"\\.\C:\Mount\")), r"C:\Mount");
        assert_eq!(
            strip_verbatim_prefix(r"\\?\Volume{1234}\Windows"),
            r"\\?\Volume{1234}\Windows"
        );
        assert_eq!(
            strip_verbatim_prefix(r"\\?\UNC\server\share\Windows"),
            r"\\server\share\Windows"
        );
    }

    #[cfg(windows)]
    #[test]
    fn offline_target_canonicalizes_device_and_junction_paths() {
        use std::os::windows::process::CommandExt;

        let dir = TempDir::new("offline_target_canon");
        let real_win = create_fake_offline_windows(&dir);
        let expected_win = trim_trailing_separator(&std::fs::canonicalize(&real_win).unwrap());
        let expected_root = expected_win.parent().unwrap().to_path_buf();

        // Device-namespace path `\\.\C:\...` resolves to clean drive-qualified path.
        let device_path = PathBuf::from(format!(r"\\.\{}", expected_win.display()));
        let from_device =
            OfflineTarget::from_windows_dir(&device_path).expect("device path should resolve");
        assert_eq!(from_device.windows_dir, expected_win);
        assert_eq!(from_device.image_root, expected_root);
        assert_eq!(from_device.boot_dir, expected_root);

        // Junction pointing at the offline image resolves to its canonical target.
        let link_root = dir.join("junction_mount");
        let status =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link_root)
                .arg(dir.path())
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J");
        assert!(status.status.success());

        let via_junction = OfflineTarget::from_windows_dir(&link_root.join("Windows"))
            .expect("junction path should resolve");
        assert_eq!(via_junction.windows_dir, expected_win);
        assert_eq!(via_junction.image_root, expected_root);
        assert_eq!(via_junction.boot_dir, expected_root);
    }

    #[test]
    fn offline_module_real_uses_programdata_admin_dir_not_temp() {
        let target = OfflineTarget::from_parts(
            PathBuf::from(r"D:\Windows"),
            PathBuf::from(r"D:\"),
            PathBuf::from(r"D:\"),
        );
        let real_mod = OfflineModule::real(target, CancellationToken::new());
        assert!(real_mod.require_admin_sfc_log_dir);
        assert_ne!(real_mod.sfc_log_dir, std::env::temp_dir());
        assert_eq!(real_mod.sfc_log_dir, default_offline_sfc_log_dir());
    }

    #[test]
    fn offline_sfc_log_generates_unique_unpredictable_paths_and_cleans_up() {
        let dir = TempDir::new("offline_sfc_unique");
        let g1 = prepare_offline_sfc_log(dir.path(), false).expect("first log");
        let g2 = prepare_offline_sfc_log(dir.path(), false).expect("second log");

        let p1 = g1.path().to_path_buf();
        let p2 = g2.path().to_path_buf();
        assert_ne!(p1, p2);
        assert!(p1.is_file());
        assert!(p2.is_file());
        let name1 = p1.file_name().unwrap().to_string_lossy();
        assert!(name1.starts_with("winmedic_offline_sfc_"));
        assert!(name1.ends_with(".log"));
        // 32 hex chars (128-bit nonce) instead of predictable `<pid>_1`.
        let stem_nonce = name1
            .strip_prefix("winmedic_offline_sfc_")
            .unwrap()
            .strip_suffix(".log")
            .unwrap();
        assert_eq!(stem_nonce.len(), 32, "unexpected nonce: {stem_nonce}");
        assert!(stem_nonce.bytes().all(|b| b.is_ascii_hexdigit()));

        drop(g1);
        drop(g2);
        assert!(!p1.exists(), "log file should be removed on drop");
        assert!(!p2.exists(), "log file should be removed on drop");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn offline_sfc_fix_rejects_junction_log_dir_and_user_writable_dir_when_admin_required() {
        use std::os::windows::process::CommandExt;

        let dir = TempDir::new("offline_sfc_security");
        let real_target_dir = dir.create_dir("real_logs");
        let junction_dir = dir.join("junction_logs");
        let status =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&junction_dir)
                .arg(&real_target_dir)
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J");
        assert!(status.status.success());

        let target = OfflineTarget::from_parts(
            PathBuf::from(r"D:\Windows"),
            PathBuf::from(r"D:\"),
            PathBuf::from(r"D:\"),
        );

        // 1. A junction log directory must be refused before sfc.exe runs.
        let runner = Arc::new(OfflineSfcLogRunner {
            sfc_log_bytes: Vec::new(),
            executed: Mutex::new(Vec::new()),
        });
        let module =
            OfflineModule::with_runner(target.clone(), runner.clone(), CancellationToken::new())
                .with_sfc_log_dir(junction_dir);
        let err = module.fix("offline_sfc_corrupt", None).await.unwrap_err();
        assert!(err.contains("symlink or junction"), "{err}");
        assert!(
            runner.executed.lock().unwrap().is_empty(),
            "sfc.exe must never run when sfc_log_dir is a junction"
        );

        // 2. When admin ACL enforcement is enabled, a user-owned parent dir is
        // rejected BEFORE creating the child `offline_sfc` subdirectory.
        let nested_child = real_target_dir.join("offline_sfc");
        let runner2 = Arc::new(OfflineSfcLogRunner {
            sfc_log_bytes: Vec::new(),
            executed: Mutex::new(Vec::new()),
        });
        let module2 = OfflineModule::with_runner(target, runner2.clone(), CancellationToken::new())
            .with_sfc_log_dir(nested_child.clone())
            .requiring_admin_sfc_log_dir(true);
        let err2 = module2.fix("offline_sfc_corrupt", None).await.unwrap_err();
        assert!(
            err2.contains("can modify it") || err2.contains("permissions"),
            "{err2}"
        );
        assert!(
            !nested_child.exists(),
            "child offline_sfc dir must not be created beneath a user-owned parent"
        );
        assert!(
            runner2.executed.lock().unwrap().is_empty(),
            "sfc.exe must never run when admin ACL check fails"
        );

        // 3. Reading a directory or reparse point through `read_verified_sfc_log` fails closed.
        let dir_err = read_verified_sfc_log(&real_target_dir, false).unwrap_err();
        assert!(!dir_err.is_empty());
    }

    /// Runner that records exact event ordering (including dropping an
    /// in-flight `reg add` future vs running `reg unload`) to verify
    /// `OfflineModule::repair_cancellable` stops `reg.exe` before awaiting
    /// `guard.unload().await` inline.
    struct OrderedCancelWinlogonRunner {
        add_started: tokio::sync::Notify,
        events: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for OrderedCancelWinlogonRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            if program == "reg.exe" {
                match args.first().copied() {
                    Some("load") => {
                        let key = args.get(1).copied().unwrap_or_default();
                        self.events.lock().unwrap().push(format!("load:{key}"));
                        return Ok(CmdOutput::ok(""));
                    }
                    Some("query") => {
                        let key = args.get(1).copied().unwrap_or_default();
                        let expanded = key.replacen("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1);
                        self.events.lock().unwrap().push("query".to_string());
                        return Ok(CmdOutput::ok(format!(
                            "{expanded}\r\n    Shell    REG_SZ    cmd.exe\r\n"
                        )));
                    }
                    Some("add") => {
                        struct RecordDrop(Arc<Mutex<Vec<String>>>);
                        impl Drop for RecordDrop {
                            fn drop(&mut self) {
                                self.0.lock().unwrap().push("add_dropped".to_string());
                            }
                        }
                        self.events.lock().unwrap().push("add_started".to_string());
                        let _on_drop = RecordDrop(self.events.clone());
                        self.add_started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    Some("unload") => {
                        let key = args.get(1).copied().unwrap_or_default();
                        self.events.lock().unwrap().push(format!("unload:{key}"));
                        return Ok(CmdOutput::ok(""));
                    }
                    _ => {}
                }
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn repair_cancellable_cancelling_winlogon_mid_write_unloads_inline_after_stopping_reg() {
        let dir = TempDir::new("offline_repair_cancel_inline");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        let events = Arc::new(Mutex::new(Vec::new()));
        let runner = Arc::new(OrderedCancelWinlogonRunner {
            add_started: tokio::sync::Notify::new(),
            events: events.clone(),
        });
        let module = OfflineModule::with_runner(target, runner.clone(), CancellationToken::new())
            .backing_up_registry(false);

        let cancel = CancellationToken::new();
        let cancel_for_task = cancel.clone();
        let task = tokio::spawn(async move {
            module
                .repair_cancellable(OFFLINE_WINLOGON_SHELL_ID, None, cancel_for_task)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), runner.add_started.notified())
            .await
            .expect("reg add should start promptly");
        cancel.cancel();

        let outcome = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("repair_cancellable should finish promptly after cancel")
            .expect("repair task must not panic");
        assert!(
            outcome.is_none(),
            "cancelled repair_cancellable must return None, got {outcome:?}"
        );

        // Without calling `flush_pending_unloads`, `guard.unload().await` must
        // ALREADY have run inline strictly AFTER the in-flight `reg add` future
        // was dropped.
        let log = events.lock().unwrap().clone();
        let drop_idx = log
            .iter()
            .position(|e| e == "add_dropped")
            .expect("in-flight reg add future must be dropped on cancel");
        let unload_idx = log
            .iter()
            .position(|e| e.starts_with("unload:"))
            .expect("guard.unload().await must complete inline before returning None");
        assert!(
            drop_idx < unload_idx,
            "reg add must be stopped before reg unload starts: {log:?}"
        );
        let load_key = log
            .iter()
            .find_map(|e| e.strip_prefix("load:"))
            .expect("load event");
        let unload_key = log
            .iter()
            .find_map(|e| e.strip_prefix("unload:"))
            .expect("unload event");
        assert_eq!(load_key, unload_key);
    }

    #[tokio::test]
    async fn repair_cancellable_pre_cancelled_skips_mount_and_mid_load_cancel_flushes_unload() {
        let dir = TempDir::new("offline_repair_cancel_load");
        let win = create_fake_offline_windows(&dir);
        let target = OfflineTarget::from_windows_dir(&win).unwrap();

        // 1. Pre-cancelled token returns None without mounting any hive.
        let mock = Arc::new(MockCommandRunner::new());
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let pre_mod =
            OfflineModule::with_runner(target.clone(), mock.clone(), CancellationToken::new());
        let pre_res = pre_mod
            .repair_cancellable(OFFLINE_WINLOGON_USERINIT_ID, None, pre_cancel)
            .await;
        assert!(pre_res.is_none());
        assert!(
            mock.executed().is_empty(),
            "pre-cancelled repair must not mount SOFTWARE hive: {:?}",
            mock.executed()
        );

        // 2. Cancelling mid-`reg load` flushes the Drop-queued unload before returning None.
        let stall_runner = Arc::new(StallLoadRunner {
            load_started: tokio::sync::Notify::new(),
            loaded_keys: Mutex::new(Vec::new()),
            unloaded_keys: Mutex::new(Vec::new()),
        });
        let mid_mod =
            OfflineModule::with_runner(target, stall_runner.clone(), CancellationToken::new())
                .backing_up_registry(false);
        let cancel = CancellationToken::new();
        let cancel_for_task = cancel.clone();
        let task = tokio::spawn(async move {
            mid_mod
                .repair_cancellable(OFFLINE_WINLOGON_SHELL_ID, None, cancel_for_task)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), stall_runner.load_started.notified())
            .await
            .expect("reg load should start promptly");
        cancel.cancel();

        let outcome = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("repair_cancellable should return promptly after mid-load cancel")
            .expect("task must not panic");
        assert!(outcome.is_none());
        let loaded = stall_runner.loaded_keys.lock().unwrap().clone();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            *stall_runner.unloaded_keys.lock().unwrap(),
            loaded,
            "mid-load cancel must flush Drop-queued reg unload before returning None"
        );
    }

    struct GatedUnloadRunner {
        unload_started: tokio::sync::Notify,
        release_unload: tokio::sync::Notify,
        unloaded_keys: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for GatedUnloadRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            if program == "reg.exe" && args.first() == Some(&"unload") {
                let key = args.get(1).copied().unwrap_or_default().to_string();
                let wait = self.release_unload.notified();
                tokio::pin!(wait);
                wait.as_mut().enable();
                self.unload_started.notify_one();
                wait.await;
                self.unloaded_keys.lock().unwrap().push(key);
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout_duration: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout_duration).await
        }
    }

    #[tokio::test]
    async fn flush_pending_unloads_waits_for_concurrent_callers_and_survives_timeout() {
        let runner = Arc::new(GatedUnloadRunner {
            unload_started: tokio::sync::Notify::new(),
            release_unload: tokio::sync::Notify::new(),
            unloaded_keys: Mutex::new(Vec::new()),
        });

        let mount_key = {
            let guard = MountedHiveGuard::load(
                runner.clone(),
                "GATED_FLUSH",
                Path::new(r"D:\Windows\System32\config\SOFTWARE"),
                false,
            )
            .await
            .expect("load succeeds");
            guard.mount_key().to_string()
            // Dropped here -> spawns gated background `reg unload`.
        };

        tokio::time::timeout(Duration::from_secs(5), runner.unload_started.notified())
            .await
            .expect("background reg unload should start");

        // 1. A short timeout must NOT lose track of the still-running unload.
        flush_pending_unloads(Duration::from_millis(20)).await;
        assert!(
            runner.unloaded_keys.lock().unwrap().is_empty(),
            "gated unload must still be running after short timeout"
        );

        // 2. Two concurrent callers must BOTH wait until the unload completes
        //    (neither may steal pending handles from the other).
        let f1 = tokio::spawn(flush_pending_unloads(Duration::from_secs(5)));
        let f2 = tokio::spawn(flush_pending_unloads(Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!f1.is_finished(), "first flush must still wait");
        assert!(!f2.is_finished(), "second concurrent flush must still wait");

        runner.release_unload.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), async {
            f1.await.unwrap();
            f2.await.unwrap();
        })
        .await
        .expect("both concurrent flushes must finish once unload completes");

        assert_eq!(
            *runner.unloaded_keys.lock().unwrap(),
            vec![mount_key],
            "background unload must have completed before either flush returned"
        );
    }
}
