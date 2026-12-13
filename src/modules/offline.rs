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
use crate::modules::system_integrity::{
    ComponentStoreHealth, cbs_unrepaired_corruption, last_sfc_run,
};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, SERVICING_TIMEOUT, Unchecked, console_lines,
    dism_finished, send_progress,
};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{self, RegKeyValues};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Background `reg unload` tasks spawned by [`MountedHiveGuard::drop`] when a
/// future is cancelled or unwound before explicit async unload completes.
static PENDING_HIVE_UNLOADS: Mutex<Vec<tokio::task::JoinHandle<()>>> = Mutex::new(Vec::new());

/// Wait up to `limit` for any `reg unload` tasks spawned by dropped
/// [`MountedHiveGuard`] instances.
pub async fn flush_pending_unloads(limit: Duration) {
    let pending = PENDING_HIVE_UNLOADS
        .lock()
        .map(|mut pending| std::mem::take(&mut *pending))
        .unwrap_or_default();
    if pending.is_empty() {
        return;
    }
    let all = async {
        for task in pending {
            let _ = task.await;
        }
    };
    let _ = tokio::time::timeout(limit, all).await;
}

/// Synchronously unload any live offline hives still registered in this
/// process. Safe no-op when no live hives are mounted (including all unit tests).
pub fn unload_all_live_hives_sync() {
    let keys = ACTIVE_LIVE_HIVES
        .lock()
        .map(|mut active| std::mem::take(&mut *active))
        .unwrap_or_default();
    for key in keys {
        unload_live_key_sync(&key);
    }
}

fn register_live_hive(mount_key: &str) {
    if let Ok(mut active) = ACTIVE_LIVE_HIVES.lock()
        && !active.iter().any(|k| k == mount_key)
    {
        active.push(mount_key.to_string());
    }
}

fn unregister_live_hive(mount_key: &str) {
    if let Ok(mut active) = ACTIVE_LIVE_HIVES.lock() {
        active.retain(|k| k != mount_key);
    }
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
    /// and paths lacking `System32\config\SYSTEM` or `System32\config\SOFTWARE`.
    pub fn from_windows_dir(windows_dir: &Path) -> Result<Self, String> {
        if windows_dir.as_os_str().is_empty() {
            return Err("Offline Windows directory path cannot be empty.".to_string());
        }
        if !windows_dir.is_dir() {
            return Err(format!(
                "Offline Windows directory '{}' does not exist or is not a directory.",
                windows_dir.display()
            ));
        }
        if is_live_windows_dir(windows_dir) {
            return Err(format!(
                "'{}' is the currently running Windows installation. Run WinMedic without --offline to diagnose the live OS.",
                windows_dir.display()
            ));
        }

        let config_dir = windows_dir.join("System32").join("config");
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

        let cleaned = trim_trailing_separator(windows_dir);
        let root = cleaned
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                format!(
                    "Could not derive the volume root from '{}'. Pass the Windows folder (for example D:\\Windows).",
                    windows_dir.display()
                )
            })?;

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
}

fn strip_verbatim_prefix(raw: &str) -> String {
    raw.strip_prefix(r"\\?\").unwrap_or(raw).to_string()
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
/// drop any redundant trailing backslash.
fn format_root_arg(path: &Path) -> String {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    let bytes = raw.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{raw}\\");
    }
    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return format!("{}:\\", raw.chars().next().unwrap_or('C'));
    }
    raw.trim_end_matches(['\\', '/']).to_string()
}

fn is_live_windows_dir(candidate: &Path) -> bool {
    let live = crate::utils::cmd::windows_root();
    let norm = |p: &Path| {
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        strip_verbatim_prefix(&resolved.to_string_lossy())
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    };
    norm(candidate) == norm(&live)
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
    pub async fn unload(mut self) -> Result<(), String> {
        if !self.loaded {
            return Ok(());
        }
        let result = self
            .runner
            .run("reg.exe", &["unload", &self.mount_key], REG_HIVE_TIMEOUT)
            .await;
        self.loaded = false;
        let out = result?;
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
            let task = handle.spawn(async move {
                if let Ok(out) = runner
                    .run("reg.exe", &["unload", &mount_key], REG_HIVE_TIMEOUT)
                    .await
                    && out.success
                    && allow_sync_fallback
                {
                    unregister_live_hive(&mount_key);
                }
            });
            if let Ok(mut pending) = PENDING_HIVE_UNLOADS.lock() {
                pending.retain(|t| !t.is_finished());
                pending.push(task);
            }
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
    /// verification log (defaults to `std::env::temp_dir()`).
    sfc_log_dir: PathBuf,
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
            sfc_log_dir: std::env::temp_dir(),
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
        }
    }

    /// Override the directory used for temporary `/OFFLOGFILE=` logs (tests).
    pub fn with_sfc_log_dir(mut self, dir: PathBuf) -> Self {
        self.sfc_log_dir = dir;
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

    async fn check_dism(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Option<Issue> {
        let args = self.dism_check_args();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            15,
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
            45,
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

        if let Some(found) = inspect_res {
            issues.extend(found);
        }

        if let Err(err) = guard.unload().await {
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
            75,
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

        if let Some(found) = inspect_res {
            issues.extend(found);
        }

        if let Err(err) = guard.unload().await {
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

        // 3. Winlogon\Shell hijack / corruption
        let winlogon_key = format!(r"{mount_key}\Microsoft\Windows NT\CurrentVersion\Winlogon");
        match registry::query_value(&*self.runner, &winlogon_key, "Shell").await {
            Ok(Some(val)) if !is_valid_winlogon_shell(&val.data) => {
                issues.push(
                    Issue::new(
                        "offline_winlogon_shell",
                        self.id(),
                        "Offline Winlogon Shell is modified (desktop may not load)",
                        "Offline Shell",
                        Severity::Critical,
                        RiskScore::High,
                        "Winlogon\\Shell in the offline SOFTWARE hive does not point to explorer.exe. Windows may boot to a black screen or launch an unintended executable instead of the desktop.",
                        format!(
                            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell = '{}'",
                            val.data
                        ),
                        "Restore Winlogon\\Shell to 'explorer.exe' in the offline SOFTWARE hive",
                        vec![
                            format!(
                                "Load {} into HKLM\\OfflineSoft in WinRE",
                                self.target.software_hive().display()
                            ),
                            r"Set HKLM\OfflineSoft\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell (REG_SZ) to explorer.exe and unload the hive".to_string(),
                        ],
                    )
                    .with_advice_only(),
                );
            }
            Ok(_) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline Winlogon\\Shell could not be read from the SOFTWARE hive.".to_string(),
                );
            }
        }

        issues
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

        // 1. Offline DISM CheckHealth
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

        // 2. Offline CBS.log / SFC status
        send_progress(
            &progress_tx,
            self.id(),
            30,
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

        // 3. Offline SYSTEM hive (critical disabled services)
        issues.extend(self.check_system_hive(&progress_tx).await);

        if self.cancel.is_cancelled() {
            return Ok(issues);
        }

        // 4. Offline SOFTWARE hive (policies, ProfileList .bak, Winlogon\Shell)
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
                struct TempLogGuard(PathBuf);
                impl Drop for TempLogGuard {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_file(&self.0);
                    }
                }

                static OFFLINE_SFC_LOG_SEQ: AtomicU64 = AtomicU64::new(1);
                let seq = OFFLINE_SFC_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
                let log_path = self.sfc_log_dir.join(format!(
                    "winmedic_offline_sfc_{}_{seq}.log",
                    std::process::id()
                ));
                let _log_guard = TempLogGuard(log_path.clone());

                let args = self.sfc_scannow_args_with_log(&log_path);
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

                let read_path = log_path.clone();
                let run_log = tokio::task::spawn_blocking(move || {
                    std::fs::read(&read_path)
                        .map(|bytes| crate::utils::decode::decode_output(&bytes))
                        .unwrap_or_default()
                })
                .await
                .unwrap_or_default();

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
            other => Err(format!(
                "Offline finding '{other}' is advisory only and cannot be repaired automatically."
            )),
        }
    }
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

        let target = OfflineTarget::from_windows_dir(&win).expect("valid fake offline Windows");
        assert_eq!(target.windows_dir, win);
        assert_eq!(target.image_root, dir.path());
        assert_eq!(target.boot_dir, dir.path());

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

        let incomplete = dir.create_dir("IncompleteWin");
        let err = OfflineTarget::from_windows_dir(&incomplete).unwrap_err();
        assert!(err.contains("System32\\config"), "{err}");

        // The live running Windows directory must be rejected.
        let live = crate::utils::cmd::windows_root();
        let live_err = OfflineTarget::from_windows_dir(&live).unwrap_err();
        assert!(live_err.contains("currently running Windows"), "{live_err}");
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

        assert!(module.fix("offline_winlogon_shell", None).await.is_err());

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
}
