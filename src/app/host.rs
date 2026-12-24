//! Stateful, inert-by-default desktop host port.
//!
//! Replaces the legacy fragmented seams (`SystemActions`, global
//! `modals::ClipboardWriter`, `settings::FolderOpener`, and the un-seamed
//! `start_crash_check` `wevtutil` probe) with a single port injected once at
//! [`crate::app::App`] construction.
//!
//! - [`InertDesktopHost`] is the default used by [`crate::app::App::new`],
//!   tests, and off-screen renders: zero OS side effects, zero subprocesses,
//!   zero disk writes, zero network calls.
//! - [`RealDesktopHost`] is constructed **only** by [`crate::gui::run_native`].
//! - `RecordingHost` (under `#[cfg(test)]`) records calls in-process with
//!   interior mutability and zero thread-local spies.

use crate::app::ScanState;
use crate::config::AppConfig;
use crate::engine::runner::{DiagnosticEngine, PostRepairCleanup};
use crate::engine::scan_diff::ScanSnapshotStore;
use crate::safety::audit::AuditLogger;
use crate::safety::reg_backup::{BackupRecord, RegBackupManager};
use crate::safety::restore_point::RestorePointService;
use crate::utils::cmd::{CmdOutput, CommandRunner, SystemCommandRunner};
use crate::utils::crash_log;
use crate::utils::crash_report;
use crate::utils::event_xml::{EventRecord, read_events};
use crate::utils::self_update::{self, SelfUpdateService};
use crate::utils::updater::{self, UpdateCheckOutcome};
use crate::utils::usage_data;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Boxed future returned by [`DesktopHost::list_restore_points`].
pub type RestorePointsFuture = Pin<Box<dyn Future<Output = Vec<String>> + Send>>;

/// Boxed future returned by [`DesktopHost::check_for_update`].
pub type UpdateCheckFuture = Pin<Box<dyn Future<Output = UpdateCheckOutcome> + Send>>;

/// Boxed future returned by [`DesktopHost::probe_crashes`].
pub type CrashProbeFuture = Pin<Box<dyn Future<Output = (Vec<String>, Vec<EventRecord>)> + Send>>;

/// Single stateful OS port for the interactive desktop application.
pub trait DesktopHost: Send + Sync {
    // --- Engine & startup subsystems (injected once at App construction) ---

    /// Build the diagnostic engine for `config` using this host's modules,
    /// restore-point service, and `audit_logger`.
    fn build_engine(&self, config: &AppConfig, audit_logger: AuditLogger) -> DiagnosticEngine;

    /// Audit logger for this host (`AuditLogger::real()` on the live desktop;
    /// `AuditLogger::inert()` by default).
    fn audit_logger(&self) -> AuditLogger;

    /// Scan snapshot store for before/after scan diffs.
    fn snapshot_store(&self) -> ScanSnapshotStore;

    /// Restore-point service wired into the diagnostic engine.
    fn restore_point_service(&self) -> RestorePointService;

    /// In-place self-update service.
    fn self_update_service(&self) -> SelfUpdateService;

    // --- Persistence ---

    /// Whether this host is currently allowed to persist config, scan state,
    /// and window geometry to `%ProgramData%\WinMedic`.
    fn persistence_enabled(&self) -> bool;

    /// Permanently disable all disk persistence for the remainder of this
    /// session (for example while removing WinMedic from the PC so closing the
    /// window does not recreate `%ProgramData%\WinMedic`).
    fn disable_persistence(&self);

    /// Persist `config` when persistence is enabled.
    fn save_config(&self, config: &AppConfig) -> Result<(), String>;

    /// Persist `state` when persistence is enabled.
    fn save_scan_state(&self, state: &ScanState) -> Result<(), String>;

    /// Persist serialized Advanced-Mode window geometry JSON when persistence
    /// is enabled.
    fn save_window_geometry(&self, json: &[u8]) -> Result<(), String>;

    // --- Desktop OS interactions ---

    /// Open a GitHub release URL in the default browser.
    fn open_release_page(&self, url: &str) -> Result<(), String>;

    /// Open WinMedic's crash issue form in the default browser.
    fn open_issue_form(&self, url: &str) -> Result<(), String>;

    /// Start an installed update executable.
    fn start_installed_update(&self, exe: &Path) -> Result<(), String>;

    /// List Windows System Restore points asynchronously.
    fn list_restore_points(&self) -> RestorePointsFuture;

    /// List recorded backups (registry, folder permissions, and absent-key records).
    fn list_backups(&self) -> Vec<BackupRecord>;

    /// Restore an anchored backup (`.reg`, `.sddl.txt`, or `.absent.json`) from
    /// a blocking thread.
    fn restore_registry(&self, file_path: &str) -> Result<String, String>;

    /// Directory where exported HTML and crash reports are written.
    fn reports_dir(&self) -> PathBuf;

    /// Open `path` in Windows File Explorer.
    fn open_folder(&self, path: &Path) -> Result<(), String>;

    /// Write UTF-8 text to the OS clipboard.
    fn copy_to_clipboard(&self, text: &str) -> Result<(), String>;

    /// Reboot the machine to finalize repairs requiring a restart.
    fn restart_system(&self) -> Result<(), String>;

    /// Remove legacy scheduled task / Run entries left by earlier versions.
    fn clean_up_legacy_registrations(&self) -> Result<bool, String>;

    /// Schedule WinMedic self-removal once the window closes.
    fn request_removal(&self);

    /// Send an anonymous usage report in the background.
    fn send_usage_data(&self, receiver: usage_data::Receiver, payload: String);

    /// Query GitHub for a newer WinMedic release.
    fn check_for_update(&self, include_prereleases: bool) -> UpdateCheckFuture;

    /// Probe WinMedic crash logs and Windows Event Log (`wevtutil`) for
    /// WinMedic crashes.
    fn probe_crashes(&self) -> CrashProbeFuture;
}

/// Command runner used by inert hosts so an accidental `start_scan()` or
/// `start_repairs()` in a test can never spawn real OS subprocesses.
struct InertCommandRunner;

#[async_trait::async_trait]
impl CommandRunner for InertCommandRunner {
    async fn run(
        &self,
        program: &str,
        _args: &[&str],
        _timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        Err(format!("inert desktop host refused to execute '{program}'"))
    }

    async fn run_streaming(
        &self,
        program: &str,
        _args: &[&str],
        _log_tx: Option<Sender<String>>,
        _timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        Err(format!("inert desktop host refused to execute '{program}'"))
    }
}

/// Inert default [`DesktopHost`] implementation.
///
/// Accepts every action with zero OS side effects: never opens a browser,
/// Explorer window, UAC prompt, or real clipboard, never runs `wevtutil` or
/// PowerShell, and never reads or writes `%ProgramData%\WinMedic`.
#[derive(Debug, Default, Clone, Copy)]
pub struct InertDesktopHost;

impl DesktopHost for InertDesktopHost {
    fn build_engine(&self, config: &AppConfig, audit_logger: AuditLogger) -> DiagnosticEngine {
        DiagnosticEngine::with_runner(config, Arc::new(InertCommandRunner))
            .with_restore_points(self.restore_point_service())
            .with_audit_log(audit_logger)
    }

    fn audit_logger(&self) -> AuditLogger {
        AuditLogger::inert()
    }

    fn snapshot_store(&self) -> ScanSnapshotStore {
        ScanSnapshotStore::inert()
    }

    fn restore_point_service(&self) -> RestorePointService {
        RestorePointService::inert()
    }

    fn self_update_service(&self) -> SelfUpdateService {
        SelfUpdateService::inert()
    }

    fn persistence_enabled(&self) -> bool {
        false
    }

    fn disable_persistence(&self) {}

    fn save_config(&self, _config: &AppConfig) -> Result<(), String> {
        Ok(())
    }

    fn save_scan_state(&self, _state: &ScanState) -> Result<(), String> {
        Ok(())
    }

    fn save_window_geometry(&self, _json: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn open_release_page(&self, _url: &str) -> Result<(), String> {
        Ok(())
    }

    fn open_issue_form(&self, _url: &str) -> Result<(), String> {
        Ok(())
    }

    fn start_installed_update(&self, _exe: &Path) -> Result<(), String> {
        Ok(())
    }

    fn list_restore_points(&self) -> RestorePointsFuture {
        Box::pin(async { Vec::new() })
    }

    fn list_backups(&self) -> Vec<BackupRecord> {
        Vec::new()
    }

    fn restore_registry(&self, _file_path: &str) -> Result<String, String> {
        Ok("Nothing was imported.".to_string())
    }

    fn reports_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }

    fn open_folder(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }

    fn copy_to_clipboard(&self, _text: &str) -> Result<(), String> {
        Ok(())
    }

    fn restart_system(&self) -> Result<(), String> {
        Ok(())
    }

    fn clean_up_legacy_registrations(&self) -> Result<bool, String> {
        Ok(false)
    }

    fn request_removal(&self) {}

    fn send_usage_data(&self, _receiver: usage_data::Receiver, _payload: String) {}

    fn check_for_update(&self, _include_prereleases: bool) -> UpdateCheckFuture {
        Box::pin(async { UpdateCheckOutcome::UpToDate })
    }

    fn probe_crashes(&self) -> CrashProbeFuture {
        Box::pin(async { (Vec::new(), Vec::new()) })
    }
}

/// Live Windows desktop [`DesktopHost`] implementation.
///
/// Constructed **only** in [`crate::gui::run_native`]. Never construct this in
/// tests.
pub struct RealDesktopHost {
    persist: AtomicBool,
}

impl RealDesktopHost {
    /// Create the live desktop host with disk persistence enabled.
    pub fn new() -> Self {
        Self {
            persist: AtomicBool::new(true),
        }
    }
}

impl Default for RealDesktopHost {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopHost for RealDesktopHost {
    fn build_engine(&self, config: &AppConfig, audit_logger: AuditLogger) -> DiagnosticEngine {
        DiagnosticEngine::new(config)
            .with_restore_points(self.restore_point_service())
            .with_audit_log(audit_logger)
            .with_post_repair_cleanup(PostRepairCleanup::real())
    }

    fn audit_logger(&self) -> AuditLogger {
        AuditLogger::real()
    }

    fn snapshot_store(&self) -> ScanSnapshotStore {
        if self.persistence_enabled() {
            ScanSnapshotStore::real()
        } else {
            ScanSnapshotStore::inert()
        }
    }

    fn restore_point_service(&self) -> RestorePointService {
        RestorePointService::real()
    }

    fn self_update_service(&self) -> SelfUpdateService {
        SelfUpdateService::real()
    }

    fn persistence_enabled(&self) -> bool {
        self.persist.load(Ordering::Acquire)
    }

    fn disable_persistence(&self) {
        self.persist.store(false, Ordering::Release);
    }

    fn save_config(&self, config: &AppConfig) -> Result<(), String> {
        if !self.persistence_enabled() {
            return Ok(());
        }
        config.save().map_err(|e| e.to_string())
    }

    fn save_scan_state(&self, state: &ScanState) -> Result<(), String> {
        if !self.persistence_enabled() {
            return Ok(());
        }
        state.save().map_err(|e| e.to_string())
    }

    fn save_window_geometry(&self, json: &[u8]) -> Result<(), String> {
        if !self.persistence_enabled() {
            return Ok(());
        }
        let path = AppConfig::config_path()
            .parent()
            .map(|dir| dir.join("window_geometry.json"))
            .unwrap_or_else(|| {
                crate::utils::known_folders::app_data_dir().join("window_geometry.json")
            });
        crate::utils::fs_stats::write_atomic_no_follow(&path, json).map_err(|e| e.to_string())
    }

    fn open_release_page(&self, url: &str) -> Result<(), String> {
        updater::launch_browser(url)
    }

    fn open_issue_form(&self, url: &str) -> Result<(), String> {
        crash_report::launch_issue_form(url)
    }

    fn start_installed_update(&self, exe: &Path) -> Result<(), String> {
        self_update::start_installed(exe)
    }

    fn list_restore_points(&self) -> RestorePointsFuture {
        Box::pin(crate::safety::restore_point::list_restore_points())
    }

    fn list_backups(&self) -> Vec<BackupRecord> {
        RegBackupManager::new().list_backups()
    }

    fn restore_registry(&self, file_path: &str) -> Result<String, String> {
        tokio::runtime::Handle::current().block_on(RegBackupManager::new().restore_key(file_path))
    }

    fn reports_dir(&self) -> PathBuf {
        crate::utils::known_folders::app_reports_dir()
    }

    fn open_folder(&self, path: &Path) -> Result<(), String> {
        open_folder_real(path)
    }

    fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
        write_win32_clipboard(text)
    }

    fn restart_system(&self) -> Result<(), String> {
        real_restart_system()
    }

    fn clean_up_legacy_registrations(&self) -> Result<bool, String> {
        crate::utils::legacy_registrations::clean_up()
    }

    fn request_removal(&self) {
        crate::utils::self_remove::request();
    }

    fn send_usage_data(&self, receiver: usage_data::Receiver, payload: String) {
        usage_data::send_in_background(receiver, payload);
    }

    fn check_for_update(&self, include_prereleases: bool) -> UpdateCheckFuture {
        Box::pin(async move {
            let runner = SystemCommandRunner::new();
            updater::check_for_update_outcome(
                &runner,
                env!("CARGO_PKG_VERSION"),
                Duration::from_secs(5),
                include_prereleases,
            )
            .await
        })
    }

    fn probe_crashes(&self) -> CrashProbeFuture {
        let log_dir = self.audit_logger().log_dir().map(ToOwned::to_owned);
        Box::pin(async move {
            let logs = match log_dir {
                Some(dir) => crash_log::crash_logs(&dir)
                    .iter()
                    .filter_map(|path| super::crash_offer::read_bounded_crash_log(path))
                    .collect(),
                None => Vec::new(),
            };
            let query = crash_report::own_crashes_query();
            let query: Vec<&str> = query.iter().map(String::as_str).collect();
            let events = read_events(
                SystemCommandRunner::new()
                    .run("wevtutil.exe", &query, Duration::from_secs(20))
                    .await,
            )
            .unwrap_or_default();
            (logs, events)
        })
    }
}

/// Build the Windows File Explorer command using the OS-reported Windows
/// directory (`GetSystemWindowsDirectoryW`) so an elevated portable executable
/// never resolves a rogue `explorer.exe` placed next to `winmedic.exe`.
#[cfg(windows)]
fn explorer_command(path: &Path) -> Result<std::process::Command, String> {
    use std::process::{Command, Stdio};
    let program = crate::utils::cmd::system_program("explorer.exe")
        .map_err(|e| format!("Could not open the folder: {e}"))?;
    let mut cmd = Command::new(program);
    cmd.arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Prepare and pin `path` without following reparse points before launching
/// File Explorer. Routes real `%ProgramData%\WinMedic\logs` paths through the
/// central admin-only gatekeeper automatically (and allows tests to enforce
/// `require_admin_acl` on a sandbox directory).
#[cfg(windows)]
fn prepare_log_folder_checked(
    path: &Path,
    require_admin_acl: bool,
) -> Result<(crate::utils::fs_stats::PinnedDir, PathBuf), String> {
    if require_admin_acl {
        let (root, sub) = match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            (Some(parent), Some(name)) => (parent, Some(name)),
            _ => (path, None),
        };
        let pinned = crate::utils::acl::open_app_dir_at(
            root,
            sub,
            crate::utils::acl::DirAccess::AdminWriteUsersRead,
            true,
            true,
        )
        .map_err(|e| format!("Could not prepare the folder: {e}"))?;
        let canonical = pinned.path().to_path_buf();
        return Ok((crate::utils::fs_stats::PinnedDir::App(pinned), canonical));
    }
    crate::utils::fs_stats::open_pinned_dir(path, true)
        .map_err(|e| format!("Could not prepare the folder: {e}"))
}

fn open_folder_real(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Pin and verify the folder (enforcing the central admin-only
        // gatekeeper for `%ProgramData%\WinMedic\logs`) while spawning
        // Explorer against the verified canonical path (#14).
        let (_pinned, canonical) = prepare_log_folder_checked(path, false)?;
        let mut cmd = explorer_command(&canonical)?;
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open the folder: {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("Opening folders is only supported on Windows.".to_string())
    }
}

/// `shutdown.exe` returns as soon as Windows has accepted the restart or
/// refused it, so it is waited for: a refusal keeps the window open and says
/// so.
///
/// Without a window, or it gets a console of its own that flashes up: this
/// process gave its console back. Without stdio, because there is none to pass
/// on.
fn real_restart_system() -> Result<(), String> {
    use std::process::Stdio;

    let mut cmd = std::process::Command::new(crate::utils::cmd::system_program("shutdown.exe")?);
    cmd.args([
        "/r",
        "/t",
        "0",
        "/c",
        "WinMedic: Restarting to apply system repairs",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Could not initiate restart: {}", e))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => Err(format!("shutdown.exe exited with code {code}")),
        None => Err("shutdown.exe ended without an exit code".to_string()),
    }
}

/// Write UTF-8 text to the native Windows clipboard (`CF_UNICODETEXT`) using
/// pure `windows-sys` bindings. Intended strictly for live desktop runs via
/// [`RealDesktopHost`].
fn write_win32_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

        const CF_UNICODETEXT: u32 = 13;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();

        // SAFETY: `hmem` is allocated with `GMEM_MOVEABLE` for `bytes`
        // (`wide.len()` `u16`s including the NUL terminator), locked before
        // `copy_nonoverlapping`, and unlocked before `SetClipboardData`. On
        // `SetClipboardData` success Windows owns `hmem` (must not call
        // `GlobalFree`); on failure we free `hmem` and close the clipboard.
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("Windows clipboard is currently busy.".to_string());
            }
            let _ = EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if hmem.is_null() {
                let _ = CloseClipboard();
                return Err("Could not allocate clipboard memory.".to_string());
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err("Could not lock clipboard memory.".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            let _ = GlobalUnlock(hmem);
            let placed = SetClipboardData(CF_UNICODETEXT, hmem);
            if placed.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err("Could not place text on the clipboard.".to_string());
            }
            let _ = CloseClipboard();
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err("Clipboard is only supported on Windows.".to_string())
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    type UpdateCheckHandler = Box<dyn Fn(bool) -> UpdateCheckOutcome + Send + Sync>;
    type RestoreRegistryHandler = Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

    struct RecordedState {
        engine_builds: usize,
        list_backups_calls: usize,
        saved_configs: Vec<AppConfig>,
        saved_scan_states: usize,
        saved_window_geometries: Vec<String>,
        opened_release_urls: Vec<String>,
        opened_issue_urls: Vec<String>,
        started_updates: Vec<PathBuf>,
        opened_folders: Vec<PathBuf>,
        copied_texts: Vec<String>,
        restart_calls: usize,
        removal_calls: usize,
        usage_reports: Vec<String>,
        update_check_calls: Vec<bool>,
        crash_probe_calls: usize,
        // Configurable outcomes
        audit_logger: AuditLogger,
        snapshot_store: ScanSnapshotStore,
        backups: Vec<BackupRecord>,
        reports_dir: PathBuf,
        open_release_result: Result<(), String>,
        open_issue_result: Result<(), String>,
        start_update_result: Result<(), String>,
        open_folder_result: Result<(), String>,
        clipboard_result: Result<(), String>,
        restart_result: Result<(), String>,
        legacy_cleanup_result: Result<bool, String>,
        save_config_result: Result<(), String>,
        crash_probe_result: (Vec<String>, Vec<EventRecord>),
        update_check_handler: Option<UpdateCheckHandler>,
        restore_registry_handler: Option<RestoreRegistryHandler>,
    }

    impl Default for RecordedState {
        fn default() -> Self {
            Self {
                engine_builds: 0,
                list_backups_calls: 0,
                saved_configs: Vec::new(),
                saved_scan_states: 0,
                saved_window_geometries: Vec::new(),
                opened_release_urls: Vec::new(),
                opened_issue_urls: Vec::new(),
                started_updates: Vec::new(),
                opened_folders: Vec::new(),
                copied_texts: Vec::new(),
                restart_calls: 0,
                removal_calls: 0,
                usage_reports: Vec::new(),
                update_check_calls: Vec::new(),
                crash_probe_calls: 0,
                audit_logger: AuditLogger::inert(),
                snapshot_store: ScanSnapshotStore::inert(),
                backups: Vec::new(),
                reports_dir: std::env::temp_dir(),
                open_release_result: Ok(()),
                open_issue_result: Ok(()),
                start_update_result: Ok(()),
                open_folder_result: Ok(()),
                clipboard_result: Ok(()),
                restart_result: Ok(()),
                legacy_cleanup_result: Ok(false),
                save_config_result: Ok(()),
                crash_probe_result: (Vec::new(), Vec::new()),
                update_check_handler: None,
                restore_registry_handler: None,
            }
        }
    }

    /// Stateful, thread-safe recording [`DesktopHost`] for tests.
    ///
    /// Replaces all legacy `thread_local!` and `static Atomic*` test spies
    /// while performing zero OS side effects.
    pub struct RecordingHost {
        persist: AtomicBool,
        state: Mutex<RecordedState>,
    }

    impl RecordingHost {
        pub fn shared() -> Arc<Self> {
            Arc::new(Self {
                persist: AtomicBool::new(false),
                state: Mutex::new(RecordedState::default()),
            })
        }

        pub fn set_persistence(&self, enabled: bool) {
            self.persist.store(enabled, Ordering::Release);
        }

        pub fn set_audit_logger(&self, logger: AuditLogger) {
            self.state.lock().unwrap().audit_logger = logger;
        }

        pub fn set_snapshot_store(&self, store: ScanSnapshotStore) {
            self.state.lock().unwrap().snapshot_store = store;
        }

        pub fn set_reports_dir(&self, dir: PathBuf) {
            self.state.lock().unwrap().reports_dir = dir;
        }

        pub fn set_issue_form_result(&self, result: Result<(), String>) {
            self.state.lock().unwrap().open_issue_result = result;
        }

        pub fn set_start_update_result(&self, result: Result<(), String>) {
            self.state.lock().unwrap().start_update_result = result;
        }

        pub fn set_clipboard_result(&self, result: Result<(), String>) {
            self.state.lock().unwrap().clipboard_result = result;
        }

        pub fn set_restart_result(&self, result: Result<(), String>) {
            self.state.lock().unwrap().restart_result = result;
        }

        pub fn set_legacy_cleanup_result(&self, result: Result<bool, String>) {
            self.state.lock().unwrap().legacy_cleanup_result = result;
        }

        pub fn set_crash_probe_result(&self, logs: Vec<String>, events: Vec<EventRecord>) {
            self.state.lock().unwrap().crash_probe_result = (logs, events);
        }

        pub fn set_update_check_handler(
            &self,
            handler: impl Fn(bool) -> UpdateCheckOutcome + Send + Sync + 'static,
        ) {
            self.state.lock().unwrap().update_check_handler = Some(Box::new(handler));
        }

        pub fn set_restore_registry_handler(
            &self,
            handler: impl Fn(&str) -> Result<String, String> + Send + Sync + 'static,
        ) {
            self.state.lock().unwrap().restore_registry_handler = Some(Box::new(handler));
        }

        pub fn engine_builds(&self) -> usize {
            self.state.lock().unwrap().engine_builds
        }

        pub fn list_backups_calls(&self) -> usize {
            self.state.lock().unwrap().list_backups_calls
        }

        pub fn saved_scan_states(&self) -> usize {
            self.state.lock().unwrap().saved_scan_states
        }

        pub fn started_updates(&self) -> Vec<PathBuf> {
            self.state.lock().unwrap().started_updates.clone()
        }

        pub fn opened_folders(&self) -> Vec<PathBuf> {
            self.state.lock().unwrap().opened_folders.clone()
        }

        pub fn clear_opened_folders(&self) {
            self.state.lock().unwrap().opened_folders.clear();
        }

        pub fn copied_texts(&self) -> Vec<String> {
            self.state.lock().unwrap().copied_texts.clone()
        }

        pub fn restart_calls(&self) -> usize {
            self.state.lock().unwrap().restart_calls
        }

        pub fn removal_calls(&self) -> usize {
            self.state.lock().unwrap().removal_calls
        }

        pub fn update_check_calls(&self) -> Vec<bool> {
            self.state.lock().unwrap().update_check_calls.clone()
        }

        pub fn crash_probe_calls(&self) -> usize {
            self.state.lock().unwrap().crash_probe_calls
        }

        pub fn saved_window_geometries(&self) -> Vec<String> {
            self.state.lock().unwrap().saved_window_geometries.clone()
        }
    }

    impl DesktopHost for RecordingHost {
        fn build_engine(&self, config: &AppConfig, audit_logger: AuditLogger) -> DiagnosticEngine {
            self.state.lock().unwrap().engine_builds += 1;
            DiagnosticEngine::with_runner(config, Arc::new(InertCommandRunner))
                .with_restore_points(self.restore_point_service())
                .with_audit_log(audit_logger)
        }

        fn audit_logger(&self) -> AuditLogger {
            self.state.lock().unwrap().audit_logger.clone()
        }

        fn snapshot_store(&self) -> ScanSnapshotStore {
            self.state.lock().unwrap().snapshot_store.clone()
        }

        fn restore_point_service(&self) -> RestorePointService {
            RestorePointService::inert()
        }

        fn self_update_service(&self) -> SelfUpdateService {
            SelfUpdateService::inert()
        }

        fn persistence_enabled(&self) -> bool {
            self.persist.load(Ordering::Acquire)
        }

        fn disable_persistence(&self) {
            self.persist.store(false, Ordering::Release);
        }

        fn save_config(&self, config: &AppConfig) -> Result<(), String> {
            if !self.persistence_enabled() {
                return Ok(());
            }
            let mut st = self.state.lock().unwrap();
            st.saved_configs.push(config.clone());
            st.save_config_result.clone()
        }

        fn save_scan_state(&self, _state: &ScanState) -> Result<(), String> {
            if !self.persistence_enabled() {
                return Ok(());
            }
            self.state.lock().unwrap().saved_scan_states += 1;
            Ok(())
        }

        fn save_window_geometry(&self, json: &[u8]) -> Result<(), String> {
            if !self.persistence_enabled() {
                return Ok(());
            }
            self.state
                .lock()
                .unwrap()
                .saved_window_geometries
                .push(String::from_utf8_lossy(json).into_owned());
            Ok(())
        }

        fn open_release_page(&self, url: &str) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.opened_release_urls.push(url.to_string());
            st.open_release_result.clone()
        }

        fn open_issue_form(&self, url: &str) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.opened_issue_urls.push(url.to_string());
            st.open_issue_result.clone()
        }

        fn start_installed_update(&self, exe: &Path) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.started_updates.push(exe.to_path_buf());
            st.start_update_result.clone()
        }

        fn list_restore_points(&self) -> RestorePointsFuture {
            Box::pin(async { Vec::new() })
        }

        fn list_backups(&self) -> Vec<BackupRecord> {
            let mut st = self.state.lock().unwrap();
            st.list_backups_calls += 1;
            st.backups.clone()
        }

        fn restore_registry(&self, file_path: &str) -> Result<String, String> {
            let st = self.state.lock().unwrap();
            if let Some(handler) = st.restore_registry_handler.as_ref() {
                handler(file_path)
            } else {
                Ok("Nothing was imported.".to_string())
            }
        }

        fn reports_dir(&self) -> PathBuf {
            self.state.lock().unwrap().reports_dir.clone()
        }

        fn open_folder(&self, path: &Path) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.opened_folders.push(path.to_path_buf());
            st.open_folder_result.clone()
        }

        fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.copied_texts.push(text.to_string());
            st.clipboard_result.clone()
        }

        fn restart_system(&self) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.restart_calls += 1;
            st.restart_result.clone()
        }

        fn clean_up_legacy_registrations(&self) -> Result<bool, String> {
            self.state.lock().unwrap().legacy_cleanup_result.clone()
        }

        fn request_removal(&self) {
            self.state.lock().unwrap().removal_calls += 1;
        }

        fn send_usage_data(&self, _receiver: usage_data::Receiver, payload: String) {
            self.state.lock().unwrap().usage_reports.push(payload);
        }

        fn check_for_update(&self, include_prereleases: bool) -> UpdateCheckFuture {
            let outcome = {
                let mut st = self.state.lock().unwrap();
                st.update_check_calls.push(include_prereleases);
                match st.update_check_handler.as_ref() {
                    Some(handler) => handler(include_prereleases),
                    None => UpdateCheckOutcome::UpToDate,
                }
            };
            Box::pin(async move { outcome })
        }

        fn probe_crashes(&self) -> CrashProbeFuture {
            let result = {
                let mut st = self.state.lock().unwrap();
                st.crash_probe_calls += 1;
                st.crash_probe_result.clone()
            };
            Box::pin(async move { result })
        }
    }
}

#[cfg(test)]
pub(crate) use test_support::RecordingHost;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn explorer_command_uses_absolute_windows_explorer_path() {
        let dir = std::env::temp_dir().join("winmedic_explorer_cmd_test");
        let cmd = explorer_command(&dir).expect("resolve explorer.exe");
        let program = Path::new(cmd.get_program());
        assert!(program.is_absolute());
        assert_eq!(
            program
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase),
            Some("explorer.exe".to_string())
        );
        assert_eq!(
            program.parent(),
            Some(crate::utils::cmd::windows_root().as_path())
        );
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), vec![dir.as_os_str()]);
    }

    #[cfg(windows)]
    #[test]
    fn open_folder_real_rejects_ntfs_junction_without_spawning_explorer() {
        use std::os::windows::process::CommandExt;

        let root =
            std::env::temp_dir().join(format!("winmedic_host_folder_junc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (victim, link) = (root.join("victim"), root.join("logs_link"));
        std::fs::create_dir_all(&victim).unwrap();

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&victim)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

        let err = open_folder_real(&link)
            .expect_err("junction log folder must be rejected before spawning explorer");
        assert!(err.contains("link or junction"), "unexpected err: {err}");

        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn prepare_log_folder_rejects_user_owned_precreated_root_when_checked() {
        let root =
            std::env::temp_dir().join(format!("winmedic_host_folder_acl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let winmedic = root.join("WinMedic");
        std::fs::create_dir_all(&winmedic).unwrap();
        let logs = winmedic.join("logs");

        let err = prepare_log_folder_checked(&logs, true)
            .expect_err("user-owned pre-created WinMedic root must be rejected");
        assert!(err.contains("can change"), "unexpected err: {err}");
        assert!(!logs.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
