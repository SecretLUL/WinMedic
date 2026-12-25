//! Inert-by-default desktop host port; only `gui::run_native` creates `RealDesktopHost`.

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
use crate::utils::updater::{self, UpdateCheckOutcome};
use crate::utils::usage_data;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub type RestorePointsFuture = Pin<Box<dyn Future<Output = Vec<String>> + Send>>;
pub type UpdateCheckFuture = Pin<Box<dyn Future<Output = UpdateCheckOutcome> + Send>>;
pub type CrashProbeFuture = Pin<Box<dyn Future<Output = (Vec<String>, Vec<EventRecord>)> + Send>>;

/// Stateful OS port with inert defaults so tests and off-screen renders have zero side effects.
pub trait DesktopHost: Send + Sync {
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

struct InertCommandRunner;

#[async_trait::async_trait]
impl CommandRunner for InertCommandRunner {
    async fn run(&self, program: &str, _: &[&str], _: Duration) -> Result<CmdOutput, String> {
        Err(format!("inert desktop host refused to execute '{program}'"))
    }
    async fn run_streaming(
        &self,
        program: &str,
        _: &[&str],
        _: Option<Sender<String>>,
        _: Duration,
    ) -> Result<CmdOutput, String> {
        Err(format!("inert desktop host refused to execute '{program}'"))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct InertDesktopHost;

impl DesktopHost for InertDesktopHost {}

/// Live Windows desktop implementation. Construct only in `gui::run_native`.
pub struct RealDesktopHost {
    persist: AtomicBool,
}

impl RealDesktopHost {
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
            updater::check_for_update_outcome(
                &SystemCommandRunner::new(),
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
            let logs = log_dir.map_or_else(Vec::new, |dir| {
                crash_log::crash_logs(&dir)
                    .iter()
                    .filter_map(|p| super::crash_offer::read_bounded_crash_log(p))
                    .collect()
            });
            let query = crash_report::own_crashes_query();
            let args: Vec<&str> = query.iter().map(String::as_str).collect();
            let events = read_events(
                SystemCommandRunner::new()
                    .run("wevtutil.exe", &args, Duration::from_secs(20))
                    .await,
            )
            .unwrap_or_default();
            (logs, events)
        })
    }
}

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
        let (_pinned, canonical) = prepare_log_folder_checked(path, false)?;
        explorer_command(&canonical)?
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open the folder: {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("Opening folders is only supported on Windows.".to_string())
    }
}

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
        cmd.creation_flags(0x0800_0000);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Could not initiate restart: {e}"))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => Err(format!("shutdown.exe exited with code {code}")),
        None => Err("shutdown.exe ended without an exit code".to_string()),
    }
}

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

        // SAFETY: `hmem` holds `wide` (incl. NUL), is locked for copy, unlocked before
        // `SetClipboardData`, and freed only on failure (Windows owns it on success).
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
            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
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
        saved_scan_states: usize,
        saved_window_geometries: Vec<String>,
        opened_release_urls: Vec<String>,
        opened_folders: Vec<PathBuf>,
        copied_texts: Vec<String>,
        restart_calls: usize,
        removal_calls: usize,
        update_check_calls: Vec<bool>,
        crash_probe_calls: usize,
        audit_logger: AuditLogger,
        snapshot_store: ScanSnapshotStore,
        reports_dir: PathBuf,
        open_issue_result: Result<(), String>,
        clipboard_result: Result<(), String>,
        restart_result: Result<(), String>,
        legacy_cleanup_result: Result<bool, String>,
        crash_probe_result: (Vec<String>, Vec<EventRecord>),
        update_check_handler: Option<UpdateCheckHandler>,
        restore_registry_handler: Option<RestoreRegistryHandler>,
    }

    impl Default for RecordedState {
        fn default() -> Self {
            Self {
                engine_builds: 0,
                list_backups_calls: 0,
                saved_scan_states: 0,
                saved_window_geometries: Vec::new(),
                opened_release_urls: Vec::new(),
                opened_folders: Vec::new(),
                copied_texts: Vec::new(),
                restart_calls: 0,
                removal_calls: 0,
                update_check_calls: Vec::new(),
                crash_probe_calls: 0,
                audit_logger: AuditLogger::inert(),
                snapshot_store: ScanSnapshotStore::inert(),
                reports_dir: std::env::temp_dir(),
                open_issue_result: Ok(()),
                clipboard_result: Ok(()),
                restart_result: Ok(()),
                legacy_cleanup_result: Ok(false),
                crash_probe_result: (Vec::new(), Vec::new()),
                update_check_handler: None,
                restore_registry_handler: None,
            }
        }
    }

    pub struct RecordingHost {
        persist: AtomicBool,
        state: Mutex<RecordedState>,
    }

    macro_rules! rec_get {
        ($($name:ident -> $ret:ty : $expr:expr),+ $(,)?) => {
            $(pub fn $name(&self) -> $ret { let s = self.state.lock().unwrap(); $expr(&s) })+
        };
    }

    macro_rules! rec_set {
        ($($name:ident($($arg:ident: $ty:ty),+) => $body:expr),+ $(,)?) => {
            $(pub fn $name(&self, $($arg: $ty),+) { let mut s = self.state.lock().unwrap(); $body(&mut s, $($arg),+); })+
        };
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
        pub fn clear_opened_folders(&self) {
            self.state.lock().unwrap().opened_folders.clear();
        }
        pub fn set_update_check_handler(
            &self,
            h: impl Fn(bool) -> UpdateCheckOutcome + Send + Sync + 'static,
        ) {
            self.state.lock().unwrap().update_check_handler = Some(Box::new(h));
        }
        pub fn set_restore_registry_handler(
            &self,
            h: impl Fn(&str) -> Result<String, String> + Send + Sync + 'static,
        ) {
            self.state.lock().unwrap().restore_registry_handler = Some(Box::new(h));
        }
        rec_set! {
            set_audit_logger(v: AuditLogger) => |s: &mut RecordedState, v| s.audit_logger = v,
            set_snapshot_store(v: ScanSnapshotStore) => |s: &mut RecordedState, v| s.snapshot_store = v,
            set_reports_dir(v: PathBuf) => |s: &mut RecordedState, v| s.reports_dir = v,
            set_issue_form_result(v: Result<(), String>) => |s: &mut RecordedState, v| s.open_issue_result = v,
            set_clipboard_result(v: Result<(), String>) => |s: &mut RecordedState, v| s.clipboard_result = v,
            set_restart_result(v: Result<(), String>) => |s: &mut RecordedState, v| s.restart_result = v,
            set_legacy_cleanup_result(v: Result<bool, String>) => |s: &mut RecordedState, v| s.legacy_cleanup_result = v,
            set_crash_probe_result(logs: Vec<String>, ev: Vec<EventRecord>) => |s: &mut RecordedState, l, e| s.crash_probe_result = (l, e),
        }
        rec_get! {
            engine_builds -> usize : |s: &RecordedState| s.engine_builds,
            list_backups_calls -> usize : |s: &RecordedState| s.list_backups_calls,
            saved_scan_states -> usize : |s: &RecordedState| s.saved_scan_states,
            opened_release_urls -> Vec<String> : |s: &RecordedState| s.opened_release_urls.clone(),
            opened_folders -> Vec<PathBuf> : |s: &RecordedState| s.opened_folders.clone(),
            copied_texts -> Vec<String> : |s: &RecordedState| s.copied_texts.clone(),
            restart_calls -> usize : |s: &RecordedState| s.restart_calls,
            removal_calls -> usize : |s: &RecordedState| s.removal_calls,
            update_check_calls -> Vec<bool> : |s: &RecordedState| s.update_check_calls.clone(),
            crash_probe_calls -> usize : |s: &RecordedState| s.crash_probe_calls,
            saved_window_geometries -> Vec<String> : |s: &RecordedState| s.saved_window_geometries.clone(),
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
        fn persistence_enabled(&self) -> bool {
            self.persist.load(Ordering::Acquire)
        }
        fn disable_persistence(&self) {
            self.persist.store(false, Ordering::Release);
        }
        fn save_scan_state(&self, _: &ScanState) -> Result<(), String> {
            if self.persistence_enabled() {
                self.state.lock().unwrap().saved_scan_states += 1;
            }
            Ok(())
        }
        fn save_window_geometry(&self, json: &[u8]) -> Result<(), String> {
            if self.persistence_enabled() {
                self.state
                    .lock()
                    .unwrap()
                    .saved_window_geometries
                    .push(String::from_utf8_lossy(json).into_owned());
            }
            Ok(())
        }
        fn open_release_page(&self, url: &str) -> Result<(), String> {
            self.state
                .lock()
                .unwrap()
                .opened_release_urls
                .push(url.to_string());
            Ok(())
        }
        fn open_issue_form(&self, _: &str) -> Result<(), String> {
            self.state.lock().unwrap().open_issue_result.clone()
        }
        fn list_backups(&self) -> Vec<BackupRecord> {
            self.state.lock().unwrap().list_backups_calls += 1;
            Vec::new()
        }
        fn restore_registry(&self, file_path: &str) -> Result<String, String> {
            self.state
                .lock()
                .unwrap()
                .restore_registry_handler
                .as_ref()
                .map_or_else(|| Ok("Nothing was imported.".to_string()), |h| h(file_path))
        }
        fn reports_dir(&self) -> PathBuf {
            self.state.lock().unwrap().reports_dir.clone()
        }
        fn open_folder(&self, path: &Path) -> Result<(), String> {
            self.state
                .lock()
                .unwrap()
                .opened_folders
                .push(path.to_path_buf());
            Ok(())
        }
        fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.copied_texts.push(text.to_string());
            s.clipboard_result.clone()
        }
        fn restart_system(&self) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.restart_calls += 1;
            s.restart_result.clone()
        }
        fn clean_up_legacy_registrations(&self) -> Result<bool, String> {
            self.state.lock().unwrap().legacy_cleanup_result.clone()
        }
        fn request_removal(&self) {
            self.state.lock().unwrap().removal_calls += 1;
        }
        fn check_for_update(&self, include_prereleases: bool) -> UpdateCheckFuture {
            let outcome = {
                let mut s = self.state.lock().unwrap();
                s.update_check_calls.push(include_prereleases);
                s.update_check_handler
                    .as_ref()
                    .map_or(UpdateCheckOutcome::UpToDate, |h| h(include_prereleases))
            };
            Box::pin(async move { outcome })
        }
        fn probe_crashes(&self) -> CrashProbeFuture {
            let res = {
                let mut s = self.state.lock().unwrap();
                s.crash_probe_calls += 1;
                s.crash_probe_result.clone()
            };
            Box::pin(async move { res })
        }
    }
}

#[cfg(test)]
pub(crate) use test_support::RecordingHost;

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;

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

    #[test]
    fn open_folder_real_rejects_ntfs_junction_without_spawning_explorer() {
        let root = TempDir::new("host_folder_junc");
        let victim = root.create_dir("victim");
        let link = root.join("logs_link");
        crate::app::test_helpers::make_junction(&link, &victim);
        assert!(open_folder_real(&link).is_err());
        std::fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn prepare_log_folder_rejects_user_owned_precreated_root_when_checked() {
        let root = TempDir::new("host_folder_acl");
        let logs = root.create_dir("WinMedic").join("logs");
        assert!(prepare_log_folder_checked(&logs, true).is_err());
        assert!(!logs.exists());
    }
}
