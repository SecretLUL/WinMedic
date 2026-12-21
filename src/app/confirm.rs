//! The confirmation modal and the parked update notice.
//!
//! Anything that touches the system without the user having just pressed the
//! key for it goes through a [`ConfirmRequest`] first.

use super::state::App;
use super::{BackgroundEvent, DropGuard};
use crate::config::AppConfig;
use crate::safety::reg_backup::{BackupRecord, RegBackupManager};
use crate::safety::restore_point::RestorePointService;
use crate::utils::cmd::SystemCommandRunner;
use crate::utils::self_remove;
use crate::utils::self_update::{
    self, InstallPlan, InstallProgress, SelfUpdateService, UpdateFailure,
};
use crate::utils::updater::{self, UpdateCheckOutcome, UpdateDownload};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// Boxed future returned by [`SystemActions::list_restore_points`].
pub type RestorePointsFuture = Pin<Box<dyn Future<Output = Vec<String>> + Send>>;

/// Boxed future returned by [`SystemActions::check_for_update`].
pub type UpdateCheckFuture = Pin<Box<dyn Future<Output = UpdateCheckOutcome> + Send>>;

/// Budget for each transfer an in-place update makes.
///
/// Generous compared to the five seconds the *check* gets: this one is moving a
/// several-megabyte binary over whatever connection the user has, and a timeout
/// here throws the download away.
const UPDATE_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// Everything this app is allowed to do to the machine it is running on.
///
/// This is the app's OS seam, in the spirit of the `CommandRunner` and
/// `CleanerPaths` seams the modules already use: it exists so that accepting a
/// dialog or starting a repair run can be exercised without the machine running
/// the code opening a browser window or collecting restore points.
///
/// [`Default`] is deliberately the *inert* set, so an [`App`] built anywhere —
/// a test, a future tool, a benchmark — cannot reach the desktop by accident.
/// The real actions are installed once, explicitly, by the desktop front end
/// via [`App::enable_real_system_actions`].
#[derive(Debug, Clone, Copy)]
pub struct SystemActions {
    /// Hand a release URL to the OS so it opens in the default browser.
    pub open_release_page: fn(&str) -> Result<(), String>,
    /// Open WinMedic's bug report form, filled in for a crash, in the default
    /// browser.
    pub open_issue_form: fn(&str) -> Result<(), String>,
    /// Download a release, verify it and replace this executable with it.
    /// Inert by default, for the same reason as the rest of this struct: a
    /// test that accepts the update dialog must not start downloading
    /// executables onto the machine running the suite.
    pub self_update: SelfUpdateService,
    /// Start the executable an update just installed, so the new version is
    /// running without the user starting it again.
    pub start_installed_update: fn(&std::path::Path) -> Result<(), String>,
    /// Where a repair run's restore point comes from. Read when the engine is
    /// built, so changing it means rebuilding the engine — which is why
    /// [`App::enable_real_system_actions`] exists instead of a plain
    /// assignment.
    pub restore_point: RestorePointService,
    /// List Windows System Restore points asynchronously (PowerShell
    /// `Get-ComputerRestorePoint` in production; inert empty list in tests).
    pub list_restore_points: fn() -> RestorePointsFuture,
    /// List recorded registry backups from disk/registry (inert empty list in tests).
    pub list_backups: fn() -> Vec<BackupRecord>,
    /// Import a registry backup (`reg import`), from a blocking thread.
    pub restore_registry: fn(&str) -> Result<String, String>,
    /// Where the window's "Export report" writes. The inert one is the temp
    /// folder, so a test that exports leaves the real reports folder alone.
    pub reports_dir: fn() -> std::path::PathBuf,
    /// Reboot the machine to finalize repairs that require a system restart.
    pub restart_system: fn() -> Result<(), String>,
    /// Whether the latest scan may be written back to `%ProgramData%\WinMedic`.
    ///
    /// Off by default for the same reason as everything above it: `cargo test`
    /// builds dozens of `App`s and ticks their checkboxes, and none of that may
    /// overwrite the scan the developer's own WinMedic left behind.
    pub persist_scan_state: bool,
    /// Whether settings may be written back to `%ProgramData%\WinMedic`.
    ///
    /// Off by default for the same reason: a test that changes a setting must
    /// not rewrite the developer's own configuration — least of all the helper
    /// switch the real app acts on.
    pub persist_config: bool,
    /// Synchronize the WinMedicHelper scheduled background task.
    pub sync_helper_task: fn(bool, u32) -> Result<(), String>,
    /// Repair the task when its setting is on, and remove the Run entry of
    /// the "Start with Windows" setting older versions had.
    pub reconcile_background: fn(&AppConfig, &std::path::Path) -> Result<(), String>,
    /// Note that WinMedic is to be removed from this PC. The window then
    /// closes, and `main` does the removing once it has
    /// ([`crate::utils::self_remove`]). Inert by default: a test that
    /// confirms the dialog must not have the test run delete the settings,
    /// logs and registry backups of the developer's own WinMedic.
    pub request_removal: fn(),
    /// Send a usage report the user agreed to, and write it into the log
    /// folder ([`crate::utils::usage_data::send_in_background`]). Inert by
    /// default: no test and no off-screen render sends anything anywhere.
    pub send_usage_data: fn(crate::utils::usage_data::Receiver, String),
    /// Write UTF-8 text to the OS clipboard. Inert by default so tests never
    /// touch the maintainer's desktop clipboard; wired to Win32
    /// `CF_UNICODETEXT` only in [`SystemActions::real`].
    pub copy_to_clipboard_fn: fn(&str) -> Result<(), String>,
    /// Query GitHub for a newer WinMedic release (`include_prereleases`).
    /// Inert by default (returns [`UpdateCheckOutcome::UpToDate`]) so tests
    /// never hit `api.github.com`.
    pub check_for_update: fn(bool) -> UpdateCheckFuture,
}

fn real_check_for_update(include_prereleases: bool) -> UpdateCheckFuture {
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

fn inert_check_for_update(_include_prereleases: bool) -> UpdateCheckFuture {
    Box::pin(async { UpdateCheckOutcome::UpToDate })
}

fn real_restore_registry(file_path: &str) -> Result<String, String> {
    tokio::runtime::Handle::current().block_on(RegBackupManager::new().restore_key(file_path))
}

fn real_list_backups() -> Vec<BackupRecord> {
    RegBackupManager::new().list_backups()
}

fn real_list_restore_points() -> RestorePointsFuture {
    Box::pin(crate::safety::restore_point::list_restore_points())
}

fn inert_list_restore_points() -> RestorePointsFuture {
    Box::pin(async { Vec::new() })
}

fn real_reports_dir() -> std::path::PathBuf {
    crate::utils::known_folders::app_reports_dir()
}

/// shutdown.exe returns as soon as Windows has accepted the restart or refused
/// it, so it is waited for: a refusal keeps the window open and says so.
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
/// [`SystemActions::real`] and `gui::modals::SystemClipboard`.
pub(crate) fn write_win32_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

        // CF_UNICODETEXT = 13
        const CF_UNICODETEXT: u32 = 13;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();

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

impl SystemActions {
    /// Copy UTF-8 text to the clipboard through this seam.
    pub fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
        (self.copy_to_clipboard_fn)(text)
    }

    /// The real thing: opens a browser window, runs `Checkpoint-Computer`,
    /// reboots the system, writes to the OS clipboard.
    pub fn real() -> Self {
        Self {
            open_release_page: updater::launch_browser,
            open_issue_form: crate::utils::crash_report::launch_issue_form,
            self_update: SelfUpdateService::real(),
            start_installed_update: self_update::start_installed,
            restore_point: RestorePointService::real(),
            list_restore_points: real_list_restore_points,
            list_backups: real_list_backups,
            restore_registry: real_restore_registry,
            reports_dir: real_reports_dir,
            restart_system: real_restart_system,
            persist_scan_state: true,
            persist_config: true,
            sync_helper_task: crate::utils::background_task::sync_helper_task,
            reconcile_background: crate::utils::background_task::reconcile,
            request_removal: crate::utils::self_remove::request,
            send_usage_data: crate::utils::usage_data::send_in_background,
            copy_to_clipboard_fn: write_win32_clipboard,
            check_for_update: real_check_for_update,
        }
    }

    /// Accepts every request and does nothing. The default.
    pub fn inert() -> Self {
        Self {
            open_release_page: |_| Ok(()),
            open_issue_form: |_| Ok(()),
            self_update: SelfUpdateService::inert(),
            start_installed_update: |_| Ok(()),
            restore_point: RestorePointService::inert(),
            list_restore_points: inert_list_restore_points,
            list_backups: Vec::new,
            restore_registry: |_| Ok("Nothing was imported.".to_string()),
            reports_dir: std::env::temp_dir,
            restart_system: || Ok(()),
            persist_scan_state: false,
            persist_config: false,
            sync_helper_task: |_, _| Ok(()),
            reconcile_background: |_, _| Ok(()),
            request_removal: || {},
            send_usage_data: |_, _| {},
            copy_to_clipboard_fn: |_| Ok(()),
            check_for_update: inert_check_for_update,
        }
    }
}

impl Default for SystemActions {
    fn default() -> Self {
        Self::inert()
    }
}

/// An action that needs an explicit yes before it touches the system.
#[derive(Debug, Clone)]
pub enum ConfirmRequest {
    Rollback {
        description: String,
        key_path: String,
        file_path: String,
    },
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        release_url: String,
        /// The checksum-backed download for this release, when it has one.
        ///
        /// Its presence is what decides whether the dialog offers to install
        /// the update or only to open the release page: a release WinMedic
        /// cannot verify is never installed in place.
        download: Option<UpdateDownload>,
    },
    RestartRequired {
        issues: Vec<String>,
    },
    /// Take WinMedic off this PC: the program, its scheduled task, and the
    /// settings, logs, reports and registry backups it keeps.
    Remove,
    /// Windows created no restore point, so the repair run stopped before
    /// its first repair. Going on without one is the user's call.
    RepairWithoutRestorePoint {
        reason: String,
    },
}

impl ConfirmRequest {
    pub fn title(&self) -> &'static str {
        match self {
            ConfirmRequest::Rollback { .. } => "RESTORE REGISTRY BACKUP?",
            ConfirmRequest::UpdateAvailable { .. } => "NEW WINMEDIC UPDATE AVAILABLE",
            ConfirmRequest::RestartRequired { .. } => "SYSTEM RESTART REQUIRED",
            ConfirmRequest::Remove => "REMOVE WINMEDIC FROM THIS PC?",
            ConfirmRequest::RepairWithoutRestorePoint { .. } => "REPAIR WITHOUT A RESTORE POINT?",
        }
    }

    pub fn confirm_label(&self) -> &'static str {
        match self {
            ConfirmRequest::Rollback { .. } => "Restore",
            ConfirmRequest::UpdateAvailable {
                download: Some(_), ..
            } => "Download and restart",
            ConfirmRequest::UpdateAvailable { download: None, .. } => {
                "Open the release page in a browser"
            }
            ConfirmRequest::RestartRequired { .. } => "Restart now",
            ConfirmRequest::Remove => "Remove",
            ConfirmRequest::RepairWithoutRestorePoint { .. } => "Repair without one",
        }
    }

    pub fn dismiss_label(&self) -> &'static str {
        match self {
            ConfirmRequest::Rollback { .. } => "Cancel",
            ConfirmRequest::UpdateAvailable { .. } => "Remind me later",
            ConfirmRequest::RestartRequired { .. } => "Later",
            ConfirmRequest::Remove => "Cancel",
            ConfirmRequest::RepairWithoutRestorePoint { .. } => "Cancel",
        }
    }

    pub fn body(&self) -> Vec<String> {
        match self {
            ConfirmRequest::Rollback {
                description,
                key_path,
                file_path,
            } => vec![
                "The following registry backup will be restored with 'reg import'.".to_string(),
                "Existing values under this key will be overwritten.".to_string(),
                String::new(),
                format!("Backup: {}", description),
                format!("Key:    {}", key_path),
                format!("File:   {}", file_path),
            ],
            ConfirmRequest::UpdateAvailable {
                current_version,
                latest_version,
                release_url,
                download,
            } => {
                let mut body = vec![
                    "A new version of WinMedic is available on GitHub.".to_string(),
                    String::new(),
                    format!(
                        "Installed version: v{}",
                        current_version.trim_start_matches(['v', 'V'])
                    ),
                    format!(
                        "Latest version:    v{}",
                        latest_version.trim_start_matches(['v', 'V'])
                    ),
                    String::new(),
                ];

                match download {
                    // Everything the install will do, before it does any of it.
                    // Replacing the executable a user runs as Administrator is
                    // not something to describe as "updating" and leave at that.
                    Some(download) => body.extend([
                        format!("WinMedic will download {}", download.binary_name),
                        "from the release, check it against the SHA256 checksum published"
                            .to_string(),
                        "with it, and only then replace this executable.".to_string(),
                        String::new(),
                        "If the checksum does not match, nothing is replaced and the".to_string(),
                        "release page opens in your browser instead.".to_string(),
                    ]),
                    // No checksum, no in-place install: there would be nothing
                    // to hold the downloaded bytes to.
                    None => body.extend([
                        "This release publishes no checksum, so WinMedic will not".to_string(),
                        "install it in place - the download is not verifiable.".to_string(),
                        String::new(),
                        format!("URL: {}", release_url),
                        String::new(),
                        "Open the GitHub release page in your default browser?".to_string(),
                    ]),
                }

                body
            }
            // Not "repairs": Windows' own pending restart can be all there is.
            ConfirmRequest::RestartRequired { issues } => {
                let mut body = vec!["Restarting Windows finishes:".to_string(), String::new()];
                for issue_title in issues {
                    body.push(format!("  • {}", issue_title));
                }
                body.push(String::new());
                body.push("Restart Windows now?".to_string());
                body
            }
            // Named with their places, so "everything" is not taken on
            // trust: the registry backups are what a rollback needs.
            ConfirmRequest::Remove => {
                Self::remove_body_for_exe(std::env::current_exe().ok().as_deref())
            }
            ConfirmRequest::RepairWithoutRestorePoint { reason } => vec![
                "Windows did not create a restore point, so nothing was repaired yet:".to_string(),
                String::new(),
                reason.clone(),
                String::new(),
                "Without one, System Restore cannot take the PC back to how it".to_string(),
                "was before these repairs.".to_string(),
                String::new(),
                "Repair anyway?".to_string(),
            ],
        }
    }

    /// Build the [`ConfirmRequest::Remove`] body for an explicit executable path,
    /// canonicalizing links (such as WinGet's `Links\winmedic.exe` symlink) so
    /// package-manager detection matches [`self_remove::Removal::of`].
    pub(crate) fn remove_body_for_exe(exe: Option<&std::path::Path>) -> Vec<String> {
        let shown = |path: Option<std::path::PathBuf>| {
            path.map(|path| path.display().to_string())
                .unwrap_or_default()
        };
        let resolved = exe.map(|path| {
            std::fs::canonicalize(path)
                .map(|canon| crate::utils::acl::plain(&canon))
                .unwrap_or_else(|_| path.to_path_buf())
        });
        let from_winget = resolved
            .as_deref()
            .and_then(self_remove::winget_product_code)
            .is_some();
        let from_chocolatey = resolved
            .as_deref()
            .and_then(self_remove::chocolatey_exe)
            .is_some();
        let config_dir = AppConfig::config_path()
            .parent()
            .map(std::path::Path::to_path_buf);
        let backup_root = crate::safety::reg_backup::default_backup_dir()
            .parent()
            .map(std::path::Path::to_path_buf);
        let mut body = vec![
            "WinMedic closes and deletes itself, with everything it keeps on this PC:".to_string(),
            String::new(),
            format!("  • the program: {}", shown(resolved)),
            "  • the background scan task".to_string(),
        ];
        if config_dir == backup_root {
            body.push(format!(
                "  • settings, logs, reports and registry backups: {}",
                shown(config_dir)
            ));
        } else {
            body.push(format!(
                "  • settings, logs and reports: {}",
                shown(config_dir)
            ));
            body.push(format!("  • registry backups: {}", shown(backup_root)));
        }
        if from_winget {
            body.push("  • WinGet's entry for WinMedic".to_string());
        }
        if from_chocolatey {
            body.push("  • Chocolatey's entry for WinMedic".to_string());
        }
        body.extend([
            String::new(),
            "Without the backups, earlier repairs can no longer be undone from WinMedic."
                .to_string(),
            "Windows' own restore points stay.".to_string(),
        ]);
        body
    }
}

impl App {
    /// Dialog body for the currently open confirmation modal, reusing the
    /// precomputed [`ConfirmRequest::Remove`] body so Win32/FS calls are not
    /// repeated on every GUI frame.
    pub fn confirm_body(&mut self) -> Option<Vec<String>> {
        let request = self.pending_confirm.as_ref()?;
        if matches!(request, ConfirmRequest::Remove) {
            return Some(
                self.overlays
                    .cached_remove_body
                    .get_or_insert_with(|| ConfirmRequest::Remove.body())
                    .clone(),
            );
        }
        Some(request.body())
    }

    fn promote_deferred_confirm(&mut self) {
        if self.pending_confirm.is_none()
            && !self.should_quit
            && !self.is_busy()
            && let Some(next) = self.overlays.deferred_confirm.take()
        {
            self.pending_confirm = Some(next);
        }
    }

    pub fn dismiss_confirm(&mut self) {
        self.overlays.cached_remove_body = None;
        if let Some(request) = self.pending_confirm.take() {
            match request {
                ConfirmRequest::Rollback { .. } => {
                    self.status_message = Some("Cancelled - nothing was changed.".to_string());
                }
                ConfirmRequest::UpdateAvailable { .. } => {
                    // "Remind me later" - the notice stays parked in
                    // `available_update` so [U] can bring it back.
                    self.status_message =
                        Some("Update notice dismissed - [U] reopens it.".to_string());
                }
                ConfirmRequest::RestartRequired { .. } => {
                    self.status_message = Some("Restart postponed.".to_string());
                }
                ConfirmRequest::Remove => {
                    self.status_message = Some("Cancelled - nothing was changed.".to_string());
                }
                ConfirmRequest::RepairWithoutRestorePoint { .. } => {
                    self.status_message = Some(
                        "Nothing was repaired. Windows creates restore points only while System Protection is on for the system drive."
                            .to_string(),
                    );
                }
            }
            self.promote_deferred_confirm();
        }
    }

    /// Ask before taking WinMedic off this PC.
    ///
    /// Not while it works: the removal closes the window, and a repair cut
    /// short there is left half done, a download half written.
    pub fn request_remove(&mut self) {
        if self.is_busy() || self.is_updating {
            self.status_message =
                Some("WinMedic is still working. Remove it once that has finished.".to_string());
            return;
        }
        self.overlays.cached_remove_body = Some(ConfirmRequest::Remove.body());
        self.pending_confirm = Some(ConfirmRequest::Remove);
    }

    /// Close the window and have `main` remove WinMedic once it has closed
    /// ([`self_remove`]).
    ///
    /// The window cannot do it itself: on its way out the desktop front end
    /// persists `window_geometry.json` into `%ProgramData%\WinMedic`, the very
    /// folder that has to go.
    fn remove_from_this_pc(&mut self) {
        // Nothing of this window is written back into folders that are
        // about to be deleted, and no update is started on the way out.
        self.system_actions.persist_config = false;
        self.system_actions.persist_scan_state = false;
        self.scan.snapshot_store = crate::engine::scan_diff::ScanSnapshotStore::inert();
        self.update.restart_into = None;

        (self.system_actions.request_removal)();
        self.status_message = Some("Removing WinMedic from this PC...".to_string());
        self.should_quit = true;
    }

    /// Open the parked update notice as a confirmation dialog.
    ///
    /// This is the only path that raises the update modal, so it can never
    /// intercept a keystroke the user meant for something else.
    pub fn show_update_notice(&mut self) {
        // Reopening the dialog mid-install would offer to start a second
        // download onto the same staging file.
        if self.pending_confirm.is_some() || self.is_updating {
            return;
        }
        let Some(info) = self.available_update.clone() else {
            return;
        };
        self.pending_confirm = Some(ConfirmRequest::UpdateAvailable {
            current_version: info.current_version,
            latest_version: info.latest_version,
            release_url: info.release_url,
            download: info.download,
        });
    }

    /// Open the release page because the in-place update did not happen, and
    /// say why.
    ///
    /// Every failure path lands here: a download that never arrived, a checksum
    /// that did not match, a binary that could not be replaced. The user is left
    /// with a working WinMedic and the manual route, plus the reason the
    /// automatic one was abandoned.
    pub(super) fn fall_back_to_browser(&mut self, release_url: &str, reason: &str) {
        self.status_message = Some(match (self.system_actions.open_release_page)(release_url) {
            Ok(()) => format!(
                "Update not installed ({}). The release page is open in your browser.",
                reason
            ),
            Err(e) => format!(
                "Update not installed ({}), and the browser could not be opened either: {}",
                reason, e
            ),
        });
        // The user has acted on it; stop offering it under [U].
        self.available_update = None;
    }

    /// Download, verify and install the release the user just accepted.
    ///
    /// Returns immediately: the work runs on the Tokio runtime and reports back
    /// through [`BackgroundEvent::UpdateInstallStep`] and
    /// [`BackgroundEvent::UpdateInstallFinished`], so the window keeps drawing
    /// while a multi-megabyte download is in flight.
    fn start_update_install(
        &mut self,
        version: String,
        release_url: String,
        download: UpdateDownload,
    ) {
        let plan = match InstallPlan::for_current_exe(download, &version, UPDATE_TRANSFER_TIMEOUT) {
            Ok(plan) => plan,
            Err(err) => return self.fall_back_to_browser(&release_url, &err.reason()),
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return self.fall_back_to_browser(&release_url, "there is no runtime to download on");
        };

        self.is_updating = true;
        self.update.step = None;
        self.update.download = None;
        self.status_message = Some(format!(
            "Downloading WinMedic v{}...",
            version.trim_start_matches(['v', 'V'])
        ));

        // Progress travels on its own channel so the updater never has to
        // know what a `BackgroundEvent` is; this task is the adapter between
        // the two.
        let (step_tx, mut step_rx) = tokio::sync::mpsc::unbounded_channel::<InstallProgress>();
        let step_bg = self.bg_tx.clone();
        handle.spawn(async move {
            while let Some(progress) = step_rx.recv().await {
                let event = match progress {
                    InstallProgress::Step(step) => BackgroundEvent::UpdateInstallStep(step),
                    InstallProgress::Downloaded { received, total } => {
                        BackgroundEvent::UpdateDownloaded { received, total }
                    }
                };
                if step_bg.send(event).is_err() {
                    break;
                }
            }
        });

        let service = self.system_actions.self_update;
        let tx = self.bg_tx.clone();
        handle.spawn(async move {
            let guard_tx = tx.clone();
            let guard_version = version.clone();
            let guard_url = release_url.clone();
            let guard = DropGuard::new(move || {
                let _ = guard_tx.send(BackgroundEvent::UpdateInstallFinished {
                    version: guard_version,
                    release_url: guard_url,
                    result: Err(UpdateFailure::Install(
                        "update task stopped unexpectedly".to_string(),
                    )),
                });
            });
            let result = service.install(plan, Some(step_tx)).await;
            let _ = tx.send(BackgroundEvent::UpdateInstallFinished {
                version,
                release_url,
                result,
            });
            guard.disarm();
        });
    }

    /// Start the installed update and close this window, once nothing is
    /// running that closing it would cut short.
    ///
    /// The download can finish in the middle of a scan, a repair run or a
    /// registry restore, and ending the process there would leave a repair half
    /// done. So the restart waits for it; this runs every frame.
    pub(super) fn restart_into_update_when_idle(&mut self) {
        if self.should_quit || self.quit_when_repairs_end {
            self.update.restart_into = None;
            return;
        }
        if self.is_busy() || self.dialog_open() || self.overlays.deferred_confirm.is_some() {
            return;
        }
        let Some(exe) = self.update.restart_into.take() else {
            return;
        };
        match (self.system_actions.start_installed_update)(&exe) {
            Ok(()) => self.should_quit = true,
            Err(e) => {
                self.status_message = Some(format!(
                    "The update is installed, but it could not be started ({e}). Restart WinMedic to run it."
                ));
            }
        }
    }

    /// Execute whatever action the confirmation dialog was asking about.
    pub fn confirm_pending_action(&mut self) {
        self.overlays.cached_remove_body = None;
        let Some(request) = self.pending_confirm.take() else {
            return;
        };

        match request {
            ConfirmRequest::Rollback {
                description,
                file_path,
                ..
            } => {
                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                    self.status_message =
                        Some("Rollback failed: no async runtime available.".to_string());
                    self.promote_deferred_confirm();
                    return;
                };
                self.safety.is_restoring = true;
                self.status_message = Some(format!("Restoring '{}'...", description));

                let tx = self.bg_tx.clone();
                let restore = self.system_actions.restore_registry;
                handle.spawn_blocking(move || {
                    let guard_tx = tx.clone();
                    let guard = DropGuard::new(move || {
                        let _ = guard_tx.send(BackgroundEvent::RollbackFinished {
                            success: false,
                            message: "Rollback failed unexpectedly.".to_string(),
                        });
                    });
                    let (success, message) = match restore(&file_path) {
                        Ok(msg) => (true, msg),
                        Err(err) => (false, format!("Rollback failed: {}", err)),
                    };
                    let _ = tx.send(BackgroundEvent::RollbackFinished { success, message });
                    guard.disarm();
                });
            }
            ConfirmRequest::UpdateAvailable {
                latest_version,
                release_url,
                download,
                ..
            } => {
                match download {
                    Some(download) => {
                        self.start_update_install(latest_version, release_url, download)
                    }
                    None => {
                        // Without a checksum the browser *is* what the button
                        // offered, so this is not a fallback from a failure.
                        if let Err(e) = (self.system_actions.open_release_page)(&release_url) {
                            self.status_message =
                                Some(format!("Could not launch a browser: {}", e));
                        } else {
                            self.status_message =
                                Some("Opened the GitHub release page in your browser.".to_string());
                        }
                        // The user has acted on it; stop offering it under [U].
                        self.available_update = None;
                    }
                }
                self.promote_deferred_confirm();
            }
            ConfirmRequest::RestartRequired { .. } => {
                self.overlays.deferred_confirm = None;
                if let Err(e) = (self.system_actions.restart_system)() {
                    self.status_message = Some(format!("System restart failed: {}", e));
                } else {
                    self.should_quit = true;
                }
            }
            ConfirmRequest::Remove => {
                self.overlays.deferred_confirm = None;
                self.remove_from_this_pc();
            }
            ConfirmRequest::RepairWithoutRestorePoint { .. } => {
                self.start_repairs_without_restore_point()
            }
        }
    }
}

#[cfg(test)]
#[path = "confirm_tests.rs"]
mod tests;
