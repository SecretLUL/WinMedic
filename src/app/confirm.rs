//! The confirmation modal and the parked update notice.
//!
//! Anything that touches the system without the user having just pressed the
//! key for it goes through a [`ConfirmRequest`] first.

use super::state::{App, ConfirmModal};
use super::{BackgroundEvent, DropGuard};
use crate::config::AppConfig;
use crate::safety::reg_backup::BackupKind;
use crate::utils::self_remove;
use crate::utils::self_update::{InstallPlan, InstallProgress, UpdateFailure};
use crate::utils::updater::UpdateDownload;
use std::sync::Arc;

/// Budget for each transfer an in-place update makes.
///
/// Generous compared to the five seconds the *check* gets: this one is moving a
/// several-megabyte binary over whatever connection the user has, and a timeout
/// here throws the download away.
const UPDATE_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// An action that needs an explicit yes before it touches the system.
#[derive(Debug, Clone)]
pub enum ConfirmRequest {
    Rollback {
        description: String,
        key_path: String,
        file_path: String,
        kind: BackupKind,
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
    /// Take WinMedic off this PC: the program, any legacy scheduled task, and
    /// the settings, logs, reports, and registry backups it keeps.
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
            ConfirmRequest::Rollback { kind, .. } => match kind {
                BackupKind::Registry => "Restore this registry backup?",
                BackupKind::FolderPermissions => "Restore these folder permissions?",
                BackupKind::AbsentRegistryKey => "Undo this registry change?",
            },
            ConfirmRequest::UpdateAvailable { .. } => "A WinMedic update is available",
            ConfirmRequest::RestartRequired { .. } => "Restart Windows now?",
            ConfirmRequest::Remove => "Remove WinMedic from this PC?",
            ConfirmRequest::RepairWithoutRestorePoint { .. } => "Repair without a restore point?",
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
                kind,
            } => match kind {
                BackupKind::Registry => vec![
                    "WinMedic imports this backup into the registry. It overwrites the values \
                     under this key."
                        .to_string(),
                    String::new(),
                    format!("Backup: {description}"),
                    format!("Key: {key_path}"),
                    format!("File: {file_path}"),
                ],
                BackupKind::FolderPermissions => vec![
                    "WinMedic restores the saved owner and permission list (SDDL) on this folder \
                     without changing files inside it."
                        .to_string(),
                    String::new(),
                    format!("Backup: {description}"),
                    format!("Folder: {key_path}"),
                    format!("File: {file_path}"),
                ],
                BackupKind::AbsentRegistryKey => vec![
                    "This registry key did not exist before the repair. WinMedic removes the \
                     values it added and deletes the key only if nothing else remains in it."
                        .to_string(),
                    String::new(),
                    format!("Backup: {description}"),
                    format!("Key: {key_path}"),
                    format!("File: {file_path}"),
                ],
            },
            ConfirmRequest::UpdateAvailable {
                current_version,
                latest_version,
                release_url,
                download,
            } => {
                let version = |tag: &str| format!("v{}", tag.trim_start_matches(['v', 'V']));
                let mut body = vec![
                    format!("New version: {}", version(latest_version)),
                    format!("You have: {}", version(current_version)),
                    String::new(),
                ];

                match download {
                    // Everything the install will do, before it does any of it.
                    // Replacing the executable a user runs as Administrator is
                    // not something to describe as "updating" and leave at that.
                    Some(download) => body.extend([
                        format!(
                            "WinMedic downloads {} from its GitHub release, checks it against \
                             the SHA256 checksum published with it, and only then replaces \
                             this program and starts again.",
                            download.binary_name
                        ),
                        String::new(),
                        "If the checksum does not match, nothing is replaced and the release \
                         page opens in your browser instead."
                            .to_string(),
                    ]),
                    // No checksum, no in-place install: there would be nothing
                    // to hold the downloaded bytes to.
                    None => body.extend([
                        "This release publishes no checksum. WinMedic cannot verify the \
                         download, so it does not install it for you."
                            .to_string(),
                        String::new(),
                        format!("Release page: {release_url}"),
                    ]),
                }

                body
            }
            // Not "repairs": Windows' own pending restart can be all there is.
            ConfirmRequest::RestartRequired { issues } => {
                // The restart runs at once and closes every program.
                let mut body = vec![
                    "Save any open work first. Windows restarts right away and closes all \
                     programs."
                        .to_string(),
                    String::new(),
                    "The restart finishes:".to_string(),
                ];
                body.extend(issues.iter().map(|title| format!("  • {title}")));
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
                "Without one, System Restore cannot take the PC back to how it was before \
                 these repairs."
                    .to_string(),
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
        let winget_code = resolved
            .as_deref()
            .and_then(self_remove::winget_product_code);
        let from_chocolatey = resolved
            .as_deref()
            .is_some_and(self_remove::is_chocolatey_install);
        let config_dir = AppConfig::config_path()
            .parent()
            .map(std::path::Path::to_path_buf);
        let backup_root = crate::safety::reg_backup::default_backup_dir()
            .parent()
            .map(std::path::Path::to_path_buf);
        let mut body = vec![
            "WinMedic closes and removes its data, registry anchors, and legacy tasks:".to_string(),
            String::new(),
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
        let exe_hint = if let Some(code) = winget_code {
            format!("Then remove the program with: winget uninstall --product-code {code}")
        } else if from_chocolatey {
            "Then remove the program with: choco uninstall winmedic".to_string()
        } else {
            format!("Then delete the program file: {}", shown(resolved))
        };
        body.extend([
            String::new(),
            exe_hint,
            String::new(),
            "Without the backups, earlier repairs can no longer be undone from WinMedic."
                .to_string(),
            "Windows' own restore points stay.".to_string(),
        ]);
        body
    }
}

impl App {
    /// Currently open confirmation request, if any.
    pub fn pending_confirm(&self) -> Option<&ConfirmRequest> {
        self.modals.confirm.as_ref().map(|m| &m.request)
    }

    /// Read-only precomputed dialog body for the currently open confirmation
    /// modal. Built once when the confirmation modal opens so GUI projection
    /// never mutates [`App`] or runs Win32/FS queries per frame.
    pub fn confirm_body(&self) -> Option<&[String]> {
        self.modals.confirm.as_ref().map(|m| m.body.as_slice())
    }

    /// Open a confirmation modal, precomputing its body once on open.
    pub fn open_confirm(&mut self, request: ConfirmRequest) {
        self.modals.confirm = Some(ConfirmModal::new(request));
    }

    /// Open `request` immediately if no confirmation modal is active, or queue
    /// it as a deferred confirmation to promote once the active one closes.
    pub(super) fn open_or_defer_confirm(&mut self, request: ConfirmRequest) {
        if self.modals.confirm.is_none() {
            self.open_confirm(request);
        } else {
            self.modals.deferred_confirm = Some(request);
        }
    }

    fn promote_deferred_confirm(&mut self) {
        if self.modals.confirm.is_none()
            && !self.should_quit
            && !self.is_busy()
            && let Some(next) = self.modals.deferred_confirm.take()
        {
            self.open_confirm(next);
        }
    }

    pub fn dismiss_confirm(&mut self) {
        if let Some(modal) = self.modals.confirm.take() {
            match modal.request {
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
        self.open_confirm(ConfirmRequest::Remove);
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
        self.disable_persistence();
        self.update.restart_into = None;

        self.host.request_removal();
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
        if self.pending_confirm().is_some() || self.is_updating {
            return;
        }
        let Some(info) = self.available_update.clone() else {
            return;
        };
        self.open_confirm(ConfirmRequest::UpdateAvailable {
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
        self.status_message = Some(match self.host.open_release_page(release_url) {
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

        let service = self.host.self_update_service();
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
        if self.is_busy() || self.dialog_open() || self.modals.deferred_confirm.is_some() {
            return;
        }
        let Some(exe) = self.update.restart_into.take() else {
            return;
        };
        match self.host.start_installed_update(&exe) {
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
        let Some(modal) = self.modals.confirm.take() else {
            return;
        };

        match modal.request {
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
                let host = Arc::clone(&self.host);
                handle.spawn_blocking(move || {
                    let guard_tx = tx.clone();
                    let guard = DropGuard::new(move || {
                        let _ = guard_tx.send(BackgroundEvent::RollbackFinished {
                            success: false,
                            message: "Rollback failed unexpectedly.".to_string(),
                        });
                    });
                    let (success, message) = match host.restore_registry(&file_path) {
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
                        if let Err(e) = self.host.open_release_page(&release_url) {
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
                self.modals.deferred_confirm = None;
                if let Err(e) = self.host.restart_system() {
                    self.status_message = Some(format!("System restart failed: {}", e));
                } else {
                    self.should_quit = true;
                }
            }
            ConfirmRequest::Remove => {
                self.modals.deferred_confirm = None;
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
