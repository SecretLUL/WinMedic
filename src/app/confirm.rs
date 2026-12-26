//! Confirmation modal gating destructive or external system actions.

use super::state::{App, ConfirmModal};
use super::{BackgroundEvent, DropGuard};
use crate::config::AppConfig;
use crate::safety::reg_backup::BackupKind;
use crate::utils::self_remove;
use std::sync::Arc;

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
    },
    RestartRequired {
        issues: Vec<String>,
    },
    Remove,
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
            ConfirmRequest::UpdateAvailable { .. } => "Open download page in browser",
            ConfirmRequest::RestartRequired { .. } => "Restart now",
            ConfirmRequest::Remove => "Remove",
            ConfirmRequest::RepairWithoutRestorePoint { .. } => "Repair without one",
        }
    }

    pub fn dismiss_label(&self) -> &'static str {
        match self {
            ConfirmRequest::UpdateAvailable { .. } => "Remind me later",
            ConfirmRequest::RestartRequired { .. } => "Later",
            _ => "Cancel",
        }
    }

    pub fn body(&self) -> Vec<String> {
        match self {
            ConfirmRequest::Rollback {
                description,
                key_path,
                file_path,
                kind,
            } => {
                let (intro, target) = match kind {
                    BackupKind::Registry => (
                        "WinMedic imports this backup into the registry. It overwrites the values under this key.",
                        "Key",
                    ),
                    BackupKind::FolderPermissions => (
                        "WinMedic restores the saved owner and permission list (SDDL) on this folder without changing files inside it.",
                        "Folder",
                    ),
                    BackupKind::AbsentRegistryKey => (
                        "This registry key did not exist before the repair. WinMedic removes the values it added and deletes the key only if nothing else remains in it.",
                        "Key",
                    ),
                };
                vec![
                    intro.to_string(),
                    String::new(),
                    format!("Backup: {description}"),
                    format!("{target}: {key_path}"),
                    format!("File: {file_path}"),
                ]
            }
            ConfirmRequest::UpdateAvailable {
                current_version,
                latest_version,
                release_url,
            } => {
                let ver = |t: &str| format!("v{}", t.trim_start_matches(['v', 'V']));
                vec![
                    format!("New version: {}", ver(latest_version)),
                    format!("You have: {}", ver(current_version)),
                    String::new(),
                    "WinMedic opens the GitHub release page in your browser so you can download the new version."
                        .to_string(),
                    String::new(),
                    format!("Release page: {release_url}"),
                ]
            }
            ConfirmRequest::RestartRequired { issues } => {
                let mut body = vec![
                    "Save any open work first. Windows restarts right away and closes all programs."
                        .to_string(),
                    String::new(),
                    "The restart finishes:".to_string(),
                ];
                body.extend(issues.iter().map(|t| format!("  • {t}")));
                body
            }
            ConfirmRequest::Remove => Self::remove_body_for_exe(std::env::current_exe().ok().as_deref()),
            ConfirmRequest::RepairWithoutRestorePoint { reason } => vec![
                "Windows did not create a restore point, so nothing was repaired yet:".to_string(),
                String::new(),
                reason.clone(),
                String::new(),
                "Without one, System Restore cannot take the PC back to how it was before these repairs."
                    .to_string(),
            ],
        }
    }

    pub(crate) fn remove_body_for_exe(exe: Option<&std::path::Path>) -> Vec<String> {
        let shown =
            |p: Option<std::path::PathBuf>| p.map(|p| p.display().to_string()).unwrap_or_default();
        // Canonicalize symlinks (e.g. WinGet Links\winmedic.exe) to match self_remove detection.
        let resolved = exe.map(|p| {
            std::fs::canonicalize(p)
                .map(|c| crate::utils::acl::plain(&c))
                .unwrap_or_else(|_| p.to_path_buf())
        });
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
        let exe_hint = if let Some(code) = resolved
            .as_deref()
            .and_then(self_remove::winget_product_code)
        {
            format!("Then remove the program with: winget uninstall --product-code {code}")
        } else if resolved
            .as_deref()
            .is_some_and(self_remove::is_chocolatey_install)
        {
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
    pub fn pending_confirm(&self) -> Option<&ConfirmRequest> {
        self.modals.confirm.as_ref().map(|m| &m.request)
    }

    pub fn open_confirm(&mut self, request: ConfirmRequest) {
        self.modals.confirm = Some(ConfirmModal::new(request));
    }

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
            self.status_message = Some(match modal.request {
                ConfirmRequest::Rollback { .. } | ConfirmRequest::Remove => {
                    "Cancelled - nothing was changed.".to_string()
                }
                ConfirmRequest::UpdateAvailable { .. } => {
                    "Update notice dismissed - [U] reopens it.".to_string()
                }
                ConfirmRequest::RestartRequired { .. } => "Restart postponed.".to_string(),
                ConfirmRequest::RepairWithoutRestorePoint { .. } => {
                    "Nothing was repaired. Windows creates restore points only while System Protection is on for the system drive."
                        .to_string()
                }
            });
            self.promote_deferred_confirm();
        }
    }

    pub fn request_remove(&mut self) {
        if self.is_busy() {
            self.status_message =
                Some("WinMedic is still working. Remove it once that has finished.".to_string());
            return;
        }
        self.open_confirm(ConfirmRequest::Remove);
    }

    pub fn show_update_notice(&mut self) {
        if self.pending_confirm().is_some() {
            return;
        }
        if let Some(info) = self.available_update.clone() {
            self.open_confirm(ConfirmRequest::UpdateAvailable {
                current_version: info.current_version,
                latest_version: info.latest_version,
                release_url: info.release_url,
            });
        }
    }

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
                self.status_message = Some(format!("Restoring '{description}'..."));
                let (tx, host) = (self.bg_tx.clone(), Arc::clone(&self.host));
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
                        Err(err) => (false, format!("Rollback failed: {err}")),
                    };
                    let _ = tx.send(BackgroundEvent::RollbackFinished { success, message });
                    guard.disarm();
                });
            }
            ConfirmRequest::UpdateAvailable { release_url, .. } => {
                self.status_message = Some(match self.host.open_release_page(&release_url) {
                    Ok(()) => "Opened the GitHub release page in your browser.".to_string(),
                    Err(e) => format!("Could not launch a browser: {e}"),
                });
                self.available_update = None;
                self.promote_deferred_confirm();
            }
            ConfirmRequest::RestartRequired { .. } => {
                self.modals.deferred_confirm = None;
                match self.host.restart_system() {
                    Ok(()) => self.should_quit = true,
                    Err(e) => self.status_message = Some(format!("System restart failed: {e}")),
                }
            }
            ConfirmRequest::Remove => {
                self.modals.deferred_confirm = None;
                self.disable_persistence();
                self.host.request_removal();
                self.status_message = Some("Removing WinMedic from this PC...".to_string());
                self.should_quit = true;
            }
            ConfirmRequest::RepairWithoutRestorePoint { .. } => {
                self.start_repairs_without_restore_point();
            }
        }
    }
}

#[cfg(test)]
#[path = "confirm_tests.rs"]
mod tests;
