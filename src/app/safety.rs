//! Backups, restore points and rollback requests — the safety half of the
//! "Settings" tab.

use super::confirm::ConfirmRequest;
use super::state::{App, SafetyFocus};
use super::{BackgroundEvent, DropGuard};
use crate::safety::reg_backup::BackupRecord;
use std::sync::Arc;

impl App {
    /// Refresh the audit log and backup list shown on the Settings tab.
    ///
    /// Called whenever Settings is opened (via `[2]`, `[Tab]`, or clicking the
    /// tab).
    pub fn load_safety_data(&mut self) {
        self.safety.audit_entries = self.safety.audit_logger.recent_history();
        self.safety.backup_records = self.host.list_backups();
        self.clamp_backup_selection();

        // Querying VSS costs a PowerShell round trip, so only do it the first
        // time the tab is opened. [R] forces a refresh afterwards.
        if !self.safety.restore_points_requested {
            self.refresh_restore_points();
        }
    }

    /// Move the `↑`/`↓` keys between the settings list and the backup list.
    ///
    /// Both panes live on the same tab and both want the arrow keys, so one of
    /// them has to hold focus. `[B]` is the toggle.
    pub fn toggle_safety_focus(&mut self) {
        self.safety.focus = match self.safety.focus {
            SafetyFocus::Settings => SafetyFocus::Backups,
            SafetyFocus::Backups => SafetyFocus::Settings,
        };
    }

    /// True while the backup list owns the arrow keys.
    pub fn backups_focused(&self) -> bool {
        self.safety.focus == SafetyFocus::Backups
    }

    pub fn refresh_restore_points(&mut self) {
        if self.safety.restore_points_loading {
            return;
        }
        // Entering Settings (`TAB_SETTINGS`) can happen inside synchronous
        // key-dispatch tests where no Tokio runtime exists; bail out instead of
        // panicking in `tokio::spawn` (same reasoning as `App::start_update_check`).
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let host = Arc::clone(&self.host);
        self.safety.restore_points_requested = true;
        self.safety.restore_points_loading = true;
        let tx = self.bg_tx.clone();
        handle.spawn(async move {
            let guard_tx = tx.clone();
            let guard = DropGuard::new(move || {
                let _ = guard_tx.send(BackgroundEvent::RestorePointsLoaded(Vec::new()));
            });
            let points = host.list_restore_points().await;
            let _ = tx.send(BackgroundEvent::RestorePointsLoaded(points));
            guard.disarm();
        });
    }

    pub(super) fn clamp_backup_selection(&mut self) {
        if self.safety.backup_records.is_empty() {
            self.safety.selected_backup_index = 0;
        } else if self.safety.selected_backup_index >= self.safety.backup_records.len() {
            self.safety.selected_backup_index = self.safety.backup_records.len() - 1;
        }
    }

    /// Backup records newest first — the order shown in Settings > Undo changes.
    pub fn backups_newest_first(&self) -> Vec<&BackupRecord> {
        self.safety.backup_records.iter().rev().collect()
    }

    pub fn next_backup(&mut self) {
        if !self.safety.backup_records.is_empty() {
            self.safety.selected_backup_index =
                (self.safety.selected_backup_index + 1) % self.safety.backup_records.len();
        }
    }

    pub fn prev_backup(&mut self) {
        if !self.safety.backup_records.is_empty() {
            if self.safety.selected_backup_index == 0 {
                self.safety.selected_backup_index = self.safety.backup_records.len() - 1;
            } else {
                self.safety.selected_backup_index -= 1;
            }
        }
    }

    /// Ask for confirmation before importing the selected `.reg` backup.
    pub fn request_rollback(&mut self) {
        if !self.can_start_operation() {
            self.status_message = Some(
                "A rollback cannot start while another operation is running or WinMedic is closing."
                    .to_string(),
            );
            return;
        }

        let ordered = self.backups_newest_first();
        let Some(record) = ordered.get(self.safety.selected_backup_index) else {
            self.status_message = Some(
                "No backup available. Backups are created before registry and folder permission fixes."
                    .to_string(),
            );
            return;
        };

        let request = ConfirmRequest::Rollback {
            description: record.description.clone(),
            key_path: record.key_path.clone(),
            file_path: record.file_path.clone(),
            kind: record.kind,
        };
        self.open_confirm(request);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str) -> BackupRecord {
        BackupRecord {
            id: id.to_string(),
            timestamp: "2026-01-01 12:00:00".to_string(),
            description: format!("backup {id}"),
            key_path: format!(r"HKCU\Test\{id}"),
            file_path: format!(r"C:\backups\{id}.reg"),
            kind: crate::safety::reg_backup::BackupKind::Registry,
        }
    }

    #[test]
    fn backup_navigation_order_clamp_empty_and_focus_toggle() {
        let mut app = App::new();
        assert!(!app.backups_focused());
        app.toggle_safety_focus();
        assert!(app.backups_focused());
        app.toggle_safety_focus();
        assert!(!app.backups_focused());

        // Empty list navigation does not panic.
        app.safety.backup_records.clear();
        app.next_backup();
        app.prev_backup();
        assert_eq!(app.safety.selected_backup_index, 0);

        // Records are stored oldest-first, presented newest-first, wrap, and clamp on shrink.
        app.safety.backup_records = vec![record("a"), record("b"), record("c")];
        assert_eq!(app.backups_newest_first()[0].id, "c");
        app.prev_backup();
        assert_eq!(app.safety.selected_backup_index, 2);
        app.next_backup();
        assert_eq!(app.safety.selected_backup_index, 0);

        app.safety.selected_backup_index = 2;
        app.safety.backup_records.truncate(1);
        app.clamp_backup_selection();
        assert_eq!(app.safety.selected_backup_index, 0);
    }

    #[test]
    fn rollback_targets_newest_displayed_and_refuses_empty_or_busy() {
        // Empty backup list explains itself without opening a confirmation modal.
        let mut app = App::new();
        app.safety.backup_records.clear();
        app.request_rollback();
        assert!(app.pending_confirm().is_none() && app.status_message.is_some());

        // Every state rejected by the centralized action gate blocks rollback.
        type BlockCase = (&'static str, fn(&mut App));
        let blocked: [BlockCase; 6] = [
            ("scanning", |a| a.scan.is_scanning = true),
            ("fixing", |a| a.repair.is_fixing = true),
            ("restoring", |a| a.safety.is_restoring = true),
            ("updating", |a| a.is_updating = true),
            ("quit_when_repairs_end", |a| a.quit_when_repairs_end = true),
            ("should_quit", |a| a.should_quit = true),
        ];
        for (label, set_blocked) in blocked {
            let mut gated = App::new();
            gated.safety.backup_records = vec![record("a"), record("b"), record("c")];
            set_blocked(&mut gated);
            assert!(!gated.can_start_operation(), "{label}");
            gated.request_rollback();
            assert!(
                gated.pending_confirm().is_none() && gated.status_message.is_some(),
                "{label}: rollback must stay blocked"
            );
        }

        // Idle rollback targets index 0 of newest-first display ("c") and preserves BackupKind.
        let mut acl_rec = record("acl");
        acl_rec.kind = crate::safety::reg_backup::BackupKind::FolderPermissions;
        let mut absent_rec = record("absent");
        absent_rec.kind = crate::safety::reg_backup::BackupKind::AbsentRegistryKey;
        app.safety.backup_records = vec![record("a"), acl_rec, absent_rec];

        for (index, expected_kind, expected_suffix) in [
            (
                0,
                crate::safety::reg_backup::BackupKind::AbsentRegistryKey,
                "absent",
            ),
            (
                1,
                crate::safety::reg_backup::BackupKind::FolderPermissions,
                "acl",
            ),
            (2, crate::safety::reg_backup::BackupKind::Registry, "a"),
        ] {
            app.safety.selected_backup_index = index;
            app.request_rollback();
            assert!(matches!(
                app.pending_confirm(),
                Some(ConfirmRequest::Rollback { key_path, kind, .. })
                    if *kind == expected_kind && key_path.ends_with(expected_suffix)
            ));
            app.dismiss_confirm();
        }
    }
}
