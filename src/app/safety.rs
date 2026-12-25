//! Backups, restore points, and rollback confirmation requests.

use super::confirm::ConfirmRequest;
use super::state::{App, SafetyFocus};
use super::{BackgroundEvent, DropGuard};
use std::sync::Arc;

impl App {
    pub fn load_safety_data(&mut self) {
        self.safety.audit_entries = self.safety.audit_logger.recent_history();
        self.safety.backup_records = self.host.list_backups();
        self.clamp_backup_selection();
        if !self.safety.restore_points_requested {
            self.refresh_restore_points();
        }
    }

    pub fn toggle_safety_focus(&mut self) {
        self.safety.focus = match self.safety.focus {
            SafetyFocus::Settings => SafetyFocus::Backups,
            SafetyFocus::Backups => SafetyFocus::Settings,
        };
    }

    pub fn backups_focused(&self) -> bool {
        self.safety.focus == SafetyFocus::Backups
    }

    pub fn refresh_restore_points(&mut self) {
        if self.safety.restore_points_loading {
            return;
        }
        // Skip spawning when Settings is entered inside synchronous tests without Tokio.
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (host, tx) = (Arc::clone(&self.host), self.bg_tx.clone());
        self.safety.restore_points_requested = true;
        self.safety.restore_points_loading = true;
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
        let len = self.safety.backup_records.len();
        self.safety.selected_backup_index = if len == 0 {
            0
        } else {
            self.safety.selected_backup_index.min(len - 1)
        };
    }

    pub fn next_backup(&mut self) {
        let len = self.safety.backup_records.len();
        if len > 0 {
            self.safety.selected_backup_index = (self.safety.selected_backup_index + 1) % len;
        }
    }

    pub fn prev_backup(&mut self) {
        let len = self.safety.backup_records.len();
        if len > 0 {
            self.safety.selected_backup_index = (self.safety.selected_backup_index + len - 1) % len;
        }
    }

    pub fn request_rollback(&mut self) {
        if !self.can_start_operation() {
            self.status_message = Some(
                "A rollback cannot start while another operation is running or WinMedic is closing.".into(),
            );
            return;
        }
        let Some(record) = self
            .safety
            .backup_records
            .iter()
            .rev()
            .nth(self.safety.selected_backup_index)
        else {
            self.status_message = Some(
                "No backup available. Backups are created before registry and folder permission fixes.".into(),
            );
            return;
        };
        self.open_confirm(ConfirmRequest::Rollback {
            description: record.description.clone(),
            key_path: record.key_path.clone(),
            file_path: record.file_path.clone(),
            kind: record.kind,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_helpers::test_backup;
    use crate::safety::reg_backup::BackupKind;

    #[test]
    fn backup_focus_clamp_and_newest_first_rollback_kinds() {
        let mut app = App::new();
        app.toggle_safety_focus();
        assert!(app.backups_focused());
        app.next_backup();
        app.prev_backup();
        app.request_rollback();
        assert!(app.pending_confirm().is_none() && app.status_message.is_some());

        app.safety.backup_records = vec![
            test_backup("a", BackupKind::Registry),
            test_backup("acl", BackupKind::FolderPermissions),
            test_backup("absent", BackupKind::AbsentRegistryKey),
        ];
        app.prev_backup();
        assert_eq!(app.safety.selected_backup_index, 2);
        app.next_backup();
        assert_eq!(app.safety.selected_backup_index, 0);

        for (idx, exp_kind, suffix) in [
            (0, BackupKind::AbsentRegistryKey, "absent"),
            (1, BackupKind::FolderPermissions, "acl"),
            (2, BackupKind::Registry, "a"),
        ] {
            app.safety.selected_backup_index = idx;
            app.request_rollback();
            assert!(matches!(
                app.pending_confirm(),
                Some(ConfirmRequest::Rollback { key_path, kind, .. })
                    if *kind == exp_kind && key_path.ends_with(suffix)
            ));
            app.dismiss_confirm();
        }
        app.safety.backup_records.truncate(1);
        app.clamp_backup_selection();
        assert_eq!(app.safety.selected_backup_index, 0);
    }
}
