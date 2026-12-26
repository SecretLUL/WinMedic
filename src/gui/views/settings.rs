//! Settings & Safety view-model builder and folder-open actions.

use crate::app::{App, ManualUpdateStatus, SettingsPage};
use crate::config::SettingId;
use crate::gui::bridge::{UiModels, sync_vec_model};
use crate::gui::{ArchivedRow, AuditRow, BackupRow, SettingRow, SettingsState};
use slint::SharedString;
use std::path::Path;

pub fn open_log_folder(app: &mut App) {
    let Some(dir) = app.safety.audit_logger.log_dir().map(Path::to_path_buf) else {
        app.status_message = Some("No log folder is configured in this session.".to_string());
        return;
    };
    app.status_message = Some(match app.host.open_folder(&dir) {
        Ok(()) => format!("Opened log folder: {}", dir.display()),
        Err(err) => err,
    });
}

pub fn open_report_folder(app: &mut App) {
    if let Some(dir) = app
        .report_in_status()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        && let Err(err) = app.host.open_folder(&dir)
    {
        app.status_message = Some(err);
    }
}

pub fn page_index(page: SettingsPage) -> i32 {
    SettingsPage::ALL
        .iter()
        .position(|p| *p == page)
        .unwrap_or(0) as i32
}

pub fn page_from_index(index: i32) -> Option<SettingsPage> {
    usize::try_from(index)
        .ok()
        .and_then(|i| SettingsPage::ALL.get(i).copied())
}

pub fn build_state(app: &App, models: &UiModels) -> SettingsState {
    let page = app.settings_page();
    let settings: Vec<SettingRow> = app
        .settings_on(page)
        .into_iter()
        .map(|id| {
            let (label, value, explanation) = app
                .config
                .describe_id_for(id, app.usage.account_sid.as_deref());
            SettingRow {
                id_index: id.index() as i32,
                label: label.into(),
                description: explanation.into(),
                value_text: value.clone().into(),
                checked: value == "ON",
                enabled: id != SettingId::ShareUsageData || app.usage.account_sid.is_some(),
                is_numeric: id.is_numeric(),
                is_update_setting: id == SettingId::CheckForUpdates,
                is_usage_setting: id == SettingId::ShareUsageData,
                is_caution: id == SettingId::CheckForPrereleases,
                selected: !app.backups_focused() && id == app.selected_setting(),
            }
        })
        .collect();

    let backups: Vec<BackupRow> = app
        .safety
        .backup_records
        .iter()
        .rev()
        .enumerate()
        .map(|(position, r)| BackupRow {
            position: position as i32,
            timestamp: r.timestamp.clone().into(),
            description: r.description.clone().into(),
            key_path: r.key_path.clone().into(),
            selected: position == app.safety.selected_backup_index,
        })
        .collect();

    let restore_points: Vec<SharedString> = app
        .safety
        .vss_restore_points
        .iter()
        .map(|s| s.clone().into())
        .collect();
    let archived: Vec<ArchivedRow> = app
        .config
        .archived_findings
        .iter()
        .map(|e| ArchivedRow {
            id: e.id.clone().into(),
            title: e.title.clone().into(),
            archived_at: e.archived_at.clone().into(),
        })
        .collect();

    let audit_entries: Vec<AuditRow> = app
        .safety
        .audit_entries
        .iter()
        .rev()
        .take(crate::safety::audit::RECENT_ENTRIES)
        .map(|e| {
            let upper = e.status.to_uppercase();
            let status_tone = if upper.contains("FAIL") || upper.contains("ERROR") {
                2
            } else if upper.contains("SUCCESS") || upper == "OK" {
                1
            } else {
                0
            };
            AuditRow {
                timestamp: e.timestamp.clone().into(),
                status: e.status.to_lowercase().into(),
                status_tone,
                title: e.title.clone().into(),
                details: e.details.clone().into(),
            }
        })
        .collect();

    let (update_check_in_progress, update_check_note, update_check_tone) =
        match app.update.manual_status {
            ManualUpdateStatus::Checking => (true, "", 0),
            ManualUpdateStatus::UpdateAvailable => (false, "Update available!", 1),
            ManualUpdateStatus::UpToDate => (false, "Up to date", 2),
            ManualUpdateStatus::Failed => (false, "Could not check for updates", 3),
            ManualUpdateStatus::Idle if app.available_update.is_some() => {
                (false, "Update available!", 1)
            }
            ManualUpdateStatus::Idle => (false, "", 0),
        };

    SettingsState {
        active_page: page_index(page),
        page_title: page.title().into(),
        page_summary: app.settings_summary(page).into(),
        theme_index: app.config.theme.index() as i32,
        settings: sync_vec_model(&models.settings, &settings),
        backups: sync_vec_model(&models.backups, &backups),
        selected_backup: app.safety.selected_backup_index as i32,
        backups_focused: app.backups_focused(),
        restore_points_loading: app.safety.restore_points_loading,
        restore_points: sync_vec_model(&models.restore_points, &restore_points),
        archived: sync_vec_model(&models.archived, &archived),
        audit_entries: sync_vec_model(&models.audit_entries, &audit_entries),
        log_folder: app
            .safety
            .audit_logger
            .log_dir()
            .map_or_else(
                || "Not recorded".to_string(),
                |d| d.to_string_lossy().into_owned(),
            )
            .into(),
        update_check_in_progress,
        update_check_note: update_check_note.into(),
        update_check_tone,
        is_busy: !app.can_start_operation(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::host::RecordingHost;
    use crate::safety::audit::AuditLogger;

    #[test]
    fn open_log_folder_uses_host_seam_and_handles_missing_dir() {
        for (idx, page) in SettingsPage::ALL.iter().copied().enumerate() {
            assert_eq!(
                (page_index(page), page_from_index(idx as i32)),
                (idx as i32, Some(page))
            );
        }
        assert_eq!(page_from_index(-1), None);

        let host = RecordingHost::shared();
        let mut app = App::with_host(host.clone());
        open_log_folder(&mut app);
        assert!(host.opened_folders().is_empty());

        let temp_dir = std::env::temp_dir().join("winmedic_settings_log_seam");
        app.safety.audit_logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 1024);
        open_log_folder(&mut app);
        assert_eq!(host.opened_folders(), vec![temp_dir]);

        host.clear_opened_folders();
        open_report_folder(&mut app);
        assert!(host.opened_folders().is_empty());
        app.export_report_with_notice();
        let report = app.report_in_status().expect("exported").to_path_buf();
        open_report_folder(&mut app);
        assert_eq!(
            host.opened_folders(),
            vec![report.parent().unwrap().to_path_buf()]
        );
        let _ = std::fs::remove_file(report);
    }
}
