//! Settings & Safety view-model builder.

use crate::app::{App, SettingsPage};
use crate::config::SettingId;
use crate::gui::{ArchivedRow, AuditRow, BackupRow, SettingRow, SettingsState};
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;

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

pub fn build_state(app: &App) -> SettingsState {
    let page = app.settings_page();
    let settings: Vec<SettingRow> = app
        .settings_on(page)
        .into_iter()
        .map(|id| {
            let (label, value, explanation) = app.config.describe_id(id);
            let description = explanation.split(" [").next().unwrap_or(explanation);
            let selected = !app.backups_focused() && id == app.selected_setting();
            SettingRow {
                id_index: id.index() as i32,
                label: label.into(),
                description: description.into(),
                value_text: value.clone().into(),
                checked: value == "ON",
                is_numeric: id.is_numeric(),
                is_usage_setting: id == SettingId::ShareUsageData,
                selected,
            }
        })
        .collect();

    let backups: Vec<BackupRow> = app
        .safety
        .backup_records
        .iter()
        .rev()
        .enumerate()
        .map(|(position, record)| BackupRow {
            position: position as i32,
            timestamp: record.timestamp.clone().into(),
            description: record.description.clone().into(),
            key_path: record.key_path.clone().into(),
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
        .map(|entry| ArchivedRow {
            id: entry.id.clone().into(),
            title: entry.title.clone().into(),
            archived_at: entry.archived_at.clone().into(),
        })
        .collect();

    let audit_entries: Vec<AuditRow> = app
        .safety
        .audit_entries
        .iter()
        .rev()
        .take(crate::safety::audit::RECENT_ENTRIES)
        .map(|entry| {
            let upper = entry.status.to_uppercase();
            let status_tone = if upper.contains("FAIL") || upper.contains("ERROR") {
                2
            } else if upper.contains("SUCCESS") || upper == "OK" {
                1
            } else {
                0
            };
            AuditRow {
                timestamp: entry.timestamp.clone().into(),
                status: entry.status.to_lowercase().into(),
                status_tone,
                title: entry.title.clone().into(),
                details: entry.details.clone().into(),
            }
        })
        .collect();

    let log_folder = app.safety.audit_logger.log_dir().map_or_else(
        || "Not recorded".to_string(),
        |dir| dir.to_string_lossy().into_owned(),
    );

    SettingsState {
        active_page: page_index(page),
        page_title: page.title().into(),
        page_summary: app.settings_summary(page).into(),
        theme_index: app.config.theme.index() as i32,
        settings: ModelRc::from(Rc::new(VecModel::from(settings))),
        backups: ModelRc::from(Rc::new(VecModel::from(backups))),
        backups_focused: app.backups_focused(),
        restore_points_loading: app.safety.restore_points_loading,
        restore_points: ModelRc::from(Rc::new(VecModel::from(restore_points))),
        archived: ModelRc::from(Rc::new(VecModel::from(archived))),
        audit_entries: ModelRc::from(Rc::new(VecModel::from(audit_entries))),
        log_folder: log_folder.into(),
        is_busy: app.is_busy(),
    }
}
