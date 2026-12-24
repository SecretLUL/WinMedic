//! Settings & Safety view-model builder and folder-open actions.

use crate::app::{App, ManualUpdateStatus, SettingsPage};
use crate::config::SettingId;
use crate::gui::bridge::{UiModels, sync_vec_model};
use crate::gui::{ArchivedRow, AuditRow, BackupRow, SettingRow, SettingsState};
use slint::SharedString;
use std::path::Path;

/// Open WinMedic's log folder through `app.host` and record the result in
/// `app.status_message`.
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

/// Open the folder of the report the status bar shows, through `app.host`.
pub fn open_report_folder(app: &mut App) {
    let Some(dir) = app
        .report_in_status()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
    else {
        return;
    };
    if let Err(err) = app.host.open_folder(&dir) {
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
            let (label, value, explanation) = app.config.describe_id(id);
            let description = explanation.split(" [").next().unwrap_or(explanation);
            let selected = !app.backups_focused() && id == app.selected_setting();
            SettingRow {
                id_index: id.index() as i32,
                label: label.into(),
                description: description.into(),
                value_text: value.clone().into(),
                checked: value == "ON",
                enabled: true,
                is_numeric: id.is_numeric(),
                is_update_setting: id == SettingId::CheckForUpdates,
                is_usage_setting: id == SettingId::ShareUsageData,
                is_caution: id == SettingId::CheckForPrereleases,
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

    let (update_check_in_progress, update_check_note, update_check_tone) =
        match app.update.manual_status {
            ManualUpdateStatus::Checking => (true, "", 0),
            ManualUpdateStatus::UpdateAvailable => (false, "Update available!", 1),
            ManualUpdateStatus::UpToDate => (false, "Up to date", 2),
            ManualUpdateStatus::Failed => (false, "Could not check for updates", 3),
            ManualUpdateStatus::Idle => {
                if app.available_update.is_some() {
                    (false, "Update available!", 1)
                } else {
                    (false, "", 0)
                }
            }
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
        log_folder: log_folder.into(),
        update_check_in_progress,
        update_check_note: update_check_note.into(),
        update_check_tone,
        is_updating: app.is_updating,
        is_busy: !app.can_start_operation(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::host::RecordingHost;
    use crate::config::{ArchivedFinding, ThemePreference};
    use crate::safety::audit::{AuditEntry, AuditLogger};
    use crate::safety::reg_backup::BackupRecord;
    use slint::Model;

    #[test]
    fn pages_general_undo_and_logs_project_cleanly() {
        for (idx, page) in SettingsPage::ALL.iter().copied().enumerate() {
            assert_eq!(page_index(page), idx as i32);
            assert_eq!(page_from_index(idx as i32), Some(page));
        }
        assert_eq!(page_from_index(-1), None);
        assert_eq!(page_from_index(99), None);

        let mut app = App::new();
        app.config.theme = ThemePreference::Light;
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        app.open_settings_page(SettingsPage::General);
        let general = build_state(&app, &UiModels::default());
        assert_eq!(general.active_page, 4);
        assert_eq!(general.theme_index, ThemePreference::Light.index() as i32);
        assert_eq!(general.settings.row_count(), 3);
        let pre = general.settings.row_data(1).unwrap();
        assert!(pre.enabled && pre.is_caution);
        let usage = general.settings.row_data(2).unwrap();
        assert!(usage.is_usage_setting && !usage.checked);

        app.safety.backup_records = vec![
            BackupRecord {
                id: "old".into(),
                timestamp: "2026-01-01 10:00:00".into(),
                description: "Older".into(),
                key_path: r"HKLM\Software\Old".into(),
                file_path: r"C:\tmp\old.reg".into(),
                kind: crate::safety::reg_backup::BackupKind::Registry,
            },
            BackupRecord {
                id: "new".into(),
                timestamp: "2026-01-02 10:00:00".into(),
                description: "Newer".into(),
                key_path: r"HKLM\Software\New".into(),
                file_path: r"C:\tmp\new.reg".into(),
                kind: crate::safety::reg_backup::BackupKind::Registry,
            },
        ];
        app.config.archived_findings.push(ArchivedFinding {
            id: "net_dns".into(),
            title: "DNS".into(),
            archived_at: "2026-01-02".into(),
        });
        app.safety.audit_entries = vec![
            AuditEntry {
                timestamp: "10:00".into(),
                action_type: "SCAN".into(),
                module_id: "net".into(),
                title: "Scan ok".into(),
                status: "SUCCESS".into(),
                details: "Clean".into(),
                duration_ms: None,
            },
            AuditEntry {
                timestamp: "10:05".into(),
                action_type: "FIX".into(),
                module_id: "net".into(),
                title: "Fix failed".into(),
                status: "FAILED".into(),
                details: "Denied".into(),
                duration_ms: None,
            },
        ];
        app.open_settings_page(SettingsPage::Undo);
        let undo = build_state(&app, &UiModels::default());
        assert_eq!(undo.active_page, 1);
        assert_eq!(
            undo.backups.row_data(0).unwrap().description.as_str(),
            "Newer"
        );
        assert_eq!(undo.archived.row_count(), 1);
        assert_eq!(undo.audit_entries.row_data(0).unwrap().status_tone, 2);
        assert_eq!(undo.audit_entries.row_data(1).unwrap().status_tone, 1);
    }

    #[test]
    fn open_log_folder_uses_host_seam_and_handles_missing_dir() {
        let host = RecordingHost::shared();
        let mut app = App::with_host(host.clone());
        open_log_folder(&mut app);
        assert!(host.opened_folders().is_empty());

        let temp_dir = std::env::temp_dir().join("winmedic_settings_log_seam");
        app.safety.audit_logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 1024);
        open_log_folder(&mut app);
        assert_eq!(host.opened_folders(), vec![temp_dir]);
        assert!(app.status_message.is_some());

        // The report folder opens only while the status bar shows a report.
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

    #[test]
    fn settings_action_enablement_tracks_central_operation_gate() {
        type Case = (&'static str, fn(&mut App), bool);
        let cases: [Case; 7] = [
            ("idle", |_| {}, false),
            ("scanning", |a| a.scan.is_scanning = true, true),
            ("fixing", |a| a.repair.is_fixing = true, true),
            ("restoring", |a| a.safety.is_restoring = true, true),
            ("updating", |a| a.is_updating = true, true),
            (
                "quit_when_repairs_end",
                |a| {
                    a.is_updating = true;
                    a.request_quit();
                    a.is_updating = false;
                },
                true,
            ),
            ("should_quit", |a| a.should_quit = true, true),
        ];

        for (label, configure, expected_disabled) in cases {
            let mut app = App::new();
            configure(&mut app);
            let state = build_state(&app, &UiModels::default());
            assert_eq!(state.is_busy, expected_disabled, "{label}");
            assert_eq!(state.is_busy, !app.can_start_operation(), "{label}");
        }
    }
}
