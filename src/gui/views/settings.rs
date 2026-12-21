//! Settings & Safety view-model builder and inert-by-default log-folder seam.

use crate::app::{App, ManualUpdateStatus, SettingsPage};
use crate::config::SettingId;
use crate::gui::{ArchivedRow, AuditRow, BackupRow, SettingRow, SettingsState};
use slint::{ModelRc, SharedString, VecModel};
use std::path::Path;
use std::rc::Rc;

/// Inert-by-default OS seam for opening WinMedic's own folders in File Explorer.
pub trait FolderOpener {
    fn open_folder(&self, path: &Path) -> Result<(), String>;
}

/// No-op folder opener used in tests and off-screen renders.
#[derive(Debug, Default, Clone, Copy)]
pub struct InertFolderOpener;

impl FolderOpener for InertFolderOpener {
    fn open_folder(&self, _path: &Path) -> Result<(), String> {
        Ok(())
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
) -> Result<(crate::utils::fs_stats::PinnedDir, std::path::PathBuf), String> {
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

/// Real Windows Explorer folder opener (`%SystemRoot%\explorer.exe`), intended
/// only for the live desktop front end when real system actions are enabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFolderOpener;

impl FolderOpener for SystemFolderOpener {
    fn open_folder(&self, path: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            // Pin and verify the log folder (enforcing the central admin-only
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
}

/// Open WinMedic's log folder through an explicit [`FolderOpener`] seam and
/// record the result in `app.status_message`.
pub fn open_log_folder_with(app: &mut App, opener: &dyn FolderOpener) {
    let Some(dir) = app.safety.audit_logger.log_dir().map(Path::to_path_buf) else {
        app.status_message = Some("No log folder is configured in this session.".to_string());
        return;
    };
    app.status_message = Some(match opener.open_folder(&dir) {
        Ok(()) => format!("Opened log folder: {}", dir.display()),
        Err(err) => err,
    });
}

/// Open the folder of the report the status bar shows, through `opener`.
pub fn open_report_folder_with(app: &mut App, opener: &dyn FolderOpener) {
    let Some(dir) = app
        .report_in_status()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
    else {
        return;
    };
    if let Err(err) = opener.open_folder(&dir) {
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
                enabled: app.config.is_setting_enabled(id),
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
        settings: ModelRc::from(Rc::new(VecModel::from(settings))),
        backups: ModelRc::from(Rc::new(VecModel::from(backups))),
        selected_backup: app.safety.selected_backup_index as i32,
        backups_focused: app.backups_focused(),
        restore_points_loading: app.safety.restore_points_loading,
        restore_points: ModelRc::from(Rc::new(VecModel::from(restore_points))),
        archived: ModelRc::from(Rc::new(VecModel::from(archived))),
        audit_entries: ModelRc::from(Rc::new(VecModel::from(audit_entries))),
        log_folder: log_folder.into(),
        update_check_in_progress,
        update_check_note: update_check_note.into(),
        update_check_tone,
        is_updating: app.is_updating,
        is_busy: app.is_busy(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ArchivedFinding, ThemePreference};
    use crate::safety::audit::{AuditEntry, AuditLogger};
    use crate::safety::reg_backup::BackupRecord;
    use slint::Model;
    use std::cell::RefCell;
    use std::path::PathBuf;

    struct RecordingOpener(RefCell<Vec<PathBuf>>);

    impl FolderOpener for RecordingOpener {
        fn open_folder(&self, path: &Path) -> Result<(), String> {
            self.0.borrow_mut().push(path.to_path_buf());
            Ok(())
        }
    }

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
        let general = build_state(&app);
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
            },
            BackupRecord {
                id: "new".into(),
                timestamp: "2026-01-02 10:00:00".into(),
                description: "Newer".into(),
                key_path: r"HKLM\Software\New".into(),
                file_path: r"C:\tmp\new.reg".into(),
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
        let undo = build_state(&app);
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
    fn open_log_folder_uses_inert_seam_and_handles_missing_dir() {
        let mut app = App::new();
        let recorder = RecordingOpener(RefCell::new(Vec::new()));
        open_log_folder_with(&mut app, &recorder);
        assert!(recorder.0.borrow().is_empty());

        let temp_dir = std::env::temp_dir().join("winmedic_settings_log_seam");
        app.safety.audit_logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 1024);
        open_log_folder_with(&mut app, &recorder);
        assert_eq!(recorder.0.borrow().as_slice(), &[temp_dir]);
        assert!(app.status_message.is_some());

        // The report folder opens only while the status bar shows a report.
        recorder.0.borrow_mut().clear();
        open_report_folder_with(&mut app, &recorder);
        assert!(recorder.0.borrow().is_empty());
        app.export_report_with_notice();
        let report = app.report_in_status().expect("exported").to_path_buf();
        open_report_folder_with(&mut app, &recorder);
        assert_eq!(
            recorder.0.borrow().as_slice(),
            &[report.parent().unwrap().to_path_buf()]
        );
        let _ = std::fs::remove_file(report);
    }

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
    fn system_folder_opener_rejects_ntfs_junction_without_spawning_explorer() {
        use std::os::windows::process::CommandExt;

        let root = std::env::temp_dir().join(format!(
            "winmedic_settings_folder_junc_{}",
            std::process::id()
        ));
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

        let err = SystemFolderOpener
            .open_folder(&link)
            .expect_err("junction log folder must be rejected before spawning explorer");
        assert!(err.contains("link or junction"), "unexpected err: {err}");

        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn prepare_log_folder_rejects_user_owned_precreated_root_when_checked() {
        let root = std::env::temp_dir().join(format!(
            "winmedic_settings_folder_acl_{}",
            std::process::id()
        ));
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
