//! Settings & Safety view-model builder and inert-by-default log-folder seam.

use crate::app::{App, SettingsPage};
use crate::config::SettingId;
use crate::gui::{ArchivedRow, AuditRow, BackupRow, SettingRow, SettingsState};
use slint::{ModelRc, SharedString, VecModel};
use std::path::Path;
use std::rc::Rc;

/// Inert-by-default OS seam for opening the log directory in File Explorer.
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
        .map_err(|e| format!("Could not open log folder: {e}"))?;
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
        .map_err(|e| format!("Could not prepare log folder: {e}"))?;
        let canonical = pinned.path().to_path_buf();
        return Ok((crate::utils::fs_stats::PinnedDir::App(pinned), canonical));
    }
    crate::utils::fs_stats::open_pinned_dir(path, true)
        .map_err(|e| format!("Could not prepare log folder: {e}"))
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
                .map_err(|e| format!("Could not open log folder: {e}"))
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
    fn page_index_round_trips_all_five_pages() {
        for (idx, page) in SettingsPage::ALL.iter().copied().enumerate() {
            assert_eq!(page_index(page), idx as i32);
            assert_eq!(page_from_index(idx as i32), Some(page));
        }
        assert_eq!(page_from_index(-1), None);
        assert_eq!(page_from_index(99), None);
    }

    #[test]
    fn general_page_projects_theme_and_usage_setting() {
        let mut app = App::new();
        app.config.theme = ThemePreference::Light;
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        app.open_settings_page(SettingsPage::General);

        let state = build_state(&app);
        assert_eq!(state.active_page, 4);
        assert_eq!(state.theme_index, ThemePreference::Light.index() as i32);
        assert_eq!(state.settings.row_count(), 3);
        let prerelease = state.settings.row_data(1).expect("pre-release row");
        assert!(prerelease.enabled);
        assert!(prerelease.is_caution);
        assert!(prerelease.description.contains("Experimental"));
        let usage = state.settings.row_data(2).expect("usage row");
        assert!(usage.is_usage_setting);
        assert!(!usage.checked);
    }

    #[test]
    fn undo_and_logs_project_backups_archived_and_audit_tones() {
        let mut app = App::new();
        app.safety.backup_records = vec![
            BackupRecord {
                id: "old".into(),
                timestamp: "2026-01-01 10:00:00".into(),
                description: "Older backup".into(),
                key_path: r"HKLM\Software\Old".into(),
                file_path: r"C:\tmp\old.reg".into(),
            },
            BackupRecord {
                id: "new".into(),
                timestamp: "2026-01-02 10:00:00".into(),
                description: "Newer backup".into(),
                key_path: r"HKLM\Software\New".into(),
                file_path: r"C:\tmp\new.reg".into(),
            },
        ];
        app.config.archived_findings.push(ArchivedFinding {
            id: "net_dns".into(),
            title: "DNS cache stale".into(),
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
                details: "Access denied".into(),
                duration_ms: None,
            },
        ];
        app.open_settings_page(SettingsPage::Undo);

        let state = build_state(&app);
        assert_eq!(state.active_page, 1);
        assert_eq!(state.backups.row_count(), 2);
        // Presented newest first
        assert_eq!(
            state.backups.row_data(0).unwrap().description.as_str(),
            "Newer backup"
        );
        assert_eq!(state.archived.row_count(), 1);
        assert_eq!(state.audit_entries.row_count(), 2);
        // Audit entries are newest first: FAILED (tone 2) then SUCCESS (tone 1)
        assert_eq!(state.audit_entries.row_data(0).unwrap().status_tone, 2);
        assert_eq!(state.audit_entries.row_data(1).unwrap().status_tone, 1);
    }

    #[test]
    fn open_log_folder_uses_inert_seam_and_handles_missing_dir() {
        let mut app = App::new();
        let recorder = RecordingOpener(RefCell::new(Vec::new()));
        // Inert audit logger has no log_dir -> does not invoke opener.
        open_log_folder_with(&mut app, &recorder);
        assert!(recorder.0.borrow().is_empty());

        let temp_dir = std::env::temp_dir().join("winmedic_settings_log_seam");
        app.safety.audit_logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 1024);
        open_log_folder_with(&mut app, &recorder);
        assert_eq!(recorder.0.borrow().as_slice(), &[temp_dir]);
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.contains("Opened log folder"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn explorer_command_uses_absolute_windows_explorer_path() {
        let dir = std::env::temp_dir().join("winmedic_explorer_cmd_test");
        let cmd = explorer_command(&dir).expect("resolve explorer.exe");
        let program = Path::new(cmd.get_program());

        assert!(
            program.is_absolute(),
            "explorer.exe path must be absolute, got {}",
            program.display()
        );
        assert_eq!(
            program
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase),
            Some("explorer.exe".to_string())
        );
        assert_eq!(
            program.parent(),
            Some(crate::utils::cmd::windows_root().as_path()),
            "explorer.exe must resolve inside the Windows directory, not System32 or app dir"
        );
        let args: Vec<&std::ffi::OsStr> = cmd.get_args().collect();
        assert_eq!(args, vec![dir.as_os_str()]);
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
        let victim = root.join("victim");
        let link = root.join("logs_link");
        std::fs::create_dir_all(&victim).unwrap();

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&victim)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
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
        assert!(
            !logs.exists(),
            "logs subdir must not be created inside an untrusted WinMedic root"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
