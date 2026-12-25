use super::*;
use crate::app::host::RecordingHost;
use crate::app::test_helpers::test_issue;
use crate::engine::ai_prompt::AiPromptContext;
use crate::engine::issue::Severity;
use crate::engine::scan_diff::ScanSnapshotStore;
use crate::safety::audit::AuditLogger;
use crate::utils::crash_report::Identity;
use crate::utils::test_tmp::TempDir;
use std::path::Path;

const RELEASE_URL: &str = "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0";

#[test]
fn default_app_is_inert_and_injected_host_builds_once() {
    let app = App::new();
    let host = &app.host;
    assert!(host.open_release_page("x").is_ok() && host.open_issue_form("x").is_ok());
    assert!(host.restore_registry("x").is_ok() && host.open_folder(Path::new("x")).is_ok());
    assert!(!host.restore_point_service().is_live() && !host.persistence_enabled());
    assert!(!app.scan.snapshot_store.is_live() && !app.safety.audit_logger.is_live());

    let mut rm = App::new();
    rm.request_remove();
    rm.confirm_pending_action();
    assert!(rm.should_quit && !self_remove::requested());

    let dir = TempDir::new("host_single_construct");
    let rec = RecordingHost::shared();
    rec.set_persistence(true);
    rec.set_audit_logger(AuditLogger::with_dir_and_size(
        dir.path().to_path_buf(),
        1024 * 1024,
    ));
    rec.set_snapshot_store(ScanSnapshotStore::at_path(dir.join("snapshot.json")));
    let wired = App::with_host(rec.clone());
    assert_eq!((rec.engine_builds(), rec.list_backups_calls()), (1, 1));
    assert!(
        wired.host.persistence_enabled()
            && wired.scan.snapshot_store.is_live()
            && wired.safety.audit_logger.is_live()
    );
}

#[test]
fn rollback_kinds_and_winget_remove_body() {
    for (kind, target, file) in [
        (BackupKind::Registry, r"HKCU\Test", r"C:\t.reg"),
        (
            BackupKind::FolderPermissions,
            r"C:\Windows",
            r"C:\t.sddl.txt",
        ),
        (
            BackupKind::AbsentRegistryKey,
            r"HKLM\Test",
            r"C:\t.absent.json",
        ),
    ] {
        let req = ConfirmRequest::Rollback {
            description: "b".into(),
            key_path: target.into(),
            file_path: file.into(),
            kind,
        };
        assert!(
            !req.title().is_empty()
                && !req.body().is_empty()
                && req.confirm_label() != req.dismiss_label()
        );
    }
    let winget_exe = Path::new(
        r"C:\Users\Test\AppData\Local\Microsoft\WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe\winmedic.exe",
    );
    assert!(
        ConfirmRequest::remove_body_for_exe(Some(winget_exe))
            .iter()
            .any(|l| l.contains("winget uninstall"))
    );
}

#[test]
fn update_restart_and_remove_confirm_flows() {
    let host = RecordingHost::shared();
    let mut app = App::with_host(host.clone());
    app.available_update = Some(crate::utils::updater::UpdateInfo {
        current_version: "0.1.0".into(),
        latest_version: "v0.2.0".into(),
        release_url: RELEASE_URL.into(),
        release_name: None,
        release_body: None,
    });
    app.show_update_notice();
    app.confirm_pending_action();
    assert!(app.available_update.is_none() && host.opened_release_urls() == [RELEASE_URL]);

    let host = RecordingHost::shared();
    host.set_restart_result(Err("shutdown.exe exited with code 1190".into()));
    let mut rb = App::with_host(host.clone());
    rb.open_confirm(ConfirmRequest::RestartRequired {
        issues: vec!["x".into()],
    });
    rb.confirm_pending_action();
    assert!(host.restart_calls() == 1 && !rb.should_quit);

    // Removal blocked while busy; confirming disables persistence and quits.
    let mut busy = App::new();
    busy.repair.is_fixing = true;
    busy.request_remove();
    assert!(busy.pending_confirm().is_none());

    let dir = TempDir::new("remove_disables_persistence");
    let host = RecordingHost::shared();
    host.set_persistence(true);
    host.set_snapshot_store(ScanSnapshotStore::at_path(dir.join("snapshot.json")));
    let mut rm = App::with_host(host.clone());
    rm.request_remove();
    rm.dismiss_confirm();
    assert!(!rm.should_quit && host.removal_calls() == 0);
    rm.request_remove();
    rm.confirm_pending_action();
    assert!(
        host.removal_calls() == 1
            && rm.should_quit
            && !rm.host.persistence_enabled()
            && !rm.scan.snapshot_store.is_live()
    );
}

#[test]
fn copy_for_ai_redacts_identity_and_gates_clipboard() {
    let ctx = AiPromptContext {
        winmedic_version: "1.1.0".into(),
        windows_build: "Windows 11".into(),
        architecture: "x64".into(),
        identity: Identity {
            profile: r"C:\Users\SecretUser".into(),
            user: "SecretUser".into(),
            computer: "SECRET-BOX".into(),
            domain: String::new(),
        },
    };
    let host = RecordingHost::shared();
    let mut app = App::with_host(host.clone());
    assert!(app.copy_for_ai_with(&ctx).is_err() && host.copied_texts().is_empty());

    app.scan.duration = Some(std::time::Duration::from_secs(5));
    let mut issue =
        test_issue("crash_gpu_tdr_resets", "crash_analysis", Severity::Warning).with_advice_only();
    issue.title = "Reset on SECRET-BOX for SecretUser".into();
    issue.technical_details = r"C:\Users\SecretUser\dump.txt".into();
    app.issues = vec![issue];
    let prompt = app.copy_for_ai_with(&ctx).unwrap();
    assert!(app.is_ai_copied() && !prompt.contains("SecretUser") && !prompt.contains("SECRET-BOX"));

    host.set_clipboard_result(Err("busy".into()));
    assert!(app.copy_for_ai_with(&ctx).is_err() && !app.is_ai_copied());
}
