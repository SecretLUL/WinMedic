use super::*;
use crate::app::host::RecordingHost;
use crate::engine::ai_prompt::AiPromptContext;
use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::engine::scan_diff::ScanSnapshotStore;
use crate::safety::audit::AuditLogger;
use crate::utils::crash_report::Identity;
use crate::utils::test_tmp::TempDir;
use std::path::{Path, PathBuf};

const RELEASE_URL: &str = "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0";

fn sample_download() -> UpdateDownload {
    UpdateDownload {
        binary_name: "winmedic-v0.2.0.exe".into(),
        binary_url: "https://github.com/SecretLUL/WinMedic/releases/download/v0.2.0/winmedic-v0.2.0.exe".into(),
        checksum_url: "https://github.com/SecretLUL/WinMedic/releases/download/v0.2.0/winmedic-v0.2.0.exe.sha256".into(),
        size: 4_200_000,
    }
}

fn update_info(download: Option<UpdateDownload>) -> crate::utils::updater::UpdateInfo {
    crate::utils::updater::UpdateInfo {
        current_version: "0.1.0".into(),
        latest_version: "v0.2.0".into(),
        release_url: RELEASE_URL.into(),
        release_name: None,
        release_body: None,
        download,
    }
}

fn update_request(download: Option<UpdateDownload>) -> ConfirmRequest {
    ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "v0.2.0".into(),
        release_url: RELEASE_URL.into(),
        download,
    }
}

#[test]
fn default_app_is_inert_and_injected_host_builds_once() {
    let app = App::new();
    let host = &app.host;
    assert!(host.open_release_page("not a release url").is_ok());
    assert!(host.open_issue_form("not an issue url").is_ok());
    assert!(host.restore_registry("not a backup").is_ok());
    assert!(host.start_installed_update(Path::new("not an exe")).is_ok());
    assert!(host.copy_to_clipboard("inert-clipboard").is_ok());
    assert!(host.open_folder(Path::new("not a folder")).is_ok());
    assert!(!host.restore_point_service().is_live() && !host.self_update_service().is_live());
    assert!(!host.persistence_enabled());
    assert!(!app.scan.snapshot_store.is_live() && !app.engine.creates_real_restore_points());
    assert!(!app.safety.audit_logger.is_live() && !app.engine.records_audit_log());

    // Confirming removal on a default App closes without scheduling real self-removal.
    let mut default_remove = App::new();
    default_remove.request_remove();
    default_remove.confirm_pending_action();
    assert!(default_remove.should_quit && !self_remove::requested());

    // Injecting a host at construction wires subsystems once without double startup construction.
    let dir = TempDir::new("host_single_construct");
    let recording = RecordingHost::shared();
    recording.set_persistence(true);
    recording.set_audit_logger(AuditLogger::with_dir_and_size(
        dir.path().to_path_buf(),
        1024 * 1024,
    ));
    recording.set_snapshot_store(ScanSnapshotStore::at_path(dir.join("snapshot.json")));

    let wired = App::with_host(recording.clone());
    assert_eq!(recording.engine_builds(), 1);
    assert_eq!(recording.list_backups_calls(), 1);
    assert!(wired.host.persistence_enabled());
    assert!(wired.scan.snapshot_store.is_live() && wired.safety.audit_logger.is_live());
    assert!(wired.engine.records_audit_log());
}

#[test]
fn confirm_request_variants_expose_structured_details_and_cache_remove_body() {
    let verifiable = update_request(Some(sample_download()));
    let browser_only = update_request(None);
    assert_ne!(verifiable.confirm_label(), browser_only.confirm_label());
    assert!(verifiable.body().join("\n").contains("winmedic-v0.2.0.exe"));
    let browser_body = browser_only.body().join("\n");
    assert!(
        browser_body.contains("v0.1.0")
            && browser_body.contains("v0.2.0")
            && browser_body.contains(RELEASE_URL)
    );

    for (kind, target, file) in [
        (BackupKind::Registry, r"HKCU\Test", r"C:\test.reg"),
        (
            BackupKind::FolderPermissions,
            r"C:\Windows",
            r"C:\acl.sddl.txt",
        ),
        (
            BackupKind::AbsentRegistryKey,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked",
            r"C:\blocked.absent.json",
        ),
    ] {
        let rollback = ConfirmRequest::Rollback {
            description: "Test Backup".into(),
            key_path: target.into(),
            file_path: file.into(),
            kind,
        };
        assert!(!rollback.title().is_empty() && !rollback.body().is_empty());
        assert_ne!(rollback.confirm_label(), rollback.dismiss_label());
    }

    let restart = ConfirmRequest::RestartRequired {
        issues: vec!["Reboot pending".into(), "Page file disabled".into()],
    };
    let restart_body = restart.body().join("\n");
    assert!(restart_body.contains("Reboot pending") && restart_body.contains("Page file disabled"));

    let winget_exe = Path::new(
        r"C:\Users\Test\AppData\Local\Microsoft\WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe\winmedic.exe",
    );
    let winget_body = ConfirmRequest::remove_body_for_exe(Some(winget_exe));
    assert!(winget_body.len() > ConfirmRequest::remove_body_for_exe(None).len());
    assert!(winget_body.iter().any(|l| l.contains("WinGet")));

    let mut app = App::new();
    app.request_remove();
    let cached = app.confirm_body().expect("precomputed body").to_vec();
    // Repeated read-only reads return the exact body built on open.
    assert_eq!(app.confirm_body(), Some(cached.as_slice()));
    let joined = cached.join("\n");
    let config_dir = AppConfig::config_path()
        .parent()
        .unwrap()
        .display()
        .to_string();
    let backup_parent = crate::safety::reg_backup::default_backup_dir()
        .parent()
        .unwrap()
        .display()
        .to_string();
    assert!(joined.contains(&config_dir) && joined.contains(&backup_parent));
    app.dismiss_confirm();
    assert!(app.confirm_body().is_none());
}

#[tokio::test]
async fn update_notice_and_install_dialog_state_transitions() {
    let mut app = App::new();
    app.available_update = Some(update_info(Some(sample_download())));
    app.show_update_notice();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::UpdateAvailable { download: Some(d), .. })
            if d.binary_name == "winmedic-v0.2.0.exe"
    ));

    app.dismiss_confirm();
    app.is_updating = true;
    app.show_update_notice();
    assert!(app.pending_confirm().is_none());

    let mut app = App::new();
    app.open_confirm(update_request(None));
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none() && !app.is_updating && app.status_message.is_some());

    let mut app = App::new();
    app.open_confirm(update_request(Some(sample_download())));
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none() && app.is_updating && app.status_message.is_some());

    let mut app = App::new();
    app.available_update = Some(update_info(Some(sample_download())));
    app.fall_back_to_browser(RELEASE_URL, "SHA256 mismatch");
    assert!(app.available_update.is_none());
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("SHA256 mismatch"))
    );
}

#[test]
fn restart_confirm_handles_success_refusal_and_dismiss() {
    let req = || ConfirmRequest::RestartRequired {
        issues: vec!["Page file disabled on every drive".to_string()],
    };

    // Inert confirm sets should_quit.
    let mut app = App::new();
    app.open_confirm(req());
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none() && app.should_quit);

    // Refused OS restart leaves window open and records failure reason.
    let host = RecordingHost::shared();
    host.set_restart_result(Err("shutdown.exe exited with code 1190".to_string()));
    let mut app = App::with_host(host.clone());
    app.open_confirm(req());
    app.confirm_pending_action();
    assert_eq!(host.restart_calls(), 1);
    assert!(!app.should_quit);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("1190"))
    );

    // Dismissing postpones without quitting.
    let mut app = App::new();
    app.open_confirm(req());
    app.dismiss_confirm();
    assert!(app.pending_confirm().is_none() && !app.should_quit && app.status_message.is_some());
}

#[test]
fn remove_flow_guards_busy_states_dismiss_and_disables_persistence() {
    // Removal is refused while any background task is running.
    let busy_states: [fn(&mut App); 4] = [
        |app| app.scan.is_scanning = true,
        |app| app.repair.is_fixing = true,
        |app| app.safety.is_restoring = true,
        |app| app.is_updating = true,
    ];
    for make_busy in busy_states {
        let mut app = App::new();
        make_busy(&mut app);
        app.request_remove();
        assert!(app.pending_confirm().is_none() && app.status_message.is_some());
    }

    // Dismissing removal changes nothing.
    let mut app = App::new();
    app.config.verbose_logging = true;
    app.request_remove();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::Remove)
    ));
    app.dismiss_confirm();
    assert!(app.config.verbose_logging && app.pending_confirm().is_none() && !app.should_quit);

    // Confirming removal invokes host once, disables all persistence, clears parked update, and quits.
    let dir = TempDir::new("remove_disables_persistence");
    let host = RecordingHost::shared();
    host.set_persistence(true);
    host.set_snapshot_store(ScanSnapshotStore::at_path(dir.join("snapshot.json")));
    let mut app = App::with_host(host.clone());
    app.update.restart_into = Some(PathBuf::from("winmedic-v9.9.9.exe"));

    app.request_remove();
    assert_eq!(host.removal_calls(), 0);
    app.confirm_pending_action();
    assert_eq!(host.removal_calls(), 1);
    assert!(app.should_quit);
    assert!(!app.host.persistence_enabled() && !app.scan.snapshot_store.is_live());
    assert_eq!(app.update.restart_into, None);
}

#[test]
fn copy_for_ai_uses_clipboard_seam_redacts_identity_and_resets_feedback() {
    let ctx = AiPromptContext {
        winmedic_version: "0.19.0".to_string(),
        windows_build: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
        architecture: "x64 (x86_64)".to_string(),
        identity: Identity {
            profile: r"C:\Users\SecretUser".to_string(),
            user: "SecretUser".to_string(),
            computer: "SECRET-BOX".to_string(),
            domain: String::new(),
        },
    };

    // Unscanned app refuses without touching clipboard.
    let host = RecordingHost::shared();
    let mut app = App::with_host(host.clone());
    assert!(app.copy_for_ai_with(&ctx).is_err() && !app.is_ai_copied());
    assert!(host.copied_texts().is_empty());

    // Scanned app redacts user/host identity and delivers prompt via host clipboard.
    app.scan.duration = Some(std::time::Duration::from_secs(12));
    app.issues = vec![
        Issue::new(
            "crash_gpu_tdr_resets",
            "crash_analysis",
            "Graphics driver reset on SECRET-BOX",
            "Hardware & Stability",
            Severity::Warning,
            RiskScore::Low,
            "Display Event 4101 occurred for SecretUser.",
            r"Log path: C:\Users\SecretUser\Desktop\dump.txt",
            "Update GPU driver.",
            vec!["By hand: Clean-install graphics driver.".to_string()],
        )
        .with_advice_only(),
    ];

    let prompt = app.copy_for_ai_with(&ctx).expect("prompt copied");
    assert!(app.is_ai_copied());
    assert!(!prompt.contains("SecretUser") && !prompt.contains("SECRET-BOX"));
    assert!(prompt.contains("%USERPROFILE%") && prompt.contains("<computer>"));
    assert_eq!(host.copied_texts(), vec![prompt]);

    app.clear_ai_copied_feedback();
    assert!(!app.is_ai_copied());

    host.set_clipboard_result(Err("clipboard busy".to_string()));
    assert!(app.copy_for_ai_with(&ctx).is_err() && !app.is_ai_copied());
}
