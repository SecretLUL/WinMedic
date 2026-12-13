use super::*;

/// A default-built [`App`] must not be able to reach the desktop. Accepting
/// a dialog used to open a browser window and raise a UAC prompt on whoever
/// ran the suite — several times per run, since more than one test accepts
/// one. The real actions are opt-in, and only the desktop front end opts in.
#[test]
fn a_default_app_cannot_reach_the_desktop() {
    let actions = App::new().system_actions;

    // The real launcher refuses anything that is not a github.com release
    // page; the inert one accepts everything, because it does nothing.
    assert!(
        (actions.open_release_page)("definitely not a release url").is_ok(),
        "App::new installed the real browser launcher"
    );
    assert_eq!(
        (actions.restore_registry)("definitely not a backup").as_deref(),
        Ok("Nothing was imported."),
        "App::new installed the real reg import"
    );
    // The real one fails to start a file that does not exist.
    assert!(
        (actions.start_installed_update)(std::path::Path::new("definitely not an exe")).is_ok(),
        "App::new installed the real restart into an update"
    );
    assert!(
        !actions.restore_point.is_live(),
        "App::new installed the real restore point service"
    );
    assert!(
        !actions.self_update.is_live(),
        "App::new installed the real self-updater: accepting the update \
         dialog would download and replace an executable on this machine"
    );
    (actions.request_removal)();
    assert!(
        !self_remove::requested(),
        "App::new installed the real removal of WinMedic from this PC"
    );
    assert!(
        !actions.persist_scan_state,
        "App::new was allowed to write to %APPDATA%: ticking a checkbox in \
         a test would overwrite the developer's own last scan"
    );
    assert!(
        !actions.persist_config,
        "App::new was allowed to write config.json: changing a setting in \
         a test would overwrite the developer's own settings"
    );
    assert!(
        actions
            .copy_to_clipboard("never-touches-os-clipboard")
            .is_ok(),
        "App::new must keep clipboard inert"
    );
    assert!(
        !App::new().scan.snapshot_store.is_live(),
        "App::new must keep ScanSnapshotStore inert"
    );
}

/// And the front end that does opt in gets all of it, persistence
/// included: a real run has to remember its findings across restarts.
#[test]
fn the_desktop_front_end_gets_the_real_machine() {
    let mut app = App::new();
    app.enable_real_system_actions();

    assert!(app.system_actions.restore_point.is_live());
    assert!(app.system_actions.self_update.is_live());
    assert!(app.system_actions.persist_scan_state);
    assert!(app.system_actions.persist_config);
    assert!(app.scan.snapshot_store.is_live());
    assert!(app.safety.audit_logger.is_live());
    assert!(app.engine.records_audit_log());
}

/// The engine an [`App`] hands a repair run must inherit that inertness —
/// `Checkpoint-Computer` is the one thing `run_repairs` does before any
/// module gets a turn.
#[test]
fn a_default_app_repairs_without_creating_restore_points() {
    assert!(!App::new().engine.creates_real_restore_points());
}

/// Neither the app nor its engine records anything by default: the scans,
/// repairs and rollbacks of `cargo test` used to end up in the
/// developer's own `%APPDATA%\WinMedic\logs\audit.log`.
#[test]
fn a_default_app_writes_no_audit_log() {
    let app = App::new();

    assert!(!app.safety.audit_logger.is_live());
    assert!(!app.engine.records_audit_log());
}

/// Confirming the update dialog reports success without anything opening.
#[test]
fn confirming_the_update_dialog_opens_nothing_by_default() {
    let mut app = App::new();
    app.pending_confirm = Some(ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        download: None,
    });

    app.confirm_pending_action();

    assert!(app.pending_confirm.is_none());
    assert_eq!(
        app.status_message,
        Some("Opened the GitHub release page in your browser.".to_string())
    );
}

/// A download pair pointing at the real release path, for dialog tests.
fn a_download() -> UpdateDownload {
    UpdateDownload {
        binary_name: "winmedic-v0.2.0.exe".to_string(),
        binary_url:
            "https://github.com/SecretLUL/WinMedic/releases/download/v0.2.0/winmedic-v0.2.0.exe"
                .to_string(),
        checksum_url:
            "https://github.com/SecretLUL/WinMedic/releases/download/v0.2.0/winmedic-v0.2.0.exe.sha256"
                .to_string(),
        size: 4_200_000,
    }
}

fn update_request(download: Option<UpdateDownload>) -> ConfirmRequest {
    ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        download,
    }
}

/// The button has to say which of the two things it does, because they are
/// very different things: one opens a web page, the other replaces the
/// executable the user runs as Administrator.
#[test]
fn the_dialog_offers_an_install_only_when_the_release_can_be_verified() {
    let verifiable = update_request(Some(a_download()));
    assert_eq!(verifiable.confirm_label(), "Download and restart");
    let body = verifiable.body().join("\n");
    assert!(body.contains("winmedic-v0.2.0.exe"), "{}", body);
    assert!(body.contains("SHA256"), "{}", body);
    // What happens if it does not verify is part of the offer, not a
    // surprise afterwards.
    assert!(body.contains("nothing is replaced"), "{}", body);

    let unverifiable = update_request(None);
    assert_eq!(
        unverifiable.confirm_label(),
        "Open the release page in a browser"
    );
    let body = unverifiable.body().join("\n");
    assert!(body.contains("publishes no checksum"), "{}", body);
    assert!(body.contains("https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"));
}

/// The parked notice has to carry the download with it, or pressing [U]
/// would silently downgrade an installable update to the browser flow.
#[test]
fn the_parked_notice_keeps_the_download_it_was_offered_with() {
    let mut app = App::new();
    app.available_update = Some(crate::utils::updater::UpdateInfo {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        release_name: None,
        release_body: None,
        download: Some(a_download()),
    });

    app.show_update_notice();

    match app.pending_confirm {
        Some(ConfirmRequest::UpdateAvailable {
            download: Some(ref download),
            ..
        }) => assert_eq!(download.binary_name, "winmedic-v0.2.0.exe"),
        other => panic!("expected an installable update notice, got {:?}", other),
    }
}

/// Reopening the dialog mid-install would offer a second download onto the
/// same staging file.
#[test]
fn the_notice_does_not_reopen_while_an_install_is_running() {
    let mut app = App::new();
    app.available_update = Some(crate::utils::updater::UpdateInfo {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        release_name: None,
        release_body: None,
        download: Some(a_download()),
    });
    app.is_updating = true;

    app.show_update_notice();

    assert!(app.pending_confirm.is_none());
}

/// Accepting an installable update starts a background job rather than
/// blocking the frame, and says so while it runs.
#[tokio::test]
async fn accepting_an_installable_update_starts_a_background_install() {
    let mut app = App::new();
    app.pending_confirm = Some(update_request(Some(a_download())));

    app.confirm_pending_action();

    assert!(app.pending_confirm.is_none());
    assert!(app.is_updating, "the install was not marked as running");
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("Downloading WinMedic v0.2.0")),
        "{:?}",
        app.status_message
    );
    // The default app's updater is inert, so nothing was downloaded — the
    // failure arrives as an event and is asserted in `events`.
}

/// Every way an install can fail ends in the same place: a working WinMedic,
/// the release page open, and the reason on screen.
#[test]
fn the_browser_fallback_states_why_the_install_did_not_happen() {
    let mut app = App::new();
    app.available_update = Some(crate::utils::updater::UpdateInfo {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        release_name: None,
        release_body: None,
        download: Some(a_download()),
    });

    app.fall_back_to_browser(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0",
        "SHA256 mismatch",
    );

    let message = app.status_message.clone().unwrap();
    assert!(message.contains("SHA256 mismatch"), "{}", message);
    assert!(message.contains("release page"), "{}", message);
    assert!(app.available_update.is_none(), "[U] still offers it");
}

#[test]
fn test_confirm_request_rollback() {
    let req = ConfirmRequest::Rollback {
        description: "Test Backup".to_string(),
        key_path: "HKCU\\Test".to_string(),
        file_path: "C:\\test.reg".to_string(),
    };
    assert_eq!(req.title(), "RESTORE REGISTRY BACKUP?");
    assert_eq!(req.confirm_label(), "Restore");
    assert_eq!(req.dismiss_label(), "Cancel");
    assert!(!req.body().is_empty());
}

#[test]
fn test_confirm_request_update_available() {
    let req = ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".to_string(),
        latest_version: "v0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        download: None,
    };
    assert_eq!(req.title(), "NEW WINMEDIC UPDATE AVAILABLE");
    assert_eq!(req.confirm_label(), "Open the release page in a browser");
    assert_eq!(req.dismiss_label(), "Remind me later");
    let body = req.body().join("\n");
    assert!(body.contains("v0.1.0"));
    assert!(body.contains("v0.2.0"));
    assert!(body.contains("https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"));
}

#[test]
fn test_confirm_request_restart_required() {
    let req = ConfirmRequest::RestartRequired {
        issues: vec![
            "System reboot pending after updates".to_string(),
            "Page file disabled on every drive".to_string(),
        ],
    };
    assert_eq!(req.title(), "SYSTEM RESTART REQUIRED");
    assert_eq!(req.confirm_label(), "Restart now");
    assert_eq!(req.dismiss_label(), "Later");
    let body = req.body().join("\n");
    assert!(body.contains("System reboot pending after updates"));
    assert!(body.contains("Page file disabled on every drive"));
    assert!(body.starts_with("Restarting Windows finishes:"));
    assert!(body.ends_with("Restart Windows now?"));
}

#[test]
fn test_confirm_restart_action_in_inert_mode() {
    let mut app = App::new();
    app.pending_confirm = Some(ConfirmRequest::RestartRequired {
        issues: vec!["System reboot pending after updates".to_string()],
    });

    app.confirm_pending_action();

    assert!(app.pending_confirm.is_none());
    assert!(app.should_quit);
}

/// A restart Windows refused leaves the window open and says why.
#[test]
fn a_refused_restart_keeps_the_window_open() {
    let mut app = App::new();
    app.system_actions.restart_system = || Err("shutdown.exe exited with code 1190".to_string());
    app.pending_confirm = Some(ConfirmRequest::RestartRequired {
        issues: vec!["Page file disabled on every drive".to_string()],
    });

    app.confirm_pending_action();

    assert!(!app.should_quit);
    assert_eq!(
        app.status_message.as_deref(),
        Some("System restart failed: shutdown.exe exited with code 1190")
    );
}

/// One click and one answer: the dialog says what goes and where it
/// is, and confirming it closes the window with the removal noted.
#[test]
fn confirming_the_removal_notes_it_and_closes_the_window() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NOTED: AtomicUsize = AtomicUsize::new(0);

    let mut app = App::new();
    app.system_actions.request_removal = || {
        NOTED.fetch_add(1, Ordering::SeqCst);
    };
    app.system_actions.persist_config = true;
    app.system_actions.persist_scan_state = true;
    app.update.restart_into = Some(std::path::PathBuf::from("winmedic-v9.9.9.exe"));

    app.request_remove();
    let request = app.pending_confirm.clone().expect("the button did not ask");
    assert_eq!(request.title(), "REMOVE WINMEDIC FROM THIS PC?");
    let body = request.body().join("\n");
    let backups = crate::safety::reg_backup::default_backup_dir();
    for named in [
        "the program: ",
        "the background scan task",
        &AppConfig::config_path()
            .parent()
            .unwrap()
            .display()
            .to_string(),
        &backups.parent().unwrap().display().to_string(),
        "can no longer be undone",
        "restore points stay",
    ] {
        assert!(
            body.contains(named),
            "the dialog does not name {named}: {body}"
        );
    }
    assert_eq!(NOTED.load(Ordering::SeqCst), 0, "removed before the answer");

    app.confirm_pending_action();

    assert_eq!(NOTED.load(Ordering::SeqCst), 1);
    assert!(app.should_quit, "the window stays open");
    // What the window writes on its way out would land in the folders
    // `main` is about to delete, and bring them back.
    assert!(!app.system_actions.persist_config);
    assert!(!app.system_actions.persist_scan_state);
    assert_eq!(
        app.update.restart_into, None,
        "it would restart into an update"
    );
}

/// The default app's removal does nothing, like its other actions.
#[test]
fn a_default_app_removes_nothing() {
    let mut app = App::new();
    app.request_remove();
    app.confirm_pending_action();

    assert!(app.should_quit);
    assert!(
        !self_remove::requested(),
        "App::new installed the real removal: `main` would delete WinMedic's \
         folders, registry key and executable after this test run"
    );
}

/// Closing the window ends a repair halfway and throws a download away.
#[test]
fn the_removal_is_not_offered_while_winmedic_works() {
    let busy: [fn(&mut App); 4] = [
        |app| app.scan.is_scanning = true,
        |app| app.repair.is_fixing = true,
        |app| app.safety.is_restoring = true,
        |app| app.is_updating = true,
    ];
    for make_busy in busy {
        let mut app = App::new();
        make_busy(&mut app);

        app.request_remove();

        assert!(app.pending_confirm.is_none());
        assert_eq!(
            app.status_message.as_deref(),
            Some("WinMedic is still working. Remove it once that has finished.")
        );
    }
}

#[test]
fn cancelling_the_removal_changes_nothing() {
    let mut app = App::new();
    app.config.helper_enabled = true;
    app.request_remove();

    app.dismiss_confirm();

    assert!(app.config.helper_enabled);
    assert!(app.pending_confirm.is_none());
    assert!(!app.should_quit);
}

#[test]
fn test_dismiss_restart_action_leaves_status_message() {
    let mut app = App::new();
    app.pending_confirm = Some(ConfirmRequest::RestartRequired {
        issues: vec!["System reboot pending after updates".to_string()],
    });

    app.dismiss_confirm();

    assert!(app.pending_confirm.is_none());
    assert!(!app.should_quit);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("Restart postponed"))
    );
}

#[test]
fn remove_body_reports_winget_package_and_caches_in_request_remove() {
    let winget_exe = std::path::Path::new(
        r"C:\Users\Test\AppData\Local\Microsoft\WinGet\Packages\SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe\winmedic.exe",
    );
    let body = ConfirmRequest::remove_body_for_exe(Some(winget_exe));
    assert!(
        body.iter().any(|l| l.contains("WinGet's entry")),
        "expected WinGet line in {:?}",
        body
    );

    let mut app = App::new();
    app.request_remove();
    assert!(
        app.overlays.cached_remove_body.is_some(),
        "request_remove must precompute and cache Remove body"
    );
    let cached = app.overlays.cached_remove_body.clone().unwrap();
    assert_eq!(app.confirm_body().as_deref(), Some(cached.as_slice()));

    app.dismiss_confirm();
    assert!(app.overlays.cached_remove_body.is_none());
}

#[test]
fn copy_for_ai_uses_clipboard_seam_redacts_identity_and_resets_feedback() {
    use crate::engine::ai_prompt::AiPromptContext;
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::utils::crash_report::Identity;
    use std::cell::RefCell;

    thread_local! {
        static COPIED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn spy_clipboard(text: &str) -> Result<(), String> {
        COPIED.with(|buf| buf.borrow_mut().push(text.to_string()));
        Ok(())
    }
    fn failing_clipboard(_text: &str) -> Result<(), String> {
        Err("clipboard busy".to_string())
    }

    COPIED.with(|buf| buf.borrow_mut().clear());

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

    // Unscanned app refuses cleanly without touching clipboard.
    let mut app = App::new();
    app.system_actions.copy_to_clipboard_fn = spy_clipboard;
    assert!(app.copy_for_ai_with(&ctx).is_err());
    assert!(!app.is_ai_copied());
    assert!(COPIED.with(|buf| buf.borrow().is_empty()));

    // Scanned app writes redacted prompt via seam and sets calm feedback.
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

    let prompt = app
        .copy_for_ai_with(&ctx)
        .expect("copy_for_ai_with should succeed");
    assert!(app.is_ai_copied());
    assert!(!prompt.contains("SecretUser"));
    assert!(!prompt.contains("SECRET-BOX"));
    assert!(prompt.contains("%USERPROFILE%"));
    assert!(prompt.contains("<computer>"));
    assert_eq!(COPIED.with(|buf| buf.borrow().len()), 1);
    assert_eq!(COPIED.with(|buf| buf.borrow()[0].clone()), prompt);

    // State change clears feedback cleanly.
    app.clear_ai_copied_feedback();
    assert!(!app.is_ai_copied());

    // Clipboard failure surfaces error and leaves feedback off.
    app.system_actions.copy_to_clipboard_fn = failing_clipboard;
    let err = app.copy_for_ai_with(&ctx).unwrap_err();
    assert!(err.contains("clipboard busy"), "{err}");
    assert!(!app.is_ai_copied());
}
