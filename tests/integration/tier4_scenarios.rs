use crate::common::{
    DISM_ANALYZE_GERMAN_RECLAIMABLE, GITHUB_RELEASE_NEWER_JSON, ProgrammableMockRunner,
    TempWorkspace, sandboxed_cleaner, sandboxed_cleaner_with_workspace,
};
use std::fs::File;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;
use winmedic::app::{App, ConfirmRequest};
use winmedic::engine::exit_code;
use winmedic::engine::issue::{Issue, RiskScore, Severity};
use winmedic::engine::runner::{DiagnosticEngine, RepairOptions};
use winmedic::modules::system_cleaner::{clean_log_dir_files, clean_path_contents};
use winmedic::modules::{DiagnosticModule, Repaired};
use winmedic::utils::cmd::CmdOutput;
use winmedic::utils::updater::check_for_update;

#[tokio::test]
async fn test_scenario_selective_cleanup_browser_and_logs() {
    let ws = TempWorkspace::new("scenario2_selective");
    let f_chrome = ws.create_file(
        "AppData/Local/Google/Chrome/User Data/Default/Cache/d0",
        &[0xAA; 1024],
    );
    let f_log = ws.create_file("Windows/Panther/setup.log", &[0xBB; 2048]);
    let f_temp = ws.create_file("Windows/SystemTemp/preserve.tmp", &[0xCC; 4096]);

    let make = |id, selected| {
        let mut i = Issue::new(
            id,
            "system_cleaner",
            id,
            "Cleaner",
            Severity::Info,
            RiskScore::Low,
            "D",
            "T",
            "F",
            vec![],
        );
        i.is_selected = selected;
        i
    };
    let mut issues = vec![
        make("sys_clean_browser_cache", true),
        make("sys_clean_setup_logs", true),
        make("sys_clean_system_temp", false),
    ];
    let cleaner = sandboxed_cleaner_with_workspace(&ws, Arc::new(ProgrammableMockRunner::new()));
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let (tx, _rx) = channel(16);
    let opts = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };
    let outcome = engine
        .run_repairs(&mut issues, opts, tx, CancellationToken::new())
        .await;
    assert_eq!(outcome.counts(), (2, 0));
    assert!(issues[0].is_fixed && issues[1].is_fixed && !issues[2].is_fixed);
    assert!(!f_chrome.exists() && !f_log.exists() && f_temp.exists());
}

#[tokio::test]
async fn test_scenario_update_modal_barrier() {
    let runner = ProgrammableMockRunner::with_success("curl.exe", GITHUB_RELEASE_NEWER_JSON);
    let info = check_for_update(&runner, "0.1.0", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(info.latest_version, "v0.2.0");

    let mut app = App::new();
    app.config.check_for_updates = false;
    app.start_update_check();
    app.process_background_events();
    assert!(app.available_update.is_none() && app.pending_confirm().is_none());

    // Parked update must never overwrite an active confirmation modal.
    app.open_confirm(ConfirmRequest::Remove);
    app.available_update = Some(info);
    app.process_background_events();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::Remove)
    ));
    app.dismiss_confirm();
    app.show_update_notice();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::UpdateAvailable { .. })
    ));
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none() && app.available_update.is_none());
}

#[cfg(windows)]
#[test]
fn test_scenario_locked_file_resilience() {
    use std::os::windows::fs::OpenOptionsExt;

    let ws = TempWorkspace::new("scenario5_locked");
    let (browser_dir, logs_dir) = (ws.create_dir("BrowserCache"), ws.create_dir("Logs"));
    let locked_b = ws.create_file("BrowserCache/locked.dat", &[0x11; 4096]);
    let free_b = ws.create_file("BrowserCache/free.dat", &[0x22; 2048]);
    let locked_l = ws.create_file("Logs/active.log", &[0x33; 8192]);
    let free_l = ws.create_file("Logs/old.log", &[0x44; 4096]);

    let l1 = File::options()
        .read(true)
        .share_mode(0)
        .open(&locked_b)
        .unwrap();
    let l2 = File::options()
        .read(true)
        .share_mode(0)
        .open(&locked_l)
        .unwrap();
    let b = clean_path_contents(&browser_dir);
    let l = clean_log_dir_files(&logs_dir);
    drop((l1, l2));

    assert!(!free_b.exists() && locked_b.exists() && !free_l.exists() && locked_l.exists());
    assert_eq!(
        (b.deleted_files, b.skipped_locked, b.freed_bytes),
        (1, 1, 2048)
    );
    assert_eq!((l.deleted_files, l.freed_bytes), (1, 4096));
}

#[tokio::test]
async fn test_scenario_dism_german_locale_pipeline() {
    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English",
        CmdOutput::ok(DISM_ANALYZE_GERMAN_RECLAIMABLE),
    );
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /StartComponentCleanup /English",
        CmdOutput::ok("Der Vorgang wurde erfolgreich beendet."),
    );
    let (_ws, module) = sandboxed_cleaner("tier4_scenarios_278", runner.clone());
    let mut issues = module.scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "sys_clean_winsxs"));
    let repaired = module.repair("sys_clean_winsxs", None).await;
    assert!(matches!(repaired, Ok(Repaired::NothingToRemove(_))));
    assert!(
        runner
            .calls_for("dism.exe")
            .iter()
            .any(|a| a.iter().any(|s| s == "/StartComponentCleanup"))
    );
    issues[0].is_fixed = true;
    assert_eq!(exit_code::from_issues(&issues, 0, 0), exit_code::OK);
}
