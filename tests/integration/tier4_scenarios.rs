use crate::common;

use std::fs::File;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

use common::{
    DISM_ANALYZE_ENGLISH_RECLAIMABLE, DISM_ANALYZE_GERMAN_RECLAIMABLE, GITHUB_RELEASE_NEWER_JSON,
    ProgrammableMockRunner, TempWorkspace, sandboxed_cleaner, sandboxed_cleaner_with_workspace,
    sandboxed_engine_14,
};
use winmedic::app::{App, ConfirmRequest, TAB_SETTINGS};
use winmedic::config::{AppConfig, SettingId};
use winmedic::engine::exit_code;
use winmedic::engine::issue::{Issue, RiskScore, Severity};
use winmedic::engine::runner::{DiagnosticEngine, RepairEvent, RepairOptions, ScanEvent};
use winmedic::modules::system_cleaner::{clean_log_dir_files, clean_path_contents};
use winmedic::modules::{DiagnosticModule, Repaired};
use winmedic::utils::cmd::CmdOutput;
use winmedic::utils::updater::check_for_update;

// ============================================================================
// SCENARIO 1: Full System Scan & Dry-Run Triage across all 17 modules (F2–F12)
// ============================================================================

#[tokio::test]
async fn test_scenario_1_full_system_scan_and_dry_run_triage() {
    let ws = TempWorkspace::new("scenario1_full_scan");

    // Populate sandboxed files under CleanerPaths::rooted_at(ws.path())
    let f_wudo = ws.create_file(
        "Windows/SoftwareDistribution/DeliveryOptimization/chunk.dat",
        &[0x11; 50000],
    );
    let f_chrome = ws.create_file(
        "AppData/Local/Google/Chrome/User Data/Default/Cache/c1",
        &[0x22; 30000],
    );
    let f_panther = ws.create_file("Windows/Panther/setupact.log", &[0x33; 20000]);
    let f_d3d = ws.create_file("AppData/Local/D3DSCache/shader.bin", &[0x44; 15000]);
    let f_temp = ws.create_file("Windows/SystemTemp/temp1.tmp", &[0x55; 10000]);

    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English",
        CmdOutput::ok(DISM_ANALYZE_ENGLISH_RECLAIMABLE),
    );
    runner.set_response("powershell.exe", CmdOutput::ok(""));

    let engine = sandboxed_engine_14(&ws, runner.clone());
    let expected_modules = engine.modules().len();
    assert!(expected_modules > 1);
    let (tx, mut rx) = channel(100);
    let cancel = CancellationToken::new();

    // 1. Execute Full Parallel Scan
    let scan_tx = tx.clone();
    let scan_cancel = cancel.clone();
    let scan_handle = tokio::spawn(async move { engine.run_scan(scan_tx, scan_cancel).await });
    drop(tx);

    let mut finished_modules = 0;
    while let Some(evt) = rx.recv().await {
        if let ScanEvent::ModuleFinished { .. } = evt {
            finished_modules += 1;
        }
    }

    let mut issues = scan_handle.await.unwrap();
    assert_eq!(finished_modules, expected_modules);
    assert!(!issues.is_empty());

    // 2. Triage state: verify issues present and select all
    for issue in issues.iter_mut() {
        issue.is_selected = true;
    }

    // 3. Dry-Run simulation against the same sandboxed engine (inert audit log & restore points)
    let (rep_tx, mut rep_rx) = channel(100);
    let rep_cancel = CancellationToken::new();
    let options = RepairOptions {
        create_vss: false,
        dry_run: true,
        verbose_logging: false,
    };

    let engine2 = sandboxed_engine_14(&ws, runner);
    let dry_run_handle = tokio::spawn(async move {
        let res = engine2
            .run_repairs(&mut issues, options, rep_tx, rep_cancel)
            .await;
        (issues, res)
    });

    let mut dry_run_event_seen = false;
    while let Some(evt) = rep_rx.recv().await {
        if let RepairEvent::DryRunStarted { .. } = evt {
            dry_run_event_seen = true;
        }
    }

    let (repaired, outcome) = dry_run_handle.await.unwrap();
    let (fixed, failed) = outcome.counts();
    assert!(dry_run_event_seen);
    assert_eq!(failed, 0);
    assert!(fixed > 0);

    // Verify simulation did NOT mark issues as fixed and did NOT delete files
    for issue in &repaired {
        assert!(!issue.is_fixed);
    }
    assert!(f_wudo.exists());
    assert!(f_chrome.exists());
    assert!(f_panther.exists());
    assert!(f_d3d.exists());
    assert!(f_temp.exists());
}

// ============================================================================
// SCENARIO 2: Selective Cleanup of Browser & Log Caches with Triage Deselection (F5, F6, F10, F11)
// ============================================================================

#[tokio::test]
async fn test_scenario_2_selective_cleanup_browser_and_logs() {
    let ws = TempWorkspace::new("scenario2_selective");

    let f_chrome = ws.create_file(
        "AppData/Local/Google/Chrome/User Data/Default/Cache/data_0",
        &[0xAA; 10000],
    );
    let f_log = ws.create_file("Windows/Panther/setup.log", &[0xBB; 20000]);
    let f_temp = ws.create_file("Windows/SystemTemp/preserve.tmp", &[0xCC; 50000]);

    // Setup issues representing the 3 categories
    let mut issues = vec![
        Issue::new(
            "sys_clean_browser_cache",
            "system_cleaner",
            "Browser Caches",
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::Low,
            "Desc",
            "Tech",
            "Fix",
            vec![],
        ),
        Issue::new(
            "sys_clean_setup_logs",
            "system_cleaner",
            "Setup Logs",
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::Low,
            "Desc",
            "Tech",
            "Fix",
            vec![],
        ),
        Issue::new(
            "sys_clean_system_temp",
            "system_cleaner",
            "System Temp",
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::Low,
            "Desc",
            "Tech",
            "Fix",
            vec![],
        ),
    ];

    // Granular selection in Triage: select Browser & Logs, deselect Temp
    issues[0].is_selected = true;
    issues[1].is_selected = true;
    issues[2].is_selected = false;

    let runner = Arc::new(ProgrammableMockRunner::new());
    let cleaner = sandboxed_cleaner_with_workspace(&ws, runner);
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();
    let options = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };

    let fix_handle = tokio::spawn(async move {
        let res = engine.run_repairs(&mut issues, options, tx, cancel).await;
        (issues, res)
    });
    while let Some(_evt) = rx.recv().await {}

    let (repaired, outcome) = fix_handle.await.unwrap();
    let (fixed, failed) = outcome.counts();
    assert_eq!(fixed, 2);
    assert_eq!(failed, 0);
    assert!(repaired[0].is_fixed);
    assert!(repaired[1].is_fixed);
    assert!(!repaired[2].is_fixed);

    assert!(!f_chrome.exists());
    assert!(!f_log.exists());
    // Unselected temp file remains intact!
    assert!(f_temp.exists());
}

// ============================================================================
// SCENARIO 3: Startup Check Triggering Update Modal & Confirmation Browser Launch (F13, F14, F15, F16)
// ============================================================================

#[tokio::test]
async fn test_scenario_3_startup_update_modal_and_confirm() {
    let runner = ProgrammableMockRunner::with_success("curl.exe", GITHUB_RELEASE_NEWER_JSON);

    // 1. Background check detects newer version.
    let info = check_for_update(&runner, "0.1.0", Duration::from_secs(5))
        .await
        .expect("expected newer release");
    assert_eq!(info.latest_version, "v0.2.0");

    // 2. A parked update never overwrites an active modal, and survives both
    //    dismissing and accepting unrelated dialogs.
    let mut app = App::new();
    app.config.check_for_updates = true;
    app.open_confirm(ConfirmRequest::Remove);
    app.available_update = Some(info.clone());
    app.process_background_events();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::Remove)
    ));

    app.dismiss_confirm();
    assert!(app.pending_confirm().is_none());
    assert!(app.available_update.is_some());

    app.open_confirm(ConfirmRequest::Remove);
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none());
    assert!(app.available_update.is_some());

    // 3. The user opens the update dialog deliberately; "Remind me later" keeps
    //    it parked, while confirming retires the notice without OS side effects.
    app.show_update_notice();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::UpdateAvailable {
            current_version,
            latest_version,
            ..
        }) if current_version == "0.1.0" && latest_version == "v0.2.0"
    ));

    app.dismiss_confirm();
    assert!(app.pending_confirm().is_none());
    assert!(app.available_update.is_some());

    app.show_update_notice();
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none());
    assert!(app.available_update.is_none());
}

// ============================================================================
// SCENARIO 4: Disabled Update Check Startup Verification & Settings Toggle Workflow (F13, F17)
// ============================================================================

#[tokio::test]
async fn test_scenario_4_disabled_update_check_workflow() {
    let mut app = App::new();
    app.config.check_for_updates = false;

    // Starting an update check while disabled is a no-op with no modal or parked update.
    app.start_update_check();
    app.process_background_events();
    assert!(app.available_update.is_none());
    assert!(app.pending_confirm().is_none());

    // User navigates to Settings tab and toggles automatic update checks ON.
    app.active_tab = TAB_SETTINGS;
    app.selected_setting_index = 3;
    assert_eq!(app.config.describe_id(SettingId::CheckForUpdates).1, "OFF");

    app.toggle_current_setting();
    assert!(app.config.check_for_updates);
    assert_eq!(app.config.describe_id(SettingId::CheckForUpdates).1, "ON");

    // Verify config round-trip persistence.
    let json = serde_json::to_string(&app.config).unwrap();
    let reloaded: AppConfig = serde_json::from_str(&json).unwrap();
    assert!(reloaded.check_for_updates);
}

// ============================================================================
// SCENARIO 5: Locked File Resilience during Browser, Temp, and Log Cleaning (F5, F6, F10, F11)
// ============================================================================

#[cfg(windows)]
#[test]
fn test_scenario_5_locked_file_resilience() {
    use std::os::windows::fs::OpenOptionsExt;

    let ws = TempWorkspace::new("scenario5_locked");
    let browser_dir = ws.create_dir("BrowserCache");
    let logs_dir = ws.create_dir("Logs");

    let locked_browser_file = ws.create_file("BrowserCache/locked_cache.dat", &[0x11; 4096]);
    let unlocked_browser_file = ws.create_file("BrowserCache/free_cache.dat", &[0x22; 2048]);
    let locked_log_file = ws.create_file("Logs/active_cbs.log", &[0x33; 8192]);
    let unlocked_log_file = ws.create_file("Logs/old_setup.log", &[0x44; 4096]);

    // Hold FILE_SHARE_NONE (share_mode(0)) so Windows refuses deletion of both locked files.
    let lock1 = File::options()
        .read(true)
        .share_mode(0)
        .open(&locked_browser_file)
        .expect("failed to acquire exclusive lock on locked_cache.dat");
    let lock2 = File::options()
        .read(true)
        .share_mode(0)
        .open(&locked_log_file)
        .expect("failed to acquire exclusive lock on active_cbs.log");

    let b_clean = clean_path_contents(&browser_dir);
    let l_clean = clean_log_dir_files(&logs_dir);

    drop(lock1);
    drop(lock2);

    // Unlocked files are deleted; locked files survive.
    assert!(!unlocked_browser_file.exists());
    assert!(locked_browser_file.exists());
    assert!(!unlocked_log_file.exists());
    assert!(locked_log_file.exists());

    // Exact byte and lock accounting: clean_path_contents counts skipped_locked;
    // clean_log_dir_files probes deletability upfront and leaves held logs untouched.
    assert_eq!(b_clean.deleted_files, 1);
    assert_eq!(b_clean.skipped_locked, 1);
    assert_eq!(b_clean.freed_bytes, 2048);

    assert_eq!(l_clean.deleted_files, 1);
    assert_eq!(l_clean.freed_bytes, 4096);
}

// ============================================================================
// SCENARIO 6: DISM Component Store Analysis & Cleanup Pipeline with German Locale (F2, F11, F12)
// ============================================================================

#[tokio::test]
async fn test_scenario_6_dism_german_locale_pipeline() {
    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English",
        CmdOutput::ok(DISM_ANALYZE_GERMAN_RECLAIMABLE),
    );
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /StartComponentCleanup /English",
        CmdOutput::ok("Der Vorgang wurde erfolgreich beendet."),
    );

    let (_sandbox, module) = sandboxed_cleaner("tier4_scenarios_278", runner.clone());

    // 1. Scan detects the WinSxS issue from German DISM output
    let issues = module.scan(None).await.expect("scan failed");
    let winsxs_issue = issues.iter().find(|i| i.id == "sys_clean_winsxs");
    assert!(winsxs_issue.is_some());
    let issue = winsxs_issue.unwrap();
    assert!(issue.title.contains("5 reclaimable packages"));
    assert!(issue.technical_details.contains("9.45 GB"));

    // 2. The repair executes StartComponentCleanup. DISM still reports the
    // same 5 packages afterwards: nothing to remove, which is no failure.
    let repaired = module.repair("sys_clean_winsxs", None).await;
    assert!(
        matches!(repaired, Ok(Repaired::NothingToRemove(_))),
        "{repaired:?}"
    );
    assert!(
        runner
            .calls_for("dism.exe")
            .iter()
            .any(|args| args.iter().any(|arg| arg == "/StartComponentCleanup"))
    );

    // 3. Post-repair exit code calculation
    let mut fixed_issues = issues.clone();
    fixed_issues[0].is_fixed = true;
    let exit = exit_code::from_issues(&fixed_issues, 0, 0);
    assert_eq!(exit, exit_code::OK);
}
