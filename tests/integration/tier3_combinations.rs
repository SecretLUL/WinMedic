use crate::common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{Sender, channel};
use tokio_util::sync::CancellationToken;

use common::{
    DISM_ANALYZE_ENGLISH_RECLAIMABLE, GITHUB_RELEASE_NEWER_JSON, ProgrammableMockRunner,
    TempWorkspace, dism_analyze_clean, sandboxed_cleaner, sandboxed_cleaner_with_workspace,
    sandboxed_engine_14,
};
use winmedic::app::App;
use winmedic::engine::exit_code;
use winmedic::engine::issue::{Issue, RiskScore, Severity};
use winmedic::engine::runner::{DiagnosticEngine, RepairEvent, RepairOptions, ScanEvent};
use winmedic::modules::system_cleaner::{CleanerPaths, SystemCleanerModule};
use winmedic::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, Repaired};
use winmedic::utils::cmd::{CmdOutput, MockCommandRunner};
use winmedic::utils::updater::check_for_update;

// ============================================================================
// TIER 3: Cross-Module Integration Contracts
// ============================================================================

#[tokio::test]
async fn test_tier3_scan_cleaner_and_updater_startup_flow() {
    let ws = TempWorkspace::new("tier3_scan_updater");
    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English",
        CmdOutput::ok(DISM_ANALYZE_ENGLISH_RECLAIMABLE),
    );
    runner.set_response("curl.exe", CmdOutput::ok(GITHUB_RELEASE_NEWER_JSON));

    let engine = Arc::new(sandboxed_engine_14(&ws, runner.clone()));
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();

    // 1. Run diagnostic scan
    let scan_engine = engine.clone();
    let scan_tx = tx.clone();
    let scan_cancel = cancel.clone();
    let scan_handle = tokio::spawn(async move { scan_engine.run_scan(scan_tx, scan_cancel).await });

    // 2. Concurrently check for updates
    let runner_clone = runner.clone();
    let update_handle = tokio::spawn(async move {
        check_for_update(&*runner_clone, "0.1.0", Duration::from_secs(5)).await
    });
    drop(tx);

    let mut event_count = 0;
    while let Some(_evt) = rx.recv().await {
        event_count += 1;
    }

    let issues = scan_handle.await.unwrap();
    let update = update_handle.await.unwrap();

    assert!(event_count > 0);
    assert!(!issues.is_empty());
    assert!(update.is_some());
    assert_eq!(update.unwrap().latest_version, "v0.2.0");
}

#[tokio::test]
async fn test_tier3_engine_full_scan_dry_run_then_real_repair_lifecycle() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Explorer Reported Size of Component Store : 10.00 GB\n\
             Number of Reclaimable Packages : 2\n\
             Component Store Cleanup Recommended : Yes\n",
        ),
    );
    mock.add_response("StartComponentCleanup", CmdOutput::ok("Success"));
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 0\n"),
    );

    let ws = TempWorkspace::new("tier3_engine_lifecycle");
    let engine = sandboxed_engine_14(&ws, Arc::new(mock));

    let (tx, mut rx) = channel::<ScanEvent>(100);
    let cancel = CancellationToken::new();
    let collector = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(evt) = rx.recv().await {
            events.push(evt);
        }
        events
    });

    let mut detected_issues = engine.run_scan(tx, cancel.clone()).await;
    let events = collector.await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ScanEvent::ModuleStarted(id) if id == "system_cleaner"))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ScanEvent::ModuleFinished { module_id, .. } if module_id == "system_cleaner"))
    );
    assert!(detected_issues.iter().any(|i| i.id == "sys_clean_winsxs"));

    for issue in &mut detected_issues {
        issue.is_selected = issue.id == "sys_clean_winsxs";
    }

    // 1. Dry-run simulation must not mark the issue as fixed.
    let (dry_tx, mut dry_rx) = channel::<RepairEvent>(20);
    let dry_events_h = tokio::spawn(async move {
        let mut evts = Vec::new();
        while let Some(evt) = dry_rx.recv().await {
            evts.push(evt);
        }
        evts
    });
    let (succeeded, failed) = engine
        .run_repairs(
            &mut detected_issues,
            RepairOptions {
                dry_run: true,
                create_vss: false,
                verbose_logging: false,
            },
            dry_tx,
            cancel.clone(),
        )
        .await;
    let dry_evts = dry_events_h.await.unwrap();
    assert!(
        dry_evts
            .iter()
            .any(|e| matches!(e, RepairEvent::DryRunStarted { .. }))
    );
    assert_eq!((succeeded, failed), (1, 0));
    assert!(
        !detected_issues
            .iter()
            .find(|i| i.id == "sys_clean_winsxs")
            .unwrap()
            .is_fixed
    );

    // 2. Real repair executes StartComponentCleanup and marks the issue fixed.
    let (rep_tx, mut rep_rx) = channel::<RepairEvent>(20);
    let rep_events_h = tokio::spawn(async move {
        let mut evts = Vec::new();
        while let Some(evt) = rep_rx.recv().await {
            evts.push(evt);
        }
        evts
    });
    let (succeeded, failed) = engine
        .run_repairs(
            &mut detected_issues,
            RepairOptions {
                dry_run: false,
                create_vss: false,
                verbose_logging: false,
            },
            rep_tx,
            cancel,
        )
        .await;
    let rep_evts = rep_events_h.await.unwrap();
    assert!(rep_evts.iter().any(|e| matches!(
        e,
        RepairEvent::FixFinished {
            issue_id,
            result: Ok(Repaired::Changed(_))
        } if issue_id == "sys_clean_winsxs"
    )));
    assert_eq!((succeeded, failed), (1, 0));
    assert!(
        detected_issues
            .iter()
            .find(|i| i.id == "sys_clean_winsxs")
            .unwrap()
            .is_fixed
    );
}

#[tokio::test]
async fn test_tier3_triage_selection_winsxs_browser_with_dry_run() {
    let ws = TempWorkspace::new("tier3_dry_run");
    let f1 = ws.create_file(
        "AppData/Local/Google/Chrome/User Data/Default/Cache/data1",
        &[0xAA; 1000],
    );

    let mut issues = vec![
        Issue::new(
            "sys_clean_winsxs",
            "system_cleaner",
            "WinSxS Deep Clean",
            "System & Cache Cleaner",
            Severity::Warning,
            RiskScore::Medium,
            "Desc",
            "Details",
            "Fix",
            vec![],
        ),
        Issue::new(
            "sys_clean_browser_cache",
            "system_cleaner",
            "Browser Cache",
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::Low,
            "Desc",
            "Details",
            "Fix",
            vec![],
        ),
    ];

    issues[0].is_selected = true;
    issues[1].is_selected = true;

    let runner = Arc::new(ProgrammableMockRunner::new());
    let cleaner = sandboxed_cleaner_with_workspace(&ws, runner);
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();
    let options = RepairOptions {
        create_vss: false,
        dry_run: true,
        verbose_logging: false,
    };

    let mut dry_run_started = false;
    let fix_handle = tokio::spawn(async move {
        let res = engine.run_repairs(&mut issues, options, tx, cancel).await;
        (issues, res)
    });

    while let Some(evt) = rx.recv().await {
        if let RepairEvent::DryRunStarted { .. } = evt {
            dry_run_started = true;
        }
    }

    let (repaired_issues, (fixed, failed)) = fix_handle.await.unwrap();
    assert!(dry_run_started);
    assert_eq!(fixed, 2);
    assert_eq!(failed, 0);

    // In dry-run, issues remain is_fixed = false and files are untouched.
    assert!(!repaired_issues[0].is_fixed);
    assert!(!repaired_issues[1].is_fixed);
    assert!(f1.exists());
}

#[tokio::test]
async fn test_tier3_triage_selection_logs_temp_with_real_fix() {
    let ws = TempWorkspace::new("tier3_real_fix");
    let _dir = ws.create_dir("Logs");
    let log_file = ws.create_file("Logs/setup.log", &[0xBB; 2000]);
    // The payload the repair is expected to remove, inside the sandbox.
    let temp_payload = ws.create_file("Windows/SystemTemp/svc.tmp", &[0xAA; 1500]);

    let mut issues = vec![Issue::new(
        "sys_clean_system_temp",
        "system_cleaner",
        "Extended system temp directories",
        "System & Cache Cleaner",
        Severity::Info,
        RiskScore::Low,
        "Desc",
        "Details",
        "Fix",
        vec![],
    )];
    issues[0].is_selected = true;

    // This is a *real* (non-dry-run) repair, and the system temp fix deletes
    // files. The engine therefore gets a cleaner rooted in the sandbox — built
    // from `DiagnosticEngine::with_runner` it would empty the test machine's own
    // %SystemRoot%\SystemTemp.
    let runner = Arc::new(ProgrammableMockRunner::new());
    let cleaner = SystemCleanerModule::with_runner_and_paths(
        ModuleConfig::default(),
        runner,
        CleanerPaths::rooted_at(ws.path()),
    );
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

    let (repaired_issues, (fixed, _failed)) = fix_handle.await.unwrap();
    assert_eq!(fixed, 1);
    assert!(repaired_issues[0].is_fixed);
    // Only the system temp was swept; the unrelated log file survives.
    assert!(!temp_payload.exists());
    assert!(log_file.exists());
}

#[tokio::test]
async fn test_tier3_multi_module_scan_parallelism() {
    let ws = TempWorkspace::new("tier3_parallel_scan");
    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response_for_cmd_and_args(
        "dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English",
        CmdOutput::ok(dism_analyze_clean()),
    );

    let engine = sandboxed_engine_14(&ws, runner);
    let expected_modules = engine.modules().len();
    assert!(expected_modules > 1);
    let (tx, mut rx) = channel(100);
    let cancel = CancellationToken::new();

    let scan_handle = tokio::spawn(async move { engine.run_scan(tx, cancel).await });

    let mut finished_modules = 0;
    while let Some(evt) = rx.recv().await {
        if let ScanEvent::ModuleFinished { .. } = evt {
            finished_modules += 1;
        }
    }

    let _issues = scan_handle.await.unwrap();
    assert_eq!(finished_modules, expected_modules);
}

/// `create_vss: true` used to run `Checkpoint-Computer` on the machine running
/// the suite — up to a minute per run, and a real restore point when elevated.
/// The engine now only asks Windows for one if the caller installed a live
/// `RestorePointService`, which no test does; the events below are still
/// emitted, so this keeps testing the wiring it always tested.
#[tokio::test]
async fn test_tier3_system_cleaner_vss_enabled_repair() {
    let runner = Arc::new(ProgrammableMockRunner::new());
    runner.set_response("powershell.exe", CmdOutput::ok(""));

    let mut issues = vec![Issue::new(
        "sys_clean_recycle_bin",
        "system_cleaner",
        "Recycle Bin",
        "System & Cache Cleaner",
        Severity::Info,
        RiskScore::High,
        "Desc",
        "Details",
        "Fix",
        vec![],
    )];
    issues[0].is_selected = true;

    let (_ws, cleaner) = sandboxed_cleaner("tier3_vss_enabled", runner);
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();
    let options = RepairOptions {
        create_vss: true,
        dry_run: false,
        verbose_logging: false,
    };

    let fix_handle = tokio::spawn(async move {
        let res = engine.run_repairs(&mut issues, options, tx, cancel).await;
        (issues, res)
    });

    let mut vss_started = false;
    let mut vss_completed = false;
    while let Some(evt) = rx.recv().await {
        match evt {
            RepairEvent::VssStarted => vss_started = true,
            RepairEvent::VssCompleted { .. } => vss_completed = true,
            _ => {}
        }
    }

    let (repaired_issues, _) = fix_handle.await.unwrap();
    assert!(vss_started);
    assert!(vss_completed);
    assert!(repaired_issues[0].is_fixed);
}

#[tokio::test]
async fn test_tier3_system_cleaner_vss_disabled_repair() {
    let runner = Arc::new(ProgrammableMockRunner::new());
    let mut issues = vec![Issue::new(
        "sys_clean_recycle_bin",
        "system_cleaner",
        "Recycle Bin",
        "System & Cache Cleaner",
        Severity::Info,
        RiskScore::High,
        "Desc",
        "Details",
        "Fix",
        vec![],
    )];
    issues[0].is_selected = true;

    let (_ws, cleaner) = sandboxed_cleaner("tier3_vss_disabled", runner);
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

    let mut vss_seen = false;
    while let Some(evt) = rx.recv().await {
        if let RepairEvent::VssStarted = evt {
            vss_seen = true;
        }
    }

    let _ = fix_handle.await.unwrap();
    assert!(!vss_seen);
}

/// A module whose check is refused, as when Windows turns down its query.
struct RefusedCheck;

#[async_trait::async_trait]
impl DiagnosticModule for RefusedCheck {
    fn id(&self) -> &'static str {
        "refused_check"
    }
    fn name(&self) -> &'static str {
        "Refused check"
    }
    fn description(&self) -> &'static str {
        ""
    }
    fn icon(&self) -> &'static str {
        ""
    }
    async fn scan(
        &self,
        _progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        Err("the query was refused".to_string())
    }
    async fn fix(
        &self,
        _issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        Err("nothing to repair".to_string())
    }
}

#[tokio::test]
async fn test_tier3_refused_check_exits_incomplete_not_clean() {
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(RefusedCheck)]);
    let (tx, mut rx) = channel(50);
    let scan_handle =
        tokio::spawn(async move { engine.run_scan(tx, CancellationToken::new()).await });

    // main.rs counts these to build the exit code.
    let mut failed_modules = 0;
    while let Some(evt) = rx.recv().await {
        if let ScanEvent::ModuleFailed { .. } = evt {
            failed_modules += 1;
        }
    }

    let issues = scan_handle.await.unwrap();
    assert!(issues.is_empty());
    assert_eq!(failed_modules, 1);
    // Nothing is open, but the check never ran: that must not read as healthy.
    assert_eq!(
        exit_code::from_issues(&issues, 0, failed_modules),
        exit_code::INCOMPLETE
    );
}

#[tokio::test]
async fn test_tier3_scan_cancellation_during_system_cleaner() {
    let ws = TempWorkspace::new("tier3_scan_cancel");
    let runner = Arc::new(ProgrammableMockRunner::new());
    let engine = sandboxed_engine_14(&ws, runner);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();

    // Cancel immediately
    cancel.cancel();

    let scan_handle = tokio::spawn(async move { engine.run_scan(tx, cancel).await });

    let mut scan_cancelled = false;
    while let Some(evt) = rx.recv().await {
        if let ScanEvent::ScanCancelled { .. } = evt {
            scan_cancelled = true;
        }
    }

    let issues = scan_handle.await.unwrap();
    assert!(scan_cancelled);
    assert!(issues.is_empty());
}

#[tokio::test]
async fn test_tier3_repair_cancellation_between_cleaner_fixes() {
    let mut issues = vec![
        Issue::new(
            "i1",
            "system_cleaner",
            "T1",
            "C",
            Severity::Info,
            RiskScore::Low,
            "D",
            "T",
            "F",
            vec![],
        ),
        Issue::new(
            "i2",
            "system_cleaner",
            "T2",
            "C",
            Severity::Info,
            RiskScore::Low,
            "D",
            "T",
            "F",
            vec![],
        ),
    ];
    issues[0].is_selected = true;
    issues[1].is_selected = true;

    let runner = Arc::new(ProgrammableMockRunner::new());
    let (_ws, cleaner) = sandboxed_cleaner("tier3_repair_cancel", runner);
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();
    cancel.cancel(); // cancel before start

    let options = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };

    let fix_handle = tokio::spawn(async move {
        let res = engine.run_repairs(&mut issues, options, tx, cancel).await;
        (issues, res)
    });

    let mut cancelled = false;
    while let Some(evt) = rx.recv().await {
        if let RepairEvent::RepairsCancelled { .. } = evt {
            cancelled = true;
        }
    }

    let (repaired_issues, (fixed, _)) = fix_handle.await.unwrap();
    assert!(cancelled);
    assert_eq!(fixed, 0);
    assert!(!repaired_issues[0].is_fixed);
}

#[tokio::test]
async fn test_tier3_app_export_report_with_cleaner_issues() {
    let mut app = App::new();
    app.issues.push(Issue::new(
        "sys_clean_system_temp",
        "system_cleaner",
        "System Temp Files (50 MB)",
        "System & Cache Cleaner",
        Severity::Info,
        RiskScore::Low,
        "Desc",
        "Details",
        "Fix",
        vec![],
    ));

    let path = app.export_report().expect("report export should succeed");
    assert!(path.starts_with(std::env::temp_dir()));
    assert!(path.exists());
    let content = fs::read_to_string(&path).unwrap();
    assert!(content.contains("System Temp Files (50 MB)"));
    let _ = fs::remove_file(path);
}

#[tokio::test]
async fn test_tier3_mixed_cleaner_and_integrity_repairs() {
    let mut issues = vec![
        Issue::new(
            "integrity_dism",
            "system_integrity",
            "DISM corrupt",
            "System",
            Severity::Critical,
            RiskScore::Medium,
            "D",
            "T",
            "F",
            vec![],
        ),
        Issue::new(
            "sys_clean_shader_certs",
            "system_cleaner",
            "Shader Caches",
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::Low,
            "D",
            "T",
            "F",
            vec![],
        ),
    ];
    issues[0].is_selected = true;
    issues[1].is_selected = true;

    let ws = TempWorkspace::new("tier3_mixed_repairs");
    let runner = Arc::new(ProgrammableMockRunner::new());
    let engine = sandboxed_engine_14(&ws, runner);
    let (tx, mut rx) = channel(50);
    let cancel = CancellationToken::new();
    let options = RepairOptions {
        create_vss: false,
        dry_run: true,
        verbose_logging: false,
    };

    let fix_handle = tokio::spawn(async move {
        let res = engine.run_repairs(&mut issues, options, tx, cancel).await;
        (issues, res)
    });

    while let Some(_evt) = rx.recv().await {}

    let (_, (fixed, failed)) = fix_handle.await.unwrap();
    assert_eq!(fixed, 2);
    assert_eq!(failed, 0);
}
