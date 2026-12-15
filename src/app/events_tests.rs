use super::*;
use crate::app::ConfirmRequest;
use crate::modules::{ModuleProgress, Repaired};
use crate::safety::audit::AuditLogger;
use crate::utils::debug_log::DebugTrace;
use crate::utils::self_update::{InstalledUpdate, SignatureStatus, UpdateFailure};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc::channel;

/// An app with a scan in flight, and the sender feeding it.
fn scanning_app() -> (App, tokio::sync::mpsc::Sender<ScanEvent>) {
    let mut app = App::new();
    let (tx, rx) = channel::<ScanEvent>(64);
    app.scan.event_rx = Some(rx);
    app.scan.is_scanning = true;
    app.scan.started_at = Some(std::time::Instant::now());
    (app, tx)
}

fn progress(module_id: &str, percent: u8, step: &str) -> ScanEvent {
    ScanEvent::ModuleProgressUpdate(ModuleProgress {
        module_id: module_id.to_string(),
        progress_percent: percent,
        current_step: step.to_string(),
        log_message: None,
    })
}

fn find<'a>(app: &'a App, id: &str) -> &'a ModuleScanProgress {
    app.scan
        .module_progress_list
        .iter()
        .find(|m| m.id == id)
        .expect("module is registered")
}

/// A verbose trace line is only a log line: it must neither reset the bar
/// of the module it came from nor restart the clock on the step it is on.
#[tokio::test]
async fn a_trace_line_leaves_the_bar_and_the_step_alone() {
    let (mut app, tx) = scanning_app();
    tx.send(progress(
        "storage",
        40,
        "Measuring junk & temp file size...",
    ))
    .await
    .unwrap();
    app.process_background_events();
    let since = find(&app, "storage").step_since;

    // The event the module's trace sink sends, as the scan receives it.
    let (trace_tx, mut trace_rx) = channel::<ModuleProgress>(8);
    DebugTrace::scan("storage", Some(trace_tx), true)
        .data("C:\\Windows\\Temp (directory)")
        .await;
    tx.send(ScanEvent::ModuleProgressUpdate(
        trace_rx.recv().await.unwrap(),
    ))
    .await
    .unwrap();
    app.process_background_events();

    let module = find(&app, "storage");
    assert_eq!(module.percent, 40);
    assert_eq!(module.step, "Measuring junk & temp file size...");
    assert_eq!(module.step_since, since, "and its clock keeps running");
    assert!(
        app.scan
            .log_messages
            .iter()
            .any(|line| line.ends_with("C:\\Windows\\Temp (directory)")),
        "the line still reaches the log: {:?}",
        app.scan.log_messages
    );
}

/// Every module keeps its own step, rather than all of them sharing one
/// line that showed whichever module reported most recently.
#[tokio::test]
async fn each_module_reports_its_own_step() {
    let (mut app, tx) = scanning_app();

    tx.send(progress(
        "system_cleaner",
        10,
        "Analysing the WinSxS store...",
    ))
    .await
    .unwrap();
    tx.send(progress("network", 20, "Testing DNS name resolution..."))
        .await
        .unwrap();
    app.process_background_events();

    assert_eq!(
        find(&app, "system_cleaner").step,
        "Analysing the WinSxS store..."
    );
    assert_eq!(find(&app, "network").step, "Testing DNS name resolution...");
}

/// The clock on a step measures the step, not the last event to arrive.
///
/// Modules re-send their current step as they emit log lines; restamping on
/// every one of those would reset the timer of the very step slow enough to
/// need it.
#[tokio::test]
async fn repeating_a_step_does_not_restart_its_clock() {
    let (mut app, tx) = scanning_app();

    tx.send(progress("system_cleaner", 10, "Analysing..."))
        .await
        .unwrap();
    app.process_background_events();
    let first = find(&app, "system_cleaner").step_since.expect("stamped");

    tx.send(progress("system_cleaner", 10, "Analysing..."))
        .await
        .unwrap();
    app.process_background_events();
    assert_eq!(find(&app, "system_cleaner").step_since, Some(first));

    tx.send(progress("system_cleaner", 22, "Checking the WUDO cache..."))
        .await
        .unwrap();
    app.process_background_events();
    assert!(
        find(&app, "system_cleaner").step_since > Some(first),
        "a genuinely new step does restart it"
    );
}

/// A module that gave up has stopped working and must stop looking busy.
#[tokio::test]
async fn a_failed_module_is_marked_finished() {
    let (mut app, tx) = scanning_app();

    tx.send(progress("event_log", 15, "Checking for BSOD minidumps..."))
        .await
        .unwrap();
    tx.send(ScanEvent::ModuleFailed {
        module_id: "event_log".to_string(),
        error: "access denied".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();

    let module = find(&app, "event_log");
    assert!(module.is_done, "it will not report again");
    assert_eq!(module.failure.as_deref(), Some("access denied"));
    assert_eq!(module.step_elapsed(), None, "and its clock has stopped");
}

/// The overall bar is the mean of the module bars, so it keeps moving even
/// while one module sits on a slow external command. The cleaner, whose
/// component store analysis is most of a scan, counts for more.
#[tokio::test]
async fn overall_progress_averages_the_modules_by_their_weight() {
    let (mut app, tx) = scanning_app();
    let weight = find(&app, "system_cleaner").weight as usize;
    assert!(weight > 1);
    assert_eq!(find(&app, "network").weight, 1);
    let total = app.scan.module_progress_list.len() - 1 + weight;

    tx.send(progress("system_cleaner", 10, "Analysing..."))
        .await
        .unwrap();
    tx.send(progress("network", 80, "Checking Winsock..."))
        .await
        .unwrap();
    app.process_background_events();

    assert_eq!(
        app.scan.overall_progress as usize,
        (10 * weight + 80) / total
    );
}

/// With every other check through and the analysis halfway, the bar is
/// not at 99%.
#[tokio::test]
async fn the_bar_still_has_room_while_only_the_cleaner_runs() {
    let (mut app, tx) = scanning_app();
    let ids: Vec<String> = app
        .scan
        .module_progress_list
        .iter()
        .map(|m| m.id.clone())
        .collect();
    for id in ids.iter().filter(|id| *id != "system_cleaner") {
        tx.send(progress(id, 100, "Done")).await.unwrap();
    }
    tx.send(progress("system_cleaner", 50, "Analysing..."))
        .await
        .unwrap();
    app.process_background_events();

    assert!(
        (70..=80).contains(&app.scan.overall_progress),
        "{}",
        app.scan.overall_progress
    );
}

// ------------------------------------------------------ in-place updates

/// An app whose audit log writes to a scratch directory instead of the
/// developer's own `%APPDATA%\\WinMedic\\logs`.
fn app_with_scratch_audit_log() -> (App, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "winmedic_events_audit_{}_{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut app = App::new();
    app.safety.audit_logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
    app.is_updating = true;
    (app, dir)
}

fn installed_update() -> InstalledUpdate {
    InstalledUpdate {
        installed: PathBuf::from(r"C:\Tools\winmedic.exe"),
        replaced: PathBuf::from(r"C:\Tools\winmedic.exe"),
        retired: PathBuf::from(r"C:\Tools\winmedic.exe.old-v0.2.0"),
        sha256: "a".repeat(64),
        signature: SignatureStatus::Unsigned,
    }
}

/// The process still running is the *old* build, so the new one is started
/// and this one closes: after "Download and restart" the user is running
/// the version they just installed.
#[tokio::test]
async fn an_installed_update_clears_the_notice_and_restarts_into_it() {
    static STARTED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

    let (mut app, dir) = app_with_scratch_audit_log();
    app.available_update = None;
    app.system_actions.start_installed_update = |exe| {
        *STARTED.lock().unwrap() = Some(exe.to_path_buf());
        Ok(())
    };

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.is_updating);
    assert!(app.available_update.is_none());
    let message = app.status_message.clone().unwrap();
    assert!(message.contains("v0.2.0"), "{}", message);
    assert!(message.contains("SHA256-verified"), "{}", message);
    assert_eq!(
        STARTED.lock().unwrap().as_deref(),
        Some(std::path::Path::new(r"C:\Tools\winmedic.exe"))
    );
    assert!(app.should_quit);

    // Replacing the binary is exactly the kind of change this tool records.
    let entry = app
        .safety
        .audit_entries
        .iter()
        .find(|e| e.action_type == "UPDATE")
        .expect("the install was not written to the audit log");
    assert_eq!(entry.status, "SUCCESS");
    assert!(entry.details.contains(&"a".repeat(64)));

    let _ = std::fs::remove_dir_all(dir);
}

/// A file that took the new release's name says so, the task and the Run
/// entry follow it, and the restart starts it under that name.
#[tokio::test]
async fn a_renamed_install_names_the_new_file_and_moves_the_background_entries() {
    static RETARGETED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
    static STARTED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

    let (mut app, dir) = app_with_scratch_audit_log();
    app.system_actions.reconcile_background = |_, exe| {
        *RETARGETED.lock().unwrap() = Some(exe.to_path_buf());
        Ok(())
    };
    app.system_actions.start_installed_update = |exe| {
        *STARTED.lock().unwrap() = Some(exe.to_path_buf());
        Ok(())
    };
    let mut installed = installed_update();
    installed.replaced = PathBuf::from(r"C:\Tools\winmedic-v0.1.0.exe");
    installed.installed = PathBuf::from(r"C:\Tools\winmedic-v0.2.0.exe");

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed),
        })
        .unwrap();
    app.process_background_events();

    let message = app.status_message.clone().unwrap();
    assert!(message.contains("as winmedic-v0.2.0.exe"), "{message}");
    assert_eq!(
        RETARGETED.lock().unwrap().as_deref(),
        Some(std::path::Path::new(r"C:\Tools\winmedic-v0.2.0.exe"))
    );
    assert_eq!(
        STARTED.lock().unwrap().as_deref(),
        Some(std::path::Path::new(r"C:\Tools\winmedic-v0.2.0.exe"))
    );

    let _ = std::fs::remove_dir_all(dir);
}

/// Closing the window under a repair run would leave the repair half done,
/// so the restart waits for the run to end.
#[tokio::test]
async fn a_run_in_flight_holds_the_restart_until_it_ends() {
    let (mut app, dir) = app_with_scratch_audit_log();
    app.repair.is_fixing = true;

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.should_quit, "the restart cut the repair run short");
    let message = app.status_message.clone().unwrap();
    assert!(
        message.contains("when the current run is finished"),
        "{message}"
    );

    app.repair.is_fixing = false;
    app.process_background_events();
    assert!(app.should_quit);

    let _ = std::fs::remove_dir_all(dir);
}

/// An update that is installed but cannot be started leaves the window
/// open and says how to get to the new version.
#[tokio::test]
async fn a_restart_that_cannot_start_the_update_stays_open_and_says_so() {
    let (mut app, dir) = app_with_scratch_audit_log();
    app.system_actions.start_installed_update = |_| Err("access denied".to_string());

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.should_quit);
    assert!(
        app.update.restart_into.is_none(),
        "it would retry every frame"
    );
    let message = app.status_message.clone().unwrap();
    assert!(message.contains("access denied"), "{message}");
    assert!(message.contains("Restart WinMedic"), "{message}");

    let _ = std::fs::remove_dir_all(dir);
}

/// The issue's fourth prerequisite, as a test: any failure ends with the
/// user in front of the manual download and told why.
#[tokio::test]
async fn a_failed_install_falls_back_to_the_release_page_with_the_reason() {
    let (mut app, dir) = app_with_scratch_audit_log();

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Err(UpdateFailure::Verification(
                "SHA256 mismatch - the release publishes abc, the download hashes to def"
                    .to_string(),
            )),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.is_updating);
    let message = app.status_message.clone().unwrap();
    assert!(message.contains("SHA256 mismatch"), "{}", message);
    assert!(message.contains("release page"), "{}", message);

    let entry = app
        .safety
        .audit_entries
        .iter()
        .find(|e| e.action_type == "UPDATE")
        .expect("the refusal was not written to the audit log");
    assert_eq!(entry.status, "VERIFICATION");

    let _ = std::fs::remove_dir_all(dir);
}

/// The banner's bar: the bytes that arrived against the size the release
/// stated, and nothing to draw where the release states none.
#[tokio::test]
async fn a_running_update_knows_how_far_its_download_is() {
    let mut app = App::new();
    assert_eq!(app.update_download_fraction(), None);

    app.is_updating = true;
    assert_eq!(app.update_download_fraction(), None, "before any bytes");

    for (received, total, fraction) in [
        (0, 16_000_000, Some(0.0)),
        (4_000_000, 16_000_000, Some(0.25)),
        (16_000_000, 16_000_000, Some(1.0)),
        // More than stated is still no more than all of it.
        (17_000_000, 16_000_000, Some(1.0)),
        // A release that does not say: nothing to measure against.
        (4_000_000, 0, None),
    ] {
        app.bg_tx
            .send(BackgroundEvent::UpdateDownloaded { received, total })
            .unwrap();
        app.process_background_events();
        assert_eq!(app.update.download, Some((received, total)));
        assert_eq!(
            app.update_download_fraction(),
            fraction,
            "{received} of {total}"
        );
    }

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallStep(
            "Verifying the SHA256 checksum...".to_string(),
        ))
        .unwrap();
    app.process_background_events();
    assert_eq!(
        app.update.step.as_deref(),
        Some("Verifying the SHA256 checksum...")
    );
}

/// Progress that arrives after the run ended belongs to no update, and
/// the next one starts from nothing.
#[tokio::test]
async fn an_update_that_ended_leaves_no_progress_behind() {
    let (mut app, dir) = app_with_scratch_audit_log();
    app.is_updating = true;
    app.update.step = Some("Installing the new binary...".to_string());
    app.update.download = Some((10, 10));

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.bg_tx
        .send(BackgroundEvent::UpdateDownloaded {
            received: 5,
            total: 10,
        })
        .unwrap();
    app.process_background_events();

    assert_eq!(app.update.step, None);
    assert_eq!(app.update.download, None);
    assert_eq!(app.update_download_fraction(), None);

    let _ = std::fs::remove_dir_all(dir);
}

/// A step queued just before the run ended must not overwrite the outcome
/// the user is now reading.
#[tokio::test]
async fn a_late_progress_step_does_not_overwrite_the_outcome() {
    let (mut app, dir) = app_with_scratch_audit_log();

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallStep(
            "Verifying the SHA256 checksum...".to_string(),
        ))
        .unwrap();
    app.process_background_events();
    assert_eq!(
        app.status_message.as_deref(),
        Some("Verifying the SHA256 checksum...")
    );

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.bg_tx
        .send(BackgroundEvent::UpdateInstallStep(
            "Installing the new binary...".to_string(),
        ))
        .unwrap();
    app.process_background_events();

    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("Restart")),
        "{:?}",
        app.status_message
    );

    let _ = std::fs::remove_dir_all(dir);
}

/// "DIAGNOSTICS COMPLETE - 4:17 elapsed" has to stay at 4:17.
#[tokio::test]
async fn the_elapsed_clock_stops_when_the_scan_does() {
    let (mut app, tx) = scanning_app();
    app.scan.started_at = Some(std::time::Instant::now() - Duration::from_secs(90));

    tx.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();

    let frozen = app.scan_elapsed().expect("the run was timed");
    assert!(frozen >= Duration::from_secs(90));
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(app.scan_elapsed(), Some(frozen), "and it stays put");
}

/// An app repairing `total` findings, and the sender feeding it.
fn repairing_app(total: usize) -> (App, tokio::sync::mpsc::Sender<RepairEvent>) {
    let mut app = App::new();
    let (tx, rx) = channel::<RepairEvent>(64);
    app.repair.event_rx = Some(rx);
    app.repair.is_fixing = true;
    app.repair.total_to_fix = total;
    (app, tx)
}

/// #263. Verbose logging stands for everything the modules are built
/// with: the registry backup, the service restarts, the thresholds.
#[tokio::test]
async fn a_setting_changed_during_a_run_reaches_the_engine_when_it_ends() {
    use crate::config::SettingId;

    let (mut app, tx) = scanning_app();
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert!(app.config.verbose_logging);
    assert!(
        !app.engine.verbose_logging,
        "the running scan keeps its engine"
    );
    tx.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert!(app.engine.verbose_logging, "after the scan");

    let (mut app, tx) = repairing_app(0);
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert!(
        !app.engine.verbose_logging,
        "the running repair keeps its engine"
    );
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 0,
        failed_count: 0,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert!(app.engine.verbose_logging, "after the repairs");
}

/// #181: a simulation, finished or cancelled, records what it planned
/// and leaves the last real run's counts alone.
#[tokio::test]
async fn a_simulation_leaves_the_last_real_runs_counts_alone() {
    let (mut app, tx) = repairing_app(3);
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 2,
        failed_count: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.last_repair, Some((2, 1)));
    assert_eq!(app.repair.last_simulation, None);

    for (end, planned) in [
        (
            RepairEvent::AllRepairsCompleted {
                fixed_count: 3,
                failed_count: 0,
            },
            3,
        ),
        (
            RepairEvent::RepairsCancelled {
                fixed_count: 1,
                failed_count: 0,
                remaining: 2,
            },
            1,
        ),
    ] {
        let (tx, rx) = channel::<RepairEvent>(4);
        app.repair.event_rx = Some(rx);
        app.repair.is_fixing = true;
        app.dry_run = true;
        tx.send(end).await.unwrap();
        app.process_background_events();

        assert!(!app.repair.is_fixing);
        assert_eq!(app.repair.last_repair, Some((2, 1)));
        assert_eq!(app.repair.last_simulation, Some(planned));
    }
}

/// A run that stopped for want of a restore point asks before it repairs
/// without one; a yes repairs the same selection with none.
#[tokio::test]
async fn a_missing_restore_point_is_a_question_and_yes_repairs_without_one() {
    let (mut app, tx) = repairing_app(1);
    app.issues = vec![crate::engine::issue::Issue::new(
        "sys_dism_corrupt",
        "system_integrity",
        "Damaged component store",
        "System Integrity",
        crate::engine::issue::Severity::Critical,
        crate::engine::issue::RiskScore::Low,
        "Description",
        "Details",
        "Fix",
        vec![],
    )];
    tx.send(RepairEvent::RestorePointMissing {
        message: "Restore point failed: System Protection is off".to_string(),
    })
    .await
    .unwrap();

    app.process_background_events();

    assert!(!app.repair.is_fixing, "the run has ended");
    assert!(!app.issues[0].is_fixed);
    let Some(ConfirmRequest::RepairWithoutRestorePoint { reason }) = &app.pending_confirm else {
        panic!("no question: {:?}", app.pending_confirm);
    };
    assert!(reason.contains("System Protection is off"));

    app.confirm_pending_action();
    assert!(app.repair.is_fixing, "yes starts the repairs");
    assert!(
        app.repair
            .console_lines
            .iter()
            .any(|line| line.contains("without a restore point")),
        "and asks for no restore point: {:?}",
        app.repair.console_lines
    );
}

fn output(line: &str) -> RepairEvent {
    RepairEvent::FixOutput {
        issue_id: "sys_dism_corrupt".to_string(),
        line: line.to_string(),
    }
}

/// DISM's bar reaches the step, the progress bar and the log, where it
/// takes one line however often it is redrawn.
#[tokio::test]
async fn a_step_follows_its_tools_percentage() {
    let (mut app, tx) = repairing_app(4);
    app.repair.console_lines.clear();
    tx.send(RepairEvent::FixStarted {
        issue_id: "sys_dism_corrupt".to_string(),
        title: "Windows component store is corrupted".to_string(),
    })
    .await
    .unwrap();
    for line in [
        "Image Version: 10.0.26200.9457",
        "[=   10.0%   ]",
        "[==  50.0%   ]",
    ] {
        tx.send(output(line)).await.unwrap();
    }
    app.process_background_events();

    assert_eq!(
        app.repair.current_fix_title,
        "Windows component store is corrupted"
    );
    assert_eq!(app.repair.step_percent, Some(50.0));
    assert!(app.repair_step_elapsed().is_some());
    assert_eq!(app.repair_fraction(), 0.5 / 4.0);
    assert_eq!(
        Vec::from(app.repair.console_lines.clone()),
        [
            "Repairing: Windows component store is corrupted",
            "Image Version: 10.0.26200.9457",
            "[==  50.0%   ]",
        ]
    );

    tx.send(RepairEvent::FixFinished {
        issue_id: "sys_dism_corrupt".to_string(),
        result: Ok(Repaired::Changed("done".to_string())),
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.step_percent, None);
    assert_eq!(app.repair_step_elapsed(), None);
    assert_eq!(app.repair_fraction(), 1.0 / 4.0);
}

/// A real DISM run writes its bar as 118 lines; the log keeps one.
#[tokio::test]
async fn a_dism_bar_takes_one_line_of_the_log() {
    let captured: &[u8] =
        include_bytes!("../../tests/fixtures/console/dism_scanhealth_progress.bin");
    let mut decoder = crate::utils::decode::LineDecoder::new();
    let mut lines = decoder.push(captured);
    lines.extend(decoder.finish());

    let (mut app, tx) = repairing_app(1);
    app.repair.console_lines.clear();
    tx.send(RepairEvent::FixStarted {
        issue_id: "sys_dism_corrupt".to_string(),
        title: "Windows component store is corrupted".to_string(),
    })
    .await
    .unwrap();
    // Drained as it fills, the way the window does every frame: the
    // channel holds fewer lines than DISM writes.
    for line in lines {
        tx.send(output(&line)).await.unwrap();
        app.process_background_events();
    }

    assert_eq!(app.repair.step_percent, Some(100.0));
    let bars: Vec<&String> = app
        .repair
        .console_lines
        .iter()
        .filter(|l| l.contains('%'))
        .collect();
    assert_eq!(bars.len(), 1, "{:?}", app.repair.console_lines);
    assert!(bars[0].contains("100.0%"));
    assert!(
        app.repair
            .console_lines
            .contains(&"The component store is repairable.".to_string())
    );
}

/// The next step's first bar is a line of its own, not a redraw of the
/// last step's.
#[tokio::test]
async fn a_new_step_starts_its_own_progress_line() {
    let (mut app, tx) = repairing_app(2);
    app.repair.console_lines.clear();
    for title in ["first", "second"] {
        tx.send(RepairEvent::FixStarted {
            issue_id: title.to_string(),
            title: title.to_string(),
        })
        .await
        .unwrap();
        tx.send(output("[==========100.0%==========]"))
            .await
            .unwrap();
    }
    app.process_background_events();

    let bars = app
        .repair
        .console_lines
        .iter()
        .filter(|l| l.contains("100.0%"))
        .count();
    assert_eq!(bars, 2);
}

/// The dirty bit as the storage module reports it: chkdsk now, the
/// check itself at the next start.
fn dirty_bit() -> Issue {
    Issue::new(
        "storage_dirty_bit",
        "storage",
        "File system inconsistency on system drive C: (dirty bit set)",
        "Storage & File System",
        crate::engine::issue::Severity::Critical,
        crate::engine::issue::RiskScore::Medium,
        "Description",
        "Details",
        "Fix",
        vec!["Run chkdsk C: /scan online".to_string()],
    )
    .with_requires_reboot(true)
}

/// A repair that ran and waits for the restart to finish.
fn waiting(mut issue: Issue) -> Issue {
    issue.is_reboot_pending = true;
    issue.is_selected = false;
    issue
}

/// `app` scanning again, with no modules: the test feeds it what they
/// report.
fn scanning_again(mut app: App) -> (App, tokio::sync::mpsc::Sender<ScanEvent>) {
    // No modules: the scan must not check this machine.
    app.engine = std::sync::Arc::new(DiagnosticEngine::with_modules(Vec::new()));
    app.start_scan();
    assert!(app.scan.is_scanning);
    let (tx, rx) = channel::<ScanEvent>(16);
    app.scan.event_rx = Some(rx);
    (app, tx)
}

async fn finish(
    app: &mut App,
    tx: &tokio::sync::mpsc::Sender<ScanEvent>,
    reports: Vec<(&str, Vec<Issue>)>,
) {
    for (module_id, issues) in reports {
        tx.send(ScanEvent::ModuleFinished {
            module_id: module_id.to_string(),
            issues,
            not_checked: Vec::new(),
        })
        .await
        .unwrap();
    }
    tx.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 0,
    })
    .await
    .unwrap();
    app.process_background_events();
}

fn page_file_issue(id: &str) -> Issue {
    Issue::new(
        id,
        "page_file",
        "Page file disabled on every drive",
        "Page File & Memory",
        crate::engine::issue::Severity::Warning,
        crate::engine::issue::RiskScore::High,
        "Description",
        "Details",
        "Fix",
        vec!["Step 1".to_string()],
    )
}

/// End a repair run in which `first` was repaired and `second` failed.
async fn repair_run(app: &mut App, first: &str, second: &str) {
    let (tx, rx) = channel::<RepairEvent>(10);
    app.repair.event_rx = Some(rx);
    app.repair.is_fixing = true;
    app.repair.tally.clear();
    tx.send(RepairEvent::FixFinished {
        issue_id: first.to_string(),
        result: Ok(Repaired::Changed("Done.".to_string())),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixFinished {
        issue_id: second.to_string(),
        result: Err("access denied".to_string()),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 1,
        failed_count: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
}

/// A scan and a repair run that ended are each reported once, as the
/// check's word and counts. A simulation is no repair and reports none.
#[tokio::test]
async fn a_finished_scan_and_repair_run_are_reported_when_the_user_agreed() {
    let sent = |app: &mut App| -> serde_json::Value {
        serde_json::from_str(&app.usage.last_report.take().expect("a report")).unwrap()
    };
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.config.share_usage_data = true;

    let (mut app, tx) = scanning_again(app);
    finish(
        &mut app,
        &tx,
        vec![(
            "page_file",
            vec![page_file_issue("one"), page_file_issue("two")],
        )],
    )
    .await;
    let scan = sent(&mut app);
    assert_eq!(scan[0]["eventName"], "scan");
    assert_eq!(scan[0]["props"]["findings"], 2);
    assert_eq!(scan[0]["props"]["found_page_file"], 2);

    repair_run(&mut app, "one", "two").await;
    let repair = sent(&mut app);
    assert_eq!(repair[0]["eventName"], "repair");
    assert_eq!(repair[0]["props"]["repaired"], 1);
    assert_eq!(repair[0]["props"]["failed"], 1);
    assert_eq!(repair[0]["props"]["repaired_page_file"], 1);
    assert_eq!(repair[0]["props"]["repair_failed_page_file"], 1);
    assert_eq!(repair[0]["sessionId"], scan[0]["sessionId"]);

    app.dry_run = true;
    repair_run(&mut app, "one", "two").await;
    assert_eq!(app.usage.last_report, None, "a simulation repaired nothing");
}

/// Without the yes, the same scan and the same repairs send nothing.
#[tokio::test]
async fn nothing_is_reported_for_a_user_who_did_not_agree() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    let (mut app, tx) = scanning_again(app);
    finish(
        &mut app,
        &tx,
        vec![("page_file", vec![page_file_issue("one")])],
    )
    .await;
    repair_run(&mut app, "one", "missing").await;
    assert_eq!(app.usage.last_report, None);
}

/// #255: Q, or the close button, while repairs run. The window does not
/// close under the repair: the run is cancelled, and it closes when the
/// run has ended and its outcome is on record.
#[tokio::test]
async fn quitting_during_repairs_cancels_the_run_and_closes_once_it_has_ended() {
    let mut app = App::new();
    let (tx, rx) = channel::<RepairEvent>(8);
    app.repair.event_rx = Some(rx);
    app.repair.is_fixing = true;
    let cancel = tokio_util::sync::CancellationToken::new();
    app.cancel_token = Some(cancel.clone());

    app.request_quit();
    assert!(cancel.is_cancelled(), "the run is told to stop");
    app.process_background_events();
    assert!(!app.should_quit, "not while the repair still runs");
    assert!(app.status_message.as_deref().unwrap().contains("closes"));

    tx.send(RepairEvent::RepairsCancelled {
        fixed_count: 1,
        failed_count: 0,
        remaining: 2,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert!(!app.repair.is_fixing);
    assert_eq!(app.repair.last_repair, Some((1, 0)), "the run is on record");
    assert!(app.should_quit);
}

/// With no repair running there is nothing to wait for; a scan changes
/// nothing and is left behind.
#[test]
fn quitting_closes_at_once_when_no_repair_runs() {
    let mut app = App::new();
    app.request_quit();
    assert!(app.should_quit);

    let mut app = App::new();
    app.scan.is_scanning = true;
    app.request_quit();
    assert!(app.should_quit);
}

/// #249: "Scan again", then Cancel after one check that found nothing.
/// The other checks never ran, so the finding of the last complete scan
/// is back, with its score, badge and time; the page read "Your PC is
/// in good shape", and that was saved over the last scan.
#[tokio::test]
async fn a_cancelled_scan_brings_the_last_complete_scan_back() {
    let scanned_at = "2026-11-01 10:00:00";
    let mut app = App::new();
    app.issues = vec![dirty_bit()];
    app.scan.health_score = DiagnosticEngine::calculate_health_score(&app.issues);
    app.scan.last_timestamp = Some(scanned_at.to_string());
    app.scan.duration = Some(std::time::Duration::from_secs(42));
    let storage = app
        .module_statuses
        .iter()
        .position(|m| m.0 == "storage")
        .expect("the storage check");
    app.module_statuses[storage].3 = ModuleStatus::Critical(1);
    let health = app.scan.health_score;
    assert!(health < 100);

    let last_time =
        crate::modules::NotChecked::of("storage", &["Not checked last time.".to_string()]);
    app.scan.not_checked = last_time.clone();

    let (mut app, tx) = scanning_again(app);
    assert!(app.issues.is_empty(), "off the screen while the scan runs");
    assert!(
        app.scan.not_checked.is_empty(),
        "and so is what it left unchecked"
    );
    tx.send(ScanEvent::ModuleFinished {
        module_id: "network".to_string(),
        issues: Vec::new(),
        not_checked: vec!["Not checked this time.".to_string()],
    })
    .await
    .unwrap();
    tx.send(ScanEvent::ScanCancelled {
        completed_modules: 1,
        total_modules: 14,
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(!app.scan.is_scanning);
    let shown: Vec<&str> = app.issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(shown, [dirty_bit().id.as_str()]);
    assert_eq!(app.scan.health_score, health);
    assert_eq!(app.module_statuses[storage].3, ModuleStatus::Critical(1));
    assert_eq!(app.scan.not_checked, last_time);
    assert_eq!(app.scan.last_timestamp.as_deref(), Some(scanned_at));
    assert_eq!(app.scan.duration, Some(std::time::Duration::from_secs(42)));
    let message = app.status_message.clone().unwrap();
    assert!(
        message.contains("1 of 14") && message.contains("last complete scan"),
        "{message}"
    );
    // What would be saved is still that scan.
    let saved = app.scan_to_save().expect("a scan to save");
    assert_eq!(saved.timestamp, scanned_at);
    assert_eq!(saved.issues.len(), 1);
    assert_eq!(saved.not_checked, last_time);
}

/// What a check that finished left unchecked is kept for the window,
/// and is no finding: the health stays what the findings make it.
#[tokio::test]
async fn what_a_finished_check_left_unchecked_is_kept_without_a_finding() {
    let (mut app, tx) = scanning_again(App::new());
    tx.send(ScanEvent::ModuleFinished {
        module_id: "system_cleaner".to_string(),
        issues: Vec::new(),
        not_checked: vec!["The component store was not checked.".to_string()],
    })
    .await
    .unwrap();
    tx.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();

    assert_eq!(
        app.scan.not_checked,
        crate::modules::NotChecked::of(
            "system_cleaner",
            &["The component store was not checked.".to_string()]
        )
    );
    assert!(app.issues.is_empty());
    assert_eq!(app.scan.health_score, 100);
}

/// A first scan that is cancelled leaves no scan: no time, nothing to
/// save, and no badge left spinning.
#[tokio::test]
async fn a_cancelled_first_scan_is_no_scan() {
    let (mut app, tx) = scanning_again(App::new());
    tx.send(ScanEvent::ScanCancelled {
        completed_modules: 0,
        total_modules: 14,
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(!app.scan.is_scanning);
    assert_eq!(app.scan.last_timestamp, None);
    assert!(app.scan_to_save().is_none());
    assert!(
        app.module_statuses
            .iter()
            .all(|m| m.3 != ModuleStatus::Scanning)
    );
}

/// #158: the dirty bit stays set until Windows checks the drive at the
/// next start, so a scan before the restart reports it again. It waited
/// for the restart and still does; ticked again, the next repair run
/// would schedule chkdsk once more.
#[tokio::test]
async fn a_scan_before_the_restart_keeps_the_repair_waiting_for_it() {
    let mut app = App::new();
    app.issues = vec![waiting(dirty_bit())];
    let (mut app, tx) = scanning_again(app);
    assert_eq!(app.repairs_waiting_for_restart(), 1, "while the scan runs");

    finish(&mut app, &tx, vec![("storage", vec![dirty_bit()])]).await;

    assert_eq!(app.issues.len(), 1, "{:?}", app.issues);
    assert_eq!(app.repairs_waiting_for_restart(), 1);
    let issue = &app.issues[0];
    assert!(issue.is_reboot_pending && !issue.is_selected && !issue.will_repair());
    let storage = app.module_statuses.iter().find(|m| m.0 == "storage");
    assert_eq!(storage.map(|m| &m.3), Some(&ModuleStatus::Critical(1)));
}

/// The page file reads as repaired the moment it is set, so the scan
/// before the restart no longer reports it - shown or archived, it still
/// waits for the restart. Windows' own pending restart is the scan's to
/// report.
#[tokio::test]
async fn a_repair_the_new_scan_no_longer_reports_still_waits_for_the_restart() {
    let page_file = waiting(
        Issue::new(
            "pagefile_disabled",
            "page_file",
            "Page file disabled on every drive",
            "Page File & Memory",
            crate::engine::issue::Severity::Warning,
            crate::engine::issue::RiskScore::High,
            "Description",
            "Details",
            "Fix",
            vec![],
        )
        .with_requires_reboot(true),
    );
    let mut archived = waiting(dirty_bit());
    archived.id = "winsock_reset".to_string();
    archived.module_id = "network".to_string();
    let windows = crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");
    let mut app = App::new();
    app.issues = vec![page_file, waiting(windows)];
    app.scan.archived_issues = vec![archived];
    let (mut app, tx) = scanning_again(app);

    finish(
        &mut app,
        &tx,
        vec![
            ("page_file", Vec::new()),
            ("network", Vec::new()),
            ("windows_updates", Vec::new()),
        ],
    )
    .await;

    let ids = |issues: &[Issue]| issues.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&app.issues), ["pagefile_disabled"]);
    assert_eq!(ids(&app.scan.archived_issues), ["winsock_reset"]);
    assert!(app.issues[0].is_reboot_pending && app.scan.archived_issues[0].is_reboot_pending);
    assert_eq!(app.repairs_waiting_for_restart(), 1);
    let page_file = app.module_statuses.iter().find(|m| m.0 == "page_file");
    assert_eq!(page_file.map(|m| &m.3), Some(&ModuleStatus::Warning(1)));
}

/// What the user unticked stays unticked, and a repair that failed keeps
/// its reason, as with a background scan.
#[tokio::test]
async fn a_new_scan_keeps_what_was_unticked_and_why_a_repair_failed() {
    let mut unticked = dirty_bit();
    unticked.requires_reboot = false;
    unticked.is_selected = false;
    let mut failed = dirty_bit();
    failed.id = "storage_temp".to_string();
    failed.requires_reboot = false;
    failed.is_selected = true;
    failed.fix_error = Some("access denied".to_string());
    let mut app = App::new();
    app.issues = vec![unticked, failed];
    let (mut app, tx) = scanning_again(app);
    let mut fresh_unticked = dirty_bit();
    fresh_unticked.requires_reboot = false;
    fresh_unticked.is_selected = true;
    let mut fresh_failed = dirty_bit();
    fresh_failed.id = "storage_temp".to_string();
    fresh_failed.requires_reboot = false;
    fresh_failed.is_selected = true;

    finish(
        &mut app,
        &tx,
        vec![("storage", vec![fresh_unticked, fresh_failed])],
    )
    .await;

    assert!(!app.issues[0].is_selected);
    assert!(app.issues[1].is_selected);
    assert_eq!(app.issues[1].fix_error.as_deref(), Some("access denied"));
}

#[tokio::test]
async fn repairs_requiring_reboot_leave_the_restart_to_the_user() {
    let mut app = App::new();
    app.issues.clear();
    let issue = crate::engine::issue::Issue::new(
        "pagefile_disabled",
        "page_file",
        "Page file disabled on every drive",
        "Page File & Memory",
        crate::engine::issue::Severity::Warning,
        crate::engine::issue::RiskScore::High,
        "Description",
        "Details",
        "Fix",
        vec!["Step 1".to_string()],
    )
    .with_requires_reboot(true);

    app.issues.push(issue);
    let (tx, rx) = channel::<RepairEvent>(10);
    app.repair.event_rx = Some(rx);
    app.repair.is_fixing = true;

    tx.send(RepairEvent::FixFinished {
        issue_id: "pagefile_disabled".to_string(),
        result: Ok(Repaired::Changed(
            "Takes effect after a restart.".to_string(),
        )),
    })
    .await
    .unwrap();

    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 1,
        failed_count: 0,
    })
    .await
    .unwrap();

    app.process_background_events();

    assert!(!app.repair.is_fixing);
    assert!(app.issues[0].is_reboot_pending);
    assert!(!app.issues[0].is_fixed);
    assert_eq!(app.repairs_waiting_for_restart(), 1);
    assert!(
        !matches!(
            app.pending_confirm,
            Some(ConfirmRequest::RestartRequired { .. })
        ),
        "the banner offers the restart; a dialog would take the next key as a yes: {:?}",
        app.pending_confirm
    );
}

/// A cleanup that found nothing to remove reaches the window as done, not
/// as failed (#228): no failure to count, and the log says why.
#[tokio::test]
async fn a_cleanup_with_nothing_to_remove_is_no_failed_repair() {
    let mut app = App::new();
    app.issues = vec![Issue::new(
        "sys_clean_winsxs",
        "system_cleaner",
        "WinSxS component store cleanup recommended (2 reclaimable packages)",
        "System & Cache Cleaner",
        crate::engine::issue::Severity::Warning,
        crate::engine::issue::RiskScore::Medium,
        "Description",
        "Details",
        "Fix",
        vec![],
    )];
    let (tx, rx) = channel::<RepairEvent>(10);
    app.repair.event_rx = Some(rx);
    app.repair.is_fixing = true;
    let why = "DISM still reports 2 reclaimable package(s).";

    tx.send(RepairEvent::FixFinished {
        issue_id: "sys_clean_winsxs".to_string(),
        result: Ok(Repaired::NothingToRemove(why.to_string())),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 1,
        failed_count: 0,
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(app.issues[0].is_fixed);
    assert_eq!(app.issues[0].nothing_to_remove.as_deref(), Some(why));
    assert_eq!(app.issues[0].fix_error, None);
    assert_eq!(app.repair.last_repair, Some((1, 0)));
    assert!(
        app.repair
            .console_lines
            .contains(&format!("[OK] Nothing to remove: {why}")),
        "{:?}",
        app.repair.console_lines
    );
}

#[test]
fn scan_channel_disconnect_resets_scanning_and_restores_before_scan() {
    let (mut app, tx) = scanning_app();
    let previous_issue = Issue::new(
        "prev_issue",
        "network",
        "Previous finding",
        "Network",
        crate::engine::issue::Severity::Warning,
        crate::engine::issue::RiskScore::Low,
        "desc",
        "details",
        "fix",
        vec![],
    );
    app.issues = vec![previous_issue.clone()];
    app.scan.health_score = 90;
    app.set_findings_aside();
    app.scan.is_scanning = true;
    app.scan.last_timestamp = Some("2026-01-01 12:00:00".to_string());

    drop(tx);
    app.process_background_events();

    assert!(!app.scan.is_scanning, "disconnected scan must not wedge");
    assert!(app.scan.event_rx.is_none());
    assert_eq!(app.issues.len(), 1);
    assert_eq!(app.issues[0].id, previous_issue.id);
    assert_eq!(app.scan.health_score, 90);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("stopped unexpectedly")),
        "{:?}",
        app.status_message
    );
}

#[test]
fn repair_channel_disconnect_resets_fixing_and_honors_deferred_quit() {
    let (mut app, tx) = repairing_app(2);
    app.request_quit();
    assert!(app.quit_when_repairs_end);
    assert!(!app.should_quit, "deferred while repairs run");

    drop(tx);
    app.process_background_events();

    assert!(!app.repair.is_fixing, "disconnected repair must not wedge");
    assert!(app.repair.event_rx.is_none());
    assert!(
        app.should_quit,
        "deferred quit must complete when repair channel disconnects"
    );
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("stopped unexpectedly")),
        "{:?}",
        app.status_message
    );
}

#[tokio::test]
async fn rollback_panic_resets_is_restoring_and_honors_deferred_quit() {
    let mut app = App::new();
    app.system_actions.restore_registry = |_| panic!("simulated reg import crash");
    app.pending_confirm = Some(ConfirmRequest::Rollback {
        description: "Test backup".to_string(),
        key_path: "HKCU\\Test".to_string(),
        file_path: "C:\\nonexistent.reg".to_string(),
    });

    app.confirm_pending_action();
    assert!(app.safety.is_restoring);
    app.request_quit();
    assert!(
        !app.should_quit,
        "quit waits for active rollback to finish or unwind"
    );

    // Wait briefly for the blocking task panic drop guard to deliver its event.
    for _ in 0..50 {
        app.process_background_events();
        if !app.safety.is_restoring {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(
        !app.safety.is_restoring,
        "DropGuard must clear is_restoring after panic"
    );
    assert!(app.should_quit, "deferred quit fires once rollback unwinds");
}

#[tokio::test]
async fn restore_point_missing_does_not_overwrite_open_confirm_or_clobber_restart_into() {
    let (mut app, tx) = repairing_app(1);
    let update_confirm = ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".to_string(),
        latest_version: "0.2.0".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
        download: None,
    };
    app.pending_confirm = Some(update_confirm);
    app.update.restart_into = Some(PathBuf::from(r"C:\Tools\winmedic-v0.2.0.exe"));

    tx.send(RepairEvent::RestorePointMissing {
        message: "System Protection is off".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(
        matches!(
            app.pending_confirm,
            Some(ConfirmRequest::UpdateAvailable { .. })
        ),
        "RestorePointMissing must not overwrite an already-open confirm dialog"
    );
    assert!(
        !app.should_quit && app.update.restart_into.is_some(),
        "pending restart_into must wait while confirmation modals are pending"
    );

    // Dismissing UpdateAvailable promotes the deferred RepairWithoutRestorePoint modal.
    app.dismiss_confirm();
    assert!(
        matches!(
            app.pending_confirm,
            Some(ConfirmRequest::RepairWithoutRestorePoint { .. })
        ),
        "deferred RestorePointMissing should be promoted after dismissing active modal"
    );

    // Still must not restart while RepairWithoutRestorePoint is open.
    app.process_background_events();
    assert!(!app.should_quit && app.update.restart_into.is_some());

    // Once dismissed, idle update restart proceeds cleanly.
    app.dismiss_confirm();
    app.process_background_events();
    assert!(app.should_quit);
}

#[tokio::test]
async fn a_fix_substep_resets_percentage_and_updates_title() {
    let (mut app, tx) = repairing_app(2);
    app.repair.fixed_count = 1;
    tx.send(RepairEvent::FixStarted {
        issue_id: "sys_clean_winsxs".to_string(),
        title: "WinSxS component store cleanup recommended (2 reclaimable packages)".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixOutput {
        issue_id: "sys_clean_winsxs".to_string(),
        line: "[==========================100.0%==========================]".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.step_percent, Some(100.0));
    assert_eq!(app.repair_fraction(), 1.0);

    // Moving into post-cleanup verification updates the title and clears the stale 100%.
    tx.send(RepairEvent::FixStep {
        issue_id: "sys_clean_winsxs".to_string(),
        step: "Verifying WinSxS component store after cleanup (DISM)...".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        app.repair.current_fix_title,
        "Verifying WinSxS component store after cleanup (DISM)..."
    );
    assert_eq!(app.repair.step_percent, None);
    assert!(app.repair_fraction() < 1.0);

    tx.send(RepairEvent::FixOutput {
        issue_id: "sys_clean_winsxs".to_string(),
        line: "[=========                  42.0%                          ]".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.step_percent, Some(42.0));
}

#[tokio::test]
async fn a_cancelled_repair_is_reported_as_cancelled_not_failed() {
    use crate::engine::issue::{RiskScore, Severity};

    let (mut app, tx) = repairing_app(5);
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.config.share_usage_data = true;
    app.repair.started_at = Some(std::time::Instant::now());
    app.issues = vec![
        Issue::new(
            "sched_failing_bobs_task_1234",
            "scheduled_tasks",
            "Task",
            "Scheduled Tasks",
            Severity::Warning,
            RiskScore::Medium,
            "",
            "",
            "",
            vec![],
        ),
        Issue::new(
            "sys_dism_corrupt",
            "system_integrity",
            "DISM",
            "System Integrity",
            Severity::Critical,
            RiskScore::Medium,
            "",
            "",
            "",
            vec![],
        ),
        Issue::new(
            "sys_clean_winsxs",
            "system_cleaner",
            "WinSxS",
            "System & Cache Cleaner",
            Severity::Warning,
            RiskScore::Medium,
            "",
            "",
            "",
            vec![],
        ),
    ];

    tx.send(RepairEvent::FixStarted {
        issue_id: "sched_failing_bobs_task_1234".to_string(),
        title: "Task".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixFinished {
        issue_id: "sched_failing_bobs_task_1234".to_string(),
        result: Ok(Repaired::Changed("disabled".to_string())),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixStarted {
        issue_id: "sys_dism_corrupt".to_string(),
        title: "DISM".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixFinished {
        issue_id: "sys_dism_corrupt".to_string(),
        result: Err("Command 'dism.exe' timed out after 3600s".to_string()),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixStarted {
        issue_id: "sys_clean_winsxs".to_string(),
        title: "WinSxS".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::FixCancelled {
        issue_id: "sys_clean_winsxs".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::RepairsCancelled {
        fixed_count: 1,
        failed_count: 1,
        remaining: 2,
    })
    .await
    .unwrap();
    app.process_background_events();

    let sent = app.usage.last_report.expect("repair report sent");
    assert!(!sent.contains("bobs_task"), "no PC text in report: {sent}");
    let json: serde_json::Value = serde_json::from_str(&sent).unwrap();
    let props = &json[0]["props"];
    assert_eq!(props["repaired"], 1);
    assert_eq!(props["failed"], 1);
    assert_eq!(props["cancelled"], 1);
    assert_eq!(props["remaining"], 2);
    assert_eq!(props["selected"], 5);
    assert_eq!(props["repaired_scheduled_tasks"], 1);
    assert_eq!(props["repair_failed_system_integrity"], 1);
    assert_eq!(props["repair_cancelled_system_cleaner"], 1);
    assert!(props.get("repair_failed_system_cleaner").is_none());
    assert_eq!(props["failed_fix"], "sys_dism_corrupt");
    assert_eq!(props["failed_reason"], "timeout");
    assert_eq!(props["cancelled_fix"], "sys_clean_winsxs");
}

#[tokio::test]
async fn a_missing_restore_point_is_reported_in_usage_data() {
    let (mut app, tx) = repairing_app(3);
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.config.share_usage_data = true;
    app.repair.started_at = Some(std::time::Instant::now());

    tx.send(RepairEvent::VssStarted).await.unwrap();
    tx.send(RepairEvent::VssCompleted {
        success: false,
        message: "System Protection is off".to_string(),
    })
    .await
    .unwrap();
    tx.send(RepairEvent::RestorePointMissing {
        message: "System Protection is off".to_string(),
    })
    .await
    .unwrap();
    app.process_background_events();

    let sent = app.usage.last_report.expect("VSS failure reported");
    let json: serde_json::Value = serde_json::from_str(&sent).unwrap();
    let props = &json[0]["props"];
    assert_eq!(props["vss_failed"], 1);
    assert!(props.get("vss_seconds").is_some());
    assert_eq!(props["repaired"], 0);
    assert_eq!(props["failed"], 0);
}

#[tokio::test]
async fn a_scan_usage_report_includes_slowest_check_and_not_checked() {
    let (mut app, tx) = scanning_app();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.config.share_usage_data = true;

    tx.send(ScanEvent::ModuleStarted("system_cleaner".to_string()))
        .await
        .unwrap();
    tx.send(ScanEvent::ModuleFinished {
        module_id: "system_cleaner".to_string(),
        issues: vec![],
        not_checked: vec!["The component store was not checked.".to_string()],
    })
    .await
    .unwrap();
    tx.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();

    let sent = app.usage.last_report.expect("scan report sent");
    let json: serde_json::Value = serde_json::from_str(&sent).unwrap();
    let props = &json[0]["props"];
    assert_eq!(props["not_checked"], 1);
    assert_eq!(props["not_checked_system_cleaner"], 1);
    assert_eq!(props["slowest_check"], "system_cleaner");
    assert!(props.get("slowest_seconds").is_some());
}

#[tokio::test]
async fn completed_scan_computes_diff_and_persists_snapshot_while_cancelled_preserves_it() {
    use crate::engine::scan_diff::{SCAN_SNAPSHOT_FILE_NAME, ScanSnapshotStore};
    use crate::utils::test_tmp::TempDir;

    let dir = TempDir::new("app_scan_diff");
    let store = ScanSnapshotStore::at_path(dir.join(SCAN_SNAPSHOT_FILE_NAME));

    // Scan 1: two open findings -> saves baseline snapshot, no diff yet.
    let mut app = App::new();
    app.scan.snapshot_store = store.clone();
    let (mut app, tx1) = scanning_again(app);
    finish(
        &mut app,
        &tx1,
        vec![(
            "page_file",
            vec![page_file_issue("issue_a"), page_file_issue("issue_b")],
        )],
    )
    .await;
    assert_eq!(app.scan.last_diff, None);
    let snap1 = store.load().expect("first completed scan saves baseline");
    assert_eq!(snap1.issues.len(), 2);

    // Scan 2: issue_a resolved, issue_b persists, issue_c is new -> computes diff & updates baseline.
    let (mut app, tx2) = scanning_again(app);
    finish(
        &mut app,
        &tx2,
        vec![(
            "page_file",
            vec![page_file_issue("issue_b"), page_file_issue("issue_c")],
        )],
    )
    .await;
    let diff2 = app
        .scan
        .last_diff
        .clone()
        .expect("re-scan should compute ScanDiff");
    assert_eq!(diff2.resolved.len(), 1);
    assert_eq!(diff2.resolved[0].id, "issue_a");
    assert_eq!(diff2.persisting.len(), 1);
    assert_eq!(diff2.persisting[0].id, "issue_b");
    assert_eq!(diff2.new.len(), 1);
    assert_eq!(diff2.new[0].id, "issue_c");
    let snap2 = store
        .load()
        .expect("second completed scan updates baseline");
    assert_eq!(snap2.issues.len(), 2);
    assert_eq!(snap2.issues[1].id, "issue_c");

    // Scan 3 (cancelled): restores previous diff and does NOT overwrite baseline.
    let (mut app, tx3) = scanning_again(app);
    tx3.send(ScanEvent::ScanCancelled {
        completed_modules: 0,
        total_modules: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.scan.last_diff, Some(diff2));
    assert_eq!(store.load(), Some(snap2.clone()));

    // Scan 4 (with a failed module): computes diff against snap2 but does NOT overwrite baseline.
    let (mut app, tx4) = scanning_again(app);
    tx4.send(ScanEvent::ModuleFailed {
        module_id: "network".to_string(),
        error: "timeout".to_string(),
    })
    .await
    .unwrap();
    tx4.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        store.load(),
        Some(snap2),
        "failed-module scan must not overwrite persisted snapshot"
    );
}

#[tokio::test]
async fn scan_cancel_and_abort_clamp_stale_selected_filtered_index() {
    // 1. ScanCancelled restores fewer issues than selected_filtered_index -> clamps to last valid row.
    let mut app = App::new();
    app.issues = vec![page_file_issue("before_1"), page_file_issue("before_2")];
    let (mut app, tx) = scanning_again(app);
    // Simulate stale selection index exceeding the restored 2-item list.
    app.selected_filtered_index = 5;
    tx.send(ScanEvent::ScanCancelled {
        completed_modules: 0,
        total_modules: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(app.issues.len(), 2);
    assert_eq!(
        app.selected_filtered_index, 1,
        "ScanCancelled must clamp selected_filtered_index to restored list bounds"
    );

    // 2. ScanCancelled restoring an empty list clamps selected_filtered_index to 0.
    let mut empty_app = App::new();
    empty_app.issues.clear();
    let (mut empty_app, tx_empty) = scanning_again(empty_app);
    empty_app.selected_filtered_index = 3;
    tx_empty
        .send(ScanEvent::ScanCancelled {
            completed_modules: 0,
            total_modules: 1,
        })
        .await
        .unwrap();
    empty_app.process_background_events();
    assert!(empty_app.issues.is_empty());
    assert_eq!(empty_app.selected_filtered_index, 0);

    // 3. Aborted scan (channel disconnect) restores before_scan and clamps selected_filtered_index.
    let mut abort_app = App::new();
    abort_app.issues = vec![page_file_issue("only_one")];
    let (mut abort_app, tx_abort) = scanning_again(abort_app);
    abort_app.selected_filtered_index = 4;
    drop(tx_abort);
    abort_app.process_background_events();
    assert_eq!(abort_app.issues.len(), 1);
    assert_eq!(
        abort_app.selected_filtered_index, 0,
        "aborted scan must clamp selected_filtered_index to restored list bounds"
    );
}

#[tokio::test]
async fn real_repair_clears_stale_scan_diff_while_dry_run_and_zero_fixes_preserve_it() {
    use crate::engine::scan_diff::{ScanDiff, ScanSnapshot};

    let sample_diff = || {
        let prev = ScanSnapshot::from_issues_at(&[page_file_issue("a")], 70, "2026-10-10 09:00:00");
        let curr = ScanSnapshot::from_issues_at(&[page_file_issue("b")], 80, "2026-10-10 10:00:00");
        ScanDiff::compute(&prev, &curr)
    };

    // 1. Real repair completing with fixed_count > 0 clears stale ScanDiff.
    let (mut app, tx) = repairing_app(1);
    app.dry_run = false;
    app.scan.last_diff = Some(sample_diff());
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 1,
        failed_count: 0,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        app.scan.last_diff, None,
        "real repair with fixes must clear stale ScanDiff"
    );

    // 2. Cancelled real repair that already fixed at least one issue also clears stale ScanDiff.
    let (mut app, tx) = repairing_app(2);
    app.dry_run = false;
    app.scan.last_diff = Some(sample_diff());
    tx.send(RepairEvent::RepairsCancelled {
        fixed_count: 1,
        failed_count: 0,
        remaining: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        app.scan.last_diff, None,
        "cancelled real repair with >= 1 fix must clear stale ScanDiff"
    );

    // 3. Dry-run simulation must preserve ScanDiff because nothing changed.
    let expected = sample_diff();
    let (mut app, tx) = repairing_app(1);
    app.dry_run = true;
    app.scan.last_diff = Some(expected.clone());
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 1,
        failed_count: 0,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        app.scan.last_diff,
        Some(expected.clone()),
        "dry-run simulation must not wipe ScanDiff"
    );

    // 4. Real repair with zero fixes (all failed) preserves ScanDiff.
    let (mut app, tx) = repairing_app(1);
    app.dry_run = false;
    app.scan.last_diff = Some(expected.clone());
    tx.send(RepairEvent::AllRepairsCompleted {
        fixed_count: 0,
        failed_count: 1,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert_eq!(
        app.scan.last_diff,
        Some(expected),
        "real repair with fixed_count == 0 must preserve ScanDiff"
    );
}

#[tokio::test]
async fn explicit_quit_during_self_update_closes_without_relaunching_new_executable() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static RELAUNCHED: AtomicBool = AtomicBool::new(false);
    RELAUNCHED.store(false, Ordering::SeqCst);

    let (mut app, dir) = app_with_scratch_audit_log();
    app.system_actions.start_installed_update = |_| {
        RELAUNCHED.store(true, Ordering::SeqCst);
        Ok(())
    };

    // User explicitly requests quit while self-update install is in flight.
    app.request_quit();
    assert!(!app.should_quit);
    assert!(app.quit_when_repairs_end);

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.is_updating);
    assert!(
        app.should_quit,
        "app must close once the in-flight update finishes after request_quit"
    );
    assert!(
        app.update.restart_into.is_none(),
        "restart_into must not be armed when user explicitly requested quit"
    );
    assert!(
        !RELAUNCHED.load(Ordering::SeqCst),
        "explicit quit must never relaunch the new executable"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn explicit_quit_during_repair_cancels_already_queued_update_relaunch() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static RELAUNCHED: AtomicBool = AtomicBool::new(false);
    RELAUNCHED.store(false, Ordering::SeqCst);

    let (mut app, tx) = repairing_app(1);
    app.system_actions.start_installed_update = |_| {
        RELAUNCHED.store(true, Ordering::SeqCst);
        Ok(())
    };
    app.update.restart_into = Some(PathBuf::from(r"C:\Tools\winmedic.exe"));

    // User quits while the repair is still running.
    app.request_quit();
    assert!(app.quit_when_repairs_end);
    assert!(app.update.restart_into.is_none());

    tx.send(RepairEvent::RepairsCancelled {
        fixed_count: 0,
        failed_count: 0,
        remaining: 1,
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(app.should_quit);
    assert!(
        !RELAUNCHED.load(Ordering::SeqCst),
        "cancelling out via request_quit must not relaunch a previously parked update"
    );
}

#[tokio::test]
async fn deferred_self_update_waits_for_open_non_confirm_modals() {
    use crate::app::state::SettingInput;
    use crate::config::SettingId;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RELAUNCH_COUNT: AtomicUsize = AtomicUsize::new(0);
    RELAUNCH_COUNT.store(0, Ordering::SeqCst);

    // 1. Open CrashReport modal defers relaunch until closed.
    let (mut app, dir) = app_with_scratch_audit_log();
    app.system_actions.start_installed_update = |_| {
        RELAUNCH_COUNT.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let crash_bytes =
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");
    let crash_events =
        crate::utils::event_xml::parse_events(&crate::utils::decode::decode_output(crash_bytes));
    let offer_time =
        chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 10, 13, 22, 0, 0).unwrap();
    app.offer_crashes(&[], &crash_events, offer_time);
    app.open_crash_report();
    assert!(
        app.overlays.crash_report.is_some(),
        "CrashReport modal should be open"
    );
    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0".to_string(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.process_background_events();

    assert!(!app.should_quit, "CrashReport modal must block relaunch");
    assert_eq!(RELAUNCH_COUNT.load(Ordering::SeqCst), 0);
    assert!(app.update.restart_into.is_some());

    // 2. Switching to an open SettingInput modal also keeps relaunch deferred.
    app.overlays.crash_report = None;
    app.overlays.setting_input = Some(SettingInput {
        setting_id: SettingId::TempCleanThresholdMb,
        setting_name: "Cleanup / temp size threshold".to_string(),
        unit: "MB".to_string(),
        min_value: 100,
        max_value: 100_000,
        buffer: "500".to_string(),
        error_msg: None,
    });
    app.process_background_events();

    assert!(!app.should_quit, "SettingInput modal must block relaunch");
    assert_eq!(RELAUNCH_COUNT.load(Ordering::SeqCst), 0);
    assert!(app.update.restart_into.is_some());

    // 3. Closing all modals allows the deferred relaunch to proceed.
    app.overlays.setting_input = None;
    app.process_background_events();

    assert!(app.should_quit);
    assert_eq!(RELAUNCH_COUNT.load(Ordering::SeqCst), 1);
    assert!(app.update.restart_into.is_none());

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn new_scan_and_background_scan_clear_last_repair_while_cancel_restores_it() {
    let mut app = App::new();
    let mut fixed = dirty_bit();
    fixed.is_fixed = true;
    app.issues = vec![fixed];
    app.scan.health_score = 100;
    app.scan.last_timestamp = Some("2026-12-01 09:00:00".to_string());
    app.scan.duration = Some(std::time::Duration::from_secs(25));
    app.repair.last_repair = Some((1, 0));
    app.repair.last_simulation = Some(2);

    // 1. Starting a new scan clears last_repair / last_simulation; cancelling restores them.
    let (mut app, tx_cancel) = scanning_again(app);
    assert_eq!(app.repair.last_repair, None);
    assert_eq!(app.repair.last_simulation, None);
    tx_cancel
        .send(ScanEvent::ScanCancelled {
            completed_modules: 0,
            total_modules: 17,
        })
        .await
        .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.last_repair, Some((1, 0)));
    assert_eq!(app.repair.last_simulation, Some(2));

    // 2. A completed clean scan leaves last_repair / last_simulation cleared.
    let (mut app, tx_complete) = scanning_again(app);
    tx_complete
        .send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        })
        .await
        .unwrap();
    app.process_background_events();
    assert_eq!(app.repair.last_repair, None);
    assert_eq!(app.repair.last_simulation, None);
    assert!(app.issues.is_empty());

    // 3. Loading a background scan also clears stale last_repair / last_simulation.
    app.repair.last_repair = Some((3, 1));
    app.repair.last_simulation = Some(4);
    let bg_scan = crate::app::ScanState {
        format: 1,
        timestamp: "2026-12-01 10:00:00".to_string(),
        issues: Vec::new(),
        archived_issues: Vec::new(),
        module_statuses: app
            .module_statuses
            .iter()
            .map(|(id, name, icon, _)| {
                (id.clone(), name.clone(), icon.clone(), ModuleStatus::Passed)
            })
            .collect(),
        not_checked: Vec::new(),
        health_score: 100,
        scan_duration_secs: Some(19),
        boot_id: None,
        boot_time_secs: None,
    };
    app.take_in_background_scan(bg_scan);
    assert_eq!(app.repair.last_repair, None);
    assert_eq!(app.repair.last_simulation, None);
}

#[tokio::test]
async fn cancelled_scan_restores_module_progress_list_and_home_view_stays_clean() {
    use crate::gui::bridge::LogKind;
    use crate::gui::views::home::build_state as build_home_state;
    use slint::Model;

    // 1. Complete a clean scan: all modules Passed with clean progress rows.
    let (mut app, tx1) = scanning_again(App::new());
    for (id, ..) in app.module_statuses.clone() {
        tx1.send(ScanEvent::ModuleFinished {
            module_id: id,
            issues: Vec::new(),
            not_checked: Vec::new(),
        })
        .await
        .unwrap();
        app.process_background_events();
    }
    tx1.send(ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert!(app.issues.is_empty());

    // 2. Start a second scan where one module fails and another reports a finding,
    //    then cancel before the remaining modules finish.
    let (mut app, tx2) = scanning_again(app);
    tx2.send(ScanEvent::ModuleFailed {
        module_id: "system_integrity".to_string(),
        error: "DISM returned 0x800f081f".to_string(),
    })
    .await
    .unwrap();
    tx2.send(ScanEvent::ModuleFinished {
        module_id: "storage".to_string(),
        issues: vec![dirty_bit()],
        not_checked: Vec::new(),
    })
    .await
    .unwrap();
    tx2.send(ScanEvent::ScanCancelled {
        completed_modules: 2,
        total_modules: app.module_statuses.len(),
    })
    .await
    .unwrap();
    app.process_background_events();

    assert!(!app.scan.is_scanning);
    assert!(app.issues.is_empty());
    for module in &app.scan.module_progress_list {
        assert_eq!(
            module.failure, None,
            "cancelled scan must restore clean module_progress_list for {}",
            module.id
        );
        assert_ne!(
            module.step, "Cancelled",
            "cancelled scan must not leave Cancelled on restored module {}",
            module.id
        );
        assert!(
            !module.step.contains("1 finding"),
            "cancelled scan must not leave partial findings step on {}",
            module.id
        );
    }

    let home = build_home_state(&app, false, LogKind::Scan);
    assert!(home.show_checks);
    for idx in 0..home.checks.row_count() {
        let row = home.checks.row_data(idx).unwrap();
        assert_eq!(row.status_text.as_str(), "Passed");
        assert_eq!(row.status_tone, 1);
        assert!(!row.has_failure);
        assert!(row.step_text.is_empty());
    }

    // 3. Channel disconnect during a second scan must also restore module_progress_list.
    let (mut app, tx3) = scanning_again(app);
    tx3.send(ScanEvent::ModuleFailed {
        module_id: "network".to_string(),
        error: "Network probe aborted".to_string(),
    })
    .await
    .unwrap();
    drop(tx3);
    app.process_background_events();
    assert!(!app.scan.is_scanning);
    for module in &app.scan.module_progress_list {
        assert_eq!(module.failure, None);
        assert_ne!(module.step, "Stopped unexpectedly");
    }
}

#[tokio::test]
async fn background_scan_ingestion_clears_stale_module_progress_failures_and_steps() {
    use crate::gui::bridge::LogKind;
    use crate::gui::views::home::build_state as build_home_state;
    use slint::Model;

    // 1. Run an in-app scan where one module fails and one reports a finding.
    let (mut app, tx) = scanning_again(App::new());
    tx.send(ScanEvent::ModuleFailed {
        module_id: "system_integrity".to_string(),
        error: "DISM access denied".to_string(),
    })
    .await
    .unwrap();
    tx.send(ScanEvent::ModuleFinished {
        module_id: "storage".to_string(),
        issues: vec![dirty_bit()],
        not_checked: Vec::new(),
    })
    .await
    .unwrap();
    tx.send(ScanEvent::ScanCompleted {
        total_issues: 1,
        health_score: 75,
    })
    .await
    .unwrap();
    app.process_background_events();
    assert!(
        app.scan
            .module_progress_list
            .iter()
            .any(|m| m.failure.is_some())
    );

    // 2. Ingest a clean WinMedicHelper background scan.
    let clean_bg = crate::app::ScanState {
        format: 1,
        timestamp: "2026-12-15 11:00:00".to_string(),
        issues: Vec::new(),
        archived_issues: Vec::new(),
        module_statuses: app
            .module_statuses
            .iter()
            .map(|(id, name, icon, _)| {
                (id.clone(), name.clone(), icon.clone(), ModuleStatus::Passed)
            })
            .collect(),
        not_checked: Vec::new(),
        health_score: 100,
        scan_duration_secs: Some(22),
        boot_id: None,
        boot_time_secs: None,
    };
    app.take_in_background_scan(clean_bg);

    for module in &app.scan.module_progress_list {
        assert_eq!(
            module.failure, None,
            "background scan must clear stale failure for {}",
            module.id
        );
        assert!(
            module.step.is_empty(),
            "background scan must clear stale step for {}: {}",
            module.id,
            module.step
        );
    }

    let home = build_home_state(&app, false, LogKind::Scan);
    assert!(home.show_checks);
    for idx in 0..home.checks.row_count() {
        let row = home.checks.row_data(idx).unwrap();
        assert_eq!(row.status_text.as_str(), "Passed");
        assert_eq!(row.status_tone, 1);
        assert!(!row.has_failure);
        assert!(row.step_text.is_empty());
    }
}
