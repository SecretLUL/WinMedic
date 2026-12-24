use super::*;
use crate::app::host::RecordingHost;
use crate::config::SettingId;
use crate::engine::issue::{RiskScore, Severity};
use crate::engine::runner::{
    DiagnosticEngine, IssueRepairDisposition, IssueRepairOutcome, PostRepairCleanup,
    RepairRunOutcome, RepairTermination, VssRunOutcome,
};
use crate::engine::scan_diff::{SCAN_SNAPSHOT_FILE_NAME, ScanSnapshotStore};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, NotChecked, Repaired};
use crate::safety::audit::AuditLogger;
use crate::safety::restore_point::RestorePointService;
use crate::utils::debug_log::DebugTrace;
use crate::utils::self_update::{InstalledUpdate, SignatureStatus, UpdateFailure};
use crate::utils::test_tmp::TempDir;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::{Sender, channel};
use tokio::sync::oneshot;

const RELEASE_URL: &str = "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0";

fn drain<T>(app: &mut App, tx: &Sender<T>, events: impl IntoIterator<Item = T>) {
    for ev in events {
        tx.try_send(ev).expect("channel has capacity");
    }
    app.process_background_events();
}

fn scanning_app() -> (App, Sender<ScanEvent>) {
    let mut app = App::new();
    let (tx, rx) = channel::<ScanEvent>(64);
    app.scan.event_rx = Some(rx);
    app.scan.is_scanning = true;
    app.scan.started_at = Some(Instant::now());
    (app, tx)
}

fn repairing_app(total: usize) -> (App, Sender<RepairEvent>, oneshot::Sender<RepairRunOutcome>) {
    let mut app = App::new();
    let (tx, rx) = channel::<RepairEvent>(64);
    let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
    app.repair.event_rx = Some(rx);
    app.repair.outcome_rx = Some(outcome_rx);
    app.repair.is_fixing = true;
    app.repair.total_to_fix = total;
    (app, tx, outcome_tx)
}

fn deliver_outcome(
    app: &mut App,
    outcome_tx: oneshot::Sender<RepairRunOutcome>,
    outcome: RepairRunOutcome,
) {
    outcome_tx.send(outcome).expect("outcome channel open");
    app.process_background_events();
}

fn issue_outcome(
    issue_id: &str,
    module_id: &str,
    disposition: IssueRepairDisposition,
    elapsed: Option<Duration>,
) -> IssueRepairOutcome {
    let (is_fixed, is_reboot_pending, is_selected, fix_error, nothing_to_remove) =
        match &disposition {
            IssueRepairDisposition::Fixed { .. } => (true, false, true, None, None),
            IssueRepairDisposition::NothingToRemove { reason } => {
                (true, false, true, None, Some(reason.clone()))
            }
            IssueRepairDisposition::RebootPending { .. } => (false, true, false, None, None),
            IssueRepairDisposition::Simulated { .. } => (false, false, true, None, None),
            IssueRepairDisposition::Failed { error } => {
                (false, false, true, Some(error.clone()), None)
            }
            IssueRepairDisposition::Cancelled {
                reason,
                was_started: true,
            } => (false, false, true, Some(reason.clone()), None),
            IssueRepairDisposition::Cancelled {
                was_started: false, ..
            } => (false, false, true, None, None),
            IssueRepairDisposition::SkippedVssMissing { reason } => {
                (false, false, true, Some(reason.clone()), None)
            }
        };
    IssueRepairOutcome {
        issue_id: issue_id.to_string(),
        module_id: module_id.to_string(),
        title: format!("Title for {issue_id}"),
        disposition,
        is_fixed,
        is_reboot_pending,
        is_selected,
        fix_error,
        nothing_to_remove,
        elapsed,
    }
}

fn progress(id: &str, percent: u8, step: &str) -> ScanEvent {
    ScanEvent::ModuleProgressUpdate(ModuleProgress {
        module_id: id.into(),
        progress_percent: percent,
        current_step: step.into(),
        log_message: None,
    })
}

fn mod_done(id: &str, issues: Vec<Issue>, not_checked: &[&str]) -> ScanEvent {
    ScanEvent::ModuleFinished {
        module_id: id.into(),
        issues,
        not_checked: not_checked.iter().map(|s| (*s).into()).collect(),
    }
}

fn mod_failed(id: &str, error: &str) -> ScanEvent {
    ScanEvent::ModuleFailed {
        module_id: id.into(),
        error: error.into(),
    }
}

fn scan_done(total_issues: usize, health_score: u8) -> ScanEvent {
    ScanEvent::ScanCompleted {
        total_issues,
        health_score,
    }
}

fn scan_cancelled(completed_modules: usize, total_modules: usize) -> ScanEvent {
    ScanEvent::ScanCancelled {
        completed_modules,
        total_modules,
    }
}

fn fix_started(id: &str, title: &str) -> RepairEvent {
    RepairEvent::FixStarted {
        issue_id: id.into(),
        title: title.into(),
    }
}

fn fix_output(line: &str) -> RepairEvent {
    RepairEvent::FixOutput {
        issue_id: "sys_dism_corrupt".into(),
        line: line.into(),
    }
}

fn fix_done(id: &str, result: Result<Repaired, String>) -> RepairEvent {
    RepairEvent::FixFinished {
        issue_id: id.into(),
        result,
    }
}

fn completed_outcome(
    dry_run: bool,
    fixed_count: usize,
    failed_count: usize,
    issues: Vec<IssueRepairOutcome>,
) -> RepairRunOutcome {
    RepairRunOutcome {
        dry_run,
        termination: RepairTermination::Completed,
        fixed_count,
        failed_count,
        vss: VssRunOutcome::default(),
        issues,
    }
}

fn cancelled_outcome(
    dry_run: bool,
    fixed_count: usize,
    failed_count: usize,
    remaining: usize,
    issues: Vec<IssueRepairOutcome>,
) -> RepairRunOutcome {
    RepairRunOutcome {
        dry_run,
        termination: RepairTermination::Cancelled { remaining },
        fixed_count,
        failed_count,
        vss: VssRunOutcome::default(),
        issues,
    }
}

fn vss_missing_outcome(
    msg: &str,
    fixed_count: usize,
    unstarted_count: usize,
    issues: Vec<IssueRepairOutcome>,
) -> RepairRunOutcome {
    RepairRunOutcome {
        dry_run: false,
        termination: RepairTermination::RestorePointMissing,
        fixed_count,
        failed_count: unstarted_count,
        vss: VssRunOutcome {
            requested: true,
            success: Some(false),
            missing_aborted: true,
            message: Some(msg.to_string()),
            elapsed: Some(Duration::from_secs(2)),
        },
        issues,
    }
}

fn find<'a>(app: &'a App, id: &str) -> &'a ModuleScanProgress {
    app.scan
        .module_progress_list
        .iter()
        .find(|m| m.id == id)
        .expect("module is registered")
}

fn sample_issue(id: &str, module_id: &str, severity: Severity) -> Issue {
    Issue::new(
        id,
        module_id,
        format!("Title for {id}"),
        "Category",
        severity,
        RiskScore::Medium,
        "Description",
        "Details",
        "Fix",
        vec![],
    )
}

fn dirty_bit() -> Issue {
    sample_issue("storage_dirty_bit", "storage", Severity::Critical).with_requires_reboot(true)
}

fn waiting(mut issue: Issue) -> Issue {
    issue.is_reboot_pending = true;
    issue.is_selected = false;
    issue
}

fn scanning_again(mut app: App) -> (App, Sender<ScanEvent>) {
    // No modules: the scan must not probe the host machine.
    app.engine = std::sync::Arc::new(DiagnosticEngine::with_modules(Vec::new()));
    app.start_scan();
    assert!(app.scan.is_scanning);
    let (tx, rx) = channel::<ScanEvent>(32);
    app.scan.event_rx = Some(rx);
    (app, tx)
}

fn finish_scan(app: &mut App, tx: &Sender<ScanEvent>, reports: Vec<(&str, Vec<Issue>)>) {
    let mut events: Vec<ScanEvent> = reports
        .into_iter()
        .map(|(id, issues)| mod_done(id, issues, &[]))
        .collect();
    events.push(scan_done(0, 0));
    drain(app, tx, events);
}

fn finish_repair_run(app: &mut App, first: &str, second: &str) {
    let (tx, rx) = channel::<RepairEvent>(16);
    let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
    app.repair.event_rx = Some(rx);
    app.repair.outcome_rx = Some(outcome_rx);
    app.repair.is_fixing = true;
    app.repair.tally.clear();
    let module_of = |id: &str| {
        app.issues
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.module_id.clone())
            .unwrap_or_else(|| "page_file".to_string())
    };
    let outcomes = vec![
        issue_outcome(
            first,
            &module_of(first),
            IssueRepairDisposition::Fixed {
                message: "Done.".into(),
            },
            Some(Duration::from_secs(1)),
        ),
        issue_outcome(
            second,
            &module_of(second),
            IssueRepairDisposition::Failed {
                error: "access denied".into(),
            },
            Some(Duration::from_secs(1)),
        ),
    ];
    drop(tx);
    deliver_outcome(
        app,
        outcome_tx,
        completed_outcome(app.dry_run, 1, 1, outcomes),
    );
}

fn app_with_scratch_audit_log() -> (App, TempDir) {
    let (app, _host, dir) = app_with_scratch_audit_log_and_host();
    (app, dir)
}

fn app_with_scratch_audit_log_and_host() -> (App, Arc<RecordingHost>, TempDir) {
    let dir = TempDir::new("events_audit");
    let host = RecordingHost::shared();
    host.set_audit_logger(AuditLogger::with_dir_and_size(
        dir.path().to_path_buf(),
        5 * 1024 * 1024,
    ));
    let mut app = App::with_host(host.clone());
    app.is_updating = true;
    (app, host, dir)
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

fn finish_update(app: &mut App, result: Result<InstalledUpdate, UpdateFailure>) {
    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".into(),
            release_url: RELEASE_URL.into(),
            result,
        })
        .unwrap();
    app.process_background_events();
}

#[tokio::test]
async fn scan_progress_trace_isolation_step_clocks_failure_and_late_updates() {
    let (mut app, tx) = scanning_app();
    app.scan.started_at = Some(Instant::now() - Duration::from_secs(90));

    // Per-module steps stay isolated and repeating a step preserves its clock.
    drain(
        &mut app,
        &tx,
        [
            progress("storage", 40, "Measuring temp size..."),
            progress("system_cleaner", 10, "Analysing WinSxS..."),
            progress("network", 20, "Testing DNS..."),
        ],
    );
    assert_eq!(find(&app, "system_cleaner").step, "Analysing WinSxS...");
    assert_eq!(find(&app, "network").step, "Testing DNS...");
    let storage_since = find(&app, "storage").step_since;
    let cleaner_first = find(&app, "system_cleaner").step_since.expect("stamped");

    // Verbose trace lines append to log without resetting percent, step, or clock.
    let (trace_tx, mut trace_rx) = channel::<ModuleProgress>(8);
    DebugTrace::scan("storage", Some(trace_tx), true)
        .data(r"C:\Windows\Temp (directory)")
        .await;
    drain(
        &mut app,
        &tx,
        [
            ScanEvent::ModuleProgressUpdate(trace_rx.recv().await.unwrap()),
            progress("system_cleaner", 10, "Analysing WinSxS..."),
        ],
    );
    let storage = find(&app, "storage");
    assert_eq!(storage.percent, 40);
    assert_eq!(storage.step, "Measuring temp size...");
    assert_eq!(storage.step_since, storage_since);
    assert!(
        app.scan
            .log_messages
            .iter()
            .any(|l| l.ends_with(r"C:\Windows\Temp (directory)"))
    );
    assert_eq!(find(&app, "system_cleaner").step_since, Some(cleaner_first));

    // A genuinely new step restarts the clock.
    drain(&mut app, &tx, [progress("system_cleaner", 22, "WUDO...")]);
    assert!(find(&app, "system_cleaner").step_since > Some(cleaner_first));

    // Finished and failed modules stop their clocks and ignore late progress updates (Bug #15).
    drain(
        &mut app,
        &tx,
        [
            ScanEvent::ModuleStarted("network".into()),
            mod_done("network", vec![], &[]),
            progress("event_log", 15, "Checking minidumps..."),
            mod_failed("event_log", "access denied"),
            ScanEvent::ModuleProgressUpdate(ModuleProgress {
                module_id: "network".into(),
                progress_percent: 45,
                current_step: "Stale DNS...".into(),
                log_message: Some("late network log".into()),
            }),
            progress("event_log", 20, "Stale minidump..."),
        ],
    );
    let net = find(&app, "network");
    assert!(net.is_done && net.percent == 100 && net.step != "Stale DNS...");
    let evt = find(&app, "event_log");
    assert!(evt.is_done && evt.percent == 100 && evt.step != "Stale minidump...");
    assert_eq!(evt.failure.as_deref(), Some("access denied"));
    assert_eq!(evt.step_elapsed(), None);

    // ScanCompleted freezes elapsed clock and ignores stray post-scan progress updates.
    drain(
        &mut app,
        &tx,
        [
            scan_done(0, 100),
            progress("storage", 10, "Stale post-scan"),
        ],
    );
    assert!(!app.scan.is_scanning && app.scan.overall_progress == 100);
    assert_ne!(find(&app, "storage").step, "Stale post-scan");
    let frozen = app.scan_elapsed().expect("timed run");
    assert!(frozen >= Duration::from_secs(90));
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(app.scan_elapsed(), Some(frozen));
}

#[test]
fn overall_progress_weights_system_cleaner_above_other_modules() {
    let (mut app, tx) = scanning_app();
    let weight = find(&app, "system_cleaner").weight as usize;
    assert!(weight > 1 && find(&app, "network").weight == 1);
    let total = app.scan.module_progress_list.len() - 1 + weight;

    drain(
        &mut app,
        &tx,
        [
            progress("system_cleaner", 10, "Analysing..."),
            progress("network", 80, "Winsock..."),
        ],
    );
    assert_eq!(
        app.scan.overall_progress as usize,
        (10 * weight + 80) / total
    );

    let events: Vec<_> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|m| m.id != "system_cleaner")
        .map(|m| progress(&m.id, 100, "Done"))
        .chain(std::iter::once(progress("system_cleaner", 50, "Half")))
        .collect();
    drain(&mut app, &tx, events);
    assert!((70..=80).contains(&app.scan.overall_progress));
}

#[test]
fn self_update_install_retarget_active_run_wait_and_failure_audit() {
    // 1. Standard install restarts into new binary and writes SUCCESS audit entry with SHA256.
    let (mut app, host, _dir) = app_with_scratch_audit_log_and_host();
    finish_update(&mut app, Ok(installed_update()));
    assert!(!app.is_updating && app.available_update.is_none() && app.should_quit);
    assert_eq!(
        host.started_updates(),
        vec![PathBuf::from(r"C:\Tools\winmedic.exe")]
    );
    let entry = app
        .safety
        .audit_entries
        .iter()
        .find(|e| e.action_type == "UPDATE")
        .expect("audit entry");
    assert_eq!(entry.status, "SUCCESS");
    assert!(entry.details.contains(&"a".repeat(64)));

    // 2. A renamed install launches the new filename.
    let (mut app, host, _dir) = app_with_scratch_audit_log_and_host();
    let mut renamed = installed_update();
    renamed.replaced = PathBuf::from(r"C:\Tools\winmedic-v0.1.0.exe");
    renamed.installed = PathBuf::from(r"C:\Tools\winmedic-v0.2.0.exe");
    finish_update(&mut app, Ok(renamed));
    assert_eq!(
        host.started_updates().first().map(PathBuf::as_path),
        Some(Path::new(r"C:\Tools\winmedic-v0.2.0.exe"))
    );

    // 3. Active repair run defers restart until the run ends.
    let (mut app, _dir) = app_with_scratch_audit_log();
    app.repair.is_fixing = true;
    finish_update(&mut app, Ok(installed_update()));
    assert!(!app.should_quit && app.update.restart_into.is_some());
    app.repair.is_fixing = false;
    app.process_background_events();
    assert!(app.should_quit);

    // 4. Failed relaunch stays open and clears restart_into so it does not retry every frame.
    let (mut app, host, _dir) = app_with_scratch_audit_log_and_host();
    host.set_start_update_result(Err("access denied".into()));
    finish_update(&mut app, Ok(installed_update()));
    assert!(!app.should_quit && app.update.restart_into.is_none() && app.status_message.is_some());

    // 5. Verification failure clears updating flag and logs VERIFICATION audit entry.
    let (mut app, _dir) = app_with_scratch_audit_log();
    finish_update(&mut app, Err(UpdateFailure::Verification("SHA256".into())));
    assert!(!app.is_updating && app.available_update.is_none() && !app.should_quit);
    let entry = app
        .safety
        .audit_entries
        .iter()
        .find(|e| e.action_type == "UPDATE")
        .expect("refusal audited");
    assert_eq!(entry.status, "VERIFICATION");
}

#[test]
fn self_update_download_fraction_and_late_progress_cleanup() {
    let mut app = App::new();
    assert_eq!(app.update_download_fraction(), None);
    app.is_updating = true;
    assert_eq!(app.update_download_fraction(), None);

    for (received, total, expected) in [
        (0, 16_000_000, Some(0.0)),
        (4_000_000, 16_000_000, Some(0.25)),
        (16_000_000, 16_000_000, Some(1.0)),
        (17_000_000, 16_000_000, Some(1.0)),
        (4_000_000, 0, None),
    ] {
        app.bg_tx
            .send(BackgroundEvent::UpdateDownloaded { received, total })
            .unwrap();
        app.process_background_events();
        assert_eq!(app.update.download, Some((received, total)));
        assert_eq!(app.update_download_fraction(), expected);
    }

    app.bg_tx
        .send(BackgroundEvent::UpdateInstallStep("Verifying...".into()))
        .unwrap();
    app.process_background_events();
    assert_eq!(app.update.step.as_deref(), Some("Verifying..."));

    // Late download/step events after finish must not linger or overwrite the outcome.
    let (mut app, _dir) = app_with_scratch_audit_log();
    app.update.step = Some("Installing...".into());
    app.update.download = Some((10, 10));
    app.bg_tx
        .send(BackgroundEvent::UpdateInstallFinished {
            version: "v0.2.0".into(),
            release_url: RELEASE_URL.into(),
            result: Ok(installed_update()),
        })
        .unwrap();
    app.bg_tx
        .send(BackgroundEvent::UpdateDownloaded {
            received: 5,
            total: 10,
        })
        .unwrap();
    app.bg_tx
        .send(BackgroundEvent::UpdateInstallStep("Late step".into()))
        .unwrap();
    app.process_background_events();

    assert_eq!(app.update.step, None);
    assert_eq!(app.update.download, None);
    assert_eq!(app.update_download_fraction(), None);
    assert_ne!(app.status_message.as_deref(), Some("Late step"));
}

#[test]
fn explicit_quit_during_update_or_repair_never_relaunches_update() {
    let (mut app, host, _dir) = app_with_scratch_audit_log_and_host();
    app.request_quit();
    assert!(!app.should_quit && app.quit_when_repairs_end);
    finish_update(&mut app, Ok(installed_update()));
    assert!(!app.is_updating && app.should_quit && app.update.restart_into.is_none());
    assert!(host.started_updates().is_empty());

    let host = RecordingHost::shared();
    let mut app = App::with_host(host.clone());
    let (_tx, rx) = channel::<RepairEvent>(64);
    let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
    app.repair.event_rx = Some(rx);
    app.repair.outcome_rx = Some(outcome_rx);
    app.repair.is_fixing = true;
    app.repair.total_to_fix = 1;
    app.update.restart_into = Some(PathBuf::from(r"C:\Tools\winmedic.exe"));
    app.request_quit();
    assert!(app.quit_when_repairs_end && app.update.restart_into.is_none());
    deliver_outcome(
        &mut app,
        outcome_tx,
        cancelled_outcome(false, 0, 0, 1, vec![]),
    );
    assert!(app.should_quit && host.started_updates().is_empty());
}

#[test]
fn deferred_self_update_waits_for_open_non_confirm_modals() {
    let (mut app, host, _dir) = app_with_scratch_audit_log_and_host();
    let crash_bytes =
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");
    let crash_events =
        crate::utils::event_xml::parse_events(&crate::utils::decode::decode_output(crash_bytes));
    let offer_time =
        chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 10, 13, 22, 0, 0).unwrap();
    app.offer_crashes(&[], &crash_events, offer_time);
    app.open_crash_report();
    assert!(app.crash_report().is_some());

    finish_update(&mut app, Ok(installed_update()));
    assert!(!app.should_quit && app.update.restart_into.is_some());
    assert_eq!(host.started_updates().len(), 0);

    app.close_crash_report();
    app.select_setting(SettingId::TempCleanThresholdMb);
    app.open_setting_input();
    app.process_background_events();
    assert!(!app.should_quit && app.update.restart_into.is_some());
    assert_eq!(host.started_updates().len(), 0);

    app.cancel_setting_input();
    app.process_background_events();
    assert!(app.should_quit && app.update.restart_into.is_none());
    assert_eq!(host.started_updates().len(), 1);
}

#[test]
fn setting_changed_during_scan_or_repair_reaches_engine_on_completion() {
    let (mut app, tx) = scanning_app();
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert!(app.config.verbose_logging && !app.engine.verbose_logging);
    drain(&mut app, &tx, [scan_done(0, 100)]);
    assert!(app.engine.verbose_logging);

    let (mut app, _tx, outcome_tx) = repairing_app(0);
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert!(app.config.verbose_logging && !app.engine.verbose_logging);
    deliver_outcome(&mut app, outcome_tx, completed_outcome(false, 0, 0, vec![]));
    assert!(app.engine.verbose_logging);
}

#[test]
fn dry_run_preserves_real_repair_counts_and_scan_diff_rules() {
    let (mut app, _tx, outcome_tx) = repairing_app(3);
    deliver_outcome(&mut app, outcome_tx, completed_outcome(false, 2, 1, vec![]));
    assert_eq!(app.repair.last_repair, Some((2, 1)));
    assert_eq!(app.repair.last_simulation, None);

    for (outcome, planned) in [
        (completed_outcome(true, 3, 0, vec![]), 3),
        (cancelled_outcome(true, 1, 0, 2, vec![]), 1),
    ] {
        let (_tx, rx) = channel::<RepairEvent>(4);
        let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
        app.repair.event_rx = Some(rx);
        app.repair.outcome_rx = Some(outcome_rx);
        app.repair.is_fixing = true;
        app.dry_run = true;
        deliver_outcome(&mut app, outcome_tx, outcome);
        assert!(!app.repair.is_fixing && app.repair.last_repair == Some((2, 1)));
        assert_eq!(app.repair.last_simulation, Some(planned));
    }

    let prev = ScanSnapshot::from_issues_at(
        &[sample_issue("a", "page_file", Severity::Warning)],
        70,
        "2026-10-10 09:00:00",
    );
    let curr = ScanSnapshot::from_issues_at(
        &[sample_issue("b", "page_file", Severity::Warning)],
        80,
        "2026-10-10 10:00:00",
    );
    let expected = ScanDiff::compute(&prev, &curr);
    for (dry_run, outcome, clears) in [
        (false, completed_outcome(false, 1, 0, vec![]), true),
        (false, cancelled_outcome(false, 1, 0, 1, vec![]), true),
        (true, completed_outcome(true, 1, 0, vec![]), false),
        (false, completed_outcome(false, 0, 1, vec![]), false),
    ] {
        let (mut app, _tx, outcome_tx) = repairing_app(1);
        app.dry_run = dry_run;
        app.scan.last_diff = Some(expected.clone());
        deliver_outcome(&mut app, outcome_tx, outcome);
        assert_eq!(
            app.scan.last_diff,
            if clears { None } else { Some(expected.clone()) }
        );
    }
}

#[tokio::test]
async fn finished_repair_is_recorded_and_saved_before_the_run_ends() {
    for (dry_run, recorded) in [(false, true), (true, false)] {
        let host = RecordingHost::shared();
        host.set_persistence(true);
        let mut app = App::with_host(host.clone());
        let (tx, rx) = channel::<RepairEvent>(64);
        let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
        app.repair.event_rx = Some(rx);
        app.repair.outcome_rx = Some(outcome_rx);
        app.repair.is_fixing = true;
        app.dry_run = dry_run;
        app.scan.last_timestamp = Some("2026-01-01 12:00:00".into());
        app.issues = vec![
            sample_issue("net_dns_failure", "network", Severity::Critical),
            sample_issue("sys_dism_corrupt", "system_integrity", Severity::Critical),
        ];
        drain(
            &mut app,
            &tx,
            [RepairEvent::FixFinished {
                issue_id: "net_dns_failure".into(),
                result: Ok(Repaired::Changed("done".into())),
            }],
        );
        assert!(app.repair.is_fixing);
        assert_eq!(app.issues[0].is_fixed, recorded, "dry_run: {dry_run}");
        assert_eq!(host.saved_scan_states(), usize::from(recorded));

        // The run dies without an outcome: what it finished stays recorded.
        drop(outcome_tx);
        app.process_background_events();
        assert!(!app.repair.is_fixing);
        assert_eq!(app.issues[0].is_fixed, recorded, "dry_run: {dry_run}");
        assert!(!app.issues[1].is_fixed);
    }
}

#[tokio::test]
async fn restore_point_missing_confirmation_gate_partial_vss_and_modal_queue() {
    // 1. Missing restore point halts repair (0-fixed leaves last_repair None), never marks
    //    unstarted issues as failed, opens confirm gate, and confirming starts repair.
    let (mut app, _tx, outcome_tx) = repairing_app(1);
    app.issues = vec![sample_issue(
        "sys_dism_corrupt",
        "system_integrity",
        Severity::Critical,
    )];
    let blocked_note = "Nothing was repaired: System Protection is off";
    deliver_outcome(
        &mut app,
        outcome_tx,
        vss_missing_outcome(
            "System Protection is off",
            0,
            1,
            vec![issue_outcome(
                "sys_dism_corrupt",
                "system_integrity",
                IssueRepairDisposition::SkippedVssMissing {
                    reason: blocked_note.into(),
                },
                None,
            )],
        ),
    );
    assert!(!app.repair.is_fixing && !app.issues[0].is_fixed && app.repair.vss_failed);
    assert_eq!(app.issues[0].fix_error, None);
    assert_eq!(app.repair.last_repair, None);
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::RepairWithoutRestorePoint { reason })
            if reason == "System Protection is off"
    ));
    app.confirm_pending_action();
    assert!(app.pending_confirm().is_none() && app.repair.is_fixing);

    // 2. Partial VSS prerequisite repair before RestorePointMissing updates derived health,
    //    `last_repair`, and leaves the unstarted issue open but not failed (Bug #36).
    let (mut app, _tx, outcome_tx) = repairing_app(2);
    app.issues = vec![
        sample_issue("sys_vss_disabled", "system_integrity", Severity::Critical),
        sample_issue("net_dns_failure", "network", Severity::Critical),
    ];
    let initial_health = app.health_score();
    deliver_outcome(
        &mut app,
        outcome_tx,
        vss_missing_outcome(
            "System Protection is off",
            1,
            1,
            vec![
                issue_outcome(
                    "sys_vss_disabled",
                    "system_integrity",
                    IssueRepairDisposition::Fixed {
                        message: "enabled".into(),
                    },
                    Some(Duration::from_secs(1)),
                ),
                issue_outcome(
                    "net_dns_failure",
                    "network",
                    IssueRepairDisposition::SkippedVssMissing {
                        reason: "No further repairs were started: System Protection is off".into(),
                    },
                    None,
                ),
            ],
        ),
    );
    let expected_health = DiagnosticEngine::calculate_health_score(&app.issues);
    assert!(expected_health > initial_health && app.health_score() == expected_health);
    assert!(app.issues[0].is_fixed && app.issues[0].fix_error.is_none());
    assert!(!app.issues[1].is_fixed && app.issues[1].fix_error.is_none());
    assert_eq!(app.repair.last_repair, Some((1, 0)));
    assert!(!app.repair.is_fixing && app.repair.vss_failed);

    // 3. Open confirm modal is not overwritten; deferred RestorePointMissing promotes on dismiss
    //    and holds pending restart_into until all modals close.
    let (mut app, _tx, outcome_tx) = repairing_app(1);
    app.open_confirm(ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "0.2.0".into(),
        release_url: RELEASE_URL.into(),
        download: None,
    });
    app.update.restart_into = Some(PathBuf::from(r"C:\Tools\winmedic-v0.2.0.exe"));
    deliver_outcome(
        &mut app,
        outcome_tx,
        vss_missing_outcome("System Protection is off", 0, 1, vec![]),
    );
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::UpdateAvailable { .. })
    ));
    assert!(!app.should_quit && app.update.restart_into.is_some());

    app.dismiss_confirm();
    assert!(matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::RepairWithoutRestorePoint { .. })
    ));
    app.process_background_events();
    assert!(!app.should_quit && app.update.restart_into.is_some());

    app.dismiss_confirm();
    app.process_background_events();
    assert!(app.should_quit);
}

#[test]
fn repair_progress_dism_dedup_new_steps_and_substep_reset() {
    // 1. Step percentage tracking, fraction calculation, and finish reset.
    let (mut app, tx, _outcome_tx) = repairing_app(4);
    app.repair.console_lines.clear();
    drain(
        &mut app,
        &tx,
        [
            fix_started("sys_dism_corrupt", "Component store"),
            fix_output("Image Version: 10.0.26200.9457"),
            fix_output("[=   10.0%   ]"),
            fix_output("[==  50.0%   ]"),
        ],
    );
    assert_eq!(app.repair.current_fix_title, "Component store");
    assert_eq!(app.repair.step_percent, Some(50.0));
    assert!(app.repair_step_elapsed().is_some());
    assert_eq!(app.repair_fraction(), 0.5 / 4.0);
    assert_eq!(app.repair.console_lines.len(), 3);

    drain(
        &mut app,
        &tx,
        [fix_done(
            "sys_dism_corrupt",
            Ok(Repaired::Changed("done".into())),
        )],
    );
    assert_eq!(app.repair.step_percent, None);
    assert_eq!(app.repair_step_elapsed(), None);
    assert_eq!(app.repair_fraction(), 1.0 / 4.0);

    // 2. Real DISM fixture collapses 118 progress redraws into 1 line while preserving summary output.
    let captured = include_bytes!("../../tests/fixtures/console/dism_scanhealth_progress.bin");
    let mut decoder = crate::utils::decode::LineDecoder::new();
    let mut lines = decoder.push(captured);
    lines.extend(decoder.finish());
    let (mut app, tx, _outcome_tx) = repairing_app(1);
    app.repair.console_lines.clear();
    drain(&mut app, &tx, [fix_started("sys_dism_corrupt", "DISM")]);
    for line in lines {
        drain(&mut app, &tx, [fix_output(&line)]);
    }
    assert_eq!(app.repair.step_percent, Some(100.0));
    let bars: Vec<_> = app
        .repair
        .console_lines
        .iter()
        .filter(|l| l.contains('%'))
        .collect();
    assert_eq!(bars.len(), 1);
    assert!(bars[0].contains("100.0%"));
    assert!(
        app.repair
            .console_lines
            .contains(&"The component store is repairable.".to_string())
    );

    // 3. Separate steps get separate progress lines; FixStep resets stale percentage.
    let (mut app, tx, _outcome_tx) = repairing_app(2);
    app.repair.console_lines.clear();
    drain(
        &mut app,
        &tx,
        [
            fix_started("first", "first"),
            fix_output("[==========100.0%==========]"),
            fix_started("second", "second"),
            fix_output("[==========100.0%==========]"),
        ],
    );
    assert_eq!(
        app.repair
            .console_lines
            .iter()
            .filter(|l| l.contains("100.0%"))
            .count(),
        2
    );

    app.repair.fixed_count = 1;
    drain(
        &mut app,
        &tx,
        [RepairEvent::FixStep {
            issue_id: "second".into(),
            step: "Verifying WinSxS...".into(),
        }],
    );
    assert_eq!(app.repair.current_fix_title, "Verifying WinSxS...");
    assert_eq!(app.repair.step_percent, None);
    assert!(app.repair_fraction() < 1.0);
    drain(&mut app, &tx, [fix_output("[=== 42.0% ===]")]);
    assert_eq!(app.repair.step_percent, Some(42.0));
}

#[test]
fn repair_outcomes_reboot_pending_and_nothing_to_remove() {
    let (mut app, _tx, outcome_tx) = repairing_app(1);
    app.issues = vec![
        sample_issue("pagefile_disabled", "page_file", Severity::Warning)
            .with_requires_reboot(true),
    ];
    deliver_outcome(
        &mut app,
        outcome_tx,
        completed_outcome(
            false,
            1,
            0,
            vec![issue_outcome(
                "pagefile_disabled",
                "page_file",
                IssueRepairDisposition::RebootPending {
                    message: "reboot".into(),
                },
                Some(Duration::from_secs(1)),
            )],
        ),
    );
    assert!(!app.repair.is_fixing && app.issues[0].is_reboot_pending && !app.issues[0].is_fixed);
    assert_eq!(app.repairs_waiting_for_restart(), 1);
    assert!(!matches!(
        app.pending_confirm(),
        Some(ConfirmRequest::RestartRequired { .. })
    ));

    // Repaired::NothingToRemove is recorded as fixed, never failed (#228).
    let (mut app, _tx, outcome_tx) = repairing_app(1);
    app.issues = vec![sample_issue(
        "sys_clean_winsxs",
        "system_cleaner",
        Severity::Warning,
    )];
    let why = "DISM still reports 2 reclaimable package(s).";
    deliver_outcome(
        &mut app,
        outcome_tx,
        completed_outcome(
            false,
            1,
            0,
            vec![issue_outcome(
                "sys_clean_winsxs",
                "system_cleaner",
                IssueRepairDisposition::NothingToRemove { reason: why.into() },
                Some(Duration::from_secs(1)),
            )],
        ),
    );
    assert!(app.issues[0].is_fixed && app.issues[0].fix_error.is_none());
    assert_eq!(app.issues[0].nothing_to_remove.as_deref(), Some(why));
    assert_eq!(app.repair.last_repair, Some((1, 0)));
}

#[tokio::test]
async fn quit_lifecycle_idle_scanning_repair_cancel_disconnect_and_rollback_panic() {
    let mut idle = App::new();
    idle.request_quit();
    assert!(idle.should_quit);

    let mut scanning = App::new();
    scanning.scan.is_scanning = true;
    scanning.request_quit();
    assert!(scanning.should_quit);

    // Quit during repair cancels token and waits until RepairRunOutcome arrives (#255).
    let (mut app, _tx, outcome_tx) = repairing_app(3);
    let cancel = tokio_util::sync::CancellationToken::new();
    app.cancel_token = Some(cancel.clone());
    app.request_quit();
    assert!(cancel.is_cancelled());
    app.process_background_events();
    assert!(!app.should_quit);

    deliver_outcome(
        &mut app,
        outcome_tx,
        cancelled_outcome(false, 1, 0, 2, vec![]),
    );
    assert!(!app.repair.is_fixing && app.should_quit && app.repair.last_repair == Some((1, 0)));

    // Repair outcome channel disconnect resets is_fixing and completes deferred quit.
    let (mut app, tx, outcome_tx) = repairing_app(2);
    app.request_quit();
    assert!(app.quit_when_repairs_end && !app.should_quit);
    drop(tx);
    drop(outcome_tx);
    app.process_background_events();
    assert!(!app.repair.is_fixing && app.repair.event_rx.is_none() && app.should_quit);

    // Rollback panic clears is_restoring via DropGuard and completes deferred quit.
    let host = RecordingHost::shared();
    host.set_restore_registry_handler(|_| panic!("simulated reg import crash"));
    let mut app = App::with_host(host);
    app.open_confirm(ConfirmRequest::Rollback {
        description: "Test backup".into(),
        key_path: r"HKCU\Test".into(),
        file_path: r"C:\nonexistent.reg".into(),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    });
    app.confirm_pending_action();
    assert!(app.safety.is_restoring);
    app.request_quit();
    assert!(!app.should_quit);
    for _ in 0..50 {
        app.process_background_events();
        if !app.safety.is_restoring {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!app.safety.is_restoring && app.should_quit);
}

#[tokio::test]
async fn scan_cancel_disconnect_and_background_ingestion_restore_or_clear_state() {
    // 1. Cancelled first scan leaves no scan and no spinning badges.
    let (mut app, tx) = scanning_again(App::new());
    drain(&mut app, &tx, [scan_cancelled(0, 14)]);
    assert!(!app.scan.is_scanning && app.scan.last_timestamp.is_none());
    assert!(app.scan_to_save().is_none());
    assert!(
        app.module_statuses
            .iter()
            .all(|m| m.3 != ModuleStatus::Scanning)
    );

    // 2. Cancelled follow-up scan restores previous issues, score, badges, not_checked,
    //    timestamp, duration, and last_repair/last_simulation (#249).
    let scanned_at = "2026-11-01 10:00:00";
    let mut app = App::new();
    app.issues = vec![dirty_bit()];
    app.scan.last_timestamp = Some(scanned_at.into());
    app.scan.duration = Some(Duration::from_secs(42));
    app.repair.last_repair = Some((1, 0));
    app.repair.last_simulation = Some(2);
    let storage = app
        .module_statuses
        .iter()
        .position(|m| m.0 == "storage")
        .unwrap();
    app.module_statuses[storage].3 = ModuleStatus::Critical(1);
    let health = app.health_score();
    let last_time = NotChecked::of("storage", &["Not checked last time.".into()]);
    app.scan.not_checked = last_time.clone();

    let (mut app, tx) = scanning_again(app);
    assert!(app.issues.is_empty() && app.scan.not_checked.is_empty());
    assert_eq!(
        (app.repair.last_repair, app.repair.last_simulation),
        (None, None)
    );
    drain(
        &mut app,
        &tx,
        [
            mod_failed("system_integrity", "DISM error"),
            mod_done("network", Vec::new(), &["Not checked this time."]),
            scan_cancelled(1, 14),
        ],
    );
    assert!(
        !app.scan.is_scanning && app.issues.len() == 1 && app.issues[0].id == "storage_dirty_bit"
    );
    assert_eq!(app.health_score(), health);
    assert_eq!(app.module_statuses[storage].3, ModuleStatus::Critical(1));
    assert_eq!(app.scan.not_checked, last_time);
    assert_eq!(app.scan.last_timestamp.as_deref(), Some(scanned_at));
    assert_eq!(app.scan.duration, Some(Duration::from_secs(42)));
    assert_eq!(app.repair.last_repair, Some((1, 0)));
    assert_eq!(app.repair.last_simulation, Some(2));
    assert!(
        app.scan
            .module_progress_list
            .iter()
            .all(|m| m.failure.is_none())
    );
    let saved = app.scan_to_save().expect("saved scan preserved");
    assert_eq!(saved.timestamp, scanned_at);
    assert_eq!(saved.not_checked, last_time);

    // 3. Cancel/disconnect clamps stale selected_filtered_index across list lengths.
    for (initial_ids, stale_idx, expected_idx, disconnect) in [
        (vec!["a", "b"], 5usize, 1usize, false),
        (vec![], 3, 0, false),
        (vec!["only"], 4, 0, true),
    ] {
        let mut a = App::new();
        a.issues = initial_ids
            .into_iter()
            .map(|id| sample_issue(id, "page_file", Severity::Warning))
            .collect();
        let (mut a, tx) = scanning_again(a);
        a.selected_filtered_index = stale_idx;
        if disconnect {
            tx.try_send(mod_failed("network", "aborted")).unwrap();
            drop(tx);
            a.process_background_events();
        } else {
            drain(&mut a, &tx, [scan_cancelled(0, 1)]);
        }
        assert!(!a.scan.is_scanning && a.scan.event_rx.is_none());
        assert_eq!(a.selected_filtered_index, expected_idx);
        assert!(
            a.scan
                .module_progress_list
                .iter()
                .all(|m| m.failure.is_none())
        );
    }
}

#[tokio::test]
async fn scan_carry_over_reboot_pending_selection_errors_and_not_checked() {
    // 1. Unchecked notes are preserved without counting as findings.
    let (mut app, tx) = scanning_again(App::new());
    drain(
        &mut app,
        &tx,
        [
            mod_done("system_cleaner", Vec::new(), &["WinSxS skipped."]),
            scan_done(0, 100),
        ],
    );
    assert_eq!(
        app.scan.not_checked,
        NotChecked::of("system_cleaner", &["WinSxS skipped.".into()])
    );
    assert!(app.issues.is_empty() && app.health_score() == 100);

    // 2. Reboot-pending repairs stay waiting across re-scans whether re-reported or not (#158);
    //    archived waiting repairs stay archived; Windows' own pending reboot is not carried over.
    let page_file = waiting(
        sample_issue("pagefile_disabled", "page_file", Severity::Warning)
            .with_requires_reboot(true),
    );
    let mut archived = waiting(dirty_bit());
    archived.id = "winsock_reset".into();
    archived.module_id = "network".into();
    let windows = crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");

    let mut app = App::new();
    app.issues = vec![waiting(dirty_bit()), page_file, waiting(windows)];
    app.scan.archived_issues = vec![archived];
    let (mut app, tx) = scanning_again(app);
    assert_eq!(app.repairs_waiting_for_restart(), 2);
    finish_scan(
        &mut app,
        &tx,
        vec![
            ("storage", vec![dirty_bit()]),
            ("page_file", Vec::new()),
            ("network", Vec::new()),
            ("windows_updates", Vec::new()),
        ],
    );

    let ids: Vec<&str> = app.issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["pagefile_disabled", "storage_dirty_bit"]);
    assert!(
        app.issues
            .iter()
            .all(|i| i.is_reboot_pending && !i.is_selected && !i.will_repair())
    );
    assert_eq!(app.scan.archived_issues[0].id, "winsock_reset");
    assert!(app.scan.archived_issues[0].is_reboot_pending);
    assert_eq!(app.repairs_waiting_for_restart(), 2);
    let status_of = |id: &str| app.module_statuses.iter().find(|m| m.0 == id).map(|m| &m.3);
    assert_eq!(status_of("storage"), Some(&ModuleStatus::Critical(1)));
    assert_eq!(status_of("page_file"), Some(&ModuleStatus::Warning(1)));

    // 3. Unticked open issues stay unticked and failed repairs keep their error across re-scans.
    let mut unticked = sample_issue("storage_a", "storage", Severity::Warning);
    unticked.is_selected = false;
    let mut failed = sample_issue("storage_b", "storage", Severity::Warning);
    failed.fix_error = Some("access denied".into());
    let mut app = App::new();
    app.issues = vec![unticked, failed];
    let (mut app, tx) = scanning_again(app);
    finish_scan(
        &mut app,
        &tx,
        vec![(
            "storage",
            vec![
                sample_issue("storage_a", "storage", Severity::Warning),
                sample_issue("storage_b", "storage", Severity::Warning),
            ],
        )],
    );
    assert!(!app.issues[0].is_selected && app.issues[1].is_selected);
    assert_eq!(app.issues[1].fix_error.as_deref(), Some("access denied"));
}

#[tokio::test]
async fn scan_diff_and_snapshot_persistence_rules() {
    let dir = TempDir::new("app_scan_diff");
    let store = ScanSnapshotStore::at_path(dir.join(SCAN_SNAPSHOT_FILE_NAME));
    let pf = |id| sample_issue(id, "page_file", Severity::Warning);

    // Scan 1: baseline saved, no diff yet; --status must NOT self-diff.
    let state_path = dir.join(crate::app::scan_state::SCAN_STATE_FILE_NAME);
    let inspect_env = crate::cli_inspect::InspectEnv {
        scan_state_path: state_path.clone(),
        snapshot_store: store.clone(),
        history_path: dir.join("history.jsonl"),
        identity: crate::utils::crash_report::Identity::default(),
        check_reboot_pending: Box::new(crate::cli_inspect::RebootPendingStatus::default),
        list_modules: Box::new(Vec::new),
    };
    let status_opts = crate::cli_inspect::InspectOptions {
        json: true,
        redact: false,
    };

    let mut app = App::new();
    app.scan.snapshot_store = store.clone();
    let (mut app, tx1) = scanning_again(app);
    finish_scan(&mut app, &tx1, vec![("page_file", vec![pf("a"), pf("b")])]);
    assert_eq!(app.scan.last_diff, None);
    let snap1 = store.load().expect("baseline");
    assert_eq!(snap1.issues.len(), 2);
    assert_eq!(snap1.previous_diff, None);
    app.scan_state_with_diff()
        .expect("scan 1 state")
        .save_to(&state_path)
        .unwrap();
    let status1: crate::cli_inspect::StatusReport = serde_json::from_str(
        crate::cli_inspect::run_status_with(status_opts, &inspect_env)
            .stdout
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status1.scan_diff, None);

    // Scan 2: computes resolved/persisting/new diff, updates baseline with
    // previous_diff, and --status reports the exact forward diff (Flow A).
    let (mut app, tx2) = scanning_again(app);
    finish_scan(&mut app, &tx2, vec![("page_file", vec![pf("b"), pf("c")])]);
    let diff2 = app.scan.last_diff.clone().expect("diff computed");
    assert_eq!(
        (
            diff2.resolved.len(),
            diff2.persisting.len(),
            diff2.new.len()
        ),
        (1, 1, 1)
    );
    assert_eq!(
        (
            diff2.resolved[0].id.as_str(),
            diff2.persisting[0].id.as_str(),
            diff2.new[0].id.as_str()
        ),
        ("a", "b", "c")
    );
    let snap2 = store.load().expect("updated baseline");
    assert_eq!(snap2.issues[1].id, "c");
    assert_eq!(snap2.previous_diff, Some(diff2.clone()));
    app.scan_state_with_diff()
        .expect("scan 2 state")
        .save_to(&state_path)
        .unwrap();
    let status2: crate::cli_inspect::StatusReport = serde_json::from_str(
        crate::cli_inspect::run_status_with(status_opts, &inspect_env)
            .stdout
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status2.scan_diff, Some(diff2.clone()));

    // Scan 3 (cancelled): restores previous diff and preserves baseline.
    let (mut app, tx3) = scanning_again(app);
    drain(&mut app, &tx3, [scan_cancelled(0, 1)]);
    assert_eq!(app.scan.last_diff, Some(diff2.clone()));
    assert_eq!(store.load(), Some(snap2.clone()));

    // Scan 4 (failed module): does not overwrite persisted baseline.
    let (mut app, tx4) = scanning_again(app);
    drain(
        &mut app,
        &tx4,
        [mod_failed("network", "timeout"), scan_done(0, 100)],
    );
    assert_eq!(store.load(), Some(snap2));

    // Flow B: a subsequent headless --scan moves last_scan_snapshot.json ahead
    // without touching last_scan.json; --status keeps the GUI scan's forward
    // diff and never computes an inverted backwards-in-time diff.
    let headless_later = ScanSnapshot::from_issues_at(&[pf("c")], 90, "2099-12-31 23:59:59");
    let (headless_diff, saved) = store.diff_and_save(&headless_later);
    assert_eq!(saved, Ok(()));
    assert!(headless_diff.is_some());
    let status_after_headless: crate::cli_inspect::StatusReport = serde_json::from_str(
        crate::cli_inspect::run_status_with(status_opts, &inspect_env)
            .stdout
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status_after_headless.scan_diff, Some(diff2));
}

#[tokio::test]
async fn usage_reporting_consent_gate_scan_repair_cancel_and_vss() {
    let take_json = |app: &mut App| -> serde_json::Value {
        serde_json::from_str(&app.usage.last_report.take().expect("report sent")).unwrap()
    };
    let with_usage = |mut app: App, consent: bool| -> App {
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        app.config.share_usage_data = consent;
        app
    };

    // 1. Without consent, neither scan nor repair sends anything.
    let (mut no_consent, tx) = scanning_again(with_usage(App::new(), false));
    finish_scan(
        &mut no_consent,
        &tx,
        vec![(
            "page_file",
            vec![sample_issue("one", "page_file", Severity::Warning)],
        )],
    );
    finish_repair_run(&mut no_consent, "one", "missing");
    assert_eq!(no_consent.usage.last_report, None);

    // 2. With consent, scan & real repair report structured counts; dry-run reports nothing.
    let (mut app, tx) = scanning_again(with_usage(App::new(), true));
    tx.try_send(ScanEvent::ModuleStarted("system_cleaner".into()))
        .unwrap();
    tx.try_send(mod_done("system_cleaner", vec![], &["WinSxS skipped"]))
        .unwrap();
    finish_scan(
        &mut app,
        &tx,
        vec![(
            "page_file",
            vec![
                sample_issue("one", "page_file", Severity::Warning),
                sample_issue("two", "page_file", Severity::Warning),
            ],
        )],
    );
    let scan = take_json(&mut app);
    assert_eq!(scan[0]["eventName"], "scan");
    for (k, v) in [
        ("findings", 2),
        ("found_page_file", 2),
        ("not_checked", 1),
        ("not_checked_system_cleaner", 1),
    ] {
        assert_eq!(scan[0]["props"][k], v, "scan prop {k}");
    }
    assert_eq!(scan[0]["props"]["slowest_check"], "system_cleaner");
    assert!(scan[0]["props"].get("slowest_seconds").is_some());

    finish_repair_run(&mut app, "one", "two");
    let repair = take_json(&mut app);
    assert_eq!(repair[0]["eventName"], "repair");
    assert_eq!(repair[0]["sessionId"], scan[0]["sessionId"]);
    for (k, v) in [
        ("repaired", 1),
        ("failed", 1),
        ("repaired_page_file", 1),
        ("repair_failed_page_file", 1),
    ] {
        assert_eq!(repair[0]["props"][k], v, "repair prop {k}");
    }

    app.dry_run = true;
    finish_repair_run(&mut app, "one", "two");
    assert_eq!(app.usage.last_report, None);

    // 3. Cancelled repair distinguishes cancelled vs failed and redacts PC-specific task names.
    let (app, _tx, outcome_tx) = repairing_app(5);
    let mut app = with_usage(app, true);
    app.repair.started_at = Some(Instant::now());
    app.issues = vec![
        sample_issue(
            "sched_failing_bobs_task_1234",
            "scheduled_tasks",
            Severity::Warning,
        ),
        sample_issue("sys_dism_corrupt", "system_integrity", Severity::Critical),
        sample_issue("sys_clean_winsxs", "system_cleaner", Severity::Warning),
    ];
    deliver_outcome(
        &mut app,
        outcome_tx,
        cancelled_outcome(
            false,
            1,
            1,
            2,
            vec![
                issue_outcome(
                    "sched_failing_bobs_task_1234",
                    "scheduled_tasks",
                    IssueRepairDisposition::Fixed {
                        message: "disabled".into(),
                    },
                    Some(Duration::from_secs(1)),
                ),
                issue_outcome(
                    "sys_dism_corrupt",
                    "system_integrity",
                    IssueRepairDisposition::Failed {
                        error: "Command 'dism.exe' timed out after 3600s".into(),
                    },
                    Some(Duration::from_secs(3)),
                ),
                issue_outcome(
                    "sys_clean_winsxs",
                    "system_cleaner",
                    IssueRepairDisposition::Cancelled {
                        reason: "Repair cancelled by the user.".into(),
                        was_started: true,
                    },
                    Some(Duration::from_secs(2)),
                ),
            ],
        ),
    );
    let raw = app.usage.last_report.expect("cancelled repair report");
    assert!(!raw.contains("bobs_task"), "no PC text in report: {raw}");
    let props = &serde_json::from_str::<serde_json::Value>(&raw).unwrap()[0]["props"];
    for (k, v) in [
        ("repaired", 1),
        ("failed", 1),
        ("cancelled", 1),
        ("remaining", 2),
        ("selected", 5),
        ("repaired_scheduled_tasks", 1),
        ("repair_failed_system_integrity", 1),
        ("repair_cancelled_system_cleaner", 1),
    ] {
        assert_eq!(props[k], v, "cancelled prop {k}");
    }
    assert!(props.get("repair_failed_system_cleaner").is_none());
    assert_eq!(props["failed_fix"], "sys_dism_corrupt");
    assert_eq!(props["failed_reason"], "timeout");
    assert_eq!(props["cancelled_fix"], "sys_clean_winsxs");

    // 4. Missing restore point reports vss_failed and vss_seconds.
    let (app, _tx, outcome_tx) = repairing_app(3);
    let mut app = with_usage(app, true);
    app.repair.started_at = Some(Instant::now());
    deliver_outcome(
        &mut app,
        outcome_tx,
        vss_missing_outcome("System Protection is off", 0, 3, vec![]),
    );
    let vss_props = &take_json(&mut app)[0]["props"];
    for (k, v) in [("vss_failed", 1), ("repaired", 0), ("failed", 0)] {
        assert_eq!(vss_props[k], v, "vss prop {k}");
    }
    assert!(vss_props.get("vss_seconds").is_some());
}

/// Fake module with an optional gate that blocks a repair until cancelled,
/// keeping GUI repair tests strictly off the live OS.
struct GatedRepairModule {
    id: &'static str,
    started: Option<Arc<tokio::sync::Notify>>,
}

#[async_trait::async_trait]
impl DiagnosticModule for GatedRepairModule {
    fn id(&self) -> &'static str {
        self.id
    }
    fn name(&self) -> &'static str {
        self.id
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
        Ok(Vec::new())
    }
    async fn fix(
        &self,
        _issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        Ok("repaired".to_string())
    }
    async fn repair_cancellable(
        &self,
        _issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Option<Result<Repaired, String>> {
        if let Some(ref notify) = self.started {
            notify.notify_one();
            cancel.cancelled().await;
            return None;
        }
        Some(Ok(Repaired::Changed("repaired".to_string())))
    }
}

async fn poll_repair_until_idle(app: &mut App) {
    for _ in 0..200 {
        app.process_background_events();
        if !app.repair.is_fixing {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("repair run did not finish in time");
}

#[tokio::test]
async fn gui_start_repairs_runs_cleanup_on_missing_restore_point_finish_and_cancel() {
    // 1. RestorePointMissing leaves App.issues open but not failed AND runs post-repair
    //    cleanup via engine seam.
    let cleanup_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&cleanup_count);
    let mut app = App::new();
    app.config.create_vss_before_repair = true;
    app.engine = Arc::new(
        DiagnosticEngine::with_modules(vec![Arc::new(GatedRepairModule {
            id: "network",
            started: None,
        })])
        .with_restore_points(RestorePointService::declined())
        .with_post_repair_cleanup(PostRepairCleanup::custom(move || {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
            })
        })),
    );
    app.issues = vec![sample_issue(
        "net_dns_failure",
        "network",
        Severity::Warning,
    )];
    app.start_repairs();
    assert!(app.repair.is_fixing);
    poll_repair_until_idle(&mut app).await;
    assert!(!app.issues[0].is_fixed);
    assert!(app.issues[0].fix_error.is_none());
    assert_eq!(cleanup_count.load(Ordering::SeqCst), 1);

    // 2. Normal completion updates App.issues, updates derived health_score, and runs cleanup.
    app.config.create_vss_before_repair = false;
    app.dismiss_confirm();
    assert_eq!(app.health_score(), 90);
    app.start_repairs();
    poll_repair_until_idle(&mut app).await;
    assert!(app.issues[0].is_fixed && app.issues[0].fix_error.is_none());
    assert_eq!(app.health_score(), 100);
    assert_eq!(cleanup_count.load(Ordering::SeqCst), 2);

    // 3. GUI cancellation runs post-repair cleanup immediately (not deferred until exit)
    //    and records cancelled fix_error on the interrupted issue.
    let cancel_cleanup = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&cancel_cleanup);
    let started = Arc::new(tokio::sync::Notify::new());
    let mut cancel_app = App::new();
    cancel_app.config.create_vss_before_repair = false;
    cancel_app.engine = Arc::new(
        DiagnosticEngine::with_modules(vec![Arc::new(GatedRepairModule {
            id: "network",
            started: Some(Arc::clone(&started)),
        })])
        .with_post_repair_cleanup(PostRepairCleanup::custom(move || {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
            })
        })),
    );
    cancel_app.issues = vec![sample_issue(
        "net_dns_failure",
        "network",
        Severity::Warning,
    )];
    cancel_app.start_repairs();
    tokio::time::timeout(Duration::from_secs(3), started.notified())
        .await
        .expect("repair started");
    assert!(cancel_app.cancel_current_operation());
    poll_repair_until_idle(&mut cancel_app).await;
    assert_eq!(cancel_cleanup.load(Ordering::SeqCst), 1);
    assert!(!cancel_app.issues[0].is_fixed && cancel_app.issues[0].fix_error.is_some());
}
