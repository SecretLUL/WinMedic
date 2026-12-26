use super::*;
use crate::app::host::RecordingHost;
use crate::app::test_helpers::test_issue;
use crate::config::SettingId;
use crate::engine::issue::Severity;
use crate::engine::runner::{
    DiagnosticEngine, IssueRepairDisposition as D, IssueRepairOutcome, PostRepairCleanup,
    VssRunOutcome,
};
use crate::engine::scan_diff::{SCAN_SNAPSHOT_FILE_NAME, ScanSnapshotStore};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, Repaired};
use crate::safety::restore_point::RestorePointService;
use crate::utils::test_tmp::TempDir;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::{Sender, channel};
use tokio::sync::oneshot;

fn drain<T>(app: &mut App, tx: &Sender<T>, evs: impl IntoIterator<Item = T>) {
    evs.into_iter().for_each(|e| tx.try_send(e).unwrap());
    app.process_background_events();
}
fn repair_rig(total: usize) -> (App, Sender<RepairEvent>, oneshot::Sender<RepairRunOutcome>) {
    let (mut a, (tx, rx), (otx, orx)) = (App::new(), channel(16), oneshot::channel());
    (a.repair.event_rx, a.repair.outcome_rx) = (Some(rx), Some(orx));
    (a.repair.is_fixing, a.repair.total_to_fix) = (true, total);
    (a, tx, otx)
}
fn out(dry_run: bool, termination: RepairTermination, ok: usize, err: usize) -> RepairRunOutcome {
    let miss = matches!(termination, RepairTermination::RestorePointMissing);
    let vss = VssRunOutcome {
        requested: miss,
        success: miss.then_some(false),
        missing_aborted: miss,
        ..VssRunOutcome::default()
    };
    let (fixed_count, failed_count, issues) = (ok, err, vec![]);
    RepairRunOutcome {
        dry_run,
        termination,
        fixed_count,
        failed_count,
        vss,
        issues,
    }
}
fn disp(id: &str, m: &str, disposition: D) -> IssueRepairOutcome {
    let is_fixed = matches!(disposition, D::Fixed { .. } | D::NothingToRemove { .. });
    let is_reboot_pending = matches!(disposition, D::RebootPending { .. });
    let nothing_to_remove = match &disposition {
        D::NothingToRemove { reason } => Some(reason.clone()),
        _ => None,
    };
    let (issue_id, module_id, title) = (id.into(), m.into(), id.into());
    IssueRepairOutcome {
        issue_id,
        module_id,
        title,
        is_selected: !is_reboot_pending,
        disposition,
        is_fixed,
        is_reboot_pending,
        fix_error: None,
        nothing_to_remove,
        elapsed: None,
    }
}
fn send_out(app: &mut App, tx: oneshot::Sender<RepairRunOutcome>, o: RepairRunOutcome) {
    tx.send(o).unwrap();
    app.process_background_events();
}

#[test]
fn scan_progress_isolation_cancel_and_deferred_rebuild() {
    let dir = TempDir::new("events_snap");
    let store = ScanSnapshotStore::at_path(dir.join(SCAN_SNAPSHOT_FILE_NAME));
    let (mut app, (tx, rx)) = (App::new(), channel(16));
    (
        app.scan.event_rx,
        app.scan.is_scanning,
        app.scan.snapshot_store,
    ) = (Some(rx), true, store.clone());
    let up = |id: &str, p, s: &str| {
        let log_message = None;
        ScanEvent::ModuleProgressUpdate(ModuleProgress {
            module_id: id.into(),
            progress_percent: p,
            current_step: s.into(),
            log_message,
        })
    };
    drain(
        &mut app,
        &tx,
        [
            up("storage", 40, "Measuring"),
            ScanEvent::ModuleFinished {
                module_id: "network".into(),
                issues: vec![test_issue("n", "network", Severity::Warning)],
                not_checked: vec![],
            },
            up("network", 90, "stale"),
            ScanEvent::ScanCompleted {
                total_issues: 1,
                health_score: 90,
            },
        ],
    );
    fn find<'a>(a: &'a App, id: &str) -> &'a ModuleScanProgress {
        a.scan
            .module_progress_list
            .iter()
            .find(|x| x.id == id)
            .unwrap()
    }
    assert!(find(&app, "storage").percent == 40 && find(&app, "network").is_done);
    let base = store.load().unwrap();

    // Cancelled scan and failed module both preserve the saved baseline.
    app.engine = Arc::new(DiagnosticEngine::with_modules(vec![]));
    app.start_scan();
    let (tx2, rx2) = channel(4);
    (app.scan.event_rx, app.selected_filtered_index) = (Some(rx2), 9);
    let cancel_ev = ScanEvent::ScanCancelled {
        completed_modules: 0,
        total_modules: 1,
    };
    drain(&mut app, &tx2, [cancel_ev]);
    assert_eq!(
        (app.selected_filtered_index, store.load()),
        (0, Some(base.clone()))
    );

    let (txf, rxf) = channel(4);
    (app.scan.event_rx, app.scan.is_scanning) = (Some(rxf), true);
    let fail = ScanEvent::ModuleFailed {
        module_id: "event_log".into(),
        error: "denied".into(),
    };
    let done = ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    };
    drain(&mut app, &txf, [fail, done]);
    assert_eq!(find(&app, "event_log").failure.as_deref(), Some("denied"));
    assert_eq!(store.load(), Some(base));

    let (tx3, rx3) = channel(4);
    (app.scan.event_rx, app.scan.is_scanning) = (Some(rx3), true);
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert!(app.config.verbose_logging && !app.engine.verbose_logging);
    drain(
        &mut app,
        &tx3,
        [ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        }],
    );
    assert!(app.engine.verbose_logging);
}

#[test]
fn repair_dispositions_dry_run_vss_gate_and_confirm_queue() {
    let diff = ScanDiff::compute(
        &ScanSnapshot::from_issues_at(&[test_issue("a", "page_file", Severity::Warning)], 70, "t1"),
        &ScanSnapshot::from_issues_at(&[test_issue("b", "page_file", Severity::Warning)], 80, "t2"),
    );
    let (mut app, _tx, otx) = repair_rig(3);
    send_out(
        &mut app,
        otx,
        out(false, RepairTermination::Completed, 2, 1),
    );
    for (dry, ok, err, clears) in [
        (true, 3, 0, false),
        (false, 1, 0, true),
        (false, 0, 1, false),
    ] {
        let (tx, orx) = oneshot::channel();
        (app.repair.outcome_rx, app.repair.is_fixing, app.dry_run) = (Some(orx), true, dry);
        app.scan.last_diff = Some(diff.clone());
        send_out(
            &mut app,
            tx,
            out(dry, RepairTermination::Completed, ok, err),
        );
        assert!(
            app.scan.last_diff.is_some() == !clears
                && (!dry || app.repair.last_simulation == Some(ok))
        );
    }
    let (mut a, _tx, tx) = repair_rig(2);
    a.issues = vec![
        test_issue("pf", "page_file", Severity::Warning)
            .with_requires_reboot(true)
            .with_fix_kind("explicit_pf_kind"),
        test_issue("wx", "system_cleaner", Severity::Warning),
    ];
    let mut o = out(false, RepairTermination::Completed, 2, 0);
    let m = || "m".to_string();
    let mut pf_out = disp("pf", "page_file", D::RebootPending { message: m() });
    pf_out.elapsed = Some(Duration::from_secs(5));
    o.issues = vec![
        pf_out,
        disp("wx", "system_cleaner", D::NothingToRemove { reason: m() }),
        disp(
            "bk",
            "tweaks",
            D::Failed {
                error: crate::utils::error::OpError::backup_failed("could not save snapshot"),
            },
        ),
    ];
    send_out(&mut a, tx, o);
    assert!(a.issues[0].is_reboot_pending && !a.issues[0].is_fixed && a.issues[1].is_fixed);
    assert_eq!(
        a.repair.slowest,
        Some(("page_file".into(), "explicit_pf_kind".into(), 5))
    );
    assert_eq!(
        a.repair.last_failed,
        Some(("other".into(), "backup_failed"))
    );

    for (dry, saved) in [(false, true), (true, false)] {
        let host = RecordingHost::shared();
        host.set_persistence(true);
        let mut p = App::with_host(host.clone());
        let (tx, rx) = channel(4);
        (p.repair.event_rx, p.repair.is_fixing, p.dry_run) = (Some(rx), true, dry);
        p.scan.last_timestamp = Some("2026-01-01 12:00:00".into());
        p.issues = vec![test_issue("dns", "network", Severity::Critical)];
        let result = Ok(Repaired::Changed(m()));
        let ev = RepairEvent::FixFinished {
            issue_id: "dns".into(),
            result,
        };
        drain(&mut p, &tx, [ev]);
        assert_eq!(p.issues[0].is_fixed, saved);
        assert_eq!(host.saved_scan_states(), usize::from(saved));
    }

    // VSS missing gate + confirm queue promotion without overwriting existing modal.
    let (mut v, _tx, otx) = repair_rig(2);
    v.issues = vec![
        test_issue("sys_vss_disabled", "system_integrity", Severity::Critical),
        test_issue("dns", "network", Severity::Critical),
    ];
    let before = v.health_score();
    let mut vo = out(false, RepairTermination::RestorePointMissing, 1, 1);
    vo.issues = vec![
        disp(
            "sys_vss_disabled",
            "system_integrity",
            D::Fixed { message: m() },
        ),
        disp("dns", "network", D::SkippedVssMissing { reason: m() }),
    ];
    send_out(&mut v, otx, vo);
    assert!(v.repair.vss_failed && v.health_score() > before);
    assert!(v.issues[0].is_fixed && !v.issues[1].is_fixed);
    assert!(matches!(
        v.pending_confirm(),
        Some(ConfirmRequest::RepairWithoutRestorePoint { .. })
    ));

    let (mut q, _tx, otx) = repair_rig(1);
    let upd = ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "0.2.0".into(),
        release_url: "https://example.invalid/v0.2.0".into(),
    };
    q.open_confirm(upd);
    let miss = out(false, RepairTermination::RestorePointMissing, 0, 1);
    send_out(&mut q, otx, miss);
    assert!(matches!(
        q.pending_confirm(),
        Some(ConfirmRequest::UpdateAvailable { .. })
    ));
    q.dismiss_confirm();
    assert!(matches!(
        q.pending_confirm(),
        Some(ConfirmRequest::RepairWithoutRestorePoint { .. })
    ));
}

#[tokio::test]
async fn quit_lifecycle_and_rollback_panic_recovery() {
    let (mut app, _tx, otx) = repair_rig(2);
    let cancel = tokio_util::sync::CancellationToken::new();
    app.cancel_token = Some(cancel.clone());
    app.request_quit();
    assert!(cancel.is_cancelled() && !app.should_quit);
    let o = out(false, RepairTermination::Cancelled { remaining: 1 }, 1, 0);
    send_out(&mut app, otx, o);
    assert!(!app.repair.is_fixing && app.should_quit);

    let (mut disc, tx, otx) = repair_rig(1);
    disc.request_quit();
    drop((tx, otx));
    disc.process_background_events();
    assert!(!disc.repair.is_fixing && disc.should_quit);

    let host = RecordingHost::shared();
    host.set_restore_registry_handler(|_| panic!("boom"));
    let mut rb = App::with_host(host);
    rb.open_confirm(ConfirmRequest::Rollback {
        description: "t".into(),
        key_path: "k".into(),
        file_path: "f".into(),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    });
    rb.confirm_pending_action();
    rb.request_quit();
    for _ in 0..50 {
        rb.process_background_events();
        if !rb.safety.is_restoring {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!rb.safety.is_restoring && rb.should_quit);
}

struct GatedRepair(Option<Arc<tokio::sync::Notify>>);
#[async_trait::async_trait]
impl DiagnosticModule for GatedRepair {
    fn id(&self) -> &'static str {
        "network"
    }
    fn name(&self) -> &'static str {
        "network"
    }
    fn description(&self) -> &'static str {
        ""
    }
    fn icon(&self) -> &'static str {
        ""
    }
    async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        Ok(vec![])
    }
    async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
        Ok("ok".into())
    }
    async fn repair_cancellable(
        &self,
        _: &str,
        _: Option<Sender<FixProgress>>,
        c: tokio_util::sync::CancellationToken,
    ) -> Option<Result<Repaired, crate::utils::error::OpError>> {
        if let Some(ref n) = self.0 {
            n.notify_one();
            c.cancelled().await;
            return None;
        }
        Some(Ok(Repaired::Changed("ok".into())))
    }
}

async fn wait_repair(app: &mut App) {
    for _ in 0..200 {
        app.process_background_events();
        if !app.repair.is_fixing {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("repair timed out");
}

#[tokio::test]
async fn gui_start_repairs_runs_cleanup_on_vss_cancel_and_finish() {
    let cleanup = Arc::new(AtomicUsize::new(0));
    let mk = |notify, vss| {
        let (c, mut a) = (Arc::clone(&cleanup), App::new());
        a.config.create_vss_before_repair = vss;
        let clean = PostRepairCleanup::custom(move || {
            let c = Arc::clone(&c);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
            })
        });
        let eng = DiagnosticEngine::with_modules(vec![Arc::new(GatedRepair(notify))])
            .with_restore_points(RestorePointService::declined())
            .with_post_repair_cleanup(clean);
        (a.engine, a.issues) = (
            Arc::new(eng),
            vec![test_issue("net_dns_failure", "network", Severity::Warning)],
        );
        a
    };
    let n = |c: &Arc<AtomicUsize>| c.load(Ordering::SeqCst);
    let mut app = mk(None, true);
    app.start_repairs();
    wait_repair(&mut app).await;
    assert!(!app.issues[0].is_fixed && n(&cleanup) == 1);
    app.config.create_vss_before_repair = false;
    app.dismiss_confirm();
    app.start_repairs();
    wait_repair(&mut app).await;
    assert!(app.issues[0].is_fixed && n(&cleanup) == 2);
    let started = Arc::new(tokio::sync::Notify::new());
    let mut cancel = mk(Some(Arc::clone(&started)), false);
    cancel.start_repairs();
    tokio::time::timeout(Duration::from_secs(3), started.notified())
        .await
        .unwrap();
    assert!(cancel.cancel_current_operation());
    wait_repair(&mut cancel).await;
    assert!(!cancel.issues[0].is_fixed && n(&cleanup) == 3);
}
