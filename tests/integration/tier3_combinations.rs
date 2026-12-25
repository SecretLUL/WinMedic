use crate::common::{
    ProgrammableMockRunner, TempWorkspace, sandboxed_cleaner, sandboxed_engine_14,
};
use std::sync::Arc;
use tokio::sync::mpsc::{Sender, channel};
use tokio_util::sync::CancellationToken;
use winmedic::engine::exit_code;
use winmedic::engine::issue::{Issue, RiskScore, Severity};
use winmedic::engine::runner::{DiagnosticEngine, RepairEvent, RepairOptions, ScanEvent};
use winmedic::modules::{DiagnosticModule, FixProgress, ModuleProgress, Repaired};
use winmedic::utils::cmd::{CmdOutput, MockCommandRunner};

fn issue(id: &str, risk: RiskScore) -> Issue {
    let mut i = Issue::new(
        id,
        "system_cleaner",
        id,
        "Cleaner",
        Severity::Info,
        risk,
        "D",
        "T",
        "F",
        vec![],
    );
    i.is_selected = true;
    i
}

async fn run_repairs(
    engine: &DiagnosticEngine,
    issues: &mut [Issue],
    dry_run: bool,
    create_vss: bool,
    cancel: CancellationToken,
) -> (Vec<RepairEvent>, (usize, usize)) {
    let (tx, mut rx) = channel(100);
    let collector = tokio::spawn(async move {
        let mut evts = Vec::new();
        while let Some(e) = rx.recv().await {
            evts.push(e);
        }
        evts
    });
    let opts = RepairOptions {
        dry_run,
        create_vss,
        verbose_logging: false,
    };
    let outcome = engine.run_repairs(issues, opts, tx, cancel).await;
    (collector.await.unwrap(), outcome.counts())
}

#[tokio::test]
async fn test_tier3_engine_full_scan_dry_run_then_real_repair_lifecycle() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Number of Reclaimable Packages : 2\nComponent Store Cleanup Recommended : Yes\n",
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
    let (tx, mut rx) = channel(100);
    let mut issues = engine.run_scan(tx, CancellationToken::new()).await;
    let mut started = false;
    while let Some(e) = rx.recv().await {
        started |= matches!(e, ScanEvent::ModuleStarted(id) if id == "system_cleaner");
    }
    assert!(started && issues.iter().any(|i| i.id == "sys_clean_winsxs"));
    issues
        .iter_mut()
        .for_each(|i| i.is_selected = i.id == "sys_clean_winsxs");

    let (dry, dc) = run_repairs(&engine, &mut issues, true, false, CancellationToken::new()).await;
    assert!(
        dry.iter()
            .any(|e| matches!(e, RepairEvent::DryRunStarted { .. }))
            && dc == (1, 0)
    );
    assert!(
        !issues
            .iter()
            .find(|i| i.id == "sys_clean_winsxs")
            .unwrap()
            .is_fixed
    );

    let (rep, rc) = run_repairs(&engine, &mut issues, false, false, CancellationToken::new()).await;
    assert!(rep.iter().any(|e| matches!(e, RepairEvent::FixFinished { issue_id, result: Ok(Repaired::Changed(_)) } if issue_id == "sys_clean_winsxs")));
    assert_eq!(rc, (1, 0));
    assert!(
        issues
            .iter()
            .find(|i| i.id == "sys_clean_winsxs")
            .unwrap()
            .is_fixed
    );
}

#[tokio::test]
async fn test_tier3_vss_option_controls_restore_point_events() {
    for create_vss in [true, false] {
        let runner = Arc::new(ProgrammableMockRunner::new());
        runner.set_response("powershell.exe", CmdOutput::ok(""));
        let (_ws, cleaner) = sandboxed_cleaner("tier3_vss_gate", runner);
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
        let mut issues = vec![issue("sys_clean_recycle_bin", RiskScore::High)];
        let (evts, _) = run_repairs(
            &engine,
            &mut issues,
            false,
            create_vss,
            CancellationToken::new(),
        )
        .await;
        let started = evts.iter().any(|e| matches!(e, RepairEvent::VssStarted));
        let done = evts
            .iter()
            .any(|e| matches!(e, RepairEvent::VssCompleted { .. }));
        assert_eq!((started, done), (create_vss, create_vss));
        assert!(issues[0].is_fixed);
    }
}

struct RefusedCheck;
#[async_trait::async_trait]
impl DiagnosticModule for RefusedCheck {
    fn id(&self) -> &'static str {
        "refused_check"
    }
    fn name(&self) -> &'static str {
        "Refused"
    }
    fn description(&self) -> &'static str {
        ""
    }
    fn icon(&self) -> &'static str {
        ""
    }
    async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        Err("refused".into())
    }
    async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
        Err("none".into())
    }
}

#[tokio::test]
async fn test_tier3_refused_check_exits_incomplete_not_clean() {
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(RefusedCheck)]);
    let (tx, mut rx) = channel(16);
    let issues = engine.run_scan(tx, CancellationToken::new()).await;
    let mut failed = 0;
    while let Some(e) = rx.recv().await {
        failed += usize::from(matches!(e, ScanEvent::ModuleFailed { .. }));
    }
    assert!(issues.is_empty() && failed == 1);
    assert_eq!(
        exit_code::from_issues(&issues, 0, failed),
        exit_code::INCOMPLETE
    );
}

#[tokio::test]
async fn test_tier3_scan_and_repair_cancellation() {
    let ws = TempWorkspace::new("tier3_cancel");
    let runner = Arc::new(ProgrammableMockRunner::new());
    let engine = sandboxed_engine_14(&ws, runner.clone());
    let cancel = CancellationToken::new();
    cancel.cancel();
    let (tx, mut rx) = channel(50);
    let issues = engine.run_scan(tx, cancel.clone()).await;
    let mut cancelled = false;
    while let Some(e) = rx.recv().await {
        cancelled |= matches!(e, ScanEvent::ScanCancelled { .. });
    }
    assert!(cancelled && issues.is_empty());

    let (_ws2, cleaner) = sandboxed_cleaner("tier3_repair_cancel", runner);
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(cleaner)]);
    let mut repair_issues = vec![issue("i1", RiskScore::Low)];
    let (evts, counts) = run_repairs(&engine, &mut repair_issues, false, false, cancel).await;
    assert!(
        evts.iter()
            .any(|e| matches!(e, RepairEvent::RepairsCancelled { .. }))
    );
    assert!(counts.0 == 0 && !repair_issues[0].is_fixed);
}
