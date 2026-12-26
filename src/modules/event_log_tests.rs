use super::test_support::memory_test_event;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};

const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

fn memtest(id: u32) -> String {
    memory_test_event(id, "2026-09-20T06:12:03.0000000Z")
}
fn at(time: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(time)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}
fn mem_issue() -> Issue {
    let steps = vec!["Schedule Windows Memory Diagnostic".into(), "XMP".into()];
    Issue::new(
        "whea_memory_error",
        "whea_logger",
        "WHEA",
        "HW",
        Severity::Critical,
        RiskScore::Low,
        "RAM",
        "",
        "mdsched",
        steps,
    )
}

#[tokio::test]
async fn scan_ignores_system_errors_and_fails_on_refused_query() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil", CmdOutput::ok(SYSTEM_ERRORS));
    let m = EventLogModule::with_runner(Arc::new(mock.clone()));
    assert!(m.scan(None).await.unwrap().is_empty());
    assert!(!mock.executed().iter().any(|c| c.contains("WHEA-Logger")));

    let refused = MockCommandRunner::new();
    refused.add_response("MemoryDiagnostics", CmdOutput::with_output(87, "bad", ""));
    let err = EventLogModule::with_runner(Arc::new(refused))
        .scan(None)
        .await
        .unwrap_err();
    assert!(err.contains("87"));
}

#[tokio::test]
async fn memory_test_event_ids_and_schedule() {
    for (id, flagged, passed) in [
        (1101, false, true),
        (1201, false, true),
        (1102, true, false),
        (1202, true, false),
        (1103, false, false),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("MemoryDiagnostics", CmdOutput::ok(memtest(id)));
        let issues = EventLogModule::with_runner(Arc::new(m.clone()))
            .scan(None)
            .await
            .unwrap();
        let found = issues.iter().find(|i| i.id == "evt_memory_test_failed");
        assert_eq!(found.is_some(), flagged, "{id}");
        if let Some(i) = found {
            assert!(i.severity == Severity::Critical && i.advice_only);
        }
        assert_eq!(
            last_passed_memory_test(&m).await,
            passed.then(|| at("2026-09-20T06:12:03Z")).flatten()
        );
    }
    let (ok, fail) = (MockCommandRunner::new(), MockCommandRunner::new());
    ok.add_response("bcdedit.exe", CmdOutput::ok(""));
    fail.add_response("bcdedit.exe", CmdOutput::with_output(1, "", "denied"));
    assert!(
        schedule_memory_test(&ok).await.is_ok()
            && ok.executed() == ["bcdedit.exe /bootsequence {memdiag}"]
    );
    assert!(schedule_memory_test(&fail).await.is_err());
}

#[test]
fn memory_test_finding_advice_vs_offer() {
    let p = memory_test_finding(
        mem_issue(),
        at("2026-09-20T12:00:00Z"),
        [at("2026-09-18T10:00:00Z")],
    );
    assert!(p.advice_only && !p.will_repair() && p.fix_steps == ["XMP"]);
    let i = memory_test_finding(
        mem_issue(),
        at("2026-09-20T12:00:00Z"),
        [at("2026-09-21T10:00:00Z")],
    );
    assert!(
        !i.advice_only && i.requires_reboot && !i.is_selected && i.risk_score == RiskScore::High
    );
    assert!(i.fix_steps[0] == MEMORY_TEST_STEP && i.fix_steps[1].starts_with(BY_HAND));
}
