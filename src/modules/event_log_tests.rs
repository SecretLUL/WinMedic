use super::test_support::memory_test_event;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};

const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

/// Every Windows logs errors; the five real ones in the fixture are what a
/// healthy PC has. Asked for them or not, they are not a finding.
#[tokio::test]
async fn errors_in_the_system_log_are_not_a_finding_by_themselves() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil", CmdOutput::ok(SYSTEM_ERRORS));

    let module = EventLogModule::with_runner(Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();

    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Level=1 or Level=2")),
        "the System log is not searched for errors as such"
    );
    assert!(
        !mock.executed().iter().any(|c| c.contains("WHEA-Logger")),
        "WHEA faults are the WHEA logger's; counted here too, they weighed twice"
    );
}

#[tokio::test]
async fn a_refused_event_query_fails_the_module_instead_of_passing_it() {
    let mock = MockCommandRunner::new();
    // What wevtutil answered to every query WinMedic used to send.
    mock.add_response(
        "MemoryDiagnostics",
        CmdOutput::with_output(87, "Es wurden zu viele Argumente angegeben.", ""),
    );

    let module = EventLogModule::with_runner(Arc::new(mock.clone()));
    let err = module.scan(None).await.unwrap_err();
    assert!(err.contains("exit code 87"), "{err}");

    let query = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("wevtutil"))
        .unwrap();
    assert!(query.contains("/q:*[System[Provider["), "{query}");
    assert!(query.contains("timediff(@SystemTime)"), "{query}");
}

/// A MemoryDiagnostics-Results event in the shape wevtutil prints it.
fn memtest_event(id: u32) -> String {
    memory_test_event(id, "2026-09-20T06:12:03.0000000Z")
}

async fn scan_with_memtest(output: String) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("MemoryDiagnostics", CmdOutput::ok(output));
    EventLogModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_memory_test_that_found_errors_is_reported() {
    for id in [1102, 1202] {
        let issues = scan_with_memtest(memtest_event(id)).await;
        let issue = issues
            .iter()
            .find(|i| i.id == "evt_memory_test_failed")
            .unwrap_or_else(|| panic!("event {id} is a failed test"));
        assert_eq!(issue.severity, Severity::Critical);
        assert!(issue.advice_only, "no software repair fixes RAM");
        assert!(!issue.is_selected);
        assert!(issue.technical_details.contains("2026-09-20"));
    }
}

#[tokio::test]
async fn a_passed_memory_test_is_not_a_finding() {
    for id in [1101, 1201] {
        let issues = scan_with_memtest(memtest_event(id)).await;
        assert!(
            !issues.iter().any(|i| i.id == "evt_memory_test_failed"),
            "{id}"
        );
    }
}

#[tokio::test]
async fn the_memory_test_is_scheduled_for_the_next_start() {
    let mock = MockCommandRunner::new();
    mock.add_response("bcdedit.exe", CmdOutput::ok(""));
    let msg = schedule_memory_test(&mock).await.unwrap();
    assert!(msg.contains("next restart"), "{msg}");
    assert_eq!(mock.executed(), ["bcdedit.exe /bootsequence {memdiag}"]);
}

#[tokio::test]
async fn a_memory_test_that_could_not_be_scheduled_is_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "bcdedit.exe",
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
    );
    let err = schedule_memory_test(&mock).await.unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");
    assert!(err.contains("Start menu"), "{err}");
}

fn at(time: &str) -> Option<DateTime<Utc>> {
    Some(
        DateTime::parse_from_rfc3339(time)
            .unwrap()
            .with_timezone(&Utc),
    )
}

fn memory_finding() -> Issue {
    Issue::new(
        "whea_memory_error",
        "whea_logger",
        "WHEA Memory parity & controller error(s) (1 events)",
        "Hardware & Stability",
        Severity::Critical,
        RiskScore::Low,
        "RAM errors.",
        "",
        "Schedule Windows Memory Diagnostic (mdsched.exe) and relax XMP/EXPO memory timings",
        vec![
            "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot".to_string(),
            "Lower XMP/EXPO memory frequency in BIOS".to_string(),
        ],
    )
}

/// The test passed after the evidence: offering it again is no repair.
#[test]
fn a_memory_test_passed_after_the_evidence_leaves_advice() {
    let issue = memory_test_finding(
        memory_finding(),
        at("2026-09-20T12:00:00Z"),
        [at("2026-09-18T10:00:00Z"), at("2026-09-19T10:00:00Z")],
    );
    assert!(issue.advice_only && !issue.will_repair());
    assert!(!issue.requires_reboot);
    assert!(
        issue
            .recommended_fix
            .starts_with("Windows Memory Diagnostic found no errors on 2026-09-"),
        "{}",
        issue.recommended_fix
    );
    assert_eq!(issue.fix_steps, ["Lower XMP/EXPO memory frequency in BIOS"]);
}

/// Evidence newer than the test, of unknown time, or no test at all:
/// the test is offered as before.
#[test]
fn otherwise_the_memory_test_stays_on_offer() {
    for (passed, evidence) in [
        (
            at("2026-09-20T12:00:00Z"),
            vec![at("2026-09-19T10:00:00Z"), at("2026-09-21T10:00:00Z")],
        ),
        (
            at("2026-09-20T12:00:00Z"),
            vec![at("2026-09-19T10:00:00Z"), None],
        ),
        (at("2026-09-20T12:00:00Z"), vec![]),
        (None, vec![at("2026-09-19T10:00:00Z")]),
    ] {
        let issue = memory_test_finding(memory_finding(), passed, evidence.clone());
        assert!(!issue.advice_only, "{passed:?} {evidence:?}");
        assert!(issue.requires_reboot && !issue.is_selected);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert_eq!(issue.pace, Some(RepairPace::Quick));
        assert_eq!(issue.fix_steps.len(), 2);
        // What the repair runs, and what is left to the user.
        assert_eq!(issue.fix_steps[0], MEMORY_TEST_STEP);
        assert!(
            issue.fix_steps[1].starts_with(BY_HAND),
            "{:?}",
            issue.fix_steps
        );
    }
}

#[tokio::test]
async fn only_a_passed_memory_test_is_read_as_passed() {
    for (id, passed) in [
        (1101, true),
        (1201, true),
        (1102, false),
        (1202, false),
        (1103, false),
        (1104, false),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response("MemoryDiagnostics", CmdOutput::ok(memtest_event(id)));
        assert_eq!(
            last_passed_memory_test(&mock).await,
            if passed {
                at("2026-09-20T06:12:03Z")
            } else {
                None
            },
            "{id}"
        );
    }
    // Other events in the answer are no memory test, and a refused
    // query is no passed one.
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil", CmdOutput::ok(SYSTEM_ERRORS));
    assert_eq!(last_passed_memory_test(&mock).await, None);
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil", CmdOutput::with_output(87, "", ""));
    assert_eq!(last_passed_memory_test(&mock).await, None);
}
