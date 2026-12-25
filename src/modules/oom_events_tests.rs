use super::*;
use crate::utils::cmd::MockCommandRunner;

const MULTI_FIXTURE: &str =
    include_str!("../../tests/fixtures/events/resource_exhaustion_2004_constructed.xml");
const SINGLE_FIXTURE: &str =
    include_str!("../../tests/fixtures/events/resource_exhaustion_2004_single_constructed.xml");

#[test]
fn query_and_fixture_parsing() {
    let args = oom_events_query();
    assert_eq!(&args[..2], ["qe", "System"]);
    assert!(args[2].contains(OOM_PROVIDER));
    assert!(args[2].contains(&format!("EventID={OOM_EVENT_ID}")));

    let events = parse_oom_events(MULTI_FIXTURE);
    assert_eq!(events.len(), 3); // Event 1003 ignored
    let n = &events[0];
    assert_eq!(n.timestamp_label(), "2026-12-15 18:42:11 UTC");
    assert_eq!(n.commit_percent(), Some(99));
    assert_eq!(n.top_processes[0].name, "chrome.exe");
    assert_eq!(n.top_processes[1].version, None); // 0.0.0.0 dropped
    assert_eq!(events[1].top_processes[1].name, "leaky_tool.exe");

    let single = parse_oom_events(SINGLE_FIXTURE);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].top_processes[1].name, "Helper & Sync.exe");
    let si = oom_finding("crash_analysis", &single).unwrap();
    assert_eq!(si.id, OOM_ISSUE_ID);
    assert_eq!(si.severity, Severity::Warning);
    assert!(si.advice_only && !si.is_selected);
}

#[test]
fn multi_event_finding_strips_pii() {
    assert!(oom_finding("crash_analysis", &[]).is_none());
    let mut events = parse_oom_events(MULTI_FIXTURE);
    events.reverse();
    let issue = oom_finding("crash_analysis", &events).unwrap();
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.advice_only && !issue.is_selected);
    assert!(issue.description.chars().count() <= MAX_DESCRIPTION_CHARS);

    let lower = issue.technical_details.to_lowercase();
    for pii in ["alicedev", "c:\\users", "winmedic-test", "s-1-5-18"] {
        assert!(!lower.contains(pii), "PII leaked: {pii}");
    }
}

#[test]
fn sanitizes_names_and_versions() {
    for (raw, want) in [
        (r"C:\Users\Alice\AppData\Local\app.exe", Some("app.exe")),
        (
            r"\Device\HarddiskVolume3\Users\Alice\sync.exe",
            Some("sync.exe"),
        ),
        (r"C:\Users\Alice\", None),
        ("S-1-5-21-123456-789012-345678-1001", None),
        ("user@example.com", None),
        ("app.exe\r\nInjected: line", Some("app.exe")),
        ("aテストアプリ.exe", Some("aテストアプリ.exe")),
    ] {
        assert_eq!(sanitize_process_name(raw).as_deref(), want, "{raw}");
    }
    assert_eq!(sanitize_version("0.0.0.0"), None);
    assert_eq!(sanitize_version(r"C:\v1"), None);
    assert_eq!(sanitize_version("1.2.3.4").as_deref(), Some("1.2.3.4"));
}

#[tokio::test]
async fn exit_code_and_runner_error_gates() {
    assert!(read_oom_events(Ok(CmdOutput::with_output(5, MULTI_FIXTURE, "denied"))).is_err());
    assert!(read_oom_events(Err("not found".into())).is_err());
    assert_eq!(read_oom_events(Ok(CmdOutput::ok(""))), Ok(Vec::new()));

    let ok = MockCommandRunner::new();
    ok.add_response("wevtutil.exe", CmdOutput::ok(MULTI_FIXTURE));
    let found = oom_findings(&ok, "crash_analysis").await.unwrap();
    assert_eq!(found[0].id, OOM_ISSUE_ID);

    let fail = MockCommandRunner::new();
    fail.add_response("wevtutil.exe", CmdOutput::failed(15007, "missing"));
    assert!(oom_findings(&fail, "crash_analysis").await.is_err());
}
