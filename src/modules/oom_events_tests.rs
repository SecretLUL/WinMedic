use super::*;
use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
use crate::utils::cmd::MockCommandRunner;
use crate::utils::crash_report::Identity;

const MULTI_FIXTURE: &str =
    include_str!("../../tests/fixtures/events/resource_exhaustion_2004_constructed.xml");
const SINGLE_FIXTURE: &str =
    include_str!("../../tests/fixtures/events/resource_exhaustion_2004_single_constructed.xml");

#[test]
fn query_uses_language_neutral_xml_provider_and_30_day_window() {
    let args = oom_events_query();
    assert_eq!(&args[..2], ["qe", "System"]);
    assert_eq!(
        args[2],
        format!(
            "/q:*[System[Provider[@Name='{OOM_PROVIDER}'] and EventID={OOM_EVENT_ID} and TimeCreated[timediff(@SystemTime) <= {}]]]",
            OOM_LOOKBACK_DAYS * 86_400_000
        )
    );
    assert!(args.contains(&"/f:xml".to_string()));
    assert!(args.contains(&format!("/c:{OOM_EVENT_LIMIT}")));
    assert!(args.contains(&"/rd:true".to_string()));
}

#[test]
fn parses_multi_event_fixture_top_3_processes_commit_context_and_filters_other_ids() {
    let events = parse_oom_events(MULTI_FIXTURE);
    // Event 1003 in the fixture must be ignored.
    assert_eq!(events.len(), 3);

    let newest = &events[0];
    assert_eq!(newest.timestamp_label(), "2026-12-15 18:42:11 UTC");
    assert_eq!(newest.system_commit_limit_bytes, Some(34_359_738_368));
    assert_eq!(newest.system_commit_charge_bytes, Some(34_120_000_000));
    assert_eq!(newest.process_commit_charge_bytes, Some(29_500_000_000));
    assert_eq!(newest.physical_memory_size_bytes, Some(17_179_869_184));
    assert_eq!(newest.physical_memory_usage_bytes, Some(15_800_000_000));
    assert_eq!(newest.paged_pool_bytes, Some(1_288_490_188));
    assert_eq!(newest.non_paged_pool_bytes, Some(671_088_640));
    assert_eq!(newest.process_count, Some(214));
    assert_eq!(newest.commit_percent(), Some(99));

    assert_eq!(newest.top_processes.len(), 3);
    assert_eq!(newest.top_processes[0].name, "chrome.exe");
    assert_eq!(newest.top_processes[0].pid, Some(14_280));
    assert_eq!(newest.top_processes[0].commit_bytes, 12_884_901_888);
    assert_eq!(newest.top_processes[0].handle_count, Some(4812));
    assert_eq!(
        newest.top_processes[0].version.as_deref(),
        Some("131.0.6778.109")
    );
    assert_eq!(newest.top_processes[1].name, "vmmemWSL");
    assert_eq!(newest.top_processes[1].version, None); // 0.0.0.0 dropped
    assert_eq!(newest.top_processes[2].name, "devenv.exe");
    assert_eq!(newest.top_processes[2].commit_bytes, 4_831_838_208);

    // Second event tests single quotes, EventID qualifiers, sorting unsorted
    // Process_1..4, and stripping a full user path down to basename only.
    let second = &events[1];
    assert_eq!(second.timestamp_label(), "2026-12-12 09:14:03 UTC");
    assert_eq!(second.top_processes.len(), 3);
    assert_eq!(second.top_processes[0].name, "chrome.exe");
    assert_eq!(second.top_processes[1].name, "leaky_tool.exe");
    assert_eq!(second.top_processes[2].name, "vmmemWSL");
}

#[test]
fn parses_single_sparse_fixture_and_unescapes_xml_entities() {
    let events = parse_oom_events(SINGLE_FIXTURE);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.system_commit_limit_bytes, Some(25_769_803_776));
    assert_eq!(event.system_commit_charge_bytes, Some(25_500_000_000));
    assert_eq!(event.physical_memory_size_bytes, None);
    assert_eq!(event.paged_pool_bytes, None);
    assert_eq!(event.top_processes.len(), 2);
    assert_eq!(event.top_processes[0].name, "RenderApp.exe");
    assert_eq!(event.top_processes[0].handle_count, None);
    assert_eq!(event.top_processes[0].version, None);
    assert_eq!(event.top_processes[1].name, "Helper & Sync.exe");
    assert_eq!(event.top_processes[1].version.as_deref(), Some("2.4.0"));

    let issue = oom_finding("crash_analysis", &events).expect("single finding");
    assert_eq!(issue.id, OOM_ISSUE_ID);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert!(issue.title.contains("1 event in the last 30 days"));
    assert!(issue.technical_details.contains("RenderApp.exe"));
    assert!(issue.technical_details.contains("Helper & Sync.exe"));
    assert!(
        issue
            .technical_details
            .contains("23.7 GiB / 24.0 GiB (99%)")
    );
}

#[test]
fn multi_event_finding_escalates_and_surfaces_cleanly_in_ai_prompt_without_pii() {
    let events = parse_oom_events(MULTI_FIXTURE);
    let issue = oom_finding("crash_analysis", &events).expect("aggregated finding");

    assert_eq!(issue.id, OOM_ISSUE_ID);
    assert_eq!(issue.module_id, "crash_analysis");
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert!(issue.description.chars().count() <= MAX_DESCRIPTION_CHARS);

    let details_lower = issue.technical_details.to_lowercase();
    assert!(!details_lower.contains("alicedev"), "{details_lower}");
    assert!(!details_lower.contains("c:\\users"), "{details_lower}");
    assert!(!details_lower.contains("winmedic-test"), "{details_lower}");
    assert!(!details_lower.contains("s-1-5-18"), "{details_lower}");
    assert!(
        issue
            .technical_details
            .contains("Recurring top consumers: chrome.exe (3/3 events), vmmemWSL (3/3 events)")
    );
    assert!(issue.technical_details.contains("leaky_tool.exe"));
    assert!(
        issue
            .technical_details
            .contains("Commit: 31.8 GiB / 32.0 GiB (99%)")
    );
    assert!(
        issue
            .technical_details
            .contains("Pools: paged 1.2 GiB, non-paged 640.0 MiB")
    );

    let ctx = AiPromptContext {
        winmedic_version: "0.19.0".to_string(),
        windows_build: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
        architecture: "x64 (x86_64)".to_string(),
        identity: Identity {
            profile: r"C:\Users\AliceDev".to_string(),
            user: "AliceDev".to_string(),
            computer: "WINMEDIC-TEST".to_string(),
            domain: String::new(),
        },
    };
    let prompt = build_ai_prompt(
        &AiPromptInput {
            issues: &[issue],
            health_score: 65,
            scan_diff: None,
            not_checked: &[],
            archived_count: 0,
        },
        &ctx,
    );
    assert!(prompt.contains("[CRITICAL] [ADVICE/MANUAL] Low virtual memory detected"));
    assert!(prompt.contains("Top 1: chrome.exe (PID 14280, v131.0.6778.109) - 12.0 GiB commit"));
    assert!(prompt.contains("Top 2: vmmemWSL (PID 8812) - 8.0 GiB commit"));
    assert!(prompt.contains("Top 3: devenv.exe (PID 19204, v17.12.1.0) - 4.5 GiB commit"));
    assert!(prompt.contains("Earlier events:"));
    assert!(
        !prompt.contains("truncated for brevity"),
        "OOM details should fit comfortably inside AI prompt detail budget:\n{prompt}"
    );
    assert!(!prompt.to_lowercase().contains("alicedev"), "{prompt}");
    assert!(!prompt.to_lowercase().contains("winmedic-test"), "{prompt}");
}

#[test]
fn sanitizes_paths_sids_emails_control_chars_and_versions() {
    assert_eq!(
        sanitize_process_name(r"C:\Users\Alice\AppData\Local\app.exe").as_deref(),
        Some("app.exe")
    );
    assert_eq!(
        sanitize_process_name("C:/Users/Bob/tool.exe").as_deref(),
        Some("tool.exe")
    );
    assert_eq!(
        sanitize_process_name(r"\Device\HarddiskVolume3\Users\Alice\sync.exe").as_deref(),
        Some("sync.exe")
    );
    assert_eq!(sanitize_process_name(r"C:\Users\Alice\"), None);
    assert_eq!(
        sanitize_process_name("S-1-5-21-123456-789012-345678-1001"),
        None
    );
    assert_eq!(sanitize_process_name("user@example.com"), None);
    assert_eq!(
        sanitize_process_name("app.exe\r\nInjected: line").as_deref(),
        Some("app.exe")
    );
    assert_eq!(sanitize_version("0.0.0.0"), None);
    assert_eq!(sanitize_version(r"C:\Users\Alice\v1"), None);
    assert_eq!(sanitize_version("1.2.3.4").as_deref(), Some("1.2.3.4"));
}

#[test]
fn handles_missing_userdata_empty_slots_and_zero_commit_limit_safely() {
    let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Microsoft-Windows-Resource-Exhaustion-Detector'/>\
        <EventID>2004</EventID><TimeCreated SystemTime='2026-12-01T00:00:00.0000000Z'/></System>\
        <UserData><MemoryExhaustionInfo>\
        <SystemInfo><SystemCommitLimit>0</SystemCommitLimit><SystemCommitCharge>1024</SystemCommitCharge></SystemInfo>\
        <ProcessInfo><Process_1><Name></Name><ID>0</ID><CommitCharge>0</CommitCharge></Process_1></ProcessInfo>\
        </MemoryExhaustionInfo></UserData></Event>\
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Other-Provider'/><EventID>2004</EventID></System></Event>\
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Microsoft-Windows-Resource-Exhaustion-Detector'/>\
        <EventID>2004</EventID></System>\
        <UserData><MemoryExhaustionInfo><ExhaustionEventInfo><Time>2026-12-02T03:04:05.0000000Z</Time></ExhaustionEventInfo></MemoryExhaustionInfo></UserData></Event>";

    let events = parse_oom_events(xml);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].commit_percent(), None);
    assert!(events[0].top_processes.is_empty());
    assert_eq!(events[1].timestamp_label(), "2026-12-02 03:04:05 UTC");

    let issue = oom_finding("crash_analysis", &events).expect("finding for sparse events");
    assert!(issue.description.contains("No process breakdown"));
    assert!(
        issue
            .technical_details
            .contains("Top processes: none recorded")
    );
}

#[test]
fn read_oom_events_checks_exit_code_and_spawn_error_before_parsing() {
    let refused = CmdOutput::with_output(5, MULTI_FIXTURE, "Access is denied.");
    let err = read_oom_events(Ok(refused)).unwrap_err();
    assert!(err.contains("exit code 5"), "{err}");
    assert!(err.contains("Access is denied."), "{err}");

    let spawn_err = read_oom_events(Err("not found".to_string())).unwrap_err();
    assert!(spawn_err.contains("not found"), "{spawn_err}");

    assert_eq!(read_oom_events(Ok(CmdOutput::ok(""))), Ok(Vec::new()));
}

#[tokio::test]
async fn oom_findings_uses_command_runner_seam_and_errors_on_query_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(MULTI_FIXTURE));
    let found = oom_findings(&mock, "crash_analysis")
        .await
        .expect("ok result");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, OOM_ISSUE_ID);
    assert_eq!(mock.executed().len(), 1);
    assert!(
        mock.executed()[0].contains("Microsoft-Windows-Resource-Exhaustion-Detector"),
        "{:?}",
        mock.executed()
    );

    let failing = MockCommandRunner::new();
    failing.add_response(
        "wevtutil.exe",
        CmdOutput::failed(15007, "The specified channel could not be found."),
    );
    let err = oom_findings(&failing, "crash_analysis")
        .await
        .expect_err("failed query must return Err so caller records not_checked");
    assert!(err.contains("15007"), "{err}");
    assert!(OOM_NOT_CHECKED.contains("Event 2004"));
    assert!(!OOM_NOT_CHECKED.contains("15007"));

    let empty = MockCommandRunner::new();
    empty.add_response("wevtutil.exe", CmdOutput::ok(""));
    assert!(
        oom_findings(&empty, "crash_analysis")
            .await
            .expect("empty log is ok")
            .is_empty()
    );
}

#[test]
fn oom_finding_returns_none_for_empty_events_and_orders_newest_first() {
    assert!(oom_finding("crash_analysis", &[]).is_none());

    let mut events = parse_oom_events(MULTI_FIXTURE);
    events.reverse();
    let issue = oom_finding("crash_analysis", &events).expect("finding");
    assert!(
        issue
            .technical_details
            .contains("Latest event (2026-12-15 18:42:11 UTC):")
    );
}

#[test]
fn sanitize_process_name_handles_multibyte_utf8_crossing_byte_nine_without_panicking() {
    assert_eq!(
        sanitize_process_name("aテストアプリ.exe"),
        Some("aテストアプリ.exe".to_string())
    );
    assert_eq!(
        sanitize_process_name(r"C:\Apps\Übung__Öl.exe"),
        Some("Übung__Öl.exe".to_string())
    );
    assert_eq!(sanitize_process_name("s-1-5-21-12345"), None);
    assert_eq!(sanitize_process_name("S-1-5-21-987654321"), None);
}
