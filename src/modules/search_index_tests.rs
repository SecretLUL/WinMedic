use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::service::test_support::{enumdepend_none, sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

// Real captured Application log fixture from Windows 11 (`<Computer>` scrubbed
// to `WINMEDIC-TEST`). ESENT 454/467/474/490 samples below are constructed
// against the real unnamed-`<Data>` ESENT XML layout because healthy hosts do
// not have live Windows.edb corruption events.
const REAL_WSEARCH_EVENTS_XML: &str =
    include_str!("../../tests/fixtures/events/windows_search_events.xml");

/// Constructed ESENT corruption XML modeled on Windows 11 unnamed `<Data>` layout.
fn esent_event_xml(event_id: u32, process: &str, db_path: &str, time: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='ESENT'/><EventID Qualifiers='0'>{event_id}</EventID><Level>2</Level>\
         <TimeCreated SystemTime='{time}'/></System>\
         <EventData><Data>{process}</Data><Data>Windows</Data><Data>{db_path}</Data><Data>-1206</Data></EventData>\
         </Event>"
    )
}

/// Constructed Windows Search Service error XML using the exact real
/// `<Provider Name='Microsoft-Windows-Search' ... EventSourceName='Windows Search Service'/>` shape.
fn wsearch_error_xml(event_id: u32, level: u8, time: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='Microsoft-Windows-Search' Guid='{{CA4E628D-8567-4896-AB6B-835B221F373F}}' EventSourceName='Windows Search Service'/>\
         <EventID Qualifiers='49152'>{event_id}</EventID><Level>{level}</Level>\
         <TimeCreated SystemTime='{time}'/></System>\
         <EventData><Data Name='ExtraInfo'>Catalog error</Data></EventData>\
         </Event>"
    )
}

fn setup_completed_reg_query(value: u32) -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Search\r\n    SetupCompletedSuccessfully    REG_DWORD    0x{value:x}\r\n"
    )
}

#[test]
fn queries_use_application_log_xml_and_timediff() {
    let esent = esent_corruption_query();
    assert_eq!(&esent[..2], ["qe", "Application"]);
    assert!(esent[2].contains("Provider[@Name='ESENT']"));
    for id in ESENT_CORRUPTION_EVENT_IDS {
        assert!(esent[2].contains(&format!("EventID={id}")));
    }
    assert!(esent[2].contains("timediff(@SystemTime)"));
    assert!(esent.contains(&"/f:xml".to_string()));

    let wsearch = wsearch_errors_query();
    assert_eq!(&wsearch[..2], ["qe", "Application"]);
    assert!(wsearch[2].contains("Provider[@Name='Microsoft-Windows-Search']"));
    assert!(wsearch[2].contains("(Level=1 or Level=2)"));
    assert!(wsearch.contains(&"/f:xml".to_string()));

    let rebuild = wsearch_rebuild_query();
    assert_eq!(&rebuild[..2], ["qe", "Application"]);
    assert!(rebuild[2].contains("Provider[@Name='Microsoft-Windows-Search']"));
    for id in WSEARCH_REBUILD_EVENT_IDS {
        assert!(rebuild[2].contains(&format!("EventID={id}")));
    }
    assert!(!rebuild[2].contains("EventID=1009"));
    assert!(rebuild.contains(&"/f:xml".to_string()));
}

#[test]
fn real_windows_search_fixture_parses_provider_and_filters_by_level() {
    let parsed = crate::utils::event_xml::parse_events(REAL_WSEARCH_EVENTS_XML);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].provider, "Microsoft-Windows-Search");
    assert_eq!(parsed[0].event_id, 1003);
    assert_eq!(parsed[0].level, Some(4));
    // Informational Level 4 events from the real fixture must not be treated as errors.
    assert!(filter_wsearch_error_events(&parsed).is_empty());

    // The same real XML shape at Level 2 (Error) must match `is_wsearch_service_error`.
    let as_errors = REAL_WSEARCH_EVENTS_XML.replace("<Level>4</Level>", "<Level>2</Level>");
    let parsed_errors = crate::utils::event_xml::parse_events(&as_errors);
    assert_eq!(filter_wsearch_error_events(&parsed_errors).len(), 2);
}

#[test]
fn esent_filter_matches_windows_edb_and_searchindexer_only() {
    let xml = format!(
        "{}{}{}",
        esent_event_xml(
            474,
            "SearchIndexer (4120,G,0)",
            r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
            "2026-10-14T10:00:00.000Z"
        ),
        esent_event_xml(
            454,
            "svchost (1200,D,0)",
            r"C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
            "2026-10-14T10:05:00.000Z"
        ),
        esent_event_xml(
            490,
            "SearchIndexer (4120,D,0)",
            r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\MSS.log",
            "2026-10-14T10:10:00.000Z"
        ),
    );
    let parsed = crate::utils::event_xml::parse_events(&xml);
    let filtered = filter_search_esent_events(&parsed);
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0].event_id, 474);
    assert_eq!(filtered[1].event_id, 490);
}

#[tokio::test]
async fn scan_ignores_disabled_or_missing_wsearch_service() {
    for output in [
        CmdOutput::ok(sc_qc_output("WSearch", 4)),
        CmdOutput::failed(1060, "The specified service does not exist"),
    ] {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response("sc.exe qc WSearch", output);

        let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock.clone());
        let issues = module.scan(None).await.expect("scan succeeds");
        assert!(issues.is_empty());
        assert!(module.not_checked().is_empty());
        assert!(
            !mock.executed().iter().any(|c| c.contains("wevtutil")),
            "must not query event logs when WSearch is disabled/absent"
        );
    }
}

#[tokio::test]
async fn scan_records_unchecked_when_wsearch_qc_or_wevtutil_fails() {
    // 1. sc qc WSearch refused (access denied)
    let mock_qc = Arc::new(MockCommandRunner::new());
    mock_qc.add_response("sc.exe qc WSearch", CmdOutput::failed(5, "Access denied"));
    let module_qc = SearchIndexModule::with_runner(ModuleConfig::default(), mock_qc);
    assert!(module_qc.scan(None).await.unwrap().is_empty());
    assert_eq!(module_qc.not_checked().len(), 1);

    // 2. sc qc succeeds, both wevtutil queries refused -> two Unchecked notes
    let mock_evt = Arc::new(MockCommandRunner::new());
    mock_evt.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock_evt.add_response("wevtutil.exe", CmdOutput::failed(87, "Invalid parameter"));
    let module_evt = SearchIndexModule::with_runner(ModuleConfig::default(), mock_evt);
    assert!(module_evt.scan(None).await.unwrap().is_empty());
    assert_eq!(module_evt.not_checked().len(), 2);
}

#[tokio::test]
async fn scan_detects_esent_windows_edb_corruption_as_high_risk_unticked_phase2() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(esent_event_xml(
            467,
            "SearchIndexer (4012,G,0)",
            r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
            "2026-10-14T11:00:00.000Z",
        )),
    );
    mock.add_response(
        "Provider[@Name='Microsoft-Windows-Search']",
        CmdOutput::ok(""),
    );

    let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock);
    let issues = module.scan(None).await.unwrap();
    assert!(module.not_checked().is_empty());
    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, SEARCH_INDEX_CORRUPT_ID);
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(!issue.is_selected, "High-risk rebuild must start unticked");
    assert!(!issue.advice_only);
    assert!(!issue.requires_reboot);
    assert_eq!(
        issue.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
}

#[tokio::test]
async fn scan_detects_recurring_wsearch_errors_and_ignores_single_isolated_error() {
    // Only 2 errors -> below threshold, no finding.
    let mock_low = Arc::new(MockCommandRunner::new());
    mock_low.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock_low.add_response("Provider[@Name='ESENT']", CmdOutput::ok(""));
    mock_low.add_response(
        "Provider[@Name='Microsoft-Windows-Search']",
        CmdOutput::ok(format!(
            "{}{}",
            wsearch_error_xml(3036, 2, "2026-10-14T08:00:00.000Z"),
            wsearch_error_xml(3036, 2, "2026-10-14T09:00:00.000Z"),
        )),
    );
    let module_low = SearchIndexModule::with_runner(ModuleConfig::default(), mock_low);
    assert!(module_low.scan(None).await.unwrap().is_empty());

    // 3 errors -> Warning finding, still High risk & unticked.
    let mock_high = Arc::new(MockCommandRunner::new());
    mock_high.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock_high.add_response("Provider[@Name='ESENT']", CmdOutput::ok(""));
    mock_high.add_response(
        "Provider[@Name='Microsoft-Windows-Search']",
        CmdOutput::ok(format!(
            "{}{}{}",
            wsearch_error_xml(3036, 2, "2026-10-14T08:00:00.000Z"),
            wsearch_error_xml(7010, 2, "2026-10-14T09:00:00.000Z"),
            wsearch_error_xml(7042, 1, "2026-10-14T10:00:00.000Z"),
        )),
    );
    let module_high = SearchIndexModule::with_runner(ModuleConfig::default(), mock_high);
    let issues = module_high.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].severity, Severity::Warning);
    assert_eq!(issues[0].risk_score, RiskScore::High);
    assert!(!issues[0].is_selected);
    assert_eq!(
        issues[0].effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
}

#[tokio::test]
async fn fix_aborts_honestly_when_auto_restart_services_is_disabled() {
    let mock = Arc::new(MockCommandRunner::new());
    let cfg = ModuleConfig {
        auto_restart_services: false,
        ..ModuleConfig::default()
    };
    let module = SearchIndexModule::with_runner(cfg, mock.clone());
    let err = module.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap_err();
    assert!(
        err.contains("Restart services automatically"),
        "error must explain the setting: {err}"
    );
    assert!(
        mock.executed().is_empty(),
        "no commands should run when auto_restart_services is false"
    );
}

#[tokio::test]
async fn fix_stops_wsearch_backs_up_writes_zero_verifies_and_restarts() {
    let backup_dir = TempDir::new("search_index_fix_ok");
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    // Before reg add -> SetupCompletedSuccessfully = 1 (queried twice: presence check + export_value_with)
    // After reg add -> SetupCompletedSuccessfully = 0 (read-back)
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(1)),
    );
    mock.add_response_after(
        "reg.exe add",
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(0)),
    );
    mock.add_response("reg.exe add", CmdOutput::ok(""));

    let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock.clone())
        .with_backup_dir(backup_dir.path().to_path_buf());

    let msg = module
        .fix(SEARCH_INDEX_CORRUPT_ID, None)
        .await
        .expect("rebuild should succeed");
    assert!(msg.contains("SetupCompletedSuccessfully = 0"), "{msg}");
    assert!(msg.contains("registry backups"), "{msg}");

    let backups = RegBackupManager::with_dir(backup_dir.path().to_path_buf()).list_backups();
    assert_eq!(backups.len(), 1, "must create an anchored backup");
    assert_eq!(backups[0].key_path, WINDOWS_SEARCH_KEY);

    let cmds = mock.executed();
    let stop_idx = cmds
        .iter()
        .position(|c| c == "net.exe stop WSearch")
        .expect("stop WSearch");
    let add_idx = cmds
        .iter()
        .position(|c| {
            c.contains("reg.exe add HKLM\\SOFTWARE\\Microsoft\\Windows Search")
                && c.contains("/v SetupCompletedSuccessfully /t REG_DWORD /d 0 /f")
        })
        .expect("reg add 0");
    let start_idx = cmds
        .iter()
        .position(|c| c == "net.exe start WSearch")
        .expect("start WSearch");
    assert!(
        stop_idx < add_idx && add_idx < start_idx,
        "must stop -> write -> start: {cmds:?}"
    );
}

#[tokio::test]
async fn fix_restarts_wsearch_when_reg_write_or_readback_fails() {
    // Case 1: reg add fails -> WSearch MUST still be restarted
    let mock_write_fail = Arc::new(MockCommandRunner::new());
    mock_write_fail.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock_write_fail.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock_write_fail.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock_write_fail.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock_write_fail.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    mock_write_fail.add_response("reg.exe add", CmdOutput::failed(5, "Access is denied."));

    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module = SearchIndexModule::with_runner(cfg.clone(), mock_write_fail.clone());
    let err = module.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap_err();
    assert!(err.contains("WSearch was started again"), "{err}");
    assert!(
        mock_write_fail
            .executed()
            .iter()
            .any(|c| c == "net.exe start WSearch"),
        "WSearch must be restarted after reg write error"
    );

    // Case 2: reg add succeeds, but read-back still shows 1 -> fails honestly AND restarts WSearch
    let mock_readback_fail = Arc::new(MockCommandRunner::new());
    mock_readback_fail.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock_readback_fail.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock_readback_fail.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock_readback_fail.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock_readback_fail.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    mock_readback_fail.add_response("reg.exe add", CmdOutput::ok(""));
    mock_readback_fail.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(1)),
    );

    let module_rb = SearchIndexModule::with_runner(cfg, mock_readback_fail.clone());
    let err_rb = module_rb
        .fix(SEARCH_INDEX_CORRUPT_ID, None)
        .await
        .unwrap_err();
    assert!(
        err_rb.contains("SetupCompletedSuccessfully") && err_rb.contains("0x1"),
        "{err_rb}"
    );
    assert!(err_rb.contains("WSearch was started again"), "{err_rb}");
    assert!(
        mock_readback_fail
            .executed()
            .iter()
            .any(|c| c == "net.exe start WSearch")
    );
}

#[tokio::test]
async fn fix_respects_auto_backup_registry_false() {
    let backup_dir = TempDir::new("search_index_no_backup");
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(0)),
    );

    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module = SearchIndexModule::with_runner(cfg, mock.clone())
        .with_backup_dir(backup_dir.path().to_path_buf());
    module.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap();

    let backups = RegBackupManager::with_dir(backup_dir.path().to_path_buf()).list_backups();
    assert!(backups.is_empty(), "must skip backup when disabled");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe export")));
}

#[tokio::test]
async fn fix_fails_honestly_when_wsearch_does_not_start_again() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock.add_response(
        "net.exe start WSearch",
        CmdOutput::failed(2, "Start failed"),
    );
    mock.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
        ],
    );
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(0)),
    );

    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module = SearchIndexModule::with_runner(cfg, mock);
    let err = module.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap_err();
    assert!(err.contains("did not start again"), "{err}");
    assert!(err.contains("WSearch"), "{err}");
}

#[tokio::test]
async fn fix_restarts_wsearch_when_backup_fails() {
    let backup_dir = TempDir::new("search_index_backup_fail");
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    // SetupCompletedSuccessfully missing -> falls back to reg export, which fails.
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::failed(
            1,
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
    );
    mock.add_response("reg.exe export", CmdOutput::failed(5, "Access is denied."));

    let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock.clone())
        .with_backup_dir(backup_dir.path().to_path_buf());
    let err = module.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap_err();
    assert!(err.contains("backup"), "{err}");
    assert!(err.contains("WSearch was started again"), "{err}");
    assert!(
        !mock.executed().iter().any(|c| c.contains("reg.exe add")),
        "must abort before reg add when backup fails"
    );
    assert!(
        mock.executed().iter().any(|c| c == "net.exe start WSearch"),
        "WSearch must be restarted when backup fails"
    );
}

fn search_esent_xml(event_id: u32, time: &str) -> String {
    esent_event_xml(
        event_id,
        "SearchIndexer (4012,G,0)",
        r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
        time,
    )
}

fn wsearch_scan_mock(setup_completed: u32) -> Arc<MockCommandRunner> {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "sc.exe qc WSearch",
        CmdOutput::ok(sc_qc_output("WSearch", 2)),
    );
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
        CmdOutput::ok(setup_completed_reg_query(setup_completed)),
    );
    mock
}

fn parse_utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

#[tokio::test]
async fn scan_skips_reporting_when_rebuild_is_actively_in_progress() {
    let mock = wsearch_scan_mock(0);
    // Even if old corruption events exist in the log, SetupCompletedSuccessfully == 0
    // means Windows Search is rebuilding right now and must not be flagged.
    mock.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(search_esent_xml(467, "2026-10-14T11:00:00.000Z")),
    );

    let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock.clone());
    let issues = module.scan(None).await.expect("scan succeeds");
    assert!(issues.is_empty(), "must not flag while rebuild in progress");
    assert!(module.not_checked().is_empty());
    assert!(
        !mock.executed().iter().any(|c| c.contains("wevtutil")),
        "should short-circuit before querying event logs while rebuilding"
    );
}

#[tokio::test]
async fn scan_ignores_pre_rebuild_events_after_cutoff_and_detects_new_post_rebuild_events() {
    let cutoff = parse_utc("2026-10-14T12:00:00.000Z");

    // 1. Pre-rebuild ESENT & WSearch errors older than Windows.edb creation
    //    time are ignored -> healthy scan (no recurring false positive).
    let mock_old = wsearch_scan_mock(1);
    mock_old.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(search_esent_xml(467, "2026-10-14T10:00:00.000Z")),
    );
    mock_old.add_response("EventID=1004 or EventID=1005", CmdOutput::ok(""));
    mock_old.add_response(
        "(Level=1 or Level=2)",
        CmdOutput::ok(format!(
            "{}{}{}",
            wsearch_error_xml(3036, 2, "2026-10-14T08:00:00.000Z"),
            wsearch_error_xml(7010, 2, "2026-10-14T09:00:00.000Z"),
            wsearch_error_xml(7042, 1, "2026-10-14T11:00:00.000Z"),
        )),
    );

    let issues_old = SearchIndexModule::with_runner(ModuleConfig::default(), mock_old)
        .with_edb_created(Arc::new(move || Some(cutoff)))
        .scan(None)
        .await
        .expect("scan succeeds");
    assert!(
        issues_old.is_empty(),
        "pre-rebuild events <= cutoff must be ignored: {issues_old:?}"
    );

    // 2. A genuinely NEW post-rebuild ESENT event (> cutoff) IS still detected.
    let mock_new = wsearch_scan_mock(1);
    mock_new.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(format!(
            "{}{}",
            search_esent_xml(467, "2026-10-14T10:00:00.000Z"),
            search_esent_xml(474, "2026-10-14T14:30:00.000Z"),
        )),
    );
    mock_new.add_response("EventID=1004 or EventID=1005", CmdOutput::ok(""));
    mock_new.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

    let issues_new = SearchIndexModule::with_runner(ModuleConfig::default(), mock_new)
        .with_edb_created(Arc::new(move || Some(cutoff)))
        .scan(None)
        .await
        .expect("scan succeeds");
    assert_eq!(issues_new.len(), 1);
    assert_eq!(issues_new[0].id, SEARCH_INDEX_CORRUPT_ID);
    assert_eq!(issues_new[0].severity, Severity::Critical);
    assert!(
        issues_new[0].technical_details.contains("Event 474 x1")
            && !issues_new[0].technical_details.contains("Event 467"),
        "only the post-rebuild Event 474 should count: {}",
        issues_new[0].technical_details
    );
}

#[tokio::test]
async fn rebuild_persists_cutoff_marker_and_wsearch_1008_event_also_establishes_cutoff() {
    let dir = TempDir::new("search_index_cutoff_marker");
    let marker = dir.join("rebuilt_at.txt");
    let rebuilt_time = parse_utc("2026-10-14T12:00:00.000Z");

    // Run fix() to trigger rebuild and persist the cutoff marker.
    let mock_fix = wsearch_scan_mock(0);
    mock_fix.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    mock_fix.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    mock_fix.add_response("net.exe start WSearch", CmdOutput::ok(""));
    mock_fix.add_sequence(
        "sc.exe query WSearch",
        [
            Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
            Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
        ],
    );
    mock_fix.add_response("reg.exe add", CmdOutput::ok(""));

    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    SearchIndexModule::with_runner(cfg.clone(), mock_fix)
        .with_clock(Arc::new(move || rebuilt_time))
        .with_rebuild_marker(marker.clone())
        .fix(SEARCH_INDEX_CORRUPT_ID, None)
        .await
        .unwrap();
    assert!(marker.exists(), "rebuild timestamp marker must be written");

    // A brand-new SearchIndexModule instance reading the persisted marker
    // ignores pre-rebuild ESENT errors even after SetupCompletedSuccessfully = 1.
    let mock_rescan = wsearch_scan_mock(1);
    mock_rescan.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(search_esent_xml(467, "2026-10-14T11:59:59.000Z")),
    );
    mock_rescan.add_response("EventID=1004 or EventID=1005", CmdOutput::ok(""));
    mock_rescan.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

    let module_rescan =
        SearchIndexModule::with_runner(cfg.clone(), mock_rescan).with_rebuild_marker(marker);
    assert!(
        module_rescan.scan(None).await.unwrap().is_empty(),
        "persisted rebuild marker must suppress pre-rebuild events across module instances"
    );

    // Windows Search Event 1008 (index recreated externally via Control Panel)
    // also suppresses earlier corruption events without any WinMedic marker.
    let mock_evt_rebuild = wsearch_scan_mock(1);
    mock_evt_rebuild.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(search_esent_xml(467, "2026-10-14T10:00:00.000Z")),
    );
    mock_evt_rebuild.add_response(
        "EventID=1004 or EventID=1005",
        CmdOutput::ok(wsearch_error_xml(1008, 3, "2026-10-14T13:00:00.000Z")),
    );
    mock_evt_rebuild.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

    let module_evt = SearchIndexModule::with_runner(cfg, mock_evt_rebuild);
    assert!(
        module_evt.scan(None).await.unwrap().is_empty(),
        "Event 1008 index rebuild timestamp must filter out earlier ESENT errors"
    );
}

#[tokio::test]
async fn event_1009_exception_never_suppresses_esent_or_search_errors() {
    let ts = "2026-10-14T13:00:00.000Z";
    let expected_ts = parse_utc(ts);

    // Table-driven check on `latest_wsearch_rebuild_event`: Event 1009 (Level-2
    // exception) and any Level-1/2 event never establish a cutoff, whereas all
    // genuine manifest rebuild IDs do.
    let cutoff_cases: [(&str, u32, u8, Option<DateTime<Utc>>); 7] = [
        ("exception_1009_level2", 1009, 2, None),
        ("error_1006_level2", 1006, 2, None),
        ("creating_1004_info", 1004, 4, Some(expected_ts)),
        ("created_1005_info", 1005, 4, Some(expected_ts)),
        ("removing_1008_warn", 1008, 3, Some(expected_ts)),
        ("removed_1010_info", 1010, 4, Some(expected_ts)),
        ("resetting_3041_info", 3041, 4, Some(expected_ts)),
    ];
    for (case, event_id, level, want) in cutoff_cases {
        let parsed = crate::utils::event_xml::parse_events(&wsearch_error_xml(event_id, level, ts));
        assert_eq!(latest_wsearch_rebuild_event(&parsed), want, "{case}");
    }

    // Full scan regression: a newer Event 1009 must never suppress earlier
    // ESENT Windows.edb corruption or recurring Windows Search errors.
    let scan_cases = [
        (
            "esent_corruption_before_1009",
            search_esent_xml(467, "2026-10-14T10:00:00.000Z"),
            wsearch_error_xml(1009, 2, ts),
            Severity::Critical,
        ),
        (
            "search_errors_before_1009",
            String::new(),
            format!(
                "{}{}{}",
                wsearch_error_xml(3036, 2, "2026-10-14T08:00:00.000Z"),
                wsearch_error_xml(7010, 2, "2026-10-14T09:00:00.000Z"),
                wsearch_error_xml(1009, 2, ts),
            ),
            Severity::Warning,
        ),
    ];

    for (case, esent_xml, wsearch_err_xml, expected_severity) in scan_cases {
        let mock = wsearch_scan_mock(1);
        mock.add_response("Provider[@Name='ESENT']", CmdOutput::ok(esent_xml));
        // Even if the event log returned Event 1009 to the rebuild query,
        // `latest_wsearch_rebuild_event` still rejects it.
        mock.add_response(
            "EventID=1004 or EventID=1005",
            CmdOutput::ok(wsearch_error_xml(1009, 2, ts)),
        );
        mock.add_response("(Level=1 or Level=2)", CmdOutput::ok(wsearch_err_xml));

        let issues = SearchIndexModule::with_runner(ModuleConfig::default(), mock)
            .scan(None)
            .await
            .expect("scan succeeds");
        assert_eq!(issues.len(), 1, "{case}");
        assert_eq!(issues[0].id, SEARCH_INDEX_CORRUPT_ID, "{case}");
        assert_eq!(issues[0].severity, expected_severity, "{case}");
        assert_eq!(issues[0].risk_score, RiskScore::High, "{case}");
    }
}
