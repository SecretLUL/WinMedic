use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::service::test_support::{
    ServiceManager, enumdepend_cryptsvc, enumdepend_cryptsvc_running, enumdepend_none,
    sc_qc_output, sc_query_output,
};
use crate::utils::test_tmp::TempDir;

/// A download cache in a temp folder with one 200 KB file.
fn make_cache(tag: &str) -> TempDir {
    let dir = TempDir::new(&format!("wu_{tag}"));
    dir.write_file("sub/update.cab", vec![0u8; 200 * 1024]);
    dir
}

fn isolated_module(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> WindowsUpdatesModule {
    WindowsUpdatesModule::with_runner(config, runner)
        .with_download_dir(std::env::temp_dir().join("winmedic_wu_no_such_cache"))
        .with_reboot_signals(Arc::new(RebootSignals::default))
}

#[tokio::test]
async fn test_windows_updates_detects_disabled_service() {
    let mock = MockCommandRunner::new();
    mock.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", 4)));
    mock.add_response("qc bits", CmdOutput::ok(sc_qc_output("bits", 2)));
    mock.add_response("qc cryptsvc", CmdOutput::ok(sc_qc_output("cryptsvc", 2)));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let module = isolated_module(ModuleConfig::default(), Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();

    let disabled_wu = issues
        .iter()
        .find(|i| i.id == "wu_svc_disabled_wuauserv")
        .expect("wuauserv must be reported");
    assert_eq!(disabled_wu.severity, Severity::Critical);
    assert_eq!(disabled_wu.benefit, Some(RepairBenefit::Updates));
    assert!(
        disabled_wu
            .fix_steps
            .iter()
            .any(|s| s == "net start wuauserv"),
        "{:?}",
        disabled_wu.fix_steps
    );
    assert!(!issues.iter().any(|i| i.id == "wu_svc_disabled_bits"));

    // With auto_restart_services off, fix_steps must NOT claim net start.
    let no_restart = isolated_module(
        ModuleConfig {
            auto_restart_services: false,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
    );
    let issues = no_restart.scan(None).await.unwrap();
    let disabled_wu = issues
        .iter()
        .find(|i| i.id == "wu_svc_disabled_wuauserv")
        .unwrap();
    assert!(
        !disabled_wu
            .fix_steps
            .iter()
            .any(|s| s.contains("net start")),
        "auto_restart_services is false: {:?}",
        disabled_wu.fix_steps
    );
}

/// A disabled service set back to Manual: what `sc query` says after
/// `net start` decides whether the message may say it started.
fn disabled_service_repair(state_after_start: u32) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config wuauserv",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", 3)));
    mock.add_response("net.exe start wuauserv", CmdOutput::ok(""));
    mock.add_response(
        "query wuauserv",
        CmdOutput::ok(sc_query_output("wuauserv", state_after_start)),
    );
    mock
}

#[tokio::test]
async fn a_service_set_back_to_manual_is_called_started_only_when_it_runs() {
    let module = isolated_module(
        ModuleConfig::default(),
        Arc::new(disabled_service_repair(SERVICE_RUNNING)),
    );
    let msg = module.fix("wu_svc_disabled_wuauserv", None).await.unwrap();
    assert!(msg.ends_with("and started."), "{msg}");

    let module = isolated_module(
        ModuleConfig::default(),
        Arc::new(disabled_service_repair(SERVICE_STOPPED)),
    );
    let msg = module.fix("wu_svc_disabled_wuauserv", None).await.unwrap();
    assert!(msg.contains("did not start (it is stopped)"), "{msg}");
    assert!(!msg.contains("and started"), "{msg}");
}

#[tokio::test]
async fn a_service_disable_that_windows_does_not_keep_is_a_failed_repair() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config wuauserv",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    // Read back after the change: still 4, as a group policy would keep it.
    mock.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", 4)));

    let module = isolated_module(ModuleConfig::default(), Arc::new(mock));
    let err = module
        .fix("wu_svc_disabled_wuauserv", None)
        .await
        .unwrap_err();
    assert!(err.contains("still disabled"), "{err}");
}

/// A finding from a saved scan can name any service after the prefix.
/// Only the three the scan checks are set to Manual and started.
#[tokio::test]
async fn a_disabled_service_finding_for_another_service_is_not_repaired() {
    for id in [
        "wu_svc_disabled_RemoteRegistry",
        "wu_svc_disabled_",
        "wu_svc_disabled_wu_svc_disabled_wuauserv",
        "wu_svc_disabled_wuauserv start= auto",
        "wu_svc_disabled_WUAUSERV",
    ] {
        let mock = MockCommandRunner::with_default_success();
        let module = isolated_module(ModuleConfig::default(), Arc::new(mock.clone()));
        let err = module.fix(id, None).await.unwrap_err();
        assert_eq!(err, format!("Unknown issue ID: {id}"));
        assert!(mock.executed().is_empty(), "{:?}", mock.executed());
    }
}

/// Every finding the scan raises for a disabled service is one the repair
/// knows. Here Windows keeps each service disabled, so the repairs fail,
/// but not as unknown.
#[tokio::test]
async fn every_disabled_service_the_scan_reports_can_be_repaired() {
    let mock = MockCommandRunner::with_default_success();
    for svc in ["wuauserv", "bits", "cryptsvc"] {
        mock.add_response(format!("qc {svc}"), CmdOutput::ok(sc_qc_output(svc, 4)));
    }
    let module = isolated_module(ModuleConfig::default(), Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    let disabled: Vec<&str> = issues
        .iter()
        .map(|i| i.id.as_str())
        .filter(|id| id.starts_with("wu_svc_disabled_"))
        .collect();
    assert_eq!(disabled.len(), 3, "{disabled:?}");
    for id in disabled {
        let err = module.fix(id, None).await.unwrap_err();
        assert!(err.contains("still disabled"), "{id}: {err}");
    }
}

/// The false positive this detection was rewritten for. Windows leaves the
/// CBS `RebootPending` key behind after the very restart that emptied it,
/// so testing for the key's existence reports a pending reboot that no
/// reboot can ever clear: the user restarts, scans again, and WinMedic says
/// the same thing.
#[test]
fn an_empty_cbs_reboot_pending_key_is_not_a_pending_reboot() {
    let signals = RebootSignals {
        cbs_pending_entries: Some(0),
        ..Default::default()
    };
    assert_eq!(pending_reboot_reason(&signals), None);
}

#[test]
fn a_cbs_key_still_holding_work_is_a_pending_reboot() {
    let signals = RebootSignals {
        cbs_pending_entries: Some(2),
        ..Default::default()
    };
    let reason = pending_reboot_reason(&signals).expect("2 queued entries are evidence");
    assert!(reason.contains("2 queued entries"), "{}", reason);
}

#[test]
fn windows_update_alone_is_a_pending_reboot() {
    let signals = RebootSignals {
        cbs_pending_entries: None,
        wu_reboot_required: true,
        pending_file_renames: 1,
    };
    let reason = pending_reboot_reason(&signals).expect("RebootRequired is enough on its own");
    assert!(reason.contains("RebootRequired"), "{}", reason);
    assert!(
        !reason.contains("PendingFileRenameOperations"),
        "{}",
        reason
    );
}

/// What the development PC had after a restart: two deletes the boot did
/// not carry out, and neither update key. They came back after every
/// restart, and so did the finding and the banner.
#[test]
fn file_renames_the_boot_left_behind_are_no_pending_reboot() {
    let signals = RebootSignals {
        cbs_pending_entries: None,
        wu_reboot_required: false,
        pending_file_renames: 2,
    };
    assert_eq!(pending_reboot_reason(&signals), None);
    let log = no_pending_reboot_log(&signals);
    assert!(log.contains("lists 2 file operation(s)"), "{log}");
}

#[test]
fn a_machine_with_nothing_queued_reports_nothing() {
    assert_eq!(pending_reboot_reason(&RebootSignals::default()), None);
}

/// Windows' own pending restart is advice: nothing to tick, no steps to
/// run, only what to do.
#[test]
fn a_pending_restart_is_advice() {
    let issue = reboot_pending_finding("windows_updates", "evidence");
    assert!(issue.advice_only && !issue.is_selected && !issue.will_repair());
    assert!(issue.fix_steps.is_empty());
    assert!(issue.recommended_fix.starts_with("Restart Windows"));
}

/// A repair run neither runs it nor counts it.
#[tokio::test]
async fn a_repair_run_does_not_count_the_pending_restart() {
    use crate::engine::runner::{DiagnosticEngine, RepairEvent, RepairOptions};

    let module = isolated_module(ModuleConfig::default(), Arc::new(MockCommandRunner::new()));
    let engine = DiagnosticEngine::with_modules(vec![Arc::new(module)]);
    let mut issues = vec![reboot_pending_finding("windows_updates", "evidence")];
    let (tx, mut rx) = tokio::sync::mpsc::channel(100);
    let options = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };

    let counted = engine
        .run_repairs(
            &mut issues,
            options,
            tx,
            tokio_util::sync::CancellationToken::new(),
        )
        .await;

    assert_eq!(counted, (0, 0));
    assert!(!issues[0].is_fixed && !issues[0].is_reboot_pending);
    while let Ok(event) = rx.try_recv() {
        assert!(
            !matches!(event, RepairEvent::FixStarted { .. }),
            "{event:?}"
        );
    }
}

/// Reading the live registry must work on any machine and say something
/// consistent; which signals it finds is the machine's business.
#[test]
fn reading_the_registry_agrees_with_the_verdict() {
    let signals = read_reboot_signals();
    let expected = signals.cbs_pending_entries.is_some_and(|n| n > 0) || signals.wu_reboot_required;
    assert_eq!(pending_reboot_reason(&signals).is_some(), expected);
}

/// `sc query` answers `before` for every service until a `net start`
/// ran, then `after`. The services that depend on cryptsvc are stopped,
/// as on the development PC.
fn services(before: u32, after: u32) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response("enumdepend wuauserv", CmdOutput::ok(enumdepend_none()));
    mock.add_response("enumdepend bits", CmdOutput::ok(enumdepend_none()));
    mock.add_response("enumdepend cryptsvc", CmdOutput::ok(enumdepend_cryptsvc()));
    for svc in CACHE_SERVICES {
        mock.add_response(
            format!("query {svc}"),
            CmdOutput::ok(sc_query_output(svc, before)),
        );
        mock.add_response_after(
            "net.exe start",
            format!("query {svc}"),
            CmdOutput::ok(sc_query_output(svc, after)),
        );
    }
    mock
}

fn module(mock: &MockCommandRunner, cache: &TempDir) -> WindowsUpdatesModule {
    WindowsUpdatesModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()))
        .with_download_dir(cache.path().to_path_buf())
        .with_reboot_signals(Arc::new(RebootSignals::default))
}

#[tokio::test]
async fn the_cache_is_emptied_between_a_checked_stop_and_start() {
    let cache = make_cache("clean");
    let mock = services(SERVICE_STOPPED, SERVICE_RUNNING);
    let msg = module(&mock, &cache)
        .fix("wu_cache_bloat", None)
        .await
        .unwrap();
    assert!(msg.contains("200.0 KB freed"), "{msg}");
    assert_eq!(std::fs::read_dir(cache.path()).unwrap().count(), 0);
    let starts = mock
        .executed()
        .iter()
        .filter(|c| c.starts_with("net.exe start"))
        .count();
    assert_eq!(starts, 3);
}

#[tokio::test]
async fn a_service_that_does_not_stop_leaves_the_cache_and_is_started_again() {
    let cache = make_cache("no_stop");
    let mock = services(SERVICE_RUNNING, SERVICE_RUNNING);
    let err = module(&mock, &cache)
        .fix("wu_cache_bloat", None)
        .await
        .unwrap_err();
    assert!(err.contains("'wuauserv' did not stop"), "{err}");
    assert!(cache.join("sub").join("update.cab").exists());
    settle().await;
    // What it tried to stop, and only that.
    let started: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("net.exe start"))
        .collect();
    assert_eq!(started, ["net.exe start wuauserv"]);
}

/// Lets the start that a dropped repair spawns on the runtime run.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// The three services, and those that depend on cryptsvc running, as in
/// Windows Sandbox: AppIDSvc (AppLocker), the Smartlocker filter driver,
/// which depends on AppIDSvc too, and IsolationSession.
fn services_with_dependents() -> ServiceManager {
    ServiceManager::running(&[
        "wuauserv",
        "bits",
        "cryptsvc",
        "IsolationSession",
        "applockerfltr",
        "AppIDSvc",
    ])
    .depends(
        "cryptsvc",
        &["IsolationSession", "applockerfltr", "AppIDSvc"],
    )
    .depends("AppIDSvc", &["applockerfltr"])
    .enumdepend("wuauserv", enumdepend_none())
    .enumdepend("bits", enumdepend_none())
    .enumdepend("cryptsvc", enumdepend_cryptsvc_running())
}

/// While services that depend on cryptsvc run, `net stop cryptsvc` asks
/// before stopping them and, its input NUL, stops nothing. They are
/// stopped first, in the order `sc enumdepend` lists them, and started
/// again after cryptsvc, the other way round.
#[tokio::test]
async fn services_that_depend_on_cryptsvc_are_stopped_first_and_started_again() {
    let cache = make_cache("dependents");
    let scm = Arc::new(services_with_dependents());
    let msg = WindowsUpdatesModule::with_runner(ModuleConfig::default(), scm.clone())
        .with_download_dir(cache.path().to_path_buf())
        .with_reboot_signals(Arc::new(RebootSignals::default))
        .fix("wu_cache_bloat", None)
        .await
        .unwrap();
    assert!(msg.contains("200.0 KB freed"), "{msg}");
    assert_eq!(
        scm.net_commands(),
        [
            "net.exe stop wuauserv",
            "net.exe stop bits",
            "net.exe stop IsolationSession",
            "net.exe stop applockerfltr",
            "net.exe stop AppIDSvc",
            "net.exe stop cryptsvc",
            "net.exe start cryptsvc",
            "net.exe start AppIDSvc",
            "net.exe start applockerfltr",
            "net.exe start IsolationSession",
            "net.exe start bits",
            "net.exe start wuauserv",
        ]
    );
    for svc in ["wuauserv", "bits", "cryptsvc", "AppIDSvc", "applockerfltr"] {
        assert!(scm.runs(svc), "{svc}");
    }
}

/// A service that depends on cryptsvc and does not stop: the cache is
/// left alone, the error names it, and what was stopped is started again.
#[tokio::test]
async fn a_dependent_that_does_not_stop_leaves_the_cache_and_is_named() {
    let cache = make_cache("dependent_stays");
    // A service the list does not show keeps IsolationSession running.
    let scm = Arc::new(services_with_dependents().depends("IsolationSession", &["Unlisted"]));
    scm.run("net.exe", &["start", "Unlisted"], Duration::ZERO)
        .await
        .unwrap();
    let err = WindowsUpdatesModule::with_runner(ModuleConfig::default(), scm.clone())
        .with_download_dir(cache.path().to_path_buf())
        .with_reboot_signals(Arc::new(RebootSignals::default))
        .fix("wu_cache_bloat", None)
        .await
        .unwrap_err();
    assert!(
        err.contains("'IsolationSession', which depends on 'cryptsvc', did not stop"),
        "{err}"
    );
    assert!(err.contains("the cache was left alone"), "{err}");
    assert!(cache.join("sub").join("update.cab").exists());
    settle().await;
    assert_eq!(
        scm.net_commands(),
        [
            "net.exe start Unlisted",
            "net.exe stop wuauserv",
            "net.exe stop bits",
            "net.exe stop IsolationSession",
            "net.exe start IsolationSession",
            "net.exe start bits",
            "net.exe start wuauserv",
        ]
    );
    assert!(scm.runs("wuauserv") && scm.runs("bits") && scm.runs("cryptsvc"));
}

// Captured on a German Windows 11; see tests/fixtures/README.md.
const FAILED_STORE: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_failed_20_store.bin");
const INSTALLED: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");

/// Windows Update's own service, next to the Store's.
const WU_SERVICE: &str = "{9482f4b4-e343-43b6-b170-9a65bc822c77}";

fn text(bytes: &[u8]) -> String {
    crate::utils::decode::decode_output_in(bytes, crate::utils::decode::CodePage::Ansi)
}

/// The four captured failures as Windows Update failing one update: its
/// service instead of the Store's, one `updateGuid`, the newest failure
/// with `newest_code`.
fn one_update_failing(newest_code: &str) -> String {
    let mut xml = text(FAILED_STORE).replace(STORE_SERVICE, WU_SERVICE);
    for guid in [
        "{8d2eb37a-ec42-47cd-bd49-0df3df4bbe34}",
        "{01e84f1c-8841-476e-8113-879c8e7a2ca7}",
        "{5ef639d5-48dd-4a53-86a6-c73766c99346}",
    ] {
        xml = xml.replace(guid, "{a71d945c-a477-45f6-8f5d-3b4daab59c9d}");
    }
    xml.replacen("0x80073d02", newest_code, 1)
}

fn parse(xml: &str) -> Vec<EventRecord> {
    crate::utils::event_xml::parse_events(xml)
}

#[test]
fn store_apps_failing_are_not_counted() {
    // The capture machine: three Store apps failed with 0x80073d02.
    assert_eq!(parse(&text(FAILED_STORE)).len(), 4);
    assert!(failing_updates(&parse(&text(FAILED_STORE))).is_empty());
}

#[test]
fn an_update_that_fails_again_and_again_is_found() {
    let failed = failing_updates(&parse(&one_update_failing("0x800f081f")));
    assert_eq!(
        failed,
        [FailedUpdate {
            title: "9MWPM2CQNLHN-Microsoft.GamingServices".to_string(),
            error_code: "0x800f081f".to_string(),
            failures: 4,
        }]
    );
    // July's installs came before, so they change nothing.
    let mut events = parse(&text(INSTALLED));
    events.extend(parse(&one_update_failing("0x800f081f")));
    assert_eq!(failing_updates(&events).len(), 1);
}

#[test]
fn an_install_after_the_failures_clears_them() {
    // The Visual C++ update, the one install in the capture that counts.
    let later = text(INSTALLED).replacen(
        "2026-07-26T16:06:15.2191749Z",
        "2026-09-01T10:00:00.0000000Z",
        1,
    );
    let mut events = parse(&one_update_failing("0x800f081f"));
    events.extend(parse(&later));
    assert!(failing_updates(&events).is_empty());
}

#[test]
fn one_failure_is_not_enough() {
    let xml = one_update_failing("0x800f081f");
    let first = &xml[..xml.find("</Event>").unwrap() + "</Event>".len()];
    assert!(failing_updates(&parse(first)).is_empty());
}

#[test]
fn the_error_code_names_the_repair() {
    assert_eq!(FailureCause::of("0x800F081F"), FailureCause::ComponentStore);
    assert_eq!(FailureCause::of("0x80070070"), FailureCause::DiskFull);
    assert_eq!(FailureCause::of("0x8024402c"), FailureCause::Connection);
    assert_eq!(FailureCause::of("0x80072f8f"), FailureCause::Clock);
    assert_eq!(
        FailureCause::of("0x80070422"),
        FailureCause::ServiceDisabled
    );
    assert_eq!(FailureCause::of("0x80073d02"), FailureCause::Other);

    let failed = failing_updates(&parse(&one_update_failing("0x800f081f")));
    let issues = failed_update_findings("windows_updates", &failed);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "wu_failed_component_store");
    assert!(issues[0].advice_only);
    assert!(issues[0].fix_steps[0].contains("RestoreHealth"));
    assert!(
        issues[0]
            .technical_details
            .contains("0x800f081f (4 failures)")
    );
}

#[test]
fn an_unknown_code_offers_the_reset_unticked_and_discloses_backup_deletion() {
    let failed = failing_updates(&parse(&one_update_failing("0x80246007")));
    let issues = failed_update_findings("windows_updates", &failed);
    assert_eq!(issues[0].id, UPDATE_RESET);
    assert!(issues[0].is_repairable());
    assert!(!issues[0].is_selected, "the update history is lost");
    assert_eq!(issues[0].risk_score, RiskScore::Medium);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::Updates));
    assert!(issues[0].deletes_files);
    assert!(
        issues[0]
            .fix_steps
            .iter()
            .any(|s| s.contains(".winmedic-*")),
        "fix_steps must disclose deleting earlier backup copies: {:?}",
        issues[0].fix_steps
    );
}

/// What a scan tells the window it left unchecked, after one that left
/// a note of its own.
async fn notes_after(mock: MockCommandRunner) -> Vec<String> {
    let module = isolated_module(ModuleConfig::default(), Arc::new(mock));
    module.not_checked.push("From the scan before.");
    module.scan(None).await.unwrap();
    module.not_checked()
}

/// #338: three services without a start type are one sentence, and the
/// event log that could not be read is another.
#[tokio::test]
async fn services_and_an_event_log_that_did_not_answer_are_told_to_the_window() {
    let mock = MockCommandRunner::new();
    mock.add_response("sc.exe", CmdOutput::failed(5, "Access is denied."));
    mock.add_response("wevtutil.exe", CmdOutput::failed(5, "Access is denied."));
    assert_eq!(
        notes_after(mock).await,
        [SERVICE_NOT_CHECKED, FAILED_UPDATES_NOT_CHECKED]
    );
}

/// A check that got through everything leaves no note, and takes the
/// last scan's back.
#[tokio::test]
async fn a_check_that_got_through_everything_leaves_no_note() {
    let mock = MockCommandRunner::new();
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let notes = notes_after(mock).await;
    assert!(notes.is_empty(), "{notes:?}");
}

#[tokio::test]
async fn the_scan_reads_the_install_events() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(one_update_failing("0x80246007")),
    );
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    let issues = isolated_module(ModuleConfig::default(), Arc::new(mock.clone()))
        .scan(None)
        .await
        .unwrap();
    assert!(issues.iter().any(|i| i.id == UPDATE_RESET), "{issues:?}");
    let query = mock
        .executed()
        .into_iter()
        .find(|c| c.starts_with("wevtutil.exe"))
        .unwrap();
    assert!(
        query.contains("(EventID=19 or EventID=20)")
            && query.contains("timediff(@SystemTime) <= 2592000000"),
        "{query}"
    );
}

/// `SoftwareDistribution` and `catroot2` in a temp folder.
fn component_dirs(cache: &TempDir) -> [PathBuf; 2] {
    let dirs = [cache.join("SoftwareDistribution"), cache.join("catroot2")];
    for dir in &dirs {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("DataStore.edb"), b"x").unwrap();
    }
    dirs
}

#[tokio::test]
async fn the_reset_renames_both_folders_between_a_checked_stop_and_start() {
    let cache = make_cache("reset");
    let dirs = component_dirs(&cache);
    let mock = services(SERVICE_STOPPED, SERVICE_RUNNING);
    let msg = module(&mock, &cache)
        .with_component_dirs(dirs.clone())
        .fix(UPDATE_RESET, None)
        .await
        .unwrap();
    assert!(msg.contains("components were reset"), "{msg}");
    for dir in &dirs {
        assert!(!dir.exists(), "{} was renamed", dir.display());
    }
    let renamed: Vec<String> = std::fs::read_dir(cache.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".winmedic-"))
        .collect();
    assert_eq!(renamed.len(), 2, "{renamed:?}");

    // Windows creates the folders anew; a second reset renames those and
    // takes the first one's copies away instead of piling up.
    let dirs = component_dirs(&cache);
    let again = cache.join("SoftwareDistribution.winmedic-20260101-000000");
    std::fs::create_dir_all(again.join("Download")).unwrap();
    std::fs::write(again.join("Download").join("old.cab"), b"x").unwrap();
    // Not a copy of either folder: left alone.
    let other = cache.join("SoftwareDistribution.bak");
    std::fs::create_dir_all(&other).unwrap();
    let mock = services(SERVICE_STOPPED, SERVICE_RUNNING);
    let msg = module(&mock, &cache)
        .with_component_dirs(dirs)
        .fix(UPDATE_RESET, None)
        .await
        .unwrap();
    assert!(
        msg.contains("3 folder(s) an earlier reset had renamed were deleted"),
        "{msg}"
    );
    assert!(msg.contains("can be deleted"), "{msg}");
    let left: Vec<String> = std::fs::read_dir(cache.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".winmedic-"))
        .collect();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(!again.exists() && other.exists());
}

/// H5: if a rename fails (e.g., an open file handle holds `catroot2`), the
/// first rename is rolled back and prior `.winmedic-*` backups are NOT deleted.
#[tokio::test]
async fn failed_reset_rename_preserves_prior_backups() {
    let cache = make_cache("reset_fail_keeps_backups");
    let dirs = component_dirs(&cache);
    let prior = cache.join("SoftwareDistribution.winmedic-20260101-000000");
    std::fs::create_dir_all(&prior).unwrap();
    std::fs::write(prior.join("keep.txt"), b"important").unwrap();

    // Hold a file open inside `catroot2` so Windows refuses to rename it.
    let _lock = std::fs::File::open(dirs[1].join("DataStore.edb")).unwrap();

    let mock = services(SERVICE_STOPPED, SERVICE_RUNNING);
    let err = module(&mock, &cache)
        .with_component_dirs(dirs.clone())
        .fix(UPDATE_RESET, None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be renamed"), "{err}");
    assert!(err.contains("Nothing was changed."), "{err}");
    assert!(
        dirs[0].exists() && dirs[1].exists(),
        "both original dirs must remain intact after rollback"
    );
    assert!(
        prior.join("keep.txt").exists(),
        "prior .winmedic-* backup must NOT be deleted when rename fails"
    );
}

/// 0x80070103: the driver offered is installed already, or no better.
#[test]
fn a_driver_that_is_not_needed_gets_no_reset() {
    let failed = failing_updates(&parse(&one_update_failing("0x80070103")));
    assert!(!failed.is_empty());
    assert!(failed_update_findings("windows_updates", &failed).is_empty());
    // Any other code without a cause of its own still does.
    let failed = failing_updates(&parse(&one_update_failing("0x80246007")));
    let issues = failed_update_findings("windows_updates", &failed);
    assert_eq!(issues[0].id, UPDATE_RESET);
}

#[tokio::test]
async fn a_service_that_does_not_stop_leaves_the_folders() {
    let cache = make_cache("reset_no_stop");
    let dirs = component_dirs(&cache);
    let mock = services(SERVICE_RUNNING, SERVICE_RUNNING);
    let err = module(&mock, &cache)
        .with_component_dirs(dirs.clone())
        .fix(UPDATE_RESET, None)
        .await
        .unwrap_err();
    assert!(err.contains("nothing was renamed"), "{err}");
    assert!(dirs.iter().all(|d| d.exists()));
}

#[tokio::test]
async fn services_that_do_not_come_back_are_a_failure() {
    let cache = make_cache("no_start");
    let mock = services(SERVICE_STOPPED, SERVICE_STOPPED);
    let err = module(&mock, &cache)
        .fix("wu_cache_bloat", None)
        .await
        .unwrap_err();
    assert!(err.contains("did not start again: cryptsvc"), "{err}");
}

#[tokio::test]
async fn rename_failure_awaits_service_restart_inline_and_reports_failed_restarts() {
    let cache = make_cache("rename_inline_restart");
    let dirs = component_dirs(&cache);
    let _lock = std::fs::File::open(dirs[1].join("DataStore.edb")).unwrap();

    // Services stop cleanly, rename fails, and services fail to come back up:
    // fix() must await `net start` inline and report the failure instead of
    // claiming "The services are being started again."
    let mock = services(SERVICE_STOPPED, SERVICE_STOPPED);
    let err = module(&mock, &cache)
        .with_component_dirs(dirs)
        .fix(UPDATE_RESET, None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be renamed"), "{err}");
    assert!(err.contains("could not be started again"), "{err}");
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.starts_with("net.exe start ")),
        "stopped services must be restarted inline before returning Err: {:?}",
        mock.executed()
    );
}
