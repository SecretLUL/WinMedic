use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

// Captured on a German Windows 11; see tests/fixtures/README.md.
const STRIPCHART: &[u8] = include_bytes!("../../tests/fixtures/console/w32tm_stripchart_de.bin");
const STRIPCHART_UNREACHABLE: &[u8] =
    include_bytes!("../../tests/fixtures/console/w32tm_stripchart_unreachable_de.bin");
const SESSION_POWER: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_session_manager_power.bin");
const POWER: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_power.bin");
const MISSING_KEY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_missing_key_de.bin");

/// The captured measurement with another offset.
fn stripchart(offset: &str) -> String {
    decode_output(STRIPCHART).replace("+02.2742473s", offset)
}

/// The captured Session Manager\Power key, Fast Startup switched `on`.
fn session_power(on: bool) -> String {
    let value = if on { "0x1" } else { "0x0" };
    decode_output(SESSION_POWER).replace(
        "HiberbootEnabled    REG_DWORD    0x0",
        &format!("HiberbootEnabled    REG_DWORD    {value}"),
    )
}

fn missing_key() -> CmdOutput {
    CmdOutput {
        success: false,
        exit_code: Some(1),
        stdout: String::new(),
        stderr: decode_output(MISSING_KEY),
    }
}

fn query(key: &str) -> String {
    format!("query {key}")
}

/// A machine as captured: clock 2.3 s behind, Fast Startup `fast`, no
/// policy.
fn machine(fast: bool) -> MockCommandRunner {
    machine_with(
        fast,
        CmdOutput::ok(decode_output(STRIPCHART)),
        missing_key(),
    )
}

fn machine_with(fast: bool, clock: CmdOutput, policy: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("/stripchart", clock);
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response(query(SESSION_POWER_KEY), CmdOutput::ok(session_power(fast)));
    mock.add_response(query(POWER_KEY), CmdOutput::ok(decode_output(POWER)));
    mock.add_response(query(FAST_STARTUP_POLICY_KEY), policy);
    mock
}

fn clock_off(offset: &str) -> MockCommandRunner {
    machine_with(false, CmdOutput::ok(stripchart(offset)), missing_key())
}

/// `reg query` of the policy key with "Require use of fast startup" on.
fn forcing_policy() -> String {
    format!(
        "\r\n{}\r\n    HiberbootEnabled    REG_DWORD    0x1\r\n",
        FAST_STARTUP_POLICY_KEY.replace("HKLM", "HKEY_LOCAL_MACHINE")
    )
}

fn module(mock: &MockCommandRunner, uptime_days: u64) -> ClockRestartModule {
    let config = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    ClockRestartModule::with_runner(config, Arc::new(mock.clone())).with_uptime(Arc::new(
        move || Some(Duration::from_secs(uptime_days * 86_400 + 3_600)),
    ))
}

#[test]
fn the_offset_is_read_from_the_sample_line_only() {
    assert_eq!(
        parse_stripchart_offset(&decode_output(STRIPCHART)),
        Some(2.2742473)
    );
    // "19:23:06, Fehler: 0x800705B4" - translated, and not a measurement.
    assert_eq!(
        parse_stripchart_offset(&decode_output(STRIPCHART_UNREACHABLE)),
        None
    );
    assert_eq!(
        parse_stripchart_offset(&stripchart("-125.5000000s")),
        Some(-125.5)
    );
    assert_eq!(parse_stripchart_offset(""), None);
}

#[test]
fn durations_read_like_a_clock() {
    assert_eq!(describe_duration(-12.34), "12.3 s");
    assert_eq!(describe_duration(192.0), "3 min 12 s");
    assert_eq!(describe_duration(7_500.0), "2 h 5 min");
    assert_eq!(describe_duration(86_400.0), "1 day 0 h");
    assert_eq!(
        describe_duration(3.0 * 86_400.0 + 4.0 * 3_600.0),
        "3 days 4 h"
    );
}

fn keys(output: &str) -> Vec<RegKeyValues> {
    registry::parse_reg_query(output)
}

#[test]
fn fast_startup_needs_the_switch_and_hibernation() {
    let power = keys(&decode_output(POWER));

    let captured = FastStartup::from_registry(&keys(&session_power(false)), &power, &[]);
    assert_eq!(
        captured,
        FastStartup {
            setting: Some(0),
            policy: None,
            hibernation: Some(1),
        }
    );
    assert!(!captured.active());

    assert!(FastStartup::from_registry(&keys(&session_power(true)), &power, &[]).active());

    let no_hibernation = decode_output(POWER).replace(
        "HibernateEnabled    REG_DWORD    0x1",
        "HibernateEnabled    REG_DWORD    0x0",
    );
    assert!(
        !FastStartup::from_registry(&keys(&session_power(true)), &keys(&no_hibernation), &[])
            .active()
    );

    let policy = keys(&forcing_policy());
    assert!(FastStartup::from_registry(&keys(&session_power(false)), &power, &policy).active());
}

#[tokio::test]
async fn a_right_clock_and_a_recent_start_are_not_findings() {
    let issues = module(&machine(true), 3).scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn a_clock_minutes_behind_is_a_warning() {
    let issues = module(&clock_off("+185.0000000s"), 0)
        .scan(None)
        .await
        .unwrap();
    let issue = issues.iter().find(|i| i.id == "clock_offset").unwrap();
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.title, "The clock is 3 min 5 s behind");
    assert_eq!(issue.benefit, Some(RepairBenefit::Clock));
}

#[tokio::test]
async fn a_clock_hours_ahead_is_critical() {
    let issues = module(&clock_off("-7500.0000000s"), 0)
        .scan(None)
        .await
        .unwrap();
    let issue = issues.iter().find(|i| i.id == "clock_offset").unwrap();
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.title, "The clock is 2 h 5 min ahead");
}

#[tokio::test]
async fn an_unreachable_time_server_is_not_a_finding() {
    let mock = machine_with(
        false,
        CmdOutput::ok(decode_output(STRIPCHART_UNREACHABLE)),
        missing_key(),
    );
    let module = module(&mock, 0);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    // #338: the window is told, the step text is gone with the scan.
    assert_eq!(module.not_checked(), [CLOCK_NOT_CHECKED]);
}

/// A check that got through everything leaves no note, and takes the
/// last scan's back.
#[tokio::test]
async fn a_check_that_got_through_everything_leaves_no_note() {
    let module = module(&machine(true), 0);
    module.not_checked.push("From the scan before.");
    module.scan(None).await.unwrap();
    assert!(
        module.not_checked().is_empty(),
        "{:?}",
        module.not_checked()
    );
}

#[tokio::test]
async fn weeks_without_a_restart_through_fast_startup_are_a_warning() {
    let issues = module(&machine(true), 20).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == "restart_overdue").unwrap();
    assert_eq!(issue.title, "Windows has not restarted in 20 days");
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(issue.requires_reboot);
    assert!(
        !issue.is_selected,
        "turning Fast Startup off is the user's call"
    );
    assert_eq!(issue.benefit, Some(RepairBenefit::FreshStart));
    assert!(issue.technical_details.contains("HiberbootEnabled: 1"));
    assert!(
        !issue.fix_steps.iter().any(|s| s.contains("Back up")),
        "auto_backup_registry is false: {:?}",
        issue.fix_steps
    );

    // With auto_backup_registry enabled, fix_steps discloses the backup step.
    let backup_mod = ClockRestartModule::with_runner(
        ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        },
        Arc::new(machine(true)),
    )
    .with_uptime(Arc::new(|| Some(Duration::from_secs(20 * 86_400 + 3_600))));
    let issues = backup_mod.scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == RESTART_OVERDUE).unwrap();
    assert!(
        issue.fix_steps[0].contains("Back up"),
        "{:?}",
        issue.fix_steps
    );
}

/// When a group policy forces Fast Startup on, the scan emits advice-only
/// instead of offering a repair that would always refuse to run.
#[tokio::test]
async fn policy_forced_fast_startup_is_advice_only_in_scan() {
    let mock = machine_with(
        false,
        CmdOutput::ok(decode_output(STRIPCHART)),
        CmdOutput::ok(forcing_policy()),
    );
    let issues = module(&mock, 20).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == RESTART_OVERDUE).unwrap();
    assert_eq!(issue.severity, Severity::Info);
    assert!(issue.advice_only);
    assert!(!issue.will_repair());
    assert!(!issue.requires_reboot);
    assert!(issue.fix_steps.is_empty());
    assert!(issue.description.contains("group policy"));
    assert_eq!(issue.benefit, None);
}

/// With Fast Startup off there is nothing to change: advice, which a
/// repair run leaves alone and nothing counts as waiting for a restart.
#[tokio::test]
async fn weeks_without_a_restart_otherwise_are_advice() {
    let issues = module(&machine(false), 20).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == RESTART_OVERDUE).unwrap();
    assert_eq!(issue.severity, Severity::Info);
    assert!(issue.advice_only && !issue.will_repair());
    assert!(!issue.requires_reboot);
    assert!(issue.fix_steps.is_empty());
    assert!(issue.recommended_fix.starts_with("Restart Windows"));
}

/// `sysinfo` 0.40 can fail to tell the uptime. Nothing is raised, and the
/// scan says the restart was not judged rather than passing it.
#[tokio::test]
async fn an_uptime_that_cannot_be_read_is_not_judged() {
    let module = module(&machine(true), 20).with_uptime(Arc::new(|| None));
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let issues = module.scan(Some(tx)).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");

    let mut steps = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        steps.push(progress.current_step);
    }
    assert!(
        steps.iter().any(|s| s.contains("was not judged")),
        "{steps:?}"
    );
    assert_eq!(module.not_checked(), [RESTART_NOT_CHECKED]);
}

#[test]
fn this_machine_knows_its_uptime() {
    assert!(real_uptime()().is_some_and(|uptime| !uptime.is_zero()));
}

#[tokio::test]
async fn turning_fast_startup_off_is_read_back() {
    let mock = machine(true);
    mock.add_response_after(
        "reg.exe add",
        query(SESSION_POWER_KEY),
        CmdOutput::ok(session_power(false)),
    );
    let msg = module(&mock, 20)
        .fix("restart_overdue", None)
        .await
        .unwrap();
    assert!(msg.contains("Fast Startup is off"), "{msg}");
    assert!(mock.executed().iter().any(|c| c.contains(
        r"reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power /v HiberbootEnabled /t REG_DWORD /d 0 /f"
    )));
}

/// With `auto_backup_registry: true`, `fix_restart` backs up through
/// `self.runner` (never bypassing the seam) and fails closed if export fails.
#[tokio::test]
async fn fix_restart_uses_runner_for_registry_backup_and_fails_closed() {
    // 1. Success path: reg.exe export runs via runner before reg.exe add.
    let dir = TempDir::new("clock_backup_ok");
    let mock = machine(true);
    mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response_after(
        "reg.exe add",
        query(SESSION_POWER_KEY),
        CmdOutput::ok(session_power(false)),
    );
    let m = ClockRestartModule::with_runner(
        ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        },
        Arc::new(mock.clone()),
    )
    .with_backup_dir(dir.path().to_path_buf());
    let msg = m.fix(RESTART_OVERDUE, None).await.unwrap();
    assert!(msg.contains("Fast Startup is off"), "{msg}");
    let executed = mock.executed();
    let export_idx = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .expect("reg.exe export must run via self.runner");
    let add_idx = executed
        .iter()
        .position(|c| c.starts_with("reg.exe add"))
        .expect("reg.exe add must run");
    assert!(export_idx < add_idx, "{executed:?}");

    // 2. Fail-closed path: reg.exe export failure aborts before reg.exe add.
    let dir_fail = TempDir::new("clock_backup_fail");
    let mock_fail = machine(true);
    mock_fail.add_response("reg.exe export", CmdOutput::failed(1, "Access is denied."));
    let m_fail = ClockRestartModule::with_runner(
        ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        },
        Arc::new(mock_fail.clone()),
    )
    .with_backup_dir(dir_fail.path().to_path_buf());
    let err = m_fail.fix(RESTART_OVERDUE, None).await.unwrap_err();
    assert!(
        err.starts_with("Aborted:") && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(
        !mock_fail
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe add")),
        "must not write registry after failed backup: {:?}",
        mock_fail.executed()
    );
}

#[tokio::test]
async fn a_value_that_does_not_change_is_a_failure() {
    let err = module(&machine(true), 20)
        .fix("restart_overdue", None)
        .await
        .unwrap_err();
    assert!(
        err.contains("HiberbootEnabled") && err.contains("0x1"),
        "{err}"
    );
}

#[tokio::test]
async fn a_policy_that_forces_fast_startup_is_not_fought() {
    let mock = machine_with(
        false,
        CmdOutput::ok(decode_output(STRIPCHART)),
        CmdOutput::ok(forcing_policy()),
    );
    let err = module(&mock, 20)
        .fix("restart_overdue", None)
        .await
        .unwrap_err();
    assert!(err.contains("group policy"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));
}

/// Fast Startup turned off between the scan and the repair: nothing to
/// turn off, the restart is what is left.
#[tokio::test]
async fn fast_startup_turned_off_since_the_scan_is_left_as_it_is() {
    let mock = machine(false);
    let msg = module(&mock, 20).fix(RESTART_OVERDUE, None).await.unwrap();
    assert!(msg.starts_with("Fast Startup is already off"), "{msg}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));
}

fn clock_mock(time_service: u32, after_resync: &str) -> MockCommandRunner {
    clock_mock_with(time_service, CmdOutput::ok(""), after_resync)
}

/// As [`clock_mock`], with what `w32tm /resync` answers.
fn clock_mock_with(time_service: u32, resync: CmdOutput, after_resync: &str) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "sc.exe qc",
        CmdOutput::ok(sc_qc_output("W32Time", time_service)),
    );
    mock.add_response(
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_STOPPED)),
    );
    mock.add_response_after(
        "net.exe start W32Time",
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_RUNNING)),
    );
    mock.add_response("net.exe start W32Time", CmdOutput::ok(""));
    mock.add_response("/resync", resync);
    mock.add_response("/stripchart", CmdOutput::ok(stripchart("+185.0000000s")));
    mock.add_response_after(
        "/resync",
        "/stripchart",
        CmdOutput::ok(stripchart(after_resync)),
    );
    mock
}

#[tokio::test]
async fn a_synchronised_clock_is_measured_again() {
    let mock = clock_mock(3, "+00.0123000s");
    let msg = module(&mock, 0).fix("clock_offset", None).await.unwrap();
    assert!(msg.contains("now off by 0.0 s"), "{msg}");
    assert!(
        mock.executed()
            .contains(&"w32tm.exe /resync /force".to_string())
    );
}

/// What w32tm prints when it may not synchronise, captured unelevated on
/// a German Windows 11 (exit code 5).
const RESYNC_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/w32tm_resync_denied_de.bin");

/// The repair threw away what the resync said, and explained a clock
/// that stayed off with a guess about how far Windows moves a clock.
#[tokio::test]
async fn a_resync_that_failed_is_reported_with_its_own_reason() {
    let denied = CmdOutput::with_output(5, decode_output(RESYNC_DENIED), "");
    let mock = clock_mock_with(3, denied, "+185.0000000s");
    let err = module(&mock, 0)
        .fix("clock_offset", None)
        .await
        .unwrap_err();
    assert!(err.contains("still off by 3 min 5 s"), "{err}");
    assert!(
        err.contains("Zugriff verweigert (0x80070005) (exit code 5)"),
        "{err}"
    );
    assert!(!err.contains("that far"), "{err}");

    // A resync that failed and a clock that is right all the same: the
    // clock is what counts.
    let mock = clock_mock_with(3, CmdOutput::with_output(5, "", ""), "+00.0123000s");
    assert!(module(&mock, 0).fix("clock_offset", None).await.is_ok());

    assert_eq!(resync_failure(&Ok(CmdOutput::ok("fine"))), None);
    assert_eq!(
        resync_failure(&Ok(CmdOutput::with_output(1, "", ""))).as_deref(),
        Some("nothing (exit code 1)")
    );
}

/// When `W32Time` reports `SERVICE_START_PENDING` after `net start`, the
/// resync waits until `sc query` reports `SERVICE_RUNNING`.
#[tokio::test]
async fn the_resync_waits_for_a_time_service_that_is_still_starting() {
    let mock = MockCommandRunner::new();
    mock.add_response("sc.exe qc", CmdOutput::ok(sc_qc_output("W32Time", 3)));
    mock.add_sequence(
        "sc.exe query",
        [
            Ok(CmdOutput::ok(sc_query_output(
                "W32Time",
                service::SERVICE_STOPPED,
            ))),
            Ok(CmdOutput::ok(sc_query_output(
                "W32Time",
                service::SERVICE_START_PENDING,
            ))),
            Ok(CmdOutput::ok(sc_query_output(
                "W32Time",
                service::SERVICE_RUNNING,
            ))),
        ],
    );
    mock.add_response("net.exe start W32Time", CmdOutput::ok(""));
    mock.add_response("/resync", CmdOutput::ok(""));
    mock.add_response("/stripchart", CmdOutput::ok(stripchart("+00.0123000s")));

    module(&mock, 0).fix("clock_offset", None).await.unwrap();
    let executed = mock.executed();
    let queries = executed
        .iter()
        .filter(|c| c.contains("sc.exe query"))
        .count();
    assert_eq!(queries, 3, "{executed:?}");
    let resync = executed.iter().position(|c| c.contains("/resync")).unwrap();
    let last_query = executed
        .iter()
        .rposition(|c| c.contains("sc.exe query"))
        .unwrap();
    assert!(last_query < resync, "{executed:?}");
}

#[tokio::test]
async fn a_clock_that_stays_off_is_a_failure() {
    let mock = clock_mock(3, "+185.0000000s");
    let err = module(&mock, 0)
        .fix("clock_offset", None)
        .await
        .unwrap_err();
    assert!(err.contains("still off by 3 min 5 s"), "{err}");
}

/// With services not to be started, the clock is set only while the
/// time service already runs, and it is never started.
#[tokio::test]
async fn the_time_service_is_not_started_when_services_may_not_be() {
    let no_restart = |mock: &MockCommandRunner| {
        ClockRestartModule::with_runner(
            ModuleConfig {
                auto_backup_registry: false,
                auto_restart_services: false,
                ..ModuleConfig::default()
            },
            Arc::new(mock.clone()),
        )
    };

    let stopped = clock_mock(3, "+00.0123000s");
    stopped.add_response("sc.exe query", CmdOutput::ok(sc_query_output("W32Time", 1)));
    let err = no_restart(&stopped)
        .fix("clock_offset", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Skipped:"), "{err}");
    assert!(
        !stopped
            .executed()
            .iter()
            .any(|c| c.starts_with("net.exe start") || c.contains("sc.exe start"))
    );
    assert!(!stopped.executed().iter().any(|c| c.contains("/resync")));

    let running = MockCommandRunner::new();
    running.add_response("sc.exe qc", CmdOutput::ok(sc_qc_output("W32Time", 3)));
    running.add_response("sc.exe query", CmdOutput::ok(sc_query_output("W32Time", 4)));
    running.add_response("/resync", CmdOutput::ok(""));
    running.add_response("/stripchart", CmdOutput::ok(stripchart("+00.0123000s")));
    let msg = no_restart(&running)
        .fix("clock_offset", None)
        .await
        .unwrap();
    assert!(msg.contains("now off by 0.0 s"), "{msg}");
    assert!(
        !running
            .executed()
            .iter()
            .any(|c| c.starts_with("net.exe start") || c.contains("sc.exe start"))
    );
}

#[tokio::test]
async fn a_time_service_that_fails_to_start_aborts_before_resync() {
    let mock = MockCommandRunner::new();
    mock.add_response("sc.exe qc", CmdOutput::ok(sc_qc_output("W32Time", 3)));
    mock.add_response(
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_STOPPED)),
    );
    mock.add_response(
        "net.exe start W32Time",
        CmdOutput::failed(2, "The service could not be started."),
    );
    let res = module(&mock, 0).fix("clock_offset", None).await;
    assert!(res.is_err(), "{res:?}");
    assert!(!mock.executed().iter().any(|c| c.contains("/resync")));
}

#[tokio::test]
async fn a_disabled_time_service_is_named_not_worked_around() {
    let mock = clock_mock(4, "+00.0123000s");
    let err = module(&mock, 0)
        .fix("clock_offset", None)
        .await
        .unwrap_err();
    assert!(err.contains("W32Time) is disabled"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("/resync")));
}
