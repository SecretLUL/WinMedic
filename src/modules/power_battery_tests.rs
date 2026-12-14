use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;

// Real captured raw pipe bytes from running `BATTERY_HEALTH_SCRIPT` on a
// battery-less Windows 11 desktop.
const REAL_DESKTOP_NO_BATTERY_BIN: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_battery_none.bin");

// Constructed German `powercfg /requests` samples (elevated capture needed on
// a real host; see tests/fixtures/README.md).
const POWERCFG_REQUESTS_EMPTY_DE: &str = "\r\n\
DISPLAY:\r\n\
Keine.\r\n\
\r\n\
SYSTEM:\r\n\
Keine.\r\n\
\r\n\
AWAYMODE:\r\n\
Keine.\r\n\
\r\n\
EXECUTION:\r\n\
Keine.\r\n\
\r\n\
PERFBOOST:\r\n\
Keine.\r\n\
\r\n\
ACTIVELOCKSCREEN:\r\n\
Keine.\r\n";

const POWERCFG_REQUESTS_ACTIVE_DE: &str = "\r\n\
DISPLAY:\r\n\
Keine.\r\n\
\r\n\
SYSTEM:\r\n\
[DRIVER] Realtek High Definition Audio (HDAUDIO\\FUNC_01&VEN_10EC)\r\n\
Ein Audiostream wird derzeit verwendet.\r\n\
[LEGACY KERNEL CALLER] \\FileSystem\\srvnet\r\n\
\r\n\
AWAYMODE:\r\n\
Keine.\r\n\
\r\n\
EXECUTION:\r\n\
[PROCESS] \\Device\\HarddiskVolume3\\Program Files\\BackupTool\\backup.exe\r\n\
\r\n\
PERFBOOST:\r\n\
[PROCESS] \\Device\\HarddiskVolume3\\App\\game.exe\r\n\
\r\n\
ACTIVELOCKSCREEN:\r\n\
Keine.\r\n";

/// Constructed `Kernel-Power` 506/507 XML pair (live capture requires a
/// Modern Standby S0ix laptop; exit-reason labels are unverified against live
/// captures and always preserve the raw numeric `Reason`).
fn kp_standby_pair_xml(enter_ts: &str, exit_ts: &str, reason: u32) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='Microsoft-Windows-Kernel-Power'/><EventID>506</EventID><Level>4</Level>\
         <TimeCreated SystemTime='{enter_ts}'/></System>\
         <EventData><Data Name='Reason'>15</Data></EventData></Event>\
         <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='Microsoft-Windows-Kernel-Power'/><EventID>507</EventID><Level>4</Level>\
         <TimeCreated SystemTime='{exit_ts}'/></System>\
         <EventData><Data Name='Reason'>{reason}</Data></EventData></Event>"
    )
}

/// Constructed `Microsoft-Windows-Power-Troubleshooter` Event 1 XML (live
/// capture requires a host with recent sleep/resume history).
fn power_troubleshooter_xml(
    sleep_ts: &str,
    wake_ts: &str,
    source_type: u32,
    source_text: &str,
    timer_owner: Option<&str>,
) -> String {
    let timer_xml = timer_owner
        .map(|owner| format!("<Data Name='WakeTimerOwner'>{owner}</Data>"))
        .unwrap_or_default();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='Microsoft-Windows-Power-Troubleshooter'/><EventID>1</EventID><Level>4</Level>\
         <TimeCreated SystemTime='{wake_ts}'/></System>\
         <EventData>\
         <Data Name='SleepTime'>{sleep_ts}</Data>\
         <Data Name='WakeTime'>{wake_ts}</Data>\
         <Data Name='WakeSourceType'>{source_type}</Data>\
         <Data Name='WakeSourceText'>{source_text}</Data>\
         {timer_xml}\
         </EventData></Event>"
    )
}

#[test]
fn powercfg_requests_parser_is_language_neutral_and_rejects_unrecognized_output() {
    // German empty output ("Keine.") -> zero blockers, no error.
    let empty = parse_powercfg_requests(POWERCFG_REQUESTS_EMPTY_DE).unwrap();
    assert!(empty.is_empty());

    // German output with active DRIVER, LEGACY KERNEL CALLER, PROCESS (PERFBOOST ignored).
    let active = parse_powercfg_requests(POWERCFG_REQUESTS_ACTIVE_DE).unwrap();
    assert_eq!(active.len(), 3);
    assert_eq!(active[0].section, PowerRequestSection::System);
    assert_eq!(active[0].caller_kind, "DRIVER");
    assert!(active[0].caller.contains("Realtek High Definition Audio"));
    assert_eq!(
        active[0].detail.as_deref(),
        Some("Ein Audiostream wird derzeit verwendet.")
    );
    assert_eq!(active[1].caller_kind, "LEGACY KERNEL CALLER");
    assert_eq!(active[2].section, PowerRequestSection::Execution);
    assert_eq!(active[2].caller_kind, "PROCESS");

    // Unrecognized / error text -> Err (so caller marks Unchecked, never "healthy").
    assert!(parse_powercfg_requests("This command requires administrator privileges.").is_err());
}

#[test]
fn modern_standby_pairing_ignores_normal_long_sleep_and_detects_aborted_sessions() {
    // 3 normal 2-hour sleeps exited by lid -> zero finding.
    let normal_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-12T00:00:00Z", "2026-10-12T02:00:00Z", 1),
        kp_standby_pair_xml("2026-10-13T00:00:00Z", "2026-10-13T03:00:00Z", 1),
        kp_standby_pair_xml("2026-10-14T00:00:00Z", "2026-10-14T02:30:00Z", 0),
    );
    let normal_sessions =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&normal_xml));
    assert_eq!(normal_sessions.len(), 3);
    assert!(modern_standby_wake_loop_finding("power_battery", &normal_sessions, &[]).is_none());

    // 3 aborted 45-second Modern Standby sessions exited by Network (37) -> advice-only finding.
    let aborted_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:45Z", 37),
        kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:10Z", 37),
        kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:00:30Z", 43),
    );
    let aborted_sessions =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&aborted_xml));
    let issue = modern_standby_wake_loop_finding("power_battery", &aborted_sessions, &[])
        .expect("3 aborted Modern Standby sessions must produce finding");
    assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID);
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.description.contains("Network / Wake-on-LAN (37)"));
    assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
}

#[test]
fn power_troubleshooter_wake_loop_names_wake_source_and_timer_owner() {
    let xml = format!(
        "{}{}{}",
        power_troubleshooter_xml(
            "2026-10-14T01:00:00Z",
            "2026-10-14T01:00:35Z",
            7,
            "Timer",
            Some(r"NT TASK\Microsoft\Windows\UpdateOrchestrator\Universal Orchestrator Start")
        ),
        power_troubleshooter_xml(
            "2026-10-14T01:10:00Z",
            "2026-10-14T01:10:40Z",
            7,
            "Timer",
            Some(r"NT TASK\Microsoft\Windows\UpdateOrchestrator\Universal Orchestrator Start")
        ),
        power_troubleshooter_xml(
            "2026-10-14T01:20:00Z",
            "2026-10-14T01:20:50Z",
            5,
            "USB Root Hub (USB 3.0)",
            None
        ),
    );
    let wakes = parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(&xml));
    let issue = modern_standby_wake_loop_finding("power_battery", &[], &wakes)
        .expect("3 short non-user wakes must produce finding");
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert!(issue.technical_details.contains("UpdateOrchestrator"));
    assert!(issue.technical_details.contains("USB Root Hub (USB 3.0)"));
    assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
}

#[test]
fn battery_wear_thresholds_and_desktop_skip_logic() {
    // 1. Real captured battery-less desktop fixture -> NoBattery (zero findings, zero Unchecked)
    let real_desktop_json = decode_output(REAL_DESKTOP_NO_BATTERY_BIN);
    let desktop = parse_battery_query_json(&real_desktop_json).unwrap();
    assert_eq!(
        evaluate_battery_health("power_battery", &desktop),
        BatteryHealthVerdict::NoBattery
    );

    // 2. Constructed laptop battery samples below (live capture requires a laptop with ACPI battery).
    // Healthy laptop battery (15% wear) -> Healthy
    let healthy_json = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":{"instance":"ACPI\\PNP0C0A\\0_0","designed_mwh":60000,"full_charged_mwh":51000},"win32_batteries":{"device_id":"BAT0","name":"Primary","status":"OK","battery_status":2}}"#;
    let healthy = parse_battery_query_json(healthy_json).unwrap();
    assert_eq!(
        evaluate_battery_health("power_battery", &healthy),
        BatteryHealthVerdict::Healthy
    );

    // 3. 44% wear -> Warning, advice-only, BY_HAND steps, designed vs full-charged mWh
    let warn_json = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"ACPI\\PNP0C0A\\0_0","designed_mwh":50000,"full_charged_mwh":28000}],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"OK","battery_status":1}]}"#;
    let warn = parse_battery_query_json(warn_json).unwrap();
    match evaluate_battery_health("power_battery", &warn) {
        BatteryHealthVerdict::Finding(issue) => {
            assert_eq!(issue.id, BATTERY_WEAR_ID);
            assert_eq!(issue.severity, Severity::Warning);
            assert!(issue.advice_only);
            assert!(!issue.is_selected);
            assert!(issue.description.contains("28000 mWh"));
            assert!(issue.description.contains("50000 mWh"));
            assert!(issue.description.contains("44.0%"));
            assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
        }
        other => panic!("expected Warning finding, got {other:?}"),
    }

    // 4. 55% wear -> Critical
    let crit_json = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"ACPI\\PNP0C0A\\0_0","designed_mwh":60000,"full_charged_mwh":27000}],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"OK","battery_status":1}]}"#;
    let crit = parse_battery_query_json(crit_json).unwrap();
    match evaluate_battery_health("power_battery", &crit) {
        BatteryHealthVerdict::Finding(issue) => {
            assert_eq!(issue.severity, Severity::Critical);
            assert!(issue.advice_only);
            assert!(!issue.is_selected);
        }
        other => panic!("expected Critical finding, got {other:?}"),
    }

    // 5. Degraded WMI status with no capacity data -> Critical
    let degraded_json = r#"{"ok":true,"has_battery":true,"wmi_ok":false,"wmi_batteries":[],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"Degraded","battery_status":1}]}"#;
    let degraded = parse_battery_query_json(degraded_json).unwrap();
    match evaluate_battery_health("power_battery", &degraded) {
        BatteryHealthVerdict::Finding(issue) => {
            assert_eq!(issue.severity, Severity::Critical);
            assert!(issue.title.contains("Degraded"));
        }
        other => panic!("expected Critical finding for Degraded WMI status, got {other:?}"),
    }

    // 5b. Degraded WMI status with low wear (12% < 40%) -> Critical with degraded title (NOT "wear is high")
    let degraded_low_wear_json = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"ACPI\\PNP0C0A\\0_0","designed_mwh":50000,"full_charged_mwh":44000}],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"Degraded","battery_status":1}]}"#;
    let degraded_low = parse_battery_query_json(degraded_low_wear_json).unwrap();
    match evaluate_battery_health("power_battery", &degraded_low) {
        BatteryHealthVerdict::Finding(issue) => {
            assert_eq!(issue.severity, Severity::Critical);
            assert!(issue.advice_only);
            assert!(!issue.is_selected);
            assert!(
                issue
                    .title
                    .contains("degraded WMI health status (Degraded, 12% wear)"),
                "low-wear degraded battery must use degraded title: {}",
                issue.title
            );
            assert!(
                !issue.title.contains("wear is high"),
                "must not claim wear is high at 12%: {}",
                issue.title
            );
            assert!(issue.description.contains("44000 mWh"));
            assert!(issue.description.contains("50000 mWh"));
            assert!(issue.description.contains("12.0%"));
        }
        other => panic!("expected Critical finding for low-wear Degraded status, got {other:?}"),
    }

    // 6. Battery present (Win32_Battery OK) but root\WMI failed -> Unchecked
    let wmi_fail_json = r#"{"ok":true,"has_battery":true,"wmi_ok":false,"wmi_batteries":[],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"OK","battery_status":2}]}"#;
    let wmi_fail = parse_battery_query_json(wmi_fail_json).unwrap();
    assert!(matches!(
        evaluate_battery_health("power_battery", &wmi_fail),
        BatteryHealthVerdict::Unchecked(_)
    ));
}

#[tokio::test]
async fn scan_skips_cleanly_on_healthy_desktop_with_no_battery() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response("Power-Troubleshooter", CmdOutput::ok(""));
    mock.add_response("Kernel-Power", CmdOutput::ok(""));
    mock.add_response(
        "powercfg.exe /requests",
        CmdOutput::ok(POWERCFG_REQUESTS_EMPTY_DE),
    );
    mock.add_response(
        "Win32_Battery",
        CmdOutput::ok(decode_output(REAL_DESKTOP_NO_BATTERY_BIN)),
    );

    let module = PowerBatteryModule::with_runner(ModuleConfig::default(), mock);
    let issues = module.scan(None).await.unwrap();
    assert!(
        issues.is_empty(),
        "desktop with no battery must have zero findings"
    );
    assert!(
        module.not_checked().is_empty(),
        "desktop with no battery must have zero Unchecked notes"
    );
}

#[tokio::test]
async fn scan_records_unchecked_on_refused_queries_never_healthy() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "Power-Troubleshooter",
        CmdOutput::failed(5, "Access denied"),
    );
    mock.add_response("Kernel-Power", CmdOutput::failed(5, "Access denied"));
    mock.add_response(
        "powercfg.exe /requests",
        CmdOutput::failed(1, "Elevation required"),
    );
    mock.add_response(
        "Win32_Battery",
        CmdOutput::ok(r#"{"ok":false,"has_battery":false,"wmi_ok":false,"error":"WMI offline","wmi_batteries":[],"win32_batteries":[]}"#),
    );

    let module = PowerBatteryModule::with_runner(ModuleConfig::default(), mock);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty());
    assert_eq!(
        module.not_checked().len(),
        4,
        "all four refused queries must be recorded in Unchecked: {:?}",
        module.not_checked()
    );
}

#[tokio::test]
async fn scan_reports_all_three_findings_as_advice_only_with_by_hand_steps() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response("Power-Troubleshooter", CmdOutput::ok(""));
    mock.add_response(
        "Kernel-Power",
        CmdOutput::ok(format!(
            "{}{}{}",
            kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:30Z", 37),
            kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:00:25Z", 37),
            kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:00:40Z", 37),
        )),
    );
    mock.add_response(
        "powercfg.exe /requests",
        CmdOutput::ok(POWERCFG_REQUESTS_ACTIVE_DE),
    );
    mock.add_response(
        "Win32_Battery",
        CmdOutput::ok(r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"ACPI\\PNP0C0A\\0_0","designed_mwh":50000,"full_charged_mwh":24000}],"win32_batteries":[{"device_id":"BAT0","name":"Primary","status":"OK","battery_status":1}]}"#),
    );

    let module = PowerBatteryModule::with_runner(ModuleConfig::default(), mock);
    let issues = module.scan(None).await.unwrap();
    assert!(module.not_checked().is_empty());
    assert_eq!(issues.len(), 3);
    for issue in &issues {
        assert!(issue.advice_only, "{} must be advice_only", issue.id);
        assert!(!issue.is_selected, "{} must start unticked", issue.id);
        assert!(!issue.requires_reboot);
        assert!(
            !issue.fix_steps.is_empty() && issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)),
            "{} must have BY_HAND steps",
            issue.id
        );
    }

    // Calling fix() on advice-only findings returns a clear error.
    let err = module.fix(BATTERY_WEAR_ID, None).await.unwrap_err();
    assert!(err.contains("advice-only"), "{err}");
}
