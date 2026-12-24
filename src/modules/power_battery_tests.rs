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
fn powercfg_requests_recognizes_german_ausfuehrung_and_resets_on_unknown_headers() {
    // Real German Windows (`de-DE\powercfg.exe.mui`, ID 1449) localizes
    // `EXECUTION:` as `AUSFÜHRUNG:` while keeping the other headers English.
    let german_ausfuehrung = "\r\n\
DISPLAY:\r\n\
Keine.\r\n\
\r\n\
SYSTEM:\r\n\
Keine.\r\n\
\r\n\
AWAYMODE:\r\n\
Keine.\r\n\
\r\n\
AUSFÜHRUNG:\r\n\
[SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (UsoSvc)\r\n\
Update Orchestrator Service\r\n\
[SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (BITS)\r\n\
\r\n\
PERFBOOST:\r\n\
Keine.\r\n\
\r\n\
ACTIVELOCKSCREEN:\r\n\
Keine.\r\n";

    let entries = parse_powercfg_requests(german_ausfuehrung).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].section, PowerRequestSection::Execution);
    assert_eq!(entries[0].caller_kind, "SERVICE");
    assert!(entries[0].caller.contains("UsoSvc"));
    assert_eq!(
        entries[0].detail.as_deref(),
        Some("Update Orchestrator Service")
    );
    assert_eq!(entries[1].section, PowerRequestSection::Execution);
    assert!(entries[1].caller.contains("BITS"));

    // Entries under AUSFÜHRUNG: (Execution) must be Severity::Info, NOT
    // escalated to Severity::Warning by leaking into the preceding AWAYMODE:.
    let issue = sleep_requests_finding("power_battery", &entries)
        .expect("execution blockers still report Info finding");
    assert_eq!(issue.severity, Severity::Info);
    assert!(issue.technical_details.contains("EXECUTION: [SERVICE]"));
    assert!(!issue.technical_details.contains("AWAYMODE:"));

    // Unknown localized header in another language (e.g. French `EXÉCUTION:`)
    // must reset `current_section = None` so entries underneath do NOT leak
    // into `AWAYMODE:` and trigger a false Warning.
    let french_unknown_header = "\r\n\
DISPLAY:\r\n\
Aucun.\r\n\
\r\n\
SYSTEM:\r\n\
Aucun.\r\n\
\r\n\
AWAYMODE:\r\n\
Aucun.\r\n\
\r\n\
EXÉCUTION:\r\n\
[SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (UsoSvc)\r\n\
\r\n\
PERFBOOST:\r\n\
[PROCESS] \\Device\\HarddiskVolume3\\App\\game.exe\r\n\
\r\n\
ACTIVELOCKSCREEN:\r\n\
Aucun.\r\n";

    let fr_entries = parse_powercfg_requests(french_unknown_header).unwrap();
    assert!(
        fr_entries.is_empty(),
        "unknown localized header must fail safe instead of leaking into AWAYMODE: {fr_entries:?}"
    );
    assert!(sleep_requests_finding("power_battery", &fr_entries).is_none());
}

#[test]
fn modern_standby_pairing_ignores_normal_long_sleep_and_detects_aborted_sessions() {
    // 3 normal 2-hour sleeps exited by Lid (15) / Power Button (1) -> zero finding.
    let normal_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-12T00:00:00Z", "2026-10-12T02:00:00Z", 15),
        kp_standby_pair_xml("2026-10-13T00:00:00Z", "2026-10-13T03:00:00Z", 15),
        kp_standby_pair_xml("2026-10-14T00:00:00Z", "2026-10-14T02:30:00Z", 1),
    );
    let normal_sessions =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&normal_xml));
    assert_eq!(normal_sessions.len(), 3);
    assert!(modern_standby_wake_loop_finding("power_battery", &normal_sessions, &[]).is_none());

    // 3 aborted short Modern Standby sessions exited by PDC Signal (27) /
    // Graphics PnP Operation (18) -> advice-only finding.
    let aborted_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:45Z", 27),
        kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:10Z", 27),
        kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:00:30Z", 18),
    );
    let aborted_sessions =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&aborted_xml));
    let issue = modern_standby_wake_loop_finding("power_battery", &aborted_sessions, &[])
        .expect("3 aborted Modern Standby sessions must produce finding");
    assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID);
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(
        issue.description.contains("PDC Signal (27)"),
        "{}",
        issue.description
    );
    assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
}

#[test]
fn etw_exit_reason_and_wake_source_mappings_match_windows_manifest() {
    // All direct user wakes in Pop:MapCsEnterExitReason must be filtered out
    // from non-burst short sleeps (never causing false wake loops).
    let user_reasons = [1, 4, 14, 15, 31, 32, 33, 34, 36, 37, 44, 54];
    for code in user_reasons {
        assert!(
            is_user_standby_exit_reason(code),
            "Pop:MapCsEnterExitReason {code} ({}) must be treated as user wake",
            modern_standby_exit_reason_label(code)
        );
        // 3 short sleeps spaced 1 hour apart (not a rapid burst) with this user reason -> None.
        let xml = format!(
            "{}{}{}",
            kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", code),
            kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", code),
            kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", code),
        );
        let sessions = pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&xml));
        assert!(
            modern_standby_wake_loop_finding("power_battery", &sessions, &[]).is_none(),
            "user exit reason {code} must not trigger false wake loop"
        );
    }

    // Verify 37 is User Present (never Network / Wake-on-LAN).
    assert_eq!(
        modern_standby_exit_reason_label(37),
        "Input User Present (37)"
    );
    assert_eq!(modern_standby_exit_reason_label(4), "User Input (4)");
    assert_eq!(modern_standby_exit_reason_label(14), "Sleep Button (14)");
    assert_eq!(modern_standby_exit_reason_label(15), "Lid (15)");
    assert_eq!(
        modern_standby_exit_reason_label(44),
        "Fingerprint (Windows Biometric Framework) (44)"
    );

    // Non-user reasons must be detected as non-user wake loops.
    for code in [0, 2, 16, 17, 18, 19, 20, 27] {
        assert!(
            !is_user_standby_exit_reason(code),
            "non-user reason {code} ({}) must NOT be classified as user wake",
            modern_standby_exit_reason_label(code)
        );
        let xml = format!(
            "{}{}{}",
            kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", code),
            kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", code),
            kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", code),
        );
        let sessions = pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&xml));
        let issue = modern_standby_wake_loop_finding("power_battery", &sessions, &[])
            .unwrap_or_else(|| panic!("non-user exit reason {code} loop must be detected"));
        if code == 2 {
            assert!(
                issue.fix_steps.iter().any(|s| s.contains("Wake-on-LAN")),
                "Remote Connection (2) should include WoL step"
            );
        } else {
            assert!(
                !issue.fix_steps.iter().any(|s| s.contains("Wake-on-LAN")),
                "non-network reason {code} must not include WoL step"
            );
        }
    }

    // Even in a rapid burst (<60s) of reason 37 (User Present), WoL step must NOT appear.
    let rapid_37 = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:05:00Z", "2026-10-14T01:05:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:10:00Z", "2026-10-14T01:10:20Z", 37),
    );
    let burst_sessions =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&rapid_37));
    let burst_issue = modern_standby_wake_loop_finding("power_battery", &burst_sessions, &[])
        .expect("rapid burst still fires");
    assert!(burst_issue.description.contains("Input User Present (37)"));
    assert!(
        !burst_issue
            .fix_steps
            .iter()
            .any(|s| s.contains("Wake-on-LAN"))
    );

    // Power-Troubleshooter Event 1 (`pots:mapWakeSource`) labels & Sleep Button handling.
    let make_wake = |source_type: u32| WakeRecord {
        sleep_time: None,
        wake_time: None,
        duration_secs: Some(90),
        wake_source_type: Some(source_type),
        wake_source_text: String::new(),
        wake_timer_owner: None,
    };
    assert_eq!(make_wake(1).source_label(), "Power Button (type 1)");
    assert_eq!(make_wake(2).source_label(), "Sleep Button (type 2)");
    assert_eq!(make_wake(3).source_label(), "S4 Doze to Hibernate (type 3)");
    assert_eq!(
        make_wake(4).source_label(),
        "Predicted Presence User Return (type 4)"
    );
    assert!(!make_wake(4).source_label().contains("Lid"));
    assert_eq!(make_wake(5).source_label(), "Device wake (type 5)");
    assert_eq!(make_wake(6).source_label(), "Wake Timer (type 6)");
    assert_eq!(
        make_wake(7).source_label(),
        "Wake Timer (Legacy Driver) (type 7)"
    );
    assert_eq!(
        make_wake(8).source_label(),
        "Unknown, possibly timer (type 8)"
    );

    // 3 non-burst short sleeps woken by Sleep Button (type 2) -> user wake, no false finding.
    let sleep_btn_xml = format!(
        "{}{}{}",
        power_troubleshooter_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", 2, "", None),
        power_troubleshooter_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", 2, "", None),
        power_troubleshooter_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", 2, "", None),
    );
    let sleep_btn_wakes =
        parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(&sleep_btn_xml));
    assert!(modern_standby_wake_loop_finding("power_battery", &[], &sleep_btn_wakes).is_none());

    // 3 short sleeps woken by Timer (type 6, no text/owner) -> detected with mapped label.
    let timer6_xml = format!(
        "{}{}{}",
        power_troubleshooter_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", 6, "", None),
    );
    let timer6_wakes =
        parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(&timer6_xml));
    let timer_issue = modern_standby_wake_loop_finding("power_battery", &[], &timer6_wakes)
        .expect("type 6 wake timer loop must be detected");
    assert!(
        timer_issue.description.contains("Wake Timer (type 6)"),
        "{}",
        timer_issue.description
    );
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
            kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:30Z", 27),
            kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:00:25Z", 27),
            kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:00:40Z", 27),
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

#[test]
fn spaced_normal_short_user_sleeps_do_not_corrupt_wake_loop_summary() {
    // Case A: 3 Wake Timer (type 6) wakes with 90s sleep + 4 normal Lid (15)
    // Modern Standby sessions with 45s sleep spaced 1 day apart.
    let wakes_xml = format!(
        "{}{}{}",
        power_troubleshooter_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", 6, "", None),
    );
    let spaced_lid_xml = format!(
        "{}{}{}{}",
        kp_standby_pair_xml("2026-10-10T08:00:00Z", "2026-10-10T08:00:45Z", 15),
        kp_standby_pair_xml("2026-10-11T08:00:00Z", "2026-10-11T08:00:45Z", 15),
        kp_standby_pair_xml("2026-10-12T08:00:00Z", "2026-10-12T08:00:45Z", 15),
        kp_standby_pair_xml("2026-10-13T08:00:00Z", "2026-10-13T08:00:45Z", 15),
    );
    let wakes =
        parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(&wakes_xml));
    let spaced_lid =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&spaced_lid_xml));
    let issue_a = modern_standby_wake_loop_finding("power_battery", &spaced_lid, &wakes)
        .expect("wake timer loop must still fire");
    assert!(issue_a.title.contains("(3 "), "{}", issue_a.title);
    assert!(
        issue_a.description.contains("Wake Timer (type 6)"),
        "{}",
        issue_a.description
    );
    assert!(
        !issue_a.description.contains("Lid (15)"),
        "{}",
        issue_a.description
    );
    assert!(
        !issue_a.technical_details.contains("Lid (15)"),
        "{}",
        issue_a.technical_details
    );
    assert!(
        !issue_a
            .technical_details
            .contains("Aborted/short Modern Standby sessions"),
        "{}",
        issue_a.technical_details
    );

    // Case B: 3 aborted PDC Signal (27) sessions with 90s sleep + 4 spaced normal
    // Power Button (type 1) wakes with 45s sleep.
    let standby_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", 27),
        kp_standby_pair_xml("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", 27),
        kp_standby_pair_xml("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", 27),
    );
    let spaced_btn_xml = format!(
        "{}{}{}{}",
        power_troubleshooter_xml("2026-10-10T08:00:00Z", "2026-10-10T08:00:45Z", 1, "", None),
        power_troubleshooter_xml("2026-10-11T08:00:00Z", "2026-10-11T08:00:45Z", 1, "", None),
        power_troubleshooter_xml("2026-10-12T08:00:00Z", "2026-10-12T08:00:45Z", 1, "", None),
        power_troubleshooter_xml("2026-10-13T08:00:00Z", "2026-10-13T08:00:45Z", 1, "", None),
    );
    let standby =
        pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&standby_xml));
    let spaced_btn =
        parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(&spaced_btn_xml));
    let issue_b = modern_standby_wake_loop_finding("power_battery", &standby, &spaced_btn)
        .expect("standby loop must still fire");
    assert!(issue_b.title.contains("(3 "), "{}", issue_b.title);
    assert!(
        issue_b.description.contains("PDC Signal (27)"),
        "{}",
        issue_b.description
    );
    assert!(
        !issue_b.description.contains("Power Button"),
        "{}",
        issue_b.description
    );
    assert!(
        !issue_b.technical_details.contains("Power Button"),
        "{}",
        issue_b.technical_details
    );
    assert!(
        !issue_b
            .technical_details
            .contains("Short sleep/wake resumes"),
        "{}",
        issue_b.technical_details
    );

    // Case C: 1 rapid burst of 3 Input User Present (37) sessions within 10 minutes
    // + 4 spaced normal Lid (15) sessions (45s sleep, 1 day apart).
    let burst_plus_spaced_xml = format!(
        "{spaced_lid_xml}{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:05:00Z", "2026-10-14T01:05:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:10:00Z", "2026-10-14T01:10:20Z", 37),
    );
    let burst_plus_spaced = pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(
        &burst_plus_spaced_xml,
    ));
    let issue_c = modern_standby_wake_loop_finding("power_battery", &burst_plus_spaced, &[])
        .expect("rapid burst must fire");
    assert!(issue_c.title.contains("(3 "), "{}", issue_c.title);
    assert!(
        issue_c.description.contains("Input User Present (37)"),
        "{}",
        issue_c.description
    );
    assert!(
        !issue_c.description.contains("Lid (15)"),
        "{}",
        issue_c.description
    );
    assert!(
        !issue_c.technical_details.contains("Lid (15)"),
        "{}",
        issue_c.technical_details
    );
}

#[test]
fn rapid_burst_merged_with_spaced_sessions_preserves_counts_and_dominant_cause() {
    struct Case {
        name: &'static str,
        standby_xml: String,
        wakes_xml: String,
        expected_incident_count: usize,
        expected_standby_len: usize,
        expected_wake_len: usize,
        expected_primary_cause: &'static str,
        expected_network_wake: bool,
        expected_exit_reasons: Vec<(&'static str, usize)>,
        expected_wake_sources: Vec<(&'static str, usize)>,
    }

    let spaced_pdc_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-12T01:00:00Z", "2026-10-12T01:01:30Z", 27),
        kp_standby_pair_xml("2026-10-12T03:00:00Z", "2026-10-12T03:01:30Z", 27),
        kp_standby_pair_xml("2026-10-12T05:00:00Z", "2026-10-12T05:01:30Z", 27),
    );
    let rapid_user_present_5 = format!(
        "{}{}{}{}{}",
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:02:00Z", "2026-10-14T01:02:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:04:00Z", "2026-10-14T01:04:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:06:00Z", "2026-10-14T01:06:20Z", 37),
        kp_standby_pair_xml("2026-10-14T01:08:00Z", "2026-10-14T01:08:20Z", 37),
    );
    // 2 spaced PDC Signal (90s) + 1 rapid PDC Signal (20s) overlapping a 5-event rapid burst with 4 Lid (20s).
    let overlapping_standby_xml = format!(
        "{}{}{}{}{}{}{}",
        kp_standby_pair_xml("2026-10-12T01:00:00Z", "2026-10-12T01:01:30Z", 27),
        kp_standby_pair_xml("2026-10-12T03:00:00Z", "2026-10-12T03:01:30Z", 27),
        kp_standby_pair_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 27),
        kp_standby_pair_xml("2026-10-14T01:02:00Z", "2026-10-14T01:02:20Z", 15),
        kp_standby_pair_xml("2026-10-14T01:04:00Z", "2026-10-14T01:04:20Z", 15),
        kp_standby_pair_xml("2026-10-14T01:06:00Z", "2026-10-14T01:06:20Z", 15),
        kp_standby_pair_xml("2026-10-14T01:08:00Z", "2026-10-14T01:08:20Z", 15),
    );
    let spaced_remote_xml = format!(
        "{}{}{}",
        kp_standby_pair_xml("2026-10-12T01:00:00Z", "2026-10-12T01:01:30Z", 2),
        kp_standby_pair_xml("2026-10-12T03:00:00Z", "2026-10-12T03:01:30Z", 2),
        kp_standby_pair_xml("2026-10-12T05:00:00Z", "2026-10-12T05:01:30Z", 2),
    );
    let spaced_timer_plus_rapid_btn_xml = format!(
        "{}{}{}{}{}{}{}{}",
        power_troubleshooter_xml("2026-10-12T01:00:00Z", "2026-10-12T01:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-12T03:00:00Z", "2026-10-12T03:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-12T05:00:00Z", "2026-10-12T05:01:30Z", 6, "", None),
        power_troubleshooter_xml("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 1, "", None),
        power_troubleshooter_xml("2026-10-14T01:02:00Z", "2026-10-14T01:02:20Z", 1, "", None),
        power_troubleshooter_xml("2026-10-14T01:04:00Z", "2026-10-14T01:04:20Z", 1, "", None),
        power_troubleshooter_xml("2026-10-14T01:06:00Z", "2026-10-14T01:06:20Z", 1, "", None),
        power_troubleshooter_xml("2026-10-14T01:08:00Z", "2026-10-14T01:08:20Z", 1, "", None),
    );

    let cases = [
        Case {
            name: "standby spaced non-user sessions plus larger rapid burst",
            standby_xml: format!("{spaced_pdc_xml}{rapid_user_present_5}"),
            wakes_xml: String::new(),
            expected_incident_count: 8,
            expected_standby_len: 8,
            expected_wake_len: 0,
            expected_primary_cause: "Input User Present (37)",
            expected_network_wake: false,
            expected_exit_reasons: vec![("Input User Present (37)", 5), ("PDC Signal (27)", 3)],
            expected_wake_sources: vec![],
        },
        Case {
            name: "standby overlapping non-user session inside rapid burst deduplicated",
            standby_xml: overlapping_standby_xml,
            wakes_xml: String::new(),
            expected_incident_count: 7,
            expected_standby_len: 7,
            expected_wake_len: 0,
            expected_primary_cause: "Lid (15)",
            expected_network_wake: false,
            expected_exit_reasons: vec![("Lid (15)", 4), ("PDC Signal (27)", 3)],
            expected_wake_sources: vec![],
        },
        Case {
            name: "standby spaced remote connection superseded by larger non-network rapid burst",
            standby_xml: format!("{spaced_remote_xml}{rapid_user_present_5}"),
            wakes_xml: String::new(),
            expected_incident_count: 8,
            expected_standby_len: 8,
            expected_wake_len: 0,
            expected_primary_cause: "Input User Present (37)",
            expected_network_wake: false,
            expected_exit_reasons: vec![
                ("Input User Present (37)", 5),
                ("Remote Connection (2)", 3),
            ],
            expected_wake_sources: vec![],
        },
        Case {
            name: "power-troubleshooter spaced short wakes plus larger rapid button burst",
            standby_xml: String::new(),
            wakes_xml: spaced_timer_plus_rapid_btn_xml,
            expected_incident_count: 8,
            expected_standby_len: 0,
            expected_wake_len: 8,
            expected_primary_cause: "Power Button (type 1)",
            expected_network_wake: false,
            expected_exit_reasons: vec![],
            expected_wake_sources: vec![("Power Button (type 1)", 5), ("Wake Timer (type 6)", 3)],
        },
    ];

    for case in cases {
        let sessions =
            pair_modern_standby_sessions(&crate::utils::event_xml::parse_events(&case.standby_xml));
        let wakes = parse_power_troubleshooter_events(&crate::utils::event_xml::parse_events(
            &case.wakes_xml,
        ));

        let summary = summarize_wake_loops(&sessions, &wakes)
            .unwrap_or_else(|| panic!("{}: expected WakeLoopSummary", case.name));
        assert_eq!(
            summary.incident_count, case.expected_incident_count,
            "{}",
            case.name
        );
        assert_eq!(
            summary.standby_sessions.len(),
            case.expected_standby_len,
            "{}",
            case.name
        );
        assert_eq!(
            summary.wake_records.len(),
            case.expected_wake_len,
            "{}",
            case.name
        );
        assert_eq!(
            summary.primary_cause, case.expected_primary_cause,
            "{}",
            case.name
        );
        assert_eq!(
            summary.network_wake, case.expected_network_wake,
            "{}",
            case.name
        );
        let expected_exit_map: BTreeMap<String, usize> = case
            .expected_exit_reasons
            .iter()
            .map(|&(k, v)| (k.to_string(), v))
            .collect();
        assert_eq!(
            summary.exit_reason_counts, expected_exit_map,
            "{}",
            case.name
        );
        let expected_wake_map: BTreeMap<String, usize> = case
            .expected_wake_sources
            .iter()
            .map(|&(k, v)| (k.to_string(), v))
            .collect();
        assert_eq!(
            summary.wake_source_counts, expected_wake_map,
            "{}",
            case.name
        );

        let issue = modern_standby_wake_loop_finding("power_battery", &sessions, &wakes)
            .unwrap_or_else(|| panic!("{}: expected Issue", case.name));
        assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID, "{}", case.name);
        assert_eq!(issue.severity, Severity::Warning, "{}", case.name);
        assert!(issue.advice_only && !issue.is_selected, "{}", case.name);
        assert_eq!(
            issue.fix_steps.len(),
            if case.expected_network_wake { 4 } else { 3 },
            "{}",
            case.name
        );
    }
}
