use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::event_xml::parse_events;

const NO_BAT_BIN: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_battery_none.bin");
const REQ_EMPTY: &str = "DISPLAY:\r\nKeine.\r\nSYSTEM:\r\nKeine.\r\nAWAYMODE:\r\nKeine.\r\nEXECUTION:\r\nKeine.\r\nPERFBOOST:\r\nKeine.\r\nACTIVELOCKSCREEN:\r\nKeine.\r\n";
const REQ_ACTIVE: &str = "DISPLAY:\r\nKeine.\r\nSYSTEM:\r\n[DRIVER] Realtek\r\nAudio\r\n[LEGACY KERNEL CALLER] \\FileSystem\\srvnet\r\nAWAYMODE:\r\nKeine.\r\nEXECUTION:\r\n[PROCESS] backup.exe\r\nPERFBOOST:\r\n[PROCESS] game.exe\r\nACTIVELOCKSCREEN:\r\nKeine.\r\n";

fn kp(t1: &str, t2: &str, r: u32) -> String {
    let e = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power'/>";
    format!(
        "{e}<EventID>506</EventID><Level>4</Level><TimeCreated SystemTime='{t1}'/></System><EventData><Data Name='Reason'>15</Data></EventData></Event>{e}<EventID>507</EventID><Level>4</Level><TimeCreated SystemTime='{t2}'/></System><EventData><Data Name='Reason'>{r}</Data></EventData></Event>"
    )
}
fn pt(s: &str, w: &str, k: u32, txt: &str, own: Option<&str>) -> String {
    let o = own
        .map(|x| format!("<Data Name='WakeTimerOwner'>{x}</Data>"))
        .unwrap_or_default();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Power-Troubleshooter'/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime='{w}'/></System><EventData><Data Name='SleepTime'>{s}</Data><Data Name='WakeTime'>{w}</Data><Data Name='WakeSourceType'>{k}</Data><Data Name='WakeSourceText'>{txt}</Data>{o}</EventData></Event>"
    )
}
fn triple_kp(r: u32) -> String {
    let a = kp("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", r);
    let b = kp("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", r);
    let c = kp("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", r);
    format!("{a}{b}{c}")
}

#[test]
fn powercfg_requests_localization_and_unknown_headers() {
    assert!(parse_powercfg_requests(REQ_EMPTY).unwrap().is_empty());
    let active = parse_powercfg_requests(REQ_ACTIVE).unwrap();
    assert_eq!(active.len(), 3);
    assert_eq!(active[0].section, PowerRequestSection::System);
    assert_eq!(active[2].section, PowerRequestSection::Execution);
    assert!(parse_powercfg_requests("Access denied").is_err());

    let de = REQ_EMPTY.replace("EXECUTION:\r\nKeine.", "AUSFÜHRUNG:\r\n[SERVICE] UsoSvc");
    let e = parse_powercfg_requests(&de).unwrap();
    assert_eq!(e[0].section, PowerRequestSection::Execution);
    let f = sleep_requests_finding("power_battery", &e).unwrap();
    assert_eq!(f.severity, Severity::Info);

    let fr = REQ_EMPTY.replace("EXECUTION:\r\nKeine.", "EXÉCUTION:\r\n[SERVICE] UsoSvc");
    assert!(parse_powercfg_requests(&fr).unwrap().is_empty());
}

#[test]
fn standby_exit_reasons_and_wake_sources() {
    let long = format!(
        "{}{}{}",
        kp("2026-10-12T00:00:00Z", "2026-10-12T02:00:00Z", 15),
        kp("2026-10-13T00:00:00Z", "2026-10-13T03:00:00Z", 15),
        kp("2026-10-14T00:00:00Z", "2026-10-14T02:30:00Z", 1)
    );
    let ns = pair_modern_standby_sessions(&parse_events(&long));
    assert!(modern_standby_wake_loop_finding("power_battery", &ns, &[]).is_none());

    for r in [1, 4, 14, 15, 31, 32, 33, 34, 36, 37, 44, 54] {
        let s = pair_modern_standby_sessions(&parse_events(&triple_kp(r)));
        assert!(is_user_standby_exit_reason(r));
        assert!(modern_standby_wake_loop_finding("power_battery", &s, &[]).is_none());
    }
    for r in [0, 2, 16, 17, 18, 19, 20, 27] {
        let s = pair_modern_standby_sessions(&parse_events(&triple_kp(r)));
        assert_eq!(summarize_wake_loops(&s, &[]).unwrap().network_wake, r == 2);
    }

    let rapid = format!(
        "{}{}{}",
        kp("2026-10-14T01:00:00Z", "2026-10-14T01:00:20Z", 37),
        kp("2026-10-14T01:05:00Z", "2026-10-14T01:05:20Z", 37),
        kp("2026-10-14T01:10:00Z", "2026-10-14T01:10:20Z", 37)
    );
    let bs = pair_modern_standby_sessions(&parse_events(&rapid));
    assert!(!summarize_wake_loops(&bs, &[]).unwrap().network_wake);

    let sb = format!(
        "{}{}{}",
        pt("2026-10-14T01:00:00Z", "2026-10-14T01:01:30Z", 2, "", None),
        pt("2026-10-14T02:00:00Z", "2026-10-14T02:01:30Z", 2, "", None),
        pt("2026-10-14T03:00:00Z", "2026-10-14T03:01:30Z", 2, "", None)
    );
    let sbw = parse_power_troubleshooter_events(&parse_events(&sb));
    assert!(modern_standby_wake_loop_finding("power_battery", &[], &sbw).is_none());

    let own = Some(r"NT TASK\UpdateOrchestrator");
    let tw_xml = format!(
        "{}{}{}",
        pt(
            "2026-10-14T01:00:00Z",
            "2026-10-14T01:00:35Z",
            7,
            "Timer",
            own
        ),
        pt(
            "2026-10-14T01:10:00Z",
            "2026-10-14T01:10:40Z",
            7,
            "Timer",
            own
        ),
        pt(
            "2026-10-14T01:20:00Z",
            "2026-10-14T01:20:50Z",
            5,
            "USB",
            None
        )
    );
    let tw = parse_power_troubleshooter_events(&parse_events(&tw_xml));
    let lid = format!(
        "{}{}{}",
        kp("2026-10-10T08:00:00Z", "2026-10-10T08:00:45Z", 15),
        kp("2026-10-11T08:00:00Z", "2026-10-11T08:00:45Z", 15),
        kp("2026-10-12T08:00:00Z", "2026-10-12T08:00:45Z", 15)
    );
    let sl = pair_modern_standby_sessions(&parse_events(&lid));
    let sum = summarize_wake_loops(&sl, &tw).unwrap();
    assert_eq!((sum.incident_count, sum.standby_sessions.len()), (3, 0));
    let i = modern_standby_wake_loop_finding("power_battery", &sl, &tw).unwrap();
    assert!(i.advice_only && i.technical_details.contains("UpdateOrchestrator"));
}

#[test]
fn battery_fixture_and_thresholds() {
    let real = parse_battery_query_json(&decode_output(NO_BAT_BIN)).unwrap();
    assert_eq!(
        evaluate_battery_health("power_battery", &real),
        BatteryHealthVerdict::NoBattery
    );
    let ok = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":{"instance":"A","designed_mwh":60000,"full_charged_mwh":51000},"win32_batteries":{"device_id":"B","name":"P","status":"OK","battery_status":2}}"#;
    let w = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"A","designed_mwh":50000,"full_charged_mwh":28000}],"win32_batteries":[{"device_id":"B","name":"P","status":"OK","battery_status":1}]}"#;
    let c = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"A","designed_mwh":60000,"full_charged_mwh":27000}],"win32_batteries":[{"device_id":"B","name":"P","status":"OK","battery_status":1}]}"#;
    let d = r#"{"ok":true,"has_battery":true,"wmi_ok":false,"wmi_batteries":[],"win32_batteries":[{"device_id":"B","name":"P","status":"Degraded","battery_status":1}]}"#;
    let dl = r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"A","designed_mwh":50000,"full_charged_mwh":44000}],"win32_batteries":[{"device_id":"B","name":"P","status":"Degraded","battery_status":1}]}"#;
    for (j, want) in [
        (ok, None),
        (w, Some(Severity::Warning)),
        (c, Some(Severity::Critical)),
        (d, Some(Severity::Critical)),
        (dl, Some(Severity::Critical)),
    ] {
        let v = evaluate_battery_health("power_battery", &parse_battery_query_json(j).unwrap());
        match (v, want) {
            (BatteryHealthVerdict::Healthy, None) => {}
            (BatteryHealthVerdict::Finding(i), Some(s)) => assert_eq!(i.severity, s),
            (other, e) => panic!("{other:?} vs {e:?}"),
        }
    }
    let wf = r#"{"ok":true,"has_battery":true,"wmi_ok":false,"wmi_batteries":[],"win32_batteries":[{"device_id":"B","name":"P","status":"OK","battery_status":2}]}"#;
    let q = parse_battery_query_json(wf).unwrap();
    assert!(matches!(
        evaluate_battery_health("power_battery", &q),
        BatteryHealthVerdict::Unchecked(_)
    ));
}

#[tokio::test]
async fn scan_desktop_refused_and_findings() {
    let mk = |pt: CmdOutput, kp: CmdOutput, req: CmdOutput, bat: CmdOutput| {
        let m = MockCommandRunner::new();
        m.add_response("Power-Troubleshooter", pt);
        m.add_response("Kernel-Power", kp);
        m.add_response("powercfg.exe /requests", req);
        m.add_response("Win32_Battery", bat);
        PowerBatteryModule::with_runner(ModuleConfig::default(), Arc::new(m))
    };
    let ok = mk(
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        CmdOutput::ok(REQ_EMPTY),
        CmdOutput::ok(decode_output(NO_BAT_BIN)),
    );
    assert!(ok.scan(None).await.unwrap().is_empty() && ok.not_checked().is_empty());

    let bad_b = CmdOutput::ok(
        r#"{"ok":false,"has_battery":false,"wmi_ok":false,"error":"WMI","wmi_batteries":[],"win32_batteries":[]}"#,
    );
    let bad = mk(
        CmdOutput::failed(5, "x"),
        CmdOutput::failed(5, "x"),
        CmdOutput::failed(1, "x"),
        bad_b,
    );
    assert!(bad.scan(None).await.unwrap().is_empty() && bad.not_checked().len() == 4);

    let full_b = CmdOutput::ok(
        r#"{"ok":true,"has_battery":true,"wmi_ok":true,"wmi_batteries":[{"instance":"A","designed_mwh":50000,"full_charged_mwh":24000}],"win32_batteries":[{"device_id":"B","name":"P","status":"OK","battery_status":1}]}"#,
    );
    let all = mk(
        CmdOutput::ok(""),
        CmdOutput::ok(triple_kp(27)),
        CmdOutput::ok(REQ_ACTIVE),
        full_b,
    );
    let issues = all.scan(None).await.unwrap();
    assert!(issues.len() == 3 && issues.iter().all(|i| i.advice_only && !i.is_selected));
    assert!(all.fix(BATTERY_WEAR_ID, None).await.is_err());
}
