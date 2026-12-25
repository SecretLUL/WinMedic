use super::*;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;

const WHEA_EVENTS: &str = include_str!("../../tests/fixtures/events/whea_constructed.xml");
const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");
const ASPM_DE: &[u8] = include_bytes!("../../tests/fixtures/console/powercfg_query_aspm_de.bin");
const ASPM_ERR: &[u8] =
    include_bytes!("../../tests/fixtures/console/powercfg_setacvalueindex_missing_setting_de.bin");

fn whea_raw(id: u32, lvl: u8, d: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WHEA-Logger' Guid='{{c26c4f3c-3f66-4e99-8f8a-39405cfed220}}'/><EventID>{id}</EventID><Level>{lvl}</Level><TimeCreated SystemTime='2026-08-20T10:15:30.0000000Z'/></System><EventData>{d}</EventData></Event>"
    )
}
fn whea_ev(id: u32, lvl: u8, data: &[(&str, &str)]) -> String {
    let x: String = data
        .iter()
        .map(|(k, v)| format!("<Data Name='{k}'>{v}</Data>"))
        .collect();
    whea_raw(id, lvl, &x)
}
fn pcie_ev() -> String {
    whea_ev(
        17,
        3,
        &[
            ("Bus", "0x0"),
            ("Device", "0x1"),
            ("Function", "0x1"),
            ("PrimaryDeviceName", r"PCI\VEN_1022&amp;DEV_1453"),
        ],
    )
}
fn aspm_off() -> String {
    decode_output(ASPM_DE)
        .replace("0x00000001", "0x00000000")
        .replace("0x00000002", "0x00000000")
}
async fn scan_w(out: String) -> Vec<Issue> {
    let m = MockCommandRunner::new();
    m.add_response("wevtutil.exe", CmdOutput::ok(out));
    WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(m))
        .scan(None)
        .await
        .unwrap()
}

#[test]
fn parses_fixture_and_empty_tags() {
    let evs = parse_whea_output(WHEA_EVENTS);
    assert_eq!(
        (evs.len(), evs[0].apic_id, evs[0].mca_bank),
        (4, Some(4), Some(1))
    );
    assert!(!evs[0].raw_snippet.contains("RawData"));
    let e17 = evs.iter().find(|e| e.event_id == 17).unwrap();
    assert_eq!(e17.bus_dev_func.as_deref(), Some("0x0:0x1c:0x5"));
    let e47 = evs.iter().find(|e| e.event_id == 47).unwrap();
    assert_eq!(e47.mci_addr.as_deref(), Some("0x1f7a3c000"));
    assert!(parse_whea_output(SYSTEM_ERRORS).is_empty() && parse_whea_output("").is_empty());

    let dq = "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-WHEA-Logger\"/><EventID>19</EventID><Level>3</Level></System><EventData><Data Name=\"ApicId\">6</Data><Data Name=\"MCABank\">5</Data><Data Name=\"MciAddr\">0x80001000</Data></EventData></Event>";
    let p = parse_whea_output(dq);
    assert_eq!(
        (p[0].apic_id, p[0].mci_addr.as_deref()),
        (Some(6), Some("0x80001000"))
    );

    let t1 = whea_raw(
        17,
        3,
        "<Data Name='Bus'>0x2</Data><Data Name='Device'>0x0</Data><Data Name='Function'>0x0</Data><Data Name='VendorID'>0x10ec</Data><Data Name='DeviceID'>0x8168</Data><Data Name='PrimaryDeviceName'/>",
    );
    let t2 = whea_raw(
        47,
        3,
        "<Data Name='MciAddr'/><Data Name='PhysicalAddress'>0x1f4c8000</Data>",
    );
    let t3 = whea_raw(
        17,
        3,
        "<Data Name='Bus'/><Data Name='Device'>0x1</Data><Data Name='Function'>0x0</Data>",
    );
    for (x, bdf, dev, addr) in [
        (
            t1,
            Some("0x2:0x0:0x0"),
            Some(r"PCI\VEN_10EC&DEV_8168"),
            None,
        ),
        (t2, None, None, Some("0x1f4c8000")),
        (t3, None, None, None),
    ] {
        let r = &parse_whea_output(&x)[0];
        assert_eq!(
            (
                r.bus_dev_func.as_deref(),
                r.primary_device_name.as_deref(),
                r.mci_addr.as_deref()
            ),
            (bdf, dev, addr)
        );
    }
    assert_eq!(powercfg_indices(&decode_output(ASPM_DE)), Some((1, 2)));
    assert_eq!(powercfg_indices(&aspm_off()), Some((0, 0)));
    assert_eq!(powercfg_indices(""), None);
}

#[tokio::test]
async fn scan_classifies_events() {
    assert_eq!(scan_w(WHEA_EVENTS.into()).await.len(), 3);
    assert!(scan_w(String::new()).await.is_empty());
    assert!(scan_w("Falscher Parameter.".into()).await.is_empty());

    let p = &[("Bus", "0x0"), ("Device", "0x1c"), ("Function", "0x5")];
    let cases = [
        (
            whea_ev(19, 3, &[("ApicId", "8"), ("MCABank", "3")]),
            "whea_cpu_cache_error",
            Severity::Warning,
            false,
        ),
        (
            whea_ev(18, 2, &[("ApicId", "0"), ("MCABank", "22")]),
            "whea_cpu_cache_error",
            Severity::Critical,
            false,
        ),
        (
            whea_ev(20, 2, &[("ApicId", "2"), ("MCABank", "4")]),
            "whea_cpu_cache_error",
            Severity::Critical,
            false,
        ),
        (
            whea_ev(47, 3, &[("PhysicalAddress", "0x1f4c8000")]),
            "whea_memory_error",
            Severity::Critical,
            false,
        ),
        (
            whea_ev(46, 2, &[("PhysicalAddress", "0x2a000000")]),
            "whea_memory_error",
            Severity::Critical,
            false,
        ),
        (
            whea_ev(16, 2, p),
            "whea_storage_platform_error",
            Severity::Critical,
            true,
        ),
        (
            whea_ev(40, 2, p),
            "whea_storage_platform_error",
            Severity::Critical,
            true,
        ),
        (
            whea_ev(1, 2, &[("Length", "928"), ("RawData", "43504552")]),
            "whea_storage_platform_error",
            Severity::Critical,
            true,
        ),
        (
            whea_ev(48, 2, &[("ErrorSource", "3")]),
            "whea_storage_platform_error",
            Severity::Critical,
            true,
        ),
    ];
    for (xml, id, sev, adv) in cases {
        let i = scan_w(xml).await;
        assert_eq!(
            (i.len(), i[0].id.as_str(), i[0].severity, i[0].advice_only),
            (1, id, sev, adv)
        );
    }
    let both = format!("{}{}", whea_ev(16, 2, p), pcie_ev());
    assert_eq!(scan_w(both).await.len(), 2);
}

#[tokio::test]
async fn pcie_aspm_scan_and_fix_readback() {
    let on = decode_output(ASPM_DE);
    for (q, adv) in [(on.clone(), false), (aspm_off(), true)] {
        let m = MockCommandRunner::new();
        m.add_response("wevtutil.exe", CmdOutput::ok(pcie_ev()));
        m.add_response("/query", CmdOutput::ok(q));
        let mod_ = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(m.clone()));
        let i = mod_.scan(None).await.unwrap().pop().unwrap();
        assert_eq!((i.advice_only, i.is_selected), (adv, false));
        if adv {
            assert!(mod_.fix("whea_pcie_bus_error", None).await.is_err());
            assert!(!m.executed().iter().any(|c| c.contains("/set")));
        }
    }
    let err_out = CmdOutput::with_output(1, "", decode_output(ASPM_ERR));
    for (set, after, ok) in [
        (CmdOutput::ok(""), aspm_off(), true),
        (err_out, aspm_off(), false),
        (CmdOutput::ok(""), on.clone(), false),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("/query", CmdOutput::ok(on.clone()));
        m.add_response("powercfg.exe /set", set);
        m.add_response_after("/setactive", "/query", CmdOutput::ok(after));
        let res = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(m.clone()))
            .fix("whea_pcie_bus_error", None)
            .await;
        assert_eq!(res.is_ok(), ok);
    }
}

#[tokio::test]
async fn burst_not_checked_and_memory_diagnostic() {
    let pcie = whea_ev(
        17,
        3,
        &[("Bus", "0x0"), ("Device", "0x1c"), ("Function", "0x5")],
    );
    let m = MockCommandRunner::new();
    m.add_response(
        "EventID=47",
        CmdOutput::ok(whea_ev(47, 3, &[("PhysicalAddress", "0x1f4c8000")])),
    );
    m.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(WHEA_EVENT_LIMIT)));
    let ids: Vec<_> = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(m))
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids, ["whea_pcie_bus_error", "whea_memory_error"]);

    let dm = MockCommandRunner::new();
    dm.add_response("EventID=47", CmdOutput::failed(5, "denied"));
    dm.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(WHEA_EVENT_LIMIT)));
    let md = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(dm));
    assert_eq!(md.scan(None).await.unwrap().len(), 1);
    assert_eq!(md.not_checked(), [OLDER_EVENTS_NOT_CHECKED]);

    let evs = format!(
        "{}{}",
        whea_ev(19, 3, &[("ApicId", "8"), ("MCABank", "3")]),
        whea_ev(47, 3, &[("PhysicalAddress", "0x1f4c8000")])
    );
    for (id, ts, adv) in [
        (1201, "2026-09-20T06:12:03.0000000Z", true),
        (1201, "2026-08-01T06:12:03.0000000Z", false),
        (1202, "2026-09-20T06:12:03.0000000Z", false),
    ] {
        let mm = MockCommandRunner::new();
        mm.add_response(
            "MemoryDiagnostics",
            CmdOutput::ok(memory_test_event(id, ts)),
        );
        mm.add_response("wevtutil.exe", CmdOutput::ok(evs.clone()));
        let out = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mm))
            .scan(None)
            .await
            .unwrap();
        assert_eq!(
            out.iter()
                .find(|i| i.id == "whea_memory_error")
                .unwrap()
                .advice_only,
            adv
        );
    }

    let fm = MockCommandRunner::new();
    fm.add_response("bcdedit.exe", CmdOutput::failed(1, ""));
    let f = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(fm));
    assert!(f.fix("whea_memory_error", None).await.is_err());
    assert!(f.fix("nonexistent_id", None).await.is_err());
}
