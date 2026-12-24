use super::*;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};

// Built in the exact shape wevtutil prints, with the EventData field names
// WHEA-Logger uses; the machine the other fixtures come from has never
// logged a WHEA event. See tests/fixtures/README.md.
const WHEA_EVENTS: &str = include_str!("../../tests/fixtures/events/whea_constructed.xml");
const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

fn whea_event(id: u32, level: u8, data: &[(&str, &str)]) -> String {
    let data: String = data
        .iter()
        .map(|(name, value)| format!("<Data Name='{name}'>{value}</Data>"))
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WHEA-Logger' Guid='{{c26c4f3c-3f66-4e99-8f8a-39405cfed220}}'/><EventID>{id}</EventID><Level>{level}</Level><TimeCreated SystemTime='2026-08-20T10:15:30.0000000Z'/></System><EventData>{data}</EventData></Event>"
    )
}

async fn scan_with(output: String) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(output));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    module.scan(None).await.expect("scan failed")
}

#[test]
fn test_parse_whea_event_19_cache_hierarchy() {
    let events = parse_whea_output(WHEA_EVENTS);
    assert_eq!(events.len(), 4);
    let e = &events[0];
    assert_eq!(e.event_id, 19);
    assert_eq!(e.level.as_deref(), Some("Warning"));
    assert_eq!(e.error_source.as_deref(), Some("1"));
    assert_eq!(e.apic_id, Some(4));
    assert_eq!(e.mca_bank, Some(1));
    assert_eq!(e.mci_stat.as_deref(), Some("0x9020000f0120100e"));
    assert_eq!(e.mci_addr.as_deref(), Some("0x7fe1c0"));
    assert!(!e.raw_snippet.contains("RawData"));
}

#[test]
fn test_parse_whea_event_17_pcie_root_port() {
    let events = parse_whea_output(WHEA_EVENTS);
    let e = events.iter().find(|e| e.event_id == 17).expect("event 17");
    assert_eq!(e.bus_dev_func.as_deref(), Some("0x0:0x1c:0x5"));
    assert_eq!(
        e.primary_device_name.as_deref(),
        Some(r"PCI\VEN_8086&DEV_A33D&SUBSYS_86941043&REV_F0")
    );
}

#[test]
fn test_pcie_device_falls_back_to_vendor_and_device_ids() {
    let xml = whea_event(
        17,
        3,
        &[
            ("Bus", "0x2"),
            ("Device", "0x0"),
            ("Function", "0x0"),
            ("VendorID", "0x10ec"),
            ("DeviceID", "0x8168"),
        ],
    );
    let events = parse_whea_output(&xml);
    assert_eq!(
        events[0].primary_device_name.as_deref(),
        Some(r"PCI\VEN_10EC&DEV_8168")
    );
}

#[test]
fn test_memory_event_reports_its_physical_address() {
    let events = parse_whea_output(WHEA_EVENTS);
    let e = events.iter().find(|e| e.event_id == 47).expect("event 47");
    assert_eq!(e.mci_addr.as_deref(), Some("0x1f7a3c000"));
}

#[test]
fn test_parse_whea_xml_with_double_quotes_and_line_breaks() {
    let xml_sample = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-WHEA-Logger" />
    <EventID>19</EventID>
    <Level>3</Level>
  </System>
  <EventData>
    <Data Name="ApicId">6</Data>
    <Data Name="MCABank">5</Data>
    <Data Name="MciStat">0xbaa000000002010b</Data>
    <Data Name="MciAddr">0x80001000</Data>
  </EventData>
</Event>"#;

    let events = parse_whea_output(xml_sample);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.event_id, 19);
    assert_eq!(e.apic_id, Some(6));
    assert_eq!(e.mca_bank, Some(5));
    assert_eq!(e.mci_addr.as_deref(), Some("0x80001000"));
}

#[test]
fn test_events_from_other_providers_are_ignored() {
    assert!(parse_whea_output(SYSTEM_ERRORS).is_empty());
    assert!(parse_whea_output("").is_empty());
}

#[tokio::test]
async fn test_scan_detects_cpu_cache_hierarchy_issue() {
    let issues = scan_with(whea_event(
        19,
        3,
        &[
            ("ApicId", "8"),
            ("MCABank", "3"),
            ("MciStat", "0xbaa000000002010b"),
            ("MciAddr", "0x107e54280"),
        ],
    ))
    .await;

    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, "whea_cpu_cache_error");
    assert_eq!(issue.category, "Hardware & Stability");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.title.contains("APIC ID 8"));
    assert!(issue.technical_details.contains("MCABank 3"));
    assert!(issue.technical_details.contains("0x107e54280"));
}

#[tokio::test]
async fn test_scan_detects_pcie_root_port_issue_as_advice_when_aspm_unavailable() {
    let issues = scan_with(pcie_event()).await;

    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, "whea_pcie_bus_error");
    assert_eq!(issue.category, "Hardware & Stability");
    assert!(issue.title.contains("0x0:0x1:0x1"));
    // When powercfg cannot expose/read ASPM (e.g. Modern Standby laptops),
    // the finding stays advice so repair does not deterministically fail.
    assert!(issue.advice_only && !issue.will_repair());
    assert!(!issue.fix_steps.iter().any(|s| s.contains("ASPM")));
}

fn pcie_event() -> String {
    whea_event(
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

/// The module over a PCIe event and what `powercfg /query` prints for ASPM.
fn pcie_module(aspm: String) -> (WheaLoggerModule, MockCommandRunner) {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(pcie_event()));
    mock.add_response("/query", CmdOutput::ok(aspm));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    (module, mock)
}

/// The events stay for a week after ASPM was switched off. With it off,
/// the finding is advice, and a repair that finds it off changed nothing
/// and says so instead of reporting a success.
#[tokio::test]
async fn pcie_errors_with_aspm_already_off_are_advice() {
    let (module, mock) = pcie_module(aspm_off_query());

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "whea_pcie_bus_error")
        .expect("the errors are still reported");
    assert!(issue.advice_only && !issue.will_repair());
    assert!(
        issue.description.contains("already off"),
        "{}",
        issue.description
    );
    assert!(!issue.fix_steps.iter().any(|s| s.contains("ASPM")));

    let err = module.fix("whea_pcie_bus_error", None).await.unwrap_err();
    assert!(err.contains("nothing was changed"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("/set")));
}

#[tokio::test]
async fn pcie_errors_with_aspm_already_off_and_capped_query_say_or_more() {
    let pcie = pcie_event();
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=47", CmdOutput::ok(""));
    mock.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(WHEA_EVENT_LIMIT)));
    mock.add_response("/query", CmdOutput::ok(aspm_off_query()));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "whea_pcie_bus_error")
        .unwrap();
    assert!(
        issue.description.starts_with("50 or more "),
        "{}",
        issue.description
    );
}

#[tokio::test]
async fn pcie_errors_with_aspm_on_offer_unticked_medium_risk_repair() {
    let (module, _) = pcie_module(real_aspm_query());

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "whea_pcie_bus_error")
        .unwrap();
    assert!(issue.is_repairable() && !issue.advice_only);
    assert_eq!(issue.risk_score, RiskScore::Medium);
    assert!(
        !issue.is_selected,
        "switching ASPM off on DC battery must opt in"
    );
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.fix_steps[0].contains("ASPM"));
}

#[tokio::test]
async fn test_scan_of_mixed_events_raises_one_finding_per_subsystem() {
    let issues = scan_with(WHEA_EVENTS.to_string()).await;
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert!(ids.contains(&"whea_cpu_cache_error"), "{ids:?}");
    assert!(ids.contains(&"whea_pcie_bus_error"), "{ids:?}");
    assert!(ids.contains(&"whea_memory_error"), "{ids:?}");
    assert_eq!(issues.len(), 3);
}

#[tokio::test]
async fn test_scan_clean_when_no_whea_events() {
    assert!(scan_with(String::new()).await.is_empty());
    // What wevtutil prints when it refuses a query: no event in it.
    assert!(
        scan_with("Falscher Parameter.".to_string())
            .await
            .is_empty()
    );
}

/// `powercfg /query SCHEME_CURRENT SUB_PCIEXPRESS ASPM` on a German
/// Windows 11: 1 on mains, 2 on battery.
fn real_aspm_query() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/powercfg_query_aspm_de.bin"
    ))
}

/// The same after both were set to 0.
fn aspm_off_query() -> String {
    real_aspm_query()
        .replace("0x00000001", "0x00000000")
        .replace("0x00000002", "0x00000000")
}

#[test]
fn the_aspm_indices_are_read_whatever_the_labels_say() {
    assert_eq!(powercfg_indices(&real_aspm_query()), Some((1, 2)));
    assert_eq!(powercfg_indices(&aspm_off_query()), Some((0, 0)));
    assert_eq!(powercfg_indices(""), None);
}

fn aspm_mock(set: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("/query", CmdOutput::ok(real_aspm_query()));
    mock.add_response("powercfg.exe /set", set);
    mock.add_response_after("/setactive", "/query", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn aspm_is_switched_off_and_read_back() {
    let mock = aspm_mock(CmdOutput::ok(""), aspm_off_query());
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    let msg = module.fix("whea_pcie_bus_error", None).await.unwrap();
    assert!(msg.contains("It was 1 on mains and 2 on battery"), "{msg}");

    let exec = mock.executed();
    assert!(exec.contains(
        &"powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0".to_string()
    ));
    assert!(exec.contains(
        &"powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0".to_string()
    ));
}

#[tokio::test]
async fn a_refused_powercfg_is_a_failure() {
    let refused = crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/powercfg_setacvalueindex_missing_setting_de.bin"
    ));
    let mock = aspm_mock(CmdOutput::with_output(1, "", refused), aspm_off_query());
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let err = module.fix("whea_pcie_bus_error", None).await.unwrap_err();
    assert!(err.contains("exit code Some(1)"), "{err}");
}

#[tokio::test]
async fn aspm_that_stays_on_is_a_failure() {
    let mock = aspm_mock(CmdOutput::ok(""), real_aspm_query());
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let err = module.fix("whea_pcie_bus_error", None).await.unwrap_err();
    assert!(
        err.contains("still reads 1 on mains and 2 on battery"),
        "{err}"
    );
}

#[tokio::test]
async fn test_scan_detects_fatal_event_18_as_critical() {
    let issues = scan_with(whea_event(
        18,
        2,
        &[
            ("ApicId", "0"),
            ("MCABank", "22"),
            ("MciStat", "0xbaa000000002010b"),
            ("MciAddr", "0x0"),
            ("MciMisc", "0xd0130fff00000000"),
        ],
    ))
    .await;

    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, "whea_cpu_cache_error");
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(issue.requires_reboot && !issue.is_selected);
    assert!(issue.title.contains("APIC ID 0"));
    assert!(issue.technical_details.contains("MCABank 22"));
}

#[tokio::test]
async fn test_scan_detects_event_20_mca_as_critical_cpu_error() {
    let issues = scan_with(whea_event(
        20,
        2,
        &[
            ("ApicId", "2"),
            ("MCABank", "4"),
            ("MciStat", "0xfe00000000070f0f"),
        ],
    ))
    .await;

    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, "whea_cpu_cache_error");
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.title.contains("APIC ID 2"));
    assert!(issue.technical_details.contains("MCABank 4"));
}

#[tokio::test]
async fn test_scan_detects_memory_event_47_and_fatal_event_46() {
    let issues47 = scan_with(whea_event(47, 3, &[("PhysicalAddress", "0x1f4c8000")])).await;
    assert_eq!(issues47.len(), 1);
    assert_eq!(issues47[0].id, "whea_memory_error");
    assert_eq!(issues47[0].severity, Severity::Critical);
    assert!(issues47[0].technical_details.contains("0x1f4c8000"));

    let issues46 = scan_with(whea_event(46, 2, &[("PhysicalAddress", "0x2a000000")])).await;
    assert_eq!(issues46.len(), 1);
    assert_eq!(issues46[0].id, "whea_memory_error");
    assert_eq!(issues46[0].severity, Severity::Critical);
    assert!(issues46[0].description.contains("uncorrectable"));
    assert!(issues46[0].technical_details.contains("0x2a000000"));
}

#[tokio::test]
async fn test_scan_reports_unknown_level_1_or_2_whea_events_as_fatal() {
    for (id, level) in [(2, 1), (48, 2)] {
        let issues = scan_with(whea_event(id, level, &[("ErrorSource", "3")])).await;
        assert_eq!(issues.len(), 1, "event {id} level {level}");
        assert_eq!(issues[0].id, "whea_storage_platform_error");
        assert_eq!(issues[0].severity, Severity::Critical);
        assert!(issues[0].advice_only);
    }
}

#[tokio::test]
async fn test_scan_classifies_fatal_pcie_event_16_and_40_as_critical_fatal_not_corrected() {
    for id in [16, 40] {
        let xml = whea_event(
            id,
            2,
            &[
                ("Bus", "0x0"),
                ("Device", "0x1c"),
                ("Function", "0x5"),
                ("PrimaryDeviceName", r"PCI\VEN_10DE&amp;DEV_2684"),
            ],
        );
        let issues = scan_with(xml).await;
        assert_eq!(issues.len(), 1, "event {id} must emit only fatal finding");
        let issue = &issues[0];
        assert_eq!(issue.id, "whea_storage_platform_error");
        assert_eq!(issue.severity, Severity::Critical);
        assert!(issue.advice_only);
        assert!(
            issue.title.contains("fatal hardware error"),
            "{}",
            issue.title
        );
        assert!(
            issue.description.contains("fatal, uncorrectable PCIe"),
            "{}",
            issue.description
        );
        assert!(
            issue.technical_details.contains("0x0:0x1c:0x5"),
            "{}",
            issue.technical_details
        );
        assert!(
            issue.technical_details.contains(r"PCI\VEN_10DE&DEV_2684"),
            "{}",
            issue.technical_details
        );
    }
}

#[tokio::test]
async fn test_scan_separates_fatal_event_16_from_corrected_event_17() {
    let event16 = whea_event(
        16,
        2,
        &[
            ("Bus", "0x0"),
            ("Device", "0x1"),
            ("Function", "0x0"),
            ("PrimaryDeviceName", r"PCI\VEN_10DE&amp;DEV_2684"),
        ],
    );
    let event17 = pcie_event();
    let issues = scan_with(format!("{event16}{event17}")).await;
    assert_eq!(issues.len(), 2, "{issues:?}");

    let pcie = issues
        .iter()
        .find(|i| i.id == "whea_pcie_bus_error")
        .expect("corrected Event 17 produces whea_pcie_bus_error");
    assert_eq!(pcie.severity, Severity::Warning);
    assert!(pcie.technical_details.contains("Total Occurrences: 1\n"));
    assert!(pcie.title.contains("0x0:0x1:0x1"));
    assert!(!pcie.title.contains("0x0:0x1:0x0"));

    let fatal = issues
        .iter()
        .find(|i| i.id == "whea_storage_platform_error")
        .expect("fatal Event 16 produces whea_storage_platform_error");
    assert_eq!(fatal.severity, Severity::Critical);
    assert!(fatal.advice_only);
    assert!(fatal.technical_details.contains("Total Events: 1\n"));
    assert!(fatal.technical_details.contains("0x0:0x1:0x0"));
}

/// #265. Fifty corrected PCIe errors fill the first query; the memory
/// error behind them is asked for on its own.
#[tokio::test]
async fn a_burst_of_pcie_errors_does_not_hide_a_memory_error() {
    let pcie = whea_event(
        17,
        3,
        &[("Bus", "0x0"), ("Device", "0x1c"), ("Function", "0x5")],
    );
    let mock = MockCommandRunner::new();
    mock.add_response(
        "EventID=47",
        CmdOutput::ok(whea_event(47, 3, &[("PhysicalAddress", "0x1f4c8000")])),
    );
    mock.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(WHEA_EVENT_LIMIT)));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));

    let issues = module.scan(None).await.expect("scan failed");

    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["whea_pcie_bus_error", "whea_memory_error"]);
    assert!(
        issues[0]
            .technical_details
            .contains("Total Occurrences: 50 or more"),
        "{}",
        issues[0].technical_details
    );
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.contains("EventID=46") && c.contains("EventID=20")),
        "severe query must include Event 46 and Event 20"
    );

    // Below the limit the first query holds everything: no second one.
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(3)));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    let issues = module.scan(None).await.expect("scan failed");
    assert!(
        issues[0]
            .technical_details
            .contains("Total Occurrences: 3\n")
    );
    assert!(!mock.executed().iter().any(|c| c.contains("EventID=47")));
    // It got through everything: no note, and the last scan's is gone.
    module.not_checked.push("From the scan before.");
    module.scan(None).await.expect("scan failed");
    assert!(module.not_checked().is_empty());
}

#[tokio::test]
async fn older_events_that_could_not_be_read_are_told_to_the_window() {
    let pcie = whea_event(
        17,
        3,
        &[("Bus", "0x0"), ("Device", "0x1c"), ("Function", "0x5")],
    );
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=47", CmdOutput::failed(5, "Access is denied."));
    mock.add_response("wevtutil.exe", CmdOutput::ok(pcie.repeat(WHEA_EVENT_LIMIT)));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));

    let issues = module.scan(None).await.expect("scan failed");

    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(module.not_checked(), [OLDER_EVENTS_NOT_CHECKED]);
}

/// WHEA events 19 and 47 of 2026-08-20 and a memory test logged at
/// `test_logged`.
async fn scan_with_memory_test(id: u32, test_logged: &str) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "MemoryDiagnostics",
        CmdOutput::ok(memory_test_event(id, test_logged)),
    );
    let events = whea_event(19, 3, &[("ApicId", "8"), ("MCABank", "3")])
        + &whea_event(47, 3, &[("PhysicalAddress", "0x1f4c8000")]);
    mock.add_response("wevtutil.exe", CmdOutput::ok(events));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    module.scan(None).await.expect("scan failed")
}

/// A WHEA event 47 and a later Windows Memory Diagnostic that found no
/// errors: the test has been run, so it is not offered again. The BIOS
/// steps stay, since the test misses faults that come and go.
#[tokio::test]
async fn a_memory_test_passed_after_the_errors_is_not_offered_again() {
    let issues = scan_with_memory_test(1201, "2026-09-20T06:12:03.0000000Z").await;
    for id in ["whea_memory_error", "whea_cpu_cache_error"] {
        let issue = issues.iter().find(|i| i.id == id).expect(id);
        assert!(issue.advice_only && !issue.will_repair(), "{id}");
        assert!(!issue.requires_reboot, "{id}");
        assert!(
            issue
                .recommended_fix
                .contains("Windows Memory Diagnostic found no errors on 2026-09-"),
            "{}",
            issue.recommended_fix
        );
        assert!(
            !issue
                .fix_steps
                .iter()
                .any(|s| s.contains("Memory Diagnostic"))
        );
        assert!(issue.fix_steps.iter().any(|s| s.contains("BIOS")), "{id}");
    }
}

#[tokio::test]
async fn an_older_or_failed_memory_test_leaves_the_test_on_offer() {
    for (id, logged) in [
        (1201, "2026-08-01T06:12:03.0000000Z"),
        (1202, "2026-09-20T06:12:03.0000000Z"),
    ] {
        let issues = scan_with_memory_test(id, logged).await;
        let issue = issues.iter().find(|i| i.id == "whea_memory_error").unwrap();
        assert!(!issue.advice_only && issue.requires_reboot, "{id} {logged}");
        assert!(issue.fix_steps[0].contains("Memory Diagnostic"));
    }
}

/// Event 1 as the provider's manifest defines it: `Length` and
/// `RawData` (the error record), in the shape of `whea_constructed.xml`,
/// whose first event carries the same two fields. Nothing in it names a
/// component, so the finding names none either.
#[tokio::test]
async fn event_1_is_a_fatal_error_of_an_unknown_component() {
    let issues = scan_with(whea_event(
        1,
        2,
        &[
            ("Length", "928"),
            (
                "RawData",
                "435045521002FFFFFFFF03000200000002000000A0030000",
            ),
        ],
    ))
    .await;

    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, "whea_storage_platform_error");
    assert_eq!(issue.severity, Severity::Critical);
    assert!(
        issue.title.contains("fatal hardware error"),
        "{}",
        issue.title
    );
    assert!(
        issue.advice_only,
        "a hardware fault is not repaired in software"
    );
    let text = format!(
        "{} {} {} {}",
        issue.title,
        issue.description,
        issue.recommended_fix,
        issue.fix_steps.join(" ")
    )
    .to_lowercase();
    for blamed in ["storage", "storport", "nvme", "ssd", "chkdsk"] {
        assert!(!text.contains(blamed), "{blamed}: {text}");
    }
}

#[tokio::test]
async fn a_memory_test_that_did_not_start_is_not_a_repair() {
    let mock = MockCommandRunner::new();
    mock.add_response("bcdedit.exe", CmdOutput::failed(1, ""));
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));

    let res = module.fix("whea_memory_error", None).await;
    assert!(res.unwrap_err().contains("could not be scheduled"));
}

#[tokio::test]
async fn test_fix_unknown_id_returns_error() {
    let mock = MockCommandRunner::new();
    let module = WheaLoggerModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let res = module.fix("nonexistent_id", None).await;

    assert!(res.is_err());
    assert!(res.unwrap_err().contains("Unknown WHEA issue id"));
}

fn whea_raw_event(id: u32, level: u8, data_xml: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WHEA-Logger' Guid='{{c26c4f3c-3f66-4e99-8f8a-39405cfed220}}'/><EventID>{id}</EventID><Level>{level}</Level><TimeCreated SystemTime='2026-08-20T10:15:30.0000000Z'/></System><EventData>{data_xml}</EventData></Event>"
    )
}

#[test]
fn test_empty_xml_data_tags_fall_back_and_return_none() {
    let cases = [
        (
            "self-closing PrimaryDeviceName falls back to VendorID/DeviceID",
            whea_raw_event(
                17,
                3,
                "<Data Name='Bus'>0x2</Data><Data Name='Device'>0x0</Data><Data Name='Function'>0x0</Data><Data Name='VendorID'>0x10ec</Data><Data Name='DeviceID'>0x8168</Data><Data Name='PrimaryDeviceName'/>",
            ),
            Some("0x2:0x0:0x0"),
            Some(r"PCI\VEN_10EC&DEV_8168"),
            None,
        ),
        (
            "empty PrimaryDeviceName tag falls back to VendorID/DeviceID",
            whea_raw_event(
                17,
                3,
                "<Data Name='Bus'>0x0</Data><Data Name='Device'>0x1c</Data><Data Name='Function'>0x5</Data><Data Name='VendorID'>0x8086</Data><Data Name='DeviceID'>0xa33d</Data><Data Name='PrimaryDeviceName'></Data>",
            ),
            Some("0x0:0x1c:0x5"),
            Some(r"PCI\VEN_8086&DEV_A33D"),
            None,
        ),
        (
            "whitespace-only PrimaryDeviceName falls back to VendorID/DeviceID",
            whea_raw_event(
                16,
                2,
                "<Data Name='Bus'> 0x0 </Data><Data Name='Device'>0x1</Data><Data Name='Function'>0x0</Data><Data Name='VendorID'>0x10de</Data><Data Name='DeviceID'>0x2684</Data><Data Name='PrimaryDeviceName'>   </Data>",
            ),
            Some("0x0:0x1:0x0"),
            Some(r"PCI\VEN_10DE&DEV_2684"),
            None,
        ),
        (
            "empty PrimaryDeviceName without VendorID/DeviceID yields None",
            whea_raw_event(
                17,
                3,
                "<Data Name='Bus'>0x0</Data><Data Name='Device'>0x1c</Data><Data Name='Function'>0x5</Data><Data Name='PrimaryDeviceName'/>",
            ),
            Some("0x0:0x1c:0x5"),
            None,
            None,
        ),
        (
            "empty MciAddr falls back to PhysicalAddress",
            whea_raw_event(
                47,
                3,
                "<Data Name='MciAddr'/><Data Name='PhysicalAddress'>0x1f4c8000</Data>",
            ),
            None,
            None,
            Some("0x1f4c8000"),
        ),
        (
            "whitespace-only MciAddr falls back to PhysicalAddress",
            whea_raw_event(
                46,
                2,
                "<Data Name='MciAddr'>  </Data><Data Name='PhysicalAddress'>0x2a000000</Data>",
            ),
            None,
            None,
            Some("0x2a000000"),
        ),
        (
            "empty Bus/Device/Function part yields None BDF",
            whea_raw_event(
                17,
                3,
                "<Data Name='Bus'/><Data Name='Device'>0x1</Data><Data Name='Function'>0x0</Data><Data Name='ErrorSource'/><Data Name='MciStat'>  </Data>",
            ),
            None,
            None,
            None,
        ),
    ];

    for (label, xml, expected_bdf, expected_device, expected_addr) in cases {
        let events = parse_whea_output(&xml);
        assert_eq!(events.len(), 1, "{label}");
        let record = &events[0];
        assert_eq!(record.bus_dev_func.as_deref(), expected_bdf, "{label}");
        assert_eq!(
            record.primary_device_name.as_deref(),
            expected_device,
            "{label}"
        );
        assert_eq!(record.mci_addr.as_deref(), expected_addr, "{label}");
        assert_ne!(record.error_source.as_deref(), Some(""), "{label}");
        assert_ne!(record.mci_stat.as_deref(), Some(""), "{label}");
    }
}

#[tokio::test]
async fn test_scan_with_empty_xml_data_tags_preserves_fallbacks() {
    // Event 17 with self-closing PrimaryDeviceName and VendorID/DeviceID -> PCI\VEN_...&DEV_...
    let with_ids = scan_with(whea_raw_event(
        17,
        3,
        "<Data Name='Bus'>0x2</Data><Data Name='Device'>0x0</Data><Data Name='Function'>0x0</Data><Data Name='VendorID'>0x10ec</Data><Data Name='DeviceID'>0x8168</Data><Data Name='PrimaryDeviceName'/>",
    ))
    .await;
    assert_eq!(with_ids.len(), 1);
    assert_eq!(with_ids[0].id, "whea_pcie_bus_error");
    assert!(
        with_ids[0]
            .technical_details
            .lines()
            .any(|line| line == r"Device ID: PCI\VEN_10EC&DEV_8168"),
        "{}",
        with_ids[0].technical_details
    );

    // Event 17 with self-closing PrimaryDeviceName and no VendorID/DeviceID -> generic fallback
    let without_ids = scan_with(whea_raw_event(
        17,
        3,
        "<Data Name='Bus'>0x0</Data><Data Name='Device'>0x1c</Data><Data Name='Function'>0x5</Data><Data Name='PrimaryDeviceName'/>",
    ))
    .await;
    assert_eq!(without_ids.len(), 1);
    assert_eq!(without_ids[0].id, "whea_pcie_bus_error");
    assert!(
        without_ids[0]
            .technical_details
            .lines()
            .any(|line| line == "Device ID: Generic PCI Express Device"),
        "{}",
        without_ids[0].technical_details
    );

    // Fatal Event 16 with self-closing PrimaryDeviceName and no VendorID/DeviceID -> omits blank Device ID line
    let fatal_without_ids = scan_with(whea_raw_event(
        16,
        2,
        "<Data Name='Bus'>0x0</Data><Data Name='Device'>0x1</Data><Data Name='Function'>0x0</Data><Data Name='PrimaryDeviceName'/>",
    ))
    .await;
    assert_eq!(fatal_without_ids.len(), 1);
    assert_eq!(fatal_without_ids[0].id, "whea_storage_platform_error");
    assert_eq!(fatal_without_ids[0].severity, Severity::Critical);
    assert!(
        !fatal_without_ids[0]
            .technical_details
            .lines()
            .any(|line| line.starts_with("Device ID:")),
        "{}",
        fatal_without_ids[0].technical_details
    );

    // Memory Event 47 with self-closing MciAddr and populated PhysicalAddress
    let mem_issues = scan_with(whea_raw_event(
        47,
        3,
        "<Data Name='MciAddr'/><Data Name='PhysicalAddress'>0x1f4c8000</Data>",
    ))
    .await;
    assert_eq!(mem_issues.len(), 1);
    assert_eq!(mem_issues[0].id, "whea_memory_error");
    assert_eq!(mem_issues[0].severity, Severity::Critical);
    assert!(
        mem_issues[0]
            .technical_details
            .lines()
            .any(|line| line == "Addresses: 0x1f4c8000"),
        "{}",
        mem_issues[0].technical_details
    );
}
