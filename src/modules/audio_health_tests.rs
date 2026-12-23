use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::event_xml::parse_events;
use crate::utils::service::test_support::{sc_qc_output, sc_query_list, sc_query_output};
use crate::utils::service::{ERROR_SERVICE_DOES_NOT_EXIST, SERVICE_RUNNING};
use std::collections::HashMap;

const APP_ERRORS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");
const UCRTBASE_VERSION: &str = "<Data Name='ModuleVersion'>10.0.26100.9444<";

const RTK_APO: &str =
    r"C:\Windows\System32\DriverStore\FileRepository\realtek_apo.inf_amd64_a1b2c3d4\RtkAPO64.dll";
const RTK_VERSION: &str = "11.0.6000.924";
const NAHIMIC_APO: &str = r"C:\Windows\System32\NahimicAPONS.dll";
const EQUALIZER_APO: &str = r"C:\Program Files\EqualizerAPO\EqualizerAPO.dll";

struct MockInspector {
    entries: HashMap<String, BinaryState>,
}

impl MockInspector {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn with(mut self, path: &str, state: BinaryState) -> Self {
        self.entries.insert(path.to_ascii_lowercase(), state);
        self
    }
}

#[async_trait::async_trait]
impl BinaryInspector for MockInspector {
    async fn inspect(&self, path: &str) -> BinaryState {
        self.entries
            .get(&path.to_ascii_lowercase())
            .cloned()
            .unwrap_or(BinaryState::Unknown)
    }
}

fn app_errors() -> String {
    decode_output_in(APP_ERRORS, CodePage::Ansi)
}

fn audiodg_crashing_in(module_path: &str, version: &str) -> String {
    app_errors()
        .replace(
            "<Data Name='AppName'>SnippingTool.exe<",
            "<Data Name='AppName'>audiodg.exe<",
        )
        .replace(r"C:\WINDOWS\System32\ucrtbase.dll", module_path)
        .replace(
            UCRTBASE_VERSION,
            &format!("<Data Name='ModuleVersion'>{version}<"),
        )
}

fn named_event(app: &str, module: &str, module_path: &str, version: &str, exc: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
         <System><Provider Name='Application Error'/><EventID>1000</EventID></System>\
         <EventData>\
           <Data Name='AppName'>{app}</Data>\
           <Data Name='AppVersion'>10.0.26100.1</Data>\
           <Data Name='ModuleName'>{module}</Data>\
           <Data Name='ModuleVersion'>{version}</Data>\
           <Data Name='ExceptionCode'>{exc}</Data>\
           <Data Name='FaultingOffset'>0000000000012345</Data>\
           <Data Name='ModulePath'>{module_path}</Data>\
         </EventData></Event>"
    )
}

#[test]
fn non_audiodg_crashes_and_single_crashes_are_ignored() {
    let events = parse_events(&app_errors());
    assert!(audio_apo_crashes(&events, r"C:\Windows").is_empty());

    let single = parse_events(&named_event(
        "audiodg.exe",
        "RtkAPO64.dll",
        RTK_APO,
        RTK_VERSION,
        "c0000005",
    ));
    assert!(audio_apo_crashes(&single, r"C:\Windows").is_empty());
}

#[test]
fn inbox_windows_audio_and_os_dlls_are_excluded_but_third_party_driverstore_and_system32_apos_pass()
{
    let xml = [
        // Inbox audio DLLs in System32 / SysWOW64 -> excluded
        named_event(
            "audiodg.exe",
            "AudioSes.dll",
            r"C:\Windows\System32\AudioSes.dll",
            "10.0.26100.1",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "AudioSes.dll",
            r"C:\Windows\System32\AudioSes.dll",
            "10.0.26100.1",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "ntdll.dll",
            r"C:\Windows\SysWOW64\ntdll.dll",
            "10.0.26100.1",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "ntdll.dll",
            r"C:\Windows\SysWOW64\ntdll.dll",
            "10.0.26100.1",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "audiodg.exe",
            r"C:\Windows\System32\audiodg.exe",
            "10.0.26100.1",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "audiodg.exe",
            r"C:\Windows\System32\audiodg.exe",
            "10.0.26100.1",
            "c0000005",
        ),
        // Bare module path -> excluded
        named_event("audiodg.exe", "unknown", "unknown", "0.0.0.0", "c0000005"),
        named_event("audiodg.exe", "unknown", "unknown", "0.0.0.0", "c0000005"),
        // Third-party APO in DriverStore -> kept
        named_event(
            "audiodg.exe",
            "RtkAPO64.dll",
            RTK_APO,
            RTK_VERSION,
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "RtkAPO64.dll",
            RTK_APO,
            RTK_VERSION,
            "c0000409",
        ),
        // Third-party APO installed in System32 -> kept for signature check
        named_event(
            "audiodg.exe",
            "NahimicAPONS.dll",
            NAHIMIC_APO,
            "3.5.1.0",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "NahimicAPONS.dll",
            NAHIMIC_APO,
            "3.5.1.0",
            "c0000005",
        ),
    ]
    .join("\n");

    let crashes = audio_apo_crashes(&parse_events(&xml), r"C:\Windows");
    assert_eq!(crashes.len(), 2, "{crashes:?}");
    assert_eq!(crashes[0].module_path, RTK_APO);
    assert_eq!(crashes[0].crashes, 2);
    assert_eq!(crashes[0].exceptions, ["c0000005", "c0000409"]);
    assert_eq!(crashes[1].module_path, NAHIMIC_APO);
    assert_eq!(crashes[1].crashes, 2);
}

#[test]
fn unnamed_classic_event_1000_layout_is_parsed_for_audiodg() {
    let raw = include_str!("../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml")
        .replace("explorer.exe", "audiodg.exe")
        .replace(
            r"C:\Program Files\Microsoft Office\root\Office16\VISSHE.DLL",
            EQUALIZER_APO,
        )
        .replace("VISSHE.DLL", "EqualizerAPO.dll");
    let crashes = audio_apo_crashes(&parse_events(&raw), r"C:\Windows");
    assert_eq!(crashes.len(), 1, "{crashes:?}");
    assert_eq!(crashes[0].module_path, EQUALIZER_APO);
    assert_eq!(crashes[0].crashes, 2);
}

#[test]
fn issue_id_is_case_insensitive_and_distinct_per_path() {
    let a = AudioApoCrash {
        module_path: r"C:\Program Files\VendorA\AudioAPO.dll".to_string(),
        crashes: 2,
        versions: vec!["1.0.0.0".to_string(); 2],
        exceptions: vec![],
    };
    let a_lower = AudioApoCrash {
        module_path: r"c:\program files\vendora\audioapo.dll".to_string(),
        crashes: 2,
        versions: vec![],
        exceptions: vec![],
    };
    let b = AudioApoCrash {
        module_path: r"C:\Program Files\VendorB\AudioAPO.dll".to_string(),
        crashes: 2,
        versions: vec!["1.0.0.0".to_string(); 2],
        exceptions: vec![],
    };
    assert_eq!(a.issue_id(), a_lower.issue_id());
    assert_ne!(a.issue_id(), b.issue_id());
    assert!(a.issue_id().starts_with("audio_apo_crash_audioapo_dll_"));
}

#[tokio::test]
async fn apo_findings_emits_advice_only_with_vendor_version_count_and_manual_steps() {
    let events = parse_events(&audiodg_crashing_in(RTK_APO, RTK_VERSION));
    let inspector = MockInspector::new().with(
        RTK_APO,
        BinaryState::Present(BinaryInfo {
            file_version: Some(RTK_VERSION.to_string()),
            company_name: Some("Realtek Semiconductor Corp.".to_string()),
            product_name: Some("Realtek Audio Processing Object".to_string()),
            signed_by_microsoft: false,
        }),
    );

    let issues =
        apo_findings_from_events(&events, &inspector, "crash_analysis", r"C:\Windows").await;
    assert_eq!(issues.len(), 1, "{issues:?}");
    let issue = &issues[0];
    assert!(issue.id.starts_with("audio_apo_crash_rtkapo64_dll_"));
    assert_eq!(issue.module_id, "crash_analysis");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.advice_only && !issue.is_selected && !issue.requires_reboot);
    assert!(
        issue.title.contains(
            "RtkAPO64.dll (Realtek Audio Processing Object (Realtek Semiconductor Corp.))"
        ),
        "{}",
        issue.title
    );
    assert!(issue.description.contains(RTK_VERSION));
    assert!(issue.description.contains("audiodg.exe"));
    assert!(issue.technical_details.contains(RTK_APO));
    assert!(issue.technical_details.contains(RTK_VERSION));
    assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    assert!(
        issue
            .fix_steps
            .iter()
            .any(|s| s.contains("Audio Enhancements") && s.contains("mmsys.cpl"))
    );
}

#[tokio::test]
async fn updated_uninstalled_and_microsoft_signed_inbox_dlls_are_ignored() {
    let xml = [
        // 1. Updated APO (crashes in 11.0.6000.924, disk now has 11.0.6000.950)
        named_event(
            "audiodg.exe",
            "RtkAPO64.dll",
            RTK_APO,
            RTK_VERSION,
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "RtkAPO64.dll",
            RTK_APO,
            RTK_VERSION,
            "c0000005",
        ),
        // 2. Uninstalled APO (no longer on disk)
        named_event(
            "audiodg.exe",
            "EqualizerAPO.dll",
            EQUALIZER_APO,
            "1.3.0.0",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "EqualizerAPO.dll",
            EQUALIZER_APO,
            "1.3.0.0",
            "c0000005",
        ),
        // 3. Unknown Microsoft inbox DLL under System32 signed by Microsoft
        named_event(
            "audiodg.exe",
            "CustomMsInboxAudio.dll",
            r"C:\Windows\System32\CustomMsInboxAudio.dll",
            "10.0.26100.1234",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "CustomMsInboxAudio.dll",
            r"C:\Windows\System32\CustomMsInboxAudio.dll",
            "10.0.26100.1234",
            "c0000005",
        ),
    ]
    .join("\n");

    let inspector = MockInspector::new()
        .with(
            RTK_APO,
            BinaryState::Present(BinaryInfo {
                file_version: Some("11.0.6000.950".to_string()),
                company_name: Some("Realtek".to_string()),
                product_name: Some("Realtek APO".to_string()),
                signed_by_microsoft: false,
            }),
        )
        .with(EQUALIZER_APO, BinaryState::Missing)
        .with(
            r"C:\Windows\System32\CustomMsInboxAudio.dll",
            BinaryState::Present(BinaryInfo {
                file_version: Some("10.0.26100.1234".to_string()),
                company_name: Some("Microsoft Corporation".to_string()),
                product_name: Some("Microsoft Windows".to_string()),
                signed_by_microsoft: true,
            }),
        );

    let issues = apo_findings_from_events(
        &parse_events(&xml),
        &inspector,
        "crash_analysis",
        r"C:\Windows",
    )
    .await;
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn unknown_binary_probe_leaves_third_party_crash_standing() {
    let xml = [
        named_event(
            "audiodg.exe",
            "NahimicAPONS.dll",
            NAHIMIC_APO,
            "3.5.1.0",
            "c0000005",
        ),
        named_event(
            "audiodg.exe",
            "NahimicAPONS.dll",
            NAHIMIC_APO,
            "3.5.1.0",
            "c0000005",
        ),
    ]
    .join("\n");

    let inspector = MockInspector::new().with(NAHIMIC_APO, BinaryState::Unknown);
    let issues = apo_findings_from_events(
        &parse_events(&xml),
        &inspector,
        "crash_analysis",
        r"C:\Windows",
    )
    .await;
    assert_eq!(issues.len(), 1);
    assert!(issues[0].title.contains("NahimicAPONS.dll"));
    assert!(issues[0].description.contains("3.5.1.0"));
}

#[tokio::test]
async fn apo_findings_end_to_end_via_mock_command_runner_and_refused_event_log() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(audiodg_crashing_in(RTK_APO, RTK_VERSION)),
    );
    mock.add_response(
        "Get-AuthenticodeSignature",
        CmdOutput::ok(format!(
            r#"{{"state":"present","company":"Realtek Semiconductor Corp.","product":"Realtek APO","version":"{RTK_VERSION}","microsoft_signed":false}}"#
        )),
    );
    let issues = apo_findings(&mock, "crash_analysis", r"C:\Windows")
        .await
        .unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].advice_only);

    // Refused wevtutil query propagates Err (never silently healthy).
    let refused = MockCommandRunner::new();
    refused.add_response("wevtutil.exe", CmdOutput::failed(5, "Access is denied."));
    assert!(
        apo_findings(&refused, "crash_analysis", r"C:\Windows")
            .await
            .is_err()
    );
}

#[test]
fn parse_binary_probe_handles_present_missing_and_invalid_json() {
    assert_eq!(
        parse_binary_probe(r#"{"state":"missing"}"#),
        BinaryState::Missing
    );
    assert_eq!(
        parse_binary_probe(r#"{"state":"unknown"}"#),
        BinaryState::Unknown
    );
    assert_eq!(parse_binary_probe("not json"), BinaryState::Unknown);
    assert_eq!(
        parse_binary_probe(
            r#"{"state":"present","company":"Dolby","product":"Dolby DAX","version":"0.0.0.0","microsoft_signed":false}"#
        ),
        BinaryState::Present(BinaryInfo {
            file_version: None,
            company_name: Some("Dolby".to_string()),
            product_name: Some("Dolby DAX".to_string()),
            signed_by_microsoft: false,
        })
    );
    assert_eq!(
        parse_binary_probe(
            r#"{"state":"present","company":"Dolby","product":"Dolby DAX","version":"3.30.1.0","microsoft_signed":false}"#
        ),
        BinaryState::Present(BinaryInfo {
            file_version: Some("3.30.1.0".to_string()),
            company_name: Some("Dolby".to_string()),
            product_name: Some("Dolby DAX".to_string()),
            signed_by_microsoft: false,
        })
    );
}

#[tokio::test]
async fn binary_info_script_parses_safely_with_quotes_and_metacharacters() {
    let script = binary_info_script(r"C:\Program Files\O'Brien $(calc)\apo.dll");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}

// ---------------------------------------------------------------------------
// Core Windows Audio Service Health tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn running_and_disabled_audio_services_produce_no_findings() {
    let mock = MockCommandRunner::new();
    mock.add_response("qc Audiosrv", CmdOutput::ok(sc_qc_output("Audiosrv", 2)));
    mock.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_RUNNING)),
    );
    mock.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::ok(sc_qc_output("AudioEndpointBuilder", SERVICE_DISABLED)),
    );

    let res = service_findings(&mock, "devices").await;
    assert!(res.issues.is_empty(), "{res:?}");
    assert!(res.unchecked.is_empty(), "{res:?}");
}

#[tokio::test]
async fn stopped_auto_start_and_failed_demand_audio_services_are_detected() {
    let mock = MockCommandRunner::new();
    // Audiosrv: AUTO_START (2) + STOPPED cleanly (exit 0) -> flagged
    mock.add_response(
        "qc Audiosrv",
        CmdOutput::ok(sc_qc_output("Audiosrv", SERVICE_AUTO_START)),
    );
    mock.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_list(&[(
            "Audiosrv",
            "Windows-Audio",
            SERVICE_STOPPED,
            0,
        )])),
    );
    // AudioEndpointBuilder: DEMAND_START (3) + STOPPED with exit 1067 -> flagged
    mock.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::ok(sc_qc_output("AudioEndpointBuilder", SERVICE_DEMAND_START)),
    );
    mock.add_response(
        "query AudioEndpointBuilder",
        CmdOutput::ok(sc_query_list(&[(
            "AudioEndpointBuilder",
            "Windows-Audio-Endpunkterstellung",
            SERVICE_STOPPED,
            1067,
        )])),
    );

    let res = service_findings(&mock, "devices").await;
    assert!(res.unchecked.is_empty(), "{res:?}");
    assert_eq!(res.issues.len(), 2, "{:?}", res.issues);

    let audiosrv = &res.issues[0];
    assert_eq!(audiosrv.id, "audio_svc_stopped_audiosrv");
    assert_eq!(audiosrv.risk_score, RiskScore::Medium);
    assert!(audiosrv.is_selected && !audiosrv.requires_reboot && !audiosrv.advice_only);
    assert_eq!(
        audiosrv.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
    assert!(audiosrv.title.contains("Windows Audio (Audiosrv)"));

    let epb = &res.issues[1];
    assert_eq!(epb.id, "audio_svc_stopped_audioendpointbuilder");
    assert!(epb.title.contains("stopped with an error"));
    assert!(epb.technical_details.contains("WIN32_EXIT_CODE 1067"));
}

#[tokio::test]
async fn cleanly_stopped_manual_audio_service_and_missing_service_are_not_flagged() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "qc Audiosrv",
        CmdOutput::ok(sc_qc_output("Audiosrv", SERVICE_DEMAND_START)),
    );
    mock.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_list(&[(
            "Audiosrv",
            "Windows Audio",
            SERVICE_STOPPED,
            ERROR_SERVICE_NEVER_STARTED,
        )])),
    );
    mock.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::failed(ERROR_SERVICE_DOES_NOT_EXIST, "does not exist"),
    );

    let res = service_findings(&mock, "devices").await;
    assert!(res.issues.is_empty(), "{res:?}");
    assert!(res.unchecked.is_empty(), "{res:?}");
}

#[tokio::test]
async fn refused_sc_queries_record_unchecked_instead_of_healthy() {
    let mock = MockCommandRunner::new();
    mock.add_response("qc Audiosrv", CmdOutput::failed(5, "Access is denied."));
    mock.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::ok(sc_qc_output("AudioEndpointBuilder", SERVICE_AUTO_START)),
    );
    mock.add_response(
        "query AudioEndpointBuilder",
        CmdOutput::failed(5, "Access is denied."),
    );

    let res = service_findings(&mock, "devices").await;
    assert!(res.issues.is_empty());
    assert_eq!(res.unchecked, [AUDIO_SERVICES_NOT_CHECKED]);
}

#[tokio::test]
async fn repair_service_respects_auto_restart_services_setting() {
    let mock = MockCommandRunner::new();
    let err = repair_service(&mock, "audio_svc_stopped_audiosrv", false)
        .await
        .unwrap_err();
    assert!(
        err.contains("Restart services automatically"),
        "expected setting explanation: {err}"
    );
    assert!(
        mock.executed().is_empty(),
        "must not execute commands when auto_restart_services is false"
    );
}

#[tokio::test]
async fn repair_service_starts_and_verifies_state_via_sc_query() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "qc Audiosrv",
        CmdOutput::ok(sc_qc_output("Audiosrv", SERVICE_AUTO_START)),
    );
    mock.add_response_after(
        "net.exe start Audiosrv",
        "query Audiosrv",
        CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_RUNNING)),
    );
    mock.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_STOPPED)),
    );
    mock.add_response("net.exe start Audiosrv", CmdOutput::ok(""));

    let status = repair_service_status(&mock, "audio_svc_stopped_audiosrv", true)
        .await
        .unwrap();
    assert!(
        matches!(&status, Repaired::Changed(msg) if msg.contains("Started Windows Audio (Audiosrv)") && msg.contains("STATE 4")),
        "{status:?}"
    );
    let executed = mock.executed();
    let net_pos = executed
        .iter()
        .position(|c| c == "net.exe start Audiosrv")
        .unwrap();
    let readback_pos = executed
        .iter()
        .rposition(|c| c == "sc.exe query Audiosrv")
        .unwrap();
    assert!(readback_pos > net_pos, "{executed:?}");
}

#[tokio::test]
async fn repair_service_fails_honestly_when_service_stays_stopped_or_is_disabled() {
    // Still stopped after net start
    let mock = MockCommandRunner::new();
    mock.add_response(
        "qc Audiosrv",
        CmdOutput::ok(sc_qc_output("Audiosrv", SERVICE_AUTO_START)),
    );
    mock.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_list(&[(
            "Audiosrv",
            "Windows Audio",
            SERVICE_STOPPED,
            1068,
        )])),
    );
    mock.add_response(
        "net.exe start Audiosrv",
        CmdOutput::failed(2, "The dependency service failed to start."),
    );

    let err = repair_service(&mock, "audio_svc_stopped_audiosrv", true)
        .await
        .unwrap_err();
    assert!(
        err.contains("did not start") && err.contains("WIN32_EXIT_CODE 1068"),
        "{err}"
    );

    // Disabled service cannot be started
    let disabled = MockCommandRunner::new();
    disabled.add_response(
        "qc Audiosrv",
        CmdOutput::ok(sc_qc_output("Audiosrv", SERVICE_DISABLED)),
    );
    let err = repair_service(&disabled, "audio_svc_stopped_audiosrv", true)
        .await
        .unwrap_err();
    assert!(
        err.contains("disabled") && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(
        !disabled
            .executed()
            .iter()
            .any(|c| c.starts_with("net.exe start"))
    );
}

#[tokio::test]
async fn repair_service_returns_nothing_to_remove_when_already_running() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::ok(sc_qc_output("AudioEndpointBuilder", SERVICE_AUTO_START)),
    );
    mock.add_response(
        "query AudioEndpointBuilder",
        CmdOutput::ok(sc_query_output("AudioEndpointBuilder", SERVICE_RUNNING)),
    );

    let status = repair_service_status(&mock, "audio_svc_stopped_audioendpointbuilder", true)
        .await
        .unwrap();
    assert!(
        matches!(&status, Repaired::NothingToRemove(msg) if msg.contains("already running")),
        "{status:?}"
    );
    assert!(!mock.executed().iter().any(|c| c.starts_with("net.exe")));
}
