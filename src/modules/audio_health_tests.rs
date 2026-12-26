use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::event_xml::parse_events;
use crate::utils::service::test_support::{sc_qc_output, sc_query_list, sc_query_output};
use crate::utils::service::{ERROR_SERVICE_DOES_NOT_EXIST, SERVICE_RUNNING};
use std::collections::HashMap;

const APP_ERRORS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");
const RTK: &str =
    r"C:\Windows\System32\DriverStore\FileRepository\realtek_apo.inf_amd64_a1b2c3d4\RtkAPO64.dll";
const NAH: &str = r"C:\Windows\System32\NahimicAPONS.dll";
const EQ: &str = r"C:\Program Files\EqualizerAPO\EqualizerAPO.dll";

struct MockInsp(HashMap<String, BinaryState>);
#[async_trait::async_trait]
impl BinaryInspector for MockInsp {
    async fn inspect(&self, path: &str) -> BinaryState {
        let k = path.to_ascii_lowercase();
        self.0.get(&k).cloned().unwrap_or(BinaryState::Unknown)
    }
}
fn insp(items: &[(&str, BinaryState)]) -> MockInsp {
    let m = items
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    MockInsp(m)
}
fn ev(mod_name: &str, path: &str, ver: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID>1000</EventID></System><EventData><Data Name='AppName'>audiodg.exe</Data><Data Name='AppVersion'>10.0</Data><Data Name='ModuleName'>{mod_name}</Data><Data Name='ModuleVersion'>{ver}</Data><Data Name='ExceptionCode'>c0000005</Data><Data Name='FaultingOffset'>1</Data><Data Name='ModulePath'>{path}</Data></EventData></Event>"
    )
}
fn binfo(ver: Option<&str>, ms: bool) -> BinaryState {
    BinaryState::Present(BinaryInfo {
        file_version: ver.map(Into::into),
        company_name: None,
        product_name: None,
        signed_by_microsoft: ms,
    })
}

#[test]
fn apo_filtering_and_fixtures() {
    let raw = decode_output_in(APP_ERRORS, CodePage::Ansi);
    assert!(audio_apo_crashes(&parse_events(&raw), r"C:\Windows").is_empty());
    assert!(audio_apo_crashes(&parse_events(&ev("r", RTK, "1.0")), r"C:\Windows").is_empty());

    let x = [
        ev("a", r"C:\Windows\System32\AudioSes.dll", "10.0"),
        ev("a", r"C:\Windows\System32\AudioSes.dll", "10.0"),
        ev("u", "unknown", "0.0"),
        ev("u", "unknown", "0.0"),
        ev("r", RTK, "1.0"),
        ev("r", RTK, "1.0"),
        ev("n", NAH, "3.5"),
        ev("n", NAH, "3.5"),
    ]
    .join("\n");
    let c = audio_apo_crashes(&parse_events(&x), r"C:\Windows");
    assert!(c.len() == 2 && c[0].module_path == RTK && c[1].module_path == NAH);

    let un = include_str!("../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml")
        .replace("explorer.exe", "audiodg.exe")
        .replace(
            r"C:\Program Files\Microsoft Office\root\Office16\VISSHE.DLL",
            EQ,
        )
        .replace("VISSHE.DLL", "EqualizerAPO.dll");
    let uc = audio_apo_crashes(&parse_events(&un), r"C:\Windows");
    assert!(uc.len() == 1 && uc[0].module_path == EQ);
}

#[tokio::test]
async fn apo_findings_probe_and_script() {
    let evs = parse_events(&format!("{}{}", ev("r", RTK, "1.0"), ev("r", RTK, "1.0")));
    let f = apo_findings_from_events(
        &evs,
        &insp(&[(RTK, binfo(Some("1.0"), false))]),
        "crash_analysis",
        r"C:\Windows",
    )
    .await;
    assert!(f.len() == 1 && f[0].advice_only && !f[0].is_selected);

    // Updated, missing, and Microsoft-signed System32 DLLs are ignored.
    let ms = r"C:\Windows\System32\Ms.dll";
    let x = [
        ev("r", RTK, "1.0"),
        ev("r", RTK, "1.0"),
        ev("e", EQ, "1.3"),
        ev("e", EQ, "1.3"),
        ev("m", ms, "10.0"),
        ev("m", ms, "10.0"),
    ]
    .join("\n");
    let mi = insp(&[
        (RTK, binfo(Some("2.0"), false)),
        (EQ, BinaryState::Missing),
        (ms, binfo(Some("10.0"), true)),
    ]);
    assert!(
        apo_findings_from_events(&parse_events(&x), &mi, "crash_analysis", r"C:\Windows")
            .await
            .is_empty()
    );
    assert_eq!(
        apo_findings_from_events(&evs, &insp(&[]), "crash_analysis", r"C:\Windows")
            .await
            .len(),
        1
    );

    let ref_ = MockCommandRunner::new();
    ref_.add_response("wevtutil.exe", CmdOutput::failed(5, "d"));
    assert!(
        apo_findings(&ref_, "crash_analysis", r"C:\Windows")
            .await
            .is_err()
    );
    assert_eq!(
        parse_binary_probe(r#"{"state":"missing"}"#),
        BinaryState::Missing
    );
    assert_eq!(parse_binary_probe("bad"), BinaryState::Unknown);
    let scr = binary_info_script(r"C:\O'Brien $(calc)\apo.dll");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&scr).await, 0);
}

#[tokio::test]
async fn audio_service_scan_and_repair() {
    let ok = MockCommandRunner::new();
    ok.add_response("qc Audiosrv", CmdOutput::ok(sc_qc_output("Audiosrv", 2)));
    ok.add_response(
        "query Audiosrv",
        CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_RUNNING)),
    );
    ok.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::ok(sc_qc_output("AudioEndpointBuilder", SERVICE_DISABLED)),
    );
    let r = service_findings(&ok, "devices").await;
    assert!(r.issues.is_empty() && r.unchecked.is_empty());

    let st = MockCommandRunner::new();
    st.add_response("qc Audiosrv", CmdOutput::ok(sc_qc_output("Audiosrv", 2)));
    let a0 = sc_query_list(&[("Audiosrv", "A", SERVICE_STOPPED, 0)]);
    st.add_response("query Audiosrv", CmdOutput::ok(a0));
    let epb_q = sc_qc_output("AudioEndpointBuilder", SERVICE_DEMAND_START);
    st.add_response("qc AudioEndpointBuilder", CmdOutput::ok(epb_q));
    let e1 = sc_query_list(&[("AudioEndpointBuilder", "E", SERVICE_STOPPED, 1067)]);
    st.add_response("query AudioEndpointBuilder", CmdOutput::ok(e1));
    assert_eq!(service_findings(&st, "devices").await.issues.len(), 2);

    let bn = MockCommandRunner::new();
    let aq = sc_qc_output("Audiosrv", SERVICE_DEMAND_START);
    bn.add_response("qc Audiosrv", CmdOutput::ok(aq));
    let bn_s = sc_query_list(&[(
        "Audiosrv",
        "A",
        SERVICE_STOPPED,
        ERROR_SERVICE_NEVER_STARTED,
    )]);
    bn.add_response("query Audiosrv", CmdOutput::ok(bn_s));
    bn.add_response(
        "qc AudioEndpointBuilder",
        CmdOutput::failed(ERROR_SERVICE_DOES_NOT_EXIST, "m"),
    );
    assert!(service_findings(&bn, "devices").await.issues.is_empty());

    let dn = MockCommandRunner::new();
    dn.add_response("sc.exe", CmdOutput::failed(5, "d"));
    let du = service_findings(&dn, "devices").await.unchecked;
    assert_eq!(du, [AUDIO_SERVICES_NOT_CHECKED]);

    let no_r = MockCommandRunner::new();
    assert!(
        repair_service(&no_r, "audio_svc_stopped_audiosrv", false)
            .await
            .is_err()
    );
    assert!(no_r.executed().is_empty());

    let rm = MockCommandRunner::new();
    rm.add_response("qc Audiosrv", CmdOutput::ok(sc_qc_output("Audiosrv", 2)));
    let run = CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_RUNNING));
    rm.add_response_after("net.exe start Audiosrv", "query Audiosrv", run);
    let stop = CmdOutput::ok(sc_query_output("Audiosrv", SERVICE_STOPPED));
    rm.add_response("query Audiosrv", stop);
    rm.add_response("net.exe start Audiosrv", CmdOutput::ok(""));
    let rs = repair_service_status(&rm, "audio_svc_stopped_audiosrv", true).await;
    assert!(matches!(rs.unwrap(), Repaired::Changed(_)));

    let dis = MockCommandRunner::new();
    dis.add_response("qc Audiosrv", CmdOutput::ok(sc_qc_output("Audiosrv", 4)));
    assert!(
        repair_service(&dis, "audio_svc_stopped_audiosrv", true)
            .await
            .is_err()
    );
    assert!(!dis.executed().iter().any(|c| c.starts_with("net.exe")));

    let ar = MockCommandRunner::new();
    let eq = sc_qc_output("AudioEndpointBuilder", SERVICE_AUTO_START);
    ar.add_response("qc AudioEndpointBuilder", CmdOutput::ok(eq));
    let er = sc_query_output("AudioEndpointBuilder", SERVICE_RUNNING);
    ar.add_response("query AudioEndpointBuilder", CmdOutput::ok(er));
    let id = "audio_svc_stopped_audioendpointbuilder";
    let res = repair_service_status(&ar, id, true).await.unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)));
    assert!(!ar.executed().iter().any(|c| c.starts_with("net.exe")));
}
