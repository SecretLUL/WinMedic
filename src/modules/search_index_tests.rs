use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegData, RegView};
use crate::utils::service::test_support::{enumdepend_none, sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

const REAL_WSEARCH: &str = include_str!("../../tests/fixtures/events/windows_search_events.xml");
const EDB: &str = r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb";

fn esent(id: u32, proc_: &str, db: &str, ts: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='ESENT'/><EventID Qualifiers='0'>{id}</EventID><Level>2</Level><TimeCreated SystemTime='{ts}'/></System><EventData><Data>{proc_}</Data><Data>Windows</Data><Data>{db}</Data><Data>-1206</Data></EventData></Event>"
    )
}
fn wse(id: u32, lvl: u8, ts: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Search' Guid='{{CA4E628D-8567-4896-AB6B-835B221F373F}}' EventSourceName='Windows Search Service'/><EventID Qualifiers='49152'>{id}</EventID><Level>{lvl}</Level><TimeCreated SystemTime='{ts}'/></System><EventData><Data Name='ExtraInfo'>err</Data></EventData></Event>"
    )
}
fn reg_s(v: Option<u32>) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    if let Some(x) = v {
        s.insert_dword(WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE, x);
    }
    s
}
fn mk(qc: CmdOutput, ok: bool, end: u32) -> Arc<MockCommandRunner> {
    let m = Arc::new(MockCommandRunner::new());
    m.add_response("sc.exe qc WSearch", qc);
    m.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
    m.add_response("net.exe stop WSearch", CmdOutput::ok(""));
    let st = if ok {
        CmdOutput::ok("")
    } else {
        CmdOutput::failed(2, "e")
    };
    m.add_response("net.exe start WSearch", st);
    let q1 = Ok(CmdOutput::ok(sc_query_output("WSearch", 1)));
    let q2 = Ok(CmdOutput::ok(sc_query_output("WSearch", end)));
    m.add_sequence("sc.exe query WSearch", [q1, q2]);
    m
}
fn utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

#[test]
fn real_fixture_and_esent_filter() {
    let p = crate::utils::event_xml::parse_events(REAL_WSEARCH);
    assert!(p.len() == 2 && filter_wsearch_error_events(&p).is_empty());
    let as_err = REAL_WSEARCH.replace("<Level>4</Level>", "<Level>2</Level>");
    let pe = crate::utils::event_xml::parse_events(&as_err);
    assert_eq!(filter_wsearch_error_events(&pe).len(), 2);

    let t = "2026-10-14T10:00:00Z";
    let sd = r"C:\Windows\SoftwareDistribution\DataStore.edb";
    let ms = r"C:\ProgramData\Microsoft\Search\MSS.log";
    let x = format!(
        "{}{}{}",
        esent(474, "SearchIndexer", EDB, t),
        esent(454, "svchost", sd, t),
        esent(490, "SearchIndexer", ms, t)
    );
    let ids: Vec<_> = filter_search_esent_events(&crate::utils::event_xml::parse_events(&x))
        .into_iter()
        .map(|e| e.event_id)
        .collect();
    assert_eq!(ids, [474, 490]);
    assert!(!wsearch_rebuild_query()[2].contains("EventID=1009"));
}

#[tokio::test]
async fn scan_states_unchecked_and_thresholds() {
    for out in [
        CmdOutput::ok(sc_qc_output("WSearch", 4)),
        CmdOutput::failed(1060, "m"),
    ] {
        let m = mk(out, true, 4);
        let md = SearchIndexModule::with_runner(ModuleConfig::default(), m.clone());
        assert!(md.scan(None).await.unwrap().is_empty() && md.not_checked().is_empty());
        assert!(!m.executed().iter().any(|c| c.contains("wevtutil")));
    }
    let me_r = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
    me_r.add_response("wevtutil.exe", CmdOutput::failed(87, "e"));
    let me = SearchIndexModule::with_runner(ModuleConfig::default(), me_r);
    assert!(me.scan(None).await.unwrap().is_empty() && me.not_checked().len() == 2);

    let t = "2026-10-14T11:00:00Z";
    let w2 = format!("{}{}", wse(3036, 2, t), wse(3036, 2, t));
    let w3 = format!("{w2}{}", wse(7042, 1, t));
    for (es, ws, want) in [
        (
            esent(467, "SearchIndexer", EDB, t),
            String::new(),
            Some(Severity::Critical),
        ),
        (String::new(), w2, None),
        (String::new(), w3, Some(Severity::Warning)),
    ] {
        let m = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
        m.add_response("Provider[@Name='ESENT']", CmdOutput::ok(es));
        m.add_response(
            "Provider[@Name='Microsoft-Windows-Search']",
            CmdOutput::ok(ws),
        );
        let got = SearchIndexModule::with_runner(ModuleConfig::default(), m)
            .scan(None)
            .await
            .unwrap();
        assert_eq!(got.first().map(|i| i.severity), want);
    }
}

#[tokio::test]
async fn fix_safety_backup_write_readback_and_restarts() {
    let no_r = ModuleConfig {
        auto_restart_services: false,
        ..ModuleConfig::default()
    };
    let nm = Arc::new(MockCommandRunner::new());
    let nr = SearchIndexModule::with_runner(no_r, nm.clone());
    assert!(nr.fix(SEARCH_INDEX_CORRUPT_ID, None).await.is_err() && nm.executed().is_empty());

    let bdir = TempDir::new("si_ok");
    let m = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
    let s = reg_s(Some(1));
    let md = SearchIndexModule::with_runner(ModuleConfig::default(), m)
        .with_registry(Arc::new(s.clone()))
        .with_backup_dir(bdir.path().to_path_buf());
    md.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap();
    assert_eq!(
        RegBackupManager::with_dir(bdir.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
    let v = s.get_value_sync(WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE, RegView::Default);
    assert_eq!(v, Some(RegData::Dword(0)));

    let nb = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    for case in ["backup_fail", "write_fail", "sticky_rb", "start_fail"] {
        let end = if case == "start_fail" { 1 } else { 4 };
        let fm = mk(
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
            case != "start_fail",
            end,
        );
        let st = reg_s(if case == "backup_fail" { None } else { Some(1) });
        let cfg = if case == "backup_fail" {
            ModuleConfig::default()
        } else {
            nb.clone()
        };
        if case == "backup_fail" {
            st.fail_exports_matching("Windows Search", "d");
        }
        if case == "write_fail" {
            st.fail_writes_matching("Windows Search", "d");
        }
        if case == "sticky_rb" {
            st.make_write_sticky(
                WINDOWS_SEARCH_KEY,
                Some(SETUP_COMPLETED_VALUE),
                RegView::Default,
            );
        }
        let fx = SearchIndexModule::with_runner(cfg, fm.clone())
            .with_registry(Arc::new(st.clone()))
            .with_backup_dir(bdir.path().to_path_buf());
        assert!(fx.fix(SEARCH_INDEX_CORRUPT_ID, None).await.is_err());
        if case == "backup_fail" {
            assert!(st.recorded_writes().is_empty());
        }
        assert!(fm.executed().iter().any(|c| c == "net.exe start WSearch"));
    }
}

#[tokio::test]
async fn rebuild_cutoff_and_1009_guard() {
    let dir = TempDir::new("si_cut");
    let marker = dir.join("rebuilt_at.txt");
    let ts = utc("2026-10-14T12:00:00.000Z");
    let nb = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };

    let m0 = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
    let e0 = esent(467, "SearchIndexer", EDB, "2026-10-14T11:00:00Z");
    m0.add_response("Provider[@Name='ESENT']", CmdOutput::ok(e0));
    let r0 = SearchIndexModule::with_runner(nb.clone(), m0).with_registry(Arc::new(reg_s(Some(0))));
    assert!(r0.scan(None).await.unwrap().is_empty());

    let mf = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
    let fm = SearchIndexModule::with_runner(nb.clone(), mf)
        .with_registry(Arc::new(reg_s(Some(0))))
        .with_clock(Arc::new(move || ts))
        .with_rebuild_marker(marker.clone());
    fm.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap();
    assert!(marker.exists());

    for (ev_ts, want) in [
        ("2026-10-14T11:59:59Z", false),
        ("2026-10-14T14:30:00Z", true),
    ] {
        let mr = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
        mr.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(esent(467, "SearchIndexer", EDB, ev_ts)),
        );
        mr.add_response("EventID=1004 or EventID=1005", CmdOutput::ok(""));
        mr.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));
        let rm = SearchIndexModule::with_runner(nb.clone(), mr)
            .with_registry(Arc::new(reg_s(Some(1))))
            .with_rebuild_marker(marker.clone());
        assert_eq!(!rm.scan(None).await.unwrap().is_empty(), want);
    }

    let t13 = "2026-10-14T13:00:00Z";
    for (id, lvl, ok) in [(1009, 2, false), (1004, 4, true), (1008, 3, true)] {
        let p = crate::utils::event_xml::parse_events(&wse(id, lvl, t13));
        assert_eq!(latest_wsearch_rebuild_event(&p).is_some(), ok, "{id}");
    }
    let m1 = mk(CmdOutput::ok(sc_qc_output("WSearch", 2)), true, 4);
    m1.add_response(
        "Provider[@Name='ESENT']",
        CmdOutput::ok(esent(467, "SearchIndexer", EDB, "2026-10-14T10:00:00Z")),
    );
    m1.add_response(
        "EventID=1004 or EventID=1005",
        CmdOutput::ok(wse(1009, 2, t13)),
    );
    m1.add_response("(Level=1 or Level=2)", CmdOutput::ok(wse(1009, 2, t13)));
    let kept = SearchIndexModule::with_runner(nb, m1).with_registry(Arc::new(reg_s(Some(1))));
    assert_eq!(kept.scan(None).await.unwrap().len(), 1);
}
