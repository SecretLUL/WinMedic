use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::service::SERVICE_RUNNING;
use crate::utils::service::test_support::{
    ServiceManager, enumdepend_cryptsvc, enumdepend_cryptsvc_running, enumdepend_none,
    sc_qc_output, sc_query_output,
};
use crate::utils::test_tmp::TempDir;

const FAILED_STORE: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_failed_20_store.bin");
const INSTALLED: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const WU_SVC: &str = "{9482f4b4-e343-43b6-b170-9a65bc822c77}";

fn cache(tag: &str) -> TempDir {
    let d = TempDir::new(&format!("wu_{tag}"));
    d.write_file("sub/update.cab", vec![0u8; 1024]);
    d
}
fn cdirs(d: &TempDir) -> [PathBuf; 2] {
    let a = [d.join("SoftwareDistribution"), d.join("catroot2")];
    for x in &a {
        std::fs::create_dir_all(x).unwrap();
        std::fs::write(x.join("DataStore.edb"), b"x").unwrap();
    }
    a
}
fn iso(c: ModuleConfig, r: Arc<dyn CommandRunner>) -> WindowsUpdatesModule {
    WindowsUpdatesModule::with_runner(c, r)
        .with_download_dir(std::env::temp_dir().join("winmedic_wu_none"))
        .with_reboot_signals(Arc::new(RebootSignals::default))
}
fn mod_at(m: &MockCommandRunner, d: &TempDir) -> WindowsUpdatesModule {
    WindowsUpdatesModule::with_runner(ModuleConfig::default(), Arc::new(m.clone()))
        .with_download_dir(d.path().to_path_buf())
        .with_reboot_signals(Arc::new(RebootSignals::default))
}
fn svcs(before: u32, after: u32) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("net.exe", CmdOutput::ok(""));
    m.add_response("enumdepend wuauserv", CmdOutput::ok(enumdepend_none()));
    m.add_response("enumdepend bits", CmdOutput::ok(enumdepend_none()));
    m.add_response("enumdepend cryptsvc", CmdOutput::ok(enumdepend_cryptsvc()));
    for s in CACHE_SERVICES {
        let qb = CmdOutput::ok(sc_query_output(s, before));
        let qa = CmdOutput::ok(sc_query_output(s, after));
        m.add_response(format!("query {s}"), qb);
        m.add_response_after("net.exe start", format!("query {s}"), qa);
    }
    m
}
fn dec(b: &[u8]) -> String {
    crate::utils::decode::decode_output_in(b, crate::utils::decode::CodePage::Ansi)
}
fn fail_xml(code: &str) -> String {
    let mut x = dec(FAILED_STORE).replace(STORE_SERVICE, WU_SVC);
    for g in [
        "{8d2eb37a-ec42-47cd-bd49-0df3df4bbe34}",
        "{01e84f1c-8841-476e-8113-879c8e7a2ca7}",
        "{5ef639d5-48dd-4a53-86a6-c73766c99346}",
    ] {
        x = x.replace(g, "{a71d945c-a477-45f6-8f5d-3b4daab59c9d}");
    }
    x.replacen("0x80073d02", code, 1)
}
fn pe(x: &str) -> Vec<EventRecord> {
    crate::utils::event_xml::parse_events(x)
}

#[tokio::test]
async fn disabled_service_scan_repair_and_allowlist() {
    let m = MockCommandRunner::new();
    m.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", 4)));
    m.add_response("qc bits", CmdOutput::ok(sc_qc_output("bits", 2)));
    m.add_response("qc cryptsvc", CmdOutput::ok(sc_qc_output("cryptsvc", 2)));
    m.add_response("wevtutil.exe", CmdOutput::ok(""));
    let wu = iso(ModuleConfig::default(), Arc::new(m))
        .scan(None)
        .await
        .unwrap();
    let f = wu
        .iter()
        .find(|x| x.id == "wu_svc_disabled_wuauserv")
        .unwrap();
    assert_eq!(f.severity, Severity::Critical);

    let cases = [
        (3, SERVICE_RUNNING, true, "and started."),
        (3, SERVICE_STOPPED, true, "did not start"),
        (4, SERVICE_STOPPED, false, "still disabled"),
    ];
    for (qc, st, ok, sub) in cases {
        let rm = MockCommandRunner::new();
        rm.add_response("config wuauserv", CmdOutput::ok("OK"));
        rm.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", qc)));
        rm.add_response("net.exe start wuauserv", CmdOutput::ok(""));
        rm.add_response(
            "query wuauserv",
            CmdOutput::ok(sc_query_output("wuauserv", st)),
        );
        let r = iso(ModuleConfig::default(), Arc::new(rm))
            .fix("wu_svc_disabled_wuauserv", None)
            .await;
        assert!(r.is_ok() == ok && r.unwrap_or_else(|e| e).contains(sub));
    }
    for id in [
        "wu_svc_disabled_RemoteRegistry",
        "wu_svc_disabled_",
        "wu_svc_disabled_WUAUSERV",
    ] {
        let bm = MockCommandRunner::with_default_success();
        let md = iso(ModuleConfig::default(), Arc::new(bm.clone()));
        assert!(md.fix(id, None).await.is_err() && bm.executed().is_empty());
    }
}

#[test]
fn reboot_signals_and_failed_update_fixtures() {
    let d = RebootSignals::default();
    let s1 = RebootSignals {
        cbs_pending_entries: Some(0),
        ..d.clone()
    };
    let s2 = RebootSignals {
        cbs_pending_entries: Some(2),
        ..d.clone()
    };
    let s3 = RebootSignals {
        wu_reboot_required: true,
        ..d.clone()
    };
    let s4 = RebootSignals {
        pending_file_renames: 2,
        ..d.clone()
    };
    for (sig, w) in [(d, false), (s1, false), (s2, true), (s3, true), (s4, false)] {
        assert_eq!(pending_reboot_reason(&sig).is_some(), w);
    }
    assert!(reboot_pending_finding("windows_updates", "ev").advice_only);
    let live = read_reboot_signals();
    let exp = live.cbs_pending_entries.is_some_and(|n| n > 0) || live.wu_reboot_required;
    assert_eq!(pending_reboot_reason(&live).is_some(), exp);

    assert!(failing_updates(&pe(&dec(FAILED_STORE))).is_empty());
    let xml = fail_xml("0x800f081f");
    assert_eq!(failing_updates(&pe(&xml))[0].error_code, "0x800f081f");
    assert!(failing_updates(&pe(&xml[..xml.find("</Event>").unwrap() + 8])).is_empty());
    let mut evs = pe(&xml);
    let inst = dec(INSTALLED).replacen("2026-07-26T16:06:15.2191749Z", "2026-09-01T10:00:00Z", 1);
    evs.extend(pe(&inst));
    assert!(failing_updates(&evs).is_empty());
    assert_eq!(FailureCause::of("0x800F081F"), FailureCause::ComponentStore);
    let d_ev = failing_updates(&pe(&fail_xml("0x80070103")));
    assert!(failed_update_findings("windows_updates", &d_ev).is_empty());
    let u_ev = failing_updates(&pe(&fail_xml("0x80246007")));
    let r = &failed_update_findings("windows_updates", &u_ev)[0];
    assert_eq!(
        (r.id.as_str(), r.is_selected, r.deletes_files),
        (UPDATE_RESET, false, true)
    );
}

#[tokio::test]
async fn cache_clean_dependents_and_reset_rollback() {
    let c = cache("ok");
    let m = svcs(SERVICE_STOPPED, SERVICE_RUNNING);
    mod_at(&m, &c).fix("wu_cache_bloat", None).await.unwrap();
    assert_eq!(std::fs::read_dir(c.path()).unwrap().count(), 0);

    let c2 = cache("nostop");
    let m2 = svcs(SERVICE_RUNNING, SERVICE_RUNNING);
    assert!(mod_at(&m2, &c2).fix("wu_cache_bloat", None).await.is_err());
    assert!(c2.join("sub/update.cab").exists());
    let m3 = svcs(SERVICE_STOPPED, SERVICE_STOPPED);
    assert!(
        mod_at(&m3, &cache("ns"))
            .fix("wu_cache_bloat", None)
            .await
            .is_err()
    );

    let deps = [
        "wuauserv",
        "bits",
        "cryptsvc",
        "IsolationSession",
        "applockerfltr",
        "AppIDSvc",
    ];
    let scm = Arc::new(
        ServiceManager::running(&deps)
            .depends("cryptsvc", &deps[3..])
            .depends("AppIDSvc", &["applockerfltr"])
            .enumdepend("wuauserv", enumdepend_none())
            .enumdepend("bits", enumdepend_none())
            .enumdepend("cryptsvc", enumdepend_cryptsvc_running()),
    );
    let c4 = cache("deps");
    WindowsUpdatesModule::with_runner(ModuleConfig::default(), scm.clone())
        .with_download_dir(c4.path().to_path_buf())
        .with_reboot_signals(Arc::new(RebootSignals::default))
        .fix("wu_cache_bloat", None)
        .await
        .unwrap();
    assert_eq!(scm.net_commands().len(), 12);

    let bad = MockCommandRunner::new();
    bad.add_response("sc.exe", CmdOutput::failed(5, "d"));
    bad.add_response("wevtutil.exe", CmdOutput::failed(5, "d"));
    let bm = iso(ModuleConfig::default(), Arc::new(bad));
    bm.scan(None).await.unwrap();
    assert_eq!(
        bm.not_checked(),
        [SERVICE_NOT_CHECKED, FAILED_UPDATES_NOT_CHECKED]
    );

    let missing_svc = MockCommandRunner::new();
    missing_svc.add_response(
        "qc wuauserv",
        CmdOutput::failed(
            crate::utils::service::ERROR_SERVICE_DOES_NOT_EXIST,
            "not found",
        ),
    );
    missing_svc.add_response("qc bits", CmdOutput::ok(sc_qc_output("bits", 2)));
    missing_svc.add_response("qc cryptsvc", CmdOutput::ok(sc_qc_output("cryptsvc", 2)));
    missing_svc.add_response("wevtutil.exe", CmdOutput::ok(""));
    let mm = iso(ModuleConfig::default(), Arc::new(missing_svc));
    assert!(mm.scan(None).await.unwrap().is_empty());
    assert_eq!(mm.not_checked(), [SERVICE_NOT_CHECKED]);

    let rc = cache("reset");
    let dirs = cdirs(&rc);
    let prior = rc.join("SoftwareDistribution.winmedic-20260101-000000");
    std::fs::create_dir_all(&prior).unwrap();
    let rm = mod_at(&svcs(SERVICE_STOPPED, SERVICE_RUNNING), &rc).with_component_dirs(dirs.clone());
    rm.fix(UPDATE_RESET, None).await.unwrap();
    assert!(dirs.iter().all(|d| !d.exists()) && !prior.exists());

    // Zone A: rename failure rolls back, keeps prior backup, restarts inline.
    let fc = cache("rfail");
    let fdirs = cdirs(&fc);
    let keep = fc.join("SoftwareDistribution.winmedic-20260101-000000/keep.txt");
    std::fs::create_dir_all(keep.parent().unwrap()).unwrap();
    std::fs::write(&keep, b"k").unwrap();
    let _lock = std::fs::File::open(fdirs[1].join("DataStore.edb")).unwrap();
    let fm = svcs(SERVICE_STOPPED, SERVICE_STOPPED);
    let rf = mod_at(&fm, &fc).with_component_dirs(fdirs.clone());
    let err = rf.fix(UPDATE_RESET, None).await.unwrap_err();
    assert!(fdirs[0].exists() && fdirs[1].exists() && keep.exists());
    assert!(!err.is_empty());
    assert!(
        fm.executed()
            .iter()
            .any(|x| x.starts_with("net.exe start "))
    );
}
