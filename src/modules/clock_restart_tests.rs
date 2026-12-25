use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::registry::{InMemoryRegistryStore, RegData, RegView};
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

const STRIPCHART: &[u8] = include_bytes!("../../tests/fixtures/console/w32tm_stripchart_de.bin");
const UNREACHABLE: &[u8] =
    include_bytes!("../../tests/fixtures/console/w32tm_stripchart_unreachable_de.bin");
const RESYNC_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/w32tm_resync_denied_de.bin");
const SESSION_POWER: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_session_manager_power.bin");
const POWER: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_power.bin");

fn stripchart(offset: &str) -> String {
    decode_output(STRIPCHART).replace("+02.2742473s", offset)
}
fn reg_store(fast: bool, policy: Option<u32>) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    let v = if fast { "0x1" } else { "0x0" };
    let sp = decode_output(SESSION_POWER).replace(
        "HiberbootEnabled    REG_DWORD    0x0",
        &format!("HiberbootEnabled    REG_DWORD    {v}"),
    );
    s.load_reg_query(&sp, RegView::Default);
    s.load_reg_query(&decode_output(POWER), RegView::Default);
    if let Some(p) = policy {
        s.insert_dword(FAST_STARTUP_POLICY_KEY, "HiberbootEnabled", p);
    }
    s
}
fn mod_cfg(
    m: &MockCommandRunner,
    s: &InMemoryRegistryStore,
    days: u64,
    backup: bool,
) -> ClockRestartModule {
    ClockRestartModule::with_runner(
        ModuleConfig {
            auto_backup_registry: backup,
            ..ModuleConfig::default()
        },
        Arc::new(m.clone()),
    )
    .with_registry(Arc::new(s.clone()))
    .with_uptime(Arc::new(move || {
        Some(Duration::from_secs(days * 86_400 + 3_600))
    }))
}
fn clock_mock(start_type: u32, resync: CmdOutput, after: &str) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response(
        "sc.exe qc",
        CmdOutput::ok(sc_qc_output("W32Time", start_type)),
    );
    m.add_response(
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_STOPPED)),
    );
    m.add_response_after(
        "net.exe start W32Time",
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_RUNNING)),
    );
    m.add_response("net.exe start W32Time", CmdOutput::ok(""));
    m.add_response("/resync", resync);
    m.add_response("/stripchart", CmdOutput::ok(stripchart("+185.0000000s")));
    m.add_response_after("/resync", "/stripchart", CmdOutput::ok(stripchart(after)));
    m
}

#[test]
fn fixtures_parse_stripchart() {
    assert_eq!(
        parse_stripchart_offset(&decode_output(STRIPCHART)),
        Some(2.2742473)
    );
    assert_eq!(parse_stripchart_offset(&decode_output(UNREACHABLE)), None);
    assert_eq!(
        parse_stripchart_offset(&stripchart("-125.5000000s")),
        Some(-125.5)
    );
}

#[tokio::test]
async fn scan_clock_and_restart_matrix() {
    for (offset, want) in [
        ("+02.2742473s", None),
        ("+185.0000000s", Some(Severity::Warning)),
        ("-7500.0000000s", Some(Severity::Critical)),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("/stripchart", CmdOutput::ok(stripchart(offset)));
        let issues = mod_cfg(&m, &reg_store(false, None), 3, false)
            .scan(None)
            .await
            .unwrap();
        assert_eq!(
            issues
                .iter()
                .find(|i| i.id == "clock_offset")
                .map(|i| i.severity),
            want
        );
    }
    let unreach = MockCommandRunner::new();
    unreach.add_response("/stripchart", CmdOutput::ok(decode_output(UNREACHABLE)));
    let m = mod_cfg(&unreach, &reg_store(false, None), 0, false);
    assert!(m.scan(None).await.unwrap().is_empty());
    assert_eq!(m.not_checked(), [CLOCK_NOT_CHECKED]);

    for (fast, pol, sev, advice) in [
        (true, None, Severity::Warning, false),
        (false, Some(1), Severity::Info, true),
        (false, None, Severity::Info, true),
    ] {
        let mc = MockCommandRunner::new();
        mc.add_response("/stripchart", CmdOutput::ok(stripchart("+02.2742473s")));
        let issues = mod_cfg(&mc, &reg_store(fast, pol), 20, false)
            .scan(None)
            .await
            .unwrap();
        let i = issues.iter().find(|i| i.id == RESTART_OVERDUE).unwrap();
        assert_eq!(
            (i.severity, i.advice_only, i.is_selected),
            (sev, advice, false)
        );
    }
}

#[tokio::test]
async fn fix_restart_backup_policy_and_readback_gates() {
    let dir = TempDir::new("clock_backup_ok");
    let store = reg_store(true, None);
    let m = mod_cfg(&MockCommandRunner::new(), &store, 20, true)
        .with_backup_dir(dir.path().to_path_buf());
    m.fix(RESTART_OVERDUE, None).await.unwrap();
    assert!(!store.recorded_exports().is_empty());
    assert_eq!(
        store.get_value_sync(SESSION_POWER_KEY, "HiberbootEnabled", RegView::Default),
        Some(RegData::Dword(0))
    );

    let dir_f = TempDir::new("clock_backup_fail");
    let sf = reg_store(true, None);
    sf.fail_exports_matching("Session Manager", "Access is denied.");
    let err = mod_cfg(&MockCommandRunner::new(), &sf, 20, true)
        .with_backup_dir(dir_f.path().to_path_buf())
        .fix(RESTART_OVERDUE, None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:") && sf.recorded_writes().is_empty());

    let pol = reg_store(false, Some(1));
    assert!(
        mod_cfg(&MockCommandRunner::new(), &pol, 20, false)
            .fix(RESTART_OVERDUE, None)
            .await
            .is_err()
    );
    assert!(pol.recorded_writes().is_empty());
}

#[tokio::test]
async fn fix_clock_service_and_resync_contracts() {
    let ok_m = clock_mock(3, CmdOutput::ok(""), "+00.0123000s");
    assert!(
        mod_cfg(&ok_m, &reg_store(false, None), 0, false)
            .fix("clock_offset", None)
            .await
            .is_ok()
    );

    let denied = CmdOutput::with_output(5, decode_output(RESYNC_DENIED), "");
    let den_m = clock_mock(3, denied, "+185.0000000s");
    let err = mod_cfg(&den_m, &reg_store(false, None), 0, false)
        .fix("clock_offset", None)
        .await
        .unwrap_err();
    assert!(err.contains("0x80070005") && err.contains("5"));

    let dis = clock_mock(4, CmdOutput::ok(""), "+00.0123000s");
    assert!(
        mod_cfg(&dis, &reg_store(false, None), 0, false)
            .fix("clock_offset", None)
            .await
            .is_err()
    );
    assert!(!dis.executed().iter().any(|c| c.contains("/resync")));

    let no_start = clock_mock(3, CmdOutput::ok(""), "+00.0123000s");
    no_start.add_response(
        "sc.exe query",
        CmdOutput::ok(sc_query_output("W32Time", service::SERVICE_STOPPED)),
    );
    let cfg = ModuleConfig {
        auto_backup_registry: false,
        auto_restart_services: false,
        ..ModuleConfig::default()
    };
    let m = ClockRestartModule::with_runner(cfg, Arc::new(no_start.clone()));
    assert!(m.fix("clock_offset", None).await.is_err());
    assert!(!no_start.executed().iter().any(|c| c.contains("/resync")));
}
