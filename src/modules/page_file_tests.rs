use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::registry::InMemoryRegistryStore;

const MEMORY_MANAGEMENT: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_memory_management.bin");
const GIB: u64 = 1024 * 1024 * 1024;
const AUTOMATIC: &str = r"?:\pagefile.sys";
const ROOMY_DISK: &str = "C:|536870912000|268435456000";

fn reg_store(paging_files: &str) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    let line = format!("PagingFiles    REG_MULTI_SZ    {paging_files}");
    let text = decode_output(MEMORY_MANAGEMENT).replace(
        r"PagingFiles    REG_MULTI_SZ    ?:\pagefile.sys",
        line.trim_end(),
    );
    s.load_reg_query(&text, RegView::Default);
    s
}
fn mock_sys(pf: &str, usage: &str, setting: &str, disk: &str) -> PageFileModule {
    let m = MockCommandRunner::new();
    m.add_response("Win32_PageFileUsage", CmdOutput::ok(usage));
    m.add_response("Win32_PageFileSetting", CmdOutput::ok(setting));
    m.add_response("Win32_LogicalDisk", CmdOutput::ok(disk));
    PageFileModule::with_runner(Arc::new(m))
        .with_registry(Arc::new(reg_store(pf)))
        .with_ram(Arc::new(|| 16 * GIB))
}

#[test]
fn parsers_and_math_boundaries() {
    assert_eq!(PageFileModule::drive_letter(r"C:\pagefile.sys"), Some('c'));
    assert_eq!(PageFileModule::drive_letter(r"\\server\share"), None);
    let keys = registry::parse_reg_query(&decode_output(MEMORY_MANAGEMENT));
    let val = registry::find(&keys, MEMORY_MANAGEMENT_KEY, "PagingFiles").unwrap();
    assert_eq!(PageFileModule::multi_sz_entries(&val.data), vec![AUTOMATIC]);
    assert_eq!(
        PageFileModule::parse_volumes("C:|0|0\r\nD:|1000|400").len(),
        1
    );
    assert_eq!(PageFileModule::recommended_min_page_file_mb(32768), 4096);
    assert_eq!(PageFileModule::recommended_min_page_file_mb(0), 1024);
}

#[tokio::test]
async fn scan_disabled_low_space_and_fixed_size() {
    assert!(
        mock_sys(AUTOMATIC, r"C:\pagefile.sys|2048|512|900", "", ROOMY_DISK)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        mock_sys(AUTOMATIC, "", "", ROOMY_DISK)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );

    // Disabled severity follows RAM size.
    for (ram_gib, sev) in [
        (4, Severity::Critical),
        (32, Severity::Warning),
        (0, Severity::Warning),
    ] {
        let issues = mock_sys("", "", "", ROOMY_DISK)
            .with_ram(Arc::new(move || ram_gib * GIB))
            .scan(None)
            .await
            .unwrap();
        let i = issues.iter().find(|i| i.id == "pagefile_disabled").unwrap();
        assert_eq!((i.severity, i.is_selected), (sev, false));
    }

    // Low space is Critical advice_only.
    let low = mock_sys(
        AUTOMATIC,
        r"C:\pagefile.sys|2048|1800|2040",
        "",
        "C:|536870912000|314572800",
    )
    .scan(None)
    .await
    .unwrap();
    let li = low.iter().find(|i| i.id == "pagefile_low_space_c").unwrap();
    assert!(li.severity == Severity::Critical && li.advice_only && !li.is_selected);

    // Fixed page files judged together.
    let two_small = mock_sys(
        AUTOMATIC,
        r"C:\pagefile.sys|1024|400|500",
        "C:\\pagefile.sys|1024|1024\r\nD:\\pagefile.sys|2048|2048",
        ROOMY_DISK,
    )
    .with_ram(Arc::new(|| 32 * GIB))
    .scan(None)
    .await
    .unwrap();
    assert_eq!(
        two_small
            .iter()
            .filter(|i| i.id.starts_with("pagefile_fixed_size_"))
            .count(),
        2
    );

    let inv = mock_sys(
        AUTOMATIC,
        r"C:\pagefile.sys|1024|400|500",
        "C:\\pagefile.sys|2048|1024\r\nD:\\pagefile.sys|16384|16384",
        ROOMY_DISK,
    )
    .with_ram(Arc::new(|| 32 * GIB))
    .scan(None)
    .await
    .unwrap();
    assert_eq!(inv.len(), 1);
}

#[tokio::test]
async fn probe_failures_and_missing_key_contracts() {
    let m = MockCommandRunner::new();
    for cls in [
        "Win32_PageFileUsage",
        "Win32_PageFileSetting",
        "Win32_LogicalDisk",
    ] {
        m.add_response(cls, CmdOutput::with_output(1, "partial", "Access denied"));
    }
    let pm = PageFileModule::with_runner(Arc::new(m))
        .with_registry(Arc::new(reg_store(AUTOMATIC)))
        .with_ram(Arc::new(|| 16 * GIB));
    pm.scan(None).await.unwrap();
    assert_eq!(
        pm.not_checked(),
        [USAGE_NOT_CHECKED, LIMITS_NOT_CHECKED, DRIVES_NOT_CHECKED]
    );

    let bad = InMemoryRegistryStore::new();
    bad.fail_reads_matching("Memory Management", "Access denied");
    assert!(
        PageFileModule::with_runner(Arc::new(MockCommandRunner::new()))
            .with_registry(Arc::new(bad))
            .scan(None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn fix_readback_parse_and_injection_guards() {
    let ok = MockCommandRunner::new();
    ok.add_response(
        "Set-CimInstance",
        CmdOutput::ok("WAS|C:\\pagefile.sys|1024|2048\r\nNOW|C:\\pagefile.sys|0|0\r\n"),
    );
    let msg = PageFileModule::with_runner(Arc::new(ok.clone()))
        .fix("pagefile_fixed_size_c", None)
        .await
        .unwrap();
    assert!(msg.contains("1024-2048 MB"));
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&ok.executed()[0]).await,
        0
    );

    for bad_out in [
        "",
        "WAS|C:\\pagefile.sys|1024|2048\r\nNOW|C:\\pagefile.sys|1024|2048\r\n",
    ] {
        let m = MockCommandRunner::new();
        m.add_response("Set-CimInstance", CmdOutput::ok(bad_out));
        assert!(
            PageFileModule::with_runner(Arc::new(m))
                .fix("pagefile_fixed_size_c", None)
                .await
                .is_err()
        );
    }

    let auto_ok = MockCommandRunner::new();
    auto_ok.add_response("Win32_ComputerSystem", CmdOutput::ok("NOW|True\r\n"));
    PageFileModule::with_runner(Arc::new(auto_ok.clone()))
        .fix("pagefile_disabled", None)
        .await
        .unwrap();
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&auto_ok.executed()[0]).await,
        0
    );

    let guard = MockCommandRunner::with_default_success();
    let gm = PageFileModule::with_runner(Arc::new(guard.clone()));
    for hostile in [
        "pagefile_fixed_size_c:*'; Remove-Item C:\\Windows; '",
        "pagefile_fixed_size_cd",
        "pagefile_fixed_size_4",
    ] {
        assert!(gm.fix(hostile, None).await.is_err());
    }
    assert!(guard.executed().is_empty());
}
