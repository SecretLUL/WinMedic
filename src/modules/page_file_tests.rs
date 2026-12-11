use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;

// Captured on a German Windows 11; see tests/fixtures/README.md.
const MEMORY_MANAGEMENT: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_memory_management.bin");

const GIB: u64 = 1024 * 1024 * 1024;

/// "Automatically manage paging file size for all drives", as captured.
const AUTOMATIC: &str = r"?:\pagefile.sys";

/// The captured Memory Management key with `PagingFiles` set to `data`.
fn memory_management(data: &str) -> String {
    let line = format!("PagingFiles    REG_MULTI_SZ    {data}");
    decode_output(MEMORY_MANAGEMENT).replace(
        r"PagingFiles    REG_MULTI_SZ    ?:\pagefile.sys",
        line.trim_end(),
    )
}

/// Wire up the four probes a scan makes. The registry key and each CIM
/// class have a distinct name, which is what the mock matches on.
fn mock_system(
    paging_files: &str,
    usage: &str,
    setting: &str,
    logical_disk: &str,
) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Memory Management",
        CmdOutput::ok(memory_management(paging_files)),
    );
    mock.add_response("Win32_PageFileUsage", CmdOutput::ok(usage));
    mock.add_response("Win32_PageFileSetting", CmdOutput::ok(setting));
    mock.add_response("Win32_LogicalDisk", CmdOutput::ok(logical_disk));
    mock
}

/// The module on a machine with `ram_gib` of RAM.
fn module(mock: MockCommandRunner, ram_gib: u64) -> PageFileModule {
    PageFileModule::with_runner(Arc::new(mock)).with_ram(Arc::new(move || ram_gib * GIB))
}

/// A 500 GB volume with 250 GB free.
const ROOMY_DISK: &str = "C:|536870912000|268435456000";

#[test]
fn a_drive_letter_is_only_read_from_a_well_formed_path() {
    assert_eq!(PageFileModule::drive_letter(r"C:\pagefile.sys"), Some('c'));
    assert_eq!(PageFileModule::drive_letter("D:"), Some('d'));
    assert_eq!(PageFileModule::drive_letter(r"\\server\share"), None);
    assert_eq!(PageFileModule::drive_letter("4:"), None);
    assert_eq!(PageFileModule::drive_letter(""), None);
}

#[test]
fn the_configured_page_files_are_read_from_the_captured_key() {
    let keys = registry::parse_reg_query(&decode_output(MEMORY_MANAGEMENT));
    let value = registry::find(&keys, MEMORY_MANAGEMENT_KEY, "PagingFiles").unwrap();
    assert_eq!(value.kind, "REG_MULTI_SZ");
    assert_eq!(
        PageFileModule::multi_sz_entries(&value.data),
        vec![AUTOMATIC]
    );

    // `reg` joins the entries of a REG_MULTI_SZ with a literal `\0`.
    assert_eq!(
        PageFileModule::multi_sz_entries(r"C:\pagefile.sys 0 0\0D:\pagefile.sys 1024 4096"),
        vec![r"C:\pagefile.sys 0 0", r"D:\pagefile.sys 1024 4096"]
    );
    assert!(PageFileModule::multi_sz_entries("").is_empty());
}

#[test]
fn a_volume_without_a_capacity_is_dropped_rather_than_divided_by() {
    // Reporting 0 % free for a volume of unknown size would be a fabricated
    // number, and the percentage calculation would divide by zero.
    let volumes = PageFileModule::parse_volumes("C:|0|0\r\nD:|1000|400");
    assert_eq!(volumes.len(), 1);
    assert_eq!(volumes[0].device_id, "D:");
    assert_eq!(volumes[0].free_bytes, 400);
}

#[test]
fn the_recommended_minimum_never_drops_below_the_floor() {
    // An eighth of RAM once there is enough of it...
    assert_eq!(PageFileModule::recommended_min_page_file_mb(32768), 4096);
    // ...and the floor on a small machine, where RAM/8 would be tiny.
    assert_eq!(PageFileModule::recommended_min_page_file_mb(4096), 1024);
    assert_eq!(PageFileModule::recommended_min_page_file_mb(0), 1024);
}

#[tokio::test]
async fn a_healthy_machine_produces_no_findings() {
    let module = module(
        mock_system(AUTOMATIC, r"C:\pagefile.sys|2048|512|900", "", ROOMY_DISK),
        16,
    );

    module.not_checked.push("From the scan before.");
    assert!(module.scan(None).await.unwrap().is_empty());
    // It got through everything: no note, and the last scan's is gone.
    assert!(module.not_checked().is_empty());
}

#[tokio::test]
async fn a_disabled_page_file_on_a_small_machine_is_critical() {
    // 4 GB of RAM and no page file set up on any drive.
    let module = module(mock_system("", "", "", ROOMY_DISK), 4);

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "pagefile_disabled")
        .expect("a machine with no page file must be reported");

    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(
        !issue.is_selected,
        "a reboot-level change is never unattended"
    );
    assert_eq!(issue.benefit, Some(RepairBenefit::Memory));
    assert!(issue.fix_steps.iter().any(|s| s.contains("Restart")));
}

#[tokio::test]
async fn the_severity_follows_the_ram_size() {
    let issues = module(mock_system("", "", "", ROOMY_DISK), 32)
        .scan(None)
        .await
        .unwrap();
    let issue = issues.iter().find(|i| i.id == "pagefile_disabled").unwrap();
    assert_eq!(
        issue.severity,
        Severity::Warning,
        "32 GB of RAM go a long way"
    );
    assert!(issue.technical_details.contains("PagingFiles: (empty)"));
}

/// A RAM size that could not be read is 0. The missing page file is
/// still reported, but not as critical "at this RAM size".
#[tokio::test]
async fn a_ram_size_that_is_not_known_is_not_a_small_one() {
    let issues = module(mock_system("", "", "", ROOMY_DISK), 0)
        .scan(None)
        .await
        .unwrap();
    let issue = issues.iter().find(|i| i.id == "pagefile_disabled").unwrap();
    assert_eq!(issue.severity, Severity::Warning);
    assert!(!issue.description.contains("At this RAM size"));
}

#[test]
fn this_machine_knows_its_ram_size() {
    assert!(real_ram()() > GIB);
}

#[tokio::test]
async fn an_absent_page_file_under_automatic_management_is_not_reported() {
    // Windows creates it at boot; an empty usage list here is a transient
    // reading, not a configuration fault to act on.
    let module = module(mock_system(AUTOMATIC, "", "", ROOMY_DISK), 16);

    assert!(module.scan(None).await.unwrap().is_empty());
}

/// #338: a probe that failed was taken as an empty answer, without a
/// step. The window is told which part that cost.
#[tokio::test]
async fn probes_that_failed_are_told_to_the_window() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Memory Management",
        CmdOutput::ok(decode_output(MEMORY_MANAGEMENT)),
    );
    for class in [
        "Win32_PageFileUsage",
        "Win32_PageFileSetting",
        "Win32_LogicalDisk",
    ] {
        mock.add_response(class, CmdOutput::failed(1, "Access denied"));
    }
    let module = module(mock, 16);
    module.scan(None).await.unwrap();
    assert_eq!(
        module.not_checked(),
        [USAGE_NOT_CHECKED, LIMITS_NOT_CHECKED, DRIVES_NOT_CHECKED]
    );
}

/// A non-zero exit code with partial stdout is still a failure, not a valid probe.
#[tokio::test]
async fn failed_probe_with_non_empty_stdout_still_marks_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Memory Management",
        CmdOutput::ok(decode_output(MEMORY_MANAGEMENT)),
    );
    mock.add_response(
        "Win32_PageFileUsage",
        CmdOutput::with_output(1, "partial output", "WMI crashed"),
    );
    mock.add_response("Win32_PageFileSetting", CmdOutput::ok(""));
    mock.add_response("Win32_LogicalDisk", CmdOutput::ok(ROOMY_DISK));

    let module = module(mock, 16);
    module.scan(None).await.unwrap();
    assert_eq!(module.not_checked(), [USAGE_NOT_CHECKED]);
}

#[tokio::test]
async fn a_missing_value_is_not_read_as_an_empty_one() {
    // Without `PagingFiles` nothing says whether a page file is set up, so
    // claiming there is none would be fabricated.
    let without_value: String = decode_output(MEMORY_MANAGEMENT)
        .lines()
        .filter(|line| !line.contains("PagingFiles"))
        .map(|line| format!("{line}\r\n"))
        .collect();
    let mock = MockCommandRunner::new();
    mock.add_response("Memory Management", CmdOutput::ok(without_value));
    mock.add_response("Win32_PageFileUsage", CmdOutput::ok(""));
    mock.add_response("Win32_PageFileSetting", CmdOutput::ok(""));
    mock.add_response("Win32_LogicalDisk", CmdOutput::ok(ROOMY_DISK));

    let module = module(mock, 4);
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == "pagefile_disabled"));
    // #338: the window is told, the log line is gone with the scan.
    assert_eq!(module.not_checked(), [PAGE_FILE_NOT_CHECKED]);
}

#[tokio::test]
async fn a_page_file_on_a_full_volume_is_reported_but_never_auto_fixed() {
    // 500 GB volume with 300 MB free.
    let module = module(
        mock_system(
            AUTOMATIC,
            r"C:\pagefile.sys|2048|1800|2040",
            "",
            "C:|536870912000|314572800",
        ),
        16,
    );

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "pagefile_low_space_c")
        .expect("the full volume must be reported");

    assert_eq!(issue.severity, Severity::Critical);
    assert!(
        issue.advice_only,
        "which files to delete is not WinMedic's call"
    );
    assert!(!issue.is_selected);
}

#[tokio::test]
async fn a_volume_with_room_to_spare_is_not_flagged() {
    // 1 TiB with 128 GiB free — 12.5 %, chosen as an exact binary fraction
    // so the comparison does not hinge on f64 rounding.
    let module = module(
        mock_system(
            AUTOMATIC,
            r"C:\pagefile.sys|2048|512|900",
            "",
            "C:|1099511627776|137438953472",
        ),
        16,
    );

    assert!(module.scan(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_percentage_rule_fires_even_with_gigabytes_still_free() {
    // 1 TiB with 64 GiB free — 6.25 %. Far above the absolute floor, so
    // only the proportional threshold can catch this one. With 32 GB of
    // RAM the page file may grow to 96 GB, more than is free.
    let scan = |disk: &'static str, ram_gib: u64| async move {
        let usage = r"C:\pagefile.sys|2048|512|900";
        module(mock_system(AUTOMATIC, usage, "", disk), ram_gib)
            .scan(None)
            .await
            .unwrap()
    };
    const TIB_64_GIB_FREE: &str = "C:|1099511627776|68719476736";

    // With 16 GB it stops at 48 GB: 64 GiB free is room enough.
    assert!(scan(TIB_64_GIB_FREE, 16).await.is_empty());
    // 2 TB with 180 GB free, 9 %: no page file grows that far.
    assert!(scan("C:|2000000000000|180000000000", 16).await.is_empty());
    assert_eq!(
        page_file_growth_limit_mb(16 * 1024, 2_000_000_000_000),
        48 * 1024
    );
    assert_eq!(page_file_growth_limit_mb(1024, 2_000_000_000_000), 4096);
    // An eighth of a 64 GiB volume.
    assert_eq!(page_file_growth_limit_mb(16 * 1024, 64 * GIB), 8 * 1024);

    let issues = scan(TIB_64_GIB_FREE, 32).await;
    let issue = issues
        .iter()
        .find(|i| i.id == "pagefile_low_space_c")
        .expect("6.25 % free must be reported");

    assert_eq!(
        issue.severity,
        Severity::Warning,
        "64 GiB free is tight, not critical"
    );
}

#[tokio::test]
async fn an_undersized_fixed_limit_is_reported() {
    // 16 GB of RAM wants at least 2048 MB; this file stops at 512.
    let module = module(
        mock_system(
            AUTOMATIC,
            r"C:\pagefile.sys|512|400|500",
            r"C:\pagefile.sys|512|512",
            ROOMY_DISK,
        ),
        16,
    );

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "pagefile_fixed_size_c")
        .expect("the undersized limit must be reported");

    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(!issue.is_selected);
    assert_eq!(issue.benefit, Some(RepairBenefit::Memory));
    assert!(issue.technical_details.contains("Recommended minimum"));
}

/// #275. Windows can commit what all page files hold together. A small
/// fixed file for crash dumps next to a large one is no finding; two
/// small ones are, and a system-managed one beside a small one is not.
#[tokio::test]
async fn fixed_page_files_are_judged_together() {
    let scan = |settings: &'static str| async move {
        let usage = r"C:\pagefile.sys|1024|400|500";
        let module = module(mock_system(AUTOMATIC, usage, settings, ROOMY_DISK), 32);
        let issues = module.scan(None).await.unwrap();
        issues
            .into_iter()
            .filter(|i| i.id.starts_with("pagefile_fixed_size_"))
            .collect::<Vec<_>>()
    };

    // 32 GB of RAM calls for 4096 MB.
    let small_and_large = "C:\\pagefile.sys|1024|1024\r\nD:\\pagefile.sys|16384|16384";
    assert!(scan(small_and_large).await.is_empty());

    let two_small = "C:\\pagefile.sys|1024|1024\r\nD:\\pagefile.sys|2048|2048";
    let issues = scan(two_small).await;
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["pagefile_fixed_size_c", "pagefile_fixed_size_d"]);
    assert!(
        issues[0]
            .description
            .contains("3072 MB with the other page files"),
        "{}",
        issues[0].description
    );

    let small_and_managed = "C:\\pagefile.sys|1024|1024\r\nD:\\pagefile.sys|0|0";
    assert!(scan(small_and_managed).await.is_empty());

    // An unusable range is one whatever the others hold.
    let inverted_and_large = "C:\\pagefile.sys|2048|1024\r\nD:\\pagefile.sys|16384|16384";
    let issues = scan(inverted_and_large).await;
    assert_eq!(issues.len(), 1);
    assert!(issues[0].title.contains("Invalid"));
}

#[tokio::test]
async fn an_inverted_range_is_reported_even_when_the_maximum_is_generous() {
    // 8 GB maximum is plenty for 16 GB of RAM, but it is below the initial
    // size, so the range itself is unusable.
    let module = module(
        mock_system(
            AUTOMATIC,
            r"C:\pagefile.sys|8192|400|500",
            r"C:\pagefile.sys|16384|8192",
            ROOMY_DISK,
        ),
        16,
    );

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "pagefile_fixed_size_c")
        .expect("an inverted range must be reported");

    assert!(issue.description.contains("below its initial size"));
    assert!(
        issue.title.contains("Invalid"),
        "a generous but inverted range is not an undersized one: {}",
        issue.title
    );
}

#[tokio::test]
async fn a_system_managed_setting_is_left_alone() {
    // Both sizes at zero is exactly what "system managed" looks like here.
    let module = module(
        mock_system(
            AUTOMATIC,
            r"C:\pagefile.sys|2048|512|900",
            r"C:\pagefile.sys|0|0",
            ROOMY_DISK,
        ),
        16,
    );

    assert!(module.scan(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_fix_hands_the_named_volume_back_to_windows() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Set-CimInstance",
        CmdOutput::ok("WAS|C:\\pagefile.sys|1024|2048\r\nNOW|C:\\pagefile.sys|0|0\r\n"),
    );
    let module = PageFileModule::with_runner(Arc::new(mock.clone()));

    let result = module.fix("pagefile_fixed_size_c", None).await.unwrap();
    assert!(result.contains("system managed"));
    // The old sizes are the way back.
    assert!(result.contains("fixed at 1024-2048 MB"), "{result}");
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&mock.executed()[0]).await,
        0
    );

    // Nothing matched: what the script prints on a PC whose page files
    // Windows manages, as on the development PC. That was "success".
    let nothing = MockCommandRunner::new();
    nothing.add_response("Set-CimInstance", CmdOutput::ok(""));
    let err = PageFileModule::with_runner(Arc::new(nothing))
        .fix("pagefile_fixed_size_c", None)
        .await
        .unwrap_err();
    assert!(err.contains("Nothing was changed"), "{err}");

    // Set, and still fixed when read again.
    let unchanged = MockCommandRunner::new();
    unchanged.add_response(
        "Set-CimInstance",
        CmdOutput::ok("WAS|C:\\pagefile.sys|1024|2048\r\nNOW|C:\\pagefile.sys|1024|2048\r\n"),
    );
    let err = PageFileModule::with_runner(Arc::new(unchanged))
        .fix("pagefile_fixed_size_c", None)
        .await
        .unwrap_err();
    assert!(err.contains("not system managed"), "{err}");

    let executed = mock.executed().join("\n");
    assert!(executed.contains("Win32_PageFileSetting"));
    assert!(executed.contains("'C:*'"));
    assert!(executed.contains("InitialSize=0; MaximumSize=0"));
}

#[tokio::test]
async fn the_fix_re_enables_automatic_management_and_reads_back() {
    let mock = MockCommandRunner::new();
    mock.add_response("Win32_ComputerSystem", CmdOutput::ok("NOW|True\r\n"));
    let module = PageFileModule::with_runner(Arc::new(mock.clone()));

    let result = module.fix("pagefile_disabled", None).await.unwrap();
    assert!(result.contains("Automatic page file management enabled"));
    let executed = mock.executed().join("\n");
    assert!(executed.contains("AutomaticManagedPagefile=$true"));
    assert!(executed.contains("-ErrorAction Stop"));
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&mock.executed()[0]).await,
        0
    );

    // Empty pipeline must fail rather than reporting false success.
    let empty = MockCommandRunner::new();
    empty.add_response("Win32_ComputerSystem", CmdOutput::ok(""));
    let err = PageFileModule::with_runner(Arc::new(empty))
        .fix("pagefile_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("returned no instance"), "{err}");

    // Read-back returning False must fail.
    let still_off = MockCommandRunner::new();
    still_off.add_response("Win32_ComputerSystem", CmdOutput::ok("NOW|False\r\n"));
    let err = PageFileModule::with_runner(Arc::new(still_off))
        .fix("pagefile_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("still disabled"), "{err}");
}

#[tokio::test]
async fn a_malformed_drive_suffix_is_refused_rather_than_interpolated() {
    let mock = MockCommandRunner::with_default_success();
    let module = PageFileModule::with_runner(Arc::new(mock.clone()));

    for hostile in [
        "pagefile_fixed_size_c:*'; Remove-Item C:\\Windows; '",
        "pagefile_fixed_size_cd",
        "pagefile_fixed_size_",
        "pagefile_fixed_size_4",
    ] {
        let err = module.fix(hostile, None).await.unwrap_err();
        assert!(err.contains("Unknown issue id"), "accepted: {}", hostile);
    }
    assert!(
        mock.executed().is_empty(),
        "a rejected id must reach no command"
    );
}

#[tokio::test]
async fn a_failing_repair_is_reported_as_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Win32_ComputerSystem",
        CmdOutput::failed(1, "Access denied."),
    );
    let module = PageFileModule::with_runner(Arc::new(mock));

    let err = module.fix("pagefile_disabled", None).await.unwrap_err();
    assert!(err.contains("Access denied."));
}

#[tokio::test]
async fn a_configuration_query_that_fails_fails_the_module() {
    // `reg` could not be run at all: nothing is known about the page files.
    let mock = MockCommandRunner::new();
    mock.add_response("Win32_PageFileUsage", CmdOutput::ok(""));
    let err = module(mock, 16).scan(None).await.unwrap_err();
    assert!(err.contains("could not be read"), "{err}");
}

#[tokio::test]
async fn a_missing_key_judges_nothing_and_fails_nothing() {
    // Distinct from the case above: `reg` ran and said the key does not
    // exist (exit code 1, translated text). The other checks still run.
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Memory Management",
        CmdOutput::failed(
            1,
            "FEHLER: Der angegebene Registrierungsschlüssel bzw. Wert wurde nicht gefunden.",
        ),
    );
    mock.add_response(
        "Win32_PageFileUsage",
        CmdOutput::ok(r"C:\pagefile.sys|2048|1800|2040"),
    );
    mock.add_response("Win32_PageFileSetting", CmdOutput::ok(""));
    mock.add_response(
        "Win32_LogicalDisk",
        CmdOutput::ok("C:|536870912000|314572800"),
    );

    let issues = module(mock, 16).scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == "pagefile_disabled"));
    assert!(issues.iter().any(|i| i.id == "pagefile_low_space_c"));
}

#[tokio::test]
async fn the_page_file_check_asks_wmi_nothing_it_cannot_do_without() {
    // Every CIM query failing costs the checks that need it, never the
    // disabled-page-file finding and never the module.
    let mock = MockCommandRunner::new();
    mock.add_response("Memory Management", CmdOutput::ok(memory_management("")));
    for class in [
        "Win32_PageFileUsage",
        "Win32_PageFileSetting",
        "Win32_LogicalDisk",
    ] {
        mock.add_response(class, CmdOutput::failed(1, "Timeout"));
    }

    let issues = module(mock.clone(), 4).scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "pagefile_disabled"));
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Win32_ComputerSystem")),
        "the scan must not depend on Win32_ComputerSystem"
    );
}
