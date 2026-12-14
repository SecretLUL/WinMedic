use super::*;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::test_tmp::TempDir;

/// Real German Windows 11 `powercfg /query SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX`
/// output formatted with the given AC and DC hex percentages.
fn powercfg_de(ac_pct: u32, dc_pct: u32) -> String {
    format!(
        "GUID des Energieschemas: 381b4222-f694-41f0-9685-ff5bb260df2e  (Ausbalanciert)\r\n\
           GUID-Alias: SCHEME_BALANCED\r\n\
           GUID der Untergruppe: 54533251-82be-4824-96c1-47b60b740d00  (Prozessorenergieverwaltung)\r\n\
             GUID-Alias: SUB_PROCESSOR\r\n\
             GUID der Energieeinstellung: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximaler Leistungszustand des Prozessors)\r\n\
               GUID-Alias: PROCTHROTTLEMAX\r\n\
               Minimum der möglichen Einstellung: 0x00000000\r\n\
               Maximum der möglichen Einstellung: 0x00000064\r\n\
               Schrittweise Erhöhung der möglichen Einstellungen: 0x00000001\r\n\
               Einheiten der möglichen Einstellungen: %\r\n\
             Index der aktuellen Wechselstromeinstellung: 0x{ac_pct:08x}\r\n\
             Index der aktuellen Gleichstromeinstellung: 0x{dc_pct:08x}\r\n"
    )
}

fn empty_event_response(mock: &MockCommandRunner) {
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(100, 100)));
}

// Captured on a German Windows 11 whose crashes began on 26 July; see
// tests/fixtures/README.md.
const JULY_CRASHES: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");
const JULY_UPDATES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const JULY_SERVICES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const JULY_PROGRAMS: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const OLDEST_EVENT: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_system_oldest_event.bin");

/// The capture machine's logs, its System & Application logs beginning at `log_start`.
fn july(log_start: &[u8]) -> MockCommandRunner {
    let ansi = |bytes| CmdOutput::ok(decode_output_in(bytes, CodePage::Ansi));
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=19 and", ansi(JULY_UPDATES));
    mock.add_response("EventID=7045", ansi(JULY_SERVICES));
    mock.add_response("EventID=1033", ansi(JULY_PROGRAMS));
    mock.add_response("/rd:false", ansi(log_start));
    mock.add_response("EventID=41", ansi(JULY_CRASHES));
    mock
}

async fn what_changed(tag: &str, mock: MockCommandRunner) -> Option<Issue> {
    let dir = TempDir::new(&format!("dmp_{tag}"));
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");
    issues.into_iter().find(|i| i.id == "crash_what_changed")
}

#[tokio::test]
async fn the_week_before_the_first_crash_is_laid_out() {
    let issue = what_changed("timeline_week", july(OLDEST_EVENT))
        .await
        .expect("changes before 26 July");
    assert!(issue.advice_only && !issue.is_selected);
    let details = &issue.technical_details;
    assert!(details.contains("New driver: BEDaisy ("), "{details}");
    assert!(
        details.contains("Windows update: Sicherheitsupdate für Microsoft Visual C++ 2010"),
        "{details}"
    );
    assert!(!details.contains("KB2267602"), "{details}");
    assert!(!details.contains("MagicianSataModeReader"), "{details}");
    assert!(
        issue
            .fix_steps
            .iter()
            .any(|step| step.starts_with("Uninstall an update")),
        "{:?}",
        issue.fix_steps
    );
}

/// A System or Application log that begins inside the week cannot tell a new
/// driver/program from one registered again, so it names none.
#[tokio::test]
async fn a_short_log_names_no_driver_or_program_new() {
    let issue = what_changed("timeline_short_log", july(JULY_CRASHES))
        .await
        .expect("updates are still changes");
    assert!(
        !issue.technical_details.contains("New driver"),
        "{}",
        issue.technical_details
    );
    assert!(
        !issue.technical_details.contains("Program installed"),
        "{}",
        issue.technical_details
    );
}

/// The development PC's restore points, 249 to 255 on 8 and 9 October;
/// see tests/fixtures/README.md.
const RESTORE_POINTS: &str =
    include_str!("../../tests/fixtures/console/powershell_restore_points.txt");

/// The July logs with the crash series moved to 9 and 10 October, its
/// first crash to 14:02 UTC: after restore point 253 (11:33 UTC), before
/// 254 (15:38 UTC). The July changes are then weeks older than it.
fn october() -> MockCommandRunner {
    let ansi = |bytes| decode_output_in(bytes, CodePage::Ansi);
    let crashes = ansi(JULY_CRASHES)
        .replace("2026-07-26T20:02", "2026-10-09T14:02")
        .replace("2026-07-27T", "2026-10-10T");
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=19 and", CmdOutput::ok(ansi(JULY_UPDATES)));
    mock.add_response("EventID=7045", CmdOutput::ok(ansi(JULY_SERVICES)));
    mock.add_response("EventID=1033", CmdOutput::ok(ansi(JULY_PROGRAMS)));
    mock.add_response("/rd:false", CmdOutput::ok(ansi(OLDEST_EVENT)));
    mock.add_response("EventID=41", CmdOutput::ok(crashes));
    mock
}

/// No change in the week before, but restore point 253 from the morning
/// of the first crash: System Restore to it is the advice.
#[tokio::test]
async fn the_restore_point_from_before_the_first_crash_is_named() {
    let mock = october();
    mock.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RESTORE_POINTS));
    let issue = what_changed("timeline_restore_point", mock)
        .await
        .expect("point 253 is older than the first crash");
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.title, "A restore point from before the crashes began");
    let when = DateTime::parse_from_rfc3339("2026-10-09T11:33:42Z")
        .unwrap()
        .with_timezone(&Local)
        .format("%d %b %Y, %H:%M")
        .to_string();
    let details = &issue.technical_details;
    assert!(
        details.contains(&format!(
            "Restore point before it: {when}  WinMedic Auto-Restore Point (before repairs)"
        )),
        "{details}"
    );
    assert!(!details.contains("Windows update"), "{details}");
    assert_eq!(
        issue.fix_steps,
        [format!(
            "Go back to before the crashes: System Restore (rstrui.exe) -> choose the point of {when}, \"WinMedic Auto-Restore Point (before repairs)\""
        )]
    );
}

/// The same series without a readable list of restore points (it takes
/// Administrator): nothing to name, so no timeline.
#[tokio::test]
async fn an_unreadable_restore_point_list_changes_nothing() {
    let mock = october();
    mock.add_response(
        "Get-ComputerRestorePoint",
        CmdOutput::with_output(1, RESTORE_POINTS, "Access denied"),
    );
    assert_eq!(what_changed("timeline_rp_failed", mock).await, None);
    // Not answered at all.
    assert_eq!(what_changed("timeline_rp_none", october()).await, None);
}

/// The July series began long before every captured point: the timeline
/// names none, and lists the week as before.
#[tokio::test]
async fn no_point_before_the_first_crash_names_none() {
    let mock = july(OLDEST_EVENT);
    mock.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RESTORE_POINTS));
    let issue = what_changed("timeline_rp_later", mock)
        .await
        .expect("changes before 26 July");
    assert!(
        !issue.technical_details.contains("Restore point"),
        "{}",
        issue.technical_details
    );
    assert!(
        !issue
            .fix_steps
            .iter()
            .any(|step| step.contains("System Restore")),
        "{:?}",
        issue.fix_steps
    );
}

#[tokio::test]
async fn no_crash_no_timeline() {
    let mock = MockCommandRunner::new();
    empty_event_response(&mock);
    assert_eq!(what_changed("timeline_no_crash", mock).await, None);
}

/// Builds a synthetic 64-bit kernel dump with the given bugcheck code and
/// an optional embedded ASCII driver name.
fn synth_dump64(code: u32, extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x60];
    bytes[0..8].copy_from_slice(b"PAGEDU64");
    bytes[0x38..0x3C].copy_from_slice(&code.to_le_bytes());
    bytes[0x40..0x48].copy_from_slice(&0x1111111111111111u64.to_le_bytes());
    bytes[0x48..0x50].copy_from_slice(&0x2222222222222222u64.to_le_bytes());
    bytes[0x50..0x58].copy_from_slice(&0x3333333333333333u64.to_le_bytes());
    bytes[0x58..0x60].copy_from_slice(&0x4444444444444444u64.to_le_bytes());
    bytes.extend_from_slice(b"\x00\x00");
    bytes.extend_from_slice(extra);
    bytes
}

fn write_dump(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).expect("failed to write dump");
}

/// A dump last written `days` ago.
fn write_old_dump(dir: &Path, name: &str, bytes: &[u8], days: u64) {
    write_dump(dir, name, bytes);
    std::fs::File::options()
        .write(true)
        .open(dir.join(name))
        .and_then(|f| {
            f.set_modified(std::time::SystemTime::now() - Duration::from_secs(days * 86_400))
        })
        .expect("failed to age dump");
}

/// #278. The minidumps are in the Windows folder, on whatever drive.
#[test]
fn the_minidump_folder_is_in_the_windows_folder() {
    assert_eq!(
        minidump_dir_in(Some(Path::new(r"D:\Windows"))),
        PathBuf::from(r"D:\Windows\Minidump")
    );
    let here = minidump_dir();
    assert!(here.ends_with("Minidump"));
    assert_eq!(
        here.parent(),
        crate::utils::cmd::windows_dir(),
        "the Windows folder of this PC"
    );
    assert_eq!(
        windows_dir(),
        crate::utils::cmd::windows_root().to_string_lossy()
    );
}

#[test]
fn test_parse_header_pagedu64() {
    let bytes = synth_dump64(0x116, b"");
    let info = parse_minidump_header(&bytes).expect("header should parse");
    assert_eq!(info.bugcheck_code, 0x116);
    assert_eq!(info.bugcheck_params[0], 0x1111111111111111);
    assert_eq!(info.bugcheck_params[3], 0x4444444444444444);
}

#[test]
fn test_parse_header_pagedump_32bit() {
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(b"PAGEDUMP");
    bytes[0x28..0x2C].copy_from_slice(&0x1Au32.to_le_bytes());
    bytes[0x2C..0x30].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    let info = parse_minidump_header(&bytes).expect("header should parse");
    assert_eq!(info.bugcheck_code, 0x1A);
    assert_eq!(info.bugcheck_params[0], 0xDEADBEEF);
}

/// Only the start of a dump is read, and it is enough: the header of a
/// dump of 3 MB parses as the whole file does.
#[test]
fn only_the_start_of_a_dump_is_read() {
    let dir = TempDir::new("dmp_header_only");
    let dump = synth_dump64(0x116, &vec![0xAB; 3 * 1024 * 1024]);
    write_dump(dir.path(), "big.dmp", &dump);

    let header = read_dump_header(&dir.join("big.dmp")).unwrap();
    assert_eq!(header.len() as u64, DUMP_HEADER_BYTES);
    assert_eq!(parse_minidump_header(&header), parse_minidump_header(&dump));
    assert_eq!(parse_minidump_header(&header).unwrap().bugcheck_code, 0x116);

    // A dump shorter than that is read as far as it goes.
    write_dump(dir.path(), "small.dmp", &synth_dump64(0x9F, b""));
    assert_eq!(
        read_dump_header(&dir.join("small.dmp")).unwrap().len(),
        0x62
    );
    assert!(read_dump_header(&dir.join("missing.dmp")).is_err());
}

#[test]
fn test_parse_header_rejects_garbage() {
    assert!(parse_minidump_header(b"MDMP junk data here").is_none());
    assert!(parse_minidump_header(b"").is_none());
    assert!(parse_minidump_header(b"PAGEXXXX").is_none());
}

#[test]
fn test_bugcheck_info_known_and_unknown() {
    let mm = bugcheck_info(0x1A).expect("0x1A must be known");
    assert_eq!(mm.name, "MEMORY_MANAGEMENT");
    assert_eq!(mm.category, BugcheckCategory::Memory);

    let tdr = bugcheck_info(0x116).expect("0x116 must be known");
    assert_eq!(tdr.category, BugcheckCategory::VideoDriver);

    let inpage = bugcheck_info(0x77).expect("0x77 must be known");
    assert_eq!(inpage.category, BugcheckCategory::Storage);

    assert!(bugcheck_info(0xDEADBEEF).is_none());
}

// Real events from a German Windows 11; see tests/fixtures/README.md.
const WER_BUGCHECK: &str = include_str!("../../tests/fixtures/events/wer_bugcheck_1001.xml");
const KERNEL_POWER_41: &str = include_str!("../../tests/fixtures/events/kernel_power_41.xml");
const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

/// A minimal event in the shape `wevtutil /f:xml` prints.
fn event_xml(provider: &str, id: u32, data: &[(&str, &str)]) -> String {
    let data: String = data
        .iter()
        .map(|(name, value)| format!("<Data Name='{name}'>{value}</Data>"))
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><Level>2</Level><TimeCreated SystemTime='2026-08-20T10:15:30.0000000Z'/></System><EventData>{data}</EventData></Event>"
    )
}

#[test]
fn test_parse_real_bugcheck_event() {
    let events = parse_crash_events(WER_BUGCHECK);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_id, 1001);
    assert_eq!(events[0].bugcheck_code, Some(0x9F));
    assert_eq!(events[0].dump_file.as_deref(), Some("072726-7843-01.dmp"));
    assert!(events[0].when.is_some());
}

#[test]
fn test_parse_bugcheck_event_from_the_legacy_provider() {
    let xml = event_xml(
        "BugCheck",
        1001,
        &[(
            "param1",
            "0x000000d1 (0x0000000000000000, 0x0000000000000002)",
        )],
    );
    let events = parse_crash_events(&xml);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].bugcheck_code, Some(0xD1));
    assert_eq!(events[0].dump_file, None);
}

#[test]
fn test_parse_real_kernel_power_41_events() {
    let events = parse_crash_events(KERNEL_POWER_41);
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.event_id == 41));
    // BugcheckCode 0: the machine went down without a bugcheck.
    assert!(
        events
            .iter()
            .all(|e| e.bugcheck_code.is_none() && e.without_bugcheck)
    );
}

#[test]
fn test_kernel_power_41_carries_a_decimal_bugcheck_code() {
    let xml = event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]);
    let event = &parse_crash_events(&xml)[0];
    assert_eq!(event.bugcheck_code, Some(0x9F));
    assert!(!event.without_bugcheck);
}

#[test]
fn test_parse_events_ignores_unrelated_logs() {
    assert!(parse_crash_events(SYSTEM_ERRORS).is_empty());
    let other_kernel_power = event_xml(KERNEL_POWER_PROVIDER, 109, &[]);
    assert!(parse_crash_events(&other_kernel_power).is_empty());
}

#[test]
fn test_the_query_asks_for_the_provider_windows_actually_uses() {
    // Found on a real machine: a 0x9F bugcheck logged by
    // WER-SystemErrorReporting, invisible to a query for 'BugCheck'.
    assert!(BUGCHECK_PROVIDERS.contains(&"Microsoft-Windows-WER-SystemErrorReporting"));
}

/// Scans `dir` with no events in the log.
async fn scan_dumps(dir: &Path) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    empty_event_response(&mock);
    CrashAnalysisModule::with_runner_and_dump_dir(ModuleConfig::default(), Arc::new(mock), dir)
        .scan(None)
        .await
        .expect("scan failed")
}

/// Module names the way a dump's module list holds them: UTF-16LE.
fn module_list(names: &[&str]) -> Vec<u8> {
    names
        .iter()
        .flat_map(|name| name.encode_utf16().chain([0]))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A dump lists every driver that was loaded. On the development PC
/// these were all running, each one on the old list of "known trouble
/// drivers", and the first of them on that list was named the culprit.
#[tokio::test]
async fn a_dump_names_no_driver_from_its_module_list() {
    let dir = TempDir::new("dmp_module_list");
    let modules = module_list(&[
        "amdkmdag.sys",
        "dxgkrnl.sys",
        "fltmgr.sys",
        "Ntfs.sys",
        "storahci.sys",
        "stornvme.sys",
        "tcpip.sys",
        "BEDaisy.sys",
    ]);
    write_dump(
        dir.path(),
        "100626-1234-01.dmp",
        &synth_dump64(0x9F, &modules),
    );
    let issues = scan_dumps(dir.path()).await;

    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["crash_bugcheck_history"]);
    let history = &issues[0];
    assert!(history.advice_only);
    assert!(
        history
            .technical_details
            .contains("0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"),
        "{}",
        history.technical_details
    );
    let text = format!(
        "{} {} {} {:?}",
        history.title, history.description, history.technical_details, history.fix_steps
    );
    assert!(!text.to_ascii_lowercase().contains("amdkmdag"), "{text}");
}

#[tokio::test]
async fn one_crash_is_no_recurring_history() {
    let dir = TempDir::new("dmp_one_crash");
    write_dump(dir.path(), "a.dmp", &synth_dump64(0x9F, b""));
    let one = scan_dumps(dir.path()).await;
    write_dump(dir.path(), "b.dmp", &synth_dump64(0x9F, b""));
    let two = scan_dumps(dir.path()).await;

    let title = |issues: &[Issue]| {
        issues
            .iter()
            .find(|i| i.id == "crash_bugcheck_history")
            .map(|i| i.title.clone())
    };
    assert_eq!(
        title(&one).as_deref(),
        Some("BSOD with stop code 0x0000009F (DRIVER_POWER_STATE_FAILURE)")
    );
    assert_eq!(
        title(&two).as_deref(),
        Some("Recurring BSOD history (2 crashes)")
    );
}

#[tokio::test]
async fn bugcheck_classification_uses_bugcheck_info_categories() {
    // 0x77 (KERNEL_STACK_INPAGE_ERROR) is Storage, NOT Memory.
    let dir = TempDir::new("dmp_cat_77");
    write_dump(dir.path(), "inpage.dmp", &synth_dump64(0x77, b""));
    let issues = scan_dumps(dir.path()).await;
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "crash_bugcheck_history");
    assert!(
        issues[0]
            .technical_details
            .contains("KERNEL_STACK_INPAGE_ERROR")
    );

    // 0x7F and 0x13A are Memory.
    for code in [0x7F_u32, 0x13A] {
        let dir = TempDir::new(&format!("dmp_cat_{code:x}"));
        write_dump(dir.path(), "mem.dmp", &synth_dump64(code, b""));
        let issues = scan_dumps(dir.path()).await;
        assert_eq!(issues.len(), 1, "0x{code:X}");
        assert_eq!(issues[0].id, "crash_memory_bugcheck", "0x{code:X}");
    }

    // 0xEA is VideoDriver.
    let dir = TempDir::new("dmp_cat_ea");
    write_dump(dir.path(), "gpu.dmp", &synth_dump64(0xEA, b""));
    let issues = scan_dumps(dir.path()).await;
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "crash_video_tdr");
    assert!(
        issues[0]
            .technical_details
            .contains("THREAD_STUCK_IN_DEVICE_DRIVER"),
        "{}",
        issues[0].technical_details
    );
}

#[tokio::test]
async fn nonzero_kernel_power_41_alone_emits_bsod_and_dedups_against_event_1001() {
    // KP 41 with BugcheckCode 159 (0x9F) and NO dump / NO Event 1001.
    let dir = TempDir::new("kp41_only_bsod");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(event_xml(
            KERNEL_POWER_PROVIDER,
            41,
            &[("BugcheckCode", "159")],
        )),
    );
    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();
    let history = issues
        .iter()
        .find(|i| i.id == "crash_bugcheck_history")
        .expect("non-zero KP 41 must emit BSOD finding");
    assert!(
        history
            .technical_details
            .contains("0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"),
        "{}",
        history.technical_details
    );
    assert!(history.technical_details.contains("Kernel-Power 41"));

    // KP 41 (159) + Event 1001 (0x9F) at the same timestamp -> counted ONCE.
    let both = format!(
        "{}{}",
        event_xml(
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            &[("param1", "0x0000009f (0x3, 0x0, 0x0, 0x0)")],
        ),
        event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]),
    );
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(both));
    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();
    let history = issues
        .iter()
        .find(|i| i.id == "crash_bugcheck_history")
        .unwrap();
    assert!(
        history.technical_details.contains("0x0000009F x1"),
        "KP 41 and Event 1001 from the same crash must deduplicate: {}",
        history.technical_details
    );
}

/// The driver names in these dumps once made findings of their own,
/// "BSOD caused by driver nvlddmkm.sys"; their stop code is what they
/// tell.
#[tokio::test]
async fn test_scan_reports_the_stop_code_of_dumps() {
    let dir = TempDir::new("dmp_drv");
    write_dump(
        dir.path(),
        "dump01.dmp",
        &synth_dump64(0xD1, b"\x00nvlddmkm.sys\x00"),
    );
    write_dump(
        dir.path(),
        "dump02.dmp",
        &synth_dump64(0xD1, b"\x00rt640x64.sys\x00"),
    );
    let issues = scan_dumps(dir.path()).await;

    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["crash_bugcheck_history"]);
    let history = &issues[0];
    assert!(
        history.advice_only,
        "opening Device Manager repairs nothing"
    );
    assert_eq!(history.severity, Severity::Warning);
    assert!(
        history
            .technical_details
            .contains("0x000000D1 x2 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)"),
        "{}",
        history.technical_details
    );
    assert!(
        history.technical_details.contains("dump01.dmp, dump02.dmp"),
        "{}",
        history.technical_details
    );
    assert!(!history.technical_details.contains("nvlddmkm"));
}

#[tokio::test]
async fn test_scan_detects_memory_bugcheck_from_event() {
    let dir = TempDir::new("dmp_mem");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(event_xml(
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            &[("param1", "0x00000050 (0xfffff80233000000)")],
        )),
    );

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");

    let mem = issues
        .iter()
        .find(|i| i.id == "crash_memory_bugcheck")
        .expect("memory issue");
    assert_eq!(mem.severity, Severity::Critical);
    assert!(mem.requires_reboot && !mem.is_selected);
    assert!(mem.technical_details.contains("Event 1001"));
}

/// The bugcheck of 2026-08-20 and a Windows Memory Diagnostic that found
/// no errors a month later: the test is not offered again.
#[tokio::test]
async fn a_memory_test_passed_after_the_crash_is_not_offered_again() {
    let dir = TempDir::new("dmp_mem_tested");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "MemoryDiagnostics",
        CmdOutput::ok(memory_test_event(1101, "2026-09-20T06:12:03.0000000Z")),
    );
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(event_xml(
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            &[("param1", "0x00000050 (0xfffff80233000000)")],
        )),
    );

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .expect("scan failed");

    let mem = issues
        .iter()
        .find(|i| i.id == "crash_memory_bugcheck")
        .expect("the crash is still reported");
    assert!(mem.advice_only && !mem.will_repair());
    assert!(!mem.requires_reboot);
    assert!(
        mem.recommended_fix
            .contains("Windows Memory Diagnostic found no errors on 2026-09-"),
        "{}",
        mem.recommended_fix
    );
    assert!(mem.fix_steps.iter().any(|s| s.contains("XMP/EXPO")));
}

#[tokio::test]
async fn test_scan_detects_video_tdr() {
    let dir = TempDir::new("dmp_tdr");
    write_dump(
        dir.path(),
        "dump01.dmp",
        &synth_dump64(0x116, b"\x00dxgkrnl.sys\x00"),
    );

    let mock = MockCommandRunner::new();
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");

    let tdr = issues
        .iter()
        .find(|i| i.id == "crash_video_tdr")
        .expect("tdr issue");
    assert_eq!(tdr.severity, Severity::Critical);
}

#[tokio::test]
async fn test_scan_detects_unexpected_shutdown() {
    let dir = TempDir::new("dmp_kp41");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "wevtutil.exe",
        CmdOutput::ok(event_xml(
            KERNEL_POWER_PROVIDER,
            41,
            &[("BugcheckCode", "0")],
        )),
    );

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");

    let kp = issues
        .iter()
        .find(|i| i.id == "crash_unexpected_shutdown")
        .expect("unexpected shutdown issue");
    assert_eq!(kp.severity, Severity::Warning);
    assert_eq!(kp.title, "1 unexpected shutdown(s) without a bugcheck");
    assert!(
        kp.technical_details
            .starts_with("Kernel-Power 41 with BugcheckCode 0 in the last 24 h: 1\n"),
        "{}",
        kp.technical_details
    );
    assert!(
        kp.advice_only,
        "a lost power supply is not repaired in software"
    );
    assert!(
        !issues.iter().any(|i| i.id == "crash_what_changed"),
        "one unexpected shutdown is no series of crashes"
    );
}

/// The unexpected shutdowns a scan of `dir` reports, with the System
/// log answering `events`.
async fn unexpected_shutdowns(dir: &Path, events: CmdOutput) -> Option<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", events);
    let issues =
        CrashAnalysisModule::with_runner_and_dump_dir(ModuleConfig::default(), Arc::new(mock), dir)
            .scan(None)
            .await
            .expect("scan failed");
    issues
        .into_iter()
        .find(|i| i.id == "crash_unexpected_shutdown")
}

/// Dumps are kept for 30 days, events are read for 24 hours: a blue
/// screen three days ago is no reason for the power loss today.
#[tokio::test]
async fn a_blue_screen_days_ago_explains_no_shutdown_today() {
    let dir = TempDir::new("dmp_kp41_old_dump");
    write_old_dump(
        dir.path(),
        "100626-1234-01.dmp",
        &synth_dump64(0x9F, b""),
        3,
    );
    let events = event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "0")]);
    let found = unexpected_shutdowns(dir.path(), CmdOutput::ok(events)).await;

    let kp = found.expect("the power loss is reported");
    assert_eq!(kp.title, "1 unexpected shutdown(s) without a bugcheck");
}

/// The capture's two events 41: the one of 26 July with BugcheckCode 0,
/// the one of 27 July with 159, the 0x9F its event 1001 reports. Only
/// the first is an unexpected shutdown, whatever dumps there are.
#[tokio::test]
async fn real_events_41_tell_a_power_loss_from_a_blue_screen() {
    let dir = TempDir::new("dmp_kp41_july");
    write_old_dump(
        dir.path(),
        "100626-1234-01.dmp",
        &synth_dump64(0x9F, b""),
        3,
    );
    let events = CmdOutput::ok(decode_output_in(JULY_CRASHES, CodePage::Ansi));
    let found = unexpected_shutdowns(dir.path(), events).await;

    let kp = found.expect("26 July");
    assert_eq!(kp.title, "1 unexpected shutdown(s) without a bugcheck");
}

/// Two real events 41 with BugcheckCode 0, and a bugcheck's event in
/// the same hours: the bugcheck explains neither.
#[tokio::test]
async fn a_bugcheck_explains_no_event_41_without_one() {
    let dir = TempDir::new("dmp_kp41_real");
    let events = CmdOutput::ok(format!("{KERNEL_POWER_41}{WER_BUGCHECK}"));
    let found = unexpected_shutdowns(dir.path(), events).await;

    let kp = found.expect("two power losses");
    assert_eq!(kp.title, "2 unexpected shutdown(s) without a bugcheck");
}

#[tokio::test]
async fn test_a_crash_with_dump_and_event_is_counted_once() {
    // The real event names 072726-7843-01.dmp; the same dump sits in the
    // dump directory. One crash, not two.
    let dir = TempDir::new("dmp_dedup");
    write_dump(dir.path(), "072726-7843-01.dmp", &synth_dump64(0x9F, b""));

    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(WER_BUGCHECK));

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");

    let history = issues
        .iter()
        .find(|i| i.id == "crash_bugcheck_history")
        .expect("bugcheck history");
    assert!(history.advice_only);
    assert!(
        history.technical_details.contains("0x0000009F x1"),
        "the event's crash is the dump's crash: {}",
        history.technical_details
    );
}

/// The captured event, as Windows logs it with "Automatic memory dump":
/// naming `MEMORY.DMP`, logged at `at`. Only those two were changed.
fn event_naming_memory_dmp(at: DateTime<Utc>) -> String {
    let event = WER_BUGCHECK
        .replace(
            r"C:\WINDOWS\Minidump\072726-7843-01.dmp",
            r"C:\WINDOWS\MEMORY.DMP",
        )
        .replace(
            "2026-07-27T19:36:21.1903531Z",
            &at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        );
    assert!(event.contains("MEMORY.DMP") && !event.contains("2026-07-27T19:36"));
    event
}

/// The stop codes the history finding lists for `dump` in the dump
/// folder and `event` in the log.
async fn history_of(tag: &str, dump: &[u8], event: String) -> String {
    let dir = TempDir::new(&format!("dmp_{tag}"));
    write_dump(dir.path(), "111226-9000-01.dmp", dump);
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(event));
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");
    issues
        .into_iter()
        .find(|i| i.id == "crash_bugcheck_history")
        .map(|i| format!("{} | {}", i.title, i.technical_details))
        .expect("bugcheck history")
}

/// #254: one blue screen leaves MEMORY.DMP and a minidump, and the event
/// names MEMORY.DMP. The minidump written at the same start with the
/// same stop code is that crash, not a second one.
#[tokio::test]
async fn a_crash_whose_event_names_memory_dmp_is_counted_once() {
    let now = Utc::now();
    let history = history_of(
        "memory_dmp",
        &synth_dump64(0x9F, b""),
        event_naming_memory_dmp(now - chrono::TimeDelta::minutes(2)),
    )
    .await;
    assert!(history.contains("0x0000009F x1"), "{history}");
    assert!(!history.contains("Recurring"), "{history}");
}

/// A minidump from another day, or with another stop code, is another
/// crash.
#[tokio::test]
async fn a_minidump_of_another_crash_still_counts() {
    let now = Utc::now();
    let another_day = history_of(
        "memory_dmp_day",
        &synth_dump64(0x9F, b""),
        event_naming_memory_dmp(now - chrono::TimeDelta::days(3)),
    )
    .await;
    assert!(another_day.contains("0x0000009F x2"), "{another_day}");

    let another_stop = history_of(
        "memory_dmp_stop",
        &synth_dump64(0xD1, b""),
        event_naming_memory_dmp(now),
    )
    .await;
    assert!(
        another_stop.contains("Recurring BSOD history (2 crashes)"),
        "{another_stop}"
    );
}

#[tokio::test]
async fn test_scan_clean_when_no_crashes() {
    let dir = TempDir::new("dmp_clean");
    let mock = MockCommandRunner::new();
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    module.not_checked.push("From the scan before.");
    let issues = module.scan(None).await.expect("scan failed");
    assert!(issues.is_empty());
    // It got through everything: no note, and the last scan's is gone.
    assert!(module.not_checked().is_empty());
}

/// #338: the application log that could not be read was a line of the
/// verbose trace. The window is told.
#[tokio::test]
async fn explorer_crashes_that_could_not_be_read_are_told_to_the_window() {
    let dir = TempDir::new("dmp_explorer_unread");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Application Error",
        CmdOutput::failed(5, "Access is denied."),
    );
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(
        module.not_checked(),
        [
            EXPLORER_NOT_CHECKED,
            crate::modules::audio_health::APO_NOT_CHECKED
        ]
    );
}

#[tokio::test]
async fn test_scan_flags_stale_dump_accumulation() {
    let dir = TempDir::new("dmp_stale");
    for i in 0..6 {
        write_old_dump(
            dir.path(),
            &format!("dump{i}.dmp"),
            &synth_dump64(0xD1, b"\x00nvlddmkm.sys\x00"),
            40,
        );
    }
    write_dump(dir.path(), "fresh.dmp", &synth_dump64(0xD1, b""));

    let mock = MockCommandRunner::new();
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.expect("scan failed");

    let stale = issues
        .iter()
        .find(|i| i.id == "crash_stale_dumps")
        .expect("stale issue");
    assert_eq!(stale.severity, Severity::Info);
    assert_eq!(stale.pace, Some(RepairPace::Quick));
    assert!(stale.deletes_files);
    assert!(
        stale.title.starts_with("6 crash dump(s)"),
        "{}",
        stale.title
    );
    assert!(stale.reclaimable_bytes.is_some_and(|b| b > 0));
    let history = issues
        .iter()
        .find(|i| i.id == "crash_bugcheck_history")
        .expect("the fresh dump is evidence of a crash now");
    let details = &history.technical_details;
    assert!(
        details.starts_with(
            "Stop code distribution:\n0x000000D1 x1 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)\n"
        ),
        "{details}"
    );
    assert!(
        details.ends_with("\nDump files: fresh.dmp"),
        "an old dump is no evidence of a crash now: {details}"
    );
}

#[tokio::test]
async fn test_fix_memory_bugcheck_schedules_the_memory_test() {
    let mock = MockCommandRunner::new();
    mock.add_response("bcdedit.exe", CmdOutput::ok(""));

    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    let res = module.fix("crash_memory_bugcheck", None).await;

    assert!(res.is_ok());
    assert_eq!(mock.executed(), ["bcdedit.exe /bootsequence {memdiag}"]);
}

#[tokio::test]
async fn only_old_dumps_are_deleted_and_the_result_is_read() {
    let dir = TempDir::new("dmp_stale_fix");
    let mock = MockCommandRunner::new();
    mock.add_response("Remove-Item", CmdOutput::ok("7|0\r\n"));
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock.clone()),
        dir.path(),
    );
    let msg = module.fix("crash_stale_dumps", None).await.unwrap();
    assert!(
        msg.starts_with("7 crash dump(s) older than 30 days"),
        "{msg}"
    );

    let script = mock.executed().remove(0);
    assert!(script.contains("AddDays(-30)"), "{script}");
    assert!(script.contains("-ErrorAction Stop"), "{script}");
    assert!(!script.contains("SilentlyContinue"), "{script}");
    assert!(
        script.contains(&ps_single_quoted(&dir.path().to_string_lossy())),
        "{script}"
    );
    assert!(
        !script.contains("LOCALAPPDATA"),
        "tests never reach the real folder"
    );
}

#[tokio::test]
async fn dumps_that_stay_or_refused_dir_read_are_failures() {
    let mock = MockCommandRunner::new();
    mock.add_response("Remove-Item", CmdOutput::ok("5|2\r\n"));
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        std::env::temp_dir().join("winmedic-no-such-dump-dir"),
    );
    let err = module.fix("crash_stale_dumps", None).await.unwrap_err();
    assert!(err.contains("2 could not be deleted"), "{err}");

    let mock = MockCommandRunner::new();
    mock.add_response(
        "Remove-Item",
        CmdOutput::with_output(1, "", "Access to the path is denied."),
    );
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        std::env::temp_dir().join("winmedic-no-such-dump-dir"),
    );
    let err = module.fix("crash_stale_dumps", None).await.unwrap_err();
    assert!(err.contains("Access to the path is denied."), "{err}");
}

#[tokio::test]
async fn advice_findings_have_no_repair_that_could_claim_success() {
    let mock = MockCommandRunner::new();
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock));

    for id in [
        "crash_unexpected_shutdown",
        "crash_bugcheck_history",
        "crash_video_tdr",
        "crash_gpu_tdr_resets",
        "crash_cpu_firmware_throttling",
    ] {
        assert!(module.fix(id, None).await.is_err(), "{id}");
    }
}

#[tokio::test]
async fn test_fix_unknown_id_returns_error() {
    let mock = MockCommandRunner::new();
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let res = module.fix("nonexistent_id", None).await;

    assert!(res.is_err());
    assert!(res.unwrap_err().contains("Unknown crash analysis issue id"));
}

/// Run for real, inside a temp folder only: the old dump goes, the fresh
/// one stays.
#[tokio::test]
async fn the_stale_dump_script_deletes_only_old_dumps() {
    let dir = TempDir::new("dmp_stale_script");
    write_old_dump(dir.path(), "old.dmp", &synth_dump64(0xD1, b""), 40);
    write_dump(dir.path(), "fresh.dmp", &synth_dump64(0xD1, b""));
    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(MockCommandRunner::new()),
        dir.path(),
    );
    let out = crate::utils::cmd::run_powershell(
        &module.delete_stale_dumps_script(),
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(out.success, "{out:?}");
    assert_eq!(deleted_and_left(&out.stdout), Some((1, 0)), "{out:?}");
    assert_eq!(left, ["fresh.dmp"]);
}

#[tokio::test]
async fn the_stale_dump_script_parses() {
    let module = CrashAnalysisModule::with_runner(
        ModuleConfig::default(),
        Arc::new(MockCommandRunner::new()),
    );
    let script = module.delete_stale_dumps_script();
    // Programs' dumps are the cleaner's: counted there, deleted there.
    assert!(script.contains("Minidump"), "{script}");
    assert!(!script.contains("CrashDumps"), "{script}");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}

// ============================================================================
// GPU TDR Resets without BSOD (Display 4101) & CPU Throttling (Event 37 / AC)
// ============================================================================

fn timed_event_xml(
    provider: &str,
    id: u32,
    level: u8,
    time_utc: &str,
    data: &[(&str, &str)],
) -> String {
    let data: String = data
        .iter()
        .map(|(name, value)| {
            if name.is_empty() {
                format!("<Data>{value}</Data>")
            } else {
                format!("<Data Name='{name}'>{value}</Data>")
            }
        })
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><Level>{level}</Level><TimeCreated SystemTime='{time_utc}'/></System><EventData>{data}</EventData></Event>"
    )
}

#[tokio::test]
async fn single_gpu_tdr_4101_event_is_below_threshold() {
    let dir = TempDir::new("tdr_single");
    let mock = MockCommandRunner::new();
    let one = timed_event_xml(
        "Display",
        4101,
        3,
        "2026-08-20T10:15:30.0000000Z",
        &[("", "nvlddmkm"), ("", "")],
    );
    mock.add_response("EventID=4101", CmdOutput::ok(one));
    empty_event_response(&mock);

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();
    assert!(!issues.iter().any(|i| i.id == "crash_gpu_tdr_resets"));
}

#[tokio::test]
async fn recurring_gpu_tdr_resets_without_bsod_correlate_with_7_day_timeline() {
    let dir = TempDir::new("tdr_recurring_timeline");
    let ansi = |bytes| CmdOutput::ok(decode_output_in(bytes, CodePage::Ansi));
    let mock = MockCommandRunner::new();
    let tdr_events = format!(
        "{}{}",
        timed_event_xml(
            "Display",
            4101,
            3,
            "2026-07-27T18:10:00.0000000Z",
            &[("", "nvlddmkm"), ("", "")],
        ),
        timed_event_xml(
            "Display",
            4101,
            3,
            "2026-07-26T20:02:00.0000000Z",
            &[("", "nvlddmkm"), ("", "")],
        ),
    );
    mock.add_response("EventID=4101", CmdOutput::ok(tdr_events));
    mock.add_response("EventID=19 and", ansi(JULY_UPDATES));
    mock.add_response("EventID=7045", ansi(JULY_SERVICES));
    mock.add_response("EventID=1033", ansi(JULY_PROGRAMS));
    mock.add_response("/rd:false", ansi(OLDEST_EVENT));
    // Zero BSODs / zero KP41 events — TDR resets must still be reported!
    empty_event_response(&mock);

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();

    let tdr = issues
        .iter()
        .find(|i| i.id == "crash_gpu_tdr_resets")
        .expect("recurring Display 4101 must be reported without a BSOD");
    assert!(tdr.advice_only);
    assert!(!tdr.is_selected);
    assert!(!tdr.requires_reboot);
    assert_eq!(tdr.severity, Severity::Warning);
    assert!(tdr.title.contains("2 times"), "{}", tdr.title);
    assert!(
        tdr.technical_details
            .contains("Driver(s) reported: nvlddmkm"),
        "{}",
        tdr.technical_details
    );
    assert!(
        tdr.technical_details
            .contains("Changes in the 7 days before the first TDR reset"),
        "{}",
        tdr.technical_details
    );
    assert!(
        tdr.technical_details.contains("New driver: BEDaisy ("),
        "{}",
        tdr.technical_details
    );
    assert!(
        tdr.description.contains("7 days before the first reset"),
        "{}",
        tdr.description
    );
}

#[tokio::test]
async fn gpu_tdr_query_failure_is_recorded_as_not_checked() {
    let dir = TempDir::new("tdr_failed");
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=4101", CmdOutput::failed(5, "Access is denied."));
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(module.not_checked(), [GPU_TDR_NOT_CHECKED]);
}

#[tokio::test]
async fn single_multicore_event_37_boot_burst_is_one_episode_and_not_flagged() {
    let dir = TempDir::new("cpu_37_single_burst");
    let mock = MockCommandRunner::new();
    // 8 logical processors all logging Event 37 within 1 second = 1 boot episode.
    let mut burst = String::new();
    for core in 0..8 {
        burst.push_str(&timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            "2026-08-20T08:00:01.0000000Z",
            &[("Group", "0"), ("Number", &core.to_string())],
        ));
    }
    mock.add_response("EventID=37", CmdOutput::ok(burst));
    empty_event_response(&mock);

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id == "crash_cpu_firmware_throttling")
    );
}

#[tokio::test]
async fn recurring_cpu_firmware_throttling_event_37_emits_advice_only_finding() {
    let dir = TempDir::new("cpu_37_recurring");
    let mock = MockCommandRunner::new();
    // Three distinct episodes spaced hours apart (each with multiple cores).
    let xml = format!(
        "{}{}{}{}",
        timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            "2026-08-20T14:00:00.0000000Z",
            &[("Group", "0"), ("Number", "0")],
        ),
        timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            "2026-08-20T14:00:01.0000000Z",
            &[("Group", "0"), ("Number", "1")],
        ),
        timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            "2026-08-19T19:30:00.0000000Z",
            &[("Group", "0"), ("Number", "0")],
        ),
        timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            "2026-08-18T11:15:00.0000000Z",
            &[("Group", "0"), ("Number", "0")],
        ),
    );
    mock.add_response("EventID=37", CmdOutput::ok(xml));
    empty_event_response(&mock);

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();
    let throttle = issues
        .iter()
        .find(|i| i.id == "crash_cpu_firmware_throttling")
        .expect("recurring Event 37 must emit finding without BSODs");
    assert!(throttle.advice_only);
    assert!(!throttle.is_selected);
    assert!(!throttle.requires_reboot);
    assert_eq!(throttle.severity, Severity::Warning);
    assert!(throttle.title.contains("3 episodes"), "{}", throttle.title);
    assert!(
        throttle
            .description
            .contains("Reinstalling Windows will not solve"),
        "{}",
        throttle.description
    );
    assert!(
        throttle
            .fix_steps
            .iter()
            .any(|s| s.contains("BIOS/UEFI") || s.contains("cooling"))
    );
}

#[tokio::test]
async fn cpu_event_37_query_failure_is_recorded_as_not_checked() {
    let dir = TempDir::new("cpu_37_failed");
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=37", CmdOutput::failed(5, "Access is denied."));
    empty_event_response(&mock);

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(module.not_checked(), [CPU_THROTTLE_NOT_CHECKED]);
}

#[test]
fn parse_proc_throttle_max_distinguishes_ac_from_dc_in_any_language() {
    // Real German Windows 11 layout with AC=80%, DC=50%.
    let de = powercfg_de(80, 50);
    assert_eq!(
        parse_proc_throttle_max(&de),
        Some(ProcThrottleMax {
            ac_percent: 80,
            dc_percent: 50,
        })
    );

    // English layout with AC=100%, DC=60%.
    let en = "\
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\r\n\
  GUID Alias: SCHEME_BALANCED\r\n\
  Subgroup GUID: 54533251-82be-4824-96c1-47b60b740d00  (Processor power management)\r\n\
    GUID Alias: SUB_PROCESSOR\r\n\
    Power Setting GUID: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximum processor state)\r\n\
      GUID Alias: PROCTHROTTLEMAX\r\n\
      Minimum Possible Setting: 0x00000000\r\n\
      Maximum Possible Setting: 0x00000064\r\n\
      Possible Settings increment: 0x00000001\r\n\
      Possible Settings units: %\r\n\
    Current AC Power Setting Index: 0x00000064\r\n\
    Current DC Power Setting Index: 0x0000003c\r\n";
    assert_eq!(
        parse_proc_throttle_max(en),
        Some(ProcThrottleMax {
            ac_percent: 100,
            dc_percent: 60,
        })
    );

    // Rejects garbage, missing setting GUID, or out-of-range percentage (>100).
    assert_eq!(parse_proc_throttle_max(""), None);
    assert_eq!(parse_proc_throttle_max("Invalid Parameters"), None);
    assert_eq!(parse_proc_throttle_max(&powercfg_de(101, 100)), None);
}

#[test]
fn parse_proc_throttle_max_fails_safe_when_ac_or_dc_is_unknown() {
    let mk_en = |ac_val: &str, dc_val: &str| {
        format!(
            "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\r\n\
               GUID Alias: SCHEME_BALANCED\r\n\
               Subgroup GUID: 54533251-82be-4824-96c1-47b60b740d00  (Processor power management)\r\n\
                 GUID Alias: SUB_PROCESSOR\r\n\
                 Power Setting GUID: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximum processor state)\r\n\
                   GUID Alias: PROCTHROTTLEMAX\r\n\
                   Minimum Possible Setting: 0x00000000\r\n\
                   Maximum Possible Setting: 0x00000064\r\n\
                   Possible Settings increment: 0x00000001\r\n\
                   Possible Settings units: %\r\n\
                 Current AC Power Setting Index: {ac_val}\r\n\
                 Current DC Power Setting Index: {dc_val}\r\n\r\n"
        )
    };

    // Valid baseline with trailing blank line still parses cleanly.
    assert_eq!(
        parse_proc_throttle_max(&mk_en("0x00000064", "0x00000064")),
        Some(ProcThrottleMax {
            ac_percent: 100,
            dc_percent: 100,
        })
    );

    // DC=UNKNOWN must not shift AC into Increment (0x00000001 -> 1%).
    assert_eq!(
        parse_proc_throttle_max(&mk_en("0x00000064", "UNKNOWN")),
        None
    );

    // AC=UNKNOWN must not shift AC into Increment (0x00000001 -> 1%).
    assert_eq!(
        parse_proc_throttle_max(&mk_en("UNKNOWN", "0x00000064")),
        None
    );

    // Both UNKNOWN must not parse Maximum/Increment (100% / 1%).
    assert_eq!(parse_proc_throttle_max(&mk_en("UNKNOWN", "UNKNOWN")), None);

    // Truncated output ending at range metadata (Min/Max/Increment) must fail safe.
    let truncated = "\
Power Setting GUID: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximum processor state)\r\n\
  GUID Alias: PROCTHROTTLEMAX\r\n\
  Minimum Possible Setting: 0x00000000\r\n\
  Maximum Possible Setting: 0x00000064\r\n\
  Possible Settings increment: 0x00000001\r\n";
    assert_eq!(parse_proc_throttle_max(truncated), None);
}

#[tokio::test]
async fn dc_below_100_with_ac_at_100_must_not_trigger_a_finding() {
    let dir = TempDir::new("cpu_dc_only_capped");
    let mock = MockCommandRunner::new();
    mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(100, 50)));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.unwrap();
    assert!(
        !issues.iter().any(|i| i.id == "crash_cpu_ac_throttle_limit"),
        "battery (DC) cap must never trigger an AC throttle finding: {issues:?}"
    );
    assert!(module.not_checked().is_empty());
}

#[tokio::test]
async fn ac_procthrottlemax_below_100_emits_unselected_medium_risk_finding() {
    let dir = TempDir::new("cpu_ac_capped");
    let mock = MockCommandRunner::new();
    mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(80, 100)));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let issues = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    )
    .scan(None)
    .await
    .unwrap();

    let cap = issues
        .iter()
        .find(|i| i.id == "crash_cpu_ac_throttle_limit")
        .expect("AC cap < 100% must emit finding");
    assert_eq!(cap.severity, Severity::Warning);
    assert_eq!(cap.risk_score, RiskScore::Medium);
    assert!(
        !cap.is_selected,
        "manual laptop thermal caps may be intentional"
    );
    assert!(!cap.advice_only);
    assert!(!cap.requires_reboot);
    assert!(cap.title.contains("80%"), "{}", cap.title);
    assert!(cap.technical_details.contains("Current AC limit: 80%"));
}

#[tokio::test]
async fn powercfg_failure_is_recorded_as_not_checked() {
    let dir = TempDir::new("cpu_powercfg_failed");
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "powercfg.exe",
        CmdOutput::failed(1, "Unable to perform operation."),
    );

    let module = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(mock),
        dir.path(),
    );
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(module.not_checked(), [CPU_POWER_LIMIT_NOT_CHECKED]);
}

#[tokio::test]
async fn cpu_ac_throttle_limit_repair_sets_activates_and_verifies_read_back() {
    // Happy path: pre-read 80%, set 100, activate, read-back 100%.
    let mock = MockCommandRunner::new();
    mock.add_response("/query SCHEME_CURRENT", CmdOutput::ok(powercfg_de(80, 60)));
    mock.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    mock.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    mock.add_response_after(
        "/setactive SCHEME_CURRENT",
        "/query SCHEME_CURRENT",
        CmdOutput::ok(powercfg_de(100, 60)),
    );
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    let msg = module
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap();
    assert!(msg.contains("from 80% to 100%"), "{msg}");
    assert!(msg.contains("verified"), "{msg}");
    let cmds = mock.executed();
    assert!(
        cmds.iter().any(|c| c
            == "powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100"),
        "{cmds:?}"
    );
    assert!(
        cmds.iter()
            .any(|c| c == "powercfg.exe /setactive SCHEME_CURRENT"),
        "{cmds:?}"
    );

    // Read-back still shows 80% -> Err.
    let mock = MockCommandRunner::new();
    mock.add_response("/query SCHEME_CURRENT", CmdOutput::ok(powercfg_de(80, 60)));
    mock.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    mock.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let err = module
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap_err();
    assert!(err.contains("still reads back as 80%"), "{err}");

    // Read-back fails -> Err.
    let mock = MockCommandRunner::new();
    mock.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    mock.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    mock.add_response(
        "/query SCHEME_CURRENT",
        CmdOutput::failed(1, "Access denied"),
    );
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    let err = module
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be verified"), "{err}");

    // /setacvalueindex fails -> Err, does not call /setactive.
    let mock = MockCommandRunner::new();
    mock.add_response("/query SCHEME_CURRENT", CmdOutput::ok(powercfg_de(80, 60)));
    mock.add_response(
        "/setacvalueindex SCHEME_CURRENT",
        CmdOutput::failed(5, "Access denied"),
    );
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));
    let err = module
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap_err();
    assert!(err.contains("/setacvalueindex failed"), "{err}");
    assert!(
        !mock.executed().iter().any(|c| c.contains("/setactive")),
        "{:?}",
        mock.executed()
    );
}
