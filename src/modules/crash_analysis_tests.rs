use super::*;
use crate::modules::crash_timeline::ChangeKind;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::test_tmp::TempDir;

// Real captures from German Windows 11 machines; see tests/fixtures/README.md.
const JULY_CRASHES: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");
const JULY_UPDATES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const JULY_SERVICES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const JULY_PROGRAMS: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const OLDEST_EVENT: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_system_oldest_event.bin");
const RESTORE_POINTS: &str =
    include_str!("../../tests/fixtures/console/powershell_restore_points.txt");
const WER_BUGCHECK: &str = include_str!("../../tests/fixtures/events/wer_bugcheck_1001.xml");
const KERNEL_POWER_41: &str = include_str!("../../tests/fixtures/events/kernel_power_41.xml");
const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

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

/// English `powercfg /query` layout for `PROCTHROTTLEMAX` with raw AC/DC index strings.
fn powercfg_en(ac_val: &str, dc_val: &str) -> String {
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
}

fn empty_event_response(mock: &MockCommandRunner) {
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(100, 100)));
}

fn decode_ansi(bytes: &[u8]) -> String {
    decode_output_in(bytes, CodePage::Ansi)
}

fn timeline_mock(crashes: String, log_start: &[u8]) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("EventID=19 and", CmdOutput::ok(decode_ansi(JULY_UPDATES)));
    mock.add_response("EventID=7045", CmdOutput::ok(decode_ansi(JULY_SERVICES)));
    mock.add_response("EventID=1033", CmdOutput::ok(decode_ansi(JULY_PROGRAMS)));
    mock.add_response("/rd:false", CmdOutput::ok(decode_ansi(log_start)));
    mock.add_response("EventID=41", CmdOutput::ok(crashes));
    mock
}

/// The capture machine's logs, its System & Application logs beginning at `log_start`.
fn july(log_start: &[u8]) -> MockCommandRunner {
    timeline_mock(decode_ansi(JULY_CRASHES), log_start)
}

/// The July logs with the crash series moved to 9 and 10 October, its first
/// crash to 14:02 UTC: after restore point 253 (11:33 UTC), before 254 (15:38 UTC).
fn october() -> MockCommandRunner {
    let crashes = decode_ansi(JULY_CRASHES)
        .replace("2026-07-26T20:02", "2026-10-09T14:02")
        .replace("2026-07-27T", "2026-10-10T");
    timeline_mock(crashes, OLDEST_EVENT)
}

fn module_in(dir: &Path, mock: MockCommandRunner) -> CrashAnalysisModule {
    CrashAnalysisModule::with_runner_and_dump_dir(ModuleConfig::default(), Arc::new(mock), dir)
}

async fn scan_in(dir: &Path, mock: MockCommandRunner) -> (CrashAnalysisModule, Vec<Issue>) {
    let module = module_in(dir, mock);
    let issues = module.scan(None).await.expect("scan failed");
    (module, issues)
}

async fn scan_dumps(dir: &Path) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    empty_event_response(&mock);
    scan_in(dir, mock).await.1
}

fn find_issue<'a>(issues: &'a [Issue], id: &str) -> Option<&'a Issue> {
    issues.iter().find(|i| i.id == id)
}

fn stop_code_entries(issue: &Issue) -> Vec<&str> {
    issue
        .technical_details
        .lines()
        .filter(|l| l.starts_with("0x"))
        .map(|l| l.split(':').next().unwrap_or(l))
        .collect()
}

fn dump_files_field(issue: &Issue) -> Option<&str> {
    issue
        .technical_details
        .lines()
        .find_map(|l| l.strip_prefix("Dump files: "))
}

fn contains_token_ascii_ci(text: &str, needle: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok.eq_ignore_ascii_case(needle))
}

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

fn event_xml(provider: &str, id: u32, data: &[(&str, &str)]) -> String {
    timed_event_xml(provider, id, 2, "2026-08-20T10:15:30.0000000Z", data)
}

/// Builds a synthetic 64-bit kernel dump with the given bugcheck code and optional payload.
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

/// Module names encoded the way a dump's module list holds them: UTF-16LE.
fn module_list(names: &[&str]) -> Vec<u8> {
    names
        .iter()
        .flat_map(|name| name.encode_utf16().chain([0]))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The captured event, as Windows logs it with "Automatic memory dump":
/// naming `MEMORY.DMP`, logged at `at`.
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
    let parsed = parse_crash_events(&event);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].dump_file.as_deref(), Some("MEMORY.DMP"));
    event
}

// ============================================================================
// 7-Day Change Timeline & Restore Point Correlation
// ============================================================================

#[tokio::test]
async fn timeline_week_before_first_crash_and_short_log_guard() {
    let dir = TempDir::new("dmp_timeline_week");

    // Full log: detects new driver BEDaisy and Visual C++ update, ignores Defender signatures
    // (KB2267602) and previously registered services (MagicianSataModeReader).
    let (full_mod, full_issues) = scan_in(dir.path(), july(OLDEST_EVENT)).await;
    let issue = find_issue(&full_issues, "crash_what_changed").expect("changes before 26 July");
    assert!(issue.advice_only && !issue.is_selected);
    assert!(
        issue
            .fix_steps
            .iter()
            .any(|s| s == ChangeKind::Update.undo())
    );
    let (_, changes, point) = full_mod
        .what_changed(&DebugTrace::disabled())
        .await
        .expect("structured timeline changes");
    assert!(point.is_none());
    assert!(
        changes
            .iter()
            .any(|c| c.kind == ChangeKind::Driver && c.what.starts_with("BEDaisy (")),
        "{changes:?}"
    );
    assert!(
        changes.iter().any(|c| {
            c.kind == ChangeKind::Update
                && c.what
                    .starts_with("Sicherheitsupdate für Microsoft Visual C++ 2010")
        }),
        "{changes:?}"
    );
    assert!(
        !changes.iter().any(|c| {
            contains_token_ascii_ci(&c.what, "KB2267602")
                || contains_token_ascii_ci(&c.what, "MagicianSataModeReader")
        }),
        "{changes:?}"
    );

    // Short log starting inside the week cannot prove a driver/program is new: only updates stay.
    let (short_mod, short_issues) = scan_in(dir.path(), july(JULY_CRASHES)).await;
    assert!(find_issue(&short_issues, "crash_what_changed").is_some());
    let (_, short_changes, _) = short_mod
        .what_changed(&DebugTrace::disabled())
        .await
        .expect("updates are still changes");
    assert!(!short_changes.is_empty());
    assert!(
        short_changes.iter().all(|c| c.kind == ChangeKind::Update),
        "short log must not classify drivers or programs as new: {short_changes:?}"
    );

    // No crashes -> no timeline finding.
    let empty_mock = MockCommandRunner::new();
    empty_event_response(&empty_mock);
    let (_, empty_issues) = scan_in(dir.path(), empty_mock).await;
    assert!(find_issue(&empty_issues, "crash_what_changed").is_none());
}

#[tokio::test]
async fn timeline_restore_point_selection_and_failure_guards() {
    let dir = TempDir::new("dmp_timeline_rp");

    // October series: no changes in the week before, but restore point 253 precedes first crash.
    let ok_mock = october();
    ok_mock.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RESTORE_POINTS));
    let (ok_mod, ok_issues) = scan_in(dir.path(), ok_mock).await;
    let issue =
        find_issue(&ok_issues, "crash_what_changed").expect("point 253 precedes first crash");
    assert!(issue.advice_only && !issue.is_selected && issue.fix_steps.len() == 1);

    let (_, changes, point) = ok_mod
        .what_changed(&DebugTrace::disabled())
        .await
        .expect("restore point timeline");
    assert!(changes.is_empty());
    let point = point.expect("restore point 253");
    assert_eq!(point.sequence, 253);
    assert_eq!(
        point.description,
        "WinMedic Auto-Restore Point (before repairs)"
    );
    assert_eq!(
        point.created,
        DateTime::parse_from_rfc3339("2026-10-09T11:33:42.770309Z")
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    );

    // Unreadable or absent restore point list on October series -> no timeline finding.
    let denied_mock = october();
    denied_mock.add_response(
        "Get-ComputerRestorePoint",
        CmdOutput::with_output(1, RESTORE_POINTS, "Access denied"),
    );
    for (case, mock) in [("access_denied", denied_mock), ("unanswered", october())] {
        let (_, issues) = scan_in(dir.path(), mock).await;
        assert!(
            find_issue(&issues, "crash_what_changed").is_none(),
            "{case}"
        );
    }

    // July series began long before every captured restore point -> names no restore point.
    let later_mock = july(OLDEST_EVENT);
    later_mock.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RESTORE_POINTS));
    let (later_mod, later_issues) = scan_in(dir.path(), later_mock).await;
    let later_issue =
        find_issue(&later_issues, "crash_what_changed").expect("changes before 26 July");
    let (_, later_changes, later_point) = later_mod
        .what_changed(&DebugTrace::disabled())
        .await
        .expect("july timeline");
    assert!(!later_changes.is_empty() && later_point.is_none());
    let known_undos = [
        ChangeKind::Update.undo(),
        ChangeKind::Driver.undo(),
        ChangeKind::Program.undo(),
    ];
    assert!(
        later_issue
            .fix_steps
            .iter()
            .all(|s| known_undos.contains(&s.as_str())),
        "{:?}",
        later_issue.fix_steps
    );
}

// ============================================================================
// Minidump Header, Folder & Bugcheck Metadata Parsers
// ============================================================================

/// #278. The minidumps are in the Windows folder, on whatever drive.
#[test]
fn the_minidump_folder_is_in_the_windows_folder() {
    assert_eq!(
        minidump_dir_in(Some(Path::new(r"D:\Windows"))),
        PathBuf::from(r"D:\Windows\Minidump")
    );
    let here = minidump_dir();
    assert!(here.ends_with("Minidump"));
    assert_eq!(here.parent(), crate::utils::cmd::windows_dir());
    assert_eq!(
        windows_dir(),
        crate::utils::cmd::windows_root().to_string_lossy()
    );
}

#[test]
fn parse_minidump_header_cases() {
    struct HeaderCase {
        name: &'static str,
        bytes: Vec<u8>,
        expected: Option<(u32, u64, u64)>,
    }
    let case = |name, bytes, expected| HeaderCase {
        name,
        bytes,
        expected,
    };

    let mut dump32 = vec![0u8; 0x40];
    dump32[0..8].copy_from_slice(b"PAGEDUMP");
    dump32[0x28..0x2C].copy_from_slice(&0x1Au32.to_le_bytes());
    dump32[0x2C..0x30].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());

    for c in [
        case(
            "pagedu64",
            synth_dump64(0x116, b""),
            Some((0x116, 0x1111111111111111, 0x4444444444444444)),
        ),
        case("pagedump_32bit", dump32, Some((0x1A, 0xDEADBEEF, 0))),
        case("mdmp_garbage", b"MDMP junk data here".to_vec(), None),
        case("empty", Vec::new(), None),
        case("bad_magic", b"PAGEXXXX".to_vec(), None),
    ] {
        let parsed = parse_minidump_header(&c.bytes);
        match c.expected {
            Some((code, p0, p3)) => {
                let info = parsed.unwrap_or_else(|| panic!("{}: header should parse", c.name));
                assert_eq!(
                    (
                        info.bugcheck_code,
                        info.bugcheck_params[0],
                        info.bugcheck_params[3]
                    ),
                    (code, p0, p3),
                    "{}",
                    c.name
                );
            }
            None => assert!(parsed.is_none(), "{}: expected None", c.name),
        }
    }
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

    write_dump(dir.path(), "small.dmp", &synth_dump64(0x9F, b""));
    assert_eq!(
        read_dump_header(&dir.join("small.dmp")).unwrap().len(),
        0x62
    );
    assert!(read_dump_header(&dir.join("missing.dmp")).is_err());
}

#[test]
fn bugcheck_info_known_and_unknown() {
    for (code, expected_name, expected_cat) in [
        (
            0x1Au32,
            Some("MEMORY_MANAGEMENT"),
            Some(BugcheckCategory::Memory),
        ),
        (
            0x116,
            Some("VIDEO_TDR_FAILURE"),
            Some(BugcheckCategory::VideoDriver),
        ),
        (
            0x77,
            Some("KERNEL_STACK_INPAGE_ERROR"),
            Some(BugcheckCategory::Storage),
        ),
        (0xDEADBEEF, None, None),
    ] {
        let info = bugcheck_info(code);
        assert_eq!(info.as_ref().map(|i| i.name), expected_name, "0x{code:X}");
        assert_eq!(
            info.as_ref().map(|i| i.category),
            expected_cat,
            "0x{code:X}"
        );
    }
}

// ============================================================================
// Event XML Parsing (Real Fixtures & Legacy Providers)
// ============================================================================

#[test]
fn parse_crash_events_handles_real_fixtures_and_legacy_providers() {
    // Found on a real machine: a 0x9F bugcheck logged by WER-SystemErrorReporting,
    // invisible to a query for 'BugCheck' alone.
    assert!(BUGCHECK_PROVIDERS.contains(&"Microsoft-Windows-WER-SystemErrorReporting"));

    let legacy_bugcheck = event_xml(
        "BugCheck",
        1001,
        &[(
            "param1",
            "0x000000d1 (0x0000000000000000, 0x0000000000000002)",
        )],
    );
    let kp41_decimal = event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]);
    let kp109_other = event_xml(KERNEL_POWER_PROVIDER, 109, &[]);

    struct CrashEventCase<'a> {
        name: &'a str,
        xml: &'a str,
        len: usize,
        id: u32,
        code: Option<u32>,
        dump: Option<&'a str>,
        without_bugcheck: bool,
    }
    impl<'a> CrashEventCase<'a> {
        const fn expect(
            name: &'a str,
            xml: &'a str,
            len: usize,
            id: u32,
            code: Option<u32>,
            dump: Option<&'a str>,
        ) -> Self {
            Self {
                name,
                xml,
                len,
                id,
                code,
                dump,
                without_bugcheck: false,
            }
        }

        const fn empty(name: &'a str, xml: &'a str) -> Self {
            Self::expect(name, xml, 0, 0, None, None)
        }

        const fn without_bugcheck(mut self) -> Self {
            self.without_bugcheck = true;
            self
        }
    }

    for c in [
        CrashEventCase::expect(
            "real_wer_1001",
            WER_BUGCHECK,
            1,
            1001,
            Some(0x9F),
            Some("072726-7843-01.dmp"),
        ),
        CrashEventCase::expect(
            "legacy_bugcheck",
            &legacy_bugcheck,
            1,
            1001,
            Some(0xD1),
            None,
        ),
        CrashEventCase::expect("real_kp41_zero", KERNEL_POWER_41, 2, 41, None, None)
            .without_bugcheck(),
        CrashEventCase::expect("kp41_decimal", &kp41_decimal, 1, 41, Some(0x9F), None),
        CrashEventCase::empty("system_errors", SYSTEM_ERRORS),
        CrashEventCase::empty("kp109_other", &kp109_other),
    ] {
        let events = parse_crash_events(c.xml);
        assert_eq!(events.len(), c.len, "{}", c.name);
        for ev in &events {
            assert_eq!(ev.event_id, c.id, "{}", c.name);
            assert_eq!(ev.bugcheck_code, c.code, "{}", c.name);
            assert_eq!(ev.dump_file.as_deref(), c.dump, "{}", c.name);
            assert_eq!(ev.without_bugcheck, c.without_bugcheck, "{}", c.name);
            assert!(ev.when.is_some(), "{}", c.name);
        }
    }
}

// ============================================================================
// BSOD Dump Classification, Driver-Blame Guard & Deduplication
// ============================================================================

/// A dump lists every loaded driver; WinMedic reports only the stop code and
/// never blames a loaded module from the dump's module list.
#[tokio::test]
async fn dump_module_list_never_blames_loaded_drivers_and_tracks_recurrence() {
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

    let one = scan_dumps(dir.path()).await;
    assert_eq!(
        one.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        ["crash_bugcheck_history"]
    );
    let single = &one[0];
    assert!(single.advice_only);
    assert_eq!(
        stop_code_entries(single),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );
    assert_eq!(
        single.title,
        "BSOD with stop code 0x0000009F (DRIVER_POWER_STATE_FAILURE)"
    );
    let combined = format!(
        "{} {} {} {:?}",
        single.title, single.description, single.technical_details, single.fix_steps
    );
    assert!(
        !contains_token_ascii_ci(&combined, "amdkmdag"),
        "{combined}"
    );

    // Adding a second 0x9F dump escalates from single crash to recurring history.
    write_dump(dir.path(), "100626-1235-01.dmp", &synth_dump64(0x9F, b""));
    let two = scan_dumps(dir.path()).await;
    assert_eq!(
        find_issue(&two, "crash_bugcheck_history").unwrap().title,
        "Recurring BSOD history (2 crashes)"
    );

    // Embedded ASCII driver names (nvlddmkm.sys, rt640x64.sys) are never blamed either.
    let dir2 = TempDir::new("dmp_drv_stop_code");
    write_dump(
        dir2.path(),
        "dump01.dmp",
        &synth_dump64(0xD1, b"\x00nvlddmkm.sys\x00"),
    );
    write_dump(
        dir2.path(),
        "dump02.dmp",
        &synth_dump64(0xD1, b"\x00rt640x64.sys\x00"),
    );
    let issues = scan_dumps(dir2.path()).await;
    assert_eq!(
        issues.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        ["crash_bugcheck_history"]
    );
    let history = &issues[0];
    assert!(history.advice_only && history.severity == Severity::Warning);
    assert_eq!(
        stop_code_entries(history),
        ["0x000000D1 x2 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)"]
    );
    assert_eq!(dump_files_field(history), Some("dump01.dmp, dump02.dmp"));
    assert!(!contains_token_ascii_ci(
        &history.technical_details,
        "nvlddmkm"
    ));
}

#[tokio::test]
async fn bugcheck_classification_maps_stop_codes_to_issue_ids() {
    struct ClassificationCase {
        code: u32,
        extra: &'static [u8],
        id: &'static str,
        severity: Severity,
        stop_line: &'static str,
    }
    impl ClassificationCase {
        const fn new(
            code: u32,
            extra: &'static [u8],
            id: &'static str,
            severity: Severity,
            stop_line: &'static str,
        ) -> Self {
            Self {
                code,
                extra,
                id,
                severity,
                stop_line,
            }
        }
    }

    for c in [
        ClassificationCase::new(
            0x77,
            b"",
            "crash_bugcheck_history",
            Severity::Warning,
            "0x00000077 x1 (KERNEL_STACK_INPAGE_ERROR)",
        ),
        ClassificationCase::new(
            0x7F,
            b"",
            "crash_memory_bugcheck",
            Severity::Critical,
            "0x0000007F x1 (UNEXPECTED_KERNEL_MODE_TRAP)",
        ),
        ClassificationCase::new(
            0x13A,
            b"",
            "crash_memory_bugcheck",
            Severity::Critical,
            "0x0000013A x1 (KERNEL_MODE_HEAP_CORRUPTION)",
        ),
        ClassificationCase::new(
            0xEA,
            b"",
            "crash_video_tdr",
            Severity::Critical,
            "0x000000EA x1 (THREAD_STUCK_IN_DEVICE_DRIVER)",
        ),
        ClassificationCase::new(
            0x116,
            b"\x00dxgkrnl.sys\x00",
            "crash_video_tdr",
            Severity::Critical,
            "0x00000116 x1 (VIDEO_TDR_FAILURE)",
        ),
    ] {
        let dir = TempDir::new(&format!("dmp_cat_{:x}", c.code));
        write_dump(dir.path(), "sample.dmp", &synth_dump64(c.code, c.extra));
        let issues = scan_dumps(dir.path()).await;
        assert_eq!(issues.len(), 1, "0x{:X}", c.code);
        assert_eq!(issues[0].id, c.id, "0x{:X}", c.code);
        assert_eq!(issues[0].severity, c.severity, "0x{:X}", c.code);
        assert_eq!(
            stop_code_entries(&issues[0]),
            [c.stop_line],
            "0x{:X}",
            c.code
        );
    }
}

#[tokio::test]
async fn memory_bugcheck_offers_test_until_a_later_memory_test_passes() {
    let dir = TempDir::new("dmp_mem_lifecycle");
    let bugcheck_50 = event_xml(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        &[("param1", "0x00000050 (0xfffff80233000000)")],
    );

    // Without a subsequent passed memory test: offers repair requiring reboot, unticked.
    let mock1 = MockCommandRunner::new();
    mock1.add_response("wevtutil.exe", CmdOutput::ok(bugcheck_50.clone()));
    let (_, issues1) = scan_in(dir.path(), mock1).await;
    let mem1 = find_issue(&issues1, "crash_memory_bugcheck").expect("memory issue");
    assert_eq!(mem1.severity, Severity::Critical);
    assert!(mem1.requires_reboot && !mem1.is_selected && !mem1.advice_only);
    assert_eq!(dump_files_field(mem1), Some("Event 1001"));

    // After a Windows Memory Diagnostic pass a month later: advice-only, no reboot repair offered.
    let mock2 = MockCommandRunner::new();
    mock2.add_response(
        "MemoryDiagnostics",
        CmdOutput::ok(memory_test_event(1101, "2026-09-20T06:12:03.0000000Z")),
    );
    mock2.add_response("wevtutil.exe", CmdOutput::ok(bugcheck_50));
    let (_, issues2) = scan_in(dir.path(), mock2).await;
    let mem2 = find_issue(&issues2, "crash_memory_bugcheck").expect("crash still reported");
    assert!(mem2.advice_only && !mem2.will_repair() && !mem2.requires_reboot);
    assert!(!mem2.fix_steps.is_empty());
}

#[tokio::test]
async fn unexpected_shutdown_counts_only_zero_bugcheck_kp41_events() {
    let single_kp41 = event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "0")]);
    let july_crashes = decode_ansi(JULY_CRASHES);
    let real_both = format!("{KERNEL_POWER_41}{WER_BUGCHECK}");

    struct ShutdownCase<'a> {
        tag: &'a str,
        with_old_dump: bool,
        events_xml: &'a str,
        expected_count: usize,
        expect_no_timeline: bool,
    }
    impl<'a> ShutdownCase<'a> {
        const fn new(
            tag: &'a str,
            with_old_dump: bool,
            events_xml: &'a str,
            expected_count: usize,
            expect_no_timeline: bool,
        ) -> Self {
            Self {
                tag,
                with_old_dump,
                events_xml,
                expected_count,
                expect_no_timeline,
            }
        }
    }

    for c in [
        ShutdownCase::new("single_kp41", false, &single_kp41, 1, true),
        ShutdownCase::new(
            "old_dump_does_not_explain_today",
            true,
            &single_kp41,
            1,
            true,
        ),
        ShutdownCase::new("real_july_zero_vs_159", true, &july_crashes, 1, false),
        ShutdownCase::new("real_kp41_plus_wer", false, &real_both, 2, false),
    ] {
        let dir = TempDir::new(&format!("dmp_kp41_{}", c.tag));
        if c.with_old_dump {
            write_old_dump(
                dir.path(),
                "100626-1234-01.dmp",
                &synth_dump64(0x9F, b""),
                3,
            );
        }
        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(c.events_xml));
        let (_, issues) = scan_in(dir.path(), mock).await;

        let kp = find_issue(&issues, "crash_unexpected_shutdown")
            .unwrap_or_else(|| panic!("{}: expected unexpected shutdown finding", c.tag));
        assert!(
            kp.severity == Severity::Warning && kp.advice_only,
            "{}",
            c.tag
        );
        assert_eq!(
            kp.title,
            format!(
                "{} unexpected shutdown(s) without a bugcheck",
                c.expected_count
            ),
            "{}",
            c.tag
        );
        if c.expect_no_timeline {
            assert!(
                find_issue(&issues, "crash_what_changed").is_none(),
                "{}",
                c.tag
            );
        }
    }
}

#[tokio::test]
async fn crash_deduplication_merges_same_crash_and_keeps_distinct_crashes() {
    // 1. Non-zero KP 41 (159 = 0x9F) alone emits BSOD finding.
    let dir = TempDir::new("kp41_dedup");
    let kp41_159 = event_xml(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]);
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(kp41_159.clone()));
    let (_, issues) = scan_in(dir.path(), mock).await;
    let history = find_issue(&issues, "crash_bugcheck_history").expect("non-zero KP 41 BSOD");
    assert_eq!(
        stop_code_entries(history),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );
    assert_eq!(dump_files_field(history), Some("Kernel-Power 41"));

    // 2. KP 41 (159) + Event 1001 (0x9F) at same timestamp -> counted ONCE.
    let both = format!(
        "{}{kp41_159}",
        event_xml(
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            &[("param1", "0x0000009f (0x3, 0x0, 0x0, 0x0)")],
        ),
    );
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(both));
    let (_, issues) = scan_in(dir.path(), mock).await;
    assert_eq!(
        stop_code_entries(find_issue(&issues, "crash_bugcheck_history").unwrap()),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );

    // 3. Real WER_BUGCHECK event naming 072726-7843-01.dmp + matching dump -> counted ONCE.
    let dir_named = TempDir::new("dmp_named_dedup");
    write_dump(
        dir_named.path(),
        "072726-7843-01.dmp",
        &synth_dump64(0x9F, b""),
    );
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(WER_BUGCHECK));
    let (_, issues) = scan_in(dir_named.path(), mock).await;
    let named = find_issue(&issues, "crash_bugcheck_history").unwrap();
    assert!(named.advice_only);
    assert_eq!(
        stop_code_entries(named),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );

    // 4. #254: MEMORY.DMP event deduplicates against same-time same-stop-code minidump only.
    let now = Utc::now();
    struct MemoryDmpCase<'a> {
        tag: &'a str,
        dump_code: u32,
        event_at: DateTime<Utc>,
        expected_stops: &'a [&'a str],
        expect_recurring: bool,
    }
    impl<'a> MemoryDmpCase<'a> {
        const fn new(
            tag: &'a str,
            dump_code: u32,
            event_at: DateTime<Utc>,
            expected_stops: &'a [&'a str],
            expect_recurring: bool,
        ) -> Self {
            Self {
                tag,
                dump_code,
                event_at,
                expected_stops,
                expect_recurring,
            }
        }
    }

    for c in [
        MemoryDmpCase::new(
            "same_crash",
            0x9F,
            now - chrono::TimeDelta::minutes(2),
            &["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"],
            false,
        ),
        MemoryDmpCase::new(
            "another_day",
            0x9F,
            now - chrono::TimeDelta::days(3),
            &["0x0000009F x2 (DRIVER_POWER_STATE_FAILURE)"],
            true,
        ),
        MemoryDmpCase::new(
            "another_stop_code",
            0xD1,
            now,
            &[
                "0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)",
                "0x000000D1 x1 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)",
            ],
            true,
        ),
    ] {
        let d = TempDir::new(&format!("dmp_memdmp_{}", c.tag));
        write_dump(
            d.path(),
            "111226-9000-01.dmp",
            &synth_dump64(c.dump_code, b""),
        );
        let mock = MockCommandRunner::new();
        mock.add_response(
            "wevtutil.exe",
            CmdOutput::ok(event_naming_memory_dmp(c.event_at)),
        );
        let (_, issues) = scan_in(d.path(), mock).await;
        let history = find_issue(&issues, "crash_bugcheck_history").expect("bugcheck history");
        assert_eq!(stop_code_entries(history), c.expected_stops, "{}", c.tag);
        assert_eq!(
            history.title.starts_with("Recurring BSOD history"),
            c.expect_recurring,
            "{}: {}",
            c.tag,
            history.title
        );
    }
}

// ============================================================================
// Clean Scan & Query Failure `not_checked` Reporting
// ============================================================================

#[tokio::test]
async fn scan_clean_clears_prior_not_checked_and_query_failures_record_exact_notes() {
    let dir = TempDir::new("dmp_clean_and_not_checked");

    // Clean scan emits no findings and clears any stale `not_checked` note.
    let clean_mock = MockCommandRunner::new();
    empty_event_response(&clean_mock);
    let clean_mod = module_in(dir.path(), clean_mock);
    clean_mod.not_checked.push("From the scan before.");
    assert!(clean_mod.scan(None).await.expect("scan failed").is_empty());
    assert!(clean_mod.not_checked().is_empty());

    // Each failed query records its exact `not_checked` constant(s) and invents no findings.
    for (name, pattern, exit_code, expected) in [
        (
            "explorer_and_apo_log_denied",
            "Application Error",
            5,
            &[
                EXPLORER_NOT_CHECKED,
                crate::modules::audio_health::APO_NOT_CHECKED,
            ][..],
        ),
        (
            "gpu_tdr_4101_denied",
            "EventID=4101",
            5,
            &[GPU_TDR_NOT_CHECKED],
        ),
        (
            "cpu_event_37_denied",
            "EventID=37",
            5,
            &[CPU_THROTTLE_NOT_CHECKED],
        ),
        (
            "powercfg_failed",
            "powercfg.exe",
            1,
            &[CPU_POWER_LIMIT_NOT_CHECKED],
        ),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(pattern, CmdOutput::failed(exit_code, "Access is denied."));
        empty_event_response(&mock);
        let (module, issues) = scan_in(dir.path(), mock).await;
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!(module.not_checked(), expected, "{name}");
    }
}

// ============================================================================
// Stale Dumps & Repair Contracts
// ============================================================================

#[tokio::test]
async fn stale_dump_scan_fix_and_script_safety() {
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

    let issues = scan_dumps(dir.path()).await;
    let stale = find_issue(&issues, "crash_stale_dumps").expect("stale issue");
    assert_eq!(stale.severity, Severity::Info);
    assert_eq!(stale.pace, Some(RepairPace::Quick));
    assert!(stale.deletes_files && stale.reclaimable_bytes.is_some_and(|b| b > 0));
    assert!(
        stale.title.starts_with("6 crash dump(s)"),
        "{}",
        stale.title
    );

    let history = find_issue(&issues, "crash_bugcheck_history").expect("fresh dump history");
    assert_eq!(
        stop_code_entries(history),
        ["0x000000D1 x1 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)"]
    );
    assert_eq!(dump_files_field(history), Some("fresh.dmp"));

    // Successful stale dump deletion executes the exact Minidump cleanup script.
    let fix_mock = MockCommandRunner::new();
    fix_mock.add_response("Remove-Item", CmdOutput::ok("7|0\r\n"));
    let fix_mod = module_in(dir.path(), fix_mock.clone());
    let expected_script = fix_mod.delete_stale_dumps_script();
    let msg = fix_mod.fix("crash_stale_dumps", None).await.unwrap();
    assert!(
        msg.starts_with("7 crash dump(s) older than 30 days"),
        "{msg}"
    );
    let executed = fix_mock.executed();
    assert_eq!(executed.len(), 1);
    assert!(executed[0].ends_with(&expected_script), "{}", executed[0]);

    // Script safety invariants: 30-day cutoff, ErrorAction Stop, quoted test dir,
    // never touches LOCALAPPDATA / CrashDumps, and parses cleanly in PowerShell.
    let clauses: Vec<&str> = expected_script.split(';').map(str::trim).collect();
    let expected_dir_clause = format!("$dir = {}", ps_single_quoted(&dir.path().to_string_lossy()));
    assert!(clauses.contains(&"$cut = (Get-Date).AddDays(-30)"));
    assert!(clauses.contains(&expected_dir_clause.as_str()));
    assert!(
        expected_script
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|w| w == ["-ErrorAction", "Stop"])
    );
    assert!(!contains_token_ascii_ci(
        &expected_script,
        "SilentlyContinue"
    ));
    assert!(!contains_token_ascii_ci(&expected_script, "LOCALAPPDATA"));
    assert!(!contains_token_ascii_ci(&expected_script, "CrashDumps"));

    let default_script = CrashAnalysisModule::with_runner(
        ModuleConfig::default(),
        Arc::new(MockCommandRunner::new()),
    )
    .delete_stale_dumps_script();
    assert!(contains_token_ascii_ci(&default_script, "Minidump"));
    assert!(!contains_token_ascii_ci(&default_script, "CrashDumps"));
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&default_script).await,
        0
    );

    // Partial failure (files left behind) and refused directory read both return Err.
    for (case, out) in [
        ("remaining_files", CmdOutput::ok("5|2\r\n")),
        (
            "access_denied",
            CmdOutput::with_output(1, "", "Access to the path is denied."),
        ),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("Remove-Item", out);
        let mod_err = module_in(&std::env::temp_dir().join("winmedic-no-such-dump-dir"), m);
        assert!(
            mod_err.fix("crash_stale_dumps", None).await.is_err(),
            "{case}"
        );
    }
}

/// Run for real, inside a temp folder only: the old dump goes, the fresh one stays.
#[tokio::test]
async fn the_stale_dump_script_deletes_only_old_dumps() {
    let dir = TempDir::new("dmp_stale_script");
    write_old_dump(dir.path(), "old.dmp", &synth_dump64(0xD1, b""), 40);
    write_dump(dir.path(), "fresh.dmp", &synth_dump64(0xD1, b""));
    let module = module_in(dir.path(), MockCommandRunner::new());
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
async fn fix_schedules_memory_test_and_rejects_advice_or_unknown_ids() {
    let mock = MockCommandRunner::new();
    mock.add_response("bcdedit.exe", CmdOutput::ok(""));
    let module = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone()));

    assert!(module.fix("crash_memory_bugcheck", None).await.is_ok());
    assert_eq!(mock.executed(), ["bcdedit.exe /bootsequence {memdiag}"]);

    for id in [
        "crash_unexpected_shutdown",
        "crash_bugcheck_history",
        "crash_video_tdr",
        "crash_gpu_tdr_resets",
        "crash_cpu_firmware_throttling",
        "nonexistent_id",
    ] {
        assert!(module.fix(id, None).await.is_err(), "{id}");
    }
    assert_eq!(mock.executed().len(), 1);
}

// ============================================================================
// GPU TDR Resets (Display 4101), CPU Throttling (Event 37) & PROCTHROTTLEMAX
// ============================================================================

#[tokio::test]
async fn gpu_tdr_4101_threshold_and_7_day_timeline_correlation() {
    let dir = TempDir::new("tdr_4101");
    let tdr_ev = |ts| timed_event_xml("Display", 4101, 3, ts, &[("", "nvlddmkm"), ("", "")]);

    // A single isolated Display 4101 event is below threshold.
    let single_mock = MockCommandRunner::new();
    single_mock.add_response(
        "EventID=4101",
        CmdOutput::ok(tdr_ev("2026-08-20T10:15:30.0000000Z")),
    );
    empty_event_response(&single_mock);
    let (_, single_issues) = scan_in(dir.path(), single_mock).await;
    assert!(find_issue(&single_issues, "crash_gpu_tdr_resets").is_none());

    // Two Display 4101 resets without any BSODs emit advice-only finding + 7-day timeline.
    let rec_mock = MockCommandRunner::new();
    let tdr_events = format!(
        "{}{}",
        tdr_ev("2026-07-27T18:10:00.0000000Z"),
        tdr_ev("2026-07-26T20:02:00.0000000Z"),
    );
    rec_mock.add_response("EventID=4101", CmdOutput::ok(tdr_events));
    rec_mock.add_response("EventID=19 and", CmdOutput::ok(decode_ansi(JULY_UPDATES)));
    rec_mock.add_response("EventID=7045", CmdOutput::ok(decode_ansi(JULY_SERVICES)));
    rec_mock.add_response("EventID=1033", CmdOutput::ok(decode_ansi(JULY_PROGRAMS)));
    rec_mock.add_response("/rd:false", CmdOutput::ok(decode_ansi(OLDEST_EVENT)));
    empty_event_response(&rec_mock);

    let (rec_mod, rec_issues) = scan_in(dir.path(), rec_mock).await;
    let tdr = find_issue(&rec_issues, "crash_gpu_tdr_resets")
        .expect("recurring Display 4101 must be reported without a BSOD");
    assert!(tdr.advice_only && !tdr.is_selected && !tdr.requires_reboot);
    assert_eq!(tdr.severity, Severity::Warning);
    assert!(
        tdr.technical_details
            .lines()
            .any(|l| l == "Driver(s) reported: nvlddmkm")
    );
    assert!(tdr.fix_steps.iter().any(|s| s == ChangeKind::Driver.undo()));

    let anchor = DateTime::parse_from_rfc3339("2026-07-26T20:02:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let (changes, _) = rec_mod
        .changes_before(&DebugTrace::disabled(), anchor)
        .await;
    assert!(
        changes
            .iter()
            .any(|c| c.kind == ChangeKind::Driver && c.what.starts_with("BEDaisy (")),
        "{changes:?}"
    );
}

#[tokio::test]
async fn cpu_event_37_groups_multicore_bursts_and_requires_three_episodes() {
    let dir = TempDir::new("cpu_37");
    let ev37 = |ts, core: &str| {
        timed_event_xml(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            ts,
            &[("Group", "0"), ("Number", core)],
        )
    };

    // 8 logical processors logging Event 37 within 1 second = 1 boot episode -> not flagged.
    let burst: String = (0..8)
        .map(|core| ev37("2026-08-20T08:00:01.0000000Z", &core.to_string()))
        .collect();
    assert_eq!(cpu_throttle_episode_times(&parse_events(&burst)).len(), 1);
    let burst_mock = MockCommandRunner::new();
    burst_mock.add_response("EventID=37", CmdOutput::ok(burst));
    empty_event_response(&burst_mock);
    let (_, burst_issues) = scan_in(dir.path(), burst_mock).await;
    assert!(find_issue(&burst_issues, "crash_cpu_firmware_throttling").is_none());

    // Three distinct episodes spaced hours apart -> advice-only Warning finding.
    let recurring_xml = format!(
        "{}{}{}{}",
        ev37("2026-08-20T14:00:00.0000000Z", "0"),
        ev37("2026-08-20T14:00:01.0000000Z", "1"),
        ev37("2026-08-19T19:30:00.0000000Z", "0"),
        ev37("2026-08-18T11:15:00.0000000Z", "0"),
    );
    assert_eq!(
        cpu_throttle_episode_times(&parse_events(&recurring_xml)).len(),
        3
    );
    let rec_mock = MockCommandRunner::new();
    rec_mock.add_response("EventID=37", CmdOutput::ok(recurring_xml));
    empty_event_response(&rec_mock);
    let (_, rec_issues) = scan_in(dir.path(), rec_mock).await;
    let throttle = find_issue(&rec_issues, "crash_cpu_firmware_throttling")
        .expect("recurring Event 37 must emit finding without BSODs");
    assert!(throttle.advice_only && !throttle.is_selected && !throttle.requires_reboot);
    assert_eq!(throttle.severity, Severity::Warning);
    assert!(!throttle.fix_steps.is_empty());
}

#[test]
fn parse_proc_throttle_max_cases() {
    let truncated = "\
Power Setting GUID: bc5038f7-23e0-4960-96da-33abaf5935ec  (Maximum processor state)\r\n\
  GUID Alias: PROCTHROTTLEMAX\r\n\
  Minimum Possible Setting: 0x00000000\r\n\
  Maximum Possible Setting: 0x00000064\r\n\
  Possible Settings increment: 0x00000001\r\n";
    let pct = |ac_percent, dc_percent| {
        Some(ProcThrottleMax {
            ac_percent,
            dc_percent,
        })
    };

    for (case, output, expected) in [
        ("de_80_50", powercfg_de(80, 50), pct(80, 50)),
        (
            "en_100_60",
            powercfg_en("0x00000064", "0x0000003c"),
            pct(100, 60),
        ),
        (
            "en_100_100_trailing_blank",
            powercfg_en("0x00000064", "0x00000064"),
            pct(100, 100),
        ),
        ("empty", String::new(), None),
        ("invalid_params", "Invalid Parameters".to_string(), None),
        ("out_of_range_gt_100", powercfg_de(101, 100), None),
        // DC/AC=UNKNOWN must not shift AC into Increment (0x00000001 -> 1%).
        ("dc_unknown", powercfg_en("0x00000064", "UNKNOWN"), None),
        ("ac_unknown", powercfg_en("UNKNOWN", "0x00000064"), None),
        ("both_unknown", powercfg_en("UNKNOWN", "UNKNOWN"), None),
        ("truncated_range_metadata", truncated.to_string(), None),
    ] {
        assert_eq!(parse_proc_throttle_max(&output), expected, "{case}");
    }
}

#[tokio::test]
async fn cpu_power_limit_scan_flags_only_ac_cap_below_100() {
    let dir = TempDir::new("cpu_power_limit_scan");

    // Battery (DC) cap with AC at 100% must never trigger a finding.
    let dc_mock = MockCommandRunner::new();
    dc_mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(100, 50)));
    dc_mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let (dc_mod, dc_issues) = scan_in(dir.path(), dc_mock).await;
    assert!(find_issue(&dc_issues, "crash_cpu_ac_throttle_limit").is_none());
    assert!(dc_mod.not_checked().is_empty());

    // AC cap < 100% emits unselected Medium-risk Warning finding.
    let ac_mock = MockCommandRunner::new();
    ac_mock.add_response("powercfg.exe", CmdOutput::ok(powercfg_de(80, 100)));
    ac_mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let (_, ac_issues) = scan_in(dir.path(), ac_mock).await;
    let cap = find_issue(&ac_issues, "crash_cpu_ac_throttle_limit").expect("AC cap < 100% finding");
    assert_eq!(cap.severity, Severity::Warning);
    assert_eq!(cap.risk_score, RiskScore::Medium);
    assert!(!cap.is_selected && !cap.advice_only && !cap.requires_reboot);
    assert!(
        cap.technical_details
            .lines()
            .any(|l| l == "Current AC limit: 80% (0x00000050)"),
        "{}",
        cap.technical_details
    );
}

#[tokio::test]
async fn cpu_ac_throttle_limit_repair_sets_activates_and_verifies_read_back() {
    // 1. Happy path: pre-read 80%, set 100, activate, read-back 100%.
    let ok_mock = MockCommandRunner::new();
    ok_mock.add_response("/query SCHEME_CURRENT", CmdOutput::ok(powercfg_de(80, 60)));
    ok_mock.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    ok_mock.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    ok_mock.add_response_after(
        "/setactive SCHEME_CURRENT",
        "/query SCHEME_CURRENT",
        CmdOutput::ok(powercfg_de(100, 60)),
    );
    CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(ok_mock.clone()))
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .expect("PROCTHROTTLEMAX repair should succeed");
    let cmds = ok_mock.executed();
    assert!(cmds.iter().any(|c| {
        c == "powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100"
    }));
    assert!(
        cmds.iter()
            .any(|c| c == "powercfg.exe /setactive SCHEME_CURRENT")
    );

    // 2-4. Read-back unchanged, read-back error, and /setacvalueindex failure (must skip /setactive).
    struct PowercfgErrCase {
        name: &'static str,
        query_out: CmdOutput,
        setac_out: CmdOutput,
        expect_setactive: bool,
    }
    for c in [
        PowercfgErrCase {
            name: "readback_still_80",
            query_out: CmdOutput::ok(powercfg_de(80, 60)),
            setac_out: CmdOutput::ok(""),
            expect_setactive: true,
        },
        PowercfgErrCase {
            name: "readback_failed",
            query_out: CmdOutput::failed(1, "Access denied"),
            setac_out: CmdOutput::ok(""),
            expect_setactive: true,
        },
        PowercfgErrCase {
            name: "setac_failed",
            query_out: CmdOutput::ok(powercfg_de(80, 60)),
            setac_out: CmdOutput::failed(5, "Access denied"),
            expect_setactive: false,
        },
    ] {
        let m = MockCommandRunner::new();
        m.add_response("/query SCHEME_CURRENT", c.query_out);
        m.add_response("/setacvalueindex SCHEME_CURRENT", c.setac_out);
        m.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
        assert!(
            CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(m.clone()))
                .fix("crash_cpu_ac_throttle_limit", None)
                .await
                .is_err(),
            "{}",
            c.name
        );
        assert_eq!(
            m.executed()
                .iter()
                .any(|cmd| cmd == "powercfg.exe /setactive SCHEME_CURRENT"),
            c.expect_setactive,
            "{}",
            c.name
        );
    }
}
