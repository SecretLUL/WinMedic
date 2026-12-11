use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

/// Constructed in the shape of real classic events; see
/// tests/fixtures/README.md.
const STORAGE_ERRORS_XML: &str =
    include_str!("../../tests/fixtures/events/storage_errors_constructed.xml");

fn storage_errors() -> Vec<EventRecord> {
    crate::utils::event_xml::parse_events(STORAGE_ERRORS_XML)
}

/// The disk query as captured: one healthy NVMe disk.
const PHYSICAL_DISKS: &str =
    include_str!("../../tests/fixtures/console/powershell_physical_disks.bin");

fn isolated(mock: &MockCommandRunner) -> StorageModule {
    StorageModule::with_paths(
        ModuleConfig::default(),
        Arc::new(mock.clone()),
        Vec::new(),
        None,
    )
}

/// A scan whose disk query answers `disks`, with the progress lines.
async fn scan_disks(disks: Result<CmdOutput, ()>) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    if let Ok(disks) = disks {
        mock.add_response("Get-PhysicalDisk", disks);
    }
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let module = isolated(&mock);
    let (tx, mut rx) = tokio::sync::mpsc::channel(100);
    let issues = module.scan(Some(tx)).await.unwrap();
    let mut steps = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        steps.push(format!(
            "{}: {}",
            progress.current_step,
            progress.log_message.unwrap_or_default()
        ));
    }
    (issues, steps)
}

#[test]
fn the_captured_disk_is_read_field_by_field() {
    let disks = parse_physical_disks(PHYSICAL_DISKS);
    assert_eq!(
        disks,
        [PhysicalDisk {
            serial: "0025_3800_0000_0001.".to_string(),
            unique_id: "eui.0025380000000001".to_string(),
            health: "Healthy".to_string(),
            status: "OK".to_string(),
            name: "Samsung SSD 980 PRO 2TB".to_string(),
        }]
    );
    assert!(!disks[0].degraded());
    assert_eq!(
        disks[0].issue_id(),
        "storage_smart_warning_0025_3800_0000_0001"
    );
}

/// #266. Each disk has a finding of its own, named after it, so that
/// archiving one leaves the other standing.
#[tokio::test]
async fn each_unhealthy_disk_has_its_own_finding() {
    let (healthy, _) = scan_disks(Ok(CmdOutput::ok(PHYSICAL_DISKS))).await;
    assert!(healthy.is_empty(), "{healthy:?}");

    let two = PHYSICAL_DISKS.replace("|Healthy|", "|Warning|")
        + "WD-WX12A34B5C6D|5000C500A1B2C3D4|Unhealthy|Predictive Failure|WDC WD20EZRZ\r\n"
        + "||Warning|OK|Generic | USB Disk\r\n";
    let (issues, _) = scan_disks(Ok(CmdOutput::ok(two))).await;

    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "storage_smart_warning_0025_3800_0000_0001",
            "storage_smart_warning_wd_wx12a34b5c6d",
            "storage_smart_warning_generic___usb_disk",
        ]
    );
    assert!(issues.iter().all(|i| i.advice_only));
    assert!(
        issues[1].title.contains("'WDC WD20EZRZ'"),
        "{}",
        issues[1].title
    );
    assert!(issues[2].title.contains("'Generic | USB Disk'"));
}

/// #266. A query that fails or never answers is said to be unchecked.
#[tokio::test]
async fn a_disk_query_that_fails_is_not_a_clean_bill_of_health() {
    for answer in [
        Ok(CmdOutput::failed(1, "Get-PhysicalDisk : Access denied")),
        Err(()),
    ] {
        let (issues, steps) = scan_disks(answer).await;
        assert!(issues.is_empty());
        assert!(
            steps
                .iter()
                .any(|s| s.starts_with("SMART status not checked: ")),
            "{steps:?}"
        );
        assert!(!steps.iter().any(|s| s.starts_with("SMART status checked")));
    }
}

/// A scan whose disk query and event log answer as given, and what it
/// tells the window it left unchecked.
async fn notes_after(disks: CmdOutput, events: CmdOutput) -> Vec<String> {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", disks);
    mock.add_response("wevtutil.exe", events);
    let module = isolated(&mock);
    module.not_checked.push("From the scan before.");
    module.scan(None).await.unwrap();
    module.not_checked()
}

/// #338: the step text is gone with the scan, the window is told.
#[tokio::test]
async fn unread_disks_and_an_unread_event_log_are_told_to_the_window() {
    let notes = notes_after(
        CmdOutput::failed(1, "Get-PhysicalDisk : Access denied"),
        CmdOutput::failed(5, "Access is denied."),
    )
    .await;
    assert_eq!(notes, [SMART_NOT_CHECKED, STORAGE_ERRORS_NOT_CHECKED]);
}

/// A check that got through everything leaves no note, and takes the
/// last scan's back.
#[tokio::test]
async fn a_check_that_got_through_everything_leaves_no_note() {
    let notes = notes_after(CmdOutput::ok(PHYSICAL_DISKS), CmdOutput::ok("")).await;
    assert!(notes.is_empty(), "{notes:?}");
}

#[test]
fn named_storage_errors_are_listed_with_their_device() {
    let issue = storage_errors_finding("storage", &storage_errors(), &[]).unwrap();
    assert!(
        issue.title.contains("4 storage error(s)"),
        "{}",
        issue.title
    );
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.advice_only);
    let details = &issue.technical_details;
    assert!(
        details.contains("disk  Event 7  bad block  \\Device\\Harddisk1\\DR1"),
        "{details}"
    );
    assert!(
        details.contains("controller stopped answering"),
        "{details}"
    );
    assert!(details.contains("Ntfs  Event 55  file system structure damaged  D:"));
}

#[test]
fn retries_and_resets_alone_are_a_warning() {
    let events: Vec<EventRecord> = storage_errors()
        .into_iter()
        .filter(|e| matches!(e.event_id, 129 | 153))
        .collect();
    let issue = storage_errors_finding("storage", &events, &[]).unwrap();
    assert_eq!(issue.severity, Severity::Warning);
}

/// The one `<Event>` of the constructed fixture that contains `needle`.
fn fixture_event(needle: &str) -> &'static str {
    STORAGE_ERRORS_XML
        .split_inclusive("</Event>")
        .find(|event| event.contains(needle))
        .unwrap()
}

/// A burst of resets fills the 20 events the query reads (`/c:20`), so
/// there may have been more: the title must not claim exactly 20. The
/// fixture's reset event, repeated.
#[test]
fn a_full_query_is_not_an_exact_count() {
    let reset = fixture_event(">129</EventID>");
    let resets = crate::utils::event_xml::parse_events(&reset.repeat(STORAGE_ERROR_LIMIT));
    let issue = storage_errors_finding("storage", &resets, &[]).unwrap();
    assert!(
        issue.title.contains("logged 20 or more storage error(s)"),
        "{}",
        issue.title
    );
    assert_eq!(issue.severity, Severity::Warning);

    let issue = storage_errors_finding("storage", &resets[1..], &[]).unwrap();
    assert!(
        issue.title.contains("logged 19 storage error(s)"),
        "{}",
        issue.title
    );

    // A bad block among the 20 that the second query finds again counts
    // once.
    let mut events = resets.clone();
    let bad_block = crate::utils::event_xml::parse_events(fixture_event(">7</EventID>"));
    events[STORAGE_ERROR_LIMIT - 1] = bad_block[0].clone();
    let issue = storage_errors_finding("storage", &events, &bad_block).unwrap();
    assert!(issue.title.contains("logged 20 or more"), "{}", issue.title);
    assert_eq!(issue.severity, Severity::Critical);
}

/// 20 resets, newer than a bad block: the storage error query stops at
/// the resets, and only the query for data loss still sees the bad block.
/// Before, the finding said Warning.
#[tokio::test]
async fn a_bad_block_behind_a_burst_of_resets_is_still_critical() {
    let mock = MockCommandRunner::new();
    // Only the storage error query asks for 129; the data-loss one does
    // not, and gets the fixture's bad block.
    mock.add_response(
        "EventID=129",
        CmdOutput::ok(fixture_event(">129</EventID>").repeat(STORAGE_ERROR_LIMIT)),
    );
    mock.add_response("wevtutil.exe", CmdOutput::ok(fixture_event(">7</EventID>")));
    let issues = isolated(&mock).scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_disk_errors")
        .unwrap();
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.title.contains("logged 21 or more"), "{}", issue.title);
    assert!(
        issue
            .technical_details
            .ends_with("disk  Event 7  bad block  \\Device\\Harddisk1\\DR1"),
        "{}",
        issue.technical_details
    );

    let queries: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("wevtutil.exe"))
        .collect();
    assert_eq!(queries.len(), 2, "{queries:?}");
    assert!(
        !queries[1].contains("EventID=129") && !queries[1].contains("EventID=153"),
        "{}",
        queries[1]
    );
    assert!(queries[1].contains("and Level<=3"), "{}", queries[1]);
}

#[test]
fn no_storage_error_is_no_finding() {
    assert!(storage_errors_finding("storage", &[], &[]).is_none());
    // Anything else the query might return is not named here.
    let other = crate::utils::event_xml::parse_events(include_str!(
        "../../tests/fixtures/events/system_errors.xml"
    ));
    assert!(storage_errors_finding("storage", &other, &[]).is_none());
}

#[tokio::test]
async fn the_scan_asks_for_named_storage_errors_only() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(STORAGE_ERRORS_XML));
    let issues = isolated(&mock).scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "storage_disk_errors"));
    let query = mock
        .executed()
        .into_iter()
        .find(|c| c.starts_with("wevtutil.exe"))
        .unwrap();
    assert!(query.contains("and Level<=3"), "{query}");
    assert!(
        query.contains("timediff(@SystemTime) <= 2592000000"),
        "{query}"
    );
}

#[tokio::test]
async fn test_storage_detects_dirty_bit() {
    let mock = MockCommandRunner::new();
    mock.add_response("dirty query C:", CmdOutput::ok("Volume - C: is Dirty"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();

    let dirty_issue = issues
        .iter()
        .find(|i| i.id == "storage_dirty_bit")
        .expect("storage_dirty_bit must be reported");
    assert_eq!(dirty_issue.severity, Severity::Critical);
    assert_eq!(dirty_issue.risk_score, RiskScore::High);
    assert!(dirty_issue.requires_reboot);
    assert!(!dirty_issue.is_selected);
    assert_eq!(dirty_issue.benefit, Some(RepairBenefit::Disk));
    assert_eq!(dirty_issue.pace, Some(RepairPace::Long));
}

/// #278. Where Windows is on D:, it is D: that is read, reported and
/// checked, by WMI, by fsutil and by chkdsk.
#[tokio::test]
async fn the_dirty_bit_is_that_of_the_drive_windows_is_on() {
    assert_eq!(drive_of(r"D:\Windows").as_deref(), Some("D:"));
    assert_eq!(drive_of(r"c:\WINDOWS").as_deref(), Some("C:"));
    assert_eq!(drive_of(r"\\server\share\Windows"), None);
    assert_eq!(drive_of(""), None);
    assert_eq!(system_drive().len(), 2);

    let on_d = |mock: &MockCommandRunner| isolated(mock).with_system_drive("D:");

    // WMI answers clean for D: — progress message must name D:, not C:.
    let mock = MockCommandRunner::new();
    mock.add_response("DriveLetter='D:'", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let issues = on_d(&mock).scan(Some(tx)).await.unwrap();
    assert!(issues.is_empty());
    let mut progress_steps = Vec::new();
    while let Ok(p) = rx.try_recv() {
        progress_steps.push(p.current_step);
    }
    assert!(
        progress_steps
            .iter()
            .any(|s| s == "File system D: is clean"),
        "{progress_steps:?}"
    );

    // WMI answers dirty for D:.
    let mock = MockCommandRunner::new();
    mock.add_response("DriveLetter='D:'", CmdOutput::ok("True\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    let issues = on_d(&mock).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == "storage_dirty_bit").unwrap();
    assert!(issue.title.contains("system drive D:"), "{}", issue.title);
    assert_eq!(issue.fix_steps[0], "Run chkdsk D: /scan online");
    assert!(issue.technical_details.contains("Win32_Volume D:"));

    // WMI does not know: fsutil is asked about D:, and chkdsk checks D:.
    let mock = MockCommandRunner::new();
    mock.add_response("DriveLetter='D:'", CmdOutput::ok("\r\n"));
    mock.add_response("dirty query D:", CmdOutput::ok("Volume - D: is Dirty"));
    mock.add_response("chkdsk.exe", CmdOutput::ok(""));
    let module = on_d(&mock);
    let _ = module.fix("storage_dirty_bit", None).await;
    let executed = mock.executed();
    assert!(
        executed.iter().any(|c| c == "chkdsk.exe D: /scan"),
        "{executed:?}"
    );
    assert!(!executed.iter().any(|c| c.contains("C:")), "{executed:?}");

    // Only a drive letter is taken.
    let module = on_d(&mock).with_system_drive("E:' or '1'='1");
    assert_eq!(module.system_drive, "D:");
}

#[tokio::test]
async fn wmi_decides_the_dirty_bit_without_asking_fsutil() {
    for (answer, dirty) in [("True\r\n", true), ("False\r\n", false)] {
        let mock = MockCommandRunner::new();
        mock.add_response("DirtyBitSet", CmdOutput::ok(answer));
        mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
        mock.add_response("wevtutil.exe", CmdOutput::ok(""));

        let module = isolated(&mock);
        let issues = module.scan(None).await.unwrap();

        assert_eq!(
            issues.iter().any(|i| i.id == "storage_dirty_bit"),
            dirty,
            "WMI said {answer:?}"
        );
        assert!(
            !mock.executed().iter().any(|c| c.contains("fsutil")),
            "a WMI verdict needs no fsutil sentence to interpret"
        );
    }
}

#[tokio::test]
async fn without_a_wmi_verdict_fsutil_is_asked() {
    let mock = MockCommandRunner::new();
    // Unelevated, WMI leaves DirtyBitSet empty.
    mock.add_response("DirtyBitSet", CmdOutput::ok("\r\n"));
    mock.add_response("dirty query C:", CmdOutput::ok("Volume - C: is Dirty"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "storage_dirty_bit"));
}

#[test]
fn only_a_boolean_is_a_wmi_verdict() {
    assert_eq!(parse_dirty_bit_set("True\r\n"), Some(true));
    assert_eq!(parse_dirty_bit_set("False"), Some(false));
    assert_eq!(parse_dirty_bit_set(""), None);
    assert_eq!(parse_dirty_bit_set("Zugriff verweigert"), None);
}

/// The regression that started this: on a German system `fsutil` answers
/// "ist NICHT fehlerhaft" for a healthy volume, the old substring match saw
/// "fehlerhaft" and reported a critical file system fault on every clean
/// disk — then sent chkdsk after it.
#[test]
fn a_negated_verdict_is_not_a_dirty_volume() {
    for clean in [
        "Volume - C: ist NICHT fehlerhaft.",
        "Volume - C: is NOT Dirty",
        "Volume - C: ist nicht beschädigt.",
        "Volume - C: ist nicht beschaedigt.",
    ] {
        assert!(!volume_is_dirty(clean), "false alarm on: {}", clean);
    }
}

#[test]
fn an_actually_dirty_volume_is_still_detected() {
    for dirty in [
        "Volume - C: is Dirty",
        "Volume - C: ist fehlerhaft.",
        "Volume - C: ist beschädigt.",
    ] {
        assert!(volume_is_dirty(dirty), "missed: {}", dirty);
    }
}

/// Anything that is not the verdict line must be ignored — the usage text
/// alone mentions "dirty" often enough to trip a naive match.
#[test]
fn output_without_a_verdict_is_not_dirty() {
    for other in [
        "",
        "Fehler 5: Zugriff verweigert",
        "Usage: fsutil dirty {query | set} <volume path>",
        "---- DIRTY Meaning: the dirty bit is set",
    ] {
        assert!(!volume_is_dirty(other), "false alarm on: {}", other);
    }
}

/// A refused `fsutil` call carries no verdict, so it must not raise the
/// issue — an unelevated run used to be enough to schedule a chkdsk.
#[tokio::test]
async fn a_clean_volume_raises_no_issue_in_either_language() {
    for output in [
        "Volume - C: ist NICHT fehlerhaft.",
        "Volume - C: is NOT Dirty",
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response("dirty query C:", CmdOutput::ok(output));
        mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
        mock.add_response("wevtutil.exe", CmdOutput::ok(""));

        let module = isolated(&mock);
        let issues = module.scan(None).await.unwrap();

        assert!(
            !issues.iter().any(|i| i.id == "storage_dirty_bit"),
            "'{}' was read as a fault",
            output
        );
    }
}

#[tokio::test]
async fn a_refused_dirty_query_raises_no_issue_and_notes_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "dirty query C:",
        CmdOutput::failed(1, "Fehler 5: Zugriff verweigert"),
    );
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));

    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();

    assert!(!issues.iter().any(|i| i.id == "storage_dirty_bit"));
    assert!(
        module
            .not_checked()
            .contains(&DIRTY_BIT_NOT_CHECKED.to_string()),
        "{:?}",
        module.not_checked()
    );
}

/// Windows refusing to *start* chkdsk says nothing about the volume, and the
/// old message ("Failed to spawn command ...") read as though the check had
/// run and come back unhappy.
#[tokio::test]
async fn a_chkdsk_that_never_started_says_the_volume_was_not_checked() {
    // A mock with no configured response fails the call the same way a
    // refused CreateProcess does: an error instead of an exit code.
    let mock = MockCommandRunner::new();
    let module = isolated(&mock);

    let err = module.fix("storage_dirty_bit", None).await.unwrap_err();
    assert!(
        err.contains("could not be started") && err.contains("not checked"),
        "unhelpful message: {}",
        err
    );
}

/// Exit code 3 means chkdsk found damage it could not repair online. Folding
/// that into a bare "chkdsk ran" hid the one outcome that needs a reboot.
/// It is no repair either: the finding stays.
#[tokio::test]
async fn an_unrepairable_volume_is_named_in_the_result() {
    let mock = MockCommandRunner::new();
    mock.add_response("chkdsk.exe", CmdOutput::failed(3, ""));

    let module = isolated(&mock);
    let msg = module.fix("storage_dirty_bit", None).await.unwrap_err();

    assert!(msg.contains("exit code 3"), "{}", msg);
    assert!(msg.contains("offline check"), "{}", msg);
}

#[test]
fn every_chkdsk_exit_code_has_a_sentence() {
    for code in 0..=3 {
        assert!(!chkdsk_exit_meaning(code).is_empty());
    }
    assert!(chkdsk_exit_meaning(99).contains("unexpected"));
}

/// The verbose trace has to reach the console rather than being dropped on
/// the floor, and it must stay silent when the setting is off.
#[tokio::test]
async fn the_chkdsk_preflight_is_traced_only_in_verbose_mode() {
    use crate::utils::debug_log::parse_debug_line;

    for verbose in [false, true] {
        let mock = MockCommandRunner::new();
        mock.add_response("chkdsk.exe", CmdOutput::ok(""));
        let config = ModuleConfig {
            verbose_logging: verbose,
            ..ModuleConfig::default()
        };
        let module = StorageModule::with_paths(config, Arc::new(mock), Vec::new(), None);

        let (tx, mut rx) = tokio::sync::mpsc::channel::<FixProgress>(256);
        let _ = module.fix("storage_dirty_bit", Some(tx)).await;

        let mut traces = Vec::new();
        while let Ok(progress) = rx.try_recv() {
            if let Some(line) = progress.console_line
                && parse_debug_line(&line).is_some()
            {
                traces.push(line);
            }
        }

        if verbose {
            let joined = traces.join("\n");
            assert!(joined.contains("chkdsk.exe C: /scan"), "{}", joined);
        } else {
            assert!(
                traces.is_empty(),
                "traces leaked with verbose off: {:?}",
                traces
            );
        }
    }
}

fn sandboxed(
    temp: &TempDir,
    explorer: Option<&TempDir>,
    mock: &MockCommandRunner,
) -> StorageModule {
    let config = ModuleConfig {
        temp_clean_threshold_mb: 0,
        ..ModuleConfig::default()
    };
    StorageModule::with_paths(
        config,
        Arc::new(mock.clone()),
        vec![temp.path().to_path_buf()],
        explorer.map(|e| e.path().to_path_buf()),
    )
}

/// Three files of 100 KB each: every one of them counted as 0 MB before.
#[tokio::test]
async fn small_temp_files_count_in_what_is_freed() {
    let temp = TempDir::new("storage_temp_small");
    for name in ["a.tmp", "b.tmp", "c.tmp"] {
        temp.write_file(name, vec![0u8; 100 * 1024]);
    }
    let mock = MockCommandRunner::with_default_success();
    let module = sandboxed(&temp, None, &mock);

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(issue.reclaimable_bytes, Some(300 * 1024));
    assert!(issue.deletes_files);

    let msg = module.fix("storage_temp_bloat", None).await.unwrap();
    assert!(msg.contains("3 files deleted (300.0 KB freed"), "{msg}");
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}

/// #250: the finding counts, and the repair deletes, only what was
/// written more than a day ago. The module for the real machine waits
/// that day.
#[tokio::test]
async fn temp_files_written_in_the_last_day_stay() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let temp = TempDir::new("storage_temp_age");
    let old = temp.write_file("old.tmp", vec![0u8; 100 * 1024]);
    let fresh = temp.write_file("fresh.tmp", vec![0u8; 900 * 1024]);
    crate::modules::system_cleaner::tests::written_ago(&old, 3 * DAY, 2 * DAY);
    let mock = MockCommandRunner::with_default_success();
    let module = sandboxed(&temp, None, &mock).with_temp_min_age(TEMP_FILE_MIN_AGE);

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(issue.reclaimable_bytes, Some(100 * 1024));
    assert!(issue.title.contains("(1 files)"), "{}", issue.title);

    let msg = module.fix("storage_temp_bloat", None).await.unwrap();
    assert!(msg.contains("1 files deleted (100.0 KB freed"), "{msg}");
    assert!(!old.exists() && fresh.exists());

    let real = StorageModule::with_runner(ModuleConfig::default(), Arc::new(mock));
    assert_eq!(real.temp_min_age, TEMP_FILE_MIN_AGE);
}

/// A folder under a base that does not exist, so only its spelling counts.
fn missing_folder(name: &str) -> PathBuf {
    std::env::temp_dir()
        .join("winmedic_no_such_storage_folder")
        .join(name)
}

/// One folder under two spellings: a different case, a trailing separator,
/// or a `..` that comes back to the same place.
#[test]
fn the_same_folder_is_recognised_whatever_its_spelling() {
    let upper = PathBuf::from(format!("{}\\", missing_folder("TEMP").display()));
    assert!(same_folder(&missing_folder("Temp"), &upper));
    assert!(
        same_folder(&missing_folder("Ärger"), &missing_folder("ärger")),
        "non-ASCII letters fold too"
    );

    let root = TempDir::new("storage_same_folder");
    let sub = root.create_dir("Sub");
    assert!(same_folder(
        &sub,
        &root.path().join("Sub").join("..").join("Sub")
    ));
}

#[test]
fn two_different_folders_are_not_the_same() {
    assert!(!same_folder(
        &missing_folder("Temp"),
        &missing_folder("Other")
    ));

    let root = TempDir::new("storage_different_folders");
    let a = root.create_dir("a");
    let b = root.create_dir("b");
    assert!(!same_folder(&a, &b));
    assert!(!same_folder(&a, root.path()));
}

/// The second spelling of a folder is dropped and the first is kept; a
/// folder that is really different stays in the list.
#[test]
fn a_folder_listed_twice_is_listed_once() {
    let kept = distinct_folders([
        missing_folder("Temp"),
        PathBuf::from(format!("{}\\", missing_folder("temp").display())),
        missing_folder("Other"),
    ]);
    assert_eq!(kept, vec![missing_folder("Temp"), missing_folder("Other")]);
}

/// `%TEMP%` and `%SystemRoot%\Temp` naming one real folder, as they do for
/// a service account: its bytes are reported once, not twice.
#[tokio::test]
async fn a_temp_folder_listed_twice_is_measured_once() {
    let temp = TempDir::new("storage_temp_twice");
    temp.write_file("a.tmp", vec![0u8; 1000]);
    temp.write_file("b.tmp", vec![0u8; 2000]);
    let again = PathBuf::from(format!("{}\\", temp.path().display()));
    let config = ModuleConfig {
        temp_clean_threshold_mb: 0,
        ..ModuleConfig::default()
    };
    let module = StorageModule::with_paths(
        config,
        Arc::new(MockCommandRunner::with_default_success()),
        distinct_folders([temp.path().to_path_buf(), again]),
        None,
    );

    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(issue.reclaimable_bytes, Some(3000));
    assert!(issue.title.contains("(2 files)"), "{}", issue.title);
}

#[tokio::test]
async fn the_icon_cache_is_measured_where_explorer_keeps_it() {
    let temp = TempDir::new("storage_icon_temp");
    let explorer = TempDir::new("storage_icon_explorer");
    let big = std::fs::File::create(explorer.join("iconcache_256.db")).unwrap();
    big.set_len(ICON_CACHE_LIMIT_BYTES + 1).unwrap();
    drop(big);
    explorer.write_file("thumbcache_256.db", b"not the icon cache");
    let mock = MockCommandRunner::with_default_success();

    let issues = sandboxed(&temp, Some(&explorer), &mock)
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_icon_cache_bloated")
        .expect("256 MB of icon cache");
    assert!(
        issue
            .technical_details
            .contains("in 1 iconcache_*.db files")
    );
    assert!(!issue.is_selected, "it restarts Explorer");
    assert!(issue.deletes_files);
    assert!(issue.frees_unmeasured);
    assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts));
}

#[tokio::test]
async fn a_normal_icon_cache_is_not_a_finding() {
    let temp = TempDir::new("storage_icon_small_temp");
    let explorer = TempDir::new("storage_icon_small_explorer");
    explorer.write_file("iconcache_32.db", vec![0u8; 4096]);
    let mock = MockCommandRunner::with_default_success();
    let issues = sandboxed(&temp, Some(&explorer), &mock)
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_icon_cache_bloated"));
}

#[tokio::test]
async fn the_icon_cache_repair_reads_what_it_deleted() {
    let temp = TempDir::new("storage_icon_fix_temp");
    let explorer = TempDir::new("storage_icon_fix_explorer");
    let mock = MockCommandRunner::new();
    mock.add_response("iconcache_", CmdOutput::ok("80000000|0\r\n"));
    let module = sandboxed(&temp, Some(&explorer), &mock);
    let msg = module
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(msg.contains("76.3 MB deleted"), "{msg}");

    let mock = MockCommandRunner::new();
    mock.add_response("iconcache_", CmdOutput::ok("0|2\r\n"));
    let module = sandboxed(&temp, Some(&explorer), &mock);
    let err = module
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap_err();
    assert!(err.contains("2 icon cache file(s) stayed in use"), "{err}");
}

/// A junction where Explorer keeps the icon cache, to a folder holding a
/// file of that name: not measured, and the repair starts nothing.
#[tokio::test]
async fn an_icon_cache_folder_that_is_a_link_is_left_alone() {
    use std::os::windows::process::CommandExt;

    let temp = TempDir::new("storage_icon_link_temp");
    let target = TempDir::new("storage_icon_link_target");
    let big = std::fs::File::create(target.join("iconcache_256.db")).unwrap();
    big.set_len(ICON_CACHE_LIMIT_BYTES + 1).unwrap();
    drop(big);
    // Dropped, the junction itself is removed, not what it points at.
    let link = TempDir::new("storage_icon_link_explorer");
    std::fs::remove_dir(link.path()).unwrap();
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(link.path())
        .arg(target.path())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    let mock = MockCommandRunner::with_default_success();
    let issues = sandboxed(&temp, Some(&link), &mock)
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_icon_cache_bloated"));

    let mock = MockCommandRunner::new();
    let err = sandboxed(&temp, Some(&link), &mock)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap_err();
    assert!(err.contains("is a link"), "{err}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
    assert!(target.join("iconcache_256.db").exists());
}

#[tokio::test]
async fn the_icon_cache_script_parses_and_launches_explorer_non_elevated() {
    let script = StorageModule::icon_cache_script(Path::new(r"C:\Users\x\Explorer"));
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    assert!(
        !script.contains("Start-Process explorer"),
        "must never launch explorer directly from an elevated shell: {script}"
    );
    assert!(
        script.contains("/trustlevel:0x20000"),
        "fallback explorer launch must drop to medium IL: {script}"
    );
    assert!(
        !script.contains("$env:SystemRoot"),
        "must not expand spoofable $env:SystemRoot inside PowerShell: {script}"
    );
    let win_root = crate::utils::cmd::windows_root();
    let expected_runas = ps_single_quoted(
        &win_root
            .join("System32")
            .join("runas.exe")
            .to_string_lossy(),
    );
    let expected_explorer = ps_single_quoted(&win_root.join("explorer.exe").to_string_lossy());
    assert!(
        script.contains(&expected_runas),
        "expected {expected_runas} in: {script}"
    );
    assert!(
        script.contains(&expected_explorer),
        "expected {expected_explorer} in: {script}"
    );
}

#[tokio::test]
async fn a_check_that_ran_reads_the_flag_again() {
    let mock = MockCommandRunner::new();
    mock.add_response("chkdsk.exe", CmdOutput::ok(""));
    mock.add_response("DirtyBitSet", CmdOutput::ok("True"));
    let module = isolated(&mock);
    let msg = module.fix("storage_dirty_bit", None).await.unwrap();
    assert!(msg.contains("Restart Windows"), "{msg}");

    let mock = MockCommandRunner::new();
    mock.add_response("chkdsk.exe", CmdOutput::ok(""));
    mock.add_response("DirtyBitSet", CmdOutput::ok("False"));
    let module = isolated(&mock);
    let msg = module.fix("storage_dirty_bit", None).await.unwrap();
    assert!(msg.contains("The flag is cleared"), "{msg}");
}
