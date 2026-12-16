use super::*;
use crate::modules::Repaired;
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

/// The partition layout query as captured: one 2 TB GPT NVMe disk with healthy
/// 100 MB ESP and 2 GB WinRE partitions.
const SPECIAL_PARTITIONS_FIXTURE: &str =
    include_str!("../../tests/fixtures/console/powershell_special_partitions.bin");

fn isolated(mock: &MockCommandRunner) -> StorageModule {
    StorageModule::with_paths(
        ModuleConfig::default(),
        Arc::new(mock.clone()),
        Vec::new(),
        None,
    )
}

/// Healthy baseline answers for the system-drive space, special-partition, and
/// SSD-media checks so tests focused on one check get a clean scan elsewhere.
fn add_healthy_storage_extras(mock: &MockCommandRunner) {
    mock.add_response(
        "Win32_LogicalDisk",
        CmdOutput::ok("C:|245482201088|1799247360000\r\n"),
    );
    mock.add_response(
        "MSFT_Partition",
        CmdOutput::ok(
            "0|1|{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|104857600|64254976|100663296\r\n\
             0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|1048576000|419430400|1048571904\r\n",
        ),
    );
    mock.add_response(
        "MSFT_PhysicalDisk",
        CmdOutput::ok("4|17|Samsung SSD 980 PRO 2TB\r\n"),
    );
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::ok(
            "NTFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\n\
             ReFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\n",
        ),
    );
    mock.add_response(
        "vssadmin.exe",
        CmdOutput::ok(
            "For volume: (C:)\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\r\n\
             Shadow Copy Storage volume: (C:)\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\r\n\
             Used Shadow Copy Storage space: 1.00 GB (1%)\r\n\
             Allocated Shadow Copy Storage space: 2.00 GB (2%)\r\n\
             Maximum Shadow Copy Storage space: 10.00 GB (10%)\r\n",
        ),
    );
}

/// A scan whose disk query answers `disks`, with the progress lines.
async fn scan_disks(disks: Result<CmdOutput, ()>) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    if let Ok(disks) = disks {
        mock.add_response("Get-PhysicalDisk", disks);
    }
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    add_healthy_storage_extras(&mock);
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
    add_healthy_storage_extras(&mock);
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
    assert_eq!(
        notes,
        [
            crate::modules::storage_vss::NOT_CHECKED_VOLSNAP_EVENTS,
            SMART_NOT_CHECKED,
            STORAGE_ERRORS_NOT_CHECKED,
        ]
    );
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
    use std::os::windows::fs::OpenOptionsExt;

    let temp = TempDir::new("storage_icon_fix_temp");
    let explorer = TempDir::new("storage_icon_fix_explorer");
    let cache_a = explorer.write_file("iconcache_256.db", vec![0u8; 80 * 1024]);
    let cache_ro = explorer.write_file("iconcache_32.db", vec![1u8; 16 * 1024]);
    let mut perms = std::fs::metadata(&cache_ro).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&cache_ro, perms).unwrap();
    let keep = explorer.write_file("thumbcache_256.db", b"not icon cache");

    let mock = MockCommandRunner::with_default_success();
    let module =
        sandboxed(&temp, Some(&explorer), &mock).with_icon_cache_retry_delay(Duration::ZERO);
    let msg = module
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(msg.contains("96.0 KB deleted"), "{msg}");
    assert!(!cache_a.exists(), "iconcache_256.db must be deleted");
    assert!(
        !cache_ro.exists(),
        "read-only iconcache_32.db must be deleted"
    );
    assert!(keep.exists(), "unrelated files must remain untouched");
    let executed = mock.executed();
    assert!(
        executed
            .iter()
            .any(|c| c.contains("Stop-Process -Name explorer")),
        "must stop explorer before deleting: {executed:?}"
    );
    assert!(
        executed.iter().any(|c| c.contains("/trustlevel:0x20000")),
        "must restart explorer after deleting: {executed:?}"
    );
    assert!(
        executed.iter().all(|c| !c.contains("Remove-Item")),
        "must not delete files via path-based PowerShell Remove-Item: {executed:?}"
    );

    // Locked icon cache files report how many stayed in use and still restart Explorer.
    let explorer_locked = TempDir::new("storage_icon_fix_locked");
    let lock_a = explorer_locked.write_file("iconcache_16.db", vec![0u8; 1024]);
    let lock_b = explorer_locked.write_file("iconcache_48.db", vec![0u8; 1024]);
    let _hold_a = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&lock_a)
        .unwrap();
    let _hold_b = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&lock_b)
        .unwrap();
    let mock = MockCommandRunner::with_default_success();
    let module =
        sandboxed(&temp, Some(&explorer_locked), &mock).with_icon_cache_retry_delay(Duration::ZERO);
    let err = module
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap_err();
    assert!(err.contains("2 icon cache file(s) stayed in use"), "{err}");
    assert!(lock_a.exists() && lock_b.exists());
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.contains("/trustlevel:0x20000")),
        "Explorer must still be restarted even when files stay locked: {:?}",
        mock.executed()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn icon_cache_repair_ignores_reparse_point_children_and_ancestor_junctions() {
    use std::os::windows::process::CommandExt;

    let temp = TempDir::new("storage_icon_reparse_temp");
    let explorer = TempDir::new("storage_icon_reparse_explorer");
    let target = TempDir::new("storage_icon_reparse_target");
    let sentinel = target.write_file("keep.txt", b"do not delete");
    let real_cache = explorer.write_file("iconcache_96.db", vec![0u8; 4096]);

    // A directory junction named like an icon cache file inside Explorer dir.
    let evil_link = explorer.join("iconcache_evil.db");
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(&evil_link)
        .arg(target.path())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    let mock = MockCommandRunner::with_default_success();
    let msg = sandboxed(&temp, Some(&explorer), &mock)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(msg.contains("4.0 KB deleted"), "{msg}");
    assert!(!real_cache.exists());
    assert!(evil_link.exists(), "reparse point child must be ignored");
    assert!(sentinel.exists(), "junction target must never be touched");
    let _ = std::fs::remove_dir(&evil_link);

    // An Explorer folder lying behind an ancestor junction is also refused.
    let nested_target = TempDir::new("storage_icon_anc_target");
    let nested_explorer = nested_target.create_dir("Explorer");
    std::fs::write(nested_explorer.join("iconcache_256.db"), b"secret").unwrap();
    let anc_link = temp.join("anc_link");
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(&anc_link)
        .arg(nested_target.path())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    let mock = MockCommandRunner::new();
    let module = StorageModule::with_paths(
        ModuleConfig::default(),
        Arc::new(mock.clone()),
        vec![temp.path().to_path_buf()],
        Some(anc_link.join("Explorer")),
    );
    let err = module
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap_err();
    assert!(err.contains("is a link"), "{err}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
    assert!(nested_explorer.join("iconcache_256.db").exists());
    let _ = std::fs::remove_dir(&anc_link);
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
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(STOP_EXPLORER_SCRIPT).await,
        0
    );
    let script = StorageModule::restart_explorer_script();
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    assert!(
        !STOP_EXPLORER_SCRIPT.contains("Remove-Item") && !script.contains("Remove-Item"),
        "icon cache deletion must happen via handles in Rust, not PowerShell Remove-Item"
    );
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

// ============================================================================
// System Drive Free Space, Special Partitions (ESP / WinRE), and SSD TRIM
// ============================================================================

#[test]
fn parse_system_drive_space_handles_real_output_and_rejects_bad_input() {
    let space = parse_system_drive_space("C:|245482201088|1799247360000\r\n").unwrap();
    assert_eq!(
        space,
        SystemDriveSpace {
            drive: "C:".to_string(),
            free_bytes: 245_482_201_088,
            total_bytes: 1_799_247_360_000,
        }
    );
    assert_eq!(
        parse_system_drive_space("D:|1024|2048").unwrap().drive,
        "D:"
    );
    assert_eq!(parse_system_drive_space("C:|1024|0"), None);
    assert_eq!(parse_system_drive_space(""), None);
    assert_eq!(parse_system_drive_space("Access denied"), None);
}

#[tokio::test]
async fn system_drive_low_space_distinguishes_healthy_warning_and_critical() {
    let gb = 1024 * 1024 * 1024u64;

    // Healthy (>= 10 GB free): no finding.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "Win32_LogicalDisk",
        CmdOutput::ok(format!("C:|{}|{}\r\n", 10 * gb, 500 * gb)),
    );
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock).scan(None).await.unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id == "storage_system_drive_low_space")
    );

    // Warning (< 10 GB, >= 3 GB): advice-only warning mentioning WinMedic cleanup.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "Win32_LogicalDisk",
        CmdOutput::ok(format!("C:|{}|{}\r\n", 6 * gb, 500 * gb)),
    );
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock).scan(None).await.unwrap();
    let warn = issues
        .iter()
        .find(|i| i.id == "storage_system_drive_low_space")
        .expect("low space warning");
    assert_eq!(warn.severity, Severity::Warning);
    assert!(warn.advice_only);
    assert!(!warn.is_selected);
    assert!(!warn.requires_reboot);
    assert!(warn.description.contains("WinMedic's cleanup repairs"));

    // Critical (< 3 GB) on non-C: system drive D:.
    let mock = MockCommandRunner::new();
    mock.add_response("DriveLetter='D:'", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "DeviceID='D:'",
        CmdOutput::ok(format!("D:|{}|{}\r\n", 2 * gb, 250 * gb)),
    );
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock)
        .with_system_drive("D:")
        .scan(None)
        .await
        .unwrap();
    let crit = issues
        .iter()
        .find(|i| i.id == "storage_system_drive_low_space")
        .expect("critical space finding on D:");
    assert_eq!(crit.severity, Severity::Critical);
    assert!(crit.advice_only && !crit.is_selected);
    assert!(crit.title.contains("D:"), "{}", crit.title);
    assert!(crit.technical_details.contains("Drive: D:"));
}

#[tokio::test]
async fn system_drive_space_failure_is_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("Win32_LogicalDisk", CmdOutput::failed(1, "WMI unavailable"));
    add_healthy_storage_extras(&mock);
    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id == "storage_system_drive_low_space")
    );
    assert_eq!(module.not_checked(), [SYSTEM_DRIVE_SPACE_NOT_CHECKED]);
}

#[test]
fn special_partitions_parse_guid_case_insensitively_and_ignore_other_gpt_types() {
    let out = "\
        0|1|{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}|104857600|64254976|100663296\r\n\
        0|2|{e3c9e316-0b5c-4db8-817d-f92df00215ae}|16777216||\r\n\
        0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|987758592|60461056|987754496\r\n";
    let parsed = parse_special_partitions(out);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].kind, SpecialPartitionKind::Esp);
    assert_eq!(parsed[0].free_bytes, Some(64_254_976));
    assert_eq!(parsed[1].kind, SpecialPartitionKind::WinRe);
    assert_eq!(parsed[1].free_bytes, Some(60_461_056));
}

#[tokio::test]
async fn esp_and_winre_findings_detect_full_partitions_and_stay_quiet_on_legacy_bios() {
    let mb = 1024 * 1024u64;

    // Legacy BIOS / MBR: query succeeds with empty output -> no finding and no not_checked.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("MSFT_Partition", CmdOutput::ok(""));
    add_healthy_storage_extras(&mock);
    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        module.not_checked().is_empty(),
        "{:?}",
        module.not_checked()
    );

    // Healthy 100 MB Windows 11 ESP (61 MB free) + WinRE with 60 MB free (real capture shape):
    // ONLY WinRE fires, ESP must NOT false-positive.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "MSFT_Partition",
        CmdOutput::ok(
            "0|1|{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|104857600|64254976|100663296\r\n\
             0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|987758592|60461056|987754496\r\n",
        ),
    );
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock).scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_esp_low_space"));
    let winre = issues
        .iter()
        .find(|i| i.id == "storage_winre_low_space")
        .expect("WinRE < 250 MB free");
    assert_eq!(winre.severity, Severity::Warning);
    assert!(winre.advice_only && !winre.is_selected && !winre.requires_reboot);
    assert!(winre.description.contains("0x80070643"));
    assert!(winre.description.contains("0xc1900104"));
    assert!(winre.description.contains("0x800f0922"));

    // Nearly full ESP (< 5 MB free -> Critical) + ESP warning (< 15 MB free -> Warning).
    let esp_crit = special_partition_findings(
        "storage",
        &[SpecialPartition {
            disk_number: 0,
            partition_number: 1,
            kind: SpecialPartitionKind::Esp,
            partition_bytes: 100 * mb,
            free_bytes: Some(3 * mb),
            volume_bytes: Some(96 * mb),
        }],
    );
    assert_eq!(esp_crit.len(), 1);
    assert_eq!(esp_crit[0].id, "storage_esp_low_space");
    assert_eq!(esp_crit[0].severity, Severity::Critical);
    assert!(esp_crit[0].advice_only && !esp_crit[0].is_selected);

    let esp_warn = special_partition_findings(
        "storage",
        &[SpecialPartition {
            disk_number: 0,
            partition_number: 1,
            kind: SpecialPartitionKind::Esp,
            partition_bytes: 100 * mb,
            free_bytes: Some(10 * mb),
            volume_bytes: Some(96 * mb),
        }],
    );
    assert_eq!(esp_warn.len(), 1);
    assert_eq!(esp_warn[0].severity, Severity::Warning);

    // Unreadable volume free space: ESP stays silent, undersized WinRE (< 250 MB total) still warns.
    let unknown_free = special_partition_findings(
        "storage",
        &[
            SpecialPartition {
                disk_number: 0,
                partition_number: 1,
                kind: SpecialPartitionKind::Esp,
                partition_bytes: 100 * mb,
                free_bytes: None,
                volume_bytes: None,
            },
            SpecialPartition {
                disk_number: 0,
                partition_number: 4,
                kind: SpecialPartitionKind::WinRe,
                partition_bytes: 200 * mb,
                free_bytes: None,
                volume_bytes: None,
            },
        ],
    );
    assert_eq!(unknown_free.len(), 1);
    assert_eq!(unknown_free[0].id, "storage_winre_low_space");
}

#[test]
fn captured_partition_layout_fixture_parses_cleanly_and_stays_healthy() {
    let layout = parse_partition_layout(SPECIAL_PARTITIONS_FIXTURE);
    assert_eq!(layout.disks.len(), 1);
    assert_eq!(layout.disks[0].disk_number, 0);
    assert_eq!(layout.disks[0].partition_style, DiskPartitionStyle::Gpt);
    assert_eq!(layout.disks[0].size_bytes, 2_000_398_934_016);

    assert_eq!(layout.partitions.len(), 4);
    assert_eq!(layout.partitions[2].partition_number, 3);
    assert_eq!(layout.partitions[2].drive_letter, Some('C'));
    assert_eq!(layout.partitions[3].partition_number, 4);
    assert_eq!(layout.partitions[3].drive_letter, None);

    assert_eq!(layout.special.len(), 2);
    assert_eq!(layout.special[0].kind, SpecialPartitionKind::Esp);
    assert_eq!(layout.special[1].kind, SpecialPartitionKind::WinRe);

    let findings = special_partition_findings_with_layout("storage", &layout, "C:");
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn winre_tailored_guidance_handles_trailing_unallocated_space_and_over_provisioning() {
    // Mirrors a 2 TB GPT SSD with 186.3 GB unallocated after Partition 4 (e.g.
    // Samsung Magician over-provisioning) and 115.2 MB free on a 1031 MB WinRE.
    let raw = "\
        DISK|0|2|2000398934016\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|3|122683392|1799152992256|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|256127311872|1799152988160|220000000000\r\n\
        PART|0|4|1799275675648|1081081856||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|120795955|1081077760|\r\n";

    let layout = parse_partition_layout(raw);
    let issues = special_partition_findings_with_layout("storage", &layout, "C:");
    assert_eq!(issues.len(), 1);
    let winre = &issues[0];
    assert_eq!(winre.id, "storage_winre_low_space");
    assert!(winre.advice_only && !winre.is_selected);
    assert!(
        winre.technical_details.contains("over-provisioning"),
        "{}",
        winre.technical_details
    );
    assert!(
        winre.technical_details.contains("without shrinking"),
        "{}",
        winre.technical_details
    );

    let joined_steps = winre.fix_steps.join("\n");
    assert!(
        joined_steps.contains("harddisk0\\partition4"),
        "{joined_steps}"
    );
    assert!(joined_steps.contains("winre.wim"), "{joined_steps}");
    assert!(joined_steps.contains("keep 'size=1536'"), "{joined_steps}");
    assert!(
        joined_steps.contains("shrink Partition 3 (C:) by 505 MB"),
        "{joined_steps}"
    );
    assert!(
        joined_steps
            .contains("create partition primary size=1536 id=de94bba4-06d1-4d40-a16a-bfd50179d6ac"),
        "{joined_steps}"
    );
    assert!(
        joined_steps.contains("gpt attributes=0x8000000000000001"),
        "{joined_steps}"
    );
    // Primary diskpart command should NOT shrink C: when trailing space suffices.
    let diskpart_step = winre
        .fix_steps
        .iter()
        .find(|s| s.starts_with("Run 'diskpart'"))
        .expect("diskpart step");
    assert!(
        !diskpart_step.contains("shrink desired="),
        "{diskpart_step}"
    );
}

#[test]
fn winre_tailored_guidance_handles_standard_shrink_and_blocked_shrink() {
    // Standard GPT layout: Partition 3 (C:) immediately before Partition 4
    // (WinRE, 942 MB total, 57.7 MB free), ~0 MB unallocated after Partition 4.
    let base_ok = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|3|122683392|510998691840|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|510998687744|200000000000\r\n\
        PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n";

    let layout = parse_partition_layout(base_ok);
    let issues = special_partition_findings_with_layout("storage", &layout, "C:");
    assert_eq!(issues.len(), 1);
    let winre = &issues[0];
    assert!(
        winre
            .technical_details
            .contains("Shrink check: Partition 3 (C:) can currently be shrunk"),
        "{}",
        winre.technical_details
    );
    let diskpart_step = winre
        .fix_steps
        .iter()
        .find(|s| s.starts_with("Run 'diskpart'"))
        .expect("diskpart step");
    assert!(
        diskpart_step
            .contains("select disk 0 -> select partition 3 -> shrink desired=594 minimum=594"),
        "{diskpart_step}"
    );
    assert!(
        diskpart_step
            .contains("create partition primary size=1536 id=de94bba4-06d1-4d40-a16a-bfd50179d6ac"),
        "{diskpart_step}"
    );

    // Same layout, but GetSupportedSize reports only 120 MB shrinkable on C:.
    let blocked = base_ok.replace("|200000000000\r\n", "|125829120\r\n");
    let blocked_issues =
        special_partition_findings_with_layout("storage", &parse_partition_layout(&blocked), "C:");
    assert_eq!(blocked_issues.len(), 1);
    let blocked_winre = &blocked_issues[0];
    assert!(
        blocked_winre.technical_details.contains("unmovable files"),
        "{}",
        blocked_winre.technical_details
    );
    let blocked_steps = blocked_winre.fix_steps.join("\n");
    assert!(blocked_steps.contains("powercfg /h off"), "{blocked_steps}");
    assert!(
        !blocked_winre
            .fix_steps
            .iter()
            .any(|s| s.starts_with("Run 'diskpart'")),
        "blocked shrink must not emit a direct diskpart shrink sequence"
    );
}

#[test]
fn winre_tailored_guidance_detects_non_standard_layouts() {
    // WinRE is Partition 1 before C: (Partition 4) -> KB5028997 does not apply.
    let winre_first = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|524288000||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|83886080|524283904|\r\n\
        PART|0|2|525336576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|3|630194176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|4|646971392|511462170624|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|511462166528|\r\n";

    let issues = special_partition_findings_with_layout(
        "storage",
        &parse_partition_layout(winre_first),
        "C:",
    );
    assert_eq!(issues.len(), 1);
    assert!(
        issues[0]
            .technical_details
            .contains("sits before OS Partition 4 (C:)"),
        "{}",
        issues[0].technical_details
    );
    assert!(
        issues[0]
            .fix_steps
            .iter()
            .any(|s| s.contains("Do not run Microsoft's standard KB5028997 shrink steps blindly")),
        "{:?}",
        issues[0].fix_steps
    );

    // Unmounted non-Windows partition (e.g. Linux ext4) sits immediately before WinRE.
    let linux_before_winre = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|250000000000|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|100000000000|250000000000|\r\n\
        PART|0|3|250105906176|261015469056||{0fc63daf-8483-4772-8e79-3d69d8477de4}|||\r\n\
        PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n";

    let dual_boot_issues = special_partition_findings_with_layout(
        "storage",
        &parse_partition_layout(linux_before_winre),
        "C:",
    );
    assert_eq!(dual_boot_issues.len(), 1);
    assert!(
        dual_boot_issues[0]
            .technical_details
            .contains("not a mounted Windows volume"),
        "{}",
        dual_boot_issues[0].technical_details
    );
}

#[tokio::test]
async fn scan_wires_full_partition_layout_into_winre_guidance() {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "MSFT_Partition",
        CmdOutput::ok(
            "DISK|0|2|512110190592\r\n\
             PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
             PART|0|3|122683392|510998691840|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|510998687744|\r\n\
             PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n",
        ),
    );
    add_healthy_storage_extras(&mock);

    let issues = isolated(&mock).scan(None).await.unwrap();
    let winre = issues
        .iter()
        .find(|i| i.id == "storage_winre_low_space")
        .expect("tailored WinRE finding");
    assert!(winre.advice_only && !winre.is_selected && !winre.requires_reboot);
    assert!(
        winre
            .fix_steps
            .iter()
            .any(|s| s.contains("shrink desired=594 minimum=594")),
        "{:?}",
        winre.fix_steps
    );
}

#[tokio::test]
async fn special_partitions_query_failure_marks_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("MSFT_Partition", CmdOutput::failed(1, "Access denied"));
    add_healthy_storage_extras(&mock);
    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(module.not_checked(), [SPECIAL_PARTITIONS_NOT_CHECKED]);
}

#[test]
fn disk_media_and_trim_parsers_are_language_independent() {
    let media = parse_disk_media(
        "3|11|WDC WD20EZRZ\r\n\
         0|7|Generic USB Disk\r\n\
         4|17|Samsung SSD 980 PRO 2TB\r\n\
         0|17|Virtual NVMe Disk\r\n\
         SSD|SATA|Crucial MX500\r\n",
    );
    assert!(!media[0].is_ssd(), "HDD must never be classified as SSD");
    assert!(!media[1].is_ssd(), "Unspecified USB must not be SSD");
    assert!(media[2].is_ssd(), "CIM MediaType=4 is SSD");
    assert!(media[3].is_ssd(), "CIM BusType=17 (NVMe) is SSD");
    assert!(media[4].is_ssd(), "Enum string SSD is SSD");

    // Modern German output (NTFS enabled, ReFS disabled -> NTFS is enabled = false).
    assert_eq!(
        parse_fsutil_trim_disabled(
            "NTFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\n\
             ReFS DisableDeleteNotify = 1  (Deaktiviert)\r\n"
        ),
        Some(false)
    );
    // Modern English output (NTFS disabled = true).
    assert_eq!(
        parse_fsutil_trim_disabled(
            "NTFS DisableDeleteNotify = 1  (Disabled)\r\n\
             ReFS DisableDeleteNotify = 0  (Enabled)\r\n"
        ),
        Some(true)
    );
    // Legacy single-line output.
    assert_eq!(
        parse_fsutil_trim_disabled("DisableDeleteNotify = 1\r\n"),
        Some(true)
    );
    // ReFS-only or error text gives no NTFS verdict.
    assert_eq!(
        parse_fsutil_trim_disabled("ReFS DisableDeleteNotify = 1"),
        None
    );
    assert_eq!(
        parse_fsutil_trim_disabled("Fehler: Zugriff verweigert"),
        None
    );

    assert_eq!(parse_registry_trim_disabled("0\r\n"), Some(false));
    assert_eq!(parse_registry_trim_disabled("1\r\n"), Some(true));
    assert_eq!(parse_registry_trim_disabled(""), None);
}

#[tokio::test]
async fn hdd_only_system_never_checks_or_flags_ssd_trim() {
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response("MSFT_PhysicalDisk", CmdOutput::ok("3|11|WDC WD20EZRZ\r\n"));
    // Even if TRIM were disabled on the host, an HDD-only machine must not query or warn.
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::ok("NTFS DisableDeleteNotify = 1  (Disabled)\r\n"),
    );
    add_healthy_storage_extras(&mock);

    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_ssd_trim_disabled"));
    assert!(
        module.not_checked().is_empty(),
        "{:?}",
        module.not_checked()
    );
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("DisableDeleteNotify")),
        "HDD-only system must skip TRIM query: {:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn ssd_with_disabled_trim_is_flagged_and_falls_back_to_registry() {
    // Primary path: fsutil reports NTFS DisableDeleteNotify = 1.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::ok("NTFS DisableDeleteNotify = 1  (Deaktiviert)\r\n"),
    );
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock).scan(None).await.unwrap();
    let trim = issues
        .iter()
        .find(|i| i.id == "storage_ssd_trim_disabled")
        .expect("SSD TRIM disabled finding");
    assert_eq!(trim.severity, Severity::Warning);
    assert_eq!(trim.risk_score, RiskScore::Low);
    assert!(trim.is_selected);
    assert!(!trim.advice_only);
    assert!(!trim.requires_reboot);
    assert!(trim.technical_details.contains("Samsung SSD 980 PRO 2TB"));

    // Fallback path: fsutil fails, registry reports NtfsDisableDeleteNotify = 1.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::failed(1, "Access denied"),
    );
    mock.add_response("NtfsDisableDeleteNotify", CmdOutput::ok("1\r\n"));
    add_healthy_storage_extras(&mock);
    let issues = isolated(&mock).scan(None).await.unwrap();
    let trim = issues
        .iter()
        .find(|i| i.id == "storage_ssd_trim_disabled")
        .expect("SSD TRIM disabled via registry fallback");
    assert!(
        trim.technical_details
            .contains("NtfsDisableDeleteNotify = 1")
    );

    // Both fsutil and registry fail -> not_checked, no finding.
    let mock = MockCommandRunner::new();
    mock.add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
    mock.add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::failed(1, "Access denied"),
    );
    mock.add_response(
        "NtfsDisableDeleteNotify",
        CmdOutput::failed(1, "Access denied"),
    );
    add_healthy_storage_extras(&mock);
    let module = isolated(&mock);
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_ssd_trim_disabled"));
    assert_eq!(module.not_checked(), [SSD_TRIM_NOT_CHECKED]);
}

#[tokio::test]
async fn ssd_trim_repair_requires_read_back_verification() {
    // Success + read-back confirms 0 -> Ok.
    let mock = MockCommandRunner::new();
    mock.add_response("behavior set DisableDeleteNotify 0", CmdOutput::ok(""));
    mock.add_response_after(
        "behavior set DisableDeleteNotify 0",
        "behavior query DisableDeleteNotify",
        CmdOutput::ok("NTFS DisableDeleteNotify = 0  (Enabled)\r\n"),
    );
    let module = isolated(&mock);
    let msg = module.fix("storage_ssd_trim_disabled", None).await.unwrap();
    assert!(msg.contains("verified"), "{msg}");
    assert!(
        mock.executed()
            .iter()
            .any(|c| c == "fsutil.exe behavior set DisableDeleteNotify 0"),
        "{:?}",
        mock.executed()
    );

    // Command succeeds, but read-back still shows 1 -> Err.
    let mock = MockCommandRunner::new();
    mock.add_response("behavior set DisableDeleteNotify 0", CmdOutput::ok(""));
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::ok("NTFS DisableDeleteNotify = 1  (Disabled)\r\n"),
    );
    let err = isolated(&mock)
        .fix("storage_ssd_trim_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("still reads back as disabled"), "{err}");

    // Command succeeds, but read-back cannot be read -> Err.
    let mock = MockCommandRunner::new();
    mock.add_response("behavior set DisableDeleteNotify 0", CmdOutput::ok(""));
    mock.add_response(
        "behavior query DisableDeleteNotify",
        CmdOutput::failed(1, "Access denied"),
    );
    mock.add_response(
        "NtfsDisableDeleteNotify",
        CmdOutput::failed(1, "Access denied"),
    );
    let err = isolated(&mock)
        .fix("storage_ssd_trim_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be verified"), "{err}");

    // Command itself fails -> Err.
    let mock = MockCommandRunner::new();
    mock.add_response(
        "behavior set DisableDeleteNotify 0",
        CmdOutput::failed(5, "Access is denied."),
    );
    let err = isolated(&mock)
        .fix("storage_ssd_trim_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("Access is denied."), "{err}");

    // Advice-only storage findings have no repair.
    let mock = MockCommandRunner::new();
    let module = isolated(&mock);
    for id in [
        "storage_system_drive_low_space",
        "storage_esp_low_space",
        "storage_winre_low_space",
    ] {
        assert!(module.fix(id, None).await.is_err(), "{id}");
    }
}

#[tokio::test]
async fn new_storage_powershell_scripts_parse_cleanly() {
    for script in [
        system_drive_space_script("C:"),
        SPECIAL_PARTITIONS_SCRIPT.to_string(),
        DISK_MEDIA_SCRIPT.to_string(),
        TRIM_REGISTRY_SCRIPT.to_string(),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "PowerShell parse error in: {script}"
        );
    }
}

fn vss_storage_output(used: &str, allocated: &str, max: &str) -> String {
    format!(
        "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n\
         Shadow Copy Storage association\n\
            For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\n\
            Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\n\
            Used Shadow Copy Storage space: {used}\n\
            Allocated Shadow Copy Storage space: {allocated}\n\
            Maximum Shadow Copy Storage space: {max}\n"
    )
}

#[tokio::test]
async fn fix_and_repair_pass_volume_total_bytes_for_truncated_percentage() {
    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;

    for via_repair in [false, true] {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "Win32_LogicalDisk",
            CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
        );
        mock.add_response(
            "list shadowstorage",
            CmdOutput::ok(vss_storage_output(
                "20.00 GB (4%)",
                "22.00 GB (4%)",
                "23.00 GB (4%)",
            )),
        );
        mock.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized the shadow copy storage association."),
        );
        mock.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(vss_storage_output(
                "20.00 GB (4%)",
                "22.00 GB (4%)",
                "50.00 GB (10%)",
            )),
        );

        let module = isolated(&mock).with_system_drive("C:");

        if via_repair {
            let res = module
                .repair(crate::modules::storage_vss::ISSUE_ID, None)
                .await
                .expect("repair should match scan and succeed");
            assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        } else {
            module
                .fix(crate::modules::storage_vss::ISSUE_ID, None)
                .await
                .expect("fix should match scan and succeed");
        }

        let cmds = mock.executed();
        assert!(
            cmds.iter()
                .any(|c| c.contains("/for=C: /on=C: /maxsize=10%")),
            "expected /maxsize=10% matching scan() for 23 GB (4%) on 500 GiB, got: {cmds:?}"
        );
        assert!(
            cmds.iter()
                .filter(|c| c.contains("list shadowstorage"))
                .count()
                >= 2,
            "expected post-resize read-back verification, got: {cmds:?}"
        );
    }
}

#[tokio::test]
async fn repair_with_omitted_percent_uses_volume_size_and_never_shrinks() {
    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;
    let before_50_gb = vss_storage_output("12.00 GB", "15.00 GB", "50.00 GB");

    // Case 1: Win32_LogicalDisk succeeds -> 50 GiB on 500 GiB (10%) steps up to 15% (75 GiB).
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Win32_LogicalDisk",
        CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
    );
    mock.add_response("list shadowstorage", CmdOutput::ok(&before_50_gb));
    mock.add_response(
        "resize shadowstorage",
        CmdOutput::ok("Successfully resized the shadow copy storage association."),
    );
    mock.add_response_after(
        "resize shadowstorage",
        "list shadowstorage",
        CmdOutput::ok(vss_storage_output("12.00 GB", "15.00 GB", "75.00 GB")),
    );

    let res = isolated(&mock)
        .with_system_drive("C:")
        .repair(crate::modules::storage_vss::ISSUE_ID, None)
        .await
        .expect("repair with known volume size should expand 50 GB -> 15%");
    assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.contains("/for=C: /on=C: /maxsize=15%")),
        "expected /maxsize=15%, got: {:?}",
        mock.executed()
    );

    // Case 2: Win32_LogicalDisk fails AND vssadmin omits "(N%)" -> refuse to resize.
    let mock_fail = MockCommandRunner::new();
    mock_fail.add_response("Win32_LogicalDisk", CmdOutput::failed(1, "WMI unavailable"));
    mock_fail.add_response("list shadowstorage", CmdOutput::ok(&before_50_gb));

    let err = isolated(&mock_fail)
        .with_system_drive("C:")
        .repair(crate::modules::storage_vss::ISSUE_ID, None)
        .await
        .unwrap_err();
    assert!(!err.is_empty());
    assert!(
        !mock_fail
            .executed()
            .iter()
            .any(|c| c.contains("resize shadowstorage")),
        "must never shrink VSS storage when volume size and percent are unavailable: {:?}",
        mock_fail.executed()
    );
}
