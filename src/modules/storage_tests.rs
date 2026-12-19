use super::*;
use crate::modules::Repaired;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

/// Constructed in the shape of real classic events; see tests/fixtures/README.md.
const STORAGE_ERRORS_XML: &str =
    include_str!("../../tests/fixtures/events/storage_errors_constructed.xml");
const SYSTEM_ERRORS_XML: &str = include_str!("../../tests/fixtures/events/system_errors.xml");
/// The disk query as captured: one healthy NVMe disk.
const PHYSICAL_DISKS: &str =
    include_str!("../../tests/fixtures/console/powershell_physical_disks.bin");
/// The partition layout query as captured: one 2 TB GPT NVMe disk with healthy ESP and WinRE.
const SPECIAL_PARTITIONS_FIXTURE: &str =
    include_str!("../../tests/fixtures/console/powershell_special_partitions.bin");

fn storage_errors() -> Vec<EventRecord> {
    crate::utils::event_xml::parse_events(STORAGE_ERRORS_XML)
}

/// The one `<Event>` of the constructed fixture that contains `needle`.
fn fixture_event(needle: &str) -> &'static str {
    STORAGE_ERRORS_XML
        .split_inclusive("</Event>")
        .find(|event| event.contains(needle))
        .unwrap()
}

fn isolated(mock: &MockCommandRunner) -> StorageModule {
    StorageModule::with_paths(
        ModuleConfig::default(),
        Arc::new(mock.clone()),
        Vec::new(),
        None,
    )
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

fn ran_cmd(mock: &MockCommandRunner, needle: &str) -> bool {
    mock.executed().iter().any(|cmd| cmd.contains(needle))
}

fn has_step(issue: &Issue, needle: &str) -> bool {
    issue.fix_steps.iter().any(|step| step.contains(needle))
}

/// Fluent mock builder where overrides registered before `.healthy()` win over baseline answers.
struct StorageMock {
    mock: MockCommandRunner,
}

impl StorageMock {
    fn new() -> Self {
        Self {
            mock: MockCommandRunner::new(),
        }
    }

    fn with(self, pattern: &str, out: CmdOutput) -> Self {
        self.mock.add_response(pattern, out);
        self
    }

    fn with_error(self, pattern: &str, err: &str) -> Self {
        self.mock.add_error(pattern, err);
        self
    }

    fn with_after(self, trigger: &str, pattern: &str, out: CmdOutput) -> Self {
        self.mock.add_response_after(trigger, pattern, out);
        self
    }

    fn healthy(self) -> MockCommandRunner {
        self.mock
            .add_response("DirtyBitSet", CmdOutput::ok("False\r\n"));
        self.mock
            .add_response("Get-PhysicalDisk", CmdOutput::ok(PHYSICAL_DISKS));
        self.mock.add_response("wevtutil.exe", CmdOutput::ok(""));
        self.mock.add_response(
            "Win32_LogicalDisk",
            CmdOutput::ok("C:|245482201088|1799247360000\r\n"),
        );
        self.mock.add_response(
            "MSFT_Partition",
            CmdOutput::ok(
                "0|1|{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|104857600|64254976|100663296\r\n\
                 0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|1048576000|419430400|1048571904\r\n",
            ),
        );
        self.mock.add_response(
            "MSFT_PhysicalDiskToStorageReliabilityCounter",
            CmdOutput::ok(r#"{"ok":true,"error_code":"","hresult":"","error":"","disks":[]}"#),
        );
        self.mock.add_response(
            "Win32_EncryptableVolume",
            CmdOutput::ok(
                r#"{"ok":true,"supported":false,"error_code":"InvalidNamespace","hresult":"0x8004100e","error":"","volumes":[]}"#,
            ),
        );
        self.mock.add_response(
            "MSFT_PhysicalDisk",
            CmdOutput::ok("4|17|Samsung SSD 980 PRO 2TB\r\n"),
        );
        self.mock.add_response(
            "behavior query DisableDeleteNotify",
            CmdOutput::ok(
                "NTFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\n\
                 ReFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\n",
            ),
        );
        self.mock.add_response(
            "vssadmin.exe",
            CmdOutput::ok(vss_storage_output(
                "1.00 GB (1%)",
                "2.00 GB (2%)",
                "10.00 GB (10%)",
            )),
        );
        self.mock
    }

    fn into_mock(self) -> MockCommandRunner {
        self.mock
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

fn missing_folder(name: &str) -> PathBuf {
    std::env::temp_dir()
        .join("winmedic_no_such_storage_folder")
        .join(name)
}

#[cfg(windows)]
fn mklink_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;

    let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

// ============================================================================
// SMART / Physical Disks & not_checked Boundaries
// ============================================================================

#[tokio::test]
async fn physical_disk_parser_and_multi_disk_smart_findings() {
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

    assert!(
        isolated(&StorageMock::new().healthy())
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );

    // #266: each degraded disk gets its own finding, including names with `|`.
    let multi_raw = PHYSICAL_DISKS.replace("|Healthy|", "|Warning|")
        + "WD-WX12A34B5C6D|5000C500A1B2C3D4|Unhealthy|Predictive Failure|WDC WD20EZRZ\r\n"
        + "||Warning|OK|Generic | USB Disk\r\n";
    let parsed_multi = parse_physical_disks(&multi_raw);
    assert_eq!(parsed_multi[2].name, "Generic | USB Disk");
    assert!(parsed_multi.iter().all(PhysicalDisk::degraded));

    let mock = StorageMock::new()
        .with("Get-PhysicalDisk", CmdOutput::ok(multi_raw))
        .healthy();
    let issues = isolated(&mock).scan(None).await.unwrap();
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "storage_smart_warning_0025_3800_0000_0001",
            "storage_smart_warning_wd_wx12a34b5c6d",
            "storage_smart_warning_generic___usb_disk",
        ]
    );
    for issue in &issues {
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(issue.advice_only && !issue.is_selected);
    }
    assert!(
        issues[1]
            .technical_details
            .starts_with("WDC WD20EZRZ | Health: Unhealthy | Status: Predictive Failure")
    );
    assert!(
        issues[2]
            .technical_details
            .starts_with("Generic | USB Disk | Health: Warning | Status: OK")
    );
}

/// #266 & #338: failed or timed-out probes record `not_checked`, and a clean scan clears prior notes.
#[tokio::test]
async fn smart_and_event_log_failures_report_not_checked_and_clear_when_healthy() {
    struct ProbeCase(
        &'static str,
        Result<CmdOutput, &'static str>,
        CmdOutput,
        &'static [&'static str],
        bool,
    );

    let denied_smart = || Ok(CmdOutput::failed(1, "Get-PhysicalDisk : Access denied"));
    const ALL_DENIED_NOTES: &[&str] = &[
        crate::modules::storage_vss::NOT_CHECKED_VOLSNAP_EVENTS,
        SMART_NOT_CHECKED,
        STORAGE_ERRORS_NOT_CHECKED,
    ];
    let cases = [
        ProbeCase(
            "smart_exit_1",
            denied_smart(),
            CmdOutput::ok(""),
            &[SMART_NOT_CHECKED],
            true,
        ),
        ProbeCase(
            "smart_spawn_err",
            Err("timed out"),
            CmdOutput::ok(""),
            &[SMART_NOT_CHECKED],
            true,
        ),
        ProbeCase(
            "smart_and_events_denied",
            denied_smart(),
            CmdOutput::failed(5, "Access is denied."),
            ALL_DENIED_NOTES,
            true,
        ),
        ProbeCase(
            "all_healthy_clears_prior",
            Ok(CmdOutput::ok(PHYSICAL_DISKS)),
            CmdOutput::ok(""),
            &[],
            false,
        ),
    ];

    for ProbeCase(label, disks, events, expected_notes, smart_unchecked) in cases {
        let builder = match disks {
            Ok(out) => StorageMock::new().with("Get-PhysicalDisk", out),
            Err(err) => StorageMock::new().with_error("Get-PhysicalDisk", err),
        };
        let mock = builder.with("wevtutil.exe", events).healthy();
        let module = isolated(&mock);
        module.not_checked.push("From the scan before.");

        let (tx, mut rx) = tokio::sync::mpsc::channel(100);
        let issues = module.scan(Some(tx)).await.unwrap();
        assert!(issues.is_empty(), "{label}: {issues:?}");
        assert_eq!(module.not_checked(), expected_notes, "{label}");

        let mut steps = Vec::new();
        while let Ok(p) = rx.try_recv() {
            steps.push(p.current_step);
        }
        if smart_unchecked {
            assert!(
                steps.iter().any(|s| s == "SMART status not checked"),
                "{steps:?}"
            );
            assert!(
                !steps.iter().any(|s| s == "SMART status checked"),
                "{steps:?}"
            );
        }
    }
}

// ============================================================================
// Storage Event Log Errors
// ============================================================================

#[test]
fn storage_errors_finding_classifies_severity_limits_and_dedup() {
    assert!(storage_errors_finding("storage", &[], &[]).is_none());
    let non_storage = crate::utils::event_xml::parse_events(SYSTEM_ERRORS_XML);
    assert!(storage_errors_finding("storage", &non_storage, &[]).is_none());

    let all_four = storage_errors();
    let retries_only: Vec<EventRecord> = all_four
        .iter()
        .filter(|e| matches!(e.event_id, 129 | 153))
        .cloned()
        .collect();
    let resets = crate::utils::event_xml::parse_events(
        &fixture_event(">129</EventID>").repeat(STORAGE_ERROR_LIMIT),
    );
    let bad_block = crate::utils::event_xml::parse_events(fixture_event(">7</EventID>"));
    let mut resets_with_bad = resets.clone();
    resets_with_bad[STORAGE_ERROR_LIMIT - 1] = bad_block[0].clone();

    struct ErrorCase<'a>(
        &'static str,
        &'a [EventRecord],
        &'a [EventRecord],
        Severity,
        usize,
        &'static str,
    );
    let cases = [
        ErrorCase("all_four", &all_four, &[], Severity::Critical, 4, "4"),
        ErrorCase(
            "retries_only",
            &retries_only,
            &[],
            Severity::Warning,
            2,
            "2",
        ),
        ErrorCase(
            "below_limit_19",
            &resets[1..],
            &[],
            Severity::Warning,
            STORAGE_ERROR_LIMIT - 1,
            "19",
        ),
        ErrorCase(
            "full_limit_20",
            &resets,
            &[],
            Severity::Warning,
            STORAGE_ERROR_LIMIT,
            "20 or more",
        ),
        ErrorCase(
            "dedup_bad_block",
            &resets_with_bad,
            &bad_block,
            Severity::Critical,
            STORAGE_ERROR_LIMIT,
            "20 or more",
        ),
    ];

    for ErrorCase(label, events, data_loss, severity, line_count, count_label) in cases {
        let issue = storage_errors_finding("storage", events, data_loss).unwrap();
        assert_eq!(
            (issue.id.as_str(), issue.severity),
            ("storage_disk_errors", severity),
            "{label}"
        );
        assert!(issue.advice_only, "{label}");
        assert_eq!(
            issue.title,
            format!(
                "Windows logged {count_label} storage error(s) in the last {STORAGE_ERROR_DAYS} days"
            ),
            "{label}"
        );
        let lines: Vec<&str> = issue.technical_details.lines().collect();
        assert_eq!(lines.len(), line_count, "{label}");
        if label == "all_four" {
            assert!(
                lines
                    .iter()
                    .any(|l| l.ends_with(r"disk  Event 7  bad block  \Device\Harddisk1\DR1"))
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.ends_with("Ntfs  Event 55  file system structure damaged  D:"))
            );
            assert!(lines.iter().any(|l| l.contains("Event 129")));
        }
    }
}

/// 20 resets newer than a bad block: the second data-loss query promotes the finding to Critical.
#[tokio::test]
async fn storage_errors_scan_queries_filters_and_second_data_loss_pass() {
    let expected_primary = format!("wevtutil.exe {}", storage_errors_query().join(" "));
    let expected_data_loss = format!("wevtutil.exe {}", data_loss_errors_query().join(" "));
    assert!(STORAGE_ERRORS.contains("and Level<=3") && DATA_LOSS_ERRORS.contains("and Level<=3"));
    assert!(!DATA_LOSS_ERRORS.contains("EventID=129") && !DATA_LOSS_ERRORS.contains("EventID=153"));
    assert!(expected_primary.contains("timediff(@SystemTime) <= 2592000000"));

    let storage_queries = |mock: &MockCommandRunner| -> Vec<String> {
        mock.executed()
            .into_iter()
            .filter(|c| c.starts_with("wevtutil.exe") && !c.contains("volsnap"))
            .collect()
    };

    // Standard scan (< 20 events): single storage error query.
    let mock = StorageMock::new()
        .with("volsnap", CmdOutput::ok(""))
        .with("wevtutil.exe", CmdOutput::ok(STORAGE_ERRORS_XML))
        .healthy();
    let issues = isolated(&mock).scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "storage_disk_errors"));
    assert_eq!(
        storage_queries(&mock),
        std::slice::from_ref(&expected_primary)
    );

    // Burst of 20 resets + older bad block: second query surfaces Event 7 as Critical.
    let mock = StorageMock::new()
        .with("volsnap", CmdOutput::ok(""))
        .with(
            "EventID=129",
            CmdOutput::ok(fixture_event(">129</EventID>").repeat(STORAGE_ERROR_LIMIT)),
        )
        .with("wevtutil.exe", CmdOutput::ok(fixture_event(">7</EventID>")))
        .healthy();
    let issues = isolated(&mock).scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_disk_errors")
        .unwrap();
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(
        issue.technical_details.lines().count(),
        STORAGE_ERROR_LIMIT + 1
    );
    assert!(
        issue
            .technical_details
            .ends_with(r"disk  Event 7  bad block  \Device\Harddisk1\DR1")
    );
    assert_eq!(
        storage_queries(&mock),
        [expected_primary, expected_data_loss]
    );
}

// ============================================================================
// Dirty Bit, System Drive Selection, and chkdsk
// ============================================================================

#[test]
fn dirty_bit_drive_and_chkdsk_parsers_handle_verdicts_negations_and_codes() {
    for (input, expected) in [
        ("True\r\n", Some(true)),
        ("False", Some(false)),
        ("", None),
        ("Zugriff verweigert", None),
    ] {
        assert_eq!(parse_dirty_bit_set(input), expected, "{input:?}");
    }

    // Regression: German "ist NICHT fehlerhaft" / English "is NOT Dirty" / usage / errors.
    for (input, expected) in [
        ("Volume - C: ist NICHT fehlerhaft.", false),
        ("Volume - C: is NOT Dirty", false),
        ("Volume - C: ist nicht beschädigt.", false),
        ("Volume - C: ist nicht beschaedigt.", false),
        ("Volume - C: is Dirty", true),
        ("Volume - C: ist fehlerhaft.", true),
        ("Volume - C: ist beschädigt.", true),
        ("", false),
        ("Fehler 5: Zugriff verweigert", false),
        ("Usage: fsutil dirty {query | set} <volume path>", false),
        ("---- DIRTY Meaning: the dirty bit is set", false),
    ] {
        assert_eq!(volume_is_dirty(input), expected, "{input:?}");
    }

    for (path, expected) in [
        (r"D:\Windows", Some("D:")),
        (r"c:\WINDOWS", Some("C:")),
        (r"\\server\share\Windows", None),
        ("", None),
    ] {
        assert_eq!(drive_of(path).as_deref(), expected, "{path:?}");
    }
    assert_eq!(system_drive().len(), 2);

    let module = isolated(&MockCommandRunner::new())
        .with_system_drive("D:")
        .with_system_drive("E:' or '1'='1");
    assert_eq!(module.system_drive, "D:");

    let meanings: Vec<&str> = (0..=3).map(chkdsk_exit_meaning).collect();
    assert!(meanings.iter().all(|m| !m.is_empty()));
    let unexpected = chkdsk_exit_meaning(99);
    assert!(!unexpected.is_empty() && !meanings.contains(&unexpected));
}

#[tokio::test]
async fn dirty_bit_scan_covers_wmi_fsutil_fallback_drive_letter_and_not_checked() {
    struct DirtyScan {
        label: &'static str,
        drive: &'static str,
        wmi: Result<CmdOutput, &'static str>,
        fsutil: Option<CmdOutput>,
        dirty: bool,
        unchecked: bool,
    }
    impl DirtyScan {
        fn wmi(label: &'static str, drive: &'static str, out: &str, dirty: bool) -> Self {
            Self {
                label,
                drive,
                wmi: Ok(CmdOutput::ok(out)),
                fsutil: None,
                dirty,
                unchecked: false,
            }
        }
        fn fsutil(
            label: &'static str,
            wmi: Result<&str, &'static str>,
            fsutil: CmdOutput,
            dirty: bool,
            unchecked: bool,
        ) -> Self {
            Self {
                label,
                drive: "C:",
                wmi: wmi.map(CmdOutput::ok),
                fsutil: Some(fsutil),
                dirty,
                unchecked,
            }
        }
    }

    let cases = [
        DirtyScan::wmi("wmi_true_c", "C:", "True\r\n", true),
        DirtyScan::wmi("wmi_false_c", "C:", "False\r\n", false),
        DirtyScan::wmi("wmi_clean_d", "D:", "False\r\n", false),
        DirtyScan::wmi("wmi_dirty_d", "D:", "True\r\n", true),
        DirtyScan::fsutil(
            "wmi_empty_dirty",
            Ok("\r\n"),
            CmdOutput::ok("Volume - C: is Dirty"),
            true,
            false,
        ),
        DirtyScan::fsutil(
            "wmi_err_dirty",
            Err("WMI unavailable"),
            CmdOutput::ok("Volume - C: is Dirty"),
            true,
            false,
        ),
        DirtyScan::fsutil(
            "fsutil_clean_de",
            Ok("\r\n"),
            CmdOutput::ok("Volume - C: ist NICHT fehlerhaft."),
            false,
            false,
        ),
        DirtyScan::fsutil(
            "fsutil_clean_en",
            Ok("\r\n"),
            CmdOutput::ok("Volume - C: is NOT Dirty"),
            false,
            false,
        ),
        DirtyScan::fsutil(
            "fsutil_refused",
            Ok("\r\n"),
            CmdOutput::failed(1, "Fehler 5: Zugriff verweigert"),
            false,
            true,
        ),
    ];

    for case in cases {
        let wmi_pat = format!("DriveLetter='{}'", case.drive);
        let expect_fsutil = case.fsutil.is_some();
        let mut builder = match case.wmi {
            Ok(out) => StorageMock::new().with(&wmi_pat, out),
            Err(err) => StorageMock::new().with_error(&wmi_pat, err),
        };
        if let Some(out) = case.fsutil {
            builder = builder.with(&format!("dirty query {}", case.drive), out);
        }
        let mock = builder.healthy();
        let module = isolated(&mock).with_system_drive(case.drive);

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let issues = module.scan(Some(tx)).await.unwrap();
        let dirty = issues.iter().find(|i| i.id == "storage_dirty_bit");

        assert_eq!(dirty.is_some(), case.dirty, "{}: {issues:?}", case.label);
        assert_eq!(
            ran_cmd(&mock, "fsutil.exe dirty query"),
            expect_fsutil,
            "{}",
            case.label
        );
        assert_eq!(
            module
                .not_checked()
                .iter()
                .any(|n| n == DIRTY_BIT_NOT_CHECKED),
            case.unchecked,
            "{}",
            case.label
        );

        if let Some(issue) = dirty {
            assert_eq!(
                (issue.severity, issue.risk_score),
                (Severity::Critical, RiskScore::High)
            );
            assert!(
                issue.requires_reboot && !issue.is_selected,
                "{}",
                case.label
            );
            assert_eq!(
                (issue.benefit, issue.pace),
                (Some(RepairBenefit::Disk), Some(RepairPace::Long))
            );
            assert_eq!(
                issue.fix_steps[0],
                format!("Run chkdsk {} /scan online", case.drive)
            );
            if !expect_fsutil {
                assert_eq!(
                    issue.technical_details,
                    format!("Win32_Volume {} DirtyBitSet = True", case.drive)
                );
            }
        } else if case.label == "wmi_clean_d" {
            let mut steps = Vec::new();
            while let Ok(p) = rx.try_recv() {
                steps.push(p.current_step);
            }
            assert!(
                steps.iter().any(|s| s == "File system D: is clean"),
                "{steps:?}"
            );
        }
    }
}

#[tokio::test]
async fn dirty_bit_fix_handles_spawn_failure_exit_codes_drive_and_readback() {
    struct ChkdskCase(
        &'static str,
        &'static str,
        Option<CmdOutput>,
        Option<&'static str>,
        bool,
    );

    let cases = [
        ChkdskCase("spawn_fail", "C:", None, None, false),
        ChkdskCase(
            "exit_3_offline",
            "C:",
            Some(CmdOutput::failed(3, "")),
            None,
            false,
        ),
        ChkdskCase(
            "d_drive_only",
            "D:",
            Some(CmdOutput::ok("")),
            Some("False"),
            true,
        ),
        ChkdskCase(
            "readback_dirty",
            "C:",
            Some(CmdOutput::ok("")),
            Some("True"),
            true,
        ),
        ChkdskCase(
            "readback_clean",
            "C:",
            Some(CmdOutput::ok("")),
            Some("False"),
            true,
        ),
    ];

    let (mut dirty_msg, mut clean_msg) = (String::new(), String::new());
    for ChkdskCase(label, drive, chkdsk, readback, expect_ok) in cases {
        let mut builder = StorageMock::new();
        if let Some(out) = chkdsk {
            builder = builder.with("chkdsk.exe", out);
        }
        if let Some(wmi) = readback {
            builder = builder.with("DirtyBitSet", CmdOutput::ok(wmi));
        }
        let mock = builder.into_mock();
        let res = isolated(&mock)
            .with_system_drive(drive)
            .fix("storage_dirty_bit", None)
            .await;

        assert_eq!(res.is_ok(), expect_ok, "{label}: {res:?}");
        let ran = mock.executed();
        let expected_cmd = format!("chkdsk.exe {drive} /scan");
        assert!(ran.iter().any(|c| c == &expected_cmd), "{label}: {ran:?}");
        assert_eq!(
            ran_cmd(&mock, "DirtyBitSet"),
            readback.is_some(),
            "{label}: {ran:?}"
        );
        if drive == "D:" {
            assert!(!ran_cmd(&mock, "C:"), "{ran:?}");
        }
        match label {
            "exit_3_offline" => assert!(res.unwrap_err().contains("exit code 3")),
            "readback_dirty" => dirty_msg = res.unwrap(),
            "readback_clean" => clean_msg = res.unwrap(),
            _ => {}
        }
    }
    assert_ne!(
        dirty_msg, clean_msg,
        "read-back must distinguish dirty vs cleared"
    );
}

#[tokio::test]
async fn the_chkdsk_preflight_is_traced_only_in_verbose_mode() {
    use crate::utils::debug_log::parse_debug_line;

    for verbose in [false, true] {
        let mock = StorageMock::new()
            .with("chkdsk.exe", CmdOutput::ok(""))
            .into_mock();
        let config = ModuleConfig {
            verbose_logging: verbose,
            ..ModuleConfig::default()
        };
        let module = StorageModule::with_paths(config, Arc::new(mock), Vec::new(), None);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<FixProgress>(256);
        let _ = module.fix("storage_dirty_bit", Some(tx)).await;

        let mut traces = Vec::new();
        while let Ok(p) = rx.try_recv() {
            if let Some(line) = p.console_line
                && parse_debug_line(&line).is_some()
            {
                traces.push(line);
            }
        }
        if verbose {
            assert!(
                traces.iter().any(|l| l.contains("chkdsk.exe C: /scan")),
                "{traces:?}"
            );
        } else {
            assert!(traces.is_empty(), "{traces:?}");
        }
    }
}

// ============================================================================
// Temp Files & Folder Deduplication
// ============================================================================

#[test]
fn folder_deduplication_folds_case_separators_unicode_and_dotdot() {
    let upper = PathBuf::from(format!("{}\\", missing_folder("TEMP").display()));
    assert!(same_folder(&missing_folder("Temp"), &upper));
    assert!(same_folder(
        &missing_folder("Ärger"),
        &missing_folder("ärger")
    ));
    assert!(!same_folder(
        &missing_folder("Temp"),
        &missing_folder("Other")
    ));

    let root = TempDir::new("storage_folders");
    let sub = root.create_dir("Sub");
    let other = root.create_dir("Other");
    assert!(same_folder(
        &sub,
        &root.path().join("Sub").join("..").join("Sub")
    ));
    assert!(!same_folder(&sub, &other));
    assert!(!same_folder(&sub, root.path()));

    let kept = distinct_folders([
        missing_folder("Temp"),
        PathBuf::from(format!("{}\\", missing_folder("temp").display())),
        missing_folder("Other"),
    ]);
    assert_eq!(kept, [missing_folder("Temp"), missing_folder("Other")]);
}

/// Covers sub-MB temp files, #250 minimum age filtering, and duplicate temp folder deduplication.
#[tokio::test]
async fn temp_file_scan_and_fix_respect_small_files_min_age_and_dedup() {
    let mock = MockCommandRunner::with_default_success();

    // 1. Sub-MB files (3 x 100 KB) count in reclaimable_bytes and get deleted.
    let temp = TempDir::new("storage_temp_small");
    for name in ["a.tmp", "b.tmp", "c.tmp"] {
        temp.write_file(name, vec![0u8; 100 * 1024]);
    }
    let module = sandboxed(&temp, None, &mock);
    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(issue.reclaimable_bytes, Some(300 * 1024));
    assert!(issue.deletes_files);
    module.fix("storage_temp_bloat", None).await.unwrap();
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);

    // 2. #250: files written within the last day stay untouched; real module enforces TEMP_FILE_MIN_AGE.
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let age_temp = TempDir::new("storage_temp_age");
    let old = age_temp.write_file("old.tmp", vec![0u8; 100 * 1024]);
    let fresh = age_temp.write_file("fresh.tmp", vec![0u8; 900 * 1024]);
    crate::modules::system_cleaner::tests::written_ago(&old, 3 * DAY, 2 * DAY);
    let age_module = sandboxed(&age_temp, None, &mock).with_temp_min_age(TEMP_FILE_MIN_AGE);
    let age_issues = age_module.scan(None).await.unwrap();
    let age_issue = age_issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(age_issue.reclaimable_bytes, Some(100 * 1024));
    age_module.fix("storage_temp_bloat", None).await.unwrap();
    assert!(!old.exists() && fresh.exists());
    assert_eq!(
        StorageModule::with_runner(ModuleConfig::default(), Arc::new(mock.clone())).temp_min_age,
        TEMP_FILE_MIN_AGE
    );

    // 3. Same folder listed twice (%TEMP% == %SystemRoot%\Temp) is measured once.
    let dup_temp = TempDir::new("storage_temp_twice");
    dup_temp.write_file("a.tmp", vec![0u8; 1000]);
    dup_temp.write_file("b.tmp", vec![0u8; 2000]);
    let again = PathBuf::from(format!("{}\\", dup_temp.path().display()));
    let dup_module = StorageModule::with_paths(
        ModuleConfig {
            temp_clean_threshold_mb: 0,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        distinct_folders([dup_temp.path().to_path_buf(), again]),
        None,
    );
    let dup_issues = dup_module.scan(None).await.unwrap();
    let dup_issue = dup_issues
        .iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(dup_issue.reclaimable_bytes, Some(3000));
}

// ============================================================================
// Explorer Icon Cache & Zone-A Junction / Reparse Safety
// ============================================================================

#[tokio::test]
async fn icon_cache_scan_respects_size_threshold() {
    for (label, size, expect_finding) in [
        ("bloated_over_limit", ICON_CACHE_LIMIT_BYTES + 1, true),
        ("normal_4k", 4096, false),
    ] {
        let temp = TempDir::new(&format!("storage_icon_t_{label}"));
        let explorer = TempDir::new(&format!("storage_icon_e_{label}"));
        let file = std::fs::File::create(explorer.join("iconcache_256.db")).unwrap();
        file.set_len(size).unwrap();
        drop(file);
        explorer.write_file("thumbcache_256.db", b"not the icon cache");

        let mock = MockCommandRunner::with_default_success();
        let issues = sandboxed(&temp, Some(&explorer), &mock)
            .scan(None)
            .await
            .unwrap();
        let found = issues.iter().find(|i| i.id == "storage_icon_cache_bloated");
        assert_eq!(found.is_some(), expect_finding, "{label}: {issues:?}");
        if let Some(issue) = found {
            assert_eq!(issue.severity, Severity::Info);
            assert_eq!(issue.risk_score, RiskScore::Low);
            assert!(!issue.is_selected && issue.deletes_files && issue.frees_unmeasured);
            assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts));
            assert!(
                issue
                    .technical_details
                    .ends_with("in 1 iconcache_*.db files")
            );
        }
    }
}

#[tokio::test]
async fn icon_cache_repair_deletes_readonly_handles_locked_and_restarts_explorer() {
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
    sandboxed(&temp, Some(&explorer), &mock)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(!cache_a.exists() && !cache_ro.exists() && keep.exists());
    assert!(ran_cmd(&mock, "Stop-Process -Name explorer"));
    assert!(ran_cmd(&mock, "/trustlevel:0x20000"));
    assert!(!ran_cmd(&mock, "Remove-Item"));

    // Locked icon cache files fail the repair, remain on disk, and still restart Explorer.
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

    let mock_locked = MockCommandRunner::with_default_success();
    let res = sandboxed(&temp, Some(&explorer_locked), &mock_locked)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await;
    assert!(res.is_err());
    assert!(lock_a.exists() && lock_b.exists());
    assert!(ran_cmd(&mock_locked, "/trustlevel:0x20000"));
}

#[cfg(windows)]
#[tokio::test]
async fn icon_cache_blocks_reparse_children_ancestor_and_root_junctions() {
    let temp = TempDir::new("storage_icon_reparse_temp");

    // 1. Reparse-point child inside Explorer dir is ignored while real cache is deleted.
    let explorer = TempDir::new("storage_icon_reparse_explorer");
    let target = TempDir::new("storage_icon_reparse_target");
    let sentinel = target.write_file("keep.txt", b"do not delete");
    let real_cache = explorer.write_file("iconcache_96.db", vec![0u8; 4096]);
    let evil_link = explorer.join("iconcache_evil.db");
    mklink_junction(&evil_link, target.path());

    let mock = MockCommandRunner::with_default_success();
    sandboxed(&temp, Some(&explorer), &mock)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(!real_cache.exists() && evil_link.exists() && sentinel.exists());
    let _ = std::fs::remove_dir(&evil_link);

    // 2. Explorer folder behind an ancestor junction is refused with zero commands run.
    let nested_target = TempDir::new("storage_icon_anc_target");
    let nested_explorer = nested_target.create_dir("Explorer");
    let nested_file = nested_explorer.join("iconcache_256.db");
    std::fs::write(&nested_file, b"secret").unwrap();
    let anc_link = temp.join("anc_link");
    mklink_junction(&anc_link, nested_target.path());

    let mock_anc = MockCommandRunner::new();
    let anc_module = StorageModule::with_paths(
        ModuleConfig::default(),
        Arc::new(mock_anc.clone()),
        vec![temp.path().to_path_buf()],
        Some(anc_link.join("Explorer")),
    );
    assert!(
        anc_module
            .fix("storage_icon_cache_bloated", None)
            .await
            .is_err()
    );
    assert!(mock_anc.executed().is_empty() && nested_file.exists());
    let _ = std::fs::remove_dir(&anc_link);

    // 3. Explorer folder itself is a junction: scan ignores it and fix executes nothing.
    let link_target = TempDir::new("storage_icon_link_target");
    let big = std::fs::File::create(link_target.join("iconcache_256.db")).unwrap();
    big.set_len(ICON_CACHE_LIMIT_BYTES + 1).unwrap();
    drop(big);
    let link = TempDir::new("storage_icon_link_explorer");
    std::fs::remove_dir(link.path()).unwrap();
    mklink_junction(link.path(), link_target.path());

    let scan_mock = MockCommandRunner::with_default_success();
    let issues = sandboxed(&temp, Some(&link), &scan_mock)
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id == "storage_icon_cache_bloated"));

    let fix_mock = MockCommandRunner::new();
    assert!(
        sandboxed(&temp, Some(&link), &fix_mock)
            .fix("storage_icon_cache_bloated", None)
            .await
            .is_err()
    );
    assert!(fix_mock.executed().is_empty() && link_target.join("iconcache_256.db").exists());
}

#[tokio::test]
async fn the_icon_cache_script_parses_and_launches_explorer_non_elevated() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(STOP_EXPLORER_SCRIPT).await,
        0
    );
    let script = StorageModule::restart_explorer_script();
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    assert!(!STOP_EXPLORER_SCRIPT.contains("Remove-Item") && !script.contains("Remove-Item"));
    assert!(!script.contains("Start-Process explorer"));
    assert!(script.contains("/trustlevel:0x20000"));
    assert!(!script.contains("$env:SystemRoot"));
    let win_root = crate::utils::cmd::windows_root();
    assert!(
        script.contains(&ps_single_quoted(
            &win_root
                .join("System32")
                .join("runas.exe")
                .to_string_lossy()
        ))
    );
    assert!(script.contains(&ps_single_quoted(
        &win_root.join("explorer.exe").to_string_lossy()
    )));
}

// ============================================================================
// System Drive Free Space, Special Partitions (ESP / WinRE), and SSD TRIM
// ============================================================================

#[test]
fn parse_system_drive_space_handles_real_output_and_rejects_bad_input() {
    for (input, expected) in [
        (
            "C:|245482201088|1799247360000\r\n",
            Some(SystemDriveSpace {
                drive: "C:".to_string(),
                free_bytes: 245_482_201_088,
                total_bytes: 1_799_247_360_000,
            }),
        ),
        (
            "D:|1024|2048",
            Some(SystemDriveSpace {
                drive: "D:".to_string(),
                free_bytes: 1024,
                total_bytes: 2048,
            }),
        ),
        ("C:|1024|0", None),
        ("", None),
        ("Access denied", None),
    ] {
        assert_eq!(parse_system_drive_space(input), expected, "{input:?}");
    }
}

#[tokio::test]
async fn system_drive_space_scan_handles_thresholds_drive_letter_and_failure() {
    const GB: u64 = 1024 * 1024 * 1024;
    struct DriveCase(
        &'static str,
        &'static str,
        &'static str,
        CmdOutput,
        Option<Severity>,
        bool,
    );

    let cases = [
        DriveCase(
            "healthy_10gb",
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::ok(format!("C:|{}|{}\r\n", 10 * GB, 500 * GB)),
            None,
            false,
        ),
        DriveCase(
            "warning_6gb",
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::ok(format!("C:|{}|{}\r\n", 6 * GB, 500 * GB)),
            Some(Severity::Warning),
            false,
        ),
        DriveCase(
            "critical_2gb_d",
            "D:",
            "DeviceID='D:'",
            CmdOutput::ok(format!("D:|{}|{}\r\n", 2 * GB, 250 * GB)),
            Some(Severity::Critical),
            false,
        ),
        DriveCase(
            "wmi_failed",
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::failed(1, "WMI unavailable"),
            None,
            true,
        ),
    ];

    for DriveCase(label, drive, pattern, output, severity, unchecked) in cases {
        let mock = StorageMock::new().with(pattern, output).healthy();
        let module = isolated(&mock).with_system_drive(drive);
        let issues = module.scan(None).await.unwrap();
        let found = issues
            .iter()
            .find(|i| i.id == "storage_system_drive_low_space");

        match severity {
            Some(sev) => {
                let issue = found.unwrap_or_else(|| panic!("{label}: expected finding"));
                assert_eq!(
                    (issue.severity, issue.risk_score),
                    (sev, RiskScore::Low),
                    "{label}"
                );
                assert!(issue.advice_only && !issue.is_selected && !issue.requires_reboot);
                assert!(
                    issue
                        .technical_details
                        .starts_with(&format!("Drive: {drive}\n"))
                );
            }
            None => assert!(found.is_none(), "{label}: {found:?}"),
        }
        if drive == "C:" {
            let expected: &[&str] = if unchecked {
                &[SYSTEM_DRIVE_SPACE_NOT_CHECKED]
            } else {
                &[]
            };
            assert_eq!(module.not_checked(), expected, "{label}");
        }
    }
}

#[test]
fn special_partitions_fixture_and_legacy_guid_parser() {
    let layout = parse_partition_layout(SPECIAL_PARTITIONS_FIXTURE);
    assert_eq!(layout.disks.len(), 1);
    assert_eq!(
        (
            layout.disks[0].disk_number,
            layout.disks[0].partition_style,
            layout.disks[0].size_bytes
        ),
        (0, DiskPartitionStyle::Gpt, 2_000_398_934_016)
    );
    assert_eq!(layout.partitions.len(), 4);
    assert_eq!(
        (
            layout.partitions[2].partition_number,
            layout.partitions[2].drive_letter
        ),
        (3, Some('C'))
    );
    assert_eq!(
        (
            layout.partitions[3].partition_number,
            layout.partitions[3].drive_letter
        ),
        (4, None)
    );
    assert_eq!(layout.special.len(), 2);
    assert_eq!(
        (layout.special[0].kind, layout.special[1].kind),
        (SpecialPartitionKind::Esp, SpecialPartitionKind::WinRe)
    );
    assert!(special_partition_findings_with_layout("storage", &layout, "C:").is_empty());

    let legacy = "\
        0|1|{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}|104857600|64254976|100663296\r\n\
        0|2|{e3c9e316-0b5c-4db8-817d-f92df00215ae}|16777216||\r\n\
        0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|987758592|60461056|987754496\r\n";
    let parsed = parse_special_partitions(legacy);
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        (parsed[0].kind, parsed[0].free_bytes),
        (SpecialPartitionKind::Esp, Some(64_254_976))
    );
    assert_eq!(
        (parsed[1].kind, parsed[1].free_bytes),
        (SpecialPartitionKind::WinRe, Some(60_461_056))
    );
}

#[tokio::test]
async fn esp_and_winre_thresholds_legacy_bios_and_query_failure() {
    const MB: u64 = 1024 * 1024;
    let part = |num, kind, size_mb, free_mb: Option<u64>, vol_mb: Option<u64>| SpecialPartition {
        disk_number: 0,
        partition_number: num,
        kind,
        partition_bytes: size_mb * MB,
        free_bytes: free_mb.map(|m| m * MB),
        volume_bytes: vol_mb.map(|m| m * MB),
    };

    for (label, output, expected_ids, expected_notes) in [
        ("legacy_bios_empty", CmdOutput::ok(""), &[][..], &[][..]),
        (
            "query_failed",
            CmdOutput::failed(1, "Access denied"),
            &[][..],
            &[SPECIAL_PARTITIONS_NOT_CHECKED][..],
        ),
        (
            "healthy_esp_low_winre",
            CmdOutput::ok(
                "0|1|{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|104857600|64254976|100663296\r\n\
                 0|4|{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|987758592|60461056|987754496\r\n",
            ),
            &["storage_winre_low_space"][..],
            &[][..],
        ),
    ] {
        let mock = StorageMock::new().with("MSFT_Partition", output).healthy();
        let module = isolated(&mock);
        let issues = module.scan(None).await.unwrap();
        let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, expected_ids, "{label}");
        assert_eq!(module.not_checked(), expected_notes, "{label}");
        for issue in &issues {
            assert_eq!(issue.severity, Severity::Warning, "{label}");
            assert!(issue.advice_only && !issue.is_selected && !issue.requires_reboot);
        }
    }

    for (label, parts, want_id, want_sev) in [
        (
            "esp_crit",
            vec![part(1, SpecialPartitionKind::Esp, 100, Some(3), Some(96))],
            "storage_esp_low_space",
            Severity::Critical,
        ),
        (
            "esp_warn",
            vec![part(1, SpecialPartitionKind::Esp, 100, Some(10), Some(96))],
            "storage_esp_low_space",
            Severity::Warning,
        ),
        (
            "unknown_free_undersized_winre",
            vec![
                part(1, SpecialPartitionKind::Esp, 100, None, None),
                part(4, SpecialPartitionKind::WinRe, 200, None, None),
            ],
            "storage_winre_low_space",
            Severity::Warning,
        ),
    ] {
        let findings = special_partition_findings("storage", &parts);
        assert_eq!(findings.len(), 1, "{label}: {findings:?}");
        assert_eq!(
            (findings[0].id.as_str(), findings[0].severity),
            (want_id, want_sev),
            "{label}"
        );
        assert!(findings[0].advice_only && !findings[0].is_selected);
    }
}

#[test]
fn winre_tailored_guidance_covers_trailing_shrink_blocked_and_non_standard_layouts() {
    struct WinReCase {
        label: &'static str,
        raw: String,
        expect_diskpart: bool,
        required: &'static [&'static str],
        forbidden_diskpart: &'static [&'static str],
    }

    let trailing = "\
        DISK|0|2|2000398934016\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|3|122683392|1799152992256|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|256127311872|1799152988160|220000000000\r\n\
        PART|0|4|1799275675648|1081081856||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|120795955|1081077760|\r\n";
    let standard = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|3|122683392|510998691840|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|510998687744|200000000000\r\n\
        PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n";
    let winre_first = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|524288000||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|83886080|524283904|\r\n\
        PART|0|2|525336576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|3|630194176|16777216||{e3c9e316-0b5c-4db8-817d-f92df00215ae}|||\r\n\
        PART|0|4|646971392|511462170624|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|511462166528|\r\n";
    let linux_before = "\
        DISK|0|2|512110190592\r\n\
        PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
        PART|0|2|105906176|250000000000|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|100000000000|250000000000|\r\n\
        PART|0|3|250105906176|261015469056||{0fc63daf-8483-4772-8e79-3d69d8477de4}|||\r\n\
        PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n";

    let cases = [
        WinReCase {
            label: "trailing_unalloc",
            raw: trailing.to_string(),
            expect_diskpart: true,
            required: &[
                r"harddisk0\partition4",
                "winre.wim",
                "size=1536",
                "505 MB",
                "create partition primary size=1536 id=de94bba4-06d1-4d40-a16a-bfd50179d6ac",
                "gpt attributes=0x8000000000000001",
            ],
            forbidden_diskpart: &["shrink desired="],
        },
        WinReCase {
            label: "standard_shrink",
            raw: standard.to_string(),
            expect_diskpart: true,
            required: &[
                "select disk 0 -> select partition 3 -> shrink desired=594 minimum=594",
                "create partition primary size=1536 id=de94bba4-06d1-4d40-a16a-bfd50179d6ac",
                "gpt attributes=0x8000000000000001",
            ],
            forbidden_diskpart: &[],
        },
        WinReCase {
            label: "blocked_shrink",
            raw: standard.replace("|200000000000\r\n", "|125829120\r\n"),
            expect_diskpart: false,
            required: &["powercfg /h off", "594 MB"],
            forbidden_diskpart: &[],
        },
        WinReCase {
            label: "winre_before_os",
            raw: winre_first.to_string(),
            expect_diskpart: false,
            required: &["KB5028997", "Partition 4 (C:)"],
            forbidden_diskpart: &[],
        },
        WinReCase {
            label: "linux_before_winre",
            raw: linux_before.to_string(),
            expect_diskpart: false,
            required: &["KB5028997", "Partition 3"],
            forbidden_diskpart: &[],
        },
    ];

    for case in cases {
        let issues = special_partition_findings_with_layout(
            "storage",
            &parse_partition_layout(&case.raw),
            "C:",
        );
        assert_eq!(issues.len(), 1, "{}: {issues:?}", case.label);
        let winre = &issues[0];
        assert_eq!(winre.id, "storage_winre_low_space", "{}", case.label);
        assert!(winre.advice_only && !winre.is_selected);

        let diskpart = winre
            .fix_steps
            .iter()
            .find(|s| s.starts_with("Run 'diskpart'"));
        assert_eq!(
            diskpart.is_some(),
            case.expect_diskpart,
            "{}: {:?}",
            case.label,
            winre.fix_steps
        );
        if let Some(step) = diskpart {
            for bad in case.forbidden_diskpart {
                assert!(!step.contains(bad), "{}: {step}", case.label);
            }
        }
        for tok in case.required {
            assert!(
                has_step(winre, tok),
                "{}: missing {tok:?} in {:?}",
                case.label,
                winre.fix_steps
            );
        }
    }
}

#[tokio::test]
async fn scan_wires_full_partition_layout_into_winre_guidance() {
    let mock = StorageMock::new()
        .with(
            "MSFT_Partition",
            CmdOutput::ok(
                "DISK|0|2|512110190592\r\n\
                 PART|0|1|1048576|104857600||{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}|64241664|100663296|\r\n\
                 PART|0|3|122683392|510998691840|C|{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}|214748364800|510998687744|\r\n\
                 PART|0|4|511121375232|987758592||{de94bba4-06d1-4d40-a16a-bfd50179d6ac}|60461056|987754496|\r\n",
            ),
        )
        .healthy();
    let issues = isolated(&mock).scan(None).await.unwrap();
    let winre = issues
        .iter()
        .find(|i| i.id == "storage_winre_low_space")
        .unwrap();
    assert!(winre.advice_only && !winre.is_selected && !winre.requires_reboot);
    assert!(has_step(winre, "shrink desired=594 minimum=594"));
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
    for (idx, expected) in [false, false, true, true, true].into_iter().enumerate() {
        assert_eq!(
            media[idx].is_ssd(),
            expected,
            "disk[{idx}] = {:?}",
            media[idx]
        );
    }

    for (raw, expected) in [
        (
            "NTFS DisableDeleteNotify = 0  (TRIM-Vorgänge dürfen an Speichergeräte gesendet werden)\r\nReFS DisableDeleteNotify = 1  (Deaktiviert)\r\n",
            Some(false),
        ),
        (
            "NTFS DisableDeleteNotify = 1  (Disabled)\r\nReFS DisableDeleteNotify = 0  (Enabled)\r\n",
            Some(true),
        ),
        ("DisableDeleteNotify = 1\r\n", Some(true)),
        ("ReFS DisableDeleteNotify = 1", None),
        ("Fehler: Zugriff verweigert", None),
    ] {
        assert_eq!(parse_fsutil_trim_disabled(raw), expected, "{raw:?}");
    }
    for (raw, expected) in [("0\r\n", Some(false)), ("1\r\n", Some(true)), ("", None)] {
        assert_eq!(parse_registry_trim_disabled(raw), expected, "{raw:?}");
    }
}

#[tokio::test]
async fn ssd_trim_scan_handles_hdd_only_fsutil_registry_fallback_and_not_checked() {
    struct TrimScan(
        &'static str,
        &'static str,
        CmdOutput,
        Option<CmdOutput>,
        bool,
        bool,
        bool,
        Option<&'static str>,
    );

    const SSD: &str = "4|17|Samsung SSD 980 PRO 2TB\r\n";
    let cases = [
        TrimScan(
            "hdd_only",
            "3|11|WDC WD20EZRZ\r\n",
            CmdOutput::ok("NTFS DisableDeleteNotify = 1  (Disabled)\r\n"),
            None,
            false,
            false,
            false,
            None,
        ),
        TrimScan(
            "ssd_fsutil_disabled",
            SSD,
            CmdOutput::ok("NTFS DisableDeleteNotify = 1  (Deaktiviert)\r\n"),
            None,
            true,
            true,
            false,
            Some("Samsung SSD 980 PRO 2TB"),
        ),
        TrimScan(
            "ssd_reg_fallback",
            SSD,
            CmdOutput::failed(1, "Access denied"),
            Some(CmdOutput::ok("1\r\n")),
            true,
            true,
            false,
            Some("NtfsDisableDeleteNotify = 1"),
        ),
        TrimScan(
            "ssd_both_fail",
            SSD,
            CmdOutput::failed(1, "Access denied"),
            Some(CmdOutput::failed(1, "Access denied")),
            false,
            true,
            true,
            None,
        ),
    ];

    for TrimScan(label, media, fsutil, reg, finding, queried, unchecked, detail) in cases {
        let mut builder = StorageMock::new()
            .with(
                "MediaType, $_.BusType, $_.FriendlyName",
                CmdOutput::ok(media),
            )
            .with("behavior query DisableDeleteNotify", fsutil);
        if let Some(reg) = reg {
            builder = builder.with("NtfsDisableDeleteNotify", reg);
        }
        let mock = builder.healthy();
        let module = isolated(&mock);
        let issues = module.scan(None).await.unwrap();
        let trim = issues.iter().find(|i| i.id == "storage_ssd_trim_disabled");

        assert_eq!(trim.is_some(), finding, "{label}: {issues:?}");
        assert_eq!(ran_cmd(&mock, "DisableDeleteNotify"), queried, "{label}");
        let expected: &[&str] = if unchecked {
            &[SSD_TRIM_NOT_CHECKED]
        } else {
            &[]
        };
        assert_eq!(module.not_checked(), expected, "{label}");
        if let Some(issue) = trim {
            assert_eq!(
                (issue.severity, issue.risk_score),
                (Severity::Warning, RiskScore::Low)
            );
            assert!(issue.is_selected && !issue.advice_only && !issue.requires_reboot);
            if let Some(tok) = detail {
                assert!(
                    issue.technical_details.contains(tok),
                    "{label}: {}",
                    issue.technical_details
                );
            }
        }
    }
}

#[tokio::test]
async fn ssd_trim_fix_verifies_readback_and_rejects_advice_only_ids() {
    struct TrimFix(
        &'static str,
        CmdOutput,
        Option<CmdOutput>,
        Option<CmdOutput>,
        bool,
    );

    let cases = [
        TrimFix(
            "verified_ok",
            CmdOutput::ok(""),
            Some(CmdOutput::ok("NTFS DisableDeleteNotify = 0  (Enabled)\r\n")),
            None,
            true,
        ),
        TrimFix(
            "readback_still_1",
            CmdOutput::ok(""),
            Some(CmdOutput::ok(
                "NTFS DisableDeleteNotify = 1  (Disabled)\r\n",
            )),
            None,
            false,
        ),
        TrimFix(
            "readback_unreadable",
            CmdOutput::ok(""),
            Some(CmdOutput::failed(1, "Access denied")),
            Some(CmdOutput::failed(1, "Access denied")),
            false,
        ),
        TrimFix(
            "set_failed",
            CmdOutput::failed(5, "Access is denied."),
            None,
            None,
            false,
        ),
    ];

    for TrimFix(label, set_out, fsutil, reg, expect_ok) in cases {
        let mut builder = StorageMock::new().with("behavior set DisableDeleteNotify 0", set_out);
        let expect_readback = fsutil.is_some();
        if let Some(out) = fsutil {
            builder = builder.with_after(
                "behavior set DisableDeleteNotify 0",
                "behavior query DisableDeleteNotify",
                out,
            );
        }
        if let Some(reg) = reg {
            builder = builder.with("NtfsDisableDeleteNotify", reg);
        }
        let mock = builder.into_mock();
        let res = isolated(&mock).fix("storage_ssd_trim_disabled", None).await;
        assert_eq!(res.is_ok(), expect_ok, "{label}: {res:?}");
        assert!(
            mock.executed()
                .iter()
                .any(|c| c == "fsutil.exe behavior set DisableDeleteNotify 0")
        );
        assert_eq!(
            ran_cmd(&mock, "behavior query DisableDeleteNotify"),
            expect_readback,
            "{label}"
        );
    }

    let module = isolated(&MockCommandRunner::new());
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
            "{script}"
        );
    }
}

// ============================================================================
// VSS Shadow Storage Resize Regressions
// ============================================================================

#[tokio::test]
async fn fix_and_repair_pass_volume_total_bytes_for_truncated_percentage() {
    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;

    for via_repair in [false, true] {
        let mock = StorageMock::new()
            .with(
                "Win32_LogicalDisk",
                CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
            )
            .with(
                "list shadowstorage",
                CmdOutput::ok(vss_storage_output(
                    "20.00 GB (4%)",
                    "22.00 GB (4%)",
                    "23.00 GB (4%)",
                )),
            )
            .with(
                "resize shadowstorage",
                CmdOutput::ok("Successfully resized the shadow copy storage association."),
            )
            .with_after(
                "resize shadowstorage",
                "list shadowstorage",
                CmdOutput::ok(vss_storage_output(
                    "20.00 GB (4%)",
                    "22.00 GB (4%)",
                    "50.00 GB (10%)",
                )),
            )
            .into_mock();

        let module = isolated(&mock).with_system_drive("C:");
        if via_repair {
            let res = module
                .repair(crate::modules::storage_vss::ISSUE_ID, None)
                .await
                .unwrap();
            assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        } else {
            module
                .fix(crate::modules::storage_vss::ISSUE_ID, None)
                .await
                .unwrap();
        }

        assert!(
            ran_cmd(&mock, "/for=C: /on=C: /maxsize=10%"),
            "{:?}",
            mock.executed()
        );
        assert!(
            mock.executed()
                .iter()
                .filter(|c| c.contains("list shadowstorage"))
                .count()
                >= 2,
            "{:?}",
            mock.executed()
        );
    }
}

#[tokio::test]
async fn repair_with_omitted_percent_uses_volume_size_and_never_shrinks() {
    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;
    let before_50_gb = vss_storage_output("12.00 GB", "15.00 GB", "50.00 GB");

    // Case 1: Win32_LogicalDisk succeeds -> 50 GiB on 500 GiB (10%) steps up to 15% (75 GiB).
    let mock = StorageMock::new()
        .with(
            "Win32_LogicalDisk",
            CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
        )
        .with("list shadowstorage", CmdOutput::ok(&before_50_gb))
        .with(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized the shadow copy storage association."),
        )
        .with_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(vss_storage_output("12.00 GB", "15.00 GB", "75.00 GB")),
        )
        .into_mock();

    let res = isolated(&mock)
        .with_system_drive("C:")
        .repair(crate::modules::storage_vss::ISSUE_ID, None)
        .await
        .unwrap();
    assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
    assert!(
        ran_cmd(&mock, "/for=C: /on=C: /maxsize=15%"),
        "{:?}",
        mock.executed()
    );

    // Case 2: Win32_LogicalDisk fails AND vssadmin omits "(N%)" -> refuse to resize.
    let mock_fail = StorageMock::new()
        .with("Win32_LogicalDisk", CmdOutput::failed(1, "WMI unavailable"))
        .with("list shadowstorage", CmdOutput::ok(&before_50_gb))
        .into_mock();

    let err = isolated(&mock_fail)
        .with_system_drive("C:")
        .repair(crate::modules::storage_vss::ISSUE_ID, None)
        .await
        .unwrap_err();
    assert!(!err.is_empty());
    assert!(
        !ran_cmd(&mock_fail, "resize shadowstorage"),
        "{:?}",
        mock_fail.executed()
    );
}
