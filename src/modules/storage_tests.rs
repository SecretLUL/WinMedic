use super::*;
use crate::modules::Repaired;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

const STORAGE_ERRORS_XML: &str =
    include_str!("../../tests/fixtures/events/storage_errors_constructed.xml");
const SYSTEM_ERRORS_XML: &str = include_str!("../../tests/fixtures/events/system_errors.xml");
const PHYSICAL_DISKS: &str =
    include_str!("../../tests/fixtures/console/powershell_physical_disks.bin");
const SPECIAL_PARTITIONS_FIXTURE: &str =
    include_str!("../../tests/fixtures/console/powershell_special_partitions.bin");

fn storage_errors() -> Vec<EventRecord> {
    crate::utils::event_xml::parse_events(STORAGE_ERRORS_XML)
}

fn fixture_event(needle: &str) -> &'static str {
    STORAGE_ERRORS_XML
        .split_inclusive("</Event>")
        .find(|ev| ev.contains(needle))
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

fn ran(mock: &MockCommandRunner, needle: &str) -> bool {
    mock.executed().iter().any(|c| c.contains(needle))
}

fn has_step(issue: &Issue, needle: &str) -> bool {
    issue.fix_steps.iter().any(|s| s.contains(needle))
}

fn vss_out(used: &str, allocated: &str, max: &str) -> String {
    format!(
        "vssadmin 1.1\nShadow Copy Storage association\n\
         For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\n\
         Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\n\
         Used Shadow Copy Storage space: {used}\n\
         Allocated Shadow Copy Storage space: {allocated}\n\
         Maximum Shadow Copy Storage space: {max}\n"
    )
}

/// Baseline healthy storage mock; call `.override_response` / `.override_error` to customize.
fn healthy_storage() -> MockCommandRunner {
    let m = MockCommandRunner::new();
    for (pat, out) in [
        ("DirtyBitSet", "False\r\n"),
        ("Get-PhysicalDisk", PHYSICAL_DISKS),
        ("wevtutil.exe", ""),
        (
            "Win32_LogicalDisk",
            r#"{"drive":"C:","free_bytes":245482201088,"total_bytes":1799247360000}"#,
        ),
        ("MSFT_Partition", SPECIAL_PARTITIONS_FIXTURE),
        (
            "MSFT_PhysicalDiskToStorageReliabilityCounter",
            r#"{"ok":true,"error_code":"","hresult":"","error":"","disks":[]}"#,
        ),
        (
            "Win32_EncryptableVolume",
            r#"{"ok":true,"supported":false,"error_code":"InvalidNamespace","hresult":"0x8004100e","error":"","volumes":[]}"#,
        ),
        (
            "MSFT_PhysicalDisk",
            r#"{"media_type":"4","bus_type":"17","name":"Samsung SSD 980 PRO 2TB"}"#,
        ),
        (
            "behavior query DisableDeleteNotify",
            "NTFS DisableDeleteNotify = 0\r\nReFS DisableDeleteNotify = 0\r\n",
        ),
    ] {
        m.add_response(pat, CmdOutput::ok(out));
    }
    m.add_response(
        "vssadmin.exe",
        CmdOutput::ok(vss_out("1.00 GB (1%)", "2.00 GB (2%)", "10.00 GB (10%)")),
    );
    m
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
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[tokio::test]
async fn smart_disks_and_probe_failures() {
    let disks: Vec<PhysicalDisk> = parse_ps_json(PHYSICAL_DISKS).unwrap();
    assert_eq!(disks.len(), 1);
    assert!(!disks[0].degraded());
    assert_eq!(
        disks[0].issue_id(),
        "storage_smart_warning_0025_3800_0000_0001"
    );
    assert!(
        isolated(&healthy_storage())
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );

    // Multi-disk degraded findings including `|` in disk name.
    let multi = format!(
        "[{}, {{\"serial\":\"WD-WX12A34B5C6D\",\"unique_id\":\"5000C500A1B2C3D4\",\"health\":\"Unhealthy\",\"status\":\"Predictive Failure\",\"name\":\"WDC WD20EZRZ\"}}, {{\"serial\":\"\",\"unique_id\":\"\",\"health\":\"Warning\",\"status\":\"OK\",\"name\":\"Generic | USB Disk\"}}]",
        PHYSICAL_DISKS.trim().replace("\"Healthy\"", "\"Warning\"")
    );
    let mock = healthy_storage().with_override("Get-PhysicalDisk", CmdOutput::ok(multi));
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
    assert!(
        issues
            .iter()
            .all(|i| i.severity == Severity::Critical && i.advice_only && !i.is_selected)
    );

    // Probe failures record exact not_checked notes; clean scan clears stale notes.
    const ALL_DENIED: &[&str] = &[
        crate::modules::storage_vss::NOT_CHECKED_VOLSNAP_EVENTS,
        SMART_NOT_CHECKED,
        STORAGE_ERRORS_NOT_CHECKED,
    ];
    for (disk_err, ev_out, expected) in [
        (Some("exit 1"), CmdOutput::ok(""), &[SMART_NOT_CHECKED][..]),
        (Some("exit 1"), CmdOutput::failed(5, "denied"), ALL_DENIED),
        (None, CmdOutput::ok(""), &[]),
    ] {
        let m = healthy_storage().with_override("wevtutil.exe", ev_out);
        if let Some(err) = disk_err {
            m.override_error("Get-PhysicalDisk", err);
        }
        let module = isolated(&m);
        module.not_checked.push("stale");
        assert!(module.scan(None).await.unwrap().is_empty());
        assert_eq!(module.not_checked(), expected);
    }
}

#[tokio::test]
async fn storage_errors_classification_and_second_data_loss_query() {
    assert!(storage_errors_finding("storage", &[], &[]).is_none());
    let non_storage = crate::utils::event_xml::parse_events(SYSTEM_ERRORS_XML);
    assert!(storage_errors_finding("storage", &non_storage, &[]).is_none());

    let all_four = storage_errors();
    let retries: Vec<_> = all_four
        .iter()
        .filter(|e| matches!(e.event_id, 129 | 153))
        .cloned()
        .collect();
    let resets = crate::utils::event_xml::parse_events(
        &fixture_event(">129</EventID>").repeat(STORAGE_ERROR_LIMIT),
    );
    let bad = crate::utils::event_xml::parse_events(fixture_event(">7</EventID>"));
    let mut with_bad = resets.clone();
    with_bad[STORAGE_ERROR_LIMIT - 1] = bad[0].clone();
    for (events, dl, sev, lines) in [
        (&all_four[..], &[][..], Severity::Critical, 4),
        (&retries[..], &[][..], Severity::Warning, 2),
        (
            &resets[1..],
            &[][..],
            Severity::Warning,
            STORAGE_ERROR_LIMIT - 1,
        ),
        (&resets[..], &[][..], Severity::Warning, STORAGE_ERROR_LIMIT),
        (
            &with_bad[..],
            &bad[..],
            Severity::Critical,
            STORAGE_ERROR_LIMIT,
        ),
    ] {
        let i = storage_errors_finding("storage", events, dl).unwrap();
        assert_eq!(
            (i.id.as_str(), i.severity, i.advice_only),
            ("storage_disk_errors", sev, true)
        );
        assert_eq!(i.technical_details.lines().count(), lines);
    }

    // Burst of 20 resets triggers second data-loss query and promotes to Critical.
    let expected_p = format!("wevtutil.exe {}", storage_errors_query().join(" "));
    let expected_dl = format!("wevtutil.exe {}", data_loss_errors_query().join(" "));
    assert!(STORAGE_ERRORS.contains("and Level<=3") && DATA_LOSS_ERRORS.contains("and Level<=3"));
    let m = healthy_storage()
        .with_override("wevtutil.exe", CmdOutput::ok(fixture_event(">7</EventID>")))
        .with_override(
            "EventID=129",
            CmdOutput::ok(fixture_event(">129</EventID>").repeat(STORAGE_ERROR_LIMIT)),
        )
        .with_override("volsnap", CmdOutput::ok(""));
    let issues = isolated(&m).scan(None).await.unwrap();
    let i = issues
        .iter()
        .find(|i| i.id == "storage_disk_errors")
        .unwrap();
    assert_eq!(i.severity, Severity::Critical);
    let queries: Vec<_> = m
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("wevtutil.exe") && !c.contains("volsnap"))
        .collect();
    assert_eq!(queries, [expected_p, expected_dl]);
}

#[tokio::test]
async fn dirty_bit_parsers_scan_and_chkdsk_fix() {
    for (raw, want) in [("True\r\n", Some(true)), ("False", Some(false)), ("", None)] {
        assert_eq!(parse_dirty_bit_set(raw), want);
    }
    for (raw, want) in [
        ("Volume - C: ist NICHT fehlerhaft.", false),
        ("Volume - C: is NOT Dirty", false),
        ("Volume - C: ist nicht beschädigt.", false),
        ("Volume - C: is Dirty", true),
        ("Volume - C: ist fehlerhaft.", true),
        ("Fehler 5: Zugriff verweigert", false),
        ("Usage: fsutil dirty", false),
    ] {
        assert_eq!(volume_is_dirty(raw), want, "{raw}");
    }
    assert_eq!(drive_of(r"d:\Windows").as_deref(), Some("D:"));
    assert_eq!(drive_of(r"\\server\share"), None);
    let guarded = isolated(&MockCommandRunner::new())
        .with_system_drive("D:")
        .with_system_drive("E:' or '1'='1");
    assert_eq!(guarded.system_drive, "D:");

    for (label, drive, wmi, fsutil, want_dirty, want_unchecked) in [
        ("wmi_dirty", "C:", Ok("True\r\n"), None, true, false),
        ("wmi_clean_d", "D:", Ok("False\r\n"), None, false, false),
        (
            "fallback_dirty",
            "C:",
            Err("down"),
            Some(CmdOutput::ok("Volume - C: is Dirty")),
            true,
            false,
        ),
        (
            "fallback_clean_de",
            "C:",
            Ok("\r\n"),
            Some(CmdOutput::ok("Volume - C: ist NICHT fehlerhaft.")),
            false,
            false,
        ),
        (
            "fallback_refused",
            "C:",
            Ok("\r\n"),
            Some(CmdOutput::failed(1, "denied")),
            false,
            true,
        ),
    ] {
        let m = healthy_storage();
        let pat = format!("DriveLetter='{drive}'");
        match wmi {
            Ok(out) => m.override_response(pat, CmdOutput::ok(out)),
            Err(e) => m.override_error(pat, e),
        }
        if let Some(f) = fsutil {
            m.override_response(format!("dirty query {drive}"), f);
        }
        let module = isolated(&m).with_system_drive(drive);
        let issues = module.scan(None).await.unwrap();
        let dirty = issues.iter().find(|i| i.id == "storage_dirty_bit");
        assert_eq!(dirty.is_some(), want_dirty, "{label}");
        assert_eq!(
            module
                .not_checked()
                .iter()
                .any(|n| n == DIRTY_BIT_NOT_CHECKED),
            want_unchecked,
            "{label}"
        );
        if let Some(i) = dirty {
            assert_eq!(
                (i.severity, i.risk_score, i.requires_reboot, i.is_selected),
                (Severity::Critical, RiskScore::High, true, false)
            );
        }
    }

    // chkdsk fix table: spawn fail, exit 3, D: only, readback dirty vs clean.
    let (mut dirty_msg, mut clean_msg) = (String::new(), String::new());
    for (label, drive, chkdsk, readback, ok) in [
        ("spawn_fail", "C:", None, None, false),
        ("exit_3", "C:", Some(CmdOutput::failed(3, "")), None, false),
        ("d_only", "D:", Some(CmdOutput::ok("")), Some("False"), true),
        (
            "rb_dirty",
            "C:",
            Some(CmdOutput::ok("")),
            Some("True"),
            true,
        ),
        (
            "rb_clean",
            "C:",
            Some(CmdOutput::ok("")),
            Some("False"),
            true,
        ),
    ] {
        let m = MockCommandRunner::new();
        if let Some(out) = chkdsk {
            m.add_response("chkdsk.exe", out);
        }
        if let Some(rb) = readback {
            m.add_response("DirtyBitSet", CmdOutput::ok(rb));
        }
        let res = isolated(&m)
            .with_system_drive(drive)
            .fix("storage_dirty_bit", None)
            .await;
        assert_eq!(res.is_ok(), ok, "{label}: {res:?}");
        assert!(
            m.executed()
                .iter()
                .any(|c| c == &format!("chkdsk.exe {drive} /scan"))
        );
        if drive == "D:" {
            assert!(!ran(&m, "C:"));
        }
        match label {
            "rb_dirty" => dirty_msg = res.unwrap(),
            "rb_clean" => clean_msg = res.unwrap(),
            _ => {}
        }
    }
    assert_ne!(dirty_msg, clean_msg);
}

#[tokio::test]
async fn temp_folders_and_icon_cache_safety() {
    assert!(same_folder(
        &missing_folder("Temp"),
        &PathBuf::from(format!("{}\\", missing_folder("TEMP").display()))
    ));
    assert!(!same_folder(
        &missing_folder("Temp"),
        &missing_folder("Other")
    ));
    assert_eq!(
        distinct_folders([
            missing_folder("Temp"),
            missing_folder("temp"),
            missing_folder("Other")
        ]),
        [missing_folder("Temp"), missing_folder("Other")]
    );

    // Sub-MB files & min-age filtering.
    let mock = MockCommandRunner::with_default_success();
    let temp = TempDir::new("storage_temp");
    for n in ["a.tmp", "b.tmp"] {
        temp.write_file(n, vec![0u8; 100 * 1024]);
    }
    let m = sandboxed(&temp, None, &mock);
    let issue = m
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.id == "storage_temp_bloat")
        .unwrap();
    assert_eq!(issue.reclaimable_bytes, Some(200 * 1024));
    m.fix("storage_temp_bloat", None).await.unwrap();
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);

    const DAY: Duration = Duration::from_secs(86_400);
    let age_temp = TempDir::new("storage_temp_age");
    let old = age_temp.write_file("old.tmp", vec![0u8; 100 * 1024]);
    let fresh = age_temp.write_file("fresh.tmp", vec![0u8; 200 * 1024]);
    crate::modules::system_cleaner::tests::written_ago(&old, 3 * DAY, 2 * DAY);
    let am = sandboxed(&age_temp, None, &mock).with_temp_min_age(TEMP_FILE_MIN_AGE);
    assert_eq!(
        am.scan(None)
            .await
            .unwrap()
            .iter()
            .find(|i| i.id == "storage_temp_bloat")
            .unwrap()
            .reclaimable_bytes,
        Some(100 * 1024)
    );
    am.fix("storage_temp_bloat", None).await.unwrap();
    assert!(!old.exists() && fresh.exists());

    // Icon cache threshold, readonly delete, locked failure, and Explorer restart.
    for (size, want) in [(ICON_CACHE_LIMIT_BYTES + 1, true), (4096, false)] {
        let ex = TempDir::new("storage_icon_th");
        std::fs::File::create(ex.join("iconcache_256.db"))
            .unwrap()
            .set_len(size)
            .unwrap();
        let issues = sandboxed(&temp, Some(&ex), &mock).scan(None).await.unwrap();
        assert_eq!(
            issues.iter().any(|i| i.id == "storage_icon_cache_bloated"),
            want
        );
    }

    let ex = TempDir::new("storage_icon_fix");
    let ro = ex.write_file("iconcache_32.db", vec![1u8; 4096]);
    let mut perms = std::fs::metadata(&ro).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&ro, perms).unwrap();
    let keep = ex.write_file("thumbcache_256.db", b"keep");
    let fm = MockCommandRunner::with_default_success();
    sandboxed(&temp, Some(&ex), &fm)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(
        !ro.exists()
            && keep.exists()
            && ran(&fm, "/trustlevel:0x20000")
            && !ran(&fm, "Remove-Item")
    );

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked_dir = TempDir::new("storage_icon_lock");
        let lf = locked_dir.write_file("iconcache_16.db", vec![0u8; 1024]);
        let _hold = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&lf)
            .unwrap();
        let lm = MockCommandRunner::with_default_success();
        assert!(
            sandboxed(&temp, Some(&locked_dir), &lm)
                .with_icon_cache_retry_delay(Duration::ZERO)
                .fix("storage_icon_cache_bloated", None)
                .await
                .is_err()
        );
        assert!(lf.exists() && ran(&lm, "/trustlevel:0x20000"));

        // Reparse child ignored; ancestor & root junctions refused with zero commands.
        let target = TempDir::new("storage_icon_jtarget");
        let sentinel = target.write_file("keep.txt", b"safe");
        let jdir = TempDir::new("storage_icon_jdir");
        let real = jdir.write_file("iconcache_96.db", vec![0u8; 1024]);
        let evil = jdir.join("iconcache_evil.db");
        mklink_junction(&evil, target.path());
        sandboxed(
            &temp,
            Some(&jdir),
            &MockCommandRunner::with_default_success(),
        )
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
        assert!(!real.exists() && sentinel.exists());
        let _ = std::fs::remove_dir(&evil);

        let anc_link = temp.join("anc");
        mklink_junction(&anc_link, target.path());
        let am = MockCommandRunner::new();
        assert!(
            StorageModule::with_paths(
                ModuleConfig::default(),
                Arc::new(am.clone()),
                vec![temp.path().to_path_buf()],
                Some(anc_link.join("sub"))
            )
            .fix("storage_icon_cache_bloated", None)
            .await
            .is_err()
        );
        assert!(am.executed().is_empty() && sentinel.exists());
        let _ = std::fs::remove_dir(&anc_link);
    }

    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(STOP_EXPLORER_SCRIPT).await,
        0
    );
    let restart_script = StorageModule::restart_explorer_script();
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&restart_script).await,
        0
    );
    assert!(
        restart_script.contains("/trustlevel:0x20000")
            && !restart_script.contains("Start-Process explorer")
    );
}

#[tokio::test]
async fn drive_space_special_partitions_winre_and_trim_contracts() {
    const GB: u64 = 1024 * 1024 * 1024;
    for (drive, pat, out, sev, unchecked) in [
        (
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::ok(format!(
                r#"{{"drive":"C:","free_bytes":{},"total_bytes":{}}}"#,
                10 * GB,
                500 * GB
            )),
            None,
            false,
        ),
        (
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::ok(format!(
                r#"{{"drive":"C:","free_bytes":{},"total_bytes":{}}}"#,
                6 * GB,
                500 * GB
            )),
            Some(Severity::Warning),
            false,
        ),
        (
            "D:",
            "DeviceID='D:'",
            CmdOutput::ok(format!(
                r#"{{"drive":"D:","free_bytes":{},"total_bytes":{}}}"#,
                2 * GB,
                250 * GB
            )),
            Some(Severity::Critical),
            false,
        ),
        (
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::ok(r#"{"drive":"C:","free_bytes":1024,"total_bytes":0}"#),
            None,
            true,
        ),
        (
            "C:",
            "Win32_LogicalDisk",
            CmdOutput::failed(1, "down"),
            None,
            true,
        ),
    ] {
        let m = healthy_storage().with_override(pat, out);
        let module = isolated(&m).with_system_drive(drive);
        let found = module
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.id == "storage_system_drive_low_space");
        assert_eq!(found.as_ref().map(|i| i.severity), sev, "{drive}");
        if drive == "C:" {
            assert_eq!(
                module
                    .not_checked()
                    .iter()
                    .any(|n| n == SYSTEM_DRIVE_SPACE_NOT_CHECKED),
                unchecked
            );
        }
    }

    // Special partitions fixture & WinRE shrink guidance.
    let layout = parse_partition_layout(SPECIAL_PARTITIONS_FIXTURE).unwrap();
    assert_eq!(
        (
            layout.disks.len(),
            layout.partitions.len(),
            layout.special.len()
        ),
        (1, 4, 2)
    );
    assert!(special_partition_findings_with_layout("storage", &layout, "C:").is_empty());

    let standard = r#"{"disks":[{"disk_number":0,"partition_style":2,"size_bytes":512110190592}],"partitions":[{"disk_number":0,"partition_number":1,"offset_bytes":1048576,"size_bytes":104857600,"drive_letter":null,"gpt_type":"{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}","free_bytes":64241664,"volume_bytes":100663296,"max_shrink_bytes":null},{"disk_number":0,"partition_number":2,"offset_bytes":105906176,"size_bytes":16777216,"drive_letter":null,"gpt_type":"{e3c9e316-0b5c-4db8-817d-f92df00215ae}","free_bytes":null,"volume_bytes":null,"max_shrink_bytes":null},{"disk_number":0,"partition_number":3,"offset_bytes":122683392,"size_bytes":510998691840,"drive_letter":"C","gpt_type":"{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}","free_bytes":214748364800,"volume_bytes":510998687744,"max_shrink_bytes":200000000000},{"disk_number":0,"partition_number":4,"offset_bytes":511121375232,"size_bytes":987758592,"drive_letter":null,"gpt_type":"{de94bba4-06d1-4d40-a16a-bfd50179d6ac}","free_bytes":60461056,"volume_bytes":987754496,"max_shrink_bytes":null}]}"#;
    let winre_issues = special_partition_findings_with_layout(
        "storage",
        &parse_partition_layout(standard).unwrap(),
        "C:",
    );
    assert_eq!(winre_issues.len(), 1);
    assert!(has_step(&winre_issues[0], "shrink desired=594 minimum=594"));
    let blocked = special_partition_findings_with_layout(
        "storage",
        &parse_partition_layout(&standard.replace("200000000000", "125829120")).unwrap(),
        "C:",
    );
    assert!(has_step(&blocked[0], "powercfg /h off"));

    let fail_part =
        healthy_storage().with_override("MSFT_Partition", CmdOutput::failed(1, "denied"));
    let fp_mod = isolated(&fail_part);
    assert!(fp_mod.scan(None).await.unwrap().is_empty());
    assert_eq!(fp_mod.not_checked(), [SPECIAL_PARTITIONS_NOT_CHECKED]);

    // TRIM parsers, scan table, fix readback, and advice-only rejection.
    assert_eq!(
        parse_fsutil_trim_disabled("NTFS DisableDeleteNotify = 1  (Deaktiviert)\r\n"),
        Some(true)
    );
    assert_eq!(
        parse_fsutil_trim_disabled(
            "NTFS DisableDeleteNotify = 0\r\nReFS DisableDeleteNotify = 1\r\n"
        ),
        Some(false)
    );
    assert_eq!(parse_registry_trim_disabled("1\r\n"), Some(true));

    const SSD: &str = r#"{"media_type":"4","bus_type":"17","name":"Samsung SSD 980 PRO 2TB"}"#;
    for (media, fsutil, reg, want_find, want_unchecked) in [
        (
            r#"{"media_type":"3","bus_type":"11","name":"WDC WD20EZRZ"}"#,
            CmdOutput::ok("NTFS DisableDeleteNotify = 1\r\n"),
            None,
            false,
            false,
        ),
        (
            SSD,
            CmdOutput::ok("NTFS DisableDeleteNotify = 1\r\n"),
            None,
            true,
            false,
        ),
        (
            SSD,
            CmdOutput::failed(1, "denied"),
            Some(CmdOutput::ok("1\r\n")),
            true,
            false,
        ),
        (
            SSD,
            CmdOutput::failed(1, "denied"),
            Some(CmdOutput::failed(1, "denied")),
            false,
            true,
        ),
    ] {
        let m = healthy_storage()
            .with_override("MSFT_PhysicalDisk", CmdOutput::ok(media))
            .with_override("behavior query DisableDeleteNotify", fsutil);
        if let Some(r) = reg {
            m.override_response("NtfsDisableDeleteNotify", r);
        }
        let module = isolated(&m);
        let issues = module.scan(None).await.unwrap();
        assert_eq!(
            issues.iter().any(|i| i.id == "storage_ssd_trim_disabled"),
            want_find
        );
        assert_eq!(
            module
                .not_checked()
                .iter()
                .any(|n| n == SSD_TRIM_NOT_CHECKED),
            want_unchecked
        );
    }

    for (set_out, rb, ok) in [
        (
            CmdOutput::ok(""),
            Some(CmdOutput::ok("NTFS DisableDeleteNotify = 0\r\n")),
            true,
        ),
        (
            CmdOutput::ok(""),
            Some(CmdOutput::ok("NTFS DisableDeleteNotify = 1\r\n")),
            false,
        ),
        (CmdOutput::failed(5, "denied"), None, false),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("behavior set DisableDeleteNotify 0", set_out);
        if let Some(out) = rb {
            m.add_response_after(
                "behavior set DisableDeleteNotify 0",
                "behavior query DisableDeleteNotify",
                out,
            );
        }
        assert_eq!(
            isolated(&m)
                .fix("storage_ssd_trim_disabled", None)
                .await
                .is_ok(),
            ok
        );
    }

    let empty = isolated(&MockCommandRunner::new());
    for id in [
        "storage_system_drive_low_space",
        "storage_esp_low_space",
        "storage_winre_low_space",
    ] {
        assert!(empty.fix(id, None).await.is_err(), "{id}");
    }
    for script in [
        crate::utils::cmd::ps_json_script(&system_drive_space_script("C:")),
        crate::utils::cmd::ps_json_script(PHYSICAL_DISKS_SCRIPT),
        crate::utils::cmd::ps_json_script(SPECIAL_PARTITIONS_SCRIPT),
        crate::utils::cmd::ps_json_script(DISK_MEDIA_SCRIPT),
        TRIM_REGISTRY_SCRIPT.into(),
    ] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    }
}

#[tokio::test]
async fn vss_resize_uses_volume_size_and_never_shrinks() {
    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;
    for (before, after, want_arg) in [
        (
            vss_out("20.00 GB (4%)", "22.00 GB (4%)", "23.00 GB (4%)"),
            vss_out("20.00 GB (4%)", "22.00 GB (4%)", "50.00 GB (10%)"),
            "/maxsize=10%",
        ),
        (
            vss_out("12.00 GB", "15.00 GB", "50.00 GB"),
            vss_out("12.00 GB", "15.00 GB", "75.00 GB"),
            "/maxsize=15%",
        ),
    ] {
        let m = MockCommandRunner::new();
        m.add_response(
            "Win32_LogicalDisk",
            CmdOutput::ok(format!(
                r#"{{"drive":"C:","free_bytes":200000000000,"total_bytes":{FIVE_HUNDRED_GIB}}}"#
            )),
        );
        m.add_response("list shadowstorage", CmdOutput::ok(before));
        m.add_response("resize shadowstorage", CmdOutput::ok("ok"));
        m.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(after),
        );
        let res = isolated(&m)
            .with_system_drive("C:")
            .repair(crate::modules::storage_vss::ISSUE_ID, None)
            .await
            .unwrap();
        assert!(matches!(res, Repaired::Changed(_)) && ran(&m, want_arg));
    }

    // Both WMI volume size and "(N%)" absent -> refuse resize to avoid shrinking.
    let mf = MockCommandRunner::new();
    mf.add_response("Win32_LogicalDisk", CmdOutput::failed(1, "down"));
    mf.add_response(
        "list shadowstorage",
        CmdOutput::ok(vss_out("12.00 GB", "15.00 GB", "50.00 GB")),
    );
    assert!(
        isolated(&mf)
            .with_system_drive("C:")
            .repair(crate::modules::storage_vss::ISSUE_ID, None)
            .await
            .is_err()
    );
    assert!(!ran(&mf, "resize shadowstorage"));
}
