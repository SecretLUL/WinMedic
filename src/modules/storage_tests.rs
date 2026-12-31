use super::*;
use crate::modules::Repaired;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

const STOR_XML: &str = include_str!("../../tests/fixtures/events/storage_errors_constructed.xml");
const SYS_XML: &str = include_str!("../../tests/fixtures/events/system_errors.xml");
const DISKS: &str = include_str!("../../tests/fixtures/console/powershell_physical_disks.bin");
const PARTS: &str = include_str!("../../tests/fixtures/console/powershell_special_partitions.bin");

fn fev(needle: &str) -> &'static str {
    STOR_XML
        .split_inclusive("</Event>")
        .find(|e| e.contains(needle))
        .unwrap()
}
fn iso(m: &MockCommandRunner) -> StorageModule {
    StorageModule::with_paths(ModuleConfig::default(), Arc::new(m.clone()), vec![], None)
}
fn sbx(t: &TempDir, ex: Option<&TempDir>, m: &MockCommandRunner) -> StorageModule {
    let cfg = ModuleConfig {
        temp_clean_threshold_mb: 0,
        ..ModuleConfig::default()
    };
    let ep = ex.map(|e| e.path().to_path_buf());
    StorageModule::with_paths(cfg, Arc::new(m.clone()), vec![t.path().to_path_buf()], ep)
}
fn ran(m: &MockCommandRunner, s: &str) -> bool {
    m.executed().iter().any(|c| c.contains(s))
}
fn vss(u: &str, a: &str, x: &str) -> String {
    format!(
        "vssadmin 1.1\nShadow Copy Storage association\nFor volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\nShadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\nUsed Shadow Copy Storage space: {u}\nAllocated Shadow Copy Storage space: {a}\nMaximum Shadow Copy Storage space: {x}\n"
    )
}
fn healthy() -> MockCommandRunner {
    let m = MockCommandRunner::new();
    let e1 = r#"{"drive":"C:","free_bytes":245482201088,"total_bytes":1799247360000}"#;
    let e2 = r#"{"ok":true,"error_code":"","hresult":"","error":"","disks":[{"device_id":"0","friendly_name":"Samsung SSD 980 PRO 2TB","serial":"S1","unique_id":"eui.1","media_type":4,"bus_type":17,"health_status":0,"counter_ok":true,"has_counter":false}]}"#;
    let e3 = r#"{"ok":true,"supported":false,"error_code":"InvalidNamespace","hresult":"0x8004100e","error":"","volumes":[]}"#;
    for (p, o) in [
        ("DirtyBitSet", "False\r\n"),
        ("Get-PhysicalDisk", DISKS),
        ("wevtutil.exe", ""),
        ("Win32_LogicalDisk", e1),
        ("MSFT_Partition", PARTS),
        ("MSFT_PhysicalDiskToStorageReliabilityCounter", e2),
        ("Win32_EncryptableVolume", e3),
        (
            "behavior query DisableDeleteNotify",
            "NTFS DisableDeleteNotify = 0\r\n",
        ),
    ] {
        m.add_response(p, CmdOutput::ok(o));
    }
    let v = vss("1.00 GB (1%)", "2.00 GB (2%)", "10.00 GB (10%)");
    m.add_response("vssadmin.exe", CmdOutput::ok(v));
    m
}
#[cfg(windows)]
fn mklink_j(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
    let out = std::process::Command::new(cmd)
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[tokio::test]
async fn smart_errors_and_dirty_bit() {
    assert!(!parse_ps_json::<Vec<PhysicalDisk>>(DISKS).unwrap()[0].degraded());
    assert!(iso(&healthy()).scan(None).await.unwrap().is_empty());

    let bad = format!(
        "[{}, {{\"serial\":\"W1\",\"unique_id\":\"U\",\"health\":\"Unhealthy\",\"status\":\"OK\",\"name\":\"W\"}}]",
        DISKS.trim().replace("\"Healthy\"", "\"Warning\"")
    );
    let m1 = healthy().with_override("Get-PhysicalDisk", CmdOutput::ok(bad));
    assert_eq!(iso(&m1).scan(None).await.unwrap().len(), 2);

    let mf = healthy().with_override("wevtutil.exe", CmdOutput::failed(5, "d"));
    mf.override_error("Get-PhysicalDisk", "exit 1");
    let fm = iso(&mf);
    assert!(fm.scan(None).await.unwrap().is_empty() && fm.not_checked().len() == 3);

    let sys = crate::utils::event_xml::parse_events(SYS_XML);
    assert!(storage_errors_finding("storage", &sys, &[]).is_none());
    let burst = fev(">129</EventID>").repeat(STORAGE_ERROR_LIMIT);
    let mb = healthy()
        .with_override("wevtutil.exe", CmdOutput::ok(fev(">7</EventID>")))
        .with_override("EventID=129", CmdOutput::ok(burst))
        .with_override("volsnap", CmdOutput::ok(""));
    let got = iso(&mb).scan(None).await.unwrap();
    let se = got.iter().find(|x| x.id == "storage_disk_errors").unwrap();
    assert!(se.severity == Severity::Critical && ran(&mb, "EventID=7"));

    assert!(!volume_is_dirty("Volume - C: ist NICHT fehlerhaft."));
    assert!(volume_is_dirty("Volume - C: is Dirty"));
    assert!(!volume_is_dirty("Fehler 5: Zugriff verweigert"));
    let g = iso(&MockCommandRunner::new())
        .with_system_drive("D:")
        .with_system_drive("E:'");
    assert_eq!(g.system_drive, "D:");

    for (chkdsk, rb, ok) in [
        (None, None, false),
        (Some(CmdOutput::failed(3, "")), None, false),
        (Some(CmdOutput::ok("")), Some("False"), true),
        (Some(CmdOutput::ok("")), Some("True"), true),
    ] {
        let m = MockCommandRunner::new();
        if let Some(o) = chkdsk {
            m.add_response("chkdsk.exe", o);
        }
        if let Some(r) = rb {
            m.add_response("DirtyBitSet", CmdOutput::ok(r));
        }
        let res = iso(&m)
            .with_system_drive("C:")
            .fix("storage_dirty_bit", None)
            .await;
        assert_eq!(res.is_ok(), ok);
    }
}

#[tokio::test]
async fn temp_icon_cache_and_junction_safety() {
    let mock = MockCommandRunner::with_default_success();
    let t = TempDir::new("st_tmp");
    let old = t.write_file("old.tmp", vec![0u8; 1024]);
    let fresh = t.write_file("fresh.tmp", vec![0u8; 1024]);
    let d3 = Duration::from_secs(3 * 86_400);
    let d2 = Duration::from_secs(2 * 86_400);
    crate::modules::system_cleaner::tests::written_ago(&old, d3, d2);
    sbx(&t, None, &mock)
        .with_temp_min_age(TEMP_FILE_MIN_AGE)
        .fix("storage_temp_bloat", None)
        .await
        .unwrap();
    assert!(!old.exists() && fresh.exists());

    let ex = TempDir::new("st_icon");
    let ro = ex.write_file("iconcache_32.db", vec![1u8; 1024]);
    let mut p = std::fs::metadata(&ro).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&ro, p).unwrap();
    let keep = ex.write_file("thumbcache_256.db", b"k");
    let fm = MockCommandRunner::with_default_success();
    sbx(&t, Some(&ex), &fm)
        .with_icon_cache_retry_delay(Duration::ZERO)
        .fix("storage_icon_cache_bloated", None)
        .await
        .unwrap();
    assert!(!ro.exists() && keep.exists() && ran(&fm, "/trustlevel:0x20000"));

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let ld = TempDir::new("st_lock");
        let lf = ld.write_file("iconcache_16.db", vec![0u8; 512]);
        let _h = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&lf)
            .unwrap();
        let lm = sbx(&t, Some(&ld), &mock).with_icon_cache_retry_delay(Duration::ZERO);
        assert!(lm.fix("storage_icon_cache_bloated", None).await.is_err() && lf.exists());

        let tgt = TempDir::new("st_jtgt");
        let safe = tgt.write_file("keep.txt", b"s");
        let jd = TempDir::new("st_jdir");
        let real = jd.write_file("iconcache_96.db", vec![0u8; 512]);
        let evil = jd.join("iconcache_evil.db");
        mklink_j(&evil, tgt.path());
        sbx(&t, Some(&jd), &mock)
            .with_icon_cache_retry_delay(Duration::ZERO)
            .fix("storage_icon_cache_bloated", None)
            .await
            .unwrap();
        assert!(!real.exists() && safe.exists());
        let _ = std::fs::remove_dir(&evil);

        let anc = t.join("anc");
        mklink_j(&anc, tgt.path());
        let am = MockCommandRunner::new();
        let m = StorageModule::with_paths(
            ModuleConfig::default(),
            Arc::new(am.clone()),
            vec![t.path().to_path_buf()],
            Some(anc.join("sub")),
        );
        assert!(m.fix("storage_icon_cache_bloated", None).await.is_err());
        assert!(am.executed().is_empty() && safe.exists());
        let _ = std::fs::remove_dir(&anc);
    }
    let rs = StorageModule::restart_explorer_script();
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(STOP_EXPLORER_SCRIPT).await,
        0
    );
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&rs).await, 0);
}

#[tokio::test]
async fn space_winre_trim_and_vss_resize() {
    const GB: u64 = 1024 * 1024 * 1024;
    for (f, tot, sev, unc) in [
        (10 * GB, 500 * GB, None, false),
        (6 * GB, 500 * GB, Some(Severity::Warning), false),
        (2 * GB, 250 * GB, Some(Severity::Critical), false),
        (1024, 0, None, true),
    ] {
        let j = format!(r#"{{"drive":"C:","free_bytes":{f},"total_bytes":{tot}}}"#);
        let m = healthy().with_override("Win32_LogicalDisk", CmdOutput::ok(j));
        let md = iso(&m).with_system_drive("C:");
        let got = md
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.id == "storage_system_drive_low_space");
        assert_eq!(got.map(|i| i.severity), sev);
        assert_eq!(
            md.not_checked()
                .iter()
                .any(|n| n == SYSTEM_DRIVE_SPACE_NOT_CHECKED),
            unc
        );
    }
    let lay = parse_partition_layout(PARTS).unwrap();
    assert!(special_partition_findings_with_layout("storage", &lay, "C:").is_empty());

    assert_eq!(
        parse_fsutil_trim_disabled("NTFS DisableDeleteNotify = 1 (Deaktiviert)"),
        Some(true)
    );
    assert_eq!(
        parse_fsutil_trim_disabled("NTFS DisableDeleteNotify = 0"),
        Some(false)
    );
    // Single MSFT_PhysicalDisk spawn feeds both reliability and SSD TRIM detection; failure marks both unchecked.
    let m_trim = healthy().with_override(
        "behavior query DisableDeleteNotify",
        CmdOutput::ok("NTFS DisableDeleteNotify = 1\r\n"),
    );
    let trim_issues = iso(&m_trim).scan(None).await.unwrap();
    assert!(
        trim_issues
            .iter()
            .any(|i| i.id == "storage_ssd_trim_disabled")
    );
    assert_eq!(
        m_trim
            .executed()
            .iter()
            .filter(|c| c.contains("MSFT_PhysicalDisk"))
            .count(),
        1
    );
    for bad_rel in [
        CmdOutput::failed(1, "wmi denied"),
        CmdOutput::ok(
            r#"{"ok":false,"error_code":"","hresult":"0x80041001","error":"fail","disks":[]}"#,
        ),
    ] {
        let m_fail =
            healthy().with_override("MSFT_PhysicalDiskToStorageReliabilityCounter", bad_rel);
        let mod_fail = iso(&m_fail);
        assert!(mod_fail.scan(None).await.unwrap().is_empty());
        let nc = mod_fail.not_checked();
        assert!(
            nc.iter()
                .any(|n| n == crate::modules::storage_reliability::NOT_CHECKED_STORAGE_RELIABILITY)
                && nc.iter().any(|n| n == SSD_TRIM_NOT_CHECKED),
            "{nc:?}"
        );
    }
    for (set, rb, ok) in [
        (
            CmdOutput::ok(""),
            Some(CmdOutput::ok("NTFS DisableDeleteNotify = 0")),
            true,
        ),
        (
            CmdOutput::ok(""),
            Some(CmdOutput::ok("NTFS DisableDeleteNotify = 1")),
            false,
        ),
        (CmdOutput::failed(5, "d"), None, false),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("behavior set DisableDeleteNotify 0", set);
        if let Some(o) = rb {
            m.add_response_after(
                "behavior set DisableDeleteNotify 0",
                "behavior query DisableDeleteNotify",
                o,
            );
        }
        assert_eq!(
            iso(&m).fix("storage_ssd_trim_disabled", None).await.is_ok(),
            ok
        );
    }

    let m = MockCommandRunner::new();
    let j = format!(
        r#"{{"drive":"C:","free_bytes":200000000000,"total_bytes":{}}}"#,
        500 * GB
    );
    m.add_response("Win32_LogicalDisk", CmdOutput::ok(j));
    m.add_response(
        "list shadowstorage",
        CmdOutput::ok(vss("20.00 GB (4%)", "22.00 GB (4%)", "23.00 GB (4%)")),
    );
    m.add_response("resize shadowstorage", CmdOutput::ok("ok"));
    m.add_response_after(
        "resize shadowstorage",
        "list shadowstorage",
        CmdOutput::ok(vss("20.00 GB (4%)", "22.00 GB (4%)", "50.00 GB (10%)")),
    );
    let r = iso(&m)
        .with_system_drive("C:")
        .repair(crate::modules::storage_vss::ISSUE_ID, None)
        .await
        .unwrap();
    assert!(matches!(r, Repaired::Changed(_)) && ran(&m, "/maxsize=10%"));

    let mf = MockCommandRunner::new();
    mf.add_response("Win32_LogicalDisk", CmdOutput::failed(1, "down"));
    mf.add_response(
        "list shadowstorage",
        CmdOutput::ok(vss("12.00 GB", "15.00 GB", "50.00 GB")),
    );
    assert!(
        iso(&mf)
            .with_system_drive("C:")
            .repair(crate::modules::storage_vss::ISSUE_ID, None)
            .await
            .is_err()
    );
    assert!(!ran(&mf, "resize shadowstorage"));
}
