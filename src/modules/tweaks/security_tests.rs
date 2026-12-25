use super::tests::{build_preg, reg_output};
use super::*;
use crate::safety::reg_backup::test_support::utf16;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::service::test_support::sc_qc_output;
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DSREGCMD_STANDALONE: &str = "AzureAdJoined : NO\r\nEnterpriseJoined : NO\r\n";

fn sandbox(name: &str) -> TempDir {
    TempDir::new(&format!("tweaks_sec_{name}"))
}

fn healthy_mock() -> MockCommandRunner {
    MockCommandRunner::healthy_pc()
        .with_override("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE))
        .with_override(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"logical_cpus":12,"elements":[]}"#),
        )
}

fn build_module(mock: MockCommandRunner, dir: &Path, auto_backup: bool) -> TweaksModule {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("hosts"), b"127.0.0.1 localhost\r\n").unwrap();
    TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: auto_backup,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        dir.join("hosts"),
        dir.join("Registry.pol"),
        dir.join("backups"),
    )
    .with_drive_type(Arc::new(|_| DRIVE_FIXED))
    .with_cpu_count(Arc::new(|| 12))
    .with_windows_root(PathBuf::from(r"C:\Windows"))
}

fn build_bcd_module(runner: MockCommandRunner, dir: &Path) -> TweaksModule {
    std::fs::create_dir_all(dir).unwrap();
    build_module(runner, dir, true).with_windows_root(PathBuf::from(r"D:\Windows"))
}

fn protected_bcd_mock(before_json: &str) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("BcdStore", CmdOutput::ok(before_json));
    m.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    m.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
    m.add_response(
        "manage-bde.exe -protectors -disable D: -rc 1",
        CmdOutput::ok(""),
    );
    m
}

fn smbios_raw(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut table = Vec::new();
    for (idx, &(stype, body)) in entries.iter().enumerate() {
        table.extend_from_slice(&[stype, (4 + body.len()) as u8]);
        table.extend_from_slice(&(idx as u16).to_le_bytes());
        table.extend_from_slice(body);
        table.extend_from_slice(&[0, 0]);
    }
    let mut raw = vec![0u8, 3, 2, 0];
    raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
    raw.extend_from_slice(&table);
    raw
}

fn type4(proc_type: u8, status: u8, cc: u8, tc: u8, cc2: Option<u16>, tc2: Option<u16>) -> Vec<u8> {
    let mut full = [0u8; 0x30];
    full[0x05] = proc_type;
    full[0x18] = status;
    full[0x23] = cc;
    full[0x25] = tc;
    if let Some(v) = cc2 {
        full[0x2A..0x2C].copy_from_slice(&v.to_le_bytes());
    }
    if let Some(v) = tc2 {
        full[0x2E..0x30].copy_from_slice(&v.to_le_bytes());
    }
    full[4..].to_vec()
}

// BCD / msconfig traps & SMBIOS

#[test]
fn bcd_parsers_and_smbios_cover_official_types_locales_and_guards() {
    let json = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[
            {{"type":{BCD_TYPE_NUMPROC},"integer":"4"}},
            {{"type":{BCD_TYPE_TRUNCATE_MEMORY},"integer":"4294967296"}},
            {{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}},
            {{"type":{BCD_TYPE_SAFE_BOOT},"integer":0}},
            {{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}},
            {{"type":{BCD_TYPE_NO_INTEGRITY_CHECKS},"boolean":true}}
        ]}}"#
    );
    let ids: Vec<_> = bcd_hits(&parse_bcd_wmi_json(&json).unwrap())
        .into_iter()
        .map(|h| h.id)
        .collect();
    assert_eq!(
        ids,
        [
            BCD_NUMPROC_ID,
            BCD_TRUNCATE_MEMORY_ID,
            BCD_USE_PLATFORM_CLOCK_ID,
            BCD_SAFE_BOOT_ID,
            BCD_TEST_SIGNING_ID,
            BCD_NO_INTEGRITY_CHECKS_ID
        ]
    );
    assert!(
        bcd_hits(&BcdState {
            logical_cpus: 12,
            numproc: Some(12),
            ..Default::default()
        })
        .is_empty()
    );
    assert!(
        bcd_hits(&BcdState {
            logical_cpus: 0,
            numproc: Some(4),
            ..Default::default()
        })
        .is_empty()
    );
    let single = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":{{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}}}}"#
    );
    assert_eq!(
        parse_bcd_wmi_json(&single).unwrap().useplatformclock,
        Some(true)
    );

    let de_ok = "Windows-Startladeprogramm\r\nBezeichner {current}\r\nGerät partition=C:\r\nPfad \\WINDOWS\\system32\\winload.efi\r\n";
    assert!(bcd_hits(&parse_bcdedit_enum(de_ok, 16).unwrap()).is_empty());
    let de = "Bezeichner {current}\r\nnumproc 4\r\ntruncatememory 0x100000000\r\nuseplatformclock Ja\r\nsafeboot Minimal\r\ntestsigning Nein\r\nnointegritychecks Ja\r\n";
    let s = parse_bcdedit_enum(de, 16).unwrap();
    assert_eq!(
        (
            s.numproc,
            s.truncatememory,
            s.useplatformclock,
            s.testsigning,
            s.nointegritychecks
        ),
        (
            Some(4),
            Some(0x1_0000_0000),
            Some(true),
            Some(false),
            Some(true)
        )
    );
    assert_eq!(
        parse_bcdedit_enum("Bezeichner {current}\r\nuseplatformclock Maybe\r\n", 8)
            .unwrap()
            .useplatformclock,
        None
    );
    assert!(parse_bcdedit_enum("Zugriff verweigert.", 8).is_err());

    for (yes, no) in [
        ("Да", "Нет"),
        ("Oui", "Non"),
        ("Sí", "No"),
        ("Sim", "Não"),
        ("Sì", "No"),
        ("Tak", "Nie"),
        ("Evet", "Hayır"),
        ("Ano", "Ne"),
        ("Ja", "Nee"),
        ("Так", "Ні"),
        ("はい", "いいえ"),
        ("是", "否"),
        ("예", "아니요"),
    ] {
        let p = parse_bcdedit_enum(
            &format!("identifier {{current}}\r\nuseplatformclock {yes}\r\ntestsigning {no}\r\n"),
            8,
        )
        .unwrap();
        assert_eq!(
            (p.useplatformclock, p.testsigning),
            (Some(true), Some(false)),
            "{yes}/{no}"
        );
    }

    let raw = smbios_raw(&[
        (0, &[0u8; 16]),
        (4, &type4(3, 0x41, 6, 12, None, None)),
        (4, &type4(3, 0, 6, 12, None, None)),
        (4, &type4(4, 0x41, 1, 1, None, None)),
    ]);
    assert_eq!(parse_smbios_type4_threads(&raw), Some(12));
    let hi = type4(3, 0x41, 0xFF, 0xFF, Some(128), Some(256));
    assert_eq!(
        parse_smbios_type4_threads(&smbios_raw(&[(4, &hi), (4, &hi)])),
        Some(512)
    );
    assert_eq!(
        parse_smbios_type4_threads(&smbios_raw(&[(4, &type4(3, 0x41, 8, 0, None, None))])),
        Some(8)
    );
    for empty in [&[][..], &[0; 7][..], &[0; 20][..]] {
        assert_eq!(parse_smbios_type4_threads(empty), None);
    }
}

#[cfg(windows)]
#[test]
fn real_cpu_count_reports_positive_hardware_threads_on_windows() {
    let os_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(0);
    let count = real_cpu_count()();
    assert!(count >= os_cpus && count > 0, "count={count}, os={os_cpus}");
}

#[tokio::test]
async fn embedded_security_powershell_scripts_parse_cleanly() {
    for (name, script) in [
        ("BCD_WMI", BCD_WMI_SCRIPT),
        ("DEFENDER_EXCL", DEFENDER_EXCLUSIONS_SCRIPT),
        ("WIRELESS_HW", WIRELESS_HARDWARE_SCRIPT),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(script).await,
            0,
            "{name}"
        );
    }
}

#[tokio::test]
async fn bcd_scan_covers_numproc_after_reboot_fallback_and_not_checked() {
    let dir = sandbox("bcd_scan");
    let m = healthy_mock()
        .with_override(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"logical_cpus":12,"error":"denied"}"#),
        )
        .with_override(
            "bcdedit.exe /enum {current}",
            CmdOutput::ok("identifier {current}\r\nnumproc 4\r\ntestsigning Yes\r\n"),
        );
    let issues = build_module(m, dir.path(), false)
        .with_cpu_count(Arc::new(|| 4))
        .scan(None)
        .await
        .unwrap();
    let numproc = issues.iter().find(|i| i.id == BCD_NUMPROC_ID).unwrap();
    assert!(
        numproc.requires_reboot
            && !numproc.is_selected
            && numproc.risk_score == RiskScore::High
            && numproc.severity == Severity::Warning
    );
    assert!(numproc.title.contains("4 of 12"));
    let ts = issues.iter().find(|i| i.id == BCD_TEST_SIGNING_ID).unwrap();
    assert!(ts.requires_reboot && !ts.is_selected && ts.severity == Severity::Info);

    let fail = healthy_mock()
        .with_override("BcdStore", CmdOutput::failed(1, "denied"))
        .with_override("bcdedit.exe", CmdOutput::failed(1, "denied"));
    let m2 = build_module(fail, dir.path(), false);
    assert!(m2.scan(None).await.unwrap().is_empty());
    assert!(m2.not_checked().iter().any(|n| n == BCD_NOT_CHECKED));
}

#[tokio::test]
async fn bcd_fix_enforces_backup_bitlocker_and_pcr11_rollback_rules() {
    let dir = sandbox("bcd_fix");
    let upc = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[{{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}}]}}"#
    );
    let ts = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
    );
    let nic = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_NO_INTEGRITY_CHECKS},"boolean":true}}]}}"#
    );

    // 1. Happy path + readback failure + export abort.
    let ok = MockCommandRunner::new();
    ok.add_response("BcdStore", CmdOutput::ok(&upc));
    ok.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    ok.add_response(
        "bcdedit.exe /deletevalue {current} useplatformclock",
        CmdOutput::ok(""),
    );
    ok.add_response_after(
        "/deletevalue {current} useplatformclock",
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":12,"elements":[]}"#),
    );
    build_module(ok.clone(), &dir.path().join("ok"), false)
        .fix(BCD_USE_PLATFORM_CLOCK_ID, None)
        .await
        .unwrap();
    assert!(
        ok.executed()
            .iter()
            .any(|c| c.starts_with("bcdedit.exe /export "))
    );

    let exp_fail = MockCommandRunner::new();
    exp_fail.add_response("BcdStore", CmdOutput::ok(&upc));
    exp_fail.add_response("bcdedit.exe /export ", CmdOutput::failed(1, "denied"));
    assert!(
        build_module(exp_fail.clone(), &dir.path().join("exp"), false)
            .fix(BCD_USE_PLATFORM_CLOCK_ID, None)
            .await
            .is_err()
    );
    assert!(
        !exp_fail
            .executed()
            .iter()
            .any(|c| c.contains("/deletevalue"))
    );

    // 2. BitLocker active: suspend fail aborts; /deletevalue fail or spawn err rolls back;
    //    read-back mismatch/error keeps BitLocker suspended (PCR 11); rollback fail warns.
    let bl_fail = MockCommandRunner::new();
    bl_fail.add_response("BcdStore", CmdOutput::ok(&ts));
    bl_fail.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    bl_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
    bl_fail.add_response("manage-bde.exe", CmdOutput::failed(1, "denied"));
    assert!(
        build_bcd_module(bl_fail.clone(), &dir.path().join("blf"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await
            .is_err()
    );
    assert!(
        !bl_fail
            .executed()
            .iter()
            .any(|c| c.contains("/deletevalue"))
    );

    for (case, id, before, del_res, rb_after, en_res, expect_enable) in [
        (
            "exit_rollback",
            BCD_TEST_SIGNING_ID,
            &ts,
            Some(CmdOutput::failed(1, "bad")),
            None,
            Some(CmdOutput::ok("")),
            true,
        ),
        (
            "spawn_rollback",
            BCD_TEST_SIGNING_ID,
            &ts,
            None,
            None,
            Some(CmdOutput::ok("")),
            true,
        ),
        (
            "mismatch_no_rb",
            BCD_TEST_SIGNING_ID,
            &ts,
            Some(CmdOutput::ok("")),
            None,
            None,
            false,
        ),
        (
            "readerr_no_rb",
            BCD_TEST_SIGNING_ID,
            &ts,
            Some(CmdOutput::ok("")),
            Some(CmdOutput::ok(r#"{"ok":false,"error":"WMI"}"#)),
            None,
            false,
        ),
        (
            "rb_fail_warns",
            BCD_NO_INTEGRITY_CHECKS_ID,
            &nic,
            Some(CmdOutput::failed(1, "denied")),
            None,
            Some(CmdOutput::failed(1, "TPM")),
            true,
        ),
        (
            "rb_spawn_warns",
            BCD_NO_INTEGRITY_CHECKS_ID,
            &nic,
            Some(CmdOutput::failed(1, "denied")),
            None,
            None,
            true,
        ),
    ] {
        let m = protected_bcd_mock(before);
        let elem = if id == BCD_TEST_SIGNING_ID {
            "testsigning"
        } else {
            "nointegritychecks"
        };
        if let Some(d) = del_res {
            m.add_response(format!("bcdedit.exe /deletevalue {{current}} {elem}"), d);
        }
        if let Some(r) = rb_after {
            m.add_response_after(format!("/deletevalue {{current}} {elem}"), "BcdStore", r);
        }
        if let Some(e) = en_res {
            m.add_response("manage-bde.exe -protectors -enable D:", e);
        }
        let err = build_bcd_module(m.clone(), &dir.path().join(case))
            .fix(id, None)
            .await
            .unwrap_err();
        let ex = m.executed();
        assert_eq!(
            ex.iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable D:")),
            expect_enable,
            "{case}: {ex:?}"
        );
        if case.starts_with("rb_") {
            assert!(
                err.contains("manage-bde -protectors -enable D:"),
                "{case}: {err}"
            );
        }
    }

    // BitLocker OFF -> never calls manage-bde.
    let off = MockCommandRunner::new();
    off.add_response("BcdStore", CmdOutput::ok(&nic));
    off.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    off.add_response("Win32_EncryptableVolume", CmdOutput::ok("OFF\n"));
    off.add_response(
        "bcdedit.exe /deletevalue {current} nointegritychecks",
        CmdOutput::failed(1, "denied"),
    );
    assert!(
        build_bcd_module(off.clone(), &dir.path().join("off"))
            .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
            .await
            .is_err()
    );
    assert!(!off.executed().iter().any(|c| c.contains("manage-bde.exe")));
}

// Profiles, IFEO, Winlogon\Shell, Policies, TLS 1.2, Defender, Wireless

#[test]
fn utf8_boundaries_and_defender_exclusion_classification() {
    for p in [
        r"C:\Users\André",
        r"C:\Users\Иван",
        r"C:\Users\田中",
        r"C:\Users\Template",
    ] {
        assert!(!is_temp_profile_path(p), "{p}");
    }
    assert_eq!(parse_defender_exclusions_json(r#"{"ok":true,"paths":["C:\\Übungen\\app","D:\\Öffentlich\\tool"],"extensions":[],"processes":[]}"#).unwrap().paths.len(), 2);
    assert!(parse_defender_exclusions_json(r#"{"ok":true,"paths":["N/A: Must be an administrator to view exclusions"],"extensions":[]}"#).is_err());

    for p in [
        r"C:\",
        "C:",
        r"D:\",
        r"C:\*",
        "*",
        r"C:\Windows",
        r"C:\Windows\",
        r"C:\Users",
        r"C:\ProgramData",
        "%SystemRoot%",
        "%ProgramData%",
    ] {
        assert!(is_broad_exclusion_path(p), "{p}");
    }
    for p in [
        r"C:\Users\Alice\Projects",
        r"C:\ProgramData\Docker\cache",
        r"C:\Windows\Temp\x.log",
        r"D:\Games\Steam",
        "N/A: Must be an administrator to view exclusions",
    ] {
        assert!(!is_broad_exclusion_path(p), "{p}");
    }
    for e in [
        ".exe", "exe", "*.dll", ".ps1", ".bat", ".cmd", ".vbs", ".scr", "*",
    ] {
        assert!(is_broad_exclusion_extension(e), "{e}");
    }
    for e in [".obj", ".pdb", ".log", ".tmp", ".rs", ".docx"] {
        assert!(!is_broad_exclusion_extension(e), "{e}");
    }
}

#[tokio::test]
async fn temp_profile_ifeo_and_winlogon_shell_scan_and_fix() {
    let dir = sandbox("shell_ifeo");
    let existing = dir.path().join("procexp64.exe");
    std::fs::write(&existing, b"MZ").unwrap();
    let missing = dir.path().join("deleted_blocker.exe");

    let profile_dump = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.PC\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice";
    let m = healthy_mock()
        .with_override(format!("query {PROFILE_LIST_KEY}"), reg_output(profile_dump))
        .with_override(format!("query {} /v Debugger", ifeo_key("taskmgr.exe")), reg_output(&format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe\r\n    Debugger    REG_SZ    \"{}\" /t", existing.display())))
        .with_override(format!("query {} /v Debugger", ifeo_key("cmd.exe")), reg_output(&format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\cmd.exe\r\n    Debugger    REG_SZ    \"{}\"", missing.display())))
        .with_override(format!("query {WINLOGON_KEY} /v Shell"), reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Shell    REG_SZ    explorer.exe, C:\\evil\\backdoor.exe"));

    let module = build_module(m, dir.path(), true);
    let issues = module.scan(None).await.unwrap();
    let tp = issues.iter().find(|i| i.id == TEMP_PROFILE_ID).unwrap();
    assert!(tp.advice_only && !tp.is_selected && !tp.is_repairable());
    assert!(module.fix(TEMP_PROFILE_ID, None).await.is_err());
    assert!(issues.iter().all(|i| i.id != ifeo_issue_id("taskmgr.exe")));
    let cmd_i = issues
        .iter()
        .find(|i| i.id == ifeo_issue_id("cmd.exe"))
        .unwrap();
    assert_eq!(
        (cmd_i.risk_score, cmd_i.is_selected, cmd_i.requires_reboot),
        (RiskScore::Medium, true, false)
    );
    let sh_i = issues.iter().find(|i| i.id == WINLOGON_SHELL_ID).unwrap();
    assert_eq!(
        (sh_i.risk_score, sh_i.is_selected, sh_i.requires_reboot),
        (RiskScore::High, false, true)
    );

    for (s, ok) in [
        ("explorer.exe", true),
        (r"C:\Windows\explorer.exe", true),
        (r"%SystemRoot%\explorer.exe", true),
        ("explorer.exe, evil.exe", false),
    ] {
        assert_eq!(
            is_default_winlogon_shell(s, Path::new(r"C:\Windows")),
            ok,
            "{s}"
        );
    }

    // IFEO backup + delete + readback; backup fail abort; existing exe refusal.
    let key = ifeo_key("cmd.exe");
    let full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\cmd.exe";
    let hit = reg_output(&format!(
        "{full}\r\n    Debugger    REG_SZ    \"{}\"",
        missing.display()
    ));
    let fx = MockCommandRunner::new();
    fx.add_response(format!("query {key} /v Debugger"), hit.clone());
    fx.add_written_file(
        "reg.exe export",
        2,
        utf16(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{full}]\r\n\"Debugger\"=\"x\"\r\n"
        )),
    );
    fx.add_response("reg.exe export", CmdOutput::ok(""));
    fx.add_response(format!("delete {key} /v Debugger /f"), CmdOutput::ok(""));
    fx.add_response_after(
        format!("delete {key} /v Debugger /f"),
        format!("query {key} /v Debugger"),
        CmdOutput::with_output(1, "", "FEHLER"),
    );
    build_module(fx, &dir.path().join("ifeo_ok"), true)
        .fix(&ifeo_issue_id("cmd.exe"), None)
        .await
        .unwrap();
    assert_eq!(
        RegBackupManager::with_dir(dir.path().join("ifeo_ok/backups")).list_backups()[0].key_path,
        key
    );

    let ab = MockCommandRunner::new();
    ab.add_response(format!("query {key} /v Debugger"), hit.clone());
    ab.add_response("reg.exe export", CmdOutput::failed(1, "denied"));
    assert!(
        build_module(ab.clone(), &dir.path().join("ifeo_ab"), true)
            .fix(&ifeo_issue_id("cmd.exe"), None)
            .await
            .is_err()
    );
    assert!(!ab.executed().iter().any(|c| c.contains("reg.exe delete")));

    let ex_dbg = MockCommandRunner::new();
    ex_dbg.add_response(
        format!("query {key} /v Debugger"),
        reg_output(&format!(
            "{full}\r\n    Debugger    REG_SZ    \"{}\"",
            existing.display()
        )),
    );
    assert!(
        build_module(ex_dbg.clone(), &dir.path().join("ifeo_ex"), false)
            .fix(&ifeo_issue_id("cmd.exe"), None)
            .await
            .is_err()
    );
    assert!(
        !ex_dbg
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe delete"))
    );

    // Winlogon\Shell restore + backup; stale readback fails.
    let wl_full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let bad_sh = reg_output(&format!("{wl_full}\r\n    Shell    REG_SZ    cmd.exe"));
    let wl = MockCommandRunner::new();
    wl.add_response(format!("query {WINLOGON_KEY} /v Shell"), bad_sh.clone());
    wl.add_written_file(
        "reg.exe export",
        2,
        utf16(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{wl_full}]\r\n\"Shell\"=\"cmd.exe\"\r\n"
        )),
    );
    wl.add_response("reg.exe export", CmdOutput::ok(""));
    wl.add_response(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        CmdOutput::ok(""),
    );
    wl.add_response_after(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        format!("query {WINLOGON_KEY} /v Shell"),
        reg_output(&format!("{wl_full}\r\n    Shell    REG_SZ    explorer.exe")),
    );
    build_module(wl, &dir.path().join("wl_ok"), true)
        .fix(WINLOGON_SHELL_ID, None)
        .await
        .unwrap();
    assert_eq!(
        RegBackupManager::with_dir(dir.path().join("wl_ok/backups")).list_backups()[0].key_path,
        WINLOGON_KEY
    );

    let wl_stale = MockCommandRunner::new();
    wl_stale.add_response(format!("query {WINLOGON_KEY} /v Shell"), bad_sh);
    wl_stale.add_response(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        CmdOutput::ok(""),
    );
    assert!(
        build_module(wl_stale, &dir.path().join("wl_stale"), false)
            .fix(WINLOGON_SHELL_ID, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn policies_tls12_defender_and_wireless_respect_guards() {
    let dir = sandbox("pol_tls_def");
    let setup_pol = |m: MockCommandRunner| {
        m.with_override(format!("query {HKCU_SYSTEM_POLICY_KEY}"), reg_output("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableTaskMgr    REG_DWORD    0x1\r\n    DisableRegistryTools    REG_DWORD    0x2"))
            .with_override(format!("query {HKLM_WINDOWS_SYSTEM_POLICY_KEY}"), reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System\r\n    DisableCMD    REG_DWORD    0x1"))
            .with_override(format!("query {APP_PRIVACY_POLICY_KEY}"), reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy\r\n    LetAppsAccessMicrophone    REG_DWORD    0x2\r\n    LetAppsAccessCamera    REG_DWORD    0x1"))
            .with_override(format!("query {AUTH_ROOT_POLICY_KEY}"), reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\AuthRoot\r\n    DisableRootAutoUpdate    REG_DWORD    0x1"))
    };
    let ids: Vec<_> = build_module(setup_pol(healthy_mock()), dir.path(), false)
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    for id in [
        POLICY_DISABLE_TASKMGR_ID,
        POLICY_DISABLE_REGEDIT_ID,
        POLICY_DISABLE_CMD_ID,
        POLICY_APP_PRIVACY_MIC_ID,
        POLICY_DISABLE_ROOT_AUTO_UPDATE_ID,
    ] {
        assert!(ids.iter().any(|x| x == id), "{id}: {ids:?}");
    }
    assert!(!ids.iter().any(|x| x == POLICY_APP_PRIVACY_CAMERA_ID));
    assert!(
        build_module(
            setup_pol(healthy_mock()).with_override("PartOfDomain", CmdOutput::ok("True\r\n")),
            dir.path(),
            false
        )
        .scan(None)
        .await
        .unwrap()
        .is_empty()
    );

    // TLS 1.2 detect + backup + fix + readback + backup abort.
    let tls_key = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
    let tls_off = reg_output(&format!(
        "{tls_key}\r\n    Enabled    REG_DWORD    0x0\r\n    DisabledByDefault    REG_DWORD    0x1"
    ));
    let tls_on = reg_output(&format!(
        "{tls_key}\r\n    Enabled    REG_DWORD    0x1\r\n    DisabledByDefault    REG_DWORD    0x0"
    ));
    let ti = build_module(
        healthy_mock().with_override(format!("query {TLS12_CLIENT_KEY}"), tls_off.clone()),
        dir.path(),
        true,
    )
    .scan(None)
    .await
    .unwrap();
    let t = ti.iter().find(|i| i.id == TLS12_DISABLED_ID).unwrap();
    assert_eq!(
        (t.severity, t.risk_score, t.requires_reboot, t.is_selected),
        (Severity::Critical, RiskScore::High, true, false)
    );

    let tfix = MockCommandRunner::new();
    tfix.add_response(format!("query {TLS12_CLIENT_KEY}"), tls_off.clone());
    tfix.add_written_file("reg.exe export", 2, utf16(&format!("Windows Registry Editor Version 5.00\r\n\r\n[{tls_key}]\r\n\"Enabled\"=dword:00000000\r\n")));
    tfix.add_response("reg.exe export", CmdOutput::ok(""));
    tfix.add_response("reg.exe add", CmdOutput::ok(""));
    tfix.add_response_after(
        "DisabledByDefault /t REG_DWORD /d 0",
        format!("query {TLS12_CLIENT_KEY}"),
        tls_on,
    );
    build_module(tfix, &dir.path().join("tls_ok"), true)
        .fix(TLS12_DISABLED_ID, None)
        .await
        .unwrap();
    assert_eq!(
        RegBackupManager::with_dir(dir.path().join("tls_ok/backups"))
            .list_backups()
            .len(),
        1
    );

    let tab = MockCommandRunner::new();
    tab.add_response(format!("query {TLS12_CLIENT_KEY}"), tls_off);
    tab.add_response("reg.exe export", CmdOutput::failed(1, "denied"));
    assert!(
        build_module(tab.clone(), &dir.path().join("tls_ab"), true)
            .fix(TLS12_DISABLED_ID, None)
            .await
            .is_err()
    );
    assert!(!tab.executed().iter().any(|c| c.contains("reg.exe add")));

    // Defender exclusions: broad PS, policy fallback, unpriv not_checked.
    let def_i = build_module(healthy_mock().with_override("Get-MpPreference", CmdOutput::ok(r#"{"ok":true,"paths":["C:\\Users\\Alice\\Projects","C:\\"],"extensions":[".obj",".exe"]}"#)), dir.path(), false).scan(None).await.unwrap();
    let d = def_i
        .iter()
        .find(|i| i.id == DEFENDER_BROAD_EXCLUSIONS_ID)
        .unwrap();
    assert!(
        d.advice_only
            && !d.is_selected
            && d.severity == Severity::Warning
            && d.technical_details.contains(r"C:\")
            && d.technical_details.contains(".exe")
            && !d.technical_details.contains("Projects")
    );
    let def_pol = build_module(
        healthy_mock()
            .with_override("Get-MpPreference", CmdOutput::ok(r#"{"ok":false,"error":"requires_admin"}"#))
            .with_override(r"query HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions", reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths\r\n    D:\\    REG_SZ    0")),
        dir.path(),
        false,
    ).scan(None).await.unwrap();
    assert!(
        def_pol
            .iter()
            .any(|i| i.id == DEFENDER_BROAD_EXCLUSIONS_ID && i.technical_details.contains(r"D:\"))
    );
    let def_nc = build_module(
        healthy_mock().with_override(
            "Get-MpPreference",
            CmdOutput::ok(r#"{"ok":false,"error":"requires_admin"}"#),
        ),
        dir.path(),
        false,
    );
    assert!(def_nc.scan(None).await.unwrap().is_empty());
    assert!(
        def_nc
            .not_checked()
            .iter()
            .any(|n| n == DEFENDER_EXCLUSIONS_NOT_CHECKED)
    );

    // Conditional wireless services: skipped on healthy PC, hardware-gated when disabled.
    let clean = healthy_mock();
    assert!(
        build_module(clean.clone(), dir.path(), false)
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !clean
            .executed()
            .iter()
            .any(|c| c.contains("MSFT_NetAdapter"))
    );
    for (case, hw, expect_ids, expect_nc) in [
        (
            "no_hw",
            CmdOutput::ok(
                r#"{"wlan_ok":true,"has_wlan":false,"bt_ok":true,"has_bluetooth":false}"#,
            ),
            &[][..],
            false,
        ),
        (
            "has_hw",
            CmdOutput::ok(r#"{"wlan_ok":true,"has_wlan":true,"bt_ok":true,"has_bluetooth":true}"#),
            &["tweak_svc_wlansvc", "tweak_svc_bthserv"][..],
            false,
        ),
        ("hw_fail", CmdOutput::failed(1, "CIM"), &[][..], true),
    ] {
        let m = healthy_mock()
            .with_override("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 4)))
            .with_override("qc bthserv", CmdOutput::ok(sc_qc_output("bthserv", 4)))
            .with_override("MSFT_NetAdapter", hw);
        let mod_w = build_module(m, dir.path(), false);
        let got: Vec<_> = mod_w
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        for id in expect_ids {
            assert!(got.iter().any(|x| x == id), "{case}: {got:?}");
        }
        if expect_ids.is_empty() {
            assert!(got.is_empty(), "{case}: {got:?}");
        }
        assert_eq!(
            mod_w
                .not_checked()
                .iter()
                .any(|n| n == CONDITIONAL_SERVICES_NOT_CHECKED),
            expect_nc,
            "{case}"
        );
    }
}

// DisableRegistryTools direct SafeRegistry recovery

#[tokio::test]
async fn disable_regedit_direct_recovery_works_even_when_reg_exe_is_blocked() {
    for blocked in [
        "ERROR: Registry editing has been disabled by your administrator.",
        "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
    ] {
        let dir = sandbox("regedit_scan");
        let mock = MockCommandRunner::new();
        mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
        mock.add_response("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE));
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", blocked));
        mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
        mock.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
        );
        mock.add_response(
            "Get-MpPreference",
            CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
        );
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok("[]"));
        mock.add_response("wevtutil.exe", CmdOutput::ok(""));
        let store = InMemoryRegistryStore::new();
        store.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2);
        store.fail_reads_matching("windowsupdate", blocked);
        store.fail_reads_matching("exefile", blocked);
        let m = build_module(mock, dir.path(), true).with_registry(Arc::new(store));
        let ids: Vec<_> = m
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert!(
            ids.iter().any(|x| x == POLICY_DISABLE_REGEDIT_ID),
            "{ids:?}"
        );
        assert!(
            !ids.iter().any(|x| x == file_assoc_logon::EXEFILE_OPEN_ID),
            "{ids:?}"
        );
        let notes = m.not_checked();
        assert!(
            notes.iter().any(|n| n == POLICIES_NOT_CHECKED)
                && notes
                    .iter()
                    .any(|n| n == file_assoc_logon::FILE_ASSOC_LOGON_NOT_CHECKED)
        );
    }

    // Direct fix never calls reg.exe, writes 2 anchored UTF-16LE backups, and deletes HKCU+HKLM.
    let dir = sandbox("regedit_fix");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reg.exe",
        CmdOutput::with_output(
            1,
            "",
            "ERROR: Registry editing has been disabled by your administrator.",
        ),
    );
    let store = InMemoryRegistryStore::new();
    store.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1);
    store.insert_dword(HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2);
    build_module(mock.clone(), dir.path(), true)
        .with_user_policy_path(dir.path().join("User.pol"))
        .with_registry(Arc::new(store.clone()))
        .fix(POLICY_DISABLE_REGEDIT_ID, None)
        .await
        .unwrap();
    assert!(mock.executed().is_empty());
    assert_eq!(store.recorded_deletes().len(), 2);
    let mgr = RegBackupManager::with_dir(dir.path().join("backups"));
    let recs = mgr.list_backups();
    assert_eq!(recs.len(), 2);
    assert!(
        recs.iter().any(|r| r.key_path == HKCU_SYSTEM_POLICY_KEY)
            && recs.iter().any(|r| r.key_path == HKLM_SYSTEM_POLICY_KEY)
    );
    let restore = MockCommandRunner::new();
    restore.add_response("reg.exe", CmdOutput::ok(""));
    for r in &recs {
        assert_eq!(&std::fs::read(&r.file_path).unwrap()[..2], b"\xFF\xFE");
        mgr.restore_key_with(&restore, &r.file_path).await.unwrap();
    }
    assert_eq!(restore.executed().len(), 2);

    // Local User\Registry.pol refuses delete; sticky delete reports Err.
    let user_pol = dir.path().join("User_gpo.pol");
    std::fs::write(
        &user_pol,
        build_preg(&[(
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            4,
            &1u32.to_le_bytes(),
        )]),
    )
    .unwrap();
    let gpo_store = InMemoryRegistryStore::new();
    gpo_store.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1);
    assert!(
        build_module(MockCommandRunner::new(), dir.path(), true)
            .with_user_policy_path(user_pol)
            .with_registry(Arc::new(gpo_store.clone()))
            .fix(POLICY_DISABLE_REGEDIT_ID, None)
            .await
            .is_err()
    );
    assert!(gpo_store.recorded_deletes().is_empty());

    let sticky = InMemoryRegistryStore::new();
    sticky.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1);
    sticky.make_delete_sticky(
        HKCU_SYSTEM_POLICY_KEY,
        Some("DisableRegistryTools"),
        RegView::Default,
    );
    assert!(
        build_module(MockCommandRunner::new(), dir.path(), false)
            .with_user_policy_path(dir.path().join("User2.pol"))
            .with_registry(Arc::new(sticky.clone()))
            .fix(POLICY_DISABLE_REGEDIT_ID, None)
            .await
            .is_err()
    );
    assert!(!sticky.recorded_deletes().is_empty());
}
