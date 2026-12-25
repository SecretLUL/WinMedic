//! Consolidated Zone B in-process table-driven tests for the four shared
//! Windows diagnostic rule families across both online and offline modes.

use super::bcd::{
    BCD_TYPE_NO_INTEGRITY_CHECKS, BCD_TYPE_NUMPROC, BCD_TYPE_REMOVE_MEMORY, BCD_TYPE_SAFE_BOOT,
    BCD_TYPE_TEST_SIGNING, BCD_TYPE_TRUNCATE_MEMORY, BCD_TYPE_USE_PLATFORM_CLOCK, BcdElement,
    BcdEvalMode, BcdState, BcdTrap, evaluate_bcd, parse_bcd_integer, parse_bcd_wmi_json,
    parse_bcdedit_bool, parse_bcdedit_enum,
};
use super::engine::{
    RegCondition, RuleTarget, ServiceRule, ServiceTarget, evaluate_reg_rule, evaluate_service_rule,
    fix_reg_rule, fix_service_rule_in_registry,
};
use super::policies::{
    APP_PRIVACY_POLICY_KEY, HKCU_SYSTEM_POLICY_KEY, HKLM_SYSTEM_POLICY_KEY,
    HKLM_WINDOWS_SYSTEM_POLICY_KEY, OFFLINE_POLICY_RULES, POLICY_APP_PRIVACY_CAMERA_ID,
    POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID, POLICY_DISABLE_REGEDIT_ID,
    POLICY_DISABLE_TASKMGR_ID, POLICY_REG_RULES, TLS12_CLIENT_KEY, TLS12_CLIENT_RULE,
    WU_CHECK_HIDDEN, policy_rule_by_id, store_policies_apply, tool_and_privacy_policy_hits,
    wu_and_store_policy_hits,
};
use super::profiles::{
    STATE_DETACHED_BACKUP, STATE_TEMP_PROFILE, find_temp_profile, find_temp_profile_any_mount,
    find_temp_profile_under, is_temp_profile_path,
};
use super::winlogon::{
    DEFAULT_WINLOGON_USERINIT, WinlogonTarget, default_winlogon_userinit,
    is_default_winlogon_shell, is_valid_winlogon_userinit,
};
use crate::engine::issue::Severity;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{self, InMemoryRegistryStore, RegValue, SafeRegistry};
use crate::utils::service::StartMode;
use crate::utils::test_tmp::TempDir;
use std::path::Path;
use std::sync::Arc;

#[test]
fn bcd_parsers_and_online_offline_evaluation_are_consistent() {
    for (case, raw, expected) in [
        ("decimal", "16", Some(16)),
        ("hex_lower", "0x10000000", Some(0x1000_0000)),
        ("hex_upper", "0XFF", Some(255)),
        ("whitespace", "  512  ", Some(512)),
        ("invalid", "notanumber", None),
    ] {
        assert_eq!(parse_bcd_integer(raw), expected, "{case}");
    }

    for (token, expected) in [
        ("Yes", Some(true)),
        ("Ja", Some(true)),
        ("Да", Some(true)),
        ("Oui", Some(true)),
        ("はい", Some(true)),
        ("No", Some(false)),
        ("Nein", Some(false)),
        ("Нет", Some(false)),
        ("Non", Some(false)),
        ("いいえ", Some(false)),
        ("UnknownLocalized", None),
    ] {
        assert_eq!(parse_bcdedit_bool(token), expected, "{token}");
    }

    // Shared bcdedit /enum parser handles both online {current} and offline {default}
    // across display languages and rejects unrecognized error text.
    let de_offline_traps = "\
Windows-Startladeprogramm\r\n\
-------------------------\r\n\
Bezeichner              {default}\r\n\
Gerät                   partition=D:\r\n\
Pfad                    \\WINDOWS\\system32\\winload.efi\r\n\
safeboot                Minimal\r\n\
numproc                 2\r\n\
truncatememory          0x10000000\r\n\
removememory            512\r\n\
useplatformclock        Ja\r\n\
testsigning             Ja\r\n\
nointegritychecks       Nein\r\n";

    let parsed = parse_bcdedit_enum(de_offline_traps, 8).expect("German offline BCD should parse");
    assert_eq!(parsed.safeboot.as_deref(), Some("Minimal"));
    assert_eq!(parsed.numproc, Some(2));
    assert_eq!(parsed.truncatememory, Some(0x1000_0000));
    assert_eq!(parsed.removememory, Some(512));
    assert_eq!(parsed.useplatformclock, Some(true));
    assert_eq!(parsed.testsigning, Some(true));
    assert_eq!(parsed.nointegritychecks, Some(false));

    let online_elements: Vec<BcdElement> =
        evaluate_bcd(&parsed, BcdEvalMode::Online { logical_cpus: 8 })
            .into_iter()
            .map(|t| t.element())
            .collect();
    assert_eq!(
        online_elements,
        vec![
            BcdElement::NumProc,
            BcdElement::TruncateMemory,
            BcdElement::RemoveMemory,
            BcdElement::UsePlatformClock,
            BcdElement::SafeBoot,
            BcdElement::TestSigning,
        ]
    );

    let offline_elements: Vec<BcdElement> = evaluate_bcd(&parsed, BcdEvalMode::Offline)
        .into_iter()
        .map(|t| t.element())
        .collect();
    assert_eq!(
        offline_elements,
        vec![
            BcdElement::SafeBoot,
            BcdElement::NumProc,
            BcdElement::TruncateMemory,
            BcdElement::RemoveMemory,
        ]
    );

    // Online numproc guard: equal or unknown logical_cpus must not trigger online,
    // while offline still flags explicit numproc presence.
    let equal_cpu_state = BcdState {
        logical_cpus: 8,
        numproc: Some(8),
        removememory: Some(0),
        ..Default::default()
    };
    assert!(evaluate_bcd(&equal_cpu_state, BcdEvalMode::Online { logical_cpus: 8 }).is_empty());
    assert!(evaluate_bcd(&equal_cpu_state, BcdEvalMode::Online { logical_cpus: 0 }).is_empty());
    assert_eq!(
        evaluate_bcd(&equal_cpu_state, BcdEvalMode::Offline),
        vec![BcdTrap::NumProc {
            cap: 8,
            logical_cpus: None
        }]
    );
    assert!(!BcdElement::RemoveMemory.is_active(&equal_cpu_state));

    // Clean GUID-only entry recognized; error string rejected.
    let clean_guid = "Bezeichner {a1b2c3d4-e5f6-11ee-8000-001122334455}\r\nPfad \\WINDOWS\\system32\\winload.efi\r\n";
    assert_eq!(
        parse_bcdedit_enum(clean_guid, 8).unwrap(),
        BcdState {
            logical_cpus: 8,
            ..Default::default()
        }
    );
    assert!(parse_bcdedit_enum("Access denied.", 8).is_err());

    // WMI JSON parsing produces the exact same BcdState contract.
    let wmi = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[
            {{"type":{BCD_TYPE_NUMPROC},"integer":4}},
            {{"type":{BCD_TYPE_TRUNCATE_MEMORY},"integer":"0x100000000"}},
            {{"type":{BCD_TYPE_REMOVE_MEMORY},"integer":256}},
            {{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}},
            {{"type":{BCD_TYPE_SAFE_BOOT},"integer":1}},
            {{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}},
            {{"type":{BCD_TYPE_NO_INTEGRITY_CHECKS},"boolean":true}}
        ]}}"#
    );
    let wmi_state = parse_bcd_wmi_json(&wmi).unwrap();
    assert_eq!(wmi_state.safeboot.as_deref(), Some("Network (1)"));
    assert_eq!(
        evaluate_bcd(&wmi_state, BcdEvalMode::Online { logical_cpus: 12 }).len(),
        7
    );
}

#[test]
fn winlogon_userinit_and_shell_rules_cover_online_and_offline_targets() {
    let online = WinlogonTarget::Online {
        windows_root: Path::new(r"C:\Windows"),
    };
    let offline = WinlogonTarget::Offline;

    assert_eq!(
        default_winlogon_userinit(online),
        r"C:\Windows\system32\userinit.exe,"
    );
    assert_eq!(
        default_winlogon_userinit(offline),
        DEFAULT_WINLOGON_USERINIT
    );

    // Table: (raw_userinit, expected_online_c_win, expected_offline)
    for (raw, expect_online, expect_offline) in [
        (r"C:\Windows\system32\userinit.exe,", true, true),
        (r"C:\WINDOWS\System32\Userinit.exe", true, true),
        (r"D:\Windows\system32\userinit.exe,", false, true),
        (r"%SystemRoot%\system32\userinit.exe,", true, true),
        (r"%windir%\system32\userinit.exe,", true, true),
        ("userinit.exe,", true, true),
        ("userinit,", true, true),
        (r"system32\userinit.exe,", true, true),
        (
            r"C:\Windows\system32\userinit.exe, C:\Program Files\Corp\helper.exe,",
            true,
            true,
        ),
        ("", false, false),
        ("   ,  ", false, false),
        ("cmd.exe", false, false),
        ("userinit.exe;evil.exe", false, false),
        (r"C:\Temp\userinit.exe,", false, false),
        (
            r"\\attacker\share\windows\system32\userinit.exe,",
            false,
            false,
        ),
        (r"1:\windows\system32\userinit.exe,", false, false),
    ] {
        assert_eq!(
            is_valid_winlogon_userinit(raw, online),
            expect_online,
            "userinit online: {raw:?}"
        );
        assert_eq!(
            is_valid_winlogon_userinit(raw, offline),
            expect_offline,
            "userinit offline: {raw:?}"
        );
    }

    // Table: (raw_shell, expected_online_c_win, expected_offline)
    for (raw, expect_online, expect_offline) in [
        ("explorer.exe", true, true),
        ("  Explorer.EXE  ", true, true),
        ("explorer", true, true),
        ("\"explorer.exe\"", true, true),
        (r"%SystemRoot%\explorer.exe", true, true),
        (r"%windir%\explorer.exe", true, true),
        (r"C:\Windows\explorer.exe", true, true),
        ("\"C:\\Windows\\explorer.exe\"", true, true),
        (r"D:\WINDOWS\Explorer.exe", false, true),
        ("", false, false),
        ("cmd.exe", false, false),
        ("explorer.exe, malware.exe", false, false),
        ("explorer.exe; malware.exe", false, false),
        (r"C:\Temp\evil.exe", false, false),
        (r"C:\ProgramData\Windows\explorer.exe", false, false),
        (
            r"\\attacker.example\share\windows\explorer.exe",
            false,
            false,
        ),
        (r"1:\windows\explorer.exe", false, false),
        (r"\windows\explorer.exe", false, false),
        (r":\windows\explorer.exe", false, false),
    ] {
        assert_eq!(
            is_default_winlogon_shell(raw, online),
            expect_online,
            "shell online: {raw:?}"
        );
        assert_eq!(
            is_default_winlogon_shell(raw, offline),
            expect_offline,
            "shell offline: {raw:?}"
        );
    }
}

#[test]
fn profile_rules_detect_bak_temp_paths_and_state_flags_identically_online_and_offline() {
    for (path, expected) in [
        (r"C:\Users\TEMP", true),
        (r"C:\Users\TEMP\", true),
        (r"C:\Users\TEMP.DESKTOP-PC", true),
        (r"D:/Users/temp.001", true),
        (r"C:\Users\TEMP.", false),
        (r"C:\Users\Template", false),
        (r"C:\Users\Alice", false),
        (r"C:\Users\André", false),
        (r"C:\Users\Иван", false),
        (r"C:\Users\田中", false),
        (r"C:\Temp\TEMP", false),
    ] {
        assert_eq!(is_temp_profile_path(path), expected, "{path}");
    }

    let online_base =
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let offline_base = r"HKEY_LOCAL_MACHINE\WinMedicOffline_1_SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    for (mode, base) in [("online", online_base), ("offline", offline_base)] {
        let reg_dump = format!(
            "{base}\\S-1-5-21-1001.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n\r\n\
             {base}\\S-1-5-21-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.PC\r\n    State    REG_DWORD    0x{STATE_TEMP_PROFILE:x}\r\n\r\n\
             {base}\\S-1-5-21-1002\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Bob\r\n    State    REG_DWORD    0x{STATE_DETACHED_BACKUP:x}\r\n\r\n\
             {base}\\S-1-5-21-1003\\Nested.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP\r\n"
        );
        let parsed = registry::parse_reg_query(&reg_dump);

        let finding = if mode == "online" {
            find_temp_profile(&parsed).expect("online profile finding")
        } else {
            find_temp_profile_under(&parsed, base).expect("offline profile finding")
        };
        assert_eq!(finding.bak_entries.len(), 1, "{mode}: {finding:?}");
        assert_eq!(finding.original_folders(), vec![r"C:\Users\Alice"]);
        // Both TEMP.PC and Bob (via State=0x8000) matched; Nested.bak ignored!
        assert_eq!(finding.temp_entries.len(), 2, "{mode}: {finding:?}");

        let any_mount = find_temp_profile_any_mount(&parsed).expect("any_mount finding");
        assert_eq!(any_mount, finding, "{mode}");
    }
}

#[tokio::test]
async fn reg_and_service_rules_work_identically_online_and_offline() {
    // 1. Condition predicate table covering all RegCondition variants.
    let dv = |s: &str| RegValue {
        name: "V".into(),
        kind: "REG_DWORD".into(),
        data: s.into(),
    };
    let sv = |s: &str| RegValue {
        name: "V".into(),
        kind: "REG_SZ".into(),
        data: s.into(),
    };
    for (cond, val, expected) in [
        (RegCondition::DwordEq(1), None, false),
        (RegCondition::DwordEq(1), Some(dv("0x1")), true),
        (RegCondition::DwordEq(1), Some(dv("0x2")), false),
        (RegCondition::DwordNonZero, Some(dv("0x0")), false),
        (RegCondition::DwordNonZero, Some(dv("0x2")), true),
        (RegCondition::DwordNeIfPresent(1), None, false),
        (RegCondition::DwordNeIfPresent(1), Some(dv("0x0")), true),
        (RegCondition::DwordNeIfPresent(1), Some(dv("0x1")), false),
        (RegCondition::DwordMustBe(1), None, true),
        (RegCondition::DwordMustBe(1), Some(dv("0x1")), false),
        (RegCondition::StrNeIfPresent("ok"), None, false),
        (RegCondition::StrNeIfPresent("ok"), Some(sv("OK")), false),
        (RegCondition::StrNeIfPresent("ok"), Some(sv("bad")), true),
    ] {
        assert_eq!(cond.matches(val.as_ref()), expected, "{cond:?} @ {val:?}");
    }

    // 2. DisableRegistryTools = 1 AND = 2 trigger identically online & offline.
    let offline_regedit = OFFLINE_POLICY_RULES
        .iter()
        .find(|r| r.id == "offline_policy_disable_regedit")
        .expect("offline regedit rule");
    let online_regedit = policy_rule_by_id(POLICY_DISABLE_REGEDIT_ID).expect("online regedit rule");
    for (dword, expected) in [(0u32, false), (1, true), (2, true)] {
        let store = Arc::new(InMemoryRegistryStore::new());
        store.insert_dword(HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", dword);
        let safe = SafeRegistry::new(store).with_auto_backup(false);
        assert_eq!(
            evaluate_reg_rule(&RuleTarget::Online(&safe), online_regedit)
                .await
                .unwrap()
                .is_some(),
            expected
        );

        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v DisableRegistryTools",
            CmdOutput::ok(format!(
                "HKEY_LOCAL_MACHINE\\Off\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableRegistryTools    REG_DWORD    0x{dword:x}\r\n"
            )),
        );
        let off_target = RuleTarget::OfflineHive(&mock, r"HKLM\Off", None);
        assert_eq!(
            evaluate_reg_rule(&off_target, offline_regedit)
                .await
                .unwrap()
                .is_some(),
            expected
        );
    }

    // 3. fix_reg_rule: TLS 1.2 backup-before-mutate, abort on backup error, and offline store parity.
    let dir = TempDir::new("rules_engine_fix");
    let mem = Arc::new(InMemoryRegistryStore::new());
    mem.insert_dword(TLS12_CLIENT_KEY, "Enabled", 0);
    mem.insert_dword(TLS12_CLIENT_KEY, "DisabledByDefault", 1);
    let safe_ok = SafeRegistry::new(mem.clone()).with_backup_dir(dir.join("ok"));
    let changed = fix_reg_rule(&RuleTarget::Online(&safe_ok), &TLS12_CLIENT_RULE, "tls")
        .await
        .unwrap();
    assert_eq!(changed.len(), 2);
    assert_eq!(mem.recorded_exports().len(), 1);
    assert!(
        evaluate_reg_rule(&RuleTarget::Online(&safe_ok), &TLS12_CLIENT_RULE)
            .await
            .unwrap()
            .is_none()
    );

    let mem_abort = Arc::new(InMemoryRegistryStore::new());
    mem_abort.insert_dword(TLS12_CLIENT_KEY, "Enabled", 0);
    mem_abort.fail_exports_matching("TLS 1.2", "denied");
    let safe_abort = SafeRegistry::new(mem_abort.clone()).with_backup_dir(dir.join("abort"));
    assert!(
        fix_reg_rule(&RuleTarget::Online(&safe_abort), &TLS12_CLIENT_RULE, "tls")
            .await
            .is_err()
    );
    assert!(mem_abort.recorded_writes().is_empty());

    let off_mem = Arc::new(InMemoryRegistryStore::new());
    let off_key = r"HKLM\OffSys\ControlSet002\Services\Dnscache";
    off_mem.insert_dword(off_key, "Start", 4);
    let off_safe = SafeRegistry::new(off_mem.clone()).with_backup_dir(dir.join("off"));
    let off_target = RuleTarget::OfflineStore(&off_safe, r"HKLM\OffSys", Some("ControlSet002"));
    let svc_rule = ServiceRule {
        name: "Dnscache",
        display: "DNS Client",
        restore: StartMode::Auto,
        severity: Severity::Critical,
        impact: "DNS",
    };
    assert!(
        evaluate_service_rule(&ServiceTarget::Registry(&off_target), &svc_rule)
            .await
            .unwrap()
    );
    fix_service_rule_in_registry(&off_target, &svc_rule)
        .await
        .unwrap();
    assert!(
        !evaluate_service_rule(&ServiceTarget::Registry(&off_target), &svc_rule)
            .await
            .unwrap()
    );
    assert_eq!(
        crate::safety::reg_backup::RegBackupManager::with_dir(dir.join("off"))
            .list_backups()
            .len(),
        1
    );

    // 4. Online tool/privacy rules and WU/Store edition gating remain intact.
    assert!(
        POLICY_REG_RULES
            .iter()
            .any(|r| r.id == POLICY_DISABLE_REGEDIT_ID)
    );
    let hkcu_sys = registry::parse_reg_query(
        "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableTaskMgr    REG_DWORD    0x1\r\n",
    );
    let hklm_sys = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableRegistryTools    REG_DWORD    0x2\r\n",
    );
    let hklm_win_sys = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System\r\n    DisableCMD    REG_DWORD    0x2\r\n",
    );
    let app_privacy = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy\r\n    LetAppsAccessMicrophone    REG_DWORD    0x2\r\n    LetAppsAccessCamera    REG_DWORD    0x2\r\n",
    );
    let hits = tool_and_privacy_policy_hits(&hkcu_sys, &hklm_sys, &[], &hklm_win_sys, &app_privacy);
    let ids: Vec<&str> = hits.iter().map(|h| h.id).collect();
    assert_eq!(
        ids,
        vec![
            POLICY_DISABLE_TASKMGR_ID,
            POLICY_DISABLE_REGEDIT_ID,
            POLICY_DISABLE_CMD_ID,
            POLICY_APP_PRIVACY_MIC_ID,
            POLICY_APP_PRIVACY_CAMERA_ID,
        ]
    );
    assert_eq!(
        hits[0].values,
        vec![(HKCU_SYSTEM_POLICY_KEY, "DisableTaskMgr")]
    );
    assert_eq!(
        hits[1].values,
        vec![(HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools")]
    );
    assert_eq!(
        hits[2].values,
        vec![(HKLM_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD")]
    );
    assert_eq!(
        hits[3].values,
        vec![(APP_PRIVACY_POLICY_KEY, "LetAppsAccessMicrophone")]
    );
    assert_eq!(
        hits[4].values,
        vec![(APP_PRIVACY_POLICY_KEY, "LetAppsAccessCamera")]
    );

    let wu = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    SetDisableUXWUAccess    REG_DWORD    0x1\r\n",
    );
    let store = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\WindowsStore\r\n    RemoveWindowsStore    REG_DWORD    0x1\r\n",
    );
    assert!(store_policies_apply("Enterprise"));
    assert!(store_policies_apply("Education"));
    assert!(store_policies_apply("IoTEnterpriseS"));
    assert!(!store_policies_apply("Professional"));
    assert_eq!(
        wu_and_store_policy_hits(&wu, &store, Some("Professional"))
            .iter()
            .map(|h| h.id)
            .collect::<Vec<_>>(),
        vec![WU_CHECK_HIDDEN]
    );
    assert_eq!(
        wu_and_store_policy_hits(&wu, &store, Some("Enterprise"))
            .iter()
            .map(|h| h.id)
            .collect::<Vec<_>>(),
        vec![WU_CHECK_HIDDEN, "tweak_policy_store_off"]
    );
}
