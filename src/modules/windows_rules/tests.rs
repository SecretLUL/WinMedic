//! Zone B table-driven tests for the shared Windows diagnostic rule families.

use super::bcd::{
    BCD_TYPE_NUMPROC, BCD_TYPE_SAFE_BOOT, BcdElement, BcdEvalMode, BcdState, evaluate_bcd,
    parse_bcd_integer, parse_bcd_wmi_json, parse_bcdedit_bool, parse_bcdedit_enum,
};
use super::engine::{
    RegCondition, RuleTarget, ServiceRule, ServiceTarget, evaluate_reg_rule, evaluate_reg_rules,
    evaluate_service_rule, fix_reg_rule, fix_service_rule_in_registry,
};
use super::policies::{
    HKCU_SYSTEM_POLICY_KEY, HKLM_SYSTEM_POLICY_KEY, OFFLINE_POLICY_RULES,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID, POLICY_REG_RULES, TLS12_CLIENT_KEY,
    TLS12_CLIENT_RULE, WU_CHECK_HIDDEN, policy_rule_by_id, store_policies_apply,
    wu_and_store_policy_hits,
};
use super::profiles::{
    STATE_DETACHED_BACKUP, STATE_TEMP_PROFILE, find_temp_profile, find_temp_profile_under,
    is_temp_profile_path,
};
use super::winlogon::{WinlogonTarget, is_default_winlogon_shell, is_valid_winlogon_userinit};
use crate::engine::issue::Severity;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{self, InMemoryRegistryStore, RegValue, SafeRegistry};
use crate::utils::service::test_support::sc_qc_output;
use crate::utils::service::{ERROR_SERVICE_DOES_NOT_EXIST, StartMode};
use crate::utils::test_tmp::TempDir;
use std::path::Path;
use std::sync::Arc;

#[test]
fn bcd_winlogon_and_profile_rules() {
    assert_eq!(parse_bcd_integer("0x10"), Some(16));
    assert_eq!(parse_bcd_integer("bad"), None);
    assert_eq!(parse_bcdedit_bool("Ja"), Some(true));
    assert_eq!(parse_bcdedit_bool("いいえ"), Some(false));
    assert_eq!(parse_bcdedit_bool("?"), None);

    let de =
        "Bezeichner {default}\r\nsafeboot Minimal\r\nnumproc 2\r\ntruncatememory 0x10000000\r\n";
    let parsed = parse_bcdedit_enum(de, 8).unwrap();
    let on: Vec<_> = evaluate_bcd(&parsed, BcdEvalMode::Online { logical_cpus: 8 })
        .into_iter()
        .map(|t| t.element())
        .collect();
    assert_eq!(
        on,
        [
            BcdElement::NumProc,
            BcdElement::TruncateMemory,
            BcdElement::SafeBoot
        ]
    );
    let eq = BcdState {
        logical_cpus: 8,
        numproc: Some(8),
        ..Default::default()
    };
    assert!(evaluate_bcd(&eq, BcdEvalMode::Online { logical_cpus: 8 }).is_empty());
    assert_eq!(evaluate_bcd(&eq, BcdEvalMode::Offline).len(), 1);
    assert!(parse_bcdedit_enum("Access denied.", 8).is_err());

    let wmi = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[{{"type":{BCD_TYPE_NUMPROC},"integer":4}},{{"type":{BCD_TYPE_SAFE_BOOT},"integer":1}}]}}"#
    );
    assert_eq!(
        evaluate_bcd(
            &parse_bcd_wmi_json(&wmi).unwrap(),
            BcdEvalMode::Online { logical_cpus: 12 }
        )
        .len(),
        2
    );

    let wt = WinlogonTarget::Online {
        windows_root: Path::new(r"C:\Windows"),
    };
    assert!(is_valid_winlogon_userinit(
        r"C:\Windows\system32\userinit.exe,",
        wt
    ));
    assert!(!is_valid_winlogon_userinit(
        r"D:\Windows\system32\userinit.exe,",
        wt
    ));
    assert!(is_valid_winlogon_userinit(
        r"D:\Windows\system32\userinit.exe,",
        WinlogonTarget::Offline
    ));
    assert!(!is_valid_winlogon_userinit(
        r"\\evil\share\windows\system32\userinit.exe,",
        wt
    ));
    assert!(is_default_winlogon_shell("explorer.exe", wt));
    assert!(!is_default_winlogon_shell(r"C:\Temp\evil.exe", wt));
    assert!(!is_default_winlogon_shell(
        r"\\evil\share\windows\explorer.exe",
        wt
    ));

    assert!(is_temp_profile_path(r"C:\Users\TEMP") && !is_temp_profile_path(r"C:\Users\Template"));
    let off = r"HKEY_LOCAL_MACHINE\WinMedicOffline_1_SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let dump = |b: &str| {
        format!(
            "{b}\\S-1.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n\r\n\
             {b}\\S-1\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.PC\r\n    State    REG_DWORD    0x{STATE_TEMP_PROFILE:x}\r\n\r\n\
             {b}\\S-2\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Bob\r\n    State    REG_DWORD    0x{STATE_DETACHED_BACKUP:x}\r\n"
        )
    };
    let f_on = find_temp_profile(&registry::parse_reg_query(&dump(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
    )))
    .unwrap();
    let f_off = find_temp_profile_under(&registry::parse_reg_query(&dump(off)), off).unwrap();
    assert_eq!((f_on.bak_entries.len(), f_on.temp_entries.len()), (1, 2));
    assert_eq!(f_on, f_off);
}

#[tokio::test]
async fn reg_and_service_rules_online_offline_and_backups() {
    let dv = |s: &str| RegValue {
        name: "V".into(),
        kind: "REG_DWORD".into(),
        data: s.into(),
    };
    assert!(!RegCondition::DwordEq(1).matches(None));
    assert!(RegCondition::DwordEq(1).matches(Some(&dv("0x1"))));
    assert!(RegCondition::DwordNonZero.matches(Some(&dv("0x2"))));
    assert!(RegCondition::DwordNeIfPresent(1).matches(Some(&dv("0x0"))));
    assert!(RegCondition::DwordMustBe(1).matches(None));

    let off_rule = OFFLINE_POLICY_RULES
        .iter()
        .find(|r| r.id == "offline_policy_disable_regedit")
        .unwrap();
    let on_rule = policy_rule_by_id(POLICY_DISABLE_REGEDIT_ID).unwrap();
    for (dw, exp) in [(0u32, false), (1, true), (2, true)] {
        let store = Arc::new(InMemoryRegistryStore::new());
        store.insert_dword(HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", dw);
        let safe = SafeRegistry::new(store).with_auto_backup(false);
        assert_eq!(
            evaluate_reg_rule(&RuleTarget::Online(&safe), on_rule)
                .await
                .unwrap()
                .is_some(),
            exp
        );
        let mock = MockCommandRunner::new();
        mock.add_response("/v DisableRegistryTools", CmdOutput::ok(format!("HKEY_LOCAL_MACHINE\\Off\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableRegistryTools    REG_DWORD    0x{dw:x}\r\n")));
        assert_eq!(
            evaluate_reg_rule(&RuleTarget::OfflineHive(&mock, r"HKLM\Off", None), off_rule)
                .await
                .unwrap()
                .is_some(),
            exp
        );
    }

    let dir = TempDir::new("rules_fix");
    let mem = Arc::new(InMemoryRegistryStore::new());
    mem.insert_dword(TLS12_CLIENT_KEY, "Enabled", 0);
    let safe_ok = SafeRegistry::new(mem.clone()).with_backup_dir(dir.join("ok"));
    assert_eq!(
        fix_reg_rule(&RuleTarget::Online(&safe_ok), &TLS12_CLIENT_RULE, "tls")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(mem.recorded_exports().len(), 1);

    let abort = Arc::new(InMemoryRegistryStore::new());
    abort.insert_dword(TLS12_CLIENT_KEY, "Enabled", 0);
    abort.fail_exports_matching("TLS 1.2", "denied");
    assert!(
        fix_reg_rule(
            &RuleTarget::Online(&SafeRegistry::new(abort.clone()).with_backup_dir(dir.join("ab"))),
            &TLS12_CLIENT_RULE,
            "tls"
        )
        .await
        .is_err()
    );
    assert!(abort.recorded_writes().is_empty());

    let off_mem = Arc::new(InMemoryRegistryStore::new());
    off_mem.insert_dword(r"HKLM\OffSys\ControlSet002\Services\Dnscache", "Start", 4);
    let off_safe = SafeRegistry::new(off_mem).with_backup_dir(dir.join("off"));
    let ot = RuleTarget::OfflineStore(&off_safe, r"HKLM\OffSys", Some("ControlSet002"));
    let sr = ServiceRule {
        name: "Dnscache",
        display: "DNS",
        restore: StartMode::Auto,
        severity: Severity::Critical,
        impact: "DNS",
    };
    assert_eq!(
        evaluate_service_rule(&ServiceTarget::Registry(&ot), &sr)
            .await
            .unwrap(),
        Some(true)
    );
    fix_service_rule_in_registry(&ot, &sr).await.unwrap();
    assert_eq!(
        evaluate_service_rule(&ServiceTarget::Registry(&ot), &sr)
            .await
            .unwrap(),
        Some(false)
    );
    let missing_sr = ServiceRule {
        name: "NoSuchService",
        ..sr
    };
    assert_eq!(
        evaluate_service_rule(&ServiceTarget::Registry(&ot), &missing_sr)
            .await
            .unwrap(),
        None
    );
    for (out, expected) in [
        (CmdOutput::ok(sc_qc_output("Dnscache", 4)), Ok(Some(true))),
        (CmdOutput::ok(sc_qc_output("Dnscache", 3)), Ok(Some(false))),
        (
            CmdOutput::failed(ERROR_SERVICE_DOES_NOT_EXIST, "not found"),
            Ok(None),
        ),
        (CmdOutput::failed(5, "denied"), Err(())),
    ] {
        let scm = MockCommandRunner::new();
        scm.add_response("qc Dnscache", out);
        let got = evaluate_service_rule(&ServiceTarget::OnlineScm(&scm), &sr).await;
        assert_eq!(got.map_err(|_| ()), expected);
    }
    let pol_mem = Arc::new(InMemoryRegistryStore::new());
    pol_mem.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableTaskMgr", 1);
    pol_mem.insert_dword(registry::WU_POLICY_KEY, "SetDisableUXWUAccess", 1);
    let pol_safe = SafeRegistry::new(pol_mem).with_auto_backup(false);
    let (pol_hits, pol_errs) =
        evaluate_reg_rules(&RuleTarget::Online(&pol_safe), POLICY_REG_RULES).await;
    assert!(pol_errs.is_empty());
    let pol_ids: Vec<&str> = pol_hits.iter().map(|h| h.rule.id).collect();
    assert_eq!(pol_ids, [WU_CHECK_HIDDEN, POLICY_DISABLE_TASKMGR_ID]);
    assert_eq!(
        wu_and_store_policy_hits(
            &registry::parse_reg_query("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    SetDisableUXWUAccess    REG_DWORD    0x1\r\n"),
            &registry::parse_reg_query("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\WindowsStore\r\n    RemoveWindowsStore    REG_DWORD    0x1\r\n"),
            Some("Enterprise"),
        )
        .into_iter()
        .map(|h| h.id)
        .collect::<Vec<_>>(),
        ["tweak_policy_store_off"]
    );
    assert!(store_policies_apply("Enterprise") && !store_policies_apply("Professional"));
}
