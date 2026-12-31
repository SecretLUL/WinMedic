use super::tests::build_preg;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::service::test_support::sc_qc_output;
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn tmp(n: &str) -> TempDir {
    TempDir::new(&format!("twks_{n}"))
}
fn healthy() -> MockCommandRunner {
    MockCommandRunner::healthy_pc()
        .with_override(
            "dsregcmd.exe",
            CmdOutput::ok("AzureAdJoined : NO\r\nEnterpriseJoined : NO\r\n"),
        )
        .with_override(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"logical_cpus":12,"elements":[]}"#),
        )
}
fn build(m: MockCommandRunner, d: &Path, bak: bool) -> TweaksModule {
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("hosts"), b"127.0.0.1 localhost\r\n").unwrap();
    TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: bak,
            ..ModuleConfig::default()
        },
        Arc::new(m),
        d.join("hosts"),
        d.join("Registry.pol"),
        d.join("backups"),
    )
    .with_registry(Arc::new(super::tests::healthy_tweaks_store()))
    .with_drive_type(Arc::new(|_| DRIVE_FIXED))
    .with_cpu_count(Arc::new(|| 12))
    .with_windows_root(PathBuf::from(r"C:\Windows"))
}
fn smbios(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut t = Vec::new();
    for (i, &(k, b)) in entries.iter().enumerate() {
        t.extend_from_slice(&[k, (4 + b.len()) as u8]);
        t.extend_from_slice(&(i as u16).to_le_bytes());
        t.extend_from_slice(b);
        t.extend_from_slice(&[0, 0]);
    }
    let mut r = vec![0u8, 3, 2, 0];
    r.extend_from_slice(&(t.len() as u32).to_le_bytes());
    r.extend_from_slice(&t);
    r
}
fn t4(pt: u8, st: u8, cc: u8, tc: u8, tc2: Option<u16>) -> Vec<u8> {
    let mut f = [0u8; 0x30];
    f[0x05] = pt;
    f[0x18] = st;
    f[0x23] = cc;
    f[0x25] = tc;
    if let Some(v) = tc2 {
        f[0x2E..0x30].copy_from_slice(&v.to_le_bytes());
    }
    f[4..].to_vec()
}

#[test]
fn smbios_and_defender_exclusions() {
    let raw = smbios(&[
        (4, &t4(3, 0x41, 6, 12, None)),
        (4, &t4(3, 0, 6, 12, None)),
        (4, &t4(4, 0x41, 1, 1, None)),
    ]);
    assert_eq!(
        (
            parse_smbios_type4_threads(&raw),
            parse_smbios_type4_threads(&smbios(&[(4, &t4(3, 0x41, 0xFF, 0xFF, Some(256)))])),
            parse_smbios_type4_threads(&[]),
        ),
        (Some(12), Some(256), None)
    );
    #[cfg(windows)]
    assert!(
        real_cpu_count()() >= std::thread::available_parallelism().map_or(1, |n| n.get() as u64)
    );

    assert!(
        parse_defender_exclusions_json(
            r#"{"ok":true,"paths":["N/A: Must be an administrator"],"extensions":[]}"#
        )
        .is_err()
    );
    for (id, ok) in [
        (r"C:\", true),
        ("*", true),
        (r"C:\Windows", true),
        (r"C:\ProgramData", true),
        (r"C:\Users\Alice\Projects", false),
        (r"D:\Games", false),
    ] {
        assert_eq!(is_broad_exclusion_path(id), ok, "{id}");
    }
    for (e, ok) in [
        (".exe", true),
        ("*.dll", true),
        (".ps1", true),
        (".obj", false),
        (".rs", false),
    ] {
        assert_eq!(is_broad_exclusion_extension(e), ok, "{e}");
    }
}

#[tokio::test]
async fn scripts_bcd_scan_and_pcr11_fix() {
    for s in [
        BCD_WMI_SCRIPT,
        DEFENDER_EXCLUSIONS_SCRIPT,
        WIRELESS_HARDWARE_SCRIPT,
    ] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(s).await, 0);
    }
    let d = tmp("bcd");
    let m = healthy()
        .with_override(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"logical_cpus":12,"error":"d"}"#),
        )
        .with_override(
            "bcdedit.exe /enum {current}",
            CmdOutput::ok("identifier {current}\r\nnumproc 4\r\n"),
        );
    let np = build(m.clone(), d.path(), false)
        .with_cpu_count(Arc::new(|| 4))
        .scan(None)
        .await
        .unwrap();
    assert_eq!(
        m.executed()
            .iter()
            .filter(|c| c.contains("BcdStore"))
            .count(),
        1
    );
    assert!(
        np.iter()
            .find(|i| i.id == BCD_NUMPROC_ID)
            .is_some_and(|i| i.requires_reboot
                && !i.is_selected
                && i.risk_score == RiskScore::High)
    );

    let ts = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
    );
    for (case, exp_ok, del_ok, rb_after, exp_en) in [
        ("exp_fail", false, true, None, false),
        ("del_fail_rb", true, false, None, true),
        (
            "verify_err",
            true,
            true,
            Some(r#"{"ok":false,"error":"WMI"}"#),
            false,
        ),
        (
            "ok",
            true,
            true,
            Some(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
            false,
        ),
    ] {
        let mk = MockCommandRunner::new();
        let o = |ok| {
            if ok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "d")
            }
        };
        mk.add_response("BcdStore", CmdOutput::ok(&ts));
        mk.add_response("bcdedit.exe /export ", o(exp_ok));
        mk.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mk.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok(""),
        );
        mk.add_response("bcdedit.exe /deletevalue {current} testsigning", o(del_ok));
        mk.add_response("manage-bde.exe -protectors -enable D:", CmdOutput::ok(""));
        if let Some(a) = rb_after {
            mk.add_response_after(
                "/deletevalue {current} testsigning",
                "BcdStore",
                CmdOutput::ok(a),
            );
        }
        let res = build(mk.clone(), &d.path().join(case), true)
            .with_windows_root(PathBuf::from(r"D:\Windows"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await;
        assert!(
            res.is_ok() == (case == "ok")
                && mk
                    .executed()
                    .iter()
                    .any(|c| c.contains("manage-bde.exe -protectors -enable D:"))
                    == exp_en,
            "{case}"
        );
    }
}

#[tokio::test]
async fn shell_profiles_policies_tls_wireless_and_regedit_bypass() {
    let d = tmp("sec");
    let ex = d.write_file("procexp.exe", b"MZ");
    let ms = d.join("deleted.exe");
    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.PC", RegView::Default);
    reg.insert_sz(
        &ifeo_key("taskmgr.exe"),
        "Debugger",
        format!("\"{}\"", ex.display()),
    );
    reg.insert_sz(
        &ifeo_key("cmd.exe"),
        "Debugger",
        format!("\"{}\"", ms.display()),
    );
    reg.insert_sz(WINLOGON_KEY, "Shell", r"explorer.exe, C:\evil.exe");
    let m = build(healthy(), d.path(), true).with_registry(Arc::new(reg));
    let issues = m.scan(None).await.unwrap();
    assert!(
        issues
            .iter()
            .any(|i| i.id == TEMP_PROFILE_ID && i.advice_only)
            && m.fix(TEMP_PROFILE_ID, None).await.is_err()
    );
    assert!(
        issues.iter().all(|i| i.id != ifeo_issue_id("taskmgr.exe"))
            && issues.iter().any(|i| i.id == ifeo_issue_id("cmd.exe"))
    );
    assert!(
        issues
            .iter()
            .any(|i| i.id == WINLOGON_SHELL_ID && i.requires_reboot)
    );

    let pol = super::tests::healthy_tweaks_store();
    pol.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableTaskMgr", 1);
    pol.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2);
    pol.insert_dword(HKLM_WINDOWS_SYSTEM_POLICY_KEY, "DisableCMD", 1);
    pol.insert_dword(APP_PRIVACY_POLICY_KEY, "LetAppsAccessMicrophone", 2);
    pol.insert_dword(AUTH_ROOT_POLICY_KEY, "DisableRootAutoUpdate", 1);
    pol.insert_dword(TLS12_CLIENT_KEY, "Enabled", 0);
    let pids: Vec<_> = build(healthy(), d.path(), false)
        .with_registry(Arc::new(pol))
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
        TLS12_DISABLED_ID,
    ] {
        assert!(pids.iter().any(|x| x == id), "{id}");
    }

    for (hw, exp_n, exp_nc) in [
        (
            CmdOutput::ok(
                r#"{"wlan_ok":true,"has_wlan":false,"bt_ok":true,"has_bluetooth":false}"#,
            ),
            0,
            false,
        ),
        (
            CmdOutput::ok(r#"{"wlan_ok":true,"has_wlan":true,"bt_ok":true,"has_bluetooth":true}"#),
            2,
            false,
        ),
        (CmdOutput::failed(1, "CIM"), 0, true),
    ] {
        let mw = build(
            healthy()
                .with_override("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 4)))
                .with_override("qc bthserv", CmdOutput::ok(sc_qc_output("bthserv", 4)))
                .with_override("MSFT_NetAdapter", hw),
            d.path(),
            false,
        );
        assert!(
            mw.scan(None).await.unwrap().len() == exp_n
                && mw
                    .not_checked()
                    .iter()
                    .any(|n| n == CONDITIONAL_SERVICES_NOT_CHECKED)
                    == exp_nc
        );
    }

    let mk = MockCommandRunner::new();
    mk.add_response("reg.exe", CmdOutput::with_output(1, "", "disabled"));
    let s = InMemoryRegistryStore::new();
    s.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1);
    s.insert_dword(HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2);
    build(mk.clone(), &d.path().join("re"), true)
        .with_user_policy_path(d.path().join("U.pol"))
        .with_registry(Arc::new(s.clone()))
        .fix(POLICY_DISABLE_REGEDIT_ID, None)
        .await
        .unwrap();
    assert!(
        mk.executed().is_empty()
            && s.recorded_deletes().len() == 2
            && RegBackupManager::with_dir(d.path().join("re/backups"))
                .list_backups()
                .len()
                == 2
    );
    let upol = d.path().join("Ugpo.pol");
    std::fs::write(
        &upol,
        build_preg(&[(
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            4,
            &1u32.to_le_bytes(),
        )]),
    )
    .unwrap();
    let gpo = InMemoryRegistryStore::new();
    gpo.insert_dword(HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1);
    assert!(
        build(MockCommandRunner::new(), d.path(), true)
            .with_user_policy_path(upol)
            .with_registry(Arc::new(gpo.clone()))
            .fix(POLICY_DISABLE_REGEDIT_ID, None)
            .await
            .is_err()
            && gpo.recorded_deletes().is_empty()
    );
}
