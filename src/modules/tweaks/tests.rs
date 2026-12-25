use super::defender::{DEFENDER_RTP_POLICY_KEY, DEFENDER_STATUS_SCRIPT};
use super::devices::{
    CHAIN_ID_PREFIX, CORE_DEVICES, DEFAULT_SPLIT_THRESHOLD_KB, DEVICE_DISABLED, DEVICE_ID_PREFIX,
    DRIVER_OFF_ID_PREFIX, NEEDS_RESTART, NO_KNOWN_FAULT, chain_issue_id, core_device,
    device_issue_id, enable_device_script,
};
use super::policies::{
    DO_NOT_CONNECT, STORE_POLICY_KEY, WU_AU_POLICY_KEY, is_on, is_value_set_in_preg, parse_preg,
};
use super::services::{CORE_SERVICES, SERVICES_KEY, StartMode};
use super::*;
use crate::engine::issue::RepairBenefit;
use crate::modules::service_chain::test_support::{
    QC_HVSERVICE, depends_on, dev_pc_services, listing,
};
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::pnp::{PnpDevice, Remedy, slug};
use crate::utils::registry::{self, InMemoryRegistryStore, RegData, RegView};
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;
use std::path::Path;

const HOSTS: &[u8] = include_bytes!("../../../tests/fixtures/files/hosts_blocking_update.bin");
const WU_POLICY: &[u8] = include_bytes!("../../../tests/fixtures/console/reg_query_wu_policy.bin");
const DSREGCMD_STATUS: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dsregcmd_status.bin");
const DEFENDER_POLICY: &[u8] =
    include_bytes!("../../../tests/fixtures/console/reg_query_defender_policy.bin");
const DEFENDER_STATUS: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_defender_status.bin");
const CONFIG_FLAGS_DISABLED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/reg_query_enum_configflags_disabled.bin");
const ENABLE_REFUSED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_enable_pnpdevice_not_found_de.bin");
const PNPUTIL_REFUSED: &[u8] = include_bytes!(
    "../../../tests/fixtures/console/pnputil_enable_device_disabled_since_boot_de.bin"
);

const HPET: &str = r"ACPI\PNP0103\2&DABA3FF&0";
const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";
const NDIS_BUS: &str = r"ROOT\NDISVIRTUALBUS\0000";
const CAMERA: &str = r"USB\VID_046D&PID_0943&MI_00\9&B24F85A&0&0000";
const DEV_RAM: u64 = 33_913_995_264;
const TUNED_KB: u64 = 33_554_432;

fn tmp(n: &str) -> TempDir {
    TempDir::new(&format!("twk_{n}"))
}
fn bak_n(d: &Path) -> usize {
    RegBackupManager::with_dir(d.join("backups"))
        .list_backups()
        .len()
}
fn has(ex: &[String], s: &str) -> bool {
    ex.iter().any(|c| c.contains(s))
}
fn find<'a>(xs: &'a [Issue], id: &str) -> &'a Issue {
    xs.iter().find(|i| i.id == id).unwrap()
}

pub(super) fn healthy_tweaks_store() -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    s.insert_expand_sz(
        path_env::ENV_KEY,
        "Path",
        r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
    );
    s.insert_default(
        file_assoc_logon::HKLM_EXEFILE_OPEN_KEY,
        RegData::Sz(r#""%1" %*"#.into()),
        RegView::Default,
    );
    s.insert_sz(
        WINLOGON_KEY,
        "Userinit",
        r"C:\Windows\system32\userinit.exe,",
    );
    s
}
fn mod_cfg(m: MockCommandRunner, d: &Path, h: &[u8], cfg: ModuleConfig) -> TweaksModule {
    std::fs::create_dir_all(d).unwrap();
    std::fs::write(d.join("hosts"), h).unwrap();
    TweaksModule::with_paths(
        cfg,
        Arc::new(m),
        d.join("hosts"),
        d.join("Registry.pol"),
        d.join("backups"),
    )
    .with_registry(Arc::new(healthy_tweaks_store()))
}
fn cfg_with(bak: bool, restart: bool) -> ModuleConfig {
    ModuleConfig {
        auto_backup_registry: bak,
        auto_restart_services: restart,
        ..Default::default()
    }
}
fn mod_nb(m: MockCommandRunner, d: &Path, h: &[u8]) -> TweaksModule {
    mod_cfg(m, d, h, cfg_with(false, false))
}
fn mod_bk(m: MockCommandRunner, d: &Path) -> TweaksModule {
    mod_cfg(m, d, b"", cfg_with(true, false))
}
pub(super) fn build_preg(entries: &[(&str, &str, u32, &[u8])]) -> Vec<u8> {
    let mut o = b"PReg\x01\x00\x00\x00".to_vec();
    let w16 = |b: &mut Vec<u8>, u: u16| b.extend_from_slice(&u.to_le_bytes());
    let wz = |b: &mut Vec<u8>, s: &str| {
        s.encode_utf16().for_each(|u| w16(b, u));
        w16(b, 0);
    };
    for (k, v, t, d) in entries {
        w16(&mut o, b'[' as u16);
        wz(&mut o, k);
        w16(&mut o, b';' as u16);
        wz(&mut o, v);
        w16(&mut o, b';' as u16);
        o.extend_from_slice(&t.to_le_bytes());
        w16(&mut o, b';' as u16);
        o.extend_from_slice(&(d.len() as u32).to_le_bytes());
        w16(&mut o, b';' as u16);
        o.extend_from_slice(d);
        w16(&mut o, b']' as u16);
    }
    o
}
fn def_off() -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n{}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\r\n    DisableRealtimeMonitoring    REG_DWORD    0x1\r\n    DisableBehaviorMonitoring    REG_DWORD    0x0\r\n\r\n",
        decode_output(DEFENDER_POLICY).trim_end()
    )
}
fn def_off_st() -> String {
    decode_output(DEFENDER_STATUS).replace("MP|True", "MP|False")
}
fn au_off() -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    s.load_reg_query(&decode_output(WU_POLICY), RegView::Default);
    s.insert_dword(WU_AU_POLICY_KEY, "NoAutoUpdate", 1);
    s
}
fn pnp(problem: u32, id: &str, name: &str, svc: &str) -> PnpDevice {
    PnpDevice {
        problem,
        class: "System".into(),
        instance_id: id.into(),
        name: name.into(),
        service: svc.into(),
        driver: String::new(),
    }
}
fn dev_pc(hv: u32) -> Vec<PnpDevice> {
    vec![
        pnp(22, HPET, "HPET", ""),
        pnp(hv, HVSERVICE, "Hypervisor", "hvservice"),
        pnp(22, NDIS_BUS, "NDIS", "NdisVirtualBus"),
    ]
}
fn hpet_fix(en: CmdOutput, after: u32) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.set_devices(dev_pc(0));
    m.add_response(
        "/v ConfigFlags",
        CmdOutput::ok(decode_output(CONFIG_FLAGS_DISABLED)),
    );
    m.add_response("Enable-PnpDevice", en);
    m.set_devices_after(
        "Enable-PnpDevice",
        vec![
            pnp(after, HPET, "HPET", ""),
            pnp(0, HVSERVICE, "Hypervisor", "hvservice"),
        ],
    );
    m
}
fn cam_host(st: u32, ex: u32) -> MockCommandRunner {
    let m = listing(&[("CameraHost", "Camera Host", st, ex)]);
    m.add_response("qc CameraHost", depends_on("CameraHost", &["usbvideo"]));
    m.add_response(
        "qc usbvideo",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "usbvideo")),
    );
    m
}
fn with_cam(p: u32) -> Vec<PnpDevice> {
    vec![
        pnp(0, HVSERVICE, "Hypervisor", "hvservice"),
        PnpDevice {
            problem: p,
            class: "Camera".into(),
            instance_id: CAMERA.into(),
            name: "Brio".into(),
            service: "usbvideo".into(),
            driver: String::new(),
        },
    ]
}
fn cam_fix(m: MockCommandRunner, after: u32) -> MockCommandRunner {
    m.set_devices(with_cam(22));
    m.add_response(
        "/v ConfigFlags",
        CmdOutput::ok(
            decode_output(CONFIG_FLAGS_DISABLED).replace(r"ACPI\PNP0103\2&daba3ff&0", CAMERA),
        ),
    );
    m.add_response("Enable-PnpDevice", CmdOutput::ok(""));
    m.set_devices_after("Enable-PnpDevice", with_cam(after));
    m
}
async fn scan_chains(m: MockCommandRunner, d: Vec<PnpDevice>) -> Vec<Issue> {
    m.add_healthy_tweaks_checks();
    m.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    m.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    m.set_devices(d);
    mod_nb(m, tmp("ch").path(), b"").scan(None).await.unwrap()
}

#[test]
fn preg_and_hosts_rules() {
    let (one, zero) = (1u32.to_le_bytes(), 0u32.to_le_bytes());
    let pol = build_preg(&[
        (
            r"software\policies\microsoft\windows\windowsupdate\au",
            "noautoupdate",
            4,
            &one,
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "DisableWindowsUpdateAccess",
            4,
            &zero,
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "SetDisableUXWUAccess",
            4,
            &one,
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "**del.SetDisableUXWUAccess",
            1,
            &[],
        ),
    ]);
    assert!(
        parse_preg(&pol).len() == 4
            && is_value_set_in_preg(&pol, WU_AU_POLICY_KEY, "NoAutoUpdate")
            && !is_value_set_in_preg(&pol, WU_POLICY_KEY, "DisableWindowsUpdateAccess")
            && !is_value_set_in_preg(&pol, WU_POLICY_KEY, "SetDisableUXWUAccess")
            && parse_preg(b"bad").is_empty()
    );

    let hb: Vec<_> = hosts_blocks(&decode_output(HOSTS))
        .into_iter()
        .flat_map(|b| b.hosts)
        .collect();
    assert_eq!(hb, ["ocsp.digicert.com", "fe3.delivery.mp.microsoft.com"]);
    for (h, ok) in [
        ("vortex.data.microsoft.com", false),
        ("ocsp", false),
        ("download.windowsupdate.com", true),
        ("crl3.digicert.com", true),
        ("LOGIN.LIVE.COM.", true),
    ] {
        assert_eq!(is_needed_endpoint(h), ok, "{h}");
    }
    let cp1252: &[u8] = b"# F\xFCr\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example\n0.0.0.0 vortex.data.microsoft.com";
    let fixed = unblock_hosts(cp1252);
    assert!(
        hosts_blocks(&String::from_utf8_lossy(&fixed)).is_empty()
            && fixed.windows(4).any(|w| w == b"F\xFCr\r")
    );
}

#[tokio::test]
async fn healthy_and_not_checked() {
    let d = tmp("ok");
    let m = mod_nb(
        MockCommandRunner::healthy_pc(),
        d.path(),
        b"127.0.0.1 localhost\r\n",
    );
    m.not_checked.push("stale");
    assert!(m.scan(None).await.unwrap().is_empty() && m.not_checked().is_empty());

    let r = MockCommandRunner::new();
    r.add_response("query type=", CmdOutput::failed(5, "denied"));
    r.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    let deny = InMemoryRegistryStore::new();
    deny.fail_reads_matching("", "denied");
    let mu = mod_nb(r, d.path(), b"").with_registry(Arc::new(deny));
    assert!(mu.scan(None).await.unwrap().is_empty());
    for n in [
        SERVICE_CHAINS_NOT_CHECKED,
        SERVICE_GROUPING_NOT_CHECKED,
        MEMBERSHIP_NOT_KNOWN,
        DEFENDER_EXCLUSIONS_NOT_CHECKED,
        BCD_NOT_CHECKED,
        PROFILES_NOT_CHECKED,
        SHELL_TOOLS_NOT_CHECKED,
        TLS_NOT_CHECKED,
        installer_lock::INSTALLER_LOCK_NOT_CHECKED,
        path_env::SYSTEM_PATH_NOT_CHECKED,
        file_assoc_logon::FILE_ASSOC_LOGON_NOT_CHECKED,
        bcd_hypervisor::HYPERVISOR_NOT_CHECKED,
        firewall::FIREWALL_NOT_CHECKED,
        secure_boot_ca::SECURE_BOOT_CA_NOT_CHECKED,
        hvci_blockers::HVCI_BLOCKERS_NOT_CHECKED,
    ] {
        assert!(mu.not_checked().iter().any(|x| x == n), "{n}");
    }

    let silent = MockCommandRunner::new();
    silent.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    silent.add_standalone_membership();
    let sreg = healthy_tweaks_store();
    sreg.load_reg_query(&def_off(), RegView::Default);
    let ms = TweaksModule::with_paths(
        cfg_with(false, false),
        Arc::new(silent),
        d.path().join("no_hosts"),
        d.path().join("Registry.pol"),
        d.path().join("backups"),
    )
    .with_registry(Arc::new(sreg));
    assert!(ms.scan(None).await.unwrap().is_empty());
    for n in [
        CORE_SERVICES_NOT_CHECKED,
        DEFENDER_POLICY_NOT_CHECKED,
        HOSTS_NOT_CHECKED,
    ] {
        assert!(ms.not_checked().iter().any(|x| x == n), "{n}");
    }
}

#[tokio::test]
async fn services_policies_and_backups() {
    let d = tmp("svc");
    let m = MockCommandRunner::healthy_pc()
        .with_override("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)))
        .with_override("qc WSearch", CmdOutput::ok(sc_qc_output("WSearch", 4)));
    let issues = mod_nb(m, d.path(), b"").scan(None).await.unwrap();
    let dhcp = find(&issues, "tweak_svc_dhcp");
    assert!(
        dhcp.severity == Severity::Critical
            && dhcp.is_selected
            && dhcp.benefit == Some(RepairBenefit::Internet)
            && !find(&issues, "tweak_svc_wsearch").is_selected
    );

    for (restart, len) in [(true, 4), (false, 2)] {
        let mk = MockCommandRunner::new();
        mk.add_response("config Dhcp", CmdOutput::ok("OK"));
        mk.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
        mk.add_response("net.exe", CmdOutput::ok(""));
        mk.add_response("query Dhcp", CmdOutput::ok(sc_query_output("Dhcp", 4)));
        mod_cfg(mk.clone(), d.path(), b"", cfg_with(false, restart))
            .fix("tweak_svc_dhcp", None)
            .await
            .unwrap();
        assert_eq!(mk.executed().len(), len);
    }
    let bad_qc = MockCommandRunner::new();
    bad_qc.add_response("config Dhcp", CmdOutput::ok("OK"));
    bad_qc.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)));
    assert!(
        mod_nb(bad_qc, d.path(), b"")
            .fix("tweak_svc_dhcp", None)
            .await
            .is_err()
    );

    let (reg_names, exp) = (
        CORE_SERVICES
            .iter()
            .filter(|s| s.start_in_registry)
            .inspect(|s| assert_ne!(s.restore, StartMode::DelayedAuto))
            .map(|s| s.name)
            .collect::<Vec<_>>(),
        [
            "Dnscache",
            "BFE",
            "mpssvc",
            "msiserver",
            "AppXSvc",
            "ClipSVC",
        ],
    );
    assert_eq!(reg_names, exp);
    let ok_reg = InMemoryRegistryStore::new();
    ok_reg.insert_dword(&format!(r"{SERVICES_KEY}\Dnscache"), "Start", 4);
    mod_bk(MockCommandRunner::new(), d.path())
        .with_registry(Arc::new(ok_reg))
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();
    assert_eq!(bak_n(d.path()), 1);

    let sticky_s = InMemoryRegistryStore::new();
    sticky_s.insert_dword(&format!(r"{SERVICES_KEY}\Dnscache"), "Start", 4);
    sticky_s.make_write_sticky(
        &format!(r"{SERVICES_KEY}\Dnscache"),
        Some("Start"),
        RegView::Default,
    );
    assert!(
        mod_nb(MockCommandRunner::new(), d.path(), b"")
            .with_registry(Arc::new(sticky_s))
            .fix("tweak_svc_dnscache", None)
            .await
            .is_err()
    );

    let wu = registry::parse_reg_query(&decode_output(WU_POLICY));
    assert!(policy_hits(&wu, &[], None).is_empty() && drivers_excluded_from_updates(&wu));
    assert!(is_on(&[], "x", "y") == false && DO_NOT_CONNECT.starts_with("DoNot"));
    let store_dump = decode_output(WU_POLICY)
        .replace(r"Windows\WindowsUpdate", "WindowsStore")
        .replace("ExcludeWUDriversInQualityUpdate", "RemoveWindowsStore");
    let st_reg = registry::parse_reg_query(&store_dump);
    assert!(
        policy_hits(&[], &st_reg, Some("Professional")).is_empty()
            && policy_hits(&[], &st_reg, Some("Enterprise"))[0].id == "tweak_policy_store_off"
            && STORE_POLICY_KEY.ends_with("WindowsStore")
    );

    let ds_no = decode_output(DSREGCMD_STATUS);
    for (dom, ds, exp_wsus, exp_unk) in [
        (Some("False"), Some(ds_no.clone()), true, false),
        (Some("True"), Some(ds_no.clone()), false, false),
        (
            Some("False"),
            Some(ds_no.replace("AzureAdJoined : NO", "AzureAdJoined : YES")),
            false,
            false,
        ),
        (None, Some(ds_no), false, true),
        (Some("False"), None, false, true),
    ] {
        let m = MockCommandRunner::new();
        if let Some(a) = dom {
            m.add_response("PartOfDomain", CmdOutput::ok(format!("{a}\r\n")));
        }
        if let Some(x) = ds {
            m.add_response("dsregcmd.exe", CmdOutput::ok(x));
        }
        let s = InMemoryRegistryStore::new();
        s.insert_sz(WU_POLICY_KEY, "WUServer", "http://wsus.corp:8530");
        s.insert_dword(WU_AU_POLICY_KEY, "UseWUServer", 1);
        m.add_healthy_tweaks_extra_checks();
        m.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
        let mm = mod_nb(m, tmp("mem").path(), b"").with_registry(Arc::new(s));
        assert_eq!(
            mm.scan(None)
                .await
                .unwrap()
                .iter()
                .any(|i| i.id == "tweak_policy_wsus"),
            exp_wsus
        );
        assert_eq!(
            mm.not_checked().iter().any(|n| n == MEMBERSHIP_NOT_KNOWN),
            exp_unk
        );
    }

    let one = 1u32.to_le_bytes();
    for (id, k, v, user_pol, blocked) in [
        (
            "tweak_policy_no_auto_update",
            WU_AU_POLICY_KEY,
            "NoAutoUpdate",
            false,
            true,
        ),
        (
            POLICY_DISABLE_REGEDIT_ID,
            HKCU_SYSTEM_POLICY_KEY,
            "DisableRegistryTools",
            true,
            true,
        ),
        (
            POLICY_DISABLE_TASKMGR_ID,
            HKCU_SYSTEM_POLICY_KEY,
            "DisableTaskMgr",
            false,
            false,
        ),
    ] {
        let dd = tmp("gpo");
        let s = InMemoryRegistryStore::new();
        s.insert_dword(k, v, 1);
        let pol = build_preg(&[(k.split_once('\\').unwrap().1, v, 4, &one)]);
        let mut mw =
            mod_nb(MockCommandRunner::new(), dd.path(), b"").with_registry(Arc::new(s.clone()));
        if user_pol {
            let p = dd.path().join("User.pol");
            std::fs::write(&p, pol).unwrap();
            mw = mw.with_user_policy_path(p);
        } else {
            std::fs::write(dd.path().join("Registry.pol"), pol).unwrap();
        }
        assert!(
            mw.fix(id, None).await.is_err() == blocked
                && !s.recorded_deletes().is_empty() == !blocked
        );
    }
    let pd = tmp("pb");
    let okp = au_off();
    mod_bk(MockCommandRunner::new(), pd.path())
        .with_registry(Arc::new(okp.clone()))
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap();
    assert!(!okp.recorded_exports().is_empty() && bak_n(pd.path()) == 1);
    let fp = au_off();
    fp.fail_exports_matching("WindowsUpdate", "FEHLER");
    assert!(
        mod_bk(MockCommandRunner::new(), &pd.path().join("f"))
            .with_registry(Arc::new(fp.clone()))
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
            && fp.recorded_deletes().is_empty()
    );
    let sp = au_off();
    sp.make_delete_sticky(WU_AU_POLICY_KEY, Some("NoAutoUpdate"), RegView::Default);
    assert!(
        mod_nb(MockCommandRunner::new(), &pd.path().join("s"), b"")
            .with_registry(Arc::new(sp))
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn hosts_defender_devices_and_chains() {
    let d = tmp("hb");
    mod_nb(MockCommandRunner::with_default_success(), d.path(), HOSTS)
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap();
    let after = std::fs::read(d.path().join("hosts")).unwrap();
    assert!(
        after.starts_with(&[0xEF, 0xBB, 0xBF])
            && hosts_blocks(&String::from_utf8_lossy(&after)).is_empty()
    );
    let nw = tmp("nw");
    std::fs::create_dir(nw.path().join("hosts.winmedic-tmp")).unwrap();
    assert!(
        mod_nb(MockCommandRunner::with_default_success(), nw.path(), HOSTS)
            .fix("tweak_hosts_blocks_windows", None)
            .await
            .is_err()
    );
    let ro_d = tmp("ro");
    let ro = ro_d.path().join("hosts");
    let mr = mod_nb(
        MockCommandRunner::with_default_success(),
        ro_d.path(),
        HOSTS,
    );
    let mut p = std::fs::metadata(&ro).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&ro, p).unwrap();
    mr.fix("tweak_hosts_blocks_windows", None).await.unwrap();
    assert!(hosts_blocks(&String::from_utf8_lossy(&std::fs::read(&ro).unwrap())).is_empty());

    let hit = defender_policy_hit(&registry::parse_reg_query(&def_off())).unwrap();
    assert_eq!(
        (hit.id, hit.values.as_slice()),
        (
            DEFENDER_OFF,
            [
                (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
                (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring")
            ]
            .as_slice()
        )
    );
    for (st, exp) in [
        (def_off_st(), Some(Severity::Critical)),
        ("MP|FAILED|x\r\nAV|FAILED|y\r\n".into(), None),
        (
            "MP|False\r\nAV|FAILED|y\r\n".into(),
            Some(Severity::Warning),
        ),
        (decode_output(DEFENDER_STATUS), None),
    ] {
        let m = MockCommandRunner::healthy_pc()
            .with_override("Get-MpComputerStatus", CmdOutput::ok(st));
        let r = InMemoryRegistryStore::new();
        r.load_reg_query(&def_off(), RegView::Default);
        let got = mod_nb(m, tmp("df").path(), b"")
            .with_registry(Arc::new(r))
            .scan(None)
            .await
            .unwrap();
        assert_eq!(
            got.iter()
                .find(|i| i.id == DEFENDER_OFF)
                .map(|i| i.severity),
            exp
        );
    }
    for (aft, ok) in [
        (decode_output(DEFENDER_STATUS), true),
        (def_off_st(), false),
    ] {
        let m = MockCommandRunner::new();
        let r = InMemoryRegistryStore::new();
        r.load_reg_query(&def_off(), RegView::Default);
        m.add_response("Get-MpComputerStatus", CmdOutput::ok(def_off_st()));
        m.add_response_after(
            "gpupdate.exe /target:computer /force",
            "Get-MpComputerStatus",
            CmdOutput::ok(aft),
        );
        m.add_response("gpupdate.exe", CmdOutput::ok(""));
        assert!(
            mod_nb(m.clone(), tmp("dx").path(), b"")
                .with_registry(Arc::new(r.clone()))
                .with_defender_wait(Duration::ZERO)
                .fix(DEFENDER_OFF, None)
                .await
                .is_ok()
                == ok
                && !r.recorded_deletes().is_empty()
        );
    }
    assert_eq!(
        (
            crate::utils::cmd::powershell_parse_errors(DEFENDER_STATUS_SCRIPT).await,
            crate::utils::cmd::powershell_parse_errors(&enable_device_script(HPET)).await,
        ),
        (0, 0)
    );

    let cfg = cfg_with(false, false);
    for e in CORE_DEVICES {
        assert_eq!(e.known_fault, e.breaks != NO_KNOWN_FAULT);
        assert_eq!(
            devices::device_issue(
                &pnp(22, &format!("{}\\0000", e.hardware_id), "x", ""),
                &[],
                &cfg
            )
            .unwrap()
            .is_selected,
            e.known_fault
        );
    }
    assert!(
        core_device(r"ROOT\hvservice\0000").is_some()
            && core_device(r"ROOT\HVSERVICEX\0000").is_none()
    );
    let dm = MockCommandRunner::healthy_pc();
    dm.set_devices(dev_pc(22));
    let di = mod_nb(dm, d.path(), b"").scan(None).await.unwrap();
    assert!(
        di.iter()
            .filter(|i| i.id.starts_with(DEVICE_ID_PREFIX))
            .count()
            == 3
            && find(&di, &device_issue_id(HVSERVICE)).is_selected
            && !find(&di, &device_issue_id(HPET)).is_selected
    );
    assert_eq!(crate::utils::pnp::remedy(DEVICE_DISABLED), Remedy::None);
    let ok = hpet_fix(CmdOutput::ok(""), 0);
    let hr = healthy_tweaks_store();
    hr.insert_dword(&format!(r"{ENUM_KEY}\{HPET}"), "ConfigFlags", 1);
    let hd = tmp("hd");
    mod_bk(ok.clone(), hd.path())
        .with_registry(Arc::new(hr))
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(
        has(&ok.executed(), "Enable-PnpDevice")
            && !has(&ok.executed(), "pnputil")
            && bak_n(hd.path()) == 1
            && decode_output(PNPUTIL_REFUSED).contains(r"ROOT\NdisVirtualBus\0000")
    );
    for mk in [
        hpet_fix(
            CmdOutput::with_output(1, "", decode_output(ENABLE_REFUSED)),
            22,
        ),
        hpet_fix(CmdOutput::ok(""), NEEDS_RESTART),
    ] {
        assert!(
            mod_nb(mk, hd.path(), b"")
                .fix(&device_issue_id(HPET), None)
                .await
                .is_err()
        );
    }

    assert!(
        keeps_services_grouped(TUNED_KB, DEV_RAM)
            && !keeps_services_grouped(DEFAULT_SPLIT_THRESHOLD_KB, DEV_RAM)
            && !keeps_services_grouped(TUNED_KB, 3 * 1024 * 1024 * 1024)
    );
    let ts = InMemoryRegistryStore::new();
    ts.insert_dword(CONTROL_KEY, SPLIT_THRESHOLD, TUNED_KB as u32);
    let sd = tmp("sp");
    mod_bk(MockCommandRunner::new(), sd.path())
        .with_registry(Arc::new(ts))
        .with_ram(Arc::new(|| DEV_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap();
    assert_eq!(bak_n(sd.path()), 1);

    let ci = scan_chains(dev_pc_services(31), dev_pc(22)).await;
    assert!(
        ci.iter()
            .filter(|i| i.id.ends_with(&slug(HVSERVICE)))
            .count()
            == 1
            && !ci.iter().any(|i| i.id.starts_with(CHAIN_ID_PREFIX))
    );
    let dri = scan_chains(
        crate::modules::service_chain::test_support::waits_for_a_switched_off_driver(),
        vec![],
    )
    .await;
    assert!(
        find(&dri, "tweak_driver_off_cdfs").advice_only
            && dri
                .iter()
                .filter(|i| i.id.starts_with(DRIVER_OFF_ID_PREFIX))
                .count()
                == 1
    );
    let c22 = scan_chains(cam_host(1, 1068), with_cam(22)).await;
    assert!(
        !find(&c22, &chain_issue_id(CAMERA)).is_selected
            && find(&c22, &chain_issue_id(CAMERA)).risk_score == RiskScore::Medium
    );
    let co = cam_fix(cam_host(1, 1068), 0);
    let cr = InMemoryRegistryStore::new();
    cr.insert_dword(&format!(r"{ENUM_KEY}\{CAMERA}"), "ConfigFlags", 1);
    let cd = tmp("cd");
    mod_bk(co.clone(), cd.path())
        .with_registry(Arc::new(cr))
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap();
    assert!(bak_n(cd.path()) == 1 && has(&co.executed(), "Enable-PnpDevice"));
    let idle = cam_fix(cam_host(4, 0), 0);
    mod_nb(idle.clone(), cd.path(), b"")
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap();
    assert!(!has(&idle.executed(), "Enable-PnpDevice"));
}
