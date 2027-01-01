use super::defender::DEFENDER_RTP_POLICY_KEY;
use super::devices::{
    DEFAULT_SPLIT_THRESHOLD_KB, DEVICE_DISABLED, DEVICE_ID_PREFIX, NEEDS_RESTART, core_device,
    device_issue_id,
};
use super::policies::{STORE_POLICY_KEY, WU_AU_POLICY_KEY, is_value_set_in_preg, parse_preg};
use super::services::{CORE_SERVICES, SERVICES_KEY, StartMode};
use super::*;
use crate::modules::service_chain::test_support::dev_pc_services;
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

const HPET: &str = r"ACPI\PNP0103\2&DABA3FF&0";
const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";
const NDIS_BUS: &str = r"ROOT\NDISVIRTUALBUS\0000";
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
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n{}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\r\n    DisableRealtimeMonitoring    REG_DWORD    0x1\r\n",
        decode_output(DEFENDER_POLICY).trim_end()
    )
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

#[test]
fn preg_and_hosts_rules() {
    let one = 1u32.to_le_bytes();
    let pol = build_preg(&[(
        r"software\policies\microsoft\windows\windowsupdate\au",
        "noautoupdate",
        4,
        &one,
    )]);
    assert!(
        parse_preg(&pol).len() == 1 && is_value_set_in_preg(&pol, WU_AU_POLICY_KEY, "NoAutoUpdate")
    );
    let hb: Vec<_> = hosts_blocks(&decode_output(HOSTS))
        .into_iter()
        .flat_map(|b| b.hosts)
        .collect();
    assert_eq!(hb, ["ocsp.digicert.com", "fe3.delivery.mp.microsoft.com"]);
    assert!(
        !is_needed_endpoint("vortex.data.microsoft.com")
            && is_needed_endpoint("download.windowsupdate.com")
    );
    let fixed = unblock_hosts(b"# F\xFCr\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example");
    assert!(
        hosts_blocks(&String::from_utf8_lossy(&fixed)).is_empty()
            && fixed.windows(4).any(|w| w == b"F\xFCr\r")
    );
}

#[tokio::test]
async fn healthy_services_policies_and_backups() {
    let d = tmp("ok");
    let m = mod_nb(
        MockCommandRunner::healthy_pc(),
        d.path(),
        b"127.0.0.1 localhost\r\n",
    );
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
        MEMBERSHIP_NOT_KNOWN,
        BCD_NOT_CHECKED,
        PROFILES_NOT_CHECKED,
        TLS_NOT_CHECKED,
    ] {
        assert!(mu.not_checked().iter().any(|x| x == n), "{n}");
    }

    let ms = MockCommandRunner::healthy_pc()
        .with_override("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)))
        .with_override("qc WSearch", CmdOutput::ok(sc_qc_output("WSearch", 4)))
        .with_override(
            "qc WlanSvc",
            CmdOutput::failed(
                crate::utils::service::ERROR_SERVICE_DOES_NOT_EXIST,
                "not found",
            ),
        );
    let m_svc = mod_nb(ms, d.path(), b"");
    let iss = m_svc.scan(None).await.unwrap();
    assert!(
        find(&iss, "tweak_svc_dhcp").is_selected
            && !find(&iss, "tweak_svc_wsearch").is_selected
            && m_svc.not_checked().is_empty()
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
    assert!(
        CORE_SERVICES
            .iter()
            .filter(|s| s.start_in_registry)
            .all(|s| s.restore != StartMode::DelayedAuto)
    );
    let ok_reg = InMemoryRegistryStore::new();
    ok_reg.insert_dword(&format!(r"{SERVICES_KEY}\Dnscache"), "Start", 4);
    mod_bk(MockCommandRunner::new(), d.path())
        .with_registry(Arc::new(ok_reg))
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();
    assert_eq!(bak_n(d.path()), 1);

    let wu = registry::parse_reg_query(&decode_output(WU_POLICY));
    assert!(
        policy_hits(&wu, &[], None).is_empty()
            && drivers_excluded_from_updates(&wu)
            && STORE_POLICY_KEY.ends_with("WindowsStore")
    );

    let ds_no = decode_output(DSREGCMD_STATUS);
    for (dom, ds, exp_wsus) in [
        ("False", ds_no.clone(), true),
        ("True", ds_no.clone(), false),
        (
            "False",
            ds_no.replace("AzureAdJoined : NO", "AzureAdJoined : YES"),
            false,
        ),
    ] {
        let mm_r = MockCommandRunner::new();
        mm_r.add_response("PartOfDomain", CmdOutput::ok(format!("{dom}\r\n")));
        mm_r.add_response("dsregcmd.exe", CmdOutput::ok(ds));
        mm_r.add_healthy_tweaks_extra_checks();
        mm_r.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
        let s = InMemoryRegistryStore::new();
        s.insert_sz(WU_POLICY_KEY, "WUServer", "http://wsus.corp:8530");
        s.insert_dword(WU_AU_POLICY_KEY, "UseWUServer", 1);
        let mm = mod_nb(mm_r, tmp("mem").path(), b"").with_registry(Arc::new(s));
        assert_eq!(
            mm.scan(None)
                .await
                .unwrap()
                .iter()
                .any(|i| i.id == "tweak_policy_wsus"),
            exp_wsus
        );
    }

    // GPO blocks deletion; export failure aborts before mutation; sticky value errors.
    let one = 1u32.to_le_bytes();
    let dd = tmp("gpo");
    let gs = InMemoryRegistryStore::new();
    gs.insert_dword(WU_AU_POLICY_KEY, "NoAutoUpdate", 1);
    std::fs::write(
        dd.path().join("Registry.pol"),
        build_preg(&[(
            WU_AU_POLICY_KEY.split_once('\\').unwrap().1,
            "NoAutoUpdate",
            4,
            &one,
        )]),
    )
    .unwrap();
    assert!(
        mod_nb(MockCommandRunner::new(), dd.path(), b"")
            .with_registry(Arc::new(gs.clone()))
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
            && gs.recorded_deletes().is_empty()
    );

    let fp = au_off();
    fp.fail_exports_matching("WindowsUpdate", "FEHLER");
    assert!(
        mod_bk(MockCommandRunner::new(), &dd.path().join("f"))
            .with_registry(Arc::new(fp.clone()))
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
            && fp.recorded_deletes().is_empty()
    );
    let sp = au_off();
    sp.make_delete_sticky(WU_AU_POLICY_KEY, Some("NoAutoUpdate"), RegView::Default);
    assert!(
        mod_nb(MockCommandRunner::new(), &dd.path().join("s"), b"")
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

    let hit = defender_policy_hit(&registry::parse_reg_query(&def_off())).unwrap();
    assert_eq!(
        hit.values,
        [
            (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
            (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring")
        ]
    );
    let def_off_st = decode_output(DEFENDER_STATUS).replace("MP|True", "MP|False");
    for (aft, ok) in [
        (decode_output(DEFENDER_STATUS), true),
        (def_off_st.clone(), false),
    ] {
        let m = MockCommandRunner::new();
        let r = InMemoryRegistryStore::new();
        r.load_reg_query(&def_off(), RegView::Default);
        m.add_response("Get-MpComputerStatus", CmdOutput::ok(def_off_st.clone()));
        m.add_response_after(
            "gpupdate.exe /target:computer /force",
            "Get-MpComputerStatus",
            CmdOutput::ok(aft),
        );
        m.add_response("gpupdate.exe", CmdOutput::ok(""));
        assert_eq!(
            mod_nb(m, tmp("dx").path(), b"")
                .with_registry(Arc::new(r))
                .with_defender_wait(Duration::ZERO)
                .fix(DEFENDER_OFF, None)
                .await
                .is_ok(),
            ok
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
    assert!(has(&ok.executed(), "Enable-PnpDevice") && bak_n(hd.path()) == 1);
    assert!(
        mod_nb(hpet_fix(CmdOutput::ok(""), NEEDS_RESTART), hd.path(), b"")
            .fix(&device_issue_id(HPET), None)
            .await
            .is_err()
    );

    assert!(
        keeps_services_grouped(TUNED_KB, DEV_RAM)
            && !keeps_services_grouped(DEFAULT_SPLIT_THRESHOLD_KB, DEV_RAM)
    );

    let c_scan = |m: MockCommandRunner, devs: Vec<PnpDevice>| async move {
        m.add_healthy_tweaks_checks();
        m.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        m.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
        m.set_devices(devs);
        mod_nb(m, tmp("ch").path(), b"").scan(None).await.unwrap()
    };
    let ci = c_scan(dev_pc_services(31), dev_pc(22)).await;
    assert_eq!(
        ci.iter()
            .filter(|i| i.id.ends_with(&slug(HVSERVICE)))
            .count(),
        1
    );
    let dri = c_scan(
        crate::modules::service_chain::test_support::waits_for_a_switched_off_driver(),
        vec![],
    )
    .await;
    assert!(find(&dri, "tweak_driver_off_cdfs").advice_only);
}
