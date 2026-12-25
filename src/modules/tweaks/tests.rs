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
use crate::modules::service_chain::test_support::{
    QC_HVSERVICE, depends_on, dev_pc_services, listing,
};
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::pnp::slug;
use crate::utils::registry;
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

fn sandbox(name: &str) -> TempDir {
    TempDir::new(&format!("tweaks_{name}"))
}

fn module_with_config(
    mock: MockCommandRunner,
    dir: &Path,
    hosts: &[u8],
    config: ModuleConfig,
) -> TweaksModule {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("hosts"), hosts).unwrap();
    TweaksModule::with_paths(
        config,
        Arc::new(mock),
        dir.join("hosts"),
        dir.join("Registry.pol"),
        dir.join("backups"),
    )
}

fn module(mock: MockCommandRunner, dir: &Path, hosts: &[u8]) -> TweaksModule {
    module_with_config(
        mock,
        dir,
        hosts,
        ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        },
    )
}

fn backing_up(mock: MockCommandRunner, dir: &Path) -> TweaksModule {
    module_with_config(
        mock,
        dir,
        b"",
        ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        },
    )
}

fn services_listed(mock: &MockCommandRunner) {
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
}

pub(super) fn reg_output(lines: &str) -> CmdOutput {
    CmdOutput::ok(format!("\r\n{lines}\r\n\r\n"))
}

pub(super) fn build_preg(entries: &[(&str, &str, u32, &[u8])]) -> Vec<u8> {
    let mut out = b"PReg\x01\x00\x00\x00".to_vec();
    let push_u16 = |buf: &mut Vec<u8>, u: u16| buf.extend_from_slice(&u.to_le_bytes());
    let push_utf16_z = |buf: &mut Vec<u8>, s: &str| {
        for unit in s.encode_utf16() {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    };
    for (key, value, reg_type, data) in entries {
        push_u16(&mut out, b'[' as u16);
        push_utf16_z(&mut out, key);
        push_u16(&mut out, b';' as u16);
        push_utf16_z(&mut out, value);
        push_u16(&mut out, b';' as u16);
        out.extend_from_slice(&reg_type.to_le_bytes());
        push_u16(&mut out, b';' as u16);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        push_u16(&mut out, b';' as u16);
        out.extend_from_slice(data);
        push_u16(&mut out, b']' as u16);
    }
    out
}

fn read_utf16le_reg(path: impl AsRef<Path>) -> String {
    let bytes = std::fs::read(path).unwrap();
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u16::from_le_bytes(p))
        .collect();
    String::from_utf16(&units).unwrap()
}

fn backup_count(dir: &Path) -> usize {
    RegBackupManager::with_dir(dir.join("backups"))
        .list_backups()
        .len()
}

fn has_cmd(executed: &[String], needle: &str) -> bool {
    executed.iter().any(|c| c.contains(needle))
}

fn cmd_pos(executed: &[String], needle: &str) -> Option<usize> {
    executed.iter().position(|c| c.contains(needle))
}

fn issue_ids(issues: &[Issue]) -> Vec<&str> {
    issues.iter().map(|i| i.id.as_str()).collect()
}

fn find_issue<'a>(issues: &'a [Issue], id: &str) -> &'a Issue {
    issues
        .iter()
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("missing '{id}' in {issues:?}"))
}

fn backup_fail_mock(pattern: &str, initial: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(pattern, initial);
    mock.add_response_after(pattern, pattern, CmdOutput::failed(1, "FEHLER"));
    mock
}

// Registry.pol (PReg) & hosts parsers

#[test]
fn preg_parser_and_hosts_rules() {
    let (one, zero) = (1u32.to_le_bytes(), 0u32.to_le_bytes());
    let wsus: Vec<u8> = "http://wsus.corp:8530\0"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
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
        (r"Software\OtherVendor\Policy", "UseWUServer", 4, &one),
        (
            r"Software\Policies\Microsoft\Windows\WindowsUpdate",
            "WUServer",
            1,
            &wsus,
        ),
    ]);
    assert_eq!(parse_preg(&pol).len(), 6);
    for (key, value, expected) in [
        (WU_AU_POLICY_KEY, "NoAutoUpdate", true),
        (WU_POLICY_KEY, "DisableWindowsUpdateAccess", false),
        (WU_POLICY_KEY, "SetDisableUXWUAccess", false),
        (WU_AU_POLICY_KEY, "UseWUServer", false),
        (WU_POLICY_KEY, "WUServer", true),
    ] {
        assert_eq!(is_value_set_in_preg(&pol, key, value), expected, "{value}");
    }
    assert!(parse_preg(b"not a preg").is_empty());
    assert!(!is_value_set_in_preg(
        b"PReg\x01\x00\x00\x00[\x00",
        WU_AU_POLICY_KEY,
        "NoAutoUpdate"
    ));

    let hosts: Vec<String> = hosts_blocks(&decode_output(HOSTS))
        .into_iter()
        .flat_map(|b| b.hosts)
        .collect();
    assert_eq!(
        hosts,
        ["ocsp.digicert.com", "fe3.delivery.mp.microsoft.com"]
    );

    for (host, expected) in [
        ("vortex.data.microsoft.com", false),
        ("settings-win.data.microsoft.com", false),
        ("watson.telemetry.microsoft.com", false),
        ("browser.events.data.microsoft.com", false),
        ("geo-prod.do.dsp.mp.microsoft.com", false),
        ("activity.windows.com", false),
        ("wpad.microsoft.com", false),
        ("ocsp", false),
        ("crlfoo.example.com", false),
        ("download.windowsupdate.com", true),
        ("sls.update.microsoft.com", true),
        ("activation-v2.sls.microsoft.com", true),
        ("www.msftconnecttest.com", true),
        ("crl3.digicert.com", true),
        ("LOGIN.LIVE.COM.", true),
    ] {
        assert_eq!(is_needed_endpoint(host), expected, "{host}");
    }

    for (label, orig, exp) in [
        ("bom_crlf", "\u{feff}127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n# c\r\n".as_bytes(), "\u{feff}127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n0.0.0.0 mine.example\r\n# c\r\n".as_bytes()),
        ("cp1252_mixed", b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com".as_slice(), b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com".as_slice()),
        ("no_eol", b"127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example".as_slice(), b"127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example\r\n0.0.0.0 mine.example".as_slice()),
    ] {
        let fixed = unblock_hosts(orig);
        assert_eq!(fixed, exp, "{label}");
        assert!(hosts_blocks(&String::from_utf8_lossy(&fixed)).is_empty(), "{label}");
    }
}

// Healthy baseline & not_checked reporting

async fn notes_after(name: &str, mock: MockCommandRunner) -> Vec<String> {
    let dir = sandbox(name);
    let m = module(mock, dir.path(), b"127.0.0.1 localhost\r\n");
    m.not_checked.push("stale");
    m.scan(None).await.unwrap();
    m.not_checked()
}

#[tokio::test]
async fn healthy_pc_and_not_checked_reporting() {
    let dir = sandbox("healthy");
    let m = module(
        MockCommandRunner::healthy_pc(),
        dir.path(),
        b"127.0.0.1 localhost\r\n",
    );
    m.not_checked.push("stale");
    assert!(m.scan(None).await.unwrap().is_empty() && m.not_checked().is_empty());

    let refused = || CmdOutput::failed(5, "Access is denied.");
    let unasked = MockCommandRunner::new();
    unasked.add_response("query type=", refused());
    unasked.add_response("reg.exe", refused());
    unasked.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    assert_eq!(
        notes_after("unasked", unasked).await,
        [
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
        ]
    );

    let pol_un = MockCommandRunner::new();
    services_listed(&pol_un);
    pol_un.add_standalone_membership();
    pol_un.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    pol_un.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    pol_un.add_healthy_tweaks_ps_checks();
    pol_un.add_response("reg.exe", refused());
    pol_un.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    assert_eq!(
        notes_after("pol_un", pol_un).await,
        [
            SERVICE_GROUPING_NOT_CHECKED,
            POLICIES_NOT_CHECKED,
            PROFILES_NOT_CHECKED,
            SHELL_TOOLS_NOT_CHECKED,
            TLS_NOT_CHECKED,
            installer_lock::INSTALLER_LOCK_NOT_CHECKED,
            path_env::SYSTEM_PATH_NOT_CHECKED,
            file_assoc_logon::FILE_ASSOC_LOGON_NOT_CHECKED,
            secure_boot_ca::SECURE_BOOT_CA_NOT_CHECKED,
        ]
    );

    let silent = MockCommandRunner::new();
    services_listed(&silent);
    silent.add_standalone_membership();
    silent.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
    silent.add_healthy_tweaks_reg_checks();
    silent.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    let ms = TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        },
        Arc::new(silent),
        dir.path().join("no_hosts"),
        dir.path().join("Registry.pol"),
        dir.path().join("backups"),
    );
    assert!(ms.scan(None).await.unwrap().is_empty());
    let notes = ms.not_checked();
    for expected in [
        CORE_SERVICES_NOT_CHECKED,
        DEFENDER_POLICY_NOT_CHECKED,
        HOSTS_NOT_CHECKED,
    ] {
        assert!(notes.iter().any(|n| n == expected), "{expected}: {notes:?}");
    }
}

// Core services & registry-repaired services

fn start_output(service: &str, start: u32) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
        ))
        .replace(
            r"CurrentControlSet\Control",
            &format!(r"CurrentControlSet\Services\{service}"),
        )
        .replace("SvcHostSplitThresholdInKB", "Start")
        .replace("0x380000", &format!("{start:#x}")),
    )
}

fn dnscache_repair(add: CmdOutput, after: u32) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe add", add);
    mock.add_response_after(
        "reg.exe add",
        r"Services\Dnscache /v Start",
        start_output("Dnscache", after),
    );
    mock.add_response(r"Services\Dnscache /v Start", start_output("Dnscache", 4));
    mock.add_response("qc Dnscache", CmdOutput::ok(sc_qc_output("Dnscache", 4)));
    mock
}

#[tokio::test]
async fn core_services_scan_config_readback_and_access_denied() {
    let dir = sandbox("svc");
    let m = MockCommandRunner::healthy_pc()
        .with_override("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)))
        .with_override("qc WSearch", CmdOutput::ok(sc_qc_output("WSearch", 4)));
    let issues = module(m, dir.path(), b"").scan(None).await.unwrap();
    let dhcp = find_issue(&issues, "tweak_svc_dhcp");
    assert!(
        dhcp.severity == Severity::Critical
            && dhcp.is_selected
            && dhcp.benefit == Some(RepairBenefit::Internet)
    );
    assert!(dhcp.fix_steps.iter().any(|s| s == "net start Dhcp"));
    assert!(!find_issue(&issues, "tweak_svc_wsearch").is_selected);

    let no_restart = module_with_config(
        MockCommandRunner::healthy_pc()
            .with_override("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4))),
        dir.path(),
        b"",
        ModuleConfig {
            auto_backup_registry: false,
            auto_restart_services: false,
            ..ModuleConfig::default()
        },
    )
    .scan(None)
    .await
    .unwrap();
    assert_eq!(
        find_issue(&no_restart, "tweak_svc_dhcp").fix_steps,
        ["sc config Dhcp start= auto"]
    );

    for (auto_restart, net_out, state, expect_len) in [
        (true, Some(CmdOutput::ok("")), Some(4), 4),
        (true, Some(CmdOutput::failed(2, "err")), Some(1), 4),
        (false, None, None, 2),
    ] {
        let mk = MockCommandRunner::new();
        mk.add_response("config Dhcp", CmdOutput::ok("OK"));
        mk.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
        if let Some(o) = net_out {
            mk.add_response("net.exe", o);
        }
        if let Some(s) = state {
            mk.add_response("query Dhcp", CmdOutput::ok(sc_query_output("Dhcp", s)));
        }
        module_with_config(
            mk.clone(),
            dir.path(),
            b"",
            ModuleConfig {
                auto_backup_registry: false,
                auto_restart_services: auto_restart,
                ..ModuleConfig::default()
            },
        )
        .fix("tweak_svc_dhcp", None)
        .await
        .unwrap();
        assert_eq!(mk.executed().len(), expect_len);
    }

    for qc_out in [
        CmdOutput::ok(sc_qc_output("Dhcp", 4)),
        CmdOutput::with_output(5, "Access denied", ""),
        CmdOutput::failed(1722, "RPC down"),
        CmdOutput::ok("SERVICE_NAME: Dhcp\r\n"),
        CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "missing"),
    ] {
        let mk = MockCommandRunner::new();
        mk.add_response("config Dhcp", CmdOutput::ok("OK"));
        mk.add_response("qc Dhcp", qc_out);
        assert!(
            module(mk.clone(), dir.path(), b"")
                .fix("tweak_svc_dhcp", None)
                .await
                .is_err()
        );
        assert_eq!(
            mk.executed(),
            ["sc.exe config Dhcp start= auto", "sc.exe qc Dhcp"]
        );
    }

    for (svc, qc_out, expect_nc) in [
        ("Dhcp", CmdOutput::with_output(5, "Access denied", ""), true),
        (
            "WSearch",
            CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "missing"),
            false,
        ),
    ] {
        let mv = module(
            MockCommandRunner::healthy_pc().with_override(format!("qc {svc}"), qc_out),
            dir.path(),
            b"",
        );
        assert!(mv.scan(None).await.unwrap().is_empty());
        assert_eq!(
            mv.not_checked()
                .iter()
                .any(|n| n == CORE_SERVICES_NOT_CHECKED),
            expect_nc
        );
    }
}

struct RegFixCase {
    label: &'static str,
    mock: MockCommandRunner,
    use_backup: bool,
    expect_ok: bool,
    expect_add: bool,
}

async fn assert_reg_fix_cases(issue_id: &str, ram: Option<u64>, cases: Vec<RegFixCase>) {
    for c in cases {
        let dir = sandbox("reg_val");
        let mut m = if c.use_backup {
            backing_up(c.mock.clone(), dir.path())
        } else {
            module(c.mock.clone(), dir.path(), b"")
        };
        if let Some(b) = ram {
            m = m.with_ram(Arc::new(move || b));
        }
        assert_eq!(
            m.fix(issue_id, None).await.is_ok(),
            c.expect_ok,
            "{}",
            c.label
        );
        assert_eq!(
            has_cmd(&c.mock.executed(), "reg.exe add"),
            c.expect_add,
            "{}",
            c.label
        );
        assert_eq!(backup_count(dir.path()), 0, "{}", c.label);
    }
}

#[tokio::test]
async fn registry_repaired_services_scan_fix_and_contract_guards() {
    let names: Vec<_> = CORE_SERVICES
        .iter()
        .filter(|s| s.start_in_registry)
        .inspect(|s| assert_ne!(s.restore, StartMode::DelayedAuto))
        .map(|s| s.name)
        .collect();
    assert_eq!(
        names,
        [
            "Dnscache",
            "BFE",
            "mpssvc",
            "msiserver",
            "AppXSvc",
            "ClipSVC"
        ]
    );

    let dir = sandbox("svc_reg");
    let scan_m = MockCommandRunner::healthy_pc()
        .with_override("qc Dnscache", CmdOutput::ok(sc_qc_output("Dnscache", 4)))
        .with_override("qc msiserver", CmdOutput::ok(sc_qc_output("msiserver", 4)));
    let issues = backing_up(scan_m, dir.path()).scan(None).await.unwrap();
    assert_eq!(
        issue_ids(&issues),
        ["tweak_svc_dnscache", "tweak_svc_msiserver"]
    );
    assert!(
        issues[0].requires_reboot
            && !issues[0].is_selected
            && issues[0].risk_score == RiskScore::High
    );
    assert_eq!(
        issues[0].fix_steps[1],
        format!(r"reg add {SERVICES_KEY}\Dnscache /v Start /t REG_DWORD /d 2 /f")
    );

    let ok = dnscache_repair(CmdOutput::ok(""), 2);
    backing_up(ok.clone(), dir.path())
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();
    assert_eq!(backup_count(dir.path()), 1);
    assert!(
        read_utf16le_reg(
            &RegBackupManager::with_dir(dir.path().join("backups")).list_backups()[0].file_path
        )
        .contains("\"Start\"=dword:00000004")
    );

    let already = MockCommandRunner::new();
    already.add_response(r"Services\Dnscache /v Start", start_output("Dnscache", 2));
    assert_reg_fix_cases(
        "tweak_svc_dnscache",
        None,
        vec![
            RegFixCase {
                label: "refused",
                mock: dnscache_repair(CmdOutput::failed(1, "denied"), 4),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegFixCase {
                label: "stale",
                mock: dnscache_repair(CmdOutput::ok(""), 4),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegFixCase {
                label: "bak_fail",
                mock: backup_fail_mock(r"Services\Dnscache /v Start", start_output("Dnscache", 4)),
                use_backup: true,
                expect_ok: false,
                expect_add: false,
            },
            RegFixCase {
                label: "noop",
                mock: already,
                use_backup: false,
                expect_ok: true,
                expect_add: false,
            },
        ],
    )
    .await;
}

// Windows Update, Store, Membership & Local Group Policy

fn wu_policy_with(values: &[&str], au: &[&str]) -> String {
    let line = |name: &&str| format!("    {name}    REG_DWORD    0x1\r\n");
    let mut out = decode_output(WU_POLICY).replace(
        "0x1\r\n",
        &format!("0x1\r\n{}", values.iter().map(line).collect::<String>()),
    );
    if !au.is_empty() {
        out.push_str(&format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n{}\r\n", au.iter().map(line).collect::<String>()));
    }
    out
}

fn store_policy(apps: bool) -> String {
    let key = decode_output(WU_POLICY)
        .replace(r"Windows\WindowsUpdate", "WindowsStore")
        .replace("ExcludeWUDriversInQualityUpdate", "RemoveWindowsStore");
    if apps {
        key.replace(
            "0x1\r\n",
            "0x1\r\n    DisableStoreApps    REG_DWORD    0x1\r\n",
        )
    } else {
        key
    }
}

fn edition_output(edition: &str) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/reg_query_current_build.bin"
        ))
        .replace("CurrentBuild", "EditionID")
        .replace("26200", edition),
    )
}

#[test]
fn wu_store_and_entra_parsers() {
    let wu = registry::parse_reg_query(&decode_output(WU_POLICY));
    assert!(policy_hits(&wu, &[], None).is_empty() && drivers_excluded_from_updates(&wu));
    assert!(!drivers_excluded_from_updates(&[]));

    type Hit<'a> = (&'static str, Severity, &'a [(&'static str, &'static str)]);
    let wsus_dnc = wu_policy_with(&[DO_NOT_CONNECT], &["UseWUServer"]).replacen(
        "0x1\r\n",
        "0x1\r\n    WUServer    REG_SZ    http://wsus.corp:8530\r\n",
        1,
    );
    let cases: [(&str, String, &[Hit<'static>]); 5] = [
        ("mixed", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    0x1\r\n    SetDisableUXWUAccess    REG_DWORD    0x0\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    UseWUServer    REG_DWORD    0x1\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n".into(), &[("tweak_policy_wsus", Severity::Critical, &[(WU_POLICY_KEY, "WUServer"), (WU_AU_POLICY_KEY, "UseWUServer")]), ("tweak_policy_no_auto_update", Severity::Warning, &[(WU_AU_POLICY_KEY, "NoAutoUpdate")])]),
        ("wsus_inert", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n".into(), &[]),
        ("ux_hint", wu_policy_with(&["SetDisableUXWUAccess"], &[]), &[(WU_CHECK_HIDDEN, Severity::Info, &[(WU_POLICY_KEY, "SetDisableUXWUAccess")])]),
        ("dnc_inert", wu_policy_with(&[DO_NOT_CONNECT], &[]), &[]),
        ("dnc_attaches", wsus_dnc, &[("tweak_policy_wsus", Severity::Critical, &[(WU_POLICY_KEY, "WUServer"), (WU_AU_POLICY_KEY, "UseWUServer"), (WU_POLICY_KEY, DO_NOT_CONNECT)])]),
    ];
    for (label, txt, exp) in cases {
        let hits = policy_hits(&registry::parse_reg_query(&txt), &[], None);
        let got: Vec<Hit<'_>> = hits
            .iter()
            .map(|h| (h.id, h.severity, h.values.as_slice()))
            .collect();
        assert_eq!(got.as_slice(), exp, "{label}");
    }

    let store_only = registry::parse_reg_query(&store_policy(false));
    for ed in [
        None,
        Some("Core"),
        Some("Professional"),
        Some("ProfessionalWorkstation"),
    ] {
        assert!(policy_hits(&[], &store_only, ed).is_empty(), "{ed:?}");
    }
    for ed in ["Enterprise", "EnterpriseS", "Education", "IoTEnterpriseS"] {
        assert_eq!(
            policy_hits(&[], &store_only, Some(ed))[0].id,
            "tweak_policy_store_off"
        );
    }
    assert!(is_on(
        &registry::parse_reg_query(&store_policy(true)),
        STORE_POLICY_KEY,
        "DisableStoreApps"
    ));

    let not_j = decode_output(DSREGCMD_STATUS);
    for (inp, exp) in [
        (not_j.clone(), Some(false)),
        (
            not_j.replace("AzureAdJoined : NO", "AzureAdJoined : YES"),
            Some(true),
        ),
        (
            not_j.replace("EnterpriseJoined : NO", "EnterpriseJoined : YES"),
            Some(true),
        ),
        (
            not_j.replace("WorkplaceJoined : NO", "WorkplaceJoined : YES"),
            Some(false),
        ),
        (String::new(), None),
        (
            not_j.replace("AzureAdJoined : NO", "AzureAdJoined : UNKNOWN"),
            None,
        ),
    ] {
        assert_eq!(parse_entra_joined(&inp), exp);
    }
}

#[tokio::test]
async fn membership_local_gpo_wu_hint_and_store_policy_repair() {
    let not_j = decode_output(DSREGCMD_STATUS);
    for (label, dom, ds, expect_wsus, expect_unk) in [
        (
            "standalone",
            Some("False"),
            Some(CmdOutput::ok(not_j.clone())),
            true,
            false,
        ),
        (
            "domain",
            Some("True"),
            Some(CmdOutput::ok(not_j.clone())),
            false,
            false,
        ),
        (
            "domain_unk",
            None,
            Some(CmdOutput::ok(not_j.clone())),
            false,
            true,
        ),
        (
            "entra",
            Some("False"),
            Some(CmdOutput::ok(
                not_j.replace("AzureAdJoined : NO", "AzureAdJoined : YES"),
            )),
            false,
            false,
        ),
        ("ds_missing", Some("False"), None, false, true),
        (
            "ds_fail",
            Some("False"),
            Some(CmdOutput::failed(5, "denied")),
            false,
            true,
        ),
    ] {
        let dir = sandbox(label);
        let m = MockCommandRunner::new();
        if let Some(d) = ds {
            m.add_response("dsregcmd.exe", d);
        }
        if let Some(a) = dom {
            m.add_response("PartOfDomain", CmdOutput::ok(format!("{a}\r\n")));
        }
        m.add_response(format!("query {WU_POLICY_KEY}"), reg_output("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.corp:8530\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    UseWUServer    REG_DWORD    0x1"));
        m.add_healthy_tweaks_extra_checks();
        m.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        m.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
        let mod_m = module(m, dir.path(), b"");
        let issues = mod_m.scan(None).await.unwrap();
        assert_eq!(
            issues.iter().any(|i| i.id == "tweak_policy_wsus"),
            expect_wsus,
            "{label}"
        );
        assert_eq!(
            mod_m
                .not_checked()
                .iter()
                .any(|n| n == MEMBERSHIP_NOT_KNOWN),
            expect_unk,
            "{label}"
        );
    }

    // Local Group Policy blocks same-hive deletion and isolates hives.
    let one = 1u32.to_le_bytes();
    for (label, id, key, val, user_pol, blocked) in [
        (
            "machine_wu",
            "tweak_policy_no_auto_update",
            WU_AU_POLICY_KEY,
            "NoAutoUpdate",
            false,
            true,
        ),
        (
            "user_tm",
            POLICY_DISABLE_TASKMGR_ID,
            HKCU_SYSTEM_POLICY_KEY,
            "DisableTaskMgr",
            true,
            true,
        ),
        (
            "user_reg",
            POLICY_DISABLE_REGEDIT_ID,
            HKCU_SYSTEM_POLICY_KEY,
            "DisableRegistryTools",
            true,
            true,
        ),
        (
            "user_cmd",
            POLICY_DISABLE_CMD_ID,
            HKCU_WINDOWS_SYSTEM_POLICY_KEY,
            "DisableCMD",
            true,
            true,
        ),
        (
            "cross_hive",
            POLICY_DISABLE_TASKMGR_ID,
            HKCU_SYSTEM_POLICY_KEY,
            "DisableTaskMgr",
            false,
            false,
        ),
    ] {
        let dir = sandbox(label);
        let qk = if key == WU_AU_POLICY_KEY {
            WU_POLICY_KEY
        } else {
            key
        };
        let m = MockCommandRunner::new();
        m.add_response(
            format!("query {qk}"),
            reg_output(&format!(
                "{}\r\n    {val}    REG_DWORD    0x1",
                registry::expand_hive(key)
            )),
        );
        if !blocked {
            m.add_response("reg.exe delete", CmdOutput::ok(""));
            m.add_response_after(
                "delete",
                format!("query {qk}"),
                CmdOutput::with_output(1, "", "FEHLER"),
            );
        }
        m.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        let pol = build_preg(&[(key.split_once('\\').unwrap().1, val, 4, &one)]);
        let mut mw = module(m.clone(), dir.path(), b"");
        if user_pol {
            let p = dir.path().join("User.pol");
            std::fs::write(&p, pol).unwrap();
            mw = mw.with_user_policy_path(p);
        } else {
            std::fs::write(dir.path().join("Registry.pol"), pol).unwrap();
        }
        assert_eq!(mw.fix(id, None).await.is_err(), blocked, "{label}");
        assert_eq!(
            has_cmd(&m.executed(), "reg.exe delete"),
            !blocked,
            "{label}"
        );
    }

    // Store scan/fix checks EditionID; UX hint clears cleanly.
    let dir = sandbox("store_ux");
    for (ed, expect_len) in [
        (Some("Professional"), 0),
        (None, 0),
        (Some("Enterprise"), 1),
    ] {
        let m = MockCommandRunner::healthy_pc().with_override(
            format!("query {STORE_POLICY_KEY}"),
            CmdOutput::ok(store_policy(false)),
        );
        if let Some(e) = ed {
            m.override_response("/v EditionID", edition_output(e));
        }
        assert_eq!(
            module(m, dir.path(), b"").scan(None).await.unwrap().len(),
            expect_len
        );
    }
    let ux = MockCommandRunner::healthy_pc()
        .with_override(
            format!("query {WU_POLICY_KEY}"),
            CmdOutput::ok(wu_policy_with(&["SetDisableUXWUAccess"], &[])),
        )
        .with_override("reg.exe delete", CmdOutput::ok(""));
    ux.add_response_after(
        "reg.exe delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    let mu = module(ux.clone(), dir.path(), b"");
    assert_eq!(issue_ids(&mu.scan(None).await.unwrap()), [WU_CHECK_HIDDEN]);
    mu.fix(WU_CHECK_HIDDEN, None).await.unwrap();
    assert!(has_cmd(
        &ux.executed(),
        &format!("reg.exe delete {WU_POLICY_KEY} /v SetDisableUXWUAccess /f")
    ));
}

fn auto_updates_off(delete: CmdOutput, export: Option<CmdOutput>) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    if let Some(e) = export {
        if e.success {
            mock.add_written_file("reg.exe export", 2, "(exported)");
        }
        mock.add_response("reg.exe export", e);
    }
    mock.add_response(format!("query {WU_POLICY_KEY}"), CmdOutput::ok(format!("{}HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n\r\n", decode_output(WU_POLICY))));
    mock.add_response("reg.exe delete", delete);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock
}

#[tokio::test]
async fn policy_repair_backup_export_abort_and_readback_outcomes() {
    let dir = sandbox("pol_bak");
    let ok = auto_updates_off(CmdOutput::ok(""), Some(CmdOutput::ok("")));
    ok.add_response_after(
        "delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    backing_up(ok.clone(), dir.path())
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap();
    assert!(
        cmd_pos(&ok.executed(), "reg.exe export").unwrap()
            < cmd_pos(&ok.executed(), "reg.exe delete").unwrap()
    );
    assert_eq!(backup_count(dir.path()), 1);

    let fail_bak = auto_updates_off(CmdOutput::ok(""), Some(CmdOutput::failed(1, "FEHLER")));
    assert!(
        backing_up(fail_bak.clone(), &dir.path().join("f"))
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
    );
    assert!(!has_cmd(&fail_bak.executed(), "reg.exe delete"));

    for (del_out, cleared, expect_ok) in [
        (CmdOutput::ok(""), true, true),
        (CmdOutput::failed(1, "denied"), false, false),
        (CmdOutput::ok(""), false, false),
    ] {
        let m = auto_updates_off(del_out, None);
        if cleared {
            m.add_response_after(
                "delete",
                format!("query {WU_POLICY_KEY}"),
                CmdOutput::ok(decode_output(WU_POLICY)),
            );
        }
        assert_eq!(
            module(m, &dir.path().join("o"), b"")
                .fix("tweak_policy_no_auto_update", None)
                .await
                .is_ok(),
            expect_ok
        );
    }
}

// Hosts file repair

fn set_read_only(path: &Path, read_only: bool) {
    let mut p = std::fs::metadata(path).unwrap().permissions();
    p.set_readonly(read_only);
    std::fs::set_permissions(path, p).unwrap();
}

#[tokio::test]
async fn hosts_repair_preserves_bom_cp1252_and_handles_write_fail_and_readonly() {
    let dir = sandbox("hosts_bom");
    module(MockCommandRunner::with_default_success(), dir.path(), HOSTS)
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap();
    let after = std::fs::read(dir.path().join("hosts")).unwrap();
    assert!(
        after.starts_with(&[0xEF, 0xBB, 0xBF])
            && hosts_blocks(&String::from_utf8_lossy(&after)).is_empty()
    );
    assert!(!dir.path().join("hosts.winmedic-tmp").exists());

    let dir_b = sandbox("hosts_cp1252");
    let orig: &[u8] = b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    let exp: &[u8] = b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    module(
        MockCommandRunner::with_default_success(),
        dir_b.path(),
        orig,
    )
    .fix("tweak_hosts_blocks_windows", None)
    .await
    .unwrap();
    assert_eq!(std::fs::read(dir_b.path().join("hosts")).unwrap(), exp);

    let dir_nw = sandbox("hosts_nw");
    std::fs::create_dir(dir_nw.path().join("hosts.winmedic-tmp")).unwrap();
    assert!(
        module(
            MockCommandRunner::with_default_success(),
            dir_nw.path(),
            HOSTS
        )
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(dir_nw.path().join("hosts")).unwrap(), HOSTS);

    let dir_ro = sandbox("hosts_ro");
    let ro_path = dir_ro.path().join("hosts");
    let mr = module(
        MockCommandRunner::with_default_success(),
        dir_ro.path(),
        HOSTS,
    );
    set_read_only(&ro_path, true);
    mr.fix("tweak_hosts_blocks_windows", None).await.unwrap();
    assert!(hosts_blocks(&String::from_utf8_lossy(&std::fs::read(&ro_path).unwrap())).is_empty());

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let dir_lk = sandbox("hosts_lk");
        let lk = dir_lk.path().join("hosts");
        let ml = module(
            MockCommandRunner::with_default_success(),
            dir_lk.path(),
            HOSTS,
        );
        set_read_only(&lk, true);
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(&lk)
            .unwrap();
        assert!(ml.fix("tweak_hosts_blocks_windows", None).await.is_err());
        assert!(std::fs::metadata(&lk).unwrap().permissions().readonly());
        assert_eq!(std::fs::read(&lk).unwrap(), HOSTS);
        drop(_lock);
        set_read_only(&lk, false);
    }
}

// Microsoft Defender policy & status

fn defender_switched_off() -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n{}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\r\n    DisableRealtimeMonitoring    REG_DWORD    0x1\r\n    DisableBehaviorMonitoring    REG_DWORD    0x0\r\n\r\n",
        decode_output(DEFENDER_POLICY).trim_end()
    )
}

fn defender_off_status() -> String {
    decode_output(DEFENDER_STATUS).replace("MP|True", "MP|False")
}

#[tokio::test]
async fn defender_policy_parser_scan_repair_and_scripts() {
    assert!(
        defender_policy_hit(&registry::parse_reg_query(&decode_output(DEFENDER_POLICY))).is_none()
    );
    let hit = defender_policy_hit(&registry::parse_reg_query(&defender_switched_off())).unwrap();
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

    assert_eq!(
        parse_defender_status(&decode_output(DEFENDER_STATUS)),
        DefenderStatus {
            realtime_on: true,
            ..Default::default()
        }
    );
    let with_av = format!(
        "{}AV|266240|{{1}}|Avast Antivirus\r\nAV|262144|{{2}}|Old\r\n",
        defender_off_status()
    );
    assert_eq!(
        parse_defender_status(&with_av).other_antivirus,
        vec!["Avast Antivirus"]
    );

    for (label, status, exp_sev) in [
        ("off", defender_off_status(), Some(Severity::Critical)),
        ("both_fail", "MP|FAILED|x\r\nAV|FAILED|y\r\n".into(), None),
        (
            "no_av_list",
            "MP|False\r\nAV|FAILED|y\r\n".into(),
            Some(Severity::Warning),
        ),
        (
            "silent_empty_av",
            "MP|FAILED|x\r\n".into(),
            Some(Severity::Critical),
        ),
        ("on", decode_output(DEFENDER_STATUS), None),
        (
            "other_av",
            format!(
                "{}AV|266240|{{1}}|Avast Antivirus\r\n",
                defender_off_status()
            ),
            None,
        ),
    ] {
        let dir = sandbox("def_scan");
        let m = MockCommandRunner::healthy_pc()
            .with_override(
                format!("query {DEFENDER_POLICY_KEY}"),
                CmdOutput::ok(defender_switched_off()),
            )
            .with_override("Get-MpComputerStatus", CmdOutput::ok(status));
        let issues = module(m, dir.path(), b"").scan(None).await.unwrap();
        assert_eq!(
            issues
                .iter()
                .find(|i| i.id == DEFENDER_OFF)
                .map(|i| i.severity),
            exp_sev,
            "{label}"
        );
    }

    for (after, expect_ok) in [
        (decode_output(DEFENDER_STATUS), true),
        (defender_off_status(), false),
    ] {
        let dir = sandbox("def_fix");
        let m = MockCommandRunner::new();
        m.add_response(
            format!("query {DEFENDER_POLICY_KEY}"),
            CmdOutput::ok(defender_switched_off()),
        );
        m.add_response_after(
            "delete",
            format!("query {DEFENDER_POLICY_KEY}"),
            CmdOutput::ok(decode_output(DEFENDER_POLICY)),
        );
        m.add_response("Get-MpComputerStatus", CmdOutput::ok(defender_off_status()));
        m.add_response_after(
            "gpupdate.exe /target:computer /force",
            "Get-MpComputerStatus",
            CmdOutput::ok(after),
        );
        m.add_response("gpupdate.exe", CmdOutput::ok(""));
        m.add_response("reg.exe delete", CmdOutput::ok(""));
        m.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        assert_eq!(
            module(m.clone(), dir.path(), b"")
                .with_defender_wait(Duration::ZERO)
                .fix(DEFENDER_OFF, None)
                .await
                .is_ok(),
            expect_ok
        );
        let ex = m.executed();
        assert!(
            ex.iter()
                .rposition(|c| c.contains("reg.exe delete"))
                .unwrap()
                < ex.iter().rposition(|c| c.contains("gpupdate.exe")).unwrap()
        );
    }

    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(DEFENDER_STATUS_SCRIPT).await,
        0
    );
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&enable_device_script(HPET)).await,
        0
    );
}

// Core devices & SvcHostSplitThresholdInKB

const HPET: &str = r"ACPI\PNP0103\2&DABA3FF&0";
const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";
const NDIS_BUS: &str = r"ROOT\NDISVIRTUALBUS\0000";
const DEV_PC_RAM: u64 = 33_913_995_264;
const TUNED_THRESHOLD: u64 = 33_554_432;
const QUERY_THRESHOLD: &str =
    r"reg.exe query HKLM\SYSTEM\CurrentControlSet\Control /v SvcHostSplitThresholdInKB";

fn pnp(problem: u32, instance_id: &str, name: &str, service: &str) -> PnpDevice {
    PnpDevice {
        problem,
        class: "System".into(),
        instance_id: instance_id.into(),
        name: name.into(),
        service: service.into(),
        driver: String::new(),
    }
}

fn dev_pc(hvservice: u32) -> Vec<PnpDevice> {
    vec![
        pnp(22, HPET, "HPET", ""),
        pnp(hvservice, HVSERVICE, "Hypervisor", "hvservice"),
        pnp(
            28,
            r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005",
            "Brio 500",
            "",
        ),
        pnp(22, NDIS_BUS, "NDIS", "NdisVirtualBus"),
        pnp(28, r"ACPI\AMDI0204\2&DABA3FF&0", "", ""),
    ]
}

fn hpet_repair(enable: CmdOutput, after: u32) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc(0));
    mock.add_response(
        "/v ConfigFlags",
        CmdOutput::ok(decode_output(CONFIG_FLAGS_DISABLED)),
    );
    mock.add_response("Enable-PnpDevice", enable);
    let devices = dev_pc(0)
        .into_iter()
        .map(|d| {
            if d.instance_id == HPET {
                pnp(after, HPET, &d.name, "")
            } else {
                d
            }
        })
        .collect();
    mock.set_devices_after("Enable-PnpDevice", devices);
    mock
}

fn split_output(kb: u64) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
        ))
        .replace("0x380000", &format!("{kb:#x}")),
    )
}

#[tokio::test]
async fn core_devices_scan_dedup_backup_fix_and_safety_guards() {
    for (id, expected) in [
        (HVSERVICE, true),
        (r"ROOT\hvservice\0000", true),
        (HPET, true),
        (NDIS_BUS, true),
        (r"ROOT\HVSERVICEX\0000", false),
        (r"SWD\ROOT\HVSERVICE\0000", false),
        ("", false),
    ] {
        assert_eq!(core_device(id).is_some(), expected, "{id}");
    }
    let dir = sandbox("dev");
    let m = module(MockCommandRunner::new(), dir.path(), b"");
    for e in CORE_DEVICES {
        assert_eq!(e.known_fault, e.breaks != NO_KNOWN_FAULT);
        let id = format!("{}\\0000", e.hardware_id);
        assert_eq!(
            m.device_issue(&pnp(22, &id, "x", ""), &[])
                .unwrap()
                .is_selected,
            e.known_fault
        );
        assert!(m.device_issue(&pnp(28, &id, "x", ""), &[]).is_none());
    }

    let dm = MockCommandRunner::healthy_pc();
    dm.set_devices(dev_pc(22));
    let issues = module(dm, dir.path(), b"").scan(None).await.unwrap();
    assert_eq!(
        issues
            .iter()
            .filter(|i| i.id.starts_with(DEVICE_ID_PREFIX))
            .count(),
        3
    );
    assert!(find_issue(&issues, &device_issue_id(HVSERVICE)).is_selected);
    assert!(!find_issue(&issues, &device_issue_id(HPET)).is_selected);

    // DevicesModule must not double-report core devices.
    use crate::modules::devices::DevicesModule;
    assert_eq!(remedy(DEVICE_DISABLED), Remedy::None);
    let dmod = MockCommandRunner::new();
    dmod.set_devices(dev_pc(22));
    let d_issues = DevicesModule::with_runner(Arc::new(dmod))
        .scan(None)
        .await
        .unwrap();
    for id in [HVSERVICE, HPET, NDIS_BUS] {
        assert!(!d_issues.iter().any(|i| i.technical_details.contains(id)));
    }

    // Fix backs up ConfigFlags, enables, and reads back; failures abort safely.
    let ok = hpet_repair(CmdOutput::ok(""), 0);
    backing_up(ok.clone(), dir.path())
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(
        cmd_pos(&ok.executed(), "/v ConfigFlags").unwrap()
            < cmd_pos(&ok.executed(), "Enable-PnpDevice").unwrap()
    );
    assert_eq!(backup_count(dir.path()), 1);

    let bak_ref = MockCommandRunner::new();
    bak_ref.set_devices(dev_pc(22));
    bak_ref.add_response("/v ConfigFlags", CmdOutput::failed(1, "denied"));
    for (id, mk, use_bak) in [
        (
            device_issue_id(HPET),
            hpet_repair(
                CmdOutput::with_output(1, "", decode_output(ENABLE_REFUSED)),
                22,
            ),
            false,
        ),
        (
            device_issue_id(HPET),
            hpet_repair(CmdOutput::ok(""), NEEDS_RESTART),
            false,
        ),
        (
            device_issue_id(HPET),
            hpet_repair(CmdOutput::ok(""), 10),
            false,
        ),
        (device_issue_id(HVSERVICE), bak_ref, true),
    ] {
        let mm = if use_bak {
            backing_up(mk.clone(), &dir.path().join("f"))
        } else {
            module(mk.clone(), &dir.path().join("f"), b"")
        };
        assert!(mm.fix(&id, None).await.is_err());
        assert_eq!(has_cmd(&mk.executed(), "Enable-PnpDevice"), !use_bak);
    }

    // Never invokes pnputil (captured refusal fixture).
    assert!(decode_output(PNPUTIL_REFUSED).contains(r"ROOT\NdisVirtualBus\0000"));
    let np = hpet_repair(CmdOutput::ok(""), 0);
    np.add_response(
        "pnputil.exe",
        CmdOutput::with_output(1167, decode_output(PNPUTIL_REFUSED), ""),
    );
    module(np.clone(), dir.path(), b"")
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(!has_cmd(&np.executed(), "pnputil"));
}

#[tokio::test]
async fn split_threshold_ram_boundaries_and_repair_contracts() {
    const GB: u64 = 1024 * 1024 * 1024;
    for (kb, ram, exp) in [
        (TUNED_THRESHOLD, DEV_PC_RAM, true),
        (DEFAULT_SPLIT_THRESHOLD_KB, DEV_PC_RAM, false),
        (0, 4_293_857_280, false),
        (DEV_PC_RAM / 1024, DEV_PC_RAM, false),
        (TUNED_THRESHOLD, 3 * GB, false),
        (TUNED_THRESHOLD, 0, false),
        (
            DEFAULT_SPLIT_THRESHOLD_KB,
            DEFAULT_SPLIT_THRESHOLD_KB * 1024,
            false,
        ),
        (TUNED_THRESHOLD, DEFAULT_SPLIT_THRESHOLD_KB * 1024, true),
    ] {
        assert_eq!(keeps_services_grouped(kb, ram), exp, "kb={kb} ram={ram}");
    }

    let dir = sandbox("split");
    let mock = split_output(TUNED_THRESHOLD);
    let m_ok = MockCommandRunner::healthy_pc().with_override("/v SvcHostSplitThresholdInKB", mock);
    let issues = module(m_ok, dir.path(), b"")
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .scan(None)
        .await
        .unwrap();
    assert_eq!(issue_ids(&issues), [SPLIT_THRESHOLD_ID]);
    assert!(
        issues[0].requires_reboot
            && !issues[0].is_selected
            && issues[0].risk_score == RiskScore::High
    );

    let m_small = MockCommandRunner::healthy_pc().with_override(
        "/v SvcHostSplitThresholdInKB",
        split_output(TUNED_THRESHOLD),
    );
    let ms = module(m_small.clone(), dir.path(), b"").with_ram(Arc::new(|| 3 * GB));
    assert!(ms.scan(None).await.unwrap().is_empty());
    ms.fix(SPLIT_THRESHOLD_ID, None).await.unwrap();
    assert!(!has_cmd(&m_small.executed(), "reg.exe add"));

    let fix_m = MockCommandRunner::new();
    fix_m.add_response("reg.exe add", CmdOutput::ok(""));
    fix_m.add_response(QUERY_THRESHOLD, split_output(TUNED_THRESHOLD));
    fix_m.add_response_after(
        "reg.exe add",
        QUERY_THRESHOLD,
        split_output(DEFAULT_SPLIT_THRESHOLD_KB),
    );
    backing_up(fix_m.clone(), dir.path())
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap();
    assert_eq!(backup_count(dir.path()), 1);

    let already = MockCommandRunner::new();
    already.add_response(
        "/v SvcHostSplitThresholdInKB",
        split_output(DEFAULT_SPLIT_THRESHOLD_KB),
    );
    let stale = MockCommandRunner::new();
    stale.add_response("reg.exe add", CmdOutput::ok(""));
    stale.add_response(QUERY_THRESHOLD, split_output(TUNED_THRESHOLD));
    assert_reg_fix_cases(
        SPLIT_THRESHOLD_ID,
        Some(DEV_PC_RAM),
        vec![
            RegFixCase {
                label: "stale",
                mock: stale,
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegFixCase {
                label: "bak_fail",
                mock: backup_fail_mock(
                    "/v SvcHostSplitThresholdInKB",
                    split_output(TUNED_THRESHOLD),
                ),
                use_backup: true,
                expect_ok: false,
                expect_add: false,
            },
            RegFixCase {
                label: "noop",
                mock: already,
                use_backup: false,
                expect_ok: true,
                expect_add: false,
            },
        ],
    )
    .await;
}

// Service chains & third-party device repairs

const CAMERA: &str = r"USB\VID_046D&PID_0943&MI_00\9&B24F85A&0&0000";

fn camera_host(state: u32, exit: u32) -> MockCommandRunner {
    let s = listing(&[("CameraHost", "Camera Host", state, exit)]);
    s.add_response("qc CameraHost", depends_on("CameraHost", &["usbvideo"]));
    s.add_response(
        "qc usbvideo",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "usbvideo")),
    );
    s
}

fn with_camera(problem: u32) -> Vec<PnpDevice> {
    let mut d = dev_pc(0);
    d.push(PnpDevice {
        problem,
        class: "Camera".into(),
        instance_id: CAMERA.into(),
        name: "Brio 500".into(),
        service: "usbvideo".into(),
        driver: String::new(),
    });
    d
}

async fn scan_chains(services: MockCommandRunner, devices: Vec<PnpDevice>) -> Vec<Issue> {
    let dir = sandbox("chain");
    services.add_healthy_tweaks_checks();
    services.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    services.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    services.set_devices(devices);
    module(services, dir.path(), b"").scan(None).await.unwrap()
}

fn camera_repair(services: MockCommandRunner, after: u32) -> MockCommandRunner {
    services.set_devices(with_camera(22));
    services.add_response(
        "/v ConfigFlags",
        CmdOutput::ok(
            decode_output(CONFIG_FLAGS_DISABLED).replace(r"ACPI\PNP0103\2&daba3ff&0", CAMERA),
        ),
    );
    services.add_response("Enable-PnpDevice", CmdOutput::ok(""));
    services.set_devices_after("Enable-PnpDevice", with_camera(after));
    services
}

#[tokio::test]
async fn service_chains_dedup_classify_and_repair_safely() {
    // Core device deduplicates chain; unreadable service list still reports disabled core device.
    let issues = scan_chains(dev_pc_services(31), dev_pc(22)).await;
    assert_eq!(
        issues
            .iter()
            .filter(|i| i.id.ends_with(&slug(HVSERVICE)))
            .count(),
        1
    );
    assert!(!issues.iter().any(|i| i.id.starts_with(CHAIN_ID_PREFIX)));

    let refused = MockCommandRunner::new();
    refused.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    assert!(
        find_issue(
            &scan_chains(refused, dev_pc(22)).await,
            &device_issue_id(HVSERVICE)
        )
        .is_selected
    );

    // Driver-off (#141) is advice-only; code 43 chain is advice-only; code 22 chain is unticked Medium.
    let drv_issues = scan_chains(
        crate::modules::service_chain::test_support::waits_for_a_switched_off_driver(),
        Vec::new(),
    )
    .await;
    let drv_off = find_issue(&drv_issues, "tweak_driver_off_cdfs");
    assert!(drv_off.advice_only && !drv_off.is_selected && !drv_off.will_repair());
    assert_eq!(
        drv_issues
            .iter()
            .filter(|i| i.id.starts_with(DRIVER_OFF_ID_PREFIX))
            .count(),
        1
    );

    let c43 = scan_chains(camera_host(1, 1068), with_camera(43)).await;
    assert!(
        c43.iter()
            .find(|i| i.id.starts_with(CHAIN_ID_PREFIX))
            .unwrap()
            .advice_only
    );
    let c22 = scan_chains(camera_host(1, 1068), with_camera(22)).await;
    let ch = c22.iter().find(|i| i.id == chain_issue_id(CAMERA)).unwrap();
    assert!(!ch.advice_only && !ch.is_selected && ch.risk_score == RiskScore::Medium);

    // Fix backs up ConfigFlags, enables once, and reads back.
    let dir = sandbox("chain_fix");
    let ok = camera_repair(camera_host(1, 1068), 0);
    backing_up(ok.clone(), dir.path())
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap();
    assert_eq!(backup_count(dir.path()), 1);
    assert!(
        cmd_pos(&ok.executed(), "/v ConfigFlags").unwrap()
            < cmd_pos(&ok.executed(), "Enable-PnpDevice").unwrap()
    );

    // No-op when service isn't waiting or device isn't eligible; Err on refused list or bad readback.
    for (id, mk) in [
        (chain_issue_id(CAMERA), camera_repair(camera_host(4, 0), 0)),
        (
            device_issue_id(CAMERA),
            camera_repair(camera_host(1, 1068), 0),
        ),
    ] {
        module(mk.clone(), dir.path(), b"")
            .fix(&id, None)
            .await
            .unwrap();
        assert!(!has_cmd(&mk.executed(), "Enable-PnpDevice"));
    }
    let bad_svc = MockCommandRunner::new();
    bad_svc.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    for mk in [
        camera_repair(bad_svc, 0),
        camera_repair(camera_host(1, 1068), 22),
        camera_repair(camera_host(1, 1068), NEEDS_RESTART),
    ] {
        assert!(
            module(mk, dir.path(), b"")
                .fix(&chain_issue_id(CAMERA), None)
                .await
                .is_err()
        );
    }
}
