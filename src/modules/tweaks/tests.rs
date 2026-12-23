use super::defender::{DEFENDER_RTP_POLICY_KEY, DEFENDER_STATUS_SCRIPT};
use super::devices::{
    CHAIN_ID_PREFIX, CONTROL_KEY, CORE_DEVICES, DEFAULT_SPLIT_THRESHOLD_KB, DEVICE_DISABLED,
    DEVICE_ID_PREFIX, DRIVER_OFF_ID_PREFIX, ENUM_KEY, NEEDS_RESTART, NO_KNOWN_FAULT,
    chain_issue_id, core_device, device_issue_id, enable_device_script,
};
use super::policies::{
    CURRENT_VERSION_KEY, DO_NOT_CONNECT, STORE_POLICY_KEY, WU_AU_POLICY_KEY, is_on,
    is_value_set_in_preg, parse_preg,
};
use super::services::{CORE_SERVICES, CoreService, SERVICES_KEY, StartMode};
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

// ---------------------------------------------------------------------------
// Real Windows captures (tests/fixtures/)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Shared builders & helpers (keep pub(super) items stable for security_tests)
// ---------------------------------------------------------------------------

fn sandbox(name: &str) -> TempDir {
    TempDir::new(&format!("tweaks_{name}"))
}

fn module_with_config(
    mock: MockCommandRunner,
    dir: &Path,
    hosts: &[u8],
    config: ModuleConfig,
) -> TweaksModule {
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

fn add_standalone_membership(mock: &MockCommandRunner) {
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
}

fn add_healthy_reg_checks(mock: &MockCommandRunner) {
    mock.add_response(
        r"Session Manager\Environment",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\r\n    Path    REG_EXPAND_SZ    %SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem\r\n",
        ),
    );
    mock.add_response(
        r"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Default)    REG_SZ    \"%1\" %*\r\n",
        ),
    );
    mock.add_response(
        "/v Userinit",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Windows\\system32\\userinit.exe,\r\n",
        ),
    );
}

fn add_healthy_ps_checks(mock: &MockCommandRunner) {
    mock.add_response(
        "Get-NetFirewallProfile",
        CmdOutput::ok(
            r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"},{"name":"Private","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"},{"name":"Public","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"}],"active_categories":["Public"],"sc_ok":true,"products":[]}"#,
        ),
    );
    mock.add_response(
        "Confirm-SecureBootUEFI",
        CmdOutput::ok(r#"{"ok":true,"firmware":"UEFI","secure_boot":true}"#),
    );
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
}

pub(super) fn add_healthy_extra_checks(mock: &MockCommandRunner) {
    add_healthy_ps_checks(mock);
    mock.add_response(
        r"SecureBoot\Servicing",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\r\n    UEFICA2023Status    REG_SZ    Updated\r\n    WindowsUEFICA2023Capable    REG_DWORD    0x2\r\n",
        ),
    );
    add_healthy_reg_checks(mock);
}

/// Every service enabled, no policy, standalone PC, clean BCD, Defender,
/// Firewall, Secure Boot, HVCI, Path, file associations, and Winlogon.
fn healthy(mock: &MockCommandRunner) {
    add_standalone_membership(mock);
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_extra_checks(mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
}

fn services_listed(mock: &MockCommandRunner) {
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
}

pub(super) fn reg_output(lines: &str) -> CmdOutput {
    CmdOutput::ok(format!("\r\n{lines}\r\n\r\n"))
}

/// Build a genuine `[MS-GPREG]` `Registry.pol` binary payload from
/// `(key, value, reg_type, data)` tuples.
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

fn utf16le_z_bytes(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn read_utf16le_reg_backup(path: impl AsRef<Path>) -> String {
    let bytes = std::fs::read(path).unwrap();
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16(&units).unwrap()
}

fn backup_count(dir: &Path) -> usize {
    RegBackupManager::with_dir(dir.join("backups"))
        .list_backups()
        .len()
}

fn has_command(executed: &[String], needle: &str) -> bool {
    executed.iter().any(|cmd| cmd.contains(needle))
}

fn count_commands(executed: &[String], needle: &str) -> usize {
    executed.iter().filter(|cmd| cmd.contains(needle)).count()
}

fn command_pos(executed: &[String], needle: &str) -> Option<usize> {
    executed.iter().position(|cmd| cmd.contains(needle))
}

fn command_rpos(executed: &[String], needle: &str) -> Option<usize> {
    executed.iter().rposition(|cmd| cmd.contains(needle))
}

fn issue_ids(issues: &[Issue]) -> Vec<&str> {
    issues.iter().map(|i| i.id.as_str()).collect()
}

fn find_issue<'a>(issues: &'a [Issue], id: &str) -> &'a Issue {
    issues
        .iter()
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("expected issue '{id}' in {issues:?}"))
}

/// Mock where the first query for `pattern` returns `initial` and the second
/// (used by registry backup) fails.
fn backup_fail_mock(pattern: &str, initial: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(pattern, initial);
    mock.add_response_after(pattern, pattern, CmdOutput::failed(1, "FEHLER"));
    mock
}

// ---------------------------------------------------------------------------
// Registry.pol (PReg) & hosts pure parsers
// ---------------------------------------------------------------------------

#[test]
fn preg_parser_matches_case_insensitively_and_ignores_disabled_or_deleted_entries() {
    let (one, zero) = (1u32.to_le_bytes(), 0u32.to_le_bytes());
    let wsus = utf16le_z_bytes("http://wsus.corp:8530");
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
    for (case, key, value, expected) in [
        ("mixed-case DWORD 1", WU_AU_POLICY_KEY, "NoAutoUpdate", true),
        (
            "disabled DWORD 0",
            WU_POLICY_KEY,
            "DisableWindowsUpdateAccess",
            false,
        ),
        (
            "deleted via **del.",
            WU_POLICY_KEY,
            "SetDisableUXWUAccess",
            false,
        ),
        ("different key", WU_AU_POLICY_KEY, "UseWUServer", false),
        ("REG_SZ string", WU_POLICY_KEY, "WUServer", true),
    ] {
        assert_eq!(is_value_set_in_preg(&pol, key, value), expected, "{case}");
    }

    assert!(parse_preg(b"not a preg file").is_empty());
    assert!(!is_value_set_in_preg(
        b"PReg\x01\x00\x00\x00[\x00",
        WU_AU_POLICY_KEY,
        "NoAutoUpdate"
    ));
}

#[test]
fn the_real_hosts_file_blocks_the_update_front_end_and_a_revocation_server() {
    let blocks = hosts_blocks(&decode_output(HOSTS));
    let hosts: Vec<&str> = blocks
        .iter()
        .flat_map(|b| b.hosts.iter().map(String::as_str))
        .collect();
    assert_eq!(
        hosts,
        ["ocsp.digicert.com", "fe3.delivery.mp.microsoft.com"]
    );
}

#[test]
fn telemetry_blocks_are_a_choice_not_a_fault() {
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
}

#[test]
fn unblock_hosts_preserves_bom_bytes_line_endings_and_other_names() {
    for (label, original, expected) in [
        (
            "utf8 BOM, CRLF, and mixed names",
            "\u{feff}127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n# comment\r\n".as_bytes(),
            "\u{feff}127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n0.0.0.0 mine.example\r\n# comment\r\n".as_bytes(),
        ),
        (
            "raw windows-1252 bytes and mixed EOLs",
            b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com".as_slice(),
            b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com".as_slice(),
        ),
        (
            "last line without terminator",
            b"127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example".as_slice(),
            b"127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example\r\n0.0.0.0 mine.example".as_slice(),
        ),
    ] {
        let fixed = unblock_hosts(original);
        assert_eq!(fixed, expected, "{label}");
        assert!(hosts_blocks(&String::from_utf8_lossy(&fixed)).is_empty(), "{label}");
    }
}

// ---------------------------------------------------------------------------
// Healthy baseline & not_checked reporting
// ---------------------------------------------------------------------------

async fn notes_after(name: &str, mock: MockCommandRunner) -> Vec<String> {
    let dir = sandbox(name);
    let m = module(mock, dir.path(), b"127.0.0.1 localhost\r\n");
    m.not_checked.push("From the scan before.");
    m.scan(None).await.unwrap();
    m.not_checked()
}

#[tokio::test]
async fn healthy_pc_raises_no_issues_and_clears_previous_not_checked_notes() {
    let dir = sandbox("healthy");
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    healthy(&mock);
    let m = module(mock, dir.path(), b"127.0.0.1 localhost\r\n");
    m.not_checked.push("From the scan before.");
    let issues = m.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(m.not_checked().is_empty(), "{:?}", m.not_checked());
}

/// #338: checks that could not be queried are reported via `not_checked()`.
#[tokio::test]
async fn what_could_not_be_asked_is_told_to_the_window() {
    let refused = || CmdOutput::failed(5, "Access is denied.");

    // 1. No service list, registry refuses, and WMI silent.
    let mock = MockCommandRunner::new();
    mock.add_response("query type=", refused());
    mock.add_response("reg.exe", refused());
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    assert_eq!(
        notes_after("unasked", mock).await,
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

    // 2. Standalone PC whose policies and registry keys cannot be read.
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    add_standalone_membership(&mock);
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_ps_checks(&mock);
    mock.add_response("reg.exe", refused());
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    assert_eq!(
        notes_after("policies_unread", mock).await,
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

    // 3. Defender policy set, neither Defender nor AV product list answers.
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    mock.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
    mock.add_response(
        "Get-MpComputerStatus",
        CmdOutput::ok(
            "MP|FAILED|HRESULT 0x80041010,Get-MpComputerStatus\r\nAV|FAILED|HRESULT 0x8004100e,Get-CimInstance\r\n",
        ),
    );
    healthy(&mock);
    assert_eq!(
        notes_after("defender_unknown", mock).await,
        [DEFENDER_POLICY_NOT_CHECKED]
    );
}

#[tokio::test]
async fn silent_skips_in_services_defender_and_hosts_report_not_checked() {
    let dir = sandbox("m14_not_checked");
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    add_standalone_membership(&mock);
    mock.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
    add_healthy_reg_checks(&mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    // No mock for `sc.exe qc` or `Get-MpComputerStatus`; hosts file missing.
    let m = TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        dir.path().join("missing_hosts_file"),
        dir.path().join("Registry.pol"),
        dir.path().join("backups"),
    );
    let issues = m.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    let notes = m.not_checked();
    for expected in [
        CORE_SERVICES_NOT_CHECKED,
        DEFENDER_POLICY_NOT_CHECKED,
        HOSTS_NOT_CHECKED,
    ] {
        assert!(notes.iter().any(|n| n == expected), "{expected}: {notes:?}");
    }
}

// ---------------------------------------------------------------------------
// Core services: scan, sc config fix, readback & registry-repaired services
// ---------------------------------------------------------------------------

#[tokio::test]
async fn core_service_scan_sets_selection_benefit_and_restart_steps() {
    let dir = sandbox("svc_scan");
    let mock = MockCommandRunner::new();
    mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)));
    mock.add_response("qc WSearch", CmdOutput::ok(sc_qc_output("WSearch", 4)));
    healthy(&mock);
    let issues = module(mock, dir.path(), b"").scan(None).await.unwrap();
    assert_eq!(issues.len(), 2, "{issues:?}");

    let dhcp = find_issue(&issues, "tweak_svc_dhcp");
    assert_eq!(dhcp.severity, Severity::Critical);
    assert!(dhcp.is_selected);
    assert_eq!(dhcp.benefit, Some(RepairBenefit::Internet));
    assert!(dhcp.fix_steps.iter().any(|s| s == "net start Dhcp"));

    let search = find_issue(&issues, "tweak_svc_wsearch");
    assert!(!search.is_selected, "often switched off on purpose");
    assert_eq!(search.benefit, Some(RepairBenefit::WindowsParts));
    assert!(search.fix_steps.iter().any(|s| s == "net start WSearch"));

    // auto_restart_services = false omits `net start`.
    let mock_no_restart = MockCommandRunner::new();
    mock_no_restart.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)));
    healthy(&mock_no_restart);
    let issues = module_with_config(
        mock_no_restart,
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
        find_issue(&issues, "tweak_svc_dhcp").fix_steps,
        ["sc config Dhcp start= auto"]
    );
}

#[tokio::test]
async fn service_repair_configures_reads_back_and_respects_auto_restart() {
    const WITH_START: &[&str] = &[
        "sc.exe config Dhcp start= auto",
        "sc.exe qc Dhcp",
        "net.exe start Dhcp",
        "sc.exe query Dhcp",
    ];
    const WITHOUT_START: &[&str] = &["sc.exe config Dhcp start= auto", "sc.exe qc Dhcp"];

    let dir = sandbox("svcfix");
    let mut messages = Vec::new();
    for (label, auto_restart, net_start, query_state) in [
        (
            "running after net start",
            true,
            Some(CmdOutput::ok("")),
            Some(4),
        ),
        (
            "stays stopped after net start",
            true,
            Some(CmdOutput::failed(2, "error")),
            Some(1),
        ),
        ("auto_restart_services disabled", false, None, None),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "config Dhcp",
            CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
        );
        mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
        if let Some(net_out) = net_start {
            mock.add_response("net.exe", net_out);
        }
        if let Some(state) = query_state {
            mock.add_response("query Dhcp", CmdOutput::ok(sc_query_output("Dhcp", state)));
        }
        let m = module_with_config(
            mock.clone(),
            dir.path(),
            b"",
            ModuleConfig {
                auto_backup_registry: false,
                auto_restart_services: auto_restart,
                ..ModuleConfig::default()
            },
        );
        let msg = m.fix("tweak_svc_dhcp", None).await.unwrap();
        let expected = if auto_restart {
            WITH_START
        } else {
            WITHOUT_START
        };
        assert_eq!(mock.executed(), expected, "{label}");
        messages.push(msg);
    }

    // Running, stopped-after-start, and skipped-start produce distinct outcomes.
    assert_ne!(messages[0], messages[1]);
    assert_ne!(messages[0], messages[2]);
    assert_ne!(messages[1], messages[2]);
}

#[tokio::test]
async fn fix_service_rejects_unverified_or_errored_start_type_readback() {
    let dir = sandbox("svcfix_verify");
    for (label, qc_out) in [
        ("still disabled", CmdOutput::ok(sc_qc_output("Dhcp", 4))),
        (
            "access denied",
            CmdOutput::with_output(5, "[SC] OpenService FAILED 5: Access is denied.", ""),
        ),
        (
            "rpc unavailable",
            CmdOutput::failed(1722, "RPC server unavailable"),
        ),
        (
            "missing start_type on exit 0",
            CmdOutput::ok("SERVICE_NAME: Dhcp\r\n"),
        ),
        (
            "service disappeared (1060)",
            CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "not installed"),
        ),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "config Dhcp",
            CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
        );
        mock.add_response("qc Dhcp", qc_out);
        let res = module(mock.clone(), dir.path(), b"")
            .fix("tweak_svc_dhcp", None)
            .await;
        assert!(res.is_err(), "{label}");
        assert_eq!(
            mock.executed(),
            ["sc.exe config Dhcp start= auto", "sc.exe qc Dhcp"],
            "{label}: must not attempt net start on unverified config"
        );
    }
}

#[tokio::test]
async fn service_scan_flags_access_denied_as_not_checked_but_ignores_1060() {
    for (label, svc, qc_out, expect_not_checked) in [
        (
            "access denied (5)",
            "Dhcp",
            CmdOutput::with_output(5, "[SC] OpenService FAILED 5: Access is denied.", ""),
            true,
        ),
        (
            "not installed (1060)",
            "WSearch",
            CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "not installed"),
            false,
        ),
    ] {
        let dir = sandbox(svc);
        let mock = MockCommandRunner::new();
        services_listed(&mock);
        mock.add_response(format!("qc {svc}"), qc_out);
        healthy(&mock);
        let m = module(mock, dir.path(), b"");
        assert!(m.scan(None).await.unwrap().is_empty(), "{label}");
        assert_eq!(
            m.not_checked()
                .iter()
                .any(|n| n == CORE_SERVICES_NOT_CHECKED),
            expect_not_checked,
            "{label}: {:?}",
            m.not_checked()
        );
    }
}

/// Elevated, `OpenService` with `SERVICE_CHANGE_CONFIG` was refused for these
/// six on Windows 11 Pro 25H2 (26200) and granted for the other 18 (#184).
#[test]
fn the_services_sc_config_may_not_change_are_repaired_in_the_registry() {
    let in_registry: Vec<&CoreService> = CORE_SERVICES
        .iter()
        .filter(|svc| svc.start_in_registry)
        .collect();
    let names: Vec<&str> = in_registry.iter().map(|svc| svc.name).collect();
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
    assert!(
        in_registry
            .iter()
            .all(|svc| svc.restore != StartMode::DelayedAuto)
    );
}

/// `reg query HKLM\SYSTEM\CurrentControlSet\Services\<service> /v Start`
/// constructed from the real `SvcHostSplitThresholdInKB` capture.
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

#[tokio::test]
async fn a_service_sc_config_may_not_change_is_offered_unticked_until_a_restart() {
    let dir = sandbox("svc_registry_scan");
    let mock = MockCommandRunner::new();
    mock.add_response("qc Dnscache", CmdOutput::ok(sc_qc_output("Dnscache", 4)));
    mock.add_response("qc msiserver", CmdOutput::ok(sc_qc_output("msiserver", 4)));
    healthy(&mock);
    let issues = backing_up(mock, dir.path()).scan(None).await.unwrap();
    assert_eq!(
        issue_ids(&issues),
        ["tweak_svc_dnscache", "tweak_svc_msiserver"]
    );

    let dns = &issues[0];
    assert_eq!(dns.severity, Severity::Critical);
    assert_eq!(dns.risk_score, RiskScore::High);
    assert!(dns.requires_reboot && !dns.is_selected && !dns.advice_only);
    assert_eq!(dns.benefit, Some(RepairBenefit::Internet));
    assert_eq!(dns.fix_steps.len(), 4);
    assert_eq!(
        dns.fix_steps[1],
        format!(r"reg add {SERVICES_KEY}\Dnscache /v Start /t REG_DWORD /d 2 /f")
    );
    assert_eq!(
        issues[1].fix_steps[1],
        format!(r"reg add {SERVICES_KEY}\msiserver /v Start /t REG_DWORD /d 3 /f")
    );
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
async fn a_service_sc_config_may_not_change_is_backed_up_set_in_the_registry_and_read_back() {
    let dir = sandbox("svc_registry_fix");
    let mock = dnscache_repair(CmdOutput::ok(""), 2);
    backing_up(mock.clone(), dir.path())
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();

    let query = format!(r"reg.exe query {SERVICES_KEY}\Dnscache /v Start");
    assert_eq!(
        mock.executed(),
        [
            query.clone(),
            query.clone(),
            format!(r"reg.exe add {SERVICES_KEY}\Dnscache /v Start /t REG_DWORD /d 2 /f"),
            query,
        ]
    );

    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, format!(r"{SERVICES_KEY}\Dnscache"));
    let text = read_utf16le_reg_backup(&backups[0].file_path);
    assert!(
        text.lines().any(|line| line == "\"Start\"=dword:00000004"),
        "{text}"
    );
}

struct RegValueFixCase {
    label: &'static str,
    mock: MockCommandRunner,
    use_backup: bool,
    expect_ok: bool,
    expect_add: bool,
}

async fn assert_reg_value_fix_cases(issue_id: &str, ram: Option<u64>, cases: Vec<RegValueFixCase>) {
    for case in cases {
        let dir = sandbox("reg_val_case");
        let mut m = if case.use_backup {
            backing_up(case.mock.clone(), dir.path())
        } else {
            module(case.mock.clone(), dir.path(), b"")
        };
        if let Some(bytes) = ram {
            m = m.with_ram(Arc::new(move || bytes));
        }
        let res = m.fix(issue_id, None).await;
        assert_eq!(res.is_ok(), case.expect_ok, "{}: {res:?}", case.label);
        let executed = case.mock.executed();
        assert_eq!(
            has_command(&executed, "reg.exe add"),
            case.expect_add,
            "{}: {executed:?}",
            case.label
        );
        if case.expect_ok && !case.expect_add {
            assert_eq!(executed.len(), 1, "{}: {executed:?}", case.label);
        }
        assert_eq!(backup_count(dir.path()), 0, "{}", case.label);
    }
}

#[tokio::test]
async fn registry_service_fix_enforces_backup_write_readback_and_noop_contracts() {
    let already_set = MockCommandRunner::new();
    already_set.add_response(r"Services\Dnscache /v Start", start_output("Dnscache", 2));
    let refused = CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert");

    assert_reg_value_fix_cases(
        "tweak_svc_dnscache",
        None,
        vec![
            RegValueFixCase {
                label: "reg add refused",
                mock: dnscache_repair(refused, 4),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegValueFixCase {
                label: "readback still disabled (4)",
                mock: dnscache_repair(CmdOutput::ok(""), 4),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegValueFixCase {
                label: "backup failure aborts before write",
                mock: backup_fail_mock(r"Services\Dnscache /v Start", start_output("Dnscache", 4)),
                use_backup: true,
                expect_ok: false,
                expect_add: false,
            },
            RegValueFixCase {
                label: "already Automatic in registry",
                mock: already_set,
                use_backup: false,
                expect_ok: true,
                expect_add: false,
            },
        ],
    )
    .await;
}

// ---------------------------------------------------------------------------
// Windows Update, Store, Domain/Entra & Local Group Policy
// ---------------------------------------------------------------------------

fn wu_policy_with(values: &[&str], au: &[&str]) -> String {
    let line = |name: &&str| format!("    {name}    REG_DWORD    0x1\r\n");
    let mut out = decode_output(WU_POLICY).replace(
        "0x1\r\n",
        &format!("0x1\r\n{}", values.iter().map(line).collect::<String>()),
    );
    if !au.is_empty() {
        out.push_str(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n{}\r\n",
            au.iter().map(line).collect::<String>()
        ));
    }
    out
}

#[test]
fn wu_policy_hits_match_expected_ids_severities_and_values() {
    type ExpectedHit<'a> = (&'static str, Severity, &'a [(&'static str, &'static str)]);

    let wsus_with_dnc = wu_policy_with(&[DO_NOT_CONNECT], &["UseWUServer"]).replacen(
        "0x1\r\n",
        "0x1\r\n    WUServer    REG_SZ    http://wsus.corp:8530\r\n",
        1,
    );

    let cases: [(&str, String, &[ExpectedHit<'static>]); 6] = [
        (
            "mixed active and inert values",
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    0x1\r\n    SetDisableUXWUAccess    REG_DWORD    0x0\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    UseWUServer    REG_DWORD    0x1\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n".to_string(),
            &[
                (
                    "tweak_policy_wsus",
                    Severity::Critical,
                    &[
                        (WU_POLICY_KEY, "WUServer"),
                        (WU_AU_POLICY_KEY, "UseWUServer"),
                    ],
                ),
                (
                    "tweak_policy_no_auto_update",
                    Severity::Warning,
                    &[(WU_AU_POLICY_KEY, "NoAutoUpdate")],
                ),
            ],
        ),
        (
            "WSUS address without UseWUServer is inert",
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n".to_string(),
            &[],
        ),
        (
            "SetDisableUXWUAccess alone is an Info hint",
            wu_policy_with(&["SetDisableUXWUAccess"], &[]),
            &[(
                WU_CHECK_HIDDEN,
                Severity::Info,
                &[(WU_POLICY_KEY, "SetDisableUXWUAccess")],
            )],
        ),
        (
            "DoNotConnect without WSUS server is inert",
            wu_policy_with(&[DO_NOT_CONNECT], &[]),
            &[],
        ),
        (
            "DoNotConnect attaches to WSUS finding",
            wsus_with_dnc,
            &[(
                "tweak_policy_wsus",
                Severity::Critical,
                &[
                    (WU_POLICY_KEY, "WUServer"),
                    (WU_AU_POLICY_KEY, "UseWUServer"),
                    (WU_POLICY_KEY, DO_NOT_CONNECT),
                ],
            )],
        ),
        (
            "DisableWindowsUpdateAccess stays Critical alongside UX hint",
            wu_policy_with(&["DisableWindowsUpdateAccess", "SetDisableUXWUAccess"], &[]),
            &[
                (
                    "tweak_policy_wu_blocked",
                    Severity::Critical,
                    &[(WU_POLICY_KEY, "DisableWindowsUpdateAccess")],
                ),
                (
                    WU_CHECK_HIDDEN,
                    Severity::Info,
                    &[(WU_POLICY_KEY, "SetDisableUXWUAccess")],
                ),
            ],
        ),
    ];

    for (label, reg_text, expected) in cases {
        let hits = policy_hits(&registry::parse_reg_query(&reg_text), &[], None);
        let actual: Vec<ExpectedHit<'_>> = hits
            .iter()
            .map(|h| (h.id, h.severity, h.values.as_slice()))
            .collect();
        assert_eq!(actual.as_slice(), expected, "{label}");
    }
}

#[test]
fn real_wu_policy_fixture_raises_nothing_and_driver_exclusion_tracks_value() {
    let wu = registry::parse_reg_query(&decode_output(WU_POLICY));
    assert!(policy_hits(&wu, &[], None).is_empty());
    assert!(drivers_excluded_from_updates(&wu));

    for (data, expected) in [("0x1", true), ("0x0", false)] {
        let keys = registry::parse_reg_query(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    {data}\r\n"
        ));
        assert_eq!(drivers_excluded_from_updates(&keys), expected, "{data}");
    }
    assert!(!drivers_excluded_from_updates(&[]));
}

#[tokio::test]
async fn the_check_for_updates_hint_is_cleared_by_removing_its_value() {
    let dir = sandbox("wu_check_hidden");
    let mock = MockCommandRunner::new();
    mock.add_response(
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(wu_policy_with(&["SetDisableUXWUAccess"], &[])),
    );
    mock.add_response_after(
        "reg.exe delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    healthy(&mock);
    let m = module(mock.clone(), dir.path(), b"");

    let issues = m.scan(None).await.unwrap();
    assert_eq!(issue_ids(&issues), [WU_CHECK_HIDDEN]);
    assert_eq!(issues[0].severity, Severity::Info);
    assert_eq!(issues[0].benefit, None);
    assert!(!issues[0].is_selected && !issues[0].advice_only);
    assert_eq!(
        issues[0].fix_steps,
        [format!(
            "reg delete \"{WU_POLICY_KEY}\" /v SetDisableUXWUAccess /f"
        )]
    );

    m.fix(WU_CHECK_HIDDEN, None).await.unwrap();
    let deletes: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("reg.exe delete"))
        .collect();
    assert_eq!(
        deletes,
        [format!(
            "reg.exe delete {WU_POLICY_KEY} /v SetDisableUXWUAccess /f"
        )]
    );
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
fn the_constructed_edition_answer_reads_like_the_capture() {
    let out = edition_output("Enterprise");
    let keys = registry::parse_reg_query(&out.stdout);
    let value = registry::find(&keys, CURRENT_VERSION_KEY, "EditionID").unwrap();
    assert_eq!(
        (value.kind.as_str(), value.data.as_str()),
        ("REG_SZ", "Enterprise")
    );
    let store = registry::parse_reg_query(&store_policy(true));
    assert!(is_on(&store, STORE_POLICY_KEY, "RemoveWindowsStore"));
    assert!(is_on(&store, STORE_POLICY_KEY, "DisableStoreApps"));
}

#[test]
fn store_policies_apply_only_on_supported_editions_with_exact_values() {
    let store_only = registry::parse_reg_query(&store_policy(false));
    for edition in [
        None,
        Some("Core"),
        Some("CoreN"),
        Some("Professional"),
        Some("ProfessionalN"),
        Some("ProfessionalEducation"),
        Some("ProfessionalWorkstation"),
    ] {
        assert!(
            policy_hits(&[], &store_only, edition).is_empty(),
            "{edition:?}"
        );
    }

    for edition in [
        "Enterprise",
        "EnterpriseS",
        "Education",
        "EducationN",
        "IoTEnterprise",
        "IoTEnterpriseS",
    ] {
        let hits = policy_hits(&[], &store_only, Some(edition));
        assert_eq!(hits.len(), 1, "{edition}");
        assert_eq!(hits[0].id, "tweak_policy_store_off", "{edition}");
        assert_eq!(hits[0].severity, Severity::Warning, "{edition}");
        assert_eq!(
            hits[0].values,
            [(STORE_POLICY_KEY, "RemoveWindowsStore")],
            "{edition}"
        );
    }

    let store_and_apps = registry::parse_reg_query(&store_policy(true));
    let hits = policy_hits(&[], &store_and_apps, Some("Education"));
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].values,
        [
            (STORE_POLICY_KEY, "RemoveWindowsStore"),
            (STORE_POLICY_KEY, "DisableStoreApps"),
        ]
    );
    assert_ne!(
        hits[0].description,
        policy_hits(&[], &store_only, Some("Enterprise"))[0].description
    );
}

#[tokio::test]
async fn store_policy_scan_depends_on_windows_edition() {
    for (label, edition, expected_ids) in [
        ("store_pro", Some("Professional"), &[][..]),
        ("store_unknown", None, &[][..]),
        (
            "store_enterprise",
            Some("Enterprise"),
            &["tweak_policy_store_off"][..],
        ),
    ] {
        let dir = sandbox(label);
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("query {STORE_POLICY_KEY}"),
            CmdOutput::ok(store_policy(false)),
        );
        if let Some(edition) = edition {
            mock.add_response("/v EditionID", edition_output(edition));
        }
        healthy(&mock);
        let issues = module(mock.clone(), dir.path(), b"")
            .scan(None)
            .await
            .unwrap();
        assert_eq!(issue_ids(&issues), expected_ids, "{label}");
        assert!(
            mock.executed().contains(&format!(
                r"reg.exe query {CURRENT_VERSION_KEY} /v EditionID"
            )),
            "{label}: {:?}",
            mock.executed()
        );
        if let Some(issue) = issues.first() {
            assert!(!issue.is_selected, "{label}");
            assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts), "{label}");
        }
    }
}

#[tokio::test]
async fn the_store_policy_repair_reads_the_edition_too() {
    let dir = sandbox("store_fix");
    let mock = MockCommandRunner::new();
    mock.add_response(
        format!("query {STORE_POLICY_KEY}"),
        CmdOutput::ok(store_policy(false)),
    );
    mock.add_response_after(
        "reg.exe delete",
        format!("query {STORE_POLICY_KEY}"),
        CmdOutput::with_output(1, "", "FEHLER"),
    );
    mock.add_response("/v EditionID", edition_output("Enterprise"));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));

    module(mock.clone(), dir.path(), b"")
        .fix("tweak_policy_store_off", None)
        .await
        .unwrap();
    let executed = mock.executed();
    assert!(executed.contains(&format!(
        r"reg.exe query {CURRENT_VERSION_KEY} /v EditionID"
    )));
    assert!(executed.contains(&format!(
        "reg.exe delete {STORE_POLICY_KEY} /v RemoveWindowsStore /f"
    )));
}

#[test]
fn parse_entra_joined_reads_real_dsregcmd_fixture_and_variants() {
    let not_joined = decode_output(DSREGCMD_STATUS);
    for (label, input, expected) in [
        ("real fixture (not joined)", not_joined.clone(), Some(false)),
        (
            "AzureAdJoined YES",
            not_joined.replace("AzureAdJoined : NO", "AzureAdJoined : YES"),
            Some(true),
        ),
        (
            "EnterpriseJoined YES",
            not_joined.replace("EnterpriseJoined : NO", "EnterpriseJoined : YES"),
            Some(true),
        ),
        (
            "WorkplaceJoined YES is not a join",
            not_joined.replace("WorkplaceJoined : NO", "WorkplaceJoined : YES"),
            Some(false),
        ),
        ("empty output", String::new(), None),
        ("error message", "Access is denied.".to_string(), None),
        (
            "unrecognized field value",
            not_joined.replace("AzureAdJoined : NO", "AzureAdJoined : UNKNOWN"),
            None,
        ),
    ] {
        assert_eq!(parse_entra_joined(&input), expected, "{label}");
    }
}

#[tokio::test]
async fn domain_and_entra_membership_gate_policy_findings() {
    struct MembershipCase {
        label: &'static str,
        domain: Option<&'static str>,
        dsregcmd: Option<CmdOutput>,
        expect_wsus: bool,
        expect_unknown_note: bool,
    }

    let not_joined = decode_output(DSREGCMD_STATUS);
    let entra_joined = not_joined.replace("AzureAdJoined : NO", "AzureAdJoined : YES");
    let cases = [
        MembershipCase {
            label: "standalone_pc",
            domain: Some("False"),
            dsregcmd: Some(CmdOutput::ok(not_joined.clone())),
            expect_wsus: true,
            expect_unknown_note: false,
        },
        MembershipCase {
            label: "domain_joined",
            domain: Some("True"),
            dsregcmd: Some(CmdOutput::ok(not_joined.clone())),
            expect_wsus: false,
            expect_unknown_note: false,
        },
        MembershipCase {
            label: "domain_unknown",
            domain: None,
            dsregcmd: Some(CmdOutput::ok(not_joined)),
            expect_wsus: false,
            expect_unknown_note: true,
        },
        MembershipCase {
            label: "entra_joined",
            domain: Some("False"),
            dsregcmd: Some(CmdOutput::ok(entra_joined)),
            expect_wsus: false,
            expect_unknown_note: false,
        },
        MembershipCase {
            label: "dsregcmd_missing",
            domain: Some("False"),
            dsregcmd: None,
            expect_wsus: false,
            expect_unknown_note: true,
        },
        MembershipCase {
            label: "dsregcmd_failed",
            domain: Some("False"),
            dsregcmd: Some(CmdOutput::failed(5, "Access denied")),
            expect_wsus: false,
            expect_unknown_note: true,
        },
        MembershipCase {
            label: "dsregcmd_empty",
            domain: Some("False"),
            dsregcmd: Some(CmdOutput::ok("")),
            expect_wsus: false,
            expect_unknown_note: true,
        },
    ];

    for case in cases {
        let dir = sandbox(case.label);
        let mock = MockCommandRunner::new();
        if let Some(status) = case.dsregcmd {
            mock.add_response("dsregcmd.exe", status);
        }
        if let Some(answer) = case.domain {
            mock.add_response("PartOfDomain", CmdOutput::ok(format!("{answer}\r\n")));
        }
        mock.add_response(
            format!("query {WU_POLICY_KEY}"),
            reg_output(
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.corp:8530\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    UseWUServer    REG_DWORD    0x1",
            ),
        );
        add_healthy_extra_checks(&mock);
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

        let m = module(mock, dir.path(), b"");
        let issues = m.scan(None).await.unwrap();
        if case.expect_wsus {
            assert_eq!(
                find_issue(&issues, "tweak_policy_wsus").benefit,
                Some(RepairBenefit::Updates),
                "{}",
                case.label
            );
        } else {
            assert!(issues.is_empty(), "{}: {issues:?}", case.label);
        }
        assert_eq!(
            m.not_checked().iter().any(|n| n == MEMBERSHIP_NOT_KNOWN),
            case.expect_unknown_note,
            "{}: {:?}",
            case.label,
            m.not_checked()
        );
    }
}

#[tokio::test]
async fn local_group_policy_blocks_same_hive_deletion_and_isolates_hives() {
    struct LocalGpoCase {
        label: &'static str,
        issue_id: &'static str,
        reg_key: &'static str,
        value_name: &'static str,
        user_pol: bool,
        expect_blocked: bool,
    }

    let cases = [
        LocalGpoCase {
            label: "machine_wu_gpo",
            issue_id: "tweak_policy_no_auto_update",
            reg_key: WU_AU_POLICY_KEY,
            value_name: "NoAutoUpdate",
            user_pol: false,
            expect_blocked: true,
        },
        LocalGpoCase {
            label: "user_taskmgr_gpo",
            issue_id: POLICY_DISABLE_TASKMGR_ID,
            reg_key: HKCU_SYSTEM_POLICY_KEY,
            value_name: "DisableTaskMgr",
            user_pol: true,
            expect_blocked: true,
        },
        LocalGpoCase {
            label: "user_regedit_gpo",
            issue_id: POLICY_DISABLE_REGEDIT_ID,
            reg_key: HKCU_SYSTEM_POLICY_KEY,
            value_name: "DisableRegistryTools",
            user_pol: true,
            expect_blocked: true,
        },
        LocalGpoCase {
            label: "user_cmd_gpo",
            issue_id: POLICY_DISABLE_CMD_ID,
            reg_key: HKCU_WINDOWS_SYSTEM_POLICY_KEY,
            value_name: "DisableCMD",
            user_pol: true,
            expect_blocked: true,
        },
        // Cross-hive isolation: Machine\Registry.pol must not block an HKCU value.
        LocalGpoCase {
            label: "cross_hive_hkcu_allowed",
            issue_id: POLICY_DISABLE_TASKMGR_ID,
            reg_key: HKCU_SYSTEM_POLICY_KEY,
            value_name: "DisableTaskMgr",
            user_pol: false,
            expect_blocked: false,
        },
    ];

    let one = 1u32.to_le_bytes();
    for case in cases {
        let dir = sandbox(case.label);
        let mock = MockCommandRunner::new();
        let query_key = if case.reg_key == WU_AU_POLICY_KEY {
            WU_POLICY_KEY
        } else {
            case.reg_key
        };
        let full_key = registry::expand_hive(case.reg_key);
        let subkey = case.reg_key.split_once('\\').unwrap().1;
        mock.add_response(
            format!("query {query_key}"),
            reg_output(&format!(
                "{full_key}\r\n    {}    REG_DWORD    0x1",
                case.value_name
            )),
        );
        if !case.expect_blocked {
            mock.add_response("reg.exe delete", CmdOutput::ok(""));
            mock.add_response_after(
                "delete",
                format!("query {query_key}"),
                CmdOutput::with_output(1, "", "FEHLER"),
            );
        }
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));

        let pol = build_preg(&[(subkey, case.value_name, 4, &one)]);
        let mut m = module(mock.clone(), dir.path(), b"");
        if case.user_pol {
            let user_pol = dir.path().join("User_Registry.pol");
            std::fs::write(&user_pol, pol).unwrap();
            m = m.with_user_policy_path(user_pol);
        } else {
            std::fs::write(dir.path().join("Registry.pol"), pol).unwrap();
        }

        let res = m.fix(case.issue_id, None).await;
        let executed = mock.executed();
        assert_eq!(res.is_err(), case.expect_blocked, "{}: {res:?}", case.label);
        if case.expect_blocked {
            assert!(
                !has_command(&executed, "reg.exe delete"),
                "{}: {executed:?}",
                case.label
            );
        } else {
            assert!(
                executed.contains(&format!(
                    "reg.exe delete {} /v {} /f",
                    case.reg_key, case.value_name
                )),
                "{}: {executed:?}",
                case.label
            );
        }
    }
}

fn auto_updates_off(delete: CmdOutput, export: Option<CmdOutput>) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    if let Some(export_out) = export {
        if export_out.success {
            mock.add_written_file("reg.exe export", 2, "(exported registry key)");
        }
        mock.add_response("reg.exe export", export_out);
    }
    mock.add_response(
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(format!(
            "{}HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n\r\n",
            decode_output(WU_POLICY)
        )),
    );
    mock.add_response("reg.exe delete", delete);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock
}

#[tokio::test]
async fn policy_repair_with_backup_exports_before_delete_and_aborts_on_backup_failure() {
    // 1. Success path with auto_backup_registry = true.
    let dir = sandbox("policy_backup_ok");
    let mock = auto_updates_off(CmdOutput::ok(""), Some(CmdOutput::ok("")));
    mock.add_response_after(
        "delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    add_standalone_membership(&mock);
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let mod_backup = backing_up(mock.clone(), dir.path());
    let issues = mod_backup.scan(None).await.unwrap();
    let issue = find_issue(&issues, "tweak_policy_no_auto_update");
    assert_eq!(issue.fix_steps.len(), 2, "{:?}", issue.fix_steps);
    assert!(issue.fix_steps[0].starts_with("Back up "));

    mod_backup
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap();
    let executed = mock.executed();
    let export = command_pos(&executed, "reg.exe export").expect("export must run via runner");
    let delete = command_pos(&executed, "reg.exe delete").unwrap();
    assert!(export < delete, "{executed:?}");
    assert_eq!(backup_count(dir.path()), 1);

    // 2. Fail-closed path when reg.exe export fails: nothing deleted.
    let dir_fail = sandbox("policy_backup_fail");
    let mock_fail = auto_updates_off(
        CmdOutput::ok(""),
        Some(CmdOutput::with_output(1, "", "FEHLER")),
    );
    assert!(
        backing_up(mock_fail.clone(), dir_fail.path())
            .fix("tweak_policy_no_auto_update", None)
            .await
            .is_err()
    );
    assert!(!has_command(&mock_fail.executed(), "reg.exe delete"));
    assert_eq!(backup_count(dir_fail.path()), 0);
}

#[tokio::test]
async fn policy_repair_verifies_delete_and_readback_outcomes() {
    for (label, delete_out, cleared_after, expect_ok) in [
        ("delete and readback succeed", CmdOutput::ok(""), true, true),
        (
            "refused delete fails",
            CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"),
            false,
            false,
        ),
        (
            "policy still set on readback fails",
            CmdOutput::ok(""),
            false,
            false,
        ),
    ] {
        let dir = sandbox("policy_outcome");
        let mock = auto_updates_off(delete_out, None);
        if cleared_after {
            mock.add_response_after(
                "delete",
                format!("query {WU_POLICY_KEY}"),
                CmdOutput::ok(decode_output(WU_POLICY)),
            );
        }
        let res = module(mock.clone(), dir.path(), b"")
            .fix("tweak_policy_no_auto_update", None)
            .await;
        assert_eq!(res.is_ok(), expect_ok, "{label}: {res:?}");
        let executed = mock.executed();
        assert!(executed.contains(&format!(
            "reg.exe delete {WU_AU_POLICY_KEY} /v NoAutoUpdate /f"
        )));
        assert!(!has_command(&executed, "reg.exe export"));
        assert_eq!(backup_count(dir.path()), 0);
    }
}

// ---------------------------------------------------------------------------
// Hosts file repair (BOM, raw bytes, backup, write-failure & read-only safety)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hosts_repair_backs_up_and_unblocks_preserving_bom_and_raw_bytes() {
    let single_backup_bytes = |dir: &Path| {
        let backups: Vec<_> = std::fs::read_dir(dir.join("backups"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(backups.len(), 1);
        std::fs::read(&backups[0]).unwrap()
    };

    // 1. Real Windows hosts capture: UTF-8 BOM and telemetry entries preserved.
    let dir = sandbox("hostsfix");
    module(MockCommandRunner::with_default_success(), dir.path(), HOSTS)
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap();

    let after = std::fs::read(dir.path().join("hosts")).unwrap();
    assert!(after.starts_with(&[0xEF, 0xBB, 0xBF]), "BOM kept");
    let after_str = String::from_utf8_lossy(&after);
    assert!(hosts_blocks(&after_str).is_empty());
    let body = after_str.strip_prefix('\u{feff}').unwrap_or(&after_str);
    assert!(
        body.lines()
            .any(|line| line.trim() == "0.0.0.0 vortex.data.microsoft.com")
    );
    assert!(!dir.path().join("hosts.winmedic-tmp").exists());
    assert_eq!(single_backup_bytes(dir.path()), HOSTS);

    // 2. Windows-1252 bytes and mixed EOLs: exact byte-for-byte preservation.
    let dir_bytes = sandbox("hostsbytes");
    let original: &[u8] = b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    let expected: &[u8] = b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    module(
        MockCommandRunner::with_default_success(),
        dir_bytes.path(),
        original,
    )
    .fix("tweak_hosts_blocks_windows", None)
    .await
    .unwrap();

    assert_eq!(
        std::fs::read(dir_bytes.path().join("hosts")).unwrap(),
        expected
    );
    assert!(!dir_bytes.path().join("hosts.winmedic-tmp").exists());
    assert_eq!(single_backup_bytes(dir_bytes.path()), original);
}

#[tokio::test]
async fn hosts_repair_leaves_file_unchanged_when_temp_write_fails() {
    let dir = sandbox("hostsnowrite");
    std::fs::create_dir(dir.path().join("hosts.winmedic-tmp")).unwrap();
    let err = module(MockCommandRunner::with_default_success(), dir.path(), HOSTS)
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap_err();
    assert!(err.contains(&dir.path().join("backups").display().to_string()));
    assert_eq!(std::fs::read(dir.path().join("hosts")).unwrap(), HOSTS);
    assert_eq!(
        std::fs::read_dir(dir.path().join("backups"))
            .unwrap()
            .count(),
        1
    );
}

#[tokio::test]
async fn hosts_repair_handles_read_only_file_and_restores_attribute_on_rename_failure() {
    // 1. Read-only hosts file is cleared before rename and replaced cleanly.
    let dir = sandbox("hostsreadonly_ok");
    let hosts_path = dir.path().join("hosts");
    let m = module(MockCommandRunner::with_default_success(), dir.path(), HOSTS);
    set_read_only(&hosts_path, true);
    m.fix("tweak_hosts_blocks_windows", None).await.unwrap();
    assert!(
        hosts_blocks(&String::from_utf8_lossy(
            &std::fs::read(&hosts_path).unwrap()
        ))
        .is_empty()
    );
    assert!(!dir.path().join("hosts.winmedic-tmp").exists());

    // 2. Rename failure removes temp file and restores FILE_ATTRIBUTE_READONLY.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;

        let dir_fail = sandbox("hostsreadonly_fail");
        let locked_path = dir_fail.path().join("hosts");
        let m_fail = module(
            MockCommandRunner::with_default_success(),
            dir_fail.path(),
            HOSTS,
        );
        set_read_only(&locked_path, true);

        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&locked_path)
            .unwrap();

        assert!(
            m_fail
                .fix("tweak_hosts_blocks_windows", None)
                .await
                .is_err()
        );
        assert!(
            std::fs::metadata(&locked_path)
                .unwrap()
                .permissions()
                .readonly()
        );
        assert_eq!(std::fs::read(&locked_path).unwrap(), HOSTS);
        assert!(!dir_fail.path().join("hosts.winmedic-tmp").exists());

        drop(_lock);
        set_read_only(&locked_path, false);
    }
}

fn set_read_only(path: &Path, read_only: bool) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(read_only);
    std::fs::set_permissions(path, permissions).unwrap();
}

// ---------------------------------------------------------------------------
// Microsoft Defender policy & status
// ---------------------------------------------------------------------------

fn defender_switched_off() -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n{}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\r\n    DisableRealtimeMonitoring    REG_DWORD    0x1\r\n    DisableBehaviorMonitoring    REG_DWORD    0x0\r\n\r\n",
        decode_output(DEFENDER_POLICY).trim_end()
    )
}

fn defender_off_status() -> String {
    decode_output(DEFENDER_STATUS).replace("MP|True", "MP|False")
}

#[test]
fn parse_defender_status_handles_real_fixture_other_av_and_failures() {
    for (label, raw, expected) in [
        (
            "real fixture (on and alone)",
            decode_output(DEFENDER_STATUS),
            DefenderStatus {
                realtime_on: true,
                ..DefenderStatus::default()
            },
        ),
        (
            "active and inactive third-party AV",
            format!(
                "{}AV|266240|{{17AD7D40-BA12-9C46-7131-94903A54AD8B}}|Avast Antivirus\r\nAV|262144|{{00000000-0000-0000-0000-000000000001}}|Old Antivirus\r\n",
                defender_off_status()
            ),
            DefenderStatus {
                realtime_on: false,
                other_antivirus: vec!["Avast Antivirus".to_string()],
                ..DefenderStatus::default()
            },
        ),
        (
            "MP query failure",
            "MP|FAILED|HRESULT 0x800106ba".to_string(),
            DefenderStatus {
                realtime_on: false,
                realtime_failed: true,
                ..DefenderStatus::default()
            },
        ),
    ] {
        assert_eq!(parse_defender_status(&raw), expected, "{label}");
    }
}

#[test]
fn defender_policy_hit_matches_only_enabled_disabling_values() {
    assert!(
        defender_policy_hit(&registry::parse_reg_query(&decode_output(DEFENDER_POLICY))).is_none()
    );
    let hit = defender_policy_hit(&registry::parse_reg_query(&defender_switched_off())).unwrap();
    assert_eq!(hit.id, DEFENDER_OFF);
    assert_eq!(
        hit.values,
        [
            (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
            (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring"),
        ]
    );
}

#[tokio::test]
async fn defender_policy_scan_depends_on_protection_status() {
    let other_av = format!(
        "{}AV|266240|{{17AD7D40-BA12-9C46-7131-94903A54AD8B}}|Avast Antivirus\r\n",
        defender_off_status()
    );
    for (label, status, expected_severity) in [
        ("defender_off", defender_off_status(), Some(Severity::Critical)),
        (
            "defender_both_failed",
            "MP|FAILED|HRESULT 0x80041010,Get-MpComputerStatus\r\nAV|FAILED|HRESULT 0x8004100e,Get-CimInstance\r\n".to_string(),
            None,
        ),
        (
            "defender_no_av_list",
            "MP|False\r\nAV|FAILED|HRESULT 0x8004100e,Get-CimInstance\r\n".to_string(),
            Some(Severity::Warning),
        ),
        (
            "defender_silent_empty_av_list",
            "MP|FAILED|HRESULT 0x800106ba,Get-MpComputerStatus\r\n".to_string(),
            Some(Severity::Critical),
        ),
        ("defender_realtime_on", decode_output(DEFENDER_STATUS), None),
        ("defender_other_av_active", other_av, None),
    ] {
        let dir = sandbox(label);
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("query {DEFENDER_POLICY_KEY}"),
            CmdOutput::ok(defender_switched_off()),
        );
        mock.add_response("Get-MpComputerStatus", CmdOutput::ok(status));
        healthy(&mock);

        let issues = module(mock, dir.path(), b"").scan(None).await.unwrap();
        match expected_severity {
            None => assert!(issues.is_empty(), "{label}: {issues:?}"),
            Some(severity) => {
                let issue = find_issue(&issues, DEFENDER_OFF);
                assert_eq!(issue.severity, severity, "{label}");
                assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts), "{label}");
                if label == "defender_off" {
                    let refresh = issue
                        .fix_steps
                        .iter()
                        .position(|s| s == "gpupdate /target:computer /force")
                        .unwrap();
                    assert!(issue.fix_steps[..refresh].iter().all(|s| s.starts_with("reg delete")));
                    assert_eq!(refresh + 2, issue.fix_steps.len());
                }
            }
        }
    }
}

fn defender_repair(after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
    mock.add_response_after(
        "delete",
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(decode_output(DEFENDER_POLICY)),
    );
    mock.add_response("Get-MpComputerStatus", CmdOutput::ok(defender_off_status()));
    mock.add_response_after(
        "gpupdate.exe /target:computer /force",
        "Get-MpComputerStatus",
        CmdOutput::ok(after),
    );
    mock.add_response("gpupdate.exe", CmdOutput::ok(""));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock
}

#[tokio::test]
async fn defender_repair_deletes_policies_refreshes_and_verifies_realtime_protection() {
    for (label, after_status, expect_ok) in [
        ("comes back on", decode_output(DEFENDER_STATUS), true),
        ("stays off", defender_off_status(), false),
    ] {
        let dir = sandbox("defender_fix");
        let mock = defender_repair(after_status);
        let res = module(mock.clone(), dir.path(), b"")
            .with_defender_wait(Duration::ZERO)
            .fix(DEFENDER_OFF, None)
            .await;
        assert_eq!(res.is_ok(), expect_ok, "{label}: {res:?}");

        let executed = mock.executed();
        let deletes: Vec<&String> = executed
            .iter()
            .filter(|c| c.starts_with("reg.exe delete"))
            .collect();
        assert_eq!(
            deletes,
            [
                &format!("reg.exe delete {DEFENDER_POLICY_KEY} /v DisableAntiSpyware /f"),
                &format!(
                    "reg.exe delete {DEFENDER_RTP_POLICY_KEY} /v DisableRealtimeMonitoring /f"
                ),
            ],
            "{label}"
        );
        let last_delete = command_rpos(&executed, "reg.exe delete").unwrap();
        let refresh = command_rpos(&executed, "gpupdate.exe").unwrap();
        let last_status = command_rpos(&executed, "Get-MpComputerStatus").unwrap();
        assert!(
            last_delete < refresh && refresh < last_status,
            "{executed:?}"
        );
    }
}

#[tokio::test]
async fn embedded_powershell_scripts_parse_without_errors() {
    let enable = enable_device_script(HPET);
    for (label, script) in [
        ("DEFENDER_STATUS_SCRIPT", DEFENDER_STATUS_SCRIPT),
        ("enable_device_script", enable.as_str()),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(script).await,
            0,
            "{label}"
        );
    }
}

// ---------------------------------------------------------------------------
// Core Windows devices
// ---------------------------------------------------------------------------

const HPET: &str = r"ACPI\PNP0103\2&DABA3FF&0";
const HVSERVICE: &str = r"ROOT\HVSERVICE\0000";
const NDIS_BUS: &str = r"ROOT\NDISVIRTUALBUS\0000";

fn pnp(problem: u32, instance_id: &str, name: &str, service: &str) -> PnpDevice {
    PnpDevice {
        problem,
        class: "System".to_string(),
        instance_id: instance_id.to_string(),
        name: name.to_string(),
        service: service.to_string(),
        driver: String::new(),
    }
}

fn dev_pc(hvservice: u32) -> Vec<PnpDevice> {
    vec![
        pnp(22, HPET, "Hochpräzisionsereigniszeitgeber", ""),
        pnp(
            hvservice,
            HVSERVICE,
            "Microsoft-Hypervisor-Dienst",
            "hvservice",
        ),
        pnp(
            28,
            r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005",
            "Brio 500",
            "",
        ),
        pnp(
            22,
            NDIS_BUS,
            "Enumerator für virtuelle NDIS-Netzwerkadapter",
            "NdisVirtualBus",
        ),
        pnp(28, r"ACPI\AMDI0204\2&DABA3FF&0", "", ""),
    ]
}

fn device_findings(issues: &[Issue]) -> Vec<&Issue> {
    issues
        .iter()
        .filter(|i| i.id.starts_with(DEVICE_ID_PREFIX))
        .collect()
}

#[test]
fn instance_ids_match_a_hardware_id_in_any_case() {
    for (id, expected) in [
        (HVSERVICE, true),
        (r"ROOT\hvservice\0000", true),
        (HPET, true),
        (r"acpi\pnp0103\0", true),
        (NDIS_BUS, true),
        (r"ROOT\NdisVirtualBus\0000", true),
        (r"ROOT\HVSERVICEX\0000", false),
        (r"ROOT\HVSERVICE", false),
        (r"ROOT\HVSERVICE\", false),
        (r"ACPI\PNP0103", false),
        (r"ACPI\PNP01030\0", false),
        (r"SWD\ROOT\HVSERVICE\0000", false),
        (r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005", false),
        ("", false),
    ] {
        assert_eq!(core_device(id).is_some(), expected, "{id}");
    }
}

#[test]
fn core_device_table_invariants_and_disabled_problem_gate() {
    let dir = sandbox("device_entries");
    let m = module(MockCommandRunner::new(), dir.path(), b"");
    for entry in CORE_DEVICES {
        assert_eq!(entry.known_fault, entry.breaks != NO_KNOWN_FAULT);
        let id = format!("{}\\0000", entry.hardware_id);
        let issue = m.device_issue(&pnp(22, &id, "x", ""), &[]).unwrap();
        assert_eq!(issue.is_selected, entry.known_fault, "{id}");
        assert_eq!(issue.benefit, Some(RepairBenefit::Devices));
        for problem in [0, 10, 28, 45] {
            assert!(m.device_issue(&pnp(problem, &id, "x", ""), &[]).is_none());
        }
    }
    let known: Vec<&str> = CORE_DEVICES
        .iter()
        .filter(|entry| entry.known_fault)
        .map(|entry| entry.hardware_id)
        .collect();
    assert_eq!(known, [r"ROOT\HVSERVICE"]);
}

async fn scan_devices(devices: Vec<PnpDevice>) -> Vec<Issue> {
    let dir = sandbox("devices_scan");
    let mock = MockCommandRunner::new();
    healthy(&mock);
    mock.set_devices(devices);
    module(mock, dir.path(), b"").scan(None).await.unwrap()
}

#[tokio::test]
async fn core_device_scan_reports_disabled_devices_with_expected_severity_and_selection() {
    let issues = scan_devices(dev_pc(22)).await;
    assert_eq!(device_findings(&issues).len(), 3, "{issues:?}");
    let hv = find_issue(&issues, &device_issue_id(HVSERVICE));
    assert_eq!(hv.severity, Severity::Warning);
    assert!(hv.is_selected && !hv.advice_only && !hv.requires_reboot);
    assert!(hv.technical_details.contains(HVSERVICE));

    for id in [HPET, NDIS_BUS] {
        let hint = find_issue(&issues, &device_issue_id(id));
        assert_eq!(hint.severity, Severity::Info);
        assert!(!hint.is_selected, "{id}");
    }

    let issues = scan_devices(dev_pc(0)).await;
    let ids: Vec<&str> = device_findings(&issues)
        .iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(ids, [device_issue_id(HPET), device_issue_id(NDIS_BUS)]);
}

#[tokio::test]
async fn the_devices_check_does_not_report_them_too() {
    use crate::modules::devices::DevicesModule;
    assert_eq!(remedy(DEVICE_DISABLED), Remedy::None);
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc(22));
    let issues = DevicesModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    for id in [HVSERVICE, HPET, NDIS_BUS] {
        assert!(
            !issues.iter().any(|i| i.technical_details.contains(id)),
            "{id}"
        );
    }
}

#[test]
fn the_dry_run_lists_the_backup_the_enable_and_the_check() {
    let dir = sandbox("device_steps");
    let hv = pnp(22, HVSERVICE, "Microsoft-Hypervisor-Dienst", "hvservice");
    let steps = module(MockCommandRunner::new(), dir.path(), b"")
        .device_issue(&hv, &[])
        .unwrap()
        .fix_steps;
    assert_eq!(steps.len(), 2);
    assert!(steps[0].contains(&enable_device_script(HVSERVICE)));

    let steps = backing_up(MockCommandRunner::new(), dir.path())
        .device_issue(&hv, &[])
        .unwrap()
        .fix_steps;
    assert_eq!(steps.len(), 3);
    assert!(steps[0].starts_with("Back up ConfigFlags of "));
    assert!(steps[0].contains(&format!(r"{ENUM_KEY}\{HVSERVICE}")));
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

#[tokio::test]
async fn a_disabled_device_is_backed_up_enabled_and_read_back() {
    let dir = sandbox("device_fix");
    let mock = hpet_repair(CmdOutput::ok(""), 0);
    backing_up(mock.clone(), dir.path())
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();

    let executed = mock.executed();
    let cfg_pos = command_pos(&executed, "/v ConfigFlags").unwrap();
    let enable_pos = command_pos(&executed, "Enable-PnpDevice").unwrap();
    assert!(cfg_pos < enable_pos, "{executed:?}");
    assert!(executed[enable_pos].contains(&format!("-InstanceId '{HPET}'")));

    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, format!(r"{ENUM_KEY}\{HPET}"));
    let text = read_utf16le_reg_backup(&backups[0].file_path);
    assert!(
        text.lines()
            .any(|line| line == "\"ConfigFlags\"=dword:00000001")
    );
}

#[tokio::test]
async fn device_repair_handles_refusal_non_zero_readback_and_backup_failure() {
    let backup_refused = MockCommandRunner::new();
    backup_refused.set_devices(dev_pc(22));
    backup_refused.add_response(
        "/v ConfigFlags",
        CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"),
    );

    let cases = [
        (
            "Enable-PnpDevice refused (real capture)",
            device_issue_id(HPET),
            hpet_repair(
                CmdOutput::with_output(1, "", decode_output(ENABLE_REFUSED)),
                22,
            ),
            false,
        ),
        (
            "device needs restart (problem 14)",
            device_issue_id(HPET),
            hpet_repair(CmdOutput::ok(""), NEEDS_RESTART),
            false,
        ),
        (
            "device fails to start (problem 10)",
            device_issue_id(HPET),
            hpet_repair(CmdOutput::ok(""), 10),
            false,
        ),
        (
            "backup failure aborts before Enable-PnpDevice",
            device_issue_id(HVSERVICE),
            backup_refused,
            true,
        ),
    ];

    for (label, issue_id, mock, use_backup) in cases {
        let dir = sandbox("device_fail");
        let m = if use_backup {
            backing_up(mock.clone(), dir.path())
        } else {
            module(mock.clone(), dir.path(), b"")
        };
        assert!(m.fix(&issue_id, None).await.is_err(), "{label}");
        assert_eq!(
            has_command(&mock.executed(), "Enable-PnpDevice"),
            !use_backup,
            "{label}: {:?}",
            mock.executed()
        );
        assert_eq!(backup_count(dir.path()), 0, "{label}");
    }
}

#[tokio::test]
async fn device_repair_skips_resolved_or_missing_devices_and_never_calls_pnputil() {
    let dir = sandbox("device_gone");
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc(0));
    let m = module(mock.clone(), dir.path(), b"");
    m.fix(&device_issue_id(HVSERVICE), None).await.unwrap();
    mock.set_devices(Vec::new());
    m.fix(&device_issue_id(HVSERVICE), None).await.unwrap();
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());

    let refused = decode_output(PNPUTIL_REFUSED);
    assert!(
        refused
            .lines()
            .any(|line| line.contains(r"ROOT\NdisVirtualBus\0000"))
    );
    let mock_pnp = hpet_repair(CmdOutput::ok(""), 0);
    mock_pnp.add_response("pnputil.exe", CmdOutput::with_output(1167, refused, ""));
    module(mock_pnp.clone(), dir.path(), b"")
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(!has_command(&mock_pnp.executed(), "pnputil"));
}

// ---------------------------------------------------------------------------
// SvcHostSplitThresholdInKB
// ---------------------------------------------------------------------------

const DEV_PC_RAM: u64 = 33_913_995_264;
const TUNED_THRESHOLD: u64 = 33_554_432;
const QUERY_THRESHOLD: &str =
    r"reg.exe query HKLM\SYSTEM\CurrentControlSet\Control /v SvcHostSplitThresholdInKB";

#[test]
fn keeps_services_grouped_matches_threshold_and_ram_boundaries() {
    const GB: u64 = 1024 * 1024 * 1024;
    let small = 3 * GB + 400 * 1024 * 1024;
    let exact_3_5_gb = DEFAULT_SPLIT_THRESHOLD_KB * 1024;

    for (label, threshold_kb, ram_bytes, expected) in [
        ("32 GB tuned", TUNED_THRESHOLD, DEV_PC_RAM, true),
        (
            "32 GB default",
            DEFAULT_SPLIT_THRESHOLD_KB,
            DEV_PC_RAM,
            false,
        ),
        ("4 GB Sandbox with 0", 0, 4_293_857_280, false),
        ("threshold equals RAM", DEV_PC_RAM / 1024, DEV_PC_RAM, false),
        (
            "3.4 GB default (#257)",
            DEFAULT_SPLIT_THRESHOLD_KB,
            small,
            false,
        ),
        ("2 GB default", DEFAULT_SPLIT_THRESHOLD_KB, 2 * GB, false),
        ("3.4 GB tuned (#257)", TUNED_THRESHOLD, small, false),
        ("unreadable RAM (0)", TUNED_THRESHOLD, 0, false),
        (
            "exact 3.5 GB default",
            DEFAULT_SPLIT_THRESHOLD_KB,
            exact_3_5_gb,
            false,
        ),
        ("exact 3.5 GB tuned", TUNED_THRESHOLD, exact_3_5_gb, true),
        ("4 GB tuned", TUNED_THRESHOLD, 4_293_857_280, true),
    ] {
        assert_eq!(
            keeps_services_grouped(threshold_kb, ram_bytes),
            expected,
            "{label}"
        );
    }
}

fn split_threshold_output(kb: u64) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
        ))
        .replace("0x380000", &format!("{kb:#x}")),
    )
}

#[tokio::test]
async fn split_threshold_scan_respects_ram_and_threshold_values() {
    const THREE_GB: u64 = 3 * 1024 * 1024 * 1024;

    for (label, ram_bytes, answer, expect_finding) in [
        (
            "32 GB tuned",
            DEV_PC_RAM,
            split_threshold_output(TUNED_THRESHOLD),
            true,
        ),
        (
            "32 GB default",
            DEV_PC_RAM,
            split_threshold_output(DEFAULT_SPLIT_THRESHOLD_KB),
            false,
        ),
        ("32 GB zero", DEV_PC_RAM, split_threshold_output(0), false),
        (
            "32 GB missing",
            DEV_PC_RAM,
            CmdOutput::with_output(1, "\r\n\r\n", "FEHLER"),
            false,
        ),
        (
            "3 GB default (#257)",
            THREE_GB,
            split_threshold_output(DEFAULT_SPLIT_THRESHOLD_KB),
            false,
        ),
        (
            "3 GB tuned (#257)",
            THREE_GB,
            split_threshold_output(TUNED_THRESHOLD),
            false,
        ),
    ] {
        let dir = sandbox("split_scan");
        let mock = MockCommandRunner::new();
        mock.add_response("/v SvcHostSplitThresholdInKB", answer);
        healthy(&mock);
        let m = module(mock.clone(), dir.path(), b"").with_ram(Arc::new(move || ram_bytes));
        let issues = m.scan(None).await.unwrap();
        if expect_finding {
            assert_eq!(issue_ids(&issues), [SPLIT_THRESHOLD_ID], "{label}");
            let issue = &issues[0];
            assert_eq!(issue.severity, Severity::Warning);
            assert_eq!(issue.risk_score, RiskScore::High);
            assert_eq!(issue.benefit, Some(RepairBenefit::Memory));
            assert!(issue.requires_reboot && !issue.is_selected);
        } else {
            assert!(issues.is_empty(), "{label}: {issues:?}");
        }
        if ram_bytes == THREE_GB {
            m.fix(SPLIT_THRESHOLD_ID, None).await.unwrap();
            assert!(!has_command(&mock.executed(), "reg.exe add"), "{label}");
        }
    }
}

fn split_repair(add: CmdOutput, after: u64) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe add", add);
    mock.add_response(QUERY_THRESHOLD, split_threshold_output(TUNED_THRESHOLD));
    mock.add_response_after(
        "reg.exe add",
        QUERY_THRESHOLD,
        split_threshold_output(after),
    );
    mock
}

#[tokio::test]
async fn split_threshold_repair_backs_up_resets_and_reads_back() {
    let dir = sandbox("split_fix");
    let mock = split_repair(CmdOutput::ok(""), DEFAULT_SPLIT_THRESHOLD_KB);
    backing_up(mock.clone(), dir.path())
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap();

    let expected_add = format!(
        r"reg.exe add {CONTROL_KEY} /v SvcHostSplitThresholdInKB /t REG_DWORD /d 3670016 /f"
    );
    assert_eq!(
        mock.executed(),
        [
            QUERY_THRESHOLD.to_string(),
            QUERY_THRESHOLD.to_string(),
            expected_add,
            QUERY_THRESHOLD.to_string(),
        ]
    );
    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, CONTROL_KEY);
}

#[tokio::test]
async fn split_threshold_repair_handles_noop_backup_abort_and_write_failures() {
    let already_default = MockCommandRunner::new();
    already_default.add_response(
        "/v SvcHostSplitThresholdInKB",
        split_threshold_output(DEFAULT_SPLIT_THRESHOLD_KB),
    );
    let refused = CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert");

    assert_reg_value_fix_cases(
        SPLIT_THRESHOLD_ID,
        Some(DEV_PC_RAM),
        vec![
            RegValueFixCase {
                label: "reg add refused",
                mock: split_repair(refused, TUNED_THRESHOLD),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegValueFixCase {
                label: "readback still tuned",
                mock: split_repair(CmdOutput::ok(""), TUNED_THRESHOLD),
                use_backup: false,
                expect_ok: false,
                expect_add: true,
            },
            RegValueFixCase {
                label: "backup failure aborts before write",
                mock: backup_fail_mock(
                    "/v SvcHostSplitThresholdInKB",
                    split_threshold_output(TUNED_THRESHOLD),
                ),
                use_backup: true,
                expect_ok: false,
                expect_add: false,
            },
            RegValueFixCase {
                label: "already at default",
                mock: already_default,
                use_backup: false,
                expect_ok: true,
                expect_add: false,
            },
        ],
    )
    .await;
}

// ---------------------------------------------------------------------------
// Service chains & non-core device repairs
// ---------------------------------------------------------------------------

const CAMERA: &str = r"USB\VID_046D&PID_0943&MI_00\9&B24F85A&0&0000";

fn camera(problem: u32) -> PnpDevice {
    PnpDevice {
        problem,
        class: "Camera".to_string(),
        instance_id: CAMERA.to_string(),
        name: "Brio 500".to_string(),
        service: "usbvideo".to_string(),
        driver: String::new(),
    }
}

fn camera_host(state: u32, exit: u32) -> MockCommandRunner {
    let services = listing(&[("CameraHost", "Camera Host", state, exit)]);
    services.add_response("qc CameraHost", depends_on("CameraHost", &["usbvideo"]));
    services.add_response(
        "qc usbvideo",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "usbvideo")),
    );
    services
}

fn with_camera(problem: u32) -> Vec<PnpDevice> {
    let mut devices = dev_pc(0);
    devices.push(camera(problem));
    devices
}

async fn scan_chains(services: MockCommandRunner, devices: Vec<PnpDevice>) -> Vec<Issue> {
    let dir = sandbox("chain_scan");
    healthy(&services);
    services.set_devices(devices);
    module(services, dir.path(), b"").scan(None).await.unwrap()
}

fn chain_finding(issues: &[Issue]) -> &Issue {
    issues
        .iter()
        .find(|i| i.id.starts_with(CHAIN_ID_PREFIX))
        .unwrap_or_else(|| panic!("{issues:?}"))
}

#[tokio::test]
async fn service_chain_scan_deduplicates_promotes_hints_and_handles_listing_failure() {
    // 1. Disabled core device + failing chain: single finding, no `tweak_chain_*`.
    let issues = scan_chains(dev_pc_services(31), dev_pc(22)).await;
    let hv_matches: Vec<&Issue> = issues
        .iter()
        .filter(|i| i.id.ends_with(&slug(HVSERVICE)))
        .collect();
    assert_eq!(hv_matches.len(), 1, "{issues:?}");
    let hv = hv_matches[0];
    assert_eq!(hv.id, device_issue_id(HVSERVICE));
    assert!(hv.is_selected && !hv.advice_only);
    assert!(hv.technical_details.contains(HVSERVICE));
    assert!(!issues.iter().any(|i| i.id.starts_with(CHAIN_ID_PREFIX)));

    // 2. Enabled device: no chain and no HVSERVICE finding.
    let issues = scan_chains(dev_pc_services(31), dev_pc(0)).await;
    assert!(
        !issues
            .iter()
            .any(|i| i.id.ends_with(&slug(HVSERVICE)) || i.id.starts_with(CHAIN_ID_PREFIX))
    );

    // 3. Hint device blocking a service becomes a ticked Warning; unrelated HPET stays Info.
    let services = listing(&[("VpnClient", "VPN Client", 1, 1068)]);
    services.add_response("qc VpnClient", depends_on("VpnClient", &["NdisVirtualBus"]));
    services.add_response(
        "qc NdisVirtualBus",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "NdisVirtualBus")),
    );
    let issues = scan_chains(services, dev_pc(0)).await;
    let ndis = find_issue(&issues, &device_issue_id(NDIS_BUS));
    assert_eq!(ndis.severity, Severity::Warning);
    assert!(ndis.is_selected);
    let hpet = find_issue(&issues, &device_issue_id(HPET));
    assert_eq!(hpet.severity, Severity::Info);
    assert!(!hpet.is_selected);

    // 4. Unreadable service list still reports disabled core devices.
    let refused = MockCommandRunner::new();
    refused.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    let issues = scan_chains(refused, dev_pc(22)).await;
    let hv = find_issue(&issues, &device_issue_id(HVSERVICE));
    assert_eq!(hv.severity, Severity::Warning);
    assert!(hv.is_selected);
}

#[tokio::test]
async fn service_chain_scan_classifies_driver_off_and_third_party_device_chains() {
    // 1. #141: service waiting on a switched-off driver (cdfs) -> advice-only.
    let issues = scan_chains(
        crate::modules::service_chain::test_support::waits_for_a_switched_off_driver(),
        Vec::new(),
    )
    .await;
    let driver_off = find_issue(&issues, "tweak_driver_off_cdfs");
    assert!(driver_off.advice_only && !driver_off.is_selected && !driver_off.will_repair());
    assert_eq!(driver_off.severity, Severity::Warning);
    assert_eq!(driver_off.risk_score, RiskScore::Low);
    assert_eq!(driver_off.fix_steps.len(), 2);
    assert_eq!(
        issues
            .iter()
            .filter(|i| i.id.starts_with(DRIVER_OFF_ID_PREFIX))
            .count(),
        1
    );

    // 2. Non-core device with failure code 43 -> advice-only.
    let issues = scan_chains(camera_host(1, 1068), with_camera(43)).await;
    let failed_chain = chain_finding(&issues);
    assert!(failed_chain.advice_only && !failed_chain.is_selected);

    // 3. Disabled non-core device (code 22) -> unticked Medium repair.
    let issues = scan_chains(camera_host(1, 1068), with_camera(22)).await;
    let chain = chain_finding(&issues);
    assert_eq!(chain.id, chain_issue_id(CAMERA));
    assert!(!chain.advice_only && !chain.is_selected);
    assert_eq!(chain.severity, Severity::Warning);
    assert_eq!(chain.risk_score, RiskScore::Medium);
    assert_eq!(chain.benefit, Some(RepairBenefit::Devices));
    assert_eq!(chain.fix_steps.len(), 2);
    assert!(chain.fix_steps[0].contains(&enable_device_script(CAMERA)));
    assert!(chain.technical_details.contains(CAMERA));
    assert!(!issues.iter().any(|i| i.id == device_issue_id(CAMERA)));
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
async fn the_device_a_service_waits_for_is_backed_up_enabled_and_read_back() {
    let dir = sandbox("chain_fix");
    let mock = camera_repair(camera_host(1, 1068), 0);
    backing_up(mock.clone(), dir.path())
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap();

    let executed = mock.executed();
    let cfg_pos = command_pos(&executed, "/v ConfigFlags").unwrap();
    let enable_pos = command_pos(&executed, "Enable-PnpDevice").unwrap();
    assert!(cfg_pos < enable_pos, "{executed:?}");
    assert!(executed[enable_pos].contains(&format!("-InstanceId '{CAMERA}'")));
    assert_eq!(
        count_commands(&executed, "Enable-PnpDevice"),
        1,
        "{executed:?}"
    );

    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, format!(r"{ENUM_KEY}\{CAMERA}"));
}

#[tokio::test]
async fn chain_device_repair_skips_when_no_service_waits_or_device_is_not_eligible() {
    let already_enabled = camera_host(1, 1068);
    already_enabled.set_devices(with_camera(0));
    let unplugged = camera_host(1, 1068);
    unplugged.set_devices(dev_pc(0));

    for (label, issue_id, mock, expect_zero_cmds) in [
        (
            "service running",
            chain_issue_id(CAMERA),
            camera_repair(camera_host(4, 0), 0),
            false,
        ),
        (
            "service stopped cleanly",
            chain_issue_id(CAMERA),
            camera_repair(camera_host(1, 0), 0),
            false,
        ),
        (
            "camera already enabled",
            chain_issue_id(CAMERA),
            already_enabled,
            true,
        ),
        ("camera unplugged", chain_issue_id(CAMERA), unplugged, true),
        (
            "non-core addressed as core device",
            device_issue_id(CAMERA),
            camera_repair(camera_host(1, 1068), 0),
            true,
        ),
    ] {
        let dir = sandbox("chain_noop");
        module(mock.clone(), dir.path(), b"")
            .fix(&issue_id, None)
            .await
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        let executed = mock.executed();
        if expect_zero_cmds {
            assert!(executed.is_empty(), "{label}: {executed:?}");
        } else {
            assert!(
                !has_command(&executed, "Enable-PnpDevice")
                    && !has_command(&executed, "ConfigFlags"),
                "{label}: {executed:?}"
            );
        }
    }
}

#[tokio::test]
async fn chain_device_repair_fails_when_services_unreadable_or_device_fails_readback() {
    let refused_services = MockCommandRunner::new();
    refused_services.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));

    for (label, mock, expect_enable) in [
        (
            "service list refused",
            camera_repair(refused_services, 0),
            false,
        ),
        (
            "device still disabled",
            camera_repair(camera_host(1, 1068), 22),
            true,
        ),
        (
            "device requires restart",
            camera_repair(camera_host(1, 1068), NEEDS_RESTART),
            true,
        ),
    ] {
        let dir = sandbox("chain_fail");
        assert!(
            module(mock.clone(), dir.path(), b"")
                .fix(&chain_issue_id(CAMERA), None)
                .await
                .is_err(),
            "{label}"
        );
        assert_eq!(
            has_command(&mock.executed(), "Enable-PnpDevice"),
            expect_enable,
            "{label}: {:?}",
            mock.executed()
        );
    }
}
