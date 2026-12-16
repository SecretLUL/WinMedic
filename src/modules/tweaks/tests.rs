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
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;
use std::path::Path;

/// The hosts file of a real Windows 11 (its LAN address replaced).
const HOSTS: &[u8] = include_bytes!("../../../tests/fixtures/files/hosts_blocking_update.bin");

/// `reg query` of the WindowsUpdate policy key on a real Windows 11.
const WU_POLICY: &[u8] = include_bytes!("../../../tests/fixtures/console/reg_query_wu_policy.bin");

fn sandbox(name: &str) -> TempDir {
    TempDir::new(&format!("tweaks_{name}"))
}

fn module(mock: MockCommandRunner, dir: &Path, hosts: &[u8]) -> TweaksModule {
    std::fs::write(dir.join("hosts"), hosts).unwrap();
    let config = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    TweaksModule::with_paths(
        config,
        Arc::new(mock),
        dir.join("hosts"),
        dir.join("Registry.pol"),
        dir.join("backups"),
    )
}

pub(super) fn add_healthy_extra_checks(mock: &MockCommandRunner) {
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
    mock.add_response(
        r"SecureBoot\Servicing",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\r\n    UEFICA2023Status    REG_SZ    Updated\r\n    WindowsUEFICA2023Capable    REG_DWORD    0x2\r\n",
        ),
    );
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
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

/// Every service enabled, no policy, not in a domain or Entra ID, clean BCD, Defender, Firewall, Secure Boot, HVCI, Path, file associations, and Winlogon.
fn healthy(mock: &MockCommandRunner) {
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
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

#[test]
fn preg_parser_matches_case_insensitively_and_ignores_disabled_or_deleted_entries() {
    let one = 1u32.to_le_bytes();
    let zero = 0u32.to_le_bytes();
    let wsus = utf16le_z_bytes("http://wsus.corp:8530");
    let pol = build_preg(&[
        // Mixed case key & value, enabled (DWORD 1).
        (
            r"software\policies\microsoft\windows\windowsupdate\au",
            "noautoupdate",
            4,
            &one,
        ),
        // Same key, disabled (DWORD 0) — must not block deletion.
        (
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "DisableWindowsUpdateAccess",
            4,
            &zero,
        ),
        // Enabled then deleted with **del.<value>.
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
        // Same value name under a different key — must not match WU_AU_POLICY_KEY.
        (r"Software\OtherVendor\Policy", "UseWUServer", 4, &one),
        // REG_SZ string value.
        (
            r"Software\Policies\Microsoft\Windows\WindowsUpdate",
            "WUServer",
            1,
            &wsus,
        ),
    ]);

    assert_eq!(parse_preg(&pol).len(), 6);
    assert!(is_value_set_in_preg(&pol, WU_AU_POLICY_KEY, "NoAutoUpdate"));
    assert!(!is_value_set_in_preg(
        &pol,
        WU_POLICY_KEY,
        "DisableWindowsUpdateAccess"
    ));
    assert!(!is_value_set_in_preg(
        &pol,
        WU_POLICY_KEY,
        "SetDisableUXWUAccess"
    ));
    assert!(!is_value_set_in_preg(&pol, WU_AU_POLICY_KEY, "UseWUServer"));
    assert!(is_value_set_in_preg(&pol, WU_POLICY_KEY, "WUServer"));

    // Invalid header or truncated data safely returns no entries.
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
    for host in [
        "vortex.data.microsoft.com",
        "settings-win.data.microsoft.com",
        "watson.telemetry.microsoft.com",
        "browser.events.data.microsoft.com",
        "geo-prod.do.dsp.mp.microsoft.com",
        "activity.windows.com",
        "wpad.microsoft.com",
        "ocsp",
        "crlfoo.example.com",
    ] {
        assert!(!is_needed_endpoint(host), "{host}");
    }
    for host in [
        "download.windowsupdate.com",
        "sls.update.microsoft.com",
        "activation-v2.sls.microsoft.com",
        "www.msftconnecttest.com",
        "crl3.digicert.com",
        "LOGIN.LIVE.COM.",
    ] {
        assert!(is_needed_endpoint(host), "{host}");
    }
}

#[test]
fn unblocking_keeps_bom_line_endings_and_other_names() {
    let original = "\u{feff}127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n# comment\r\n";
    let fixed = unblock_hosts(original.as_bytes());
    assert_eq!(
        fixed,
        "\u{feff}127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example # x\r\n0.0.0.0 mine.example\r\n# comment\r\n".as_bytes()
    );
    assert!(hosts_blocks(&String::from_utf8_lossy(&fixed)).is_empty());
}

#[test]
fn unblocking_copies_every_byte_it_does_not_have_to_change() {
    // "für" with a Windows-1252 ü (0xFC), in a comment on a line that stays
    // and in one on the blocking line, next to CRLF and LF lines and with no
    // line ending at the end of the file.
    let original: &[u8] = b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com";
    let expected: &[u8] = b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com # f\xFCr Updates\r\n127.0.0.1 localhost\n0.0.0.0 vortex.data.microsoft.com";
    assert_eq!(unblock_hosts(original), expected);
}

#[test]
fn a_last_line_without_a_terminator_gets_the_file_newline_before_the_names_that_stay() {
    assert_eq!(
        unblock_hosts(b"127.0.0.1 localhost\r\n0.0.0.0 fe3.delivery.mp.microsoft.com mine.example"),
        b"127.0.0.1 localhost\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com mine.example\r\n0.0.0.0 mine.example"
    );
}

#[tokio::test]
async fn a_healthy_pc_raises_nothing() {
    let dir = sandbox("healthy");
    let mock = MockCommandRunner::new();
    healthy(&mock);
    let issues = module(mock, dir.path(), b"127.0.0.1 localhost\r\n")
        .scan(None)
        .await
        .unwrap();
    assert!(issues.is_empty(), "{issues:?}");
}

/// What a scan of `mock` tells the window it left unchecked, after one
/// that left a note of its own.
async fn notes_after(name: &str, mock: MockCommandRunner) -> Vec<String> {
    let dir = sandbox(name);
    let module = module(mock, dir.path(), b"127.0.0.1 localhost\r\n");
    module.not_checked.push("From the scan before.");
    module.scan(None).await.unwrap();
    module.not_checked()
}

/// The services `sc query` lists, all of them running.
fn services_listed(mock: &MockCommandRunner) {
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
}

/// A check that got through everything leaves no note, and takes the
/// last scan's back.
#[tokio::test]
async fn a_check_that_got_through_everything_leaves_no_note() {
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    healthy(&mock);
    let notes = notes_after("no_note", mock).await;
    assert!(notes.is_empty(), "{notes:?}");
}

/// #338: what could not be asked was a step text, gone when the check
/// finished. The window is told.
#[tokio::test]
async fn what_could_not_be_asked_is_told_to_the_window() {
    let refused = || CmdOutput::failed(5, "Access is denied.");

    // No list of services, a registry that refuses, and WMI silent
    // about the domain, BCD, and Defender exclusions.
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

    // A standalone PC whose policies and registry keys cannot be read.
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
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

    // Defender switched off by policy, and nobody says whether the PC
    // is protected.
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
    // 1. Defender status query fails completely (`None`), core services fail to run,
    // and hosts file cannot be read.
    let dir = sandbox("m14_not_checked");
    let mock = MockCommandRunner::new();
    services_listed(&mock);
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
    mock.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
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
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    // No mock for `sc.exe qc` -> `service::start_type` returns `Err`.
    // No mock for `Get-MpComputerStatus` -> `defender_status()` returns `None`.
    let module = TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        dir.path().join("missing_hosts_file"),
        dir.path().join("Registry.pol"),
        dir.path().join("backups"),
    );
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    let notes = module.not_checked();
    assert!(
        notes.iter().any(|n| n == CORE_SERVICES_NOT_CHECKED),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|n| n == DEFENDER_POLICY_NOT_CHECKED),
        "{notes:?}"
    );
    assert!(notes.iter().any(|n| n == HOSTS_NOT_CHECKED), "{notes:?}");
}

#[tokio::test]
async fn a_disabled_core_service_is_found_and_ticked() {
    let dir = sandbox("svc");
    let mock = MockCommandRunner::new();
    mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)));
    mock.add_response("qc WSearch", CmdOutput::ok(sc_qc_output("WSearch", 4)));
    healthy(&mock);
    let issues = module(mock, dir.path(), b"").scan(None).await.unwrap();

    let dhcp = issues.iter().find(|i| i.id == "tweak_svc_dhcp").unwrap();
    assert_eq!(dhcp.severity, Severity::Critical);
    assert!(dhcp.is_selected);
    assert_eq!(dhcp.benefit, Some(RepairBenefit::Internet));
    assert!(
        dhcp.fix_steps.iter().any(|s| s == "net start Dhcp"),
        "{:?}",
        dhcp.fix_steps
    );
    let search = issues.iter().find(|i| i.id == "tweak_svc_wsearch").unwrap();
    assert!(!search.is_selected, "often switched off on purpose");
    assert_eq!(search.benefit, Some(RepairBenefit::WindowsParts));
    assert!(
        search.fix_steps.iter().any(|s| s == "net start WSearch"),
        "{:?}",
        search.fix_steps
    );
    assert_eq!(issues.len(), 2);
}

#[tokio::test]
async fn service_fix_steps_omit_net_start_when_auto_restart_is_off() {
    let dir = sandbox("svc_steps_no_restart");
    let mock = MockCommandRunner::new();
    mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 4)));
    healthy(&mock);
    std::fs::write(dir.path().join("hosts"), b"").unwrap();
    let module = TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: false,
            auto_restart_services: false,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        dir.path().join("hosts"),
        dir.path().join("Registry.pol"),
        dir.path().join("backups"),
    );
    let issues = module.scan(None).await.unwrap();
    let dhcp = issues.iter().find(|i| i.id == "tweak_svc_dhcp").unwrap();
    assert!(
        !dhcp.fix_steps.iter().any(|s| s.contains("net start")),
        "{:?}",
        dhcp.fix_steps
    );
}

#[tokio::test]
async fn a_service_repair_is_read_back_and_verifies_running_state() {
    let dir = sandbox("svcfix");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config Dhcp",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response("query Dhcp", CmdOutput::ok(sc_query_output("Dhcp", 4)));
    let module = module(mock.clone(), dir.path(), b"");
    let msg = module.fix("tweak_svc_dhcp", None).await.unwrap();
    assert!(
        msg.contains("DHCP Client") && msg.contains("now running"),
        "{msg}"
    );
    assert!(
        mock.executed()
            .iter()
            .any(|c| c == "sc.exe config Dhcp start= auto")
    );
    assert!(mock.executed().iter().any(|c| c == "sc.exe query Dhcp"));

    // If the service stays stopped after `net start`, the message says so honestly.
    let mock_stopped = MockCommandRunner::new();
    mock_stopped.add_response(
        "config Dhcp",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock_stopped.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
    mock_stopped.add_response("net.exe", CmdOutput::failed(2, "error"));
    mock_stopped.add_response("query Dhcp", CmdOutput::ok(sc_query_output("Dhcp", 1)));
    let msg = module_with_mock(mock_stopped, dir.path())
        .fix("tweak_svc_dhcp", None)
        .await
        .unwrap();
    assert!(msg.contains("did not bring it to a running state"), "{msg}");
}

fn module_with_mock(mock: MockCommandRunner, dir: &Path) -> TweaksModule {
    module(mock, dir, b"")
}

#[tokio::test]
async fn a_service_is_not_started_when_services_may_not_be_and_says_so() {
    let dir = sandbox("svcnostart");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config Dhcp",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock.add_response("qc Dhcp", CmdOutput::ok(sc_qc_output("Dhcp", 2)));
    std::fs::write(dir.path().join("hosts"), b"").unwrap();
    let module = TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: false,
            auto_restart_services: false,
            ..ModuleConfig::default()
        },
        Arc::new(mock.clone()),
        dir.path().join("hosts"),
        dir.path().join("Registry.pol"),
        dir.path().join("backups"),
    );
    let msg = module.fix("tweak_svc_dhcp", None).await.unwrap();
    assert!(msg.contains("Starting it was skipped"), "{msg}");
    assert!(!mock.executed().iter().any(|c| c.starts_with("net.exe")));
}

#[tokio::test]
async fn fix_service_rejects_unverified_or_errored_start_type_readback() {
    let dir = sandbox("svcfix_verify");
    for (label, qc_out, expected_substr) in [
        (
            "still disabled",
            CmdOutput::ok(sc_qc_output("Dhcp", 4)),
            "still disabled",
        ),
        (
            "access denied",
            CmdOutput::with_output(5, "[SC] OpenService FAILED 5: Access is denied.", ""),
            "Some(5)",
        ),
        (
            "rpc unavailable",
            CmdOutput::failed(1722, "RPC server unavailable"),
            "Some(1722)",
        ),
        (
            "missing start_type on exit 0",
            CmdOutput::ok("SERVICE_NAME: Dhcp\r\n"),
            "no START_TYPE",
        ),
        (
            "service disappeared (1060)",
            CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "not installed"),
            "could not be verified",
        ),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "config Dhcp",
            CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
        );
        mock.add_response("qc Dhcp", qc_out);
        let err = module(mock.clone(), dir.path(), b"")
            .fix("tweak_svc_dhcp", None)
            .await
            .unwrap_err();
        assert!(
            err.contains(expected_substr),
            "case '{label}': expected '{expected_substr}' in '{err}'"
        );
        assert!(
            !mock.executed().iter().any(|c| c.starts_with("net.exe")),
            "case '{label}' must not attempt net start on unverified config"
        );
    }
}

#[tokio::test]
async fn service_scan_flags_access_denied_as_not_checked_but_ignores_1060() {
    // Exit 5 (Access Denied) on a core service -> CORE_SERVICES_NOT_CHECKED.
    let dir_denied = sandbox("svc_denied");
    let mock_denied = MockCommandRunner::new();
    services_listed(&mock_denied);
    mock_denied.add_response(
        "qc Dhcp",
        CmdOutput::with_output(5, "[SC] OpenService FAILED 5: Access is denied.", ""),
    );
    healthy(&mock_denied);
    let m_denied = module(mock_denied, dir_denied.path(), b"");
    let issues = m_denied.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        m_denied
            .not_checked()
            .iter()
            .any(|n| n == CORE_SERVICES_NOT_CHECKED),
        "{:?}",
        m_denied.not_checked()
    );

    // Exit 1060 (not installed) -> cleanly ignored, NOT reported as unreadable.
    let dir_1060 = sandbox("svc_1060");
    let mock_1060 = MockCommandRunner::new();
    services_listed(&mock_1060);
    mock_1060.add_response(
        "qc WSearch",
        CmdOutput::failed(service::ERROR_SERVICE_DOES_NOT_EXIST, "not installed"),
    );
    healthy(&mock_1060);
    let m_1060 = module(mock_1060, dir_1060.path(), b"");
    let issues = m_1060.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        !m_1060
            .not_checked()
            .iter()
            .any(|n| n == CORE_SERVICES_NOT_CHECKED),
        "{:?}",
        m_1060.not_checked()
    );
}

/// Elevated, `OpenService` with `SERVICE_CHANGE_CONFIG` was refused for
/// these six on Windows 11 Pro 25H2 (26200) and granted for the other
/// 18 (#184).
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
    // The repair writes Start alone; a delayed start needs
    // DelayedAutostart as well.
    assert!(
        in_registry
            .iter()
            .all(|svc| svc.restore != StartMode::DelayedAuto)
    );
}

/// `reg query HKLM\SYSTEM\CurrentControlSet\Services\<service> /v Start`
/// answering `start`. **Constructed** from the capture of
/// `SvcHostSplitThresholdInKB`, a `REG_DWORD` of the same hive, with the
/// key, the value name and the data replaced (tests/fixtures/README.md).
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
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["tweak_svc_dnscache", "tweak_svc_msiserver"]);

    let dns = &issues[0];
    assert_eq!(dns.severity, Severity::Critical);
    assert_eq!(dns.risk_score, RiskScore::High);
    assert!(dns.requires_reboot && !dns.is_selected && !dns.advice_only);
    assert_eq!(dns.benefit, Some(RepairBenefit::Internet));
    assert_eq!(
        dns.fix_steps,
        [
            r"Back up Start of HKLM\SYSTEM\CurrentControlSet\Services\Dnscache to the registry backups",
            r"reg add HKLM\SYSTEM\CurrentControlSet\Services\Dnscache /v Start /t REG_DWORD /d 2 /f",
            "Read Start back from the registry",
            "Restart Windows: until then the service stays disabled",
        ]
    );
    assert!(
        issues[1].fix_steps[1].ends_with(r"Services\msiserver /v Start /t REG_DWORD /d 3 /f"),
        "Manual: {:?}",
        issues[1].fix_steps
    );
}

/// Dnscache disabled: `Start` 4 until `reg add` ran, which answers
/// `add`, then `after`.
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
    let msg = backing_up(mock.clone(), dir.path())
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();
    assert!(
        msg.starts_with("'DNS Client' is set to start Automatic again in the registry."),
        "{msg}"
    );
    assert!(msg.contains("restart Windows"), "{msg}");

    // Read, read again by the backup, written, read back; no sc config,
    // which Windows refuses, and no net start, which fails while the
    // service manager still has it disabled.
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
    let bytes = std::fs::read(&backups[0].file_path).unwrap();
    let text = String::from_utf16(
        &bytes[2..]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(text.contains("\"Start\"=dword:00000004"), "{text}");
}

#[tokio::test]
async fn a_start_value_that_does_not_change_is_a_failure() {
    let dir = sandbox("svc_registry_refused");
    let refused = CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert");
    let err = module(dnscache_repair(refused, 4), dir.path(), b"")
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");

    let err = module(dnscache_repair(CmdOutput::ok(""), 4), dir.path(), b"")
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap_err();
    assert!(err.contains("reads 4"), "{err}");
}

#[tokio::test]
async fn a_failed_backup_writes_nothing_and_a_value_already_set_waits_for_the_restart() {
    let dir = sandbox("svc_registry_left");
    // The backup reads the value again; this time nobody answers.
    let mock = MockCommandRunner::new();
    mock.add_response(r"Services\Dnscache /v Start", start_output("Dnscache", 4));
    mock.add_response_after(
        r"Services\Dnscache /v Start",
        r"Services\Dnscache /v Start",
        CmdOutput::failed(1, "FEHLER"),
    );
    let err = backing_up(mock.clone(), dir.path())
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));

    // Repaired before Windows restarted: sc qc still reports it
    // disabled, the registry has what Windows will apply.
    let mock = MockCommandRunner::new();
    mock.add_response(r"Services\Dnscache /v Start", start_output("Dnscache", 2));
    let msg = module(mock.clone(), dir.path(), b"")
        .fix("tweak_svc_dnscache", None)
        .await
        .unwrap();
    assert!(msg.contains("already set to start Automatic"), "{msg}");
    assert_eq!(mock.executed().len(), 1, "{:?}", mock.executed());
}

#[test]
fn policies_are_judged_by_value() {
    let wu = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    0x1\r\n    SetDisableUXWUAccess    REG_DWORD    0x0\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    UseWUServer    REG_DWORD    0x1\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n",
    );
    let hits = policy_hits(&wu, &[], None);
    let ids: Vec<&str> = hits.iter().map(|h| h.id).collect();
    // SetDisableUXWUAccess is 0 and excluding drivers from updates is a
    // legitimate preference: neither is a finding.
    assert_eq!(ids, ["tweak_policy_wsus", "tweak_policy_no_auto_update"]);
}

#[test]
fn a_wsus_address_without_use_wu_server_is_inert() {
    let wu = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    WUServer    REG_SZ    http://wsus.example:8530\r\n",
    );
    assert!(policy_hits(&wu, &[], None).is_empty());
}

#[test]
fn the_real_wu_policy_key_raises_nothing() {
    // The capture machine excludes drivers from quality updates, nothing more.
    let wu = registry::parse_reg_query(&decode_output(WU_POLICY));
    assert!(policy_hits(&wu, &[], None).is_empty());
    assert!(drivers_excluded_from_updates(&wu));
}

#[test]
fn drivers_are_excluded_only_while_the_policy_is_on() {
    let key = |data: &str| {
        registry::parse_reg_query(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    {data}\r\n"
        ))
    };
    assert!(drivers_excluded_from_updates(&key("0x1")));
    assert!(!drivers_excluded_from_updates(&key("0x0")));
    assert!(!drivers_excluded_from_updates(&[]));
}

/// `reg query /s` of the captured WindowsUpdate policy key with `values`
/// added to it and `au` to its `AU` subkey, in the captured shape.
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

fn wu_hits(values: &[&str], au: &[&str]) -> Vec<PolicyHit> {
    policy_hits(
        &registry::parse_reg_query(&wu_policy_with(values, au)),
        &[],
        None,
    )
}

/// "Remove access to use all Windows Update features" switches off the
/// button; Windows goes on updating in the background.
#[test]
fn check_for_updates_switched_off_is_a_hint_not_blocked_updates() {
    let hits = wu_hits(&["SetDisableUXWUAccess"], &[]);
    let ids: Vec<&str> = hits.iter().map(|hit| hit.id).collect();
    assert_eq!(ids, [WU_CHECK_HIDDEN]);
    let hit = &hits[0];
    assert_eq!(hit.severity, Severity::Info);
    assert_eq!(hit.values, [(WU_POLICY_KEY, "SetDisableUXWUAccess")]);
    assert!(
        !hit.description.contains("Security updates stop"),
        "{}",
        hit.description
    );
    assert!(hit.description.contains("still"), "{}", hit.description);
}

/// Without an intranet update server the value does nothing; with one,
/// it belongs to that finding, whose repair removes it too.
#[test]
fn do_not_connect_counts_only_with_an_intranet_server() {
    assert!(wu_hits(&[DO_NOT_CONNECT], &[]).is_empty());

    // The server's address added as the wsus tests type it.
    let wu = wu_policy_with(&[DO_NOT_CONNECT], &["UseWUServer"]).replacen(
        "0x1\r\n",
        "0x1\r\n    WUServer    REG_SZ    http://wsus.corp:8530\r\n",
        1,
    );
    let hits = policy_hits(&registry::parse_reg_query(&wu), &[], None);
    let ids: Vec<&str> = hits.iter().map(|hit| hit.id).collect();
    assert_eq!(ids, ["tweak_policy_wsus"]);
    assert_eq!(
        hits[0].values,
        [
            (WU_POLICY_KEY, "WUServer"),
            (WU_AU_POLICY_KEY, "UseWUServer"),
            (WU_POLICY_KEY, DO_NOT_CONNECT),
        ]
    );
}

#[test]
fn turning_off_all_of_windows_update_is_still_blocked() {
    let hits = wu_hits(&["DisableWindowsUpdateAccess", "SetDisableUXWUAccess"], &[]);
    let ids: Vec<&str> = hits.iter().map(|hit| hit.id).collect();
    assert_eq!(ids, ["tweak_policy_wu_blocked", WU_CHECK_HIDDEN]);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert_eq!(
        hits[0].values,
        [(WU_POLICY_KEY, "DisableWindowsUpdateAccess")]
    );
}

/// The hint is offered unticked, and its repair removes the one value
/// and reads the key back.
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
    let module = module(mock.clone(), dir.path(), b"");

    let issues = module.scan(None).await.unwrap();
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, [WU_CHECK_HIDDEN]);
    assert_eq!(issues[0].severity, Severity::Info);
    assert_eq!(issues[0].benefit, None);
    assert!(!issues[0].is_selected && !issues[0].advice_only);
    assert_eq!(issues[0].recommended_fix, "Remove the policy values");
    assert_eq!(
        issues[0].fix_steps,
        [format!(
            "reg delete \"{WU_POLICY_KEY}\" /v SetDisableUXWUAccess /f"
        )]
    );

    let msg = module.fix(WU_CHECK_HIDDEN, None).await.unwrap();
    assert!(msg.contains("SetDisableUXWUAccess"), "{msg}");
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

/// `reg query` of the Store policy key with `RemoveWindowsStore` 1 and,
/// with `apps`, `DisableStoreApps` 1: the captured WindowsUpdate policy
/// key, its key and value renamed, the second value added in the same
/// shape.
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

/// `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v
/// EditionID` answering `edition`. **Constructed** from the capture of
/// `/v CurrentBuild` of the same key, a `REG_SZ` like `EditionID`: the
/// capture machine is Professional, and no PC of the editions that read
/// the Store policies was at hand (tests/fixtures/README.md).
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

/// Microsoft documents the Store policies for Enterprise and Education
/// only; on Home and Pro Windows does not read them.
#[test]
fn store_policies_count_only_on_editions_that_read_them() {
    let store = registry::parse_reg_query(&store_policy(false));
    // The editions of the German Windows 11 ISO
    // (powershell_install_media_mount.bin), and LTSC and IoT ones.
    for edition in [
        "Core",
        "CoreN",
        "Professional",
        "ProfessionalN",
        "ProfessionalEducation",
        "ProfessionalWorkstation",
    ] {
        assert!(
            policy_hits(&[], &store, Some(edition)).is_empty(),
            "{edition}"
        );
    }
    assert!(
        policy_hits(&[], &store, None).is_empty(),
        "edition not read"
    );
    for edition in [
        "Enterprise",
        "EnterpriseS",
        "Education",
        "EducationN",
        "IoTEnterprise",
        "IoTEnterpriseS",
    ] {
        let ids: Vec<&str> = policy_hits(&[], &store, Some(edition))
            .iter()
            .map(|hit| hit.id)
            .collect();
        assert_eq!(ids, ["tweak_policy_store_off"], "{edition}");
    }
}

#[test]
fn a_removed_store_says_apps_cannot_be_installed_and_nothing_about_updates() {
    let store = registry::parse_reg_query(&store_policy(false));
    let hit = &policy_hits(&[], &store, Some("Enterprise"))[0];
    assert_eq!(hit.values, [(STORE_POLICY_KEY, "RemoveWindowsStore")]);
    assert!(hit.description.contains("cannot be installed"));
    assert!(!hit.description.contains("update"), "{}", hit.description);

    let store = registry::parse_reg_query(&store_policy(true));
    let hit = &policy_hits(&[], &store, Some("Education"))[0];
    assert_eq!(
        hit.values,
        [
            (STORE_POLICY_KEY, "RemoveWindowsStore"),
            (STORE_POLICY_KEY, "DisableStoreApps"),
        ]
    );
    assert!(!hit.description.contains("update"), "{}", hit.description);
}

/// A standalone PC with `RemoveWindowsStore` set, every service fine;
/// `edition` is what `reg query ... /v EditionID` answers, `None` when it
/// fails.
async fn store_scan(name: &str, edition: Option<&str>) -> (Vec<Issue>, Vec<String>) {
    let dir = sandbox(name);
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
    (issues, mock.executed())
}

#[tokio::test]
async fn the_store_policy_on_pro_is_not_a_finding() {
    let (issues, executed) = store_scan("store_pro", Some("Professional")).await;
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        executed.contains(&format!(
            r"reg.exe query {CURRENT_VERSION_KEY} /v EditionID"
        )),
        "{executed:?}"
    );
}

#[tokio::test]
async fn the_store_policy_on_an_unknown_edition_is_not_a_finding() {
    let (issues, _) = store_scan("store_unknown", None).await;
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn the_store_policy_on_enterprise_is_a_finding() {
    let (issues, _) = store_scan("store_enterprise", Some("Enterprise")).await;
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["tweak_policy_store_off"]);
    assert!(!issues[0].is_selected);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::WindowsParts));
}

/// The repair judges the edition as the scan did: on Enterprise it
/// finds the policy, deletes it and reads the key back.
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
    let msg = module(mock.clone(), dir.path(), b"")
        .fix("tweak_policy_store_off", None)
        .await
        .unwrap();
    assert!(msg.contains("RemoveWindowsStore"), "{msg}");
    assert!(mock.executed().contains(&format!(
        "reg.exe delete {STORE_POLICY_KEY} /v RemoveWindowsStore /f"
    )));
}

/// A PC pointed at a WSUS server, with every service healthy and no
/// Store policy; `domain` is what WMI says about membership, `None`
/// when it does not answer.
async fn wsus_scan(name: &str, domain: Option<&str>) -> Vec<Issue> {
    wsus_scan_with(
        name,
        domain,
        Some(CmdOutput::ok(decode_output(DSREGCMD_STATUS))),
    )
    .await
    .0
}

// Captured on a German Windows 11 that is joined to nothing; see
// tests/fixtures/README.md.
const DSREGCMD_STATUS: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dsregcmd_status.bin");

/// A device joined to Entra ID only is not "PartOfDomain". Its policies
/// are its administrators' all the same. Constructed from the capture:
/// no joined PC was at hand.
#[tokio::test]
async fn policies_of_an_entra_joined_pc_are_left_alone() {
    let not_joined = decode_output(DSREGCMD_STATUS);
    assert_eq!(parse_entra_joined(&not_joined), Some(false));
    let joined = not_joined.replace("AzureAdJoined : NO", "AzureAdJoined : YES");
    assert_eq!(parse_entra_joined(&joined), Some(true));
    let enterprise = not_joined.replace("EnterpriseJoined : NO", "EnterpriseJoined : YES");
    assert_eq!(parse_entra_joined(&enterprise), Some(true));
    // A work account on a private PC joins nothing.
    assert_eq!(
        parse_entra_joined(&not_joined.replace("WorkplaceJoined : NO", "WorkplaceJoined : YES")),
        Some(false)
    );
    // Empty or malformed output yields None (unknown membership).
    assert_eq!(parse_entra_joined(""), None);
    assert_eq!(parse_entra_joined("Access is denied."), None);
    assert_eq!(
        parse_entra_joined(&not_joined.replace("AzureAdJoined : NO", "AzureAdJoined : UNKNOWN")),
        None
    );

    let (issues, notes) =
        wsus_scan_with("entra_no", Some("False"), Some(CmdOutput::ok(not_joined))).await;
    assert!(
        issues.iter().any(|i| i.id == "tweak_policy_wsus"),
        "{issues:?}"
    );
    assert!(
        !notes.iter().any(|n| n == MEMBERSHIP_NOT_KNOWN),
        "{notes:?}"
    );

    let (issues, notes) =
        wsus_scan_with("entra_yes", Some("False"), Some(CmdOutput::ok(joined))).await;
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        !notes.iter().any(|n| n == MEMBERSHIP_NOT_KNOWN),
        "{notes:?}"
    );

    // Failed dsregcmd or missing output -> policies left alone and MEMBERSHIP_NOT_KNOWN recorded.
    for (tag, out) in [
        ("entra_missing", None),
        ("entra_failed", Some(CmdOutput::failed(5, "Access denied"))),
        ("entra_empty", Some(CmdOutput::ok(""))),
    ] {
        let (issues, notes) = wsus_scan_with(tag, Some("False"), out).await;
        assert!(issues.is_empty(), "{tag}: {issues:?}");
        assert!(
            notes.iter().any(|n| n == MEMBERSHIP_NOT_KNOWN),
            "{tag}: expected MEMBERSHIP_NOT_KNOWN in {notes:?}"
        );
    }
}

async fn wsus_scan_with(
    name: &str,
    domain: Option<&str>,
    dsregcmd: Option<CmdOutput>,
) -> (Vec<Issue>, Vec<String>) {
    let dir = sandbox(name);
    let mock = MockCommandRunner::new();
    if let Some(status) = dsregcmd {
        mock.add_response("dsregcmd.exe", status);
    }
    if let Some(answer) = domain {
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
    (issues, m.not_checked())
}

#[tokio::test]
async fn a_standalone_pc_pointed_at_wsus_is_a_finding() {
    let issues = wsus_scan("domain_no", Some("False")).await;
    let wsus = issues
        .iter()
        .find(|i| i.id == "tweak_policy_wsus")
        .expect("WSUS finding expected");
    assert_eq!(wsus.benefit, Some(RepairBenefit::Updates));
}

#[tokio::test]
async fn policies_of_a_domain_are_left_alone() {
    let issues = wsus_scan("domain_yes", Some("True")).await;
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn policies_are_left_alone_when_the_domain_is_unknown() {
    // This may be a company PC whose WSUS server the repair would
    // otherwise offer to delete.
    let issues = wsus_scan("domain_unknown", None).await;
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn a_policy_from_local_group_policy_is_not_deleted() {
    let dir = sandbox("gpo");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate",
        reg_output(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    NoAutoUpdate    REG_DWORD    0x1",
        ),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    let module = module(mock.clone(), dir.path(), b"");
    let one = 1u32.to_le_bytes();
    let pol = build_preg(&[(
        r"Software\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "NoAutoUpdate",
        4,
        &one,
    )]);
    std::fs::write(dir.path().join("Registry.pol"), pol).unwrap();

    let err = module
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap_err();
    assert!(err.contains("local Group Policy"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("delete")));
}

#[tokio::test]
async fn hkcu_tool_lock_in_user_registry_pol_is_not_deleted() {
    let one = 1u32.to_le_bytes();
    for (issue_id, reg_key, full_key, preg_subkey, value_name) in [
        (
            POLICY_DISABLE_TASKMGR_ID,
            HKCU_SYSTEM_POLICY_KEY,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr",
        ),
        (
            POLICY_DISABLE_REGEDIT_ID,
            HKCU_SYSTEM_POLICY_KEY,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
        ),
        (
            POLICY_DISABLE_CMD_ID,
            HKCU_WINDOWS_SYSTEM_POLICY_KEY,
            r"HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Windows\System",
            r"Software\Policies\Microsoft\Windows\System",
            "DisableCMD",
        ),
    ] {
        let dir = sandbox(&format!("user_gpo_{value_name}"));
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("query {reg_key}"),
            reg_output(&format!(
                "{full_key}\r\n    {value_name}    REG_DWORD    0x1"
            )),
        );
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));

        let user_pol_path = dir.path().join("User_Registry.pol");
        let pol = build_preg(&[(preg_subkey, value_name, 4, &one)]);
        std::fs::write(&user_pol_path, pol).unwrap();

        let m = module(mock.clone(), dir.path(), b"").with_user_policy_path(user_pol_path);
        let err = m.fix(issue_id, None).await.unwrap_err();
        assert!(
            err.contains(value_name) && err.contains("local Group Policy"),
            "{issue_id}: {err}"
        );
        assert!(
            !mock.executed().iter().any(|c| c.contains("delete")),
            "{issue_id}: must not delete HKCU policy managed by User\\Registry.pol"
        );
    }

    // Cross-hive isolation: a policy present only in Machine\Registry.pol must
    // NOT block deleting an HKCU-only registry value.
    let dir = sandbox("user_gpo_cross_hive");
    let mock = MockCommandRunner::new();
    let full_key = r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    mock.add_response(
        format!("query {HKCU_SYSTEM_POLICY_KEY}"),
        reg_output(&format!(
            "{full_key}\r\n    DisableTaskMgr    REG_DWORD    0x1"
        )),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response_after(
        "delete",
        format!("query {HKCU_SYSTEM_POLICY_KEY}"),
        CmdOutput::with_output(1, "", "FEHLER"),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    let machine_pol = build_preg(&[(
        r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "DisableTaskMgr",
        4,
        &one,
    )]);
    std::fs::write(dir.path().join("Registry.pol"), machine_pol).unwrap();
    let msg = module(mock.clone(), dir.path(), b"")
        .fix(POLICY_DISABLE_TASKMGR_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("DisableTaskMgr"), "{msg}");
}

/// The captured policy key with automatic updates switched off by policy
/// on top; `reg delete` answers `delete`.
fn auto_updates_off(delete: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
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
async fn a_policy_repair_deletes_the_value_and_reads_back() {
    let dir = sandbox("policyfix");
    let mock = auto_updates_off(CmdOutput::ok(""));
    mock.add_response_after(
        "delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    let module = module(mock.clone(), dir.path(), b"");

    let msg = module
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap();
    assert!(msg.contains("NoAutoUpdate"), "{msg}");
    // Registry backups are off in these tests: none may be claimed.
    assert!(!msg.contains("backup"), "{msg}");
    assert!(mock.executed().contains(&format!(
        "reg.exe delete {WU_AU_POLICY_KEY} /v NoAutoUpdate /f"
    )));
}

#[tokio::test]
async fn policy_repair_backs_up_via_runner_and_aborts_fail_closed_on_backup_error() {
    // 1. Success path with auto_backup_registry = true.
    let dir = sandbox("policy_backup_ok");
    let mock = MockCommandRunner::new();
    mock.add_written_file("reg.exe export", 2, "(exported registry key)");
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response(
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(format!(
            "{}HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n\r\n",
            decode_output(WU_POLICY)
        )),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response_after(
        "delete",
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(decode_output(WU_POLICY)),
    );
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let mod_backup = backing_up(mock.clone(), dir.path());
    let issues = mod_backup.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "tweak_policy_no_auto_update")
        .unwrap();
    assert!(
        issue.recommended_fix.contains("after a registry backup"),
        "{}",
        issue.recommended_fix
    );
    assert!(
        issue.fix_steps[0].starts_with("Back up "),
        "{:?}",
        issue.fix_steps
    );

    let msg = mod_backup
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap();
    assert!(msg.contains("A registry backup was taken first."), "{msg}");
    let executed = mock.executed();
    let export = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .expect("reg.exe export must run through CommandRunner");
    let delete = executed
        .iter()
        .position(|c| c.starts_with("reg.exe delete"))
        .unwrap();
    assert!(export < delete, "{executed:?}");
    assert_eq!(
        RegBackupManager::with_dir(dir.path().join("backups"))
            .list_backups()
            .len(),
        1
    );

    // 2. Fail-closed path when reg.exe export fails: nothing deleted.
    let dir_fail = sandbox("policy_backup_fail");
    let mock_fail = MockCommandRunner::new();
    mock_fail.add_response("reg.exe export", CmdOutput::with_output(1, "", "FEHLER"));
    mock_fail.add_response(
        format!("query {WU_POLICY_KEY}"),
        CmdOutput::ok(format!(
            "{}HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\r\n    NoAutoUpdate    REG_DWORD    0x1\r\n\r\n",
            decode_output(WU_POLICY)
        )),
    );
    mock_fail.add_response("reg.exe delete", CmdOutput::ok(""));
    mock_fail.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    let err = backing_up(mock_fail.clone(), dir_fail.path())
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(
        !mock_fail
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe delete")),
        "{:?}",
        mock_fail.executed()
    );
}

#[tokio::test]
async fn a_refused_policy_delete_is_a_failure() {
    let dir = sandbox("policydenied");
    let mock = auto_updates_off(CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"));
    let err = module(mock, dir.path(), b"")
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");
}

#[tokio::test]
async fn a_policy_that_is_still_set_after_the_delete_is_a_failure() {
    let dir = sandbox("policystays");
    let mock = auto_updates_off(CmdOutput::ok(""));
    let err = module(mock, dir.path(), b"")
        .fix("tweak_policy_no_auto_update", None)
        .await
        .unwrap_err();
    assert!(err.contains("still in effect"), "{err}");
}

#[tokio::test]
async fn the_hosts_repair_backs_up_comments_out_and_reads_back() {
    let dir = sandbox("hostsfix");
    let mock = MockCommandRunner::with_default_success();
    let module = module(mock, dir.path(), HOSTS);

    let msg = module
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap();
    assert!(msg.contains("fe3.delivery.mp.microsoft.com"), "{msg}");

    let after = std::fs::read(dir.path().join("hosts")).unwrap();
    assert!(
        after.starts_with(&[0xEF, 0xBB, 0xBF]),
        "byte order mark kept"
    );
    let after = String::from_utf8_lossy(&after);
    assert!(hosts_blocks(&after).is_empty());
    assert!(
        after.contains("0.0.0.0 vortex.data.microsoft.com"),
        "telemetry blocks stay"
    );
    let backups: Vec<_> = std::fs::read_dir(dir.path().join("backups"))
        .unwrap()
        .collect();
    assert_eq!(backups.len(), 1);
}

#[tokio::test]
async fn the_hosts_repair_changes_only_the_blocking_lines_and_leaves_no_temp_file() {
    let dir = sandbox("hostsbytes");
    let original: &[u8] = b"# F\xFCr Updates\r\n0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    let expected: &[u8] = b"# F\xFCr Updates\r\n# WinMedic unblocked: 0.0.0.0 fe3.delivery.mp.microsoft.com\r\n127.0.0.1 localhost\n# Telemetrie \xE4\xF6\xFC\r\n0.0.0.0 vortex.data.microsoft.com";
    let module = module(
        MockCommandRunner::with_default_success(),
        dir.path(),
        original,
    );

    module
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap();

    assert_eq!(std::fs::read(dir.path().join("hosts")).unwrap(), expected);
    assert!(!dir.path().join("hosts.winmedic-tmp").exists());
    let backups: Vec<PathBuf> = std::fs::read_dir(dir.path().join("backups"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read(&backups[0]).unwrap(), original);
}

#[tokio::test]
async fn a_hosts_repair_that_cannot_write_says_the_file_is_unchanged() {
    let dir = sandbox("hostsnowrite");
    // The new file cannot be created while a folder has its name.
    std::fs::create_dir(dir.path().join("hosts.winmedic-tmp")).unwrap();
    let module = module(MockCommandRunner::with_default_success(), dir.path(), HOSTS);

    let err = module
        .fix("tweak_hosts_blocks_windows", None)
        .await
        .unwrap_err();

    assert!(err.contains("was not changed"), "{err}");
    assert!(
        err.contains(&dir.path().join("backups").display().to_string()),
        "{err}"
    );
    assert_eq!(std::fs::read(dir.path().join("hosts")).unwrap(), HOSTS);
}

#[tokio::test]
async fn a_read_only_hosts_file_is_replaced_and_restores_readonly_on_rename_failure() {
    // 1. Success path: FILE_ATTRIBUTE_READONLY is cleared before rename so
    // repairing a read-only hosts file succeeds.
    let dir = sandbox("hostsreadonly_ok");
    let hosts_path = dir.path().join("hosts");
    let m = module(MockCommandRunner::with_default_success(), dir.path(), HOSTS);
    set_read_only(&hosts_path, true);

    let msg = m.fix("tweak_hosts_blocks_windows", None).await.unwrap();
    assert!(msg.contains("Unblocked"), "{msg}");
    let after = std::fs::read(&hosts_path).unwrap();
    assert!(hosts_blocks(&String::from_utf8_lossy(&after)).is_empty());
    assert!(!dir.path().join("hosts.winmedic-tmp").exists());

    // 2. Failure path: if rename still fails (e.g. file locked without
    // FILE_SHARE_DELETE), the temp file is removed and FILE_ATTRIBUTE_READONLY
    // is restored on the untouched hosts file.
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

        // Hold an open handle without FILE_SHARE_DELETE so SetFileAttributesW
        // can clear/restore readonly while MoveFileExW fails with sharing violation.
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&locked_path)
            .unwrap();

        let err = m_fail
            .fix("tweak_hosts_blocks_windows", None)
            .await
            .unwrap_err();
        assert!(err.contains("was not changed"), "{err}");
        assert!(
            std::fs::metadata(&locked_path)
                .unwrap()
                .permissions()
                .readonly(),
            "FILE_ATTRIBUTE_READONLY must be restored when rename fails"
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

/// `reg query` of Defender's policy key on the capture machine: only an
/// empty `Policy Manager` subkey.
const DEFENDER_POLICY: &[u8] =
    include_bytes!("../../../tests/fixtures/console/reg_query_defender_policy.bin");
/// The Defender status query there: protection on, Defender the only
/// antivirus.
const DEFENDER_STATUS: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_defender_status.bin");

/// The captured key with what debloat tools write on top.
fn defender_switched_off() -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\r\n    DisableAntiSpyware    REG_DWORD    0x1\r\n{}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\r\n    DisableRealtimeMonitoring    REG_DWORD    0x1\r\n    DisableBehaviorMonitoring    REG_DWORD    0x0\r\n\r\n",
        decode_output(DEFENDER_POLICY).trim_end()
    )
}

/// The captured status with real-time protection off.
fn defender_off_status() -> String {
    decode_output(DEFENDER_STATUS).replace("MP|True", "MP|False")
}

#[test]
fn the_captured_defender_is_on_and_alone() {
    let status = parse_defender_status(&decode_output(DEFENDER_STATUS));
    assert_eq!(
        status,
        DefenderStatus {
            realtime_on: true,
            ..DefenderStatus::default()
        }
    );
    assert!(
        defender_policy_hit(&registry::parse_reg_query(&decode_output(DEFENDER_POLICY))).is_none()
    );
}

#[test]
fn another_antivirus_counts_only_while_it_is_on() {
    let status = parse_defender_status(&format!(
        "{}AV|266240|{{17AD7D40-BA12-9C46-7131-94903A54AD8B}}|Avast Antivirus\r\nAV|262144|{{00000000-0000-0000-0000-000000000001}}|Old Antivirus\r\n",
        defender_off_status()
    ));
    assert!(!status.realtime_on);
    assert_eq!(status.other_antivirus, ["Avast Antivirus"]);
    assert!(!parse_defender_status("MP|FAILED|HRESULT 0x800106ba").realtime_on);
}

#[test]
fn only_values_that_switch_defender_off_are_named() {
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

/// Not in a domain, every service fine, Defender switched off by
/// policy, the status query answering `status`.
async fn defender_scan(name: &str, status: String) -> Vec<Issue> {
    let dir = sandbox(name);
    let mock = MockCommandRunner::new();
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "dsregcmd.exe",
        CmdOutput::ok(decode_output(DSREGCMD_STATUS)),
    );
    mock.add_response(
        format!("query {DEFENDER_POLICY_KEY}"),
        CmdOutput::ok(defender_switched_off()),
    );
    mock.add_response("Get-MpComputerStatus", CmdOutput::ok(status));
    add_healthy_extra_checks(&mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    module(mock, dir.path(), b"").scan(None).await.unwrap()
}

#[tokio::test]
async fn defender_switched_off_with_nothing_else_is_a_finding() {
    let issues = defender_scan("defender_off", defender_off_status()).await;
    let issue = issues.iter().find(|i| i.id == DEFENDER_OFF).unwrap();
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts));
    assert!(
        issue
            .technical_details
            .contains("DisableRealtimeMonitoring")
    );
    // The plan names the policy refresh between the deletes and the look.
    let refresh = issue
        .fix_steps
        .iter()
        .position(|step| step == "gpupdate /target:computer /force")
        .unwrap_or_else(|| panic!("{:?}", issue.fix_steps));
    assert!(
        issue.fix_steps[..refresh]
            .iter()
            .all(|s| s.starts_with("reg delete"))
    );
    assert_eq!(refresh + 2, issue.fix_steps.len(), "{:?}", issue.fix_steps);
}

/// "Unprotected" must not rest on queries that failed. Constructed: no
/// PC at hand has a Defender or a Windows Security that does not answer.
#[tokio::test]
async fn a_defender_status_that_could_not_be_read_is_not_no_protection() {
    // Both failed: nothing is known, nothing is raised.
    let both = "MP|FAILED|HRESULT 0x80041010,Get-MpComputerStatus\r\nAV|FAILED|HRESULT 0x8004100e,Get-CimInstance\r\n";
    let issues = defender_scan("defender_both_failed", both.to_string()).await;
    assert!(issues.is_empty(), "{issues:?}");

    // Defender is off and the product list could not be read: off is
    // known, "nothing else protects" is not.
    let no_list = "MP|False\r\nAV|FAILED|HRESULT 0x8004100e,Get-CimInstance\r\n";
    let issues = defender_scan("defender_no_list", no_list.to_string()).await;
    let issue = issues.iter().find(|i| i.id == DEFENDER_OFF).unwrap();
    assert_eq!(issue.severity, Severity::Warning);
    assert!(
        issue.description.contains("is not known"),
        "{}",
        issue.description
    );
    assert!(
        !issue.description.contains("unprotected"),
        "{}",
        issue.description
    );

    // A Defender that does not answer, with the list read and empty of
    // others, is a Defender that is switched off: as before.
    let silent = "MP|FAILED|HRESULT 0x800106ba,Get-MpComputerStatus\r\n";
    let issues = defender_scan("defender_silent", silent.to_string()).await;
    let issue = issues.iter().find(|i| i.id == DEFENDER_OFF).unwrap();
    assert_eq!(issue.severity, Severity::Critical);

    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(DEFENDER_STATUS_SCRIPT).await,
        0
    );
}

#[tokio::test]
async fn defender_policy_is_left_alone_while_something_protects() {
    // The policy is set, but real-time protection runs anyway: Tamper
    // Protection ignores such policies.
    let issues = defender_scan("defender_on", decode_output(DEFENDER_STATUS)).await;
    assert!(issues.is_empty(), "{issues:?}");
    let other = format!(
        "{}AV|266240|{{17AD7D40-BA12-9C46-7131-94903A54AD8B}}|Avast Antivirus\r\n",
        defender_off_status()
    );
    let issues = defender_scan("defender_other", other).await;
    assert!(issues.is_empty(), "{issues:?}");
}

/// Defender's policy is set until deleted. The status says `after` only
/// once Windows announced a policy refresh, as on the development PC on
/// 2026-11-13 (#296): off for minutes after the delete, on three seconds
/// after `gpupdate /target:computer /force`.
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
async fn defender_is_on_again_after_the_policy_is_gone() {
    let dir = sandbox("defender_fix");
    let mock = defender_repair(decode_output(DEFENDER_STATUS));
    let msg = module(mock.clone(), dir.path(), b"")
        .with_defender_wait(Duration::ZERO)
        .fix(DEFENDER_OFF, None)
        .await
        .unwrap();
    assert!(
        msg.contains("DisableAntiSpyware, DisableRealtimeMonitoring"),
        "{msg}"
    );
    let deletes: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("reg.exe delete"))
        .collect();
    assert_eq!(deletes.len(), 2, "{deletes:?}");
    // The refresh comes after the last delete and before the first look
    // that counts.
    let executed = mock.executed();
    let at = |needle: &str| executed.iter().rposition(|c| c.contains(needle)).unwrap();
    assert!(at("reg.exe delete") < at("gpupdate.exe"), "{executed:?}");
    assert!(
        at("gpupdate.exe") < at("Get-MpComputerStatus"),
        "{executed:?}"
    );
}

#[tokio::test]
async fn defender_that_stays_off_is_a_failure() {
    let dir = sandbox("defender_stays");
    let mock = defender_repair(defender_off_status());
    let err = module(mock, dir.path(), b"")
        .with_defender_wait(Duration::ZERO)
        .fix(DEFENDER_OFF, None)
        .await
        .unwrap_err();
    assert!(err.contains("still off"), "{err}");
}

#[tokio::test]
async fn the_defender_script_parses() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(DEFENDER_STATUS_SCRIPT).await,
        0
    );
}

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

/// The development PC's devices with a problem as SetupAPI listed them
/// on 2026-10-09 - HPET and the NDIS enumerator disabled, two devices
/// without a driver - with the Microsoft Hypervisor Service reporting
/// `hvservice`: 22 until it was enabled on 2026-10-08, 0 since.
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
    for id in [
        HVSERVICE,
        r"ROOT\hvservice\0000",
        HPET,
        r"acpi\pnp0103\0",
        NDIS_BUS,
        r"ROOT\NdisVirtualBus\0000",
    ] {
        assert!(core_device(id).is_some(), "{id}");
    }
    for id in [
        r"ROOT\HVSERVICEX\0000",
        r"ROOT\HVSERVICE",
        r"ROOT\HVSERVICE\",
        r"ACPI\PNP0103",
        r"ACPI\PNP01030\0",
        r"SWD\ROOT\HVSERVICE\0000",
        r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005",
        "",
    ] {
        assert!(core_device(id).is_none(), "{id}");
    }
}

/// Every entry fires for its device while it is disabled, and for no
/// other problem: a device that stopped or has no driver is the Devices
/// & Drivers check's.
#[test]
fn every_entry_fires_only_while_its_device_is_disabled() {
    let dir = sandbox("device_entries");
    let module = module(MockCommandRunner::new(), dir.path(), b"");
    for entry in CORE_DEVICES {
        let id = format!("{}\\0000", entry.hardware_id);
        let issue = module.device_issue(&pnp(22, &id, "x", ""), &[]).unwrap();
        assert_eq!(issue.title, format!("'{}' is disabled", entry.display));
        assert_eq!(issue.is_selected, entry.known_fault, "{id}");
        assert_eq!(issue.benefit, Some(RepairBenefit::Devices));
        for problem in [0, 10, 28, 45] {
            assert!(
                module
                    .device_issue(&pnp(problem, &id, "x", ""), &[])
                    .is_none()
            );
        }
    }
}

/// Only an entry whose fault has been seen starts ticked; the others are
/// hints that claim nothing.
#[test]
fn only_entries_with_a_known_fault_are_ticked_warnings() {
    for entry in CORE_DEVICES {
        assert_eq!(entry.known_fault, entry.breaks != NO_KNOWN_FAULT);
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
async fn the_devices_a_tuning_tool_disabled_are_found() {
    let issues = scan_devices(dev_pc(22)).await;
    let found = device_findings(&issues);
    assert_eq!(found.len(), 3, "{found:?}");

    let hv = found
        .iter()
        .find(|i| i.id == device_issue_id(HVSERVICE))
        .unwrap();
    assert_eq!(hv.title, "'Microsoft Hypervisor Service' is disabled");
    assert_eq!(hv.severity, Severity::Warning);
    assert!(hv.is_selected && !hv.advice_only && !hv.requires_reboot);
    assert!(
        hv.description.contains("Windows Sandbox"),
        "{}",
        hv.description
    );
    assert!(hv.technical_details.contains(HVSERVICE));

    for id in [HPET, NDIS_BUS] {
        let hint = found.iter().find(|i| i.id == device_issue_id(id)).unwrap();
        assert_eq!(hint.severity, Severity::Info);
        assert!(!hint.is_selected, "{id}");
        assert!(hint.description.ends_with(NO_KNOWN_FAULT));
    }
}

/// The development PC today: the Hypervisor Service works again, HPET
/// and the NDIS enumerator are still disabled.
#[tokio::test]
async fn an_enabled_device_is_not_a_finding() {
    let issues = scan_devices(dev_pc(0)).await;
    let ids: Vec<String> = device_findings(&issues)
        .iter()
        .map(|i| i.id.clone())
        .collect();
    assert_eq!(ids, [device_issue_id(HPET), device_issue_id(NDIS_BUS)]);
}

/// Devices & Drivers leaves every disabled device alone, so none of
/// these is reported twice.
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
            "{id}: {issues:?}"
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
    assert_eq!(
        steps,
        [
            format!(
                "Run Enable-PnpDevice -InstanceId '{HVSERVICE}' -Confirm:$false -ErrorAction Stop (Device Manager: Enable device)"
            ),
            "Check that the device no longer reports a problem".to_string(),
        ]
    );
    let steps = backing_up(MockCommandRunner::new(), dir.path())
        .device_issue(&hv, &[])
        .unwrap()
        .fix_steps;
    assert_eq!(
        steps[0],
        format!(
            r"Back up ConfigFlags of HKLM\SYSTEM\CurrentControlSet\Enum\{HVSERVICE} to the registry backups"
        )
    );
    assert_eq!(steps.len(), 3);
}

#[tokio::test]
async fn the_enable_script_parses() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&enable_device_script(HPET)).await,
        0
    );
}

/// `reg query ... /v ConfigFlags` of the development PC's HPET, disabled.
const CONFIG_FLAGS_DISABLED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/reg_query_enum_configflags_disabled.bin");
/// `Enable-PnpDevice` refusing a device it cannot find: exit 1 and a
/// German message on stderr.
const ENABLE_REFUSED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_enable_pnpdevice_not_found_de.bin");
/// `pnputil /enable-device` of a device disabled since Windows started:
/// exit 1167, "Das Gerät ist nicht angeschlossen".
const PNPUTIL_REFUSED: &[u8] = include_bytes!(
    "../../../tests/fixtures/console/pnputil_enable_device_disabled_since_boot_de.bin"
);

/// The module with registry backups on, into `dir\backups`.
fn backing_up(mock: MockCommandRunner, dir: &Path) -> TweaksModule {
    std::fs::write(dir.join("hosts"), b"").unwrap();
    TweaksModule::with_paths(
        ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        },
        Arc::new(mock),
        dir.join("hosts"),
        dir.join("Registry.pol"),
        dir.join("backups"),
    )
}

/// The development PC with HPET disabled until `Enable-PnpDevice` ran,
/// which answers `enable` and leaves HPET reporting `after`.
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
    let msg = backing_up(mock.clone(), dir.path())
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(
        msg.starts_with("'High Precision Event Timer' is enabled again and works."),
        "{msg}"
    );
    assert!(msg.contains("registry backups"), "{msg}");

    let executed = mock.executed();
    let at = |what: &str| executed.iter().position(|c| c.contains(what)).unwrap();
    assert!(
        at("/v ConfigFlags") < at("Enable-PnpDevice"),
        "{executed:?}"
    );
    assert!(executed[at("Enable-PnpDevice")].contains(&format!("-InstanceId '{HPET}'")));

    let backup = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backup.len(), 1);
    assert_eq!(backup[0].key_path, format!(r"{ENUM_KEY}\{HPET}"));
    let bytes = std::fs::read(&backup[0].file_path).unwrap();
    let text = String::from_utf16(
        &bytes[2..]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(text.contains("\"ConfigFlags\"=dword:00000001"), "{text}");
}

#[tokio::test]
async fn a_refused_enable_leaves_the_finding_open() {
    let dir = sandbox("device_refused");
    let refused = CmdOutput::with_output(1, "", decode_output(ENABLE_REFUSED));
    let err = module(hpet_repair(refused, 22), dir.path(), b"")
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap_err();
    assert!(
        err.starts_with(
            "Windows did not enable 'High Precision Event Timer'; it is still disabled."
        ),
        "{err}"
    );
    assert!(
        err.contains("CmdletizationQuery_NotFound_DeviceID"),
        "{err}"
    );
}

#[tokio::test]
async fn a_device_that_starts_only_after_a_restart_says_so() {
    let dir = sandbox("device_restart");
    let err = module(
        hpet_repair(CmdOutput::ok(""), NEEDS_RESTART),
        dir.path(),
        b"",
    )
    .fix(&device_issue_id(HPET), None)
    .await
    .unwrap_err();
    assert!(err.contains("Restart Windows"), "{err}");

    let err = module(hpet_repair(CmdOutput::ok(""), 10), dir.path(), b"")
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap_err();
    assert!(err.contains("problem code 10: it cannot start"), "{err}");
}

#[tokio::test]
async fn without_a_backup_nothing_is_enabled() {
    let dir = sandbox("device_nobackup");
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc(22));
    mock.add_response(
        "/v ConfigFlags",
        CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"),
    );
    let err = backing_up(mock.clone(), dir.path())
        .fix(&device_issue_id(HVSERVICE), None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Enable-PnpDevice"))
    );
}

#[tokio::test]
async fn a_device_enabled_since_the_scan_is_left_alone() {
    let dir = sandbox("device_gone");
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc(0));
    let module = module(mock.clone(), dir.path(), b"");
    let msg = module.fix(&device_issue_id(HVSERVICE), None).await.unwrap();
    assert!(msg.contains("no longer disabled"), "{msg}");
    mock.set_devices(Vec::new());
    let msg = module.fix(&device_issue_id(HVSERVICE), None).await.unwrap();
    assert!(msg.contains("no longer connected"), "{msg}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
}

/// The memory Windows reported on the development PC on 2026-10-09
/// (`TotalPhysicalMemory`): 33119136 KB of the 32 GB installed.
const DEV_PC_RAM: u64 = 33_913_995_264;
/// The value the tuning tool had left there: exactly the installed 32 GB.
const TUNED_THRESHOLD: u64 = 33_554_432;

#[test]
fn services_stay_grouped_only_above_the_memory_windows_has() {
    assert!(keeps_services_grouped(TUNED_THRESHOLD, DEV_PC_RAM));
    assert!(!keeps_services_grouped(
        DEFAULT_SPLIT_THRESHOLD_KB,
        DEV_PC_RAM
    ));
    // Windows Sandbox has 0 there and 4 GB: every service on its own.
    assert!(!keeps_services_grouped(0, 4_293_857_280));
    assert!(!keeps_services_grouped(DEV_PC_RAM / 1024, DEV_PC_RAM));
}

/// #257: with under 3.5 GB Windows groups its services by its own
/// default, so neither that default nor a higher value changes anything
/// there. Where the default would split them, a higher value still does.
#[test]
fn a_pc_whose_services_windows_groups_anyway_has_no_finding() {
    const GB: u64 = 1024 * 1024 * 1024;
    // 4 GB installed, 3.4 GB left to Windows beside the graphics memory.
    let small = 3 * GB + 400 * 1024 * 1024;
    assert!(small / 1024 < DEFAULT_SPLIT_THRESHOLD_KB);
    assert!(!keeps_services_grouped(DEFAULT_SPLIT_THRESHOLD_KB, small));
    assert!(!keeps_services_grouped(DEFAULT_SPLIT_THRESHOLD_KB, 2 * GB));
    assert!(!keeps_services_grouped(TUNED_THRESHOLD, small));
    // A RAM size that could not be read is 0: nothing is judged by it.
    assert!(!keeps_services_grouped(TUNED_THRESHOLD, 0));
    // Exactly 3.5 GB and more: the default splits, a higher value does not.
    let enough = DEFAULT_SPLIT_THRESHOLD_KB * 1024;
    assert!(!keeps_services_grouped(DEFAULT_SPLIT_THRESHOLD_KB, enough));
    assert!(keeps_services_grouped(TUNED_THRESHOLD, enough));
    assert!(keeps_services_grouped(TUNED_THRESHOLD, 4_293_857_280));
}

/// `reg query` of the threshold as captured (3.5 GB), or with `kb`.
fn split_threshold_output(kb: u64) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
        ))
        .replace("0x380000", &format!("{kb:#x}")),
    )
}

async fn scan_split_threshold(answer: CmdOutput) -> Vec<Issue> {
    let dir = sandbox("split_scan");
    let mock = MockCommandRunner::new();
    mock.add_response("/v SvcHostSplitThresholdInKB", answer);
    healthy(&mock);
    module(mock, dir.path(), b"")
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .scan(None)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_threshold_above_the_memory_is_an_unticked_finding_that_needs_a_restart() {
    let issues = scan_split_threshold(split_threshold_output(TUNED_THRESHOLD)).await;
    assert_eq!(issues.len(), 1, "{issues:?}");
    let issue = &issues[0];
    assert_eq!(issue.id, SPLIT_THRESHOLD_ID);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert_eq!(issue.benefit, Some(RepairBenefit::Memory));
    assert!(issue.requires_reboot && !issue.is_selected);
    assert!(
        issue
            .description
            .starts_with("SvcHostSplitThresholdInKB is 32.0 GB, more than the 31.6 GB"),
        "{}",
        issue.description
    );
}

#[tokio::test]
async fn the_default_threshold_or_none_is_not_a_finding() {
    for answer in [
        split_threshold_output(DEFAULT_SPLIT_THRESHOLD_KB),
        split_threshold_output(0),
        // Not set: the captured answer for a missing value.
        CmdOutput::with_output(1, "\r\n\r\n", "FEHLER"),
    ] {
        let issues = scan_split_threshold(answer).await;
        assert!(issues.is_empty(), "{issues:?}");
    }
}

/// #257: a PC with 3 GB. Windows' own value is above its memory, and so
/// is a tuned one: neither is a finding, and a repair kept from an
/// earlier scan writes nothing.
#[tokio::test]
async fn on_a_small_pc_no_threshold_is_a_finding_or_repaired() {
    const THREE_GB: u64 = 3 * 1024 * 1024 * 1024;
    for kb in [DEFAULT_SPLIT_THRESHOLD_KB, TUNED_THRESHOLD] {
        let dir = sandbox("split_small");
        let mock = MockCommandRunner::new();
        mock.add_response("/v SvcHostSplitThresholdInKB", split_threshold_output(kb));
        healthy(&mock);
        let module = module(mock.clone(), dir.path(), b"").with_ram(Arc::new(|| THREE_GB));
        let issues = module.scan(None).await.unwrap();
        assert!(issues.is_empty(), "{kb}: {issues:?}");

        let msg = module.fix(SPLIT_THRESHOLD_ID, None).await.unwrap();
        assert!(msg.contains("nothing to change"), "{msg}");
        assert!(
            !mock.executed().iter().any(|c| c.contains("reg.exe add")),
            "{:?}",
            mock.executed()
        );
    }
}

const QUERY_THRESHOLD: &str =
    r"reg.exe query HKLM\SYSTEM\CurrentControlSet\Control /v SvcHostSplitThresholdInKB";

/// Tuned until `reg add` ran, which answers `add`, then `after`.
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
async fn the_threshold_is_backed_up_reset_and_read_back() {
    let dir = sandbox("split_fix");
    let mock = split_repair(CmdOutput::ok(""), DEFAULT_SPLIT_THRESHOLD_KB);
    let msg = backing_up(mock.clone(), dir.path())
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("Restart Windows"), "{msg}");
    assert!(mock.executed().contains(&format!(
        r"reg.exe add {CONTROL_KEY} /v SvcHostSplitThresholdInKB /t REG_DWORD /d 3670016 /f"
    )));
    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, CONTROL_KEY);
}

#[tokio::test]
async fn a_threshold_that_does_not_change_is_a_failure() {
    let dir = sandbox("split_refused");
    let refused = CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert");
    let err = module(split_repair(refused, TUNED_THRESHOLD), dir.path(), b"")
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");

    let err = module(
        split_repair(CmdOutput::ok(""), TUNED_THRESHOLD),
        dir.path(),
        b"",
    )
    .with_ram(Arc::new(|| DEV_PC_RAM))
    .fix(SPLIT_THRESHOLD_ID, None)
    .await
    .unwrap_err();
    assert!(err.contains("reads 33554432"), "{err}");
}

#[tokio::test]
async fn a_threshold_reset_meanwhile_is_left_alone_and_a_failed_backup_changes_nothing() {
    let dir = sandbox("split_left");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "/v SvcHostSplitThresholdInKB",
        split_threshold_output(DEFAULT_SPLIT_THRESHOLD_KB),
    );
    let msg = module(mock.clone(), dir.path(), b"")
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("nothing to change"), "{msg}");

    // The backup reads the value again; this time nobody answers.
    let mock = MockCommandRunner::new();
    mock.add_response(
        "/v SvcHostSplitThresholdInKB",
        split_threshold_output(TUNED_THRESHOLD),
    );
    mock.add_response_after(
        "/v SvcHostSplitThresholdInKB",
        "/v SvcHostSplitThresholdInKB",
        CmdOutput::failed(1, "FEHLER"),
    );
    let err = backing_up(mock.clone(), dir.path())
        .with_ram(Arc::new(|| DEV_PC_RAM))
        .fix(SPLIT_THRESHOLD_ID, None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));
}

/// pnputil refused the development PC's Microsoft Hypervisor Service on
/// 2026-10-08, and in Windows Sandbox it refused the NDIS enumerator once
/// it had been disabled across a restart. The repair does not ask it.
#[tokio::test]
async fn the_repair_does_not_rely_on_pnputil() {
    let refused = decode_output(PNPUTIL_REFUSED);
    assert!(refused.contains(r"ROOT\NdisVirtualBus\0000"), "{refused}");
    let dir = sandbox("device_pnputil");
    let mock = hpet_repair(CmdOutput::ok(""), 0);
    mock.add_response("pnputil.exe", CmdOutput::with_output(1167, refused, ""));
    module(mock.clone(), dir.path(), b"")
        .fix(&device_issue_id(HPET), None)
        .await
        .unwrap();
    assert!(!mock.executed().iter().any(|c| c.contains("pnputil")));
}

/// A scan of `services` on top of a healthy PC with these `devices`.
async fn scan_chains(services: MockCommandRunner, devices: Vec<PnpDevice>) -> Vec<Issue> {
    let dir = sandbox("chain_scan");
    healthy(&services);
    services.set_devices(devices);
    module(services, dir.path(), b"").scan(None).await.unwrap()
}

/// The development PC on 2026-10-08: CmService could not start because
/// HvHost stopped with error 31, because the device its driver serves
/// was disabled. One finding names the chain and repairs the device.
#[tokio::test]
async fn the_chain_leads_the_device_finding_and_nothing_is_reported_twice() {
    let issues = scan_chains(dev_pc_services(31), dev_pc(22)).await;
    let hv: Vec<&Issue> = issues
        .iter()
        .filter(|i| i.id.ends_with(&slug(HVSERVICE)))
        .collect();
    assert_eq!(hv.len(), 1, "{issues:?}");
    let hv = hv[0];
    assert_eq!(hv.id, device_issue_id(HVSERVICE));
    assert!(
        hv.description.starts_with(
            "Container-Manager-Dienst (CmService) cannot start: HV-Hostdienst (HvHost) failed (exit code 31) because the device 'Microsoft Hypervisor Service' is disabled. This Windows device is disabled"
        ),
        "{}",
        hv.description
    );
    assert!(
        hv.technical_details.contains(
            r"Service chain: CmService (exit code 1068) -> HvHost (exit code 31) -> driver hvservice -> device ROOT\HVSERVICE\0000 (problem code 22)"
        ),
        "{}",
        hv.technical_details
    );
    assert!(hv.is_selected && !hv.advice_only);
    assert!(!issues.iter().any(|i| i.id.starts_with(CHAIN_ID_PREFIX)));
}

/// #141, the state captured in Windows Sandbox: W32Time cannot start
/// because the driver cdfs is switched off. No device reports a problem,
/// so no chain ended there and WinMedic said nothing.
#[tokio::test]
async fn a_service_waiting_for_a_switched_off_driver_is_advice() {
    let issues = scan_chains(
        crate::modules::service_chain::test_support::waits_for_a_switched_off_driver(),
        Vec::new(),
    )
    .await;
    let issue = issues
        .iter()
        .find(|i| i.id == "tweak_driver_off_cdfs")
        .unwrap_or_else(|| panic!("{issues:?}"));
    assert_eq!(issue.title, "'Windows-Zeitgeber' cannot start");
    assert!(issue.advice_only && !issue.is_selected && !issue.will_repair());
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(
        issue.description,
        "Windows-Zeitgeber (W32Time) cannot start because the driver 'CD/DVD File System Reader (cdfs)' is switched off. WinMedic does not know which start type this driver had, so it changes nothing."
    );
    assert_eq!(
        issue.technical_details,
        "Driver: CD/DVD File System Reader (cdfs)\nSTART_TYPE: 4 (switched off)\nService chain: W32Time (exit code 1068) -> driver cdfs (START_TYPE 4, switched off; not loaded)"
    );
    assert!(
        issue.fix_steps[0].contains("sc config cdfs start= demand"),
        "{:?}",
        issue.fix_steps
    );
    assert_eq!(
        issue.fix_steps[1],
        "Start 'Windows-Zeitgeber' again, or restart Windows"
    );
    assert_eq!(
        issues
            .iter()
            .filter(|i| i.id.starts_with(DRIVER_OFF_ID_PREFIX))
            .count(),
        1
    );
}

/// The same services once the device works: no chain, no finding.
#[tokio::test]
async fn without_a_device_behind_it_a_stopped_service_is_not_reported_here() {
    let issues = scan_chains(dev_pc_services(31), dev_pc(0)).await;
    assert!(
        !issues
            .iter()
            .any(|i| i.id.ends_with(&slug(HVSERVICE)) || i.id.starts_with(CHAIN_ID_PREFIX)),
        "{issues:?}"
    );
}

/// A hint claims nothing, but a service on this PC that stops because of
/// its device is a fault seen here: the hint becomes a ticked warning.
#[tokio::test]
async fn a_hint_that_stops_a_service_here_becomes_a_ticked_warning() {
    let services = listing(&[("VpnClient", "VPN Client", 1, 1068)]);
    services.add_response("qc VpnClient", depends_on("VpnClient", &["NdisVirtualBus"]));
    services.add_response(
        "qc NdisVirtualBus",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "NdisVirtualBus")),
    );
    let issues = scan_chains(services, dev_pc(0)).await;
    let ndis = issues
        .iter()
        .find(|i| i.id == device_issue_id(NDIS_BUS))
        .unwrap();
    assert_eq!(ndis.severity, Severity::Warning);
    assert!(ndis.is_selected);
    assert!(
        ndis.description.starts_with(
            "VPN Client (VpnClient) cannot start because the device 'NDIS Virtual Network Adapter Enumerator' is disabled."
        ),
        "{}",
        ndis.description
    );
    assert!(!ndis.description.contains(NO_KNOWN_FAULT));
    // HPET stops nothing and stays a hint.
    let hpet = issues
        .iter()
        .find(|i| i.id == device_issue_id(HPET))
        .unwrap();
    assert!(!hpet.is_selected);
}

const CAMERA: &str = r"USB\VID_046D&PID_0943&MI_00\9&B24F85A&0&0000";

/// A webcam that is no Windows system device, reporting `problem`.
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

/// A service in state `state` with exit code `exit` that depends on the
/// webcam's driver.
fn camera_host(state: u32, exit: u32) -> MockCommandRunner {
    let services = listing(&[("CameraHost", "Camera Host", state, exit)]);
    services.add_response("qc CameraHost", depends_on("CameraHost", &["usbvideo"]));
    services.add_response(
        "qc usbvideo",
        CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", "usbvideo")),
    );
    services
}

/// The development PC's devices and the webcam reporting `problem`.
fn with_camera(problem: u32) -> Vec<PnpDevice> {
    let mut devices = dev_pc(0);
    devices.push(camera(problem));
    devices
}

fn chain_finding(issues: &[Issue]) -> &Issue {
    issues
        .iter()
        .find(|i| i.id.starts_with(CHAIN_ID_PREFIX))
        .unwrap_or_else(|| panic!("{issues:?}"))
}

/// A service stopped by a device that is no Windows system device and
/// has a problem other than being disabled: the finding names the chain
/// and leaves the repair to where it belongs.
#[tokio::test]
async fn a_chain_to_a_device_that_failed_is_advice() {
    let issues = scan_chains(camera_host(1, 1068), with_camera(43)).await;
    let chain = chain_finding(&issues);
    assert_eq!(chain.title, "'Camera Host' cannot start");
    assert!(chain.advice_only && !chain.is_selected);
    assert_eq!(
        chain.recommended_fix,
        "Repair 'Brio 500' under Devices & Drivers"
    );
    assert!(
        chain
            .description
            .starts_with("Camera Host (CameraHost) cannot start because the device 'Brio 500'"),
        "{}",
        chain.description
    );
}

/// The same service stopped by a disabled device: a repair that enables
/// it, unticked, since nothing shows that nobody disabled it on purpose.
#[tokio::test]
async fn a_chain_to_a_disabled_device_offers_to_enable_it() {
    let issues = scan_chains(camera_host(1, 1068), with_camera(22)).await;
    let chain = chain_finding(&issues);
    assert_eq!(chain.id, chain_issue_id(CAMERA));
    assert_eq!(chain.title, "'Camera Host' cannot start");
    assert!(!chain.advice_only, "it is a repair");
    assert!(!chain.is_selected, "it starts unticked");
    assert_eq!(chain.severity, Severity::Warning);
    assert_eq!(chain.risk_score, RiskScore::Medium);
    assert_eq!(chain.benefit, Some(RepairBenefit::Devices));
    assert_eq!(chain.recommended_fix, "Enable 'Brio 500' again");
    assert_eq!(
        chain.description,
        "Camera Host (CameraHost) cannot start because the device 'Brio 500' is disabled. Enabling the device lets the service start. Leave this unticked if the device was disabled on purpose."
    );
    assert_eq!(
        chain.fix_steps,
        [
            format!(
                "Run Enable-PnpDevice -InstanceId '{CAMERA}' -Confirm:$false -ErrorAction Stop (Device Manager: Enable device)"
            ),
            "Check that the device no longer reports a problem".to_string(),
        ]
    );
    assert!(
        chain.technical_details.contains(&format!(
            "Instance ID: {CAMERA}\nProblem code: 22 (disabled)\nService chain: CameraHost (exit code 1068) -> driver usbvideo -> device {CAMERA} (problem code 22)"
        )),
        "{}",
        chain.technical_details
    );
    // The device has one finding, and it is not listed as a Windows
    // system device.
    assert!(!issues.iter().any(|i| i.id == device_issue_id(CAMERA)));
}

/// The webcam disabled while `services` are as they are, until
/// `Enable-PnpDevice` ran and left it reporting `after`.
fn camera_repair(services: MockCommandRunner, after: u32) -> MockCommandRunner {
    services.set_devices(with_camera(22));
    // The captured `reg query` of HPET's key, as the webcam's.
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
    let msg = backing_up(mock.clone(), dir.path())
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap();
    assert_eq!(
        msg,
        "'Brio 500' is enabled again and works. If 'Camera Host' is still stopped, restart Windows. Its old setting is in the registry backups. To disable it again: Device Manager -> right-click it -> Disable device."
    );

    let executed = mock.executed();
    let at = |what: &str| executed.iter().position(|c| c.contains(what)).unwrap();
    assert!(
        at("/v ConfigFlags") < at("Enable-PnpDevice"),
        "{executed:?}"
    );
    assert!(executed[at("Enable-PnpDevice")].contains(&format!("-InstanceId '{CAMERA}'")));
    let enabled = executed
        .iter()
        .filter(|c| c.contains("Enable-PnpDevice"))
        .count();
    assert_eq!(enabled, 1, "only the webcam: {executed:?}");

    let backup = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backup.len(), 1);
    assert_eq!(backup[0].key_path, format!(r"{ENUM_KEY}\{CAMERA}"));
}

/// The chain is the only reason to touch a device outside the table.
/// Once the service runs, or stopped without an error, nothing is
/// enabled.
#[tokio::test]
async fn a_device_no_service_waits_for_any_more_is_left_disabled() {
    for (state, exit) in [(4, 0), (1, 0)] {
        let dir = sandbox("chain_fix_gone");
        let mock = camera_repair(camera_host(state, exit), 0);
        let msg = module(mock.clone(), dir.path(), b"")
            .fix(&chain_issue_id(CAMERA), None)
            .await
            .unwrap();
        assert_eq!(
            msg,
            "No service waits for 'Brio 500' any more - nothing to change."
        );
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("Enable-PnpDevice") || c.contains("ConfigFlags")),
            "{:?}",
            mock.executed()
        );
    }
}

/// A PC that may not list its services cannot show that a service waits
/// for the device: nothing is enabled.
#[tokio::test]
async fn without_the_service_list_no_device_is_enabled_for_a_service() {
    let dir = sandbox("chain_fix_refused");
    let services = MockCommandRunner::new();
    services.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    let mock = camera_repair(services, 0);
    let err = module(mock.clone(), dir.path(), b"")
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("Aborted: could not check which services wait for 'Brio 500'"),
        "{err}"
    );
    assert!(err.ends_with("Nothing was changed."), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Enable-PnpDevice"))
    );
}

/// Enabled or unplugged since the scan: nothing to do, and nothing asked
/// of the services.
#[tokio::test]
async fn a_waited_for_device_enabled_or_gone_since_the_scan_is_left_alone() {
    let dir = sandbox("chain_fix_changed");
    let mock = camera_host(1, 1068);
    mock.set_devices(with_camera(0));
    let module = module(mock.clone(), dir.path(), b"");
    let msg = module.fix(&chain_issue_id(CAMERA), None).await.unwrap();
    assert_eq!(msg, "'Brio 500' is no longer disabled - nothing to change.");
    mock.set_devices(dev_pc(0));
    let msg = module.fix(&chain_issue_id(CAMERA), None).await.unwrap();
    assert!(msg.contains("no longer connected"), "{msg}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
}

/// A disabled device no service waits for has no finding, and its id as
/// a Windows system device's repairs nothing: only the table and a chain
/// enable a device.
#[tokio::test]
async fn a_disabled_device_outside_the_table_is_not_enabled_as_a_system_device() {
    let dir = sandbox("chain_fix_not_core");
    let mock = camera_repair(camera_host(1, 1068), 0);
    let msg = module(mock.clone(), dir.path(), b"")
        .fix(&device_issue_id(CAMERA), None)
        .await
        .unwrap();
    assert!(msg.contains("no longer connected"), "{msg}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
}

/// Windows refusing, or starting the device only after a restart, leaves
/// the finding open, as for a Windows system device.
#[tokio::test]
async fn a_waited_for_device_windows_does_not_start_leaves_the_finding_open() {
    let dir = sandbox("chain_fix_open");
    let err = module(camera_repair(camera_host(1, 1068), 22), dir.path(), b"")
        .fix(&chain_issue_id(CAMERA), None)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("Windows did not enable 'Brio 500'; it is still disabled."),
        "{err}"
    );
    let err = module(
        camera_repair(camera_host(1, 1068), NEEDS_RESTART),
        dir.path(),
        b"",
    )
    .fix(&chain_issue_id(CAMERA), None)
    .await
    .unwrap_err();
    assert!(err.contains("Restart Windows"), "{err}");
}

/// A PC that may not list its services still gets its device findings.
#[tokio::test]
async fn devices_are_reported_when_the_services_cannot_be_listed() {
    let services = MockCommandRunner::new();
    services.add_response("query type= service", CmdOutput::failed(5, "FEHLER"));
    let issues = scan_chains(services, dev_pc(22)).await;
    let hv = issues
        .iter()
        .find(|i| i.id == device_issue_id(HVSERVICE))
        .unwrap();
    assert!(
        hv.description
            .starts_with("This Windows device is disabled")
    );
}
