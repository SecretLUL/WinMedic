use super::tests::{add_healthy_extra_checks, build_preg, reg_output};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn sandbox(name: &str) -> TempDir {
    TempDir::new(&format!("tweaks_sec_{name}"))
}

fn utf16le_reg(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

const DSREGCMD_STANDALONE: &str = "AzureAdJoined : NO\r\nEnterpriseJoined : NO\r\n";

fn healthy_mock() -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":12,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_extra_checks(&mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    mock
}

fn build_module(mock: MockCommandRunner, dir: &Path, auto_backup: bool) -> TweaksModule {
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

// =============================================================================
// 1. BCD / msconfig tweak traps
// =============================================================================

#[test]
fn bcd_wmi_parser_maps_official_element_types_and_avoids_numproc_false_positives() {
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
    let state = parse_bcd_wmi_json(&json).unwrap();
    assert_eq!(state.logical_cpus, 12);
    assert_eq!(state.numproc, Some(4));
    assert_eq!(state.truncatememory, Some(4_294_967_296));
    assert_eq!(state.useplatformclock, Some(true));
    assert_eq!(state.safeboot.as_deref(), Some("Minimal (0)"));
    assert_eq!(state.testsigning, Some(true));
    assert_eq!(state.nointegritychecks, Some(true));

    let ids: Vec<&str> = bcd_hits(&state).into_iter().map(|h| h.id).collect();
    assert_eq!(
        ids,
        [
            BCD_NUMPROC_ID,
            BCD_TRUNCATE_MEMORY_ID,
            BCD_USE_PLATFORM_CLOCK_ID,
            BCD_SAFE_BOOT_ID,
            BCD_TEST_SIGNING_ID,
            BCD_NO_INTEGRITY_CHECKS_ID,
        ]
    );

    // numproc == logical_cpus MUST NOT raise a finding.
    let equal_cpus = BcdState {
        logical_cpus: 12,
        numproc: Some(12),
        useplatformclock: Some(false),
        testsigning: Some(false),
        nointegritychecks: Some(false),
        ..Default::default()
    };
    assert!(bcd_hits(&equal_cpus).is_empty());

    // numproc > logical_cpus or unknown logical_cpus (0) MUST NOT raise a finding.
    let unknown_cpus = BcdState {
        logical_cpus: 0,
        numproc: Some(4),
        ..Default::default()
    };
    assert!(bcd_hits(&unknown_cpus).is_empty());

    // Single-object `elements` payload (PowerShell scalar serialization quirk).
    let single = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":{{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}}}}"#
    );
    let single_state = parse_bcd_wmi_json(&single).unwrap();
    assert_eq!(single_state.useplatformclock, Some(true));
}

#[test]
fn bcdedit_fallback_parses_multilingual_output_and_fails_safe() {
    // Healthy German Windows `bcdedit /enum {current}` uses localized row
    // labels (`Bezeichner`, `Gerät`, `Pfad`, `Systemstamm`) with no traps —
    // must succeed as healthy rather than triggering `BCD_NOT_CHECKED`.
    let healthy_german = "\r\nWindows-Startladeprogramm\r\n-------------------------\r\n\
Bezeichner              {current}\r\n\
Gerät                   partition=C:\r\n\
Pfad                    \\WINDOWS\\system32\\winload.efi\r\n\
Beschreibung            Windows 11\r\n\
Gebietsschema           de-DE\r\n\
Betriebssystemgerät     partition=C:\r\n\
Systemstamm             \\WINDOWS\r\n";
    let healthy_state = parse_bcdedit_enum(healthy_german, 16).unwrap();
    assert!(bcd_hits(&healthy_state).is_empty(), "{healthy_state:?}");

    // Localized German labels alongside ASCII BCD tweak keys.
    let german = "\r\nWindows-Startladeprogramm\r\n-------------------------\r\n\
Bezeichner              {current}\r\n\
Gerät                   partition=C:\r\n\
Pfad                    \\WINDOWS\\system32\\winload.efi\r\n\
numproc                 4\r\n\
truncatememory          0x100000000\r\n\
useplatformclock        Ja\r\n\
safeboot                Minimal\r\n\
testsigning             Nein\r\n\
nointegritychecks       Ja\r\n";

    let state = parse_bcdedit_enum(german, 16).unwrap();
    assert_eq!(state.numproc, Some(4));
    assert_eq!(state.truncatememory, Some(0x1_0000_0000));
    assert_eq!(state.useplatformclock, Some(true));
    assert_eq!(state.safeboot.as_deref(), Some("Minimal"));
    assert_eq!(state.testsigning, Some(false));
    assert_eq!(state.nointegritychecks, Some(true));

    // Unknown localized boolean token fails safe (None -> no invented finding).
    let unknown_bool = "Bezeichner {current}\r\nuseplatformclock MaybeLocalizedToken\r\n";
    let safe_state = parse_bcdedit_enum(unknown_bool, 8).unwrap();
    assert_eq!(safe_state.useplatformclock, None);
    assert!(bcd_hits(&safe_state).is_empty());

    // Error text without any BCD markers must still return Err.
    assert!(parse_bcdedit_enum("Zugriff verweigert.", 8).is_err());
}

#[test]
fn bcdedit_bool_parses_cyrillic_russian_and_standard_localized_tokens() {
    // Russian Windows prints Cyrillic "Да" / "Нет" (previously missed because
    // only Latin "da" was listed).
    let russian = "\r\nЗагрузка Windows\r\n----------------\r\n\
Идентификатор           {current}\r\n\
useplatformclock        Да\r\n\
testsigning             Нет\r\n\
nointegritychecks       ДА\r\n";
    let state = parse_bcdedit_enum(russian, 12).unwrap();
    assert_eq!(state.useplatformclock, Some(true));
    assert_eq!(state.testsigning, Some(false));
    assert_eq!(state.nointegritychecks, Some(true));

    // Additional Windows display languages (FR, ES, PT, IT, PL, TR, CS, NL, UK, JP, ZH, KO).
    for (yes_tok, no_tok) in [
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
        let dump = format!(
            "identifier {{current}}\r\nuseplatformclock {yes_tok}\r\ntestsigning {no_tok}\r\n"
        );
        let s = parse_bcdedit_enum(&dump, 8).unwrap();
        assert_eq!(s.useplatformclock, Some(true), "yes token: {yes_tok}");
        assert_eq!(s.testsigning, Some(false), "no token: {no_tok}");
    }
}

/// Build a synthetic `RawSMBIOSData` buffer from `(struct_type, formatted_body)` entries.
fn build_smbios_raw(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut table = Vec::new();
    for (idx, &(stype, body)) in entries.iter().enumerate() {
        let len = (4 + body.len()) as u8;
        table.push(stype);
        table.push(len);
        table.extend_from_slice(&(idx as u16).to_le_bytes());
        table.extend_from_slice(body);
        // Empty string set terminator.
        table.extend_from_slice(&[0, 0]);
    }
    let mut raw = vec![0u8, 3, 2, 0];
    raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
    raw.extend_from_slice(&table);
    raw
}

fn smbios_type4_body(
    proc_type: u8,
    status: u8,
    core_count: u8,
    thread_count: u8,
    core_count2: Option<u16>,
    thread_count2: Option<u16>,
) -> Vec<u8> {
    // Full formatted length = 0x30 (48 bytes) => body after 4-byte header is 44 bytes.
    let mut full = [0u8; 0x30];
    full[0x05] = proc_type;
    full[0x18] = status;
    full[0x23] = core_count;
    full[0x25] = thread_count;
    if let Some(cc2) = core_count2 {
        full[0x2A..0x2C].copy_from_slice(&cc2.to_le_bytes());
    }
    if let Some(tc2) = thread_count2 {
        full[0x2E..0x30].copy_from_slice(&tc2.to_le_bytes());
    }
    full[4..].to_vec()
}

#[test]
fn smbios_type4_parser_reads_hardware_threads_independently_of_os_cap() {
    // Single populated 12-thread CPU alongside an unpopulated socket and a non-CPU entry.
    let populated_12 = smbios_type4_body(0x03, 0x41, 6, 12, None, None);
    let empty_socket = smbios_type4_body(0x03, 0x00, 6, 12, None, None);
    let math_coproc = smbios_type4_body(0x04, 0x41, 1, 1, None, None);
    let raw = build_smbios_raw(&[
        (0, &[0u8; 16]),
        (4, &populated_12),
        (4, &empty_socket),
        (4, &math_coproc),
    ]);
    assert_eq!(parse_smbios_type4_threads(&raw), Some(12));

    // Dual-socket SMBIOS 3.0+ with ThreadCount == 0xFF -> ThreadCount2 (256 each = 512).
    let high_core = smbios_type4_body(0x03, 0x41, 0xFF, 0xFF, Some(128), Some(256));
    let dual = build_smbios_raw(&[(4, &high_core), (4, &high_core)]);
    assert_eq!(parse_smbios_type4_threads(&dual), Some(512));

    // Legacy Type 4 where ThreadCount is 0 falls back to CoreCount.
    let core_only = smbios_type4_body(0x03, 0x41, 8, 0, None, None);
    assert_eq!(
        parse_smbios_type4_threads(&build_smbios_raw(&[(4, &core_only)])),
        Some(8)
    );

    // Truncated / empty / garbage buffers safely yield None.
    assert_eq!(parse_smbios_type4_threads(&[]), None);
    assert_eq!(parse_smbios_type4_threads(&[0; 7]), None);
    assert_eq!(parse_smbios_type4_threads(&[0; 20]), None);
}

#[tokio::test]
async fn bcdedit_fallback_detects_active_numproc_cap_after_reboot() {
    // Simulate a 12-thread CPU already rebooted with `numproc = 4`:
    // OS-visible available_parallelism() is 4, so `cpu_count` returns 4,
    // while `BCD_WMI_SCRIPT` fails BcdStore but still reports Win32_Processor
    // ThreadCount = 12 in its error JSON.
    let dir = sandbox("bcd_numproc_reboot");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":false,"logical_cpus":12,"error":"BcdStore denied"}"#),
    );
    mock.add_response(
        "bcdedit.exe /enum {current}",
        CmdOutput::ok("identifier              {current}\r\nnumproc                 4\r\n"),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let module = build_module(mock, dir.path(), false).with_cpu_count(Arc::new(|| 4));
    let issues = module.scan(None).await.unwrap();
    let numproc = issues
        .iter()
        .find(|i| i.id == BCD_NUMPROC_ID)
        .expect("numproc=4 cap on 12-thread CPU must still be detected after reboot");
    assert!(numproc.title.contains("4 of 12"), "{}", numproc.title);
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
async fn bcd_wmi_script_parses_in_powershell() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(BCD_WMI_SCRIPT).await,
        0
    );
}

#[tokio::test]
async fn bcd_scan_uses_wmi_and_falls_back_to_bcdedit_or_reports_not_checked() {
    let dir = sandbox("bcd_scan");
    let mock = MockCommandRunner::new();
    // WMI fails -> fallback to bcdedit /enum {current}.
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":false,"error":"denied"}"#),
    );
    mock.add_response(
        "bcdedit.exe /enum {current}",
        CmdOutput::ok(
            "identifier              {current}\r\nnumproc                 4\r\ntestsigning             Yes\r\n",
        ),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let module = build_module(mock, dir.path(), false);
    let issues = module.scan(None).await.unwrap();
    let numproc = issues.iter().find(|i| i.id == BCD_NUMPROC_ID).unwrap();
    assert!(numproc.requires_reboot);
    assert!(!numproc.is_selected);
    assert_eq!(numproc.risk_score, RiskScore::High);
    assert_eq!(numproc.severity, Severity::Warning);

    let testsign = issues.iter().find(|i| i.id == BCD_TEST_SIGNING_ID).unwrap();
    assert!(testsign.requires_reboot);
    assert!(!testsign.is_selected);
    assert_eq!(testsign.severity, Severity::Info);

    // Both WMI and bcdedit fail -> BCD_NOT_CHECKED.
    let dir2 = sandbox("bcd_not_checked");
    let mock2 = MockCommandRunner::new();
    mock2.add_response("BcdStore", CmdOutput::failed(1, "Access denied"));
    mock2.add_response("bcdedit.exe", CmdOutput::failed(1, "Access denied"));
    mock2.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock2.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock2.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_extra_checks(&mock2);
    mock2.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock2.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let mod2 = build_module(mock2, dir2.path(), false);
    let issues2 = mod2.scan(None).await.unwrap();
    assert!(issues2.is_empty(), "{issues2:?}");
    assert!(
        mod2.not_checked().iter().any(|n| n == BCD_NOT_CHECKED),
        "{:?}",
        mod2.not_checked()
    );
}

#[tokio::test]
async fn bcd_fix_deletes_value_and_verifies_readback_and_catches_failure() {
    let dir = sandbox("bcd_fix");
    let mock = MockCommandRunner::new();
    let before = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[{{"type":{BCD_TYPE_USE_PLATFORM_CLOCK},"boolean":true}}]}}"#
    );
    let after = r#"{"ok":true,"logical_cpus":12,"elements":[]}"#;
    mock.add_response("BcdStore", CmdOutput::ok(&before));
    mock.add_response(
        "bcdedit.exe /export ",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response(
        "bcdedit.exe /deletevalue {current} useplatformclock",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "/deletevalue {current} useplatformclock",
        "BcdStore",
        CmdOutput::ok(after),
    );

    let msg = build_module(mock.clone(), dir.path(), false)
        .fix(BCD_USE_PLATFORM_CLOCK_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("useplatformclock"), "{msg}");
    assert!(msg.contains("BCD backup"), "{msg}");
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.starts_with("bcdedit.exe /export ")),
        "{:?}",
        mock.executed()
    );
    assert!(
        mock.executed()
            .iter()
            .any(|c| c == "bcdedit.exe /deletevalue {current} useplatformclock"),
        "{:?}",
        mock.executed()
    );

    // Read-back failure: bcdedit claims success, but element is still active.
    let mock_fail = MockCommandRunner::new();
    mock_fail.add_response("BcdStore", CmdOutput::ok(&before));
    mock_fail.add_response(
        "bcdedit.exe /export ",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock_fail.add_response(
        "bcdedit.exe /deletevalue {current} useplatformclock",
        CmdOutput::ok(""),
    );
    let err = build_module(mock_fail, dir.path(), false)
        .fix(BCD_USE_PLATFORM_CLOCK_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("still active"), "{err}");

    // Export failure must abort before running /deletevalue.
    let mock_export_fail = MockCommandRunner::new();
    mock_export_fail.add_response("BcdStore", CmdOutput::ok(&before));
    mock_export_fail.add_response(
        "bcdedit.exe /export ",
        CmdOutput::failed(1, "Access is denied."),
    );
    let err = build_module(mock_export_fail.clone(), dir.path(), false)
        .fix(BCD_USE_PLATFORM_CLOCK_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("bcdedit /export failed"), "{err}");
    assert!(
        !mock_export_fail
            .executed()
            .iter()
            .any(|c| c.contains("/deletevalue")),
        "{:?}",
        mock_export_fail.executed()
    );

    // BitLocker active on system volume + testsigning: suspend for 1 reboot first.
    let before_ts = format!(
        r#"{{"ok":true,"logical_cpus":12,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
    );
    let mock_bl = MockCommandRunner::new();
    mock_bl.add_response("BcdStore", CmdOutput::ok(&before_ts));
    mock_bl.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    mock_bl.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
    mock_bl.add_response("manage-bde.exe", CmdOutput::ok("Protectors suspended."));
    mock_bl.add_response(
        "bcdedit.exe /deletevalue {current} testsigning",
        CmdOutput::ok(""),
    );
    mock_bl.add_response_after(
        "/deletevalue {current} testsigning",
        "BcdStore",
        CmdOutput::ok(after),
    );
    let msg = build_module(mock_bl.clone(), dir.path(), false)
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("BitLocker protection"), "{msg}");
    assert!(
        mock_bl
            .executed()
            .iter()
            .any(|c| c.contains("manage-bde.exe -protectors -disable") && c.contains("-rc 1")),
        "{:?}",
        mock_bl.executed()
    );

    // BitLocker suspension failure must abort before /deletevalue.
    let mock_bl_fail = MockCommandRunner::new();
    mock_bl_fail.add_response("BcdStore", CmdOutput::ok(&before_ts));
    mock_bl_fail.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    mock_bl_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
    mock_bl_fail.add_response("manage-bde.exe", CmdOutput::failed(1, "Access denied"));
    let err = build_module(mock_bl_fail.clone(), dir.path(), false)
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("BitLocker protection is active"), "{err}");
    assert!(
        !mock_bl_fail
            .executed()
            .iter()
            .any(|c| c.contains("/deletevalue")),
        "{:?}",
        mock_bl_fail.executed()
    );
}

#[test]
fn non_ascii_utf8_boundaries_never_panic_in_tweaks_parsers() {
    // Profiles: non-ASCII characters straddling byte 5 (`André`, `Иван`, `田中`).
    assert!(!is_temp_profile_path(r"C:\Users\André"));
    assert!(!is_temp_profile_path(r"C:\Users\Иван"));
    assert!(!is_temp_profile_path(r"C:\Users\田中"));
    // Defender exclusions: non-ASCII at bytes 3..5 (`Ü`, `Ö`).
    let excl = parse_defender_exclusions_json(
        r#"{"ok":true,"paths":["C:\\Übungen\\app","D:\\Öffentlich\\tool"],"extensions":[],"processes":[]}"#,
    )
    .unwrap();
    assert_eq!(excl.paths.len(), 2);
}

// =============================================================================
// 2. Temporary user profile (.bak bug)
// =============================================================================

#[tokio::test]
async fn temp_profile_bak_bug_raises_reassuring_advice_only_finding() {
    let dir = sandbox("temp_profile");
    let mock = MockCommandRunner::new();
    let profile_dump = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-18
    ProfileImagePath    REG_EXPAND_SZ    %systemroot%\system32\config\systemprofile
    State    REG_DWORD    0x0

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-100-200-300-1001
    ProfileImagePath    REG_EXPAND_SZ    C:\Users\TEMP.DESKTOP-PC
    State    REG_DWORD    0x800

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-100-200-300-1001.bak
    ProfileImagePath    REG_EXPAND_SZ    C:\Users\Alice
    State    REG_DWORD    0x8000";
    mock.add_response(
        format!("query {PROFILE_LIST_KEY}"),
        reg_output(profile_dump),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let module = build_module(mock, dir.path(), false);
    let issues = module.scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == TEMP_PROFILE_ID).unwrap();
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert!(!issue.is_repairable());
    assert!(
        issue.description.contains(r"C:\Users\Alice"),
        "{}",
        issue.description
    );
    assert!(
        issue.description.contains("NOT been deleted"),
        "{}",
        issue.description
    );
    // Advice-only: fix() refuses to mutate ProfileList.
    assert!(module.fix(TEMP_PROFILE_ID, None).await.is_err());

    // Healthy profile list (including a username like Template) raises nothing.
    let healthy_profiles = registry::parse_reg_query(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-100-200-300-1001
    ProfileImagePath    REG_EXPAND_SZ    C:\Users\Template
    State    REG_DWORD    0x100",
    );
    assert!(find_temp_profile(&healthy_profiles).is_none());
}

// =============================================================================
// 3. Orphaned IFEO Debugger, Broken Winlogon\Shell & Non-Domain Policy Locks
// =============================================================================

#[tokio::test]
async fn ifeo_flags_missing_target_and_ignores_existing_debugger_like_procexp() {
    let dir = sandbox("ifeo");
    let existing_procexp = dir.path().join("procexp64.exe");
    std::fs::write(&existing_procexp, b"MZ").unwrap();
    let missing_tool = dir.path().join("deleted_blocker.exe");

    let mock = MockCommandRunner::new();
    // taskmgr.exe -> existing Process Explorer (MUST NOT be flagged!)
    mock.add_response(
        format!("query {} /v Debugger", ifeo_key("taskmgr.exe")),
        reg_output(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe\r\n    Debugger    REG_SZ    \"{}\" /t",
            existing_procexp.display()
        )),
    );
    // cmd.exe -> missing executable (MUST be flagged!)
    mock.add_response(
        format!("query {} /v Debugger", ifeo_key("cmd.exe")),
        reg_output(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\cmd.exe\r\n    Debugger    REG_SZ    \"{}\"",
            missing_tool.display()
        )),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    assert!(
        issues.iter().all(|i| i.id != ifeo_issue_id("taskmgr.exe")),
        "Existing Process Explorer debugger must not be reported: {issues:?}"
    );
    let cmd_issue = issues
        .iter()
        .find(|i| i.id == ifeo_issue_id("cmd.exe"))
        .unwrap();
    assert_eq!(cmd_issue.risk_score, RiskScore::Medium);
    assert!(cmd_issue.is_selected);
    assert!(!cmd_issue.requires_reboot);
}

#[tokio::test]
async fn ifeo_fix_backs_up_deletes_and_verifies_readback() {
    let dir = sandbox("ifeo_fix");
    let missing = dir.path().join("gone_debugger.exe");
    let key = ifeo_key("cmd.exe");
    let reg_key_full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\cmd.exe";
    let query_hit = reg_output(&format!(
        "{reg_key_full}\r\n    Debugger    REG_SZ    \"{}\"",
        missing.display()
    ));
    let export_text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{reg_key_full}]\r\n\"Debugger\"=\"\\\"{}\\\"\"\r\n",
        missing.display().to_string().replace('\\', "\\\\")
    );

    let mock = MockCommandRunner::new();
    mock.add_response(format!("query {key} /v Debugger"), query_hit.clone());
    mock.add_written_file("reg.exe export", 2, utf16le_reg(&export_text));
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response(format!("delete {key} /v Debugger /f"), CmdOutput::ok(""));
    mock.add_response_after(
        format!("delete {key} /v Debugger /f"),
        format!("query {key} /v Debugger"),
        CmdOutput::with_output(1, "", "FEHLER"),
    );

    let msg = build_module(mock.clone(), dir.path(), true)
        .fix(&ifeo_issue_id("cmd.exe"), None)
        .await
        .unwrap();
    assert!(msg.contains("registry backup"), "{msg}");
    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, key);

    // Read-back failure: value still present after delete.
    let mock_stuck = MockCommandRunner::new();
    mock_stuck.add_response(format!("query {key} /v Debugger"), query_hit);
    mock_stuck.add_response(format!("delete {key} /v Debugger /f"), CmdOutput::ok(""));
    let err = build_module(mock_stuck, dir.path(), false)
        .fix(&ifeo_issue_id("cmd.exe"), None)
        .await
        .unwrap_err();
    assert!(err.contains("still present"), "{err}");
}

#[tokio::test]
async fn winlogon_shell_detects_modified_shell_and_restores_with_backup_and_readback() {
    let dir = sandbox("winlogon_shell");
    let winlogon_full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let bad_shell = reg_output(&format!(
        "{winlogon_full}\r\n    Shell    REG_SZ    explorer.exe, C:\\evil\\backdoor.exe"
    ));
    let good_shell = reg_output(&format!(
        "{winlogon_full}\r\n    Shell    REG_SZ    explorer.exe"
    ));

    // Healthy explorer.exe raises nothing.
    assert!(is_default_winlogon_shell(
        "explorer.exe",
        Path::new(r"C:\Windows")
    ));
    assert!(is_default_winlogon_shell(
        r"C:\Windows\explorer.exe",
        Path::new(r"C:\Windows")
    ));
    assert!(is_default_winlogon_shell(
        r"%SystemRoot%\explorer.exe",
        Path::new(r"C:\Windows")
    ));
    assert!(!is_default_winlogon_shell(
        "explorer.exe, evil.exe",
        Path::new(r"C:\Windows")
    ));

    // Scan finds modified shell with High risk, requires_reboot, unselected.
    let mock = MockCommandRunner::new();
    mock.add_response(format!("query {WINLOGON_KEY} /v Shell"), bad_shell.clone());
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), true)
        .scan(None)
        .await
        .unwrap();
    let shell_issue = issues.iter().find(|i| i.id == WINLOGON_SHELL_ID).unwrap();
    assert_eq!(shell_issue.risk_score, RiskScore::High);
    assert!(shell_issue.requires_reboot);
    assert!(!shell_issue.is_selected);

    // Fix backs up Shell, restores explorer.exe, and verifies read-back.
    let export_text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{winlogon_full}]\r\n\"Shell\"=\"explorer.exe, C:\\\\evil\\\\backdoor.exe\"\r\n"
    );
    let mock_fix = MockCommandRunner::new();
    mock_fix.add_response(format!("query {WINLOGON_KEY} /v Shell"), bad_shell);
    mock_fix.add_written_file("reg.exe export", 2, utf16le_reg(&export_text));
    mock_fix.add_response("reg.exe export", CmdOutput::ok(""));
    mock_fix.add_response(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        CmdOutput::ok(""),
    );
    mock_fix.add_response_after(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        format!("query {WINLOGON_KEY} /v Shell"),
        good_shell,
    );

    let msg = build_module(mock_fix, dir.path(), true)
        .fix(WINLOGON_SHELL_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("explorer.exe"), "{msg}");
    let backups = RegBackupManager::with_dir(dir.path().join("backups")).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, WINLOGON_KEY);
}

#[tokio::test]
async fn tool_privacy_and_authroot_policies_respect_domain_join_and_repair_cleanly() {
    let dir = sandbox("policies_new");
    let setup_policies = |mock: &MockCommandRunner| {
        mock.add_response(
            format!("query {HKCU_SYSTEM_POLICY_KEY}"),
            reg_output(
                "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\r\n    DisableTaskMgr    REG_DWORD    0x1\r\n    DisableRegistryTools    REG_DWORD    0x2",
            ),
        );
        mock.add_response(
            format!("query {HKLM_WINDOWS_SYSTEM_POLICY_KEY}"),
            reg_output(
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System\r\n    DisableCMD    REG_DWORD    0x1",
            ),
        );
        mock.add_response(
            format!("query {APP_PRIVACY_POLICY_KEY}"),
            reg_output(
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy\r\n    LetAppsAccessMicrophone    REG_DWORD    0x2\r\n    LetAppsAccessCamera    REG_DWORD    0x1",
            ),
        );
        mock.add_response(
            format!("query {AUTH_ROOT_POLICY_KEY}"),
            reg_output(
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\AuthRoot\r\n    DisableRootAutoUpdate    REG_DWORD    0x1",
            ),
        );
        mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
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
    };

    // 1. Standalone PC -> all active locks found; Camera=1 (Force Allow) NOT flagged!
    let mock = MockCommandRunner::new();
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE));
    setup_policies(&mock);
    let issues = build_module(mock, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert!(ids.contains(&POLICY_DISABLE_TASKMGR_ID), "{ids:?}");
    assert!(ids.contains(&POLICY_DISABLE_REGEDIT_ID), "{ids:?}");
    assert!(ids.contains(&POLICY_DISABLE_CMD_ID), "{ids:?}");
    assert!(ids.contains(&POLICY_APP_PRIVACY_MIC_ID), "{ids:?}");
    assert!(!ids.contains(&POLICY_APP_PRIVACY_CAMERA_ID), "{ids:?}");
    assert!(ids.contains(&POLICY_DISABLE_ROOT_AUTO_UPDATE_ID), "{ids:?}");
    assert!(issues.iter().all(|i| !i.is_selected));

    // 2. Domain-joined PC -> ZERO policy findings!
    let mock_dom = MockCommandRunner::new();
    mock_dom.add_response("PartOfDomain", CmdOutput::ok("True\r\n"));
    setup_policies(&mock_dom);
    let dom_issues = build_module(mock_dom, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    assert!(
        dom_issues.is_empty(),
        "Domain PC must skip policies: {dom_issues:?}"
    );

    // 3. Repair AuthRoot\DisableRootAutoUpdate with backup + delete + read-back.
    let dir_fix = sandbox("authroot_fix");
    let mock_fix = MockCommandRunner::new();
    let auth_key_full =
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot";
    mock_fix.add_response(
        format!("query {AUTH_ROOT_POLICY_KEY}"),
        reg_output(&format!(
            "{auth_key_full}\r\n    DisableRootAutoUpdate    REG_DWORD    0x1"
        )),
    );
    mock_fix.add_written_file(
        "reg.exe export",
        2,
        utf16le_reg(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{auth_key_full}]\r\n\"DisableRootAutoUpdate\"=dword:00000001\r\n"
        )),
    );
    mock_fix.add_response("reg.exe export", CmdOutput::ok(""));
    mock_fix.add_response(
        format!("delete {AUTH_ROOT_POLICY_KEY} /v DisableRootAutoUpdate /f"),
        CmdOutput::ok(""),
    );
    mock_fix.add_response_after(
        format!("delete {AUTH_ROOT_POLICY_KEY} /v DisableRootAutoUpdate /f"),
        format!("query {AUTH_ROOT_POLICY_KEY}"),
        CmdOutput::with_output(1, "", "FEHLER"),
    );
    mock_fix.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));

    let msg = build_module(mock_fix, dir_fix.path(), true)
        .fix(POLICY_DISABLE_ROOT_AUTO_UPDATE_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("DisableRootAutoUpdate"), "{msg}");
    assert_eq!(
        RegBackupManager::with_dir(dir_fix.path().join("backups"))
            .list_backups()
            .len(),
        1
    );
}

// =============================================================================
// 4. TLS 1.2 Client & Broad Windows Defender Exclusions
// =============================================================================

#[tokio::test]
async fn tls12_disabled_is_detected_backed_up_fixed_and_verified() {
    let dir = sandbox("tls12");
    let full_key = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
    let disabled = reg_output(&format!(
        "{full_key}\r\n    Enabled    REG_DWORD    0x0\r\n    DisabledByDefault    REG_DWORD    0x1"
    ));
    let enabled = reg_output(&format!(
        "{full_key}\r\n    Enabled    REG_DWORD    0x1\r\n    DisabledByDefault    REG_DWORD    0x0"
    ));

    let mock = MockCommandRunner::new();
    mock.add_response(format!("query {TLS12_CLIENT_KEY}"), disabled.clone());
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), true)
        .scan(None)
        .await
        .unwrap();
    let tls_issue = issues.iter().find(|i| i.id == TLS12_DISABLED_ID).unwrap();
    assert_eq!(tls_issue.severity, Severity::Critical);
    assert_eq!(tls_issue.risk_score, RiskScore::High);
    assert!(tls_issue.requires_reboot);
    assert!(!tls_issue.is_selected);

    // Fix backs up key, writes Enabled=1 and DisabledByDefault=0, and reads back.
    let mock_fix = MockCommandRunner::new();
    mock_fix.add_response(format!("query {TLS12_CLIENT_KEY}"), disabled.clone());
    mock_fix.add_written_file(
        "reg.exe export",
        2,
        utf16le_reg(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{full_key}]\r\n\"Enabled\"=dword:00000000\r\n\"DisabledByDefault\"=dword:00000001\r\n"
        )),
    );
    mock_fix.add_response("reg.exe export", CmdOutput::ok(""));
    mock_fix.add_response(
        format!("add {TLS12_CLIENT_KEY} /v Enabled /t REG_DWORD /d 1 /f"),
        CmdOutput::ok(""),
    );
    mock_fix.add_response(
        format!("add {TLS12_CLIENT_KEY} /v DisabledByDefault /t REG_DWORD /d 0 /f"),
        CmdOutput::ok(""),
    );
    mock_fix.add_response_after(
        format!("add {TLS12_CLIENT_KEY} /v DisabledByDefault /t REG_DWORD /d 0 /f"),
        format!("query {TLS12_CLIENT_KEY}"),
        enabled,
    );

    let msg = build_module(mock_fix, dir.path(), true)
        .fix(TLS12_DISABLED_ID, None)
        .await
        .unwrap();
    assert!(msg.contains("Re-enabled TLS 1.2"), "{msg}");
    assert_eq!(
        RegBackupManager::with_dir(dir.path().join("backups"))
            .list_backups()
            .len(),
        1
    );

    // Backup failure aborts without modifying SCHANNEL.
    let dir_abort = sandbox("tls12_abort");
    let mock_abort = MockCommandRunner::new();
    mock_abort.add_response(format!("query {TLS12_CLIENT_KEY}"), disabled);
    mock_abort.add_response("reg.exe export", CmdOutput::failed(1, "Access denied"));
    let err = build_module(mock_abort.clone(), dir_abort.path(), true)
        .fix(TLS12_DISABLED_ID, None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(
        !mock_abort
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe add"))
    );
}

#[test]
fn defender_broad_exclusions_flags_only_dangerous_roots_and_executable_extensions() {
    for dangerous_path in [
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
        assert!(
            is_broad_exclusion_path(dangerous_path),
            "expected broad path: {dangerous_path}"
        );
    }

    for safe_path in [
        r"C:\Users\Alice\Projects",
        r"C:\Users\Alice\source\repos\winmedic",
        r"C:\ProgramData\Docker\cache",
        r"C:\Windows\Temp\specific.log",
        r"D:\Games\Steam",
        r"C:\Dev\rust",
        "N/A: Must be an administrator to view exclusions",
    ] {
        assert!(
            !is_broad_exclusion_path(safe_path),
            "normal project/user subfolder must NOT be flagged: {safe_path}"
        );
    }

    for dangerous_ext in [
        ".exe", "exe", "*.dll", ".ps1", ".bat", ".cmd", ".vbs", ".scr", "*",
    ] {
        assert!(
            is_broad_exclusion_extension(dangerous_ext),
            "expected broad extension: {dangerous_ext}"
        );
    }

    for safe_ext in [".obj", ".pdb", ".log", ".tmp", ".rs", ".docx"] {
        assert!(
            !is_broad_exclusion_extension(safe_ext),
            "safe extension must NOT be flagged: {safe_ext}"
        );
    }

    // KB5007651 unprivileged placeholder is treated as an error (-> not_checked), never clean.
    let unpriv = r#"{"ok":true,"paths":["N/A: Must be an administrator to view exclusions"],"extensions":["N/A: Must be an administrator to view exclusions"]}"#;
    assert!(parse_defender_exclusions_json(unpriv).is_err());
}

#[tokio::test]
async fn defender_broad_exclusions_scan_raises_warning_advice_only_and_ignores_project_folders() {
    let dir = sandbox("defender_excl");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(
            r#"{"ok":true,"paths":["C:\\Users\\Alice\\Projects","C:\\","C:\\Users"],"extensions":[".obj",".exe"]}"#,
        ),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == DEFENDER_BROAD_EXCLUSIONS_ID)
        .unwrap();
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.technical_details.contains(r"C:\"));
    assert!(issue.technical_details.contains(".exe"));
    assert!(!issue.technical_details.contains("Projects"));
    assert!(!issue.technical_details.contains(".obj"));

    // Only normal developer project folders -> ZERO findings!
    let mock_safe = MockCommandRunner::new();
    mock_safe.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":["C:\\Users\\Alice\\Projects","D:\\Dev"],"extensions":[".pdb",".obj"]}"#),
    );
    mock_safe.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock_safe.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock_safe.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    add_healthy_extra_checks(&mock_safe);
    mock_safe.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock_safe.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));
    let safe_issues = build_module(mock_safe, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    assert!(safe_issues.is_empty(), "{safe_issues:?}");
}

// =============================================================================
// 5. Conditional services WlanSvc & bthserv
// =============================================================================

#[tokio::test]
async fn desktop_without_wlan_or_bluetooth_hardware_raises_no_false_positives() {
    let dir = sandbox("desktop_no_wireless");
    let mock = MockCommandRunner::new();
    mock.add_response("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 4)));
    mock.add_response("qc bthserv", CmdOutput::ok(sc_qc_output("bthserv", 4)));
    mock.add_response(
        "MSFT_NetAdapter",
        CmdOutput::ok(r#"{"wlan_ok":true,"has_wlan":false,"bt_ok":true,"has_bluetooth":false}"#),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_extra_checks(&mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let module = build_module(mock, dir.path(), false);
    let issues = module.scan(None).await.unwrap();
    assert!(
        issues.is_empty(),
        "Desktop without Wi-Fi/BT hardware must not flag WlanSvc/bthserv: {issues:?}"
    );
    assert!(
        module.not_checked().is_empty(),
        "{:?}",
        module.not_checked()
    );
}

#[tokio::test]
async fn disabled_wlansvc_and_bthserv_with_physical_hardware_are_found_and_repaired() {
    let dir = sandbox("wireless_present");
    let mock = MockCommandRunner::new();
    mock.add_response("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 4)));
    mock.add_response("qc bthserv", CmdOutput::ok(sc_qc_output("bthserv", 4)));
    mock.add_response(
        "MSFT_NetAdapter",
        CmdOutput::ok(r#"{"wlan_ok":true,"has_wlan":true,"bt_ok":true,"has_bluetooth":true}"#),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    let wlan = issues.iter().find(|i| i.id == "tweak_svc_wlansvc").unwrap();
    assert_eq!(wlan.benefit, Some(RepairBenefit::Internet));
    assert!(wlan.is_selected);
    assert!(!wlan.requires_reboot);

    let bt = issues.iter().find(|i| i.id == "tweak_svc_bthserv").unwrap();
    assert_eq!(bt.benefit, Some(RepairBenefit::Devices));
    assert!(bt.is_selected);
    assert!(!bt.requires_reboot);

    // Repair WlanSvc -> sc config auto + read-back + net start.
    let mock_fix = MockCommandRunner::new();
    mock_fix.add_response("config WlanSvc start= auto", CmdOutput::ok(""));
    mock_fix.add_response("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 2)));
    mock_fix.add_response("net.exe start WlanSvc", CmdOutput::ok(""));
    mock_fix.add_response(
        "query WlanSvc",
        CmdOutput::ok(sc_query_output("WlanSvc", 4)),
    );
    let msg = build_module(mock_fix, dir.path(), false)
        .fix("tweak_svc_wlansvc", None)
        .await
        .unwrap();
    assert!(msg.contains("Automatic"), "{msg}");
    assert!(msg.contains("running"), "{msg}");

    // Repair bthserv -> sc config demand + read-back.
    let mock_bt = MockCommandRunner::new();
    mock_bt.add_response("config bthserv start= demand", CmdOutput::ok(""));
    mock_bt.add_response("qc bthserv", CmdOutput::ok(sc_qc_output("bthserv", 3)));
    let bt_msg = build_module(mock_bt, dir.path(), false)
        .fix("tweak_svc_bthserv", None)
        .await
        .unwrap();
    assert!(bt_msg.contains("Manual"), "{bt_msg}");
}

#[tokio::test]
async fn conditional_services_hardware_query_failure_reports_not_checked() {
    let dir = sandbox("wireless_hw_fail");
    let mock = MockCommandRunner::new();
    mock.add_response("qc WlanSvc", CmdOutput::ok(sc_qc_output("WlanSvc", 4)));
    mock.add_response("MSFT_NetAdapter", CmdOutput::failed(1, "CIM unavailable"));
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
    );
    add_healthy_extra_checks(&mock);
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let module = build_module(mock, dir.path(), false);
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(
        module
            .not_checked()
            .iter()
            .any(|n| n == CONDITIONAL_SERVICES_NOT_CHECKED),
        "{:?}",
        module.not_checked()
    );

    // On a healthy PC where WlanSvc & bthserv are NOT disabled, the hardware
    // CIM script is never executed.
    let dir2 = sandbox("wireless_not_called");
    let mock_ok = healthy_mock();
    let _ = build_module(mock_ok.clone(), dir2.path(), false)
        .scan(None)
        .await
        .unwrap();
    assert!(
        !mock_ok
            .executed()
            .iter()
            .any(|c| c.contains("MSFT_NetAdapter")),
        "Hardware check should be skipped when WlanSvc and bthserv are not disabled"
    );
}

#[tokio::test]
async fn new_powershell_scripts_parse_cleanly() {
    for (name, script) in [
        ("BCD_WMI_SCRIPT", BCD_WMI_SCRIPT),
        ("DEFENDER_EXCLUSIONS_SCRIPT", DEFENDER_EXCLUSIONS_SCRIPT),
        ("WIRELESS_HARDWARE_SCRIPT", WIRELESS_HARDWARE_SCRIPT),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(script).await,
            0,
            "{name} has PowerShell syntax errors"
        );
    }
}

#[tokio::test]
async fn ifeo_and_winlogon_abort_on_backup_error_and_fail_on_readback_mismatch() {
    // 1. IFEO backup failure aborts before `reg delete`.
    let dir = sandbox("ifeo_backup_fail");
    let missing = dir.path().join("missing_dbg.exe");
    let key = ifeo_key("taskmgr.exe");
    let full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe";
    let hit = reg_output(&format!(
        "{full}\r\n    Debugger    REG_SZ    \"{}\"",
        missing.display()
    ));

    let mock = MockCommandRunner::new();
    mock.add_response(format!("query {key} /v Debugger"), hit);
    mock.add_response("reg.exe export", CmdOutput::failed(1, "Access denied"));
    let err = build_module(mock.clone(), dir.path(), true)
        .fix(&ifeo_issue_id("taskmgr.exe"), None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe delete")));

    // 2. IFEO fix refuses to delete if target executable exists now.
    let existing = dir.path().join("procexp.exe");
    std::fs::write(&existing, b"MZ").unwrap();
    let mock_exists = MockCommandRunner::new();
    mock_exists.add_response(
        format!("query {key} /v Debugger"),
        reg_output(&format!(
            "{full}\r\n    Debugger    REG_SZ    \"{}\"",
            existing.display()
        )),
    );
    let err = build_module(mock_exists.clone(), dir.path(), false)
        .fix(&ifeo_issue_id("taskmgr.exe"), None)
        .await
        .unwrap_err();
    assert!(err.contains("existing or non-local"), "{err}");
    assert!(
        !mock_exists
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe delete"))
    );

    // 3. Winlogon\Shell read-back failure when value remains hijacked.
    let winlogon_full = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let bad = reg_output(&format!(
        "{winlogon_full}\r\n    Shell    REG_SZ    cmd.exe"
    ));
    let mock_wl = MockCommandRunner::new();
    mock_wl.add_response(format!("query {WINLOGON_KEY} /v Shell"), bad);
    mock_wl.add_response(
        format!("add {WINLOGON_KEY} /v Shell /t REG_SZ /d explorer.exe /f"),
        CmdOutput::ok(""),
    );
    let err = build_module(mock_wl, dir.path(), false)
        .fix(WINLOGON_SHELL_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("reads 'cmd.exe'"), "{err}");
}

#[tokio::test]
async fn defender_policy_broad_exclusions_and_unprivileged_not_checked() {
    let dir = sandbox("defender_policy_excl");
    let mock = MockCommandRunner::new();
    // Get-MpPreference returns requires_admin, but policy exclusion still flags D:\.
    mock.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":false,"error":"requires_admin"}"#),
    );
    mock.add_response(
        r"query HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
        reg_output(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths\r\n    D:\\    REG_SZ    0",
        ),
    );
    mock.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let issues = build_module(mock, dir.path(), false)
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == DEFENDER_BROAD_EXCLUSIONS_ID)
        .unwrap();
    assert!(issue.advice_only);
    assert!(issue.technical_details.contains(r"D:\"));

    // When Get-MpPreference fails and no policy exclusion exists -> DEFENDER_EXCLUSIONS_NOT_CHECKED.
    let dir2 = sandbox("defender_excl_not_checked");
    let mock2 = MockCommandRunner::new();
    mock2.add_response(
        "Get-MpPreference",
        CmdOutput::ok(r#"{"ok":false,"error":"requires_admin"}"#),
    );
    mock2.add_response("query type=", CmdOutput::ok(sc_query_output("x", 4)));
    mock2.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
    mock2.add_response(
        "BcdStore",
        CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
    );
    add_healthy_extra_checks(&mock2);
    mock2.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock2.add_response("sc.exe", CmdOutput::ok(sc_qc_output("x", 3)));

    let mod2 = build_module(mock2, dir2.path(), false);
    let issues2 = mod2.scan(None).await.unwrap();
    assert!(issues2.is_empty(), "{issues2:?}");
    assert!(
        mod2.not_checked()
            .iter()
            .any(|n| n == DEFENDER_EXCLUSIONS_NOT_CHECKED),
        "{:?}",
        mod2.not_checked()
    );
}

// =============================================================================
// DirectRegistry DisableRegistryTools recovery (when reg.exe itself is blocked)
// =============================================================================

/// In-memory [`registry::DirectRegistry`] test double (zero host registry access).
struct MockDirectRegistry {
    dwords: Mutex<HashMap<(String, String), u32>>,
    deleted: Mutex<Vec<(String, String)>>,
    reapply_on_delete: bool,
}

impl MockDirectRegistry {
    fn new(entries: &[(&str, &str, u32)]) -> Self {
        let mut map = HashMap::new();
        for &(k, n, v) in entries {
            map.insert((k.to_ascii_lowercase(), n.to_ascii_lowercase()), v);
        }
        Self {
            dwords: Mutex::new(map),
            deleted: Mutex::new(Vec::new()),
            reapply_on_delete: false,
        }
    }

    fn reapplying(entries: &[(&str, &str, u32)]) -> Self {
        Self {
            reapply_on_delete: true,
            ..Self::new(entries)
        }
    }

    fn deleted(&self) -> Vec<(String, String)> {
        self.deleted.lock().unwrap().clone()
    }
}

impl registry::DirectRegistry for MockDirectRegistry {
    fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
        Ok(self
            .dwords
            .lock()
            .unwrap()
            .get(&(key.to_ascii_lowercase(), name.to_ascii_lowercase()))
            .copied())
    }

    fn delete_value(&self, key: &str, name: &str) -> Result<bool, String> {
        self.deleted
            .lock()
            .unwrap()
            .push((key.to_string(), name.to_string()));
        if self.reapply_on_delete {
            return Ok(true);
        }
        Ok(self
            .dwords
            .lock()
            .unwrap()
            .remove(&(key.to_ascii_lowercase(), name.to_ascii_lowercase()))
            .is_some())
    }
}

#[tokio::test]
async fn scan_detects_disable_regedit_and_marks_blocked_checks_unchecked_when_reg_exe_disabled() {
    for blocked_err in [
        "ERROR: Registry editing has been disabled by your administrator.",
        "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
    ] {
        let dir = sandbox("disable_regedit_scan");
        let mock = MockCommandRunner::new();
        mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
        mock.add_response("dsregcmd.exe", CmdOutput::ok(DSREGCMD_STANDALONE));
        // Every reg.exe call fails with exit 1 + DisableRegistryTools error.
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", blocked_err));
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

        let direct = Arc::new(MockDirectRegistry::new(&[(
            HKCU_SYSTEM_POLICY_KEY,
            "DisableRegistryTools",
            2,
        )]));

        let module = build_module(mock, dir.path(), true).with_direct_registry(direct);

        let issues = module.scan(None).await.unwrap();
        let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
        assert!(
            ids.contains(&POLICY_DISABLE_REGEDIT_ID),
            "must detect DisableRegistryTools via Win32 even while reg.exe is blocked ({blocked_err}): {ids:?}"
        );
        assert!(
            !ids.contains(&file_assoc_logon::EXEFILE_OPEN_ID),
            "must NOT emit false-positive Critical exefile finding when reg.exe is blocked ({blocked_err}): {ids:?}"
        );
        let notes = module.not_checked();
        assert!(
            notes.iter().any(|n| n == POLICIES_NOT_CHECKED),
            "other reg.exe policies must be marked unchecked: {notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n == file_assoc_logon::FILE_ASSOC_LOGON_NOT_CHECKED),
            "file_assoc_logon must be marked unchecked: {notes:?}"
        );
    }
}

#[tokio::test]
async fn fix_disable_regedit_backs_up_and_deletes_via_direct_registry_without_reg_exe() {
    let dir = sandbox("disable_regedit_fix");
    let backup_dir = dir.path().join("backups");

    // `reg.exe` fails every command with DisableRegistryTools error.
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reg.exe",
        CmdOutput::with_output(
            1,
            "",
            "ERROR: Registry editing has been disabled by your administrator.",
        ),
    );

    let direct = Arc::new(MockDirectRegistry::new(&[
        (HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1),
        (HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2),
    ]));

    let module = build_module(mock.clone(), dir.path(), true)
        .with_user_policy_path(dir.path().join("User.pol"))
        .with_direct_registry(direct.clone());

    module.fix(POLICY_DISABLE_REGEDIT_ID, None).await.unwrap();
    // Must NEVER invoke reg.exe at all.
    assert!(
        mock.executed().is_empty(),
        "direct DisableRegistryTools repair must not invoke reg.exe: {:?}",
        mock.executed()
    );
    // Both HKCU and HKLM values deleted via DirectRegistry.
    let deleted = direct.deleted();
    assert_eq!(deleted.len(), 2, "{deleted:?}");
    assert!(
        deleted
            .iter()
            .any(|(k, v)| k == HKCU_SYSTEM_POLICY_KEY && v == "DisableRegistryTools")
    );
    assert!(
        deleted
            .iter()
            .any(|(k, v)| k == HKLM_SYSTEM_POLICY_KEY && v == "DisableRegistryTools")
    );
    // Two UTF-16LE .reg backup files written safely into backup_dir without reg.exe export,
    // anchored so they appear in `list_backups()` and pass `restore_key_with()`.
    let reg_files: Vec<_> = std::fs::read_dir(&backup_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "reg"))
        .collect();
    assert_eq!(reg_files.len(), 2, "expected 2 .reg backup files");
    for entry in reg_files {
        let bytes = std::fs::read(entry.path()).unwrap();
        assert_eq!(&bytes[..2], b"\xFF\xFE", "backup must be UTF-16LE with BOM");
    }

    let mgr = RegBackupManager::with_dir(backup_dir);
    let records = mgr.list_backups();
    assert_eq!(
        records.len(),
        2,
        "both DisableRegistryTools backups must be anchored and listed: {records:?}"
    );
    assert!(records.iter().any(|r| r.key_path == HKCU_SYSTEM_POLICY_KEY));
    assert!(records.iter().any(|r| r.key_path == HKLM_SYSTEM_POLICY_KEY));

    let restore_mock = MockCommandRunner::new();
    restore_mock.add_response("reg.exe", CmdOutput::ok(""));
    for record in &records {
        mgr.restore_key_with(&restore_mock, &record.file_path)
            .await
            .unwrap();
    }
    let executed = restore_mock.executed();
    assert_eq!(executed.len(), 2, "{executed:?}");
    assert!(
        executed.iter().all(|c| c.starts_with("reg.exe import ")),
        "{executed:?}"
    );
}

#[tokio::test]
async fn fix_disable_regedit_direct_respects_local_gpo_and_fails_on_reapply() {
    let dir = sandbox("disable_regedit_gpo_reapply");

    // 1. Local User\Registry.pol enforces DisableRegistryTools -> must refuse.
    let user_pol = dir.path().join("User.pol");
    let one = 1u32.to_le_bytes();
    std::fs::write(
        &user_pol,
        build_preg(&[(
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            4,
            &one,
        )]),
    )
    .unwrap();
    let direct_gpo = Arc::new(MockDirectRegistry::new(&[(
        HKCU_SYSTEM_POLICY_KEY,
        "DisableRegistryTools",
        1,
    )]));
    let mod_gpo = build_module(MockCommandRunner::new(), dir.path(), true)
        .with_user_policy_path(user_pol)
        .with_direct_registry(direct_gpo.clone());
    let err = mod_gpo
        .fix(POLICY_DISABLE_REGEDIT_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("local Group Policy"), "{err}");
    assert!(
        direct_gpo.deleted().is_empty(),
        "must not delete when managed by User\\Registry.pol"
    );

    // 2. Something re-applies DisableRegistryTools immediately -> honest Err.
    let direct_sticky = Arc::new(MockDirectRegistry::reapplying(&[(
        HKCU_SYSTEM_POLICY_KEY,
        "DisableRegistryTools",
        1,
    )]));
    let mod_sticky = build_module(MockCommandRunner::new(), dir.path(), false)
        .with_user_policy_path(dir.path().join("User2.pol"))
        .with_direct_registry(direct_sticky.clone());
    let err2 = mod_sticky
        .fix(POLICY_DISABLE_REGEDIT_ID, None)
        .await
        .unwrap_err();
    assert!(!direct_sticky.deleted().is_empty());
    assert!(err2.contains("still in effect"), "{err2}");
}

// =============================================================================
// BitLocker rollback & PCR 11 safety during BCD repairs
// =============================================================================

fn build_bcd_module(runner: MockCommandRunner, dir: &Path) -> TweaksModule {
    std::fs::create_dir_all(dir).unwrap();
    build_module(runner, dir, true).with_windows_root(PathBuf::from(r"D:\Windows"))
}

fn protected_bcd_mock(before_json: &str) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("BcdStore", CmdOutput::ok(before_json));
    mock.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    mock.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
    mock.add_response(
        "manage-bde.exe -protectors -disable D: -rc 1",
        CmdOutput::ok("Protectors suspended."),
    );
    mock
}

#[tokio::test]
async fn fix_bcd_re_enables_bitlocker_on_bcdedit_failure_and_spawn_error() {
    let dir = sandbox("bcd_bl_rollback_bcdedit");
    let before = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
    );

    // 1. bcdedit /deletevalue exits non-zero -> rollback succeeds.
    let mock_exit = protected_bcd_mock(&before);
    mock_exit.add_response(
        "bcdedit.exe /deletevalue {current} testsigning",
        CmdOutput::failed(1, "The element data type specified is not recognized."),
    );
    mock_exit.add_response(
        "manage-bde.exe -protectors -enable D:",
        CmdOutput::ok("Protectors enabled."),
    );

    let err = build_bcd_module(mock_exit.clone(), &dir.path().join("exit"))
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("testsigning"), "{err}");
    assert!(err.contains("re-enabled") && err.contains("D:"), "{err}");
    let cmds = mock_exit.executed();
    let disable_pos = cmds
        .iter()
        .position(|c| c.contains("manage-bde.exe -protectors -disable D: -rc 1"))
        .expect("must disable BitLocker first");
    let del_pos = cmds
        .iter()
        .position(|c| c.contains("bcdedit.exe /deletevalue {current} testsigning"))
        .expect("must run bcdedit /deletevalue");
    let enable_pos = cmds
        .iter()
        .position(|c| c.contains("manage-bde.exe -protectors -enable D:"))
        .expect("must roll back BitLocker on bcdedit failure");
    assert!(disable_pos < del_pos && del_pos < enable_pos, "{cmds:?}");

    // 2. bcdedit /deletevalue runner returns Err(...) -> rollback succeeds.
    let mock_spawn = protected_bcd_mock(&before);
    // No response for bcdedit /deletevalue -> MockCommandRunner returns Err(...)
    mock_spawn.add_response(
        "manage-bde.exe -protectors -enable D:",
        CmdOutput::ok("Protectors enabled."),
    );

    let err_spawn = build_bcd_module(mock_spawn.clone(), &dir.path().join("spawn"))
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap_err();
    assert!(
        err_spawn.contains("re-enabled") && err_spawn.contains("D:"),
        "{err_spawn}"
    );
    assert!(
        mock_spawn
            .executed()
            .iter()
            .any(|c| c.contains("manage-bde.exe -protectors -enable D:")),
        "{:?}",
        mock_spawn.executed()
    );
}

#[tokio::test]
async fn fix_bcd_keeps_bitlocker_suspended_on_readback_mismatch_or_error() {
    let dir = sandbox("bcd_bl_no_rollback_readback");
    let before = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
    );

    // 1. bcdedit /deletevalue succeeds, then read-back still shows testsigning active
    // -> MUST NOT re-enable BitLocker (BCD may already have been mutated; PCR 11).
    let mock_mismatch = protected_bcd_mock(&before);
    mock_mismatch.add_response(
        "bcdedit.exe /deletevalue {current} testsigning",
        CmdOutput::ok(""),
    );

    let err = build_bcd_module(mock_mismatch.clone(), &dir.path().join("mismatch"))
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("still active"), "{err}");
    assert!(
        err.contains("remains suspended") && err.contains("D:"),
        "{err}"
    );
    assert!(
        !mock_mismatch
            .executed()
            .iter()
            .any(|c| c.contains("manage-bde.exe -protectors -enable")),
        "must NOT re-enable BitLocker after bcdedit succeeded: {:?}",
        mock_mismatch.executed()
    );

    // 2. bcdedit /deletevalue succeeds, then read-back query fails
    // -> MUST NOT re-enable BitLocker.
    let mock_read_err = protected_bcd_mock(&before);
    mock_read_err.add_response_after(
        "/deletevalue {current} testsigning",
        "BcdStore",
        CmdOutput::ok(r#"{"ok":false,"error":"WMI unavailable"}"#),
    );
    mock_read_err.add_response(
        "bcdedit.exe /deletevalue {current} testsigning",
        CmdOutput::ok(""),
    );

    let err2 = build_bcd_module(mock_read_err.clone(), &dir.path().join("read_err"))
        .fix(BCD_TEST_SIGNING_ID, None)
        .await
        .unwrap_err();
    assert!(
        err2.contains("remains suspended") && err2.contains("D:"),
        "{err2}"
    );
    assert!(
        !mock_read_err
            .executed()
            .iter()
            .any(|c| c.contains("manage-bde.exe -protectors -enable")),
        "must NOT re-enable BitLocker on read-back error after bcdedit succeeded: {:?}",
        mock_read_err.executed()
    );
}

#[tokio::test]
async fn fix_bcd_warns_prominently_when_bitlocker_rollback_also_fails() {
    let dir = sandbox("bcd_bl_rollback_fail");
    let before = format!(
        r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_NO_INTEGRITY_CHECKS},"boolean":true}}]}}"#
    );

    // 1. Rollback exits non-zero.
    let mock_exit = protected_bcd_mock(&before);
    mock_exit.add_response(
        "bcdedit.exe /deletevalue {current} nointegritychecks",
        CmdOutput::failed(1, "Access is denied."),
    );
    mock_exit.add_response(
        "manage-bde.exe -protectors -enable D:",
        CmdOutput::failed(1, "TPM error"),
    );

    let err = build_bcd_module(mock_exit.clone(), &dir.path().join("exit"))
        .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
        .await
        .unwrap_err();
    assert!(err.contains("Access is denied"), "{err}");
    assert!(err.contains("manage-bde -protectors -enable D:"), "{err}");
    assert!(err.contains("TPM error"), "{err}");

    // 2. Rollback command fails to spawn (runner Err).
    let mock_spawn = protected_bcd_mock(&before);
    mock_spawn.add_response(
        "bcdedit.exe /deletevalue {current} nointegritychecks",
        CmdOutput::failed(1, "Access is denied."),
    );
    // No mock response for -enable -> runner returns Err(...)

    let err_spawn = build_bcd_module(mock_spawn.clone(), &dir.path().join("spawn"))
        .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
        .await
        .unwrap_err();
    assert!(
        err_spawn.contains("manage-bde -protectors -enable D:"),
        "{err_spawn}"
    );

    // 3. BitLocker OFF -> failure must NOT invoke manage-bde at all.
    let mock_off = MockCommandRunner::new();
    mock_off.add_response("BcdStore", CmdOutput::ok(&before));
    mock_off.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
    mock_off.add_response("Win32_EncryptableVolume", CmdOutput::ok("OFF\n"));
    mock_off.add_response(
        "bcdedit.exe /deletevalue {current} nointegritychecks",
        CmdOutput::failed(1, "Access is denied."),
    );

    let err_off = build_bcd_module(mock_off.clone(), &dir.path().join("off"))
        .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
        .await
        .unwrap_err();
    assert!(!err_off.contains("BitLocker"), "{err_off}");
    assert!(
        !mock_off
            .executed()
            .iter()
            .any(|c| c.contains("manage-bde.exe")),
        "{:?}",
        mock_off.executed()
    );
}
