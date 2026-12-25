use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};

const RELIABILITY_FIXTURE: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_storage_reliability_constructed.bin");
const BITLOCKER_FIXTURE: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_bitlocker_status_constructed.bin");
const BITLOCKER_UNSUPPORTED_FIXTURE: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_bitlocker_unsupported_constructed.bin");

fn sample_disk() -> DiskReliability {
    DiskReliability {
        device_id: "0".to_string(),
        friendly_name: "Test NVMe SSD".to_string(),
        serial: "SN-001".to_string(),
        unique_id: "eui.0001".to_string(),
        media_type: Some(4),
        bus_type: Some(17),
        health_status: Some(0),
        counter_ok: true,
        has_counter: true,
        error_code: String::new(),
        hresult: String::new(),
        error: String::new(),
        wear: Some(10),
        read_errors_uncorrected: Some(0),
        write_errors_uncorrected: Some(0),
        temperature: Some(40),
        temperature_max: Some(70),
        power_on_hours: Some(1000),
    }
}

fn sample_volume(drive_letter: &str) -> BitLockerVolume {
    BitLockerVolume {
        drive_letter: drive_letter.to_string(),
        device_id: r"\\?\Volume{00000000-0000-0000-0000-000000000001}\".to_string(),
        volume_type: Some(0),
        initialized_for_protection: Some(true),
        query_ok: true,
        error_code: String::new(),
        hresult: String::new(),
        error: String::new(),
        conversion_status: Some(1),
        encryption_percentage: Some(100),
        protection_status: Some(0),
        protectors_ok: true,
        protector_types: vec![1, 3],
    }
}

fn assert_advice_only(issue: &Issue) {
    assert!(issue.advice_only, "{} must be advice_only", issue.id);
    assert!(!issue.is_selected, "{} must start unselected", issue.id);
    assert!(
        !issue.is_repairable(),
        "{} must not be repairable",
        issue.id
    );
    assert!(!issue.fix_steps.is_empty(), "{} needs fix_steps", issue.id);
    for step in &issue.fix_steps {
        assert!(
            step.starts_with(BY_HAND),
            "{} step must start with BY_HAND: {step}",
            issue.id
        );
    }
}

#[test]
fn parses_and_evaluates_reliability_constructed_fixture() {
    let text = decode_output_in(RELIABILITY_FIXTURE, CodePage::of("powershell"));
    let snapshot: ReliabilitySnapshot = parse_ps_json(&text).expect("valid fixture JSON");
    assert!(snapshot.ok);
    assert_eq!(snapshot.disks.len(), 4);

    let res = evaluate_storage_reliability("storage", &snapshot);
    assert!(
        res.not_checked.is_empty(),
        "NotSupported virtual disk should skip cleanly: {:?}",
        res.not_checked
    );
    assert_eq!(res.issues.len(), 2, "{:?}", res.issues);

    let worn = &res.issues[0];
    assert!(worn.id.starts_with(RELIABILITY_ISSUE_PREFIX));
    assert_eq!(worn.severity, Severity::Warning);
    assert!(worn.title.contains("CT1000P3SSD8"));
    assert!(worn.title.contains("85% wear"));
    assert!(worn.description.contains("still reports Healthy"));
    assert!(worn.technical_details.contains("Power-on hours: 14800"));
    assert_advice_only(worn);

    let critical = &res.issues[1];
    assert!(critical.id.starts_with(RELIABILITY_ISSUE_PREFIX));
    assert_eq!(critical.severity, Severity::Critical);
    assert!(critical.title.contains("93% wear"));
    assert!(critical.title.contains("4 uncorrected read error(s)"));
    assert!(critical.title.contains("2 uncorrected write error(s)"));
    assert!(critical.title.contains("72 C (at/above 70 C max)"));
    assert!(
        critical
            .fix_steps
            .iter()
            .any(|s| s.contains("airflow") || s.contains("heatsink"))
    );
    assert_advice_only(critical);
}

#[test]
fn reliability_thresholds_and_bogus_sentinels() {
    let make = |f: fn(&mut DiskReliability)| {
        let mut d = sample_disk();
        f(&mut d);
        evaluate_storage_reliability(
            "storage",
            &ReliabilitySnapshot {
                ok: true,
                error_code: String::new(),
                hresult: String::new(),
                error: String::new(),
                disks: vec![d],
            },
        )
    };

    // Wear boundaries
    assert!(make(|d| d.wear = Some(79)).issues.is_empty());
    assert_eq!(
        make(|d| d.wear = Some(80)).issues[0].severity,
        Severity::Warning
    );
    assert_eq!(
        make(|d| d.wear = Some(89)).issues[0].severity,
        Severity::Warning
    );
    assert_eq!(
        make(|d| d.wear = Some(90)).issues[0].severity,
        Severity::Critical
    );
    assert_eq!(
        make(|d| d.wear = Some(100)).issues[0].severity,
        Severity::Critical
    );
    assert!(make(|d| d.wear = Some(101)).issues.is_empty());
    assert!(make(|d| d.wear = Some(255)).issues.is_empty());
    assert!(make(|d| d.wear = Some(-1)).issues.is_empty());

    // HDD ignores wear, still checks uncorrected errors and temperature
    assert!(
        make(|d| {
            d.media_type = Some(MEDIA_TYPE_HDD);
            d.wear = Some(99);
        })
        .issues
        .is_empty()
    );
    assert_eq!(
        make(|d| {
            d.media_type = Some(MEDIA_TYPE_HDD);
            d.read_errors_uncorrected = Some(1);
        })
        .issues[0]
            .severity,
        Severity::Critical
    );
    assert_eq!(
        make(|d| d.write_errors_uncorrected = Some(3)).issues[0].severity,
        Severity::Critical
    );

    // Temperature vs TemperatureMax boundaries and bogus values
    assert!(make(|d| d.temperature = Some(64)).issues.is_empty());
    assert_eq!(
        make(|d| d.temperature = Some(65)).issues[0].severity,
        Severity::Warning
    );
    assert_eq!(
        make(|d| d.temperature = Some(69)).issues[0].severity,
        Severity::Warning
    );
    assert_eq!(
        make(|d| d.temperature = Some(70)).issues[0].severity,
        Severity::Critical
    );
    assert_eq!(
        make(|d| d.temperature = Some(75)).issues[0].severity,
        Severity::Critical
    );
    assert!(
        make(|d| {
            d.temperature = Some(40);
            d.temperature_max = Some(0);
        })
        .issues
        .is_empty()
    );
    assert!(
        make(|d| {
            d.temperature = Some(40);
            d.temperature_max = Some(20);
        })
        .issues
        .is_empty()
    );
    assert!(
        make(|d| {
            d.temperature = Some(255);
            d.temperature_max = Some(70);
        })
        .issues
        .is_empty()
    );
}

#[test]
fn reliability_partial_access_denied_keeps_readable_findings_and_records_not_checked() {
    let mut readable = sample_disk();
    readable.wear = Some(88);

    let mut denied = sample_disk();
    denied.device_id = "1".to_string();
    denied.serial = "SN-002".to_string();
    denied.counter_ok = false;
    denied.has_counter = false;
    denied.error_code = "AccessDenied".to_string();
    denied.hresult = "0x80070005".to_string();
    denied.error = "Access denied".to_string();

    let res = evaluate_storage_reliability(
        "storage",
        &ReliabilitySnapshot {
            ok: true,
            error_code: String::new(),
            hresult: String::new(),
            error: String::new(),
            disks: vec![readable, denied],
        },
    );
    assert_eq!(res.issues.len(), 1);
    assert_eq!(res.not_checked, vec![NOT_CHECKED_STORAGE_RELIABILITY]);
    assert!(!res.not_checked[0].contains("AccessDenied"));
    assert!(!res.not_checked[0].contains("0x80070005"));
}

#[test]
fn reliability_duplicate_and_empty_serials_produce_unique_ids() {
    let mut d1 = sample_disk();
    d1.serial = "0000".to_string();
    d1.wear = Some(85);
    let mut d2 = sample_disk();
    d2.device_id = "1".to_string();
    d2.serial = "0000".to_string();
    d2.wear = Some(92);
    let mut d3 = sample_disk();
    d3.device_id = String::new();
    d3.serial = String::new();
    d3.unique_id = String::new();
    d3.friendly_name = String::new();
    d3.wear = Some(95);

    let res = evaluate_storage_reliability(
        "storage",
        &ReliabilitySnapshot {
            ok: true,
            error_code: String::new(),
            hresult: String::new(),
            error: String::new(),
            disks: vec![d1, d2, d3],
        },
    );
    assert_eq!(res.issues.len(), 3);
    let unique: HashSet<&str> = res.issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(unique.len(), 3, "{:?}", res.issues);
}

#[test]
fn parses_and_evaluates_bitlocker_constructed_fixtures() {
    let text = decode_output_in(BITLOCKER_FIXTURE, CodePage::of("powershell"));
    let snapshot: BitLockerSnapshot = parse_ps_json(&text).expect("valid BitLocker fixture JSON");
    let res = evaluate_bitlocker_status("storage", &snapshot);
    assert!(res.not_checked.is_empty(), "{:?}", res.not_checked);
    assert_eq!(res.issues.len(), 2, "{:?}", res.issues);

    let suspended = &res.issues[0];
    assert_eq!(suspended.id, "storage_bitlocker_suspended_c");
    assert_eq!(suspended.severity, Severity::Warning);
    assert!(suspended.title.contains("suspended"));
    assert!(
        suspended
            .description
            .contains("cannot verify whether the recovery key is backed up")
    );
    assert_advice_only(suspended);

    let waiting = &res.issues[1];
    assert_eq!(waiting.id, "storage_bitlocker_waiting_activation_d");
    assert_eq!(waiting.severity, Severity::Warning);
    assert!(waiting.title.contains("waiting for activation"));
    assert!(waiting.description.contains("clear on disk"));
    assert_advice_only(waiting);

    // Unsupported fixture (Windows edition / VM missing WMI class) skips cleanly.
    let unsup_text = decode_output_in(BITLOCKER_UNSUPPORTED_FIXTURE, CodePage::of("powershell"));
    let unsup_snap: BitLockerSnapshot =
        parse_ps_json(&unsup_text).expect("valid unsupported fixture");
    let unsup_res = evaluate_bitlocker_status("storage", &unsup_snap);
    assert!(unsup_res.issues.is_empty());
    assert!(unsup_res.not_checked.is_empty());
}

#[test]
fn bitlocker_edge_cases_and_missing_class_handling() {
    let eval_vols = |volumes: Vec<BitLockerVolume>| {
        evaluate_bitlocker_status(
            "storage",
            &BitLockerSnapshot {
                ok: true,
                supported: true,
                error_code: String::new(),
                hresult: String::new(),
                error: String::new(),
                volumes,
            },
        )
    };

    // TPM only (no Numerical Password recovery protector)
    let mut tpm_only = sample_volume("C:");
    tpm_only.protector_types = vec![1];
    let res = eval_vols(vec![tpm_only]);
    assert_eq!(res.issues.len(), 1);
    assert!(
        res.issues[0]
            .title
            .contains("no recovery password protector")
    );
    assert_advice_only(&res.issues[0]);

    // Only unknown/clear protector (0) -> Waiting for Activation
    let mut clear_only = sample_volume("C:");
    clear_only.protector_types = vec![0];
    let res = eval_vols(vec![clear_only]);
    assert_eq!(res.issues.len(), 1);
    assert!(
        res.issues[0]
            .id
            .starts_with("storage_bitlocker_waiting_activation_")
    );

    // Protectors unreadable -> still flags Suspended, records not_checked, stays truthful
    let mut unreadable_kp = sample_volume("C:");
    unreadable_kp.protectors_ok = false;
    unreadable_kp.protector_types = vec![];
    let res = eval_vols(vec![unreadable_kp]);
    assert_eq!(res.issues.len(), 1);
    assert!(res.issues[0].title.contains("off while encrypted"));
    assert!(
        res.issues[0]
            .technical_details
            .contains("could not be queried")
    );
    assert_eq!(res.not_checked, vec![NOT_CHECKED_BITLOCKER]);

    // Active encryption (2), decryption (3), decryption paused (5) are skipped
    for conv in [0, 2, 3, 5] {
        let mut v = sample_volume("C:");
        v.conversion_status = Some(conv);
        v.protection_status = Some(0);
        assert!(eval_vols(vec![v]).issues.is_empty(), "conv={conv}");
    }

    // Encryption paused (4) with protection off -> paused finding
    let mut paused = sample_volume("H:");
    paused.conversion_status = Some(4);
    paused.encryption_percentage = Some(42);
    paused.protection_status = Some(0);
    let res = eval_vols(vec![paused]);
    assert_eq!(res.issues.len(), 1);
    assert_eq!(res.issues[0].id, "storage_bitlocker_paused_h");
    assert!(res.issues[0].technical_details.contains("42%"));
    assert_advice_only(&res.issues[0]);

    // Unlettered volume uses sanitized device_id
    let mut unlettered = sample_volume("");
    unlettered.protector_types = vec![];
    let res = eval_vols(vec![unlettered]);
    assert_eq!(res.issues.len(), 1);
    assert!(res.issues[0].id.contains("volume_00000000"));

    // ok=false with InvalidClass / 0x80041010 skips cleanly; AccessDenied records not_checked
    for (code, hr) in [
        ("InvalidNamespace", ""),
        ("InvalidClass", ""),
        ("", "0x8004100e"),
        ("", "0x80041010"),
    ] {
        let res = evaluate_bitlocker_status(
            "storage",
            &BitLockerSnapshot {
                ok: false,
                supported: true,
                error_code: code.to_string(),
                hresult: hr.to_string(),
                error: "missing".to_string(),
                volumes: vec![],
            },
        );
        assert!(res.issues.is_empty());
        assert!(res.not_checked.is_empty(), "should skip for {code} {hr}");
    }

    let denied = evaluate_bitlocker_status(
        "storage",
        &BitLockerSnapshot {
            ok: false,
            supported: true,
            error_code: "AccessDenied".to_string(),
            hresult: "0x80070005".to_string(),
            error: "Access denied".to_string(),
            volumes: vec![],
        },
    );
    assert!(denied.issues.is_empty());
    assert_eq!(denied.not_checked, vec![NOT_CHECKED_BITLOCKER]);
}

#[tokio::test]
async fn scan_checks_exit_codes_before_stdout_and_handles_errors() {
    let dbg = DebugTrace::disabled();

    // Exit code failure MUST record not_checked even if stdout has valid JSON.
    let runner_nonzero = Arc::new(MockCommandRunner::new());
    runner_nonzero.add_response(
        "MSFT_PhysicalDiskToStorageReliabilityCounter",
        CmdOutput::with_output(
            1,
            String::from_utf8_lossy(RELIABILITY_FIXTURE).into_owned(),
            "Access denied",
        ),
    );
    runner_nonzero.add_response(
        "Win32_EncryptableVolume",
        CmdOutput::with_output(
            5,
            String::from_utf8_lossy(BITLOCKER_FIXTURE).into_owned(),
            "Access denied",
        ),
    );
    let r = scan_storage_reliability_and_bitlocker(
        &(runner_nonzero as Arc<dyn CommandRunner>),
        "storage",
        &dbg,
    )
    .await;
    assert!(r.issues.is_empty());
    assert_eq!(
        r.not_checked,
        vec![NOT_CHECKED_STORAGE_RELIABILITY, NOT_CHECKED_BITLOCKER]
    );

    // Spawn errors and malformed JSON record not_checked.
    let runner_err = Arc::new(MockCommandRunner::new());
    runner_err.add_error(
        "MSFT_PhysicalDiskToStorageReliabilityCounter",
        "spawn refused",
    );
    runner_err.add_response("Win32_EncryptableVolume", CmdOutput::ok("not json"));
    let r = scan_storage_reliability_and_bitlocker(
        &(runner_err as Arc<dyn CommandRunner>),
        "storage",
        &dbg,
    )
    .await;
    assert!(r.issues.is_empty());
    assert_eq!(
        r.not_checked,
        vec![NOT_CHECKED_STORAGE_RELIABILITY, NOT_CHECKED_BITLOCKER]
    );

    // Empty stdout records not_checked (never healthy).
    let runner_empty = Arc::new(MockCommandRunner::new());
    runner_empty.add_response(
        "MSFT_PhysicalDiskToStorageReliabilityCounter",
        CmdOutput::ok("   "),
    );
    runner_empty.add_response("Win32_EncryptableVolume", CmdOutput::ok("\u{feff} "));
    let r = scan_storage_reliability_and_bitlocker(
        &(runner_empty as Arc<dyn CommandRunner>),
        "storage",
        &dbg,
    )
    .await;
    assert!(r.issues.is_empty());
    assert_eq!(
        r.not_checked,
        vec![NOT_CHECKED_STORAGE_RELIABILITY, NOT_CHECKED_BITLOCKER]
    );

    // Success path with BOM-prefixed fixture JSON returns expected findings.
    let runner_ok = Arc::new(MockCommandRunner::new());
    runner_ok.add_response(
        "MSFT_PhysicalDiskToStorageReliabilityCounter",
        CmdOutput::ok(format!(
            "\u{feff}{}",
            decode_output_in(RELIABILITY_FIXTURE, CodePage::of("powershell"))
        )),
    );
    runner_ok.add_response(
        "Win32_EncryptableVolume",
        CmdOutput::ok(decode_output_in(
            BITLOCKER_FIXTURE,
            CodePage::of("powershell"),
        )),
    );
    let r = scan_storage_reliability_and_bitlocker(
        &(runner_ok as Arc<dyn CommandRunner>),
        "storage",
        &dbg,
    )
    .await;
    assert!(r.not_checked.is_empty(), "{:?}", r.not_checked);
    assert_eq!(r.issues.len(), 4, "{:?}", r.issues);
}

#[test]
fn bitlocker_script_never_queries_recovery_password_secrets() {
    let lower = BITLOCKER_STATUS_SCRIPT.to_ascii_lowercase();
    assert!(!lower.contains("getkeyprotectornumericalpassword"));
    assert!(!lower.contains("getkeyprotectorexternalkey"));
}
