use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};

const REL_FIX: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_storage_reliability_constructed.bin");
const BL_FIX: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_bitlocker_status_constructed.bin");
const BL_UNSUP: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_bitlocker_unsupported_constructed.bin");

fn sample_disk() -> DiskReliability {
    DiskReliability {
        device_id: "0".into(),
        friendly_name: "SSD".into(),
        serial: "SN-1".into(),
        unique_id: "eui.1".into(),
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
fn sample_vol(letter: &str) -> BitLockerVolume {
    BitLockerVolume {
        drive_letter: letter.into(),
        device_id: r"\\?\Volume{00000000-0000-0000-0000-000000000001}\".into(),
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
fn eval_disks(disks: Vec<DiskReliability>) -> StorageHealthScanResult {
    evaluate_storage_reliability(
        "storage",
        &ReliabilitySnapshot {
            ok: true,
            error_code: String::new(),
            hresult: String::new(),
            error: String::new(),
            disks,
        },
    )
}
fn eval_vols(volumes: Vec<BitLockerVolume>) -> StorageHealthScanResult {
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
}

#[test]
fn parses_reliability_fixture_and_thresholds() {
    let snap: ReliabilitySnapshot =
        parse_ps_json(&decode_output_in(REL_FIX, CodePage::of("powershell"))).unwrap();
    let res = evaluate_storage_reliability("storage", &snap);
    assert!(res.not_checked.is_empty() && res.issues.len() == 2);
    assert_eq!(
        (res.issues[0].severity, res.issues[1].severity),
        (Severity::Warning, Severity::Critical)
    );
    assert!(res.issues.iter().all(|i| i.advice_only && !i.is_selected));

    type ReliabilityCase = (fn(&mut DiskReliability), Option<Severity>);
    let cases: &[ReliabilityCase] = &[
        (|d| d.wear = Some(79), None),
        (|d| d.wear = Some(80), Some(Severity::Warning)),
        (|d| d.wear = Some(90), Some(Severity::Critical)),
        (|d| d.wear = Some(255), None),
        (
            |d| {
                d.media_type = Some(MEDIA_TYPE_HDD);
                d.wear = Some(99);
            },
            None,
        ),
        (
            |d| d.read_errors_uncorrected = Some(1),
            Some(Severity::Critical),
        ),
        (|d| d.temperature = Some(65), Some(Severity::Warning)),
        (|d| d.temperature = Some(70), Some(Severity::Critical)),
        (
            |d| {
                d.temperature = Some(255);
                d.temperature_max = Some(70);
            },
            None,
        ),
    ];
    for &(mutate, want) in cases {
        let mut d = sample_disk();
        mutate(&mut d);
        assert_eq!(eval_disks(vec![d]).issues.first().map(|i| i.severity), want);
    }

    let mut d1 = sample_disk();
    d1.serial = "0".into();
    d1.wear = Some(85);
    let mut d2 = sample_disk();
    d2.device_id = "1".into();
    d2.serial = "0".into();
    d2.wear = Some(92);
    let ids: HashSet<String> = eval_disks(vec![d1, d2])
        .issues
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids.len(), 2);
}

#[test]
fn parses_bitlocker_fixtures_and_safety_invariants() {
    let res = evaluate_bitlocker_status(
        "storage",
        &parse_ps_json(&decode_output_in(BL_FIX, CodePage::of("powershell"))).unwrap(),
    );
    assert!(res.not_checked.is_empty() && res.issues.len() == 2);
    assert!(res.issues.iter().all(|i| i.advice_only && !i.is_selected));

    let unsup = evaluate_bitlocker_status(
        "storage",
        &parse_ps_json(&decode_output_in(BL_UNSUP, CodePage::of("powershell"))).unwrap(),
    );
    assert!(unsup.issues.is_empty() && unsup.not_checked.is_empty());

    let mut tpm_only = sample_vol("C:");
    tpm_only.protector_types = vec![1];
    assert_eq!(eval_vols(vec![tpm_only]).issues.len(), 1);
    let mut paused = sample_vol("H:");
    paused.conversion_status = Some(4);
    assert_eq!(
        eval_vols(vec![paused]).issues[0].id,
        "storage_bitlocker_paused_h"
    );

    // Never query recovery password secrets.
    let lower = BITLOCKER_STATUS_SCRIPT.to_ascii_lowercase();
    assert!(!lower.contains("getkeyprotectornumericalpassword"));
    assert!(!lower.contains("getkeyprotectorexternalkey"));
}

#[tokio::test]
async fn scan_checks_exit_codes_before_stdout() {
    let dbg = DebugTrace::disabled();
    for (rel, bl) in [
        (
            CmdOutput::with_output(1, String::from_utf8_lossy(REL_FIX), "denied"),
            CmdOutput::with_output(5, String::from_utf8_lossy(BL_FIX), "denied"),
        ),
        (CmdOutput::ok("not json"), CmdOutput::ok("   ")),
    ] {
        let r = Arc::new(MockCommandRunner::new());
        r.add_response("MSFT_PhysicalDiskToStorageReliabilityCounter", rel);
        r.add_response("Win32_EncryptableVolume", bl);
        let out =
            scan_storage_reliability_and_bitlocker(&(r as Arc<dyn CommandRunner>), "storage", &dbg)
                .await;
        assert!(out.issues.is_empty());
        assert_eq!(
            out.not_checked,
            [NOT_CHECKED_STORAGE_RELIABILITY, NOT_CHECKED_BITLOCKER]
        );
    }
    let ok = Arc::new(MockCommandRunner::new());
    ok.add_response(
        "MSFT_PhysicalDiskToStorageReliabilityCounter",
        CmdOutput::ok(format!(
            "\u{feff}{}",
            decode_output_in(REL_FIX, CodePage::of("powershell"))
        )),
    );
    ok.add_response(
        "Win32_EncryptableVolume",
        CmdOutput::ok(decode_output_in(BL_FIX, CodePage::of("powershell"))),
    );
    let out =
        scan_storage_reliability_and_bitlocker(&(ok as Arc<dyn CommandRunner>), "storage", &dbg)
            .await;
    assert!(out.not_checked.is_empty() && out.issues.len() == 4);
}
