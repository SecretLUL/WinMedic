use super::dism::{MARKED_CORRUPT, dism_failure, only_backups_missing};
use super::sfc::{CBS_TAIL_BYTES, read_since, scannow_finished, sfc_message};
use super::wmi_appx::APPX_PACKAGES_SCRIPT;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::sc_qc_output;
use crate::utils::test_tmp::TempDir;

// DISM's verdicts, word for word from its en-US resources
// (CbsProvider.dll.mui), framed the way DISM prints them.
fn dism_says(verdict: &str) -> CmdOutput {
    CmdOutput::ok(format!(
        "\r\nDeployment Image Servicing and Management tool\r\nVersion: 10.0.26100.1\r\n\r\nImage Version: 10.0.26100.4652\r\n\r\n{verdict}\r\nThe operation completed successfully.\r\n"
    ))
}
const HEALTHY: &str = "No component store corruption detected.";
const REPAIRABLE: &str = "The component store is repairable.";
const NOT_REPAIRABLE: &str = "The component store cannot be repaired.";

#[test]
fn the_verdict_of_a_captured_dism_run_is_read() {
    let captured = decode_output(include_bytes!(
        "../../../tests/fixtures/console/dism_scanhealth_progress.bin"
    ));
    assert_eq!(
        ComponentStoreHealth::from_dism(&CmdOutput::ok(captured)),
        ComponentStoreHealth::Repairable
    );
    let healthy = decode_output(include_bytes!(
        "../../../tests/fixtures/console/dism_checkhealth_healthy.bin"
    ));
    assert_eq!(
        ComponentStoreHealth::from_dism(&CmdOutput::ok(healthy)),
        ComponentStoreHealth::Healthy
    );
}

/// A module that reads no CBS.log, ReAgent.xml, or Downloads folder on the host.
fn module_with(mock: MockCommandRunner) -> SystemIntegrityModule {
    SystemIntegrityModule::with_runner_and_cbs_log(
        Arc::new(mock),
        std::env::temp_dir().join("winmedic-test-no-such-cbs.log"),
    )
    .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
    .with_downloads(None)
}

const DISM_REPAIR_CONTENT_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_restorehealth_repair_content_missing.bin");
const MEDIA_MOUNTED_IT: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_install_media_mount.bin");
const MEDIA_MOUNTED_ALREADY: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_install_media_mounted.bin");
const ISO: &str = r"C:\Users\user\Downloads\Win11_25H2_German_x64_v2.iso";

fn repair_content_missing() -> CmdOutput {
    CmdOutput::with_output(-2146498283, decode_output(DISM_REPAIR_CONTENT_MISSING), "")
}

fn update_cannot_deliver(media: &str, from_media: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("Dismount-DiskImage", CmdOutput::ok(""));
    mock.add_response("Get-WindowsImage", CmdOutput::ok(media));
    mock.add_response_after("Get-WindowsImage", "dism.exe", from_media);
    mock.add_response("dism.exe", repair_content_missing());
    mock
}

#[test]
fn dism_says_why_it_failed_after_its_error_code() {
    assert_eq!(
        dism_failure(&repair_content_missing()),
        "error 0x800F0915: The repair content could not be found anywhere."
    );
    let not_a_wim = CmdOutput::with_output(
        11,
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/dism_get_wiminfo_not_a_wim.bin"
        )),
        "",
    );
    assert_eq!(
        dism_failure(&not_a_wim),
        "error 11: An attempt was made to load a program with an incorrect format."
    );
}

#[tokio::test]
async fn a_store_windows_update_cannot_repair_is_repaired_from_an_iso() {
    let mock = update_cannot_deliver(&decode_output(MEDIA_MOUNTED_IT), CmdOutput::ok(""));
    let msg = module_with(mock.clone())
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap();
    assert_eq!(
        msg,
        "DISM repaired the component store from Win11_25H2_German_x64_v2.iso; Windows Update could not deliver the files."
    );
    let ran = mock.executed();
    let from_iso = ran
        .iter()
        .find(|c| c.contains("/Source:"))
        .expect("DISM ran from the ISO");
    assert!(
        from_iso.ends_with(r"/RestoreHealth /Source:wim:D:\sources\install.wim:5 /LimitAccess"),
        "{from_iso}"
    );
    let dismount = ran.last().unwrap();
    assert!(
        dismount.contains("Dismount-DiskImage") && dismount.contains(ISO),
        "{dismount}"
    );
}

#[tokio::test]
async fn dism_is_never_left_asking_for_a_restart() {
    let mock = update_cannot_deliver(&decode_output(MEDIA_MOUNTED_IT), CmdOutput::ok(""));
    let module = module_with(mock.clone());
    module.scan(None).await.unwrap();
    module.fix("sys_dism_corrupt", None).await.unwrap();
    let dism: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|cmd| cmd.starts_with("dism.exe"))
        .collect();
    assert_eq!(dism.len(), 3, "CheckHealth, RestoreHealth twice: {dism:?}");
    assert!(
        dism.iter().all(|cmd| cmd.contains(" /NoRestart ")),
        "{dism:?}"
    );
}

#[tokio::test]
async fn an_iso_the_user_mounted_stays_mounted() {
    let mock = update_cannot_deliver(&decode_output(MEDIA_MOUNTED_ALREADY), CmdOutput::ok(""));
    module_with(mock.clone())
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap();
    assert!(!mock.executed().iter().any(|c| c.contains("Dismount")));
}

#[tokio::test]
async fn without_an_iso_the_repair_says_where_to_get_one() {
    let this_pc = decode_output(MEDIA_MOUNTED_IT)
        .lines()
        .next()
        .unwrap()
        .to_string();
    let mock = update_cannot_deliver(&this_pc, CmdOutput::ok(""));
    let err = module_with(mock.clone())
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "Windows Update could not deliver the files DISM needs (error 0x800F0915). Save the current Windows 11 ISO from microsoft.com/software-download/windows11 in your Downloads folder, then run this repair again."
    );
    assert!(!mock.executed().iter().any(|c| c.contains("/Source:")));
    assert!(
        !mock.executed().iter().any(|c| c.contains("Dismount")),
        "nothing was mounted"
    );
}

/// M12: A non-zero exit from `find_script` reports the PowerShell failure
/// (and dismounts anything partially mounted) instead of claiming "no ISO found".
#[tokio::test]
async fn non_zero_find_script_fails_and_dismounts_mounted_isos() {
    let downloads = TempDir::new("iso_find_fail");
    let iso = crate::utils::acl::plain(
        &std::fs::canonicalize(downloads.write_file("Win11.iso", b"")).unwrap(),
    );
    let iso_str = iso.display().to_string();

    let mock = MockCommandRunner::new();
    mock.add_response("Dismount-DiskImage", CmdOutput::ok(""));
    mock.add_response("\"ATTACHED`t", CmdOutput::ok(""));
    mock.add_response(
        "Get-WindowsImage",
        CmdOutput::with_output(1, format!("MOUNTED\t{iso_str}\r\n"), "Access denied"),
    );
    mock.add_response("dism.exe", repair_content_missing());

    let err = module_with(mock.clone())
        .with_downloads(Some(downloads.path().to_path_buf()))
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap_err();
    assert!(
        err.contains("Could not inspect Windows installation media"),
        "{err}"
    );
    assert!(err.contains("Access denied"), "{err}");
    let ran = mock.executed();
    assert!(
        ran.last()
            .is_some_and(|c| c.contains("Dismount-DiskImage") && c.contains(&iso_str)),
        "{ran:?}"
    );
}

/// M12: A non-zero exit from `attached_script` must NOT treat pre-mounted ISOs
/// as unattached (which would unmount the user's ISOs if `find_script` fails).
#[tokio::test]
async fn non_zero_attached_script_does_not_dismount_unknown_isos() {
    let downloads = TempDir::new("iso_attached_fail");
    downloads.write_file("Win11.iso", b"");

    let mock = MockCommandRunner::new();
    mock.add_response("Dismount-DiskImage", CmdOutput::ok(""));
    mock.add_response("\"ATTACHED`t", CmdOutput::failed(1, "Storage WMI error"));
    mock.add_response("dism.exe", repair_content_missing());

    let result = module_with(mock.clone())
        .with_downloads(Some(downloads.path().to_path_buf()))
        .fix("sys_dism_corrupt", None)
        .await;
    assert!(result.is_err());
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Dismount-DiskImage")),
        "must not unmount user ISOs when attached_script failed: {:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn an_iso_without_the_damaged_versions_points_to_a_repair_install() {
    let mock = update_cannot_deliver(&decode_output(MEDIA_MOUNTED_IT), repair_content_missing());
    let err = module_with(mock.clone())
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "Win11_25H2_German_x64_v2.iso does not hold the damaged files' versions either. A repair install from it replaces them and keeps apps and files: open Win11_25H2_German_x64_v2.iso and run setup.exe."
    );
    assert!(
        mock.executed()
            .last()
            .unwrap()
            .contains("Dismount-DiskImage")
    );
}

#[tokio::test]
async fn only_a_missing_source_sends_dism_to_the_iso() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "dism.exe",
        CmdOutput::with_output(
            740,
            decode_output(include_bytes!(
                "../../../tests/fixtures/console/dism_elevation_required_english.bin"
            )),
            "",
        ),
    );
    let err = module_with(mock.clone())
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "DISM repair failed with error 740: Elevated permissions are required to run DISM."
    );
    assert_eq!(mock.executed().len(), 1);
}

const CBS_SCAN_BACKUPS_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_scanhealth_backups_missing.bin");
const CBS_REPAIR_BACKUPS_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_restorehealth_backups_missing.bin");

fn with_real_damage(report: &[u8]) -> String {
    text(report).replacen(
        r"3d9125d57cc0da9e\r\WMIC.exe",
        r"3d9125d57cc0da9e\WMIC.exe",
        1,
    )
}

#[test]
fn a_report_of_only_missing_backups_is_recognised() {
    for report in [CBS_SCAN_BACKUPS_MISSING, CBS_REPAIR_BACKUPS_MISSING] {
        let report = last_store_report(&text(report)).unwrap();
        assert_eq!(
            report,
            StoreReport {
                detected: 328,
                repaired: 0,
                missing_backups: 328,
                other_unrepaired: 0,
                marked_corrupt_since: false,
            }
        );
        assert!(report.only_backups_left());
    }

    let damaged = last_store_report(&with_real_damage(CBS_SCAN_BACKUPS_MISSING)).unwrap();
    assert_eq!(
        (damaged.missing_backups, damaged.other_unrepaired),
        (327, 1)
    );
    assert!(!damaged.only_backups_left());

    let all_repaired = text(CBS_SCAN_BACKUPS_MISSING).replace(
        "Total Repaired Corruption:\t0",
        "Total Repaired Corruption:\t328",
    );
    assert!(
        !last_store_report(&all_repaired)
            .unwrap()
            .only_backups_left()
    );
}

#[test]
fn damage_servicing_found_after_the_report_counts() {
    let later = format!(
        "{}2026-09-27 09:12:40, Info                  CBS    {MARKED_CORRUPT} because of package: Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9999.1.3\r\n",
        text(CBS_SCAN_BACKUPS_MISSING)
    );
    let report = last_store_report(&later).unwrap();
    assert!(report.marked_corrupt_since);
    assert!(!report.only_backups_left());
}

#[test]
fn only_the_last_report_counts() {
    let log = with_real_damage(CBS_SCAN_BACKUPS_MISSING) + &text(CBS_REPAIR_BACKUPS_MISSING);
    assert!(last_store_report(&log).unwrap().only_backups_left());
    assert_eq!(last_store_report("no DISM run in here"), None);
}

fn cbs_dir(name: &str, content: &[u8]) -> (TempDir, PathBuf) {
    let dir = TempDir::new(&format!("si_cbs_{name}"));
    let path = dir.write_file("CBS.log", content);
    (dir, path)
}

async fn scan_repairable_with(name: &str, cbs: &[u8]) -> Vec<String> {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(REPAIRABLE));
    healthy_vss(&mock);
    let (_dir, path) = cbs_dir(name, cbs);
    let issues = SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None)
        .scan(None)
        .await
        .unwrap();
    issues.into_iter().map(|issue| issue.id).collect()
}

#[tokio::test]
async fn a_store_that_misses_only_backups_is_not_damaged() {
    let found = scan_repairable_with("scan_backups", CBS_REPAIR_BACKUPS_MISSING).await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn damage_next_to_missing_backups_is_reported() {
    let found = scan_repairable_with(
        "scan_damage",
        with_real_damage(CBS_REPAIR_BACKUPS_MISSING).as_bytes(),
    )
    .await;
    assert_eq!(found, vec!["sys_dism_corrupt", "sys_sfc_corrupt"]);
}

async fn scan_repairable_archived(
    tag: &str,
    archives: &[(&str, &[u8])],
    live: &[u8],
) -> Vec<String> {
    let folder = CbsFolder::new(tag, archives);
    folder.dir.write_file("CBS.log", live);
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(REPAIRABLE));
    healthy_vss(&mock);
    let issues = folder.module(mock).scan(None).await.unwrap();
    issues.into_iter().map(|issue| issue.id).collect()
}

#[tokio::test]
async fn a_report_in_an_archived_log_still_counts() {
    let found = scan_repairable_archived(
        "archived_backups",
        &[("CbsPersist_20261008190827.log", CBS_SCAN_BACKUPS_MISSING)],
        CBS_SFC_CLEAN,
    )
    .await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn the_newest_archived_report_decides() {
    let found = scan_repairable_archived(
        "archived_damage_first",
        &[
            (
                "CbsPersist_20261008190827.log",
                with_real_damage(CBS_SCAN_BACKUPS_MISSING).as_bytes(),
            ),
            ("CbsPersist_20261008192300.log", CBS_REPAIR_BACKUPS_MISSING),
        ],
        CBS_SFC_CLEAN,
    )
    .await;
    assert!(found.is_empty(), "{found:?}");

    let found = scan_repairable_archived(
        "archived_damage_last",
        &[
            ("CbsPersist_20261008190827.log", CBS_SCAN_BACKUPS_MISSING),
            (
                "CbsPersist_20261008192300.log",
                with_real_damage(CBS_REPAIR_BACKUPS_MISSING).as_bytes(),
            ),
        ],
        CBS_SFC_CLEAN,
    )
    .await;
    assert_eq!(found, vec!["sys_dism_corrupt"]);
}

#[tokio::test]
async fn damage_marked_after_an_archived_report_counts() {
    let marked = cbs_line(&format!(
        "{MARKED_CORRUPT} because of package: Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9999.1.3"
    ));
    let found = scan_repairable_archived(
        "archived_marked",
        &[("CbsPersist_20261008190827.log", CBS_SCAN_BACKUPS_MISSING)],
        marked.as_bytes(),
    )
    .await;
    assert_eq!(found, vec!["sys_dism_corrupt"]);
}

struct Servicing {
    cbs_log: PathBuf,
    dism_runs: std::sync::Mutex<Vec<(Vec<u8>, CmdOutput)>>,
    others: MockCommandRunner,
}

#[async_trait::async_trait]
impl CommandRunner for Servicing {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.others.run(program, args, timeout).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        use std::io::Write;
        assert_eq!(program, "dism.exe");
        let _ = self.others.run(program, args, timeout).await;
        let (report, out) = self.dism_runs.lock().unwrap().remove(0);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.cbs_log)
            .and_then(|mut log| log.write_all(&report))
            .unwrap();
        Ok(out)
    }
}

async fn repair_with(
    name: &str,
    dism_runs: Vec<(Vec<u8>, CmdOutput)>,
    others: MockCommandRunner,
) -> Result<String, String> {
    let (_dir, path) = cbs_dir(name, b"");
    let servicing = Servicing {
        cbs_log: path.clone(),
        dism_runs: std::sync::Mutex::new(dism_runs),
        others,
    };
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(servicing), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None)
        .fix("sys_dism_corrupt", None)
        .await
}

#[tokio::test]
async fn a_repair_that_leaves_only_backups_is_done() {
    let others = MockCommandRunner::with_default_success();
    let msg = repair_with(
        "dism_only_backups",
        vec![(
            CBS_REPAIR_BACKUPS_MISSING.to_vec(),
            repair_content_missing(),
        )],
        others.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        msg,
        "Windows itself is intact. DISM still lists 328 backup copies inside the component store as missing; Windows 11 24H2 and later leaves these behind, and they need no repair."
    );
    assert!(
        !others
            .executed()
            .iter()
            .any(|c| c.contains("Get-WindowsImage")),
        "no ISO holds them, so none is looked for"
    );
}

#[tokio::test]
async fn an_iso_repair_that_leaves_only_backups_is_done() {
    let others = MockCommandRunner::with_default_success();
    others.add_response(
        "Get-WindowsImage",
        CmdOutput::ok(decode_output(MEDIA_MOUNTED_IT)),
    );
    let msg = repair_with(
        "dism_iso_backups",
        vec![
            (
                with_real_damage(CBS_REPAIR_BACKUPS_MISSING).into_bytes(),
                repair_content_missing(),
            ),
            (
                CBS_REPAIR_BACKUPS_MISSING.to_vec(),
                repair_content_missing(),
            ),
        ],
        others.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        msg,
        format!(
            "DISM repaired what it could from Win11_25H2_German_x64_v2.iso. {}",
            only_backups_missing(328)
        )
    );
    assert!(
        others
            .executed()
            .last()
            .unwrap()
            .contains("Dismount-DiskImage")
    );
}

const REAGENT_ENABLED: &str = include_str!("../../../tests/fixtures/files/reagent_enabled.xml");

#[test]
fn the_recovery_state_is_read_from_reagent_xml() {
    assert_eq!(winre_enabled(REAGENT_ENABLED), Some(true));
    let disabled =
        REAGENT_ENABLED.replace("<InstallState state=\"1\"/>", "<InstallState state=\"0\"/>");
    assert_eq!(winre_enabled(&disabled), Some(false));
    assert_eq!(winre_enabled("<WindowsRE/>"), None);
}

#[tokio::test]
async fn a_disabled_recovery_environment_is_reported() {
    let dir = TempDir::new("reagent_scan");
    let path = dir.write_file(
        "ReAgent.xml",
        REAGENT_ENABLED.replace("<InstallState state=\"1\"/>", "<InstallState state=\"0\"/>"),
    );
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    let issues = module_with(mock)
        .with_reagent_xml(path)
        .scan(None)
        .await
        .unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, "sys_winre_disabled");
    assert_eq!(issues[0].benefit, Some(RepairBenefit::Recovery));
}

#[tokio::test]
async fn enabling_the_recovery_environment_is_read_back() {
    let dir = TempDir::new("reagent_fix");
    let still_off = dir.write_file(
        "ReAgent.xml",
        "<WindowsRE><InstallState state=\"0\"/></WindowsRE>",
    );
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reagentc.exe",
        CmdOutput::with_output(
            2,
            "REAGENTC.EXE: Das Windows RE-Abbild wurde nicht gefunden.",
            "",
        ),
    );
    let err = module_with(mock.clone())
        .with_reagent_xml(still_off.clone())
        .fix("sys_winre_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("Winre.wim"), "{err}");

    std::fs::write(&still_off, REAGENT_ENABLED).unwrap();
    let ok = module_with(mock)
        .with_reagent_xml(still_off)
        .fix("sys_winre_disabled", None)
        .await
        .unwrap();
    assert!(ok.contains("enabled again"));
}

#[test]
fn wmi_failures_are_read_per_class() {
    assert_eq!(
        wmi_failures("OK Win32_OperatingSystem\r\nOK Win32_ComputerSystem\r\nOK Win32_Volume\r\n"),
        Some(vec![])
    );
    assert_eq!(
        wmi_failures("OK Win32_OperatingSystem\r\nFAIL Win32_Volume Ungültige Klasse \r\n"),
        Some(vec!["Win32_Volume Ungültige Klasse".to_string()])
    );
    assert_eq!(
        wmi_failures("Das System kann die Datei nicht finden."),
        None
    );
}

#[tokio::test]
async fn failing_wmi_queries_are_a_finding() {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    mock.add_response(
        "Get-CimInstance",
        CmdOutput::ok("FAIL Win32_OperatingSystem Invalid class\r\nFAIL Win32_ComputerSystem Invalid class\r\nOK Win32_Volume\r\n"),
    );
    let issues = module_with(mock).scan(None).await.unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, "sys_wmi_broken");
    assert_eq!(issues[0].benefit, Some(RepairBenefit::WindowsParts));
    assert!(
        issues[0]
            .technical_details
            .contains("Win32_OperatingSystem")
    );
}

fn healthy_vss(mock: &MockCommandRunner) {
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 3)));
}

#[tokio::test]
async fn test_system_integrity_detects_dism_corruption() {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(REPAIRABLE));
    healthy_vss(&mock);

    let issues = module_with(mock).scan(None).await.unwrap();

    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "sys_dism_corrupt");
    assert_eq!(issues[0].severity, Severity::Critical);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::SystemFiles));
    assert_eq!(issues[0].pace, Some(RepairPace::Long));
}

#[tokio::test]
async fn dism_is_asked_in_english() {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);

    let issues = module_with(mock.clone()).scan(None).await.unwrap();

    assert!(issues.is_empty());
    let dism = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("dism.exe"))
        .expect("DISM ran");
    assert!(dism.contains("/English"), "{dism}");
}

#[tokio::test]
async fn an_unrepairable_store_is_not_offered_restorehealth() {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(NOT_REPAIRABLE));
    healthy_vss(&mock);

    let issues = module_with(mock).scan(None).await.unwrap();

    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "sys_dism_unrepairable");
    assert_eq!(issues[0].risk_score, RiskScore::High);
    assert!(issues[0].advice_only, "only a repair install clears it");
}

#[test]
fn a_verdict_given_while_a_restart_is_pending_is_read() {
    let pending = |verdict| CmdOutput::with_output(3010, dism_says(verdict).stdout, "");
    assert_eq!(
        ComponentStoreHealth::from_dism(&pending(REPAIRABLE)),
        ComponentStoreHealth::Repairable
    );
    assert_eq!(
        ComponentStoreHealth::from_dism(&pending(NOT_REPAIRABLE)),
        ComponentStoreHealth::NotRepairable
    );
    assert_eq!(
        ComponentStoreHealth::from_dism(&pending(HEALTHY)),
        ComponentStoreHealth::Healthy
    );
    let failed = CmdOutput::with_output(87, dism_says(REPAIRABLE).stdout, "");
    assert!(matches!(
        ComponentStoreHealth::from_dism(&failed),
        ComponentStoreHealth::Unknown(_)
    ));
}

#[tokio::test]
async fn a_restore_health_that_ends_with_a_restart_pending_is_a_repair() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "RestoreHealth",
        CmdOutput::with_output(
            3010,
            "The restore operation completed successfully.\r\n",
            "",
        ),
    );
    let message = module_with(mock)
        .fix("sys_dism_corrupt", None)
        .await
        .unwrap();
    assert!(
        message.ends_with("Component store repaired. Restart Windows to finish it."),
        "{message}"
    );
}

#[tokio::test]
async fn an_unelevated_dism_is_no_verdict_at_all_and_notes_unchecked_probes() {
    let refused = CmdOutput::with_output(
        740,
        decode_output(include_bytes!(
            "../../../tests/fixtures/console/dism_elevation_required_de.bin"
        )),
        "",
    );
    assert!(matches!(
        ComponentStoreHealth::from_dism(&refused),
        ComponentStoreHealth::Unknown(reason) if reason.contains("Administrator")
    ));

    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", refused);
    healthy_vss(&mock);
    let module = module_with(mock);
    assert!(module.scan(None).await.unwrap().is_empty());
    let notes = module.not_checked();
    assert!(
        notes.contains(&STORE_HEALTH_NOT_CHECKED.to_string()),
        "{notes:?}"
    );
    assert!(
        notes.contains(&CBS_LOG_NOT_CHECKED.to_string()),
        "{notes:?}"
    );
    assert!(notes.contains(&WMI_NOT_CHECKED.to_string()), "{notes:?}");
    assert!(
        notes.contains(&APP_PACKAGES_NOT_CHECKED.to_string()),
        "{notes:?}"
    );
    assert!(!notes.contains(&VSS_NOT_CHECKED.to_string()), "{notes:?}");
}

#[test]
fn the_german_verdicts_are_read_if_dism_ignores_english() {
    let de = |text: &str| ComponentStoreHealth::from_dism(&CmdOutput::ok(text));
    assert_eq!(
        de("Der Komponentenspeicher kann repariert werden."),
        ComponentStoreHealth::Repairable
    );
    assert_eq!(
        de("Der Komponentenspeicher kann nicht repariert werden."),
        ComponentStoreHealth::NotRepairable
    );
    assert_eq!(
        de("Es wurde keine Komponentenspeicherbeschädigung erkannt."),
        ComponentStoreHealth::Healthy
    );
}

#[tokio::test]
async fn test_system_integrity_detects_vss_disabled() {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 4)));

    let issues = module_with(mock.clone()).scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "sys_vss_disabled");
    assert_eq!(issues[0].severity, Severity::Warning);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::Recovery));
    assert!(
        issues[0].fix_steps.iter().any(|s| s == "net start vss"),
        "{:?}",
        issues[0].fix_steps
    );

    // M15: when auto_restart_services is off, fix_steps must NOT list net start vss.
    let issues = module_with(mock)
        .restarting_services(false)
        .scan(None)
        .await
        .unwrap();
    assert!(
        !issues[0].fix_steps.iter().any(|s| s.contains("net start")),
        "{:?}",
        issues[0].fix_steps
    );
}

#[tokio::test]
async fn a_vss_repair_windows_does_not_keep_fails() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config vss",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 4)));

    let err = module_with(mock)
        .fix("sys_vss_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("still disabled"), "{err}");
}

#[tokio::test]
async fn vss_is_not_started_when_services_may_not_be() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "config vss",
        CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
    );
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 3)));

    let msg = module_with(mock.clone())
        .restarting_services(false)
        .fix("sys_vss_disabled", None)
        .await
        .unwrap();
    assert!(msg.contains("Starting it was skipped"), "{msg}");
    assert!(!mock.executed().iter().any(|c| c.starts_with("net.exe")));
}

fn cbs_line(text: &str) -> String {
    format!("2026-09-01 10:00:00, Info                  CBS    {text}\r\n")
}

fn dism_summary(detected: u32, repaired: u32) -> String {
    [
        "Summary:".to_string(),
        "Operation: Detect and Repair ".to_string(),
        "Operation result: 0x0".to_string(),
        "Last Successful Step: Entire operation completes.".to_string(),
        format!("Total Detected Corruption:\t{detected}"),
        "\tCBS Manifest Corruption:\t0".to_string(),
        format!("\tCSI Payload Corruption:\t{detected}"),
        format!("Total Repaired Corruption:\t{repaired}"),
        format!("\tCSI Payload Repaired:\t{repaired}"),
    ]
    .iter()
    .map(|l| cbs_line(l))
    .collect()
}

#[test]
fn a_clean_dism_summary_is_not_corruption() {
    assert_eq!(cbs_unrepaired_corruption(&dism_summary(0, 0)), None);
    assert_eq!(cbs_unrepaired_corruption(&dism_summary(3, 3)), None);
}

#[test]
fn corruption_left_unrepaired_is_reported() {
    let evidence = cbs_unrepaired_corruption(&dism_summary(2, 1)).expect("1 left over");
    assert!(
        evidence.contains("2 corruption(s) detected, 1 repaired"),
        "{evidence}"
    );

    let sfc = cbs_line(
        "[SR] Cannot repair member file [l:10]\"winload.efi\" of Microsoft-Windows-BootEnvironment-OSLoader",
    );
    let evidence = cbs_unrepaired_corruption(&sfc).expect("SFC gave up on a file");
    assert!(evidence.contains("winload.efi"));
}

#[test]
fn only_the_latest_dism_summary_counts() {
    let log = format!("{}{}", dism_summary(2, 0), dism_summary(2, 2));
    assert_eq!(cbs_unrepaired_corruption(&log), None);
}

/// A log without the line an SFC run starts with is judged by its end.
#[tokio::test]
async fn the_cbs_log_is_read_from_its_tail() {
    let mut log = cbs_line("[SR] Cannot repair member file [l:4]\"old.dll\"");
    log.push_str(&"x".repeat(CBS_TAIL_BYTES as usize * 2));
    log.push('\n');
    log.push_str(&dism_summary(0, 0));
    let (_dir, path) = cbs_dir("tail", log.as_bytes());

    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    let module = SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None);
    let issues = module.scan(None).await.unwrap();

    assert!(!issues.iter().any(|i| i.id == "sys_sfc_corrupt"));
}

const CBS_SFC_FOUND_DAMAGE: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_sfc_verifyonly_found_damage.bin");
const CBS_SFC_REPAIRED: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_sfc_scannow_repaired.bin");
const CBS_SFC_CLEAN: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_sfc_verifyonly_clean.bin");
const SFC_REPAIRED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/sfc_scannow_repaired_de.bin");
const SFC_FOUND_DAMAGE: &[u8] =
    include_bytes!("../../../tests/fixtures/console/sfc_verifyonly_progress_de.bin");
const SFC_NOT_ELEVATED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/sfc_elevation_required_de.bin");

const BLUETOOTH: [&str; 3] = [
    r"C:\WINDOWS\System32\drivers\BthA2dp.sys",
    r"C:\WINDOWS\System32\drivers\BthHfEnum.sys",
    r"C:\WINDOWS\System32\drivers\bthmodem.sys",
];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn an_sfc_run_is_judged_by_what_it_logged() {
    assert_eq!(
        sfc_outcome(&text(CBS_SFC_REPAIRED)),
        SfcOutcome::Intact {
            repaired: BLUETOOTH.map(str::to_string).to_vec()
        }
    );
    assert_eq!(
        sfc_outcome(&text(CBS_SFC_CLEAN)),
        SfcOutcome::Intact { repaired: vec![] }
    );
    let SfcOutcome::Unrepaired(evidence) = sfc_outcome(&text(CBS_SFC_FOUND_DAMAGE)) else {
        panic!("the verify run left three files damaged");
    };
    for file in BLUETOOTH {
        assert!(
            evidence.contains(&format!("Damaged and not repaired: {file}")),
            "{evidence}"
        );
    }
    assert_eq!(sfc_outcome(""), SfcOutcome::NotRun);
}

#[test]
fn a_driver_file_is_judged_by_the_last_run_that_named_it() {
    let repaired_later = text(CBS_SFC_FOUND_DAMAGE) + &text(CBS_SFC_REPAIRED);
    assert_eq!(cbs_unrepaired_corruption(&repaired_later), None);
    let damaged_again = text(CBS_SFC_REPAIRED) + &text(CBS_SFC_FOUND_DAMAGE);
    assert!(cbs_unrepaired_corruption(&damaged_again).is_some());
}

#[test]
fn sfcs_message_is_the_paragraph_after_its_progress() {
    assert!(sfc_message(&decode_output(SFC_REPAIRED)).starts_with(
        "Der Windows-Ressourcenschutz hat beschädigte Dateien gefunden und erfolgreich repariert. "
    ));
    assert_eq!(
        sfc_message(&decode_output(SFC_NOT_ELEVATED)),
        "Sie müssen als Administrator angemeldet sein und eine Konsolensitzung ausführen, um das SFC-Hilfsprogramm verwenden zu können."
    );
}

#[test]
fn a_cbs_log_archived_during_the_run_is_read_whole() {
    let (_dir, path) = cbs_dir("since", b"new log\n");
    let grown = read_since(&path, 4).unwrap();
    let archived = read_since(&path, 1_000_000).unwrap();
    assert_eq!(grown, "log\n");
    assert_eq!(archived, "new log\n");
}

#[tokio::test]
async fn a_driver_file_sfc_found_damaged_is_a_finding() {
    let (_dir, path) = cbs_dir("damaged", CBS_SFC_FOUND_DAMAGE);
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    let module = SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None);
    let issues = module.scan(None).await.unwrap();

    let issue = issues.iter().find(|i| i.id == "sys_sfc_corrupt").unwrap();
    assert_eq!(issue.benefit, Some(RepairBenefit::SystemFiles));
    assert_eq!(issue.pace, Some(RepairPace::Long));
    assert!(
        issue.technical_details.contains(BLUETOOTH[0]),
        "{}",
        issue.technical_details
    );
}

async fn sfc_finding(name: &str, cbs: &[u8]) -> Option<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    let (_dir, path) = cbs_dir(name, cbs);
    let issues = SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None)
        .scan(None)
        .await
        .unwrap();
    issues.into_iter().find(|i| i.id == "sys_sfc_corrupt")
}

#[tokio::test]
async fn sfc_damage_outlasts_later_servicing_lines() {
    assert!(CBS_REPAIR_BACKUPS_MISSING.len() as u64 > CBS_TAIL_BYTES);
    let log = [CBS_SFC_FOUND_DAMAGE, CBS_REPAIR_BACKUPS_MISSING].concat();
    let issue = sfc_finding("sfc_outlasts", &log)
        .await
        .expect("SFC's damage is still there");
    for file in BLUETOOTH {
        assert!(
            issue
                .technical_details
                .contains(&format!("Damaged and not repaired: {file}")),
            "{}",
            issue.technical_details
        );
    }
}

#[tokio::test]
async fn a_later_sfc_run_replaces_the_verdict() {
    for (name, later) in [("clean", CBS_SFC_CLEAN), ("repaired", CBS_SFC_REPAIRED)] {
        for (after, servicing) in [("alone", &b""[..]), ("then", CBS_REPAIR_BACKUPS_MISSING)] {
            let log = [CBS_SFC_FOUND_DAMAGE, later, servicing].concat();
            let found = sfc_finding(&format!("sfc_{name}_{after}"), &log).await;
            assert!(found.is_none(), "{name} {after}: {found:?}");
        }
    }
}

struct Sfc {
    cbs_log: PathBuf,
    run_log: Vec<u8>,
    stdout: String,
}

#[async_trait::async_trait]
impl CommandRunner for Sfc {
    async fn run(&self, program: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
        Err(format!("not expected: {program} {args:?}"))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<Sender<String>>,
        _: Duration,
    ) -> Result<CmdOutput, String> {
        use std::io::Write;
        assert_eq!((program, args), ("sfc.exe", &["/scannow"][..]));
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.cbs_log)
            .and_then(|mut log| log.write_all(&self.run_log))
            .unwrap();
        Ok(CmdOutput::ok(self.stdout.clone()))
    }
}

async fn repair_with_sfc(
    name: &str,
    earlier: &[u8],
    run_log: &[u8],
    stdout: &[u8],
) -> Result<String, String> {
    let (_dir, path) = cbs_dir(name, earlier);
    let sfc = Sfc {
        cbs_log: path.clone(),
        run_log: run_log.to_vec(),
        stdout: decode_output(stdout),
    };
    let module = SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(sfc), path)
        .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None);
    module.fix("sys_sfc_corrupt", None).await
}

#[tokio::test]
async fn an_sfc_repair_names_the_files_it_put_back() {
    let msg = repair_with_sfc(
        "repaired",
        CBS_SFC_FOUND_DAMAGE,
        CBS_SFC_REPAIRED,
        SFC_REPAIRED,
    )
    .await
    .unwrap();
    assert_eq!(
        msg,
        "SFC repaired 3 damaged system file(s): BthA2dp.sys, BthHfEnum.sys, bthmodem.sys."
    );
}

fn scannow_end() -> Vec<u8> {
    let repaired = text(CBS_SFC_REPAIRED);
    let from = repaired.rfind("[SR] Repairing 0 components").unwrap();
    let line_start = repaired[..from].rfind('\n').map_or(0, |at| at + 1);
    let complete = repaired.rfind("[SR] Repair complete").unwrap();
    let line_end = repaired[complete..]
        .find('\n')
        .map_or(repaired.len(), |at| complete + at + 1);
    repaired.as_bytes()[line_start..line_end].to_vec()
}

#[tokio::test]
async fn an_sfc_run_with_nothing_to_repair_says_so() {
    let clean = [CBS_SFC_CLEAN, &scannow_end()].concat();
    let msg = repair_with_sfc("clean", b"", &clean, b"").await.unwrap();
    assert_eq!(
        msg,
        "SFC checked every protected system file and left none damaged."
    );
}

#[tokio::test]
async fn an_sfc_run_that_stopped_partway_is_a_failure() {
    assert!(scannow_finished(&text(CBS_SFC_REPAIRED)));
    assert!(!scannow_finished(&text(CBS_SFC_CLEAN)));

    let whole = text(CBS_SFC_REPAIRED);
    let cut = &whole[..whole.rfind("[SR] Repairing 0 components").unwrap()];
    assert!(cut.contains("[SR] Verifying"));
    let err = repair_with_sfc("stopped", b"", cut.as_bytes(), SFC_NOT_ELEVATED)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("SFC stopped before it had checked every file"),
        "{err}"
    );
    assert!(
        err.contains("Sie müssen als Administrator angemeldet sein"),
        "SFC's own message: {err}"
    );
}

#[tokio::test]
async fn an_sfc_run_that_leaves_damage_is_a_failure() {
    let err = repair_with_sfc("damage", b"", CBS_SFC_FOUND_DAMAGE, SFC_FOUND_DAMAGE)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("SFC could not repair every damaged file."),
        "{err}"
    );
    assert!(err.contains(BLUETOOTH[0]), "{err}");
}

#[tokio::test]
async fn an_sfc_run_that_checked_nothing_says_why() {
    let err = repair_with_sfc("refused", CBS_SFC_CLEAN, b"", SFC_NOT_ELEVATED)
        .await
        .unwrap_err();
    assert!(err.starts_with("SFC checked no files"), "{err}");
    assert!(
        err.contains("Sie müssen als Administrator angemeldet sein"),
        "{err}"
    );
}

async fn search_fails(downloads: &TempDir, attached: &str) -> Vec<String> {
    let mock = MockCommandRunner::new();
    mock.add_response("Dismount-DiskImage", CmdOutput::ok(""));
    mock.add_response("\"ATTACHED`t", CmdOutput::ok(attached));
    mock.add_response("dism.exe", repair_content_missing());
    let result = module_with(mock.clone())
        .with_downloads(Some(downloads.path().to_path_buf()))
        .fix("sys_dism_corrupt", None)
        .await;
    assert!(result.is_err());
    mock.executed()
}

#[tokio::test]
async fn an_iso_mounted_by_a_search_that_timed_out_is_unmounted() {
    let downloads = TempDir::new("iso_timeout");
    let iso = crate::utils::acl::plain(
        &std::fs::canonicalize(downloads.write_file("Win11.iso", b"")).unwrap(),
    )
    .display()
    .to_string();
    let ran = search_fails(&downloads, "").await;
    let dismount = ran.last().unwrap();
    assert!(
        dismount.contains("Dismount-DiskImage") && dismount.contains(&iso),
        "{ran:?}"
    );
}

#[tokio::test]
async fn an_iso_mounted_before_stays_mounted_when_the_search_fails() {
    let downloads = TempDir::new("iso_user_mounted");
    let iso = crate::utils::acl::plain(
        &std::fs::canonicalize(downloads.write_file("Win11.iso", b"")).unwrap(),
    )
    .display()
    .to_string();
    let ran = search_fails(&downloads, &format!("ATTACHED\t{iso}\r\n")).await;
    assert!(!ran.iter().any(|c| c.contains("Dismount")), "{ran:?}");
}

#[test]
fn the_mounted_isos_are_read() {
    assert_eq!(
        install_media::attached("ATTACHED\tC:\\a.iso\r\nnoise\r\n"),
        [r"C:\a.iso"]
    );
}

#[tokio::test]
async fn the_attached_script_parses() {
    let script = install_media::attached_script(&[PathBuf::from(r"C:\a b.iso")]);
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}

fn real_packages() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_appx_packages.bin"
    ))
}

fn start_menu_damaged() -> String {
    real_packages().replace(
        "Ok|Microsoft.Windows.StartMenuExperienceHost_",
        "Modified|Microsoft.Windows.StartMenuExperienceHost_",
    )
}

const START: &str =
    r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy";

#[test]
fn the_captured_packages_are_intact() {
    let packages = parse_appx_packages(&real_packages());
    assert_eq!(packages.len(), 163);
    assert!(packages.iter().all(|p| p.status == "Ok"));
    assert!(broken_packages(packages).is_empty());
}

#[test]
fn empty_appx_status_is_not_treated_as_damaged() {
    let pkg = AppxPackage {
        status: String::new(),
        full_name: "Microsoft.Empty_1.0_x64__8wekyb3d8bbwe".to_string(),
        install_location: r"C:\Program Files\WindowsApps\Empty".to_string(),
    };
    assert!(!pkg.damaged());
    let whitespace = AppxPackage {
        status: "  ,  ".to_string(),
        ..pkg
    };
    assert!(!whitespace.damaged());
}

#[test]
fn a_damaged_package_is_named_with_its_folder() {
    let broken = broken_packages(parse_appx_packages(&start_menu_damaged()));
    assert_eq!(broken.len(), 1);
    assert_eq!(
        broken[0].name(),
        "Microsoft.Windows.StartMenuExperienceHost"
    );
    assert_eq!(broken[0].status, "Modified");
    assert_eq!(broken[0].install_location, START);
}

#[tokio::test]
async fn a_damaged_package_is_a_finding() {
    let mock = MockCommandRunner::with_default_success();
    mock.add_response("Get-AppxPackage", CmdOutput::ok(start_menu_damaged()));
    let issues = module_with(mock).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == APPX_BROKEN).unwrap();
    assert!(
        issue
            .technical_details
            .contains("StartMenuExperienceHost (Modified)")
    );
}

#[tokio::test]
async fn a_damaged_package_is_advice() {
    let marked = real_packages().replace(
        "Ok|Microsoft.Windows.StartMenuExperienceHost_",
        "Modified, NeedsRemediation|Microsoft.Windows.StartMenuExperienceHost_",
    );
    let mock = MockCommandRunner::with_default_success();
    mock.add_response("Get-AppxPackage", CmdOutput::ok(marked));
    let issues = module_with(mock.clone()).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == APPX_BROKEN).unwrap();
    assert!(issue.advice_only && !issue.is_selected && !issue.will_repair());
    assert!(
        issue
            .fix_steps
            .iter()
            .all(|s| !s.contains("Add-AppxPackage")),
        "{:?}",
        issue.fix_steps
    );

    let err = module_with(mock.clone())
        .fix(APPX_BROKEN, None)
        .await
        .unwrap_err();
    assert!(err.contains("Unknown issue ID"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Add-AppxPackage")),
        "{:?}",
        mock.executed()
    );
}

fn xbox_app(status: &str) -> String {
    real_packages().replace(
        r"Ok|Microsoft.GamingApp_2608.1001.17.0_x64__8wekyb3d8bbwe|C:\",
        &format!(r"{status}|Microsoft.GamingApp_2608.1001.17.0_x64__8wekyb3d8bbwe|E:\"),
    )
}

#[tokio::test]
async fn an_app_on_an_unplugged_drive_is_advice() {
    let packages = parse_appx_packages(&xbox_app("PackageOffline"));
    assert!(broken_packages(packages.clone()).is_empty());
    assert_eq!(offline_packages(&packages).len(), 1);

    let mock = MockCommandRunner::with_default_success();
    mock.add_response("Get-AppxPackage", CmdOutput::ok(xbox_app("PackageOffline")));
    let issues = module_with(mock.clone()).scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id == APPX_BROKEN), "{issues:?}");
    let issue = issues.iter().find(|i| i.id == APPX_OFFLINE).unwrap();
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.recommended_fix, "Connect drive E: again");
    assert!(
        issue
            .technical_details
            .contains(r"Microsoft.GamingApp (PackageOffline): E:\Program Files\WindowsApps\"),
        "{}",
        issue.technical_details
    );
}

#[test]
fn an_app_whose_data_is_offline_names_no_drive() {
    let offline = offline_packages(&parse_appx_packages(&xbox_app("DataOffline")));
    assert_eq!(offline.len(), 1);
    assert_eq!(offline[0].missing_drive(), None);
}

#[test]
fn statuses_are_read_by_their_names() {
    for passing in [
        "DeploymentInProgress",
        "Servicing",
        "DeploymentInProgress, Servicing",
    ] {
        assert!(
            broken_packages(parse_appx_packages(&xbox_app(passing))).is_empty(),
            "{passing}"
        );
    }
    for damaged in [
        "Modified",
        "Tampered",
        "NeedsRemediation",
        "DependencyIssue",
        "LicenseIssue",
        "Servicing, NeedsRemediation",
    ] {
        assert_eq!(
            broken_packages(parse_appx_packages(&xbox_app(damaged))).len(),
            1,
            "{damaged}"
        );
    }
    let both = parse_appx_packages(&xbox_app("Modified, PackageOffline"));
    assert!(broken_packages(both.clone()).is_empty());
    assert_eq!(offline_packages(&both).len(), 1);
}

#[tokio::test]
async fn the_app_package_scripts_parse() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(APPX_PACKAGES_SCRIPT).await,
        0
    );
}

const CBS_ROLLED_BACK: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back.bin");
const CBS_ROLLED_BACK_AGAIN: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back_again.bin");
const CBS_INSTALLED: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_installed.bin");

const ROLLED_BACK_ID: &str = "sys_feature_rolled_back_9edf0f01_ef44_4c87_ac5a_8aad730137ab";

struct CbsFolder {
    dir: TempDir,
}

impl CbsFolder {
    fn new(tag: &str, logs: &[(&str, &[u8])]) -> Self {
        let dir = TempDir::new(&format!("cbs_{tag}"));
        for (name, bytes) in logs {
            dir.write_file(name, bytes);
        }
        dir.write_file("CBS.log", b"");
        Self { dir }
    }

    fn module(&self, mock: MockCommandRunner) -> SystemIntegrityModule {
        SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), self.dir.join("CBS.log"))
            .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
            .with_downloads(None)
    }
}

fn dev_pc_cbs(tag: &str, installed: bool) -> CbsFolder {
    let mut logs: Vec<(&str, &[u8])> = vec![
        ("CbsPersist_20261008190827.log", CBS_ROLLED_BACK),
        ("CbsPersist_20261008192300.log", CBS_ROLLED_BACK_AGAIN),
    ];
    if installed {
        logs.push(("CbsPersist_20261008212907.log", CBS_INSTALLED));
    }
    CbsFolder::new(tag, &logs)
}

fn hypervisor_service(problem: u32) -> crate::utils::pnp::PnpDevice {
    crate::utils::pnp::PnpDevice {
        problem,
        class: "System".to_string(),
        instance_id: r"ROOT\HVSERVICE\0000".to_string(),
        name: "Microsoft-Hypervisor-Dienst".to_string(),
        service: "hvservice".to_string(),
        driver: String::new(),
    }
}

async fn rollback_findings(folder: &CbsFolder, mock: MockCommandRunner) -> Vec<Issue> {
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    folder
        .module(mock)
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .filter(|issue| issue.id.starts_with("sys_feature_rolled_back_"))
        .collect()
}

#[tokio::test]
async fn a_rolled_back_installation_names_what_the_installer_waited_for() {
    let folder = dev_pc_cbs("rolled_back", false);
    let mock = crate::modules::service_chain::test_support::dev_pc_services(31);
    mock.set_devices(vec![hypervisor_service(22)]);
    let found = rollback_findings(&folder, mock).await;
    assert_eq!(found.len(), 1, "{found:?}");
    let issue = &found[0];
    assert_eq!(issue.id, ROLLED_BACK_ID);
    assert_eq!(
        issue.title,
        "Installing Windows Sandbox or another container feature was rolled back"
    );
    assert_eq!(
        issue.description,
        "On 2026-10-08 21:19:36 Windows rolled back installing Windows Sandbox or another container feature: its Container Installer failed with HRESULT_FROM_WIN32(1753). The installer waits for CmService. Container-Manager-Dienst (CmService) cannot start: HV-Hostdienst (HvHost) failed (exit code 31) because the device 'Microsoft Hypervisor Service' is disabled."
    );
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(
        issue.recommended_fix,
        "Repair 'Microsoft Hypervisor Service' first, restart Windows, then install the feature again"
    );
    for line in [
        "Components: Microsoft-Windows-Containers-DisposableClientVM 10.0.26100.9549, Microsoft-Windows-Professional-Config 10.0.26100.9550",
        "Waits for: CmService",
        r"Service chain: CmService (exit code 1068) -> HvHost (exit code 31) -> driver hvservice -> device ROOT\HVSERVICE\0000 (problem code 22)",
    ] {
        assert!(
            issue.technical_details.contains(line),
            "{}",
            issue.technical_details
        );
    }
}

#[tokio::test]
async fn a_later_installation_of_the_same_feature_is_no_finding() {
    let folder = dev_pc_cbs("installed", true);
    let found = rollback_findings(&folder, MockCommandRunner::new()).await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn a_rollback_whose_service_runs_now_says_to_install_again() {
    let folder = dev_pc_cbs("runs_now", false);
    let mock = crate::modules::service_chain::test_support::listing(&[(
        "CmService",
        "Container-Manager-Dienst",
        4,
        0,
    )]);
    mock.add_response(
        "query CmService",
        CmdOutput::ok(crate::utils::service::test_support::sc_query_output(
            "CmService",
            4,
        )),
    );
    mock.set_devices(vec![hypervisor_service(0)]);
    let found = rollback_findings(&folder, mock).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0]
            .description
            .ends_with("The installer waits for CmService, which runs now, so installing the feature again should go through."),
        "{}",
        found[0].description
    );
    assert_eq!(found[0].recommended_fix, "Install the feature again");
}

#[tokio::test]
async fn a_rollback_of_another_installer_is_reported_without_a_cause() {
    let other = String::from_utf8_lossy(CBS_ROLLED_BACK)
        .replace(
            "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}",
            "{00000000-1111-2222-3333-444444444444}",
        )
        .replace("Container Installer", "Other Installer");
    let folder = CbsFolder::new(
        "other",
        &[("CbsPersist_20261008190827.log", other.as_bytes())],
    );
    let found = rollback_findings(&folder, MockCommandRunner::new()).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].title,
        "Installing a Windows feature was rolled back"
    );
    assert!(
        found[0].description.contains(
            "its Other Installer failed with HRESULT_FROM_WIN32(1753). WinMedic does not know"
        ),
        "{}",
        found[0].description
    );
}

// ------------------------------------------------------------------ #375

/// Serialize tests that interact with the process-wide `PENDING_DISMOUNTS`
/// registry so parallel test tasks do not steal each other's handles.
static DISMOUNT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn dismount_cancelled_during_now_registers_and_completes_via_pending_dismounts() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct BlockingDismountRunner {
        calls: AtomicUsize,
        first_started: Notify,
        second_started: Notify,
        allow_second_finish: Notify,
        second_finished: AtomicBool,
        scripts: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for BlockingDismountRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            assert_eq!(program, "powershell");
            self.scripts.lock().unwrap().push(args.join(" "));
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                // Simulate a dismount cancelled mid-await.
                self.first_started.notify_one();
                std::future::pending::<()>().await;
                unreachable!();
            } else {
                // Background dismount spawned by `Dismount::drop`.
                self.second_started.notify_one();
                self.allow_second_finish.notified().await;
                self.second_finished.store(true, Ordering::SeqCst);
                Ok(CmdOutput::ok(""))
            }
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout).await
        }
    }

    let _guard = DISMOUNT_TEST_LOCK.lock().await;
    // Drain anything left over before starting.
    pending_dismounts(Duration::from_secs(5)).await;

    let runner = Arc::new(BlockingDismountRunner {
        calls: AtomicUsize::new(0),
        first_started: Notify::new(),
        second_started: Notify::new(),
        allow_second_finish: Notify::new(),
        second_finished: AtomicBool::new(false),
        scripts: Mutex::new(Vec::new()),
    });

    let dismount = Dismount {
        runner: runner.clone(),
        isos: vec![ISO.to_string()],
    };

    let task = tokio::spawn(async move {
        dismount.now().await;
    });

    runner.first_started.notified().await;
    // Cancelling while `now()` is suspended mid-await must drop `Dismount`
    // with `self.isos` still armed, spawning a tracked dismount task.
    task.abort();
    let _ = task.await;

    runner.second_started.notified().await;
    assert!(
        !runner.second_finished.load(Ordering::SeqCst),
        "background dismount should still be waiting on our gate"
    );

    let pending_done = Arc::new(AtomicBool::new(false));
    let pending_done_check = pending_done.clone();
    let releaser = {
        let runner = runner.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                !pending_done_check.load(Ordering::SeqCst),
                "pending_dismounts must wait until the spawned dismount completes"
            );
            runner.allow_second_finish.notify_one();
        })
    };

    pending_dismounts(Duration::from_secs(5)).await;
    pending_done.store(true, Ordering::SeqCst);
    releaser.await.unwrap();

    assert!(runner.second_finished.load(Ordering::SeqCst));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
    let scripts = runner.scripts.lock().unwrap();
    assert!(
        scripts[1].contains("Dismount-DiskImage") && scripts[1].contains(ISO),
        "unexpected dismount script: {}",
        scripts[1]
    );
}

#[tokio::test]
async fn dismount_now_completing_normally_disarms_drop() {
    let _guard = DISMOUNT_TEST_LOCK.lock().await;
    pending_dismounts(Duration::from_secs(5)).await;

    let mock = Arc::new(MockCommandRunner::with_default_success());
    let dismount = Dismount {
        runner: mock.clone(),
        isos: vec![ISO.to_string()],
    };
    dismount.now().await;
    pending_dismounts(Duration::from_secs(5)).await;

    assert_eq!(
        mock.executed().len(),
        1,
        "completed Dismount::now must disarm Drop and not dismount twice: {:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn unc_redirected_downloads_folder_never_mounts_or_leaks_remote_iso() {
    let mock = MockCommandRunner::new();
    // Initial DISM /RestoreHealth fails with SOURCE_MISSING (0x800f0915).
    mock.add_response(
        "/RestoreHealth",
        CmdOutput::with_output(0x800F_0915u32 as i32, "", "Error: 0x800f0915"),
    );
    // Media probe returns no local images.
    mock.add_response(
        "Get-WindowsImage",
        CmdOutput::ok("WINDOWS\tProfessional\t26200\t25H2\r\n"),
    );

    let module = SystemIntegrityModule::with_runner(Arc::new(mock.clone()))
        .with_downloads(Some(PathBuf::from(r"\\fileserver\users\alice\Downloads")));
    let err = module.fix("sys_dism_corrupt", None).await.unwrap_err();
    assert!(err.contains("0x800F0915"), "{err}");

    let ran = mock.executed();
    assert!(
        !ran.iter().any(|cmd| cmd.contains("fileserver")),
        "UNC Downloads path must never be passed to elevated PowerShell: {ran:?}"
    );
    assert!(
        !ran.iter().any(|cmd| cmd.contains("ATTACHED")),
        "attached_script must not run when no local ISOs exist: {ran:?}"
    );
    assert!(
        ran.iter().any(|cmd| cmd.contains("foreach ($iso in @())")),
        "find_script must receive an empty ISO list: {ran:?}"
    );
    assert!(
        !ran.iter().any(|cmd| cmd.contains("Dismount-DiskImage")),
        "no ISO was mounted so nothing should be dismounted or leaked: {ran:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn restore_health_from_media_pins_downloads_and_iso_across_diskimage_scripts() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct SwapAttemptRunner {
        downloads_dir: PathBuf,
        iso_path: PathBuf,
        swap_dir_target: PathBuf,
        swap_iso_target: PathBuf,
        disk_image_checks: AtomicUsize,
        all_swaps_blocked: AtomicBool,
        iso_remained_readable: AtomicBool,
        dism_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl CommandRunner for SwapAttemptRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            let joined = args.join(" ");
            if program == "powershell" && joined.contains("Get-DiskImage") {
                self.disk_image_checks.fetch_add(1, Ordering::SeqCst);
                let dir_rename_blocked =
                    std::fs::rename(&self.downloads_dir, &self.swap_dir_target).is_err();
                let iso_rename_blocked =
                    std::fs::rename(&self.iso_path, &self.swap_iso_target).is_err();
                let iso_delete_blocked = std::fs::remove_file(&self.iso_path).is_err();
                if !(dir_rename_blocked && iso_rename_blocked && iso_delete_blocked) {
                    self.all_swaps_blocked.store(false, Ordering::SeqCst);
                }
                if std::fs::read(&self.iso_path).is_err() {
                    self.iso_remained_readable.store(false, Ordering::SeqCst);
                }
                if joined.contains("Get-WindowsImage") {
                    let iso_str = self.iso_path.display().to_string();
                    return Ok(CmdOutput::ok(format!(
                        "WINDOWS\tProfessional\t26200\t25H2\r\n\
                         MOUNTED\t{iso_str}\r\n\
                         ISO\tE\t{iso_str}\r\n\
                         IMAGE\t5\tProfessional\t10.0.26200.8037\ten-US\tE:\\sources\\install.wim\r\n"
                    )));
                }
                return Ok(CmdOutput::ok(""));
            }
            if program == "powershell" && joined.contains("Dismount-DiskImage") {
                // Pin must still be held during Dismount-DiskImage so swapping
                // Downloads to a UNC junction before dismount is also blocked.
                let dir_rename_blocked =
                    std::fs::rename(&self.downloads_dir, &self.swap_dir_target).is_err();
                let iso_delete_blocked = std::fs::remove_file(&self.iso_path).is_err();
                if !(dir_rename_blocked && iso_delete_blocked) {
                    self.all_swaps_blocked.store(false, Ordering::SeqCst);
                }
                return Ok(CmdOutput::ok(""));
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            _args: &[&str],
            _log_tx: Option<Sender<String>>,
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            assert_eq!(program, "dism.exe");
            let n = self.dism_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(repair_content_missing())
            } else {
                Ok(CmdOutput::ok(
                    "The restore operation completed successfully.",
                ))
            }
        }
    }

    let root = TempDir::new("iso_toctou_pin");
    let downloads = root.create_dir("Downloads");
    let iso_raw = downloads.join("Win11_25H2.iso");
    std::fs::write(&iso_raw, b"fake-iso-data").unwrap();
    let iso_final = crate::utils::acl::plain(&std::fs::canonicalize(&iso_raw).unwrap());

    let runner = Arc::new(SwapAttemptRunner {
        downloads_dir: downloads.clone(),
        iso_path: iso_final.clone(),
        swap_dir_target: root.join("Downloads_swapped"),
        swap_iso_target: downloads.join("Win11_swapped.iso"),
        disk_image_checks: AtomicUsize::new(0),
        all_swaps_blocked: AtomicBool::new(true),
        iso_remained_readable: AtomicBool::new(true),
        dism_calls: AtomicUsize::new(0),
    });

    let module = SystemIntegrityModule::with_runner_and_cbs_log(
        runner.clone(),
        std::env::temp_dir().join("winmedic-test-no-such-cbs.log"),
    )
    .with_reagent_xml(std::env::temp_dir().join("winmedic-test-no-such-ReAgent.xml"))
    .with_downloads(Some(downloads.clone()));

    let msg = module
        .fix("sys_dism_corrupt", None)
        .await
        .expect("repair from pinned ISO should succeed");
    assert!(msg.contains("Win11_25H2.iso"), "{msg}");
    assert!(
        runner.disk_image_checks.load(Ordering::SeqCst) >= 2,
        "expected both attached_script and find_script to probe Get-DiskImage"
    );
    assert!(
        runner.all_swaps_blocked.load(Ordering::SeqCst),
        "Downloads and ISO must remain pinned without FILE_SHARE_DELETE across Get-DiskImage, Mount-DiskImage, and Dismount-DiskImage"
    );
    assert!(
        runner.iso_remained_readable.load(Ordering::SeqCst),
        "pinned ISO must remain readable for Get-DiskImage / Mount-DiskImage"
    );

    // After restore_health_from_media finishes, handles must be released.
    std::fs::remove_file(&iso_final).expect("ISO handle must be released after repair");
}
