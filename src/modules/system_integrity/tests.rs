use super::dism::{MARKED_CORRUPT, dism_failure};
use super::sfc::{CBS_TAIL_BYTES, read_since, scannow_finished, sfc_message};
use super::wmi_appx::APPX_PACKAGES_SCRIPT;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

// DISM's verdicts, word for word from its en-US resources (CbsProvider.dll.mui).
fn dism_says(verdict: &str) -> CmdOutput {
    CmdOutput::ok(format!(
        "\r\nDeployment Image Servicing and Management tool\r\nVersion: 10.0.26100.1\r\n\r\nImage Version: 10.0.26100.4652\r\n\r\n{verdict}\r\nThe operation completed successfully.\r\n"
    ))
}

const HEALTHY: &str = "No component store corruption detected.";
const REPAIRABLE: &str = "The component store is repairable.";
const NOT_REPAIRABLE: &str = "The component store cannot be repaired.";

const DISM_REPAIR_CONTENT_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_restorehealth_repair_content_missing.bin");
const DISM_NOT_A_WIM: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_get_wiminfo_not_a_wim.bin");
const DISM_ELEVATION_EN: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_elevation_required_english.bin");
const DISM_ELEVATION_DE: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_elevation_required_de.bin");
const DISM_SCANHEALTH_PROGRESS: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_scanhealth_progress.bin");
const DISM_CHECKHEALTH_HEALTHY: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_checkhealth_healthy.bin");
const MEDIA_MOUNTED_IT: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_install_media_mount.bin");
const MEDIA_MOUNTED_ALREADY: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_install_media_mounted.bin");
const CBS_SCAN_BACKUPS_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_scanhealth_backups_missing.bin");
const CBS_REPAIR_BACKUPS_MISSING: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_restorehealth_backups_missing.bin");
const REAGENT_ENABLED: &str = include_str!("../../../tests/fixtures/files/reagent_enabled.xml");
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
const APPX_PACKAGES_RAW: &[u8] =
    include_bytes!("../../../tests/fixtures/console/powershell_appx_packages.bin");
const CBS_ROLLED_BACK: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back.bin");
const CBS_ROLLED_BACK_AGAIN: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back_again.bin");
const CBS_INSTALLED: &[u8] =
    include_bytes!("../../../tests/fixtures/files/cbs_container_installer_installed.bin");

const ISO: &str = r"C:\Users\user\Downloads\Win11_25H2_German_x64_v2.iso";
const START: &str =
    r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy";
const ROLLED_BACK_ID: &str = "sys_feature_rolled_back_9edf0f01_ef44_4c87_ac5a_8aad730137ab";
const BLUETOOTH: [&str; 3] = [
    r"C:\WINDOWS\System32\drivers\BthA2dp.sys",
    r"C:\WINDOWS\System32\drivers\BthHfEnum.sys",
    r"C:\WINDOWS\System32\drivers\bthmodem.sys",
];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn no_such(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

/// A module that reads no CBS.log, ReAgent.xml, or Downloads folder on the host.
fn module_with(mock: MockCommandRunner) -> SystemIntegrityModule {
    SystemIntegrityModule::with_runner_and_cbs_log(
        Arc::new(mock),
        no_such("winmedic-test-no-such-cbs.log"),
    )
    .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
    .with_downloads(None)
}

fn healthy_vss(mock: &MockCommandRunner) {
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 3)));
}

fn healthy_dism_and_vss() -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&mock);
    mock
}

fn ran_cmd(cmds: &[String], needle: &str) -> bool {
    cmds.iter().any(|cmd| cmd.contains(needle))
}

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

fn with_real_damage(report: &[u8]) -> String {
    text(report).replacen(
        r"3d9125d57cc0da9e\r\WMIC.exe",
        r"3d9125d57cc0da9e\WMIC.exe",
        1,
    )
}

fn cbs_dir(name: &str, content: &[u8]) -> (TempDir, PathBuf) {
    let dir = TempDir::new(&format!("si_cbs_{name}"));
    let path = dir.write_file("CBS.log", content);
    (dir, path)
}

fn cbs_line(line: &str) -> String {
    format!("2026-09-01 10:00:00, Info                  CBS    {line}\r\n")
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
            .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
            .with_downloads(None)
    }
}

struct Servicing {
    cbs_log: PathBuf,
    dism_runs: std::sync::Mutex<Vec<(Vec<u8>, CmdOutput)>>,
    others: MockCommandRunner,
}

#[async_trait::async_trait]
impl CommandRunner for Servicing {
    async fn run(&self, p: &str, args: &[&str], t: Duration) -> Result<CmdOutput, String> {
        self.others.run(p, args, t).await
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
        .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None)
        .fix("sys_dism_corrupt", None)
        .await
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
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(sfc), path)
        .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
        .with_downloads(None)
        .fix("sys_sfc_corrupt", None)
        .await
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

fn real_packages() -> String {
    decode_output(APPX_PACKAGES_RAW)
}

fn start_menu_damaged() -> String {
    real_packages().replace(
        "Ok|Microsoft.Windows.StartMenuExperienceHost_",
        "Modified|Microsoft.Windows.StartMenuExperienceHost_",
    )
}

fn xbox_app(status: &str) -> String {
    real_packages().replace(
        r"Ok|Microsoft.GamingApp_2608.1001.17.0_x64__8wekyb3d8bbwe|C:\",
        &format!(r"{status}|Microsoft.GamingApp_2608.1001.17.0_x64__8wekyb3d8bbwe|E:\"),
    )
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

#[test]
fn dism_health_verdicts_and_failure_messages_parse_fixtures() {
    let pending = |verdict| CmdOutput::with_output(3010, dism_says(verdict).stdout, "");
    let cases = [
        (
            "captured_scanhealth",
            CmdOutput::ok(decode_output(DISM_SCANHEALTH_PROGRESS)),
            Some(ComponentStoreHealth::Repairable),
        ),
        (
            "captured_checkhealth",
            CmdOutput::ok(decode_output(DISM_CHECKHEALTH_HEALTHY)),
            Some(ComponentStoreHealth::Healthy),
        ),
        (
            "pending_repairable",
            pending(REPAIRABLE),
            Some(ComponentStoreHealth::Repairable),
        ),
        (
            "pending_unrepairable",
            pending(NOT_REPAIRABLE),
            Some(ComponentStoreHealth::NotRepairable),
        ),
        (
            "pending_healthy",
            pending(HEALTHY),
            Some(ComponentStoreHealth::Healthy),
        ),
        (
            "exit_87_unknown",
            CmdOutput::with_output(87, dism_says(REPAIRABLE).stdout, ""),
            None,
        ),
        (
            "elevation_740_de",
            CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), ""),
            None,
        ),
        (
            "de_repairable",
            CmdOutput::ok("Der Komponentenspeicher kann repariert werden."),
            Some(ComponentStoreHealth::Repairable),
        ),
        (
            "de_unrepairable",
            CmdOutput::ok("Der Komponentenspeicher kann nicht repariert werden."),
            Some(ComponentStoreHealth::NotRepairable),
        ),
        (
            "de_healthy",
            CmdOutput::ok("Es wurde keine Komponentenspeicherbeschädigung erkannt."),
            Some(ComponentStoreHealth::Healthy),
        ),
    ];
    for (label, output, expected) in cases {
        let verdict = ComponentStoreHealth::from_dism(&output);
        match expected {
            Some(want) => assert_eq!(verdict, want, "{label}"),
            None => assert!(
                matches!(verdict, ComponentStoreHealth::Unknown(ref r) if !r.is_empty()),
                "{label}: {verdict:?}"
            ),
        }
    }

    assert_eq!(
        dism_failure(&repair_content_missing()),
        "error 0x800F0915: The repair content could not be found anywhere."
    );
    assert_eq!(
        dism_failure(&CmdOutput::with_output(
            11,
            decode_output(DISM_NOT_A_WIM),
            ""
        )),
        "error 11: An attempt was made to load a program with an incorrect format."
    );
}

#[tokio::test]
async fn dism_scan_reports_store_health_flags_and_unchecked_probes() {
    #[derive(Default)]
    struct DismScanExpect {
        id: Option<&'static str>,
        severity: Option<Severity>,
        risk: Option<RiskScore>,
        advice_only: bool,
        benefit: Option<RepairBenefit>,
        pace: Option<RepairPace>,
        store_unchecked: bool,
    }

    let refused = CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), "");
    let cases = [
        ("healthy", dism_says(HEALTHY), DismScanExpect::default()),
        (
            "repairable",
            dism_says(REPAIRABLE),
            DismScanExpect {
                id: Some("sys_dism_corrupt"),
                severity: Some(Severity::Critical),
                risk: Some(RiskScore::Low),
                benefit: Some(RepairBenefit::SystemFiles),
                pace: Some(RepairPace::Long),
                ..Default::default()
            },
        ),
        (
            "unrepairable",
            dism_says(NOT_REPAIRABLE),
            DismScanExpect {
                id: Some("sys_dism_unrepairable"),
                severity: Some(Severity::Critical),
                risk: Some(RiskScore::High),
                advice_only: true,
                ..Default::default()
            },
        ),
        (
            "unelevated_refused",
            refused,
            DismScanExpect {
                store_unchecked: true,
                ..Default::default()
            },
        ),
    ];

    for (label, output, expect) in cases {
        let mock = MockCommandRunner::new();
        mock.add_response("dism.exe", output);
        healthy_vss(&mock);
        let module = module_with(mock.clone());
        let issues = module.scan(None).await.unwrap();

        let executed = mock.executed();
        let dism_cmd = executed.iter().find(|c| c.starts_with("dism.exe")).unwrap();
        assert!(
            dism_cmd.contains("/English") && dism_cmd.contains(" /NoRestart "),
            "{label}: {dism_cmd}"
        );

        match expect.id {
            Some(id) => {
                assert_eq!(issues.len(), 1, "{label}: {issues:?}");
                let i = &issues[0];
                assert_eq!(i.id, id, "{label}");
                assert_eq!(Some(i.severity), expect.severity, "{label}");
                assert_eq!(Some(i.risk_score), expect.risk, "{label}");
                assert_eq!(i.advice_only, expect.advice_only, "{label}");
                assert_eq!(i.benefit, expect.benefit, "{label}");
                assert_eq!(i.pace, expect.pace, "{label}");
            }
            None => assert!(issues.is_empty(), "{label}: {issues:?}"),
        }

        let notes = module.not_checked();
        assert_eq!(
            notes.iter().any(|n| n == STORE_HEALTH_NOT_CHECKED),
            expect.store_unchecked,
            "{label}: {notes:?}"
        );
        if expect.store_unchecked {
            for note in [
                STORE_HEALTH_NOT_CHECKED,
                CBS_LOG_NOT_CHECKED,
                WMI_NOT_CHECKED,
                APP_PACKAGES_NOT_CHECKED,
            ] {
                assert!(notes.iter().any(|n| n == note), "{notes:?}");
            }
            assert!(!notes.iter().any(|n| n == VSS_NOT_CHECKED), "{notes:?}");
        }
    }
}

#[tokio::test]
async fn dism_restore_health_media_and_error_outcomes() {
    struct DismFix {
        label: &'static str,
        mock: MockCommandRunner,
        expect_ok: bool,
        expect_source: Option<&'static str>,
        expect_dismount: bool,
        expect_len: Option<usize>,
    }
    impl DismFix {
        fn direct(label: &'static str, mock: MockCommandRunner, expect_ok: bool) -> Self {
            Self {
                label,
                mock,
                expect_ok,
                expect_source: None,
                expect_dismount: false,
                expect_len: Some(1),
            }
        }
        fn media(
            label: &'static str,
            media: &str,
            from_media: CmdOutput,
            expect_ok: bool,
            expect_source: Option<&'static str>,
            expect_dismount: bool,
        ) -> Self {
            Self {
                label,
                mock: update_cannot_deliver(media, from_media),
                expect_ok,
                expect_source,
                expect_dismount,
                expect_len: None,
            }
        }
    }

    const SRC: &str = r"/RestoreHealth /Source:wim:D:\sources\install.wim:5 /LimitAccess";
    let pending_mock = MockCommandRunner::new();
    pending_mock.add_response(
        "RestoreHealth",
        CmdOutput::with_output(
            3010,
            "The restore operation completed successfully.\r\n",
            "",
        ),
    );
    let elev_mock = MockCommandRunner::new();
    elev_mock.add_response(
        "dism.exe",
        CmdOutput::with_output(740, decode_output(DISM_ELEVATION_EN), ""),
    );
    let mounted_it = decode_output(MEDIA_MOUNTED_IT);
    let mounted_already = decode_output(MEDIA_MOUNTED_ALREADY);
    let this_pc_only = mounted_it.lines().next().unwrap();

    let cases = [
        DismFix::direct("restart_pending_3010", pending_mock, true),
        DismFix::direct("elevation_740_skips_iso", elev_mock, false),
        DismFix::media(
            "repaired_from_iso",
            &mounted_it,
            CmdOutput::ok(""),
            true,
            Some(SRC),
            true,
        ),
        DismFix::media(
            "user_mounted_stays",
            &mounted_already,
            CmdOutput::ok(""),
            true,
            Some(SRC),
            false,
        ),
        DismFix::media(
            "no_iso_available",
            this_pc_only,
            CmdOutput::ok(""),
            false,
            None,
            false,
        ),
        DismFix::media(
            "iso_missing_versions",
            &mounted_it,
            repair_content_missing(),
            false,
            Some(SRC),
            true,
        ),
    ];

    for case in cases {
        let result = module_with(case.mock.clone())
            .fix("sys_dism_corrupt", None)
            .await;
        assert_eq!(result.is_ok(), case.expect_ok, "{}: {result:?}", case.label);
        if case.label == "restart_pending_3010" {
            let note = dism_restart_note(&CmdOutput::with_output(3010, "", ""));
            assert!(!note.is_empty() && result.as_ref().unwrap().ends_with(note));
        }

        let ran = case.mock.executed();
        if let Some(len) = case.expect_len {
            assert_eq!(ran.len(), len, "{}: {ran:?}", case.label);
        }
        match case.expect_source {
            Some(suffix) => assert!(
                ran.iter().any(|c| c.ends_with(suffix)),
                "{}: {ran:?}",
                case.label
            ),
            None => assert!(!ran_cmd(&ran, "/Source:"), "{}: {ran:?}", case.label),
        }
        if case.expect_dismount {
            assert!(
                ran.last()
                    .is_some_and(|c| c.contains("Dismount-DiskImage") && c.contains(ISO)),
                "{}: {ran:?}",
                case.label
            );
        } else {
            assert!(!ran_cmd(&ran, "Dismount"), "{}: {ran:?}", case.label);
        }
    }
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

/// M12 & mount ownership: failed or timed-out ISO scripts dismount only ISOs
/// WinMedic mounted itself, never user-premounted ISOs or unknown state.
#[tokio::test]
async fn iso_script_failures_respect_mount_ownership() {
    struct IsoCase(
        &'static str,
        fn(&str) -> CmdOutput,
        Option<fn(&str) -> CmdOutput>,
        bool,
        Option<&'static str>,
    );

    let cases = [
        IsoCase(
            "find_nonzero_dismounts_partial",
            |_| CmdOutput::ok(""),
            Some(|iso| CmdOutput::with_output(1, format!("MOUNTED\t{iso}\r\n"), "Access denied")),
            true,
            Some("Access denied"),
        ),
        IsoCase(
            "attached_nonzero_keeps_unknown",
            |_| CmdOutput::failed(1, "Storage WMI error"),
            None,
            false,
            None,
        ),
        IsoCase(
            "timeout_dismounts_unattached",
            |_| CmdOutput::ok(""),
            None,
            true,
            None,
        ),
        IsoCase(
            "timeout_keeps_preattached",
            |iso| CmdOutput::ok(format!("ATTACHED\t{iso}\r\n")),
            None,
            false,
            None,
        ),
    ];

    for IsoCase(label, attached, find, expect_dismount, err_detail) in cases {
        let downloads = TempDir::new(label);
        let iso = crate::utils::acl::plain(
            &std::fs::canonicalize(downloads.write_file("Win11.iso", b"")).unwrap(),
        );
        let iso_str = iso.display().to_string();

        let mock = MockCommandRunner::new();
        mock.add_response("Dismount-DiskImage", CmdOutput::ok(""));
        mock.add_response("\"ATTACHED`t", attached(&iso_str));
        if let Some(make_find) = find {
            mock.add_response("Get-WindowsImage", make_find(&iso_str));
        }
        mock.add_response("dism.exe", repair_content_missing());

        let err = module_with(mock.clone())
            .with_downloads(Some(downloads.path().to_path_buf()))
            .fix("sys_dism_corrupt", None)
            .await
            .expect_err(label);
        if let Some(detail) = err_detail {
            assert!(err.contains(detail), "{label}: {err}");
        }

        let ran = mock.executed();
        if expect_dismount {
            assert!(
                ran.last()
                    .is_some_and(|c| c.contains("Dismount-DiskImage") && c.contains(&iso_str)),
                "{label}: {ran:?}"
            );
        } else {
            assert!(!ran_cmd(&ran, "Dismount-DiskImage"), "{label}: {ran:?}");
        }
    }
}

#[test]
fn install_media_attached_parser_reads_attached_lines() {
    assert_eq!(
        install_media::attached("ATTACHED\tC:\\a.iso\r\nnoise\r\n"),
        [r"C:\a.iso"]
    );
}

#[test]
fn store_report_parser_distinguishes_missing_backups_from_damage() {
    for raw in [CBS_SCAN_BACKUPS_MISSING, CBS_REPAIR_BACKUPS_MISSING] {
        let report = last_store_report(&text(raw)).unwrap();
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

    let marked_later = format!(
        "{}2026-09-27 09:12:40, Info                  CBS    {MARKED_CORRUPT} because of package: Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9999.1.3\r\n",
        text(CBS_SCAN_BACKUPS_MISSING)
    );
    let report = last_store_report(&marked_later).unwrap();
    assert!(report.marked_corrupt_since && !report.only_backups_left());

    let newer_clean =
        with_real_damage(CBS_SCAN_BACKUPS_MISSING) + &text(CBS_REPAIR_BACKUPS_MISSING);
    assert!(last_store_report(&newer_clean).unwrap().only_backups_left());
    assert_eq!(last_store_report("no DISM run in here"), None);
}

#[tokio::test]
async fn repairable_store_scan_respects_live_and_archived_cbs_reports() {
    let real_repair = with_real_damage(CBS_REPAIR_BACKUPS_MISSING).into_bytes();
    let real_scan = with_real_damage(CBS_SCAN_BACKUPS_MISSING).into_bytes();
    let marked = cbs_line(&format!(
        "{MARKED_CORRUPT} because of package: Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9999.1.3"
    ))
    .into_bytes();
    const P1: &str = "CbsPersist_20261008190827.log";
    const P2: &str = "CbsPersist_20261008192300.log";

    type LogEntry<'a> = (&'static str, &'a [u8]);
    struct CbsCase<'a>(
        &'static str,
        &'a [LogEntry<'a>],
        &'a [u8],
        &'static [&'static str],
    );
    let cases = [
        CbsCase("live_backups", &[], CBS_REPAIR_BACKUPS_MISSING, &[]),
        CbsCase(
            "live_damage",
            &[],
            &real_repair,
            &["sys_dism_corrupt", "sys_sfc_corrupt"],
        ),
        CbsCase(
            "arch_backups",
            &[(P1, CBS_SCAN_BACKUPS_MISSING)],
            CBS_SFC_CLEAN,
            &[],
        ),
        CbsCase(
            "arch_dmg_then_bak",
            &[(P1, &real_scan), (P2, CBS_REPAIR_BACKUPS_MISSING)],
            CBS_SFC_CLEAN,
            &[],
        ),
        CbsCase(
            "arch_bak_then_dmg",
            &[(P1, CBS_SCAN_BACKUPS_MISSING), (P2, &real_repair)],
            CBS_SFC_CLEAN,
            &["sys_dism_corrupt"],
        ),
        CbsCase(
            "marked_after_arch",
            &[(P1, CBS_SCAN_BACKUPS_MISSING)],
            &marked,
            &["sys_dism_corrupt"],
        ),
    ];

    for CbsCase(label, archives, live, expected_ids) in cases {
        let folder = CbsFolder::new(label, archives);
        folder.dir.write_file("CBS.log", live);
        let mock = MockCommandRunner::new();
        mock.add_response("dism.exe", dism_says(REPAIRABLE));
        healthy_vss(&mock);

        let ids: Vec<String> = folder
            .module(mock)
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|issue| issue.id)
            .collect();
        assert_eq!(ids, expected_ids, "{label}");
    }
}

#[tokio::test]
async fn straddling_dism_report_falls_back_to_full_cbs_log() {
    let split_report = |raw: &str| -> Vec<u8> {
        let summary_at = raw
            .rfind("Total Detected Corruption:")
            .expect("fixture has DISM summary");
        let (head, summary_tail) = raw.split_at(summary_at);
        let filler_line = cbs_line("Exec: verifying component payload");
        let repeats = (STORE_REPORT_TAIL_BYTES as usize / filler_line.len()) + 2;

        let mut log =
            Vec::with_capacity(head.len() + filler_line.len() * repeats + summary_tail.len());
        log.extend_from_slice(head.as_bytes());
        for _ in 0..repeats {
            log.extend_from_slice(filler_line.as_bytes());
        }
        log.extend_from_slice(summary_tail.as_bytes());
        log
    };

    let backups_straddling = split_report(&text(CBS_REPAIR_BACKUPS_MISSING));
    let real_damage_straddling = split_report(&with_real_damage(CBS_REPAIR_BACKUPS_MISSING));

    let cases: [(&str, &[u8], &[&str]); 2] = [
        ("straddling_backups_only", &backups_straddling, &[]),
        (
            "straddling_real_damage",
            &real_damage_straddling,
            &["sys_dism_corrupt", "sys_sfc_corrupt"],
        ),
    ];

    for (label, live, expected_ids) in cases {
        let folder = CbsFolder::new(label, &[]);
        let cbs_path = folder.dir.write_file("CBS.log", live);

        // Prove the report genuinely straddles the 8-MiB tail boundary: the
        // tail holds DISM summary evidence (which would trigger sys_sfc_corrupt
        // if missing_backups were None) but no complete report from REPORT_START.
        let tail = super::sfc::read_tail(&cbs_path, STORE_REPORT_TAIL_BYTES).unwrap();
        assert!(
            super::sfc::dism_summary_evidence(&tail).is_some(),
            "{label}: tail must hold DISM summary end"
        );
        assert_eq!(
            last_store_report(&tail),
            None,
            "{label}: 8-MiB tail alone must not hold complete report"
        );

        let mock = MockCommandRunner::new();
        mock.add_response("dism.exe", dism_says(REPAIRABLE));
        healthy_vss(&mock);

        let ids: Vec<String> = folder
            .module(mock)
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|issue| issue.id)
            .collect();
        assert_eq!(ids, expected_ids, "{label}");
    }
}

#[tokio::test]
async fn dism_repair_leaving_only_missing_backups_succeeds() {
    struct BackupsCase(&'static str, Vec<(Vec<u8>, CmdOutput)>, bool);

    let cases = [
        BackupsCase(
            "direct_only_backups",
            vec![(
                CBS_REPAIR_BACKUPS_MISSING.to_vec(),
                repair_content_missing(),
            )],
            false,
        ),
        BackupsCase(
            "iso_only_backups",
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
            true,
        ),
    ];

    for BackupsCase(label, runs, add_media) in cases {
        let others = MockCommandRunner::with_default_success();
        if add_media {
            others.add_response(
                "Get-WindowsImage",
                CmdOutput::ok(decode_output(MEDIA_MOUNTED_IT)),
            );
        }
        assert!(repair_with(label, runs, others.clone()).await.is_ok());
        let ran = others.executed();
        assert_eq!(ran_cmd(&ran, "Get-WindowsImage"), add_media, "{ran:?}");
        assert_eq!(
            ran.last().is_some_and(|c| c.contains("Dismount-DiskImage")),
            add_media,
            "{ran:?}"
        );
    }
}

#[tokio::test]
async fn winre_xml_parser_scan_and_readback_fix() {
    let disabled_xml =
        REAGENT_ENABLED.replace("<InstallState state=\"1\"/>", "<InstallState state=\"0\"/>");
    for (xml, expected) in [
        (REAGENT_ENABLED, Some(true)),
        (disabled_xml.as_str(), Some(false)),
        ("<WindowsRE/>", None),
    ] {
        assert_eq!(winre_enabled(xml), expected);
    }

    let dir = TempDir::new("reagent_scan_fix");
    let path = dir.write_file("ReAgent.xml", &disabled_xml);
    let issues = module_with(healthy_dism_and_vss())
        .with_reagent_xml(path.clone())
        .scan(None)
        .await
        .unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, "sys_winre_disabled");
    assert_eq!(issues[0].severity, Severity::Warning);
    assert_eq!(issues[0].risk_score, RiskScore::Medium);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::Recovery));

    let mock = MockCommandRunner::new();
    mock.add_response(
        "reagentc.exe",
        CmdOutput::with_output(
            2,
            "REAGENTC.EXE: Das Windows RE-Abbild wurde nicht gefunden.",
            "",
        ),
    );
    assert!(
        module_with(mock.clone())
            .with_reagent_xml(path.clone())
            .fix("sys_winre_disabled", None)
            .await
            .is_err()
    );
    assert!(ran_cmd(&mock.executed(), "reagentc.exe /enable"));

    std::fs::write(&path, REAGENT_ENABLED).unwrap();
    assert!(
        module_with(mock)
            .with_reagent_xml(path)
            .fix("sys_winre_disabled", None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn wmi_probe_parser_and_scan_finding() {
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

    let mock = healthy_dism_and_vss();
    mock.add_response(
        "Get-CimInstance",
        CmdOutput::ok(
            "FAIL Win32_OperatingSystem Invalid class\r\n\
             FAIL Win32_ComputerSystem Invalid class\r\n\
             OK Win32_Volume\r\n",
        ),
    );
    let issues = module_with(mock).scan(None).await.unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, "sys_wmi_broken");
    assert_eq!(issues[0].severity, Severity::Critical);
    assert_eq!(issues[0].risk_score, RiskScore::Medium);
    assert_eq!(issues[0].benefit, Some(RepairBenefit::WindowsParts));
    assert_eq!(
        issues[0].technical_details.lines().collect::<Vec<_>>(),
        [
            "Win32_OperatingSystem Invalid class",
            "Win32_ComputerSystem Invalid class",
        ]
    );
}

#[tokio::test]
async fn vss_scan_and_fix_respect_auto_restart_and_readback() {
    // M15: fix_steps lists net start vss only when auto-restart is enabled.
    for (restart, expected_steps) in [
        (true, &["sc config vss start= demand", "net start vss"][..]),
        (false, &["sc config vss start= demand"][..]),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response("dism.exe", dism_says(HEALTHY));
        mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 4)));
        let issues = module_with(mock)
            .restarting_services(restart)
            .scan(None)
            .await
            .unwrap();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].id, "sys_vss_disabled");
        assert_eq!(issues[0].severity, Severity::Warning);
        assert_eq!(issues[0].benefit, Some(RepairBenefit::Recovery));
        assert_eq!(issues[0].fix_steps, expected_steps);
    }

    for (label, restart, readback_type, query_state, expect_ok, expected_cmds) in [
        (
            "readback_still_disabled_fails_without_starting",
            true,
            4,
            None,
            false,
            &["sc.exe config vss start= demand", "sc.exe qc vss"][..],
        ),
        (
            "auto_restart_off_skips_net_start",
            false,
            3,
            None,
            true,
            &["sc.exe config vss start= demand", "sc.exe qc vss"][..],
        ),
        (
            "auto_restart_on_verifies_start_type_before_starting_and_reads_state",
            true,
            3,
            Some(4),
            true,
            &[
                "sc.exe config vss start= demand",
                "sc.exe qc vss",
                "net.exe start vss",
                "sc.exe query vss",
            ][..],
        ),
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "config vss",
            CmdOutput::ok("[SC] ChangeServiceConfig ERFOLG"),
        );
        mock.add_response("net.exe", CmdOutput::ok(""));
        mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", readback_type)));
        if let Some(st) = query_state {
            mock.add_response("query vss", CmdOutput::ok(sc_query_output("vss", st)));
        }
        let result = module_with(mock.clone())
            .restarting_services(restart)
            .fix("sys_vss_disabled", None)
            .await;
        assert_eq!(result.is_ok(), expect_ok, "{label}: {result:?}");
        assert_eq!(mock.executed(), expected_cmds, "{label}");
    }
}

#[test]
fn cbs_unrepaired_corruption_and_sfc_parsers() {
    for (label, log) in [
        ("zero_detected", dism_summary(0, 0)),
        ("all_repaired", dism_summary(3, 3)),
        (
            "latest_summary_clean",
            format!("{}{}", dism_summary(2, 0), dism_summary(2, 2)),
        ),
        (
            "damaged_then_repaired",
            text(CBS_SFC_FOUND_DAMAGE) + &text(CBS_SFC_REPAIRED),
        ),
    ] {
        assert_eq!(cbs_unrepaired_corruption(&log), None, "{label}");
    }

    assert_eq!(
        cbs_unrepaired_corruption(&dism_summary(2, 1)).as_deref(),
        Some("DISM summary: 2 corruption(s) detected, 1 repaired")
    );
    let sfc_gave_up = cbs_line(
        "[SR] Cannot repair member file [l:10]\"winload.efi\" of Microsoft-Windows-BootEnvironment-OSLoader",
    );
    assert_eq!(
        cbs_unrepaired_corruption(&sfc_gave_up).as_deref(),
        Some(sfc_gave_up.trim())
    );
    assert!(
        cbs_unrepaired_corruption(&(text(CBS_SFC_REPAIRED) + &text(CBS_SFC_FOUND_DAMAGE)))
            .is_some()
    );

    assert_eq!(
        sfc_outcome(&text(CBS_SFC_REPAIRED)),
        SfcOutcome::Intact {
            repaired: BLUETOOTH.map(str::to_string).to_vec(),
        }
    );
    assert_eq!(
        sfc_outcome(&text(CBS_SFC_CLEAN)),
        SfcOutcome::Intact { repaired: vec![] }
    );
    let SfcOutcome::Unrepaired(evidence) = sfc_outcome(&text(CBS_SFC_FOUND_DAMAGE)) else {
        panic!("expected Unrepaired outcome");
    };
    let expected_lines: Vec<String> = BLUETOOTH
        .iter()
        .map(|f| format!("Damaged and not repaired: {f}"))
        .collect();
    assert_eq!(evidence, expected_lines.join("\n"));
    assert_eq!(sfc_outcome(""), SfcOutcome::NotRun);
    assert!(scannow_finished(&text(CBS_SFC_REPAIRED)));
    assert!(!scannow_finished(&text(CBS_SFC_CLEAN)));

    assert!(sfc_message(&decode_output(SFC_REPAIRED)).starts_with(
        "Der Windows-Ressourcenschutz hat beschädigte Dateien gefunden und erfolgreich repariert. "
    ));
    assert_eq!(
        sfc_message(&decode_output(SFC_NOT_ELEVATED)),
        "Sie müssen als Administrator angemeldet sein und eine Konsolensitzung ausführen, um das SFC-Hilfsprogramm verwenden zu können."
    );

    let (_dir, path) = cbs_dir("since", b"new log\n");
    assert_eq!(read_since(&path, 4).unwrap(), "log\n");
    assert_eq!(read_since(&path, 1_000_000).unwrap(), "new log\n");
}

#[tokio::test]
async fn sfc_scan_handles_tail_cutoff_and_run_ordering() {
    assert!(CBS_REPAIR_BACKUPS_MISSING.len() as u64 > CBS_TAIL_BYTES);

    let mut past_tail = cbs_line("[SR] Cannot repair member file [l:4]\"old.dll\"");
    past_tail.push_str(&"x".repeat(CBS_TAIL_BYTES as usize * 2));
    past_tail.push('\n');
    past_tail.push_str(&dism_summary(0, 0));

    let cases = [
        ("past_tail_ignored", past_tail.into_bytes(), false),
        ("verifyonly_damage", CBS_SFC_FOUND_DAMAGE.to_vec(), true),
        (
            "damage_outlasts_servicing",
            [CBS_SFC_FOUND_DAMAGE, CBS_REPAIR_BACKUPS_MISSING].concat(),
            true,
        ),
        (
            "replaced_clean",
            [CBS_SFC_FOUND_DAMAGE, CBS_SFC_CLEAN].concat(),
            false,
        ),
        (
            "replaced_clean_servicing",
            [
                CBS_SFC_FOUND_DAMAGE,
                CBS_SFC_CLEAN,
                CBS_REPAIR_BACKUPS_MISSING,
            ]
            .concat(),
            false,
        ),
        (
            "replaced_repaired",
            [CBS_SFC_FOUND_DAMAGE, CBS_SFC_REPAIRED].concat(),
            false,
        ),
        (
            "replaced_repaired_servicing",
            [
                CBS_SFC_FOUND_DAMAGE,
                CBS_SFC_REPAIRED,
                CBS_REPAIR_BACKUPS_MISSING,
            ]
            .concat(),
            false,
        ),
    ];

    for (label, cbs, expect_finding) in cases {
        let (_dir, path) = cbs_dir(label, &cbs);
        let issues =
            SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(healthy_dism_and_vss()), path)
                .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
                .with_downloads(None)
                .scan(None)
                .await
                .unwrap();

        let found = issues.into_iter().find(|i| i.id == "sys_sfc_corrupt");
        if expect_finding {
            let issue = found.unwrap_or_else(|| panic!("{label}: expected sys_sfc_corrupt"));
            assert_eq!(issue.benefit, Some(RepairBenefit::SystemFiles), "{label}");
            assert_eq!(issue.pace, Some(RepairPace::Long), "{label}");
            for file in BLUETOOTH {
                let want = format!("Damaged and not repaired: {file}");
                assert!(
                    issue.technical_details.lines().any(|l| l == want),
                    "{label}: {}",
                    issue.technical_details
                );
            }
        } else {
            assert!(found.is_none(), "{label}: {found:?}");
        }
    }
}

#[tokio::test]
async fn sfc_fix_outcomes_follow_cbs_run_log() {
    struct SfcFix<'a>(
        &'static str,
        &'static [u8],
        &'a [u8],
        &'static [u8],
        bool,
        &'a [&'a str],
    );

    let whole = text(CBS_SFC_REPAIRED);
    let partial = &whole[..whole.rfind("[SR] Repairing 0 components").unwrap()];
    assert!(partial.contains("[SR] Verifying"));
    let clean_finished = [CBS_SFC_CLEAN, &scannow_end()].concat();
    let not_elevated = sfc_message(&decode_output(SFC_NOT_ELEVATED));
    let not_elev_slice = [not_elevated.as_str()];
    let drivers = ["BthA2dp.sys", "BthHfEnum.sys", "bthmodem.sys"];
    let first_bt = [BLUETOOTH[0]];

    let cases = [
        SfcFix(
            "repaired_drivers",
            CBS_SFC_FOUND_DAMAGE,
            CBS_SFC_REPAIRED,
            SFC_REPAIRED,
            true,
            &drivers,
        ),
        SfcFix("clean_finished", b"", &clean_finished, b"", true, &[]),
        SfcFix(
            "stopped_partway",
            b"",
            partial.as_bytes(),
            SFC_NOT_ELEVATED,
            false,
            &not_elev_slice,
        ),
        SfcFix(
            "unrepaired_dmg",
            b"",
            CBS_SFC_FOUND_DAMAGE,
            SFC_FOUND_DAMAGE,
            false,
            &first_bt,
        ),
        SfcFix(
            "checked_nothing",
            CBS_SFC_CLEAN,
            b"",
            SFC_NOT_ELEVATED,
            false,
            &not_elev_slice,
        ),
    ];

    for SfcFix(label, earlier, run_log, stdout, expect_ok, tokens) in cases {
        let result = repair_with_sfc(label, earlier, run_log, stdout).await;
        assert_eq!(result.is_ok(), expect_ok, "{label}: {result:?}");
        let body = match result {
            Ok(msg) | Err(msg) => msg,
        };
        for token in tokens {
            assert!(body.contains(token), "{label}: missing {token:?} in {body}");
        }
    }
}

#[test]
fn appx_package_fixture_and_status_classification() {
    let captured = parse_appx_packages(&real_packages());
    assert_eq!(captured.len(), 163);
    assert!(captured.iter().all(|p| p.status == "Ok"));
    assert!(broken_packages(captured).is_empty());

    let broken = broken_packages(parse_appx_packages(&start_menu_damaged()));
    assert_eq!(broken.len(), 1);
    assert_eq!(
        broken[0].name(),
        "Microsoft.Windows.StartMenuExperienceHost"
    );
    assert_eq!(
        (
            broken[0].status.as_str(),
            broken[0].install_location.as_str()
        ),
        ("Modified", START)
    );

    let data_offline = offline_packages(&parse_appx_packages(&xbox_app("DataOffline")));
    assert_eq!(
        (data_offline.len(), data_offline[0].missing_drive()),
        (1, None)
    );

    for (status, want_broken, want_offline, want_drive) in [
        ("", false, false, None),
        ("  ,  ", false, false, None),
        ("DeploymentInProgress", false, false, None),
        ("Servicing", false, false, None),
        ("DeploymentInProgress, Servicing", false, false, None),
        ("Modified", true, false, None),
        ("Tampered", true, false, None),
        ("NeedsRemediation", true, false, None),
        ("DependencyIssue", true, false, None),
        ("LicenseIssue", true, false, None),
        ("Servicing, NeedsRemediation", true, false, None),
        ("PackageOffline", false, true, Some("E:")),
        ("Modified, PackageOffline", false, true, Some("E:")),
    ] {
        let pkgs = parse_appx_packages(&xbox_app(status));
        assert_eq!(
            broken_packages(pkgs.clone()).len(),
            usize::from(want_broken),
            "{status}"
        );
        let off = offline_packages(&pkgs);
        assert_eq!(off.len(), usize::from(want_offline), "{status}");
        if let Some(drive) = want_drive {
            assert_eq!(off[0].missing_drive(), Some(drive), "{status}");
        }
    }
}

#[tokio::test]
async fn appx_scan_and_fix_treat_broken_and_offline_packages_as_advice() {
    struct AppxCase(
        &'static str,
        String,
        &'static str,
        &'static str,
        Severity,
        &'static str,
    );

    let remediate = real_packages().replace(
        "Ok|Microsoft.Windows.StartMenuExperienceHost_",
        "Modified, NeedsRemediation|Microsoft.Windows.StartMenuExperienceHost_",
    );
    let cases = [
        AppxCase(
            "modified_start_menu",
            start_menu_damaged(),
            APPX_BROKEN,
            APPX_OFFLINE,
            Severity::Warning,
            "Microsoft.Windows.StartMenuExperienceHost (Modified): C:\\Windows\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy",
        ),
        AppxCase(
            "modified_remediation",
            remediate,
            APPX_BROKEN,
            APPX_OFFLINE,
            Severity::Warning,
            "Microsoft.Windows.StartMenuExperienceHost (Modified, NeedsRemediation): C:\\Windows\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy",
        ),
        AppxCase(
            "offline_drive_e",
            xbox_app("PackageOffline"),
            APPX_OFFLINE,
            APPX_BROKEN,
            Severity::Info,
            r"Microsoft.GamingApp (PackageOffline): E:\Program Files\WindowsApps\Microsoft.GamingApp_2608.1001.17.0_x64__8wekyb3d8bbwe",
        ),
    ];

    for AppxCase(label, output, expected_id, absent_id, severity, detail_line) in cases {
        let mock = MockCommandRunner::with_default_success();
        mock.add_response("Get-AppxPackage", CmdOutput::ok(output));
        let issues = module_with(mock.clone()).scan(None).await.unwrap();
        assert!(
            !issues.iter().any(|i| i.id == absent_id),
            "{label}: {issues:?}"
        );
        let issue = issues.iter().find(|i| i.id == expected_id).unwrap();
        assert_eq!(issue.severity, severity, "{label}");
        assert!(issue.advice_only && !issue.is_selected && !issue.will_repair());
        assert!(
            issue
                .fix_steps
                .iter()
                .all(|s| !s.contains("Add-AppxPackage"))
        );
        assert!(
            issue.technical_details.lines().any(|l| l == detail_line),
            "{label}: {}",
            issue.technical_details
        );
        assert!(
            module_with(mock.clone())
                .fix(expected_id, None)
                .await
                .is_err()
        );
        assert!(!ran_cmd(&mock.executed(), "Add-AppxPackage"));
    }
}

#[tokio::test]
async fn powershell_scripts_parse_cleanly() {
    let attached = install_media::attached_script(&[PathBuf::from(r"C:\a b.iso")]);
    for script in [attached.as_str(), APPX_PACKAGES_SCRIPT] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(script).await, 0);
    }
}

#[tokio::test]
async fn feature_rollbacks_report_cause_recovery_and_unknown_installers() {
    // 1. Rolled back with broken dependent service chain.
    let folder = dev_pc_cbs("rolled_back", false);
    let mock = crate::modules::service_chain::test_support::dev_pc_services(31);
    mock.set_devices(vec![hypervisor_service(22)]);
    let found = rollback_findings(&folder, mock).await;
    assert_eq!(found.len(), 1, "{found:?}");
    let issue = &found[0];
    assert_eq!(issue.id, ROLLED_BACK_ID);
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.fix_steps.len(), 2);
    for expected in [
        "Components: Microsoft-Windows-Containers-DisposableClientVM 10.0.26100.9549, Microsoft-Windows-Professional-Config 10.0.26100.9550",
        "Waits for: CmService",
        r"Service chain: CmService (exit code 1068) -> HvHost (exit code 31) -> driver hvservice -> device ROOT\HVSERVICE\0000 (problem code 22)",
    ] {
        assert!(
            issue.technical_details.lines().any(|l| l == expected),
            "{}",
            issue.technical_details
        );
    }

    // 2. Later successful installation clears the finding.
    let installed =
        rollback_findings(&dev_pc_cbs("installed", true), MockCommandRunner::new()).await;
    assert!(installed.is_empty(), "{installed:?}");

    // 3. Dependent service now running -> no device repair step, only reinstall step.
    let running_mock = crate::modules::service_chain::test_support::listing(&[(
        "CmService",
        "Container-Manager-Dienst",
        4,
        0,
    )]);
    running_mock.add_response(
        "query CmService",
        CmdOutput::ok(sc_query_output("CmService", 4)),
    );
    running_mock.set_devices(vec![hypervisor_service(0)]);
    let running = rollback_findings(&dev_pc_cbs("runs_now", false), running_mock).await;
    assert_eq!(running.len(), 1, "{running:?}");
    assert_eq!(running[0].id, ROLLED_BACK_ID);
    assert!(running[0].advice_only && !running[0].is_selected);
    assert_eq!(running[0].fix_steps.len(), 1);
    assert!(
        running[0]
            .technical_details
            .lines()
            .any(|l| l == "Waits for: CmService")
    );
    assert!(
        !running[0]
            .technical_details
            .lines()
            .any(|l| l.starts_with("Service chain:"))
    );

    // 4. Unknown installer GUID -> reported without mapped service cause.
    let other_log = text(CBS_ROLLED_BACK)
        .replace(
            "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}",
            "{00000000-1111-2222-3333-444444444444}",
        )
        .replace("Container Installer", "Other Installer");
    let other_folder = CbsFolder::new(
        "other",
        &[("CbsPersist_20261008190827.log", other_log.as_bytes())],
    );
    let other = rollback_findings(&other_folder, MockCommandRunner::new()).await;
    assert_eq!(other.len(), 1, "{other:?}");
    assert_eq!(
        other[0].id,
        "sys_feature_rolled_back_00000000_1111_2222_3333_444444444444"
    );
    assert!(other[0].advice_only && !other[0].is_selected);
    assert_eq!(other[0].fix_steps.len(), 1);
    assert!(
        !other[0]
            .technical_details
            .lines()
            .any(|l| l.starts_with("Waits for:"))
    );
}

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
            _: Duration,
        ) -> Result<CmdOutput, String> {
            assert_eq!(program, "powershell");
            self.scripts.lock().unwrap().push(args.join(" "));
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.first_started.notify_one();
                std::future::pending::<()>().await;
                unreachable!();
            } else {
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
            _: Option<Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout).await
        }
    }

    let _guard = DISMOUNT_TEST_LOCK.lock().await;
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
    let task = tokio::spawn(async move { dismount.now().await });

    runner.first_started.notified().await;
    task.abort();
    let _ = task.await;

    runner.second_started.notified().await;
    assert!(!runner.second_finished.load(Ordering::SeqCst));

    let pending_done = Arc::new(AtomicBool::new(false));
    let pending_done_check = pending_done.clone();
    let releaser = {
        let runner = runner.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!pending_done_check.load(Ordering::SeqCst));
            runner.allow_second_finish.notify_one();
        })
    };

    pending_dismounts(Duration::from_secs(5)).await;
    pending_done.store(true, Ordering::SeqCst);
    releaser.await.unwrap();

    assert!(runner.second_finished.load(Ordering::SeqCst));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
    let scripts = runner.scripts.lock().unwrap();
    assert!(scripts[1].contains("Dismount-DiskImage") && scripts[1].contains(ISO));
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
    assert_eq!(mock.executed().len(), 1, "{:?}", mock.executed());
}

#[tokio::test]
async fn unc_redirected_downloads_folder_never_mounts_or_leaks_remote_iso() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "/RestoreHealth",
        CmdOutput::with_output(0x800F_0915u32 as i32, "", "Error: 0x800f0915"),
    );
    mock.add_response(
        "Get-WindowsImage",
        CmdOutput::ok("WINDOWS\tProfessional\t26200\t25H2\r\n"),
    );

    let module = module_with(mock.clone())
        .with_downloads(Some(PathBuf::from(r"\\fileserver\users\alice\Downloads")));
    let err = module.fix("sys_dism_corrupt", None).await.unwrap_err();
    assert!(err.contains("0x800F0915"), "{err}");

    let ran = mock.executed();
    assert!(!ran_cmd(&ran, "fileserver"), "{ran:?}");
    assert!(!ran_cmd(&ran, "ATTACHED"), "{ran:?}");
    assert!(ran_cmd(&ran, "foreach ($iso in @())"), "{ran:?}");
    assert!(!ran_cmd(&ran, "Dismount-DiskImage"), "{ran:?}");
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
            _: Duration,
        ) -> Result<CmdOutput, String> {
            let joined = args.join(" ");
            if program == "powershell" && joined.contains("Get-DiskImage") {
                self.disk_image_checks.fetch_add(1, Ordering::SeqCst);
                let blocked = std::fs::rename(&self.downloads_dir, &self.swap_dir_target).is_err()
                    && std::fs::rename(&self.iso_path, &self.swap_iso_target).is_err()
                    && std::fs::remove_file(&self.iso_path).is_err();
                if !blocked {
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
                let blocked = std::fs::rename(&self.downloads_dir, &self.swap_dir_target).is_err()
                    && std::fs::remove_file(&self.iso_path).is_err();
                if !blocked {
                    self.all_swaps_blocked.store(false, Ordering::SeqCst);
                }
                return Ok(CmdOutput::ok(""));
            }
            Ok(CmdOutput::ok(""))
        }

        async fn run_streaming(
            &self,
            program: &str,
            _: &[&str],
            _: Option<Sender<String>>,
            _: Duration,
        ) -> Result<CmdOutput, String> {
            assert_eq!(program, "dism.exe");
            if self.dism_calls.fetch_add(1, Ordering::SeqCst) == 0 {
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
        no_such("winmedic-test-no-such-cbs.log"),
    )
    .with_reagent_xml(no_such("winmedic-test-no-such-ReAgent.xml"))
    .with_downloads(Some(downloads));

    let msg = module.fix("sys_dism_corrupt", None).await.unwrap();
    assert!(msg.contains("Win11_25H2.iso"), "{msg}");
    assert_eq!(runner.dism_calls.load(Ordering::SeqCst), 2);
    assert!(runner.disk_image_checks.load(Ordering::SeqCst) >= 2);
    assert!(runner.all_swaps_blocked.load(Ordering::SeqCst));
    assert!(runner.iso_remained_readable.load(Ordering::SeqCst));

    // After restore_health_from_media finishes, handles must be released.
    std::fs::remove_file(&iso_final).expect("ISO handle must be released after repair");
}
