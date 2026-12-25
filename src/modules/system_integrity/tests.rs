use super::dism::{MARKED_CORRUPT, dism_failure};
use super::sfc::CBS_TAIL_BYTES;
use super::wmi_appx::APPX_PACKAGES_SCRIPT;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
use crate::utils::test_tmp::TempDir;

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
const ROLLED_BACK_ID: &str = "sys_feature_rolled_back_9edf0f01_ef44_4c87_ac5a_8aad730137ab";
const BLUETOOTH: [&str; 3] = [
    r"C:\WINDOWS\System32\drivers\BthA2dp.sys",
    r"C:\WINDOWS\System32\drivers\BthHfEnum.sys",
    r"C:\WINDOWS\System32\drivers\bthmodem.sys",
];

fn dism_says(verdict: &str) -> CmdOutput {
    CmdOutput::ok(format!(
        "Image Version: 10.0.26100.4652\r\n\r\n{verdict}\r\n"
    ))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn no_such(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

fn module_with(mock: MockCommandRunner) -> SystemIntegrityModule {
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), no_such("wm-no-cbs.log"))
        .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
        .with_downloads(None)
}

fn healthy_vss(mock: &MockCommandRunner) {
    mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 3)));
}

fn healthy_dism_and_vss() -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&m);
    m
}

fn ran(cmds: &[String], needle: &str) -> bool {
    cmds.iter().any(|c| c.contains(needle))
}

fn repair_content_missing() -> CmdOutput {
    CmdOutput::with_output(-2146498283, decode_output(DISM_REPAIR_CONTENT_MISSING), "")
}

fn update_cannot_deliver(media: &str, from_media: CmdOutput) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("Dismount-DiskImage", CmdOutput::ok(""));
    m.add_response("Get-WindowsImage", CmdOutput::ok(media));
    m.add_response_after("Get-WindowsImage", "dism.exe", from_media);
    m.add_response("dism.exe", repair_content_missing());
    m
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

struct CbsFolder(TempDir);

impl CbsFolder {
    fn new(tag: &str, logs: &[(&str, &[u8])]) -> Self {
        let dir = TempDir::new(&format!("cbs_{tag}"));
        for (name, bytes) in logs {
            dir.write_file(name, bytes);
        }
        dir.write_file("CBS.log", b"");
        Self(dir)
    }

    fn module(&self, mock: MockCommandRunner) -> SystemIntegrityModule {
        SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), self.0.join("CBS.log"))
            .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
            .with_downloads(None)
    }
}

struct AppendLogRunner {
    cbs_log: PathBuf,
    program: &'static str,
    runs: std::sync::Mutex<Vec<(Vec<u8>, CmdOutput)>>,
    others: MockCommandRunner,
}

#[async_trait::async_trait]
impl CommandRunner for AppendLogRunner {
    async fn run(&self, p: &str, args: &[&str], t: Duration) -> Result<CmdOutput, String> {
        self.others.run(p, args, t).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, String> {
        use std::io::Write;
        assert_eq!(program, self.program);
        let _ = self.others.run(program, args, t).await;
        let (log, out) = self.runs.lock().unwrap().remove(0);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.cbs_log)
            .and_then(|mut f| f.write_all(&log))
            .unwrap();
        Ok(out)
    }
}

async fn repair_dism(
    name: &str,
    runs: Vec<(Vec<u8>, CmdOutput)>,
    others: MockCommandRunner,
) -> Result<String, String> {
    let (_d, path) = cbs_dir(name, b"");
    let r = AppendLogRunner {
        cbs_log: path.clone(),
        program: "dism.exe",
        runs: std::sync::Mutex::new(runs),
        others,
    };
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(r), path)
        .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
        .with_downloads(None)
        .fix("sys_dism_corrupt", None)
        .await
}

async fn repair_sfc(
    name: &str,
    earlier: &[u8],
    run_log: &[u8],
    stdout: &[u8],
) -> Result<String, String> {
    let (_d, path) = cbs_dir(name, earlier);
    let r = AppendLogRunner {
        cbs_log: path.clone(),
        program: "sfc.exe",
        runs: std::sync::Mutex::new(vec![(
            run_log.to_vec(),
            CmdOutput::ok(decode_output(stdout)),
        )]),
        others: MockCommandRunner::with_default_success(),
    };
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(r), path)
        .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
        .with_downloads(None)
        .fix("sys_sfc_corrupt", None)
        .await
}

fn scannow_end() -> Vec<u8> {
    let rep = text(CBS_SFC_REPAIRED);
    let from = rep.rfind("[SR] Repairing 0 components").unwrap();
    let start = rep[..from].rfind('\n').map_or(0, |i| i + 1);
    let end = rep[rep.rfind("[SR] Repair complete").unwrap()..]
        .find('\n')
        .map_or(rep.len(), |i| {
            rep.rfind("[SR] Repair complete").unwrap() + i + 1
        });
    rep.as_bytes()[start..end].to_vec()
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

fn hv_device(problem: u32) -> crate::utils::pnp::PnpDevice {
    crate::utils::pnp::PnpDevice {
        problem,
        class: "System".into(),
        instance_id: r"ROOT\HVSERVICE\0000".into(),
        name: "Hypervisor".into(),
        service: "hvservice".into(),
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
        .filter(|i| i.id.starts_with("sys_feature_rolled_back_"))
        .collect()
}

#[test]
fn dism_verdicts_and_failure_codes_parse_fixtures() {
    let ok = CmdOutput::ok;
    let p_nr = CmdOutput::with_output(3010, dism_says(NOT_REPAIRABLE).stdout, "");
    for (out, want) in [
        (
            ok(decode_output(DISM_SCANHEALTH_PROGRESS)),
            Some(ComponentStoreHealth::Repairable),
        ),
        (
            ok(decode_output(DISM_CHECKHEALTH_HEALTHY)),
            Some(ComponentStoreHealth::Healthy),
        ),
        (p_nr, Some(ComponentStoreHealth::NotRepairable)),
        (
            CmdOutput::with_output(87, dism_says(REPAIRABLE).stdout, ""),
            None,
        ),
        (
            CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), ""),
            None,
        ),
        (
            CmdOutput::ok("Der Komponentenspeicher kann repariert werden."),
            Some(ComponentStoreHealth::Repairable),
        ),
    ] {
        let got = ComponentStoreHealth::from_dism(&out);
        match want {
            Some(w) => assert_eq!(got, w),
            None => assert!(matches!(got, ComponentStoreHealth::Unknown(ref r) if !r.is_empty())),
        }
    }
    assert!(dism_failure(&repair_content_missing()).contains("0x800F0915"));
    assert!(
        dism_failure(&CmdOutput::with_output(
            11,
            decode_output(DISM_NOT_A_WIM),
            ""
        ))
        .contains("11")
    );
}

#[tokio::test]
async fn dism_scan_and_restore_health_media_ownership() {
    let refused = CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), "");
    for (out, want_id, sev, advice, unchecked) in [
        (dism_says(HEALTHY), None, None, false, false),
        (
            dism_says(REPAIRABLE),
            Some("sys_dism_corrupt"),
            Some(Severity::Critical),
            false,
            false,
        ),
        (
            dism_says(NOT_REPAIRABLE),
            Some("sys_dism_unrepairable"),
            Some(Severity::Critical),
            true,
            false,
        ),
        (refused, None, None, false, true),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("dism.exe", out);
        healthy_vss(&m);
        let module = module_with(m.clone());
        let issues = module.scan(None).await.unwrap();
        let dism_cmd = m
            .executed()
            .into_iter()
            .find(|c| c.starts_with("dism.exe"))
            .unwrap();
        assert!(dism_cmd.contains("/English") && dism_cmd.contains(" /NoRestart "));
        assert_eq!(issues.first().map(|i| i.id.as_str()), want_id);
        if let Some(i) = issues.first() {
            assert_eq!((Some(i.severity), i.advice_only), (sev, advice));
        }
        let notes = module.not_checked();
        assert_eq!(
            notes.iter().any(|n| n == STORE_HEALTH_NOT_CHECKED),
            unchecked
        );
        if unchecked {
            for note in [
                STORE_HEALTH_NOT_CHECKED,
                CBS_LOG_NOT_CHECKED,
                WMI_NOT_CHECKED,
                APP_PACKAGES_NOT_CHECKED,
            ] {
                assert!(notes.iter().any(|n| n == note));
            }
            assert!(!notes.iter().any(|n| n == VSS_NOT_CHECKED));
        }
    }

    // RestoreHealth outcomes: 3010, 740, ISO mount ownership.
    const SRC: &str = r"/RestoreHealth /Source:wim:D:\sources\install.wim:5 /LimitAccess";
    let pending = MockCommandRunner::new();
    pending.add_response("RestoreHealth", CmdOutput::with_output(3010, "ok", ""));
    let elev = MockCommandRunner::new();
    elev.add_response(
        "dism.exe",
        CmdOutput::with_output(740, decode_output(DISM_ELEVATION_EN), ""),
    );
    let mounted_it = decode_output(MEDIA_MOUNTED_IT);
    let mounted_already = decode_output(MEDIA_MOUNTED_ALREADY);
    let this_pc = mounted_it.lines().next().unwrap();

    for (label, mock, ok, src, dismount) in [
        ("3010", pending, true, None, false),
        ("740", elev, false, None, false),
        (
            "iso_ok",
            update_cannot_deliver(&mounted_it, CmdOutput::ok("")),
            true,
            Some(SRC),
            true,
        ),
        (
            "user_iso",
            update_cannot_deliver(&mounted_already, CmdOutput::ok("")),
            true,
            Some(SRC),
            false,
        ),
        (
            "no_iso",
            update_cannot_deliver(this_pc, CmdOutput::ok("")),
            false,
            None,
            false,
        ),
        (
            "iso_missing",
            update_cannot_deliver(&mounted_it, repair_content_missing()),
            false,
            Some(SRC),
            true,
        ),
    ] {
        let res = module_with(mock.clone())
            .fix("sys_dism_corrupt", None)
            .await;
        assert_eq!(res.is_ok(), ok, "{label}: {res:?}");
        let cmds = mock.executed();
        assert_eq!(
            src.is_some_and(|s| cmds.iter().any(|c| c.ends_with(s))),
            src.is_some(),
            "{label}"
        );
        assert_eq!(
            cmds.last()
                .is_some_and(|c| c.contains("Dismount-DiskImage") && c.contains(ISO)),
            dismount,
            "{label}"
        );
        assert!(
            cmds.iter()
                .filter(|c| c.starts_with("dism.exe"))
                .all(|c| c.contains(" /NoRestart "))
        );
    }

    // Failed/timed-out ISO scripts dismount only ISOs WinMedic mounted itself.
    for (label, att, find, dismount) in [
        ("find_err", "", Some((1, "denied")), true),
        ("att_err", "ERR", None, false),
        ("timeout_unatt", "", None, true),
        ("timeout_preatt", "PRE", None, false),
    ] {
        let dl = TempDir::new(label);
        let iso = crate::utils::acl::plain(
            &std::fs::canonicalize(dl.write_file("Win11.iso", b"")).unwrap(),
        );
        let s = iso.display().to_string();
        let m = MockCommandRunner::new();
        m.add_response("Dismount-DiskImage", CmdOutput::ok(""));
        m.add_response(
            "\"ATTACHED`t",
            match att {
                "ERR" => CmdOutput::failed(1, "err"),
                "PRE" => CmdOutput::ok(format!("ATTACHED\t{s}\r\n")),
                _ => CmdOutput::ok(""),
            },
        );
        if let Some((c, err)) = find {
            m.add_response(
                "Get-WindowsImage",
                CmdOutput::with_output(c, format!("MOUNTED\t{s}\r\n"), err),
            );
        }
        m.add_response("dism.exe", repair_content_missing());
        assert!(
            module_with(m.clone())
                .with_downloads(Some(dl.path().to_path_buf()))
                .fix("sys_dism_corrupt", None)
                .await
                .is_err()
        );
        assert_eq!(
            ran(&m.executed(), "Dismount-DiskImage"),
            dismount,
            "{label}"
        );
    }
    assert_eq!(
        install_media::attached("ATTACHED\tC:\\a.iso\r\nnoise\r\n"),
        [r"C:\a.iso"]
    );
}

#[tokio::test]
async fn cbs_store_reports_straddling_tail_and_missing_backups() {
    for raw in [CBS_SCAN_BACKUPS_MISSING, CBS_REPAIR_BACKUPS_MISSING] {
        let r = last_store_report(&text(raw)).unwrap();
        assert_eq!(
            (
                r.detected,
                r.repaired,
                r.missing_backups,
                r.other_unrepaired
            ),
            (328, 0, 328, 0)
        );
        assert!(r.only_backups_left());
    }
    let dmg = last_store_report(&with_real_damage(CBS_SCAN_BACKUPS_MISSING)).unwrap();
    assert!(!dmg.only_backups_left() && dmg.other_unrepaired == 1);
    let marked = format!(
        "{}2026-09-27 09:12:40, Info                  CBS    {MARKED_CORRUPT}\r\n",
        text(CBS_SCAN_BACKUPS_MISSING)
    );
    assert!(last_store_report(&marked).unwrap().marked_corrupt_since);
    assert_eq!(last_store_report("no DISM"), None);

    let rrep = with_real_damage(CBS_REPAIR_BACKUPS_MISSING).into_bytes();
    let rscan = with_real_damage(CBS_SCAN_BACKUPS_MISSING).into_bytes();
    let mline = cbs_line(&format!("{MARKED_CORRUPT} pkg")).into_bytes();
    const P1: &str = "CbsPersist_20261008190827.log";
    const P2: &str = "CbsPersist_20261008192300.log";
    let empty: &[(&str, &[u8])] = &[];
    let a1: &[(&str, &[u8])] = &[(P1, CBS_SCAN_BACKUPS_MISSING)];
    let a2: &[(&str, &[u8])] = &[(P1, &rscan), (P2, CBS_REPAIR_BACKUPS_MISSING)];
    let a3: &[(&str, &[u8])] = &[(P1, CBS_SCAN_BACKUPS_MISSING), (P2, &rrep)];
    for (tag, arch, live, want) in [
        ("live_bak", empty, CBS_REPAIR_BACKUPS_MISSING, &[][..]),
        (
            "live_dmg",
            empty,
            &rrep[..],
            &["sys_dism_corrupt", "sys_sfc_corrupt"][..],
        ),
        ("arch_bak", a1, CBS_SFC_CLEAN, &[][..]),
        ("arch_dmg_bak", a2, CBS_SFC_CLEAN, &[][..]),
        ("arch_bak_dmg", a3, CBS_SFC_CLEAN, &["sys_dism_corrupt"][..]),
        ("marked_after", a1, &mline[..], &["sys_dism_corrupt"][..]),
    ] {
        let f = CbsFolder::new(tag, arch);
        f.0.write_file("CBS.log", live);
        let m = MockCommandRunner::new();
        m.add_response("dism.exe", dism_says(REPAIRABLE));
        healthy_vss(&m);
        let ids: Vec<_> = f
            .module(m)
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, want, "{tag}");
    }

    // Straddling DISM report across 8-MiB tail falls back to full CBS log.
    let split = |raw: &str| -> Vec<u8> {
        let at = raw.rfind("Total Detected Corruption:").unwrap();
        let filler = cbs_line("Exec: verifying component payload");
        let reps = (STORE_REPORT_TAIL_BYTES as usize / filler.len()) + 2;
        [
            raw[..at].as_bytes(),
            filler.repeat(reps).as_bytes(),
            raw[at..].as_bytes(),
        ]
        .concat()
    };
    for (tag, live, want) in [
        (
            "strad_bak",
            split(&text(CBS_REPAIR_BACKUPS_MISSING)),
            &[][..],
        ),
        (
            "strad_dmg",
            split(&with_real_damage(CBS_REPAIR_BACKUPS_MISSING)),
            &["sys_dism_corrupt", "sys_sfc_corrupt"][..],
        ),
    ] {
        let f = CbsFolder::new(tag, &[]);
        let p = f.0.write_file("CBS.log", &live);
        let tail = super::sfc::read_tail(&p, STORE_REPORT_TAIL_BYTES).unwrap();
        assert!(
            super::sfc::dism_summary_evidence(&tail).is_some()
                && last_store_report(&tail).is_none()
        );
        let m = MockCommandRunner::new();
        m.add_response("dism.exe", dism_says(REPAIRABLE));
        healthy_vss(&m);
        let ids: Vec<_> = f
            .module(m)
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, want, "{tag}");
    }

    // Repair leaving only missing backups succeeds directly and from ISO.
    for (tag, runs, add_media) in [
        (
            "dir_bak",
            vec![(
                CBS_REPAIR_BACKUPS_MISSING.to_vec(),
                repair_content_missing(),
            )],
            false,
        ),
        (
            "iso_bak",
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
    ] {
        let o = MockCommandRunner::with_default_success();
        if add_media {
            o.add_response(
                "Get-WindowsImage",
                CmdOutput::ok(decode_output(MEDIA_MOUNTED_IT)),
            );
        }
        assert!(repair_dism(tag, runs, o.clone()).await.is_ok());
        assert_eq!(ran(&o.executed(), "Get-WindowsImage"), add_media);
    }
}

#[tokio::test]
async fn winre_wmi_and_vss_contracts() {
    let dis = REAGENT_ENABLED.replace("state=\"1\"", "state=\"0\"");
    assert_eq!(
        (
            winre_enabled(REAGENT_ENABLED),
            winre_enabled(&dis),
            winre_enabled("<WindowsRE/>")
        ),
        (Some(true), Some(false), None)
    );

    let dir = TempDir::new("reagent");
    let path = dir.write_file("ReAgent.xml", &dis);
    assert_eq!(
        module_with(healthy_dism_and_vss())
            .with_reagent_xml(path.clone())
            .scan(None)
            .await
            .unwrap()[0]
            .id,
        "sys_winre_disabled"
    );
    let rm = MockCommandRunner::new();
    rm.add_response("reagentc.exe", CmdOutput::with_output(2, "missing", ""));
    assert!(
        module_with(rm.clone())
            .with_reagent_xml(path.clone())
            .fix("sys_winre_disabled", None)
            .await
            .is_err()
    );
    std::fs::write(&path, REAGENT_ENABLED).unwrap();
    assert!(
        module_with(rm)
            .with_reagent_xml(path)
            .fix("sys_winre_disabled", None)
            .await
            .is_ok()
    );

    assert_eq!(wmi_failures("OK Win32_OperatingSystem\r\n"), Some(vec![]));
    assert_eq!(wmi_failures("not found"), None);
    let wm = healthy_dism_and_vss();
    wm.add_response(
        "Get-CimInstance",
        CmdOutput::ok("FAIL Win32_OperatingSystem Invalid class\r\nOK Win32_Volume\r\n"),
    );
    assert_eq!(
        module_with(wm).scan(None).await.unwrap()[0].id,
        "sys_wmi_broken"
    );

    // VSS respects restarting_services flag and verifies start type before net start.
    for (restart, want_steps) in [
        (true, &["sc config vss start= demand", "net start vss"][..]),
        (false, &["sc config vss start= demand"][..]),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("dism.exe", dism_says(HEALTHY));
        m.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 4)));
        let i = module_with(m)
            .restarting_services(restart)
            .scan(None)
            .await
            .unwrap();
        assert_eq!(i[0].id, "sys_vss_disabled");
        assert_eq!(i[0].fix_steps, want_steps);
    }
    for (restart, rb_type, state, ok, want_cmds) in [
        (
            true,
            4,
            None,
            false,
            &["sc.exe config vss start= demand", "sc.exe qc vss"][..],
        ),
        (
            false,
            3,
            None,
            true,
            &["sc.exe config vss start= demand", "sc.exe qc vss"][..],
        ),
        (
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
        let m = MockCommandRunner::new();
        m.add_response("config vss", CmdOutput::ok("ERFOLG"));
        m.add_response("net.exe", CmdOutput::ok(""));
        m.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", rb_type)));
        if let Some(st) = state {
            m.add_response("query vss", CmdOutput::ok(sc_query_output("vss", st)));
        }
        assert_eq!(
            module_with(m.clone())
                .restarting_services(restart)
                .fix("sys_vss_disabled", None)
                .await
                .is_ok(),
            ok
        );
        assert_eq!(m.executed(), want_cmds);
    }
}

#[tokio::test]
async fn sfc_scan_ordering_and_fix_outcomes() {
    assert_eq!(
        sfc_outcome(&text(CBS_SFC_REPAIRED)),
        SfcOutcome::Intact {
            repaired: BLUETOOTH.map(str::to_string).to_vec()
        }
    );
    assert!(matches!(
        sfc_outcome(&text(CBS_SFC_FOUND_DAMAGE)),
        SfcOutcome::Unrepaired(_)
    ));
    let mut past = cbs_line("[SR] Cannot repair member file [l:4]\"old.dll\"");
    past.push_str(&"x".repeat(CBS_TAIL_BYTES as usize * 2));
    for (tag, cbs, want) in [
        ("past", past.into_bytes(), false),
        ("dmg", CBS_SFC_FOUND_DAMAGE.to_vec(), true),
        (
            "dmg_s",
            [CBS_SFC_FOUND_DAMAGE, CBS_REPAIR_BACKUPS_MISSING].concat(),
            true,
        ),
        (
            "clean",
            [CBS_SFC_FOUND_DAMAGE, CBS_SFC_CLEAN].concat(),
            false,
        ),
        (
            "rep",
            [CBS_SFC_FOUND_DAMAGE, CBS_SFC_REPAIRED].concat(),
            false,
        ),
    ] {
        let (_d, p) = cbs_dir(tag, &cbs);
        let issues =
            SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(healthy_dism_and_vss()), p)
                .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
                .with_downloads(None)
                .scan(None)
                .await
                .unwrap();
        assert_eq!(
            issues.iter().any(|i| i.id == "sys_sfc_corrupt"),
            want,
            "{tag}"
        );
    }
    let whole = text(CBS_SFC_REPAIRED);
    let part = &whole[..whole.rfind("[SR] Repairing 0 components").unwrap()];
    let cfin = [CBS_SFC_CLEAN, &scannow_end()].concat();
    for (tag, prev, run, out, ok) in [
        (
            "rep",
            CBS_SFC_FOUND_DAMAGE,
            CBS_SFC_REPAIRED,
            SFC_REPAIRED,
            true,
        ),
        (
            "clean",
            b"".as_slice(),
            cfin.as_slice(),
            b"".as_slice(),
            true,
        ),
        ("part", b"", part.as_bytes(), SFC_NOT_ELEVATED, false),
        ("unrep", b"", CBS_SFC_FOUND_DAMAGE, SFC_FOUND_DAMAGE, false),
        ("none", CBS_SFC_CLEAN, b"", SFC_NOT_ELEVATED, false),
    ] {
        assert_eq!(repair_sfc(tag, prev, run, out).await.is_ok(), ok, "{tag}");
    }
}

#[tokio::test]
async fn appx_packages_and_feature_rollbacks() {
    let captured = parse_appx_packages(&real_packages());
    assert_eq!(captured.len(), 163);
    assert!(broken_packages(captured).is_empty());
    for (status, want_b, want_o, want_drv) in [
        ("", false, false, None),
        ("DeploymentInProgress, Servicing", false, false, None),
        ("Modified", true, false, None),
        ("Tampered", true, false, None),
        ("NeedsRemediation", true, false, None),
        ("PackageOffline", false, true, Some("E:")),
        ("Modified, PackageOffline", false, true, Some("E:")),
    ] {
        let pkgs = parse_appx_packages(&xbox_app(status));
        assert_eq!(
            broken_packages(pkgs.clone()).len(),
            usize::from(want_b),
            "{status}"
        );
        let off = offline_packages(&pkgs);
        assert_eq!(off.len(), usize::from(want_o), "{status}");
        if let Some(d) = want_drv {
            assert_eq!(off[0].missing_drive(), Some(d));
        }
    }

    for (out, id, sev) in [
        (start_menu_damaged(), APPX_BROKEN, Severity::Warning),
        (xbox_app("PackageOffline"), APPX_OFFLINE, Severity::Info),
    ] {
        let m = MockCommandRunner::with_default_success();
        m.add_response("Get-AppxPackage", CmdOutput::ok(out));
        let issues = module_with(m.clone()).scan(None).await.unwrap();
        let i = issues.iter().find(|i| i.id == id).unwrap();
        assert!(i.severity == sev && i.advice_only && !i.is_selected && !i.will_repair());
        assert!(module_with(m.clone()).fix(id, None).await.is_err());
        assert!(!ran(&m.executed(), "Add-AppxPackage"));
    }

    let attached = install_media::attached_script(&[PathBuf::from(r"C:\a b.iso")]);
    for s in [attached.as_str(), APPX_PACKAGES_SCRIPT] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(s).await, 0);
    }

    // Rollbacks: broken chain, later install clears, running omits device step, unknown GUID.
    let bm = crate::modules::service_chain::test_support::dev_pc_services(31);
    bm.set_devices(vec![hv_device(22)]);
    let found = rollback_findings(&dev_pc_cbs("rb", false), bm).await;
    assert!(
        found.len() == 1
            && found[0].id == ROLLED_BACK_ID
            && found[0].advice_only
            && found[0].fix_steps.len() == 2
    );
    assert!(
        rollback_findings(&dev_pc_cbs("inst", true), MockCommandRunner::new())
            .await
            .is_empty()
    );

    let rm =
        crate::modules::service_chain::test_support::listing(&[("CmService", "Container", 4, 0)]);
    rm.add_response(
        "query CmService",
        CmdOutput::ok(sc_query_output("CmService", 4)),
    );
    rm.set_devices(vec![hv_device(0)]);
    let r = rollback_findings(&dev_pc_cbs("run", false), rm).await;
    assert_eq!(r[0].fix_steps.len(), 1);

    let other_log = text(CBS_ROLLED_BACK).replace(
        "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}",
        "{00000000-1111-2222-3333-444444444444}",
    );
    let of = CbsFolder::new(
        "other",
        &[("CbsPersist_20261008190827.log", other_log.as_bytes())],
    );
    assert_eq!(
        rollback_findings(&of, MockCommandRunner::new()).await[0].id,
        "sys_feature_rolled_back_00000000_1111_2222_3333_444444444444"
    );
}

static DISMOUNT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn dismount_cancel_completion_unc_and_toctou_pinning() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct BlockingDismount {
        calls: AtomicUsize,
        first_started: Notify,
        second_started: Notify,
        allow_second: Notify,
        second_done: AtomicBool,
        scripts: Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl CommandRunner for BlockingDismount {
        async fn run(&self, p: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
            assert_eq!(p, "powershell");
            self.scripts.lock().unwrap().push(args.join(" "));
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.first_started.notify_one();
                std::future::pending::<()>().await;
                unreachable!();
            }
            self.second_started.notify_one();
            self.allow_second.notified().await;
            self.second_done.store(true, Ordering::SeqCst);
            Ok(CmdOutput::ok(""))
        }
        async fn run_streaming(
            &self,
            p: &str,
            a: &[&str],
            _: Option<Sender<String>>,
            t: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(p, a, t).await
        }
    }

    let _guard = DISMOUNT_TEST_LOCK.lock().await;
    pending_dismounts(Duration::from_secs(5)).await;
    let runner = Arc::new(BlockingDismount {
        calls: AtomicUsize::new(0),
        first_started: Notify::new(),
        second_started: Notify::new(),
        allow_second: Notify::new(),
        second_done: AtomicBool::new(false),
        scripts: Mutex::new(Vec::new()),
    });
    let dismount = Dismount {
        runner: runner.clone(),
        isos: vec![ISO.into()],
    };
    let task = tokio::spawn(async move { dismount.now().await });
    runner.first_started.notified().await;
    task.abort();
    let _ = task.await;
    runner.second_started.notified().await;
    runner.allow_second.notify_one();
    pending_dismounts(Duration::from_secs(5)).await;
    assert!(runner.second_done.load(Ordering::SeqCst) && runner.calls.load(Ordering::SeqCst) == 2);
    assert!(runner.scripts.lock().unwrap()[1].contains(ISO));

    let mock = Arc::new(MockCommandRunner::with_default_success());
    Dismount {
        runner: mock.clone(),
        isos: vec![ISO.into()],
    }
    .now()
    .await;
    pending_dismounts(Duration::from_secs(5)).await;
    assert_eq!(mock.executed().len(), 1);

    // UNC redirected Downloads never mounts or leaks remote ISO path.
    let um = MockCommandRunner::new();
    um.add_response(
        "/RestoreHealth",
        CmdOutput::with_output(0x800F_0915u32 as i32, "", "Error: 0x800f0915"),
    );
    um.add_response(
        "Get-WindowsImage",
        CmdOutput::ok("WINDOWS\tProfessional\t26200\t25H2\r\n"),
    );
    assert!(
        module_with(um.clone())
            .with_downloads(Some(PathBuf::from(r"\\fileserver\users\alice\Downloads")))
            .fix("sys_dism_corrupt", None)
            .await
            .is_err()
    );
    let ucmds = um.executed();
    assert!(
        !ran(&ucmds, "fileserver")
            && !ran(&ucmds, "ATTACHED")
            && ran(&ucmds, "foreach ($iso in @())")
    );

    // Pin Downloads & ISO across DiskImage scripts; release handles after repair.
    #[cfg(windows)]
    {
        struct SwapRunner {
            dl: PathBuf,
            iso: PathBuf,
            swap_dl: PathBuf,
            swap_iso: PathBuf,
            blocked: AtomicBool,
            dism_calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl CommandRunner for SwapRunner {
            async fn run(&self, p: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
                let j = args.join(" ");
                if p == "powershell"
                    && (j.contains("Get-DiskImage") || j.contains("Dismount-DiskImage"))
                {
                    let ok = std::fs::rename(&self.dl, &self.swap_dl).is_err()
                        && std::fs::rename(&self.iso, &self.swap_iso).is_err()
                        && std::fs::remove_file(&self.iso).is_err();
                    if !ok {
                        self.blocked.store(false, Ordering::SeqCst);
                    }
                    if j.contains("Get-WindowsImage") {
                        let s = self.iso.display();
                        return Ok(CmdOutput::ok(format!(
                            "WINDOWS\tProfessional\t26200\t25H2\r\nMOUNTED\t{s}\r\nISO\tE\t{s}\r\nIMAGE\t5\tProfessional\t10.0.26200.8037\ten-US\tE:\\sources\\install.wim\r\n"
                        )));
                    }
                }
                Ok(CmdOutput::ok(""))
            }
            async fn run_streaming(
                &self,
                p: &str,
                _: &[&str],
                _: Option<Sender<String>>,
                _: Duration,
            ) -> Result<CmdOutput, String> {
                assert_eq!(p, "dism.exe");
                if self.dism_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(repair_content_missing())
                } else {
                    Ok(CmdOutput::ok("ok"))
                }
            }
        }
        let root = TempDir::new("iso_pin");
        let dl = root.create_dir("Downloads");
        let iso_raw = dl.join("Win11_25H2.iso");
        std::fs::write(&iso_raw, b"iso").unwrap();
        let iso_final = crate::utils::acl::plain(&std::fs::canonicalize(&iso_raw).unwrap());
        let sr = Arc::new(SwapRunner {
            dl: dl.clone(),
            iso: iso_final.clone(),
            swap_dl: root.join("dl_swapped"),
            swap_iso: dl.join("iso_swapped"),
            blocked: AtomicBool::new(true),
            dism_calls: AtomicUsize::new(0),
        });
        let m =
            SystemIntegrityModule::with_runner_and_cbs_log(sr.clone(), no_such("wm-no-cbs.log"))
                .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
                .with_downloads(Some(dl));
        assert!(m.fix("sys_dism_corrupt", None).await.is_ok());
        assert!(sr.blocked.load(Ordering::SeqCst) && sr.dism_calls.load(Ordering::SeqCst) == 2);
        std::fs::remove_file(&iso_final).expect("ISO handle must be released");
    }
}
