use super::dism::{MARKED_CORRUPT, dism_failure};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::sc_qc_output;
use crate::utils::test_tmp::TempDir;

const HEALTHY: &str = "No component store corruption detected.";
const REPAIRABLE: &str = "The component store is repairable.";
const NOT_REPAIRABLE: &str = "The component store cannot be repaired.";
macro_rules! fx_bin {
    ($p:literal) => {
        include_bytes!(concat!("../../../tests/fixtures/", $p))
    };
}
const DISM_REPAIR_CONTENT_MISSING: &[u8] =
    fx_bin!("console/dism_restorehealth_repair_content_missing.bin");
const DISM_ELEVATION_DE: &[u8] = fx_bin!("console/dism_elevation_required_de.bin");
const DISM_SCANHEALTH_PROGRESS: &[u8] = fx_bin!("console/dism_scanhealth_progress.bin");
const DISM_CHECKHEALTH_HEALTHY: &[u8] = fx_bin!("console/dism_checkhealth_healthy.bin");
const MEDIA_MOUNTED_IT: &[u8] = fx_bin!("console/powershell_install_media_mount.bin");
const MEDIA_MOUNTED_ALREADY: &[u8] = fx_bin!("console/powershell_install_media_mounted.bin");
const CBS_SCAN_BACKUPS_MISSING: &[u8] = fx_bin!("files/cbs_scanhealth_backups_missing.bin");
const CBS_REPAIR_BACKUPS_MISSING: &[u8] = fx_bin!("files/cbs_restorehealth_backups_missing.bin");
const REAGENT_ENABLED: &str = include_str!("../../../tests/fixtures/files/reagent_enabled.xml");
const CBS_SFC_FOUND_DAMAGE: &[u8] = fx_bin!("files/cbs_sfc_verifyonly_found_damage.bin");
const CBS_SFC_REPAIRED: &[u8] = fx_bin!("files/cbs_sfc_scannow_repaired.bin");
const CBS_SFC_CLEAN: &[u8] = fx_bin!("files/cbs_sfc_verifyonly_clean.bin");
const SFC_REPAIRED: &[u8] = fx_bin!("console/sfc_scannow_repaired_de.bin");
const SFC_FOUND_DAMAGE: &[u8] = fx_bin!("console/sfc_verifyonly_progress_de.bin");
const APPX_PACKAGES_RAW: &[u8] = fx_bin!("console/powershell_appx_packages.bin");
const CBS_ROLLED_BACK: &[u8] = fx_bin!("files/cbs_container_installer_rolled_back.bin");
const CBS_INSTALLED: &[u8] = fx_bin!("files/cbs_container_installer_installed.bin");
const ISO: &str = r"C:\Users\user\Downloads\Win11_25H2_German_x64_v2.iso";

fn dism_says(v: &str) -> CmdOutput {
    CmdOutput::ok(format!("Image Version: 10.0.26100.4652\r\n\r\n{v}\r\n"))
}
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
fn no_such(n: &str) -> PathBuf {
    std::env::temp_dir().join(n)
}
fn module_with(mock: MockCommandRunner) -> SystemIntegrityModule {
    SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(mock), no_such("wm-no-cbs.log"))
        .with_reagent_xml(no_such("wm-no-ReAgent.xml"))
        .with_downloads(None)
}
fn healthy_vss(m: &MockCommandRunner) {
    m.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 3)));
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
fn cbs_line(line: &str) -> String {
    format!("2026-09-01 10:00:00, Info                  CBS    {line}\r\n")
}
struct AppendLogRunner {
    cbs_log: PathBuf,
    runs: std::sync::Mutex<Vec<(Vec<u8>, CmdOutput)>>,
    others: MockCommandRunner,
}
#[async_trait::async_trait]
impl CommandRunner for AppendLogRunner {
    async fn run(
        &self,
        p: &str,
        a: &[&str],
        t: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        self.others.run(p, a, t).await
    }
    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        _: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        use std::io::Write;
        let _ = self.others.run(p, a, t).await;
        let (log, out) = self.runs.lock().unwrap().remove(0);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.cbs_log)
            .and_then(|mut f| f.write_all(&log))
            .unwrap();
        Ok(out)
    }
}

#[test]
fn dism_verdicts_and_cbs_store_reports() {
    let sc = CmdOutput::ok(decode_output(DISM_SCANHEALTH_PROGRESS));
    assert_eq!(
        ComponentStoreHealth::from_dism(&sc),
        ComponentStoreHealth::Repairable
    );
    let ch = CmdOutput::ok(decode_output(DISM_CHECKHEALTH_HEALTHY));
    assert_eq!(
        ComponentStoreHealth::from_dism(&ch),
        ComponentStoreHealth::Healthy
    );
    let el = CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), "");
    assert!(matches!(
        ComponentStoreHealth::from_dism(&el),
        ComponentStoreHealth::Unknown(_)
    ));
    assert!(dism_failure(&repair_content_missing()).contains("0x800F0915"));
    assert!(
        last_store_report(&text(CBS_SCAN_BACKUPS_MISSING))
            .unwrap()
            .only_backups_left()
    );
    let dmg = last_store_report(&with_real_damage(CBS_SCAN_BACKUPS_MISSING)).unwrap();
    assert!(!dmg.only_backups_left() && dmg.other_unrepaired == 1);
    let mk = format!(
        "{}\r\n{}",
        text(CBS_SCAN_BACKUPS_MISSING),
        cbs_line(MARKED_CORRUPT)
    );
    assert!(last_store_report(&mk).unwrap().marked_corrupt_since);
}

#[tokio::test]
async fn dism_scan_and_restore_health_media_ownership() {
    let refused = CmdOutput::with_output(740, decode_output(DISM_ELEVATION_DE), "");
    for (out, want_id, unchecked) in [
        (dism_says(HEALTHY), None, false),
        (dism_says(REPAIRABLE), Some("sys_dism_corrupt"), false),
        (
            dism_says(NOT_REPAIRABLE),
            Some("sys_dism_unrepairable"),
            false,
        ),
        (refused, None, true),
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
        assert_eq!(
            module
                .not_checked()
                .iter()
                .any(|n| n == STORE_HEALTH_NOT_CHECKED),
            unchecked
        );
    }

    let (mounted_it, mounted_already) = (
        decode_output(MEDIA_MOUNTED_IT),
        decode_output(MEDIA_MOUNTED_ALREADY),
    );
    for (mock, ok, dm) in [
        (
            update_cannot_deliver(&mounted_it, CmdOutput::ok("")),
            true,
            true,
        ),
        (
            update_cannot_deliver(&mounted_already, CmdOutput::ok("")),
            true,
            false,
        ),
    ] {
        assert_eq!(
            module_with(mock.clone())
                .fix("sys_dism_corrupt", None)
                .await
                .is_ok(),
            ok
        );
        assert_eq!(
            mock.executed()
                .last()
                .is_some_and(|c| c.contains("Dismount-DiskImage") && c.contains(ISO)),
            dm
        );
    }
    let um = MockCommandRunner::new();
    um.add_response("/RestoreHealth", repair_content_missing());
    um.add_response(
        "Get-WindowsImage",
        CmdOutput::ok("WINDOWS\tProfessional\t26200\t25H2\r\n"),
    );
    assert!(
        module_with(um.clone())
            .with_downloads(Some(PathBuf::from(r"\\fileserver\u\Downloads")))
            .fix("sys_dism_corrupt", None)
            .await
            .is_err()
    );
    assert!(!um.executed().iter().any(|c| c.contains("fileserver")));
}

#[tokio::test]
async fn cbs_straddling_tail_winre_wmi_vss_and_sfc() {
    let raw = text(CBS_REPAIR_BACKUPS_MISSING);
    let at = raw.rfind("Total Detected Corruption:").unwrap();
    let filler = cbs_line("Exec: verifying component payload");
    let reps = (STORE_REPORT_TAIL_BYTES as usize / filler.len()) + 2;
    let strad = [
        &raw.as_bytes()[..at],
        filler.repeat(reps).as_bytes(),
        &raw.as_bytes()[at..],
    ]
    .concat();
    let dir = TempDir::new("si_strad");
    let m = MockCommandRunner::new();
    m.add_response("dism.exe", dism_says(REPAIRABLE));
    healthy_vss(&m);
    assert!(
        SystemIntegrityModule::with_runner_and_cbs_log(
            Arc::new(m),
            dir.write_file("CBS.log", &strad)
        )
        .with_reagent_xml(no_such("no"))
        .with_downloads(None)
        .scan(None)
        .await
        .unwrap()
        .is_empty()
    );

    for (vss_out, want_disabled, want_not_checked) in [
        (CmdOutput::ok(sc_qc_output("vss", 4)), true, false),
        (CmdOutput::ok(sc_qc_output("vss", 3)), false, false),
        (
            CmdOutput::failed(
                crate::utils::service::ERROR_SERVICE_DOES_NOT_EXIST,
                "not found",
            ),
            false,
            true,
        ),
        (CmdOutput::failed(5, "denied"), false, true),
    ] {
        let vm = MockCommandRunner::new();
        vm.add_response("dism.exe", dism_says(HEALTHY));
        vm.add_response("qc vss", vss_out);
        let vmod = module_with(vm);
        let viss = vmod.scan(None).await.unwrap();
        assert_eq!(
            viss.iter().any(|i| i.id == "sys_vss_disabled"),
            want_disabled
        );
        assert_eq!(
            vmod.not_checked().iter().any(|n| n == VSS_NOT_CHECKED),
            want_not_checked
        );
    }

    let rpath = dir.write_file(
        "ReAgent.xml",
        REAGENT_ENABLED.replace("state=\"1\"", "state=\"0\""),
    );
    let wm = MockCommandRunner::new();
    wm.add_response("dism.exe", dism_says(HEALTHY));
    healthy_vss(&wm);
    assert_eq!(
        module_with(wm)
            .with_reagent_xml(rpath.clone())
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
            .with_reagent_xml(rpath.clone())
            .fix("sys_winre_disabled", None)
            .await
            .is_err()
    );
    std::fs::write(&rpath, REAGENT_ENABLED).unwrap();
    assert!(
        module_with(rm)
            .with_reagent_xml(rpath)
            .fix("sys_winre_disabled", None)
            .await
            .is_ok()
    );
    assert!(matches!(
        sfc_outcome(&text(CBS_SFC_REPAIRED)),
        SfcOutcome::Intact { .. }
    ));
    for (prev, run, out, ok) in [
        (CBS_SFC_FOUND_DAMAGE, CBS_SFC_REPAIRED, SFC_REPAIRED, true),
        (CBS_SFC_CLEAN, CBS_SFC_FOUND_DAMAGE, SFC_FOUND_DAMAGE, false),
    ] {
        let log = dir.write_file("sfc.log", prev);
        let r = AppendLogRunner {
            cbs_log: log.clone(),
            runs: std::sync::Mutex::new(vec![(run.to_vec(), CmdOutput::ok(decode_output(out)))]),
            others: MockCommandRunner::with_default_success(),
        };
        assert_eq!(
            SystemIntegrityModule::with_runner_and_cbs_log(Arc::new(r), log)
                .with_reagent_xml(no_such("no"))
                .with_downloads(None)
                .fix("sys_sfc_corrupt", None)
                .await
                .is_ok(),
            ok
        );
    }
}

#[tokio::test]
async fn appx_rollbacks_and_iso_pinning() {
    let real = decode_output(APPX_PACKAGES_RAW);
    let captured = parse_appx_packages(&real);
    assert_eq!(captured.len(), 163);
    assert!(broken_packages(captured).is_empty());
    let dmg = real.replace(
        "Ok|Microsoft.Windows.StartMenuExperienceHost_",
        "Modified|Microsoft.Windows.StartMenuExperienceHost_",
    );
    let m = MockCommandRunner::with_default_success();
    m.add_response("Get-AppxPackage", CmdOutput::ok(dmg));
    let i = module_with(m.clone())
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.id == APPX_BROKEN)
        .unwrap();
    assert!(
        i.advice_only && !i.is_selected && module_with(m).fix(APPX_BROKEN, None).await.is_err()
    );

    for (inst, want) in [(false, 1), (true, 0)] {
        let d = TempDir::new("si_rb");
        d.write_file("CbsPersist_1.log", CBS_ROLLED_BACK);
        if inst {
            d.write_file("CbsPersist_2.log", CBS_INSTALLED);
        }
        let mr = MockCommandRunner::new();
        mr.add_response("dism.exe", dism_says(HEALTHY));
        healthy_vss(&mr);
        let found: Vec<_> = SystemIntegrityModule::with_runner_and_cbs_log(
            Arc::new(mr),
            d.write_file("CBS.log", b""),
        )
        .with_reagent_xml(no_such("no"))
        .with_downloads(None)
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .filter(|x| x.id.starts_with("sys_feature_rolled_back_"))
        .collect();
        assert_eq!(found.len(), want);
    }

    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct SwapRunner {
            dl: PathBuf,
            iso: PathBuf,
            blocked: AtomicBool,
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl CommandRunner for SwapRunner {
            async fn run(
                &self,
                p: &str,
                a: &[&str],
                _: Duration,
            ) -> Result<CmdOutput, crate::utils::error::OpError> {
                let j = a.join(" ");
                if p == "powershell"
                    && (j.contains("Get-DiskImage") || j.contains("Dismount-DiskImage"))
                {
                    if std::fs::rename(&self.dl, self.dl.with_file_name("sw")).is_ok()
                        || std::fs::remove_file(&self.iso).is_ok()
                    {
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
                _: &str,
                _: &[&str],
                _: Option<Sender<String>>,
                _: Duration,
            ) -> Result<CmdOutput, crate::utils::error::OpError> {
                Ok(if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    repair_content_missing()
                } else {
                    CmdOutput::ok("ok")
                })
            }
        }
        let root = TempDir::new("iso_pin");
        let dl = root.create_dir("Downloads");
        let iso_f = crate::utils::acl::plain(
            &std::fs::canonicalize(root.write_file("Downloads/Win11.iso", b"iso")).unwrap(),
        );
        let sr = Arc::new(SwapRunner {
            dl: dl.clone(),
            iso: iso_f.clone(),
            blocked: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        });
        assert!(
            SystemIntegrityModule::with_runner_and_cbs_log(sr.clone(), no_such("no"))
                .with_reagent_xml(no_such("no"))
                .with_downloads(Some(dl))
                .fix("sys_dism_corrupt", None)
                .await
                .is_ok()
        );
        assert!(sr.blocked.load(Ordering::SeqCst) && sr.calls.load(Ordering::SeqCst) == 2);
        std::fs::remove_file(&iso_f).unwrap();
    }
}
