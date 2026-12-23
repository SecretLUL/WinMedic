use super::*;
use crate::modules::opengl_driver::test_support::{
    ICD, ICD_WOW, KEY, Store, answer_for_the_key, card, pc, repairable,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::service::test_support::{ServiceManager, enumdepend_spooler, sc_query_output};
use crate::utils::test_tmp::TempDir;

// pnputil's answers, captured on a German Windows 11; see
// tests/fixtures/README.md.
const RESTART_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_denied_de.bin");
const RESTARTED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_no_driver_elevated_de.bin");
const SCAN_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_scan_devices_denied_de.bin");
const SCANNED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_scan_devices_elevated_de.bin");

const BRIO: &str = r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005";
const AMD: &str = r"ACPI\AMDI0204\2&DABA3FF&0";

fn device(problem: u32, class: &str, instance_id: &str, name: &str) -> Device {
    Device {
        problem,
        class: class.to_string(),
        instance_id: instance_id.to_string(),
        name: name.to_string(),
        service: String::new(),
        driver: String::new(),
    }
}

/// The development PC's devices with a problem, as Device Manager listed
/// them on 2026-09-25 - three disabled, two without a driver - and one
/// that works.
fn dev_pc() -> Vec<Device> {
    vec![
        device(
            0,
            "System",
            r"ACPI\PNP0000\4&1D401FB5&0",
            "Programmierbarer Interruptcontroller",
        ),
        device(
            22,
            "System",
            r"ACPI\PNP0103\2&DABA3FF&0",
            "Hochpräzisionsereigniszeitgeber",
        ),
        device(
            22,
            "System",
            r"ROOT\HVSERVICE\0000",
            "Microsoft-Hypervisor-Dienst",
        ),
        device(28, "", BRIO, "Brio 500"),
        device(
            22,
            "System",
            r"ROOT\NDISVIRTUALBUS\0000",
            "Enumerator für virtuelle NDIS-Netzwerkadapter",
        ),
        device(28, "", AMD, ""),
    ]
}

fn brio(code: u32) -> Device {
    device(code, "Image", BRIO, "Brio 500")
}

/// The development PC with the Brio's interface reporting `code`.
fn brio_reporting(code: u32) -> Vec<Device> {
    dev_pc()
        .into_iter()
        .map(|d| if d.instance_id == BRIO { brio(code) } else { d })
        .collect()
}

/// The id of the finding about the Brio while it reports `code`.
fn brio_id(code: u32) -> String {
    brio(code).finding_id().unwrap()
}

/// What was asked of pnputil, without the build lookup before it.
fn pnputil_calls(mock: &MockCommandRunner) -> Vec<String> {
    mock.executed()
        .into_iter()
        .filter(|c| c.starts_with("pnputil"))
        .collect()
}

fn module(mock: &MockCommandRunner) -> DevicesModule {
    DevicesModule::with_runner(Arc::new(mock.clone()))
}

async fn scan(devices: Vec<Device>) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.set_devices(devices);
    module(&mock).scan(None).await.unwrap()
}

#[test]
fn a_device_without_a_name_is_named_by_its_hardware() {
    assert_eq!(brio(28).label(), "'Brio 500'");
    assert_eq!(
        device(28, "", AMD, "").label(),
        r"an unknown device (ACPI\AMDI0204)"
    );
}

#[test]
fn only_real_faults_get_a_remedy() {
    for code in [0, 21, 22, 29, 45, 46, 47, 53] {
        assert_eq!(remedy(code), Remedy::None, "code {code}");
        assert_eq!(brio(code).finding_id(), None, "code {code}");
    }
    assert_eq!(remedy(28), Remedy::FindDriver);
    for code in [14, 32, 38, 48, 52] {
        assert_eq!(remedy(code), Remedy::Advice, "code {code}");
    }
    for code in [10, 31, 39, 43] {
        assert_eq!(remedy(code), Remedy::Restart, "code {code}");
    }
}

#[test]
fn the_finding_id_names_the_device_and_the_remedy() {
    assert_eq!(
        brio_id(43),
        "dev_failed_usb_vid_046d_pid_0943_mi_05_9_b24f85a_0_0005"
    );
    assert!(brio_id(28).starts_with("dev_no_driver_usb_vid_046d"));
    assert!(brio_id(52).starts_with("dev_cannot_start_usb_vid_046d"));
}

#[tokio::test]
async fn disabled_devices_are_left_alone_and_missing_drivers_are_information() {
    let issues = scan(dev_pc()).await;

    // The three disabled devices are not findings; the two without a
    // driver are, unticked.
    assert_eq!(issues.len(), 2, "{issues:?}");
    for issue in &issues {
        assert!(issue.id.starts_with(NO_DRIVER_ID), "{}", issue.id);
        assert_eq!(issue.severity, Severity::Info);
        assert!(!issue.is_selected);
        assert_eq!(issue.benefit, None);
        assert_eq!(issue.pace, Some(RepairPace::Quick));
    }
    assert_eq!(issues[0].title, "'Brio 500' has no driver");
    assert_eq!(
        issues[1].title,
        r"An unknown device (ACPI\AMDI0204) has no driver"
    );
}

/// The development PC's WindowsUpdate policy key, captured with
/// `reg query ... /s`: drivers are kept out of Windows Update.
const WU_POLICY: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");

async fn scan_with_policy(devices: Vec<Device>, policy: CmdOutput) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.set_devices(devices);
    mock.add_response(
        r"reg.exe query HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        policy,
    );
    let issues = module(&mock).scan(None).await.unwrap();
    (issues, mock.executed())
}

/// The development PC: two devices without a driver, and a policy that
/// keeps Windows Update from bringing one.
#[tokio::test]
async fn a_policy_that_keeps_drivers_out_of_windows_update_is_named() {
    let (issues, _) = scan_with_policy(dev_pc(), CmdOutput::ok(decode_output(WU_POLICY))).await;

    assert_eq!(issues.len(), 3, "{issues:?}");
    let hint = issues
        .iter()
        .find(|i| i.id == DRIVERS_EXCLUDED_ID)
        .expect("no hint about the policy");
    assert!(hint.advice_only && !hint.is_selected);
    assert_eq!(hint.severity, Severity::Info);
    assert!(
        hint.description.contains("the 2 devices that have none"),
        "{}",
        hint.description
    );
    assert!(
        hint.technical_details.contains("'Brio 500'"),
        "{}",
        hint.technical_details
    );
    assert!(
        hint.technical_details.contains(r"ACPI\AMDI0204"),
        "{}",
        hint.technical_details
    );
    // Missing-driver findings become advice-only while the policy blocks
    // Windows Update driver delivery (#369).
    let no_drivers: Vec<&Issue> = issues
        .iter()
        .filter(|i| i.id.starts_with(NO_DRIVER_ID))
        .collect();
    assert_eq!(no_drivers.len(), 2);
    for issue in no_drivers {
        assert!(issue.advice_only && !issue.is_selected && !issue.will_repair());
        assert_eq!(issue.pace, None);
        assert_eq!(issue.benefit, None);
        assert!(
            issue.fix_steps.iter().all(|s| !s.contains("pnputil")),
            "{:?}",
            issue.fix_steps
        );
        assert!(
            issue
                .fix_steps
                .iter()
                .any(|s| s.contains("manufacturer's website")),
            "{:?}",
            issue.fix_steps
        );
    }
}

#[tokio::test]
async fn policy_keeps_stopped_device_repairable_while_missing_driver_is_advice() {
    let (issues, _) =
        scan_with_policy(brio_reporting(43), CmdOutput::ok(decode_output(WU_POLICY))).await;
    let stopped = issues
        .iter()
        .find(|i| i.id == brio_id(43))
        .expect("stopped Brio finding");
    assert!(stopped.is_selected && !stopped.advice_only && stopped.will_repair());
    assert!(stopped.deselect_on_failure);

    let amd = issues
        .iter()
        .find(|i| i.id.starts_with(NO_DRIVER_ID))
        .expect("missing-driver AMD finding");
    assert!(amd.advice_only && !amd.is_selected && !amd.will_repair());
}

#[tokio::test]
async fn failed_device_repairs_deselect_and_stay_unticked_across_rescan() {
    let mut issues = scan(brio_reporting(43)).await;
    let brio_pos = issues.iter().position(|i| i.id == brio_id(43)).unwrap();
    let amd_pos = issues
        .iter()
        .position(|i| i.id.starts_with(NO_DRIVER_ID))
        .unwrap();

    // User ticks the missing-driver finding manually; stopped device starts ticked.
    issues[amd_pos].is_selected = true;
    assert!(issues[brio_pos].will_repair());
    assert!(issues[amd_pos].will_repair());

    issues[brio_pos].record_repair(&Err("still reports problem code 43".to_string()));
    issues[amd_pos].record_repair(&Err("Windows looked again and has no driver".to_string()));

    assert!(!issues[brio_pos].is_selected && !issues[brio_pos].will_repair());
    assert!(!issues[amd_pos].is_selected && !issues[amd_pos].will_repair());

    // Rescanning carries the unticked state and error message forward.
    let mut fresh = scan(brio_reporting(43)).await;
    crate::app::state::carry_over(&mut fresh, &issues);
    for id in [issues[brio_pos].id.as_str(), issues[amd_pos].id.as_str()] {
        let item = fresh.iter().find(|i| i.id == id).unwrap();
        assert!(!item.is_selected && !item.will_repair(), "{id}");
        assert!(item.fix_error.is_some(), "{id}");
    }
}

#[tokio::test]
async fn without_the_policy_there_is_no_hint() {
    let off = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\r\n    ExcludeWUDriversInQualityUpdate    REG_DWORD    0x0\r\n\r\n";
    for policy in [
        CmdOutput::ok(off),
        // No WindowsUpdate policy key at all.
        CmdOutput::failed(1, ""),
    ] {
        let (issues, _) = scan_with_policy(dev_pc(), policy).await;
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert!(issues.iter().all(|i| i.id.starts_with(NO_DRIVER_ID)));
    }
}

/// Every device has a driver: the policy costs nothing and is not asked.
#[tokio::test]
async fn the_policy_is_only_read_when_a_device_has_no_driver() {
    let (issues, executed) =
        scan_with_policy(brio_reporting(43), CmdOutput::ok(decode_output(WU_POLICY))).await;
    let with_driver: Vec<Device> = dev_pc().into_iter().filter(|d| d.problem != 28).collect();
    let (none, executed_none) =
        scan_with_policy(with_driver, CmdOutput::ok(decode_output(WU_POLICY))).await;

    // The AMD device still has no driver while the Brio reports 43.
    assert!(issues.iter().any(|i| i.id == DRIVERS_EXCLUDED_ID));
    assert!(executed.iter().any(|c| c.starts_with("reg.exe")));
    assert!(none.is_empty(), "{none:?}");
    assert!(
        !executed_none.iter().any(|c| c.contains(WU_POLICY_KEY)),
        "{executed_none:?}"
    );
}

#[tokio::test]
async fn a_stopped_device_is_a_warning_with_a_restart() {
    let issues = scan(brio_reporting(43)).await;
    let issue = issues.iter().find(|i| i.id == brio_id(43)).unwrap();
    assert_eq!(issue.title, "'Brio 500' has stopped working");
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.benefit, Some(RepairBenefit::Devices));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.is_selected && !issue.advice_only);
    assert!(
        issue
            .description
            .starts_with("It reported a problem and was stopped. "),
        "{}",
        issue.description
    );
}

#[tokio::test]
async fn a_blocked_driver_is_advice() {
    let issues = scan(brio_reporting(52)).await;
    let issue = issues.iter().find(|i| i.id == brio_id(52)).unwrap();
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.title, "'Brio 500' cannot start");
    assert_eq!(
        issue.description,
        "Its driver is not signed, so the device does not work."
    );
}

#[tokio::test]
async fn a_device_waiting_for_windows_to_restart_says_so() {
    let issues = scan(brio_reporting(14)).await;
    let issue = issues.iter().find(|i| i.id == brio_id(14)).unwrap();
    assert!(issue.advice_only);
    assert_eq!(issue.recommended_fix, "Restart Windows");
}

/// A machine whose Brio fails with code 43 until pnputil ran, printing
/// `pnputil` with exit 0 as it does either way, and then lists `after`.
fn restart_mock(pnputil: &[u8], after: Vec<Device>) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.set_devices(brio_reporting(43));
    mock.add_response(
        "pnputil.exe /restart-device",
        CmdOutput::ok(decode_output(pnputil)),
    );
    mock.set_devices_after("/restart-device", after);
    mock
}

#[tokio::test]
async fn a_restarted_device_is_read_back() {
    let mock = restart_mock(RESTARTED, brio_reporting(0));
    let msg = module(&mock).fix(&brio_id(43), None).await.unwrap();
    assert_eq!(msg, "'Brio 500' was restarted and works again.");
    assert_eq!(
        pnputil_calls(&mock),
        vec![format!("pnputil.exe /restart-device {BRIO}")]
    );
}

/// Elevated, pnputil reported "Das Gerät wurde erfolgreich neu gestartet"
/// for the Brio's interface, which went on reporting code 28; refused, it
/// exits 0 as well. Neither is believed.
#[tokio::test]
async fn pnputil_is_not_believed() {
    for pnputil in [RESTARTED, RESTART_DENIED] {
        let mock = restart_mock(pnputil, brio_reporting(43));
        let err = module(&mock).fix(&brio_id(43), None).await.unwrap_err();
        assert!(
            err.starts_with("'Brio 500' was restarted but still reports problem code 43"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn a_device_that_is_gone_is_not_a_failure() {
    let unplugged = dev_pc()
        .into_iter()
        .filter(|d| d.instance_id != BRIO)
        .collect();
    let mock = restart_mock(RESTARTED, unplugged);
    let msg = module(&mock).fix(&brio_id(43), None).await.unwrap();
    assert!(msg.contains("no longer connected"), "{msg}");
}

#[tokio::test]
async fn a_device_whose_problem_changed_is_not_restarted() {
    for devices in [Vec::new(), brio_reporting(22)] {
        let mock = MockCommandRunner::new();
        mock.set_devices(devices);
        let msg = module(&mock).fix(&brio_id(43), None).await.unwrap();
        assert!(msg.contains("nothing to restart"), "{msg}");
        assert!(mock.executed().is_empty());
    }
}

#[tokio::test]
async fn a_device_that_cannot_start_is_never_restarted() {
    let mock = MockCommandRunner::new();
    mock.set_devices(brio_reporting(52));
    let err = module(&mock).fix(&brio_id(52), None).await.unwrap_err();
    assert!(err.starts_with("Unknown device issue id"), "{err}");
    assert!(mock.executed().is_empty());
}

/// The development PC, whose scan for hardware changes prints `pnputil`
/// and then lists `after`.
fn scan_devices_mock(pnputil: CmdOutput, after: Vec<Device>) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.set_devices(dev_pc());
    mock.add_response("pnputil.exe /scan-devices", pnputil);
    mock.set_devices_after("/scan-devices", after);
    mock
}

fn scanned() -> CmdOutput {
    CmdOutput::ok(decode_output(SCANNED))
}

#[tokio::test]
async fn a_driver_found_by_a_scan_is_read_back() {
    let mock = scan_devices_mock(scanned(), brio_reporting(0));
    let msg = module(&mock).fix(&brio_id(28), None).await.unwrap();
    assert_eq!(
        msg,
        "Windows found a driver for 'Brio 500' and installed it."
    );
    assert_eq!(pnputil_calls(&mock), vec!["pnputil.exe /scan-devices"]);
}

/// The scan for hardware changes finished at once with exit 0 and both
/// devices still had no driver, as on the development PC; `policy` is
/// what `reg query` answers for the WindowsUpdate policy key.
async fn still_no_driver(policy: Option<CmdOutput>) -> String {
    let amd = device(28, "", AMD, "");
    let mock = scan_devices_mock(scanned(), dev_pc());
    if let Some(policy) = policy {
        mock.add_response(
            r"reg.exe query HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            policy,
        );
    }
    module(&mock)
        .fix(&amd.finding_id().unwrap(), None)
        .await
        .unwrap_err()
}

/// No policy: the captured key with the value switched off, no key at
/// all, and a key that cannot be read.
#[tokio::test]
async fn still_no_driver_says_where_to_get_one() {
    let off = decode_output(WU_POLICY).replace("0x1", "0x0");
    assert!(off.contains("ExcludeWUDriversInQualityUpdate    REG_DWORD    0x0"));
    for policy in [
        Some(CmdOutput::ok(off)),
        Some(CmdOutput::failed(1, "")),
        None,
    ] {
        assert_eq!(
            still_no_driver(policy).await,
            r"Windows looked again and has no driver for an unknown device (ACPI\AMDI0204). Look under Settings -> Windows Update -> Advanced options -> Optional updates -> Driver updates, or get the driver from the manufacturer's website."
        );
    }
}

/// What happened on the development PC (#308): the policy keeps drivers
/// out of Windows Update, so its optional drivers are not where to look.
#[tokio::test]
async fn still_no_driver_names_the_policy_that_keeps_drivers_out() {
    let err = still_no_driver(Some(CmdOutput::ok(decode_output(WU_POLICY)))).await;
    assert_eq!(
        err,
        "Windows looked again and has no driver for an unknown device (ACPI\\AMDI0204). Windows Update is not allowed to deliver drivers on this PC, so get the driver from the manufacturer's website, or switch the policy off: the finding \"Windows Update is not allowed to deliver drivers\" says where."
    );
    assert!(!err.contains("Optional updates"), "{err}");
}

/// A driver that turned up needs no policy: it is not asked.
#[tokio::test]
async fn the_policy_is_not_read_when_the_scan_found_a_driver() {
    let mock = scan_devices_mock(scanned(), brio_reporting(0));
    module(&mock).fix(&brio_id(28), None).await.unwrap();
    assert!(
        !mock.executed().iter().any(|c| c.contains("Policies")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn a_refused_scan_leaves_the_finding_open() {
    let refused = CmdOutput::with_output(5, decode_output(SCAN_DENIED), "");
    let mock = scan_devices_mock(refused, dev_pc());
    assert!(module(&mock).fix(&brio_id(28), None).await.is_err());
}

/// `reg query ... /v CurrentBuild` as captured (26200), or with `build`.
fn current_build(build: &str) -> CmdOutput {
    CmdOutput::ok(
        decode_output(include_bytes!(
            "../../tests/fixtures/console/reg_query_current_build.bin"
        ))
        .replace("26200", build),
    )
}

#[tokio::test]
async fn before_windows_10_2004_devices_are_advice_without_clobbering_existing_advice() {
    let mock = MockCommandRunner::new();
    let mut devices = brio_reporting(28);
    devices.push(device(14, "System", r"PCI\VEN_10DE&DEV_0001\0", "GPU"));
    mock.set_devices(devices);
    mock.add_response("CurrentBuild", current_build("18363"));
    let issues = module(&mock).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == brio_id(28)).unwrap();
    assert!(issue.advice_only, "pnputil there has no /scan-devices");
    assert!(issue.fix_steps[0].contains("Device Manager"));
    assert_eq!(issue.benefit, None);
    assert_eq!(issue.pace, None);

    // Code 14 (Remedy::Advice) keeps its Restart Windows step instead of being
    // overwritten with OLD_PNPUTIL.
    let advice_issue = issues
        .iter()
        .find(|i| i.id.starts_with(CANNOT_START_ID))
        .unwrap();
    assert!(advice_issue.advice_only);
    assert_eq!(advice_issue.fix_steps, [RESTART_WINDOWS]);

    let err = module(&mock).fix(&brio_id(28), None).await.unwrap_err();
    assert!(err.contains("Windows 10 2004"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("pnputil")));
}

#[tokio::test]
async fn advice_only_devices_skip_current_build_lookup() {
    let mock = MockCommandRunner::new();
    mock.set_devices(vec![brio(14)]);
    let issues = module(&mock).scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].fix_steps, [RESTART_WINDOWS]);
    assert!(
        !mock.executed().iter().any(|c| c.contains("CurrentBuild")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn this_windows_repairs_devices_with_pnputil() {
    let mock = MockCommandRunner::new();
    mock.set_devices(brio_reporting(28));
    mock.add_response("CurrentBuild", current_build("26200"));
    let issues = module(&mock).scan(None).await.unwrap();
    let issue = issues.iter().find(|i| i.id == brio_id(28)).unwrap();
    assert!(!issue.advice_only);
}

// `sc` about the print spooler, captured on a German Windows 11: it
// starts automatically and runs.
const QC_SPOOLER: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_spooler.bin");
const QUERY_SPOOLER: &[u8] = include_bytes!("../../tests/fixtures/console/sc_query_spooler.bin");

fn spooler_state(state: &str) -> CmdOutput {
    CmdOutput::ok(decode_output(QUERY_SPOOLER).replace("4  RUNNING", state))
}

fn disable_spooler(mock: &MockCommandRunner) {
    let disabled = decode_output(QC_SPOOLER).replace("2   AUTO_START", "4   DISABLED");
    mock.add_response("qc spooler", CmdOutput::ok(disabled));
}

fn disable_audio_and_vulkan(mock: &MockCommandRunner) {
    let disabled = decode_output(QC_SPOOLER).replace("2   AUTO_START", "4   DISABLED");
    mock.add_response("qc Audiosrv", CmdOutput::ok(disabled.clone()));
    mock.add_response("qc AudioEndpointBuilder", CmdOutput::ok(disabled));
    mock.add_response(
        r"Khronos\Vulkan\Drivers",
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
    );
}

/// A spool folder in the temp directory, removed when the test ends.
struct Spool(TempDir);

impl Spool {
    fn new(tag: &str) -> Self {
        Self(TempDir::new(&format!("spool_{tag}")))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    /// A print job written `hours` ago.
    fn job(&self, name: &str, hours: u64) -> &Self {
        let path = self.0.write_file(name, b"job");
        let when = std::time::SystemTime::now() - Duration::from_secs(hours * 3600);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(when)
            .unwrap();
        self
    }
}

async fn scan_spooler(qc: String, query: CmdOutput, spool: &Spool) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("qc spooler", CmdOutput::ok(qc));
    mock.add_response("query spooler", query);
    module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .scan(None)
        .await
        .unwrap()
}

#[test]
fn only_old_print_jobs_are_stuck() {
    let spool = Spool::new("age");
    spool.job("00012.SPL", 0).job("00012.SHD", 0);
    assert_eq!(stuck_print_jobs(spool.path()), Ok(0));
    spool.job("00011.SPL", 2).job("00011.SHD", 2);
    assert_eq!(stuck_print_jobs(spool.path()), Ok(1));
    assert!(stuck_print_jobs(&spool.path().join("missing")).is_err());
}

#[test]
fn a_print_job_is_its_spl_and_shd_file_together() {
    let spool = Spool::new("pairs");
    spool.job("00011.SPL", 2).job("00011.SHD", 2);
    assert_eq!(stuck_print_jobs(spool.path()), Ok(1));
    spool.job("FP00013.spl", 3).job("FP00013.SHD", 3);
    assert_eq!(stuck_print_jobs(spool.path()), Ok(2));
}

#[tokio::test]
async fn print_jobs_waiting_for_hours_are_a_finding() {
    let spool = Spool::new("stuck");
    spool.job("00011.SPL", 3).job("00011.SHD", 3);
    let issues = scan_spooler(
        decode_output(QC_SPOOLER),
        spooler_state("4  RUNNING"),
        &spool,
    )
    .await;
    let issue = issues.iter().find(|i| i.id == PRINT_QUEUE_STUCK).unwrap();
    assert_eq!(issue.risk_score, RiskScore::Medium);
    assert_eq!(issue.benefit, Some(RepairBenefit::Devices));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.deletes_files);
    assert_eq!(issue.title, "1 print job(s) stuck for more than an hour");
    assert!(
        issue
            .technical_details
            .contains("1 print job(s) older than an hour")
    );
    assert!(issue.is_selected);
}

#[tokio::test]
async fn a_stopped_spooler_that_should_run_is_a_finding() {
    let spool = Spool::new("stopped");
    let issues = scan_spooler(
        decode_output(QC_SPOOLER),
        spooler_state("1  STOPPED"),
        &spool,
    )
    .await;
    let issue = issues.iter().find(|i| i.id == PRINT_QUEUE_STUCK).unwrap();
    assert_eq!(issue.title, "The print spooler is not running");
}

#[tokio::test]
async fn unreadable_spooler_or_folder_is_reported_in_not_checked() {
    let mock = MockCommandRunner::new();
    disable_audio_and_vulkan(&mock);
    let m = module(&mock);
    let _ = m.scan(None).await.unwrap();
    assert_eq!(m.not_checked(), [PRINT_QUEUE_NOT_CHECKED]);

    let spool = Spool::new("missing_dir");
    let mock = MockCommandRunner::new();
    disable_audio_and_vulkan(&mock);
    mock.add_response("qc spooler", CmdOutput::ok(decode_output(QC_SPOOLER)));
    mock.add_response("query spooler", spooler_state("4  RUNNING"));
    let m = module(&mock).with_spool_dir(spool.path().join("does_not_exist"));
    let issues = m.scan(None).await.unwrap();
    assert!(issues.is_empty());
    assert_eq!(m.not_checked(), [PRINT_QUEUE_NOT_CHECKED]);
}

#[tokio::test]
async fn a_working_or_switched_off_spooler_is_left_alone() {
    let spool = Spool::new("fine");
    spool.job("00012.SPL", 0);
    let issues = scan_spooler(
        decode_output(QC_SPOOLER),
        spooler_state("4  RUNNING"),
        &spool,
    )
    .await;
    assert!(issues.is_empty(), "{issues:?}");

    // Switched off on purpose: old jobs or not, printing is not wanted.
    spool.job("00011.SPL", 5);
    let disabled = decode_output(QC_SPOOLER).replace("2   AUTO_START", "4   DISABLED");
    let issues = scan_spooler(disabled, spooler_state("1  STOPPED"), &spool).await;
    assert!(issues.is_empty(), "{issues:?}");
}

/// The spooler answers `before` until `net start` ran, then running.
/// Fax, which depends on it, is stopped, as on the development PC.
fn spooler_repair(before: &str) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response("enumdepend spooler", CmdOutput::ok(enumdepend_spooler()));
    mock.add_response("query spooler", spooler_state(before));
    mock.add_response_after(
        "net.exe start",
        "query spooler",
        spooler_state("4  RUNNING"),
    );
    mock
}

#[tokio::test]
async fn the_queue_is_cleared_between_a_checked_stop_and_start() {
    let spool = Spool::new("clear");
    spool
        .job("00011.SPL", 3)
        .job("00011.SHD", 3)
        .job("00012.SPL", 0);
    let mock = spooler_repair("1  STOPPED");
    let msg = module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    assert!(msg.contains("3 file(s)"), "{msg}");
    assert_eq!(files_in(spool.path()), Ok(0));
    // The success path starts the spooler once. The guard must not add a
    // second start.
    settle().await;
    let net: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("net.exe"))
        .collect();
    assert_eq!(net, ["net.exe stop spooler", "net.exe start spooler"]);
}

#[tokio::test]
async fn unreadable_spool_folder_fails_repair_instead_of_claiming_zero_deleted() {
    let spool = Spool::new("unreadable_clear");
    let mock = spooler_repair("1  STOPPED");
    let err = module(&mock)
        .with_spool_dir(spool.path().join("missing"))
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap_err();
    assert!(
        err.contains("could not be cleared") && err.contains("could not be read"),
        "{err}"
    );
    assert_eq!(
        spooler_starts(&mock),
        1,
        "spooler must still be restarted when spool dir cannot be read"
    );
}

#[tokio::test]
async fn a_spooler_that_does_not_stop_keeps_the_jobs_and_is_started_again() {
    let spool = Spool::new("nostop");
    spool.job("00011.SPL", 3);
    let mock = spooler_repair("4  RUNNING");
    let err = module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap_err();
    assert!(err.contains("did not stop"), "{err}");
    assert_eq!(files_in(spool.path()), Ok(1));
    // Synchronous restart must complete BEFORE fix() returns (no settle() needed).
    assert_eq!(spooler_starts(&mock), 1, "{:?}", mock.executed());
}

/// `sc enumdepend spooler` while Fax runs: the development PC's, where
/// Fax is stopped, with its state switched.
fn enumdepend_spooler_fax_running() -> String {
    enumdepend_spooler().replace("1  STOPPED", "4  RUNNING")
}

/// While a service that depends on the spooler runs, `net stop spooler`
/// asks before stopping it and, its input NUL, stops nothing. It is
/// stopped first and started again after the spooler.
#[tokio::test]
async fn a_service_that_depends_on_the_spooler_is_stopped_first_and_started_again() {
    let spool = Spool::new("dependent");
    spool.job("00011.SPL", 3);
    let scm = Arc::new(
        ServiceManager::running(&["spooler", "Fax"])
            .depends("spooler", &["Fax"])
            .enumdepend("spooler", enumdepend_spooler_fax_running()),
    );
    let msg = DevicesModule::with_runner(scm.clone())
        .with_spool_dir(spool.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    assert!(msg.contains("1 file(s)"), "{msg}");
    assert_eq!(files_in(spool.path()), Ok(0));
    assert_eq!(
        scm.net_commands(),
        [
            "net.exe stop Fax",
            "net.exe stop spooler",
            "net.exe start spooler",
            "net.exe start Fax",
        ]
    );
    assert!(scm.runs("spooler") && scm.runs("Fax"));
}

/// The jobs are deleted and the spooler runs, but Fax, stopped for it,
/// does not start again: a failure that names it.
#[tokio::test]
async fn a_dependent_that_does_not_start_again_is_named() {
    let spool = Spool::new("dependent_down");
    spool.job("00011.SPL", 3);
    let mock = MockCommandRunner::new();
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response(
        "enumdepend spooler",
        CmdOutput::ok(enumdepend_spooler_fax_running()),
    );
    mock.add_response_after(
        "net.exe start spooler",
        "query spooler",
        spooler_state("4  RUNNING"),
    );
    mock.add_response_after(
        "net.exe stop spooler",
        "query spooler",
        spooler_state("1  STOPPED"),
    );
    mock.add_response("query Fax", CmdOutput::ok(sc_query_output("Fax", 1)));
    let err = module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap_err();
    assert!(
        err.contains("depend on it did not start again: Fax (state Some(1))"),
        "{err}"
    );
    assert_eq!(files_in(spool.path()), Ok(0));
}

#[tokio::test]
async fn the_print_queue_is_left_alone_when_services_may_not_be_restarted() {
    let spool = Spool::new("norestart");
    spool.job("00011.SPL", 3);
    let mock = spooler_repair("1  STOPPED");
    let err = module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .restarting_services(false)
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Skipped:"), "{err}");
    assert!(mock.executed().is_empty(), "{:?}", mock.executed());
    assert_eq!(files_in(spool.path()), Ok(1));
}

/// Lets the restart that a dropped repair spawns on the runtime run.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// How often `net start spooler` ran.
fn spooler_starts(mock: &MockCommandRunner) -> usize {
    mock.executed()
        .iter()
        .filter(|c| c.as_str() == "net.exe start spooler")
        .count()
}

/// Answers like its mock, except that the spooler's state query after the
/// stop never returns: the repair waits there until it is dropped, as it
/// is when the user cancels.
struct StuckAfterStop(MockCommandRunner);

#[async_trait::async_trait]
impl CommandRunner for StuckAfterStop {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        let stopped = self
            .0
            .executed()
            .iter()
            .any(|c| c == "net.exe stop spooler");
        if stopped && args.first() == Some(&"query") {
            std::future::pending::<()>().await;
        }
        self.0.run(program, args, timeout).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.0.run_streaming(program, args, log_tx, timeout).await
    }
}

/// A `sc query` that fails after the stop: the state check fails,
/// and the spooler is still restarted synchronously inline before returning.
#[tokio::test]
async fn a_spooler_whose_state_cannot_be_read_after_the_stop_is_started_again() {
    let spool = Spool::new("unreadable");
    spool.job("00011.SPL", 3);
    // No answer for `sc query`, so the runner fails.
    let mock = MockCommandRunner::new();
    mock.add_response("net.exe", CmdOutput::ok(""));
    mock.add_response("enumdepend spooler", CmdOutput::ok(enumdepend_spooler()));
    let result = module(&mock)
        .with_spool_dir(spool.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await;
    assert!(result.is_err());
    // Synchronous restart must complete BEFORE fix() returns (no settle() needed).
    assert_eq!(spooler_starts(&mock), 1, "{:?}", mock.executed());
    assert_eq!(files_in(spool.path()), Ok(1));
}

/// The user cancels while the repair waits between the stop and the start.
#[tokio::test]
async fn a_repair_cancelled_while_the_spooler_is_stopped_starts_it_again() {
    let spool = Spool::new("cancelled");
    spool.job("00011.SPL", 3);
    let mock = spooler_repair("1  STOPPED");
    let repairs = DevicesModule::with_runner(Arc::new(StuckAfterStop(mock.clone())))
        .with_spool_dir(spool.path().to_path_buf());
    // Dropped while it waits for the state after the stop, as a cancel drops it.
    let finished = tokio::time::timeout(
        Duration::from_millis(20),
        repairs.fix(PRINT_QUEUE_STUCK, None),
    )
    .await;
    assert!(finished.is_err(), "the state query was answered");
    settle().await;
    assert_eq!(spooler_starts(&mock), 1, "{:?}", mock.executed());
    assert_eq!(files_in(spool.path()), Ok(1));
}

/// The development PC's graphics card with both OpenGL entries pointed
/// into AMD's OpenGL package, where the files are not.
#[tokio::test]
async fn the_scan_finds_a_graphics_card_whose_opengl_driver_is_gone() {
    let store = Store::new("devices_scan");
    let mock = pc(&[ICD, ICD_WOW]);
    disable_spooler(&mock);
    let issues = module(&mock)
        .with_driver_store(store.store())
        .scan(None)
        .await
        .unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, opengl_driver::issue_id(&card()));

    // A check that got through everything leaves no note, and takes
    // the last scan's back.
    let in_order = pc(&[]);
    disable_spooler(&in_order);
    disable_audio_and_vulkan(&in_order);
    let module = module(&in_order).with_driver_store(store.store());
    module.not_checked.push("From the scan before.");
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert!(module.not_checked().is_empty());
}

/// A key that cannot be read is said in the log, and the scan goes on.
#[tokio::test]
async fn a_graphics_card_whose_key_cannot_be_read_is_not_checked() {
    let store = Store::new("devices_unread");
    let mock = MockCommandRunner::new();
    mock.set_devices(vec![card()]);
    disable_spooler(&mock);
    disable_audio_and_vulkan(&mock);
    mock.add_response(
        format!("query {KEY}"),
        CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let module = module(&mock).with_driver_store(store.store());
    let issues = module.scan(Some(tx)).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    // #338: the window is told, the log line is gone with the scan.
    assert_eq!(module.not_checked(), [OPENGL_NOT_CHECKED]);
    let mut log = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        log.extend(progress.log_message);
    }
    assert!(
        log.iter()
            .any(|line| line.starts_with("OpenGL driver of 'AMD Radeon RX 7700 XT' not checked")),
        "{log:?}"
    );
}

/// The OpenGL repair needs no pnputil, so a Windows whose pnputil cannot
/// restart devices leaves it a repair.
#[tokio::test]
async fn before_windows_10_2004_the_opengl_finding_stays_a_repair() {
    let store = Store::new("devices_old_pnputil");
    let mock = MockCommandRunner::new();
    let mut devices = brio_reporting(43);
    devices.push(card());
    mock.set_devices(devices);
    mock.add_response("CurrentBuild", current_build("18363"));
    answer_for_the_key(&mock, &[ICD, ICD_WOW]);
    let issues = module(&mock)
        .with_driver_store(store.store())
        .scan(None)
        .await
        .unwrap();

    let brio = issues.iter().find(|i| i.id == brio_id(43)).unwrap();
    assert!(brio.advice_only);
    let opengl = issues
        .iter()
        .find(|i| i.id == opengl_driver::issue_id(&card()))
        .unwrap();
    assert!(!opengl.advice_only);
    assert!(
        opengl
            .fix_steps
            .iter()
            .any(|step| step.starts_with("reg add"))
    );
}

/// Repairing an OpenGL issue when the card is already fixed or gone reports
/// `NothingToRemove`, so `record_repair` does not mark a reboot as pending.
#[tokio::test]
async fn unchanged_opengl_repair_reports_nothing_to_remove() {
    let store = Store::new("devices_noop_opengl");
    let id = opengl_driver::issue_id(&card());
    let mock = pc(&[]);
    let res = module(&mock)
        .with_driver_store(store.store())
        .repair(&id, None)
        .await;
    assert!(matches!(res, Ok(Repaired::NothingToRemove(_))), "{res:?}");

    let mut issue = Issue::new(
        &id,
        "devices",
        "OpenGL",
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::High,
        "desc",
        "details",
        "fix",
        vec![],
    )
    .with_requires_reboot(true);
    issue.record_repair(&res);
    assert!(!issue.is_reboot_pending);
    assert!(issue.is_fixed);
}

/// The repair is handed the module's backup folder, and nothing to back
/// up into while registry backups are switched off.
#[tokio::test]
async fn the_opengl_repair_backs_up_into_the_backup_folder_while_backups_are_on() {
    let store = Store::new("devices_fix");
    for backing_up in [true, false] {
        let mock = repairable(&[]);
        let done = module(&mock)
            .with_driver_store(store.store())
            .with_backup_dir(store.backups())
            .backing_up_registry(backing_up)
            .fix(&opengl_driver::issue_id(&card()), None)
            .await
            .unwrap();
        let calls = mock.executed();
        let count = |start: &str| calls.iter().filter(|c| c.starts_with(start)).count();
        assert_eq!(count("reg.exe export"), if backing_up { 2 } else { 0 });
        assert_eq!(count("reg.exe add"), 2, "{calls:?}");
        assert_eq!(done.contains("registry backups"), backing_up, "{done}");
    }
    let backups = RegBackupManager::with_dir(store.backups()).list_backups();
    assert_eq!(backups.len(), 2, "only the run with backups made them");
}
