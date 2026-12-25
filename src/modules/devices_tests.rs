use super::*;
use crate::modules::opengl_driver::test_support::{
    ICD, ICD_WOW, KEY, Store, card, pc, repairable,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::service::test_support::{ServiceManager, enumdepend_spooler, sc_query_output};
use crate::utils::test_tmp::TempDir;

const RESTART_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_denied_de.bin");
const RESTARTED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_no_driver_elevated_de.bin");
const SCAN_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_scan_devices_denied_de.bin");
const SCANNED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_scan_devices_elevated_de.bin");
const WU_POLICY: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");
const QC_SPOOLER: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_spooler.bin");
const QUERY_SPOOLER: &[u8] = include_bytes!("../../tests/fixtures/console/sc_query_spooler.bin");
const CURRENT_BUILD: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_current_build.bin");

const BRIO: &str = r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005";
const AMD: &str = r"ACPI\AMDI0204\2&DABA3FF&0";

fn dev(problem: u32, class: &str, id: &str, name: &str) -> Device {
    Device {
        problem,
        class: class.into(),
        instance_id: id.into(),
        name: name.into(),
        service: String::new(),
        driver: String::new(),
    }
}
fn brio(code: u32) -> Device {
    dev(code, "Image", BRIO, "Brio 500")
}
fn brio_id(code: u32) -> String {
    brio(code).finding_id().unwrap()
}
fn dev_pc() -> Vec<Device> {
    vec![
        dev(0, "System", r"ACPI\PNP0000\4&1D401FB5&0", "PIC"),
        dev(22, "System", r"ACPI\PNP0103\2&DABA3FF&0", "HPET"),
        dev(22, "System", r"ROOT\HVSERVICE\0000", "Hypervisor"),
        dev(28, "", BRIO, "Brio 500"),
        dev(22, "System", r"ROOT\NDISVIRTUALBUS\0000", "NDIS"),
        dev(28, "", AMD, ""),
    ]
}
fn brio_with(code: u32) -> Vec<Device> {
    dev_pc()
        .into_iter()
        .map(|d| if d.instance_id == BRIO { brio(code) } else { d })
        .collect()
}
fn dm(mock: &MockCommandRunner) -> DevicesModule {
    DevicesModule::with_runner(Arc::new(mock.clone()))
}
fn ok(s: impl Into<String>) -> CmdOutput {
    CmdOutput::ok(s)
}
fn sp_state(s: &str) -> CmdOutput {
    ok(decode_output(QUERY_SPOOLER).replace("4  RUNNING", s))
}
fn build(b: &str) -> CmdOutput {
    ok(decode_output(CURRENT_BUILD).replace("26200", b))
}
fn pnp_calls(m: &MockCommandRunner) -> Vec<String> {
    m.executed()
        .into_iter()
        .filter(|c| c.starts_with("pnputil"))
        .collect()
}
fn sp_starts(m: &MockCommandRunner) -> usize {
    m.executed()
        .iter()
        .filter(|c| c.as_str() == "net.exe start spooler")
        .count()
}
fn disable_audio_vulkan(mock: &MockCommandRunner) {
    let off = decode_output(QC_SPOOLER).replace("2   AUTO_START", "4   DISABLED");
    for s in ["Audiosrv", "AudioEndpointBuilder"] {
        mock.add_response(format!("qc {s}"), ok(off.clone()));
    }
    mock.add_response(
        r"Khronos\Vulkan\Drivers",
        CmdOutput::with_output(1, "", "err"),
    );
}
fn disable_extras(mock: &MockCommandRunner) {
    let off = decode_output(QC_SPOOLER).replace("2   AUTO_START", "4   DISABLED");
    mock.add_response("qc spooler", ok(off));
    disable_audio_vulkan(mock);
}
async fn scan_d(devs: Vec<Device>) -> Vec<Issue> {
    let m = MockCommandRunner::new();
    m.set_devices(devs);
    dm(&m).scan(None).await.unwrap()
}
async fn scan_pol(
    devs: Vec<Device>,
    store: &InMemoryRegistryStore,
) -> Vec<Issue> {
    let m = MockCommandRunner::new();
    m.set_devices(devs);
    dm(&m)
        .with_registry(Arc::new(store.clone()))
        .scan(None)
        .await
        .unwrap()
}
fn restart_m(pnp: &[u8], after: Vec<Device>) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.set_devices(brio_with(43));
    m.add_response("pnputil.exe /restart-device", ok(decode_output(pnp)));
    m.set_devices_after("/restart-device", after);
    m
}
fn scan_m(pnp: CmdOutput, after: Vec<Device>) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.set_devices(dev_pc());
    m.add_response("pnputil.exe /scan-devices", pnp);
    m.set_devices_after("/scan-devices", after);
    m
}
fn sp_repair(before: &str) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("net.exe", ok(""));
    m.add_response("enumdepend spooler", ok(enumdepend_spooler()));
    m.add_response("query spooler", sp_state(before));
    m.add_response_after("net.exe start", "query spooler", sp_state("4  RUNNING"));
    m
}
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

struct Spool(TempDir);
impl Spool {
    fn new(tag: &str) -> Self {
        Self(TempDir::new(&format!("spool_{tag}")))
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
    fn job(&self, name: &str, hours: u64) -> &Self {
        let p = self.0.write_file(name, b"job");
        let t = std::time::SystemTime::now() - Duration::from_secs(hours * 3600);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(t)
            .unwrap();
        self
    }
}

/// Hangs on `sc query` after `net stop spooler` to simulate cancel mid-repair.
struct StuckAfterStop(MockCommandRunner);
#[async_trait::async_trait]
impl CommandRunner for StuckAfterStop {
    async fn run(&self, p: &str, a: &[&str], t: Duration) -> Result<CmdOutput, String> {
        let stopped = self
            .0
            .executed()
            .iter()
            .any(|c| c == "net.exe stop spooler");
        if stopped && a.first() == Some(&"query") {
            std::future::pending::<()>().await;
        }
        self.0.run(p, a, t).await
    }
    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        tx: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, String> {
        self.0.run_streaming(p, a, tx, t).await
    }
}

#[test]
fn device_labels_remedy_table_and_ids() {
    assert_eq!(
        dev(28, "", AMD, "").label(),
        r"an unknown device (ACPI\AMDI0204)"
    );
    for (codes, want) in [
        (&[0u32, 21, 22, 29, 45, 46, 47, 53][..], Remedy::None),
        (&[28][..], Remedy::FindDriver),
        (&[14, 32, 38, 48, 52][..], Remedy::Advice),
        (&[10, 31, 39, 43][..], Remedy::Restart),
    ] {
        for &c in codes {
            assert_eq!(remedy(c), want, "code {c}");
            assert_eq!(brio(c).finding_id().is_some(), want != Remedy::None);
        }
    }
    assert_eq!(
        brio_id(43),
        "dev_failed_usb_vid_046d_pid_0943_mi_05_9_b24f85a_0_0005"
    );
}

#[tokio::test]
async fn scan_problem_codes_wu_policy_and_rescan_carry_over() {
    let issues = scan_d(dev_pc()).await;
    assert_eq!(issues.len(), 2);
    for i in &issues {
        assert!(i.id.starts_with(NO_DRIVER_ID));
        assert_eq!(
            (i.severity, i.is_selected, i.benefit, i.pace),
            (Severity::Info, false, None, Some(RepairPace::Quick))
        );
    }
    for (code, advice, sel) in [(43, false, true), (52, true, false), (14, true, false)] {
        let f = scan_d(brio_with(code)).await;
        let i = f.iter().find(|x| x.id == brio_id(code)).unwrap();
        assert_eq!((i.advice_only, i.is_selected), (advice, sel), "{code}");
        if code == 43 {
            assert_eq!(i.benefit, Some(RepairBenefit::Devices));
        }
    }

    // Active WU policy turns missing-driver findings advice-only; stopped (43) stays repairable.
    let wu_on = InMemoryRegistryStore::new();
    wu_on.load_reg_query(&decode_output(WU_POLICY), RegView::Default);
    let with_pol = scan_pol(dev_pc(), &wu_on).await;
    let hint = with_pol
        .iter()
        .find(|i| i.id == DRIVERS_EXCLUDED_ID)
        .unwrap();
    assert!(hint.advice_only && !hint.is_selected && hint.severity == Severity::Info);
    for i in with_pol.iter().filter(|i| i.id.starts_with(NO_DRIVER_ID)) {
        assert!(i.advice_only && !i.is_selected && !i.will_repair() && i.pace.is_none());
        assert!(i.fix_steps.iter().all(|s| !s.contains("pnputil")));
    }
    let mixed = scan_pol(brio_with(43), &wu_on).await;
    let st = mixed.iter().find(|i| i.id == brio_id(43)).unwrap();
    assert!(st.is_selected && !st.advice_only && st.deselect_on_failure);
    assert!(
        mixed
            .iter()
            .find(|i| i.id.starts_with(NO_DRIVER_ID))
            .unwrap()
            .advice_only
    );

    // Policy off/absent -> no hint; no code-28 device -> policy key never queried.
    let wu_off = InMemoryRegistryStore::new();
    wu_off.insert_dword(WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate", 0);
    for store in [wu_off, InMemoryRegistryStore::new()] {
        let f = scan_pol(dev_pc(), &store).await;
        assert!(f.iter().all(|i| i.id.starts_with(NO_DRIVER_ID)));
    }
    let none = scan_pol(
        dev_pc().into_iter().filter(|d| d.problem != 28).collect(),
        &wu_on,
    )
    .await;
    assert!(none.is_empty());

    // Failed repairs deselect and carry over across rescan.
    let mut run = scan_d(brio_with(43)).await;
    let bp = run.iter().position(|i| i.id == brio_id(43)).unwrap();
    let ap = run
        .iter()
        .position(|i| i.id.starts_with(NO_DRIVER_ID))
        .unwrap();
    run[ap].is_selected = true;
    run[bp].record_repair(&Err("43".into()));
    run[ap].record_repair(&Err("28".into()));
    let mut fresh = scan_d(brio_with(43)).await;
    crate::app::state::carry_over(&mut fresh, &run);
    for id in [run[bp].id.as_str(), run[ap].id.as_str()] {
        let item = fresh.iter().find(|i| i.id == id).unwrap();
        assert!(!item.is_selected && !item.will_repair() && item.fix_error.is_some());
    }
}

#[tokio::test]
async fn pnputil_readback_and_pre_2004_windows() {
    let ok_m = restart_m(RESTARTED, brio_with(0));
    assert!(dm(&ok_m).fix(&brio_id(43), None).await.is_ok());
    assert_eq!(
        pnp_calls(&ok_m),
        [format!("pnputil.exe /restart-device {BRIO}")]
    );
    for out in [RESTARTED, RESTART_DENIED] {
        assert!(
            dm(&restart_m(out, brio_with(43)))
                .fix(&brio_id(43), None)
                .await
                .is_err()
        );
    }
    let unplugged: Vec<_> = dev_pc()
        .into_iter()
        .filter(|d| d.instance_id != BRIO)
        .collect();
    assert!(
        dm(&restart_m(RESTARTED, unplugged))
            .fix(&brio_id(43), None)
            .await
            .is_ok()
    );
    for devs in [vec![], brio_with(22)] {
        let m = MockCommandRunner::new();
        m.set_devices(devs);
        assert!(dm(&m).fix(&brio_id(43), None).await.is_ok() && m.executed().is_empty());
    }
    let blocked = MockCommandRunner::new();
    blocked.set_devices(brio_with(52));
    assert!(dm(&blocked).fix(&brio_id(52), None).await.is_err() && blocked.executed().is_empty());

    let sc = ok(decode_output(SCANNED));
    let fm = scan_m(sc.clone(), brio_with(0));
    assert!(dm(&fm).fix(&brio_id(28), None).await.is_ok());
    assert_eq!(pnp_calls(&fm), ["pnputil.exe /scan-devices"]);
    assert!(!fm.executed().iter().any(|c| c.contains("Policies")));
    let amd_id = dev(28, "", AMD, "").finding_id().unwrap();
    for pol in [true, false] {
        let m = scan_m(sc.clone(), dev_pc());
        let reg = InMemoryRegistryStore::new();
        if pol {
            reg.load_reg_query(&decode_output(WU_POLICY), RegView::Default);
        }
        let err = dm(&m)
            .with_registry(Arc::new(reg))
            .fix(&amd_id, None)
            .await
            .unwrap_err();
        assert_eq!(err.contains("Optional updates"), !pol);
    }
    assert!(
        dm(&scan_m(
            CmdOutput::with_output(5, decode_output(SCAN_DENIED), ""),
            dev_pc()
        ))
        .fix(&brio_id(28), None)
        .await
        .is_err()
    );

    // Pre-2004 build 18363 disables pnputil repairs but keeps code 14 & OpenGL intact.
    let store = Store::new("devices_old");
    let m = MockCommandRunner::new();
    let mut devs = brio_with(43);
    devs.push(dev(14, "System", r"PCI\VEN_10DE&DEV_0001\0", "GPU"));
    devs.push(card());
    m.set_devices(devs);
    let old_reg = InMemoryRegistryStore::new();
    old_reg.insert_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuild",
        "18363",
    );
    old_reg.load_reg_query(
        &crate::modules::opengl_driver::test_support::key_query(&[ICD, ICD_WOW]),
        RegView::Default,
    );
    let mod_old = dm(&m)
        .with_registry(Arc::new(old_reg))
        .with_driver_store(store.store());
    let issues = mod_old.scan(None).await.unwrap();
    assert!(
        issues
            .iter()
            .find(|i| i.id == brio_id(43))
            .unwrap()
            .advice_only
    );
    let amd = issues
        .iter()
        .find(|i| i.id.starts_with(NO_DRIVER_ID))
        .unwrap();
    assert!(amd.advice_only && amd.benefit.is_none() && amd.pace.is_none());
    assert_eq!(
        issues
            .iter()
            .find(|i| i.id.starts_with(CANNOT_START_ID))
            .unwrap()
            .fix_steps,
        [RESTART_WINDOWS]
    );
    assert!(
        !issues
            .iter()
            .find(|i| i.id == opengl_driver::issue_id(&card()))
            .unwrap()
            .advice_only
    );
    assert!(
        mod_old.fix(&amd.id, None).await.is_err()
            && !m.executed().iter().any(|c| c.contains("pnputil"))
    );

    let adv = MockCommandRunner::new();
    adv.set_devices(vec![brio(14)]);
    let _ = dm(&adv).scan(None).await.unwrap();
    assert!(!adv.executed().iter().any(|c| c.contains("CurrentBuild")));
    let mod26 = MockCommandRunner::new();
    mod26.set_devices(brio_with(28));
    mod26.add_response("CurrentBuild", build("26200"));
    assert!(
        !dm(&mod26)
            .scan(None)
            .await
            .unwrap()
            .iter()
            .find(|i| i.id == brio_id(28))
            .unwrap()
            .advice_only
    );
}

#[tokio::test]
async fn spooler_scan_repair_dependents_and_cancel_guard() {
    let sp = Spool::new("all");
    sp.job("00012.SPL", 0).job("00012.SHD", 0);
    assert_eq!(stuck_print_jobs(sp.path()), Ok(0));
    sp.job("00011.SPL", 2)
        .job("00011.SHD", 2)
        .job("FP00013.spl", 3)
        .job("FP00013.SHD", 3);
    assert_eq!(stuck_print_jobs(sp.path()), Ok(2));
    assert!(stuck_print_jobs(&sp.path().join("missing")).is_err());

    let qc_auto = decode_output(QC_SPOOLER);
    let qc_off = qc_auto.replace("2   AUTO_START", "4   DISABLED");
    for (qc, st, want) in [
        (&qc_off, "1  STOPPED", false),
        (&qc_auto, "4  RUNNING", true),
        (&qc_auto, "1  STOPPED", true),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("qc spooler", ok(qc.clone()));
        m.add_response("query spooler", sp_state(st));
        let found = dm(&m)
            .with_spool_dir(sp.path().to_path_buf())
            .scan(None)
            .await
            .unwrap();
        assert_eq!(found.iter().any(|i| i.id == PRINT_QUEUE_STUCK), want);
    }
    for with_sp in [false, true] {
        let m = MockCommandRunner::new();
        disable_audio_vulkan(&m);
        if with_sp {
            m.add_response("qc spooler", ok(qc_auto.clone()));
            m.add_response("query spooler", sp_state("4  RUNNING"));
        }
        let mod_sp = dm(&m).with_spool_dir(sp.path().join("missing"));
        assert!(
            mod_sp.scan(None).await.unwrap().is_empty()
                && mod_sp.not_checked() == [PRINT_QUEUE_NOT_CHECKED]
        );
    }

    // Clear between stop & single start.
    let cl = Spool::new("clear");
    cl.job("00011.SPL", 3)
        .job("00011.SHD", 3)
        .job("00012.SPL", 0);
    let m = sp_repair("1  STOPPED");
    dm(&m)
        .with_spool_dir(cl.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    settle().await;
    assert_eq!(files_in(cl.path()), Ok(0));
    let net: Vec<_> = m
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("net.exe"))
        .collect();
    assert_eq!(net, ["net.exe stop spooler", "net.exe start spooler"]);

    // Dependent service stopped first, restarted last; failed restart fails after clearing.
    let dep = Spool::new("dep");
    dep.job("00011.SPL", 3);
    let dep_enum = enumdepend_spooler().replace("1  STOPPED", "4  RUNNING");
    let scm = Arc::new(
        ServiceManager::running(&["spooler", "Fax"])
            .depends("spooler", &["Fax"])
            .enumdepend("spooler", dep_enum.clone()),
    );
    DevicesModule::with_runner(scm.clone())
        .with_spool_dir(dep.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    assert_eq!(
        scm.net_commands(),
        [
            "net.exe stop Fax",
            "net.exe stop spooler",
            "net.exe start spooler",
            "net.exe start Fax"
        ]
    );
    assert!(scm.runs("spooler") && scm.runs("Fax") && files_in(dep.path()) == Ok(0));

    let dd_sp = Spool::new("dd");
    dd_sp.job("00011.SPL", 3);
    let dd = MockCommandRunner::new();
    dd.add_response("net.exe", ok(""));
    dd.add_response("enumdepend spooler", ok(dep_enum));
    dd.add_response_after(
        "net.exe start spooler",
        "query spooler",
        sp_state("4  RUNNING"),
    );
    dd.add_response_after(
        "net.exe stop spooler",
        "query spooler",
        sp_state("1  STOPPED"),
    );
    dd.add_response("query Fax", ok(sc_query_output("Fax", 1)));
    assert!(
        dm(&dd)
            .with_spool_dir(dd_sp.path().to_path_buf())
            .fix(PRINT_QUEUE_STUCK, None)
            .await
            .is_err()
    );

    // Unreadable dir / won't stop / unreadable state all restart synchronously.
    for (tag, missing, mock, keep) in [
        ("udir", true, sp_repair("1  STOPPED"), 0),
        ("nostop", false, sp_repair("4  RUNNING"), 1),
        (
            "ustate",
            false,
            {
                let x = MockCommandRunner::new();
                x.add_response("net.exe", ok(""));
                x.add_response("enumdepend spooler", ok(enumdepend_spooler()));
                x
            },
            1,
        ),
    ] {
        let s = Spool::new(tag);
        if !missing {
            s.job("00011.SPL", 3);
        }
        let tgt = if missing {
            s.path().join("missing")
        } else {
            s.path().to_path_buf()
        };
        assert!(
            dm(&mock)
                .with_spool_dir(tgt)
                .fix(PRINT_QUEUE_STUCK, None)
                .await
                .is_err()
        );
        assert_eq!(sp_starts(&mock), 1, "{tag}");
        if !missing {
            assert_eq!(files_in(s.path()), Ok(keep), "{tag}");
        }
    }

    // restarting_services(false) does nothing; cancelling mid-stop still restarts spooler.
    let nr = Spool::new("nr");
    nr.job("00011.SPL", 3);
    let nrm = sp_repair("1  STOPPED");
    assert!(
        dm(&nrm)
            .with_spool_dir(nr.path().to_path_buf())
            .restarting_services(false)
            .fix(PRINT_QUEUE_STUCK, None)
            .await
            .is_err()
    );
    assert!(nrm.executed().is_empty() && files_in(nr.path()) == Ok(1));

    let cm = sp_repair("1  STOPPED");
    let cs = Spool::new("cancel");
    cs.job("00011.SPL", 3);
    let rep = DevicesModule::with_runner(Arc::new(StuckAfterStop(cm.clone())))
        .with_spool_dir(cs.path().to_path_buf());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), rep.fix(PRINT_QUEUE_STUCK, None))
            .await
            .is_err()
    );
    settle().await;
    assert_eq!((sp_starts(&cm), files_in(cs.path())), (1, Ok(1)));
}

#[tokio::test]
async fn opengl_scan_unchecked_noop_and_backups() {
    let store = Store::new("devices_gl");
    let broken = pc(&[ICD, ICD_WOW]);
    disable_extras(&broken);
    let broken_reg = InMemoryRegistryStore::new();
    broken_reg.load_reg_query(
        &crate::modules::opengl_driver::test_support::key_query(&[ICD, ICD_WOW]),
        RegView::Default,
    );
    let id = opengl_driver::issue_id(&card());
    assert_eq!(
        dm(&broken)
            .with_registry(Arc::new(broken_reg))
            .with_driver_store(store.store())
            .scan(None)
            .await
            .unwrap()[0]
            .id,
        id
    );

    let clean = pc(&[]);
    disable_extras(&clean);
    let clean_reg = InMemoryRegistryStore::new();
    clean_reg.load_reg_query(
        &crate::modules::opengl_driver::test_support::key_query(&[]),
        RegView::Default,
    );
    let cm = dm(&clean)
        .with_registry(Arc::new(clean_reg.clone()))
        .with_driver_store(store.store());
    cm.not_checked.push("stale");
    assert!(cm.scan(None).await.unwrap().is_empty() && cm.not_checked().is_empty());

    let unread = MockCommandRunner::new();
    unread.set_devices(vec![card()]);
    disable_extras(&unread);
    let unread_reg = InMemoryRegistryStore::new();
    unread_reg.fail_reads_matching(KEY, "err");
    let um = dm(&unread)
        .with_registry(Arc::new(unread_reg))
        .with_driver_store(store.store());
    assert!(um.scan(None).await.unwrap().is_empty() && um.not_checked() == [OPENGL_NOT_CHECKED]);

    let res = dm(&pc(&[]))
        .with_registry(Arc::new(clean_reg))
        .with_driver_store(store.store())
        .repair(&id, None)
        .await;
    assert!(matches!(res, Ok(Repaired::NothingToRemove(_))));
    let mut issue = Issue::new(
        &id,
        "devices",
        "GL",
        "D",
        Severity::Warning,
        RiskScore::High,
        "",
        "",
        "",
        vec![],
    )
    .with_requires_reboot(true);
    issue.record_repair(&res);
    assert!(issue.is_fixed && !issue.is_reboot_pending);

    for bak in [true, false] {
        let m = repairable(&[]);
        let reg = InMemoryRegistryStore::new();
        reg.load_reg_query(
            &crate::modules::opengl_driver::test_support::key_query(&[ICD, ICD_WOW]),
            RegView::Default,
        );
        dm(&m)
            .with_registry(Arc::new(reg.clone()))
            .with_driver_store(store.store())
            .with_backup_dir(store.backups())
            .backing_up_registry(bak)
            .fix(&id, None)
            .await
            .unwrap();
        assert_eq!(reg.recorded_exports().len(), if bak { 2 } else { 0 });
        assert_eq!(reg.recorded_writes().len(), 2);
    }
    assert_eq!(
        RegBackupManager::with_dir(store.backups())
            .list_backups()
            .len(),
        2
    );
}
