use super::*;
use crate::modules::opengl_driver::test_support::{ICD, ICD_WOW, KEY, Store, card, repairable};
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::service::test_support::{ServiceManager, enumdepend_spooler};
use crate::utils::test_tmp::TempDir;

const RESTART_DENIED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_denied_de.bin");
const RESTARTED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_restart_device_no_driver_elevated_de.bin");
const SCANNED: &[u8] =
    include_bytes!("../../tests/fixtures/console/pnputil_scan_devices_elevated_de.bin");
const WU_POL: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");
const QC_SP: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_spooler.bin");
const Q_SP: &[u8] = include_bytes!("../../tests/fixtures/console/sc_query_spooler.bin");
const BRIO: &str = r"USB\VID_046D&PID_0943&MI_05\9&B24F85A&0&0005";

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
fn brio(c: u32) -> Device {
    dev(c, "Image", BRIO, "Brio 500")
}
fn bid(c: u32) -> String {
    brio(c).finding_id().unwrap()
}
fn dm(m: &MockCommandRunner) -> DevicesModule {
    DevicesModule::with_runner(Arc::new(m.clone()))
}
fn sp_st(s: &str) -> CmdOutput {
    CmdOutput::ok(decode_output(Q_SP).replace("4  RUNNING", s))
}
fn starts(m: &MockCommandRunner) -> usize {
    m.executed()
        .iter()
        .filter(|c| c.as_str() == "net.exe start spooler")
        .count()
}
fn sp_rep(before: &str) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("net.exe", CmdOutput::ok(""));
    m.add_response("enumdepend spooler", CmdOutput::ok(enumdepend_spooler()));
    m.add_response("query spooler", sp_st(before));
    m.add_response_after("net.exe start", "query spooler", sp_st("4  RUNNING"));
    m
}
fn job(d: &TempDir, name: &str, h: u64) {
    let p = d.write_file(name, b"j");
    let t = std::time::SystemTime::now() - Duration::from_secs(h * 3600);
    std::fs::File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(t)
        .unwrap();
}
struct Stuck(MockCommandRunner);
#[async_trait::async_trait]
impl CommandRunner for Stuck {
    async fn run(
        &self,
        p: &str,
        a: &[&str],
        t: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        if self
            .0
            .executed()
            .iter()
            .any(|c| c == "net.exe stop spooler")
            && a.first() == Some(&"query")
        {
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
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        self.0.run_streaming(p, a, tx, t).await
    }
}

#[tokio::test]
async fn remedy_wu_policy_and_pnputil_readback() {
    for (codes, w) in [
        (&[0u32, 22, 47][..], Remedy::None),
        (&[28][..], Remedy::FindDriver),
        (&[14, 52][..], Remedy::Advice),
        (&[10, 43][..], Remedy::Restart),
    ] {
        for &c in codes {
            assert_eq!(remedy(c), w);
        }
    }
    let m = MockCommandRunner::new();
    m.set_devices(vec![brio(43), dev(28, "", r"ACPI\AMDI0204\0", "")]);
    let wu = InMemoryRegistryStore::new();
    wu.load_reg_query(&decode_output(WU_POL), RegView::Default);
    let pol = dm(&m).with_registry(Arc::new(wu)).scan(None).await.unwrap();
    let has = |id: &str| {
        pol.iter()
            .find(|i| i.id.starts_with(id))
            .unwrap()
            .advice_only
    };
    assert!(has(DRIVERS_EXCLUDED_ID) && has(NO_DRIVER_ID) && !has(&bid(43)));

    for (pnp, after, ok) in [
        (RESTARTED, vec![brio(0)], true),
        (RESTART_DENIED, vec![brio(43)], false),
    ] {
        let rm = MockCommandRunner::new();
        rm.set_devices(vec![brio(43)]);
        rm.add_response(
            "pnputil.exe /restart-device",
            CmdOutput::ok(decode_output(pnp)),
        );
        rm.set_devices_after("/restart-device", after);
        assert_eq!(dm(&rm).fix(&bid(43), None).await.is_ok(), ok);
    }
    let fm = MockCommandRunner::new();
    fm.set_devices(vec![brio(28)]);
    fm.add_response(
        "pnputil.exe /scan-devices",
        CmdOutput::ok(decode_output(SCANNED)),
    );
    fm.set_devices_after("/scan-devices", vec![brio(0)]);
    assert!(dm(&fm).fix(&bid(28), None).await.is_ok());

    let st = Store::new("dev_old");
    let om = MockCommandRunner::new();
    om.set_devices(vec![brio(43), card()]);
    let r = InMemoryRegistryStore::new();
    r.insert_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuild",
        "18363",
    );
    let q = crate::modules::opengl_driver::test_support::key_query(&[ICD, ICD_WOW]);
    r.load_reg_query(&q, RegView::Default);
    let io = dm(&om)
        .with_registry(Arc::new(r))
        .with_driver_store(st.store())
        .scan(None)
        .await
        .unwrap();
    let gl = opengl_driver::issue_id(&card());
    assert!(io.iter().find(|i| i.id == bid(43)).unwrap().advice_only);
    assert!(!io.iter().find(|i| i.id == gl).unwrap().advice_only);
}

#[tokio::test]
async fn spooler_dependents_cancel_and_opengl_backups() {
    let sp = TempDir::new("sp_ok");
    job(&sp, "00012.SPL", 0);
    assert_eq!(stuck_print_jobs(sp.path()), Ok(0));
    job(&sp, "00011.SPL", 2);
    assert_eq!(stuck_print_jobs(sp.path()), Ok(1));
    let m = sp_rep("1  STOPPED");
    dm(&m)
        .with_spool_dir(sp.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    assert_eq!((files_in(sp.path()), starts(&m)), (Ok(0), 1));

    let dep = TempDir::new("sp_dep");
    job(&dep, "00011.SPL", 3);
    let ed = enumdepend_spooler().replace("1  STOPPED", "4  RUNNING");
    let scm = Arc::new(
        ServiceManager::running(&["spooler", "Fax"])
            .depends("spooler", &["Fax"])
            .enumdepend("spooler", ed),
    );
    DevicesModule::with_runner(scm.clone())
        .with_spool_dir(dep.path().to_path_buf())
        .fix(PRINT_QUEUE_STUCK, None)
        .await
        .unwrap();
    assert_eq!(scm.net_commands().len(), 4);

    // Zone A: cancelling mid-stop still restarts spooler and leaves queue intact.
    let cm = sp_rep("1  STOPPED");
    let cs = TempDir::new("sp_can");
    job(&cs, "00011.SPL", 3);
    let rep = DevicesModule::with_runner(Arc::new(Stuck(cm.clone())))
        .with_spool_dir(cs.path().to_path_buf());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), rep.fix(PRINT_QUEUE_STUCK, None))
            .await
            .is_err()
    );
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!((starts(&cm), files_in(cs.path())), (1, Ok(1)));

    let um = MockCommandRunner::new();
    um.set_devices(vec![card()]);
    let off = decode_output(QC_SP).replace("2   AUTO_START", "4   DISABLED");
    for s in ["Audiosrv", "AudioEndpointBuilder"] {
        um.add_response(format!("qc {s}"), CmdOutput::ok(off.clone()));
    }
    um.add_response(r"Khronos\Vulkan\Drivers", CmdOutput::failed(1, "e"));
    um.add_response("qc spooler", CmdOutput::ok(decode_output(QC_SP)));
    um.add_response("query spooler", sp_st("4  RUNNING"));
    let st = Store::new("dev_gl");
    let ur = InMemoryRegistryStore::new();
    ur.fail_reads_matching(KEY, "e");
    let umod = dm(&um)
        .with_registry(Arc::new(ur))
        .with_driver_store(st.store())
        .with_spool_dir(sp.path().join("missing"));
    assert!(umod.scan(None).await.unwrap().is_empty() && umod.not_checked().len() == 2);

    let id = opengl_driver::issue_id(&card());
    for bak in [true, false] {
        let reg = InMemoryRegistryStore::new();
        let q = crate::modules::opengl_driver::test_support::key_query(&[ICD, ICD_WOW]);
        reg.load_reg_query(&q, RegView::Default);
        let md = dm(&repairable(&[]))
            .with_registry(Arc::new(reg.clone()))
            .with_driver_store(st.store());
        md.with_backup_dir(st.backups())
            .backing_up_registry(bak)
            .fix(&id, None)
            .await
            .unwrap();
        assert_eq!(reg.recorded_exports().len(), if bak { 2 } else { 0 });
    }
}
