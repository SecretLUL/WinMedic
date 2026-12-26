use super::servicing::{prepare_offline_sfc_log, read_verified_sfc_log};
use super::target::{format_root_arg, strip_verbatim_prefix, trim_trailing_separator};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry;
use crate::utils::test_tmp::TempDir;
use std::sync::Mutex;
use std::time::Duration;

const REG_NF: &str = "ERROR: The system was unable to find the specified registry key or value.";
const DISM_CLEAN: &str = "Packages listing:\r\nThe operation completed successfully.\r\n";
const DISM_OK: &str = "No component store corruption detected.";
const BCD_TRAPS: &str = "Windows Boot Loader\r\n-------------------\r\nidentifier              {default}\r\nsafeboot                Minimal\r\nnumproc                 1\r\n";
const BCD_CLEAN: &str =
    "Windows Boot Loader\r\n-------------------\r\nidentifier              {default}\r\n";
const DISM_PKGS: &str = "Packages listing:\r\nPackage Identity : Package_for_RollupFix~amd64~~22621.3007.1.5\r\nState : Install Pending\r\nThe operation completed successfully.\r\n";
const WL_KEY: &str =
    r"HKEY_LOCAL_MACHINE\WinMedicOffline_WL_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

struct Fx {
    dir: TempDir,
    win: PathBuf,
    target: OfflineTarget,
}
impl Fx {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let win = hives(&dir, "Windows");
        std::fs::write(
            dir.create_dir(r"Windows\Logs\CBS").join("CBS.log"),
            b"Info CBS healthy\n",
        )
        .unwrap();
        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        Self { dir, win, target }
    }
    fn cbs(&self, s: &str) {
        std::fs::write(self.win.join(r"Logs\CBS\CBS.log"), s).unwrap();
    }
    fn xml(&self) -> PathBuf {
        let p = self.dir.create_dir(r"Windows\WinSxS").join("pending.xml");
        std::fs::write(&p, b"<PendingTransaction/>").unwrap();
        p
    }
    fn bcd(&self) -> PathBuf {
        let p = self.dir.create_dir(r"EFI\Microsoft\Boot").join("BCD");
        std::fs::write(&p, b"fake-bcd").unwrap();
        p
    }
    fn bdir(&self) -> PathBuf {
        self.dir.join("backups")
    }
    fn md(&self, r: Arc<dyn CommandRunner>) -> OfflineModule {
        OfflineModule::with_runner(self.target.clone(), r, CancellationToken::new())
    }
}
fn hives(d: &TempDir, leaf: &str) -> PathBuf {
    let (w, c) = (
        d.create_dir(leaf),
        d.create_dir(format!(r"{leaf}\System32\config")),
    );
    std::fs::write(c.join("SYSTEM"), b"sys").unwrap();
    std::fs::write(c.join("SOFTWARE"), b"sw").unwrap();
    w
}
fn winre_d() -> OfflineTarget {
    OfflineTarget::from_parts(r"D:\Windows".into(), r"D:\".into(), r"D:\".into())
}
fn rsz(k: &str, n: &str, v: &str) -> CmdOutput {
    CmdOutput::ok(format!("{k}\r\n    {n}    REG_SZ    {v}\r\n"))
}
fn rdw(k: &str, n: &str, h: &str) -> CmdOutput {
    CmdOutput::ok(format!("{k}\r\n    {n}    REG_DWORD    {h}\r\n"))
}
fn defaults(m: &MockCommandRunner) {
    for (p, o) in [
        ("/Get-Packages", DISM_CLEAN),
        ("/CheckHealth", DISM_OK),
        ("/enum {default}", BCD_CLEAN),
        ("reg.exe load ", ""),
        ("reg.exe unload ", ""),
    ] {
        m.add_response(p, CmdOutput::ok(o));
    }
    m.add_response("reg.exe query ", CmdOutput::with_output(1, "", REG_NF));
}
fn sfc_mock(b: &'static [u8]) -> Arc<MockCommandRunner> {
    let m = Arc::new(MockCommandRunner::new());
    m.on_command(move |p, a| {
        if p == "sfc.exe"
            && let Some(l) = a.iter().find_map(|x| x.strip_prefix("/OFFLOGFILE="))
            && !b.is_empty()
        {
            std::fs::write(l, b).unwrap();
        }
        Some(Ok(CmdOutput::ok("The operation completed successfully.")))
    });
    m
}
fn ext_n(d: &Path, e: &str) -> usize {
    std::fs::read_dir(d)
        .unwrap()
        .filter_map(|x| x.ok())
        .filter(|x| x.path().extension().and_then(|s| s.to_str()) == Some(e))
        .count()
}
fn utf16(s: &str) -> Vec<u8> {
    let mut b = vec![0xFF, 0xFE];
    s.encode_utf16()
        .for_each(|u| b.extend_from_slice(&u.to_le_bytes()));
    b
}
fn all_unloaded(ex: &[String], n: usize) {
    let l: Vec<_> = ex
        .iter()
        .filter_map(|c| c.strip_prefix("reg.exe load ")?.split_whitespace().next())
        .collect();
    let u: Vec<_> = ex
        .iter()
        .filter_map(|c| c.strip_prefix("reg.exe unload "))
        .collect();
    assert!(l.len() == n && l == u, "{ex:?}");
}
#[cfg(windows)]
fn mk_junc(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let st = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(st.status.success());
}

struct LoadStall {
    started: tokio::sync::Notify,
    ev: Mutex<Vec<String>>,
}
impl LoadStall {
    fn new() -> Self {
        Self {
            started: Default::default(),
            ev: Default::default(),
        }
    }
    fn by(&self, p: &str) -> Vec<String> {
        self.ev
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.strip_prefix(p).map(str::to_string))
            .collect()
    }
}
#[async_trait::async_trait]
impl CommandRunner for LoadStall {
    async fn run(
        &self,
        p: &str,
        a: &[&str],
        _: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        if p == "reg.exe" {
            let k = a.get(1).copied().unwrap_or_default();
            if a.first() == Some(&"load") {
                self.ev.lock().unwrap().push(format!("load:{k}"));
                self.started.notify_one();
                std::future::pending::<()>().await;
            }
            if a.first() == Some(&"unload") {
                self.ev.lock().unwrap().push(format!("unload:{k}"));
            }
        }
        Ok(CmdOutput::ok(""))
    }
    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        _: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        self.run(p, a, t).await
    }
}

#[test]
fn target_bcd_driver_path_and_profile_guards() {
    let fx = Fx::new("t_ok");
    assert_eq!(
        fx.target.windows_dir,
        trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap())
    );
    let bad = TempDir::new("t_bad");
    for p in [
        bad.join("No"),
        crate::utils::cmd::windows_root(),
        hives(&bad, "Windows.old"),
    ] {
        assert!(OfflineTarget::from_windows_dir(&p).is_err());
    }
    assert_eq!(parse_dism_pending_packages(DISM_PKGS).unwrap().len(), 1);
    assert!(parse_dism_pending_packages("").is_err());

    let live = Path::new(r"C:\Windows");
    let wo = OfflineTarget::from_parts(r"C:\Windows.old".into(), r"C:\".into(), r"C:\".into());
    assert!(matches!(
        discover_offline_bcd_store(&wo, None, live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));
    assert!(is_on_live_system_volume(
        Path::new(r"\\?\C:\Windows.old"),
        live
    ));
    assert!(is_on_live_system_volume(Path::new(r"\\srv\sh\BCD"), live));
    assert!(!is_on_live_system_volume(Path::new(r"Q:\Off"), live));

    let w = PathBuf::from(r"X:\Off");
    assert!(resolve_offline_driver_path(&w, "B", Some(r"system32\drivers\b.sys")).is_some());
    for b in [
        "system32/drivers/../../e.sys",
        r"\\a\s\e.sys",
        "system32/drivers/e.sys:ads",
    ] {
        assert!(resolve_offline_driver_path(&w, "G", Some(b)).is_none());
    }
    let pk = "HKEY_LOCAL_MACHINE\\W\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\A\r\n";
    assert!(detect_offline_bak_profiles(&registry::parse_reg_query(pk)).is_some());
    assert_eq!(format_root_arg(Path::new(r"\\?\D:\")), r"D:\");
    assert_eq!(strip_verbatim_prefix(r"\\?\UNC\s\sh\W"), r"\\s\sh\W");
}

#[cfg(windows)]
#[test]
fn junction_target_and_bcd_guards() {
    let fx = Fx::new("j_ok");
    let ew = trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap());
    let j = fx.dir.join("j_mnt");
    mk_junc(&j, fx.dir.path());
    assert_eq!(
        OfflineTarget::from_windows_dir(&j.join("Windows"))
            .unwrap()
            .windows_dir,
        ew
    );
    let real = fx.dir.create_dir("r");
    std::fs::create_dir_all(real.join("Boot")).unwrap();
    std::fs::write(real.join(r"Boot\BCD"), b"x").unwrap();
    let jl = fx.dir.join("l");
    mk_junc(&jl, &real);
    let t = OfflineTarget::from_parts(jl.join("Windows.old"), jl.clone(), jl.clone());
    let live = std::fs::canonicalize(&real).unwrap();
    assert!(matches!(
        discover_offline_bcd_store(&t, None, &live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));
    assert!(matches!(
        discover_offline_bcd_store(&t, None, Path::new(r"Z:\Live")),
        BcdStoreDiscovery::Found(_)
    ));
}

#[tokio::test]
async fn offline_scan_and_hive_guard_invariants() {
    let fx = Fx::new("scan_all");
    fx.cbs("Info CSI 00000002 [SR] Cannot repair member file [l:10]'kernel.dll'\n");
    let m = Arc::new(MockCommandRunner::new());
    for (pat, k, name, val) in [
        (
            "\\Select /v Current",
            r"HKEY_LOCAL_MACHINE\W_SYSTEM\Select",
            "Current",
            "0x2",
        ),
        (
            "ControlSet002\\Services\\RpcSs /v Start",
            r"HKEY_LOCAL_MACHINE\W_SYSTEM\ControlSet002\Services\RpcSs",
            "Start",
            "0x4",
        ),
        (
            "/v DisableTaskMgr",
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr",
            "0x1",
        ),
        (
            "/v DisableRegistryTools",
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            "0x2",
        ),
    ] {
        m.add_response(pat, rdw(k, name, val));
    }
    m.add_response(
        "/CheckHealth",
        CmdOutput::ok("The component store is repairable."),
    );
    m.add_response(
        "Winlogon /v Shell",
        rsz(
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Shell",
            "cmd.exe",
        ),
    );
    defaults(&m);
    let iss = fx
        .md(m.clone())
        .with_mount_prefix("W")
        .scan(None)
        .await
        .unwrap();
    for id in [
        "offline_dism_corrupt",
        "offline_sfc_corrupt",
        "offline_svc_disabled_rpcss",
        "offline_policy_disable_taskmgr",
        "offline_policy_disable_regedit",
        "offline_winlogon_shell",
    ] {
        assert!(iss.iter().any(|i| i.id == id), "missing {id}");
    }
    all_unloaded(&m.executed(), 2);

    let rl = Arc::new(LoadStall::new());
    let rl2 = rl.clone();
    let t2 = tokio::spawn(async move {
        let sys = Path::new(r"D:\Windows\System32\config\SYSTEM");
        let _ = MountedHiveGuard::load(rl2, "MID_L", sys, false).await;
    });
    tokio::time::timeout(Duration::from_secs(5), rl.started.notified())
        .await
        .unwrap();
    t2.abort();
    let _ = t2.await;
    flush_pending_unloads(Duration::from_secs(5)).await;
    assert!(rl.by("load:").len() == 1 && rl.by("unload:") == rl.by("load:"));
}

#[tokio::test]
async fn offline_scan_fix_and_guards() {
    let ld = TempDir::new("sfc_fx");
    let ok_r = sfc_mock(include_bytes!(
        "../../../tests/fixtures/files/cbs_sfc_scannow_repaired.bin"
    ));
    let md = OfflineModule::with_runner(winre_d(), ok_r, CancellationToken::new())
        .with_sfc_log_dir(ld.path().to_path_buf());
    md.fix("offline_dism_corrupt", None).await.unwrap();
    md.fix("offline_sfc_corrupt", None).await.unwrap();
    assert!(
        md.fix("offline_policy_disable_taskmgr", None)
            .await
            .is_err()
    );

    let fx = Fx::new("pend");
    let xml = fx.xml();
    let rm = Arc::new(MockCommandRunner::new());
    let xd = xml.clone();
    rm.on_command(move |pr, a| {
        (pr == "dism.exe" && a.contains(&"/RevertPendingActions")).then(|| {
            let _ = std::fs::remove_file(&xd);
            Ok(CmdOutput::ok("The operation completed successfully."))
        })
    });
    rm.add_response("/Get-Packages", CmdOutput::ok(DISM_CLEAN));
    fx.md(rm)
        .fix(OFFLINE_PENDING_UPDATES_ID, None)
        .await
        .unwrap();
    assert!(!xml.exists());

    fx.bcd();
    let bd = fx.bdir();
    let fm = Arc::new(MockCommandRunner::new());
    fm.add_sequence(
        "/enum {default}",
        [Ok(CmdOutput::ok(BCD_TRAPS)), Ok(CmdOutput::ok(BCD_CLEAN))],
    );
    fm.add_response("/deletevalue {default} safeboot", CmdOutput::ok(""));
    fx.md(fm)
        .with_backup_dir(bd.clone())
        .backing_up_registry(true)
        .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
        .await
        .unwrap();
    assert_eq!(ext_n(&bd, "bcd"), 1);

    let gm = Arc::new(MockCommandRunner::new());
    defaults(&gm);
    let live_md = fx
        .md(gm.clone())
        .with_live_windows_root(fx.dir.join("Live"));
    assert!(live_md.fix(OFFLINE_BCD_SAFEBOOT_ID, None).await.is_err());
    assert!(!gm.executed().iter().any(|c| c.starts_with("bcdedit.exe")));

    let m = Arc::new(MockCommandRunner::new());
    let reg = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{WL_KEY}]\r\n\"Shell\"=\"cmd.exe\"\r\n"
    );
    m.add_written_file("reg.exe export ", 2, utf16(&reg));
    m.add_response("reg.exe export ", CmdOutput::ok(""));
    m.add_response("reg.exe add ", CmdOutput::ok(""));
    m.add_response("Winlogon /v Shell", rsz(WL_KEY, "Shell", "cmd.exe"));
    m.add_response_after(
        "reg.exe add ",
        "Winlogon /v Shell",
        rsz(WL_KEY, "Shell", DEFAULT_WINLOGON_SHELL),
    );
    defaults(&m);
    let wl_md = fx
        .md(m.clone())
        .with_mount_prefix("WinMedicOffline_WL")
        .with_backup_dir(bd.clone())
        .backing_up_registry(true);
    wl_md.fix(OFFLINE_WINLOGON_SHELL_ID, None).await.unwrap();
    all_unloaded(&m.executed(), 1);
    assert_eq!(ext_n(&bd, "reg"), 1);

    let mf = Arc::new(MockCommandRunner::new());
    mf.add_response("Winlogon /v Shell", rsz(WL_KEY, "Shell", "evil.exe"));
    mf.add_response("reg.exe export ", CmdOutput::failed(1, "denied"));
    defaults(&mf);
    let wl_f = fx
        .md(mf.clone())
        .with_mount_prefix("WinMedicOffline_WL")
        .with_backup_dir(bd)
        .backing_up_registry(true);
    assert!(wl_f.fix(OFFLINE_WINLOGON_SHELL_ID, None).await.is_err());
    assert!(!mf.executed().iter().any(|c| c.starts_with("reg.exe add ")));
    all_unloaded(&mf.executed(), 1);

    #[cfg(windows)]
    {
        let (real, j) = (ld.create_dir("r"), ld.join("j"));
        mk_junc(&j, &real);
        let r1 = sfc_mock(&[]);
        assert!(
            OfflineModule::with_runner(winre_d(), r1.clone(), CancellationToken::new())
                .with_sfc_log_dir(j.clone())
                .fix("offline_sfc_corrupt", None)
                .await
                .is_err()
        );
        assert!(
            r1.executed().is_empty()
                && read_verified_sfc_log(&j.join("sfc.log"), false).is_err()
                && prepare_offline_sfc_log(&j.join("n"), false).is_err()
        );
    }
}
