use super::servicing::{
    default_offline_sfc_log_dir, prepare_offline_sfc_log, read_verified_sfc_log,
};
use super::target::{format_root_arg, strip_verbatim_prefix, trim_trailing_separator};
use super::*;
use crate::engine::issue::{BY_HAND, RepairPhase, RiskScore, Severity};
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry;
use crate::utils::test_tmp::TempDir;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

const REG_NF: &str = "ERROR: The system was unable to find the specified registry key or value.";
const DISM_CLEAN: &str = "Packages listing:\r\nThe operation completed successfully.\r\n";
const DISM_OK: &str = "No component store corruption detected.";
// Constructed bcdedit /enum {default} samples (live capture requires elevation).
const BCD_TRAPS: &str = "Windows Boot Loader\r\n-------------------\r\nidentifier              {default}\r\nsafeboot                Minimal\r\nnumproc                 1\r\ntruncatememory          0x10000000\r\nremovememory            1024\r\n";
const BCD_CLEAN: &str =
    "Windows Boot Loader\r\n-------------------\r\nidentifier              {default}\r\n";
const DISM_PKGS: &str = "Packages listing:\r\nPackage Identity : Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.3007.1.5\r\nState : Install Pending\r\nPackage Identity : Package_for_KB5034441~31bf3856ad364e35~amd64~~22621.1.1.0\r\nState : Uninstall Pending\r\nPackage Identity : LangPack~amd64~en-US\r\nState : Installed\r\nThe operation completed successfully.\r\n";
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
    fn drivers(&self, ns: &[&str]) {
        let d = self.dir.create_dir(r"Windows\System32\drivers");
        for n in ns {
            std::fs::write(d.join(n), b"sys").unwrap();
        }
    }
    fn bdir(&self) -> PathBuf {
        self.dir.join("backups")
    }
    fn md(&self, r: Arc<dyn CommandRunner>) -> OfflineModule {
        OfflineModule::with_runner(self.target.clone(), r, CancellationToken::new())
    }
}

fn hives(d: &TempDir, leaf: &str) -> PathBuf {
    let w = d.create_dir(leaf);
    let c = d.create_dir(format!(r"{leaf}\System32\config"));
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
    m.add_response("/Get-Packages", CmdOutput::ok(DISM_CLEAN));
    m.add_response("/CheckHealth", CmdOutput::ok(DISM_OK));
    m.add_response("/enum {default}", CmdOutput::ok(BCD_CLEAN));
    m.add_response("reg.exe load ", CmdOutput::ok(""));
    m.add_response("reg.exe unload ", CmdOutput::ok(""));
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
fn arg(c: &str, f: &str) -> bool {
    c.split_whitespace().any(|t| t == f)
}
fn pre(cs: &[String], p: &str) -> bool {
    cs.iter().any(|c| c.starts_with(p))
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
fn hive_mock() -> Arc<MockCommandRunner> {
    let m = Arc::new(MockCommandRunner::new());
    m.add_response("reg.exe load ", CmdOutput::ok(""));
    m.add_response("reg.exe unload ", CmdOutput::ok(""));
    m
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

enum Stall {
    Load,
    Unload1,
    Add,
    Gated,
}
struct RegRunner {
    mode: Stall,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    unloads: AtomicUsize,
    ev: Arc<Mutex<Vec<String>>>,
}
impl RegRunner {
    fn new(mode: Stall) -> Self {
        Self {
            mode,
            started: Default::default(),
            release: Default::default(),
            unloads: Default::default(),
            ev: Default::default(),
        }
    }
    fn ev(&self) -> Vec<String> {
        self.ev.lock().unwrap().clone()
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
impl CommandRunner for RegRunner {
    async fn run(&self, p: &str, a: &[&str], _: Duration) -> Result<CmdOutput, String> {
        if p == "reg.exe" {
            match a.first().copied() {
                Some("load") => {
                    self.ev
                        .lock()
                        .unwrap()
                        .push(format!("load:{}", a.get(1).copied().unwrap_or_default()));
                    if matches!(self.mode, Stall::Load) {
                        self.started.notify_one();
                        std::future::pending::<()>().await;
                    }
                }
                Some("query") => {
                    let k = a.get(1).copied().unwrap_or_default().replacen(
                        "HKLM\\",
                        "HKEY_LOCAL_MACHINE\\",
                        1,
                    );
                    self.ev.lock().unwrap().push("query".into());
                    return Ok(rsz(&k, "Shell", "cmd.exe"));
                }
                Some("add") if matches!(self.mode, Stall::Add) => {
                    struct Rec(Arc<Mutex<Vec<String>>>);
                    impl Drop for Rec {
                        fn drop(&mut self) {
                            self.0.lock().unwrap().push("add_dropped".into());
                        }
                    }
                    self.ev.lock().unwrap().push("add_started".into());
                    let _r = Rec(self.ev.clone());
                    self.started.notify_one();
                    std::future::pending::<()>().await;
                }
                Some("unload") => {
                    let k = a.get(1).copied().unwrap_or_default();
                    if matches!(self.mode, Stall::Unload1)
                        && self.unloads.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        std::future::pending::<()>().await;
                    }
                    if matches!(self.mode, Stall::Gated) {
                        let w = self.release.notified();
                        tokio::pin!(w);
                        w.as_mut().enable();
                        self.started.notify_one();
                        w.await;
                    }
                    self.ev.lock().unwrap().push(format!("unload:{k}"));
                }
                _ => {}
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
    ) -> Result<CmdOutput, String> {
        self.run(p, a, t).await
    }
}

#[test]
fn target_dism_and_bcd_guards() {
    let fx = Fx::new("t_ok");
    let ew = trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap());
    let er = ew.parent().unwrap().to_path_buf();
    assert_eq!((&fx.target.windows_dir, &fx.target.image_root), (&ew, &er));
    let wr = OfflineTarget::from_parts(r"D:\Windows\".into(), r"D:".into(), r"D:\".into());
    assert_eq!(
        (
            wr.windows_dir_arg().as_str(),
            wr.image_root_arg().as_str(),
            wr.boot_dir_arg().as_str()
        ),
        (r"D:\Windows", r"D:\", r"D:\")
    );

    let bad = TempDir::new("t_bad");
    for p in [
        bad.join("No"),
        bad.create_dir(r"inc\Windows"),
        crate::utils::cmd::windows_root(),
        hives(&bad, "Windows.old"),
        hives(&bad, "BackupOS"),
        bad.path().to_path_buf(),
    ] {
        assert!(OfflineTarget::from_windows_dir(&p).is_err(), "{p:?}");
    }
    let up = TempDir::new("t_up");
    assert!(OfflineTarget::from_windows_dir(&hives(&up, "WINDOWS")).is_ok());
    assert!(
        OfflineTarget::from_windows_dir_against(&hives(&bad, "Windows"), &bad.join("WinNT"))
            .is_err()
    );

    let pk = parse_dism_pending_packages(DISM_PKGS).unwrap();
    assert_eq!(pk.len(), 2);
    assert_eq!(
        (pk[0].state.as_str(), pk[1].state.as_str()),
        ("Install Pending", "Uninstall Pending")
    );
    let tbl = "Package Identity | State | Type | Time\r\n---\r\nBad | Install Failed | U | \r\nGood | Installed | U | 2026\r\n";
    assert_eq!(
        parse_dism_pending_packages(tbl).unwrap()[0].state,
        "Install Failed"
    );
    assert!(
        parse_dism_pending_packages("").is_err()
            && parse_dism_pending_packages("Error: 740").is_err()
    );
    assert!(dism_revert_deferred_to_boot(
        "will be reverted after the next boot."
    ));
    assert!(!dism_revert_deferred_to_boot(
        "The operation completed successfully."
    ));

    let live = Path::new(r"C:\Windows");
    let wo = OfflineTarget::from_parts(r"C:\Windows.old".into(), r"C:\".into(), r"C:\".into());
    assert_eq!(
        discover_offline_bcd_store(&wo, None, live),
        BcdStoreDiscovery::SkippedLiveVolume(r"C:\".into())
    );
    assert!(is_winre_ramdisk_path(Path::new(r"X:\b")));
    assert!(!is_winre_ramdisk_path(Path::new(r"C:\b")));
    for (c, e) in [
        (r"C:\Windows.old", true),
        (r"\\?\C:\Windows.old", true),
        (r"\\.\c:\Boot\BCD", true),
        (r"\", true),
        (".", true),
        (r"\Nope", true),
        (
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Boot\BCD",
            true,
        ),
        (r"\\srv\sh\BCD", true),
        (r"Q:\Off", false),
        (r"\\.\Q:\Off\Boot\BCD", false),
    ] {
        assert_eq!(is_on_live_system_volume(Path::new(c), live), e, "{c}");
    }
    assert!(is_on_live_system_volume(
        Path::new(r"D:\BCD"),
        Path::new(r"\NoLive")
    ));
    for (w, r) in [(r"\\.\C:\Windows.old", r"\\.\C:\"), (r"\Windows.old", r"\")] {
        let t = OfflineTarget::from_parts(w.into(), r.into(), r.into());
        assert!(matches!(
            discover_offline_bcd_store(&t, None, live),
            BcdStoreDiscovery::SkippedLiveVolume(_)
        ));
    }
}

#[cfg(windows)]
#[test]
fn junction_target_and_bcd_guards() {
    let fx = Fx::new("j_ok");
    let ew = trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap());
    let dev =
        OfflineTarget::from_windows_dir(&PathBuf::from(format!(r"\\.\{}", ew.display()))).unwrap();
    assert_eq!(dev.windows_dir, ew);
    let j = fx.dir.join("j_mnt");
    mk_junc(&j, fx.dir.path());
    assert_eq!(
        OfflineTarget::from_windows_dir(&j.join("Windows"))
            .unwrap()
            .windows_dir,
        ew
    );

    let d = TempDir::new("j_bcd");
    let real = d.create_dir("r");
    std::fs::create_dir_all(real.join("Boot")).unwrap();
    std::fs::write(real.join(r"Boot\BCD"), b"x").unwrap();
    let jl = d.join("l");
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

#[test]
fn driver_path_and_profile_wrappers() {
    let w = PathBuf::from(r"X:\Off");
    for (s, i, e) in [
        (
            "B",
            Some(r"system32\drivers\b.sys"),
            Some(w.join(r"System32\drivers\b.sys")),
        ),
        (
            "B",
            Some(r"\SystemRoot\System32\drivers\s\b.sys"),
            Some(w.join(r"System32\drivers\s\b.sys")),
        ),
        (
            "B",
            Some(r"\??\C:\Windows\System32\drivers\b.sys"),
            Some(w.join(r"System32\drivers\b.sys")),
        ),
        ("Def", None, Some(w.join(r"System32\drivers\Def.sys"))),
        (
            "ia",
            Some(r"System32\DriverStore\FileRepository\x\a.sys"),
            Some(w.join(r"System32\DriverStore\FileRepository\x\a.sys")),
        ),
        (
            "G",
            Some("system32/drivers/s/g.sys"),
            Some(w.join(r"System32\drivers\s\g.sys")),
        ),
        ("E", Some(r"system32\drivers\..\..\e.sys"), None),
        ("N", Some(r"system32\drivers\f.dll"), None),
    ] {
        assert_eq!(resolve_offline_driver_path(&w, s, i), e);
    }
    for b in [
        "//a/s/e", "/e", "../e", r"s\e", "..", ".", "", "C:e", "b\0n", " x",
    ] {
        assert!(resolve_offline_driver_path(&w, b, None).is_none());
        assert!(resolve_offline_driver_path(&w, b, Some(r"system32\drivers\ok.sys")).is_none());
    }
    for b in [
        "system32/drivers/../../e.sys",
        "system32/drivers/./e.sys",
        "//a/s/e.sys",
        r"\\a\s\e.sys",
        r"\??\UNC\a\s\e.sys",
        r"\\.\C:\e.sys",
        "system32/drivers/e.sys:ads",
        "system32/drivers/e\0.sys",
    ] {
        assert!(resolve_offline_driver_path(&w, "G", Some(b)).is_none());
    }

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let (rec, old) = (
        now - Duration::from_secs(2 * 86_400),
        now - Duration::from_secs(10 * 86_400),
    );
    let dump = "HKEY_LOCAL_MACHINE\\T\\S\\Bad\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x1\r\n    ImagePath    REG_EXPAND_SZ    system32\\drivers\\bad.sys\r\n\r\nHKEY_LOCAL_MACHINE\\T\\S\\Old\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x1\r\n    ImagePath    REG_EXPAND_SZ    system32\\drivers\\old.sys\r\n\r\nHKEY_LOCAL_MACHINE\\T\\S\\NTFS\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x2\r\n    ImagePath    REG_EXPAND_SZ    system32\\drivers\\ntfs.sys\r\n\r\nHKEY_LOCAL_MACHINE\\T\\S\\//atk/e\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x1\r\n\r\nHKEY_LOCAL_MACHINE\\T\\S\\Trav\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x1\r\n    ImagePath    REG_EXPAND_SZ    system32/drivers/../../e.sys\r\n";
    let probed = Mutex::new(Vec::<PathBuf>::new());
    let mt = |p: &Path| {
        probed.lock().unwrap().push(p.to_path_buf());
        match p.file_name()?.to_str()? {
            "bad.sys" | "ntfs.sys" => Some(rec),
            "old.sys" => Some(old),
            _ => None,
        }
    };
    let h = find_recent_boot_drivers(&registry::parse_reg_query(dump), r"HKLM\T\S", &w, now, &mt);
    assert!(h.len() == 1 && h[0].service_name == "Bad" && h[0].file_name == "bad.sys");
    // mtime_fn must never be called on UNC or traversed paths.
    assert!(
        !probed
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.to_string_lossy().contains("atk") || p.to_string_lossy().contains("e.sys"))
    );

    let pk = |s: &str| {
        format!(
            "HKEY_LOCAL_MACHINE\\W\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{s}\r\n"
        )
    };
    for (raw, n) in [
        (
            format!(
                "{}    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\A\r\n",
                pk("S-1")
            ),
            0,
        ),
        (
            format!(
                "{}    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\A\r\n",
                pk("S-1.bak")
            ),
            1,
        ),
        (
            format!(
                "{}    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.X\r\n",
                pk("S-1")
            ),
            1,
        ),
        (
            format!(
                "{}    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\B\r\n    State    REG_DWORD    0x800\r\n",
                pk("S-2")
            ),
            1,
        ),
    ] {
        assert_eq!(
            detect_offline_bak_profiles(&registry::parse_reg_query(&raw))
                .map_or(0, |o| o.lines().count()),
            n
        );
    }
}

#[tokio::test]
async fn offline_scan_all_findings() {
    let fx = Fx::new("scan_all");
    fx.cbs("Info CSI 00000002 [SR] Cannot repair member file [l:10]'kernel.dll'\n");
    let m = Arc::new(MockCommandRunner::new());
    m.add_response(
        "/CheckHealth",
        CmdOutput::ok("The component store is repairable."),
    );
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
            "ControlSet002\\Services\\wuauserv /v Start",
            r"HKEY_LOCAL_MACHINE\W_SYSTEM\ControlSet002\Services\wuauserv",
            "Start",
            "0x4",
        ),
        (
            "/v DisableTaskMgr",
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr",
            "0x1",
        ),
        // DisableRegistryTools = 2 must be detected offline identically to online.
        (
            "/v DisableRegistryTools",
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            "0x2",
        ),
        (
            "/v DisableAntiSpyware",
            r"HKEY_LOCAL_MACHINE\W_SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            "0x1",
        ),
    ] {
        m.add_response(pat, rdw(k, name, val));
    }
    m.add_response("ProfileList /s", CmdOutput::ok("HKEY_LOCAL_MACHINE\\W_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\U\r\n"));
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
        "offline_svc_disabled_wuauserv",
        "offline_policy_disable_taskmgr",
        "offline_policy_disable_regedit",
        "offline_policy_defender_disabled",
        "offline_profile_bak_temp",
        "offline_winlogon_shell",
    ] {
        assert!(iss.iter().any(|i| i.id == id), "missing {id}");
    }
    all_unloaded(&m.executed(), 2);
}

#[tokio::test]
async fn hive_guard_and_flush_invariants() {
    let sys = Path::new(r"D:\Windows\System32\config\SYSTEM");
    let sw = Path::new(r"D:\Windows\System32\config\SOFTWARE");
    let t5 = Duration::from_secs(5);
    let m = hive_mock();
    let k = MountedHiveGuard::load(m.clone(), "DROP", sys, false)
        .await
        .unwrap()
        .mount_key()
        .to_string();
    flush_pending_unloads(t5).await;
    assert!(
        m.executed()
            .iter()
            .any(|c| c == &format!("reg.exe unload {k}"))
    );

    let ru = Arc::new(RegRunner::new(Stall::Unload1));
    let g = MountedHiveGuard::load(ru.clone(), "MID_U", sys, false)
        .await
        .unwrap();
    let mk = g.mount_key().to_string();
    let t = tokio::spawn(async move {
        let _ = g.unload().await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    t.abort();
    let _ = t.await;
    flush_pending_unloads(t5).await;
    assert_eq!(ru.by("unload:"), vec![mk]);

    let rl = Arc::new(RegRunner::new(Stall::Load));
    let rl2 = rl.clone();
    let t2 = tokio::spawn(async move {
        let _ = MountedHiveGuard::load(rl2, "MID_L", sys, false).await;
    });
    tokio::time::timeout(t5, rl.started.notified())
        .await
        .unwrap();
    t2.abort();
    let _ = t2.await;
    flush_pending_unloads(t5).await;
    assert!(rl.by("load:").len() == 1 && rl.by("unload:") == rl.by("load:"));

    for is_err in [false, true] {
        let mf = Arc::new(MockCommandRunner::new());
        if is_err {
            mf.add_error("reg.exe load ", "spawn");
        } else {
            mf.add_response("reg.exe load ", CmdOutput::failed(1, "denied"));
        }
        assert!(
            MountedHiveGuard::load(mf.clone(), "F", sys, false)
                .await
                .is_err()
        );
        flush_pending_unloads(t5).await;
        assert!(!pre(&mf.executed(), "reg.exe unload "));
    }

    // Concurrent flush waits and survives short timeout.
    let rg = Arc::new(RegRunner::new(Stall::Gated));
    let gk = MountedHiveGuard::load(rg.clone(), "G", sw, false)
        .await
        .unwrap()
        .mount_key()
        .to_string();
    tokio::time::timeout(t5, rg.started.notified())
        .await
        .unwrap();
    flush_pending_unloads(Duration::from_millis(20)).await;
    assert!(rg.by("unload:").is_empty());
    let f1 = tokio::spawn(flush_pending_unloads(t5));
    let f2 = tokio::spawn(flush_pending_unloads(t5));
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!f1.is_finished() && !f2.is_finished());
    rg.release.notify_waiters();
    tokio::time::timeout(t5, async {
        f1.await.unwrap();
        f2.await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(rg.by("unload:"), vec![gk]);
}

#[tokio::test]
async fn sfc_dism_and_pending_updates() {
    let ld = TempDir::new("sfc_fx");
    let ok_r = sfc_mock(include_bytes!(
        "../../../tests/fixtures/files/cbs_sfc_scannow_repaired.bin"
    ));
    let md = OfflineModule::with_runner(winre_d(), ok_r.clone(), CancellationToken::new())
        .with_sfc_log_dir(ld.path().to_path_buf());
    md.fix("offline_dism_corrupt", None).await.unwrap();
    md.fix("offline_sfc_corrupt", None).await.unwrap();
    assert!(
        md.fix("offline_policy_disable_taskmgr", None)
            .await
            .is_err()
    );
    assert!(md.fix("offline_recent_boot_drivers", None).await.is_err());
    let ex = ok_r.executed();
    assert_eq!(
        ex[0],
        r"dism.exe /English /Image:D:\ /Cleanup-Image /RestoreHealth"
    );
    assert!(
        ex[1].starts_with(r"sfc.exe /SCANNOW /OFFBOOTDIR=D:\ /OFFWINDIR=D:\Windows /OFFLOGFILE=")
    );
    for b in [
        include_bytes!("../../../tests/fixtures/files/cbs_sfc_verifyonly_found_damage.bin")
            .as_slice(),
        &[][..],
    ] {
        let r = sfc_mock(b);
        assert!(
            OfflineModule::with_runner(winre_d(), r.clone(), CancellationToken::new())
                .with_sfc_log_dir(ld.path().to_path_buf())
                .fix("offline_sfc_corrupt", None)
                .await
                .is_err()
        );
        assert!(pre(&r.executed(), "sfc.exe /SCANNOW "));
    }

    let fx = Fx::new("pend");
    let xml = fx.xml();
    let m = Arc::new(MockCommandRunner::new());
    m.add_response(
        "/Get-Packages",
        CmdOutput::with_output(crate::modules::DISM_DONE_RESTART_PENDING, DISM_PKGS, ""),
    );
    defaults(&m);
    let iss = fx.md(m.clone()).scan(None).await.unwrap();
    let p = iss
        .iter()
        .find(|i| i.id == OFFLINE_PENDING_UPDATES_ID)
        .unwrap();
    assert_eq!(
        (
            p.severity,
            p.risk_score,
            p.is_selected,
            p.effective_repair_phase()
        ),
        (
            Severity::Critical,
            RiskScore::High,
            false,
            RepairPhase::ComponentStore
        )
    );
    let gp = m
        .executed()
        .into_iter()
        .find(|c| arg(c, "/Get-Packages"))
        .unwrap();
    assert!(arg(&gp, "/English") && arg(&gp, "/NoRestart"));

    let fm = Arc::new(MockCommandRunner::new());
    fm.add_response(
        "/RevertPendingActions",
        CmdOutput::ok("The operation completed successfully."),
    );
    assert!(
        fx.md(fm)
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .is_err()
            && xml.exists()
    );
    for (stuck, exp_ok) in [(true, false), (false, true)] {
        std::fs::write(&xml, b"<PendingTransaction/>").unwrap();
        let rm = Arc::new(MockCommandRunner::new());
        let xd = xml.clone();
        rm.on_command(move |pr, a| {
            if pr == "dism.exe" && a.contains(&"/RevertPendingActions") {
                let _ = std::fs::remove_file(&xd);
                return Some(Ok(CmdOutput::ok("The operation completed successfully.")));
            }
            None
        });
        rm.add_response(
            "/Get-Packages",
            CmdOutput::ok(if stuck { DISM_PKGS } else { DISM_CLEAN }),
        );
        assert_eq!(
            fx.md(rm.clone())
                .fix(OFFLINE_PENDING_UPDATES_ID, None)
                .await
                .is_ok(),
            exp_ok
        );
        assert!(!xml.exists());
        let ex = rm.executed();
        assert!(ex.iter().any(|c| arg(c, "/Get-Packages")));
        if exp_ok {
            let rv = ex.iter().find(|c| arg(c, "/RevertPendingActions")).unwrap();
            assert!(arg(rv, "/English") && arg(rv, "/NoRestart"));
        }
    }
    for out in [
        CmdOutput::ok("will be reverted after the next boot."),
        CmdOutput::with_output(crate::modules::DISM_DONE_RESTART_PENDING, "ok", ""),
    ] {
        std::fs::write(&xml, b"<PendingTransaction/>").unwrap();
        let dm = Arc::new(MockCommandRunner::new());
        dm.add_response("/RevertPendingActions", out);
        dm.add_response("/Get-Packages", CmdOutput::ok(DISM_PKGS));
        fx.md(dm)
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .unwrap();
        assert!(xml.exists());
    }
    let fx2 = Fx::new("pend_nc");
    fx2.bcd();
    let um = Arc::new(MockCommandRunner::new());
    um.add_response("/Get-Packages", CmdOutput::failed(740, "740"));
    defaults(&um);
    let umd = fx2.md(um);
    assert!(
        !umd.scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == OFFLINE_PENDING_UPDATES_ID)
    );
    assert_eq!(umd.not_checked().len(), 1);
}

#[tokio::test]
async fn offline_bcd_rescue_and_live_guard() {
    let fx = Fx::new("bcd");
    let bcd = fx.bcd();
    let bd = fx.bdir();
    let m = Arc::new(MockCommandRunner::new());
    m.add_response("/enum {default}", CmdOutput::ok(BCD_TRAPS));
    defaults(&m);
    let iss = fx
        .md(m)
        .with_backup_dir(bd.clone())
        .scan(None)
        .await
        .unwrap();
    for id in [
        OFFLINE_BCD_SAFEBOOT_ID,
        OFFLINE_BCD_NUMPROC_ID,
        OFFLINE_BCD_TRUNCATE_MEMORY_ID,
        OFFLINE_BCD_REMOVE_MEMORY_ID,
    ] {
        let i = iss.iter().find(|x| x.id == id).unwrap();
        assert_eq!(
            (i.risk_score, i.is_selected, i.advice_only),
            (RiskScore::High, false, false)
        );
    }
    let fm = Arc::new(MockCommandRunner::new());
    fm.add_sequence(
        "/enum {default}",
        [Ok(CmdOutput::ok(BCD_TRAPS)), Ok(CmdOutput::ok(BCD_CLEAN))],
    );
    fm.add_response("/deletevalue {default} safeboot", CmdOutput::ok(""));
    fx.md(fm.clone())
        .with_backup_dir(bd.clone())
        .backing_up_registry(true)
        .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
        .await
        .unwrap();
    assert_eq!(ext_n(&bd, "bcd"), 1);
    let cs = fm.executed();
    assert!(
        cs.len() == 3
            && arg(&cs[0], "/enum")
            && arg(&cs[1], "/deletevalue")
            && arg(&cs[2], "/enum")
    );

    let sm = Arc::new(MockCommandRunner::new());
    sm.add_response("/enum {default}", CmdOutput::ok(BCD_TRAPS));
    sm.add_response("/deletevalue {default} truncatememory", CmdOutput::ok(""));
    assert!(
        fx.md(sm.clone())
            .backing_up_registry(false)
            .fix(OFFLINE_BCD_TRUNCATE_MEMORY_ID, None)
            .await
            .is_err()
            && sm.executed().len() == 3
    );

    for missing in [false, true] {
        if missing {
            std::fs::remove_file(&bcd).unwrap();
        }
        let gm = Arc::new(MockCommandRunner::new());
        defaults(&gm);
        let md = if missing {
            fx.md(gm.clone())
        } else {
            fx.md(gm.clone())
                .with_live_windows_root(fx.dir.join("Live"))
        };
        let _ = md.scan(None).await.unwrap();
        assert_eq!(md.not_checked().len(), 1);
        assert!(missing || md.fix(OFFLINE_BCD_SAFEBOOT_ID, None).await.is_err());
        assert!(!pre(&gm.executed(), "bcdedit.exe"));
    }
}

#[tokio::test]
async fn offline_winlogon_scan_repair_and_errors() {
    let fx = Fx::new("wl");
    fx.bcd();
    let bd = fx.bdir();
    let reg = utf16(&format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{WL_KEY}]\r\n\"Shell\"=\"cmd.exe\"\r\n"
    ));
    for (resp, found, steps, nc) in [
        (CmdOutput::with_output(1, "", REG_NF), true, 3, 0),
        (rsz(WL_KEY, "Userinit", ""), true, 4, 0),
        (rsz(WL_KEY, "Userinit", r"C:\evil.exe,"), true, 4, 0),
        (
            rsz(WL_KEY, "Userinit", DEFAULT_WINLOGON_USERINIT),
            false,
            0,
            0,
        ),
        (
            CmdOutput::with_output(1, "", "ERROR: Access is denied."),
            false,
            0,
            1,
        ),
    ] {
        let m = Arc::new(MockCommandRunner::new());
        m.add_response(
            "Winlogon /v Shell",
            rsz(
                WL_KEY,
                "Shell",
                if steps == 4 {
                    "cmd.exe"
                } else {
                    DEFAULT_WINLOGON_SHELL
                },
            ),
        );
        m.add_response("Winlogon /v Userinit", resp);
        defaults(&m);
        let md = fx
            .md(m.clone())
            .with_mount_prefix("WinMedicOffline_WL")
            .backing_up_registry(true);
        let iss = md.scan(None).await.unwrap();
        let ui = iss.iter().find(|i| i.id == OFFLINE_WINLOGON_USERINIT_ID);
        assert_eq!(ui.is_some(), found);
        if let Some(i) = ui {
            assert_eq!(
                (i.severity, i.risk_score, i.is_selected, i.fix_steps.len()),
                (Severity::Critical, RiskScore::High, false, steps)
            );
        }
        assert_eq!(md.not_checked().len(), nc);
        all_unloaded(&m.executed(), 2);
    }

    for (id, vn, bef, aft, has_e, n) in [
        (
            OFFLINE_WINLOGON_SHELL_ID,
            "Shell",
            Some("cmd.exe"),
            DEFAULT_WINLOGON_SHELL,
            true,
            1,
        ),
        (
            OFFLINE_WINLOGON_USERINIT_ID,
            "Userinit",
            Some(""),
            DEFAULT_WINLOGON_USERINIT,
            true,
            2,
        ),
        (
            OFFLINE_WINLOGON_USERINIT_ID,
            "Userinit",
            None,
            DEFAULT_WINLOGON_USERINIT,
            false,
            2,
        ),
    ] {
        let m = hive_mock();
        m.add_written_file("reg.exe export ", 2, reg.clone());
        m.add_response("reg.exe export ", CmdOutput::ok(""));
        m.add_response("reg.exe add ", CmdOutput::ok(""));
        let p = format!("Winlogon /v {vn}");
        m.add_response(
            p.clone(),
            bef.map_or_else(
                || CmdOutput::with_output(1, "", REG_NF),
                |v| rsz(WL_KEY, vn, v),
            ),
        );
        m.add_response_after("reg.exe add ", p, rsz(WL_KEY, vn, aft));
        fx.md(m.clone())
            .with_mount_prefix("WinMedicOffline_WL")
            .with_backup_dir(bd.clone())
            .backing_up_registry(true)
            .fix(id, None)
            .await
            .unwrap();
        let ex = m.executed();
        all_unloaded(&ex, 1);
        let ai = ex
            .iter()
            .position(|c| c.starts_with("reg.exe add ") && arg(c, aft))
            .unwrap();
        assert!(
            pre(&ex, "reg.exe export ") == has_e
                && (!has_e
                    || ex
                        .iter()
                        .position(|c| c.starts_with("reg.exe export "))
                        .unwrap()
                        < ai)
        );
        assert!(
            RegBackupManager::with_dir(bd.clone())
                .list_backups()
                .is_empty()
                && ext_n(&bd, "reg") == n
        );
    }

    for (bkp, id, exp_a, fail_add) in [
        (true, OFFLINE_WINLOGON_SHELL_ID, false, false),
        (false, OFFLINE_WINLOGON_SHELL_ID, true, true),
        (false, OFFLINE_WINLOGON_USERINIT_ID, true, false),
    ] {
        let m = hive_mock();
        m.add_response("Winlogon /v Shell", rsz(WL_KEY, "Shell", "evil.exe"));
        m.add_response("Winlogon /v Userinit", rsz(WL_KEY, "Userinit", "cmd.exe"));
        m.add_response("reg.exe export ", CmdOutput::failed(1, "denied"));
        m.add_response(
            "reg.exe add ",
            if fail_add {
                CmdOutput::failed(1, "ro")
            } else {
                CmdOutput::ok("")
            },
        );
        assert!(
            fx.md(m.clone())
                .with_mount_prefix("WinMedicOffline_WL")
                .with_backup_dir(bd.clone())
                .backing_up_registry(bkp)
                .fix(id, None)
                .await
                .is_err()
        );
        let ex = m.executed();
        assert_eq!(
            (pre(&ex, "reg.exe export "), pre(&ex, "reg.exe add ")),
            (bkp, exp_a)
        );
        all_unloaded(&ex, 1);
    }

    // Abort mid-write still unloads SOFTWARE hive.
    let ra = Arc::new(RegRunner::new(Stall::Add));
    let ma = fx.md(ra.clone()).backing_up_registry(false);
    let t = tokio::spawn(async move {
        let _ = ma.fix(OFFLINE_WINLOGON_SHELL_ID, None).await;
    });
    tokio::time::timeout(Duration::from_secs(5), ra.started.notified())
        .await
        .unwrap();
    t.abort();
    let _ = t.await;
    flush_pending_unloads(Duration::from_secs(5)).await;
    assert!(ra.by("load:").len() == 1 && ra.by("unload:") == ra.by("load:"));
}

#[tokio::test]
async fn boot_drivers_services_err_and_repair_cancel() {
    let fx = Fx::new("drv");
    fx.drivers(&["bad.sys", "old.sys", "ntfs.sys"]);
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let dump = "HKEY_LOCAL_MACHINE\\W_SYSTEM\\ControlSet002\\Services\\Bad\r\n    Start    REG_DWORD    0x0\r\n    Type    REG_DWORD    0x1\r\n    ImagePath    REG_EXPAND_SZ    system32\\drivers\\bad.sys\r\n";
    let mt = move |p: &Path| {
        (p.file_name()?.to_str()? == "bad.sys").then_some(now - Duration::from_secs(86_400))
    };
    let m = Arc::new(MockCommandRunner::new());
    m.add_response(
        "\\Select /v Current",
        rdw(r"HKEY_LOCAL_MACHINE\W_SYSTEM\Select", "Current", "0x2"),
    );
    m.add_response("ControlSet002\\Services /s", CmdOutput::ok(dump));
    defaults(&m);
    let md = fx
        .md(m.clone())
        .with_mount_prefix("W")
        .with_clock(Arc::new(move || now))
        .with_file_mtime(Arc::new(mt));
    let iss = md.scan(None).await.unwrap();
    let d = iss
        .iter()
        .find(|i| i.id == OFFLINE_RECENT_BOOT_DRIVERS_ID)
        .unwrap();
    assert!(d.advice_only && !d.is_selected && d.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    assert!(md.fix(OFFLINE_RECENT_BOOT_DRIVERS_ID, None).await.is_err());
    all_unloaded(&m.executed(), 2);

    let em = Arc::new(MockCommandRunner::new());
    em.add_response("ControlSet001\\Services /s", CmdOutput::failed(1, "denied"));
    defaults(&em);
    let emd = fx.md(em.clone()).with_mount_prefix("W");
    let _ = emd.scan(None).await.unwrap();
    assert_eq!(emd.not_checked().len(), 1);
    all_unloaded(&em.executed(), 2);

    // Pre-cancelled scan & repair_cancellable skip mounting.
    let mp = Arc::new(MockCommandRunner::new());
    let pc = CancellationToken::new();
    pc.cancel();
    assert!(
        OfflineModule::with_runner(fx.target.clone(), mp.clone(), pc.clone())
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        fx.md(mp.clone())
            .repair_cancellable(OFFLINE_WINLOGON_USERINIT_ID, None, pc)
            .await
            .is_none()
    );
    assert!(mp.executed().is_empty());

    // Mid-write cancel drops `reg add` before inline unload; mid-load cancel flushes unload.
    for (mode, chk_order) in [(Stall::Add, true), (Stall::Load, false)] {
        let rr = Arc::new(RegRunner::new(mode));
        let mr = fx.md(rr.clone()).backing_up_registry(false);
        let c = CancellationToken::new();
        let ct = c.clone();
        let t = tokio::spawn(async move {
            mr.repair_cancellable(OFFLINE_WINLOGON_SHELL_ID, None, ct)
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), rr.started.notified())
            .await
            .unwrap();
        c.cancel();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert!(rr.by("load:").len() == 1 && rr.by("unload:") == rr.by("load:"));
        if chk_order {
            let ev = rr.ev();
            assert!(
                ev.iter().position(|e| e == "add_dropped").unwrap()
                    < ev.iter().position(|e| e.starts_with("unload:")).unwrap()
            );
        }
    }
}

#[test]
fn root_arg_and_sfc_log_defaults() {
    for (i, e) in [
        (r"\", r"\"),
        ("/", r"\"),
        (r"D:", r"D:\"),
        (r"D:/", r"D:\"),
        (r"\\?\D:\", r"D:\"),
        (r"\\.\C:\M\", r"C:\M"),
    ] {
        assert_eq!(format_root_arg(Path::new(i)), e);
    }
    assert_eq!(
        strip_verbatim_prefix(r"\\?\Volume{1}\Windows"),
        r"\\?\Volume{1}\Windows"
    );
    assert_eq!(strip_verbatim_prefix(r"\\?\UNC\s\sh\W"), r"\\s\sh\W");
    let rm = OfflineModule::real(winre_d(), CancellationToken::new());
    assert!(
        rm.require_admin_sfc_log_dir
            && rm.sfc_log_dir != std::env::temp_dir()
            && rm.sfc_log_dir == default_offline_sfc_log_dir()
    );

    let d = TempDir::new("sfc_u");
    let (g1, g2) = (
        prepare_offline_sfc_log(d.path(), false).unwrap(),
        prepare_offline_sfc_log(d.path(), false).unwrap(),
    );
    let (p1, p2) = (g1.path().to_path_buf(), g2.path().to_path_buf());
    let n = p1.file_name().unwrap().to_string_lossy();
    let nonce = n
        .strip_prefix("winmedic_offline_sfc_")
        .and_then(|s| s.strip_suffix(".log"))
        .unwrap();
    assert!(
        p1 != p2
            && p1.is_file()
            && p2.is_file()
            && nonce.len() == 32
            && nonce.bytes().all(|b| b.is_ascii_hexdigit())
    );
    drop((g1, g2));
    assert!(!p1.exists() && !p2.exists());
}

#[cfg(windows)]
#[tokio::test]
async fn sfc_fix_rejects_junction_and_user_writable_dir() {
    let d = TempDir::new("sfc_sec");
    let real = d.create_dir("r");
    let j = d.join("j");
    mk_junc(&j, &real);
    let r1 = sfc_mock(&[]);
    assert!(
        OfflineModule::with_runner(winre_d(), r1.clone(), CancellationToken::new())
            .with_sfc_log_dir(j.clone())
            .fix("offline_sfc_corrupt", None)
            .await
            .is_err()
    );
    assert!(r1.executed().is_empty());
    let ch = real.join("offline_sfc");
    let r2 = sfc_mock(&[]);
    assert!(
        OfflineModule::with_runner(winre_d(), r2.clone(), CancellationToken::new())
            .with_sfc_log_dir(ch.clone())
            .requiring_admin_sfc_log_dir(true)
            .fix("offline_sfc_corrupt", None)
            .await
            .is_err()
    );
    assert!(!ch.exists() && r2.executed().is_empty());
    std::fs::write(real.join("sfc.log"), b"ok").unwrap();
    assert!(
        read_verified_sfc_log(&real, false).is_err()
            && read_verified_sfc_log(&j.join("sfc.log"), false).is_err()
    );
    assert!(prepare_offline_sfc_log(&j.join("n"), false).is_err() && !real.join("n").exists());
}
