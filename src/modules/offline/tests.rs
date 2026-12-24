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

const REG_NOT_FOUND_ERR: &str =
    "ERROR: The system was unable to find the specified registry key or value.";
const DISM_PACKAGES_CLEAN: &str = "Packages listing:\r\nThe operation completed successfully.\r\n";
const DISM_HEALTHY: &str = "No component store corruption detected.";
// Constructed bcdedit /enum {default} samples (live capture requires elevation).
const BCD_WITH_TRAPS: &str = "\
Windows Boot Loader\r\n\
-------------------\r\n\
identifier              {default}\r\n\
device                  partition=D:\r\n\
path                    \\Windows\\system32\\winload.efi\r\n\
safeboot                Minimal\r\n\
numproc                 1\r\n\
truncatememory          0x10000000\r\n\
removememory            1024\r\n";
const BCD_CLEAN: &str = "\
Windows Boot Loader\r\n\
-------------------\r\n\
identifier              {default}\r\n\
device                  partition=D:\r\n\
path                    \\Windows\\system32\\winload.efi\r\n";
const DISM_GET_PACKAGES_CONSTRUCTED: &str = "\
Deployment Image Servicing and Management tool\r\n\
Version: 10.0.22621.2792\r\n\
\r\n\
Image Version: 10.0.22621.3007\r\n\
\r\n\
Packages listing:\r\n\
\r\n\
Package Identity : Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.3007.1.5\r\n\
State : Install Pending\r\n\
Release Type : Security Update\r\n\
Install Time : \r\n\
\r\n\
Package Identity : Package_for_KB5034441~31bf3856ad364e35~amd64~~22621.1.1.0\r\n\
State : Uninstall Pending\r\n\
Release Type : Update\r\n\
Install Time : \r\n\
\r\n\
Package Identity : Microsoft-Windows-Client-LanguagePack-Package~amd64~en-US~10.0.22621.1\r\n\
State : Installed\r\n\
Release Type : Language Pack\r\n\
Install Time : 1/10/2024 8:00 AM\r\n\
\r\n\
Package Identity : Microsoft-Windows-Fod-Optional~amd64~~22621.1\r\n\
State : Staged\r\n\
Release Type : OnDemand Pack\r\n\
\r\n\
Package Identity : Package_for_OldRollup~amd64~~22621.2500.1.0\r\n\
State : Superseded\r\n\
Release Type : Security Update\r\n\
\r\n\
The operation completed successfully.\r\n";

struct OfflineFixture {
    dir: TempDir,
    win: PathBuf,
    target: OfflineTarget,
}

impl OfflineFixture {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let win = create_hive_tree(&dir, "Windows");
        let logs = dir.create_dir(r"Windows\Logs\CBS");
        std::fs::write(logs.join("CBS.log"), b"Info CBS healthy\n").unwrap();
        let target = OfflineTarget::from_windows_dir(&win).unwrap();
        Self { dir, win, target }
    }

    fn with_cbs_log(&self, content: &str) {
        std::fs::write(self.win.join(r"Logs\CBS\CBS.log"), content).unwrap();
    }

    fn with_pending_xml(&self) -> PathBuf {
        let winsxs = self.dir.create_dir(r"Windows\WinSxS");
        let path = winsxs.join("pending.xml");
        std::fs::write(&path, b"<PendingTransaction/>").unwrap();
        path
    }

    fn with_bcd_store(&self) -> PathBuf {
        let efi_boot = self.dir.create_dir(r"EFI\Microsoft\Boot");
        let bcd = efi_boot.join("BCD");
        std::fs::write(&bcd, b"fake-offline-bcd-hive").unwrap();
        bcd
    }

    fn with_drivers(&self, names: &[&str]) {
        let drivers_dir = self.dir.create_dir(r"Windows\System32\drivers");
        for name in names {
            std::fs::write(drivers_dir.join(name), b"fake-sys").unwrap();
        }
    }

    fn backup_dir(&self) -> PathBuf {
        self.dir.join("backups")
    }

    fn module(&self, runner: Arc<dyn CommandRunner>) -> OfflineModule {
        OfflineModule::with_runner(self.target.clone(), runner, CancellationToken::new())
    }
}

fn create_hive_tree(dir: &TempDir, leaf: &str) -> PathBuf {
    let win = dir.create_dir(leaf);
    let cfg = dir.create_dir(format!(r"{leaf}\System32\config"));
    std::fs::write(cfg.join("SYSTEM"), b"fake-system-hive").unwrap();
    std::fs::write(cfg.join("SOFTWARE"), b"fake-software-hive").unwrap();
    win
}

fn winre_d_target() -> OfflineTarget {
    OfflineTarget::from_parts(
        PathBuf::from(r"D:\Windows"),
        PathBuf::from(r"D:\"),
        PathBuf::from(r"D:\"),
    )
}

fn reg_sz_out(key: &str, name: &str, value: &str) -> CmdOutput {
    CmdOutput::ok(format!("{key}\r\n    {name}    REG_SZ    {value}\r\n"))
}

fn reg_dword_out(key: &str, name: &str, hex_val: &str) -> CmdOutput {
    CmdOutput::ok(format!("{key}\r\n    {name}    REG_DWORD    {hex_val}\r\n"))
}

/// Append clean fallback responses for an offline scan. Register test-specific
/// overrides before calling this so FIFO matching picks them up first.
fn add_clean_offline_defaults(mock: &MockCommandRunner) {
    mock.add_response("/Get-Packages", CmdOutput::ok(DISM_PACKAGES_CLEAN));
    mock.add_response("/CheckHealth", CmdOutput::ok(DISM_HEALTHY));
    mock.add_response("/enum {default}", CmdOutput::ok(BCD_CLEAN));
    mock.add_response("reg.exe load ", CmdOutput::ok(""));
    mock.add_response("reg.exe unload ", CmdOutput::ok(""));
    mock.add_response(
        "reg.exe query ",
        CmdOutput::with_output(1, "", REG_NOT_FOUND_ERR),
    );
}

/// Mock runner that writes `sfc_log_bytes` to `/OFFLOGFILE=<path>` when `sfc.exe` runs.
fn sfc_log_mock(sfc_log_bytes: &'static [u8]) -> Arc<MockCommandRunner> {
    let mock = Arc::new(MockCommandRunner::new());
    mock.on_command(move |program, args| {
        if program == "sfc.exe"
            && let Some(log_arg) = args.iter().find_map(|a| a.strip_prefix("/OFFLOGFILE="))
            && !sfc_log_bytes.is_empty()
        {
            std::fs::write(log_arg, sfc_log_bytes).unwrap();
        }
        Some(Ok(CmdOutput::ok("The operation completed successfully.")))
    });
    mock
}

fn cmd_has_arg(cmd: &str, flag: &str) -> bool {
    cmd.split_whitespace().any(|tok| tok == flag)
}

fn executed_has_prefix(cmds: &[String], prefix: &str) -> bool {
    cmds.iter().any(|c| c.starts_with(prefix))
}

fn count_files_with_ext(dir: &Path, ext: &str) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some(ext))
        .count()
}

fn utf16le_reg(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn assert_all_loads_unloaded(executed: &[String], expected_count: usize) {
    let loads: Vec<String> = executed
        .iter()
        .filter_map(|cmd| {
            cmd.strip_prefix("reg.exe load ")
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::to_string)
        })
        .collect();
    let unloads: Vec<String> = executed
        .iter()
        .filter_map(|cmd| cmd.strip_prefix("reg.exe unload ").map(str::to_string))
        .collect();
    assert_eq!(
        loads.len(),
        expected_count,
        "expected {expected_count} reg load call(s): {executed:?}"
    );
    assert_eq!(
        loads, unloads,
        "every mounted offline hive must be unloaded: {executed:?}"
    );
}

#[cfg(windows)]
fn create_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;

    let status = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .output()
        .expect("mklink /J");
    assert!(status.status.success());
}

enum RegStallMode {
    Load,
    FirstUnload,
    Add,
    GatedUnload,
}

/// Configurable `reg.exe` runner for Zone A hive-unload, abort, drop-fallback,
/// and concurrent-flush tests. Records ordered lifecycle events (`load:<key>`,
/// `query`, `add_started`, `add_dropped`, `unload:<key>`).
struct RegLifecycleRunner {
    mode: RegStallMode,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    unload_attempts: AtomicUsize,
    events: Arc<Mutex<Vec<String>>>,
}

impl RegLifecycleRunner {
    fn new(mode: RegStallMode) -> Self {
        Self {
            mode,
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            unload_attempts: AtomicUsize::new(0),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.strip_prefix(prefix).map(str::to_string))
            .collect()
    }

    fn loaded_keys(&self) -> Vec<String> {
        self.keys_with_prefix("load:")
    }

    fn unloaded_keys(&self) -> Vec<String> {
        self.keys_with_prefix("unload:")
    }
}

#[async_trait::async_trait]
impl CommandRunner for RegLifecycleRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        if program == "reg.exe" {
            match args.first().copied() {
                Some("load") => {
                    let key = args.get(1).copied().unwrap_or_default();
                    self.events.lock().unwrap().push(format!("load:{key}"));
                    if matches!(self.mode, RegStallMode::Load) {
                        self.started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    return Ok(CmdOutput::ok(""));
                }
                Some("query") => {
                    let key = args.get(1).copied().unwrap_or_default();
                    let expanded = key.replacen("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1);
                    self.events.lock().unwrap().push("query".to_string());
                    return Ok(reg_sz_out(&expanded, "Shell", "cmd.exe"));
                }
                Some("add") => {
                    if matches!(self.mode, RegStallMode::Add) {
                        struct RecordDrop(Arc<Mutex<Vec<String>>>);
                        impl Drop for RecordDrop {
                            fn drop(&mut self) {
                                self.0.lock().unwrap().push("add_dropped".to_string());
                            }
                        }
                        self.events.lock().unwrap().push("add_started".to_string());
                        let _on_drop = RecordDrop(self.events.clone());
                        self.started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    return Ok(CmdOutput::ok(""));
                }
                Some("unload") => {
                    let key = args.get(1).copied().unwrap_or_default().to_string();
                    match self.mode {
                        RegStallMode::FirstUnload => {
                            if self.unload_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                                std::future::pending::<()>().await;
                            }
                        }
                        RegStallMode::GatedUnload => {
                            let wait = self.release.notified();
                            tokio::pin!(wait);
                            wait.as_mut().enable();
                            self.started.notify_one();
                            wait.await;
                        }
                        _ => {}
                    }
                    self.events.lock().unwrap().push(format!("unload:{key}"));
                    return Ok(CmdOutput::ok(""));
                }
                _ => {}
            }
        }
        Ok(CmdOutput::ok(""))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, timeout_duration).await
    }
}

#[test]
fn offline_target_validates_structure_and_derives_roots() {
    let fx = OfflineFixture::new("offline_target_ok");
    let expected_win = trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap());
    let expected_root = expected_win.parent().unwrap().to_path_buf();

    assert_eq!(fx.target.windows_dir, expected_win);
    assert_eq!(fx.target.image_root, expected_root);
    assert_eq!(fx.target.boot_dir, expected_root);

    let winre = OfflineTarget::from_parts(
        PathBuf::from(r"D:\Windows\"),
        PathBuf::from(r"D:"),
        PathBuf::from(r"D:\"),
    );
    assert_eq!(winre.windows_dir_arg(), r"D:\Windows");
    assert_eq!(winre.image_root_arg(), r"D:\");
    assert_eq!(winre.boot_dir_arg(), r"D:\");
}

#[test]
fn offline_target_rejects_missing_hives_and_live_windows_dir() {
    let dir = TempDir::new("offline_target_bad");
    let incomplete = dir.create_dir(r"incomplete\Windows");
    let live = crate::utils::cmd::windows_root();

    for (case, candidate) in [
        ("nonexistent", dir.join("DoesNotExist")),
        ("missing_hives", incomplete),
        ("live_windows_dir", live),
    ] {
        assert!(
            OfflineTarget::from_windows_dir(&candidate).is_err(),
            "{case} must be rejected"
        );
    }
}

#[test]
fn offline_target_rejects_non_windows_leaf_and_live_os_root() {
    let dir = TempDir::new("offline_target_windows_old");

    for leaf in ["Windows.old", "BackupOS"] {
        let folder = create_hive_tree(&dir, leaf);
        assert!(
            OfflineTarget::from_windows_dir(&folder).is_err(),
            "{leaf} must be rejected"
        );
    }
    assert!(OfflineTarget::from_windows_dir(dir.path()).is_err());

    let upper_dir = TempDir::new("offline_target_upper");
    let upper_win = create_hive_tree(&upper_dir, "WINDOWS");
    assert!(OfflineTarget::from_windows_dir(&upper_win).is_ok());

    let sibling_win = create_hive_tree(&dir, "Windows");
    let fake_live_windir = dir.join("WinNT");
    assert!(OfflineTarget::from_windows_dir_against(&sibling_win, &fake_live_windir).is_err());
}

#[test]
fn parse_dism_pending_packages_detects_pending_and_ignores_installed() {
    let pending = parse_dism_pending_packages(DISM_GET_PACKAGES_CONSTRUCTED)
        .expect("valid constructed DISM output");
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert_eq!(
        pending[0],
        PendingPackage {
            identity: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.3007.1.5".into(),
            state: "Install Pending".into(),
        }
    );
    assert_eq!(
        pending[1],
        PendingPackage {
            identity: "Package_for_KB5034441~31bf3856ad364e35~amd64~~22621.1.1.0".into(),
            state: "Uninstall Pending".into(),
        }
    );

    let table_constructed = "\
Package Identity | State | Release Type | Install Time\r\n\
-------------------------------------------------------\r\n\
Package_for_BadUpdate~amd64~~10.0.1 | Install Failed | Update | \r\n\
Package_for_GoodUpdate~amd64~~10.0.1 | Installed | Update | 2026-01-01\r\n";
    let table_pending = parse_dism_pending_packages(table_constructed).expect("valid table output");
    assert_eq!(table_pending.len(), 1);
    assert_eq!(table_pending[0].state, "Install Failed");

    let clean_constructed = "Packages listing:\r\nPackage Identity : PkgA\r\nState : Installed\r\nThe operation completed successfully.\r\n";
    assert!(
        parse_dism_pending_packages(clean_constructed)
            .unwrap()
            .is_empty()
    );

    assert!(parse_dism_pending_packages("").is_err());
    assert!(parse_dism_pending_packages("Error: 740 Elevated permissions required").is_err());

    assert!(dism_revert_deferred_to_boot(
        "Reverting pending actions from the image....\r\nThe pending actions will be reverted after the next boot.\r\n"
    ));
    assert!(!dism_revert_deferred_to_boot(
        "The operation completed successfully.\r\n"
    ));
}

#[test]
fn bcd_discovery_skips_live_system_volume_even_for_secondary_windows_folder() {
    let windows_old = OfflineTarget::from_parts(
        PathBuf::from(r"C:\Windows.old"),
        PathBuf::from(r"C:\"),
        PathBuf::from(r"C:\"),
    );
    assert_eq!(
        discover_offline_bcd_store(&windows_old, None, Path::new(r"C:\Windows")),
        BcdStoreDiscovery::SkippedLiveVolume(PathBuf::from(r"C:\"))
    );

    assert_eq!(
        discover_offline_bcd_store(
            &windows_old,
            Some(Path::new(r"C:\Boot\BCD")),
            Path::new(r"C:\Windows")
        ),
        BcdStoreDiscovery::SkippedLiveVolume(PathBuf::from(r"C:\Boot\BCD"))
    );

    assert!(is_winre_ramdisk_path(Path::new(
        r"X:\ProgramData\WinMedic\backups"
    )));
    assert!(!is_winre_ramdisk_path(Path::new(
        r"C:\ProgramData\WinMedic\backups"
    )));
}

#[test]
fn live_volume_check_handles_device_paths_relative_paths_and_fails_closed() {
    let live = Path::new(r"C:\Windows");

    for (candidate, expected) in [
        (r"C:\Windows.old", true),
        (r"\\?\C:\Windows.old", true),
        (r"\\.\C:\Windows.old", true),
        (r"\\.\c:\Boot\BCD", true),
        (r"\", true),
        (".", true),
        (r"\WinMedicNonExistentWindowsOld", true),
        (r".\WinMedicNonExistentWindowsOld", true),
        (
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Boot\BCD",
            true,
        ),
        (r"\\server\share\Boot\BCD", true),
        (r"Q:\WinMedicOfflineRoot", false),
        (r"\\?\Q:\WinMedicOfflineRoot\Boot\BCD", false),
        (r"\\.\Q:\WinMedicOfflineRoot\Boot\BCD", false),
    ] {
        assert_eq!(
            is_on_live_system_volume(Path::new(candidate), live),
            expected,
            "{candidate}"
        );
    }

    assert!(is_on_live_system_volume(
        Path::new(r"D:\Boot\BCD"),
        Path::new(r"\WinMedicNonExistentLiveWindows")
    ));

    let device_target = OfflineTarget::from_parts(
        PathBuf::from(r"\\.\C:\Windows.old"),
        PathBuf::from(r"\\.\C:\"),
        PathBuf::from(r"\\.\C:\"),
    );
    assert!(matches!(
        discover_offline_bcd_store(&device_target, None, live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));

    let root_rel_target = OfflineTarget::from_parts(
        PathBuf::from(r"\Windows.old"),
        PathBuf::from(r"\"),
        PathBuf::from(r"\"),
    );
    assert!(matches!(
        discover_offline_bcd_store(&root_rel_target, None, live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));
}

#[cfg(windows)]
#[test]
fn bcd_discovery_follows_junction_and_blocks_live_volume_target() {
    let dir = TempDir::new("offline_bcd_junction");
    let real_root = dir.create_dir("real_root");
    let bcd_dir = real_root.join("Boot");
    std::fs::create_dir_all(&bcd_dir).unwrap();
    let bcd_file = bcd_dir.join("BCD");
    std::fs::write(&bcd_file, b"fake-bcd").unwrap();

    let junction = dir.join("mnt_link");
    create_junction(&junction, &real_root);

    let target = OfflineTarget::from_parts(
        junction.join("Windows.old"),
        junction.clone(),
        junction.clone(),
    );
    let temp_drive_live = std::fs::canonicalize(&real_root).unwrap();
    assert!(matches!(
        discover_offline_bcd_store(&target, None, &temp_drive_live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));
    assert!(matches!(
        discover_offline_bcd_store(&target, Some(&junction.join(r"Boot\BCD")), &temp_drive_live),
        BcdStoreDiscovery::SkippedLiveVolume(_)
    ));

    assert!(matches!(
        discover_offline_bcd_store(&target, None, Path::new(r"Z:\WinMedicLiveTest")),
        BcdStoreDiscovery::Found(_)
    ));
}

#[test]
fn driver_path_resolution_and_recent_boot_driver_filtering() {
    let win = PathBuf::from(r"X:\OfflineWin");
    for (service, img, expected) in
        [
            (
                "BadDrv",
                Some(r"system32\drivers\baddrv.sys"),
                Some(win.join(r"System32\drivers\baddrv.sys")),
            ),
            (
                "BadDrv",
                Some(r"\SystemRoot\System32\drivers\sub\baddrv.sys"),
                Some(win.join(r"System32\drivers\sub\baddrv.sys")),
            ),
            (
                "BadDrv",
                Some(r"\??\C:\Windows\System32\drivers\baddrv.sys"),
                Some(win.join(r"System32\drivers\baddrv.sys")),
            ),
            (
                "DefaultDrv",
                None,
                Some(win.join(r"System32\drivers\DefaultDrv.sys")),
            ),
            (
                "iaStorVD",
                Some(r"System32\DriverStore\FileRepository\iastorvd.inf_amd64_1234\iaStorVD.sys"),
                Some(win.join(
                    r"System32\DriverStore\FileRepository\iastorvd.inf_amd64_1234\iaStorVD.sys",
                )),
            ),
            ("Evil", Some(r"system32\drivers\..\..\evil.sys"), None),
            (
                "EvilDch",
                Some(r"System32\DriverStore\FileRepository\..\..\evil.sys"),
                None,
            ),
            ("NotSys", Some(r"system32\drivers\foo.dll"), None),
        ]
    {
        assert_eq!(
            resolve_offline_driver_path(&win, service, img),
            expected,
            "{service}: {img:?}"
        );
    }

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let two_days_ago = now - Duration::from_secs(2 * 86_400);
    let ten_days_ago = now - Duration::from_secs(10 * 86_400);

    let reg_dump = concat!(
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\BadBootDrv\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\badboot.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\OldBootDrv\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\oldboot.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\NTFS\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x2\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\ntfs.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\DemandDrv\r\n",
        "    Start    REG_DWORD    0x3\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\demand.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\BadBootDrv\\Parameters\r\n",
        "    Start    REG_DWORD    0x0\r\n",
    );

    let parsed = registry::parse_reg_query(reg_dump);
    let mtime = |p: &Path| match p.file_name()?.to_str()? {
        "badboot.sys" | "ntfs.sys" | "demand.sys" => Some(two_days_ago),
        "oldboot.sys" => Some(ten_days_ago),
        _ => None,
    };

    let hits = find_recent_boot_drivers(
        &parsed,
        r"HKLM\WinMedicOffline_TEST_SYSTEM\ControlSet001\Services",
        &win,
        now,
        &mtime,
    );
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].service_name, "BadBootDrv");
    assert_eq!(hits[0].file_name, "badboot.sys");
    assert_eq!(hits[0].modified, two_days_ago);
}

#[test]
fn driver_path_resolution_rejects_forward_slash_traversal_and_unc_coercion() {
    let win = PathBuf::from(r"X:\OfflineWin");

    for bad_service in [
        "//attacker/share/evil",
        "//127.0.0.1/c$/evil",
        "/evil",
        "../../evil",
        "../../../Windows/System32/evil",
        "sub/evil",
        r"sub\evil",
        "..",
        ".",
        "",
        "C:evil",
        "bad\0name",
        " bad",
    ] {
        assert_eq!(
            resolve_offline_driver_path(&win, bad_service, None),
            None,
            "must reject hostile service_name with absent ImagePath: {bad_service:?}"
        );
        assert_eq!(
            resolve_offline_driver_path(&win, bad_service, Some(r"system32\drivers\legit.sys")),
            None,
            "must reject hostile service_name even with explicit ImagePath: {bad_service:?}"
        );
    }

    for bad_image in [
        "system32/drivers/../../evil.sys",
        "System32/DriverStore/FileRepository/../../evil.sys",
        "system32/drivers/./evil.sys",
        "system32/drivers///attacker/share/evil.sys",
        "//attacker/share/evil.sys",
        "//attacker/share/system32/drivers/evil.sys",
        r"\\attacker\share\system32\drivers\evil.sys",
        r"\??\UNC\attacker\share\windows\system32\drivers\evil.sys",
        r"\\?\UNC\attacker\share\windows\system32\drivers\evil.sys",
        "//?/UNC/attacker/share/windows/system32/drivers/evil.sys",
        "//./C:/Windows/System32/drivers/evil.sys",
        r"\\.\C:\Windows\System32\drivers\evil.sys",
        "system32/drivers/evil.sys:ads",
        "system32/drivers/evil\0.sys",
    ] {
        assert_eq!(
            resolve_offline_driver_path(&win, "GoodSvc", Some(bad_image)),
            None,
            "must reject hostile ImagePath: {bad_image:?}"
        );
    }

    assert_eq!(
        resolve_offline_driver_path(&win, "GoodSvc", Some("system32/drivers/sub/good.sys")),
        Some(win.join(r"System32\drivers\sub\good.sys"))
    );
    assert_eq!(
        resolve_offline_driver_path(
            &win,
            "GoodSvc",
            Some("C:/Windows/System32/drivers/good.sys")
        ),
        Some(win.join(r"System32\drivers\good.sys"))
    );

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let one_hour_ago = now - Duration::from_secs(3600);
    let hostile_reg = concat!(
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\//attacker/share/evil\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\../../../evil\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\UncImgSvc\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    //attacker/share/evil.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\TravImgSvc\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32/drivers/../../evil.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\LegitDrv\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32/drivers/legit.sys\r\n",
    );

    let parsed = registry::parse_reg_query(hostile_reg);
    let probed = Mutex::new(Vec::<PathBuf>::new());
    let mtime = |p: &Path| {
        probed.lock().unwrap().push(p.to_path_buf());
        Some(one_hour_ago)
    };

    let hits = find_recent_boot_drivers(
        &parsed,
        r"HKLM\WinMedicOffline_TEST_SYSTEM\ControlSet001\Services",
        &win,
        now,
        &mtime,
    );
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].service_name, "LegitDrv");
    assert_eq!(
        *probed.lock().unwrap(),
        vec![win.join(r"System32\drivers\legit.sys")],
        "mtime_fn must never be called on UNC or traversed paths"
    );
}

#[test]
fn offline_profile_wrapper_formats_bak_temp_and_state_entries() {
    let normal_entry = "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n";
    let bak_entry = "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Alice\r\n";
    let temp_entry = "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1001\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\TEMP.DESKTOP\r\n";
    let state_entry = "HKEY_LOCAL_MACHINE\\WinMedicOffline_1_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1002\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\Bob\r\n    State    REG_DWORD    0x800\r\n";
    let both = format!("{bak_entry}\r\n{temp_entry}");

    for (case, raw, expected_hits) in [
        ("clean", normal_entry, 0usize),
        ("bak_only", bak_entry, 1),
        ("temp_only", temp_entry, 1),
        ("state_flag_only", state_entry, 1),
        ("bak_and_temp", both.as_str(), 2),
    ] {
        let parsed = registry::parse_reg_query(raw);
        let actual_hits = detect_offline_bak_profiles(&parsed).map_or(0, |out| out.lines().count());
        assert_eq!(actual_hits, expected_hits, "{case}");
    }
}

#[tokio::test]
async fn offline_scan_detects_all_findings_including_disable_regedit_2_and_unloads_both_hives() {
    let fx = OfflineFixture::new("offline_scan_all");
    fx.with_cbs_log(
        "2026-12-12 10:00:00, Info CSI 00000001 Client requests SFP repair object.\n\
         2026-12-12 10:00:01, Info CSI 00000002 [SR] Cannot repair member file [l:10]'kernel.dll'\n",
    );

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "/CheckHealth",
        CmdOutput::ok("The component store is repairable.\nThe operation completed successfully."),
    );
    mock.add_response(
        "\\Select /v Current",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SYSTEM\Select",
            "Current",
            "0x2",
        ),
    );
    mock.add_response(
        "ControlSet002\\Services\\RpcSs /v Start",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SYSTEM\ControlSet002\Services\RpcSs",
            "Start",
            "0x4",
        ),
    );
    mock.add_response(
        "ControlSet002\\Services\\wuauserv /v Start",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SYSTEM\ControlSet002\Services\wuauserv",
            "Start",
            "0x4",
        ),
    );
    mock.add_response(
        "/v DisableTaskMgr",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr",
            "0x1",
        ),
    );
    // Regression check: DisableRegistryTools = 2 must be detected offline identically to online.
    mock.add_response(
        "/v DisableRegistryTools",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            "0x2",
        ),
    );
    mock.add_response(
        "/v DisableAntiSpyware",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            "0x1",
        ),
    );
    mock.add_response(
        "ProfileList /s",
        CmdOutput::ok(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-999.bak\r\n    ProfileImagePath    REG_EXPAND_SZ    C:\\Users\\User\r\n",
        ),
    );
    mock.add_response(
        "Winlogon /v Shell",
        reg_sz_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_TEST_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Shell",
            "cmd.exe",
        ),
    );
    add_clean_offline_defaults(&mock);

    let issues = fx
        .module(mock.clone())
        .with_mount_prefix("WinMedicOffline_TEST")
        .scan(None)
        .await
        .expect("offline scan should succeed");

    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    for expected in [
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
        assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
    }
    assert_all_loads_unloaded(&mock.executed(), 2);
}

#[tokio::test]
async fn mounted_hive_guard_unloads_on_drop_even_without_explicit_unload() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response("reg.exe load ", CmdOutput::ok(""));
    mock.add_response("reg.exe unload ", CmdOutput::ok(""));

    let mount_key = {
        let guard = MountedHiveGuard::load(
            mock.clone(),
            "DROP_TEST",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .expect("load succeeds");
        guard.mount_key().to_string()
    };

    flush_pending_unloads(Duration::from_secs(5)).await;

    let executed = mock.executed();
    assert!(
        executed
            .iter()
            .any(|c| c == &format!("reg.exe unload {mount_key}")),
        "Drop guard must trigger reg unload for {mount_key}: {executed:?}"
    );
}

#[tokio::test]
async fn offline_fix_runs_dism_restorehealth_and_verifies_sfc_offlogfile() {
    let log_dir = TempDir::new("offline_sfc_fix");
    let target = winre_d_target();

    let repaired_runner = sfc_log_mock(include_bytes!(
        "../../../tests/fixtures/files/cbs_sfc_scannow_repaired.bin"
    ));
    let module = OfflineModule::with_runner(
        target.clone(),
        repaired_runner.clone(),
        CancellationToken::new(),
    )
    .with_sfc_log_dir(log_dir.path().to_path_buf());

    module
        .fix("offline_dism_corrupt", None)
        .await
        .expect("DISM RestoreHealth should succeed");
    module
        .fix("offline_sfc_corrupt", None)
        .await
        .expect("SFC repair with repaired OFFLOGFILE should succeed");

    for advice_id in [
        "offline_policy_disable_taskmgr",
        "offline_recent_boot_drivers",
    ] {
        assert!(module.fix(advice_id, None).await.is_err(), "{advice_id}");
    }

    let executed = repaired_runner.executed();
    assert_eq!(
        executed[0],
        r"dism.exe /English /Image:D:\ /Cleanup-Image /RestoreHealth"
    );
    assert!(
        executed[1]
            .starts_with(r"sfc.exe /SCANNOW /OFFBOOTDIR=D:\ /OFFWINDIR=D:\Windows /OFFLOGFILE="),
        "{}",
        executed[1]
    );

    for (case, fixture_bytes) in [
        (
            "unrepaired_damage",
            include_bytes!("../../../tests/fixtures/files/cbs_sfc_verifyonly_found_damage.bin")
                .as_slice(),
        ),
        ("empty_not_run", &[][..]),
    ] {
        let runner = sfc_log_mock(fixture_bytes);
        let sfc_mod =
            OfflineModule::with_runner(target.clone(), runner.clone(), CancellationToken::new())
                .with_sfc_log_dir(log_dir.path().to_path_buf());
        assert!(
            sfc_mod.fix("offline_sfc_corrupt", None).await.is_err(),
            "{case} must return Err"
        );
        assert!(
            executed_has_prefix(&runner.executed(), "sfc.exe /SCANNOW "),
            "{case} must have invoked sfc.exe"
        );
    }
}

#[tokio::test]
async fn cancelled_offline_scan_unloads_mounted_hive_cleanly() {
    let fx = OfflineFixture::new("offline_cancel_unload");
    let mock = Arc::new(MockCommandRunner::new());
    add_clean_offline_defaults(&mock);

    let guard_mock = mock.clone();
    let task = tokio::spawn(async move {
        let _guard = MountedHiveGuard::load(
            guard_mock,
            "CTRLC_TEST",
            Path::new(r"D:\Windows\System32\config\SOFTWARE"),
            false,
        )
        .await
        .unwrap();
        std::future::pending::<()>().await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    task.abort();
    let _ = task.await;
    flush_pending_unloads(Duration::from_secs(5)).await;

    assert_all_loads_unloaded(&mock.executed(), 1);

    let mock2 = Arc::new(MockCommandRunner::new());
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancelled_mod = OfflineModule::with_runner(fx.target.clone(), mock2.clone(), cancel);
    let issues = cancelled_mod.scan(None).await.unwrap();
    assert!(issues.is_empty());
    assert!(mock2.executed().is_empty());
}

#[tokio::test]
async fn aborting_mid_unload_still_runs_drop_fallback_unload() {
    let runner = Arc::new(RegLifecycleRunner::new(RegStallMode::FirstUnload));
    let guard = MountedHiveGuard::load(
        runner.clone(),
        "MID_UNLOAD",
        Path::new(r"D:\Windows\System32\config\SYSTEM"),
        false,
    )
    .await
    .expect("load succeeds");
    let mount_key = guard.mount_key().to_string();

    let task = tokio::spawn(async move {
        let _ = guard.unload().await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    task.abort();
    let _ = task.await;
    flush_pending_unloads(Duration::from_secs(5)).await;

    assert_eq!(
        runner.unloaded_keys(),
        vec![mount_key],
        "Drop guard must still unload when explicit unload().await is cancelled mid-flight"
    );
}

#[tokio::test]
async fn aborting_mid_load_still_runs_drop_fallback_unload() {
    let runner = Arc::new(RegLifecycleRunner::new(RegStallMode::Load));

    let task_runner = runner.clone();
    let task = tokio::spawn(async move {
        let _ = MountedHiveGuard::load(
            task_runner,
            "MID_LOAD",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), runner.started.notified())
        .await
        .expect("reg load should start promptly");
    task.abort();
    let _ = task.await;
    flush_pending_unloads(Duration::from_secs(5)).await;

    let loaded = runner.loaded_keys();
    assert_eq!(loaded.len(), 1, "expected exactly one reg load attempt");
    assert_eq!(
        runner.unloaded_keys(),
        loaded,
        "Drop guard must unload when MountedHiveGuard::load_at is cancelled mid-await"
    );
}

#[tokio::test]
async fn failed_reg_load_disarms_guard_without_calling_unload() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response("reg.exe load ", CmdOutput::failed(1, "Access is denied."));
    assert!(
        MountedHiveGuard::load(
            mock.clone(),
            "FAIL_EXIT",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .is_err()
    );
    flush_pending_unloads(Duration::from_secs(5)).await;
    assert!(
        !executed_has_prefix(&mock.executed(), "reg.exe unload "),
        "failed reg load must disarm guard instead of unloading: {:?}",
        mock.executed()
    );

    let err_mock = Arc::new(MockCommandRunner::new());
    err_mock.add_error("reg.exe load ", "spawn failed");
    assert!(
        MountedHiveGuard::load(
            err_mock.clone(),
            "FAIL_ERR",
            Path::new(r"D:\Windows\System32\config\SYSTEM"),
            false,
        )
        .await
        .is_err()
    );
    flush_pending_unloads(Duration::from_secs(5)).await;
    assert!(
        !executed_has_prefix(&err_mock.executed(), "reg.exe unload "),
        "Err from reg load must disarm guard instead of unloading: {:?}",
        err_mock.executed()
    );
}

#[tokio::test]
async fn pending_updates_scan_and_revert_with_readback_verification() {
    let fx = OfflineFixture::new("offline_pending_updates");
    let pending_xml = fx.with_pending_xml();

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "/Get-Packages",
        CmdOutput::with_output(
            crate::modules::DISM_DONE_RESTART_PENDING,
            "Packages listing:\r\nPackage Identity : Package_for_RollupFix~amd64~~22621.3007\r\nState : Install Pending\r\nThe operation completed successfully.\r\n",
            "",
        ),
    );
    add_clean_offline_defaults(&mock);

    let issues = fx
        .module(mock.clone())
        .scan(None)
        .await
        .expect("scan succeeds");
    let pending = issues
        .iter()
        .find(|i| i.id == OFFLINE_PENDING_UPDATES_ID)
        .expect("should detect stuck pending updates");
    assert_eq!(pending.severity, Severity::Critical);
    assert_eq!(pending.risk_score, RiskScore::High);
    assert!(!pending.is_selected, "High-risk revert must start unticked");
    assert!(!pending.advice_only);
    assert_eq!(
        pending.effective_repair_phase(),
        RepairPhase::ComponentStore
    );

    let get_pkg_cmd = mock
        .executed()
        .into_iter()
        .find(|c| cmd_has_arg(c, "/Get-Packages"))
        .expect("DISM /Get-Packages must run");
    assert!(cmd_has_arg(&get_pkg_cmd, "/English"), "{get_pkg_cmd}");
    assert!(cmd_has_arg(&get_pkg_cmd, "/NoRestart"), "{get_pkg_cmd}");

    let fail_mock = Arc::new(MockCommandRunner::new());
    fail_mock.add_response(
        "/RevertPendingActions",
        CmdOutput::ok("The operation completed successfully."),
    );
    assert!(
        fx.module(fail_mock)
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .is_err()
    );
    assert!(pending_xml.exists());

    let still_pending_mock = Arc::new(MockCommandRunner::new());
    let xml_to_delete = pending_xml.clone();
    still_pending_mock.on_command(move |prog, args| {
        if prog == "dism.exe" && args.contains(&"/RevertPendingActions") {
            let _ = std::fs::remove_file(&xml_to_delete);
            return Some(Ok(CmdOutput::ok("The operation completed successfully.")));
        }
        None
    });
    still_pending_mock.add_response(
        "/Get-Packages",
        CmdOutput::ok(
            "Packages listing:\r\nPackage Identity : Pkg_Stuck\r\nState : Uninstall Pending\r\n",
        ),
    );
    assert!(
        fx.module(still_pending_mock.clone())
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .is_err()
    );
    assert!(!pending_xml.exists());
    assert!(
        still_pending_mock
            .executed()
            .iter()
            .any(|c| cmd_has_arg(c, "/Get-Packages"))
    );

    std::fs::write(&pending_xml, b"<PendingTransaction/>").unwrap();
    let ok_mock = Arc::new(MockCommandRunner::new());
    let xml_to_delete2 = pending_xml.clone();
    ok_mock.on_command(move |prog, args| {
        if prog == "dism.exe" && args.contains(&"/RevertPendingActions") {
            let _ = std::fs::remove_file(&xml_to_delete2);
            return Some(Ok(CmdOutput::ok("The operation completed successfully.")));
        }
        None
    });
    ok_mock.add_response(
        "/Get-Packages",
        CmdOutput::ok(
            "Packages listing:\r\nPackage Identity : Pkg_OK\r\nState : Installed\r\nThe operation completed successfully.\r\n",
        ),
    );
    fx.module(ok_mock.clone())
        .fix(OFFLINE_PENDING_UPDATES_ID, None)
        .await
        .expect("immediate revert + read-back succeeds");
    assert!(!pending_xml.exists());
    let executed = ok_mock.executed();
    let revert_cmd = executed
        .iter()
        .find(|c| cmd_has_arg(c, "/RevertPendingActions"))
        .expect("RevertPendingActions must run");
    assert!(cmd_has_arg(revert_cmd, "/English"), "{revert_cmd}");
    assert!(cmd_has_arg(revert_cmd, "/NoRestart"), "{revert_cmd}");
    assert!(executed.iter().any(|c| cmd_has_arg(c, "/Get-Packages")));

    for (case, revert_out) in [
        (
            "deferred_stdout",
            CmdOutput::ok(
                "Reverting pending actions from the image....\r\nThe pending actions will be reverted after the next boot.\r\nThe operation completed successfully.\r\n",
            ),
        ),
        (
            "exit_3010",
            CmdOutput::with_output(
                crate::modules::DISM_DONE_RESTART_PENDING,
                "The operation completed successfully.",
                "",
            ),
        ),
    ] {
        std::fs::write(&pending_xml, b"<PendingTransaction/>").unwrap();
        let deferred_mock = Arc::new(MockCommandRunner::new());
        deferred_mock.add_response("/RevertPendingActions", revert_out);
        deferred_mock.add_response(
            "/Get-Packages",
            CmdOutput::ok(
                "Packages listing:\r\nPackage Identity : Pkg_Pending\r\nState : Install Pending\r\n",
            ),
        );
        fx.module(deferred_mock)
            .fix(OFFLINE_PENDING_UPDATES_ID, None)
            .await
            .unwrap_or_else(|e| panic!("{case}: deferred revert must succeed honestly: {e}"));
        assert!(pending_xml.exists(), "{case}");
    }
}

#[tokio::test]
async fn pending_updates_dism_failure_records_unchecked() {
    let fx = OfflineFixture::new("offline_pending_unchecked");
    fx.with_bcd_store();

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "/Get-Packages",
        CmdOutput::failed(740, "Error: 740 Elevated permissions are required."),
    );
    add_clean_offline_defaults(&mock);

    let module = fx.module(mock);
    let issues = module.scan(None).await.expect("scan finishes cleanly");
    assert!(
        !issues.iter().any(|i| i.id == OFFLINE_PENDING_UPDATES_ID),
        "must not invent a finding on DISM refusal"
    );
    assert_eq!(
        module.not_checked().len(),
        1,
        "failed DISM /Get-Packages must record Unchecked: {:?}",
        module.not_checked()
    );
}

#[tokio::test]
async fn offline_bcd_detects_traps_backs_up_repairs_and_verifies_readback() {
    let fx = OfflineFixture::new("offline_bcd_rescue");
    let bcd_file = fx.with_bcd_store();
    let backup_dir = fx.backup_dir();

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response("/enum {default}", CmdOutput::ok(BCD_WITH_TRAPS));
    add_clean_offline_defaults(&mock);

    let issues = fx
        .module(mock)
        .with_backup_dir(backup_dir.clone())
        .scan(None)
        .await
        .expect("scan succeeds");

    for id in [
        OFFLINE_BCD_SAFEBOOT_ID,
        OFFLINE_BCD_NUMPROC_ID,
        OFFLINE_BCD_TRUNCATE_MEMORY_ID,
        OFFLINE_BCD_REMOVE_MEMORY_ID,
    ] {
        let issue = issues
            .iter()
            .find(|i| i.id == id)
            .unwrap_or_else(|| panic!("expected {id} in {issues:?}"));
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected, "{id} must start unticked");
        assert!(!issue.advice_only);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
    }

    let fix_mock = Arc::new(MockCommandRunner::new());
    fix_mock.add_sequence(
        "/enum {default}",
        [
            Ok(CmdOutput::ok(BCD_WITH_TRAPS)),
            Ok(CmdOutput::ok(BCD_CLEAN)),
        ],
    );
    fix_mock.add_response("/deletevalue {default} safeboot", CmdOutput::ok(""));

    fx.module(fix_mock.clone())
        .with_backup_dir(backup_dir.clone())
        .backing_up_registry(true)
        .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
        .await
        .expect("BCD safeboot repair succeeds");
    assert_eq!(
        count_files_with_ext(&backup_dir, "bcd"),
        1,
        "expected 1 offline BCD backup file"
    );
    let fix_cmds = fix_mock.executed();
    assert_eq!(fix_cmds.len(), 3, "{fix_cmds:?}");
    assert!(cmd_has_arg(&fix_cmds[0], "/enum"));
    assert!(cmd_has_arg(&fix_cmds[1], "/deletevalue") && cmd_has_arg(&fix_cmds[1], "safeboot"));
    assert!(cmd_has_arg(&fix_cmds[2], "/enum"));

    let stuck_mock = Arc::new(MockCommandRunner::new());
    stuck_mock.add_response("/enum {default}", CmdOutput::ok(BCD_WITH_TRAPS));
    stuck_mock.add_response("/deletevalue {default} truncatememory", CmdOutput::ok(""));
    assert!(
        fx.module(stuck_mock.clone())
            .backing_up_registry(false)
            .fix(OFFLINE_BCD_TRUNCATE_MEMORY_ID, None)
            .await
            .is_err()
    );
    assert_eq!(stuck_mock.executed().len(), 3);

    let live_guard_mock = Arc::new(MockCommandRunner::new());
    add_clean_offline_defaults(&live_guard_mock);
    let live_guard_mod = fx
        .module(live_guard_mock.clone())
        .with_live_windows_root(fx.dir.join("LiveWindows"));
    let _ = live_guard_mod.scan(None).await.unwrap();
    assert_eq!(
        live_guard_mod.not_checked().len(),
        1,
        "live-volume BCD must be skipped with Unchecked: {:?}",
        live_guard_mod.not_checked()
    );
    assert!(
        live_guard_mod
            .fix(OFFLINE_BCD_SAFEBOOT_ID, None)
            .await
            .is_err()
    );
    assert!(
        !executed_has_prefix(&live_guard_mock.executed(), "bcdedit.exe"),
        "must never run bcdedit against live host volume: {:?}",
        live_guard_mock.executed()
    );

    std::fs::remove_file(&bcd_file).unwrap();
    let no_bcd_mock = Arc::new(MockCommandRunner::new());
    add_clean_offline_defaults(&no_bcd_mock);
    let no_bcd_mod = fx.module(no_bcd_mock.clone());
    let _ = no_bcd_mod.scan(None).await.unwrap();
    assert_eq!(
        no_bcd_mod.not_checked().len(),
        1,
        "missing BCD must record Unchecked: {:?}",
        no_bcd_mod.not_checked()
    );
    assert!(
        !executed_has_prefix(&no_bcd_mock.executed(), "bcdedit.exe"),
        "must not invoke bcdedit when offline BCD store is missing"
    );
}

#[tokio::test]
async fn offline_winlogon_shell_and_userinit_repair_backup_readback_and_unload() {
    let fx = OfflineFixture::new("offline_winlogon_fix");
    let backup_dir = fx.backup_dir();
    let winlogon_key = r"HKEY_LOCAL_MACHINE\WinMedicOffline_WL_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let reg_export_bytes = utf16le_reg(&format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{winlogon_key}]\r\n\"Shell\"=\"cmd.exe\"\r\n\"Userinit\"=\"\"\r\n"
    ));

    let scan_mock = Arc::new(MockCommandRunner::new());
    scan_mock.add_response(
        "Winlogon /v Shell",
        reg_sz_out(winlogon_key, "Shell", "cmd.exe"),
    );
    scan_mock.add_response(
        "Winlogon /v Userinit",
        reg_sz_out(winlogon_key, "Userinit", ""),
    );
    add_clean_offline_defaults(&scan_mock);

    let issues = fx
        .module(scan_mock.clone())
        .with_mount_prefix("WinMedicOffline_WL")
        .scan(None)
        .await
        .unwrap();
    for id in [OFFLINE_WINLOGON_SHELL_ID, OFFLINE_WINLOGON_USERINIT_ID] {
        let issue = issues
            .iter()
            .find(|i| i.id == id)
            .unwrap_or_else(|| panic!("expected {id}"));
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected, "{id} must start unticked");
        assert!(!issue.advice_only, "{id} must be repairable");
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
    }
    assert_all_loads_unloaded(&scan_mock.executed(), 2);

    struct WinlogonRepairCase {
        issue_id: &'static str,
        value_name: &'static str,
        before_val: &'static str,
        after_val: &'static str,
        expected_backups: usize,
    }
    for case in [
        WinlogonRepairCase {
            issue_id: OFFLINE_WINLOGON_SHELL_ID,
            value_name: "Shell",
            before_val: "cmd.exe",
            after_val: DEFAULT_WINLOGON_SHELL,
            expected_backups: 1,
        },
        WinlogonRepairCase {
            issue_id: OFFLINE_WINLOGON_USERINIT_ID,
            value_name: "Userinit",
            before_val: "",
            after_val: DEFAULT_WINLOGON_USERINIT,
            expected_backups: 2,
        },
    ] {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_written_file("reg.exe export ", 2, reg_export_bytes.clone());
        mock.add_response("reg.exe export ", CmdOutput::ok(""));
        mock.add_response("reg.exe add ", CmdOutput::ok(""));
        let query_pat = format!("Winlogon /v {}", case.value_name);
        mock.add_response(
            query_pat.clone(),
            reg_sz_out(winlogon_key, case.value_name, case.before_val),
        );
        mock.add_response_after(
            "reg.exe add ",
            query_pat,
            reg_sz_out(winlogon_key, case.value_name, case.after_val),
        );

        fx.module(mock.clone())
            .with_mount_prefix("WinMedicOffline_WL")
            .with_backup_dir(backup_dir.clone())
            .backing_up_registry(true)
            .fix(case.issue_id, None)
            .await
            .unwrap_or_else(|e| panic!("{} repair failed: {e}", case.value_name));

        let executed = mock.executed();
        assert_all_loads_unloaded(&executed, 1);
        let export_idx = executed
            .iter()
            .position(|c| c.starts_with("reg.exe export "))
            .expect("backup reg export must run");
        let add_idx = executed
            .iter()
            .position(|c| c.starts_with("reg.exe add ") && cmd_has_arg(c, case.after_val))
            .expect("reg add with default value must run");
        assert!(
            export_idx < add_idx,
            "backup export must run before reg add: {executed:?}"
        );
        assert!(
            RegBackupManager::with_dir(backup_dir.clone())
                .list_backups()
                .is_empty(),
            "offline hive backup must not create an un-restorable host one-click rollback anchor"
        );
        assert_eq!(
            count_files_with_ext(&backup_dir, "reg"),
            case.expected_backups,
            "{} repair must write a standalone .reg backup file",
            case.value_name
        );
    }
}

#[tokio::test]
async fn offline_winlogon_userinit_scan_handles_missing_invalid_valid_and_error_cases() {
    let fx = OfflineFixture::new("offline_winlogon_userinit_missing");
    fx.with_bcd_store();
    let winlogon_key = r"HKEY_LOCAL_MACHINE\WinMedicOffline_UI_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

    struct UserinitScanCase {
        name: &'static str,
        response: CmdOutput,
        expect_issue: bool,
        expected_steps: usize,
        expected_not_checked: usize,
    }

    for case in [
        UserinitScanCase {
            name: "missing",
            response: CmdOutput::with_output(1, "", REG_NOT_FOUND_ERR),
            expect_issue: true,
            expected_steps: 3,
            expected_not_checked: 0,
        },
        UserinitScanCase {
            name: "empty",
            response: reg_sz_out(winlogon_key, "Userinit", ""),
            expect_issue: true,
            expected_steps: 4,
            expected_not_checked: 0,
        },
        UserinitScanCase {
            name: "hijacked",
            response: reg_sz_out(winlogon_key, "Userinit", r"C:\evil.exe,"),
            expect_issue: true,
            expected_steps: 4,
            expected_not_checked: 0,
        },
        UserinitScanCase {
            name: "valid_default",
            response: reg_sz_out(winlogon_key, "Userinit", DEFAULT_WINLOGON_USERINIT),
            expect_issue: false,
            expected_steps: 0,
            expected_not_checked: 0,
        },
        UserinitScanCase {
            name: "query_error",
            response: CmdOutput::with_output(1, "", "ERROR: Access is denied."),
            expect_issue: false,
            expected_steps: 0,
            expected_not_checked: 1,
        },
    ] {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "Winlogon /v Shell",
            reg_sz_out(winlogon_key, "Shell", DEFAULT_WINLOGON_SHELL),
        );
        mock.add_response("Winlogon /v Userinit", case.response);
        add_clean_offline_defaults(&mock);

        let module = fx
            .module(mock.clone())
            .with_mount_prefix("WinMedicOffline_UI")
            .backing_up_registry(true);
        let issues = module.scan(None).await.expect("offline scan succeeds");
        let found = issues.iter().find(|i| i.id == OFFLINE_WINLOGON_USERINIT_ID);

        assert_eq!(
            found.is_some(),
            case.expect_issue,
            "case={}: unexpected issue presence in {issues:?}",
            case.name
        );
        if let Some(issue) = found {
            assert_eq!(issue.severity, Severity::Critical, "case={}", case.name);
            assert_eq!(issue.risk_score, RiskScore::High, "case={}", case.name);
            assert!(!issue.is_selected, "case={}", case.name);
            assert!(!issue.advice_only, "case={}", case.name);
            assert_eq!(
                issue.effective_repair_phase(),
                RepairPhase::PoliciesAndServices,
                "case={}",
                case.name
            );
            assert_eq!(
                issue.fix_steps.len(),
                case.expected_steps,
                "case={}: {:?}",
                case.name,
                issue.fix_steps
            );
        }
        assert_eq!(
            module.not_checked().len(),
            case.expected_not_checked,
            "case={}: {:?}",
            case.name,
            module.not_checked()
        );
        assert_all_loads_unloaded(&mock.executed(), 2);
    }

    // Repairing a missing Userinit restores the default without attempting a `.reg` backup export.
    let fix_mock = Arc::new(MockCommandRunner::new());
    fix_mock.add_response("reg.exe load ", CmdOutput::ok(""));
    fix_mock.add_response("reg.exe unload ", CmdOutput::ok(""));
    fix_mock.add_response("reg.exe add ", CmdOutput::ok(""));
    fix_mock.add_response(
        "Winlogon /v Userinit",
        CmdOutput::with_output(1, "", REG_NOT_FOUND_ERR),
    );
    fix_mock.add_response_after(
        "reg.exe add ",
        "Winlogon /v Userinit",
        reg_sz_out(winlogon_key, "Userinit", DEFAULT_WINLOGON_USERINIT),
    );

    fx.module(fix_mock.clone())
        .with_mount_prefix("WinMedicOffline_UI")
        .with_backup_dir(fx.backup_dir())
        .backing_up_registry(true)
        .fix(OFFLINE_WINLOGON_USERINIT_ID, None)
        .await
        .expect("missing Userinit repair should succeed");

    let executed = fix_mock.executed();
    assert!(
        !executed_has_prefix(&executed, "reg.exe export "),
        "missing Userinit has no existing value to export: {executed:?}"
    );
    assert!(
        executed
            .iter()
            .any(|c| c.starts_with("reg.exe add ") && cmd_has_arg(c, DEFAULT_WINLOGON_USERINIT)),
        "expected reg add restoring DEFAULT_WINLOGON_USERINIT: {executed:?}"
    );
    assert_all_loads_unloaded(&executed, 1);
}

#[tokio::test]
async fn offline_winlogon_repair_always_unloads_hive_on_every_error_path() {
    let fx = OfflineFixture::new("offline_winlogon_unload_err");
    let backup_dir = fx.backup_dir();
    let winlogon_key = r"HKEY_LOCAL_MACHINE\WinMedicOffline_ERR_SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

    let mock_backup_err = Arc::new(MockCommandRunner::new());
    mock_backup_err.add_response("reg.exe load ", CmdOutput::ok(""));
    mock_backup_err.add_response("reg.exe unload ", CmdOutput::ok(""));
    mock_backup_err.add_response(
        "Winlogon /v Shell",
        reg_sz_out(winlogon_key, "Shell", "evil.exe"),
    );
    mock_backup_err.add_response("reg.exe export ", CmdOutput::failed(1, "Access denied"));

    assert!(
        fx.module(mock_backup_err.clone())
            .with_mount_prefix("WinMedicOffline_ERR")
            .with_backup_dir(backup_dir)
            .backing_up_registry(true)
            .fix(OFFLINE_WINLOGON_SHELL_ID, None)
            .await
            .is_err()
    );
    let cmds_a = mock_backup_err.executed();
    assert!(executed_has_prefix(&cmds_a, "reg.exe export "));
    assert!(
        !executed_has_prefix(&cmds_a, "reg.exe add "),
        "must abort before reg add when backup fails"
    );
    assert_all_loads_unloaded(&cmds_a, 1);

    let mock_add_err = Arc::new(MockCommandRunner::new());
    mock_add_err.add_response("reg.exe load ", CmdOutput::ok(""));
    mock_add_err.add_response("reg.exe unload ", CmdOutput::ok(""));
    mock_add_err.add_response("reg.exe add ", CmdOutput::failed(1, "Write protected"));
    mock_add_err.add_response(
        "Winlogon /v Shell",
        reg_sz_out(winlogon_key, "Shell", "evil.exe"),
    );

    assert!(
        fx.module(mock_add_err.clone())
            .with_mount_prefix("WinMedicOffline_ERR")
            .backing_up_registry(false)
            .fix(OFFLINE_WINLOGON_SHELL_ID, None)
            .await
            .is_err()
    );
    let cmds_b = mock_add_err.executed();
    assert!(
        !executed_has_prefix(&cmds_b, "reg.exe export "),
        "auto_backup_registry = false must skip reg export"
    );
    assert!(executed_has_prefix(&cmds_b, "reg.exe add "));
    assert_all_loads_unloaded(&cmds_b, 1);

    let mock_readback_err = Arc::new(MockCommandRunner::new());
    mock_readback_err.add_response("reg.exe load ", CmdOutput::ok(""));
    mock_readback_err.add_response("reg.exe unload ", CmdOutput::ok(""));
    mock_readback_err.add_response("reg.exe add ", CmdOutput::ok(""));
    mock_readback_err.add_response(
        "Winlogon /v Userinit",
        reg_sz_out(winlogon_key, "Userinit", "cmd.exe"),
    );

    assert!(
        fx.module(mock_readback_err.clone())
            .with_mount_prefix("WinMedicOffline_ERR")
            .backing_up_registry(false)
            .fix(OFFLINE_WINLOGON_USERINIT_ID, None)
            .await
            .is_err()
    );
    let cmds_c = mock_readback_err.executed();
    assert!(executed_has_prefix(&cmds_c, "reg.exe add "));
    assert_all_loads_unloaded(&cmds_c, 1);
}

#[tokio::test]
async fn recent_boot_start_drivers_emits_advice_only_by_hand_and_unloads_system_hive() {
    let fx = OfflineFixture::new("offline_boot_drivers");
    fx.with_drivers(&["badboot.sys", "oldboot.sys", "ntfs.sys"]);

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let two_days_ago = now - Duration::from_secs(2 * 86_400);
    let fourteen_days_ago = now - Duration::from_secs(14 * 86_400);

    let services_dump = concat!(
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\BadBootDrv\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\badboot.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\OldBootDrv\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x1\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\oldboot.sys\r\n",
        "\r\n",
        "HKEY_LOCAL_MACHINE\\WinMedicOffline_DRV_SYSTEM\\ControlSet002\\Services\\NTFS\r\n",
        "    Start    REG_DWORD    0x0\r\n",
        "    Type    REG_DWORD    0x2\r\n",
        "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\ntfs.sys\r\n",
    );

    let mtime = move |p: &Path| match p.file_name()?.to_str()? {
        "badboot.sys" | "ntfs.sys" => Some(two_days_ago),
        "oldboot.sys" => Some(fourteen_days_ago),
        _ => None,
    };

    let parsed = registry::parse_reg_query(services_dump);
    let recent = find_recent_boot_drivers(
        &parsed,
        r"HKLM\WinMedicOffline_DRV_SYSTEM\ControlSet002\Services",
        &fx.target.windows_dir,
        now,
        &mtime,
    );
    let matched: Vec<(&str, &str)> = recent
        .iter()
        .map(|d| (d.service_name.as_str(), d.file_name.as_str()))
        .collect();
    assert_eq!(matched, vec![("BadBootDrv", "badboot.sys")]);

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "\\Select /v Current",
        reg_dword_out(
            r"HKEY_LOCAL_MACHINE\WinMedicOffline_DRV_SYSTEM\Select",
            "Current",
            "0x2",
        ),
    );
    mock.add_response("ControlSet002\\Services /s", CmdOutput::ok(services_dump));
    add_clean_offline_defaults(&mock);

    let module = fx
        .module(mock.clone())
        .with_mount_prefix("WinMedicOffline_DRV")
        .with_clock(Arc::new(move || now))
        .with_file_mtime(Arc::new(mtime));

    let issues = module.scan(None).await.expect("scan succeeds");
    let drv_issue = issues
        .iter()
        .find(|i| i.id == OFFLINE_RECENT_BOOT_DRIVERS_ID)
        .expect("should report recently modified non-inbox Start=0 driver");

    assert_eq!(drv_issue.severity, Severity::Critical);
    assert_eq!(drv_issue.risk_score, RiskScore::High);
    assert!(
        drv_issue.advice_only,
        "must never auto-disable boot drivers"
    );
    assert!(!drv_issue.is_selected);
    assert!(
        drv_issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)),
        "all rescue steps must start with BY_HAND: {:?}",
        drv_issue.fix_steps
    );

    let executed = mock.executed();
    assert!(
        executed.iter().any(|c| {
            c == r"reg.exe query HKLM\WinMedicOffline_DRV_SYSTEM\ControlSet002\Services /s"
        }),
        "ControlSet002\\Services must be enumerated: {executed:?}"
    );
    assert!(
        module
            .fix(OFFLINE_RECENT_BOOT_DRIVERS_ID, None)
            .await
            .is_err()
    );
    assert_all_loads_unloaded(&executed, 2);
}

#[tokio::test]
async fn system_services_query_error_records_unchecked_and_still_unloads_hive() {
    let fx = OfflineFixture::new("offline_services_err_unload");
    fx.with_bcd_store();

    let mock = Arc::new(MockCommandRunner::new());
    mock.add_response(
        "ControlSet001\\Services /s",
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    add_clean_offline_defaults(&mock);

    let module = fx
        .module(mock.clone())
        .with_mount_prefix("WinMedicOffline_SVCERR");
    let _ = module.scan(None).await.expect("scan finishes cleanly");

    assert_eq!(
        module.not_checked().len(),
        1,
        "Services /s failure must record Unchecked: {:?}",
        module.not_checked()
    );
    assert_all_loads_unloaded(&mock.executed(), 2);
}

#[tokio::test]
async fn aborting_winlogon_repair_mid_write_still_unloads_software_hive() {
    let fx = OfflineFixture::new("offline_winlogon_abort");
    let runner = Arc::new(RegLifecycleRunner::new(RegStallMode::Add));
    let module = fx.module(runner.clone()).backing_up_registry(false);

    let task = tokio::spawn(async move {
        let _ = module.fix(OFFLINE_WINLOGON_SHELL_ID, None).await;
    });

    tokio::time::timeout(Duration::from_secs(5), runner.started.notified())
        .await
        .expect("reg add should start promptly");
    task.abort();
    let _ = task.await;
    flush_pending_unloads(Duration::from_secs(5)).await;

    let loaded = runner.loaded_keys();
    assert_eq!(loaded.len(), 1, "expected 1 SOFTWARE hive load");
    assert_eq!(
        runner.unloaded_keys(),
        loaded,
        "Drop guard must unload SOFTWARE hive when Winlogon repair is aborted mid-write"
    );
}

#[test]
fn format_root_arg_never_returns_empty_and_strips_device_prefixes() {
    for (input, expected) in [
        (r"\", r"\"),
        ("/", r"\"),
        (r"D:", r"D:\"),
        (r"D:\", r"D:\"),
        (r"D:/", r"D:\"),
        (r"\\?\D:\", r"D:\"),
        (r"\\.\D:\", r"D:\"),
        (r"\\.\C:\Mount\", r"C:\Mount"),
    ] {
        assert_eq!(format_root_arg(Path::new(input)), expected, "{input}");
    }
    for (input, expected) in [
        (r"\\?\Volume{1234}\Windows", r"\\?\Volume{1234}\Windows"),
        (r"\\?\UNC\server\share\Windows", r"\\server\share\Windows"),
    ] {
        assert_eq!(strip_verbatim_prefix(input), expected, "{input}");
    }
}

#[cfg(windows)]
#[test]
fn offline_target_canonicalizes_device_and_junction_paths() {
    let fx = OfflineFixture::new("offline_target_canon");
    let expected_win = trim_trailing_separator(&std::fs::canonicalize(&fx.win).unwrap());
    let expected_root = expected_win.parent().unwrap().to_path_buf();

    let device_path = PathBuf::from(format!(r"\\.\{}", expected_win.display()));
    let from_device =
        OfflineTarget::from_windows_dir(&device_path).expect("device path should resolve");
    assert_eq!(from_device.windows_dir, expected_win);
    assert_eq!(from_device.image_root, expected_root);
    assert_eq!(from_device.boot_dir, expected_root);

    let link_root = fx.dir.join("junction_mount");
    create_junction(&link_root, fx.dir.path());

    let via_junction = OfflineTarget::from_windows_dir(&link_root.join("Windows"))
        .expect("junction path should resolve");
    assert_eq!(via_junction.windows_dir, expected_win);
    assert_eq!(via_junction.image_root, expected_root);
    assert_eq!(via_junction.boot_dir, expected_root);
}

#[test]
fn offline_module_real_uses_programdata_admin_dir_not_temp() {
    let target = winre_d_target();
    let real_mod = OfflineModule::real(target, CancellationToken::new());
    assert!(real_mod.require_admin_sfc_log_dir);
    assert_ne!(real_mod.sfc_log_dir, std::env::temp_dir());
    assert_eq!(real_mod.sfc_log_dir, default_offline_sfc_log_dir());
}

#[test]
fn offline_sfc_log_generates_unique_unpredictable_paths_and_cleans_up() {
    let dir = TempDir::new("offline_sfc_unique");
    let g1 = prepare_offline_sfc_log(dir.path(), false).expect("first log");
    let g2 = prepare_offline_sfc_log(dir.path(), false).expect("second log");

    let p1 = g1.path().to_path_buf();
    let p2 = g2.path().to_path_buf();
    assert_ne!(p1, p2);
    assert!(p1.is_file());
    assert!(p2.is_file());
    let name1 = p1.file_name().unwrap().to_string_lossy();
    let stem_nonce = name1
        .strip_prefix("winmedic_offline_sfc_")
        .and_then(|s| s.strip_suffix(".log"))
        .expect("expected winmedic_offline_sfc_<nonce>.log");
    assert_eq!(stem_nonce.len(), 32, "unexpected nonce: {stem_nonce}");
    assert!(stem_nonce.bytes().all(|b| b.is_ascii_hexdigit()));

    drop(g1);
    drop(g2);
    assert!(!p1.exists(), "log file should be removed on drop");
    assert!(!p2.exists(), "log file should be removed on drop");
}

#[cfg(windows)]
#[tokio::test]
async fn offline_sfc_fix_rejects_junction_log_dir_and_user_writable_dir_when_admin_required() {
    let dir = TempDir::new("offline_sfc_security");
    let real_target_dir = dir.create_dir("real_logs");
    let junction_dir = dir.join("junction_logs");
    create_junction(&junction_dir, &real_target_dir);

    let target = winre_d_target();

    let runner = sfc_log_mock(&[]);
    let module =
        OfflineModule::with_runner(target.clone(), runner.clone(), CancellationToken::new())
            .with_sfc_log_dir(junction_dir.clone());
    assert!(module.fix("offline_sfc_corrupt", None).await.is_err());
    assert!(
        runner.executed().is_empty(),
        "sfc.exe must never run when sfc_log_dir is a junction"
    );

    let nested_child = real_target_dir.join("offline_sfc");
    let runner2 = sfc_log_mock(&[]);
    let module2 = OfflineModule::with_runner(target, runner2.clone(), CancellationToken::new())
        .with_sfc_log_dir(nested_child.clone())
        .requiring_admin_sfc_log_dir(true);
    assert!(module2.fix("offline_sfc_corrupt", None).await.is_err());
    assert!(
        !nested_child.exists(),
        "child offline_sfc dir must not be created beneath a user-owned parent"
    );
    assert!(
        runner2.executed().is_empty(),
        "sfc.exe must never run when admin ACL check fails"
    );

    assert!(read_verified_sfc_log(&real_target_dir, false).is_err());
    let real_log = real_target_dir.join("sfc.log");
    std::fs::write(&real_log, b"ok").unwrap();
    assert!(read_verified_sfc_log(&junction_dir.join("sfc.log"), false).is_err());
    assert!(prepare_offline_sfc_log(&junction_dir.join("nested"), false).is_err());
    assert!(!real_target_dir.join("nested").exists());
}

#[tokio::test]
async fn repair_cancellable_cancelling_winlogon_mid_write_unloads_inline_after_stopping_reg() {
    let fx = OfflineFixture::new("offline_repair_cancel_inline");
    let runner = Arc::new(RegLifecycleRunner::new(RegStallMode::Add));
    let module = fx.module(runner.clone()).backing_up_registry(false);

    let cancel = CancellationToken::new();
    let cancel_for_task = cancel.clone();
    let task = tokio::spawn(async move {
        module
            .repair_cancellable(OFFLINE_WINLOGON_SHELL_ID, None, cancel_for_task)
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), runner.started.notified())
        .await
        .expect("reg add should start promptly");
    cancel.cancel();

    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("repair_cancellable should finish promptly after cancel")
        .expect("repair task must not panic");
    assert!(
        outcome.is_none(),
        "cancelled repair_cancellable must return None, got {outcome:?}"
    );

    let log = runner.events();
    let drop_idx = log
        .iter()
        .position(|e| e == "add_dropped")
        .expect("in-flight reg add future must be dropped on cancel");
    let unload_idx = log
        .iter()
        .position(|e| e.starts_with("unload:"))
        .expect("guard.unload().await must complete inline before returning None");
    assert!(
        drop_idx < unload_idx,
        "reg add must be stopped before reg unload starts: {log:?}"
    );
    assert_eq!(runner.loaded_keys(), runner.unloaded_keys());
}

#[tokio::test]
async fn repair_cancellable_pre_cancelled_skips_mount_and_mid_load_cancel_flushes_unload() {
    let fx = OfflineFixture::new("offline_repair_cancel_load");

    let mock = Arc::new(MockCommandRunner::new());
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let pre_res = fx
        .module(mock.clone())
        .repair_cancellable(OFFLINE_WINLOGON_USERINIT_ID, None, pre_cancel)
        .await;
    assert!(pre_res.is_none());
    assert!(
        mock.executed().is_empty(),
        "pre-cancelled repair must not mount SOFTWARE hive: {:?}",
        mock.executed()
    );

    let stall_runner = Arc::new(RegLifecycleRunner::new(RegStallMode::Load));
    let mid_mod = fx.module(stall_runner.clone()).backing_up_registry(false);
    let cancel = CancellationToken::new();
    let cancel_for_task = cancel.clone();
    let task = tokio::spawn(async move {
        mid_mod
            .repair_cancellable(OFFLINE_WINLOGON_SHELL_ID, None, cancel_for_task)
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), stall_runner.started.notified())
        .await
        .expect("reg load should start promptly");
    cancel.cancel();

    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("repair_cancellable should return promptly after mid-load cancel")
        .expect("task must not panic");
    assert!(outcome.is_none());
    let loaded = stall_runner.loaded_keys();
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        stall_runner.unloaded_keys(),
        loaded,
        "mid-load cancel must flush Drop-queued reg unload before returning None"
    );
}

#[tokio::test]
async fn flush_pending_unloads_waits_for_concurrent_callers_and_survives_timeout() {
    let runner = Arc::new(RegLifecycleRunner::new(RegStallMode::GatedUnload));

    let mount_key = {
        let guard = MountedHiveGuard::load(
            runner.clone(),
            "GATED_FLUSH",
            Path::new(r"D:\Windows\System32\config\SOFTWARE"),
            false,
        )
        .await
        .expect("load succeeds");
        guard.mount_key().to_string()
    };

    tokio::time::timeout(Duration::from_secs(5), runner.started.notified())
        .await
        .expect("background reg unload should start");

    flush_pending_unloads(Duration::from_millis(20)).await;
    assert!(
        runner.unloaded_keys().is_empty(),
        "gated unload must still be running after short timeout"
    );

    let f1 = tokio::spawn(flush_pending_unloads(Duration::from_secs(5)));
    let f2 = tokio::spawn(flush_pending_unloads(Duration::from_secs(5)));
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!f1.is_finished(), "first flush must still wait");
    assert!(!f2.is_finished(), "second concurrent flush must still wait");

    runner.release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), async {
        f1.await.unwrap();
        f2.await.unwrap();
    })
    .await
    .expect("both concurrent flushes must finish once unload completes");

    assert_eq!(
        runner.unloaded_keys(),
        vec![mount_key],
        "background unload must have completed before either flush returned"
    );
}
