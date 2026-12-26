use super::sweep::clean_filtered;
use super::winsxs::{WINSXS_UNPARSEABLE_NOT_CHECKED, analysis_percent};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;
use std::fs::File;
use std::sync::atomic::{AtomicI64, Ordering};

const TEST_MB: u64 = 1;
const TEST_BYTES: u64 = TEST_MB * 1024 * 1024;
const REBOOT_BIN: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_analyze_reboot_pending.bin");
const ELEV_BIN: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_elevation_required_english.bin");

fn sandboxed(dir: &TempDir, runner: Arc<dyn CommandRunner>) -> SystemCleanerModule {
    sandboxed_mb(dir, runner, ModuleConfig::default().temp_clean_threshold_mb)
}
fn sandboxed_mb(dir: &TempDir, runner: Arc<dyn CommandRunner>, mb: u64) -> SystemCleanerModule {
    let cfg = ModuleConfig {
        temp_clean_threshold_mb: mb,
        ..ModuleConfig::default()
    };
    SystemCleanerModule::with_runner_and_paths(cfg, runner, CleanerPaths::rooted_at(dir.path()))
}
fn dism_out(pkgs: u32) -> CmdOutput {
    CmdOutput::ok(format!(
        "Explorer Reported Size of Component Store : 12.86 GB\n\
         Number of Reclaimable Packages : {pkgs}\nComponent Store Cleanup Recommended : Yes\n"
    ))
}
fn cbs(ts: &str, keys: u32, ft: u64, pending: bool) -> ComponentStoreState {
    ComponentStoreState {
        last_modified_utc: ts.into(),
        packages_subkeys: keys,
        packages_last_write_ft: ft,
        pending_servicing: pending,
    }
}
fn dism_cmds(m: &MockCommandRunner) -> Vec<String> {
    m.executed()
        .into_iter()
        .filter(|c| c.contains("dism.exe"))
        .collect()
}
fn winsxs_mock(init: CmdOutput, clean: CmdOutput, after: Option<CmdOutput>) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("AnalyzeComponentStore", init);
    m.add_response("StartComponentCleanup", clean);
    if let Some(out) = after {
        m.add_response_after("StartComponentCleanup", "AnalyzeComponentStore", out);
    }
    m
}
fn data_file(td: &TempDir, name: &str) -> PathBuf {
    CleanerPaths::rooted_at(td.path())
        .data_dir
        .unwrap()
        .join(name)
}

#[cfg(windows)]
fn mk_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
    let out = std::process::Command::new(cmd)
        .args(["/c", "mklink", "/J"])
        .arg(link.to_string_lossy().replace('/', "\\"))
        .arg(target.to_string_lossy().replace('/', "\\"))
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
#[cfg(windows)]
fn set_ro(path: &Path, ro: bool) {
    let mut p = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(ro);
    let _ = std::fs::set_permissions(path, p);
}
#[cfg(windows)]
fn lock_excl(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}
pub(crate) fn written_ago(path: &Path, created: Duration, modified: Duration) {
    use std::os::windows::fs::FileTimesExt;
    let now = std::time::SystemTime::now();
    let f = File::options().write(true).open(path).unwrap();
    f.set_times(
        std::fs::FileTimes::new()
            .set_created(now - created)
            .set_modified(now - modified),
    )
    .unwrap();
}

#[test]
fn parse_winsxs_locales_and_unparseable() {
    for (inp, rec, pkgs, parsed, size) in [
        (
            "Explorer Reported Size of Component Store : 8.12 GB\nNumber of Reclaimable Packages : 3\nComponent Store Cleanup Recommended : Yes\n",
            true,
            3,
            Some(3),
            Some("8.12 GB"),
        ),
        (
            "Größe des Komponentenspeichers laut Explorer : 9.45 GB\nAnzahl der wiederverwendbaren Pakete : 5\nBereinigung des Komponentenspeichers empfohlen : Ja\n",
            true,
            5,
            Some(5),
            Some("9.45 GB"),
        ),
        (
            "Number of Reclaimable Packages : 0\nComponent Store Cleanup Recommended : No\n",
            false,
            0,
            Some(0),
            None,
        ),
        (
            "Nombre de packages récupérables : 4\n",
            false,
            0,
            None,
            None,
        ),
        ("", false, 0, None, None),
    ] {
        let a = parse_winsxs_analysis(inp);
        assert_eq!(
            (
                a.cleanup_recommended,
                a.reclaimable_packages,
                a.parsed_reclaimable_packages,
                a.reported_size.as_deref()
            ),
            (rec, pkgs, parsed, size)
        );
    }
}

#[tokio::test]
async fn winsxs_scan_fix_3010_and_leftover_contracts() {
    let td = TempDir::new("winsxs_unparseable");
    let paths = CleanerPaths::rooted_at(td.path());
    paths.remember_packages_left(Some(2));
    let m = MockCommandRunner::healthy_pc()
        .with_override("AnalyzeComponentStore", CmdOutput::ok("Foreign\r\n"));
    let mod1 = sandboxed(&td, Arc::new(m));
    assert!(
        mod1.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
    );
    assert_eq!(mod1.not_checked(), [WINSXS_UNPARSEABLE_NOT_CHECKED]);
    assert_eq!(paths.packages_left_by_last_cleanup(), Some(2));

    let elev = String::from_utf8_lossy(ELEV_BIN).into_owned();
    let r740 = MockCommandRunner::healthy_pc().with_override(
        "AnalyzeComponentStore",
        CmdOutput::with_output(740, elev, ""),
    );
    let m740 = sandboxed(&TempDir::new("w740"), Arc::new(r740));
    assert!(
        m740.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
            && m740.not_checked().len() == 1
    );

    // Real 3010 fixture + /NoRestart on every DISM invocation + leftover note clearing.
    let reboot = CmdOutput::with_output(3010, crate::utils::decode::decode_output(REBOOT_BIN), "");
    let r = winsxs_mock(
        reboot,
        CmdOutput::with_output(3010, "ok", ""),
        Some(dism_out(0)),
    );
    let m_ok = sandboxed(&TempDir::new("w_ok"), Arc::new(r.clone()));
    let i = m_ok
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.id == "sys_clean_winsxs")
        .unwrap();
    assert!(i.frees_unmeasured && i.deletes_files && i.pace == Some(RepairPace::Minutes));
    assert!(matches!(
        m_ok.repair("sys_clean_winsxs", None).await.unwrap(),
        Repaired::Changed(_)
    ));
    let cmds = dism_cmds(&r);
    assert_eq!(cmds.len(), 3);
    assert!(cmds.iter().all(|c| c.contains(" /NoRestart ")));

    let td_l = TempDir::new("w_left");
    let ml = winsxs_mock(dism_out(2), CmdOutput::ok("ok"), None);
    let mod_l = sandboxed(&td_l, Arc::new(ml));
    mod_l.scan(None).await.unwrap();
    assert!(matches!(
        mod_l.repair("sys_clean_winsxs", None).await.unwrap(),
        Repaired::NothingToRemove(_)
    ));
    let m_same = MockCommandRunner::new();
    m_same.add_response("AnalyzeComponentStore", dism_out(2));
    assert!(
        sandboxed(&td_l, Arc::new(m_same))
            .scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_winsxs")
    );
    let m_more = MockCommandRunner::new();
    m_more.add_response("AnalyzeComponentStore", dism_out(3));
    assert!(
        sandboxed(&td_l, Arc::new(m_more))
            .scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "sys_clean_winsxs")
    );

    // Error propagation
    let mf = MockCommandRunner::new();
    mf.add_response(
        "StartComponentCleanup",
        CmdOutput::failed(5, "Access denied"),
    );
    assert!(
        sandboxed(&TempDir::new("wf"), Arc::new(mf))
            .fix("sys_clean_winsxs", None)
            .await
            .is_err()
    );
    assert_eq!(
        analysis_percent(Duration::from_secs(146), Duration::from_secs(292)),
        52
    );
}

#[tokio::test]
async fn winsxs_cache_and_cbs_hive_probe() {
    use crate::modules::system_cleaner::winsxs::read_component_store_state_from_root;
    use winreg::RegKey;

    let m = winsxs_mock(dism_out(8), CmdOutput::ok("ok"), None);
    let td = TempDir::new("wcache");
    let now = Arc::new(AtomicI64::new(1_765_000_000));
    let st = Arc::new(Mutex::new(Some(cbs("t0", 5162, 1000, false))));
    let (nr, sr) = (now.clone(), st.clone());
    let mod_c = sandboxed(&td, Arc::new(m.clone()))
        .with_store_probe(move || sr.lock().unwrap().clone())
        .with_clock(move || nr.load(Ordering::SeqCst));
    let n_an = |mc: &MockCommandRunner| {
        mc.executed()
            .iter()
            .filter(|c| c.contains("/AnalyzeComponentStore"))
            .count()
    };
    mod_c.scan(None).await.unwrap();
    now.fetch_add(3600, Ordering::SeqCst);
    mod_c.scan(None).await.unwrap();
    assert_eq!(n_an(&m), 1);
    *st.lock().unwrap() = Some(cbs("t1", 5163, 1000, false));
    mod_c.scan(None).await.unwrap();
    assert_eq!(n_an(&m), 2);
    *st.lock().unwrap() = Some(cbs("t1", 5163, 1000, true));
    mod_c.scan(None).await.unwrap();
    assert_eq!(n_an(&m), 3);

    let hive = TempDir::new("cbs_hive");
    let root = RegKey::load_app_key(hive.path().join("cbs.dat"), false).unwrap();
    assert_eq!(read_component_store_state_from_root(&root), None);
    let (ck, _) = root
        .create_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing")
        .unwrap();
    ck.create_subkey("Packages")
        .unwrap()
        .0
        .create_subkey("P1")
        .unwrap();
    ck.set_value("LastModified_UTC", &"2026/12/13/09:38:48")
        .unwrap();
    let (rp, _) = ck.create_subkey("RebootPending").unwrap();
    let (sp, _) = ck.create_subkey("SessionsPending").unwrap();
    sp.set_value("Exclusive", &0u32).unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .is_cacheable()
    );
    rp.set_value("Pending", &1u32).unwrap();
    assert!(
        !read_component_store_state_from_root(&root)
            .unwrap()
            .is_cacheable()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn sweep_junction_lock_and_cancel_safety_invariants() {
    let td = TempDir::new("sweep_all");
    let deep = td.write_file("work/l1/l2/l3/chunk.bin", [0xAAu8; 1024]);
    let zero = td.write_file("work/zero.tmp", b"");
    let work = td.join("work");
    assert_eq!(
        (
            scan_path_recursive(&work).files,
            scan_path_recursive(&work).bytes
        ),
        (2, 1024)
    );
    assert_eq!(clean_path_contents(&work).deleted_files, 2);
    assert!(!deep.exists() && !zero.exists());

    let ro = td.write_file("ro/sub/f.tmp", [1u8; 128]);
    set_ro(&ro, true);
    assert_eq!(clean_path_contents(&td.join("ro")).deleted_files, 1);
    let keep = td.write_file("flt/k/keep.me", b"stay");
    td.write_file("flt/k/drop.tmp", b"gone1");
    assert_eq!(
        clean_filtered(&td.join("flt"), &|p| p
            .file_name()
            .is_some_and(|n| n == "keep.me"))
        .deleted_files,
        1
    );
    assert!(keep.exists());

    // Child junction unlinked, root junction refused, log junction untouched, locked file counted.
    let target = TempDir::new("j_target");
    let sentinel = target.write_file("inner/keep.log", b"safe");
    let sub = td.create_dir("j_src/sub");
    let child_j = sub.join("link");
    mk_junction(&child_j, target.path());
    assert_eq!(clean_path_contents(&td.join("j_src")).deleted_files, 1);
    assert!(!child_j.exists() && sentinel.exists());

    let root_j = td.join("root_j");
    mk_junction(&root_j, target.path());
    assert_eq!(clean_path_contents(&root_j), CleanStats::default());
    assert_eq!(clean_log_dir_files(&root_j), CleanStats::default());
    assert!(sentinel.exists());
    let _ = std::fs::remove_dir(&root_j);

    let lk_dir = td.create_dir("lk");
    let unlocked = td.write_file("lk/ok.txt", b"del");
    let locked = td.write_file("lk/lock.tmp", [9u8; 512]);
    set_ro(&locked, true);
    let hold = lock_excl(&locked);
    let ls = clean_path_contents(&lk_dir);
    assert_eq!(
        (ls.deleted_files, ls.skipped_locked, ls.locked_bytes),
        (1, 1, 512)
    );
    assert!(!unlocked.exists() && locked.exists());
    drop(hold);
    set_ro(&locked, false);

    // Junctions in place of CrashDumps / DirectX are ignored on scan and fix.
    let tdj = TempDir::new("j_swept");
    let doc = tdj.write_file("victim/keep.docx", b"");
    File::options()
        .write(true)
        .open(&doc)
        .unwrap()
        .set_len(2 << 20)
        .unwrap();
    let dumps = tdj.join("AppData/Local/CrashDumps");
    std::fs::create_dir_all(dumps.parent().unwrap()).unwrap();
    mk_junction(&dumps, &tdj.join("victim"));
    let mj = sandboxed_mb(
        &tdj,
        Arc::new(MockCommandRunner::with_default_success()),
        TEST_MB,
    );
    assert!(
        !mj.scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "sys_clean_error_reporting")
    );
    mj.fix("sys_clean_error_reporting", None).await.unwrap();
    assert!(doc.exists());
    let _ = std::fs::remove_dir(&dumps);
}

#[tokio::test]
async fn logs_temp_age_thresholds_recycle_bin_and_isolation() {
    let tc = TempDir::new("cbs_keep");
    let live = tc.write_file(
        "Windows/Logs/CBS/CBS.log",
        vec![0u8; TEST_BYTES as usize + 1],
    );
    let arch = tc.write_file("Windows/Logs/CBS/CbsPersist_2026.cab", [0u8; 2048]);
    let mc = sandboxed_mb(&tc, Arc::new(MockCommandRunner::new()), 1);
    assert!(
        mc.scan(None)
            .await
            .unwrap()
            .iter()
            .all(|i| i.id != "sys_clean_setup_logs")
    );
    mc.fix("sys_clean_setup_logs", None).await.unwrap();
    assert!(live.exists() && !arch.exists());

    const DAY: Duration = Duration::from_secs(86_400);
    let tt = TempDir::new("temp_age");
    let old = tt.write_file("old.tmp", [0u8; 100]);
    let fresh = tt.write_file("fresh.tmp", [0u8; 3000]);
    written_ago(&old, 3 * DAY, 2 * DAY);
    assert_eq!(scan_temp_dir(tt.path(), TEMP_FILE_MIN_AGE).files, 1);
    assert_eq!(
        clean_temp_dir(tt.path(), TEMP_FILE_MIN_AGE).deleted_files,
        1
    );
    assert!(!old.exists() && fresh.exists());

    let td = TempDir::new("thresh");
    for rel in [
        "Windows/SoftwareDistribution/DeliveryOptimization/f.dat",
        "AppData/Local/Google/Chrome/User Data/Default/Cache/f1",
        "Windows/Panther/setupact.log",
        "AppData/Local/CrashDumps/app.dmp",
        "AppData/Local/D3DSCache/shader.bin",
        "$Recycle.Bin/S-1-5-21/$RITEM.bin",
        "Windows/SystemTemp/svc.tmp",
    ] {
        let f = td.write_file(rel, b"");
        File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_len(TEST_BYTES + 1)
            .unwrap();
    }
    let above = sandboxed_mb(&td, Arc::new(MockCommandRunner::new()), TEST_MB)
        .scan(None)
        .await
        .unwrap();
    for id in [
        "sys_clean_delivery_optimization",
        "sys_clean_browser_cache",
        "sys_clean_setup_logs",
        "sys_clean_error_reporting",
        "sys_clean_shader_certs",
        "sys_clean_recycle_bin",
        "sys_clean_system_temp",
    ] {
        assert!(above.iter().any(|i| i.id == id), "{id}");
    }
    let bin = above
        .iter()
        .find(|i| i.id == "sys_clean_recycle_bin")
        .unwrap();
    assert_eq!(bin.risk_score, RiskScore::Medium);
    assert!(bin.deletes_files && !bin.is_selected);

    assert!(
        RecycleBinReport::parse("DRIVE C ERR locked")
            .into_result(CleanStats::default(), false, true, || "x".into())
            .is_err()
    );
    let tb = TempDir::new("rbin");
    let stub = tb.write_file("$Recycle.Bin/S-1-5-21/desktop.ini", [1u8; 129]);
    assert_eq!(
        clean_recycle_bin_contents(&tb.join("$Recycle.Bin")).deleted_files,
        0
    );
    assert!(stub.exists());
    let rm = MockCommandRunner::new();
    rm.add_response("Clear-RecycleBin", CmdOutput::failed(1, "denied"));
    assert!(
        sandboxed(&tb, Arc::new(rm))
            .fix("sys_clean_recycle_bin", None)
            .await
            .is_err()
    );

    let inert = CleanerPaths::inert();
    assert!(
        discover_browser_cache_dirs(&inert.local_app_data, &inert.app_data).is_empty()
            && inert.recycle_bins.is_empty()
    );
    assert_eq!(
        data_file(&td, WINSXS_ANALYSIS_CACHE_FILE).parent(),
        CleanerPaths::rooted_at(td.path()).data_dir.as_deref()
    );
}
