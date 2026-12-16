use super::sweep::clean_filtered;
use super::winsxs::{
    ANALYSIS_STARTS_AT, ANALYSIS_WAITS_AT, DISM_ANALYZE_TIMEOUT, WINSXS_UNPARSEABLE_NOT_CHECKED,
    analysis_percent, store_not_checked,
};
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;
use std::fs::{File, create_dir_all};

/// A module whose every filesystem root lives inside `dir`.
///
/// `scan` and `fix` delete for real, so no test may ever construct this
/// module with [`CleanerPaths::from_env`] — that would point it at the test
/// machine's own browser caches, WER archives and `C:\Windows\Panther`.
fn sandboxed(dir: &TempDir, runner: Arc<dyn CommandRunner>) -> SystemCleanerModule {
    sandboxed_with_config(dir, runner, ModuleConfig::default())
}

fn sandboxed_with_config(
    dir: &TempDir,
    runner: Arc<dyn CommandRunner>,
    config: ModuleConfig,
) -> SystemCleanerModule {
    SystemCleanerModule::with_runner_and_paths(config, runner, CleanerPaths::rooted_at(dir.path()))
}

fn sandboxed_with_threshold(
    dir: &TempDir,
    runner: Arc<dyn CommandRunner>,
    threshold_mb: u64,
) -> SystemCleanerModule {
    sandboxed_with_config(
        dir,
        runner,
        ModuleConfig {
            temp_clean_threshold_mb: threshold_mb,
            ..ModuleConfig::default()
        },
    )
}

#[test]
fn test_parse_winsxs_english() {
    let sample = "\
Explorer Reported Size of Component Store : 8.12 GB
Actual Size of Component Store : 7.85 GB
    Shared with Windows : 4.50 GB
    Backups and Disabled Features : 2.50 GB
    Cache and Temporary Data : 0.85 GB
Date of Last Cleanup : 2026-08-10 14:00:00
Number of Reclaimable Packages : 3
Component Store Cleanup Recommended : Yes
The operation completed successfully.";

    let analysis = parse_winsxs_analysis(sample);
    assert!(analysis.cleanup_recommended);
    assert_eq!(analysis.reclaimable_packages, 3);
    assert_eq!(analysis.parsed_reclaimable_packages, Some(3));
    assert_eq!(analysis.reported_size, Some("8.12 GB".to_string()));
    assert_eq!(analysis.backups_size, Some("2.50 GB".to_string()));
    assert_eq!(analysis.cache_size, Some("0.85 GB".to_string()));
}

#[test]
fn test_parse_winsxs_german() {
    let sample = "\
Größe des Komponentenspeichers laut Explorer : 9.45 GB
Tatsächliche Größe des Komponentenspeichers : 8.90 GB
    Für Windows freigegeben : 5.10 GB
    Sicherungen und deaktivierte Features : 3.15 GB
    Cache und temporäre Daten : 0.65 GB
Datum der letzten Bereinigung : 2026-08-01 10:00:00
Anzahl der wiederverwendbaren Pakete : 5
Bereinigung des Komponentenspeichers empfohlen : Ja
Der Vorgang wurde erfolgreich beendet.";

    let analysis = parse_winsxs_analysis(sample);
    assert!(analysis.cleanup_recommended);
    assert_eq!(analysis.reclaimable_packages, 5);
    assert_eq!(analysis.parsed_reclaimable_packages, Some(5));
    assert_eq!(analysis.reported_size, Some("9.45 GB".to_string()));
    assert_eq!(analysis.backups_size, Some("3.15 GB".to_string()));
    assert_eq!(analysis.cache_size, Some("0.65 GB".to_string()));
}

#[test]
fn test_parse_winsxs_no_cleanup_needed() {
    let sample = "\
Explorer Reported Size of Component Store : 6.00 GB
Actual Size of Component Store : 5.80 GB
Number of Reclaimable Packages : 0
Component Store Cleanup Recommended : No
The operation completed successfully.";

    let analysis = parse_winsxs_analysis(sample);
    assert!(!analysis.cleanup_recommended);
    assert_eq!(analysis.reclaimable_packages, 0);
    assert_eq!(analysis.parsed_reclaimable_packages, Some(0));
}

/// M13: Unparseable/foreign DISM output yields `parsed_reclaimable_packages == None`,
/// distinct from `Some(0)`.
#[test]
fn parse_winsxs_distinguishes_unparseable_output_from_zero() {
    let analysis = parse_winsxs_analysis("Nombre de packages récupérables : 4\n");
    assert_eq!(analysis.parsed_reclaimable_packages, None);

    let zero = parse_winsxs_analysis("Number of Reclaimable Packages : 0\n");
    assert_eq!(zero.parsed_reclaimable_packages, Some(0));
}

fn add_healthy_driver_store(mock: &MockCommandRunner) {
    mock.add_response(
        "pnputil.exe",
        CmdOutput::ok(
            "Published Name:     oem1.inf\r\n\
             Original Name:      demo.inf\r\n\
             Provider Name:      Contoso\r\n\
             Class Name:         System\r\n\
             Class GUID:         {4d36e97d-e325-11ce-bfc1-08002be10318}\r\n\
             Driver Version:     01/01/2026 1.0.0.0\r\n\
             Signer Name:        Microsoft Windows Hardware Compatibility Publisher\r\n",
        ),
    );
    mock.add_response(
        "Win32_PnPSignedDriver",
        CmdOutput::ok(
            "oem1.inf|Contoso|{4d36e97d-e325-11ce-bfc1-08002be10318}|1.0.0.0|ROOT\\DEMO\\0000\r\n",
        ),
    );
}

#[tokio::test]
async fn unparseable_winsxs_output_marks_not_checked_and_preserves_remembered_count() {
    let td = TempDir::new("winsxs_unparseable");
    let paths = CleanerPaths::rooted_at(td.path());
    paths.remember_packages_left(Some(2));

    let mock = MockCommandRunner::new();
    add_healthy_driver_store(&mock);
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Unexpected locale output without English labels\r\n"),
    );
    let module = sandboxed(&td, Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
    assert_eq!(module.not_checked(), [WINSXS_UNPARSEABLE_NOT_CHECKED]);
    assert_eq!(
        paths.packages_left_by_last_cleanup(),
        Some(2),
        "unparseable output must not erase winsxs_packages_left.txt"
    );

    // During repair, unparseable post-cleanup output must take the (_, None)
    // path instead of claiming "0 reclaimable packages" or deleting the note.
    let mock2 = MockCommandRunner::new();
    mock2.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock2.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Unexpected locale output\r\n"),
    );
    let msg = sandboxed(&td, Arc::new(mock2))
        .fix("sys_clean_winsxs", None)
        .await
        .unwrap();
    assert!(!msg.contains("0 reclaimable packages"), "{msg}");
    assert_eq!(paths.packages_left_by_last_cleanup(), Some(2));
}

#[test]
fn test_scan_and_clean_path_recursive() {
    let td = TempDir::new("scan_clean_test");
    td.write_file("file1.txt", b"hello world");
    td.write_file("sub/file2.txt", b"second file content");
    td.write_file("sub/deep/file3.txt", b"third file");

    let stats = scan_path_recursive(td.path());
    assert_eq!(stats.files, 3);
    assert_eq!(stats.bytes, 11 + 19 + 10);

    let clean_res = clean_path_contents(td.path());
    assert_eq!(clean_res.deleted_files, 3);
    assert_eq!(clean_res.freed_bytes, 11 + 19 + 10);
    assert_eq!(clean_res.skipped_locked, 0);

    let stats_after = scan_path_recursive(td.path());
    assert_eq!(stats_after.files, 0);
    assert_eq!(stats_after.bytes, 0);
}

/// M8: A directory junction inside a swept tree is unlinked with `remove_dir`
/// (not `remove_file`, which fails with Access Denied on Windows), without
/// touching files inside the junction target.
#[cfg(windows)]
#[test]
fn sweep_tree_removes_directory_junction_without_touching_target() {
    use std::os::windows::process::CommandExt;

    let td = TempDir::new("sweep_junction_src");
    let target = TempDir::new("sweep_junction_target");
    let sentinel = target.write_file("keep.txt", b"do not delete");

    let sub = td.create_dir("sub");
    let junction = sub.join("link_to_target");
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(target.path())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    assert!(junction.symlink_metadata().unwrap().is_symlink());

    let stats = clean_path_contents(td.path());
    assert_eq!(stats.deleted_files, 1, "{stats:?}");
    assert_eq!(stats.skipped_locked, 0, "{stats:?}");
    assert!(!junction.exists(), "junction itself must be removed");
    assert!(!sub.exists(), "parent folder must now be removable");
    assert!(
        sentinel.exists(),
        "files inside the junction target must NEVER be deleted"
    );
}

#[cfg(windows)]
#[test]
fn sweep_removes_read_only_files_and_nested_directories() {
    let td = TempDir::new("sweep_readonly_nested");
    let ro_file = td.write_file("nested/deep/readonly.tmp", [1u8; 128]);
    let normal_file = td.write_file("nested/normal.tmp", [2u8; 64]);
    let mut perms = std::fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&ro_file, perms).unwrap();

    let stats = clean_path_contents(td.path());
    assert_eq!(stats.deleted_files, 2, "{stats:?}");
    assert_eq!(stats.freed_bytes, 192, "{stats:?}");
    assert_eq!(stats.skipped_locked, 0, "{stats:?}");
    assert!(!ro_file.exists(), "read-only file must be deleted");
    assert!(!normal_file.exists());
    assert!(
        !td.join("nested").exists(),
        "emptied nested directories must be removed"
    );
}

#[cfg(windows)]
#[test]
fn sweep_refuses_root_at_or_behind_junction_without_touching_target() {
    use std::os::windows::process::CommandExt;

    let td = TempDir::new("sweep_root_junction");
    let target = TempDir::new("sweep_root_junction_target");
    let inner_sentinel = target.write_file("inner/keep.log", b"do not delete");
    let junction = td.join("link");
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(target.path())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    assert_eq!(clean_path_contents(&junction), CleanStats::default());
    assert_eq!(
        clean_path_contents(&junction.join("inner")),
        CleanStats::default()
    );
    assert_eq!(clean_log_dir_files(&junction), CleanStats::default());
    assert_eq!(
        clean_log_dir_files(&junction.join("inner")),
        CleanStats::default()
    );
    assert!(
        inner_sentinel.exists(),
        "target files behind a junction must never be touched"
    );

    let _ = std::fs::remove_dir(&junction);
}

#[cfg(windows)]
#[test]
fn sweep_tree_leaves_filtered_files_and_non_empty_parents_intact() {
    let td = TempDir::new("sweep_filtered_nested");
    let keep = td.write_file("keep_dir/sub/keep.me", b"stay");
    let drop_sibling = td.write_file("keep_dir/sub/drop.tmp", b"gone1");
    let drop_branch = td.write_file("drop_dir/nested/drop.tmp", b"gone22");

    let stats = clean_filtered(td.path(), &|p| {
        p.file_name().is_some_and(|n| n == "keep.me")
    });
    assert_eq!(stats.deleted_files, 2, "{stats:?}");
    assert_eq!(stats.freed_bytes, 11, "{stats:?}");
    assert!(keep.exists(), "filtered file must remain");
    assert!(!drop_sibling.exists());
    assert!(!drop_branch.exists());
    assert!(td.join("keep_dir/sub").exists());
    assert!(
        !td.join("drop_dir").exists(),
        "empty non-filtered directory branch must be removed"
    );
}

#[cfg(windows)]
#[test]
fn sweep_log_dir_files_never_follows_or_deletes_junction_target() {
    use std::os::windows::process::CommandExt;

    let td = TempDir::new("sweep_log_junction_src");
    let target = TempDir::new("sweep_log_junction_target");
    let target_log = target.write_file("victim.log", b"must survive");
    let local_log = td.write_file("local.log", b"delete me");
    let junction = td.join("linked_logs");
    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(target.path())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");

    let stats = clean_log_dir_files(td.path());
    assert_eq!(stats.deleted_files, 1, "{stats:?}");
    assert_eq!(stats.freed_bytes, 9, "{stats:?}");
    assert!(!local_log.exists());
    assert!(junction.exists(), "log sweep does not unlink junctions");
    assert!(
        target_log.exists(),
        "log files inside a junction target must NEVER be deleted"
    );

    let _ = std::fs::remove_dir(&junction);
}

#[cfg(windows)]
#[test]
fn safe_fs_holds_directory_against_concurrent_rename_while_open() {
    let td = TempDir::new("safe_fs_rename_lock");
    let sub = td.create_dir("target_dir");
    let renamed = td.join("moved_dir");

    let handle = super::safe_fs::open_dir_no_follow(&sub, true).expect("open dir without delete");
    assert!(
        std::fs::rename(&sub, &renamed).is_err(),
        "directory held without FILE_SHARE_DELETE must not be renamable mid-sweep"
    );
    drop(handle);
    std::fs::rename(&sub, &renamed).expect("rename succeeds after handle closes");
    assert!(renamed.exists());
}

#[cfg(windows)]
#[test]
fn sweep_locked_read_only_file_counts_locked_bytes_and_stays_intact() {
    use std::os::windows::fs::OpenOptionsExt;

    let td = TempDir::new("sweep_locked_ro");
    let locked = td.write_file("locked.tmp", [9u8; 512]);
    let mut perms = std::fs::metadata(&locked).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&locked, perms).unwrap();

    let _hold = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();

    let stats = clean_path_contents(td.path());
    assert_eq!(stats.deleted_files, 0, "{stats:?}");
    assert_eq!(stats.skipped_locked, 1, "{stats:?}");
    assert_eq!(stats.locked_bytes, 512, "{stats:?}");
    assert!(locked.exists());
    assert!(std::fs::metadata(&locked).unwrap().permissions().readonly());
    drop(_hold);
    let mut perms = std::fs::metadata(&locked).unwrap().permissions();
    // Windows-only test cleanup: clears `FILE_ATTRIBUTE_READONLY` so `TempDir::drop`
    // can remove the file (the Unix world-writable hazard does not apply).
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    let _ = std::fs::set_permissions(&locked, perms);
}

/// Cancelling a repair drops the future that waits for the sweep. The
/// sweep went on to the end of the folder all the same.
#[tokio::test]
async fn a_sweep_stops_before_its_next_file_once_its_repair_is_cancelled() {
    let td = TempDir::new("cancelled_sweep");
    for n in 0..200 {
        td.write_file(format!("file_{n:03}.tmp"), b"x");
    }
    let (at_tenth, tenth_reached) = tokio::sync::oneshot::channel::<()>();
    let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
    let (done, sweep_done) = tokio::sync::oneshot::channel::<CleanStats>();

    let dir = td.path().to_path_buf();
    let waiting = tokio::spawn(sweep_blocking(move || {
        // The sweep holds at its tenth file until the test has cancelled.
        let seen = std::cell::Cell::new(0);
        let at_tenth = std::cell::Cell::new(Some(at_tenth));
        let stats = clean_filtered(&dir, &|_| {
            seen.set(seen.get() + 1);
            if seen.get() == 10 {
                let _ = at_tenth.take().unwrap().send(());
                let _ = may_go_on.recv();
            }
            false
        });
        let _ = done.send(stats);
    }));

    tenth_reached.await.unwrap();
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    go_on.send(()).unwrap();

    let stats = sweep_done.await.unwrap();
    assert_eq!(stats.deleted_files, 10, "the file in hand, and no more");
    assert_eq!(std::fs::read_dir(td.path()).unwrap().count(), 190);

    // A sweep nobody cancels runs to the end, on a thread used before.
    let dir = td.path().to_path_buf();
    let stats = sweep_blocking(move || clean_path_contents(&dir))
        .await
        .unwrap();
    assert_eq!(stats.deleted_files, 190);
}

#[test]
fn test_scan_and_clean_log_dir_files() {
    let td = TempDir::new("log_clean_test");
    td.write_file("setupact.log", b"log data 1");
    td.write_file("archive.cab", b"cab archive");
    td.write_file("important.doc", b"do not delete me");
    td.write_file("sub/CbsPersist_1.log", b"cbs log");
    td.write_file("sub/test.etl", b"etl trace");

    let stats = scan_log_dir_files(td.path());
    assert_eq!(stats.files, 3); // .log, .cab, .etl; System Integrity reads the CbsPersist log

    let clean_res = clean_log_dir_files(td.path());
    assert_eq!(clean_res.deleted_files, 3);

    assert!(td.join("important.doc").exists());
    assert!(td.join("sub/CbsPersist_1.log").exists());
    assert!(!td.join("setupact.log").exists());
}

#[test]
fn a_log_held_open_by_a_service_is_neither_counted_nor_swept() {
    use std::os::windows::fs::OpenOptionsExt;

    let td = TempDir::new("log_active_held");
    let active = td.write_file("dism.log", [0u8; 4096]);
    let archive = td.write_file("CbsPersist_20261005062713.cab", [0u8; 2048]);

    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&active)
        .expect("failed to hold dism.log open");

    let stats = scan_log_dir_files(td.path());
    assert_eq!(stats.files, 1, "only the compressed archive is reclaimable");
    assert_eq!(stats.bytes, 2048);

    let clean = clean_log_dir_files(td.path());
    assert_eq!(clean.deleted_files, 1);
    assert_eq!(clean.freed_bytes, 2048);
    assert_eq!(
        clean.skipped_locked, 0,
        "a log deliberately left alone is not a failed deletion"
    );
    assert!(!archive.exists());
    assert!(active.exists());

    assert_eq!(scan_log_dir_files(td.path()), DirStats::default());
}

#[tokio::test]
async fn the_cbs_logs_system_integrity_reads_are_kept_when_nothing_holds_them() {
    let td = TempDir::new("cbs_logs_unheld");
    let live = td.write_file("Windows/Logs/CBS/CBS.log", reportable_payload());
    let persisted = td.write_file(
        "Windows/Logs/CBS/CbsPersist_20261008190827.log",
        reportable_payload(),
    );
    let archive = td.write_file(
        "Windows/Logs/CBS/CbsPersist_20261005062713.cab",
        [0u8; 2048],
    );

    assert_eq!(
        scan_log_dir_files(&td.join("Windows/Logs/CBS")),
        DirStats {
            bytes: 2048,
            files: 1
        },
        "only the compressed archive counts"
    );
    let module = sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), 1);
    let issues = module.scan(None).await.unwrap();
    assert!(
        issues.iter().all(|i| i.id != "sys_clean_setup_logs"),
        "the logs System Integrity reads are no reclaimable space"
    );

    let message = module.fix("sys_clean_setup_logs", None).await.unwrap();
    assert!(live.exists(), "the sweep deleted CBS.log");
    assert!(persisted.exists(), "the sweep deleted a CbsPersist log");
    assert!(!archive.exists(), "the archive is still reclaimable");
    assert!(message.contains("1 files deleted"), "{message}");
}

#[test]
fn test_browser_cache_discovery() {
    let td = TempDir::new("browser_discovery");
    let local_app_data = td.join("Local");
    let app_data = td.join("Roaming");

    td.write_file(
        "Local/Google/Chrome/User Data/Default/Cache/data_0",
        b"cache",
    );
    td.write_file(
        "Local/Google/Chrome/User Data/Profile 1/Code Cache/js/entry",
        b"code",
    );
    td.write_file(
        "Local/Microsoft/Edge/User Data/Default/Cache/data_1",
        b"edge cache",
    );
    td.write_file(
        "Local/BraveSoftware/Brave-Browser/User Data/Default/Cache/data_2",
        b"brave cache",
    );
    td.write_file(
        "Local/BraveSoftware/Brave-Browser/User Data/Profile 2/GPUCache/shader",
        b"brave gpu",
    );
    td.write_file("Local/Opera Software/Opera Stable/Cache/data_3", b"opera");
    td.write_file(
        "Local/Opera Software/Opera GX Stable/Code Cache/js/entry",
        b"opera gx",
    );
    td.write_file("Roaming/Opera Software/Opera Stable/Cache/data_4", b"old");
    td.write_file(
        "Local/Mozilla/Firefox/Profiles/abc.default/cache2/entries/1",
        b"ff cache",
    );

    let dirs = discover_browser_cache_dirs(&local_app_data, &app_data);

    let mut total_stats = DirStats::default();
    for dir in &dirs {
        let stats = scan_path_recursive(dir);
        total_stats.bytes += stats.bytes;
        total_stats.files += stats.files;
    }
    assert_eq!(
        total_stats.files, 9,
        "every mocked cache entry must be reachable from the discovered dirs"
    );
}

#[test]
fn a_chromium_user_data_root_yields_only_real_profile_caches() {
    let td = TempDir::new("chromium_profiles");
    let local_app_data = td.join("Local");
    let app_data = td.join("Roaming");

    td.write_file(
        "Local/BraveSoftware/Brave-Browser/User Data/Default/Cache/data_0",
        b"kept",
    );
    td.write_file(
        "Local/BraveSoftware/Brave-Browser/User Data/Local State",
        b"not a profile",
    );
    td.write_file(
        "Local/BraveSoftware/Brave-Browser/User Data/ShaderCache/entry",
        b"not a profile either",
    );

    let dirs = discover_browser_cache_dirs(&local_app_data, &app_data);

    assert!(
        dirs.iter()
            .all(|d| !d.to_string_lossy().contains("Local State")
                && !d.to_string_lossy().contains("ShaderCache")),
        "only Default and Profile N directories may be swept: {:?}",
        dirs
    );
    assert_eq!(dirs.len(), 3, "the three caches of the one real profile");
}

#[test]
fn a_machine_without_any_browser_discovers_nothing() {
    let td = TempDir::new("no_browsers");
    let dirs = discover_browser_cache_dirs(&td.join("Local"), &td.join("Roaming"));
    assert!(dirs.is_empty());
}

#[tokio::test]
async fn the_component_store_is_analysed_last_after_the_powershell_calls() {
    let mock = MockCommandRunner::with_default_success();
    let td = TempDir::new("winsxs_last");
    sandboxed(&td, Arc::new(mock.clone()))
        .scan(None)
        .await
        .unwrap();

    let executed = mock.executed();
    let dism = executed
        .iter()
        .position(|cmd| cmd.contains("AnalyzeComponentStore"))
        .expect("DISM ran");
    assert_eq!(dism, executed.len() - 1, "{executed:?}");
    assert_eq!(
        executed[dism - 1],
        MockCommandRunner::WAITED_FOR_POWERSHELL,
        "{executed:?}"
    );
}

#[tokio::test]
async fn test_winsxs_scan_and_fix() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Explorer Reported Size of Component Store : 8.12 GB\n\
             Number of Reclaimable Packages : 2\n\
             Component Store Cleanup Recommended : Yes\n",
        ),
    );
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 0\n"),
    );

    let td = TempDir::new("winsxs_scan_fix");
    let module = sandboxed(&td, Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();

    let winsxs = issues.iter().find(|i| i.id == "sys_clean_winsxs");
    assert!(winsxs.is_some());
    let issue = winsxs.unwrap();
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.title.contains("2 reclaimable packages"));
    assert_eq!(issue.pace, Some(RepairPace::Minutes));
    assert!(issue.frees_unmeasured);
    assert!(issue.deletes_files);

    let fix_res = module.fix("sys_clean_winsxs", None).await;
    assert!(fix_res.is_ok());
    assert!(fix_res.unwrap().contains("StartComponentCleanup finished"));

    let executed = mock.executed();
    assert!(
        executed
            .iter()
            .any(|cmd| cmd.contains("AnalyzeComponentStore"))
    );
    assert!(
        executed
            .iter()
            .any(|cmd| cmd.contains("StartComponentCleanup"))
    );
}

#[tokio::test]
async fn a_recommended_cleanup_with_nothing_reclaimable_raises_no_issue() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Explorer Reported Size of Component Store : 10.24 GB\n\
             Backups and Disabled Features : 4.43 GB\n\
             Number of Reclaimable Packages : 0\n\
             Component Store Cleanup Recommended : Yes\n",
        ),
    );

    let td = TempDir::new("winsxs_nothing_to_reclaim");
    let module = sandboxed(&td, Arc::new(mock));
    let issues = module.scan(None).await.unwrap();

    assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
}

fn store_with_reclaimable(packages: u32) -> CmdOutput {
    CmdOutput::ok(format!(
        "Explorer Reported Size of Component Store : 12.86 GB\n\
         Number of Reclaimable Packages : {packages}\n\
         Component Store Cleanup Recommended : Yes\n"
    ))
}

async fn winsxs_finding(td: &TempDir, packages: u32) -> Option<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(packages));
    sandboxed(td, Arc::new(mock))
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.id == "sys_clean_winsxs")
}

#[tokio::test]
async fn a_cleanup_that_removes_nothing_has_nothing_to_remove_and_is_not_raised_again() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(2));

    let td = TempDir::new("winsxs_removes_nothing");
    let module = sandboxed(&td, Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();
    assert!(issues.iter().any(|i| i.id == "sys_clean_winsxs"));

    match module.repair("sys_clean_winsxs", None).await {
        Ok(Repaired::NothingToRemove(why)) => {
            assert!(why.contains("still reports 2 reclaimable"), "{why}");
            assert!(!why.contains("grace period"), "{why}");
        }
        other => panic!("a cleanup that removed nothing, not {other:?}"),
    }
    let dism: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|cmd| cmd.contains("dism.exe"))
        .collect();
    assert_eq!(dism.len(), 3, "scan, cleanup, count: {dism:?}");
    assert!(dism[1].contains("StartComponentCleanup"), "{dism:?}");

    assert!(
        winsxs_finding(&td, 2).await.is_none(),
        "what the cleanup leaves is not raised again"
    );
}

#[tokio::test]
async fn a_used_or_old_scan_count_is_counted_again() {
    let dism_calls = |mock: &MockCommandRunner| {
        mock.executed()
            .into_iter()
            .filter(|cmd| cmd.contains("dism.exe"))
            .collect::<Vec<_>>()
    };
    let mock = || {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "StartComponentCleanup",
            CmdOutput::ok("The operation completed successfully."),
        );
        mock.add_response("AnalyzeComponentStore", store_with_reclaimable(4));
        mock.add_response_after(
            "StartComponentCleanup",
            "AnalyzeComponentStore",
            store_with_reclaimable(0),
        );
        mock
    };

    let td = TempDir::new("winsxs_count_used");
    let runner = mock();
    let module = sandboxed(&td, Arc::new(runner.clone()));
    module.scan(None).await.unwrap();
    match module.repair("sys_clean_winsxs", None).await {
        Ok(Repaired::Changed(msg)) => assert!(msg.contains("0 reclaimable"), "{msg}"),
        other => panic!("a cleanup that removed four packages, not {other:?}"),
    }
    assert_eq!(dism_calls(&runner).len(), 3, "scan, cleanup, count");
    module.repair("sys_clean_winsxs", None).await.unwrap();
    let dism = dism_calls(&runner);
    assert_eq!(dism.len(), 6, "then count, cleanup, count: {dism:?}");
    assert!(dism[3].contains("AnalyzeComponentStore"), "{dism:?}");

    let td = TempDir::new("winsxs_count_old");
    let runner = mock();
    let module = sandboxed(&td, Arc::new(runner.clone())).with_scan_count_max_age(Duration::ZERO);
    module.scan(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    module.repair("sys_clean_winsxs", None).await.unwrap();
    let dism = dism_calls(&runner);
    assert_eq!(dism.len(), 4, "scan, count, cleanup, count: {dism:?}");
    assert!(dism[1].contains("AnalyzeComponentStore"), "{dism:?}");
}

#[tokio::test]
async fn dism_is_never_left_asking_for_a_restart() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(2));
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        store_with_reclaimable(0),
    );

    let td = TempDir::new("winsxs_no_restart");
    let module = sandboxed(&td, Arc::new(mock.clone()));
    module.scan(None).await.unwrap();
    module.fix("sys_clean_winsxs", None).await.unwrap();
    let dism: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|cmd| cmd.contains("dism.exe"))
        .collect();
    assert_eq!(dism.len(), 3, "scan, cleanup, count: {dism:?}");
    assert!(
        dism.iter().all(|cmd| cmd.contains(" /NoRestart ")),
        "{dism:?}"
    );
}

#[tokio::test]
async fn more_packages_than_the_last_cleanup_left_are_raised_again() {
    let td = TempDir::new("winsxs_more_than_left");
    CleanerPaths::rooted_at(td.path()).remember_packages_left(Some(2));

    let issue = winsxs_finding(&td, 3).await.expect("a new update");
    assert!(issue.title.contains("3 reclaimable packages"));
}

#[tokio::test]
async fn the_note_is_dropped_once_the_store_reports_another_number() {
    let td = TempDir::new("winsxs_note_dropped");
    let paths = CleanerPaths::rooted_at(td.path());
    paths.remember_packages_left(Some(2));

    assert!(winsxs_finding(&td, 0).await.is_none());
    assert_eq!(paths.packages_left_by_last_cleanup(), None);
    assert!(winsxs_finding(&td, 2).await.is_some());
}

#[tokio::test]
async fn a_damaged_note_hides_nothing() {
    let td = TempDir::new("winsxs_note_damaged");
    let data_dir = CleanerPaths::rooted_at(td.path())
        .data_dir
        .expect("rooted_at must provide data_dir");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join(WINSXS_PACKAGES_LEFT_FILE), b"\xff\xfe2").unwrap();

    assert!(winsxs_finding(&td, 2).await.is_some());
}

#[tokio::test]
async fn a_cleanup_that_removed_some_says_what_it_left() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(4));
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        store_with_reclaimable(2),
    );

    let td = TempDir::new("winsxs_removed_some");
    let message = sandboxed(&td, Arc::new(mock))
        .fix("sys_clean_winsxs", None)
        .await
        .unwrap();

    assert!(message.contains("StartComponentCleanup finished"));
    assert!(
        message.contains("still reports 2 reclaimable package"),
        "the result must not read as a clean store: {}",
        message
    );
    assert!(winsxs_finding(&td, 2).await.is_none());
}

#[tokio::test]
async fn the_cleanup_shows_its_progress() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("[==========================100.0%==========================]\r\nThe operation completed successfully."),
    );
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 0\n"),
    );

    let td = TempDir::new("winsxs_progress");
    let module = sandboxed(&td, Arc::new(mock));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<FixProgress>(32);
    module.fix("sys_clean_winsxs", Some(tx)).await.unwrap();

    let mut lines = Vec::new();
    while let Some(progress) = rx.recv().await {
        lines.extend(progress.console_line);
    }
    assert!(lines.iter().any(|l| l.contains("100.0%")), "{lines:?}");
}

#[tokio::test]
async fn the_cleanup_announces_and_streams_post_cleanup_verification() {
    let captured =
        include_bytes!("../../../tests/fixtures/console/dism_analyze_reboot_pending.bin");
    let analyze_stdout = String::from_utf8_lossy(captured).into_owned();

    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(4));
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok(
            "[==========================100.0%==========================]\r\nThe operation completed successfully.",
        ),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, analyze_stdout, ""),
    );

    let td = TempDir::new("winsxs_verify_stream");
    let module = sandboxed(&td, Arc::new(mock));
    // Fresh scan count avoids a pre-cleanup recount so we isolate cleanup -> verification.
    module.scan(None).await.unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<FixProgress>(256);
    module.repair("sys_clean_winsxs", Some(tx)).await.unwrap();

    let mut events = Vec::new();
    while let Some(progress) = rx.recv().await {
        events.push(progress);
    }
    let verify_idx = events
        .iter()
        .position(|p| {
            p.step_description
                .contains("Verifying WinSxS component store after cleanup")
        })
        .expect("verification sub-step must be announced");
    assert!(
        events[verify_idx + 1..]
            .iter()
            .filter_map(|p| p.console_line.as_deref())
            .any(|line| line.contains("4.7%")),
        "post-cleanup AnalyzeComponentStore must stream its DISM progress bar"
    );
    // Plain streamed lines must leave step_description empty so they do not reset step state.
    assert!(
        events[verify_idx + 1..]
            .iter()
            .all(|p| p.step_description.is_empty()),
        "streamed DISM output lines must not emit step changes"
    );
}

#[tokio::test]
async fn cancelling_during_post_cleanup_verification_keeps_completed_cleanup() {
    use tokio::sync::Notify;

    struct BlockingVerifyRunner {
        verify_started: Arc<Notify>,
        cleanup_started: Arc<Notify>,
        block_cleanup: bool,
    }

    #[async_trait::async_trait]
    impl CommandRunner for BlockingVerifyRunner {
        async fn run(
            &self,
            _program: &str,
            _args: &[&str],
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            Ok(store_with_reclaimable(3))
        }

        async fn run_streaming(
            &self,
            _program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            if args.contains(&"/StartComponentCleanup") {
                self.cleanup_started.notify_one();
                if self.block_cleanup {
                    std::future::pending::<()>().await;
                }
                Ok(CmdOutput::ok("The operation completed successfully."))
            } else {
                self.verify_started.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
    }

    // 1. Cancel during post-cleanup verification -> completed cleanup is kept!
    let verify_started = Arc::new(Notify::new());
    let runner = Arc::new(BlockingVerifyRunner {
        verify_started: verify_started.clone(),
        cleanup_started: Arc::new(Notify::new()),
        block_cleanup: false,
    });
    let td = TempDir::new("winsxs_cancel_verify");
    let module = Arc::new(sandboxed(&td, runner));
    module.scan(None).await.unwrap();

    let cancel = CancellationToken::new();
    let cancel_for_task = cancel.clone();
    let module_for_task = module.clone();
    let task = tokio::spawn(async move {
        module_for_task
            .repair_cancellable("sys_clean_winsxs", None, cancel_for_task)
            .await
    });
    verify_started.notified().await;
    cancel.cancel();

    let outcome = task.await.unwrap();
    match outcome {
        Some(Ok(Repaired::Changed(msg))) => {
            assert!(msg.contains("StartComponentCleanup finished"), "{msg}");
            assert!(msg.contains("skipped after cancellation"), "{msg}");
        }
        other => panic!("expected completed cleanup after verification cancel, got {other:?}"),
    }

    // 2. Cancel during StartComponentCleanup itself -> genuinely cancelled (None).
    let cleanup_started = Arc::new(Notify::new());
    let runner2 = Arc::new(BlockingVerifyRunner {
        verify_started: Arc::new(Notify::new()),
        cleanup_started: cleanup_started.clone(),
        block_cleanup: true,
    });
    let td2 = TempDir::new("winsxs_cancel_cleanup");
    let module2 = Arc::new(sandboxed(&td2, runner2));
    module2.scan(None).await.unwrap();

    let cancel2 = CancellationToken::new();
    let cancel2_for_task = cancel2.clone();
    let module2_for_task = module2.clone();
    let task2 = tokio::spawn(async move {
        module2_for_task
            .repair_cancellable("sys_clean_winsxs", None, cancel2_for_task)
            .await
    });
    cleanup_started.notified().await;
    cancel2.cancel();

    assert_eq!(task2.await.unwrap(), None);
}

#[tokio::test]
async fn a_timed_out_post_cleanup_verification_still_succeeds() {
    let mock = MockCommandRunner::new();
    mock.add_sequence(
        "AnalyzeComponentStore",
        [
            Ok(store_with_reclaimable(2)),
            Err("Command 'dism.exe' timed out after 180s".to_string()),
        ],
    );
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );

    let td = TempDir::new("winsxs_verify_timeout");
    let module = sandboxed(&td, Arc::new(mock)).with_verify_timeout(Duration::from_secs(180));
    module.scan(None).await.unwrap();

    let result = module.repair("sys_clean_winsxs", None).await;
    match result {
        Ok(Repaired::Changed(msg)) => {
            assert!(msg.contains("StartComponentCleanup finished"), "{msg}");
            assert!(!msg.contains("0 reclaimable packages"), "{msg}");
        }
        other => panic!("timed out verification must still keep cleanup success, got {other:?}"),
    }
}

#[tokio::test]
async fn a_cleanup_that_emptied_the_store_reports_the_zero() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 0\n"),
    );

    let td = TempDir::new("winsxs_recount_zero");
    let module = sandboxed(&td, Arc::new(mock));
    let message = module.fix("sys_clean_winsxs", None).await.unwrap();

    assert!(message.contains("0 reclaimable packages"));
}

#[tokio::test]
async fn test_winsxs_scan_ignores_failed_dism_run() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::with_output(
            740,
            "Number of Reclaimable Packages : 7\n\
             Component Store Cleanup Recommended : Yes\n",
            "Error: 740 - elevated permissions required",
        ),
    );

    let td = TempDir::new("winsxs_failed_dism");
    let module = sandboxed(&td, Arc::new(mock));
    let issues = module.scan(None).await.unwrap();

    assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
}

const ANALYSIS_RESTART_PENDING: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_analyze_reboot_pending.bin");

fn analysis_restart_pending() -> CmdOutput {
    CmdOutput::with_output(
        3010,
        crate::utils::decode::decode_output(ANALYSIS_RESTART_PENDING),
        "",
    )
}

#[tokio::test]
async fn the_analysis_is_read_while_a_restart_is_pending() {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", analysis_restart_pending());

    let td = TempDir::new("winsxs_restart_pending");
    let issues = sandboxed(&td, Arc::new(mock)).scan(None).await.unwrap();

    let winsxs = issues.iter().find(|i| i.id == "sys_clean_winsxs");
    assert!(
        winsxs.is_some_and(|i| i.title.contains("(4 reclaimable packages)")),
        "{issues:?}"
    );
}

async fn store_steps(mock: MockCommandRunner, dir: &str) -> (Vec<Issue>, Vec<String>, Vec<String>) {
    add_healthy_driver_store(&mock);
    let td = TempDir::new(dir);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ModuleProgress>(1024);
    let module = sandboxed(&td, Arc::new(mock));
    let issues = module.scan(Some(tx)).await.unwrap();
    let mut steps = Vec::new();
    while let Ok(p) = rx.try_recv() {
        steps.push(format!(
            "{}: {}",
            p.current_step,
            p.log_message.unwrap_or_default()
        ));
    }
    let from = steps
        .iter()
        .position(|s| s.starts_with("Analysing the WinSxS component store"))
        .expect("the analysis was announced");
    (issues, steps.split_off(from + 1), module.not_checked())
}

const DISM_ELEVATION_REQUIRED: &[u8] =
    include_bytes!("../../../tests/fixtures/console/dism_elevation_required_english.bin");

#[tokio::test]
async fn an_analysis_that_did_not_finish_is_said_to_be_unchecked() {
    let refused = MockCommandRunner::new();
    refused.add_response(
        "AnalyzeComponentStore",
        CmdOutput::with_output(740, String::from_utf8_lossy(DISM_ELEVATION_REQUIRED), ""),
    );
    for (mock, dir, reason) in [
        (refused, "winsxs_refused", "DISM ended with exit code 740"),
        (
            MockCommandRunner::new(),
            "winsxs_no_answer",
            "No mock response configured",
        ),
    ] {
        let (issues, steps, not_checked) = store_steps(mock, dir).await;
        assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
        assert!(
            steps
                .iter()
                .any(|s| s.starts_with("Component store not checked: ") && s.contains(reason)),
            "{steps:?}"
        );
        assert_eq!(
            not_checked,
            ["The component store was not checked: DISM's analysis did not finish."]
        );
    }
}

#[test]
fn an_analysis_that_ran_out_of_time_says_how_long_it_was_given() {
    let reason = crate::utils::cmd::timed_out("dism.exe", DISM_ANALYZE_TIMEOUT);
    assert_eq!(
        store_not_checked(&reason, DISM_ANALYZE_TIMEOUT),
        "The component store was not checked: DISM's analysis took longer than 15 minutes."
    );
}

#[tokio::test]
async fn the_next_scan_that_finishes_takes_the_note_back() {
    let mock = MockCommandRunner::new();
    add_healthy_driver_store(&mock);
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::with_output(740, String::from_utf8_lossy(DISM_ELEVATION_REQUIRED), ""),
    );
    mock.add_response_after(
        "AnalyzeComponentStore",
        "AnalyzeComponentStore",
        store_with_reclaimable(0),
    );
    let td = TempDir::new("winsxs_note_taken_back");
    let module = sandboxed(&td, Arc::new(mock));

    module.scan(None).await.unwrap();
    assert_eq!(module.not_checked().len(), 1);
    module.scan(None).await.unwrap();
    assert!(module.not_checked().is_empty());
}

#[tokio::test]
async fn an_analysis_that_finished_is_not_said_to_be_unchecked() {
    for (packages, dir) in [(0, "winsxs_checked_0"), (2, "winsxs_checked_2")] {
        let mock = MockCommandRunner::new();
        mock.add_response("AnalyzeComponentStore", store_with_reclaimable(packages));
        let (_, steps, not_checked) = store_steps(mock, dir).await;
        assert!(
            !steps.iter().any(|s| s.contains("not checked")),
            "{steps:?}"
        );
        assert!(not_checked.is_empty(), "{not_checked:?}");
    }
}

#[test]
fn the_analysis_bar_runs_by_the_clock_and_then_waits() {
    let expected = Duration::from_secs(292);
    let at = |seconds| analysis_percent(Duration::from_secs(seconds), expected);
    assert_eq!(at(0), ANALYSIS_STARTS_AT);
    assert_eq!(at(146), 52);
    assert_eq!(at(292), ANALYSIS_WAITS_AT);
    assert_eq!(at(900), ANALYSIS_WAITS_AT);
    assert_eq!(
        analysis_percent(Duration::from_secs(5), Duration::ZERO),
        ANALYSIS_WAITS_AT
    );
}

struct SlowAnalysis(MockCommandRunner, Duration);

#[async_trait::async_trait]
impl CommandRunner for SlowAnalysis {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        limit: Duration,
    ) -> Result<CmdOutput, String> {
        if args.contains(&"/AnalyzeComponentStore") {
            tokio::time::sleep(self.1).await;
        }
        self.0.run(program, args, limit).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        limit: Duration,
    ) -> Result<CmdOutput, String> {
        self.0.run_streaming(program, args, log_tx, limit).await
    }
}

fn analysis_seconds_file(td: &TempDir) -> PathBuf {
    CleanerPaths::rooted_at(td.path())
        .data_dir
        .unwrap()
        .join(WINSXS_ANALYSIS_SECONDS_FILE)
}

#[tokio::test]
async fn the_bar_moves_while_the_store_is_analysed() {
    let td = TempDir::new("winsxs_bar_moves");
    let note = analysis_seconds_file(&td);
    create_dir_all(note.parent().unwrap()).unwrap();
    std::fs::write(&note, "2").unwrap();

    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(2));
    let runner = SlowAnalysis(mock, Duration::from_millis(600));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ModuleProgress>(1024);
    sandboxed(&td, Arc::new(runner))
        .with_analysis_tick(Duration::from_millis(50))
        .scan(Some(tx))
        .await
        .unwrap();

    let mut all = Vec::new();
    while let Ok(p) = rx.try_recv() {
        all.push((p.progress_percent, p.current_step));
    }
    let percents: Vec<u8> = all.iter().map(|(percent, _)| *percent).collect();
    assert!(
        percents.is_sorted(),
        "the bar never goes back: {percents:?}"
    );

    let step = "Analysing the WinSxS component store (DISM, took 2s last time)...";
    let during: Vec<u8> = all
        .iter()
        .filter(|(_, s)| s == step)
        .map(|(percent, _)| *percent)
        .collect();
    assert_eq!(during.first(), Some(&ANALYSIS_STARTS_AT), "{all:?}");
    assert!(during.len() >= 4, "{during:?}");
    let last = *during.last().unwrap();
    assert!((20..=50).contains(&last), "{during:?}");

    assert_eq!(std::fs::read_to_string(&note).unwrap(), "0");
}

#[tokio::test]
async fn only_a_finished_analysis_is_remembered() {
    let td = TempDir::new("winsxs_bar_note");
    let note = analysis_seconds_file(&td);

    let refused = MockCommandRunner::new();
    refused.add_response(
        "AnalyzeComponentStore",
        CmdOutput::with_output(740, String::from_utf8_lossy(DISM_ELEVATION_REQUIRED), ""),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ModuleProgress>(1024);
    sandboxed(&td, Arc::new(refused))
        .scan(Some(tx))
        .await
        .unwrap();
    let mut steps = Vec::new();
    while let Ok(p) = rx.try_recv() {
        steps.push(p.current_step);
    }
    assert!(
        steps.iter().any(
            |s| s == "Analysing the WinSxS component store (DISM, can take several minutes)..."
        ),
        "{steps:?}"
    );
    assert!(!note.exists());

    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(0));
    sandboxed(&td, Arc::new(mock)).scan(None).await.unwrap();
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "0");
}

#[tokio::test]
async fn the_repair_counts_while_a_restart_is_pending() {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", analysis_restart_pending());
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, "Number of Reclaimable Packages : 0\n", ""),
    );

    let td = TempDir::new("winsxs_restart_pending_fix");
    let module = sandboxed(&td, Arc::new(mock));
    module.scan(None).await.unwrap();
    let repaired = module.fix("sys_clean_winsxs", None).await.unwrap();

    assert!(
        repaired.contains("The store now reports 0 reclaimable packages."),
        "{repaired}"
    );
}

#[tokio::test]
async fn a_cleanup_that_ends_with_a_restart_pending_is_a_repair() {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", analysis_restart_pending());
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::with_output(3010, "The operation completed successfully.\r\n", ""),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, "Number of Reclaimable Packages : 0\n", ""),
    );

    let td = TempDir::new("winsxs_cleanup_restart_pending");
    let module = sandboxed(&td, Arc::new(mock));
    module.scan(None).await.unwrap();
    let repaired = module.fix("sys_clean_winsxs", None).await.unwrap();
    assert!(
        repaired.ends_with("0 reclaimable packages. Restart Windows to finish it."),
        "{repaired}"
    );
}

#[tokio::test]
async fn cleanup_3010_with_unchanged_remaining_packages_is_changed_and_clears_note() {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(3));
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::with_output(3010, "The operation completed successfully.\r\n", ""),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, "Number of Reclaimable Packages : 3\n", ""),
    );

    let td = TempDir::new("winsxs_3010_unchanged");
    let paths = CleanerPaths::rooted_at(td.path());
    let data_dir = paths.data_dir.as_ref().unwrap();
    let note_file = data_dir.join(WINSXS_PACKAGES_LEFT_FILE);
    let cache_file = data_dir.join(WINSXS_ANALYSIS_CACHE_FILE);

    let module = sandboxed(&td, Arc::new(mock))
        .with_store_probe(|| Some(cbs_state("2026/12/13/10:00:00", 5000, 1000, false)))
        .with_clock(|| 1_765_000_000);
    module.scan(None).await.unwrap();

    // Seed a pre-existing note after scan to verify repair clears it on 3010.
    paths.remember_packages_left(Some(9));
    assert!(note_file.exists());

    match module.repair("sys_clean_winsxs", None).await.unwrap() {
        Repaired::Changed(msg) => {
            assert!(msg.contains("3 reclaimable package(s)"), "{msg}");
            assert!(
                msg.ends_with("Restart Windows to finish it."),
                "must include restart note: {msg}"
            );
            assert!(
                !msg.contains("different number"),
                "must not claim suppression when note is cleared: {msg}"
            );
        }
        other => panic!("3010 cleanup must be Repaired::Changed, got {other:?}"),
    }
    assert!(
        !note_file.exists(),
        "winsxs_packages_left.txt must be cleared when cleanup exits 3010"
    );
    assert_eq!(paths.packages_left_by_last_cleanup(), None);
    assert!(
        !cache_file.exists(),
        "3010 cleanup must not populate winsxs_analysis_cache.json"
    );
}

#[tokio::test]
async fn cleanup_3010_with_decreased_remaining_packages_includes_restart_note_and_clears_note() {
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(5));
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::with_output(3010, "The operation completed successfully.\r\n", ""),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 2\n"),
    );

    let td = TempDir::new("winsxs_3010_decreased");
    let paths = CleanerPaths::rooted_at(td.path());
    let data_dir = paths.data_dir.as_ref().unwrap();
    let note_file = data_dir.join(WINSXS_PACKAGES_LEFT_FILE);
    let cache_file = data_dir.join(WINSXS_ANALYSIS_CACHE_FILE);

    let module = sandboxed(&td, Arc::new(mock))
        .with_store_probe(|| Some(cbs_state("2026/12/13/10:00:00", 5000, 1000, false)))
        .with_clock(|| 1_765_000_000);
    module.scan(None).await.unwrap();

    paths.remember_packages_left(Some(7));
    assert!(note_file.exists());

    match module.repair("sys_clean_winsxs", None).await.unwrap() {
        Repaired::Changed(msg) => {
            assert!(msg.contains("2 reclaimable package(s)"), "{msg}");
            assert!(
                msg.ends_with("Restart Windows to finish it."),
                "must include restart note: {msg}"
            );
        }
        other => panic!("expected Repaired::Changed, got {other:?}"),
    }
    assert!(
        !note_file.exists(),
        "winsxs_packages_left.txt must be cleared on 3010 cleanup"
    );
    assert_eq!(paths.packages_left_by_last_cleanup(), None);
    assert!(!cache_file.exists());
}

#[tokio::test]
async fn verification_3010_with_remaining_packages_clears_note_and_skips_cache() {
    // 1. Verification returns 3010 with unchanged count -> NothingToRemove, note cleared.
    let mock = MockCommandRunner::new();
    mock.add_response("AnalyzeComponentStore", store_with_reclaimable(4));
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, "Number of Reclaimable Packages : 4\n", ""),
    );

    let td = TempDir::new("winsxs_verify_3010_unchanged");
    let paths = CleanerPaths::rooted_at(td.path());
    let data_dir = paths.data_dir.as_ref().unwrap();
    let note_file = data_dir.join(WINSXS_PACKAGES_LEFT_FILE);
    let cache_file = data_dir.join(WINSXS_ANALYSIS_CACHE_FILE);

    let module = sandboxed(&td, Arc::new(mock))
        .with_store_probe(|| Some(cbs_state("2026/12/13/10:00:00", 5000, 1000, false)))
        .with_clock(|| 1_765_000_000);
    module.scan(None).await.unwrap();

    paths.remember_packages_left(Some(6));
    assert!(note_file.exists());

    match module.repair("sys_clean_winsxs", None).await.unwrap() {
        Repaired::NothingToRemove(msg) => {
            assert!(msg.contains("4 reclaimable package(s)"), "{msg}");
            assert!(!msg.contains("different number"), "{msg}");
        }
        other => panic!("expected Repaired::NothingToRemove, got {other:?}"),
    }
    assert!(!note_file.exists());
    assert_eq!(paths.packages_left_by_last_cleanup(), None);
    assert!(!cache_file.exists());

    // 2. Verification returns 3010 with decreased count -> Changed, note cleared.
    let mock2 = MockCommandRunner::new();
    mock2.add_response("AnalyzeComponentStore", store_with_reclaimable(5));
    mock2.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock2.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::with_output(3010, "Number of Reclaimable Packages : 2\n", ""),
    );

    let td2 = TempDir::new("winsxs_verify_3010_decreased");
    let paths2 = CleanerPaths::rooted_at(td2.path());
    let data_dir2 = paths2.data_dir.as_ref().unwrap();
    let note_file2 = data_dir2.join(WINSXS_PACKAGES_LEFT_FILE);

    let module2 = sandboxed(&td2, Arc::new(mock2))
        .with_store_probe(|| Some(cbs_state("2026/12/13/10:00:00", 5000, 1000, false)))
        .with_clock(|| 1_765_000_000);
    module2.scan(None).await.unwrap();

    paths2.remember_packages_left(Some(6));
    assert!(note_file2.exists());

    match module2.repair("sys_clean_winsxs", None).await.unwrap() {
        Repaired::Changed(msg) => {
            assert!(msg.contains("2 reclaimable package(s)"), "{msg}");
            assert!(!msg.contains("different number"), "{msg}");
        }
        other => panic!("expected Repaired::Changed, got {other:?}"),
    }
    assert!(!note_file2.exists());
    assert_eq!(paths2.packages_left_by_last_cleanup(), None);
}

fn cbs_state(last_modified_utc: &str, subkeys: u32, ft: u64, pending: bool) -> ComponentStoreState {
    ComponentStoreState {
        last_modified_utc: last_modified_utc.to_string(),
        packages_subkeys: subkeys,
        packages_last_write_ft: ft,
        pending_servicing: pending,
    }
}

fn dism_analyze_calls(mock: &MockCommandRunner) -> usize {
    mock.executed()
        .iter()
        .filter(|c| c.contains("/AnalyzeComponentStore"))
        .count()
}

#[tokio::test]
async fn winsxs_cache_reuses_analysis_when_cbs_markers_and_ttl_match() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Windows Explorer Reported Size of Component Store : 18.40 GB\n\
             Backups and Disabled Features : 6.10 GB\n\
             Cache and Temporary Data : 420.00 MB\n\
             Component Store Cleanup Recommended : Yes\n\
             Number of Reclaimable Packages : 8\n",
        ),
    );
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );

    let td = TempDir::new("winsxs_cache_hit");
    let now = Arc::new(std::sync::atomic::AtomicI64::new(1_765_000_000));
    let state = Arc::new(Mutex::new(Some(cbs_state(
        "2026/12/13/09:38:48",
        5162,
        134_100_000_000_000_000,
        false,
    ))));
    let now_ref = now.clone();
    let state_ref = state.clone();
    let module = sandboxed(&td, Arc::new(mock.clone()))
        .with_store_probe(move || state_ref.lock().unwrap().clone())
        .with_clock(move || now_ref.load(std::sync::atomic::Ordering::SeqCst));

    // First scan runs DISM and populates the short-term cache.
    let first = module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 1);
    let first_issue = first
        .iter()
        .find(|i| i.id == "sys_clean_winsxs")
        .expect("winsxs finding");
    assert!(first_issue.title.contains("8 reclaimable packages"));
    let cache_file = CleanerPaths::rooted_at(td.path())
        .data_dir
        .expect("rooted_at must provide data_dir")
        .join(WINSXS_ANALYSIS_CACHE_FILE);
    assert!(cache_file.exists());

    // Second scan 1 hour later with identical CBS markers skips DISM completely.
    now.fetch_add(3600, std::sync::atomic::Ordering::SeqCst);
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let second = module.scan(Some(tx)).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 1, "cached scan must skip DISM");
    let second_issue = second
        .iter()
        .find(|i| i.id == "sys_clean_winsxs")
        .expect("cached winsxs finding");
    assert_eq!(second_issue.title, first_issue.title);
    assert_eq!(
        second_issue.technical_details,
        first_issue.technical_details
    );

    let mut saw_cached_log = false;
    while let Ok(msg) = rx.try_recv() {
        if msg
            .log_message
            .as_deref()
            .is_some_and(|m| m.contains("Skipped DISM /AnalyzeComponentStore"))
        {
            saw_cached_log = true;
        }
    }
    assert!(saw_cached_log, "progress log should announce cache reuse");

    // The cached scan also populated `scan_count`, so a repair right after it
    // skips the pre-cleanup DISM recount and only runs post-cleanup verification.
    let _ = module.fix("sys_clean_winsxs", None).await.unwrap();
    assert_eq!(
        dism_analyze_calls(&mock),
        2,
        "only post-cleanup recount should run DISM"
    );
}

#[tokio::test]
async fn winsxs_cache_invalidates_on_marker_change_pending_servicing_or_ttl_expiry() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 5\n"),
    );

    let td = TempDir::new("winsxs_cache_invalidate");
    let now = Arc::new(std::sync::atomic::AtomicI64::new(1_765_000_000));
    let state = Arc::new(Mutex::new(Some(cbs_state(
        "2026/12/13/09:38:48",
        5162,
        1000,
        false,
    ))));
    let now_ref = now.clone();
    let state_ref = state.clone();
    let module = sandboxed(&td, Arc::new(mock.clone()))
        .with_store_probe(move || state_ref.lock().unwrap().clone())
        .with_clock(move || now_ref.load(std::sync::atomic::Ordering::SeqCst));

    // Seed cache (call 1).
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 1);

    // 1. LastModified_UTC changes -> miss (call 2, re-caches new state).
    *state.lock().unwrap() = Some(cbs_state("2026/12/13/10:00:00", 5162, 1000, false));
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 2);

    // 2. Packages subkey count changes -> miss (call 3).
    *state.lock().unwrap() = Some(cbs_state("2026/12/13/10:00:00", 5163, 1000, false));
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 3);

    // 3. Packages last-write FILETIME changes -> miss (call 4).
    *state.lock().unwrap() = Some(cbs_state("2026/12/13/10:00:00", 5163, 2000, false));
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 4);

    // 4. Pending servicing active -> miss (call 5) and clears cache so even
    // returning to non-pending triggers a fresh scan (call 6).
    *state.lock().unwrap() = Some(cbs_state("2026/12/13/10:00:00", 5163, 2000, true));
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 5);
    *state.lock().unwrap() = Some(cbs_state("2026/12/13/10:00:00", 5163, 2000, false));
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 6);

    // 5. Clock advances past 24h TTL -> miss (call 7).
    now.fetch_add(
        WINSXS_CACHE_MAX_AGE.as_secs() as i64 + 1,
        std::sync::atomic::Ordering::SeqCst,
    );
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 7);

    // 6. Clock jumps backwards before cached timestamp -> miss (call 8).
    now.fetch_sub(60, std::sync::atomic::Ordering::SeqCst);
    module.scan(None).await.unwrap();
    assert_eq!(dism_analyze_calls(&mock), 8);
}

#[tokio::test]
async fn winsxs_cleanup_invalidates_old_cache_and_warms_post_cleanup_cache() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 8\n"),
    );
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 2\n"),
    );

    let td = TempDir::new("winsxs_cleanup_warms_cache");
    let now = Arc::new(std::sync::atomic::AtomicI64::new(1_765_000_000));
    let mock_for_probe = mock.clone();
    let module = sandboxed(&td, Arc::new(mock.clone()))
        .with_store_probe(move || {
            let cleaned = mock_for_probe
                .executed()
                .iter()
                .any(|c| c.contains("/StartComponentCleanup"));
            Some(if cleaned {
                cbs_state("2026/12/13/10:02:27", 4976, 2000, false)
            } else {
                cbs_state("2026/12/13/09:38:48", 5162, 1000, false)
            })
        })
        .with_clock(move || now.load(std::sync::atomic::Ordering::SeqCst));

    // Initial scan runs DISM (call 1) -> finds 8 packages.
    let first = module.scan(None).await.unwrap();
    assert!(first.iter().any(|i| i.id == "sys_clean_winsxs"));
    assert_eq!(dism_analyze_calls(&mock), 1);

    // Repair cleans the store and runs post-cleanup verification (call 2),
    // which remembers 2 leftover packages AND warms the post-cleanup cache.
    let repaired = module.fix("sys_clean_winsxs", None).await.unwrap();
    assert!(repaired.contains("2 reclaimable package(s)"), "{repaired}");
    assert_eq!(dism_analyze_calls(&mock), 2);

    // Rescan after repair hits the post-cleanup cache (no 3rd DISM call) and
    // raises no finding because 2 matches packages_left_by_last_cleanup.
    let rescan = module.scan(None).await.unwrap();
    assert_eq!(
        dism_analyze_calls(&mock),
        2,
        "rescan after cleanup must reuse warmed post-cleanup cache"
    );
    assert!(
        !rescan.iter().any(|i| i.id == "sys_clean_winsxs"),
        "{rescan:?}"
    );
}

#[tokio::test]
async fn winsxs_cleanup_drops_cache_when_verification_fails() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 8\n"),
    );
    mock.add_response(
        "StartComponentCleanup",
        CmdOutput::ok("The operation completed successfully."),
    );
    mock.add_response_after(
        "StartComponentCleanup",
        "AnalyzeComponentStore",
        CmdOutput::failed(1, "timed out"),
    );

    let td = TempDir::new("winsxs_cleanup_drops_cache");
    let state = cbs_state("2026/12/13/09:38:48", 5162, 1000, false);
    let module = sandboxed(&td, Arc::new(mock.clone()))
        .with_store_probe(move || Some(state.clone()))
        .with_clock(|| 1_765_000_000);

    module.scan(None).await.unwrap();
    let cache_file = CleanerPaths::rooted_at(td.path())
        .data_dir
        .expect("rooted_at must provide data_dir")
        .join(WINSXS_ANALYSIS_CACHE_FILE);
    assert!(cache_file.exists());

    // Even if CBS markers appeared unchanged, cleanup must drop the pre-cleanup
    // cache when post-cleanup verification failed.
    let _ = module.fix("sys_clean_winsxs", None).await.unwrap();
    assert!(
        !cache_file.exists(),
        "cleanup must invalidate old cache when verification fails"
    );
}

#[tokio::test]
async fn winsxs_cache_not_written_on_dism_3010_or_mid_scan_store_change() {
    let td = TempDir::new("winsxs_cache_no_write");
    let cache_file = CleanerPaths::rooted_at(td.path())
        .data_dir
        .expect("rooted_at must provide data_dir")
        .join(WINSXS_ANALYSIS_CACHE_FILE);

    // 1. DISM exit 3010 (restart pending) must never populate the cache.
    let mock_3010 = MockCommandRunner::new();
    mock_3010.add_response("AnalyzeComponentStore", analysis_restart_pending());
    let s = cbs_state("2026/12/13/09:38:48", 5162, 1000, false);
    let mod_3010 = sandboxed(&td, Arc::new(mock_3010))
        .with_store_probe(move || Some(s.clone()))
        .with_clock(|| 1_765_000_000);
    mod_3010.scan(None).await.unwrap();
    assert!(!cache_file.exists(), "3010 must not be cached");

    // 2. Store state changing mid-DISM must not populate the cache.
    let mock_race = MockCommandRunner::new();
    mock_race.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok("Number of Reclaimable Packages : 4\n"),
    );
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mod_race = sandboxed(&td, Arc::new(mock_race))
        .with_store_probe(move || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(cbs_state(
                if n == 0 {
                    "2026/12/13/09:38:48"
                } else {
                    "2026/12/13/09:40:00"
                },
                5162,
                1000,
                false,
            ))
        })
        .with_clock(|| 1_765_000_000);
    mod_race.scan(None).await.unwrap();
    assert!(!cache_file.exists(), "mid-scan store change must not cache");
}

#[test]
fn read_component_store_state_from_root_reads_markers_and_pending_flags() {
    use crate::modules::system_cleaner::winsxs::read_component_store_state_from_root;
    use winreg::RegKey;

    let td = TempDir::new("cbs_hive_probe");
    let root = RegKey::load_app_key(td.path().join("cbs.dat"), false).expect("app hive");

    // Missing CBS key -> None.
    assert_eq!(read_component_store_state_from_root(&root), None);

    let (cbs, _) = root
        .create_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing")
        .unwrap();
    let (pkgs, _) = cbs.create_subkey("Packages").unwrap();
    pkgs.create_subkey("Package_1").unwrap();
    pkgs.create_subkey("Package_2").unwrap();

    // Missing LastModified_UTC -> None.
    assert_eq!(read_component_store_state_from_root(&root), None);

    cbs.set_value("LastModified_UTC", &"2026/12/13/09:38:48")
        .unwrap();
    // Empty RebootPending leftover and SessionsPending\Exclusive = 0 do NOT count as pending.
    let (rp, _) = cbs.create_subkey("RebootPending").unwrap();
    let (sp, _) = cbs.create_subkey("SessionsPending").unwrap();
    sp.set_value("Exclusive", &0u32).unwrap();

    let quiet = read_component_store_state_from_root(&root).expect("quiet CBS state");
    assert_eq!(quiet.last_modified_utc, "2026/12/13/09:38:48");
    assert_eq!(quiet.packages_subkeys, 2);
    assert!(quiet.packages_last_write_ft > 0);
    assert!(!quiet.pending_servicing);
    assert!(quiet.is_cacheable());

    // Non-empty RebootPending flips pending_servicing = true.
    rp.set_value("Pending", &1u32).unwrap();
    let pending = read_component_store_state_from_root(&root).expect("pending CBS state");
    assert!(pending.pending_servicing);
    assert!(!pending.is_cacheable());
    rp.delete_value("Pending").unwrap();

    // SessionsPending\Exclusive != 0 flips pending_servicing = true.
    sp.set_value("Exclusive", &1u32).unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .pending_servicing
    );
    sp.set_value("Exclusive", &0u32).unwrap();

    // WU RebootRequired flips pending_servicing = true.
    root.create_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    )
    .unwrap();
    assert!(
        read_component_store_state_from_root(&root)
            .unwrap()
            .pending_servicing
    );
}

#[tokio::test]
async fn test_recycle_bin_fix() {
    let mock = MockCommandRunner::new();
    mock.add_response("Clear-RecycleBin", CmdOutput::ok("DRIVE C OK\r\n"));

    let td = TempDir::new("recycle_bin_fix");
    let module = sandboxed(&td, Arc::new(mock.clone()));
    let fix_res = module.fix("sys_clean_recycle_bin", None).await;
    assert!(fix_res.is_ok());
    assert!(fix_res.unwrap().contains("Windows Recycle Bin"));

    let executed = mock.executed();
    assert!(executed.iter().any(|cmd| cmd.contains("Clear-RecycleBin")));
    assert!(
        executed
            .iter()
            .any(|cmd| cmd.contains("Get-Volume -ErrorAction Stop")),
        "{executed:?}"
    );
}

/// M9: When PowerShell prints 0 DRIVE lines (e.g. `Get-Volume` silently
/// returned empty) while a configured Recycle Bin exists or locked bytes
/// remain, `sys_clean_recycle_bin` must NOT falsely report success.
#[cfg(windows)]
#[tokio::test]
async fn recycle_bin_fix_fails_when_no_drives_cleared_and_locked_files_remain() {
    use std::os::windows::fs::OpenOptionsExt;

    let mock = MockCommandRunner::new();
    mock.add_response("Clear-RecycleBin", CmdOutput::ok(""));

    let td = TempDir::new("recycle_bin_locked_no_drives");
    let locked = td.write_file("$Recycle.Bin/S-1-5-21/$R1234.bin", [7u8; 4096]);
    let _hold = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();

    let module = sandboxed(&td, Arc::new(mock));
    let err = module.fix("sys_clean_recycle_bin", None).await.unwrap_err();
    assert!(err.contains("locked"), "{err}");
}

#[tokio::test]
async fn a_silent_recycle_bin_failure_still_reports_a_reason() {
    let mock = MockCommandRunner::new();
    mock.add_response("Clear-RecycleBin", CmdOutput::failed(1, ""));

    let td = TempDir::new("recycle_bin_silent_failure");
    let module = sandboxed(&td, Arc::new(mock));
    let err = module.fix("sys_clean_recycle_bin", None).await.unwrap_err();

    assert!(
        !err.trim_end().ends_with(':'),
        "message stops dead: {}",
        err
    );
    assert!(err.contains("exited with code 1"), "{}", err);
    assert!(err.contains("suppressed rather than absent"), "{}", err);
}

#[tokio::test]
async fn a_refusing_drive_is_named_and_the_working_drives_still_count() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Clear-RecycleBin",
        CmdOutput::ok("DRIVE C OK\r\nDRIVE D ERR Das Laufwerk wurde nicht gefunden.\r\n"),
    );

    let td = TempDir::new("recycle_bin_partial");
    let module = sandboxed(&td, Arc::new(mock));
    let msg = module.fix("sys_clean_recycle_bin", None).await.unwrap();

    assert!(msg.contains("C:"), "{}", msg);
    assert!(
        msg.contains("D: Das Laufwerk wurde nicht gefunden."),
        "{}",
        msg
    );
}

#[test]
fn the_recycle_bin_report_reads_per_drive_lines() {
    let report = RecycleBinReport::parse(
        "some banner\nDRIVE C OK\nDRIVE D ERR access denied on D\nDRIVE E ERR\nnoise",
    );

    assert_eq!(
        report.drives,
        vec![
            ("C".to_string(), Ok(())),
            ("D".to_string(), Err("access denied on D".to_string())),
            ("E".to_string(), Err("no reason reported".to_string())),
        ]
    );
}

#[test]
fn every_drive_refusing_with_nothing_swept_is_a_failed_repair() {
    let report = RecycleBinReport::parse("DRIVE C ERR bin is locked");
    let err = report
        .into_result(CleanStats::default(), false, true, || "unused".to_string())
        .unwrap_err();
    assert!(err.contains("C: bin is locked"), "{}", err);
}

#[test]
fn a_sweep_that_cleared_the_leftovers_rescues_a_refusing_shell() {
    let report =
        RecycleBinReport::parse("DRIVE C ERR Das System kann die angegebene Datei nicht finden");
    let swept = CleanStats {
        freed_bytes: 2607,
        deleted_files: 16,
        skipped_locked: 0,
        locked_bytes: 0,
    };

    let msg = report
        .into_result(swept, false, true, || "unused".to_string())
        .expect("a completed sweep is a completed repair");
    assert!(msg.contains("16 leftover entries"), "{}", msg);
    assert!(
        msg.contains("nicht finden"),
        "the shell's own reason must survive: {}",
        msg
    );
}

#[test]
fn output_without_drive_lines_yields_no_verdict() {
    assert!(RecycleBinReport::parse("").drives.is_empty());
    assert!(RecycleBinReport::parse("DRIVE\nDRIVE C").drives.is_empty());
}

/// Threshold (1 MiB) used by lightweight unit tests that verify reportable
/// findings without writing 500+ MiB temporary payloads to disk.
const TEST_THRESHOLD_MB: u64 = 1;
const TEST_THRESHOLD_BYTES: u64 = TEST_THRESHOLD_MB * 1024 * 1024;

fn reportable_payload() -> Vec<u8> {
    vec![0u8; TEST_THRESHOLD_BYTES as usize + 1]
}

#[test]
fn worth_reporting_matches_storage_strictly_greater_semantics() {
    let stats = |bytes| DirStats { bytes, files: 1 };

    // A 0 threshold still requires at least 1 byte so empty dirs are never reported.
    assert!(!worth_reporting(DirStats::default(), 0));
    assert!(!worth_reporting(stats(0), 0));
    assert!(worth_reporting(stats(1), 0));

    let threshold_500_mb = 500 * 1024 * 1024;
    assert!(!worth_reporting(
        stats(threshold_500_mb - 1),
        threshold_500_mb
    ));
    assert!(!worth_reporting(stats(threshold_500_mb), threshold_500_mb));
    assert!(worth_reporting(
        stats(threshold_500_mb + 1),
        threshold_500_mb
    ));
}

#[tokio::test]
async fn residue_the_system_refills_on_its_own_is_not_reported() {
    let td = TempDir::new("refill_residue");
    td.write_file(
        "AppData/Local/Google/Chrome/User Data/Default/Cache/f_00001",
        vec![7u8; 548 * 1024],
    );
    td.write_file("Windows/Logs/CBS/CBS.log", vec![7u8; 287 * 1024]);
    td.write_file("AppData/Local/D3DSCache/shader.bin", vec![7u8; 288 * 1024]);
    td.write_file("Windows/SystemTemp/svc.tmp", vec![7u8; 5 * 1024]);

    let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
    let issues = module.scan(None).await.unwrap();

    assert!(
        issues.is_empty(),
        "sub-threshold residue must not be raised as findings: {:?}",
        issues.iter().map(|i| &i.id).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn default_500mb_threshold_hides_12mb_residue_across_all_cleaner_categories() {
    let td = TempDir::new("default_500mb_threshold");
    // 12 MiB exceeds the legacy 10 MiB hardcoded floor, yet stays well below
    // the unified default `temp_clean_threshold_mb` (500 MB).
    let twelve_mib = 12 * 1024 * 1024;
    let paths = [
        "Windows/SoftwareDistribution/DeliveryOptimization/frag.dat",
        "AppData/Local/Google/Chrome/User Data/Default/Cache/f_00001",
        "Windows/Panther/setupact.log",
        "AppData/Local/CrashDumps/app.dmp",
        "AppData/Local/D3DSCache/shader.bin",
        "$Recycle.Bin/S-1-5-21/$RDELETED.bin",
        "Windows/SystemTemp/svc.tmp",
    ];
    for rel in paths {
        let p = td.write_file(rel, b"");
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_len(twelve_mib)
            .unwrap();
    }

    let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
    let issues = module.scan(None).await.unwrap();
    assert!(
        issues.is_empty(),
        "12 MiB findings must not be reported under the default 500 MB threshold: {:?}",
        issues.iter().map(|i| &i.id).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn custom_temp_clean_threshold_mb_controls_all_cleaner_categories() {
    let td = TempDir::new("custom_cleanup_threshold");
    let targets = [
        (
            "Windows/SoftwareDistribution/DeliveryOptimization/frag.dat",
            "sys_clean_delivery_optimization",
        ),
        (
            "AppData/Local/Google/Chrome/User Data/Default/Cache/f_00001",
            "sys_clean_browser_cache",
        ),
        ("Windows/Panther/setupact.log", "sys_clean_setup_logs"),
        (
            "AppData/Local/CrashDumps/app.dmp",
            "sys_clean_error_reporting",
        ),
        (
            "AppData/Local/D3DSCache/shader.bin",
            "sys_clean_shader_certs",
        ),
        ("$Recycle.Bin/S-1-5-21/$RITEM.bin", "sys_clean_recycle_bin"),
        ("Windows/SystemTemp/svc.tmp", "sys_clean_system_temp"),
    ];

    let set_all_lengths = |len: u64| {
        for (rel, _) in targets {
            let p = td.write_file(rel, b"");
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_len(len)
                .unwrap();
        }
    };

    // 1. At exact threshold (1 MiB) -> not reported (`>` matches storage.rs).
    set_all_lengths(TEST_THRESHOLD_BYTES);
    let at_boundary =
        sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), TEST_THRESHOLD_MB)
            .scan(None)
            .await
            .unwrap();
    assert!(
        at_boundary.is_empty(),
        "exact threshold size must not be reported: {:?}",
        at_boundary.iter().map(|i| &i.id).collect::<Vec<_>>()
    );

    // 2. One byte above threshold (1 MiB + 1 B) -> all 7 categories reported.
    set_all_lengths(TEST_THRESHOLD_BYTES + 1);
    let above =
        sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), TEST_THRESHOLD_MB)
            .scan(None)
            .await
            .unwrap();
    let raised_ids: Vec<&str> = above.iter().map(|i| i.id.as_str()).collect();
    for (_, expected_id) in targets {
        assert!(
            raised_ids.contains(&expected_id),
            "expected {expected_id} above 1 MiB threshold, got {raised_ids:?}"
        );
    }

    // 3. Raising the threshold to 2 MiB suppresses the same 1 MiB + 1 B files.
    let higher = sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), 2)
        .scan(None)
        .await
        .unwrap();
    assert!(
        higher.is_empty(),
        "raising temp_clean_threshold_mb to 2 MiB must suppress 1 MiB + 1 B files: {:?}",
        higher.iter().map(|i| &i.id).collect::<Vec<_>>()
    );

    // 4. Extreme threshold (`u64::MAX`) saturates without overflowing/panicking.
    let max_threshold = sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), u64::MAX)
        .scan(None)
        .await
        .unwrap();
    assert!(max_threshold.is_empty());
}

#[tokio::test]
async fn a_cache_worth_reclaiming_is_still_reported() {
    let td = TempDir::new("reportable_cache");
    td.write_file("AppData/Local/D3DSCache/shader.bin", reportable_payload());

    let module =
        sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), TEST_THRESHOLD_MB);
    let issues = module.scan(None).await.unwrap();

    let issue = issues
        .iter()
        .find(|i| i.id == "sys_clean_shader_certs")
        .expect("the threshold must not hide a cache that exceeds it");
    assert!(issue.deletes_files);
}

#[tokio::test]
async fn the_recycle_bin_shell_stub_is_never_counted() {
    const DESKTOP_INI: &[u8] = &[b'x'; 129];

    let td = TempDir::new("recycle_stub");
    let stub = td.write_file("$Recycle.Bin/S-1-5-21/desktop.ini", DESKTOP_INI);

    let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
    assert!(
        !module
            .scan(None)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "sys_clean_recycle_bin"),
        "an empty Recycle Bin holding only the shell stub is not a finding"
    );

    let swept = clean_recycle_bin_contents(&td.join("$Recycle.Bin"));
    assert_eq!(swept.deleted_files, 0);
    assert!(stub.exists(), "the stub must survive the sweep");
}

#[test]
fn a_real_deleted_file_next_to_the_stub_still_counts() {
    let td = TempDir::new("recycle_real_entry");
    td.write_file("$Recycle.Bin/S-1-5-21/desktop.ini", [1u8; 129]);
    td.write_file("$Recycle.Bin/S-1-5-21/$RABCDEF.docx", [2u8; 4096]);
    td.write_file("$Recycle.Bin/S-1-5-21/$IABCDEF.docx", [3u8; 544]);

    let stats = scan_recycle_bin_contents(&td.join("$Recycle.Bin"));
    assert_eq!(stats.files, 1, "only the deleted document counts");
    assert_eq!(stats.bytes, 4096 + 544);
}

#[test]
fn a_deleted_folder_is_one_item_and_an_orphaned_stub_none() {
    let td = TempDir::new("recycle_folder_entry");
    td.write_file("$Recycle.Bin/S-1-5-21/$RFOLDER/a.txt", [1u8; 1000]);
    td.write_file("$Recycle.Bin/S-1-5-21/$RFOLDER/sub/b.txt", [2u8; 2000]);
    td.write_file("$Recycle.Bin/S-1-5-21/$IFOLDER", [3u8; 544]);
    td.write_file("$Recycle.Bin/S-1-5-21/$IORPHAN.txt", [4u8; 544]);

    let stats = scan_recycle_bin_contents(&td.join("$Recycle.Bin"));
    assert_eq!(stats.files, 1, "the folder is the one deleted item");
    assert_eq!(stats.bytes, 1000 + 2000 + 544 + 544);
}

#[tokio::test]
async fn the_recycle_bin_finding_counts_deleted_items() {
    let td = TempDir::new("recycle_items_title");
    td.write_file("$Recycle.Bin/S-1-5-21/$RABCDEF.docx", reportable_payload());
    td.write_file("$Recycle.Bin/S-1-5-21/$IABCDEF.docx", [3u8; 544]);

    let module =
        sandboxed_with_threshold(&td, Arc::new(MockCommandRunner::new()), TEST_THRESHOLD_MB);
    let issues = module.scan(None).await.unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "sys_clean_recycle_bin")
        .expect("a deleted document above the threshold");
    assert!(issue.title.ends_with(", 1 items)"), "{}", issue.title);
    assert!(
        issue.technical_details.contains("across 1 deleted items"),
        "{}",
        issue.technical_details
    );
    assert_eq!(
        issue.reclaimable_bytes,
        Some(TEST_THRESHOLD_BYTES + 1 + 544)
    );
    assert!(issue.deletes_files);
}

#[tokio::test]
async fn test_destructive_issues_are_not_auto_selected() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("auto_select_guard");
    td.write_file("$Recycle.Bin/S-1-5-21/deleted.docx", reportable_payload());

    let module = sandboxed_with_threshold(&td, Arc::new(mock), TEST_THRESHOLD_MB);
    let issues = module.scan(None).await.unwrap();

    let id = "sys_clean_recycle_bin";
    let issue = issues
        .iter()
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("{} should have been detected", id));
    assert_eq!(
        issue.risk_score,
        RiskScore::Medium,
        "{} uses calm Caution risk rather than alarming red High risk (#396)",
        id
    );
    assert!(
        issue.deletes_files,
        "{} destroys data that no restore point brings back",
        id
    );
    assert!(
        !issue.is_selected,
        "{} must not be picked up by --auto-fix without the user asking",
        id
    );

    for id in ["sys_clean_browser_cache", "sys_clean_setup_logs"] {
        if let Some(issue) = issues.iter().find(|i| i.id == id) {
            assert!(issue.is_selected);
        }
    }
}

#[tokio::test]
async fn test_delivery_optimization_fix_runs_cmdlet_before_sweep() {
    let mock = MockCommandRunner::new();
    mock.add_response("Delete-DeliveryOptimizationCache", CmdOutput::ok(""));

    let td = TempDir::new("wudo_fix");
    td.write_file(
        "Windows/SoftwareDistribution/DeliveryOptimization/frag.dat",
        [7u8; 512],
    );

    let module = sandboxed(&td, Arc::new(mock.clone()));
    let fix_res = module.fix("sys_clean_delivery_optimization", None).await;
    assert!(fix_res.is_ok());
    assert!(fix_res.unwrap().contains("Delivery Optimization"));

    let executed = mock.executed();
    assert!(
        executed
            .iter()
            .any(|cmd| cmd.contains("Delete-DeliveryOptimizationCache -Force -ErrorAction Stop")),
        "{executed:?}"
    );
    assert!(
        !td.join("Windows/SoftwareDistribution/DeliveryOptimization/frag.dat")
            .exists()
    );
}

/// M9: If `Delete-DeliveryOptimizationCache` fails and all WUDO files on disk
/// are locked, `fix("sys_clean_delivery_optimization")` must fail via
/// `cleanup_result` instead of claiming success.
#[cfg(windows)]
#[tokio::test]
async fn delivery_optimization_fix_fails_when_cmdlet_fails_and_files_are_locked() {
    use std::os::windows::fs::OpenOptionsExt;

    let mock = MockCommandRunner::new();
    mock.add_response(
        "Delete-DeliveryOptimizationCache",
        CmdOutput::failed(1, "Access denied"),
    );

    let td = TempDir::new("wudo_fix_locked");
    let locked = td.write_file(
        "Windows/SoftwareDistribution/DeliveryOptimization/frag.dat",
        [7u8; 4096],
    );
    let _hold = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();

    let module = sandboxed(&td, Arc::new(mock));
    let err = module
        .fix("sys_clean_delivery_optimization", None)
        .await
        .unwrap_err();
    assert!(err.contains("all locked"), "{err}");
}

#[tokio::test]
async fn test_browser_cache_fix() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("browser_cache_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_browser_cache", None).await;
    assert!(fix_res.is_ok());
    assert!(fix_res.unwrap().contains("Browser caches cleaned"));
}

#[tokio::test]
async fn test_setup_logs_fix() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("setup_logs_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_setup_logs", None).await;
    assert!(fix_res.is_ok());
    assert!(fix_res.unwrap().contains("setup & system logs cleaned"));
}

#[tokio::test]
async fn test_error_reporting_fix() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("wer_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_error_reporting", None).await;
    assert!(fix_res.is_ok());
    let msg = fix_res.unwrap();
    assert!(msg.contains("error reports & crash dumps cleaned"));
    assert!(msg.contains("locked files skipped"));
}

#[tokio::test]
async fn test_shader_certs_fix() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("shader_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_shader_certs", None).await;
    assert!(fix_res.is_ok());
    let msg = fix_res.unwrap();
    assert!(msg.contains("DirectX shader & certificate caches cleaned"));
    assert!(msg.contains("locked files skipped"));
}

/// `path` as if it had been created and last changed `created` and
/// `modified` ago.
pub(crate) fn written_ago(path: &Path, created: Duration, modified: Duration) {
    use std::os::windows::fs::FileTimesExt;

    let now = std::time::SystemTime::now();
    let times = std::fs::FileTimes::new()
        .set_created(now - created)
        .set_modified(now - modified);
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(times)
        .unwrap();
}

#[test]
fn a_temp_file_written_in_the_last_day_is_neither_counted_nor_deleted() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let td = TempDir::new("temp_age");
    let old = td.write_file("old.tmp", [0u8; 100]);
    let old_below = td.write_file("stale/old.tmp", [0u8; 20]);
    let fresh = td.write_file("fresh.tmp", [0u8; 3000]);
    let fresh_below = td.write_file("working/fresh.tmp", [0u8; 4000]);
    let unpacked = td.write_file("unpacked.bin", [0u8; 5000]);
    written_ago(&old, 3 * DAY, 2 * DAY);
    written_ago(&old_below, 3 * DAY, 2 * DAY);
    written_ago(&unpacked, Duration::from_secs(60), 700 * DAY);

    let stats = scan_temp_dir(td.path(), TEMP_FILE_MIN_AGE);
    assert_eq!((stats.files, stats.bytes), (2, 120));
    let swept = clean_temp_dir(td.path(), TEMP_FILE_MIN_AGE);
    assert_eq!((swept.deleted_files, swept.freed_bytes), (2, 120));
    assert_eq!(swept.skipped_locked, 0, "a fresh file is not a locked one");
    assert!(!old.exists() && !td.join("stale").exists());
    assert!(fresh.exists() && fresh_below.exists() && unpacked.exists());

    let all = scan_temp_dir(td.path(), Duration::ZERO);
    assert_eq!((all.files, all.bytes), (3, 12000));
    assert_eq!(clean_temp_dir(td.path(), Duration::ZERO).deleted_files, 3);
}

#[test]
fn the_real_temp_folders_keep_what_was_written_in_the_last_day() {
    let paths = CleanerPaths::from_roots(
        PathBuf::from(r"C:\sandbox\Windows"),
        PathBuf::from(r"C:\sandbox\ProgramData"),
        PathBuf::from(r"C:\sandbox\Local"),
        PathBuf::from(r"C:\sandbox\Roaming"),
        PathBuf::from(r"C:\sandbox\User"),
        Vec::new(),
    );
    assert_eq!(paths.temp_min_age, TEMP_FILE_MIN_AGE);
    assert_eq!(CleanerPaths::default().temp_min_age, TEMP_FILE_MIN_AGE);
    assert_eq!(TEMP_FILE_MIN_AGE, Duration::from_secs(86400));
}

#[tokio::test]
async fn test_system_temp_fix() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("system_temp_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_system_temp", None).await;
    assert!(fix_res.is_ok());
    assert!(
        fix_res
            .unwrap()
            .contains("Extended system temp directories cleaned")
    );
}

#[test]
fn test_cleanup_result_reports_total_lockout_as_failure() {
    let all_locked = CleanStats {
        freed_bytes: 0,
        deleted_files: 0,
        skipped_locked: 12,
        locked_bytes: 5_000_000,
    };
    let res = cleanup_result("Browser caches cleaned", all_locked);
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert!(err.contains("12"));
    assert!(err.contains("4.8 MB"));

    let partial = CleanStats {
        freed_bytes: 2048,
        deleted_files: 3,
        skipped_locked: 4,
        locked_bytes: 900,
    };
    let res = cleanup_result("Browser caches cleaned", partial);
    assert!(res.is_ok());
    let msg = res.unwrap();
    assert!(msg.contains("3 files deleted"));
    assert!(msg.contains("2.0 KB"));
    assert!(msg.contains("4 locked"));

    assert!(cleanup_result("X", CleanStats::default()).is_ok());
}

#[test]
fn test_cleanup_result_treats_empty_locked_files_as_success() {
    let empty_placeholder = CleanStats {
        freed_bytes: 0,
        deleted_files: 0,
        skipped_locked: 1,
        locked_bytes: 0,
    };
    let res = cleanup_result(
        "Extended system temp directories cleaned",
        empty_placeholder,
    );
    assert!(res.is_ok(), "an empty locked file is not a failed repair");
    let msg = res.unwrap();
    assert!(msg.contains("nothing to reclaim"));
    assert!(msg.contains("1 locked"));
    assert!(!msg.contains("Close any running programs"));

    let one_byte = CleanStats {
        skipped_locked: 1,
        locked_bytes: 1,
        ..CleanStats::default()
    };
    assert!(cleanup_result("X", one_byte).is_err());
}

#[test]
fn test_cleaner_paths_rooted_at_stays_inside_base() {
    let base = Path::new(r"C:\sandbox");
    let paths = CleanerPaths::rooted_at(base);
    for p in [
        &paths.sys_root,
        &paths.prog_data,
        &paths.local_app_data,
        &paths.app_data,
        &paths.user_profile,
    ] {
        assert!(p.starts_with(base), "{:?} escaped the sandbox", p);
    }
    assert!(paths.recycle_bins.iter().all(|p| p.starts_with(base)));
    assert!(paths.data_dir.is_some_and(|p| p.starts_with(base)));
}

#[test]
fn the_real_paths_remember_nothing_unless_asked() {
    let paths = CleanerPaths::from_roots(
        PathBuf::from(r"C:\sandbox\Windows"),
        PathBuf::from(r"C:\sandbox\ProgramData"),
        PathBuf::from(r"C:\sandbox\Local"),
        PathBuf::from(r"C:\sandbox\Roaming"),
        PathBuf::from(r"C:\sandbox\User"),
        Vec::new(),
    );
    assert_eq!(paths.data_dir, None);
    assert_eq!(paths.winsxs_cache, WinSxSCachePolicy::Disabled);
    assert_eq!(CleanerPaths::default().data_dir, None);
    assert_eq!(
        CleanerPaths::default().winsxs_cache,
        WinSxSCachePolicy::Disabled
    );
}

#[test]
fn inert_paths_discover_nothing_on_the_host() {
    let paths = CleanerPaths::inert();
    assert!(discover_delivery_optimization_dirs(&paths.sys_root).is_empty());
    assert!(discover_browser_cache_dirs(&paths.local_app_data, &paths.app_data).is_empty());
    assert!(discover_setup_log_dirs(&paths.sys_root).is_empty());
    assert!(discover_wer_and_dump_dirs(&paths.local_app_data, &paths.prog_data).is_empty());
    assert!(discover_shader_and_cert_dirs(&paths.local_app_data, &paths.user_profile).is_empty());
    assert!(discover_system_temp_dirs(&paths.sys_root).is_empty());
    assert!(paths.recycle_bins.is_empty());
    assert_eq!(paths.data_dir, None);
}

#[tokio::test]
async fn test_unknown_issue_fix_returns_error() {
    let mock = MockCommandRunner::new();
    let td = TempDir::new("unknown_fix");
    let module = sandboxed(&td, Arc::new(mock));
    let fix_res = module.fix("sys_clean_non_existent", None).await;
    assert!(fix_res.is_err());
    assert!(fix_res.unwrap_err().contains("Unknown issue ID"));
}

#[test]
fn parse_winsxs_handles_hostile_and_boundary_outputs() {
    let cases = [
        (
            "weird_whitespace_crlf",
            "        Explorer Reported Size of Component Store   :   12.34 GB   \r\n\
                     Backups and Disabled Features   :   3.50 GB   \r\n\
                     Cache and Temporary Data   :   0.50 GB   \r\n\
                     Number of Reclaimable Packages   :   99   \r\n\
                     Component Store Cleanup Recommended   :   yEs   \r\n",
            true,
            99,
            Some("12.34 GB"),
            Some("3.50 GB"),
            Some("0.50 GB"),
        ),
        (
            "german_tabs_uppercase_ja",
            "\tGröße des Komponentenspeichers laut Explorer\t:\t14.88 GB\r\n\
             \tSicherungen und deaktivierte Features\t:\t4.10 GB\r\n\
             \tCache und temporäre Daten\t:\t0.90 GB\r\n\
             \tAnzahl der wiederverwendbaren Pakete\t:\t12\r\n\
             \tBereinigung des Komponentenspeichers empfohlen\t:\tJA\r\n",
            true,
            12,
            Some("14.88 GB"),
            Some("4.10 GB"),
            Some("0.90 GB"),
        ),
        ("empty", "", false, 0, None, None, None),
        (
            "no_colons_garbage",
            "Random output without delimiter\n123456789",
            false,
            0,
            None,
            None,
            None,
        ),
        (
            "dism_error_output",
            "Error: 0x800f0806\nDISM failed to analyze component store.\n",
            false,
            0,
            None,
            None,
            None,
        ),
        (
            "recommended_yes_zero_packages",
            "Component Store Cleanup Recommended : Yes\nNumber of Reclaimable Packages : 0\n",
            true,
            0,
            None,
            None,
            None,
        ),
        (
            "extreme_package_count",
            "Component Store Cleanup Recommended : Yes\nNumber of Reclaimable Packages : 999999\n",
            true,
            999_999,
            None,
            None,
            None,
        ),
    ];

    for (label, input, rec, pkgs, reported, backups, cache) in cases {
        let res = parse_winsxs_analysis(input);
        assert_eq!(res.cleanup_recommended, rec, "case '{label}'");
        assert_eq!(res.reclaimable_packages, pkgs, "case '{label}'");
        assert_eq!(
            res.reported_size.as_deref(),
            reported,
            "case '{label}' reported_size"
        );
        assert_eq!(
            res.backups_size.as_deref(),
            backups,
            "case '{label}' backups_size"
        );
        assert_eq!(
            res.cache_size.as_deref(),
            cache,
            "case '{label}' cache_size"
        );
    }
}

#[tokio::test]
async fn winsxs_fix_propagates_dism_failures() {
    let cases = [
        (
            1,
            "Error: 0x800f0806 The component store is corrupted.",
            "0x800f0806",
        ),
        (5, "Error: 5 Access is denied.", "Access is denied"),
        (
            87,
            "Error: 87 The parameter is incorrect.",
            "The parameter is incorrect",
        ),
    ];

    for (code, stderr, expected_snippet) in cases {
        let mock = MockCommandRunner::new();
        mock.add_response("StartComponentCleanup", CmdOutput::failed(code, stderr));
        let td = TempDir::new(&format!("winsxs_fix_fail_{code}"));
        let err = sandboxed(&td, Arc::new(mock))
            .fix("sys_clean_winsxs", None)
            .await
            .expect_err("non-zero StartComponentCleanup must return Err");
        assert!(
            err.contains(expected_snippet),
            "exit {code}: expected '{expected_snippet}' in '{err}'"
        );
    }
}

#[tokio::test]
async fn winsxs_scan_flags_reclaimable_packages_even_when_recommended_is_no() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "AnalyzeComponentStore",
        CmdOutput::ok(
            "Explorer Reported Size of Component Store : 9.00 GB\n\
             Actual Size of Component Store : 8.50 GB\n\
             Number of Reclaimable Packages : 4\n\
             Component Store Cleanup Recommended : No\n",
        ),
    );

    let td = TempDir::new("winsxs_reclaimable_no_rec");
    let issues = sandboxed(&td, Arc::new(mock)).scan(None).await.unwrap();
    assert!(
        issues.iter().any(|i| i.id == "sys_clean_winsxs"),
        "reclaimable packages > 0 must raise sys_clean_winsxs even when Recommended is No"
    );
}

/// Any user process can plant a junction where a profile cache is swept: here
/// in place of `%LOCALAPPDATA%\CrashDumps`, and on the way to the DirectX
/// shader cache. Targets behind junctions must be neither measured nor emptied.
#[cfg(windows)]
#[tokio::test]
async fn a_junction_in_place_of_a_swept_folder_is_left_alone() {
    use std::os::windows::process::CommandExt;

    let make_junction = |link: &Path, target: &Path| {
        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");
    };

    let td = TempDir::new("junction_swept_root");
    let module = sandboxed_with_threshold(
        &td,
        Arc::new(MockCommandRunner::with_default_success()),
        TEST_THRESHOLD_MB,
    );
    let big = 2 * 1024 * 1024;
    let document = td.write_file("victim/keep.docx", b"");
    let shader = td.write_file("elsewhere/ShaderCache/keep.bin", b"");
    for file in [&document, &shader] {
        File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_len(big)
            .unwrap();
    }

    let local = td.join("AppData").join("Local");
    create_dir_all(local.join("Microsoft")).unwrap();
    let dumps = local.join("CrashDumps");
    let directx = local.join("Microsoft").join("DirectX");
    make_junction(&dumps, &td.join("victim"));
    make_junction(&directx, &td.join("elsewhere"));

    assert_eq!(scan_path_recursive(&td.join("victim")).bytes, big);
    assert_eq!(scan_path_recursive(&dumps).files, 0);
    assert_eq!(scan_path_recursive(&directx.join("ShaderCache")).files, 0);

    let issues = module.scan(None).await.unwrap();
    let raised: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    assert!(!raised.contains(&"sys_clean_error_reporting"), "{raised:?}");
    assert!(!raised.contains(&"sys_clean_shader_certs"), "{raised:?}");

    for id in ["sys_clean_error_reporting", "sys_clean_shader_certs"] {
        module.fix(id, None).await.unwrap();
    }
    assert_eq!(clean_path_contents(&dumps).deleted_files, 0);
    assert!(
        document.exists(),
        "target behind CrashDumps junction survived"
    );
    assert!(shader.exists(), "target behind DirectX junction survived");

    std::fs::remove_dir(&dumps).unwrap();
    std::fs::remove_dir(&directx).unwrap();
}

#[cfg(windows)]
#[test]
fn clean_path_contents_deletes_unlocked_and_skips_locked_siblings() {
    use std::os::windows::fs::OpenOptionsExt;

    let td = TempDir::new("locked_sibling_tolerance");
    let unlocked = td.write_file("unlocked.txt", b"freely deletable");
    let locked = td.write_file("locked.txt", b"locked with FILE_SHARE_NONE");

    let hold = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .expect("acquire exclusive lock");

    let clean = clean_path_contents(td.path());
    drop(hold);

    assert_eq!(clean.deleted_files, 1);
    assert_eq!(clean.freed_bytes, 16);
    assert_eq!(clean.skipped_locked, 1);
    assert_eq!(clean.locked_bytes, 27);
    assert!(!unlocked.exists());
    assert!(locked.exists());
}

#[test]
fn scan_and_clean_path_edge_cases() {
    let td = TempDir::new("scan_clean_edges");

    // Non-existent and empty directories return zeros without error.
    let missing = td.join("does_not_exist");
    assert_eq!(scan_path_recursive(&missing), DirStats::default());
    assert_eq!(clean_path_contents(&missing), CleanStats::default());

    let empty = td.create_dir("empty");
    assert_eq!(scan_path_recursive(&empty), DirStats::default());
    assert_eq!(clean_path_contents(&empty), CleanStats::default());

    // Deeply nested directories, zero-byte files, and special characters in filenames.
    let deep = td.write_file(
        "work/l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/chunk.bin",
        [0xAAu8; 1024],
    );
    let zero = td.write_file("work/zero.tmp", b"");
    let special1 = td.write_file("work/~DF12345.TMP", [0u8; 500]);
    let special2 = td.write_file("work/temp_file (1) [backup].tmp", [0u8; 600]);

    let work = td.join("work");
    let stats = scan_path_recursive(&work);
    assert_eq!(stats.files, 4);
    assert_eq!(stats.bytes, 2124);

    let clean = clean_path_contents(&work);
    assert_eq!(clean.deleted_files, 4);
    assert_eq!(clean.freed_bytes, 2124);
    assert!(!deep.exists() && !zero.exists() && !special1.exists() && !special2.exists());
}

#[test]
fn log_cleaner_respects_extensions_case_unicode_and_missing_dirs() {
    let td = TempDir::new("log_ext_unicode_case");

    let missing = td.join("missing_panther");
    assert_eq!(scan_log_dir_files(&missing), DirStats::default());
    assert_eq!(clean_log_dir_files(&missing), CleanStats::default());

    // Deletable log/archive files across mixed case and Unicode names.
    let deletable = [
        td.write_file("panther/UPPER.LOG", [0u8; 100]),
        td.write_file("cbs/Mixed.Cab", [0u8; 200]),
        td.write_file("dism/BACKUP.BAK", [0u8; 300]),
        td.write_file("traces/Trace.ETL", [0u8; 400]),
        td.write_file("logs/protokoll_währung_€_äöü.log", [0u8; 500]),
        td.write_file("logs/диагностика_2026.txt", [0u8; 600]),
    ];
    // Non-log files that must strictly survive.
    let preserved = [
        td.write_file("panther/unattend.xml", b"<xml/>"),
        td.write_file("panther/setup.ini", b"[cfg]"),
        td.write_file("cbs/registry.dat", b"dat"),
        td.write_file("dism/helper.exe", b"exe"),
        td.write_file("logs/app.dll", b"dll"),
        td.write_file("logs/driver.sys", b"sys"),
    ];

    let stats = scan_log_dir_files(td.path());
    assert_eq!(stats.files, deletable.len());
    assert_eq!(stats.bytes, 2100);

    let clean = clean_log_dir_files(td.path());
    assert_eq!(clean.deleted_files, deletable.len());
    assert_eq!(clean.freed_bytes, 2100);
    for path in deletable {
        assert!(!path.exists(), "log file should be deleted: {path:?}");
    }
    for path in preserved {
        assert!(path.exists(), "non-log file must be preserved: {path:?}");
    }
}

#[test]
fn path_discovery_covers_all_cleaner_roots_and_roaming_firefox() {
    let td = TempDir::new("path_discovery_roots");
    let local = td.join("Local");
    let roaming = td.join("Roaming");
    let prog = td.join("ProgramData");
    let user = td.join("User");
    let win = td.join("Windows");

    // Browser caches including Roaming Firefox and non-profile Chromium directories.
    td.write_file("Local/Google/Chrome/User Data/Default/Cache/f1", b"a");
    td.write_file("Local/Google/Chrome/User Data/Crashpad/reports/c1", b"x");
    td.write_file("Local/Google/Chrome/User Data/GrShaderCache/c2", b"x");
    td.write_file(
        "Local/Mozilla/Firefox/Profiles/abcd.default-release/cache2/entries/1",
        b"b",
    );
    td.write_file(
        "Roaming/Mozilla/Firefox/Profiles/efgh.dev-edition/cache2/entries/2",
        b"c",
    );
    let browser_dirs = discover_browser_cache_dirs(&local, &roaming);
    // 3 Chrome Default caches + 2 Firefox cache2 dirs (Local + Roaming).
    assert_eq!(browser_dirs.len(), 5);
    assert_eq!(
        browser_dirs
            .iter()
            .map(|d| scan_path_recursive(d).files)
            .sum::<usize>(),
        3
    );

    // WER + CrashDumps (4 Local WER + 1 CrashDumps + 4 ProgramData WER = 9).
    td.write_file("Local/Microsoft/Windows/WER/ReportArchive/r1.wer", b"1");
    td.write_file("Local/CrashDumps/app.dmp", b"2");
    td.write_file(
        "ProgramData/Microsoft/Windows/WER/ReportArchive/r2.wer",
        b"3",
    );
    let wer_dirs = discover_wer_and_dump_dirs(&local, &prog);
    assert_eq!(wer_dirs.len(), 9);
    assert_eq!(
        wer_dirs
            .iter()
            .map(|d| scan_path_recursive(d).files)
            .sum::<usize>(),
        3
    );

    // Shader + certificate caches (4 dirs), system temp (2 dirs), WUDO (2 dirs).
    assert_eq!(discover_shader_and_cert_dirs(&local, &user).len(), 4);
    assert_eq!(discover_system_temp_dirs(&win).len(), 2);
    assert_eq!(discover_delivery_optimization_dirs(&win).len(), 2);
}

#[tokio::test]
async fn delivery_optimization_fix_tolerates_cmdlet_failure_when_sweep_succeeds() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Delete-DeliveryOptimizationCache",
        CmdOutput::failed(
            1,
            "The term 'Delete-DeliveryOptimizationCache' is not recognized.",
        ),
    );
    let td = TempDir::new("wudo_cmdlet_missing");
    let chunk = td.write_file(
        "Windows/SoftwareDistribution/DeliveryOptimization/chunk.bin",
        [5u8; 512],
    );

    let res = sandboxed(&td, Arc::new(mock))
        .fix("sys_clean_delivery_optimization", None)
        .await;
    assert!(
        res.is_ok(),
        "filesystem sweep should rescue missing cmdlet: {res:?}"
    );
    assert!(!chunk.exists());
}

#[tokio::test]
async fn recycle_bin_fix_propagates_powershell_errors() {
    for stderr in [
        "Clear-RecycleBin : Access to the path is denied.",
        "Cannot find path 'C:\\$Recycle.Bin' because it does not exist.",
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response("Clear-RecycleBin", CmdOutput::failed(1, stderr));
        let td = TempDir::new("recycle_bin_ps_err");
        let err = sandboxed(&td, Arc::new(mock))
            .fix("sys_clean_recycle_bin", None)
            .await
            .expect_err("failed PowerShell Recycle Bin clear must return Err");
        assert!(err.contains(stderr), "expected '{stderr}' in '{err}'");
    }
}
