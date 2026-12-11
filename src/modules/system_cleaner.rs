use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::{
    DISM_NO_RESTART, DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, Repaired,
    SERVICING_TIMEOUT, console_lines, dism_finished, dism_restart_note,
};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::fs_stats::{dir_stats_recursive, measure_dirs, reached_without_link};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

/// Directory statistics collected during scan.
///
/// Re-exported from [`crate::utils::fs_stats`], which owns the one directory
/// walker every module shares.
pub use crate::utils::fs_stats::{DirStats, format_bytes};

/// Statistics on cleaned directory contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanStats {
    pub freed_bytes: u64,
    pub deleted_files: usize,
    pub skipped_locked: usize,
    /// Bytes sitting in the files that could not be removed.
    ///
    /// A locked file only matters to the user if it is holding disk space.
    /// Counting the bytes separates "a running process is costing you 8 MB"
    /// from "a system service keeps an empty placeholder open", which
    /// [`cleanup_result`] needs to tell a real failure from a non-event.
    pub locked_bytes: u64,
}

thread_local! {
    /// Set on the thread a sweep runs on, by [`sweep_blocking`]: whether the
    /// repair that started the sweep has been cancelled.
    static SWEEP_CANCELLED: std::cell::RefCell<Option<Arc<AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

/// Whether the sweep on this thread should stop before its next file.
fn sweep_cancelled() -> bool {
    SWEEP_CANCELLED.with(|flag| {
        flag.borrow()
            .as_ref()
            .is_some_and(|cancelled| cancelled.load(Ordering::Relaxed))
    })
}

/// Run a sweep on a blocking thread and wait for it.
///
/// Cancelling a repair drops the future that waits here, and nothing else:
/// the thread went on deleting to the end of every folder while the window
/// and the audit log said "Repair cancelled by the user", and a headless run
/// did not end after Ctrl+C until the sweep was through. Dropping this future
/// now tells the sweep, which stops before its next file.
///
/// `None` when the thread ended without a result (a panic in the sweep).
pub async fn sweep_blocking<T: Send + 'static>(
    sweep: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    struct CancelOnDrop(Arc<AtomicBool>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    /// Blocking threads are reused: the next job must not inherit the flag.
    struct ClearOnDrop;
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            SWEEP_CANCELLED.with(|flag| *flag.borrow_mut() = None);
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancelled.clone());
    tokio::task::spawn_blocking(move || {
        SWEEP_CANCELLED.with(|flag| *flag.borrow_mut() = Some(cancelled));
        let _clear = ClearOnDrop;
        sweep()
    })
    .await
    .ok()
}

/// Parsed results from `dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WinSxSAnalysis {
    pub cleanup_recommended: bool,
    pub reclaimable_packages: u32,
    pub reported_size: Option<String>,
    pub backups_size: Option<String>,
    pub cache_size: Option<String>,
}

/// Recursively calculate file count and total bytes in a directory.
///
/// Blocking: call it through [`SystemCleanerModule::scan_dirs`] from async code.
pub fn scan_path_recursive(path: &Path) -> DirStats {
    dir_stats_recursive(path)
}

/// Turn cleanup statistics into a repair result.
///
/// A sweep that removed nothing while every candidate was locked is *not* a
/// successful repair. Reporting `Ok` there makes the engine mark the issue
/// fixed, write a SUCCESS audit entry and lower the exit code, even though not
/// a single byte was freed — so that case becomes an error the user can act on.
///
/// Unless the locked files are empty. Windows keeps zero-byte placeholders open
/// for the lifetime of a service — `SystemTemp\FXSAPIDebugLogFile.txt` is the
/// one every machine has — and there is no disk space behind them to recover.
/// Failing the repair over those told the user to "close any running programs"
/// for a byte count that could never change, so an all-locked sweep with
/// nothing to reclaim stays a success and simply says why.
pub fn cleanup_result(label: &str, stats: CleanStats) -> Result<String, String> {
    if stats.deleted_files == 0 && stats.skipped_locked > 0 {
        if stats.locked_bytes == 0 {
            return Ok(format!(
                "{}: nothing to reclaim ({} locked, 0 B). The remaining entries are empty files held open by a system process.",
                label, stats.skipped_locked
            ));
        }
        return Err(format!(
            "{} failed: none of the {} files could be removed (all locked, {} still in use). Close any running programs and try again.",
            label,
            stats.skipped_locked,
            format_bytes(stats.locked_bytes)
        ));
    }
    Ok(format!(
        "{}: {} files deleted ({} freed, {} locked files skipped).",
        label,
        stats.deleted_files,
        format_bytes(stats.freed_bytes),
        stats.skipped_locked
    ))
}

/// Clean files and subdirectories within a path, safely skipping locked files.
pub fn clean_path_contents(path: &Path) -> CleanStats {
    clean_filtered(path, &|_| false)
}

/// The sweep behind [`clean_path_contents`], leaving alone whatever `skip`
/// claims, and everything when `path` is a link or lies behind one: see
/// [`reached_without_link`].
fn clean_filtered(path: &Path, skip: &dyn Fn(&Path) -> bool) -> CleanStats {
    if !reached_without_link(path) {
        return CleanStats::default();
    }
    sweep_tree(path, skip)
}

/// The walk behind [`clean_filtered`], for a folder that is no link.
fn sweep_tree(path: &Path, skip: &dyn Fn(&Path) -> bool) -> CleanStats {
    let mut stats = CleanStats::default();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if sweep_cancelled() {
                break;
            }
            let p = entry.path();
            if skip(&p) {
                continue;
            }
            if let Ok(meta) = p.symlink_metadata() {
                if meta.is_file() || meta.is_symlink() {
                    let len = meta.len();
                    if std::fs::remove_file(&p).is_ok() {
                        stats.freed_bytes += len;
                        stats.deleted_files += 1;
                    } else {
                        stats.skipped_locked += 1;
                        stats.locked_bytes += len;
                    }
                } else if meta.is_dir() {
                    let sub = sweep_tree(&p, skip);
                    stats.freed_bytes += sub.freed_bytes;
                    stats.deleted_files += sub.deleted_files;
                    stats.skipped_locked += sub.skipped_locked;
                    stats.locked_bytes += sub.locked_bytes;
                    // Fails on a folder that is not empty, a cancelled
                    // sweep's included.
                    let _ = std::fs::remove_dir(&p);
                }
            }
        }
    }
    stats
}

/// The archive extensions this module treats as removable log data.
const LOG_ARCHIVE_EXTENSIONS: &[&str] = &["log", "cab", "bak", "etl", "txt"];

/// Whether the file name marks `path` as a log or diagnostic archive.
fn has_log_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .is_some_and(|e| LOG_ARCHIVE_EXTENSIONS.contains(&e.as_str()))
}

/// Whether this process could delete `path` right now.
///
/// Windows checks a delete against the share modes of every handle already open
/// on the file, so asking for `DELETE` access answers exactly the question
/// `remove_file` will ask later — without touching the file. The share mode
/// requested here is fully permissive, so the probe never blocks the service
/// that holds the log.
///
/// This is what separates a log a service is writing from one it is done with.
/// `CBS.log` is held while TrustedInstaller services, `dism.log` while DISM
/// runs — WinMedic's own component store analysis among them — and MoSetup's
/// `UpdateAgent.log` while the update stack works. Counting those produced a
/// finding of "13.2 MB, 2 files" whose repair reported success while both
/// files were still sitting there, and the very next scan raised it again,
/// unchanged.
///
/// The probe says nothing about whether a log is still needed. TrustedInstaller
/// is demand-start and stops itself a few minutes after servicing; from then
/// on nothing holds `CBS.log` or `dism.log`, and both pass. What System
/// Integrity reads is kept by name, in [`is_read_by_system_integrity`].
fn is_deletable(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    /// The access right `remove_file` asks for.
    const DELETE: u32 = 0x0001_0000;
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
    const FILE_SHARE_ALL: u32 = 0x0000_0007;

    std::fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_ALL)
        .open(path)
        .is_ok()
}

/// Whether System Integrity reads `path`: `CBS.log`, and the
/// `CbsPersist_<time>.log` files Windows rotates it into, which
/// [`crate::modules::feature_rollback::cbs_logs`] picks by the same names.
///
/// `sys_sfc_corrupt` reads CBS.log and `sys_feature_rolled_back_*` every one
/// of them. A sweep that deleted them took that evidence with it, and those
/// findings vanished on the next scan with nothing repaired. Their compressed
/// `CbsPersist_*.cab` archives are read by nothing and stay reclaimable.
fn is_read_by_system_integrity(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name == "cbs.log" || (name.starts_with("cbspersist_") && name.ends_with(".log"))
        })
}

/// A log file the sweep can both count and actually remove.
fn is_reclaimable_log(path: &Path) -> bool {
    has_log_extension(path) && !is_read_by_system_integrity(path) && is_deletable(path)
}

/// Scan a directory for reclaimable log and diagnostic archive files.
///
/// Counts `.log`, `.cab`, `.bak`, `.etl` and `.txt` files that this process
/// could delete, except the CBS logs System Integrity reads. Logs a running
/// service holds open are left out of the total on purpose: measuring them
/// reports space the repair cannot free, which is a finding that survives its
/// own repair forever. [`clean_log_dir_files`] skips exactly the same files, so
/// what is measured is what gets removed.
pub fn scan_log_dir_files(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    log_tree_stats(path)
}

/// The walk behind [`scan_log_dir_files`], for a folder that is no link.
fn log_tree_stats(path: &Path) -> DirStats {
    let mut stats = DirStats::default();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = p.symlink_metadata() {
                if meta.is_file() {
                    if is_reclaimable_log(&p) {
                        stats.bytes += meta.len();
                        stats.files += 1;
                    }
                } else if meta.is_dir() {
                    let sub = log_tree_stats(&p);
                    stats.bytes += sub.bytes;
                    stats.files += sub.files;
                }
            }
        }
    }
    stats
}

/// Clean log and diagnostic archive files in a directory, leaving alone the
/// logs a service holds open and the CBS logs System Integrity reads.
pub fn clean_log_dir_files(path: &Path) -> CleanStats {
    if !reached_without_link(path) {
        return CleanStats::default();
    }
    sweep_log_tree(path)
}

/// The walk behind [`clean_log_dir_files`], for a folder that is no link.
fn sweep_log_tree(path: &Path) -> CleanStats {
    let mut stats = CleanStats::default();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if sweep_cancelled() {
                break;
            }
            let p = entry.path();
            if let Ok(meta) = p.symlink_metadata() {
                if meta.is_file() {
                    if is_reclaimable_log(&p) {
                        let len = meta.len();
                        if std::fs::remove_file(&p).is_ok() {
                            stats.freed_bytes += len;
                            stats.deleted_files += 1;
                        } else {
                            // The probe said yes and the delete still failed:
                            // a service opened the file in between. Rare, and
                            // genuinely worth reporting as locked.
                            stats.skipped_locked += 1;
                            stats.locked_bytes += len;
                        }
                    }
                } else if meta.is_dir() {
                    let sub = sweep_log_tree(&p);
                    stats.freed_bytes += sub.freed_bytes;
                    stats.deleted_files += sub.deleted_files;
                    stats.skipped_locked += sub.skipped_locked;
                    stats.locked_bytes += sub.locked_bytes;
                }
            }
        }
    }
    stats
}

/// Read the component store without changing it.
///
/// `/English` is not cosmetic. DISM prints in the Windows display language, so
/// without it the parser would need the labels of every language Windows ships
/// in. Pinning the output language leaves it one set to know, whatever locale
/// it runs on. The German labels below stay as a fallback for a DISM build that
/// ignores the switch. [`DISM_NO_RESTART`]: while an update waits for a
/// restart, the analysis asks for one.
const DISM_ANALYZE_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/AnalyzeComponentStore",
    "/English",
];

/// How long the analysis above may take before it is given up.
///
/// It was 120 seconds, and on the development PC (Windows 11 Pro,
/// 10.0.26300.9974) the analysis took 292 seconds on 2026-11-18: each of the
/// five scans since 2026-11-13 waited those two minutes, dropped what DISM
/// had not finished, raised no finding for the 8 reclaimable packages and
/// said nothing (#328). In October the same PC had taken 43 to 96 seconds.
/// How long it takes depends on the store and the disk, so the limit only
/// has to catch a DISM that never comes back; a scan can be stopped.
const DISM_ANALYZE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The sentence the window shows after a scan whose analysis did not finish.
///
/// Running out of time is the case a slow disk produces on every scan, so it
/// is said in words, not as "Command 'dism.exe' timed out after 900s". Any
/// other reason is a command's error text, which the scan log has: Easy mode
/// shows this sentence too, to people it says nothing to.
fn store_not_checked(reason: &str, limit: Duration) -> String {
    if crate::utils::cmd::is_timeout(reason) {
        format!(
            "The component store was not checked: DISM's analysis took longer than {} minutes.",
            limit.as_secs() / 60
        )
    } else {
        "The component store was not checked: DISM's analysis did not finish.".to_string()
    }
}

/// Remove the superseded packages the analysis above counted.
const DISM_CLEANUP_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/StartComponentCleanup",
    "/English",
];

/// Parse DISM `/AnalyzeComponentStore` output supporting English and German outputs.
pub fn parse_winsxs_analysis(output: &str) -> WinSxSAnalysis {
    let mut analysis = WinSxSAnalysis::default();

    for line in output.lines() {
        let lower = line.to_lowercase();
        let trimmed = lower.trim();

        if trimmed.contains("cleanup recommended")
            || trimmed.contains("bereinigung des komponentenspeichers empfohlen")
        {
            if let Some((_, val)) = line.split_once(':') {
                let v = val.trim().to_lowercase();
                if v == "yes" || v == "ja" || v == "true" || v == "1" {
                    analysis.cleanup_recommended = true;
                }
            }
        } else if trimmed.contains("reclaimable packages")
            || trimmed.contains("wiederverwendbaren pakete")
        {
            if let Some((_, val)) = line.split_once(':') {
                let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(num) = digits.parse::<u32>() {
                    analysis.reclaimable_packages = num;
                }
            }
        } else if trimmed.contains("explorer reported size") || trimmed.contains("laut explorer") {
            if let Some((_, val)) = line.split_once(':') {
                analysis.reported_size = Some(val.trim().to_string());
            }
        } else if trimmed.contains("backups and disabled features")
            || trimmed.contains("sicherungen und deaktivierte features")
        {
            if let Some((_, val)) = line.split_once(':') {
                analysis.backups_size = Some(val.trim().to_string());
            }
        } else if (trimmed.contains("cache and temporary data")
            || trimmed.contains("cache und temporäre daten"))
            && let Some((_, val)) = line.split_once(':')
        {
            analysis.cache_size = Some(val.trim().to_string());
        }
    }

    analysis
}

// System path discovery helper functions

/// The Windows folder and `C:\ProgramData`, as Windows reports them, not as
/// `%SystemRoot%` and `%ProgramData%` say: see
/// [`crate::utils::cmd::windows_root`].
pub fn get_system_root() -> PathBuf {
    crate::utils::cmd::windows_root()
}

pub fn get_program_data() -> PathBuf {
    crate::safety::reg_backup::program_data()
}

pub fn get_local_app_data() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Default\AppData\Local"))
}

pub fn get_app_data() -> PathBuf {
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Default\AppData\Roaming"))
}

pub fn get_user_profile() -> PathBuf {
    std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Default"))
}

/// The smallest amount of reclaimable data worth raising a cleanup finding for.
///
/// Every directory this module sweeps is one Windows refills by itself. A
/// running service writes its next log line, Explorer rewrites a shell stub, a
/// browser caches the next favicon — all within seconds of a repair finishing.
/// Reporting on any non-zero byte therefore produced findings that came back on
/// the very next scan no matter how well the repair had worked, which read as a
/// broken repair rather than as a machine doing its job.
///
/// A floor is what separates "there is something here worth reclaiming" from
/// "the system has started refilling an empty directory". Below it there is
/// nothing for the user to decide.
pub const MIN_REPORTABLE_CLEANUP_BYTES: u64 = 10 * 1024 * 1024;

/// The same floor for browser caches, which refill faster than anything else
/// here: a few minutes of ordinary browsing puts tens of megabytes back, and a
/// running browser holds part of its cache open so a sweep can never empty it
/// completely in the first place.
pub const MIN_REPORTABLE_BROWSER_CACHE_BYTES: u64 = 50 * 1024 * 1024;

/// Whether a finding is worth raising for the data actually found.
///
/// Byte count only: a directory holding a thousand empty placeholder files has
/// nothing to reclaim, and every one of them would survive the sweep anyway.
pub fn worth_reporting(stats: DirStats, floor_bytes: u64) -> bool {
    stats.bytes >= floor_bytes
}

/// Files Windows writes back the moment they are removed.
///
/// `$Recycle.Bin\<SID>\desktop.ini` is the one that matters: it is a 129-byte
/// shell stub carrying the folder's CLSID and localised name, Explorer
/// recreates it as soon as the Recycle Bin is touched, and `Clear-RecycleBin`
/// never removes it. Counting it made an empty Recycle Bin report "129 B, 1
/// files" on every scan, forever — a finding whose repair could not possibly
/// clear it.
fn is_recreated_shell_stub(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("desktop.ini"))
}

/// Measure a tree, leaving out whatever `skip` claims.
fn dir_stats_filtered(path: &Path, skip: &dyn Fn(&Path) -> bool) -> DirStats {
    let mut stats = DirStats::default();
    let Ok(entries) = std::fs::read_dir(path) else {
        return stats;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if skip(&p) {
            continue;
        }
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        if meta.is_file() || meta.is_symlink() {
            stats.bytes += meta.len();
            stats.files += 1;
        } else if meta.is_dir() {
            let sub = dir_stats_filtered(&p, skip);
            stats.bytes += sub.bytes;
            stats.files += sub.files;
        }
    }
    stats
}

/// Whether the file name starts with `prefix`, in any letter case.
fn name_starts_with(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// What the Recycle Bin is really holding, ignoring the stubs Windows owns.
///
/// `files` counts deleted items, not files on disk. Windows keeps each item
/// as a pair: `$R<id>` holds the content — a file, or a folder with
/// everything that was in it — and `$I<id>` its name, path and size. Counting
/// every file made one deleted document "2 files" and a deleted folder all of
/// its files plus one. Each `$R` entry is one item; the `$I` stubs, orphaned
/// ones included, add their bytes and no item.
pub fn scan_recycle_bin_contents(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    recycle_bin_stats(path)
}

/// The walk behind [`scan_recycle_bin_contents`], for a folder that is no
/// link.
fn recycle_bin_stats(path: &Path) -> DirStats {
    let mut stats = DirStats::default();
    let Ok(entries) = std::fs::read_dir(path) else {
        return stats;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if is_recreated_shell_stub(&p) {
            continue;
        }
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name_starts_with(&name, "$R") {
            stats.files += 1;
            stats.bytes += if meta.is_dir() {
                dir_stats_filtered(&p, &is_recreated_shell_stub).bytes
            } else {
                meta.len()
            };
        } else if meta.is_dir() {
            let sub = recycle_bin_stats(&p);
            stats.bytes += sub.bytes;
            stats.files += sub.files;
        } else {
            stats.bytes += meta.len();
            if !name_starts_with(&name, "$I") {
                stats.files += 1;
            }
        }
    }
    stats
}

/// Empty the Recycle Bin directories, leaving the stubs Windows owns in place.
///
/// Deleting `desktop.ini` here frees 129 bytes, costs the Recycle Bin its
/// localised name until Explorer notices, and changes nothing about the next
/// scan — since the scan no longer counts it either.
pub fn clean_recycle_bin_contents(path: &Path) -> CleanStats {
    clean_filtered(path, &is_recreated_shell_stub)
}

/// How long a file in a temp folder is left alone after it was written.
///
/// The temp folders hold what running programs work with: an installer's
/// unpacked payload, files staged for the next restart, a document opened
/// out of an archive. Few of those are locked. Deleting whatever was not
/// took them along, and most of what a scan counted had been written in
/// the hours before: a sweep of 6.92 GB was followed by 6.10 GB four hours
/// later.
pub const TEMP_FILE_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether the file at `path` was created or changed less than `min_age`
/// ago. A folder never was: it is walked, and removed once it is empty.
///
/// Both times count. A file unpacked from an archive keeps the archive's
/// old modification time and is new all the same.
fn written_within(path: &Path, min_age: Duration) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    let now = std::time::SystemTime::now();
    [meta.created(), meta.modified()]
        .into_iter()
        .flatten()
        // A time in the future is no age to go by: the file stays.
        .any(|written| {
            now.duration_since(written)
                .map_or(true, |age| age < min_age)
        })
}

/// Measure a temp folder: what [`clean_temp_dir`] would delete, so files
/// written within `min_age` ([`TEMP_FILE_MIN_AGE`]) are not counted.
pub fn scan_temp_dir(path: &Path, min_age: Duration) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    dir_stats_filtered(path, &|entry| written_within(entry, min_age))
}

/// Empty a temp folder of everything that is neither in use nor written
/// within `min_age` ([`TEMP_FILE_MIN_AGE`]).
pub fn clean_temp_dir(path: &Path, min_age: Duration) -> CleanStats {
    clean_filtered(path, &|entry| written_within(entry, min_age))
}

pub fn discover_delivery_optimization_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root
            .join("SoftwareDistribution")
            .join("DeliveryOptimization"),
        sys_root
            .join("ServiceProfiles")
            .join("NetworkService")
            .join("AppData")
            .join("Local")
            .join("Microsoft")
            .join("Windows")
            .join("DeliveryOptimization")
            .join("Cache"),
    ]
}

/// The cache directories a Chromium profile keeps.
const CHROMIUM_CACHE_DIRS: &[&str] = &["Cache", "Code Cache", "GPUCache"];

/// Append every profile cache under a Chromium `User Data` root.
///
/// Chrome, Edge and Brave share this layout exactly: one directory per profile,
/// named `Default` or `Profile N`, each holding the same three caches. Only
/// directories matching those names are collected, so a stray folder somebody
/// dropped into `User Data` is never swept.
fn push_chromium_profile_caches(user_data: &Path, dirs: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(user_data) else {
        return;
    };
    for entry in entries.flatten() {
        let profile = entry.path();
        if !profile.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name != "Default" && !name.starts_with("Profile ") {
            continue;
        }
        for cache in CHROMIUM_CACHE_DIRS {
            dirs.push(profile.join(cache));
        }
    }
}

/// Append the caches of every installed Opera flavour.
///
/// Opera is Chromium underneath but does not use a `User Data` root. Each
/// installed flavour — Opera Stable, Opera GX Stable, Opera One, Opera Crypto
/// Stable — gets its own directory under `Opera Software`, and that directory
/// *is* the profile. The flavours are enumerated rather than named, so one
/// Opera ships next needs no code change here.
///
/// Both roots are checked because the caches moved: current builds keep them
/// under LocalAppData, older ones under Roaming, and a machine that has been
/// upgraded still has the old directory sitting there.
fn push_opera_caches(local_app_data: &Path, app_data: &Path, dirs: &mut Vec<PathBuf>) {
    for base in [local_app_data, app_data] {
        if base.as_os_str().is_empty() {
            continue;
        }
        let root = base.join("Opera Software");
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let flavour = entry.path();
            if !flavour.is_dir() {
                continue;
            }
            for cache in CHROMIUM_CACHE_DIRS {
                dirs.push(flavour.join(cache));
            }
        }
    }
}

pub fn discover_browser_cache_dirs(local_app_data: &Path, app_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // Chrome, Edge and Brave, all three on the same `User Data` layout.
    if !local_app_data.as_os_str().is_empty() {
        for user_data in [
            local_app_data
                .join("Google")
                .join("Chrome")
                .join("User Data"),
            local_app_data
                .join("Microsoft")
                .join("Edge")
                .join("User Data"),
            local_app_data
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
        ] {
            push_chromium_profile_caches(&user_data, &mut dirs);
        }
    }

    push_opera_caches(local_app_data, app_data, &mut dirs);

    // Firefox keeps one `cache2` per profile, and the profile root moved
    // between releases, so both locations are enumerated.
    for base in [local_app_data, app_data] {
        if base.as_os_str().is_empty() {
            continue;
        }
        let ff_root = base.join("Mozilla").join("Firefox").join("Profiles");
        let Ok(entries) = std::fs::read_dir(&ff_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let profile = entry.path();
            if profile.is_dir() {
                dirs.push(profile.join("cache2"));
            }
        }
    }

    dirs
}

pub fn discover_setup_log_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root.join("Panther"),
        sys_root.join("Logs").join("CBS"),
        sys_root.join("Logs").join("DISM"),
        sys_root.join("Logs").join("MoSetup"),
    ]
}

pub fn discover_wer_and_dump_dirs(local_app_data: &Path, prog_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // LocalAppData WER & CrashDumps
    if !local_app_data.as_os_str().is_empty() {
        let local_wer = local_app_data.join("Microsoft").join("Windows").join("WER");
        dirs.push(local_wer.join("ReportArchive"));
        dirs.push(local_wer.join("ReportQueue"));
        dirs.push(local_wer.join("Temp"));
        dirs.push(local_wer.join("ERC"));
        dirs.push(local_app_data.join("CrashDumps"));
    }

    // ProgramData WER
    if !prog_data.as_os_str().is_empty() {
        let pd_wer = prog_data.join("Microsoft").join("Windows").join("WER");
        dirs.push(pd_wer.join("ReportArchive"));
        dirs.push(pd_wer.join("ReportQueue"));
        dirs.push(pd_wer.join("Temp"));
        dirs.push(pd_wer.join("ERC"));
    }

    dirs
}

pub fn discover_shader_and_cert_dirs(local_app_data: &Path, user_profile: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !local_app_data.as_os_str().is_empty() {
        dirs.push(local_app_data.join("D3DSCache"));
        dirs.push(
            local_app_data
                .join("Microsoft")
                .join("DirectX")
                .join("ShaderCache"),
        );
    }
    if !user_profile.as_os_str().is_empty() {
        dirs.push(
            user_profile
                .join("AppData")
                .join("LocalLow")
                .join("Microsoft")
                .join("CryptnetUrlCache")
                .join("Content"),
        );
        dirs.push(
            user_profile
                .join("AppData")
                .join("LocalLow")
                .join("Microsoft")
                .join("CryptnetUrlCache")
                .join("MetaData"),
        );
    }
    dirs
}

pub fn discover_system_temp_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root
            .join("System32")
            .join("config")
            .join("systemprofile")
            .join("AppData")
            .join("Local")
            .join("Temp"),
        sys_root.join("SystemTemp"),
    ]
}

/// This account's folder in the `$Recycle.Bin` of every local fixed drive.
///
/// `Clear-RecycleBin` empties the bin of the account that runs it, and the
/// sweep after it has to stay inside the same folders. It walked every
/// account's folder on every drive letter, so it emptied the other accounts'
/// bins as well. Nothing here touches a drive: the list is built from the
/// drive types when the module is built, on the UI thread, where probing a
/// disconnected network drive could hang the window.
pub fn discover_recycle_bin_dirs() -> Vec<PathBuf> {
    let Some(sid) = crate::utils::admin::current_user_sid() else {
        return Vec::new();
    };
    fixed_drives()
        .into_iter()
        .map(|letter| PathBuf::from(format!("{letter}:\\$Recycle.Bin")).join(&sid))
        .collect()
}

/// The letters of the local fixed drives, as the drive table knows them.
fn fixed_drives() -> Vec<char> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| (b'A' + i) as char)
        .filter(|letter| {
            let root: Vec<u16> = format!("{letter}:\\")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
        })
        .collect()
}

/// The filesystem roots this module measures and deletes under.
///
/// This is the module's filesystem seam. Every path used by `scan` and `fix`
/// derives from one of these fields, so a test can point the whole module at a
/// temporary directory — without it, calling `fix("sys_clean_browser_cache")`
/// in a test permanently deletes the *test machine's* real browser caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerPaths {
    pub sys_root: PathBuf,
    pub prog_data: PathBuf,
    pub local_app_data: PathBuf,
    pub app_data: PathBuf,
    pub user_profile: PathBuf,
    pub recycle_bins: Vec<PathBuf>,
    /// The folder WinMedic remembers the last component store cleanup in;
    /// `None` remembers nothing. See [`WINSXS_PACKAGES_LEFT_FILE`].
    pub data_dir: Option<PathBuf>,
    /// How long a file in the system temp folders is left alone after it
    /// was written: [`TEMP_FILE_MIN_AGE`] on the real machine, no time
    /// under [`Self::rooted_at`], whose files a test has just written.
    pub temp_min_age: Duration,
}

/// How many reclaimable packages the last `StartComponentCleanup` left, as a
/// decimal number, in [`CleanerPaths::data_dir`].
///
/// DISM counts packages as reclaimable that the cleanup never removes. On a
/// Windows 11 25H2 PC these were the 24H2 checkpoint cumulative update
/// (26100.1742, KB5043080), which later updates are built on, and its FoD
/// metadata package. Without this note every scan raised the same finding and
/// every repair changed nothing.
pub const WINSXS_PACKAGES_LEFT_FILE: &str = "winsxs_packages_left.txt";

/// Where the cleaner remembers how many seconds the last finished component
/// store analysis took: one decimal number, in [`CleanerPaths::data_dir`].
///
/// The analysis is most of a scan and says nothing a bar could follow: DISM's
/// own percentage reached 97.8% and stayed there for 116 of its 156 progress
/// lines in the 292 seconds of 2026-11-18 on the development PC. How long it
/// took last time on this PC is the best guess at how long it takes now, and
/// the scan's bar runs by it (see [`analysis_percent`]).
pub const WINSXS_ANALYSIS_SECONDS_FILE: &str = "winsxs_analysis_seconds.txt";

/// The guess while nothing is remembered: the two minutes the step text
/// promised until #328.
const ANALYSIS_EXPECTED_DEFAULT: Duration = Duration::from_secs(120);

/// Where the cleaner's bar stands when the analysis starts: everything
/// before it takes seconds.
const ANALYSIS_STARTS_AT: u8 = 10;
/// Where the bar waits for an analysis that takes longer than expected.
const ANALYSIS_WAITS_AT: u8 = 95;

/// The cleaner's bar after `elapsed` of an analysis expected to take
/// `expected`: by the clock from [`ANALYSIS_STARTS_AT`] to
/// [`ANALYSIS_WAITS_AT`], where it stays until DISM is through.
fn analysis_percent(elapsed: Duration, expected: Duration) -> u8 {
    let done = (elapsed.as_secs_f64() / expected.as_secs_f64().max(1.0)).min(1.0);
    let range = f64::from(ANALYSIS_WAITS_AT - ANALYSIS_STARTS_AT);
    ANALYSIS_STARTS_AT + (done * range) as u8
}

/// "4m 52s", for the step text.
fn minutes_and_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

impl CleanerPaths {
    /// The real Windows locations, resolved from the environment.
    ///
    /// Remembers nothing: modules built around a test's command runner use
    /// these paths too, and DISM's canned answers must never reach the
    /// machine's own data folder. See [`Self::from_env_remembering`].
    pub fn from_env() -> Self {
        Self {
            sys_root: get_system_root(),
            prog_data: get_program_data(),
            local_app_data: get_local_app_data(),
            app_data: get_app_data(),
            user_profile: get_user_profile(),
            recycle_bins: discover_recycle_bin_dirs(),
            data_dir: None,
            temp_min_age: TEMP_FILE_MIN_AGE,
        }
    }

    /// [`Self::from_env`], remembering in `%APPDATA%\WinMedic`, where the
    /// settings and logs are. Only for a module that runs the machine's own
    /// DISM.
    pub fn from_env_remembering() -> Self {
        Self {
            data_dir: dirs::data_dir().map(|dir| dir.join("WinMedic")),
            ..Self::from_env()
        }
    }

    /// Empty/no-op roots that never scan, read, or delete anything on the host
    /// machine. Default for test seams such as `get_all_modules_with_runner`
    /// and `SystemCleanerModule::with_runner`.
    pub fn inert() -> Self {
        Self {
            sys_root: PathBuf::new(),
            prog_data: PathBuf::new(),
            local_app_data: PathBuf::new(),
            app_data: PathBuf::new(),
            user_profile: PathBuf::new(),
            recycle_bins: Vec::new(),
            data_dir: None,
            temp_min_age: TEMP_FILE_MIN_AGE,
        }
    }

    /// Every root relocated under `base`, mirroring the real layout.
    ///
    /// Intended for tests and for anything else that must not touch the live
    /// system.
    pub fn rooted_at(base: &Path) -> Self {
        Self {
            sys_root: base.join("Windows"),
            prog_data: base.join("ProgramData"),
            local_app_data: base.join("AppData").join("Local"),
            app_data: base.join("AppData").join("Roaming"),
            user_profile: base.join("UserProfile"),
            recycle_bins: vec![base.join("$Recycle.Bin")],
            data_dir: Some(base.join("AppData").join("Roaming").join("WinMedic")),
            temp_min_age: Duration::ZERO,
        }
    }

    /// How many reclaimable packages the last cleanup left, if remembered.
    ///
    /// A missing or damaged note is no note: the finding is raised as it was
    /// before anything was remembered.
    fn packages_left_by_last_cleanup(&self) -> Option<u32> {
        let file = self.data_dir.as_ref()?.join(WINSXS_PACKAGES_LEFT_FILE);
        std::fs::read_to_string(file).ok()?.trim().parse().ok()
    }

    /// How long the last finished analysis took, if remembered.
    fn last_analysis_duration(&self) -> Option<Duration> {
        let file = self.data_dir.as_ref()?.join(WINSXS_ANALYSIS_SECONDS_FILE);
        let seconds: u64 = std::fs::read_to_string(file).ok()?.trim().parse().ok()?;
        Some(Duration::from_secs(seconds))
    }

    /// Remember how long an analysis took. Best effort: without the note the
    /// next scan's bar runs by [`ANALYSIS_EXPECTED_DEFAULT`].
    fn remember_analysis_duration(&self, took: Duration) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(
            dir.join(WINSXS_ANALYSIS_SECONDS_FILE),
            took.as_secs().to_string(),
        );
    }

    /// Remember how many packages a cleanup left, or forget with `None`.
    ///
    /// Best effort: a note that cannot be written only means the finding comes
    /// back on the next scan.
    fn remember_packages_left(&self, left: Option<u32>) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let file = dir.join(WINSXS_PACKAGES_LEFT_FILE);
        match left {
            Some(left) => {
                let _ = std::fs::create_dir_all(dir);
                let _ = std::fs::write(file, left.to_string());
            }
            None => {
                let _ = std::fs::remove_file(file);
            }
        }
    }
}

impl Default for CleanerPaths {
    fn default() -> Self {
        Self::from_env()
    }
}

pub struct SystemCleanerModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    paths: CleanerPaths,
    /// The reclaimable packages the last scan counted, and when: the WinSxS
    /// repair's "before". See [`SCAN_COUNT_MAX_AGE`].
    scan_count: Mutex<Option<(u32, Instant)>>,
    scan_count_max_age: Duration,
    /// How often the bar moves while the analysis runs.
    analysis_tick: Duration,
    /// [`DISM_ANALYZE_TIMEOUT`], or a test's own limit.
    analysis_timeout: Duration,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

/// How long the WinSxS repair takes the scan's count of reclaimable packages
/// for its own "before".
///
/// The repair counted them again right before the cleanup, a minute or more
/// of `DISM /AnalyzeComponentStore` for a number the scan had put into the
/// finding moments earlier (#279). The count changes only when the component
/// store does. Past this age it is counted again as before: other repairs of
/// the same run (`DISM /RestoreHealth`, an update Windows installs meanwhile)
/// change the store, and a window can stay open for days after its scan.
const SCAN_COUNT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

impl SystemCleanerModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner_and_paths(
            config,
            Arc::new(SystemCommandRunner::new()),
            CleanerPaths::from_env(),
        )
    }

    /// Build a module with a custom command runner and [`CleanerPaths::inert`]
    /// so tests never scan or touch host directories by accident.
    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_runner_and_paths(config, runner, CleanerPaths::inert())
    }

    /// Build a module rooted at explicit paths instead of the live system.
    pub fn with_runner_and_paths(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        paths: CleanerPaths,
    ) -> Self {
        Self {
            config,
            runner,
            paths,
            scan_count: Mutex::new(None),
            scan_count_max_age: SCAN_COUNT_MAX_AGE,
            analysis_tick: Duration::from_secs(1),
            analysis_timeout: DISM_ANALYZE_TIMEOUT,
            not_checked: Default::default(),
        }
    }

    /// For tests: how long the scan's count of reclaimable packages stands
    /// in for the repair's own.
    pub fn with_scan_count_max_age(mut self, max_age: Duration) -> Self {
        self.scan_count_max_age = max_age;
        self
    }

    /// For tests: how long the scan gives the analysis. A real DISM runs
    /// into a short limit on purpose (#339); nothing else can make it late.
    pub fn with_analysis_timeout(mut self, limit: Duration) -> Self {
        self.analysis_timeout = limit;
        self
    }

    /// For tests: how often the bar moves while the analysis runs.
    pub fn with_analysis_tick(mut self, tick: Duration) -> Self {
        self.analysis_tick = tick;
        self
    }

    /// The scan's count of reclaimable packages, once and only while it is
    /// young enough. A repair that used it leaves none: the cleanup changes
    /// the store.
    fn take_scan_count(&self) -> Option<u32> {
        let (count, at) = self.scan_count.lock().ok()?.take()?;
        (at.elapsed() <= self.scan_count_max_age).then_some(count)
    }

    /// Measure `dirs` on a blocking thread and return the combined totals.
    ///
    /// The walks are synchronous and can run for minutes; see [`measure_dirs`]
    /// for why they must not run inline.
    async fn scan_dirs(dirs: Vec<PathBuf>) -> DirStats {
        measure_dirs(dirs, scan_path_recursive).await
    }

    /// Like [`Self::scan_dirs`], but counting only log/diagnostic archive files.
    async fn scan_log_dirs(dirs: Vec<PathBuf>) -> DirStats {
        measure_dirs(dirs, scan_log_dir_files).await
    }

    /// Delete the contents of `dirs` on a blocking thread, reporting each one.
    ///
    /// A cleanup that frees nothing is the hardest kind of failure to read from
    /// a summary line: "0 files deleted" is the same number whether the
    /// directory was already empty, missing, or locked by a running service.
    /// Per-directory tracing is what tells those three apart. With tracing off
    /// this falls straight through to the batched sweep, which keeps the common
    /// case on one blocking task instead of one per directory.
    async fn clean_dirs_reporting<F>(dirs: Vec<PathBuf>, sweep: F, dbg: &DebugTrace) -> CleanStats
    where
        F: Fn(&Path) -> CleanStats + Send + Copy + 'static,
    {
        if !dbg.is_enabled() {
            return sweep_blocking(move || {
                let mut total = CleanStats::default();
                for dir in &dirs {
                    let stats = sweep(dir);
                    total.freed_bytes += stats.freed_bytes;
                    total.deleted_files += stats.deleted_files;
                    total.skipped_locked += stats.skipped_locked;
                    total.locked_bytes += stats.locked_bytes;
                }
                total
            })
            .await
            .unwrap_or_default();
        }

        let mut total = CleanStats::default();
        for dir in dirs {
            dbg.path("sweeping", &dir).await;
            if !reached_without_link(&dir) {
                dbg.warn("  -> left alone: the path is a link or lies behind one")
                    .await;
                continue;
            }
            if !dir.exists() {
                dbg.data("  -> nothing to do, the path does not exist on this machine")
                    .await;
                continue;
            }
            let target = dir.clone();
            let stats = sweep_blocking(move || sweep(&target))
                .await
                .unwrap_or_default();
            dbg.data(format!(
                "  -> {} deleted, {} freed, {} locked ({} held)",
                stats.deleted_files,
                format_bytes(stats.freed_bytes),
                stats.skipped_locked,
                format_bytes(stats.locked_bytes)
            ))
            .await;
            if stats.skipped_locked > 0 {
                // "1 locked" on its own gives the user nothing to act on. What
                // survived the sweep *is* what was locked, so listing the
                // remainder names the files without tracking them separately.
                for path in remaining_entries(&dir, 6) {
                    dbg.warn(format!("locked: {}", path)).await;
                }
                if stats.deleted_files == 0 {
                    dbg.hint(if stats.locked_bytes == 0 {
                        "every candidate in this directory is held open by a running process, but all of them are empty - there is no space to reclaim here"
                    } else {
                        "every candidate in this directory is held open by a running process"
                    })
                    .await;
                }
            }
            total.freed_bytes += stats.freed_bytes;
            total.deleted_files += stats.deleted_files;
            total.skipped_locked += stats.skipped_locked;
            total.locked_bytes += stats.locked_bytes;
        }
        total
    }

    /// How many reclaimable packages DISM counts, or `None` when the store
    /// could not be read.
    ///
    /// DISM answers "The operation completed successfully" whether the cleanup
    /// removed twelve packages or none at all, so the repair counts before and
    /// after it.
    async fn count_reclaimable_packages(&self, dbg: &DebugTrace) -> Option<u32> {
        dbg.run(
            &self.runner,
            "dism.exe",
            DISM_ANALYZE_ARGS,
            DISM_ANALYZE_TIMEOUT,
        )
        .await
        .ok()
        .filter(dism_finished)
        .map(|out| parse_winsxs_analysis(&out.stdout).reclaimable_packages)
    }

    /// The WinSxS repair: StartComponentCleanup, with the reclaimable packages
    /// counted before and after it. "Before" is the scan's count while that
    /// is fresh (see [`SCAN_COUNT_MAX_AGE`]).
    ///
    /// DISM also counts packages the cleanup never removes, such as the 24H2
    /// checkpoint update (see [`WINSXS_PACKAGES_LEFT_FILE`]). A cleanup that
    /// leaves as many as there were found nothing to remove: the finding was
    /// a false alarm, not a failed repair (#228).
    async fn clean_component_store(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        let dbg = DebugTrace::fix(issue_id, progress_tx.clone(), self.config.verbose_logging);
        dbg.section("WinSxS component store cleanup").await;
        dbg.hint("DISM refuses to touch the component store without Administrator rights")
            .await;
        let before = match self.take_scan_count() {
            Some(count) => {
                dbg.data(format!(
                    "The scan counted {count} reclaimable package(s); not counted again"
                ))
                .await;
                Some(count)
            }
            None => self.count_reclaimable_packages(&dbg).await,
        };
        // Streamed for its progress bar: the cleanup takes minutes.
        let out = dbg
            .run_streaming(
                &self.runner,
                "dism.exe",
                DISM_CLEANUP_ARGS,
                console_lines(issue_id, progress_tx.as_ref()),
                SERVICING_TIMEOUT,
            )
            .await?;
        if dism_finished(&out) {
            let left = self.count_reclaimable_packages(&dbg).await;
            if let Some(left) = left {
                self.paths
                    .remember_packages_left(Some(left).filter(|&n| n > 0));
            }
            let restart = dism_restart_note(&out);
            Ok(match (before, left) {
                // A failed verification must never turn a finished
                // cleanup into a failed repair.
                (_, None) => Repaired::Changed(format!(
                    "WinSxS component store cleaned successfully (StartComponentCleanup finished).{restart}"
                )),
                (_, Some(0)) => Repaired::Changed(format!(
                    "WinSxS component store cleaned successfully (StartComponentCleanup finished). The store now reports 0 reclaimable packages.{restart}"
                )),
                (Some(before), Some(left)) if left >= before => Repaired::NothingToRemove(format!(
                    "DISM still reports {left} reclaimable package(s) after StartComponentCleanup, which leaves them in place (for example a checkpoint cumulative update that later updates are built on). This finding comes back only when DISM reports a different number."
                )),
                (_, Some(left)) => Repaired::Changed(format!(
                    "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s), which the cleanup leaves in place; this is raised again only when DISM reports a different number."
                )),
            })
        } else {
            let err = if out.stderr.trim().is_empty() {
                out.stdout
            } else {
                out.stderr
            };
            Err(format!("DISM error during StartComponentCleanup: {}", err))
        }
    }

    async fn send_progress(
        progress_tx: &Option<Sender<ModuleProgress>>,
        percent: u8,
        step: &str,
        log: Option<&str>,
    ) {
        if let Some(tx) = progress_tx {
            let _ = tx
                .send(ModuleProgress {
                    module_id: "system_cleaner".to_string(),
                    progress_percent: percent,
                    current_step: step.to_string(),
                    log_message: log.map(|s| s.to_string()),
                })
                .await;
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for SystemCleanerModule {
    fn id(&self) -> &'static str {
        "system_cleaner"
    }

    fn name(&self) -> &'static str {
        "System & Cache Cleaner"
    }

    fn description(&self) -> &'static str {
        "Cleans WinSxS, Delivery Optimization, browser caches, setup logs, shader caches and temporary system data."
    }

    fn icon(&self) -> &'static str {
        "[CLR]"
    }

    /// As much as twelve other checks: they are through in seconds, the
    /// component store analysis takes minutes.
    fn scan_weight(&self) -> u32 {
        12
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();

        if self.config.verbose_logging {
            Self::send_progress(
                &progress_tx,
                0,
                "Starting system cleaner sweep...",
                Some("[DEBUG] Initialising cleaner cache targets and path scanners..."),
            )
            .await;
        }

        // 1. Delivery Optimization (WUDO) Cache
        Self::send_progress(
            &progress_tx,
            2,
            "Checking the Delivery Optimization (WUDO) cache...",
            Some("Scanning the WUDO cache directories..."),
        )
        .await;

        let sys_root = self.paths.sys_root.clone();
        let wudo_dirs = discover_delivery_optimization_dirs(&sys_root);
        let wudo_stats = Self::scan_dirs(wudo_dirs).await;

        if worth_reporting(wudo_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            issues.push(Issue::new(
                "sys_clean_delivery_optimization",
                self.id(),
                format!(
                    "Delivery Optimization (WUDO) cache ({}, {} files)",
                    format_bytes(wudo_stats.bytes),
                    wudo_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "Windows Update Delivery Optimization (WUDO) stores downloaded update fragments for peer-to-peer distribution on the local network.",
                format!(
                    "WUDO cache size: {} across {} files",
                    format_bytes(wudo_stats.bytes),
                    wudo_stats.files
                ),
                "Clean the WUDO cache files and run the cleanup cmdlet",
                vec![
                    "Empty the Delivery Optimization cache directories".to_string(),
                    "Run PowerShell Delete-DeliveryOptimizationCache -Force".to_string(),
                ],
            ).with_reclaimable_bytes(wudo_stats.bytes));
        }

        // 2. Browser Caches
        Self::send_progress(
            &progress_tx,
            3,
            "Checking browser caches (Chrome, Edge, Brave, Opera, Firefox)...",
            Some("Scanning the installed Chromium and Firefox profiles..."),
        )
        .await;

        let local_app_data = self.paths.local_app_data.clone();
        let app_data = self.paths.app_data.clone();
        let browser_dirs = discover_browser_cache_dirs(&local_app_data, &app_data);
        let browser_stats = Self::scan_dirs(browser_dirs).await;

        if worth_reporting(browser_stats, MIN_REPORTABLE_BROWSER_CACHE_BYTES) {
            issues.push(Issue::new(
                "sys_clean_browser_cache",
                self.id(),
                format!(
                    "Browser caches (Chrome, Edge, Brave, Opera, Firefox) ({}, {} files)",
                    format_bytes(browser_stats.bytes),
                    browser_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "Browsers keep HTTP and script caches for faster load times. These caches can grow to several gigabytes. Chrome, Edge, Brave, every installed Opera flavour and Firefox are covered, across all of their profiles.",
                format!(
                    "Total browser cache size: {} across {} files in the detected profiles",
                    format_bytes(browser_stats.bytes),
                    browser_stats.files
                ),
                "Clean browser caches (files held by active browser sessions are safely skipped)",
                vec![
                    "Empty the Chrome / Edge / Brave / Opera / Firefox cache directories".to_string(),
                ],
            ).with_reclaimable_bytes(browser_stats.bytes));
        }

        // 3. Windows Setup & System Logs
        Self::send_progress(
            &progress_tx,
            4,
            "Checking Windows setup & system logs...",
            Some("Scanning the Panther, CBS, DISM and MoSetup logs..."),
        )
        .await;

        let setup_log_dirs = discover_setup_log_dirs(&sys_root);
        let setup_log_stats = Self::scan_log_dirs(setup_log_dirs).await;

        if worth_reporting(setup_log_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            issues.push(Issue::new(
                "sys_clean_setup_logs",
                self.id(),
                format!(
                    "Windows setup & system logs ({}, {} files)",
                    format_bytes(setup_log_stats.bytes),
                    setup_log_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "Windows setup (Panther/MoSetup), CBS and DISM servicing logs accumulate historical diagnostic reports.",
                format!(
                    "Setup and system logs: {} across {} files",
                    format_bytes(setup_log_stats.bytes),
                    setup_log_stats.files
                ),
                "Remove old setup, CBS and DISM logs (CBS.log and the CbsPersist logs, which System Integrity reads, are kept)",
                vec!["Clean the Panther, CBS, DISM and MoSetup log directories, keeping CBS.log and CbsPersist_*.log".to_string()],
            ).with_reclaimable_bytes(setup_log_stats.bytes));
        }

        // 4. Error Reporting & Crash Dumps
        Self::send_progress(
            &progress_tx,
            5,
            "Checking Windows error reports & crash dumps...",
            Some("Scanning the WER archives and CrashDumps..."),
        )
        .await;

        let prog_data = self.paths.prog_data.clone();
        let wer_dirs = discover_wer_and_dump_dirs(&local_app_data, &prog_data);
        let wer_stats = Self::scan_dirs(wer_dirs).await;

        if worth_reporting(wer_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            issues.push(Issue::new(
                "sys_clean_error_reporting",
                self.id(),
                format!(
                    "Windows error reports & crash dumps ({}, {} files)",
                    format_bytes(wer_stats.bytes),
                    wer_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "Windows Error Reporting (WER) and minidumps/CrashDumps store crash reports and memory images.",
                format!(
                    "Error reports & crash dumps: {} across {} files",
                    format_bytes(wer_stats.bytes),
                    wer_stats.files
                ),
                "Delete stored crash dumps and WER report archives",
                vec!["Empty WER ReportArchive, ReportQueue and %LOCALAPPDATA%\\CrashDumps".to_string()],
            ).with_reclaimable_bytes(wer_stats.bytes));
        }

        // 5. DirectX Shader & Certificate Caches
        Self::send_progress(
            &progress_tx,
            6,
            "Checking DirectX shader & certificate caches...",
            Some("Scanning D3DSCache, DirectX ShaderCache and CryptnetUrlCache..."),
        )
        .await;

        let user_profile = self.paths.user_profile.clone();
        let shader_dirs = discover_shader_and_cert_dirs(&local_app_data, &user_profile);
        let shader_stats = Self::scan_dirs(shader_dirs).await;

        if worth_reporting(shader_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            issues.push(Issue::new(
                "sys_clean_shader_certs",
                self.id(),
                format!(
                    "DirectX shader & certificate caches ({}, {} files)",
                    format_bytes(shader_stats.bytes),
                    shader_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "DirectX shader caches and CryptnetUrlCache (CRL/OCSP certificate validation) store compiled shader bytecode and certificate metadata.",
                format!(
                    "Shader & certificate caches: {} across {} files",
                    format_bytes(shader_stats.bytes),
                    shader_stats.files
                ),
                "Empty stale shader builds and the CRL cache",
                vec!["Empty D3DSCache, DirectX ShaderCache and CryptnetUrlCache".to_string()],
            ).with_reclaimable_bytes(shader_stats.bytes));
        }

        // 6. Windows Recycle Bin
        Self::send_progress(
            &progress_tx,
            7,
            "Checking the Windows Recycle Bin...",
            Some("Scanning $Recycle.Bin on the system drives..."),
        )
        .await;

        let recycle_dirs = self.paths.recycle_bins.clone();
        let recycle_stats = measure_dirs(recycle_dirs, scan_recycle_bin_contents).await;

        if worth_reporting(recycle_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            let mut recycle_issue = Issue::new(
                "sys_clean_recycle_bin",
                self.id(),
                format!(
                    "Windows Recycle Bin ({}, {} items)",
                    format_bytes(recycle_stats.bytes),
                    recycle_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                // Emptying the bin destroys user documents outright. The VSS
                // checkpoint taken before a repair run does not restore user
                // files, so there is no way back from this one.
                RiskScore::High,
                "Your Recycle Bin holds deleted files on the local drives. Other accounts' Recycle Bins are left alone. WARNING: emptying it is permanent — not even the system restore point brings these files back.",
                format!(
                    "Recycle Bin contents: {} across {} deleted items on the local drives",
                    format_bytes(recycle_stats.bytes),
                    recycle_stats.files
                ),
                "Permanently empty your Recycle Bin on the local drives (irreversible)",
                vec![
                    "Run PowerShell Clear-RecycleBin -Force for each local drive".to_string(),
                    r"Delete what the shell leaves behind in your folder of $Recycle.Bin on those drives".to_string(),
                ],
            );
            // Never runs unattended under `--auto-fix` / [A] auto-fix all: the
            // user has to tick this one themselves.
            recycle_issue.is_selected = false;
            issues.push(recycle_issue.with_reclaimable_bytes(recycle_stats.bytes));
        }

        // 7. Extended System Temp Directories
        Self::send_progress(
            &progress_tx,
            8,
            "Checking the extended system temp directories...",
            Some("Scanning systemprofile Temp and SystemTemp..."),
        )
        .await;

        let system_temp_dirs = discover_system_temp_dirs(&sys_root);
        let min_age = self.paths.temp_min_age;
        let system_temp_stats =
            measure_dirs(system_temp_dirs, move |dir| scan_temp_dir(dir, min_age)).await;

        if worth_reporting(system_temp_stats, MIN_REPORTABLE_CLEANUP_BYTES) {
            issues.push(Issue::new(
                "sys_clean_system_temp",
                self.id(),
                format!(
                    "Extended system temp directories ({}, {} files)",
                    format_bytes(system_temp_stats.bytes),
                    system_temp_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                RiskScore::Low,
                "System services (systemprofile) and the Windows SystemTemp directory accumulate temporary data from background services.",
                format!(
                    "Extended system temp directories: {} across {} files",
                    format_bytes(system_temp_stats.bytes),
                    system_temp_stats.files
                ),
                "Clean the extended system temp directories (files in use and files written in the last day are skipped)",
                vec!["Clean systemprofile\\AppData\\Local\\Temp and SystemTemp".to_string()],
            ).with_reclaimable_bytes(system_temp_stats.bytes));
        }

        // 8. WinSxS Component Store Deep Clean
        //
        // Reliably the longest step in the whole scan: DISM walks the component
        // store itself and takes from a minute to five (see
        // DISM_ANALYZE_TIMEOUT), during which it says nothing. The step text
        // carries that expectation, and the bar runs by how long the analysis
        // took last time, because a bar parked with no explanation reads as a
        // hang rather than as patience.
        //
        // Last, and only once the other modules' PowerShell calls are through:
        // it reads the store in small pieces and keeps the disk busy while it
        // does. As the first step it ran next to them, and on CI runners the
        // disk's latency rose from 3 ms to 52 ms on average - Task Scheduler,
        // WMI and even fsutil queries timed out twice over, at a few percent
        // CPU.
        self.runner.after_pending_powershell().await;
        let last_time = self.paths.last_analysis_duration();
        let expected = last_time.unwrap_or(ANALYSIS_EXPECTED_DEFAULT);
        let step = match last_time {
            Some(took) => format!(
                "Analysing the WinSxS component store (DISM, took {} last time)...",
                minutes_and_seconds(took)
            ),
            None => "Analysing the WinSxS component store (DISM, can take several minutes)..."
                .to_string(),
        };
        Self::send_progress(
            &progress_tx,
            ANALYSIS_STARTS_AT,
            &step,
            Some(&format!("dism.exe {}", DISM_ANALYZE_ARGS.join(" "))),
        )
        .await;

        let started = Instant::now();
        let dism_check = {
            let analysis = self
                .runner
                .run("dism.exe", DISM_ANALYZE_ARGS, self.analysis_timeout);
            tokio::pin!(analysis);
            let mut tick = tokio::time::interval(self.analysis_tick);
            loop {
                tokio::select! {
                    biased;
                    out = &mut analysis => break out,
                    _ = tick.tick() => {
                        // The same step text, so that its clock runs on.
                        Self::send_progress(
                            &progress_tx,
                            analysis_percent(started.elapsed(), expected),
                            &step,
                            None,
                        )
                        .await;
                    }
                }
            }
        };
        if dism_check.as_ref().is_ok_and(dism_finished) {
            self.paths.remember_analysis_duration(started.elapsed());
        }

        // An analysis that did not finish is "not checked", and says so: a
        // scan without the finding otherwise reads as a store with nothing
        // to reclaim (#328). In the log, and in the window after the scan:
        // the log is folded away, and the step below is gone a moment later.
        let unfinished = match &dism_check {
            Ok(out) if dism_finished(out) => None,
            Ok(out) => Some(match out.exit_code {
                Some(code) => format!("DISM ended with exit code {code}"),
                None => "DISM ended without an exit code".to_string(),
            }),
            Err(err) => Some(err.clone()),
        };
        if let Some(reason) = unfinished {
            self.not_checked
                .push(store_not_checked(&reason, self.analysis_timeout));
            Self::send_progress(
                &progress_tx,
                99,
                "Component store not checked",
                Some(&format!(
                    "The component store analysis did not finish, so this scan cannot say whether it holds packages to reclaim: {reason}"
                )),
            )
            .await;
        }

        // A non-zero exit still yields `Ok(CmdOutput { success: false, .. })`, and
        // DISM prints partial store figures to stdout before it errors out — so
        // the exit status has to gate the parse, or an aborted run (error 740,
        // "elevated permissions required") gets reported as real analysis. A
        // finished one is 0, or 3010 while Windows waits for a restart.
        if let Some(out) = dism_check.ok().filter(dism_finished) {
            let analysis = parse_winsxs_analysis(&out.stdout);
            // The reclaimable package count, not DISM's own recommendation, is
            // what decides this. `StartComponentCleanup` — the one repair
            // offered here — removes superseded packages and nothing else,
            // while the "cleanup recommended" verdict also weighs backups and
            // disabled features, which only `/ResetBase` can shrink and which
            // WinMedic deliberately never touches. On a machine carrying 4.43 GB
            // of backups and zero reclaimable packages the flag therefore stays
            // "Yes" however often the repair runs: DISM reported success, the
            // audit log recorded a clean WinSxS store, and the next scan raised
            // the identical finding. Report only what the repair can reclaim.
            //
            // Nor what the last cleanup left: StartComponentCleanup does not
            // remove those (see WINSXS_PACKAGES_LEFT_FILE). That note holds
            // only while DISM reports the same number; any other number means
            // the store changed since, and the note is dropped.
            let found = analysis.reclaimable_packages;
            if let Ok(mut scan_count) = self.scan_count.lock() {
                *scan_count = Some((found, Instant::now()));
            }
            let left_by_last_cleanup = self.paths.packages_left_by_last_cleanup();
            if left_by_last_cleanup.is_some_and(|left| left != found) {
                self.paths.remember_packages_left(None);
            }
            if found > 0 && left_by_last_cleanup == Some(found) {
                Self::send_progress(
                    &progress_tx,
                    99,
                    "Component store cleanup has nothing to reclaim",
                    Some(&format!(
                        "DISM reports {found} reclaimable packages, as many as the last StartComponentCleanup left: it does not remove them. No finding raised until DISM reports a different number."
                    )),
                )
                .await;
            } else if found > 0 {
                let title = format!(
                    "WinSxS component store cleanup recommended ({} reclaimable packages)",
                    analysis.reclaimable_packages
                );

                let mut details = Vec::new();
                if let Some(size) = &analysis.reported_size {
                    details.push(format!("Explorer size: {}", size));
                }
                if let Some(backups) = &analysis.backups_size {
                    details.push(format!("Backups: {}", backups));
                }
                if let Some(cache) = &analysis.cache_size {
                    details.push(format!("Cache & temp: {}", cache));
                }
                details.push(format!(
                    "Reclaimable packages: {}",
                    analysis.reclaimable_packages
                ));
                let details_str = details.join(" | ");

                issues.push(Issue::new(
                    "sys_clean_winsxs",
                    self.id(),
                    title,
                    "System & Cache Cleaner",
                    Severity::Warning,
                    RiskScore::Medium,
                    "The Windows component store (WinSxS) holds superseded update packages and backup data that can safely be reclaimed.",
                    details_str,
                    "Clean the WinSxS component store via DISM (dism.exe /Online /Cleanup-Image /StartComponentCleanup)",
                    vec![
                        "Run dism.exe /Online /Cleanup-Image /StartComponentCleanup (may take several minutes)".to_string(),
                        "Count the reclaimable packages again (dism.exe /Online /Cleanup-Image /AnalyzeComponentStore) and remember how many the cleanup left".to_string(),
                    ],
                ));
            } else if analysis.cleanup_recommended {
                Self::send_progress(
                    &progress_tx,
                    99,
                    "Component store cleanup has nothing to reclaim",
                    Some(&format!(
                        "DISM recommends a component store cleanup but reports 0 reclaimable packages{}. StartComponentCleanup has nothing to remove; that size sits in backups and disabled features, which only '/ResetBase' reclaims - at the price of no longer being able to uninstall any installed update. No finding raised.",
                        analysis
                            .backups_size
                            .as_ref()
                            .map(|b| format!(" ({} in backups and disabled features)", b))
                            .unwrap_or_default()
                    )),
                )
                .await;
            }
        }

        Self::send_progress(
            &progress_tx,
            100,
            "System and cache diagnostics complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let dbg = DebugTrace::fix(issue_id, progress_tx.clone(), self.config.verbose_logging);

        match issue_id {
            // The engine asks `repair`, which tells a cleanup that found
            // nothing to remove apart; here that is only its message.
            "sys_clean_winsxs" => self
                .clean_component_store(issue_id, progress_tx)
                .await
                .map(|repaired| repaired.message()),
            "sys_clean_delivery_optimization" => {
                // The cmdlet runs *first*: it asks the Delivery Optimization
                // service to release and flush its own cache. Sweeping the
                // directories while DoSvc still holds them open just piles every
                // file into `skipped_locked`.
                dbg.section("Delivery Optimization cache").await;
                let ps = dbg
                    .run_powershell(
                        &self.runner,
                        "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue",
                        Duration::from_secs(30),
                    )
                    .await;
                let cmdlet_ok = matches!(&ps, Ok(out) if out.success);
                dbg.kv(
                    "cmdlet",
                    if cmdlet_ok {
                        "flushed the cache"
                    } else {
                        "did not flush - sweeping the directories instead"
                    },
                )
                .await;

                let wudo_dirs = discover_delivery_optimization_dirs(&self.paths.sys_root);
                let total_clean =
                    Self::clean_dirs_reporting(wudo_dirs, clean_path_contents, &dbg).await;

                // The cmdlet doing the work is a perfectly good outcome even
                // when the leftover sweep finds nothing, so it counts as success.
                if !cmdlet_ok {
                    return cleanup_result(
                        "Delivery Optimization (WUDO) cache cleaned",
                        total_clean,
                    );
                }
                Ok(format!(
                    "Delivery Optimization (WUDO) cache cleaned: cmdlet executed, {} further files deleted ({} freed, {} locked files skipped).",
                    total_clean.deleted_files,
                    format_bytes(total_clean.freed_bytes),
                    total_clean.skipped_locked
                ))
            }
            "sys_clean_browser_cache" => {
                dbg.section("browser caches").await;
                let browser_dirs =
                    discover_browser_cache_dirs(&self.paths.local_app_data, &self.paths.app_data);
                let total_clean =
                    Self::clean_dirs_reporting(browser_dirs, clean_path_contents, &dbg).await;
                cleanup_result("Browser caches cleaned", total_clean)
            }
            "sys_clean_setup_logs" => {
                dbg.section("Windows setup & system logs").await;
                let setup_log_dirs = discover_setup_log_dirs(&self.paths.sys_root);
                let total_clean =
                    Self::clean_dirs_reporting(setup_log_dirs, clean_log_dir_files, &dbg).await;
                cleanup_result("Windows setup & system logs cleaned", total_clean)
            }
            "sys_clean_error_reporting" => {
                dbg.section("error reports & crash dumps").await;
                let wer_dirs =
                    discover_wer_and_dump_dirs(&self.paths.local_app_data, &self.paths.prog_data);
                let total_clean =
                    Self::clean_dirs_reporting(wer_dirs, clean_path_contents, &dbg).await;
                cleanup_result("Windows error reports & crash dumps cleaned", total_clean)
            }
            "sys_clean_shader_certs" => {
                dbg.section("DirectX shader & certificate caches").await;
                let shader_dirs = discover_shader_and_cert_dirs(
                    &self.paths.local_app_data,
                    &self.paths.user_profile,
                );
                let total_clean =
                    Self::clean_dirs_reporting(shader_dirs, clean_path_contents, &dbg).await;
                cleanup_result("DirectX shader & certificate caches cleaned", total_clean)
            }
            "sys_clean_recycle_bin" => {
                dbg.section("emptying the Recycle Bin").await;
                dbg.hint(
                    "Clear-RecycleBin without -DriveLetter walks every drive PowerShell can see, mapped network drives included, and a single unusable drive fails the whole call",
                )
                .await;

                let out = dbg
                    .run_powershell(&self.runner, RECYCLE_BIN_SCRIPT, Duration::from_secs(60))
                    .await?;

                let report = RecycleBinReport::parse(&out.stdout);
                for (drive, outcome) in &report.drives {
                    match outcome {
                        Ok(()) => dbg.kv(&format!("drive {}:", drive), "emptied").await,
                        Err(msg) => {
                            dbg.warn(format!("drive {}: refused - {}", drive, msg))
                                .await
                        }
                    }
                }

                // The shell only ever sees entries whose `$R` payload still
                // exists. An orphaned `$I` index stub — a deleted file whose
                // data is already gone — is invisible to `Clear-RecycleBin`,
                // which then fails with "the system cannot find the file
                // specified", while the scan happily counts the stub and raises
                // the issue again on the next run. Sweeping the same
                // directories the scan measured is what breaks that loop.
                dbg.section("leftover entries on disk").await;
                dbg.kv(
                    "scope",
                    "this account's folder in $Recycle.Bin on each fixed drive",
                )
                .await;
                let leftovers = Self::clean_dirs_reporting(
                    self.paths.recycle_bins.clone(),
                    clean_recycle_bin_contents,
                    &dbg,
                )
                .await;

                report.into_result(leftovers, out.success, || failure_reason(&out))
            }
            "sys_clean_system_temp" => {
                dbg.section("extended system temp directories").await;
                let system_temp_dirs = discover_system_temp_dirs(&self.paths.sys_root);
                let min_age = self.paths.temp_min_age;
                let total_clean = Self::clean_dirs_reporting(
                    system_temp_dirs,
                    move |dir| clean_temp_dir(dir, min_age),
                    &dbg,
                )
                .await;
                cleanup_result("Extended system temp directories cleaned", total_clean)
            }
            _ => Err(format!("Unknown issue ID: {}", issue_id)),
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        match issue_id {
            "sys_clean_winsxs" => self.clean_component_store(issue_id, progress_tx).await,
            _ => self.fix(issue_id, progress_tx).await.map(Repaired::Changed),
        }
    }
}

/// Empty the Recycle Bin one drive at a time, naming each drive in the output.
///
/// `Clear-RecycleBin` without `-DriveLetter` walks every drive PowerShell can
/// see, and one drive it cannot handle — a mapped network share, a drive whose
/// bin was never created — fails the entire call. Combined with
/// `-ErrorAction SilentlyContinue` that produced the worst possible outcome:
/// the error text was discarded while PowerShell still exited non-zero, so the
/// repair failed with a blank reason and nothing to act on.
///
/// Catching per drive inside the script keeps each message, and stops one bad
/// drive from hiding the drives that were emptied.
const RECYCLE_BIN_SCRIPT: &str = r#"
$ErrorActionPreference = 'Continue'
foreach ($vol in Get-Volume) {
    if (-not $vol.DriveLetter) { continue }
    if ($vol.DriveType -ne 'Fixed') { continue }
    $letter = $vol.DriveLetter
    try {
        Clear-RecycleBin -DriveLetter $letter -Force -Confirm:$false -ErrorAction Stop
        Write-Output "DRIVE $letter OK"
    } catch {
        Write-Output "DRIVE $letter ERR $($_.Exception.Message -replace '\s+', ' ')"
    }
}
"#;

/// Per-drive outcome parsed out of [`RECYCLE_BIN_SCRIPT`]'s output.
#[derive(Debug, Default, PartialEq, Eq)]
struct RecycleBinReport {
    /// Drive letter and whether it could be emptied, in the script's order.
    drives: Vec<(String, Result<(), String>)>,
}

impl RecycleBinReport {
    fn parse(stdout: &str) -> Self {
        let mut drives = Vec::new();
        for line in stdout.lines() {
            let Some(rest) = line.trim().strip_prefix("DRIVE ") else {
                continue;
            };
            let mut parts = rest.splitn(3, ' ');
            let (Some(letter), Some(status)) = (parts.next(), parts.next()) else {
                continue;
            };
            let detail = parts.next().unwrap_or("").trim();
            let outcome = match status {
                "OK" => Ok(()),
                _ if detail.is_empty() => Err("no reason reported".to_string()),
                _ => Err(detail.to_string()),
            };
            drives.push((letter.to_string(), outcome));
        }
        Self { drives }
    }

    /// Turn the per-drive outcomes and the leftover sweep into one result.
    ///
    /// A drive that refused is worth reporting even when others succeeded, so a
    /// partial run stays a success with the refusals spelled out rather than
    /// silently claiming every drive was emptied. And a shell that refused
    /// everywhere is still a completed repair when the sweep removed the
    /// entries it choked on — otherwise the run reports failure over files that
    /// are, by then, gone.
    ///
    /// `shell_ok` and `shell_failure` describe the PowerShell run itself, for
    /// the case where it never produced a single per-drive line.
    fn into_result(
        self,
        leftovers: CleanStats,
        shell_ok: bool,
        shell_failure: impl FnOnce() -> String,
    ) -> Result<String, String> {
        let cleared: Vec<String> = self
            .drives
            .iter()
            .filter(|(_, outcome)| outcome.is_ok())
            .map(|(letter, _)| format!("{}:", letter))
            .collect();
        let refused: Vec<String> = self
            .drives
            .iter()
            .filter_map(|(letter, outcome)| {
                outcome
                    .as_ref()
                    .err()
                    .map(|msg| format!("{}: {}", letter, msg))
            })
            .collect();

        let swept = if leftovers.deleted_files > 0 {
            format!(
                " {} leftover entries removed from disk ({} freed).",
                leftovers.deleted_files,
                format_bytes(leftovers.freed_bytes)
            )
        } else {
            String::new()
        };

        if !cleared.is_empty() {
            return Ok(if refused.is_empty() {
                format!(
                    "Windows Recycle Bin emptied successfully on every drive ({}).{}",
                    cleared.join(", "),
                    swept
                )
            } else {
                format!(
                    "Windows Recycle Bin emptied on {} - refused on {}.{}",
                    cleared.join(", "),
                    refused.join("; "),
                    swept
                )
            });
        }

        // Nothing the shell would admit to clearing. The sweep decides.
        if leftovers.deleted_files > 0 {
            let reason = if refused.is_empty() {
                shell_failure()
            } else {
                refused.join("; ")
            };
            return Ok(format!(
                "Windows Recycle Bin: the shell cleared nothing ({}), but{}",
                reason,
                swept.trim_end_matches('.')
            ));
        }

        if refused.is_empty() && shell_ok {
            return Ok("Windows Recycle Bin emptied successfully on every drive.".to_string());
        }

        Err(format!(
            "Failed to empty the Recycle Bin: {}",
            if refused.is_empty() {
                shell_failure()
            } else {
                refused.join("; ")
            }
        ))
    }
}

/// What is still sitting in `dir` after a sweep, up to `limit` entries.
///
/// A sweep only counts how many files it could not remove. Since it removes
/// everything it can, whatever is left is exactly what was locked — so reading
/// the directory back names them without threading paths through `CleanStats`.
fn remaining_entries(dir: &Path, limit: usize) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .take(limit)
        .map(|entry| {
            let size = entry
                .metadata()
                .map(|m| format_bytes(m.len()))
                .unwrap_or_else(|_| "size unknown".to_string());
            format!("{} ({})", entry.path().display(), size)
        })
        .collect()
}

/// The most informative reason a command can give for having failed.
///
/// An empty string is a reason in itself and says so, rather than leaving the
/// user with a message that stops after the colon.
fn failure_reason(out: &crate::utils::cmd::CmdOutput) -> String {
    for stream in [out.stderr.trim(), out.stdout.trim()] {
        if !stream.is_empty() {
            return stream.to_string();
        }
    }
    format!(
        "the command exited with code {} without writing any reason - it was suppressed rather than absent",
        out.exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use std::fs::{File, create_dir_all};
    use std::io::Write;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("winmedic_test_{}_{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            create_dir_all(&path).unwrap();
            Self { path }
        }

        fn create_file(&self, rel_path: &str, content: &[u8]) -> PathBuf {
            let full_path = self.path.join(rel_path);
            if let Some(parent) = full_path.parent() {
                create_dir_all(parent).unwrap();
            }
            let mut file = File::create(&full_path).unwrap();
            file.write_all(content).unwrap();
            full_path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// A module whose every filesystem root lives inside `dir`.
    ///
    /// `scan` and `fix` delete for real, so no test may ever construct this
    /// module with [`CleanerPaths::from_env`] — that would point it at the test
    /// machine's own browser caches, WER archives and `C:\Windows\Panther`.
    fn sandboxed(dir: &TestDir, runner: Arc<dyn CommandRunner>) -> SystemCleanerModule {
        SystemCleanerModule::with_runner_and_paths(
            ModuleConfig::default(),
            runner,
            CleanerPaths::rooted_at(&dir.path),
        )
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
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
    }

    #[test]
    fn test_scan_and_clean_path_recursive() {
        let td = TestDir::new("scan_clean_test");
        td.create_file("file1.txt", b"hello world");
        td.create_file("sub/file2.txt", b"second file content");
        td.create_file("sub/deep/file3.txt", b"third file");

        let stats = scan_path_recursive(&td.path);
        assert_eq!(stats.files, 3);
        assert_eq!(stats.bytes, 11 + 19 + 10);

        let clean_res = clean_path_contents(&td.path);
        assert_eq!(clean_res.deleted_files, 3);
        assert_eq!(clean_res.freed_bytes, 11 + 19 + 10);
        assert_eq!(clean_res.skipped_locked, 0);

        let stats_after = scan_path_recursive(&td.path);
        assert_eq!(stats_after.files, 0);
        assert_eq!(stats_after.bytes, 0);
    }

    /// Cancelling a repair drops the future that waits for the sweep. The
    /// sweep went on to the end of the folder all the same.
    #[tokio::test]
    async fn a_sweep_stops_before_its_next_file_once_its_repair_is_cancelled() {
        let td = TestDir::new("cancelled_sweep");
        for n in 0..200 {
            td.create_file(&format!("file_{n:03}.tmp"), b"x");
        }
        let (at_tenth, tenth_reached) = tokio::sync::oneshot::channel::<()>();
        let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
        let (done, sweep_done) = tokio::sync::oneshot::channel::<CleanStats>();

        let dir = td.path.clone();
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
        assert_eq!(std::fs::read_dir(&td.path).unwrap().count(), 190);

        // A sweep nobody cancels runs to the end, on a thread used before.
        let dir = td.path.clone();
        let stats = sweep_blocking(move || clean_path_contents(&dir))
            .await
            .unwrap();
        assert_eq!(stats.deleted_files, 190);
    }

    #[test]
    fn test_scan_and_clean_log_dir_files() {
        let td = TestDir::new("log_clean_test");
        td.create_file("setupact.log", b"log data 1");
        td.create_file("archive.cab", b"cab archive");
        td.create_file("important.doc", b"do not delete me");
        td.create_file("sub/CbsPersist_1.log", b"cbs log");
        td.create_file("sub/test.etl", b"etl trace");

        let stats = scan_log_dir_files(&td.path);
        assert_eq!(stats.files, 3); // .log, .cab, .etl; System Integrity reads the CbsPersist log

        let clean_res = clean_log_dir_files(&td.path);
        assert_eq!(clean_res.deleted_files, 3);

        assert!(td.path.join("important.doc").exists());
        assert!(td.path.join("sub/CbsPersist_1.log").exists());
        assert!(!td.path.join("setupact.log").exists());
    }

    /// The finding that outlived every repair. `dism.log` is held by DISM
    /// while it runs — this module's own component store analysis among
    /// them — and the servicing stack holds its logs the same way. Counting
    /// them reported megabytes the sweep could not free, the repair announced
    /// success, and the next scan raised the identical issue.
    #[test]
    fn a_log_held_open_by_a_service_is_neither_counted_nor_swept() {
        use std::os::windows::fs::OpenOptionsExt;

        let td = TestDir::new("log_active_held");
        let active = td.create_file("dism.log", &[0u8; 4096]);
        let archive = td.create_file("CbsPersist_20261005062713.cab", &[0u8; 2048]);

        // FILE_SHARE_NONE is how the servicing stack holds its live log: no
        // other process may delete it while that handle is open.
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&active)
            .expect("failed to hold dism.log open");

        let stats = scan_log_dir_files(&td.path);
        assert_eq!(stats.files, 1, "only the compressed archive is reclaimable");
        assert_eq!(stats.bytes, 2048);

        let clean = clean_log_dir_files(&td.path);
        assert_eq!(clean.deleted_files, 1);
        assert_eq!(clean.freed_bytes, 2048);
        assert_eq!(
            clean.skipped_locked, 0,
            "a log deliberately left alone is not a failed deletion"
        );
        assert!(!archive.exists());
        assert!(active.exists());

        // And the scan after the repair has nothing left to raise.
        assert_eq!(scan_log_dir_files(&td.path), DirStats::default());
    }

    /// TrustedInstaller is demand-start and stops itself a few minutes after
    /// servicing; from then on nothing holds CBS.log, and the lock probe lets
    /// it through. System Integrity reads it for `sys_sfc_corrupt` and every
    /// CbsPersist log for `sys_feature_rolled_back_*`: a sweep that deleted
    /// them removed the evidence, and those findings vanished with nothing
    /// repaired.
    #[tokio::test]
    async fn the_cbs_logs_system_integrity_reads_are_kept_when_nothing_holds_them() {
        let td = TestDir::new("cbs_logs_unheld");
        let live = td.create_file("Windows/Logs/CBS/CBS.log", &reportable_payload());
        let persisted = td.create_file(
            "Windows/Logs/CBS/CbsPersist_20261008190827.log",
            &reportable_payload(),
        );
        let archive = td.create_file(
            "Windows/Logs/CBS/CbsPersist_20261005062713.cab",
            &[0u8; 2048],
        );

        assert_eq!(
            scan_log_dir_files(&td.path.join("Windows/Logs/CBS")),
            DirStats {
                bytes: 2048,
                files: 1
            },
            "only the compressed archive counts"
        );
        let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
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
        let td = TestDir::new("browser_discovery");
        let local_app_data = td.path.join("Local");
        let app_data = td.path.join("Roaming");

        // Mock Chrome structure
        td.create_file(
            "Local/Google/Chrome/User Data/Default/Cache/data_0",
            b"cache",
        );
        td.create_file(
            "Local/Google/Chrome/User Data/Profile 1/Code Cache/js/entry",
            b"code",
        );

        // Mock Edge structure
        td.create_file(
            "Local/Microsoft/Edge/User Data/Default/Cache/data_1",
            b"edge cache",
        );

        // Mock Brave structure - Chromium, same User Data layout as Chrome.
        td.create_file(
            "Local/BraveSoftware/Brave-Browser/User Data/Default/Cache/data_2",
            b"brave cache",
        );
        td.create_file(
            "Local/BraveSoftware/Brave-Browser/User Data/Profile 2/GPUCache/shader",
            b"brave gpu",
        );

        // Mock Opera structure - one directory per flavour, no User Data root.
        td.create_file("Local/Opera Software/Opera Stable/Cache/data_3", b"opera");
        td.create_file(
            "Local/Opera Software/Opera GX Stable/Code Cache/js/entry",
            b"opera gx",
        );
        // The pre-move location an upgraded machine still carries.
        td.create_file("Roaming/Opera Software/Opera Stable/Cache/data_4", b"old");

        // Mock Firefox structure
        td.create_file(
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
        let td = TestDir::new("chromium_profiles");
        let local_app_data = td.path.join("Local");
        let app_data = td.path.join("Roaming");

        td.create_file(
            "Local/BraveSoftware/Brave-Browser/User Data/Default/Cache/data_0",
            b"kept",
        );
        // Not a profile: Chromium's own shared state, and sweeping it would
        // take the user's dictionary and safe-browsing lists with it.
        td.create_file(
            "Local/BraveSoftware/Brave-Browser/User Data/Local State",
            b"not a profile",
        );
        td.create_file(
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
        let td = TestDir::new("no_browsers");
        let dirs = discover_browser_cache_dirs(&td.path.join("Local"), &td.path.join("Roaming"));
        assert!(dirs.is_empty());
    }

    /// DISM keeps the disk busy for minutes. Run next to the other modules'
    /// PowerShell calls, it made them time out on CI runners; it waits for
    /// them and comes last.
    #[tokio::test]
    async fn the_component_store_is_analysed_last_after_the_powershell_calls() {
        let mock = MockCommandRunner::with_default_success();
        let td = TestDir::new("winsxs_last");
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

        let td = TestDir::new("winsxs_scan_fix");
        let module = sandboxed(&td, Arc::new(mock.clone()));
        let issues = module.scan(None).await.unwrap();

        let winsxs = issues.iter().find(|i| i.id == "sys_clean_winsxs");
        assert!(winsxs.is_some());
        let issue = winsxs.unwrap();
        assert_eq!(issue.severity, Severity::Warning);
        assert!(issue.title.contains("2 reclaimable packages"));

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

    /// DISM keeps recommending a cleanup for the size of the backups and
    /// disabled features long after the last superseded package is gone — and
    /// `StartComponentCleanup`, the only repair offered here, removes exactly
    /// those packages and nothing else. Raising a finding on the recommendation
    /// alone gave the user a repair that reported success, an audit entry
    /// saying the store was cleaned, and the same issue back on the next scan.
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

        let td = TestDir::new("winsxs_nothing_to_reclaim");
        let module = sandboxed(&td, Arc::new(mock));
        let issues = module.scan(None).await.unwrap();

        assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
    }

    /// What `AnalyzeComponentStore` prints, in the lines the tests above use,
    /// with `packages` reclaimable.
    fn store_with_reclaimable(packages: u32) -> CmdOutput {
        CmdOutput::ok(format!(
            "Explorer Reported Size of Component Store : 12.86 GB\n\
             Number of Reclaimable Packages : {packages}\n\
             Component Store Cleanup Recommended : Yes\n"
        ))
    }

    /// A scan with a fresh mock whose DISM reports `packages` reclaimable.
    async fn winsxs_finding(td: &TestDir, packages: u32) -> Option<Issue> {
        let mock = MockCommandRunner::new();
        mock.add_response("AnalyzeComponentStore", store_with_reclaimable(packages));
        sandboxed(td, Arc::new(mock))
            .scan(None)
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.id == "sys_clean_winsxs")
    }

    /// The development PC: DISM counts the 24H2 checkpoint cumulative update
    /// and its FoD metadata package as reclaimable, and StartComponentCleanup
    /// leaves both. DISM says "the operation completed successfully" whether
    /// it removed twelve packages or none; every repair reported success, and
    /// every scan raised the finding again. Counting them before and after
    /// made it a failed repair, though nothing had failed (#228): there was
    /// nothing to remove.
    #[tokio::test]
    async fn a_cleanup_that_removes_nothing_has_nothing_to_remove_and_is_not_raised_again() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "StartComponentCleanup",
            CmdOutput::ok("The operation completed successfully."),
        );
        mock.add_response("AnalyzeComponentStore", store_with_reclaimable(2));

        let td = TestDir::new("winsxs_removes_nothing");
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
        // The scan's count is the repair's "before": not counted again.
        assert_eq!(dism.len(), 3, "scan, cleanup, count: {dism:?}");
        assert!(dism[1].contains("StartComponentCleanup"), "{dism:?}");

        assert!(
            winsxs_finding(&td, 2).await.is_none(),
            "what the cleanup leaves is not raised again"
        );
    }

    /// The scan's count stands in for the repair's only once and only while
    /// it is fresh: a second repair, and one long after the scan, count for
    /// themselves, as every repair did before #279.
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

        // Fresh: used by the first repair, gone for the second.
        let td = TestDir::new("winsxs_count_used");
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

        // Old: counted again.
        let td = TestDir::new("winsxs_count_old");
        let runner = mock();
        let module =
            sandboxed(&td, Arc::new(runner.clone())).with_scan_count_max_age(Duration::ZERO);
        module.scan(None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        module.repair("sys_clean_winsxs", None).await.unwrap();
        let dism = dism_calls(&runner);
        assert_eq!(dism.len(), 4, "scan, count, cleanup, count: {dism:?}");
        assert!(dism[1].contains("AnalyzeComponentStore"), "{dism:?}");
    }

    /// While an installed update waits for a restart, DISM asks whether to
    /// restart and waits for an answer nobody can give: the analysis ran out
    /// of time in every scan (#222). No DISM call of the scan or of the
    /// cleanup lets it ask.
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

        let td = TestDir::new("winsxs_no_restart");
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

    /// A new update makes more packages reclaimable than the last cleanup
    /// left, and the store has changed: the finding is back.
    #[tokio::test]
    async fn more_packages_than_the_last_cleanup_left_are_raised_again() {
        let td = TestDir::new("winsxs_more_than_left");
        CleanerPaths::rooted_at(&td.path).remember_packages_left(Some(2));

        let issue = winsxs_finding(&td, 3).await.expect("a new update");
        assert!(issue.title.contains("3 reclaimable packages"));
    }

    /// The note holds only while DISM reports the number it holds. Once the
    /// store reports another one, the note is gone, so the same number
    /// coming back later is a finding again rather than hidden for good.
    #[tokio::test]
    async fn the_note_is_dropped_once_the_store_reports_another_number() {
        let td = TestDir::new("winsxs_note_dropped");
        let paths = CleanerPaths::rooted_at(&td.path);
        paths.remember_packages_left(Some(2));

        assert!(winsxs_finding(&td, 0).await.is_none());
        assert_eq!(paths.packages_left_by_last_cleanup(), None);
        assert!(winsxs_finding(&td, 2).await.is_some());
    }

    /// A damaged note is no note: the finding is raised as before.
    #[tokio::test]
    async fn a_damaged_note_hides_nothing() {
        let td = TestDir::new("winsxs_note_damaged");
        td.create_file(
            &format!("AppData/Roaming/WinMedic/{WINSXS_PACKAGES_LEFT_FILE}"),
            b"\xff\xfe2",
        );

        assert!(winsxs_finding(&td, 2).await.is_some());
    }

    /// The cleanup removed some packages and left others: a repair that
    /// changed something, and what it left is remembered.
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

        let td = TestDir::new("winsxs_removed_some");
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

    /// The cleanup runs for minutes; its progress bar goes to the repair log.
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

        let td = TestDir::new("winsxs_progress");
        let module = sandboxed(&td, Arc::new(mock));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<FixProgress>(16);
        module.fix("sys_clean_winsxs", Some(tx)).await.unwrap();

        let mut lines = Vec::new();
        while let Some(progress) = rx.recv().await {
            lines.extend(progress.console_line);
        }
        assert!(lines.iter().any(|l| l.contains("100.0%")), "{lines:?}");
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

        let td = TestDir::new("winsxs_recount_zero");
        let module = sandboxed(&td, Arc::new(mock));
        let message = module.fix("sys_clean_winsxs", None).await.unwrap();

        assert!(message.contains("0 reclaimable packages"));
    }

    #[tokio::test]
    async fn test_winsxs_scan_ignores_failed_dism_run() {
        // DISM prints partial store figures before erroring out; a non-zero exit
        // must not be parsed as a real analysis.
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

        let td = TestDir::new("winsxs_failed_dism");
        let module = sandboxed(&td, Arc::new(mock));
        let issues = module.scan(None).await.unwrap();

        assert!(issues.iter().all(|i| i.id != "sys_clean_winsxs"));
    }

    /// The analysis on the development PC while an update waited for a
    /// restart, with `/NoRestart`, exit code 3010; see tests/fixtures/README.md.
    const ANALYSIS_RESTART_PENDING: &[u8] =
        include_bytes!("../../tests/fixtures/console/dism_analyze_reboot_pending.bin");

    fn analysis_restart_pending() -> CmdOutput {
        CmdOutput::with_output(
            3010,
            crate::utils::decode::decode_output(ANALYSIS_RESTART_PENDING),
            "",
        )
    }

    /// While an update waits for a restart, DISM ends a complete analysis
    /// with 3010, not 0. The scan read only 0, so the finding was gone for as
    /// long as the restart was pending (#222).
    #[tokio::test]
    async fn the_analysis_is_read_while_a_restart_is_pending() {
        let mock = MockCommandRunner::new();
        mock.add_response("AnalyzeComponentStore", analysis_restart_pending());

        let td = TestDir::new("winsxs_restart_pending");
        let issues = sandboxed(&td, Arc::new(mock)).scan(None).await.unwrap();

        let winsxs = issues.iter().find(|i| i.id == "sys_clean_winsxs");
        assert!(
            winsxs.is_some_and(|i| i.title.contains("(4 reclaimable packages)")),
            "{issues:?}"
        );
    }

    /// What the scan said about the component store: its steps from the
    /// analysis on, each with its log line, and what it left for the window
    /// to show afterwards.
    async fn store_steps(
        mock: MockCommandRunner,
        dir: &str,
    ) -> (Vec<Issue>, Vec<String>, Vec<String>) {
        let td = TestDir::new(dir);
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
        include_bytes!("../../tests/fixtures/console/dism_elevation_required_english.bin");

    /// #328. An analysis that was given up or refused left a scan without
    /// the WinSxS finding and without a word about it. The mock cannot run
    /// out of time; an analysis that returns an error stands in for one that
    /// did, which the runner reports the same way.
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
            // The log is folded away and the step is gone with the scan:
            // the window is told too, without a finding that would count as
            // a problem of the PC.
            assert_eq!(
                not_checked,
                ["The component store was not checked: DISM's analysis did not finish."]
            );
        }
    }

    /// The case a slow disk produces, in the runner's own words for it.
    #[test]
    fn an_analysis_that_ran_out_of_time_says_how_long_it_was_given() {
        let reason = crate::utils::cmd::timed_out("dism.exe", DISM_ANALYZE_TIMEOUT);
        assert_eq!(
            store_not_checked(&reason, DISM_ANALYZE_TIMEOUT),
            "The component store was not checked: DISM's analysis took longer than 15 minutes."
        );
    }

    /// The note is the last scan's: an analysis that finishes takes it back.
    #[tokio::test]
    async fn the_next_scan_that_finishes_takes_the_note_back() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "AnalyzeComponentStore",
            CmdOutput::with_output(740, String::from_utf8_lossy(DISM_ELEVATION_REQUIRED), ""),
        );
        mock.add_response_after(
            "AnalyzeComponentStore",
            "AnalyzeComponentStore",
            store_with_reclaimable(0),
        );
        let td = TestDir::new("winsxs_note_taken_back");
        let module = sandboxed(&td, Arc::new(mock));

        module.scan(None).await.unwrap();
        assert_eq!(module.not_checked().len(), 1);
        module.scan(None).await.unwrap();
        assert!(module.not_checked().is_empty());
    }

    /// An analysis that finished is not called unchecked, with or without
    /// packages to reclaim.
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

    /// The bar runs by the clock from where the analysis starts to where it
    /// waits, and waits there however long the analysis goes on.
    #[test]
    fn the_analysis_bar_runs_by_the_clock_and_then_waits() {
        let expected = Duration::from_secs(292);
        let at = |seconds| analysis_percent(Duration::from_secs(seconds), expected);
        assert_eq!(at(0), ANALYSIS_STARTS_AT);
        assert_eq!(at(146), 52);
        assert_eq!(at(292), ANALYSIS_WAITS_AT);
        assert_eq!(at(900), ANALYSIS_WAITS_AT);
        // A remembered 0 seconds is no reason to divide by it.
        assert_eq!(
            analysis_percent(Duration::from_secs(5), Duration::ZERO),
            ANALYSIS_WAITS_AT
        );
    }

    /// A runner whose component store analysis takes a while.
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

    fn analysis_seconds_file(td: &TestDir) -> PathBuf {
        CleanerPaths::rooted_at(&td.path)
            .data_dir
            .unwrap()
            .join(WINSXS_ANALYSIS_SECONDS_FILE)
    }

    /// While DISM analyses, the cleaner's bar moves by how long the analysis
    /// took last time, under the same step text, and the scan remembers how
    /// long it took now.
    #[tokio::test]
    async fn the_bar_moves_while_the_store_is_analysed() {
        let td = TestDir::new("winsxs_bar_moves");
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
        // 0.6 of 2 seconds: about 35%.
        let last = *during.last().unwrap();
        assert!((20..=50).contains(&last), "{during:?}");

        assert_eq!(std::fs::read_to_string(&note).unwrap(), "0");
    }

    /// Without a note the step text promises no time, and an analysis that
    /// did not finish leaves none.
    #[tokio::test]
    async fn only_a_finished_analysis_is_remembered() {
        let td = TestDir::new("winsxs_bar_note");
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
            steps
                .iter()
                .any(|s| s
                    == "Analysing the WinSxS component store (DISM, can take several minutes)..."),
            "{steps:?}"
        );
        assert!(!note.exists());

        let mock = MockCommandRunner::new();
        mock.add_response("AnalyzeComponentStore", store_with_reclaimable(0));
        sandboxed(&td, Arc::new(mock)).scan(None).await.unwrap();
        assert_eq!(std::fs::read_to_string(&note).unwrap(), "0");
    }

    /// The repair counts before and after the cleanup with the same analysis,
    /// so a pending restart must not leave it without its numbers.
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

        let td = TestDir::new("winsxs_restart_pending_fix");
        let module = sandboxed(&td, Arc::new(mock));
        module.scan(None).await.unwrap();
        let repaired = module.fix("sys_clean_winsxs", None).await.unwrap();

        assert!(
            repaired.contains("The store now reports 0 reclaimable packages."),
            "{repaired}"
        );
    }

    /// #253: while a restart is pending the cleanup itself ends with 3010,
    /// its work done. Constructed: only the analysis is captured ending so.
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

        let td = TestDir::new("winsxs_cleanup_restart_pending");
        let module = sandboxed(&td, Arc::new(mock));
        module.scan(None).await.unwrap();
        let repaired = module.fix("sys_clean_winsxs", None).await.unwrap();
        assert!(
            repaired.ends_with("0 reclaimable packages. Restart Windows to finish it."),
            "{repaired}"
        );
    }

    #[tokio::test]
    async fn test_recycle_bin_fix() {
        let mock = MockCommandRunner::new();
        mock.add_response("Clear-RecycleBin", CmdOutput::ok(""));

        let td = TestDir::new("recycle_bin_fix");
        let module = sandboxed(&td, Arc::new(mock.clone()));
        let fix_res = module.fix("sys_clean_recycle_bin", None).await;
        assert!(fix_res.is_ok());
        assert!(fix_res.unwrap().contains("Windows Recycle Bin"));

        let executed = mock.executed();
        assert!(executed.iter().any(|cmd| cmd.contains("Clear-RecycleBin")));
    }

    /// The failure that started all of this: PowerShell exits non-zero while
    /// `-ErrorAction SilentlyContinue` has already thrown the reason away, and
    /// the repair reports "Failed to empty the Recycle Bin:" with nothing after
    /// the colon. Whatever else changes, the message must never end there again.
    #[tokio::test]
    async fn a_silent_recycle_bin_failure_still_reports_a_reason() {
        let mock = MockCommandRunner::new();
        mock.add_response("Clear-RecycleBin", CmdOutput::failed(1, ""));

        let td = TestDir::new("recycle_bin_silent_failure");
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

        let td = TestDir::new("recycle_bin_partial");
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
            .into_result(CleanStats::default(), false, || "unused".to_string())
            .unwrap_err();
        assert!(err.contains("C: bin is locked"), "{}", err);
    }

    /// The case from the field: `Clear-RecycleBin` cannot see orphaned `$I`
    /// index stubs and fails, but the sweep removes them. The files really are
    /// gone by then, so calling the repair failed would be a lie — and the scan
    /// would raise the same issue forever.
    #[test]
    fn a_sweep_that_cleared_the_leftovers_rescues_a_refusing_shell() {
        let report = RecycleBinReport::parse(
            "DRIVE C ERR Das System kann die angegebene Datei nicht finden",
        );
        let swept = CleanStats {
            freed_bytes: 2607,
            deleted_files: 16,
            skipped_locked: 0,
            locked_bytes: 0,
        };

        let msg = report
            .into_result(swept, false, || "unused".to_string())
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

    /// A payload large enough to clear [`MIN_REPORTABLE_CLEANUP_BYTES`].
    fn reportable_payload() -> Vec<u8> {
        vec![0u8; MIN_REPORTABLE_CLEANUP_BYTES as usize + 1]
    }

    #[tokio::test]
    async fn residue_the_system_refills_on_its_own_is_not_reported() {
        // The sizes from a machine that had just been repaired: a few kilobytes
        // Windows and the browsers wrote back within seconds. Reporting these
        // made every cleanup finding reappear on the next scan no matter how
        // well the repair had worked.
        let td = TestDir::new("refill_residue");
        td.create_file(
            "AppData/Local/Google/Chrome/User Data/Default/Cache/f_00001",
            &[7u8; 548 * 1024],
        );
        td.create_file("Windows/Logs/CBS/CBS.log", &[7u8; 287 * 1024]);
        td.create_file("AppData/Local/D3DSCache/shader.bin", &[7u8; 288 * 1024]);
        td.create_file("Windows/SystemTemp/svc.tmp", &[7u8; 5 * 1024]);

        let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
        let issues = module.scan(None).await.unwrap();

        assert!(
            issues.is_empty(),
            "sub-threshold residue must not be raised as findings: {:?}",
            issues.iter().map(|i| &i.id).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn a_cache_worth_reclaiming_is_still_reported() {
        let td = TestDir::new("reportable_cache");
        td.create_file(
            "AppData/Local/D3DSCache/shader.bin",
            &vec![0u8; MIN_REPORTABLE_CLEANUP_BYTES as usize],
        );

        let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
        let issues = module.scan(None).await.unwrap();

        assert!(
            issues.iter().any(|i| i.id == "sys_clean_shader_certs"),
            "the floor must not hide a cache that is actually holding space"
        );
    }

    #[tokio::test]
    async fn the_recycle_bin_shell_stub_is_never_counted() {
        // 129 bytes, exactly what Explorer writes back into an emptied bin.
        const DESKTOP_INI: &[u8] = &[b'x'; 129];

        let td = TestDir::new("recycle_stub");
        let stub = td.create_file("$Recycle.Bin/S-1-5-21/desktop.ini", DESKTOP_INI);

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

        // And the sweep leaves it where it is, rather than deleting a file
        // Windows recreates immediately.
        let swept = clean_recycle_bin_contents(&td.path.join("$Recycle.Bin"));
        assert_eq!(swept.deleted_files, 0);
        assert!(stub.exists(), "the stub must survive the sweep");
    }

    /// Windows keeps a deleted file as `$R<id>`, its content, and `$I<id>`,
    /// its name, path and size: one item, not two files.
    #[test]
    fn a_real_deleted_file_next_to_the_stub_still_counts() {
        let td = TestDir::new("recycle_real_entry");
        td.create_file("$Recycle.Bin/S-1-5-21/desktop.ini", &[1u8; 129]);
        td.create_file("$Recycle.Bin/S-1-5-21/$RABCDEF.docx", &[2u8; 4096]);
        td.create_file("$Recycle.Bin/S-1-5-21/$IABCDEF.docx", &[3u8; 544]);

        let stats = scan_recycle_bin_contents(&td.path.join("$Recycle.Bin"));
        assert_eq!(stats.files, 1, "only the deleted document counts");
        assert_eq!(stats.bytes, 4096 + 544);
    }

    /// A deleted folder is one item, whatever it held; an `$I` stub whose
    /// content is gone is none, though its bytes still count.
    #[test]
    fn a_deleted_folder_is_one_item_and_an_orphaned_stub_none() {
        let td = TestDir::new("recycle_folder_entry");
        td.create_file("$Recycle.Bin/S-1-5-21/$RFOLDER/a.txt", &[1u8; 1000]);
        td.create_file("$Recycle.Bin/S-1-5-21/$RFOLDER/sub/b.txt", &[2u8; 2000]);
        td.create_file("$Recycle.Bin/S-1-5-21/$IFOLDER", &[3u8; 544]);
        td.create_file("$Recycle.Bin/S-1-5-21/$IORPHAN.txt", &[4u8; 544]);

        let stats = scan_recycle_bin_contents(&td.path.join("$Recycle.Bin"));
        assert_eq!(stats.files, 1, "the folder is the one deleted item");
        assert_eq!(stats.bytes, 1000 + 2000 + 544 + 544);
    }

    #[tokio::test]
    async fn the_recycle_bin_finding_counts_deleted_items() {
        let td = TestDir::new("recycle_items_title");
        td.create_file("$Recycle.Bin/S-1-5-21/$RABCDEF.docx", &reportable_payload());
        td.create_file("$Recycle.Bin/S-1-5-21/$IABCDEF.docx", &[3u8; 544]);

        let module = sandboxed(&td, Arc::new(MockCommandRunner::new()));
        let issues = module.scan(None).await.unwrap();
        let issue = issues
            .iter()
            .find(|i| i.id == "sys_clean_recycle_bin")
            .expect("a deleted document above the floor");
        assert!(issue.title.ends_with(", 1 items)"), "{}", issue.title);
        assert!(
            issue.technical_details.contains("across 1 deleted items"),
            "{}",
            issue.technical_details
        );
        assert_eq!(
            issue.reclaimable_bytes,
            Some(MIN_REPORTABLE_CLEANUP_BYTES + 1 + 544)
        );
    }

    #[tokio::test]
    async fn test_destructive_issues_are_not_auto_selected() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("auto_select_guard");
        // The destructive location gets enough content to clear the reporting
        // floor, so the issue is raised.
        td.create_file("$Recycle.Bin/S-1-5-21/deleted.docx", &reportable_payload());

        let module = sandboxed(&td, Arc::new(mock));
        let issues = module.scan(None).await.unwrap();

        let id = "sys_clean_recycle_bin";
        let issue = issues
            .iter()
            .find(|i| i.id == id)
            .unwrap_or_else(|| panic!("{} should have been detected", id));
        assert_eq!(
            issue.risk_score,
            RiskScore::High,
            "{} destroys data that no restore point brings back",
            id
        );
        assert!(
            !issue.is_selected,
            "{} must not be picked up by --auto-fix without the user asking",
            id
        );

        // The reversible cache sweeps stay selected by default.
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

        let td = TestDir::new("wudo_fix");
        td.create_file(
            "Windows/SoftwareDistribution/DeliveryOptimization/frag.dat",
            &[7u8; 512],
        );

        let module = sandboxed(&td, Arc::new(mock.clone()));
        let fix_res = module.fix("sys_clean_delivery_optimization", None).await;
        assert!(fix_res.is_ok());
        assert!(fix_res.unwrap().contains("Delivery Optimization"));

        // The service is asked to release its own cache before files are swept.
        let executed = mock.executed();
        assert!(
            executed
                .iter()
                .any(|cmd| cmd.contains("Delete-DeliveryOptimizationCache"))
        );
        assert!(
            !td.path
                .join("Windows/SoftwareDistribution/DeliveryOptimization/frag.dat")
                .exists()
        );
    }

    #[tokio::test]
    async fn test_browser_cache_fix() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("browser_cache_fix");
        let module = sandboxed(&td, Arc::new(mock));
        let fix_res = module.fix("sys_clean_browser_cache", None).await;
        assert!(fix_res.is_ok());
        assert!(fix_res.unwrap().contains("Browser caches cleaned"));
    }

    #[tokio::test]
    async fn test_setup_logs_fix() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("setup_logs_fix");
        let module = sandboxed(&td, Arc::new(mock));
        let fix_res = module.fix("sys_clean_setup_logs", None).await;
        assert!(fix_res.is_ok());
        assert!(fix_res.unwrap().contains("setup & system logs cleaned"));
    }

    #[tokio::test]
    async fn test_error_reporting_fix() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("wer_fix");
        let module = sandboxed(&td, Arc::new(mock));
        let fix_res = module.fix("sys_clean_error_reporting", None).await;
        assert!(fix_res.is_ok());
        let msg = fix_res.unwrap();
        assert!(msg.contains("error reports & crash dumps cleaned"));
        // Every cleanup arm now reports the locked-file count.
        assert!(msg.contains("locked files skipped"));
    }

    #[tokio::test]
    async fn test_shader_certs_fix() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("shader_fix");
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

    /// #250: only what was written more than a day ago is counted and
    /// deleted. A file just unpacked from an archive carries an old
    /// modification time and is new all the same.
    #[test]
    fn a_temp_file_written_in_the_last_day_is_neither_counted_nor_deleted() {
        const DAY: Duration = Duration::from_secs(24 * 60 * 60);
        let td = TestDir::new("temp_age");
        let old = td.create_file("old.tmp", &[0u8; 100]);
        let old_below = td.create_file("stale/old.tmp", &[0u8; 20]);
        let fresh = td.create_file("fresh.tmp", &[0u8; 3000]);
        let fresh_below = td.create_file("working/fresh.tmp", &[0u8; 4000]);
        let unpacked = td.create_file("unpacked.bin", &[0u8; 5000]);
        written_ago(&old, 3 * DAY, 2 * DAY);
        written_ago(&old_below, 3 * DAY, 2 * DAY);
        written_ago(&unpacked, Duration::from_secs(60), 700 * DAY);

        let stats = scan_temp_dir(&td.path, TEMP_FILE_MIN_AGE);
        assert_eq!((stats.files, stats.bytes), (2, 120));
        let swept = clean_temp_dir(&td.path, TEMP_FILE_MIN_AGE);
        assert_eq!((swept.deleted_files, swept.freed_bytes), (2, 120));
        assert_eq!(swept.skipped_locked, 0, "a fresh file is not a locked one");
        assert!(!old.exists() && !td.path.join("stale").exists());
        assert!(fresh.exists() && fresh_below.exists() && unpacked.exists());

        // With no age to wait for, as under a test's own folders, all goes.
        let all = scan_temp_dir(&td.path, Duration::ZERO);
        assert_eq!((all.files, all.bytes), (3, 12000));
        assert_eq!(clean_temp_dir(&td.path, Duration::ZERO).deleted_files, 3);
    }

    /// The real machine waits the day; only a test's own folders do not.
    #[test]
    fn the_real_temp_folders_keep_what_was_written_in_the_last_day() {
        assert_eq!(CleanerPaths::from_env().temp_min_age, TEMP_FILE_MIN_AGE);
        assert_eq!(TEMP_FILE_MIN_AGE, Duration::from_secs(86400));
    }

    #[tokio::test]
    async fn test_system_temp_fix() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("system_temp_fix");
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
        // Nothing removed and everything locked is a failed repair, not a
        // success with a zero count.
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
        // The size the user stands to reclaim is what justifies the failure,
        // so it belongs in the message that asks them to close programs.
        assert!(err.contains("4.8 MB"));

        // Partial progress still counts as success.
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

        // An empty directory is a no-op success.
        assert!(cleanup_result("X", CleanStats::default()).is_ok());
    }

    /// Windows holds zero-byte placeholders open for the lifetime of a service
    /// (`SystemTemp\FXSAPIDebugLogFile.txt` on every machine). Failing the
    /// repair over those reported `1 failed` and told the user to close running
    /// programs to recover nothing at all.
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
        // No dead-end advice for a file the user cannot free anyway.
        assert!(!msg.contains("Close any running programs"));

        // A single byte behind the lock puts it back in failure territory.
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

    /// Modules built around a test's runner use these paths: DISM's canned
    /// answers must never be remembered in the machine's own data folder.
    #[test]
    fn the_real_paths_remember_nothing_unless_asked() {
        assert_eq!(CleanerPaths::from_env().data_dir, None);
        assert_eq!(CleanerPaths::default().data_dir, None);
    }

    #[test]
    fn inert_paths_discover_nothing_on_the_host() {
        let paths = CleanerPaths::inert();
        assert!(discover_delivery_optimization_dirs(&paths.sys_root).is_empty());
        assert!(discover_browser_cache_dirs(&paths.local_app_data, &paths.app_data).is_empty());
        assert!(discover_setup_log_dirs(&paths.sys_root).is_empty());
        assert!(discover_wer_and_dump_dirs(&paths.local_app_data, &paths.prog_data).is_empty());
        assert!(
            discover_shader_and_cert_dirs(&paths.local_app_data, &paths.user_profile).is_empty()
        );
        assert!(discover_system_temp_dirs(&paths.sys_root).is_empty());
        assert!(paths.recycle_bins.is_empty());
        assert_eq!(paths.data_dir, None);
    }

    #[tokio::test]
    async fn test_unknown_issue_fix_returns_error() {
        let mock = MockCommandRunner::new();
        let td = TestDir::new("unknown_fix");
        let module = sandboxed(&td, Arc::new(mock));
        let fix_res = module.fix("sys_clean_non_existent", None).await;
        assert!(fix_res.is_err());
        assert!(fix_res.unwrap_err().contains("Unknown issue ID"));
    }
}
