//! Directory scanning, cancellable blocking sweeps, and file-cleanup helpers.

use super::safe_fs;
use crate::utils::fs_stats::{DirStats, dir_stats_recursive, format_bytes, reached_without_link};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};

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

/// Recursively calculate file count and total bytes in a directory.
///
/// Blocking: call it through `SystemCleanerModule::scan_dirs` from async code.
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
/// claims, and everything when `path` is a link or lies behind one.
///
/// Opens `path` component-by-component without following reparse points and
/// performs all enumeration, recursion, and deletion through open directory and
/// child handles so an unprivileged process cannot swap a folder for an NTFS
/// junction mid-sweep (TOCTOU).
pub(super) fn clean_filtered(path: &Path, skip: &dyn Fn(&Path) -> bool) -> CleanStats {
    clean_filtered_with_min_age(path, skip, Duration::ZERO)
}

/// Handle-based sweep combining an optional path-name `skip` filter with an
/// optional `min_age` check evaluated directly on directory/handle timestamps.
fn clean_filtered_with_min_age(
    path: &Path,
    skip: &dyn Fn(&Path) -> bool,
    min_age: Duration,
) -> CleanStats {
    let Ok(root) = safe_fs::open_dir_no_follow(path, true) else {
        return CleanStats::default();
    };
    sweep_dir_handle(root.as_raw(), root.as_raw(), path, skip, min_age)
}

/// The handle-based walk behind [`clean_filtered`], for an already-opened,
/// non-reparse directory handle held without `FILE_SHARE_DELETE`.
fn sweep_dir_handle(
    root_dir: HANDLE,
    dir: HANDLE,
    dir_path: &Path,
    skip: &dyn Fn(&Path) -> bool,
    min_age: Duration,
) -> CleanStats {
    let mut stats = CleanStats::default();
    if !safe_fs::is_verified_non_reparse_dir(dir) {
        return stats;
    }
    for entry in safe_fs::DirEntries::new(dir) {
        if sweep_cancelled() || !safe_fs::is_verified_non_reparse_dir(dir) {
            break;
        }
        let child_name = OsString::from_wide(&entry.name_utf16);
        let child_path = dir_path.join(&child_name);
        if skip(&child_path) {
            continue;
        }
        let is_reparse = (entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_real_dir = (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && !is_reparse;
        if !is_real_dir
            && safe_fs::filetimes_within(entry.creation_time, entry.last_write_time, min_age)
        {
            continue;
        }

        if is_reparse {
            // Never recurse into a symlink or junction: unlink only the reparse
            // point itself via a FILE_OPEN_REPARSE_POINT handle.
            match safe_fs::open_child_for_delete(dir, &entry.name_utf16) {
                Ok(handle) => {
                    if !safe_fs::is_handle_within_root(root_dir, handle.as_raw()) {
                        break;
                    }
                    let Some(info) = safe_fs::file_info(handle.as_raw()) else {
                        stats.skipped_locked += 1;
                        continue;
                    };
                    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        if safe_fs::delete_by_handle(handle.as_raw(), info.dwFileAttributes) {
                            stats.deleted_files += 1;
                        } else {
                            stats.skipped_locked += 1;
                        }
                    }
                }
                Err(status) if safe_fs::is_reparse_abort_status(status) => break,
                Err(status) if safe_fs::is_gone_status(status) => {}
                Err(_) => {
                    stats.skipped_locked += 1;
                }
            }
        } else if is_real_dir {
            match safe_fs::open_child_dir(dir, &entry.name_utf16) {
                Ok((sub_handle, can_delete)) => {
                    if !safe_fs::is_handle_within_root(root_dir, sub_handle.as_raw()) {
                        break;
                    }
                    let Some(info) = safe_fs::file_info(sub_handle.as_raw()) else {
                        continue;
                    };
                    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        // Replaced with a junction/symlink between enumeration and
                        // open: never recurse into its target.
                        if can_delete
                            && safe_fs::delete_by_handle(sub_handle.as_raw(), info.dwFileAttributes)
                        {
                            stats.deleted_files += 1;
                        } else {
                            stats.skipped_locked += 1;
                        }
                        continue;
                    }
                    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                        continue;
                    }
                    let sub =
                        sweep_dir_handle(root_dir, sub_handle.as_raw(), &child_path, skip, min_age);
                    stats.freed_bytes += sub.freed_bytes;
                    stats.deleted_files += sub.deleted_files;
                    stats.skipped_locked += sub.skipped_locked;
                    stats.locked_bytes += sub.locked_bytes;
                    // Fails harmlessly on a folder that is not empty, a cancelled
                    // sweep's included. Re-verify the subdirectory handle was not
                    // converted into a reparse point during the walk before unlinking.
                    if !sweep_cancelled()
                        && can_delete
                        && safe_fs::is_verified_non_reparse_dir(sub_handle.as_raw())
                        && safe_fs::is_handle_within_root(root_dir, sub_handle.as_raw())
                        && let Some(fresh_info) = safe_fs::file_info(sub_handle.as_raw())
                    {
                        let _ = safe_fs::delete_by_handle(
                            sub_handle.as_raw(),
                            fresh_info.dwFileAttributes,
                        );
                    }
                }
                Err(status) if safe_fs::is_reparse_abort_status(status) => break,
                Err(_) => {}
            }
        } else {
            match safe_fs::open_child_for_delete(dir, &entry.name_utf16) {
                Ok(handle) => {
                    if !safe_fs::is_handle_within_root(root_dir, handle.as_raw()) {
                        break;
                    }
                    let Some(info) = safe_fs::file_info(handle.as_raw()) else {
                        stats.skipped_locked += 1;
                        stats.locked_bytes += entry.file_size;
                        continue;
                    };
                    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        // Swapped to a symlink before open: unlink only the
                        // symlink itself without following its target.
                        if safe_fs::delete_by_handle(handle.as_raw(), info.dwFileAttributes) {
                            stats.deleted_files += 1;
                        } else {
                            stats.skipped_locked += 1;
                        }
                        continue;
                    }
                    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        continue;
                    }
                    if safe_fs::filetimes_within(
                        safe_fs::filetime_to_i64(info.ftCreationTime),
                        safe_fs::filetime_to_i64(info.ftLastWriteTime),
                        min_age,
                    ) {
                        continue;
                    }
                    let len = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
                    if safe_fs::delete_by_handle(handle.as_raw(), info.dwFileAttributes) {
                        stats.freed_bytes += len;
                        stats.deleted_files += 1;
                    } else {
                        stats.skipped_locked += 1;
                        stats.locked_bytes += len;
                    }
                }
                Err(status) if safe_fs::is_reparse_abort_status(status) => break,
                Err(status) if safe_fs::is_gone_status(status) => {}
                Err(_) => {
                    stats.skipped_locked += 1;
                    stats.locked_bytes += entry.file_size;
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
    let Ok(root) = safe_fs::open_dir_no_follow(path, true) else {
        return CleanStats::default();
    };
    sweep_log_dir_handle(root.as_raw(), root.as_raw())
}

/// The handle-based walk behind [`clean_log_dir_files`], for an already-opened,
/// non-reparse directory handle held without `FILE_SHARE_DELETE`.
fn sweep_log_dir_handle(root_dir: HANDLE, dir: HANDLE) -> CleanStats {
    let mut stats = CleanStats::default();
    if !safe_fs::is_verified_non_reparse_dir(dir) {
        return stats;
    }
    for entry in safe_fs::DirEntries::new(dir) {
        if sweep_cancelled() || !safe_fs::is_verified_non_reparse_dir(dir) {
            break;
        }
        if entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        if entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            match safe_fs::open_child_dir_readonly(dir, &entry.name_utf16) {
                Ok(sub_handle) => {
                    if !safe_fs::is_handle_within_root(root_dir, sub_handle.as_raw()) {
                        break;
                    }
                    let Some(info) = safe_fs::file_info(sub_handle.as_raw()) else {
                        continue;
                    };
                    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
                    {
                        continue;
                    }
                    let sub = sweep_log_dir_handle(root_dir, sub_handle.as_raw());
                    stats.freed_bytes += sub.freed_bytes;
                    stats.deleted_files += sub.deleted_files;
                    stats.skipped_locked += sub.skipped_locked;
                    stats.locked_bytes += sub.locked_bytes;
                }
                Err(status) if safe_fs::is_reparse_abort_status(status) => break,
                Err(_) => {}
            }
            continue;
        }
        let child_name = OsString::from_wide(&entry.name_utf16);
        let name_path = Path::new(&child_name);
        if !has_log_extension(name_path) || is_read_by_system_integrity(name_path) {
            continue;
        }
        // Opening with `DELETE` access atomically checks whether a service
        // holds the log open without a path-based TOCTOU window. Logs held open
        // by a service are deliberately left alone (not counted as failed).
        let handle = match safe_fs::open_child_for_delete(dir, &entry.name_utf16) {
            Ok(h) => h,
            Err(status) if safe_fs::is_reparse_abort_status(status) => break,
            Err(_) => continue,
        };
        if !safe_fs::is_handle_within_root(root_dir, handle.as_raw()) {
            break;
        }
        let Some(info) = safe_fs::file_info(handle.as_raw()) else {
            continue;
        };
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        let len = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        if safe_fs::delete_by_handle(handle.as_raw(), info.dwFileAttributes) {
            stats.freed_bytes += len;
            stats.deleted_files += 1;
        } else {
            stats.skipped_locked += 1;
            stats.locked_bytes += len;
        }
    }
    stats
}

/// The smallest amount of reclaimable data worth raising a cleanup finding for.
pub const MIN_REPORTABLE_CLEANUP_BYTES: u64 = 10 * 1024 * 1024;

/// The same floor for browser caches, which refill faster than anything else.
pub const MIN_REPORTABLE_BROWSER_CACHE_BYTES: u64 = 50 * 1024 * 1024;

/// Whether a finding is worth raising for the data actually found.
pub fn worth_reporting(stats: DirStats, floor_bytes: u64) -> bool {
    stats.bytes >= floor_bytes
}

/// Files Windows writes back the moment they are removed (`desktop.ini`).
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
pub fn scan_recycle_bin_contents(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    recycle_bin_stats(path)
}

/// The walk behind [`scan_recycle_bin_contents`], for a folder that is no link.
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
pub fn clean_recycle_bin_contents(path: &Path) -> CleanStats {
    clean_filtered(path, &is_recreated_shell_stub)
}

/// How long a file in a temp folder is left alone after it was written.
pub const TEMP_FILE_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether the file at `path` was created or changed less than `min_age` ago.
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
    clean_filtered_with_min_age(path, &|_| false, min_age)
}
