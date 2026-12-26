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
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};

pub const TEMP_FILE_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const LOG_ARCHIVE_EXTENSIONS: &[&str] = &["log", "cab", "bak", "etl", "txt"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanStats {
    pub freed_bytes: u64,
    pub deleted_files: usize,
    pub skipped_locked: usize,
    /// Separates zero-byte system placeholders from locked files holding space.
    pub locked_bytes: u64,
}

impl CleanStats {
    pub(super) fn add(&mut self, o: Self) {
        self.freed_bytes += o.freed_bytes;
        self.deleted_files += o.deleted_files;
        self.skipped_locked += o.skipped_locked;
        self.locked_bytes += o.locked_bytes;
    }

    fn delete_handle(&mut self, handle: HANDLE, attrs: u32, len: u64) {
        if safe_fs::delete_by_handle(handle, attrs) {
            self.freed_bytes += len;
            self.deleted_files += 1;
        } else {
            self.skipped_locked += 1;
            self.locked_bytes += len;
        }
    }
}

thread_local! {
    static SWEEP_CANCELLED: std::cell::RefCell<Option<Arc<AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

fn sweep_cancelled() -> bool {
    SWEEP_CANCELLED.with(|f| {
        f.borrow()
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    })
}

/// Run a sweep on a blocking thread; dropping the future signals cancellation.
pub async fn sweep_blocking<T: Send + 'static>(
    sweep: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    struct CancelOnDrop(Arc<AtomicBool>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    struct ClearOnDrop;
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            SWEEP_CANCELLED.with(|f| *f.borrow_mut() = None);
        }
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancelled.clone());
    tokio::task::spawn_blocking(move || {
        SWEEP_CANCELLED.with(|f| *f.borrow_mut() = Some(cancelled));
        let _clear = ClearOnDrop;
        sweep()
    })
    .await
    .ok()
}

pub fn scan_path_recursive(path: &Path) -> DirStats {
    dir_stats_recursive(path)
}

/// Turn cleanup statistics into a repair result; all-locked non-empty sweeps fail.
pub fn cleanup_result(label: &str, stats: CleanStats) -> Result<String, String> {
    if stats.deleted_files == 0 && stats.skipped_locked > 0 {
        if stats.locked_bytes == 0 {
            return Ok(format!(
                "{label}: nothing to reclaim ({} locked, 0 B). The remaining entries are empty files held open by a system process.",
                stats.skipped_locked
            ));
        }
        return Err(format!(
            "{label} failed: none of the {} files could be removed (all locked, {} still in use). Close any running programs and try again.",
            stats.skipped_locked,
            format_bytes(stats.locked_bytes)
        ));
    }
    Ok(format!(
        "{label}: {} files deleted ({} freed, {} locked files skipped).",
        stats.deleted_files,
        format_bytes(stats.freed_bytes),
        stats.skipped_locked
    ))
}

pub fn clean_path_contents(path: &Path) -> CleanStats {
    clean_filtered(path, &|_| false)
}

/// Handle-based sweep skipping entries matched by `skip`; never follows reparse points.
pub(super) fn clean_filtered(path: &Path, skip: &dyn Fn(&Path) -> bool) -> CleanStats {
    clean_filtered_with_min_age(path, skip, Duration::ZERO)
}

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

fn info_len(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64)
}

/// Safely open and unlink a single child file or reparse point; returns `false` on reparse abort.
#[allow(clippy::too_many_arguments)]
fn unlink_child(
    root_dir: HANDLE,
    dir: HANDLE,
    name: &[u16],
    fallback_size: u64,
    only_reparse: bool,
    min_age: Duration,
    count_open_err: bool,
    stats: &mut CleanStats,
) -> bool {
    match safe_fs::open_child_for_delete(dir, name) {
        Ok(h) => {
            if !safe_fs::is_handle_within_root(root_dir, h.as_raw()) {
                return false;
            }
            let Some(info) = safe_fs::file_info(h.as_raw()) else {
                if count_open_err {
                    stats.skipped_locked += 1;
                    stats.locked_bytes += fallback_size;
                }
                return true;
            };
            let is_reparse = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
            if is_reparse {
                // Unlink only the symlink/junction itself, never its target.
                stats.delete_handle(h.as_raw(), info.dwFileAttributes, 0);
                return true;
            }
            if only_reparse || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                return true;
            }
            let too_new = !min_age.is_zero()
                && safe_fs::filetimes_within(
                    safe_fs::filetime_to_i64(info.ftCreationTime),
                    safe_fs::filetime_to_i64(info.ftLastWriteTime),
                    min_age,
                );
            if !too_new {
                stats.delete_handle(h.as_raw(), info.dwFileAttributes, info_len(&info));
            }
            true
        }
        Err(s) if safe_fs::is_reparse_abort_status(s) => false,
        Err(s) if safe_fs::is_gone_status(s) || !count_open_err => true,
        Err(_) => {
            stats.skipped_locked += 1;
            stats.locked_bytes += fallback_size;
            true
        }
    }
}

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
        let child_path = dir_path.join(OsString::from_wide(&entry.name_utf16));
        if skip(&child_path) {
            continue;
        }
        let is_reparse = entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let is_real_dir = entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && !is_reparse;
        if !is_real_dir
            && safe_fs::filetimes_within(entry.creation_time, entry.last_write_time, min_age)
        {
            continue;
        }
        if is_reparse {
            if !unlink_child(
                root_dir,
                dir,
                &entry.name_utf16,
                0,
                true,
                min_age,
                true,
                &mut stats,
            ) {
                break;
            }
        } else if is_real_dir {
            match safe_fs::open_child_dir(dir, &entry.name_utf16) {
                Ok((sub, can_delete)) => {
                    if !safe_fs::is_handle_within_root(root_dir, sub.as_raw()) {
                        break;
                    }
                    let Some(info) = safe_fs::file_info(sub.as_raw()) else {
                        continue;
                    };
                    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        if can_delete {
                            stats.delete_handle(sub.as_raw(), info.dwFileAttributes, 0);
                        } else {
                            stats.skipped_locked += 1;
                        }
                        continue;
                    }
                    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                        continue;
                    }
                    stats.add(sweep_dir_handle(
                        root_dir,
                        sub.as_raw(),
                        &child_path,
                        skip,
                        min_age,
                    ));
                    if !sweep_cancelled()
                        && can_delete
                        && safe_fs::is_verified_non_reparse_dir(sub.as_raw())
                        && safe_fs::is_handle_within_root(root_dir, sub.as_raw())
                        && let Some(fresh) = safe_fs::file_info(sub.as_raw())
                    {
                        let _ = safe_fs::delete_by_handle(sub.as_raw(), fresh.dwFileAttributes);
                    }
                }
                Err(s) if safe_fs::is_reparse_abort_status(s) => break,
                Err(_) => {}
            }
        } else if !unlink_child(
            root_dir,
            dir,
            &entry.name_utf16,
            entry.file_size,
            false,
            min_age,
            true,
            &mut stats,
        ) {
            break;
        }
    }
    stats
}

fn has_log_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| LOG_ARCHIVE_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Probe `DELETE` access with permissive sharing so active service logs aren't blocked.
fn is_deletable(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(0x0001_0000)
        .share_mode(7)
        .open(path)
        .is_ok()
}

/// Preserve `CBS.log` and `CbsPersist_*.log`, which System Integrity reads.
fn is_read_by_system_integrity(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        let n = n.to_ascii_lowercase();
        n == "cbs.log" || (n.starts_with("cbspersist_") && n.ends_with(".log"))
    })
}

pub fn scan_log_dir_files(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    log_tree_stats(path)
}

fn log_tree_stats(path: &Path) -> DirStats {
    let mut stats = DirStats::default();
    let Ok(entries) = std::fs::read_dir(path) else {
        return stats;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        if meta.is_file()
            && has_log_extension(&p)
            && !is_read_by_system_integrity(&p)
            && is_deletable(&p)
        {
            stats.bytes += meta.len();
            stats.files += 1;
        } else if meta.is_dir() {
            let sub = log_tree_stats(&p);
            stats.bytes += sub.bytes;
            stats.files += sub.files;
        }
    }
    stats
}

pub fn clean_log_dir_files(path: &Path) -> CleanStats {
    let Ok(root) = safe_fs::open_dir_no_follow(path, true) else {
        return CleanStats::default();
    };
    sweep_log_dir_handle(root.as_raw(), root.as_raw())
}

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
                Ok(sub) => {
                    if !safe_fs::is_handle_within_root(root_dir, sub.as_raw()) {
                        break;
                    }
                    if let Some(info) = safe_fs::file_info(sub.as_raw())
                        && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                        && info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
                    {
                        stats.add(sweep_log_dir_handle(root_dir, sub.as_raw()));
                    }
                }
                Err(s) if safe_fs::is_reparse_abort_status(s) => break,
                Err(_) => {}
            }
            continue;
        }
        let child_name = OsString::from_wide(&entry.name_utf16);
        let name_path = Path::new(&child_name);
        if !has_log_extension(name_path) || is_read_by_system_integrity(name_path) {
            continue;
        }
        // Skip logs held open by a service without counting them as failures.
        if !unlink_child(
            root_dir,
            dir,
            &entry.name_utf16,
            0,
            false,
            Duration::ZERO,
            false,
            &mut stats,
        ) {
            break;
        }
    }
    stats
}

/// Uses strict `>` so a 0 threshold never reports empty directories.
pub fn worth_reporting(stats: DirStats, threshold_bytes: u64) -> bool {
    stats.bytes > threshold_bytes
}

fn is_recreated_shell_stub(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("desktop.ini"))
}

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

fn name_starts_with(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

pub fn scan_recycle_bin_contents(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    recycle_bin_stats(path)
}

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
        let name = entry.file_name().to_string_lossy().into_owned();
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

pub fn clean_recycle_bin_contents(path: &Path) -> CleanStats {
    clean_filtered(path, &is_recreated_shell_stub)
}

fn written_within(path: &Path, min_age: Duration) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    let now = std::time::SystemTime::now();
    // Future timestamps fail safe and keep the file.
    [meta.created(), meta.modified()]
        .into_iter()
        .flatten()
        .any(|t| now.duration_since(t).map_or(true, |age| age < min_age))
}

pub fn scan_temp_dir(path: &Path, min_age: Duration) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    dir_stats_filtered(path, &|e| written_within(e, min_age))
}

pub fn clean_temp_dir(path: &Path, min_age: Duration) -> CleanStats {
    clean_filtered_with_min_age(path, &|_| false, min_age)
}
