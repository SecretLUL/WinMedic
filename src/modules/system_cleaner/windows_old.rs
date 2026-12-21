//! Expired `Windows.old` detection and opt-in safe removal.
//!
//! After a Windows feature update or in-place upgrade, Windows moves the
//! previous OS installation into `<SystemDrive>\Windows.old` so the user can
//! roll back within Windows' recovery window: 10 days, or up to 60 where
//! `DISM /Set-OSUninstallWindow` set it. Sometimes Windows fails to remove
//! the folder automatically after that window expires, leaving tens of
//! gigabytes behind.
//!
//! Safety invariants enforced here:
//! - Path is derived exclusively from an injectable seam (`CleanerPaths::sys_root`
//!   or explicit [`WindowsOldConfig`]); an empty/inert `sys_root` never touches
//!   `C:\Windows.old`.
//! - Only flags `Windows.old` when its age is **strictly greater than 60 days**
//!   (past the longest rollback window; future or unreadable timestamps fail safe)
//!   AND its size meets or exceeds [`WINDOWS_OLD_MIN_BYTES`] (500 MiB).
//! - Finding is `RiskScore::High` (starts unticked), `RepairPhase::StorageAndCleanup`,
//!   `deletes_files = true`, and clearly warns that rolling back to the previous
//!   Windows version will no longer be possible.
//! - Removal uses [`super::safe_fs`] handle-based traversal (`FILE_OPEN_REPARSE_POINT`,
//!   no `FILE_SHARE_DELETE`) so NTFS junctions or symlinks inside `Windows.old`
//!   (such as legacy `Users\All Users` or `Documents and Settings` links) are
//!   never followed into host directories, followed by mandatory read-back
//!   verification.

use crate::engine::issue::{Issue, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::Repaired;
use crate::modules::system_cleaner::safe_fs::{self, OpenDirError};
use crate::modules::system_cleaner::sweep::{clean_path_contents, sweep_blocking};
use crate::utils::debug_log::DebugTrace;
use crate::utils::fs_stats::{DirStats, dir_stats_recursive, format_bytes};
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};

/// Finding ID for an expired `<SystemDrive>\Windows.old` directory.
pub const ISSUE_ID: &str = "sys_clean_windows_old";

/// The longest rollback window ("Go back" in Recovery settings) Windows can be
/// set to, in days. The default is 10, but `DISM /Set-OSUninstallWindow` takes
/// up to 60, and a folder still inside its window must not be offered for
/// deletion.
pub const WINDOWS_OLD_MIN_AGE_DAYS: u64 = 60;

/// Strict minimum age before `Windows.old` may be flagged or removed.
pub const WINDOWS_OLD_MIN_AGE: Duration =
    Duration::from_secs(WINDOWS_OLD_MIN_AGE_DAYS * 24 * 60 * 60);

/// Minimum size floor before raising a finding for expired `Windows.old`.
pub const WINDOWS_OLD_MIN_BYTES: u64 = 500 * 1024 * 1024;

/// Shown in `not_checked` when `Windows.old` could not be opened safely or the
/// blocking inspection task did not complete.
pub const NOT_CHECKED_WINDOWS_OLD: &str =
    "Expired Windows.old folder was not checked: the directory could not be safely inspected.";

/// Shown in `not_checked` when `Windows.old` (or an ancestor) is a symlink or
/// NTFS junction and was deliberately refused.
pub const NOT_CHECKED_WINDOWS_OLD_LINK: &str =
    "Windows.old was not checked: the path is a symlink or NTFS junction, or lies behind one.";

/// Result of [`scan_windows_old`] / [`scan_windows_old_with_config`].
#[derive(Debug, Clone, Default)]
pub struct WindowsOldScanResult {
    pub issue: Option<Issue>,
    pub not_checked: Vec<String>,
}

/// Number of 100-nanosecond ticks between 1601-01-01 and 1970-01-01 UTC.
const WINDOWS_TO_UNIX_EPOCH_100NS: i64 = 116_444_736_000_000_000;

/// Derive `<SystemDrive>\Windows.old` from `sys_root` (e.g. `C:\Windows` ->
/// `C:\Windows.old`, or `<temp>\Windows` -> `<temp>\Windows.old`).
///
/// Returns `None` when `sys_root` is empty (as in [`super::CleanerPaths::inert`])
/// so tests never fall back to host `C:\Windows.old`.
pub fn discover_windows_old_dir(sys_root: &Path) -> Option<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return None;
    }
    sys_root.parent().map(|root| root.join("Windows.old"))
}

/// Configuration and test seam for `Windows.old` detection and removal.
#[derive(Debug, Clone)]
pub struct WindowsOldConfig {
    /// Target `Windows.old` directory; `None` is inert and touches nothing.
    pub dir: Option<PathBuf>,
    /// Strict minimum age (`age > min_age`) required before flagging/removing.
    pub min_age: Duration,
    /// Minimum byte size required before flagging.
    pub min_bytes: u64,
    /// Optional clock override for deterministic age checks in tests.
    pub now: Option<SystemTime>,
    /// Optional modification-time override for deterministic tests.
    pub mtime_override: Option<SystemTime>,
}

impl WindowsOldConfig {
    /// Production configuration derived from `CleanerPaths::sys_root`.
    pub fn from_sys_root(sys_root: &Path) -> Self {
        Self {
            dir: discover_windows_old_dir(sys_root),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: WINDOWS_OLD_MIN_BYTES,
            now: None,
            mtime_override: None,
        }
    }

    /// Inert configuration that never inspects or touches any path.
    pub fn inert() -> Self {
        Self {
            dir: None,
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: WINDOWS_OLD_MIN_BYTES,
            now: None,
            mtime_override: None,
        }
    }

    /// Explicit directory configuration for tests.
    pub fn at_dir(dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: WINDOWS_OLD_MIN_BYTES,
            now: None,
            mtime_override: None,
        }
    }
}

/// Result of inspecting the configured `Windows.old` directory without
/// following any reparse point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsOldInspect {
    Absent,
    RefusedLink,
    Unreadable,
    Present {
        age: Option<Duration>,
        stats: DirStats,
    },
}

/// Convert a signed Windows 100-ns FILETIME value to [`SystemTime`].
fn filetime_to_system_time(ft: i64) -> Option<SystemTime> {
    if ft <= 0 {
        return None;
    }
    if ft >= WINDOWS_TO_UNIX_EPOCH_100NS {
        let ticks = (ft - WINDOWS_TO_UNIX_EPOCH_100NS) as u64;
        let secs = ticks / 10_000_000;
        let nanos = ((ticks % 10_000_000) * 100) as u32;
        UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    } else {
        let ticks = (WINDOWS_TO_UNIX_EPOCH_100NS - ft) as u64;
        let secs = ticks / 10_000_000;
        let nanos = ((ticks % 10_000_000) * 100) as u32;
        UNIX_EPOCH.checked_sub(Duration::new(secs, nanos))
    }
}

/// Whether `age` is strictly past the rollback window (`age > min_age`).
///
/// Missing or future timestamps (`None`) fail safe and return `false`.
pub fn is_past_rollback_window(age: Option<Duration>, min_age: Duration) -> bool {
    age.is_some_and(|elapsed| elapsed > min_age)
}

/// Synchronously inspect `Windows.old` via [`safe_fs::open_dir_no_follow`] so
/// symlinks and junctions are never followed.
///
/// Checks [`is_past_rollback_window`] before measuring directory size so an
/// active `Windows.old` within Windows' rollback window (or with an unreadable/
/// future timestamp) skips the expensive recursive `dir_stats_recursive` walk
/// completely and returns [`DirStats::default()`].
pub fn inspect_windows_old_blocking(cfg: &WindowsOldConfig) -> WindowsOldInspect {
    let Some(dir) = cfg.dir.as_deref().filter(|p| !p.as_os_str().is_empty()) else {
        return WindowsOldInspect::Absent;
    };

    let handle = match safe_fs::open_dir_no_follow(dir, false) {
        Ok(h) => h,
        Err(OpenDirError::NotFound) => return WindowsOldInspect::Absent,
        Err(OpenDirError::LinkOrReparse) => return WindowsOldInspect::RefusedLink,
        Err(OpenDirError::Other) => return WindowsOldInspect::Unreadable,
    };

    let mtime = cfg.mtime_override.or_else(|| {
        let info = safe_fs::file_info(handle.as_raw())?;
        let last_write = safe_fs::filetime_to_i64(info.ftLastWriteTime);
        let creation = safe_fs::filetime_to_i64(info.ftCreationTime);
        filetime_to_system_time(last_write).or_else(|| filetime_to_system_time(creation))
    });
    drop(handle);

    let now = cfg.now.unwrap_or_else(SystemTime::now);
    let age = mtime.and_then(|t| now.duration_since(t).ok());
    let stats = if is_past_rollback_window(age, cfg.min_age) {
        dir_stats_recursive(dir)
    } else {
        DirStats::default()
    };

    WindowsOldInspect::Present { age, stats }
}

/// Build the opt-in [`Issue`] when `Windows.old` is strictly past the rollback
/// window and at least `min_bytes` in size.
pub fn windows_old_finding(
    module_id: &str,
    dir: &Path,
    age: Option<Duration>,
    stats: DirStats,
    min_age: Duration,
    min_bytes: u64,
) -> Option<Issue> {
    if !is_past_rollback_window(age, min_age) || stats.bytes < min_bytes {
        return None;
    }
    let age_days = age.map(|d| d.as_secs() / (24 * 60 * 60)).unwrap_or(0);
    let size_fmt = format_bytes(stats.bytes);
    let min_age_days = min_age.as_secs() / (24 * 60 * 60);

    Some(
        Issue::new(
            ISSUE_ID,
            module_id,
            format!("Expired Windows.old folder ({size_fmt}, {age_days} days old)"),
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::High,
            format!(
                "An expired previous Windows installation remains in '{}' ({size_fmt}, {age_days} days old — past the {min_age_days} days Windows can keep a rollback open at most). WARNING: deleting Windows.old is permanent; rolling back to the previous Windows version will no longer be possible, and any uncopied personal files still inside it will be lost.",
                dir.display()
            ),
            format!(
                "Path: {}\nSize: {} across {} file(s)\nAge: {} day(s) (minimum required: > {} days)",
                dir.display(),
                size_fmt,
                stats.files,
                age_days,
                min_age_days,
            ),
            "Permanently remove the expired Windows.old directory (rolling back to the previous Windows version will no longer be possible)",
            vec![
                format!(
                    "Verify '{}' is not a symlink/junction and is older than {min_age_days} days",
                    dir.display()
                ),
                format!(
                    "Safely delete '{}' contents without following junctions or symlinks (WARNING: rolling back to the previous Windows version will no longer be possible)",
                    dir.display()
                ),
                format!("Verify '{}' has been removed or reclaimed", dir.display()),
            ],
        )
        .with_reclaimable_bytes(stats.bytes)
        .with_deletes_files(true)
        .with_pace(RepairPace::Minutes)
        .with_repair_phase(RepairPhase::StorageAndCleanup),
    )
}

/// Remove an empty real directory without following any symlink or junction on
/// either its parent chain or the directory entry itself.
fn remove_empty_dir_no_follow(dir: &Path) -> bool {
    let Some(parent) = dir.parent() else {
        return false;
    };
    let Some(name) = dir.file_name() else {
        return false;
    };
    let Ok(parent_handle) = safe_fs::open_dir_no_follow(parent, false) else {
        return false;
    };
    let name_utf16: Vec<u16> = OsString::from(name).encode_wide().collect();
    let Ok(child_handle) = safe_fs::open_child_for_delete(parent_handle.as_raw(), &name_utf16)
    else {
        return false;
    };
    let Some(info) = safe_fs::file_info(child_handle.as_raw()) else {
        return false;
    };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return false;
    }
    safe_fs::delete_by_handle(child_handle.as_raw(), info.dwFileAttributes)
}

/// Scan `<SystemDrive>\Windows.old` derived from `sys_root` on a blocking
/// thread. Returns an empty [`WindowsOldScanResult`] when `sys_root` is empty
/// (`CleanerPaths::inert()`).
pub async fn scan_windows_old(module_id: &str, sys_root: &Path) -> WindowsOldScanResult {
    let cfg = WindowsOldConfig::from_sys_root(sys_root);
    scan_windows_old_with_config(module_id, &cfg).await
}

/// Scan with an explicit [`WindowsOldConfig`] seam, recording `not_checked`
/// notes whenever the directory is unreadable, refused as a reparse point, or
/// the blocking inspection task fails.
pub async fn scan_windows_old_with_config(
    module_id: &str,
    cfg: &WindowsOldConfig,
) -> WindowsOldScanResult {
    let mut result = WindowsOldScanResult::default();
    let Some(dir) = cfg.dir.clone().filter(|p| !p.as_os_str().is_empty()) else {
        return result;
    };
    let cfg_owned = cfg.clone();
    let inspected =
        match tokio::task::spawn_blocking(move || inspect_windows_old_blocking(&cfg_owned)).await {
            Ok(val) => val,
            Err(_) => {
                result.not_checked.push(NOT_CHECKED_WINDOWS_OLD.to_string());
                return result;
            }
        };
    match inspected {
        WindowsOldInspect::Present { age, stats } => {
            result.issue =
                windows_old_finding(module_id, &dir, age, stats, cfg.min_age, cfg.min_bytes);
        }
        WindowsOldInspect::Absent => {}
        WindowsOldInspect::RefusedLink => {
            result
                .not_checked
                .push(NOT_CHECKED_WINDOWS_OLD_LINK.to_string());
        }
        WindowsOldInspect::Unreadable => {
            result.not_checked.push(NOT_CHECKED_WINDOWS_OLD.to_string());
        }
    }
    result
}

/// Safely remove expired `<SystemDrive>\Windows.old` derived from `sys_root`
/// with read-back verification.
pub async fn fix_windows_old(sys_root: &Path, dbg: &DebugTrace) -> Result<Repaired, String> {
    let cfg = WindowsOldConfig::from_sys_root(sys_root);
    fix_windows_old_with_config(&cfg, dbg).await
}

/// Safely remove expired `Windows.old` using an explicit [`WindowsOldConfig`]
/// seam, re-verifying symlink/junction safety and the > 60-day rollback window
/// before deleting, then reading back disk state after removal.
pub async fn fix_windows_old_with_config(
    cfg: &WindowsOldConfig,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    dbg.section("removing expired Windows.old").await;

    let Some(dir) = cfg.dir.clone().filter(|p| !p.as_os_str().is_empty()) else {
        return Err("Windows.old path is not configured (inert paths).".to_string());
    };
    dbg.path("windows.old", &dir).await;

    let cfg_pre = cfg.clone();
    let pre = tokio::task::spawn_blocking(move || inspect_windows_old_blocking(&cfg_pre))
        .await
        .map_err(|err| format!("Failed to inspect Windows.old before removal: {err}"))?;

    let before_stats = match pre {
        WindowsOldInspect::Absent => {
            return Ok(Repaired::NothingToRemove(format!(
                "'{}' does not exist (already removed).",
                dir.display()
            )));
        }
        WindowsOldInspect::RefusedLink => {
            return Err(format!(
                "Refused to remove '{}': the directory is a symlink or NTFS junction, or lies behind one.",
                dir.display()
            ));
        }
        WindowsOldInspect::Unreadable => {
            return Err(format!(
                "Refused to remove '{}': could not safely open the directory to verify its age and attributes.",
                dir.display()
            ));
        }
        WindowsOldInspect::Present { age, stats } => {
            if !is_past_rollback_window(age, cfg.min_age) {
                let min_days = cfg.min_age.as_secs() / (24 * 60 * 60);
                return Err(format!(
                    "Refused to remove '{}': folder is still within Windows' {min_days}-day rollback window (or its timestamp could not be verified).",
                    dir.display()
                ));
            }
            stats
        }
    };

    let sweep_target = dir.clone();
    let sweep_stats = sweep_blocking(move || {
        let stats = clean_path_contents(&sweep_target);
        let removed_root = remove_empty_dir_no_follow(&sweep_target);
        (stats, removed_root)
    })
    .await
    .ok_or_else(|| "Windows.old cleanup stopped before completing.".to_string())?;
    let (clean_stats, _removed_root) = sweep_stats;

    // Mandatory read-back verification: confirm the directory is gone or space
    // dropped below the reportable floor.
    let verify_dir = dir.clone();
    let readback = tokio::task::spawn_blocking(move || {
        match safe_fs::open_dir_no_follow(&verify_dir, false) {
            Err(OpenDirError::NotFound) => Ok(None),
            Ok(handle) => {
                drop(handle);
                Ok(Some(dir_stats_recursive(&verify_dir)))
            }
            Err(OpenDirError::LinkOrReparse) => Err(format!(
                "'{}' became a link or junction during read-back verification.",
                verify_dir.display()
            )),
            Err(OpenDirError::Other) => Err(format!(
                "'{}' could not be read back after cleanup.",
                verify_dir.display()
            )),
        }
    })
    .await
    .map_err(|err| format!("Read-back verification task failed for Windows.old: {err}"))??;

    match readback {
        None => {
            let freed = before_stats.bytes.max(clean_stats.freed_bytes);
            Ok(Repaired::Changed(format!(
                "Removed expired '{}' ({} freed, {} file(s) deleted) — verified removed.",
                dir.display(),
                format_bytes(freed),
                clean_stats.deleted_files
            )))
        }
        Some(after_stats) => {
            let verified_freed = before_stats.bytes.saturating_sub(after_stats.bytes);
            if verified_freed == 0 && clean_stats.deleted_files == 0 {
                return Err(format!(
                    "Could not remove '{}' ({} remaining in {} locked or protected file(s)). Use Windows Settings -> System -> Storage -> Temporary files -> Previous Windows installation(s) to remove TrustedInstaller-protected files.",
                    dir.display(),
                    format_bytes(after_stats.bytes),
                    clean_stats.skipped_locked.max(after_stats.files),
                ));
            }
            if after_stats.bytes < cfg.min_bytes {
                return Ok(Repaired::Changed(format!(
                    "Cleaned expired '{}' ({} freed, {} file(s) deleted; {} remains in protected/locked items) — verified via read-back.",
                    dir.display(),
                    format_bytes(verified_freed.max(clean_stats.freed_bytes)),
                    clean_stats.deleted_files,
                    format_bytes(after_stats.bytes),
                )));
            }
            Err(format!(
                "Partially cleaned '{}' ({} freed, {} file(s) deleted), but {} still remains in locked or TrustedInstaller-protected files. Use Windows Settings -> System -> Storage -> Temporary files -> Previous Windows installation(s) to finish removing it.",
                dir.display(),
                format_bytes(verified_freed.max(clean_stats.freed_bytes)),
                clean_stats.deleted_files,
                format_bytes(after_stats.bytes),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn make_junction(link: &Path, target: &Path) {
        let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("mklink /J spawn");
        assert!(out.status.success(), "mklink /J failed: {out:?}");
    }

    #[test]
    fn discover_dir_is_inert_for_empty_sys_root_and_derives_sibling_for_rooted() {
        assert_eq!(discover_windows_old_dir(Path::new("")), None);
        assert_eq!(
            discover_windows_old_dir(Path::new(r"D:\Windows")),
            Some(PathBuf::from(r"D:\Windows.old"))
        );
    }

    #[test]
    fn rollback_window_check_requires_strictly_more_than_the_longest_window() {
        assert!(!is_past_rollback_window(None, WINDOWS_OLD_MIN_AGE));
        assert!(!is_past_rollback_window(
            Some(Duration::from_secs(59 * 86_400)),
            WINDOWS_OLD_MIN_AGE
        ));
        assert!(
            !is_past_rollback_window(Some(WINDOWS_OLD_MIN_AGE), WINDOWS_OLD_MIN_AGE),
            "exactly 60 days must still be treated as inside the rollback window"
        );
        assert!(is_past_rollback_window(
            Some(WINDOWS_OLD_MIN_AGE + Duration::from_secs(1)),
            WINDOWS_OLD_MIN_AGE
        ));
    }

    #[tokio::test]
    async fn scan_skips_within_rollback_window_and_below_size_floor_and_flags_expired() {
        let tmp = TempDir::new("windows_old_scan");
        let win_old = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/Windows/system.bin", vec![0xAAu8; 2048]);

        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        // Past the default 10 days, but within a window set to 60 -> NO finding
        let young_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(30 * 86_400)),
        };
        let young_res = scan_windows_old_with_config("system_cleaner", &young_cfg).await;
        assert!(young_res.issue.is_none());
        assert!(young_res.not_checked.is_empty());

        // Expired (65 days old) but below size floor (2048 < 500 MiB) -> NO finding
        let small_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: WINDOWS_OLD_MIN_BYTES,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(65 * 86_400)),
        };
        let small_res = scan_windows_old_with_config("system_cleaner", &small_cfg).await;
        assert!(small_res.issue.is_none());
        assert!(small_res.not_checked.is_empty());

        // Expired (65 days old) and above floor -> raises High-risk unticked finding
        let expired_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(65 * 86_400)),
        };
        let expired_res = scan_windows_old_with_config("system_cleaner", &expired_cfg).await;
        assert!(expired_res.not_checked.is_empty());
        let issue = expired_res
            .issue
            .expect("expired Windows.old above threshold must raise finding");
        assert_eq!(issue.id, ISSUE_ID);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(
            !issue.is_selected,
            "Windows.old cleanup must start unticked"
        );
        assert!(!issue.requires_reboot);
        assert!(issue.deletes_files);
        assert_eq!(issue.reclaimable_bytes, Some(2048));
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert!(
            issue.description.to_lowercase().contains(
                "rolling back to the previous windows version will no longer be possible"
            ),
            "description must warn rollback will no longer be possible: {}",
            issue.description
        );
        assert!(
            issue.fix_steps.iter().any(|s| s
                .to_lowercase()
                .contains("rolling back to the previous windows version")),
            "fix_steps must repeat rollback warning: {:?}",
            issue.fix_steps
        );
    }

    #[tokio::test]
    async fn fix_refuses_within_rollback_window_and_refuses_root_junction() {
        let tmp = TempDir::new("windows_old_guards");
        let win_old = tmp.create_dir("Windows.old");
        let payload = tmp.write_file("Windows.old/keep.dat", b"important");

        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let young_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(3 * 86_400)),
        };
        let err = fix_windows_old_with_config(&young_cfg, &DebugTrace::disabled())
            .await
            .unwrap_err();
        assert!(err.contains("rollback window"), "{err}");
        assert!(
            payload.exists(),
            "must not delete anything within rollback window"
        );

        // Root Windows.old itself is an NTFS junction -> must refuse without touching target!
        let victim = tmp.create_dir("victim_outside");
        let victim_file = tmp.write_file("victim_outside/precious.txt", b"do-not-delete");
        let junction_path = tmp.join("Windows.old.link");
        make_junction(&junction_path, &victim);

        let link_cfg = WindowsOldConfig {
            dir: Some(junction_path.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(70 * 86_400)),
        };
        let link_res = scan_windows_old_with_config("system_cleaner", &link_cfg).await;
        assert!(
            link_res.issue.is_none(),
            "scan must not raise a finding for a Windows.old junction"
        );
        assert_eq!(
            link_res.not_checked,
            vec![NOT_CHECKED_WINDOWS_OLD_LINK.to_string()],
            "scan must record Unchecked when Windows.old is a junction"
        );
        let link_err = fix_windows_old_with_config(&link_cfg, &DebugTrace::disabled())
            .await
            .unwrap_err();
        assert!(link_err.contains("junction"), "{link_err}");
        assert!(
            victim_file.exists(),
            "victim file behind junction must remain untouched"
        );
        let _ = std::fs::remove_dir(&junction_path);
    }

    #[tokio::test]
    async fn fix_removes_expired_windows_old_without_following_inner_junction_and_verifies() {
        let tmp = TempDir::new("windows_old_remove");
        let win_old = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/Windows/old.dll", vec![1u8; 4096]);
        tmp.write_file("Windows.old/Users/readme.txt", b"old user stub");

        // Place an NTFS junction INSIDE Windows.old pointing to an external
        // protected folder (mirroring real Windows.old\Documents and Settings).
        let host_victim = tmp.create_dir("host_programdata");
        let host_secret = tmp.write_file("host_programdata/live_data.db", b"keep-me-safe");
        let inner_junction = win_old.join("Documents and Settings");
        make_junction(&inner_junction, &host_victim);

        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(now),
            mtime_override: Some(now - Duration::from_secs(75 * 86_400)),
        };

        let res = fix_windows_old_with_config(&cfg, &DebugTrace::disabled())
            .await
            .expect("expired Windows.old removal should succeed");
        let Repaired::Changed(msg) = res else {
            panic!("expected Repaired::Changed, got {res:?}");
        };
        assert!(msg.contains("verified removed"), "{msg}");
        assert!(!win_old.exists(), "Windows.old directory must be removed");
        assert!(
            host_secret.exists(),
            "files behind an inner NTFS junction MUST survive Windows.old removal!"
        );

        // Calling fix again when already gone returns NothingToRemove.
        let second = fix_windows_old_with_config(&cfg, &DebugTrace::disabled())
            .await
            .expect("absent Windows.old should return NothingToRemove");
        assert!(matches!(second, Repaired::NothingToRemove(_)));
    }

    #[tokio::test]
    async fn inert_config_returns_empty_on_scan_and_err_on_fix() {
        let inert = WindowsOldConfig::inert();
        let res = scan_windows_old_with_config("system_cleaner", &inert).await;
        assert!(res.issue.is_none());
        assert!(res.not_checked.is_empty());
        assert!(
            fix_windows_old_with_config(&inert, &DebugTrace::disabled())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_windows_old_is_unreadable_or_not_a_directory() {
        let tmp = TempDir::new("windows_old_unreadable");
        // A regular file standing at the Windows.old path makes
        // `open_dir_no_follow` return `OpenDirError::Other` -> `Unreadable`.
        let not_a_dir = tmp.write_file("Windows.old", b"regular file, not a directory");
        let cfg = WindowsOldConfig::at_dir(not_a_dir);

        let res = scan_windows_old_with_config("system_cleaner", &cfg).await;
        assert!(res.issue.is_none());
        assert_eq!(res.not_checked, vec![NOT_CHECKED_WINDOWS_OLD.to_string()]);
    }

    #[tokio::test]
    async fn scan_reads_real_filesystem_mtime_when_override_not_set() {
        let tmp = TempDir::new("windows_old_real_mtime");
        let win_old = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/file.bin", vec![0u8; 2048]);

        // With `now` set to current time, the just-created folder is ~0s old -> not flagged.
        let current_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(SystemTime::now()),
            mtime_override: None,
        };
        let cur_res = scan_windows_old_with_config("system_cleaner", &current_cfg).await;
        assert!(cur_res.issue.is_none());
        assert!(cur_res.not_checked.is_empty());

        // Advance injected `now` by 61 days relative to real filesystem mtime -> flagged!
        let future_now = SystemTime::now() + Duration::from_secs(61 * 86_400);
        let expired_cfg = WindowsOldConfig {
            dir: Some(win_old),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(future_now),
            mtime_override: None,
        };
        let expired_res = scan_windows_old_with_config("system_cleaner", &expired_cfg).await;
        assert!(expired_res.not_checked.is_empty());
        let issue = expired_res
            .issue
            .expect("real mtime + 61 days injected clock must trigger finding");
        assert_eq!(issue.id, ISSUE_ID);
    }

    #[test]
    fn inspect_skips_recursive_dir_stats_within_rollback_window_and_preserves_safety_checks() {
        let tmp = TempDir::new("windows_old_skip_walk");
        let win_old = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/Windows/System32/a.bin", vec![0x11u8; 2048]);
        tmp.write_file("Windows.old/Users/Default/b.bin", vec![0x22u8; 2048]);

        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        // 1. Inside rollback window (5 days < 60 days): must skip dir_stats_recursive
        // completely (0 files / 0 bytes reported despite 2 files / 4096 bytes on disk).
        let young_age = Duration::from_secs(5 * 86_400);
        let young_cfg = WindowsOldConfig {
            dir: Some(win_old.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1,
            now: Some(now),
            mtime_override: Some(now - young_age),
        };
        assert_eq!(
            inspect_windows_old_blocking(&young_cfg),
            WindowsOldInspect::Present {
                age: Some(young_age),
                stats: DirStats::default(),
            },
            "young Windows.old must skip recursive dir_stats traversal"
        );

        // 2. Exact boundary (age == min_age): still inside rollback window -> skip walk.
        let boundary_cfg = WindowsOldConfig {
            mtime_override: Some(now - WINDOWS_OLD_MIN_AGE),
            ..young_cfg.clone()
        };
        assert_eq!(
            inspect_windows_old_blocking(&boundary_cfg),
            WindowsOldInspect::Present {
                age: Some(WINDOWS_OLD_MIN_AGE),
                stats: DirStats::default(),
            },
            "Windows.old at exact 60-day boundary must skip recursive dir_stats traversal"
        );

        // 3. Future timestamp (mtime > now -> age is None): fail safe & skip walk.
        let future_cfg = WindowsOldConfig {
            mtime_override: Some(now + Duration::from_secs(60)),
            ..young_cfg.clone()
        };
        assert_eq!(
            inspect_windows_old_blocking(&future_cfg),
            WindowsOldInspect::Present {
                age: None,
                stats: DirStats::default(),
            },
            "future timestamp must skip recursive dir_stats traversal"
        );

        // 4. Past rollback window (60 days + 1s): MUST run dir_stats_recursive.
        let expired_age = WINDOWS_OLD_MIN_AGE + Duration::from_secs(1);
        let expired_cfg = WindowsOldConfig {
            mtime_override: Some(now - expired_age),
            ..young_cfg.clone()
        };
        assert_eq!(
            inspect_windows_old_blocking(&expired_cfg),
            WindowsOldInspect::Present {
                age: Some(expired_age),
                stats: DirStats {
                    bytes: 4096,
                    files: 2,
                },
            },
            "expired Windows.old must measure directory stats normally"
        );

        // 5. Safety check preserved: a young NTFS junction is still refused before age check.
        let victim = tmp.create_dir("junction_target");
        let junction = tmp.join("Windows.old.young_link");
        make_junction(&junction, &victim);
        let young_link_cfg = WindowsOldConfig {
            dir: Some(junction.clone()),
            ..young_cfg
        };
        assert_eq!(
            inspect_windows_old_blocking(&young_link_cfg),
            WindowsOldInspect::RefusedLink,
            "junction check must run even when Windows.old is within rollback window"
        );
        let _ = std::fs::remove_dir(&junction);
    }
}
