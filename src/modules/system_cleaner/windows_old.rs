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
//! - Removal uses `safe_fs` handle-based traversal (`FILE_OPEN_REPARSE_POINT`,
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

/// Synchronously inspect `Windows.old` via `safe_fs::open_dir_no_follow` so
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

    const NOW_SECS: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    fn mk_junction(link: &Path, target: &Path) {
        let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
        let out = std::process::Command::new(cmd)
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    fn cfg_at(dir: PathBuf, age: Duration, min_bytes: u64) -> WindowsOldConfig {
        let now = UNIX_EPOCH + Duration::from_secs(NOW_SECS);
        WindowsOldConfig {
            dir: Some(dir),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes,
            now: Some(now),
            mtime_override: Some(now - age),
        }
    }

    async fn scan_cfg(cfg: &WindowsOldConfig) -> WindowsOldScanResult {
        scan_windows_old_with_config("system_cleaner", cfg).await
    }

    async fn fix_cfg(cfg: &WindowsOldConfig) -> Result<Repaired, String> {
        fix_windows_old_with_config(cfg, &DebugTrace::disabled()).await
    }

    #[test]
    fn discover_dir_and_rollback_window_boundaries() {
        assert_eq!(discover_windows_old_dir(Path::new("")), None);
        let d = discover_windows_old_dir(Path::new(r"D:\Windows"));
        assert_eq!(d, Some(PathBuf::from(r"D:\Windows.old")));
        let cases = [
            (None, false),
            (Some(Duration::from_secs(59 * DAY)), false),
            (Some(WINDOWS_OLD_MIN_AGE), false),
            (Some(WINDOWS_OLD_MIN_AGE + Duration::from_secs(1)), true),
        ];
        for (age, exp) in cases {
            assert_eq!(is_past_rollback_window(age, WINDOWS_OLD_MIN_AGE), exp);
        }
    }

    #[tokio::test]
    async fn scan_gates_and_risk_metadata() {
        let tmp = TempDir::new("windows_old_scan");
        let dir = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/Windows/system.bin", vec![0xAAu8; 2048]);
        let cases = [
            (30, 1024, false),
            (65, WINDOWS_OLD_MIN_BYTES, false),
            (65, 1024, true),
        ];
        for (days, min_b, exp) in cases {
            let age = Duration::from_secs(days * DAY);
            let res = scan_cfg(&cfg_at(dir.clone(), age, min_b)).await;
            assert!(res.not_checked.is_empty());
            assert_eq!(res.issue.is_some(), exp);
            if let Some(i) = res.issue {
                assert_eq!((i.id.as_str(), i.risk_score), (ISSUE_ID, RiskScore::High));
                assert!(!i.is_selected && !i.requires_reboot && i.deletes_files);
                assert_eq!(i.reclaimable_bytes, Some(2048));
                assert_eq!(i.effective_repair_phase(), RepairPhase::StorageAndCleanup);
            }
        }
    }

    #[tokio::test]
    async fn fix_guards_rollback_window_and_junctions() {
        let tmp = TempDir::new("windows_old_guards");
        let dir = tmp.create_dir("Windows.old");
        let keep = tmp.write_file("Windows.old/keep.dat", b"important");
        assert!(
            fix_cfg(&cfg_at(dir, Duration::from_secs(3 * DAY), 1))
                .await
                .is_err()
        );
        assert!(keep.exists());

        // Root Windows.old junction must be refused without touching target.
        let victim = tmp.create_dir("victim");
        let secret = tmp.write_file("victim/precious.txt", b"safe");
        let link = tmp.join("Windows.old.link");
        mk_junction(&link, &victim);
        let lcfg = cfg_at(link.clone(), Duration::from_secs(70 * DAY), 1);
        let lres = scan_cfg(&lcfg).await;
        assert!(lres.issue.is_none());
        assert_eq!(lres.not_checked, [NOT_CHECKED_WINDOWS_OLD_LINK]);
        assert!(fix_cfg(&lcfg).await.is_err() && secret.exists());
        let _ = std::fs::remove_dir(&link);

        // Expired removal deletes Windows.old while sparing inner junction target.
        let old = tmp.create_dir("Windows.old.exp");
        tmp.write_file("Windows.old.exp/Windows/old.dll", vec![1u8; 4096]);
        mk_junction(&old.join("Documents and Settings"), &victim);
        let ecfg = cfg_at(old.clone(), Duration::from_secs(75 * DAY), 1024);
        assert!(matches!(
            fix_cfg(&ecfg).await.unwrap(),
            Repaired::Changed(_)
        ));
        assert!(!old.exists() && secret.exists());
        assert!(matches!(
            fix_cfg(&ecfg).await.unwrap(),
            Repaired::NothingToRemove(_)
        ));
    }

    #[tokio::test]
    async fn inert_unreadable_and_real_mtime() {
        let inert = WindowsOldConfig::inert();
        let ir = scan_cfg(&inert).await;
        assert!(ir.issue.is_none() && ir.not_checked.is_empty());
        assert!(fix_cfg(&inert).await.is_err());

        let tmp = TempDir::new("windows_old_misc");
        let file = tmp.write_file("not_dir", b"x");
        let ur = scan_cfg(&WindowsOldConfig::at_dir(file)).await;
        assert!(ur.issue.is_none() && ur.not_checked == [NOT_CHECKED_WINDOWS_OLD]);

        let dir = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/file.bin", vec![0u8; 2048]);
        let mk = |d| WindowsOldConfig {
            dir: Some(dir.clone()),
            min_age: WINDOWS_OLD_MIN_AGE,
            min_bytes: 1024,
            now: Some(SystemTime::now() + Duration::from_secs(d * DAY)),
            mtime_override: None,
        };
        assert!(scan_cfg(&mk(0)).await.issue.is_none());
        assert_eq!(scan_cfg(&mk(61)).await.issue.unwrap().id, ISSUE_ID);
    }

    #[test]
    fn inspect_skips_walk_inside_window_and_refuses_young_junction() {
        let tmp = TempDir::new("windows_old_skip");
        let dir = tmp.create_dir("Windows.old");
        tmp.write_file("Windows.old/a.bin", vec![1u8; 2048]);
        tmp.write_file("Windows.old/b.bin", vec![2u8; 2048]);
        let now = UNIX_EPOCH + Duration::from_secs(NOW_SECS);
        let young = Duration::from_secs(5 * DAY);
        let exp = WINDOWS_OLD_MIN_AGE + Duration::from_secs(1);
        let base = cfg_at(dir, young, 1);
        let present = |age, bytes, files| WindowsOldInspect::Present {
            age,
            stats: DirStats { bytes, files },
        };
        for (mt, expected) in [
            (now - young, present(Some(young), 0, 0)),
            (
                now - WINDOWS_OLD_MIN_AGE,
                present(Some(WINDOWS_OLD_MIN_AGE), 0, 0),
            ),
            (now + Duration::from_secs(60), present(None, 0, 0)),
            (now - exp, present(Some(exp), 4096, 2)),
        ] {
            let cfg = WindowsOldConfig {
                mtime_override: Some(mt),
                ..base.clone()
            };
            assert_eq!(inspect_windows_old_blocking(&cfg), expected);
        }
        let victim = tmp.create_dir("target");
        let link = tmp.join("young_link");
        mk_junction(&link, &victim);
        let lcfg = WindowsOldConfig {
            dir: Some(link.clone()),
            ..base
        };
        assert_eq!(
            inspect_windows_old_blocking(&lcfg),
            WindowsOldInspect::RefusedLink
        );
        let _ = std::fs::remove_dir(&link);
    }
}
