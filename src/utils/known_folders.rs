//! Safe Windows Known Folder lookups and `%TEMP%` validation.
//!
//! Environment variables (`%LOCALAPPDATA%`, `%APPDATA%`, `%USERPROFILE%`,
//! `%TEMP%`) can be modified by unprivileged processes or misconfigured to
//! point at system roots. These helpers query Windows' Known Folder API
//! (`SHGetKnownFolderPath`) directly and validate temporary directories
//! before elevated cleanup or file writes touch them.

use crate::utils::fs_stats;
use std::path::{Path, PathBuf};

#[cfg(windows)]
fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    let mut path: *mut u16 = std::ptr::null_mut();
    let status = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
    let found = (status >= 0 && !path.is_null()).then(|| {
        let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, len)
        }))
    });
    // Freed even after a failure, as the Win32 documentation requires.
    unsafe { CoTaskMemFree(path as *const std::ffi::c_void) };
    found
}

/// `%LOCALAPPDATA%` (`FOLDERID_LocalAppData`), asked directly from Windows.
pub fn local_app_data() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
    }
    #[cfg(not(windows))]
    {
        dirs::data_local_dir()
    }
}

/// `%APPDATA%` (`FOLDERID_RoamingAppData`), asked directly from Windows.
pub fn roaming_app_data() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_RoamingAppData)
    }
    #[cfg(not(windows))]
    {
        dirs::data_dir()
    }
}

/// `%USERPROFILE%` (`FOLDERID_Profile`), asked directly from Windows.
pub fn user_profile() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Profile)
    }
    #[cfg(not(windows))]
    {
        dirs::home_dir()
    }
}

/// `%ProgramData%` (`FOLDERID_ProgramData`), asked directly from Windows.
pub fn program_data() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData)
    }
    #[cfg(not(windows))]
    {
        Some(PathBuf::from(r"C:\ProgramData"))
    }
}

/// Return the current temporary directory only if it passes safety checks
/// against system roots, profile roots, and reparse points.
pub fn validated_temp_dir() -> Option<PathBuf> {
    let candidate = std::env::temp_dir();
    validate_temp_dir(&candidate)
}

/// Validate that `path` is safe to treat as a temp directory for scanning or
/// cleanup: absolute, no `..` or `.` components, not a drive root, not a
/// Windows system directory/subtree or user profile root/other-user subtree,
/// and not reached through a symlink or directory junction.
///
/// Canonicalizes the directory (resolving `/` vs `\`, duplicate separators, and
/// 8.3 short names such as `PROGRA~1`) before checking forbidden subtrees,
/// failing closed if the path cannot be canonicalized.
pub fn validate_temp_dir(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return None;
    }
    // Drive roots (e.g. `C:\`) have no parent.
    let parent = path.parent()?;
    if parent == path {
        return None;
    }
    if !fs_stats::reached_without_link(path) {
        return None;
    }
    // Canonicalize to eliminate `/`, `\\`, and 8.3 short names (`PROGRA~1`).
    let canonical = crate::utils::acl::plain(&std::fs::canonicalize(path).ok()?);
    if !canonical.is_dir() {
        return None;
    }
    let normalized = normalize_for_compare(&canonical);
    if is_forbidden_path(&normalized) {
        return None;
    }
    if let Some(win_root) = canonical_or_normalized(&crate::utils::cmd::windows_root())
        && is_under_dir(&normalized, &win_root)
        && !is_under_dir(&normalized, &format!("{win_root}\\temp"))
    {
        return None;
    }
    if let Some(pd) = program_data().and_then(|p| canonical_or_normalized(&p))
        && is_under_dir(&normalized, &pd)
    {
        return None;
    }
    if let Some(profile) = user_profile().and_then(|p| canonical_or_normalized(&p)) {
        if normalized == profile {
            return None;
        }
        // Block other users' profile trees (`<drive>:\users\<other>`).
        if let Some((users_root, _)) = profile.rsplit_once('\\')
            && is_under_dir(&normalized, users_root)
            && !is_under_dir(&normalized, &profile)
        {
            return None;
        }
    }
    // When running elevated, a user's `%TEMP%` must never point to an
    // admin-only system folder (`C:\Windows\Temp` is added separately).
    #[cfg(windows)]
    if crate::utils::admin::is_admin()
        && !is_windows_temp(&normalized)
        && crate::utils::acl::admin_only_problem(&canonical).is_none()
    {
        return None;
    }
    Some(canonical)
}

fn canonical_or_normalized(path: &Path) -> Option<String> {
    let resolved = std::fs::canonicalize(path)
        .map(|p| crate::utils::acl::plain(&p))
        .unwrap_or_else(|_| path.to_path_buf());
    let norm = normalize_for_compare(&resolved);
    (!norm.is_empty()).then_some(norm)
}

fn normalize_for_compare(path: &Path) -> String {
    let raw = crate::utils::acl::plain(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch == '\\' {
            if !prev_sep {
                collapsed.push('\\');
                prev_sep = true;
            }
        } else {
            collapsed.push(ch);
            prev_sep = false;
        }
    }
    collapsed.trim_end_matches('\\').to_string()
}

fn is_under_dir(candidate_lower: &str, dir_lower: &str) -> bool {
    candidate_lower == dir_lower
        || candidate_lower
            .strip_prefix(dir_lower)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(windows)]
fn is_windows_temp(normalized_lower: &str) -> bool {
    let Some((_, rest)) = normalized_lower.split_once(':') else {
        return false;
    };
    let rest = rest.trim_start_matches('\\');
    is_under_dir(rest, r"windows\temp")
}

fn is_forbidden_path(normalized_lower: &str) -> bool {
    // Drive root like `c:` after trimming trailing backslash.
    if normalized_lower.len() <= 2 && normalized_lower.ends_with(':') {
        return true;
    }
    let Some((_, rest)) = normalized_lower.split_once(':') else {
        return true;
    };
    let rest = rest.trim_start_matches('\\');
    if rest.is_empty() {
        return true;
    }
    // Block all of `Windows\*` except `Windows\Temp` (and its children).
    if is_under_dir(rest, "windows") && !is_under_dir(rest, r"windows\temp") {
        return true;
    }
    is_under_dir(rest, "program files")
        || is_under_dir(rest, "program files (x86)")
        || is_under_dir(rest, "programdata")
        || rest == "users"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn known_folders_return_absolute_paths() {
        for folder in [
            local_app_data(),
            roaming_app_data(),
            user_profile(),
            program_data(),
        ] {
            let path = folder.expect("Windows knows standard folders");
            assert!(path.is_absolute(), "{}", path.display());
        }
    }

    #[test]
    fn validate_temp_dir_rejects_system_roots_subtrees_and_bypasses() {
        for unsafe_path in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\.",
            r"C:\Windows\System32",
            r"C:/Windows/System32",
            r"C:\Windows\\System32",
            r"C:\Windows\System32\drivers",
            r"C:\Program Files",
            r"C:\Program Files\Common Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\ProgramData\Microsoft",
            r"C:\Users",
            r"C:\PROGRA~1",
            r"relative\temp",
            r"C:\Users\Bob\..\Windows",
        ] {
            assert_eq!(
                validate_temp_dir(Path::new(unsafe_path)),
                None,
                "{unsafe_path} must be rejected"
            );
        }
        if let Some(profile) = user_profile() {
            assert_eq!(
                validate_temp_dir(&profile),
                None,
                "user profile root must be rejected"
            );
        }
    }

    #[test]
    fn validate_temp_dir_accepts_normal_temp_dir() {
        assert!(validated_temp_dir().is_some());
    }
}
