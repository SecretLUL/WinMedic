//! Windows Known Folder lookups via `SHGetKnownFolderPath` and `%TEMP%` validation.

use crate::utils::acl::{self, DirAccess, PinnedAppDir};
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
    // Win32 requires CoTaskMemFree even on failure.
    unsafe { CoTaskMemFree(path as *const std::ffi::c_void) };
    found
}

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

/// Legacy `%APPDATA%\WinMedic` path, kept only for uninstall cleanup.
pub fn legacy_app_data_dir() -> Option<PathBuf> {
    roaming_app_data().map(|dir| dir.join("WinMedic"))
}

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

/// Central runtime data directory (`%ProgramData%\WinMedic`), resolved via Known Folder API.
pub fn app_data_dir() -> PathBuf {
    program_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("WinMedic")
}

pub fn app_logs_dir() -> PathBuf {
    app_data_dir().join("logs")
}

pub fn app_reports_dir() -> PathBuf {
    app_data_dir().join("reports")
}

pub fn app_tmp_dir() -> PathBuf {
    app_data_dir().join("tmp")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AppDirMatch {
    Outside,
    Root(PathBuf),
    Subdir {
        root: PathBuf,
        sub: String,
        access: DirAccess,
    },
    NestedDisallowed,
}

pub(crate) fn classify_app_dir(dir: &Path) -> AppDirMatch {
    classify_app_dir_against(dir, &app_data_dir())
}

fn classify_app_dir_against(dir: &Path, app_root: &Path) -> AppDirMatch {
    let norm_root = normalize_for_compare(app_root);
    let norm_dir = normalize_for_compare(dir);
    if norm_dir == norm_root {
        return AppDirMatch::Root(app_root.to_path_buf());
    }
    let Some(rest) = norm_dir
        .strip_prefix(&norm_root)
        .and_then(|s| s.strip_prefix('\\'))
    else {
        return AppDirMatch::Outside;
    };
    if rest.is_empty() {
        return AppDirMatch::Root(app_root.to_path_buf());
    }
    if rest.contains('\\') {
        return AppDirMatch::NestedDisallowed;
    }
    let sub = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rest)
        .to_string();
    let access = if sub.eq_ignore_ascii_case("logs") || sub.eq_ignore_ascii_case("reports") {
        DirAccess::AdminWriteUsersRead
    } else {
        DirAccess::AdminOnly
    };
    AppDirMatch::Subdir {
        root: app_root.to_path_buf(),
        sub,
        access,
    }
}

pub fn open_app_dir(create: bool) -> std::io::Result<PinnedAppDir> {
    acl::open_app_dir_at(&app_data_dir(), None, DirAccess::AdminOnly, create, true)
}

pub fn open_app_tmp_dir() -> std::io::Result<PinnedAppDir> {
    acl::open_app_dir_at(
        &app_data_dir(),
        Some("tmp"),
        DirAccess::AdminOnly,
        true,
        true,
    )
}

pub fn open_app_logs_dir(create: bool) -> std::io::Result<PinnedAppDir> {
    acl::open_app_dir_at(
        &app_data_dir(),
        Some("logs"),
        DirAccess::AdminWriteUsersRead,
        create,
        true,
    )
}

pub fn open_app_reports_dir(create: bool) -> std::io::Result<PinnedAppDir> {
    acl::open_app_dir_at(
        &app_data_dir(),
        Some("reports"),
        DirAccess::AdminWriteUsersRead,
        create,
        true,
    )
}

pub fn validated_temp_dir() -> Option<PathBuf> {
    validate_temp_dir(&std::env::temp_dir())
}

/// Validates that `path` is safe to use as a temp directory (no system/other-user roots or links).
pub fn validate_temp_dir(path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let elevated = crate::utils::admin::is_admin();
    #[cfg(not(windows))]
    let elevated = false;
    validate_temp_dir_with(path, elevated, crate::utils::acl::is_admin_only_dir)
}

fn validate_temp_dir_with(
    path: &Path,
    elevated: bool,
    is_admin_only_dir: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if !path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return None;
    }
    let parent = path.parent()?;
    if parent == path || !fs_stats::reached_without_link(path) {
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
        if let Some((users_root, _)) = profile.rsplit_once('\\')
            && is_under_dir(&normalized, users_root)
            && !is_under_dir(&normalized, &profile)
        {
            return None;
        }
    }
    // Reject admin-only dirs directly so elevated cleanup cannot touch redirected system folders.
    #[cfg(windows)]
    if elevated && !is_windows_temp(&normalized) && is_admin_only_dir(&canonical) {
        return None;
    }
    #[cfg(not(windows))]
    let _ = (elevated, is_admin_only_dir);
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
    is_under_dir(rest.trim_start_matches('\\'), r"windows\temp")
}

fn is_forbidden_path(normalized_lower: &str) -> bool {
    if normalized_lower.len() <= 2 && normalized_lower.ends_with(':') {
        return true;
    }
    let Some((_, rest)) = normalized_lower.split_once(':') else {
        return true;
    };
    let rest = rest.trim_start_matches('\\');
    if rest.is_empty() || (is_under_dir(rest, "windows") && !is_under_dir(rest, r"windows\temp")) {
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

    #[cfg(windows)]
    #[test]
    fn validate_temp_dir_elevated_rejects_admin_only_dirs_and_allows_user_temp() {
        let dir = crate::utils::test_tmp::TempDir::new("known_folders_elevated_temp");
        let user_temp = dir.create_dir("user_temp");
        let top_level_admin_sim = dir.create_dir("AdminOnlyTopLevel");
        let nested_admin_sim = dir.create_dir(r"SharedParent\AdminOnlyNested");

        // Standard admin-only directory security descriptor (e.g. C:\inetpub,
        // C:\Recovery, or a locked-down subdir under a user-appendable parent).
        let admin_owner = acl::Account {
            sid: "S-1-5-32-544".to_string(),
            name: r"BUILTIN\Administrators".to_string(),
        };
        let admin_only_grants = vec![
            acl::Grant {
                account: acl::Account {
                    sid: "S-1-5-18".to_string(),
                    name: r"NT AUTHORITY\SYSTEM".to_string(),
                },
                mask: 0x001F_01FF,
                inherit_only: false,
            },
            acl::Grant {
                account: admin_owner.clone(),
                mask: 0x001F_01FF,
                inherit_only: false,
            },
            acl::Grant {
                account: acl::Account {
                    sid: "S-1-5-32-545".to_string(),
                    name: r"BUILTIN\Users".to_string(),
                },
                mask: 0x0012_00A9, // Read & Execute only
                inherit_only: false,
            },
        ];

        // Default C:\ DACL grants Authenticated Users FILE_APPEND_DATA (0x0004)
        // and inherit-only MODIFY — previously causing `admin_only_problem` to
        // reject C:\ as Part::Store and fail open for C:\<AdminDir>.
        let c_root_owner = acl::Account {
            sid: "S-1-5-18".to_string(),
            name: r"NT AUTHORITY\SYSTEM".to_string(),
        };
        let c_root_grants = vec![
            acl::Grant {
                account: c_root_owner.clone(),
                mask: 0x001F_01FF,
                inherit_only: false,
            },
            acl::Grant {
                account: admin_owner.clone(),
                mask: 0x001F_01FF,
                inherit_only: false,
            },
            acl::Grant {
                account: acl::Account {
                    sid: "S-1-5-11".to_string(),
                    name: r"NT AUTHORITY\Authenticated Users".to_string(),
                },
                mask: 0x0004, // FILE_APPEND_DATA
                inherit_only: false,
            },
            acl::Grant {
                account: acl::Account {
                    sid: "S-1-5-11".to_string(),
                    name: r"NT AUTHORITY\Authenticated Users".to_string(),
                },
                mask: 0x0013_01BF, // MODIFY (inherit-only)
                inherit_only: true,
            },
        ];
        // Confirm the parent alone WOULD fail `Part::Store`, while the
        // directory itself is strictly admin-only.
        assert!(
            acl::who_else_can_change(acl::Part::Store, &c_root_owner, Some(&c_root_grants))
                .is_some()
        );
        assert!(acl::is_admin_only_dir_security(
            &admin_owner,
            Some(&admin_only_grants)
        ));

        // 1. Top-level admin-only dir under C:\ is rejected when elevated.
        assert_eq!(
            validate_temp_dir_with(&top_level_admin_sim, true, |_| {
                acl::is_admin_only_dir_security(&admin_owner, Some(&admin_only_grants))
            }),
            None,
            "elevated validate_temp_dir must reject top-level admin-only dirs under C:\\"
        );

        // 2. Nested admin-only dir under a user-appendable parent is rejected when elevated.
        let mut user_appendable_parent_grants = admin_only_grants.clone();
        user_appendable_parent_grants.push(acl::Grant {
            account: acl::Account {
                sid: "S-1-5-32-545".to_string(),
                name: r"BUILTIN\Users".to_string(),
            },
            mask: 0x0006, // FILE_WRITE_DATA | FILE_APPEND_DATA
            inherit_only: false,
        });
        assert!(
            acl::who_else_can_change(
                acl::Part::Store,
                &admin_owner,
                Some(&user_appendable_parent_grants)
            )
            .is_some()
        );
        assert_eq!(
            validate_temp_dir_with(&nested_admin_sim, true, |_| {
                acl::is_admin_only_dir_security(&admin_owner, Some(&admin_only_grants))
            }),
            None,
            "elevated validate_temp_dir must reject nested admin-only dirs under user-appendable parents"
        );

        // 3. Normal user-writable temp dir is still allowed when elevated,
        //    using the real Win32 `acl::is_admin_only_dir` check.
        assert!(
            validate_temp_dir_with(&user_temp, true, acl::is_admin_only_dir).is_some(),
            "normal user-writable temp dir must remain allowed when elevated"
        );

        // 4. `C:\Windows\Temp` remains exempt (handled separately by StorageModule).
        let win_temp = crate::utils::cmd::windows_root().join("Temp");
        if win_temp.is_dir() && fs_stats::reached_without_link(&win_temp) {
            assert!(
                validate_temp_dir_with(&win_temp, true, |_| true).is_some(),
                "Windows\\Temp must remain exempted from the elevated admin-only rejection"
            );
        }
    }

    #[test]
    fn app_data_paths_live_under_program_data_and_classify_access_policies() {
        let root = app_data_dir();
        assert!(root.ends_with("WinMedic"), "{}", root.display());
        assert_eq!(app_logs_dir(), root.join("logs"));
        assert_eq!(app_reports_dir(), root.join("reports"));
        assert_eq!(app_tmp_dir(), root.join("tmp"));

        let fake_root = Path::new(r"C:\ProgramData\WinMedic");
        assert_eq!(
            classify_app_dir_against(Path::new(r"c:\programdata\winmedic\"), fake_root),
            AppDirMatch::Root(fake_root.to_path_buf())
        );
        assert_eq!(
            classify_app_dir_against(Path::new(r"C:\ProgramData\WinMedic\logs"), fake_root),
            AppDirMatch::Subdir {
                root: fake_root.to_path_buf(),
                sub: "logs".to_string(),
                access: DirAccess::AdminWriteUsersRead,
            }
        );
        assert_eq!(
            classify_app_dir_against(Path::new(r"C:\ProgramData\WinMedic\reports"), fake_root),
            AppDirMatch::Subdir {
                root: fake_root.to_path_buf(),
                sub: "reports".to_string(),
                access: DirAccess::AdminWriteUsersRead,
            }
        );
        assert_eq!(
            classify_app_dir_against(Path::new(r"C:\ProgramData\WinMedic\tmp"), fake_root),
            AppDirMatch::Subdir {
                root: fake_root.to_path_buf(),
                sub: "tmp".to_string(),
                access: DirAccess::AdminOnly,
            }
        );
        assert_eq!(
            classify_app_dir_against(Path::new(r"C:\ProgramData\WinMedic\a\b"), fake_root),
            AppDirMatch::NestedDisallowed
        );
        assert_eq!(
            classify_app_dir_against(
                Path::new(r"C:\Users\Bob\AppData\Roaming\WinMedic"),
                fake_root
            ),
            AppDirMatch::Outside
        );
    }
}
