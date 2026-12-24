//! Anchored folder-permissions (SDDL) backup validation and handle-pinned
//! non-recursive restoration.
//!
//! Real OS ACL mutations stay strictly behind [`FolderAclRestorer`]. Tests and
//! sandboxed [`crate::safety::reg_backup::RegBackupManager`] instances default
//! to [`InertFolderAclRestorer`] so unit tests never touch real system folders.

use crate::utils::acl;
use std::path::{Component, Path};

/// Parsed and validated payload of an anchored `.sddl.txt` folder-permissions
/// backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAclBackup {
    pub target_path: String,
    pub sddl: String,
}

/// Inert-by-default seam for applying a verified SDDL security descriptor back
/// onto a target directory (non-recursively).
pub trait FolderAclRestorer: Send + Sync {
    fn restore_sddl(&self, target_dir: &Path, sddl: &str) -> Result<(), String>;
}

/// Fail-closed default restorer used by sandboxed managers and tests so a test
/// can never mutate host folder permissions.
#[derive(Debug, Default, Clone, Copy)]
pub struct InertFolderAclRestorer;

impl FolderAclRestorer for InertFolderAclRestorer {
    fn restore_sddl(&self, target_dir: &Path, _sddl: &str) -> Result<(), String> {
        Err(format!(
            "inert ACL restorer refused to modify permissions on {}",
            target_dir.display()
        ))
    }
}

/// Production Win32 folder ACL restorer.
///
/// Pins the target directory without following reparse points (via
/// [`acl::pin_dir`]), validates the SDDL in memory, enables `SeRestorePrivilege`
/// and `SeTakeOwnershipPrivilege` when available, opens a verified non-following
/// handle to the pinned directory, and applies the owner and DACL with
/// `SetKernelObjectSecurity` in O(1) without propagating inheritable ACEs to
/// child files or subdirectories.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FolderAclRestorer;

impl FolderAclRestorer for Win32FolderAclRestorer {
    fn restore_sddl(&self, target_dir: &Path, sddl: &str) -> Result<(), String> {
        let normalized = validate_folder_target_path(&target_dir.to_string_lossy())?;
        validate_sddl_string(sddl)?;
        apply_sddl_win32(Path::new(&normalized), sddl)
    }
}

/// Normalize a local folder path for case-insensitive comparison: keep trailing
/// `\` on drive roots (`C:\`), strip trailing `\` on deeper directories.
pub(crate) fn normalize_folder_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() > 3 {
        trimmed.trim_end_matches('\\').to_string()
    } else {
        trimmed.to_string()
    }
}

/// Validate that `raw` is a safe, rooted local drive directory path (`C:\` or
/// `C:\Windows`), rejecting relative paths, traversal (`..` / `.`), UNC paths,
/// verbatim device prefixes (`\\?\`, `\\.\`), control characters, wildcards,
/// forward slashes, and NTFS Alternate Data Stream colons.
pub fn validate_folder_target_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(
            "Folder target path must not be empty or have leading/trailing whitespace.".to_string(),
        );
    }
    if raw.chars().any(|c| c.is_control() || c == '/') {
        return Err("Folder target path contains invalid control or slash characters.".to_string());
    }
    if raw.starts_with(r"\\") {
        return Err(
            "Folder target path must be a local drive path, not a UNC or device path.".to_string(),
        );
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(
            "Folder target path must be a rooted local drive path such as C:\\Windows.".to_string(),
        );
    }
    let rest = &raw[3..];
    if rest
        .chars()
        .any(|c| matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err("Folder target path contains invalid NTFS path characters.".to_string());
    }
    if rest.contains(r"\\") {
        return Err("Folder target path must not contain empty path segments.".to_string());
    }

    let normalized = normalize_folder_path(raw);
    let mut seen_prefix = false;
    let mut seen_root = false;
    for component in Path::new(&normalized).components() {
        match component {
            Component::Prefix(_) => seen_prefix = true,
            Component::RootDir => seen_root = true,
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if seg_str.ends_with('.') || seg_str.ends_with(' ') {
                    return Err(
                        "Folder target path contains an invalid trailing dot or space segment."
                            .to_string(),
                    );
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(
                    "Folder target path must not contain relative '.' or '..' segments."
                        .to_string(),
                );
            }
        }
    }
    if !seen_prefix || !seen_root {
        return Err(
            "Folder target path must include a drive prefix and root directory.".to_string(),
        );
    }
    Ok(normalized)
}

/// Validate that `sddl` is a syntactically valid Windows SDDL string containing
/// an owner and/or DACL and no SACL (`S:`).
pub fn validate_sddl_string(sddl: &str) -> Result<(), String> {
    if sddl.is_empty() || sddl.trim() != sddl {
        return Err("SDDL must not be empty or have leading/trailing whitespace.".to_string());
    }
    if sddl.chars().any(char::is_control) {
        return Err("SDDL contains control characters.".to_string());
    }
    validate_sddl_platform(sddl)
}

#[cfg(windows)]
fn validate_sddl_platform(sddl: &str) -> Result<(), String> {
    let parsed = ParsedWin32SecurityDescriptor::from_sddl(sddl)?;
    if parsed.sacl_present {
        return Err("SDDL must not contain a SACL section.".to_string());
    }
    if !parsed.owner_present && !parsed.dacl_present {
        return Err("SDDL contains neither an owner nor a DACL.".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn validate_sddl_platform(sddl: &str) -> Result<(), String> {
    if !sddl.starts_with("O:") && !sddl.starts_with("D:") {
        return Err("SDDL must start with an owner (O:) or DACL (D:) section.".to_string());
    }
    if sddl.contains("S:") {
        return Err("SDDL must not contain a SACL section.".to_string());
    }
    Ok(())
}

/// Validate and parse the raw bytes of an anchored `.sddl.txt` backup file,
/// ensuring it is valid UTF-8 with no NUL bytes, its `# Path:` header matches
/// `expected_target_path` from the anchor, and it contains exactly one valid
/// `SDDL=` entry.
pub fn parse_and_validate_sddl_backup(
    bytes: &[u8],
    expected_target_path: &str,
) -> Result<ParsedAclBackup, String> {
    let expected = validate_folder_target_path(expected_target_path)?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "ACL backup file is not valid UTF-8 text.".to_string())?;
    if text.contains('\0') {
        return Err("ACL backup file contains a NUL character.".to_string());
    }

    let mut header_path: Option<String> = None;
    let mut sddl: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(path_val) = line.strip_prefix("# Path:") {
            let parsed = validate_folder_target_path(path_val.trim())?;
            if let Some(prev) = &header_path
                && !prev.eq_ignore_ascii_case(&parsed)
            {
                return Err("ACL backup file contains conflicting # Path headers.".to_string());
            }
            header_path = Some(parsed);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(sddl_val) = line.strip_prefix("SDDL=") {
            if sddl.is_some() {
                return Err("ACL backup file contains multiple SDDL entries.".to_string());
            }
            validate_sddl_string(sddl_val)?;
            sddl = Some(sddl_val.to_string());
            continue;
        }
        return Err(format!(
            "ACL backup file contains an unexpected line: '{line}'."
        ));
    }

    let Some(header_path) = header_path else {
        return Err("ACL backup file is missing its # Path header.".to_string());
    };
    if !header_path.eq_ignore_ascii_case(&expected) {
        return Err(format!(
            "ACL backup targets '{header_path}', which does not match anchored folder '{expected}'."
        ));
    }
    let Some(sddl) = sddl else {
        return Err("ACL backup file is missing its SDDL= entry.".to_string());
    };

    Ok(ParsedAclBackup {
        target_path: expected,
        sddl,
    })
}

#[cfg(windows)]
struct LocalFreeGuard(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct ParsedWin32SecurityDescriptor {
    guard: LocalFreeGuard,
    owner_present: bool,
    dacl_present: bool,
    sacl_present: bool,
}

#[cfg(windows)]
impl ParsedWin32SecurityDescriptor {
    fn raw(&self) -> windows_sys::Win32::Security::PSECURITY_DESCRIPTOR {
        self.guard.0
    }

    fn from_sddl(sddl: &str) -> Result<Self, String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            ACL, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetSecurityDescriptorSacl,
            PSECURITY_DESCRIPTOR, PSID,
        };

        let wide: Vec<u16> = std::ffi::OsStr::new(sddl)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            let err = std::io::Error::last_os_error();
            return Err(format!("SDDL could not be parsed ({err})."));
        }
        let guard = LocalFreeGuard(sd);

        let mut owner: PSID = std::ptr::null_mut();
        let mut owner_defaulted = 0;
        if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted) } == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("SDDL owner could not be read ({err})."));
        }

        let mut dacl_present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0;
        if unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        } == 0
        {
            let err = std::io::Error::last_os_error();
            return Err(format!("SDDL DACL could not be read ({err})."));
        }

        let mut sacl_present = 0;
        let mut sacl: *mut ACL = std::ptr::null_mut();
        let mut sacl_defaulted = 0;
        if unsafe {
            GetSecurityDescriptorSacl(sd, &mut sacl_present, &mut sacl, &mut sacl_defaulted)
        } == 0
        {
            let err = std::io::Error::last_os_error();
            return Err(format!("SDDL SACL could not be read ({err})."));
        }

        Ok(Self {
            guard,
            owner_present: !owner.is_null(),
            dacl_present: dacl_present != 0,
            sacl_present: sacl_present != 0,
        })
    }
}

#[cfg(windows)]
fn enable_process_privilege(name: &str) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let wide: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return;
    }
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) } != 0 {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe {
            AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        }
    }
    unsafe {
        CloseHandle(token);
    }
}

#[cfg(windows)]
fn apply_sddl_win32(target_dir: &Path, sddl: &str) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SetKernelObjectSecurity,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };

    let parsed = ParsedWin32SecurityDescriptor::from_sddl(sddl)?;
    if parsed.sacl_present {
        return Err("Refused to apply SDDL containing a SACL section.".to_string());
    }

    // Pin target_dir (and reject any reparse point on target_dir or any
    // ancestor) BEFORE opening a security-writing handle.
    let pinned =
        acl::pin_dir(target_dir, false, acl::DirAccess::AdminOnly, false).map_err(|e| {
            format!(
                "Target folder {} failed safety validation ({e}).",
                target_dir.display()
            )
        })?;

    // Enable restore & take-ownership privileges when elevated so restoring
    // owner/DACL on TrustedInstaller-owned system folders succeeds.
    enable_process_privilege("SeRestorePrivilege");
    enable_process_privilege("SeTakeOwnershipPrivilege");

    let mut security_info = 0u32;
    let mut access_mask = READ_CONTROL | FILE_READ_ATTRIBUTES;
    if parsed.dacl_present {
        security_info |= DACL_SECURITY_INFORMATION;
        access_mask |= WRITE_DAC;
    }
    if parsed.owner_present {
        security_info |= OWNER_SECURITY_INFORMATION;
        access_mask |= WRITE_OWNER;
    }
    if security_info == 0 {
        return Err("SDDL contains neither an owner nor a DACL to restore.".to_string());
    }

    let handle = std::fs::OpenOptions::new()
        .access_mode(access_mask)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(pinned.path())
        .map_err(|e| {
            format!(
                "Could not open {} to restore permissions ({e}).",
                pinned.path().display()
            )
        })?;
    let meta = handle.metadata().map_err(|e| {
        format!(
            "Could not inspect {} handle metadata ({e}).",
            pinned.path().display()
        )
    })?;
    if acl::is_reparse_metadata(&meta) || !meta.is_dir() {
        return Err(format!(
            "{} is a link, junction, or non-directory.",
            pinned.path().display()
        ));
    }
    let final_path = acl::final_path_of_file(&handle).map_err(|e| {
        format!(
            "Could not verify final path of {} ({e}).",
            pinned.path().display()
        )
    })?;
    if !acl::same_final_path(pinned.path(), &final_path) {
        return Err(format!(
            "{} resolved unexpectedly to {} through a link or junction.",
            pinned.path().display(),
            final_path.display()
        ));
    }

    // `SetKernelObjectSecurity` writes the exact security descriptor (including
    // `SE_DACL_PROTECTED` when present) directly to the directory kernel object
    // in O(1) without propagating inheritable ACEs to child files/folders.
    let ok =
        unsafe { SetKernelObjectSecurity(handle.as_raw_handle(), security_info, parsed.raw()) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "Could not apply saved permissions to {} ({err}).",
            pinned.path().display()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_sddl_win32(_target_dir: &Path, _sddl: &str) -> Result<(), String> {
    Err("Restoring Windows folder permissions is only supported on Windows.".to_string())
}
