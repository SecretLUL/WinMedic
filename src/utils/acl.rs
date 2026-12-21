//! Who besides the administrators can change a file, a folder or a registry
//! key.
//!
//! WinMedic runs elevated, and in a few places it acts on something that a
//! standard account could have put there or swapped: the copy of
//! winmedic.exe an update replaces or a removal deletes, the folder registry
//! backups are written into, and the key that records each backup. These
//! must be changeable by Administrators, SYSTEM and TrustedInstaller only,
//! like everything under Program Files, or acting on them hands their rights
//! to whoever can change them.

use std::path::{Path, PathBuf};

/// What a path component or a registry key is, which decides the rights that
/// let someone change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The file itself: whoever can write it, or remove it so that another
    /// file takes its place, decides what it holds.
    File,
    /// A folder on the way to it: whoever can remove or rename it, or an
    /// entry in it, can put a folder of their own in its place.
    Folder,
    /// The drive's root. Everyone signed in may create folders in `C:\`,
    /// which replaces nothing that is there.
    Root,
    /// A folder WinMedic writes files into or the immediate parent directory of
    /// a verified executable: whoever can add files or subdirectories there
    /// (or grant write access to new files via inherit-only ACEs) can race
    /// in-place updates or plant sibling DLL/config/`.local` files.
    Store,
    /// A registry key: whoever can set a value in it, add a key below it or
    /// remove it decides what WinMedic reads from it.
    Key,
}

/// An account, as its string SID and, for messages, its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub sid: String,
    pub name: String,
}

/// One entry of a permission list that allows something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub account: Account,
    /// The rights it allows.
    pub mask: u32,
    /// Whether it only passes on to what is created inside: such an entry
    /// gives nothing on the folder itself.
    pub inherit_only: bool,
}

const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
/// On a folder: `FILE_ADD_FILE`.
const FILE_WRITE_DATA: u32 = 0x0002;
/// On a folder: `FILE_ADD_SUBDIRECTORY`.
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_DELETE_CHILD: u32 = 0x0040;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0004;
const KEY_CREATE_LINK: u32 = 0x0020;

/// The rights that let someone change what `part` is: rewrite the file,
/// remove or rename it or a folder on its path so that another takes its
/// place, or rewrite its permissions to allow either.
fn change_rights(part: Part) -> u32 {
    let anything = WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    match part {
        Part::File => anything | DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE,
        Part::Folder => anything | DELETE | FILE_DELETE_CHILD,
        Part::Root => anything | FILE_DELETE_CHILD,
        Part::Store => {
            anything
                | DELETE
                | FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_DELETE_CHILD
                | GENERIC_WRITE
        }
        Part::Key => {
            anything | DELETE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | GENERIC_WRITE
        }
    }
}

pub(crate) const SYSTEM_SID: &str = "S-1-5-18";
pub(crate) const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub(crate) const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const SYSTEM: &str = SYSTEM_SID;
const ADMINISTRATORS: &str = ADMINISTRATORS_SID;
const TRUSTED_INSTALLER: &str = TRUSTED_INSTALLER_SID;
/// CREATOR OWNER, CREATOR GROUP and OWNER RIGHTS: placeholders that no
/// account signs in as. OWNER RIGHTS stands for the owner, who is checked on
/// their own.
const PLACEHOLDERS: [&str; 3] = ["S-1-3-0", "S-1-3-1", "S-1-3-4"];

fn is_trusted(sid: &str) -> bool {
    matches!(sid, SYSTEM | ADMINISTRATORS | TRUSTED_INSTALLER) || PLACEHOLDERS.contains(&sid)
}

pub(crate) fn is_trusted_sid(sid: &str) -> bool {
    is_trusted(sid)
}

pub(crate) fn part_change_rights(part: Part) -> u32 {
    change_rights(part)
}

/// One allow ACE on a directory, including whether it was inherited from a
/// parent folder (`INHERITED_ACE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirGrant {
    pub grant: Grant,
    pub inherited: bool,
}

/// Read-only security snapshot of a single directory (opened without following
/// reparse points).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirSecurity {
    pub exists: bool,
    pub is_dir: bool,
    pub is_reparse_point: bool,
    pub owner: Option<Account>,
    pub grants: Option<Vec<DirGrant>>,
    pub sddl: Option<String>,
}

impl DirSecurity {
    pub fn missing() -> Self {
        Self {
            exists: false,
            is_dir: false,
            is_reparse_point: false,
            owner: None,
            grants: None,
            sddl: None,
        }
    }
}

/// Who, besides Administrators, SYSTEM and TrustedInstaller, can change a
/// `part` that `owner` owns and `grants` give rights to; `grants` is `None`
/// for a missing permission list, which lets everyone do anything. The owner
/// counts, since an owner can always rewrite the permissions.
pub fn who_else_can_change(
    part: Part,
    owner: &Account,
    grants: Option<&[Grant]>,
) -> Option<String> {
    if !is_trusted(&owner.sid) {
        return Some(owner.name.clone());
    }
    let Some(grants) = grants else {
        return Some("Everyone".to_string());
    };
    grants
        .iter()
        .find(|grant| {
            (!grant.inherit_only || part == Part::Store)
                && grant.mask & change_rights(part) != 0
                && !is_trusted(&grant.account.sid)
        })
        .map(|grant| grant.account.name.clone())
}

/// Whether a directory with `owner` and `grants` is changeable only by
/// Administrators, SYSTEM, and TrustedInstaller.
///
/// Evaluates effective rights on the directory itself (`Part::Store` rights
/// without `INHERIT_ONLY_ACE` entries): an inherit-only ACE grants no access
/// on the directory object itself, so it does not make an otherwise
/// admin-only directory writable by non-administrators.
pub fn is_admin_only_dir_security(owner: &Account, grants: Option<&[Grant]>) -> bool {
    if !is_trusted(&owner.sid) {
        return false;
    }
    let Some(grants) = grants else {
        return false;
    };
    !grants.iter().any(|grant| {
        !grant.inherit_only
            && grant.mask & change_rights(Part::Store) != 0
            && !is_trusted(&grant.account.sid)
    })
}

/// `path` and every folder above it, with what each one is; the drive's root
/// comes last.
///
/// The immediate parent folder of the file is classified as [`Part::Store`] so
/// non-admin `FILE_ADD_FILE` (`WD`), `FILE_ADD_SUBDIRECTORY` (`AD`),
/// `GENERIC_WRITE`, and inherit-only write grants are rejected there (e.g.
/// `C:\ProgramData\WinMedic` inheriting `C:\ProgramData`'s `Users:(CI)(WD,AD)`
/// DACL). Higher ancestors stay [`Part::Folder`] (and the drive root
/// [`Part::Root`]) so legitimate admin-only subdirectories beneath
/// `C:\ProgramData` or `C:\` (such as a locked-down
/// `C:\ProgramData\chocolatey\bin`) remain valid.
fn path_chain(path: &Path) -> Vec<(PathBuf, Part)> {
    let mut chain = vec![(path.to_path_buf(), Part::File)];
    let mut folder = path.parent();
    let mut direct_parent = true;
    while let Some(dir) = folder {
        folder = dir.parent();
        let part = if direct_parent {
            direct_parent = false;
            Part::Store
        } else if folder.is_some() {
            Part::Folder
        } else {
            Part::Root
        };
        chain.push((dir.to_path_buf(), part));
    }
    chain
}

/// `path` without the `\\?\` that `canonicalize` puts in front, for messages
/// and for the functions that do not take it.
pub(crate) fn plain(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(local) = text.strip_prefix(r"\\?\") {
        PathBuf::from(local)
    } else {
        path.to_path_buf()
    }
}

/// What keeps the file at `path` from being changeable by administrators
/// only: who else can change it or a folder above it, any untrusted reparse
/// point (symlink or junction) along the way, or that it is not on a fixed
/// drive of this PC. `None` when nothing does.
///
/// `path` is checked as written and as it resolves; failing to resolve fails
/// closed. Every component is opened without following reparse points so a
/// user-owned junction cannot hide behind an admin-only target's permissions.
/// An admin-owned symlink inside an admin-only folder (such as WinGet's
/// `--scope machine` `C:\Program Files\WinGet\Links\winmedic.exe`) is allowed
/// when both the link itself (and every folder above it) and its canonical
/// target (and every folder above it, with no remaining reparse points) are
/// changeable by administrators only.
pub fn admin_only_problem(path: &Path) -> Option<String> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => plain(&resolved),
        Err(e) => {
            return Some(format!("{} could not be resolved ({e})", path.display()));
        }
    };
    let raw = plain(path);
    let mut ways: Vec<(PathBuf, bool)> = Vec::with_capacity(2);
    if !raw
        .to_string_lossy()
        .eq_ignore_ascii_case(&resolved.to_string_lossy())
    {
        ways.push((raw, false));
    }
    ways.push((resolved, true));

    for (way, is_canonical) in &ways {
        let chain = path_chain(way);
        if let Some((root, _)) = chain.last()
            && !on_fixed_drive(root)
        {
            return Some(format!(
                "{} is not on a fixed drive of this PC",
                way.display()
            ));
        }
        // Walk from drive root down to the file so an untrusted component or
        // reparse point is rejected before anything beneath it is opened.
        for (item, part) in chain.iter().rev() {
            match inspect_component(item) {
                Ok(ComponentInspection::ReparsePoint(owner, grants)) => {
                    if let Some(problem) = check_component_security(
                        item,
                        *part,
                        true,
                        *is_canonical,
                        &owner,
                        grants.as_deref(),
                    ) {
                        return Some(problem);
                    }
                }
                Ok(ComponentInspection::Security(owner, grants)) => {
                    if let Some(problem) = check_component_security(
                        item,
                        *part,
                        false,
                        *is_canonical,
                        &owner,
                        grants.as_deref(),
                    ) {
                        return Some(problem);
                    }
                }
                Err(e) => {
                    return Some(format!(
                        "the permissions of {} could not be read ({e})",
                        item.display()
                    ));
                }
            }
        }
    }
    None
}

/// Whether the directory at `dir` is changeable only by Administrators,
/// SYSTEM, and TrustedInstaller (failing closed on reparse points or
/// unreadable permissions).
///
/// Unlike [`admin_only_problem`] — which validates an executable file and
/// treats its immediate parent as [`Part::Store`] — this inspects the
/// directory object itself without following reparse points. A top-level
/// admin-only directory directly under `C:\` (such as `C:\inetpub` or
/// `C:\Recovery`) or a nested admin-only directory under a user-appendable
/// parent is therefore still recognized as admin-only even though its parent
/// grants non-admins `FILE_APPEND_DATA` or inherit-only `MODIFY`.
pub fn is_admin_only_dir(dir: &Path) -> bool {
    match inspect_component(dir) {
        Ok(ComponentInspection::Security(owner, grants)) => {
            is_admin_only_dir_security(&owner, grants.as_deref())
        }
        // Fail closed: reparse points or unreadable security descriptors must
        // never be treated as user-writable when guarding elevated cleanup.
        Ok(ComponentInspection::ReparsePoint(_, _)) | Err(_) => true,
    }
}

/// Evaluate whether a single inspected path component is acceptable.
///
/// Reparse points are never accepted on the canonicalized target path. On the
/// uncanonicalized caller path, a reparse point is accepted only when the
/// reparse point object itself is strictly owned and writable by
/// Administrators, SYSTEM, or TrustedInstaller (checked alongside every parent
/// directory and the canonical target).
fn check_component_security(
    item: &Path,
    part: Part,
    is_reparse_point: bool,
    is_canonical_path: bool,
    owner: &Account,
    grants: Option<&[Grant]>,
) -> Option<String> {
    if is_reparse_point && is_canonical_path {
        return Some(format!("{} is a link or junction", item.display()));
    }
    if let Some(who) = who_else_can_change(part, owner, grants) {
        if is_reparse_point {
            return Some(format!(
                "{who} can change {} (link or junction)",
                item.display()
            ));
        }
        return Some(format!("{who} can change {}", item.display()));
    }
    None
}

/// SDDL for directories that only `SYSTEM` and `BUILTIN\Administrators` may
/// access or modify, owned by Administrators with inheritance from parent
/// directories blocked (`D:P`).
#[cfg(windows)]
pub const SDDL_ADMIN_ONLY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// SDDL for WinMedic log and report directories: owned by Administrators with
/// inheritance blocked (`D:P`), `SYSTEM` and `BUILTIN\Administrators` Full
/// Control, and `BUILTIN\Users` Read & Execute only (`FRFX`) so unelevated
/// File Explorer or a browser can inspect logs and exported HTML reports while
/// non-admins remain completely unable to write, delete, or plant links.
#[cfg(windows)]
pub const SDDL_ADMIN_WRITE_USERS_READ: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

/// Access policy applied when creating a directory inside `%ProgramData%\WinMedic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAccess {
    /// `SYSTEM` + `Administrators` Full Control only, protected DACL.
    AdminOnly,
    /// `SYSTEM` + `Administrators` Full Control, `Users` Read-Only (`FRFX`),
    /// protected DACL.
    AdminWriteUsersRead,
}

impl DirAccess {
    #[cfg(windows)]
    fn sddl(self) -> &'static str {
        match self {
            Self::AdminOnly => SDDL_ADMIN_ONLY,
            Self::AdminWriteUsersRead => SDDL_ADMIN_WRITE_USERS_READ,
        }
    }
}

/// Pinned handle(s) keeping `%ProgramData%\WinMedic` (and an optional child
/// directory such as `tmp`, `logs`, `reports`, `backups`, or `staging`) open
/// without `FILE_SHARE_DELETE` after reparse-point and ACL verification.
#[derive(Debug)]
pub struct PinnedAppDir {
    _root: std::fs::File,
    _child: Option<std::fs::File>,
    path: PathBuf,
}

impl PinnedAppDir {
    /// Verified canonical path of the pinned target directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Central gatekeeper for WinMedic's `%ProgramData%\WinMedic` tree (and its
/// immediate subdirectories such as `tmp`, `logs`, `reports`, `backups`, and
/// `staging`).
///
/// - When `create` is `true` and `root` does not exist: creates `root` directly
///   with a protected admin-only DACL (`SYSTEM` + `Administrators` Full
///   Control, inheritance from `C:\ProgramData` blocked).
/// - When `root` already exists (for both `create = true` and `create = false`):
///   opens it without following reparse points and without `FILE_SHARE_DELETE`,
///   verifies it is a real directory whose canonical final path matches `root`
///   (ruling out reparse points on `root` or any ancestor), and — when
///   `require_admin_acl` is `true` — verifies via the open handle that Owner is
///   Administrators/SYSTEM/TrustedInstaller and no non-admin ACE grants write,
///   delete, write-DAC, write-owner, generic-write, or generic-all rights
///   (`Part::Store`).
/// - When `sub` is `Some(name)`: while still holding the pinned handle to
///   `root`, creates `root\name` (if `create` is `true`) with `access`, then
///   pins and verifies `root\name` with the same reparse-point and `Part::Store`
///   checks.
///
/// Returns `ErrorKind::NotFound` when `create` is `false` and the target does
/// not exist yet, and `ErrorKind::PermissionDenied` when a reparse point or
/// untrusted ACL is detected.
pub fn open_app_dir_at(
    root: &Path,
    sub: Option<&str>,
    access: DirAccess,
    create: bool,
    require_admin_acl: bool,
) -> std::io::Result<PinnedAppDir> {
    if let Some(name) = sub {
        let mut comps = Path::new(name).components();
        let valid = matches!(
            (comps.next(), comps.next()),
            (Some(std::path::Component::Normal(_)), None)
        );
        if !valid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{name} is not a single subdirectory name"),
            ));
        }
    }

    if create {
        if require_admin_acl {
            create_dir_with_sddl_io(root, DirAccess::AdminOnly)?;
        } else {
            create_dir_plain_no_follow(root)?;
        }
    }

    let (root_handle, root_canonical) = open_dir_no_follow_pinned_io(root)?;
    if require_admin_acl {
        verify_store_acl(&root_handle, root)?;
    }

    let Some(sub_name) = sub else {
        return Ok(PinnedAppDir {
            _root: root_handle,
            _child: None,
            path: root_canonical,
        });
    };

    let child = root_canonical.join(sub_name);
    if create {
        if require_admin_acl {
            create_single_dir_with_access(&child, access)?;
        } else if let Err(err) = std::fs::create_dir(&child)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }

    let (child_handle, child_canonical) = open_dir_no_follow_pinned_io(&child)?;
    if require_admin_acl {
        verify_store_acl(&child_handle, &child)?;
    }

    Ok(PinnedAppDir {
        _root: root_handle,
        _child: Some(child_handle),
        path: child_canonical,
    })
}

fn verify_store_acl(handle: &std::fs::File, display_path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        match who_else_can_change_file(handle, Part::Store) {
            Ok(None) => Ok(()),
            Ok(Some(who)) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{who} can change {}; delete that folder and try again",
                    display_path.display()
                ),
            )),
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "the permissions of {} could not be read ({e})",
                    display_path.display()
                ),
            )),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (handle, display_path);
        Ok(())
    }
}

/// Create `dir`, and the folders missing above it, owned by Administrators
/// and changeable by Administrators and SYSTEM only. A folder that is there
/// already is left as it is: someone else may have made it, so the caller
/// checks it.
///
/// Walks every component from the root down using non-following metadata and
/// directory handles so a pre-planted junction or symlink (for example
/// `%ProgramData%\WinMedic -> C:\Windows\System32`) is rejected before any
/// child directory is created beneath it.
pub fn create_admin_only_dir(dir: &Path) -> Result<(), String> {
    create_dir_with_sddl_io(dir, DirAccess::AdminOnly).map_err(|e| e.to_string())
}

fn create_dir_with_sddl_io(dir: &Path, leaf_access: DirAccess) -> std::io::Result<()> {
    let ancestors: Vec<&Path> = dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut pinned: Vec<std::fs::File> = Vec::new();
    let mut last_pinned: Option<PathBuf> = None;

    for folder in ancestors.into_iter().rev() {
        match folder.symlink_metadata() {
            Ok(meta) => {
                if is_reparse_metadata(&meta) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is a link or junction", folder.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is not a directory", folder.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Pin the immediate non-root parent without FILE_SHARE_DELETE
                // before creating a child so it cannot be swapped for a
                // junction in between checking and CreateDirectoryW.
                if let Some(parent) = folder.parent().filter(|p| p.parent().is_some())
                    && last_pinned.as_deref() != Some(parent)
                {
                    let (handle, _) = open_dir_no_follow_pinned_io(parent)?;
                    pinned.push(handle);
                }
                let access = if folder == dir {
                    leaf_access
                } else {
                    DirAccess::AdminOnly
                };
                create_single_dir_with_access(folder, access)?;
                let (handle, _) = open_dir_no_follow_pinned_io(folder)?;
                pinned.push(handle);
                last_pinned = Some(folder.to_path_buf());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn create_dir_plain_no_follow(dir: &Path) -> std::io::Result<()> {
    let ancestors: Vec<&Path> = dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut pinned: Vec<std::fs::File> = Vec::new();
    let mut last_pinned: Option<PathBuf> = None;

    for folder in ancestors.into_iter().rev() {
        match folder.symlink_metadata() {
            Ok(meta) => {
                if is_reparse_metadata(&meta) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is a link or junction", folder.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is not a directory", folder.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = folder.parent().filter(|p| p.parent().is_some())
                    && last_pinned.as_deref() != Some(parent)
                {
                    let (handle, _) = open_dir_no_follow_pinned_io(parent)?;
                    pinned.push(handle);
                }
                if let Err(err) = std::fs::create_dir(folder)
                    && err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(err);
                }
                let (handle, _) = open_dir_no_follow_pinned_io(folder)?;
                pinned.push(handle);
                last_pinned = Some(folder.to_path_buf());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn is_reparse_metadata(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Open an existing directory without following reparse points and without
/// `FILE_SHARE_DELETE`, verifying it is a real directory whose canonical final
/// path matches `dir` (with no reparse point on any ancestor).
#[cfg(windows)]
fn open_dir_no_follow_pinned_io(dir: &Path) -> std::io::Result<(std::fs::File, PathBuf)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    let meta = handle.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a link or junction", dir.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let final_path = final_path_of_file(&handle)?;
    if !same_final_path(dir, &final_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} leads to {} through a link or junction",
                dir.display(),
                final_path.display()
            ),
        ));
    }
    Ok((handle, final_path))
}

#[cfg(not(windows))]
fn open_dir_no_follow_pinned_io(dir: &Path) -> std::io::Result<(std::fs::File, PathBuf)> {
    let meta = dir.symlink_metadata()?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a link or junction", dir.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let handle = std::fs::File::open(dir)?;
    Ok((handle, dir.to_path_buf()))
}

/// The normalized final path of an open file or directory handle, without the
/// `\\?\` verbatim prefix.
#[cfg(windows)]
pub(crate) fn final_path_of_file(file: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buffer = vec![0u16; 512];
    loop {
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        match len {
            0 => return Err(std::io::Error::last_os_error()),
            len if len < buffer.len() => {
                buffer.truncate(len);
                let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer));
                return Ok(plain(&path));
            }
            len => buffer.resize(len, 0),
        }
    }
}

/// Expand relative segments and 8.3 short component names (e.g. `RUNNER~1`) on
/// `path` WITHOUT resolving symlinks or directory junctions.
#[cfg(windows)]
pub(crate) fn long_path_no_follow(path: &Path) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFullPathNameW, GetLongPathNameW};

    let wide_in = wide(path.as_os_str());
    let mut full_buf = vec![0u16; 512];
    let full = loop {
        let len = unsafe {
            GetFullPathNameW(
                wide_in.as_ptr(),
                full_buf.len() as u32,
                full_buf.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        } as usize;
        match len {
            0 => break plain(path),
            len if len < full_buf.len() => {
                full_buf.truncate(len);
                break plain(&PathBuf::from(std::ffi::OsString::from_wide(&full_buf)));
            }
            len => full_buf.resize(len + 1, 0),
        }
    };

    let wide_full = wide(full.as_os_str());
    let mut long_buf = vec![0u16; 512];
    loop {
        let len = unsafe {
            GetLongPathNameW(
                wide_full.as_ptr(),
                long_buf.as_mut_ptr(),
                long_buf.len() as u32,
            )
        } as usize;
        match len {
            0 => return full,
            len if len < long_buf.len() => {
                long_buf.truncate(len);
                return plain(&PathBuf::from(std::ffi::OsString::from_wide(&long_buf)));
            }
            len => long_buf.resize(len + 1, 0),
        }
    }
}

/// Whether `actual_final` (from `GetFinalPathNameByHandleW`) points to the same
/// location as `expected` without having traversed a symlink or junction.
///
/// Expands 8.3 short names (such as `C:\Users\RUNNER~1\...`) on `expected`
/// without resolving reparse points, so valid temp paths match while any
/// symlink or junction diversion causes a mismatch.
#[cfg(windows)]
pub(crate) fn same_final_path(expected: &Path, actual_final: &Path) -> bool {
    let normalize = |p: &Path| -> String {
        let s = plain(p).to_string_lossy().into_owned();
        if s.len() > 3 {
            s.trim_end_matches('\\').to_string()
        } else {
            s
        }
    };
    let expected_long = normalize(&long_path_no_follow(expected));
    let actual_norm = normalize(actual_final);
    expected_long.eq_ignore_ascii_case(&actual_norm)
}

/// Who besides Administrators, SYSTEM and TrustedInstaller can change the
/// file or folder `file` is open on, a `part` of the file system; `None` when
/// nobody can.
///
/// Read through the handle, so it is about what WinMedic holds, not whatever
/// a path names by the time it is looked up.
#[cfg(windows)]
pub fn who_else_can_change_file(
    file: &std::fs::File,
    part: Part,
) -> Result<Option<String>, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;

    who_else_can_change_object(file.as_raw_handle(), SE_FILE_OBJECT, part)
}

/// [`who_else_can_change_file`] for the registry key `key`.
#[cfg(windows)]
pub fn who_else_can_change_key(key: &winreg::RegKey) -> Result<Option<String>, String> {
    use windows_sys::Win32::Security::Authorization::SE_REGISTRY_KEY;

    who_else_can_change_object(key.raw_handle(), SE_REGISTRY_KEY, Part::Key)
}

/// Who besides Administrators, SYSTEM and TrustedInstaller can change the
/// `object` that `handle`, an open handle, is open on.
#[cfg(windows)]
fn who_else_can_change_object(
    handle: windows_sys::Win32::Foundation::HANDLE,
    object: windows_sys::Win32::Security::Authorization::SE_OBJECT_TYPE,
    part: Part,
) -> Result<Option<String>, String> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            object,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
    }
    let read = unsafe { read_descriptor(owner, dacl) };
    unsafe { LocalFree(descriptor) };
    let (owner, grants) = read.ok_or("the permission list is not readable")?;
    Ok(who_else_can_change(part, &owner, grants.as_deref()))
}

/// Whether the drive whose root is `root` is a fixed drive of this PC.
#[cfg(windows)]
fn on_fixed_drive(root: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

    const DRIVE_FIXED: u32 = 3;

    let mut root = plain(root).into_os_string();
    if !root.to_string_lossy().ends_with('\\') {
        root.push("\\");
    }
    unsafe { GetDriveTypeW(wide(root.as_os_str()).as_ptr()) == DRIVE_FIXED }
}

#[cfg(not(windows))]
fn on_fixed_drive(_root: &Path) -> bool {
    false
}

#[cfg(windows)]
fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(Some(0)).collect()
}

enum ComponentInspection {
    ReparsePoint(Account, Option<Vec<Grant>>),
    Security(Account, Option<Vec<Grant>>),
}

/// Inspect `path` without following reparse points on its final component:
/// read the owner and DACL from the non-following handle itself and record
/// whether the component is a reparse point (junction, symlink, mount point).
#[cfg(windows)]
fn inspect_component(path: &Path) -> Result<ComponentInspection, String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING, READ_CONTROL,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let name = wide(path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let handle = OwnedHandle(handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let is_reparse = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;

    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
    }
    let result = unsafe { read_descriptor(owner, dacl) };
    unsafe { LocalFree(descriptor) };
    let (owner, grants) =
        result.ok_or_else(|| "the permission list is not readable".to_string())?;
    if is_reparse {
        Ok(ComponentInspection::ReparsePoint(owner, grants))
    } else {
        Ok(ComponentInspection::Security(owner, grants))
    }
}

/// Inspect a single directory's owner, DACL (including `INHERITED_ACE` flags),
/// and SDDL string without following reparse points.
///
/// Missing paths (`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`) return
/// `Ok(DirSecurity::missing())` so callers can distinguish optional folders
/// (such as `Program Files (x86)`) from permission-read failures.
#[cfg(windows)]
pub(crate) fn inspect_dir_security(path: &Path) -> Result<DirSecurity, String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let name = wide(path.as_os_str());
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error().map(|c| c as u32),
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
        ) {
            return Ok(DirSecurity::missing());
        }
        return Err(err.to_string());
    }
    let handle = OwnedHandle(handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let is_reparse_point = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;

    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let info_flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let status = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            info_flags,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
    }

    let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
    let sddl = if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            info_flags,
            &mut sddl_ptr,
            std::ptr::null_mut(),
        )
    } != 0
        && !sddl_ptr.is_null()
    {
        let len = (0..)
            .take_while(|&i| unsafe { *sddl_ptr.add(i) } != 0)
            .count();
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sddl_ptr, len) });
        unsafe { LocalFree(sddl_ptr.cast()) };
        Some(text)
    } else {
        None
    };

    let result = unsafe { read_descriptor_with_flags(owner, dacl) };
    unsafe { LocalFree(descriptor) };
    let (owner, grants) =
        result.ok_or_else(|| "the permission list is not readable".to_string())?;
    Ok(DirSecurity {
        exists: true,
        is_dir,
        is_reparse_point,
        owner: Some(owner),
        grants,
        sddl,
    })
}

#[cfg(not(windows))]
pub(crate) fn inspect_dir_security(_path: &Path) -> Result<DirSecurity, String> {
    Err("permissions are only read on Windows".to_string())
}

/// The account `owner` and the entries of the permission list `dacl` that
/// allow something (plus `INHERITED_ACE` flag), `None` for a missing list;
/// both from a security descriptor that is still allocated.
#[cfg(windows)]
unsafe fn read_descriptor_with_flags(
    owner: windows_sys::Win32::Security::PSID,
    dacl: *mut windows_sys::Win32::Security::ACL,
) -> Option<(Account, Option<Vec<DirGrant>>)> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, GetAce, INHERIT_ONLY_ACE, INHERITED_ACE, PSID,
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;

    let owner = account(owner)?;
    if dacl.is_null() {
        return Some((owner, None));
    }
    let mut grants = Vec::new();
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut ace = std::ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return None;
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if !matches!(
            header.AceType,
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
        ) {
            continue;
        }
        let allowed = ace as *const ACCESS_ALLOWED_ACE;
        let sid = unsafe { std::ptr::addr_of!((*allowed).SidStart) } as PSID;
        grants.push(DirGrant {
            grant: Grant {
                account: account(sid)?,
                mask: unsafe { (*allowed).Mask },
                inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
            },
            inherited: u32::from(header.AceFlags) & INHERITED_ACE != 0,
        });
    }
    Some((owner, Some(grants)))
}

/// The account `owner` and the entries of the permission list `dacl` that
/// allow something, `None` for a missing list; both from a security
/// descriptor that is still allocated.
#[cfg(windows)]
unsafe fn read_descriptor(
    owner: windows_sys::Win32::Security::PSID,
    dacl: *mut windows_sys::Win32::Security::ACL,
) -> Option<(Account, Option<Vec<Grant>>)> {
    let (owner, grants) = unsafe { read_descriptor_with_flags(owner, dacl)? };
    Some((
        owner,
        grants.map(|items| items.into_iter().map(|dg| dg.grant).collect()),
    ))
}

#[cfg(not(windows))]
fn inspect_component(_path: &Path) -> Result<ComponentInspection, String> {
    Err("permissions are only read on Windows".to_string())
}

/// The account behind `sid`: its string SID, and `DOMAIN\name` where Windows
/// knows one.
#[cfg(windows)]
fn account(sid: windows_sys::Win32::Security::PSID) -> Option<Account> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{LookupAccountSidW, SID_NAME_USE};

    let text_of = |buffer: &[u16]| {
        let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..len])
    };

    let mut string_sid: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut string_sid) } == 0 {
        return None;
    }
    let len = (0..)
        .take_while(|&i| unsafe { *string_sid.add(i) } != 0)
        .count();
    let sid_text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string_sid, len) });
    unsafe { LocalFree(string_sid.cast()) };

    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut kind: SID_NAME_USE = 0;
    let found = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } != 0;
    let name = match (found, text_of(&domain), text_of(&name)) {
        (true, domain, name) if !domain.is_empty() => format!(r"{domain}\{name}"),
        (true, _, name) if !name.is_empty() => name,
        _ => sid_text.clone(),
    };
    Some(Account {
        sid: sid_text,
        name,
    })
}

/// `sddl` as security attributes for `create`, freed after it ran.
#[cfg(windows)]
fn with_attributes<T>(
    sddl: &str,
    create: impl FnOnce(&windows_sys::Win32::Security::SECURITY_ATTRIBUTES) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    let sddl = wide(std::ffi::OsStr::new(sddl));
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let result = create(&SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    });
    unsafe { LocalFree(descriptor) };
    result
}

/// Create one folder owned by Administrators with the protected DACL for
/// `access` (`AdminOnly` or `AdminWriteUsersRead`), blocking inheritance from
/// above. A folder that already exists keeps its existing permissions; the
/// caller verifies it.
#[cfg(windows)]
fn create_single_dir_with_access(folder: &Path, access: DirAccess) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    with_attributes(access.sddl(), |attributes| {
        if unsafe { CreateDirectoryW(wide(folder.as_os_str()).as_ptr(), attributes) } != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        // Made in the meantime, by WinMedic or by someone else: the caller
        // checks which.
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(err)
        }
    })
}

#[cfg(not(windows))]
fn create_single_dir_with_access(folder: &Path, _access: DirAccess) -> std::io::Result<()> {
    match std::fs::create_dir(folder) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Open `HKEY_LOCAL_MACHINE\<path>`, creating it, if it is missing, owned by
/// Administrators and with permissions that let only SYSTEM and
/// Administrators in, inherited by the keys below and not from above. A key
/// that is there already keeps its own permissions; the caller checks them.
#[cfg(windows)]
pub fn create_admin_only_key(path: &str) -> std::io::Result<winreg::RegKey> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_OPTION_NON_VOLATILE, RegCreateKeyExW,
    };

    const ADMINS_AND_SYSTEM_ONLY: &str = "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";

    with_attributes(ADMINS_AND_SYSTEM_ONLY, |attributes| {
        let mut key = std::ptr::null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(std::ffi::OsStr::new(path)).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                attributes,
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if status == 0 {
            // Closed when it is dropped, as any key `RegKey` opened itself.
            Ok(winreg::RegKey::predef(key))
        } else {
            Err(std::io::Error::from_raw_os_error(status as i32))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(sid: &str, name: &str) -> Account {
        Account {
            sid: sid.to_string(),
            name: name.to_string(),
        }
    }

    fn grant(sid: &str, name: &str, mask: u32) -> Grant {
        Grant {
            account: named(sid, name),
            mask,
            inherit_only: false,
        }
    }

    const USER: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED_USERS: &str = "S-1-5-11";
    /// Full control, Modify and Read & execute, as icacls prints F, M and RX.
    const FULL: u32 = 0x001F_01FF;
    const MODIFY: u32 = 0x0013_01BF;
    const READ_EXECUTE: u32 = 0x0012_00A9;

    fn program_files() -> (Account, Vec<Grant>) {
        (
            named(TRUSTED_INSTALLER, r"NT SERVICE\TrustedInstaller"),
            vec![
                grant(TRUSTED_INSTALLER, r"NT SERVICE\TrustedInstaller", FULL),
                grant(SYSTEM, r"NT AUTHORITY\SYSTEM", MODIFY),
                grant(ADMINISTRATORS, r"BUILTIN\Administrators", MODIFY),
                grant(USERS, r"BUILTIN\Users", READ_EXECUTE),
                Grant {
                    inherit_only: true,
                    ..grant("S-1-3-0", "CREATOR OWNER", GENERIC_ALL)
                },
            ],
        )
    }

    #[test]
    fn program_files_is_changeable_by_administrators_only() {
        let (owner, grants) = program_files();
        for part in [Part::File, Part::Folder, Part::Root] {
            assert_eq!(who_else_can_change(part, &owner, Some(&grants)), None);
        }
    }

    #[test]
    fn a_file_the_user_owns_is_changeable_by_the_user() {
        let owner = named(USER, r"PC\Bob");
        let grants = vec![grant(USER, r"PC\Bob", FULL)];
        assert_eq!(
            who_else_can_change(Part::File, &owner, Some(&grants)).as_deref(),
            Some(r"PC\Bob")
        );
    }

    #[test]
    fn a_file_users_may_modify_is_changeable_by_them() {
        let (owner, mut grants) = program_files();
        grants.push(grant(USERS, r"BUILTIN\Users", MODIFY));
        assert_eq!(
            who_else_can_change(Part::File, &owner, Some(&grants)).as_deref(),
            Some(r"BUILTIN\Users")
        );
    }

    #[test]
    fn a_missing_permission_list_lets_everyone_change_it() {
        let (owner, _) = program_files();
        assert_eq!(
            who_else_can_change(Part::File, &owner, None).as_deref(),
            Some("Everyone")
        );
    }

    /// C:\ProgramData lets Users create files and folders in it, but not
    /// remove or rename what is there, so a folder an administrator made in
    /// it stays theirs.
    #[test]
    fn creating_in_a_folder_replaces_nothing_but_removing_does() {
        let (owner, mut grants) = program_files();
        // icacls: BUILTIN\Users:(CI)(WD,AD,WEA,WA)
        grants.push(grant(USERS, r"BUILTIN\Users", 0x0116));
        assert_eq!(
            who_else_can_change(Part::Folder, &owner, Some(&grants)),
            None
        );

        grants.push(grant(USERS, r"BUILTIN\Users", FILE_DELETE_CHILD));
        assert!(who_else_can_change(Part::Folder, &owner, Some(&grants)).is_some());
    }

    /// C:\ lets everyone signed in create folders (AD) and passes Modify on
    /// to what they create; neither changes a folder that is there.
    #[test]
    fn the_root_of_c_lets_nobody_replace_what_is_in_it() {
        let owner = named(SYSTEM, r"NT AUTHORITY\SYSTEM");
        let grants = vec![
            grant(ADMINISTRATORS, r"BUILTIN\Administrators", FULL),
            grant(SYSTEM, r"NT AUTHORITY\SYSTEM", FULL),
            grant(USERS, r"BUILTIN\Users", READ_EXECUTE),
            grant(
                AUTHENTICATED_USERS,
                r"NT AUTHORITY\Authenticated Users",
                0x0004,
            ),
            Grant {
                inherit_only: true,
                ..grant(
                    AUTHENTICATED_USERS,
                    r"NT AUTHORITY\Authenticated Users",
                    MODIFY,
                )
            },
        ];
        assert_eq!(who_else_can_change(Part::Root, &owner, Some(&grants)), None);
    }

    /// What C:\ProgramData lets Users do, create files and folders, replaces
    /// nothing on the way to a file, but in the folder WinMedic writes into
    /// it lets them put a file in place first.
    #[test]
    fn a_folder_others_may_add_files_to_is_no_place_to_write() {
        let (owner, mut grants) = program_files();
        // icacls: BUILTIN\Users:(CI)(WD,AD,WEA,WA)
        grants.push(grant(USERS, r"BUILTIN\Users", 0x0116));
        assert_eq!(
            who_else_can_change(Part::Folder, &owner, Some(&grants)),
            None
        );
        assert_eq!(
            who_else_can_change(Part::Store, &owner, Some(&grants)).as_deref(),
            Some(r"BUILTIN\Users")
        );
    }

    /// HKLM\SOFTWARE lets Users read its keys, which changes nothing; setting
    /// a value does.
    #[test]
    fn a_key_others_can_set_values_in_is_changeable_by_them() {
        const KEY_READ: u32 = 0x0002_0019;
        const KEY_ALL_ACCESS: u32 = 0x000F_003F;
        let owner = named(ADMINISTRATORS, r"BUILTIN\Administrators");
        let mut grants = vec![
            grant(SYSTEM, r"NT AUTHORITY\SYSTEM", KEY_ALL_ACCESS),
            grant(ADMINISTRATORS, r"BUILTIN\Administrators", KEY_ALL_ACCESS),
            grant(USERS, r"BUILTIN\Users", KEY_READ),
        ];
        assert_eq!(who_else_can_change(Part::Key, &owner, Some(&grants)), None);

        grants.push(grant(USERS, r"BUILTIN\Users", KEY_SET_VALUE));
        assert_eq!(
            who_else_can_change(Part::Key, &owner, Some(&grants)).as_deref(),
            Some(r"BUILTIN\Users")
        );
    }

    #[test]
    fn rewriting_the_permissions_counts_as_changing() {
        let (owner, mut grants) = program_files();
        grants.push(grant(USER, r"PC\Bob", WRITE_DAC));
        assert!(who_else_can_change(Part::Folder, &owner, Some(&grants)).is_some());
        assert!(who_else_can_change(Part::Root, &owner, Some(&grants)).is_some());
    }

    #[test]
    fn the_chain_runs_from_the_file_to_the_root() {
        let chain = path_chain(Path::new(r"C:\Program Files\WinMedic\winmedic.exe"));
        let parts: Vec<(String, Part)> = chain
            .into_iter()
            .map(|(path, part)| (path.display().to_string(), part))
            .collect();
        assert_eq!(
            parts,
            vec![
                (
                    r"C:\Program Files\WinMedic\winmedic.exe".to_string(),
                    Part::File
                ),
                (r"C:\Program Files\WinMedic".to_string(), Part::Store),
                (r"C:\Program Files".to_string(), Part::Folder),
                (r"C:\".to_string(), Part::Root),
            ]
        );
        let root_child: Vec<(String, Part)> = path_chain(Path::new(r"C:\winmedic.exe"))
            .into_iter()
            .map(|(path, part)| (path.display().to_string(), part))
            .collect();
        assert_eq!(
            root_child,
            vec![
                (r"C:\winmedic.exe".to_string(), Part::File),
                (r"C:\".to_string(), Part::Store),
            ]
        );
        assert_eq!(
            plain(Path::new(r"\\?\C:\Program Files")),
            PathBuf::from(r"C:\Program Files")
        );
        assert_eq!(
            plain(Path::new(r"\\?\UNC\server\share\x.exe")),
            PathBuf::from(r"\\server\share\x.exe")
        );
    }

    #[test]
    fn direct_parent_rejects_programdata_default_add_file_while_ancestor_allows_it() {
        let (pf_owner, pf_grants) = program_files();
        let mut program_data_grants = pf_grants.clone();
        // Default C:\ProgramData DACL: BUILTIN\Users:(CI)(WD,AD,WEA,WA)
        program_data_grants.push(grant(USERS, r"BUILTIN\Users", 0x0116));

        // 1. C:\ProgramData\WinMedic\winmedic.exe inheriting C:\ProgramData's DACL:
        //    direct parent `WinMedic` is Part::Store -> rejected.
        let inherited_chain = path_chain(Path::new(r"C:\ProgramData\WinMedic\winmedic.exe"));
        let inherited_problem = inherited_chain.iter().rev().find_map(|(item, part)| {
            let grants = match *part {
                Part::Root => &pf_grants,
                Part::Folder | Part::Store => &program_data_grants,
                Part::File => &pf_grants,
                Part::Key => unreachable!(),
            };
            check_component_security(item, *part, false, true, &pf_owner, Some(grants))
        });
        assert_eq!(
            inherited_problem.as_deref(),
            Some(r"BUILTIN\Users can change C:\ProgramData\WinMedic")
        );

        // 2. C:\ProgramData\chocolatey\bin\choco.exe where `chocolatey` and `bin`
        //    are locked down (Users:RX) while ancestor `C:\ProgramData` still has
        //    its default Users:(CI)(WD,AD,WEA,WA) DACL -> accepted.
        let choco_chain = path_chain(Path::new(r"C:\ProgramData\chocolatey\bin\choco.exe"));
        let choco_problem = choco_chain.iter().rev().find_map(|(item, part)| {
            let grants = if item == Path::new(r"C:\ProgramData") {
                &program_data_grants
            } else {
                &pf_grants
            };
            check_component_security(item, *part, false, true, &pf_owner, Some(grants))
        });
        assert_eq!(choco_problem, None);

        // 3. Individual non-admin creation rights on the direct parent (WD, AD,
        //    GENERIC_WRITE) must each be rejected.
        for right in [FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_WRITE] {
            let mut grants = pf_grants.clone();
            grants.push(grant(USERS, r"BUILTIN\Users", right));
            assert_eq!(
                who_else_can_change(Part::Store, &pf_owner, Some(&grants)).as_deref(),
                Some(r"BUILTIN\Users"),
                "direct parent must reject right {right:#x}"
            );
        }

        // 4. Standard C:\ DACL passes as an ancestor (Part::Root), but fails if
        //    an executable is placed directly in C:\ (direct parent is Part::Store).
        let c_root_owner = named(SYSTEM, r"NT AUTHORITY\SYSTEM");
        let c_root_grants = vec![
            grant(ADMINISTRATORS, r"BUILTIN\Administrators", FULL),
            grant(SYSTEM, r"NT AUTHORITY\SYSTEM", FULL),
            grant(USERS, r"BUILTIN\Users", READ_EXECUTE),
            grant(
                AUTHENTICATED_USERS,
                r"NT AUTHORITY\Authenticated Users",
                FILE_APPEND_DATA,
            ),
            Grant {
                inherit_only: true,
                ..grant(
                    AUTHENTICATED_USERS,
                    r"NT AUTHORITY\Authenticated Users",
                    MODIFY,
                )
            },
        ];
        assert_eq!(
            who_else_can_change(Part::Root, &c_root_owner, Some(&c_root_grants)),
            None
        );
        assert_eq!(
            who_else_can_change(Part::Store, &c_root_owner, Some(&c_root_grants)).as_deref(),
            Some(r"NT AUTHORITY\Authenticated Users")
        );
    }

    #[cfg(windows)]
    #[test]
    fn real_system32_dir_passes_as_direct_parent_store() {
        let sys32 = crate::utils::cmd::system_dir().expect("System32 dir");
        match inspect_component(sys32).expect("System32 DACL is readable") {
            ComponentInspection::Security(owner, grants) => {
                assert_eq!(
                    who_else_can_change(Part::Store, &owner, grants.as_deref()),
                    None
                );
            }
            ComponentInspection::ReparsePoint(_, _) => {
                panic!("System32 must not be a reparse point")
            }
        }
    }

    /// A file in the temp folder belongs to the account running the tests,
    /// whoever that is. Only reads permissions.
    #[test]
    fn a_file_in_the_temp_folder_is_not_changeable_by_administrators_only() {
        let file = std::env::temp_dir().join(format!("winmedic_acl_{}.exe", std::process::id()));
        std::fs::write(&file, b"MZ").unwrap();
        let problem = admin_only_problem(&file);
        let _ = std::fs::remove_file(&file);
        assert!(problem.is_some());
    }

    #[test]
    fn inherit_only_write_grant_is_rejected_on_store_only() {
        let (owner, mut grants) = program_files();
        grants.push(Grant {
            inherit_only: true,
            ..grant(USERS, r"BUILTIN\Users", MODIFY)
        });
        assert_eq!(who_else_can_change(Part::Root, &owner, Some(&grants)), None);
        assert_eq!(
            who_else_can_change(Part::Folder, &owner, Some(&grants)),
            None
        );
        assert_eq!(
            who_else_can_change(Part::Store, &owner, Some(&grants)).as_deref(),
            Some(r"BUILTIN\Users")
        );
    }

    #[test]
    fn missing_file_fails_closed_in_admin_only_problem() {
        let missing =
            std::env::temp_dir().join(format!("winmedic_acl_missing_{}.exe", std::process::id()));
        let problem = admin_only_problem(&missing).expect("missing path must fail closed");
        assert!(problem.contains("could not be resolved"), "{problem}");
    }

    /// A directory junction pointing to an admin-only folder (System32) must
    /// be rejected by `admin_only_problem` instead of inheriting the target's
    /// permissions through `GetNamedSecurityInfoW`.
    #[cfg(windows)]
    #[test]
    fn a_directory_junction_to_an_admin_folder_is_rejected() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let base = std::env::temp_dir().join(format!(
            "winmedic_acl_junction_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let junction = base.join("syslink");
        let target = crate::utils::cmd::system_dir().unwrap_or(Path::new(r"C:\Windows\System32"));

        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(target)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("cmd.exe did not start");
        assert!(
            made.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&made.stderr)
        );

        let inspected = inspect_component(&junction);
        let problem = admin_only_problem(&junction.join("cmd.exe"));
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            matches!(inspected, Ok(ComponentInspection::ReparsePoint(_, _))),
            "junction must be flagged as a reparse point"
        );
        let problem = problem.expect("junction to System32 must be rejected");
        assert!(
            problem.contains("link or junction") || problem.contains("can change"),
            "{problem}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn inspect_component_reads_system32_cmd_as_regular_file() {
        let cmd = crate::utils::cmd::system_program("cmd.exe").expect("cmd.exe in System32");
        let inspected = inspect_component(&cmd).expect("cmd.exe security descriptor is readable");
        match inspected {
            ComponentInspection::Security(owner, grants) => {
                assert_eq!(
                    who_else_can_change(Part::File, &owner, grants.as_deref()),
                    None
                );
            }
            ComponentInspection::ReparsePoint(_, _) => {
                panic!("cmd.exe must not be a reparse point")
            }
        }
    }

    #[test]
    fn admin_owned_reparse_point_allowed_on_caller_path_but_user_owned_or_canonical_rejected() {
        let (admin_owner, admin_grants) = program_files();
        let user_owner = named(USER, r"PC\Bob");
        let user_grants = vec![grant(USER, r"PC\Bob", FULL)];
        let link = Path::new(r"C:\Program Files\WinGet\Links\winmedic.exe");

        // Admin-owned WinGet --scope machine symlink on the caller path passes.
        assert_eq!(
            check_component_security(
                link,
                Part::File,
                true,
                false,
                &admin_owner,
                Some(&admin_grants)
            ),
            None
        );

        // A user-owned symlink on the caller path is rejected even if its target is admin-only.
        let user_err = check_component_security(
            link,
            Part::File,
            true,
            false,
            &user_owner,
            Some(&user_grants),
        )
        .expect("user-owned link must be rejected");
        assert!(user_err.contains("link or junction"), "{user_err}");

        // Any reparse point remaining on the canonicalized target path is rejected unconditionally.
        let canon_err = check_component_security(
            link,
            Part::File,
            true,
            true,
            &admin_owner,
            Some(&admin_grants),
        )
        .expect("reparse point on canonical path must be rejected");
        assert!(canon_err.contains("link or junction"), "{canon_err}");
    }

    #[cfg(windows)]
    #[test]
    fn create_admin_only_dir_refuses_to_traverse_junction_ancestor() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let base = std::env::temp_dir().join(format!(
            "winmedic_acl_create_junction_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let junction = base.join("WinMedic");

        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("cmd.exe did not start");
        assert!(
            made.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&made.stderr)
        );

        let err = create_admin_only_dir(&junction.join("backups")).unwrap_err();
        let victim_has_backups = victim.join("backups").exists();

        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&base);

        assert!(err.contains("link or junction"), "{err}");
        assert!(
            !victim_has_backups,
            "create_admin_only_dir must never create child dirs through a junction"
        );
    }

    #[cfg(windows)]
    #[test]
    fn same_final_path_accepts_direct_dir_and_rejects_junction() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let base = std::env::temp_dir().join(format!(
            "winmedic_acl_finalpath_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_dir = base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link = base.join("link");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let resolved_real = plain(&std::fs::canonicalize(&real_dir).unwrap());
        assert!(same_final_path(&real_dir, &resolved_real));
        assert!(!same_final_path(&link, &resolved_real));
        assert!(!same_final_path(
            &link.join("sub"),
            &resolved_real.join("sub")
        ));

        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn app_dir_sddl_descriptors_parse_and_pass_store_acl_check() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            ACL, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, PSECURITY_DESCRIPTOR, PSID,
        };

        for (label, sddl) in [
            ("AdminOnly", SDDL_ADMIN_ONLY),
            ("AdminWriteUsersRead", SDDL_ADMIN_WRITE_USERS_READ),
        ] {
            let wide_sddl = wide(std::ffi::OsStr::new(sddl));
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0, "{label} SDDL must convert cleanly: {sddl}");

            let mut owner: PSID = std::ptr::null_mut();
            let mut owner_defaulted = 0;
            assert_ne!(
                unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted) },
                0
            );
            let mut dacl_present = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted = 0;
            assert_ne!(
                unsafe {
                    GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
                },
                0
            );
            assert_ne!(dacl_present, 0, "{label} SDDL must include a DACL");
            let (owner_acct, grants) =
                unsafe { read_descriptor(owner, dacl) }.expect("SDDL descriptor must be readable");
            unsafe { LocalFree(sd) };

            assert_eq!(
                owner_acct.sid, ADMINISTRATORS,
                "{label} must be owned by BUILTIN\\Administrators"
            );
            assert_eq!(
                who_else_can_change(Part::Store, &owner_acct, grants.as_deref()),
                None,
                "{label} must grant no non-admin write/delete/DACL rights: {grants:?}"
            );
            if label == "AdminWriteUsersRead" {
                let grants = grants.as_ref().expect("DACL present");
                assert!(
                    grants
                        .iter()
                        .any(|g| g.account.sid == USERS && g.mask == READ_EXECUTE),
                    "{label} must grant BUILTIN\\Users read-only (RX): {grants:?}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn gatekeeper_rejects_precreated_user_owned_root_and_junctions() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let base = std::env::temp_dir().join(format!(
            "winmedic_gatekeeper_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. Pre-created user-owned WinMedic root is rejected BEFORE creating `tmp`.
        let user_root = base.join("WinMedic_user");
        std::fs::create_dir(&user_root).unwrap();
        let err = open_app_dir_at(&user_root, Some("tmp"), DirAccess::AdminOnly, true, true)
            .expect_err("user-owned pre-created root must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains("can change"),
            "unexpected error: {err}"
        );
        assert!(
            !user_root.join("tmp").exists(),
            "gatekeeper must not create child dir inside untrusted pre-created root"
        );

        // 2. Junction planted at root is rejected BEFORE creating `tmp`.
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let root_junc = base.join("WinMedic_junc");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&root_junc)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let junc_err = open_app_dir_at(&root_junc, Some("tmp"), DirAccess::AdminOnly, true, true)
            .expect_err("junction root must be rejected");
        assert_eq!(junc_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            junc_err.to_string().contains("link or junction"),
            "unexpected error: {junc_err}"
        );
        assert!(
            !victim.join("tmp").exists(),
            "gatekeeper must never create child dir through root junction"
        );

        // 3. Junction planted at child (`tmp`) is rejected even when require_admin_acl is false.
        let sandbox_root = base.join("WinMedic_sandbox");
        std::fs::create_dir(&sandbox_root).unwrap();
        let child_junc = sandbox_root.join("tmp");
        let made_child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&child_junc)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made_child.status.success());

        let child_err = open_app_dir_at(
            &sandbox_root,
            Some("tmp"),
            DirAccess::AdminOnly,
            false,
            false,
        )
        .expect_err("junction child dir must be rejected");
        assert_eq!(child_err.kind(), std::io::ErrorKind::PermissionDenied);

        // 4. Missing root with create=false returns NotFound cleanly.
        let missing = base.join("WinMedic_missing");
        let missing_err = open_app_dir_at(&missing, None, DirAccess::AdminOnly, false, true)
            .expect_err("missing dir must return NotFound");
        assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);

        // 5. Traversal or multi-segment sub names are rejected.
        let bad_sub = open_app_dir_at(
            &sandbox_root,
            Some(r"..\victim"),
            DirAccess::AdminOnly,
            true,
            false,
        )
        .expect_err("traversal sub name must be rejected");
        assert_eq!(bad_sub.kind(), std::io::ErrorKind::InvalidInput);

        // 6. Valid sandbox root + subdir pins and returns canonical path.
        let pinned = open_app_dir_at(
            &sandbox_root,
            Some("logs"),
            DirAccess::AdminWriteUsersRead,
            true,
            false,
        )
        .expect("sandbox logs dir should open and pin");
        assert!(pinned.path().ends_with("logs"));
        drop(pinned);

        let _ = std::fs::remove_dir(&root_junc);
        let _ = std::fs::remove_dir(&child_junc);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn is_admin_only_dir_security_evaluates_effective_directory_rights() {
        let (admin_owner, admin_grants) = program_files();
        assert!(is_admin_only_dir_security(
            &admin_owner,
            Some(&admin_grants)
        ));

        // Empty DACL with a trusted owner grants no non-admin rights.
        assert!(is_admin_only_dir_security(&admin_owner, Some(&[])));

        // An inherit-only non-admin write ACE gives no access on the directory
        // itself, so the directory remains admin-only.
        let mut with_inherit_only = admin_grants.clone();
        with_inherit_only.push(Grant {
            inherit_only: true,
            ..grant(
                AUTHENTICATED_USERS,
                r"NT AUTHORITY\Authenticated Users",
                MODIFY,
            )
        });
        assert!(is_admin_only_dir_security(
            &admin_owner,
            Some(&with_inherit_only)
        ));

        // Untrusted owner or NULL DACL (Everyone full control) is not admin-only.
        let user_owner = named(USER, r"PC\Bob");
        assert!(!is_admin_only_dir_security(
            &user_owner,
            Some(&admin_grants)
        ));
        assert!(!is_admin_only_dir_security(&admin_owner, None));

        // Any effective non-admin directory modification right makes it writable.
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_DELETE_CHILD,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_WRITE,
            GENERIC_ALL,
        ] {
            let mut grants = admin_grants.clone();
            grants.push(grant(USERS, r"BUILTIN\Users", right));
            assert!(
                !is_admin_only_dir_security(&admin_owner, Some(&grants)),
                "effective non-admin right {right:#x} must mark directory non-admin-only"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn is_admin_only_dir_handles_top_level_admin_dirs_user_dirs_and_fails_closed() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // Top-level admin-only directory directly under `C:\` must be
        // recognized as admin-only despite `C:\` granting Authenticated Users
        // append / inherit-only modify rights.
        let program_files_dir = Path::new(r"C:\Program Files");
        if program_files_dir.is_dir() {
            assert!(
                is_admin_only_dir(program_files_dir),
                "C:\\Program Files must be recognized as admin-only"
            );
        }

        let sys32 = crate::utils::cmd::system_dir().expect("System32 dir");
        assert!(
            is_admin_only_dir(sys32),
            "System32 must be recognized as admin-only"
        );

        let dir = crate::utils::test_tmp::TempDir::new("acl_admin_only_dir");
        let user_dir = dir.create_dir("user_temp");
        assert!(
            !is_admin_only_dir(&user_dir),
            "user-writable temp directory must not be classified as admin-only"
        );

        // Missing path fails closed (treated as admin-only / unsafe).
        assert!(
            is_admin_only_dir(&dir.join("does_not_exist")),
            "missing path must fail closed"
        );

        // Reparse point (junction) fails closed even if its target is user-writable.
        let junction = dir.join("junction_to_user");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&user_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert!(
            is_admin_only_dir(&junction),
            "junction must fail closed in is_admin_only_dir"
        );
        let _ = std::fs::remove_dir(&junction);
    }
}
