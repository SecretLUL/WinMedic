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

/// What keeps a `Program Files\WindowsApps\<pkg>\<exe>` executable from being
/// changeable by administrators only, tolerating `ERROR_ACCESS_DENIED` on
/// `READ_CONTROL` for the `WindowsApps` container directory itself ONLY when:
///
/// 1. `path` resolves on a fixed drive with no reparse points on the canonical
///    path.
/// 2. `<drive>:\` (`Part::Root`) and `<drive>:\Program Files` (or `(x86)`)
///    (`Part::Store` — proving no non-admin can add, rename, or replace
///    `WindowsApps` inside `Program Files`) both have readable, strictly
///    admin-only security descriptors.
/// 3. `<drive>:\Program Files\WindowsApps` itself is confirmed via non-following
///    `symlink_metadata()` to be a real non-reparse directory (and if its DACL
///    IS readable, it also passes `Part::Folder`).
/// 4. The package folder (`<pkg>`, `Part::Store`) and executable file (`<exe>`,
///    `Part::File`) both have readable, non-reparse, strictly admin-only
///    security descriptors (Owner = SYSTEM / Administrators / TrustedInstaller,
///    zero non-admin write/delete/DACL/owner rights).
pub(crate) fn admin_only_windows_apps_problem(path: &Path) -> Option<String> {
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
        // Expected chain (reversed from drive root to file):
        // [0] <drive>:\                 (Part::Root)
        // [1] <drive>:\Program Files... (upgraded to Part::Store)
        // [2] ...\WindowsApps           (Part::Folder; READ_CONTROL may be denied)
        // [3] ...\<pkg>                 (Part::Store)
        // [4] ...\<pkg>\<exe>           (Part::File)
        if chain.len() != 5 {
            return Some(format!(
                "{} does not match <drive>:\\Program Files\\WindowsApps\\<pkg>\\<exe>",
                way.display()
            ));
        }
        if let Some((root, _)) = chain.last()
            && !on_fixed_drive(root)
        {
            return Some(format!(
                "{} is not on a fixed drive of this PC",
                way.display()
            ));
        }

        let ordered: Vec<&(PathBuf, Part)> = chain.iter().rev().collect();
        let pf_ok = ordered[1]
            .0
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("Program Files")
                    || n.eq_ignore_ascii_case("Program Files (x86)")
            });
        let wa_ok = ordered[2]
            .0
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("WindowsApps"));
        if !pf_ok || !wa_ok {
            return Some(format!(
                "{} does not lie under Program Files\\WindowsApps",
                way.display()
            ));
        }
        for (depth, (item, default_part)) in ordered.iter().enumerate() {
            let effective_part = if depth == 1 {
                // Verify `Program Files` with `Part::Store` so no non-admin can
                // create or swap `WindowsApps` beneath it.
                Part::Store
            } else {
                *default_part
            };

            if depth == 2 {
                // `<drive>:\Program Files\WindowsApps`: verify non-reparse dir
                // first, then inspect ACL if readable or tolerate OS
                // ERROR_ACCESS_DENIED because `Program Files` already passed
                // `Part::Store` above.
                let meta = match item.symlink_metadata() {
                    Ok(meta) => meta,
                    Err(e) => {
                        return Some(format!(
                            "the metadata of {} could not be read ({e})",
                            item.display()
                        ));
                    }
                };
                if is_reparse_metadata(&meta) {
                    return Some(format!("{} is a link or junction", item.display()));
                }
                if !meta.is_dir() {
                    return Some(format!("{} is not a directory", item.display()));
                }
                match inspect_component_io(item) {
                    Ok(ComponentInspection::ReparsePoint(owner, grants)) => {
                        if let Some(problem) = check_component_security(
                            item,
                            effective_part,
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
                            effective_part,
                            false,
                            *is_canonical,
                            &owner,
                            grants.as_deref(),
                        ) {
                            return Some(problem);
                        }
                    }
                    Err(e) if is_os_access_denied(&e) => {
                        // TrustedInstaller-locked `Program Files\WindowsApps`
                        // routinely denies READ_CONTROL to Users and even
                        // Administrators; `Program Files` above was already
                        // verified `Part::Store` admin-only and `WindowsApps`
                        // was verified to be a non-reparse directory.
                    }
                    Err(e) => {
                        return Some(format!(
                            "the permissions of {} could not be read ({e})",
                            item.display()
                        ));
                    }
                }
                continue;
            }

            match inspect_component(item) {
                Ok(ComponentInspection::ReparsePoint(owner, grants)) => {
                    if let Some(problem) = check_component_security(
                        item,
                        effective_part,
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
                        effective_part,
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

/// Pinned handle(s) keeping a verified directory (and optionally its verified
/// parent directory) open without `FILE_SHARE_DELETE` after reparse-point,
/// `GetFinalPathNameByHandleW` (`same_final_path`), and optional admin-ACL
/// verification.
#[derive(Debug)]
pub struct PinnedDir {
    _root: std::fs::File,
    _child: Option<std::fs::File>,
    path: PathBuf,
}

impl PinnedDir {
    /// Verified canonical path of the pinned target directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open a single-component file inside this pinned directory without
    /// following reparse points, verifying the handle is a regular file whose
    /// final path stays inside [`Self::path`] and (when `require_admin_acl` is
    /// `true`) that only Administrators, SYSTEM, and TrustedInstaller can
    /// modify it (`Part::File`).
    pub(crate) fn open_file(
        &self,
        name: &std::ffi::OsStr,
        opts: &mut std::fs::OpenOptions,
        extra_flags: u32,
        require_admin_acl: bool,
    ) -> std::io::Result<std::fs::File> {
        open_verified_file_in_dir(&self.path, name, opts, extra_flags, require_admin_acl)
    }

    /// Delete a verified plain file inside this pinned directory via its
    /// non-following handle (`SetFileInformationByHandle(FileDispositionInfo)`
    /// on Windows).
    pub(crate) fn remove_file(&self, name: &std::ffi::OsStr) -> std::io::Result<()> {
        remove_verified_file_in_dir(&self.path, name)
    }

    /// Consume the pin and return the leaf directory handle (still held open
    /// without `FILE_SHARE_DELETE`, which keeps the directory and its
    /// ancestors pinned on Windows).
    pub(crate) fn into_leaf_handle(self) -> std::fs::File {
        self._child.unwrap_or(self._root)
    }
}

/// Compatibility alias for WinMedic's pinned `%ProgramData%\WinMedic`
/// directory handles.
pub type PinnedAppDir = PinnedDir;

/// Pin `dir` open without `FILE_SHARE_DELETE` (preventing concurrent rename or
/// junction-swap attacks on `dir` or any ancestor), verifying via
/// `FILE_FLAG_OPEN_REPARSE_POINT`, handle attributes, and
/// `GetFinalPathNameByHandleW` (`same_final_path`) that neither `dir` nor any
/// ancestor is a symlink or junction.
///
/// When `create` is `true`, missing directories are created component by
/// component while holding each parent pinned without `FILE_SHARE_DELETE`.
/// When `require_admin_acl` is `true`, new directories receive the protected
/// SDDL for `access` and the opened handle is audited with [`Part::Store`].
pub(crate) fn pin_dir(
    dir: &Path,
    create: bool,
    access: DirAccess,
    require_admin_acl: bool,
) -> std::io::Result<PinnedDir> {
    open_app_dir_at(dir, None, access, create, require_admin_acl)
}

/// Open (and optionally create) `root` (and optional immediate child `sub`)
/// through WinMedic's central gatekeeper.
///
/// - When `create` is `true` and `root` does not exist: creates `root` directly
///   with a protected admin-only DACL (`SYSTEM` + `Administrators` Full
///   Control, inheritance from `C:\ProgramData` blocked) when
///   `require_admin_acl` is `true`, pinning each parent without
///   `FILE_SHARE_DELETE` before creating its child.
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
/// - **Unelevated read-only traversal into `AdminWriteUsersRead` subdirs**
///   (e.g. `--history` reading `%ProgramData%\WinMedic\logs`): when `create` is
///   `false`, `sub` is `Some(name)`, and `access == DirAccess::AdminWriteUsersRead`,
///   an unelevated caller cannot open the `SDDL_ADMIN_ONLY` parent `root`
///   (`ERROR_ACCESS_DENIED`), even though Windows `SeChangeNotifyPrivilege`
///   allows traversing straight into `root\name`. In that narrow case — ONLY
///   after confirming via non-following `symlink_metadata()` that `root` and
///   every ancestor are real non-reparse directories — we open and pin
///   `root\name` directly with `FILE_FLAG_OPEN_REPARSE_POINT` and without
///   `FILE_SHARE_DELETE` (which pins BOTH `root\name` and `root` against
///   rename/delete in NTFS), verify `GetFinalPathNameByHandleW` matches
///   `root\name` (ruling out any symlink/junction along `root` or its
///   ancestors), and verify `Part::Store` admin ACL on `root\name` when
///   `require_admin_acl` is `true` (a non-admin cannot forge an admin-owned
///   child directory).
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
    if let Some(name) = sub
        && !is_single_normal_name(std::ffi::OsStr::new(name))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name} is not a single subdirectory name"),
        ));
    }

    let allow_traverse_child_only =
        !create && sub.is_some() && access == DirAccess::AdminWriteUsersRead;

    let root_pinned = if create {
        let root_access = if sub.is_some() {
            DirAccess::AdminOnly
        } else {
            access
        };
        Some(create_and_pin_dir_io(
            root,
            require_admin_acl.then_some(root_access),
        )?)
    } else if allow_traverse_child_only {
        // Confirm `root` and every ancestor exist as non-reparse directories
        // BEFORE attempting to open `root`, so a junction or non-directory at
        // `root` ALWAYS fails closed and never falls through to child-only
        // traversal.
        ensure_ancestors_no_reparse(root)?;
        let meta = root.symlink_metadata()?;
        if is_reparse_metadata(&meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", root.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a directory", root.display()),
            ));
        }
        match open_dir_no_follow_pinned_io(root) {
            Ok(pair) => Some(pair),
            Err(err) if is_os_access_denied(&err) => None,
            Err(err) => return Err(err),
        }
    } else {
        Some(open_dir_no_follow_pinned_io(root)?)
    };

    if let Some((root_handle, root_canonical)) = root_pinned {
        if require_admin_acl {
            verify_store_acl(&root_handle, root)?;
        }

        let Some(sub_name) = sub else {
            return Ok(PinnedDir {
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

        return Ok(PinnedDir {
            _root: root_handle,
            _child: Some(child_handle),
            path: child_canonical,
        });
    }

    // Read-only traversal through an `SDDL_ADMIN_ONLY` parent `root` into an
    // `AdminWriteUsersRead` child directory (`logs`, `reports`). Holding
    // `child_handle` open without `FILE_SHARE_DELETE` pins BOTH `child` and
    // `root` against rename/delete in NTFS, `same_final_path` proves no
    // ancestor or leaf traversed a reparse point, and `verify_store_acl`
    // verifies `child`'s own Owner + DACL when `require_admin_acl` is set.
    let sub_name = sub.expect("allow_traverse_child_only requires sub.is_some()");
    let child = root.join(sub_name);
    let (child_handle, child_canonical) = open_dir_no_follow_pinned_io(&child)?;
    if require_admin_acl {
        verify_store_acl(&child_handle, &child)?;
    }

    Ok(PinnedDir {
        _root: child_handle,
        _child: None,
        path: child_canonical,
    })
}

/// Whether `err` is specifically an OS-level `ERROR_ACCESS_DENIED` (Win32
/// code 5), distinguishing kernel DACL denials from synthetic
/// `ErrorKind::PermissionDenied` errors raised by WinMedic's own reparse checks.
pub(crate) fn is_os_access_denied(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

/// Open a regular file at `path` for read-only inspection when its parent
/// directory cannot be opened directly (`ERROR_ACCESS_DENIED`, e.g. an
/// `SDDL_ADMIN_ONLY` root traversed by an unelevated caller into a readable
/// file).
///
/// Preserves every anti-reparse and TOCTOU invariant:
/// - Verifies `path` and every ancestor are non-reparse via `symlink_metadata`.
/// - Opens `path` directly with `FILE_FLAG_OPEN_REPARSE_POINT` and without
///   `FILE_SHARE_DELETE` (pinning both `path` and its ancestors in NTFS).
/// - Verifies the open handle is a non-reparse regular file whose
///   `GetFinalPathNameByHandleW` matches `path` (`same_final_path`).
/// - When `require_admin_acl` is `true`, verifies via the open handle that
///   only Administrators, SYSTEM, and TrustedInstaller can modify the file
///   (`Part::File`).
pub(crate) fn open_read_only_file_beneath_restricted_parent(
    path: &Path,
    require_admin_acl: bool,
) -> std::io::Result<std::fs::File> {
    ensure_ancestors_no_reparse(path)?;
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no parent directory", path.display()),
        ));
    };
    let parent_meta = parent.symlink_metadata()?;
    if is_reparse_metadata(&parent_meta) || !parent_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a link or non-directory", parent.display()),
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if is_reparse_metadata(&meta) || meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a link or non-file", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        let actual = final_path_of_file(&file)?;
        if !same_final_path(path, &actual) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} leads to {} through a link or junction",
                    path.display(),
                    actual.display()
                ),
            ));
        }
    }
    if require_admin_acl {
        verify_file_acl(&file, path)?;
    }
    Ok(file)
}

/// Open (and optionally create) `<app_root>\tmp` through the central
/// gatekeeper with [`DirAccess::AdminOnly`] (`SYSTEM` + `Administrators`
/// Full Control, protected DACL).
///
/// Shared by [`crate::modules::network::capi2`] and curated child-process
/// environments (`TEMP`/`TMP` in [`crate::utils::cmd`]) so both enforce the
/// exact same reparse-point and admin-ACL invariants.
pub fn open_app_tmp_dir_at(
    app_root: &Path,
    create: bool,
    require_admin_acl: bool,
) -> std::io::Result<PinnedAppDir> {
    open_app_dir_at(
        app_root,
        Some("tmp"),
        DirAccess::AdminOnly,
        create,
        require_admin_acl,
    )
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

fn verify_file_acl(handle: &std::fs::File, display_path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        match who_else_can_change_file(handle, Part::File) {
            Ok(None) => Ok(()),
            Ok(Some(who)) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{who} can change {}", display_path.display()),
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
    create_and_pin_dir_io(dir, Some(DirAccess::AdminOnly))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Create any missing components of `dir` (pinning each parent without
/// `FILE_SHARE_DELETE` before creating its child), and return the pinned
/// handle and verified canonical final path of `dir`.
fn create_and_pin_dir_io(
    dir: &Path,
    leaf_access: Option<DirAccess>,
) -> std::io::Result<(std::fs::File, PathBuf)> {
    let ancestors: Vec<&Path> = dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut pinned: Vec<std::fs::File> = Vec::new();
    let mut last_pinned: Option<PathBuf> = None;
    let mut final_pinned: Option<(std::fs::File, PathBuf)> = None;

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
                // junction in between checking and creating the directory.
                if let Some(parent) = folder
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty() && p.parent().is_some())
                    && last_pinned.as_deref() != Some(parent)
                {
                    let (handle, _) = open_dir_no_follow_pinned_io(parent)?;
                    pinned.push(handle);
                }
                match leaf_access {
                    Some(access) => {
                        let dir_access = if folder == dir {
                            access
                        } else {
                            DirAccess::AdminOnly
                        };
                        create_single_dir_with_access(folder, dir_access)?;
                    }
                    None => {
                        if let Err(err) = std::fs::create_dir(folder)
                            && err.kind() != std::io::ErrorKind::AlreadyExists
                        {
                            return Err(err);
                        }
                    }
                }
                let (handle, canonical) = open_dir_no_follow_pinned_io(folder)?;
                if folder == dir {
                    final_pinned = Some((handle, canonical));
                } else {
                    pinned.push(handle);
                    last_pinned = Some(folder.to_path_buf());
                }
            }
            Err(e) => return Err(e),
        }
    }

    if let Some(result) = final_pinned {
        return Ok(result);
    }
    open_dir_no_follow_pinned_io(dir)
}

pub(crate) fn is_single_normal_name(name: &std::ffi::OsStr) -> bool {
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

pub(crate) fn is_reparse_metadata(meta: &std::fs::Metadata) -> bool {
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

pub(crate) fn is_reparse_path(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| is_reparse_metadata(&meta))
}

/// Fail closed with `PermissionDenied` if `path` or any existing ancestor is a
/// symlink/junction or cannot be inspected. Missing components are ignored so
/// non-existent targets still report `NotFound` when opened without `create`.
fn ensure_ancestors_no_reparse(path: &Path) -> std::io::Result<()> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match ancestor.symlink_metadata() {
            Ok(meta) => {
                if is_reparse_metadata(&meta) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is a link or junction", ancestor.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{} could not be inspected ({e})", ancestor.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Open `canonical_dir.join(name)` without following reparse points and verify
/// the opened handle is a plain file whose final path matches the expected
/// path inside the pinned directory. When `require_admin_acl` is `true`, also
/// verifies via the handle that only Administrators, SYSTEM, and
/// TrustedInstaller can modify it (`Part::File`).
///
/// Caller must keep the pinned directory handle alive across this call.
pub(crate) fn open_verified_file_in_dir(
    canonical_dir: &Path,
    name: &std::ffi::OsStr,
    opts: &mut std::fs::OpenOptions,
    extra_flags: u32,
    require_admin_acl: bool,
) -> std::io::Result<std::fs::File> {
    if !is_single_normal_name(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a single file name", Path::new(name).display()),
        ));
    }
    let path = canonical_dir.join(name);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        // Never pass FILE_FLAG_DELETE_ON_CLOSE when opening a pre-existing
        // reparse point, otherwise closing the rejected handle could delete
        // the link itself.
        if extra_flags & FILE_FLAG_DELETE_ON_CLOSE != 0 && is_reparse_path(&path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", path.display()),
            ));
        }

        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | extra_flags);
        let file = opts.open(&path)?;
        let meta = file.metadata()?;
        if is_reparse_metadata(&meta) || meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or non-file", path.display()),
            ));
        }
        let actual = final_path_of_file(&file)?;
        if !same_final_path(&path, &actual) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} resolved outside pinned dir to {}",
                    path.display(),
                    actual.display()
                ),
            ));
        }
        if require_admin_acl {
            verify_file_acl(&file, &path)?;
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        let _ = (extra_flags, require_admin_acl);
        if is_reparse_path(&path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", path.display()),
            ));
        }
        let file = opts.open(&path)?;
        if file.metadata()?.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a directory", path.display()),
            ));
        }
        Ok(file)
    }
}

/// Open `path` using `opts` without following a symlink or directory junction
/// anywhere along `path` or on its final component.
///
/// Pins `path`'s parent directory without `FILE_SHARE_DELETE`, verifies
/// `GetFinalPathNameByHandleW` (`same_final_path`) on both the parent
/// directory and the opened file handle, checks the opened handle is not a
/// reparse point or directory, and optionally audits `Part::File` admin ACL.
pub(crate) fn open_file_no_follow(
    path: &Path,
    opts: &mut std::fs::OpenOptions,
    require_admin_acl: bool,
) -> std::io::Result<std::fs::File> {
    ensure_ancestors_no_reparse(path)?;
    let Some(file_name) = path.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        ));
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pinned = pin_dir(parent, false, DirAccess::AdminOnly, false)?;
    pinned.open_file(file_name, opts, 0, require_admin_acl)
}

/// Open `path` for reading without following reparse points and locked against
/// concurrent writes, renames, or deletions (`FILE_SHARE_READ` only on
/// Windows), verifying `same_final_path`, handle attributes, and optional
/// `Part::File` admin ACL.
pub(crate) fn open_locked_read_file(
    path: &Path,
    require_admin_acl: bool,
) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        opts.share_mode(FILE_SHARE_READ);
    }
    open_file_no_follow(path, &mut opts, require_admin_acl)
}

/// Mark an already-open verified file handle for deletion on close via
/// `SetFileInformationByHandle(FileDispositionInfo)`.
#[cfg(windows)]
pub(crate) fn mark_handle_delete_on_close(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Delete a verified plain file inside a pinned directory by opening it
/// without following reparse points and marking that exact open handle for
/// deletion on close. Refuses to delete symlinks, junctions, directories, or
/// files whose final path escapes `canonical_dir`.
pub(crate) fn remove_verified_file_in_dir(
    canonical_dir: &Path,
    name: &std::ffi::OsStr,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES};

        let mut opts = std::fs::OpenOptions::new();
        opts.access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(0);
        let file = open_verified_file_in_dir(canonical_dir, name, &mut opts, 0, false)?;
        mark_handle_delete_on_close(&file)
    }
    #[cfg(not(windows))]
    {
        if !is_single_normal_name(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a single file name", Path::new(name).display()),
            ));
        }
        let path = canonical_dir.join(name);
        let meta = path.symlink_metadata()?;
        if is_reparse_metadata(&meta) || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or non-file", path.display()),
            ));
        }
        std::fs::remove_file(path)
    }
}

/// Delete a verified plain file at `path` by pinning its parent directory
/// without `FILE_SHARE_DELETE` and deleting through a non-following handle.
pub(crate) fn remove_file_no_follow(path: &Path) -> std::io::Result<()> {
    ensure_ancestors_no_reparse(path)?;
    let Some(file_name) = path.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        ));
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pinned = pin_dir(parent, false, DirAccess::AdminOnly, false)?;
    pinned.remove_file(file_name)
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

    ensure_ancestors_no_reparse(dir)?;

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
    ensure_ancestors_no_reparse(dir)?;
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
///
/// If an intermediate directory denies `FILE_LIST_DIRECTORY` (such as an
/// `SDDL_ADMIN_ONLY` parent like `%ProgramData%\WinMedic` traversed by an
/// unelevated process into `logs\`), `GetLongPathNameW` fails on the full path
/// with `ERROR_ACCESS_DENIED`. In that case we expand the longest accessible
/// ancestor prefix and re-append the remaining leaf components verbatim so
/// 8.3 short names above the restricted parent (e.g. `C:\Users\RUNNER~1\...`)
/// still match `GetFinalPathNameByHandleW`.
#[cfg(windows)]
pub(crate) fn long_path_no_follow(path: &Path) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFullPathNameW, GetLongPathNameW};

    fn query_long_path(target: &Path) -> Option<PathBuf> {
        let wide_in = wide(target.as_os_str());
        let mut long_buf = vec![0u16; 512];
        loop {
            let len = unsafe {
                GetLongPathNameW(
                    wide_in.as_ptr(),
                    long_buf.as_mut_ptr(),
                    long_buf.len() as u32,
                )
            } as usize;
            match len {
                0 => return None,
                len if len < long_buf.len() => {
                    long_buf.truncate(len);
                    return Some(plain(&PathBuf::from(std::ffi::OsString::from_wide(
                        &long_buf,
                    ))));
                }
                len => long_buf.resize(len + 1, 0),
            }
        }
    }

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

    if let Some(expanded) = query_long_path(&full) {
        return expanded;
    }

    // Walk up until `GetLongPathNameW` succeeds on an accessible ancestor, then
    // re-append the unexpanded trailing components without following links.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = full.as_path();
    while let (Some(parent), Some(name)) = (cursor.parent(), cursor.file_name()) {
        tail.push(name.to_os_string());
        if let Some(mut expanded) = query_long_path(parent) {
            for component in tail.into_iter().rev() {
                expanded.push(component);
            }
            return expanded;
        }
        cursor = parent;
    }

    full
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
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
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
    let _descriptor = SecurityDescriptor(descriptor);
    let (owner, grants) =
        unsafe { read_descriptor(owner, dacl) }.ok_or("the permission list is not readable")?;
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

#[cfg(windows)]
struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
struct SecurityDescriptor(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct SecuritySnapshot {
    file_attributes: u32,
    owner: windows_sys::Win32::Security::PSID,
    dacl: *mut windows_sys::Win32::Security::ACL,
    descriptor: SecurityDescriptor,
}

/// Open `path` without following reparse points and capture its file
/// attributes together with its owner + DACL security descriptor.
#[cfg(windows)]
fn open_security_snapshot(path: &Path) -> std::io::Result<SecuritySnapshot> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
    };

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
        return Err(std::io::Error::last_os_error());
    }
    let handle = OwnedHandle(handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }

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
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }

    Ok(SecuritySnapshot {
        file_attributes: info.dwFileAttributes,
        owner,
        dacl,
        descriptor: SecurityDescriptor(descriptor),
    })
}

/// Read the raw `REPARSE_DATA_BUFFER` bytes from `path` via
/// `FSCTL_GET_REPARSE_POINT` on a non-following handle. Returns an I/O error
/// if `path` is missing, is not a reparse point, or cannot be queried.
#[cfg(windows)]
pub(crate) fn read_reparse_data(path: &Path) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            hdevice: HANDLE,
            dwiocontrolcode: u32,
            lpinbuffer: *const core::ffi::c_void,
            ninbuffersize: u32,
            lpoutbuffer: *mut core::ffi::c_void,
            noutbuffersize: u32,
            lpbytesreturned: *mut u32,
            lpoverlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated UTF-16 and all optional pointers are null.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let handle = OwnedHandle(handle);

    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    let mut returned: u32 = 0;
    // SAFETY: `handle.0` is a live kernel handle and `buffer` is valid for
    // `buffer.len()` bytes for the duration of the synchronous ioctl call.
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    buffer.truncate(returned as usize);
    Ok(buffer)
}

/// Inspect `path` without following reparse points on its final component,
/// returning raw `std::io::Error` so callers can distinguish OS
/// `ERROR_ACCESS_DENIED` from other failures.
#[cfg(windows)]
fn inspect_component_io(path: &Path) -> std::io::Result<ComponentInspection> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let snap = open_security_snapshot(path)?;
    let is_reparse = snap.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let (owner, grants) = unsafe { read_descriptor(snap.owner, snap.dacl) }.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the permission list is not readable",
        )
    })?;
    if is_reparse {
        Ok(ComponentInspection::ReparsePoint(owner, grants))
    } else {
        Ok(ComponentInspection::Security(owner, grants))
    }
}

/// Inspect `path` without following reparse points on its final component:
/// read the owner and DACL from the non-following handle itself and record
/// whether the component is a reparse point (junction, symlink, mount point).
#[cfg(windows)]
fn inspect_component(path: &Path) -> Result<ComponentInspection, String> {
    inspect_component_io(path).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn inspect_component_io(_path: &Path) -> std::io::Result<ComponentInspection> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "permissions are only read on Windows",
    ))
}

/// Create a brand-new file at `path` (`CREATE_NEW`, failing if anything
/// already exists) with `FILE_FLAG_OPEN_REPARSE_POINT` (and `SDDL_ADMIN_ONLY`
/// when `admin_only` is `true`), then attach `reparse_data` via
/// `FSCTL_SET_REPARSE_POINT` on that exact open handle.
///
/// If setting the reparse point fails, marks the open handle for deletion on
/// close so no empty file is leaked.
#[cfg(windows)]
pub(crate) fn write_reparse_data_new_file(
    path: &Path,
    reparse_data: &[u8],
    admin_only: bool,
) -> std::io::Result<()> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_WRITE_ATTRIBUTES,
    };

    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            hdevice: HANDLE,
            dwiocontrolcode: u32,
            lpinbuffer: *const core::ffi::c_void,
            ninbuffersize: u32,
            lpoutbuffer: *mut core::ffi::c_void,
            noutbuffersize: u32,
            lpbytesreturned: *mut u32,
            lpoverlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    let data_len = u32::try_from(reparse_data.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reparse buffer exceeds u32 length",
        )
    })?;
    let name = wide(path.as_os_str());
    let create_with = |sa: *const SECURITY_ATTRIBUTES| -> std::io::Result<std::fs::File> {
        // SAFETY: `name` is NUL-terminated UTF-16 and `sa` is either null or a
        // valid SECURITY_ATTRIBUTES pointer for the duration of this call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_WRITE | FILE_WRITE_ATTRIBUTES | DELETE,
                0,
                sa,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `handle` is a freshly created valid Win32 file handle owned here.
        Ok(unsafe { std::fs::File::from_raw_handle(handle) })
    };

    let file = if admin_only {
        with_attributes(SDDL_ADMIN_ONLY, |sa| create_with(sa))?
    } else {
        create_with(std::ptr::null())?
    };

    use std::os::windows::io::AsRawHandle;
    let mut returned: u32 = 0;
    // SAFETY: `file` holds a live kernel handle and `reparse_data` is valid for
    // `data_len` bytes across this synchronous ioctl.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            reparse_data.as_ptr().cast(),
            data_len,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = mark_handle_delete_on_close(&file);
        return Err(err);
    }
    Ok(())
}

/// Create a fresh, uniquely named directory directly inside `base_dir`
/// (failing/retrying on `AlreadyExists` — never reusing a pre-created folder),
/// applying `SDDL_ADMIN_ONLY` when `require_admin_acl` is `true` and verifying
/// non-reparse, `same_final_path`, and `Part::Store` ACL on the new directory.
#[cfg(windows)]
pub(crate) fn create_unique_admin_temp_dir(
    base_dir: &Path,
    prefix: &str,
    require_admin_acl: bool,
) -> std::io::Result<PathBuf> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    let (base_handle, base_canonical) = open_dir_no_follow_pinned_io(base_dir)?;
    if require_admin_acl {
        match who_else_can_change_file(&base_handle, Part::Folder) {
            Ok(None) => {}
            Ok(Some(who)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{who} can change {}", base_dir.display()),
                ));
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "the permissions of {} could not be read ({e})",
                        base_dir.display()
                    ),
                ));
            }
        }
    }

    for _ in 0..16 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        hasher.write_u64(seq);
        if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            hasher.write_u128(dur.as_nanos());
        }
        let name = format!("{prefix}-{}-{:016x}", std::process::id(), hasher.finish());
        let candidate = base_canonical.join(&name);

        let created = if require_admin_acl {
            with_attributes(SDDL_ADMIN_ONLY, |attributes| {
                if unsafe { CreateDirectoryW(wide(candidate.as_os_str()).as_ptr(), attributes) }
                    != 0
                {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
        } else {
            std::fs::create_dir(&candidate)
        };

        match created {
            Ok(()) => {
                let pinned = open_app_dir_at(
                    &candidate,
                    None,
                    DirAccess::AdminOnly,
                    false,
                    require_admin_acl,
                )?;
                return Ok(pinned.path().to_path_buf());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "could not create unique temp directory under {}",
            base_dir.display()
        ),
    ))
}

/// Inspect a single directory's owner, DACL (including `INHERITED_ACE` flags),
/// and SDDL string without following reparse points.
///
/// Missing paths (`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`) return
/// `Ok(DirSecurity::missing())` so callers can distinguish optional folders
/// (such as `Program Files (x86)`) from permission-read failures.
#[cfg(windows)]
pub(crate) fn inspect_dir_security(path: &Path) -> Result<DirSecurity, String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    let snap = match open_security_snapshot(path) {
        Ok(snap) => snap,
        Err(err)
            if matches!(
                err.raw_os_error().map(|c| c as u32),
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            ) =>
        {
            return Ok(DirSecurity::missing());
        }
        Err(err) => return Err(err.to_string()),
    };
    let is_dir = snap.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let is_reparse_point = snap.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;

    let info_flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
    let sddl = if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            snap.descriptor.0,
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

    let (owner, grants) = unsafe { read_descriptor_with_flags(snap.owner, snap.dacl) }
        .ok_or_else(|| "the permission list is not readable".to_string())?;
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
    let descriptor = SecurityDescriptor(descriptor);
    create(&SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    })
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

    #[cfg(windows)]
    #[test]
    fn gatekeeper_pins_dirs_and_opens_or_removes_files_without_following_reparse_points() {
        use std::ffi::OsStr;
        use std::io::ErrorKind;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = crate::utils::test_tmp::TempDir::new("acl_gatekeeper_unified");
        let parent = dir.create_dir("parent");
        let work = parent.join("nested").join("work");
        let victim = dir.create_dir("victim");
        let victim_file = victim.join("keep.txt");
        std::fs::write(&victim_file, b"untouched").unwrap();

        let junction = dir.join("junc");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        // 1. pin_dir(create=true) creates missing nested dirs while pinning
        //    parents, blocks renames of both leaf and ancestor, and allows
        //    concurrent read-pins.
        {
            let pinned = pin_dir(&work, true, DirAccess::AdminOnly, false).unwrap();
            assert!(same_final_path(&work, pinned.path()));
            let _second_pin = pin_dir(&work, false, DirAccess::AdminOnly, false).unwrap();
            assert!(std::fs::rename(&work, parent.join("work_swapped")).is_err());
            assert!(std::fs::rename(&parent, dir.join("parent_swapped")).is_err());
        }

        // 2. pin_dir(create=true) refuses junction ancestors without creating
        //    anything inside the junction target.
        let junc_create = pin_dir(&junction.join("new_sub"), true, DirAccess::AdminOnly, false);
        assert_eq!(junc_create.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert!(!victim.join("new_sub").exists());

        // 3. Table-driven open_file_no_follow & open_locked_read_file cases.
        let plain_file = work.join("data.bin");
        std::fs::write(&plain_file, b"payload").unwrap();
        let leaf_junction = work.join("leaf_junc");
        let made_leaf = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&leaf_junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made_leaf.status.success());

        let open_cases: [(&str, PathBuf, bool, Option<ErrorKind>); 7] = [
            ("plain_file_ok", plain_file.clone(), false, None),
            (
                "missing_file_not_found",
                work.join("absent.bin"),
                false,
                Some(ErrorKind::NotFound),
            ),
            (
                "missing_parent_not_found",
                work.join("no_such_dir").join("absent.bin"),
                false,
                Some(ErrorKind::NotFound),
            ),
            (
                "existing_behind_junction_denied",
                junction.join("keep.txt"),
                false,
                Some(ErrorKind::PermissionDenied),
            ),
            (
                "missing_behind_junction_denied",
                junction.join("absent.txt"),
                false,
                Some(ErrorKind::PermissionDenied),
            ),
            (
                "leaf_junction_denied",
                leaf_junction.clone(),
                false,
                Some(ErrorKind::PermissionDenied),
            ),
            (
                "user_file_admin_acl_denied",
                plain_file.clone(),
                true,
                Some(ErrorKind::PermissionDenied),
            ),
        ];

        for (case, path, require_admin_acl, expected_err) in open_cases {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            let res = open_file_no_follow(&path, &mut opts, require_admin_acl);
            assert_eq!(
                res.as_ref().err().map(std::io::Error::kind),
                expected_err,
                "open_file_no_follow case={case}"
            );

            let locked_res = open_locked_read_file(&path, require_admin_acl);
            assert_eq!(
                locked_res.as_ref().err().map(std::io::Error::kind),
                expected_err,
                "open_locked_read_file case={case}"
            );
        }

        // 4. open_locked_read_file blocks concurrent write/delete while allowing read.
        {
            let _held = open_locked_read_file(&plain_file, false).unwrap();
            assert_eq!(std::fs::read(&plain_file).unwrap(), b"payload");
            assert!(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&plain_file)
                    .is_err()
            );
            assert!(std::fs::remove_file(&plain_file).is_err());
        }

        // 5. Table-driven PinnedDir::remove_file & remove_file_no_follow cases.
        let pinned = pin_dir(&work, false, DirAccess::AdminOnly, false).unwrap();
        let remove_in_dir_cases: [(&str, &OsStr, Option<ErrorKind>); 4] = [
            ("plain_file_removed", OsStr::new("data.bin"), None),
            (
                "already_gone_not_found",
                OsStr::new("data.bin"),
                Some(ErrorKind::NotFound),
            ),
            (
                "leaf_junction_denied",
                OsStr::new("leaf_junc"),
                Some(ErrorKind::PermissionDenied),
            ),
            (
                "traversal_invalid_input",
                OsStr::new(r"..\outside.txt"),
                Some(ErrorKind::InvalidInput),
            ),
        ];
        for (case, name, expected_err) in remove_in_dir_cases {
            let res = pinned.remove_file(name);
            assert_eq!(
                res.as_ref().err().map(std::io::Error::kind),
                expected_err,
                "PinnedDir::remove_file case={case}"
            );
        }
        drop(pinned);

        assert!(!plain_file.exists());
        assert_eq!(
            remove_file_no_follow(&junction.join("keep.txt"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), b"untouched");

        // 6. FILE_FLAG_DELETE_ON_CLOSE refuses a pre-existing reparse point
        //    without deleting the junction itself.
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;

            let pinned = pin_dir(&work, false, DirAccess::AdminOnly, false).unwrap();
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).share_mode(0);
            let res = pinned.open_file(
                OsStr::new("leaf_junc"),
                &mut opts,
                FILE_FLAG_DELETE_ON_CLOSE,
                false,
            );
            assert_eq!(res.unwrap_err().kind(), ErrorKind::PermissionDenied);
            assert!(is_reparse_path(&leaf_junction));
        }

        // 7. read_reparse_data returns raw REPARSE_DATA_BUFFER for a real NTFS
        //    junction (IO_REPARSE_TAG_MOUNT_POINT) and fails on regular/missing paths.
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const ERROR_NOT_A_REPARSE_POINT: i32 = 4390;

        let raw_junc = read_reparse_data(&junction).expect("junction reparse buffer");
        assert!(raw_junc.len() >= 8);
        let tag = u32::from_le_bytes(raw_junc[0..4].try_into().unwrap());
        assert_eq!(tag, IO_REPARSE_TAG_MOUNT_POINT);

        let regular_err = read_reparse_data(&victim_file).unwrap_err();
        assert_eq!(regular_err.raw_os_error(), Some(ERROR_NOT_A_REPARSE_POINT));

        let missing_err = read_reparse_data(&work.join("does_not_exist")).unwrap_err();
        assert_eq!(missing_err.kind(), ErrorKind::NotFound);

        let _ = std::fs::remove_dir(&leaf_junction);
        let _ = std::fs::remove_dir(&junction);
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_unelevated_read_only_traversal_into_readable_child_preserves_pin_and_reparse_invariants()
     {
        use std::io::ErrorKind;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = crate::utils::test_tmp::TempDir::new("acl_traverse_admin_root");
        let restricted_root = dir.create_dir("WinMedic");
        let logs = dir.create_dir(r"WinMedic\logs");
        let tmp_sub = dir.create_dir(r"WinMedic\tmp");
        let victim = dir.create_dir("victim");
        let victim_logs = dir.create_dir(r"victim\logs");
        std::fs::write(logs.join("history.jsonl"), b"{}\n").unwrap();
        std::fs::write(victim_logs.join("history.jsonl"), b"{}\n").unwrap();

        let junction_sub = restricted_root.join("junc_logs");
        let made_sub =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junction_sub)
                .arg(&victim_logs)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
        assert!(made_sub.status.success());

        let junction_root = dir.join("WinMedic_junc");
        let made_root =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junction_root)
                .arg(&victim)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
        assert!(made_root.status.success());

        // Simulate an `SDDL_ADMIN_ONLY` parent root + `SDDL_ADMIN_WRITE_USERS_READ`
        // child dir: copy inherited allow ACEs onto children and deny
        // FILE_GENERIC_READ / READ_CONTROL on `restricted_root` itself.
        let _guard = DenyReadDirGuard::apply(&restricted_root, &[&logs, &tmp_sub]);

        // Confirm `restricted_root` really fails with OS ERROR_ACCESS_DENIED.
        let direct_root_err = open_dir_no_follow_pinned_io(&restricted_root)
            .expect_err("deny-read root must fail direct open");
        assert!(is_os_access_denied(&direct_root_err));

        // 1. Read-only open of `AdminWriteUsersRead` child (`logs`) succeeds,
        //    returns canonical path, and pins BOTH `logs` AND `restricted_root`
        //    against concurrent rename/junction swap.
        {
            let pinned = open_app_dir_at(
                &restricted_root,
                Some("logs"),
                DirAccess::AdminWriteUsersRead,
                false,
                false,
            )
            .expect("read-only traversal into readable logs child must succeed");
            assert!(same_final_path(&logs, pinned.path()));
            assert!(
                std::fs::rename(&logs, restricted_root.join("logs_swapped")).is_err(),
                "pinned child must block rename"
            );
            assert!(
                std::fs::rename(&restricted_root, dir.join("WinMedic_swapped")).is_err(),
                "pinned child handle must also block renaming restricted parent"
            );
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            let mut f = pinned
                .open_file(std::ffi::OsStr::new("history.jsonl"), &mut opts, 0, false)
                .expect("reading plain file inside pinned logs must succeed");
            let mut text = String::new();
            std::io::Read::read_to_string(&mut f, &mut text).unwrap();
            assert_eq!(text, "{}\n");
        }

        // 2. Table-driven negative & security invariant cases.
        struct TraverseCase<'a> {
            name: &'static str,
            root: &'a Path,
            sub: Option<&'static str>,
            access: DirAccess,
            create: bool,
            require_admin_acl: bool,
            expected: ErrorKind,
        }

        for case in [
            TraverseCase {
                name: "admin_only_sub_still_denied",
                root: &restricted_root,
                sub: Some("tmp"),
                access: DirAccess::AdminOnly,
                create: false,
                require_admin_acl: false,
                expected: ErrorKind::PermissionDenied,
            },
            TraverseCase {
                name: "create_true_never_bypasses_root_check",
                root: &restricted_root,
                sub: Some("logs"),
                access: DirAccess::AdminWriteUsersRead,
                create: true,
                require_admin_acl: false,
                expected: ErrorKind::PermissionDenied,
            },
            TraverseCase {
                name: "missing_child_returns_not_found",
                root: &restricted_root,
                sub: Some("absent_logs"),
                access: DirAccess::AdminWriteUsersRead,
                create: false,
                require_admin_acl: false,
                expected: ErrorKind::NotFound,
            },
            TraverseCase {
                name: "junction_child_under_restricted_root_denied",
                root: &restricted_root,
                sub: Some("junc_logs"),
                access: DirAccess::AdminWriteUsersRead,
                create: false,
                require_admin_acl: false,
                expected: ErrorKind::PermissionDenied,
            },
            TraverseCase {
                name: "junction_root_denied_even_for_readable_child",
                root: &junction_root,
                sub: Some("logs"),
                access: DirAccess::AdminWriteUsersRead,
                create: false,
                require_admin_acl: false,
                expected: ErrorKind::PermissionDenied,
            },
            TraverseCase {
                name: "user_owned_child_rejected_when_require_admin_acl",
                root: &restricted_root,
                sub: Some("logs"),
                access: DirAccess::AdminWriteUsersRead,
                create: false,
                require_admin_acl: true,
                expected: ErrorKind::PermissionDenied,
            },
        ] {
            let err = open_app_dir_at(
                case.root,
                case.sub,
                case.access,
                case.create,
                case.require_admin_acl,
            )
            .expect_err(case.name);
            assert_eq!(err.kind(), case.expected, "case={}", case.name);
        }

        drop(_guard);
        let _ = std::fs::remove_dir(&junction_sub);
        let _ = std::fs::remove_dir(&junction_root);
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_admin_only_windows_apps_problem_rejects_untrusted_trees_and_junctions() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = crate::utils::test_tmp::TempDir::new("acl_windows_apps_check");
        let fake_exe = dir.write_file(
            r"Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0_x64__8wekyb3d8bbwe\winget.exe",
            b"MZ",
        );
        // User-writable tree under temp must fail closed (wrong depth & untrusted ACL).
        assert!(admin_only_windows_apps_problem(&fake_exe).is_some());

        // Missing path under real Program Files\WindowsApps must fail closed.
        assert!(
            admin_only_windows_apps_problem(Path::new(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_0.0_x64__8wekyb3d8bbwe\winget.exe"
            ))
            .is_some()
        );

        // Junction pointing into System32 must fail closed.
        let junction = dir.join("sys_junc");
        let target = crate::utils::cmd::system_dir().unwrap_or(Path::new(r"C:\Windows\System32"));
        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junction)
                .arg(target)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
        assert!(made.status.success());
        assert!(admin_only_windows_apps_problem(&junction.join("cmd.exe")).is_some());
        let _ = std::fs::remove_dir(&junction);
    }
}

/// Test-only RAII guard that applies an explicit `DENY Everyone:(RD,REA,RA,RC)`
/// ACE onto `restricted_parent` (after decoupling inheritance on `readable_children`)
/// so unelevated tests in `%TEMP%` can exercise real Windows `ERROR_ACCESS_DENIED`
/// traversal through an `SDDL_ADMIN_ONLY`-like parent into a readable child dir.
#[cfg(all(windows, test))]
pub(crate) struct DenyReadDirGuard {
    parent: PathBuf,
}

#[cfg(all(windows, test))]
impl DenyReadDirGuard {
    pub(crate) fn apply(restricted_parent: &Path, readable_children: &[&Path]) -> Self {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let icacls = crate::utils::cmd::system_program("icacls.exe").expect("icacls.exe");
        for child in readable_children {
            let out = std::process::Command::new(&icacls)
                .arg(child)
                .args(["/inheritance:d", "/Q"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .expect("icacls /inheritance:d");
            assert!(out.status.success(), "{out:?}");
        }
        let deny = std::process::Command::new(&icacls)
            .arg(restricted_parent)
            .args(["/deny", "*S-1-1-0:(RD,REA,RA,RC)", "/Q"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("icacls /deny");
        assert!(deny.status.success(), "{deny:?}");
        Self {
            parent: restricted_parent.to_path_buf(),
        }
    }
}

#[cfg(all(windows, test))]
impl Drop for DenyReadDirGuard {
    fn drop(&mut self) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if let Ok(icacls) = crate::utils::cmd::system_program("icacls.exe") {
            let _ = std::process::Command::new(icacls)
                .arg(&self.parent)
                .args(["/remove:d", "*S-1-1-0", "/Q"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
}
