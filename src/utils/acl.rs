//! ACL inspection, protected directory creation, and reparse-proof handle pinning.

use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
#[cfg(windows)]
use std::ptr::{null, null_mut};

#[cfg(windows)]
use std::os::windows::{
    ffi::OsStrExt,
    fs::MetadataExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::{DELETE as FS_DELETE, *},
    System::Registry::*,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    File,
    Folder,
    Root,
    Store,
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub sid: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub account: Account,
    pub mask: u32,
    pub inherit_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirGrant {
    pub grant: Grant,
    pub inherited: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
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
        Self::default()
    }
}

const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_DELETE_CHILD: u32 = 0x0040;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0004;
const KEY_CREATE_LINK: u32 = 0x0020;

pub(crate) const SYSTEM_SID: &str = "S-1-5-18";
pub(crate) const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub(crate) const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
// Placeholders that no account signs in as; owner is validated separately.
const PLACEHOLDERS: [&str; 3] = ["S-1-3-0", "S-1-3-1", "S-1-3-4"];

fn change_rights(part: Part) -> u32 {
    let any = WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    match part {
        Part::File => any | DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE,
        Part::Folder => any | DELETE | FILE_DELETE_CHILD,
        Part::Root => any | FILE_DELETE_CHILD,
        Part::Store => {
            any | DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | GENERIC_WRITE
        }
        Part::Key => {
            any | DELETE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | GENERIC_WRITE
        }
    }
}

pub(crate) fn is_trusted_sid(sid: &str) -> bool {
    matches!(sid, SYSTEM_SID | ADMINISTRATORS_SID | TRUSTED_INSTALLER_SID)
        || PLACEHOLDERS.contains(&sid)
}

pub(crate) fn part_change_rights(part: Part) -> u32 {
    change_rights(part)
}

fn denied(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, msg.into())
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, msg.into())
}

/// First non-admin account that can alter `part`, or `"Everyone"` for a NULL DACL.
pub fn who_else_can_change(
    part: Part,
    owner: &Account,
    grants: Option<&[Grant]>,
) -> Option<String> {
    if !is_trusted_sid(&owner.sid) {
        return Some(owner.name.clone());
    }
    let Some(grants) = grants else {
        return Some("Everyone".to_string());
    };
    grants
        .iter()
        .find(|g| {
            (!g.inherit_only || part == Part::Store)
                && g.mask & change_rights(part) != 0
                && !is_trusted_sid(&g.account.sid)
        })
        .map(|g| g.account.name.clone())
}

/// True when `owner` and effective (non-inherit-only) `grants` restrict modification to admins.
pub fn is_admin_only_dir_security(owner: &Account, grants: Option<&[Grant]>) -> bool {
    is_trusted_sid(&owner.sid)
        && grants.is_some_and(|list| {
            !list.iter().any(|g| {
                !g.inherit_only
                    && g.mask & change_rights(Part::Store) != 0
                    && !is_trusted_sid(&g.account.sid)
            })
        })
}

/// Strip `\\?\` or `\\?\UNC\` verbatim prefixes added by `canonicalize`.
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

/// True when `dir` is non-reparse and modifiable only by admins; fails closed on error.
pub fn is_admin_only_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let Ok(snap) = open_security_snapshot(dir) else {
            return true;
        };
        if snap.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
        // SAFETY: `snap.owner` and `snap.dacl` point into the live `snap.descriptor`.
        let Some((owner, grants)) = (unsafe { read_descriptor(snap.owner, snap.dacl) }) else {
            return true;
        };
        is_admin_only_dir_security(&owner, grants.as_deref())
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        true
    }
}

#[cfg(windows)]
pub const SDDL_ADMIN_ONLY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
#[cfg(windows)]
pub const SDDL_ADMIN_WRITE_USERS_READ: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";
#[cfg(windows)]
pub const SDDL_FILE_ADMIN_WRITE_USERS_READ: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirAccess {
    AdminOnly,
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

/// Directory handle(s) held open without `FILE_SHARE_DELETE` to block rename/junction swaps.
#[must_use = "keep PinnedDir alive while using its path"]
#[derive(Debug)]
pub struct PinnedDir {
    _root: File,
    _child: Option<File>,
    path: PathBuf,
}

impl PinnedDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn open_file(
        &self,
        name: &OsStr,
        opts: &mut OpenOptions,
        extra_flags: u32,
        require_admin_acl: bool,
    ) -> io::Result<File> {
        open_verified_file_in_dir(&self.path, name, opts, extra_flags, require_admin_acl)
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        remove_verified_file_in_dir(&self.path, name)
    }

    /// Consume the pin and return the leaf directory handle, keeping it pinned.
    pub(crate) fn into_leaf_handle(self) -> File {
        self._child.unwrap_or(self._root)
    }
}

pub type PinnedAppDir = PinnedDir;

pub(crate) fn pin_dir(
    dir: &Path,
    create: bool,
    access: DirAccess,
    require_admin_acl: bool,
) -> io::Result<PinnedDir> {
    open_app_dir_at(dir, None, access, create, require_admin_acl)
}

/// Open (and optionally create) `root` and optional immediate child `sub` without following links.
pub fn open_app_dir_at(
    root: &Path,
    sub: Option<&str>,
    access: DirAccess,
    create: bool,
    require_admin_acl: bool,
) -> io::Result<PinnedAppDir> {
    if let Some(name) = sub
        && !is_single_normal_name(OsStr::new(name))
    {
        return Err(invalid(format!("{name} is not a single subdirectory name")));
    }
    let root_pinned = if create {
        let root_acc = sub.map_or(access, |_| DirAccess::AdminOnly);
        Some(create_and_pin_dir_io(
            root,
            require_admin_acl.then_some(root_acc),
        )?)
    } else if !create && sub.is_some() && access == DirAccess::AdminWriteUsersRead {
        // Verify root & ancestors before opening so a junction never falls through to child open.
        ensure_ancestors_no_reparse(root)?;
        verify_plain_dir_meta(&root.symlink_metadata()?, root)?;
        match open_dir_no_follow_pinned_io(root) {
            Ok(pair) => Some(pair),
            Err(err) if is_os_access_denied(&err) => None,
            Err(err) => return Err(err),
        }
    } else {
        Some(open_dir_no_follow_pinned_io(root)?)
    };

    if let Some((ref rh, ref rc)) = root_pinned {
        if require_admin_acl {
            verify_handle_acl(rh, Part::Store, root)?;
        }
        let Some(name) = sub else {
            let (_root, path) = root_pinned.unwrap();
            return Ok(PinnedDir {
                _root,
                _child: None,
                path,
            });
        };
        if create {
            create_dir_maybe_sddl(&rc.join(name), require_admin_acl.then_some(access))?;
        }
    }

    let name = sub.expect("sub required when root_pinned is None or returned above");
    let target = root_pinned
        .as_ref()
        .map_or_else(|| root.join(name), |(_, rc)| rc.join(name));
    let (ch, path) = open_dir_no_follow_pinned_io(&target)?;
    if require_admin_acl {
        verify_handle_acl(&ch, Part::Store, &target)?;
    }
    let (_root, _child) = match root_pinned {
        Some((rh, _)) => (rh, Some(ch)),
        None => (ch, None),
    };
    Ok(PinnedDir {
        _root,
        _child,
        path,
    })
}

/// True for OS-level `ERROR_ACCESS_DENIED` (code 5), distinct from synthetic reparse denials.
pub(crate) fn is_os_access_denied(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

/// Read-only open of a plain file beneath a restricted parent that denies directory listing.
pub(crate) fn open_read_only_file_beneath_restricted_parent(
    path: &Path,
    require_admin_acl: bool,
) -> io::Result<File> {
    ensure_ancestors_no_reparse(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| invalid("path has no parent"))?;
    verify_plain_dir_meta(&parent.symlink_metadata()?, parent)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = opts.open(path)?;
    verify_plain_file_handle(&file, path, require_admin_acl)?;
    Ok(file)
}

pub fn open_app_tmp_dir_at(
    app_root: &Path,
    create: bool,
    require_admin_acl: bool,
) -> io::Result<PinnedAppDir> {
    open_app_dir_at(
        app_root,
        Some("tmp"),
        DirAccess::AdminOnly,
        create,
        require_admin_acl,
    )
}

fn verify_plain_dir_meta(meta: &Metadata, path: &Path) -> io::Result<()> {
    if is_reparse_metadata(meta) || !meta.is_dir() {
        return Err(denied(format!(
            "{} is a link or non-directory",
            path.display()
        )));
    }
    Ok(())
}

fn verify_plain_file_handle(file: &File, path: &Path, require_admin_acl: bool) -> io::Result<()> {
    let meta = file.metadata()?;
    if is_reparse_metadata(&meta) || meta.is_dir() {
        return Err(denied(format!("{} is a link or non-file", path.display())));
    }
    #[cfg(windows)]
    {
        let actual = final_path_of_file(file)?;
        if !same_final_path(path, &actual) {
            return Err(denied(format!(
                "{} leads to {} via a link",
                path.display(),
                actual.display()
            )));
        }
    }
    if require_admin_acl {
        verify_handle_acl(file, Part::File, path)?;
    }
    Ok(())
}

fn verify_handle_acl(handle: &File, part: Part, display_path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    match who_else_can_change_file(handle, part) {
        Ok(None) => Ok(()),
        Ok(Some(who)) => Err(denied(format!(
            "{who} can change {}",
            display_path.display()
        ))),
        Err(e) => Err(denied(format!(
            "the permissions of {} could not be read ({e})",
            display_path.display()
        ))),
    }
    #[cfg(not(windows))]
    {
        let _ = (handle, part, display_path);
        Ok(())
    }
}

fn create_and_pin_dir_io(
    dir: &Path,
    leaf_access: Option<DirAccess>,
) -> io::Result<(File, PathBuf)> {
    let ancestors: Vec<&Path> = dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let (mut pinned, mut last_pinned, mut final_pinned) = (Vec::new(), None::<PathBuf>, None);
    for folder in ancestors.into_iter().rev() {
        match folder.symlink_metadata() {
            Ok(meta) => verify_plain_dir_meta(&meta, folder)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Pin non-root parent before creating its child to block junction races.
                if let Some(parent) = folder
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty() && p.parent().is_some())
                    && last_pinned.as_deref() != Some(parent)
                {
                    pinned.push(open_dir_no_follow_pinned_io(parent)?.0);
                }
                let a = leaf_access.map(|acc| {
                    if folder == dir {
                        acc
                    } else {
                        DirAccess::AdminOnly
                    }
                });
                create_dir_maybe_sddl(folder, a)?;
                let pair = open_dir_no_follow_pinned_io(folder)?;
                if folder == dir {
                    final_pinned = Some(pair);
                } else {
                    pinned.push(pair.0);
                    last_pinned = Some(folder.to_path_buf());
                }
            }
            Err(e) => return Err(e),
        }
    }
    match final_pinned {
        Some(pair) => Ok(pair),
        None => open_dir_no_follow_pinned_io(dir),
    }
}

pub(crate) fn is_single_normal_name(name: &OsStr) -> bool {
    let mut parts = Path::new(name).components();
    matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(_)), None)
    )
}

pub(crate) fn is_reparse_metadata(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) fn is_reparse_path(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| is_reparse_metadata(&meta))
}

fn ensure_ancestors_no_reparse(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match ancestor.symlink_metadata() {
            Ok(meta) if is_reparse_metadata(&meta) => {
                return Err(denied(format!(
                    "{} is a link or junction",
                    ancestor.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(denied(format!(
                    "{} could not be inspected ({e})",
                    ancestor.display()
                )));
            }
        }
    }
    Ok(())
}

fn pin_parent_of(path: &Path) -> io::Result<(PinnedDir, &OsStr)> {
    ensure_ancestors_no_reparse(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("path has no file name"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((pin_dir(parent, false, DirAccess::AdminOnly, false)?, name))
}

/// Open `canonical_dir\name` without following links; caller must hold the pinned dir handle.
pub(crate) fn open_verified_file_in_dir(
    canonical_dir: &Path,
    name: &OsStr,
    opts: &mut OpenOptions,
    extra_flags: u32,
    require_admin_acl: bool,
) -> io::Result<File> {
    if !is_single_normal_name(name) {
        return Err(invalid(format!(
            "{} is not a single file name",
            Path::new(name).display()
        )));
    }
    let path = canonical_dir.join(name);
    #[cfg(windows)]
    {
        // Avoid passing DELETE_ON_CLOSE onto an existing link, which would delete it on close.
        if extra_flags & FILE_FLAG_DELETE_ON_CLOSE != 0 && is_reparse_path(&path) {
            return Err(denied(format!("{} is a link or junction", path.display())));
        }
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | extra_flags);
    }
    #[cfg(not(windows))]
    {
        let _ = extra_flags;
        if is_reparse_path(&path) {
            return Err(denied("link or junction"));
        }
    }
    let file = opts.open(&path)?;
    verify_plain_file_handle(&file, &path, require_admin_acl)?;
    Ok(file)
}

/// Create a new file `canonical_dir\name` with an explicit SDDL, refusing links.
#[cfg(windows)]
pub(crate) fn create_new_file_with_sddl(
    canonical_dir: &Path,
    name: &OsStr,
    access: u32,
    share: u32,
    sddl: &str,
) -> io::Result<File> {
    if !is_single_normal_name(name) {
        return Err(invalid(format!(
            "{} is not a single file name",
            Path::new(name).display()
        )));
    }
    let path = canonical_dir.join(name);
    let wpath = wide(path.as_os_str());
    let file = with_attributes(sddl, |attrs| {
        // SAFETY: `wpath` is null-terminated and `attrs` stays valid for `CreateFileW`.
        let handle = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                access,
                share,
                attrs,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is a newly created, owned Win32 file handle.
        Ok(unsafe { File::from_raw_handle(handle) })
    })?;
    if let Err(err) = verify_plain_file_handle(&file, &path, false) {
        let _ = mark_handle_delete_on_close(&file);
        return Err(err);
    }
    Ok(file)
}

pub(crate) fn open_file_no_follow(
    path: &Path,
    opts: &mut OpenOptions,
    require_admin_acl: bool,
) -> io::Result<File> {
    let (pinned, name) = pin_parent_of(path)?;
    pinned.open_file(name, opts, 0, require_admin_acl)
}

pub(crate) fn open_locked_read_file(path: &Path, require_admin_acl: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    opts.share_mode(FILE_SHARE_READ);
    open_file_no_follow(path, &mut opts, require_admin_acl)
}

#[cfg(windows)]
pub(crate) fn mark_handle_delete_on_close(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `file` is live and `info` outlives the call.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } != 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn remove_verified_file_in_dir(canonical_dir: &Path, name: &OsStr) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut opts = OpenOptions::new();
        opts.access_mode(FS_DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(0);
        mark_handle_delete_on_close(&open_verified_file_in_dir(
            canonical_dir,
            name,
            &mut opts,
            0,
            false,
        )?)
    }
    #[cfg(not(windows))]
    {
        if !is_single_normal_name(name) {
            return Err(invalid("invalid file name"));
        }
        let path = canonical_dir.join(name);
        let meta = path.symlink_metadata()?;
        if is_reparse_metadata(&meta) || !meta.is_file() {
            return Err(denied("not a plain file"));
        }
        std::fs::remove_file(path)
    }
}

pub(crate) fn remove_file_no_follow(path: &Path) -> io::Result<()> {
    let (pinned, name) = pin_parent_of(path)?;
    pinned.remove_file(name)
}

fn open_dir_no_follow_pinned_io(dir: &Path) -> io::Result<(File, PathBuf)> {
    ensure_ancestors_no_reparse(dir)?;
    #[cfg(windows)]
    {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?;
        verify_plain_dir_meta(&handle.metadata()?, dir)?;
        let final_path = final_path_of_file(&handle)?;
        if !same_final_path(dir, &final_path) {
            return Err(denied(format!(
                "{} leads to {} via a link",
                dir.display(),
                final_path.display()
            )));
        }
        Ok((handle, final_path))
    }
    #[cfg(not(windows))]
    {
        verify_plain_dir_meta(&dir.symlink_metadata()?, dir)?;
        Ok((File::open(dir)?, dir.to_path_buf()))
    }
}

#[cfg(windows)]
fn query_wide_path(mut f: impl FnMut(*mut u16, u32) -> u32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = vec![0u16; 512];
    loop {
        match f(buf.as_mut_ptr(), buf.len() as u32) as usize {
            0 => return None,
            n if n < buf.len() => {
                buf.truncate(n);
                return Some(plain(&PathBuf::from(std::ffi::OsString::from_wide(&buf))));
            }
            n => buf.resize(n + 1, 0),
        }
    }
}

#[cfg(windows)]
pub(crate) fn final_path_of_file(file: &File) -> io::Result<PathBuf> {
    // SAFETY: `file` is valid and `query_wide_path` passes a buffer of `cap` u16s.
    query_wide_path(|ptr, cap| unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), ptr, cap, 0)
    })
    .ok_or_else(io::Error::last_os_error)
}

#[cfg(windows)]
fn long_path_no_follow(path: &Path) -> PathBuf {
    let query_long = |t: &Path| {
        let w = wide(t.as_os_str());
        query_wide_path(|ptr, cap| unsafe { GetLongPathNameW(w.as_ptr(), ptr, cap) })
    };
    let w = wide(path.as_os_str());
    let full = query_wide_path(|ptr, cap| unsafe {
        GetFullPathNameW(w.as_ptr(), cap, ptr, std::ptr::null_mut())
    })
    .unwrap_or_else(|| plain(path));
    if let Some(expanded) = query_long(&full) {
        return expanded;
    }
    let (mut p, mut q) = (vec![], full.as_path());
    while let (Some(par), Some(name)) = (q.parent(), q.file_name()) {
        p.push(name.to_os_string());
        if let Some(mut exp) = query_long(par) {
            exp.extend(p.into_iter().rev());
            return exp;
        }
        q = par;
    }
    full
}

#[cfg(windows)]
pub(crate) fn same_final_path(expected: &Path, actual_final: &Path) -> bool {
    let norm = |p: &Path| {
        let s = plain(p).to_string_lossy().into_owned();
        if s.len() > 3 {
            s.trim_end_matches('\\').to_string()
        } else {
            s
        }
    };
    norm(&long_path_no_follow(expected)).eq_ignore_ascii_case(&norm(actual_final))
}

#[cfg(windows)]
pub fn who_else_can_change_file(file: &File, part: Part) -> Result<Option<String>, String> {
    who_else_can_change_object(file.as_raw_handle(), SE_FILE_OBJECT, part)
}

#[cfg(windows)]
pub fn who_else_can_change_key(key: &winreg::RegKey) -> Result<Option<String>, String> {
    who_else_can_change_object(key.raw_handle(), SE_REGISTRY_KEY, Part::Key)
}

#[cfg(windows)]
fn get_security_info(
    handle: HANDLE,
    object: SE_OBJECT_TYPE,
) -> io::Result<(PSID, *mut ACL, SecurityDescriptor)> {
    let (mut owner, mut dacl, mut desc): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
        (null_mut(), null_mut(), null_mut());
    // SAFETY: `handle` is live; output descriptor is owned by `SecurityDescriptor`.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            object,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut desc,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok((owner, dacl, SecurityDescriptor(desc)))
}

#[cfg(windows)]
fn who_else_can_change_object(
    handle: HANDLE,
    object: SE_OBJECT_TYPE,
    part: Part,
) -> Result<Option<String>, String> {
    let (owner, dacl, _desc) = get_security_info(handle, object).map_err(|e| e.to_string())?;
    // SAFETY: `owner` and `dacl` remain valid while `_desc` is alive.
    let (owner, grants) =
        unsafe { read_descriptor(owner, dacl) }.ok_or("the permission list is not readable")?;
    Ok(who_else_can_change(part, &owner, grants.as_deref()))
}

#[cfg(windows)]
fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string_and_free(ptr: *mut u16) -> String {
    let len = (0..).take_while(|&i| unsafe { *ptr.add(i) } != 0).count();
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
    unsafe { LocalFree(ptr.cast()) };
    text
}

#[cfg(windows)]
struct OwnedHandle(HANDLE);
#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[cfg(windows)]
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);
#[cfg(windows)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

#[cfg(windows)]
struct SecuritySnapshot {
    file_attributes: u32,
    owner: PSID,
    dacl: *mut ACL,
    descriptor: SecurityDescriptor,
}

#[cfg(windows)]
fn open_security_snapshot(path: &Path) -> io::Result<SecuritySnapshot> {
    let name = wide(path.as_os_str());
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            share,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = OwnedHandle(handle);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (owner, dacl, descriptor) = get_security_info(handle.0, SE_FILE_OBJECT)?;
    Ok(SecuritySnapshot {
        file_attributes: info.dwFileAttributes,
        owner,
        dacl,
        descriptor,
    })
}

#[cfg(windows)]
pub(crate) fn inspect_dir_security(path: &Path) -> Result<DirSecurity, String> {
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
    let mut sddl_ptr: *mut u16 = null_mut();
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let sddl = (unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            snap.descriptor.0,
            SDDL_REVISION_1,
            info,
            &mut sddl_ptr,
            null_mut(),
        )
    } != 0
        && !sddl_ptr.is_null())
    .then(|| unsafe { wide_ptr_to_string_and_free(sddl_ptr) });
    let (owner, grants) = unsafe { read_descriptor_with_flags(snap.owner, snap.dacl) }
        .ok_or("the permission list is not readable")?;
    Ok(DirSecurity {
        exists: true,
        is_dir: snap.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        is_reparse_point: snap.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        owner: Some(owner),
        grants,
        sddl,
    })
}

#[cfg(not(windows))]
pub(crate) fn inspect_dir_security(_path: &Path) -> Result<DirSecurity, String> {
    Err("permissions are only read on Windows".to_string())
}

#[cfg(windows)]
unsafe fn read_descriptor_with_flags(
    owner: PSID,
    dacl: *mut ACL,
) -> Option<(Account, Option<Vec<DirGrant>>)> {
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
        if !matches!(header.AceType, 0 | 9) {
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

#[cfg(windows)]
unsafe fn read_descriptor(owner: PSID, dacl: *mut ACL) -> Option<(Account, Option<Vec<Grant>>)> {
    let (owner, grants) = unsafe { read_descriptor_with_flags(owner, dacl)? };
    Some((
        owner,
        grants.map(|v| v.into_iter().map(|d| d.grant).collect()),
    ))
}

#[cfg(windows)]
fn account(sid: PSID) -> Option<Account> {
    let mut string_sid: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut string_sid) } == 0 {
        return None;
    }
    let sid_text = unsafe { wide_ptr_to_string_and_free(string_sid) };
    let (mut name, mut domain, mut kind) = ([0u16; 256], [0u16; 256], 0 as SID_NAME_USE);
    let (mut nlen, mut dlen) = (name.len() as u32, domain.len() as u32);
    let found = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut nlen,
            domain.as_mut_ptr(),
            &mut dlen,
            &mut kind,
        )
    } != 0;
    let cstr = |b: &[u16]| {
        String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())])
    };
    let name = match (found, cstr(&domain), cstr(&name)) {
        (true, d, n) if !d.is_empty() => format!(r"{d}\{n}"),
        (true, _, n) if !n.is_empty() => n,
        _ => sid_text.clone(),
    };
    Some(Account {
        sid: sid_text,
        name,
    })
}

#[cfg(windows)]
fn with_attributes<T>(
    sddl: &str,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let sddl = wide(OsStr::new(sddl));
    let mut desc: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut desc,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let desc = SecurityDescriptor(desc);
    create(&SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: desc.0,
        bInheritHandle: 0,
    })
}

fn create_dir_maybe_sddl(folder: &Path, access: Option<DirAccess>) -> io::Result<()> {
    #[cfg(windows)]
    if let Some(acc) = access {
        return with_attributes(acc.sddl(), |attrs| {
            if unsafe { CreateDirectoryW(wide(folder.as_os_str()).as_ptr(), attrs) } != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(err)
            }
        });
    }
    let _ = access;
    match std::fs::create_dir(folder) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Open or create `HKLM\<path>` with a protected SYSTEM + Administrators DACL.
#[cfg(windows)]
pub fn create_admin_only_key(path: &str) -> io::Result<winreg::RegKey> {
    const SDDL: &str = "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";
    with_attributes(SDDL, |attrs| {
        let mut key = std::ptr::null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(OsStr::new(path)).as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                attrs,
                &mut key,
                null_mut(),
            )
        };
        if status == 0 {
            Ok(winreg::RegKey::predef(key))
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    })
}

#[cfg(all(windows, test))]
pub(crate) use crate::utils::test_tmp::DenyReadDirGuard;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::{TempDir, create_junction};

    const USERS: &str = "S-1-5-32-545";
    const MOD: u32 = 0x0013_01BF;
    const RX: u32 = 0x0012_00A9;

    #[test]
    fn acl_policy_and_dir_security() {
        let ac = |s: &str| Account {
            sid: s.into(),
            name: s.into(),
        };
        let gr = |s: &str, mask, inherit_only| Grant {
            account: ac(s),
            mask,
            inherit_only,
        };
        let (ti, bob) = (ac(TRUSTED_INSTALLER_SID), ac("S-1-5-21-1-2-3-1001"));
        let base = vec![
            gr(TRUSTED_INSTALLER_SID, 0x001F_01FF, false),
            gr(SYSTEM_SID, MOD, false),
            gr(ADMINISTRATORS_SID, MOD, false),
            gr(USERS, RX, false),
        ];
        for p in [Part::File, Part::Folder, Part::Root, Part::Store] {
            assert!(who_else_can_change(p, &ti, Some(&base)).is_none());
        }
        assert!(who_else_can_change(Part::File, &bob, Some(&base)).is_some());
        assert!(who_else_can_change(Part::File, &ti, None).is_some());
        for (mask, is_io) in [(0x0116, false), (MOD, true)] {
            let mut g = base.clone();
            g.push(gr(USERS, mask, is_io));
            assert!(who_else_can_change(Part::Folder, &ti, Some(&g)).is_none());
            assert!(who_else_can_change(Part::Store, &ti, Some(&g)).is_some());
            assert_eq!(is_admin_only_dir_security(&ti, Some(&g)), is_io);
        }
        assert!(!is_admin_only_dir_security(&bob, Some(&base)));
        assert!(!is_admin_only_dir_security(&ti, None));
        let mut kg = vec![
            gr(ADMINISTRATORS_SID, 0x000F_003F, false),
            gr(USERS, 0x0002_0019, false),
        ];
        assert!(who_else_can_change(Part::Key, &ti, Some(&kg)).is_none());
        kg.push(gr(USERS, KEY_SET_VALUE, false));
        assert!(who_else_can_change(Part::Key, &ti, Some(&kg)).is_some());
        assert_eq!(plain(Path::new(r"\\?\C:\PF")), PathBuf::from(r"C:\PF"));
        assert_eq!(plain(Path::new(r"\\?\UNC\s\h")), PathBuf::from(r"\\s\h"));
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_sddl_gatekeeper_and_traversal() {
        assert!(is_admin_only_dir(crate::utils::cmd::system_dir().unwrap()));
        for (sddl, want_rx, want_mask) in [
            (SDDL_ADMIN_ONLY, false, RX),
            (SDDL_ADMIN_WRITE_USERS_READ, true, RX),
            (SDDL_FILE_ADMIN_WRITE_USERS_READ, true, FILE_GENERIC_READ),
        ] {
            with_attributes(sddl, |sa| {
                let sd = sa.lpSecurityDescriptor;
                let (mut o, mut dp, mut dacl, mut dd) = (null_mut(), 0, null_mut(), 0);
                let ok = unsafe {
                    GetSecurityDescriptorOwner(sd, &mut o, &mut dp)
                        & GetSecurityDescriptorDacl(sd, &mut dp, &mut dacl, &mut dd)
                };
                assert_ne!(ok, 0);
                let (oa, gs) = unsafe { read_descriptor(o, dacl) }.unwrap();
                assert_eq!(
                    (
                        oa.sid.as_str(),
                        who_else_can_change(Part::Store, &oa, gs.as_deref())
                    ),
                    (ADMINISTRATORS_SID, None)
                );
                assert_eq!(
                    gs.unwrap()
                        .iter()
                        .any(|g| g.account.sid == USERS && g.mask == want_mask),
                    want_rx
                );
                Ok(())
            })
            .unwrap();
        }
        let d = TempDir::new("acl_z");
        let p = d.create_dir("p");
        let v = d.create_dir(r"v\logs");
        let vf = d.write_file(r"v\logs\k", b"s");
        let data = d.write_file(r"p\d", b"ok");
        let no = d.join("no");
        let j = d.join("j");
        let lj = p.join("lj");
        let (root, logs) = (d.create_dir("W"), d.create_dir(r"W\logs"));
        let (jsub, jroot) = (root.join("jl"), d.join("Wj"));
        for (l, t) in [(&j, &v), (&lj, &v), (&jsub, &v)] {
            create_junction(l, t);
        }
        create_junction(&jroot, v.parent().unwrap());
        let (ao, rw) = (DirAccess::AdminOnly, DirAccess::AdminWriteUsersRead);
        let pd = Some(ErrorKind::PermissionDenied);
        let k = |r, s, a, cr, req| open_app_dir_at(r, s, a, cr, req).err().map(|e| e.kind());
        assert!(!is_admin_only_dir(&p) && is_admin_only_dir(&no) && is_admin_only_dir(&j));
        for (r, s, a, cr, req, exp) in [
            (&j, Some("t"), ao, true, true, pd),
            (&p, Some("t"), ao, true, true, pd),
            (&no, None, ao, false, true, Some(ErrorKind::NotFound)),
            (
                &p,
                Some(r"..\v"),
                ao,
                true,
                false,
                Some(ErrorKind::InvalidInput),
            ),
        ] {
            assert_eq!(k(r, s, a, cr, req), exp);
        }
        assert!(
            open_locked_read_file(&data, false).is_ok()
                && open_locked_read_file(&data, true).is_err()
                && open_locked_read_file(&j.join("k"), false).is_err()
        );
        let pin = pin_dir(&p, false, ao, false).unwrap();
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).share_mode(0);
        assert_eq!(
            pin.open_file(
                OsStr::new("lj"),
                &mut opts,
                FILE_FLAG_DELETE_ON_CLOSE,
                false
            )
            .unwrap_err()
            .kind(),
            ErrorKind::PermissionDenied
        );
        assert!(is_reparse_path(&lj) && vf.exists());
        drop(pin);
        let _g = DenyReadDirGuard::apply(&root, &[&logs]);
        let tp = open_app_dir_at(&root, Some("logs"), rw, false, false).unwrap();
        assert!(same_final_path(&logs, tp.path()) && std::fs::rename(&root, d.join("mv")).is_err());
        drop(tp);
        for (r, s, a, cr, req) in [
            (&root, Some("t"), ao, false, false),
            (&root, Some("logs"), rw, true, false),
            (&root, Some("jl"), rw, false, false),
            (&jroot, Some("logs"), rw, false, false),
            (&root, Some("logs"), rw, false, true),
        ] {
            assert_eq!(k(r, s, a, cr, req), pd);
        }
        drop(_g);
        for rem in [&lj, &j, &jsub, &jroot] {
            let _ = std::fs::remove_dir(rem);
        }
    }
}
