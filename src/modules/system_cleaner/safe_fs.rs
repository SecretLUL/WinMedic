//! Handle-based, TOCTOU-free directory traversal and file deletion on Windows.
//!
//! Walking user-writable directories (`%TEMP%`, browser caches, Explorer's icon
//! cache) by string path is vulnerable to symlink/junction swap races (such as
//! NTFS oplock attacks): an unprivileged process can replace a validated folder
//! or sibling subdirectory with an NTFS junction pointing at a protected system
//! directory between `symlink_metadata()` and `read_dir()`/`remove_file()`.
//!
//! This module eliminates that class of TOCTOU by:
//! 1. Opening the root directory component-by-component from the volume root
//!    using `NtCreateFile` relative to each verified parent directory handle
//!    with `FILE_OPEN_REPARSE_POINT`, rejecting any symlink or junction along
//!    the path.
//! 2. Holding directory handles open without `FILE_SHARE_DELETE` while sweeping
//!    inside them so the directory cannot be renamed or swapped mid-walk.
//! 3. Enumerating entries directly from the open directory handle via
//!    `GetFileInformationByHandleEx(FileFullDirectoryInfo)`.
//! 4. Opening each child entry relative to its parent directory handle via
//!    `NtCreateFile` with `FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED`,
//!    verifying that the parent handle is still a non-reparse directory and
//!    that the opened child's canonical NT path (`GetFinalPathNameByHandleW`)
//!    is a direct child of the parent on the same volume, then deleting it
//!    through that same handle via `SetFileInformationByHandle`.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, Prefix};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    OPEN_EXISTING, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_NT,
};

use super::sweep::CleanStats;

const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const FILE_OPEN: u32 = 1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_OPEN_NO_RECALL: u32 = 0x0040_0000;

const STATUS_OPLOCK_BREAK_IN_PROGRESS: i32 = 0x0000_0108u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056u32 as i32;
const STATUS_REPARSE_POINT_ENCOUNTERED: i32 = 0xC000_0275u32 as i32;

const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const FILE_SHARE_NO_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

/// Number of 100-nanosecond intervals between 1601-01-01 and 1970-01-01 UTC.
const WINDOWS_TO_UNIX_EPOCH_100NS: i64 = 116_444_736_000_000_000;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
}

/// Owned Win32 file/directory handle closed on drop.
pub(crate) struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel handles are process-wide entries in the process handle
// table and may be used or closed from any thread in the same process.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned valid handle opened by `CreateFileW` or
        // `NtCreateFile`.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Why [`open_dir_no_follow`] refused or failed to open a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenDirError {
    /// The directory or one of its ancestors does not exist.
    NotFound,
    /// The directory itself or an ancestor is a symlink, junction, or reparse point.
    LinkOrReparse,
    /// Any other OS error (e.g., access denied, sharing violation, not a directory).
    Other,
}

/// Metadata for one entry read from an open directory handle.
pub(crate) struct DirEntryInfo {
    pub(crate) name_utf16: Vec<u16>,
    pub(crate) attributes: u32,
    pub(crate) file_size: u64,
    pub(crate) creation_time: i64,
    pub(crate) last_write_time: i64,
}

/// Lazy iterator over entries in an open directory handle using
/// `GetFileInformationByHandleEx(FileFullDirectoryInfo)`.
pub(crate) struct DirEntries {
    dir: HANDLE,
    buf: Vec<u64>,
    first: bool,
    done: bool,
    batch: std::vec::IntoIter<DirEntryInfo>,
}

impl DirEntries {
    pub(crate) fn new(dir: HANDLE) -> Self {
        Self {
            dir,
            // 64 KiB buffer, 8-byte aligned as required by FILE_FULL_DIR_INFO.
            buf: vec![0u64; 8192],
            first: true,
            done: false,
            batch: Vec::new().into_iter(),
        }
    }

    fn refill(&mut self) {
        while !self.done {
            let class = if self.first {
                self.first = false;
                FileFullDirectoryRestartInfo
            } else {
                FileFullDirectoryInfo
            };
            let buf_bytes = self.buf.len() * size_of::<u64>();
            // SAFETY: `self.dir` is a valid directory handle opened with
            // `FILE_LIST_DIRECTORY` and `self.buf` is 8-byte aligned with exact byte length.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    self.dir,
                    class,
                    self.buf.as_mut_ptr().cast(),
                    buf_bytes as u32,
                )
            };
            if ok == 0 {
                let _ = unsafe { GetLastError() };
                self.done = true;
                return;
            }

            let mut parsed = Vec::new();
            let base = self.buf.as_ptr() as *const u8;
            let mut offset = 0usize;
            let name_field_offset = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            loop {
                if offset + size_of::<FILE_FULL_DIR_INFO>() > buf_bytes {
                    break;
                }
                // SAFETY: `offset` is bounded within `self.buf` and aligned by the
                // kernel to 8-byte boundaries (`FILE_FULL_DIR_INFO` alignment).
                let entry = unsafe { &*(base.add(offset) as *const FILE_FULL_DIR_INFO) };
                let name_bytes = entry.FileNameLength as usize;
                let name_start = offset + name_field_offset;
                if name_bytes > 0
                    && name_bytes.is_multiple_of(2)
                    && name_start + name_bytes <= buf_bytes
                {
                    // SAFETY: `name_start..name_start + name_bytes` lies inside
                    // `self.buf` and `FILE_FULL_DIR_INFO.FileName` is 2-byte aligned.
                    let name_slice = unsafe {
                        std::slice::from_raw_parts(
                            base.add(name_start) as *const u16,
                            name_bytes / 2,
                        )
                    };
                    if name_slice != [b'.' as u16] && name_slice != [b'.' as u16, b'.' as u16] {
                        parsed.push(DirEntryInfo {
                            name_utf16: name_slice.to_vec(),
                            attributes: entry.FileAttributes,
                            file_size: entry.EndOfFile.max(0) as u64,
                            creation_time: entry.CreationTime,
                            last_write_time: entry.LastWriteTime,
                        });
                    }
                }
                if entry.NextEntryOffset == 0 {
                    break;
                }
                let next = offset.saturating_add(entry.NextEntryOffset as usize);
                if next <= offset || next >= buf_bytes {
                    break;
                }
                offset = next;
            }
            if !parsed.is_empty() {
                self.batch = parsed.into_iter();
                return;
            }
            // A batch containing only `.` and `..` means keep advancing until
            // the kernel signals `ERROR_NO_MORE_FILES`.
        }
    }
}

impl Iterator for DirEntries {
    type Item = DirEntryInfo;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.batch.next() {
            return Some(item);
        }
        if self.done {
            return None;
        }
        self.refill();
        self.batch.next()
    }
}

/// Query `BY_HANDLE_FILE_INFORMATION` on an already-open handle.
pub(crate) fn file_info(handle: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open file/directory handle and `info` is valid writable memory.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return None;
    }
    Some(info)
}

/// Whether `handle` is currently a real directory without `FILE_ATTRIBUTE_REPARSE_POINT`.
///
/// An unprivileged owner can convert an already-open, empty directory handle
/// into a mount point via `FSCTL_SET_REPARSE_POINT` (which only needs
/// `FILE_WRITE_ATTRIBUTES`, bypassing `FILE_SHARE_WRITE`). Callers must re-check
/// this before and after relative opens.
pub(crate) fn is_verified_non_reparse_dir(handle: HANDLE) -> bool {
    file_info(handle).is_some_and(|info| {
        info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

/// Query the canonical NT device path (`\Device\HarddiskVolumeN\...`) of an
/// open handle with trailing backslashes removed.
pub(crate) fn final_nt_path(handle: HANDLE) -> Option<Vec<u16>> {
    let flags = VOLUME_NAME_NT | FILE_NAME_NORMALIZED;
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is open and `buf` has capacity `buf.len()` `u16` elements.
        let len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) }
                as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() {
            buf.truncate(len);
            break;
        }
        // `len` is the required buffer length including the terminating NUL.
        let next_cap = len.checked_add(1)?;
        if next_cap <= buf.len() {
            return None;
        }
        buf.resize(next_cap, 0);
    }
    while buf.last() == Some(&(b'\\' as u16)) {
        buf.pop();
    }
    if buf.is_empty() { None } else { Some(buf) }
}

/// Case-insensitive ordinal UTF-16 equality matching Win32/NTFS path semantics.
fn utf16_eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    let (Ok(len_a), Ok(len_b)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    // SAFETY: `a` and `b` are valid UTF-16 slices of lengths `len_a` and `len_b`.
    unsafe { CompareStringOrdinal(a.as_ptr(), len_a, b.as_ptr(), len_b, 1) == CSTR_EQUAL }
}

/// Whether canonical NT path `child_nt` (trailing `\` stripped) names a direct
/// child of canonical NT path `parent_nt` (trailing `\` stripped).
fn is_direct_child_nt_path(parent_nt: &[u16], child_nt: &[u16]) -> bool {
    if parent_nt.is_empty() || child_nt.len() <= parent_nt.len() + 1 {
        return false;
    }
    let Some(last_sep) = child_nt.iter().rposition(|&ch| ch == b'\\' as u16) else {
        return false;
    };
    let child_parent = &child_nt[..last_sep];
    let child_leaf = &child_nt[last_sep + 1..];
    !child_leaf.is_empty() && utf16_eq_ignore_case(child_parent, parent_nt)
}

/// Whether canonical NT path `candidate_nt` (trailing `\` stripped) lies
/// strictly inside canonical NT path `root_nt` (trailing `\` stripped).
fn is_descendant_nt_path(root_nt: &[u16], candidate_nt: &[u16]) -> bool {
    if root_nt.is_empty() || candidate_nt.len() <= root_nt.len() + 1 {
        return false;
    }
    candidate_nt[root_nt.len()] == b'\\' as u16
        && utf16_eq_ignore_case(&candidate_nt[..root_nt.len()], root_nt)
}

/// Verify that `parent` is still a non-reparse directory and that `child`
/// resolved to a direct child of `parent` on the same volume.
///
/// Closes the NTFS `RootDirectory` reparse-point swap window (e.g. oplock +
/// `FSCTL_SET_REPARSE_POINT` converting an already-open directory handle into
/// a mount point): `NtCreateFile` evaluates reparse points on `RootDirectory`
/// whenever `ObjectName` is non-empty, even with `FILE_OPEN_REPARSE_POINT`.
/// Checking both `parent`'s current attributes and `child`'s resolved NT path
/// fails closed even if an attacker removes the reparse point right after
/// `NtCreateFile` returns.
fn verify_direct_child(parent: HANDLE, child: HANDLE) -> Result<(), i32> {
    let Some(parent_info) = file_info(parent) else {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    };
    if parent_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || parent_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    }
    let Some(child_info) = file_info(child) else {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    };
    if child_info.dwVolumeSerialNumber != parent_info.dwVolumeSerialNumber {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    }
    let (Some(parent_nt), Some(child_nt)) = (final_nt_path(parent), final_nt_path(child)) else {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    };
    if !is_direct_child_nt_path(&parent_nt, &child_nt) {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    }
    Ok(())
}

/// Verify that `root` is still a non-reparse directory and that `candidate`
/// resides strictly inside `root` on the same volume.
pub(crate) fn is_handle_within_root(root: HANDLE, candidate: HANDLE) -> bool {
    let Some(root_info) = file_info(root) else {
        return false;
    };
    if root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || root_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return false;
    }
    let Some(candidate_info) = file_info(candidate) else {
        return false;
    };
    if candidate_info.dwVolumeSerialNumber != root_info.dwVolumeSerialNumber {
        return false;
    }
    let (Some(root_nt), Some(candidate_nt)) = (final_nt_path(root), final_nt_path(candidate))
    else {
        return false;
    };
    is_descendant_nt_path(&root_nt, &candidate_nt)
}

/// Open a single child name relative to an already-open parent directory handle
/// without following any reparse point on either the parent or the child.
pub(crate) fn open_relative(
    parent: HANDLE,
    name_utf16: &[u16],
    desired_access: u32,
    share_access: u32,
    extra_create_options: u32,
) -> Result<OwnedHandle, i32> {
    // Reject empty names, dot segments, or any embedded separator/NUL so the
    // kernel can only resolve a single direct child of `parent`.
    if name_utf16.is_empty()
        || name_utf16 == [b'.' as u16]
        || name_utf16 == [b'.' as u16, b'.' as u16]
        || name_utf16
            .iter()
            .any(|&ch| ch == 0 || ch == b'\\' as u16 || ch == b'/' as u16)
    {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let Ok(byte_len) = u16::try_from(name_utf16.len().saturating_mul(2)) else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };

    // Refuse to resolve relative to a parent that has been converted into a
    // reparse point since it was opened.
    if !is_verified_non_reparse_dir(parent) {
        return Err(STATUS_REPARSE_POINT_ENCOUNTERED);
    }

    let unicode_name = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_utf16.as_ptr(),
    };
    let object_attrs = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent,
        object_name: &unicode_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut io_status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let create_options = extra_create_options
        | FILE_OPEN_REPARSE_POINT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_OPEN_NO_RECALL
        | FILE_COMPLETE_IF_OPLOCKED
        | FILE_SYNCHRONOUS_IO_NONALERT;

    // SAFETY: All pointers reference live stack values for the duration of the
    // synchronous `NtCreateFile` call, and `parent` is a valid directory handle.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &object_attrs,
            &mut io_status,
            std::ptr::null(),
            0,
            share_access,
            FILE_OPEN,
            create_options,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        // Never block waiting on an oplock held by an untrusted process: close
        // the handle immediately and treat the entry as in-use/locked.
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            drop(OwnedHandle(handle));
        }
        return Err(STATUS_OPLOCK_BREAK_IN_PROGRESS);
    }
    if status < 0 || handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(status);
    }

    let owned = OwnedHandle(handle);
    verify_direct_child(parent, owned.as_raw())?;
    Ok(owned)
}

/// Open `path` as a directory by walking component-by-component from the volume
/// root without following any symlink, NTFS junction, or other reparse point.
///
/// When `lock_delete` is `true`, the final directory handle is opened without
/// `FILE_SHARE_DELETE`, preventing other processes from renaming or replacing
/// the directory while the handle is held.
pub(crate) fn open_dir_no_follow(
    path: &Path,
    lock_delete: bool,
) -> Result<OwnedHandle, OpenDirError> {
    let abs;
    let target = if path.is_absolute() {
        path
    } else {
        abs = std::env::current_dir()
            .map_err(|_| OpenDirError::Other)?
            .join(path);
        abs.as_path()
    };

    let mut comps = target.components();
    let volume_root = match comps.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                format!(r"\\?\{}:\", drive as char)
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                format!(
                    r"\\?\UNC\{}\{}\",
                    server.to_string_lossy(),
                    share.to_string_lossy()
                )
            }
            _ => return Err(OpenDirError::Other),
        },
        _ => return Err(OpenDirError::Other),
    };

    let mut segments: Vec<Vec<u16>> = Vec::new();
    for comp in comps {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return Err(OpenDirError::Other),
            Component::Normal(seg) => {
                let wide: Vec<u16> = seg.encode_wide().collect();
                if !wide.is_empty() {
                    segments.push(wide);
                }
            }
            Component::Prefix(_) => return Err(OpenDirError::Other),
        }
    }

    let root_wide: Vec<u16> = OsString::from(&volume_root)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let root_access = if segments.is_empty() {
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else {
        FILE_READ_ATTRIBUTES | SYNCHRONIZE
    };
    let root_share = if segments.is_empty() && lock_delete {
        FILE_SHARE_NO_DELETE
    } else {
        FILE_SHARE_ALL
    };

    // SAFETY: `root_wide` is NUL-terminated UTF-16 naming a volume root.
    let raw_root = unsafe {
        CreateFileW(
            root_wide.as_ptr(),
            root_access,
            root_share,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw_root == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        return Err(if err.kind() == std::io::ErrorKind::NotFound {
            OpenDirError::NotFound
        } else {
            OpenDirError::Other
        });
    }
    let mut cur = OwnedHandle(raw_root);
    let root_info = file_info(cur.as_raw()).ok_or(OpenDirError::Other)?;
    if root_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OpenDirError::LinkOrReparse);
    }
    if root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(OpenDirError::Other);
    }

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let access = if is_last {
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        } else {
            FILE_READ_ATTRIBUTES | SYNCHRONIZE
        };
        let share = if is_last && lock_delete {
            FILE_SHARE_NO_DELETE
        } else {
            FILE_SHARE_ALL
        };
        let next = open_relative(cur.as_raw(), seg, access, share, 0).map_err(|status| {
            if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND {
                OpenDirError::NotFound
            } else if status == STATUS_REPARSE_POINT_ENCOUNTERED {
                OpenDirError::LinkOrReparse
            } else {
                OpenDirError::Other
            }
        })?;
        let info = file_info(next.as_raw()).ok_or(OpenDirError::Other)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(OpenDirError::LinkOrReparse);
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(OpenDirError::Other);
        }
        cur = next;
    }

    Ok(cur)
}

/// Mark an already-open handle for deletion via `SetFileInformationByHandle`.
///
/// Tries `FileDispositionInfoEx` with POSIX unlink + read-only ignore first
/// (NTFS on Windows 10+), then falls back to clearing `FILE_ATTRIBUTE_READONLY`
/// via `FileBasicInfo` and setting standard `FileDispositionInfo` for volumes
/// or objects that do not support `FileDispositionInfoEx`.
pub(crate) fn delete_by_handle(handle: HANDLE, attributes: u32) -> bool {
    let disp_ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `handle` is open with `DELETE` access and `disp_ex` matches
    // `FileDispositionInfoEx`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&raw const disp_ex).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return true;
    }

    let mut cleared_readonly = false;
    if attributes & FILE_ATTRIBUTE_READONLY != 0 {
        let stripped = attributes & !FILE_ATTRIBUTE_READONLY;
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: if stripped == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                stripped
            },
        };
        // SAFETY: `basic` has zero timestamps (telling Windows to leave them
        // unchanged) and valid attributes.
        let cleared = unsafe {
            SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&raw const basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        cleared_readonly = cleared != 0;
    }

    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `handle` is open with `DELETE` access and `disp` matches
    // `FileDispositionInfo`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const disp).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok != 0 {
        return true;
    }

    if cleared_readonly {
        // Restore read-only attribute if deletion failed (e.g. locked file).
        let restore = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: attributes,
        };
        unsafe {
            let _ = SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&raw const restore).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            );
        }
    }
    false
}

/// Convert a Win32 `FILETIME` struct into a signed 64-bit 100-ns tick count.
pub(crate) fn filetime_to_i64(ft: FILETIME) -> i64 {
    (((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)) as i64
}

/// Convert a Windows 100-ns FILETIME timestamp to [`SystemTime`].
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

/// Whether either `creation_time` or `last_write_time` is newer than `min_age`
/// (or in the future).
pub(crate) fn filetimes_within(
    creation_time: i64,
    last_write_time: i64,
    min_age: Duration,
) -> bool {
    if min_age.is_zero() {
        return false;
    }
    let now = SystemTime::now();
    [
        filetime_to_system_time(creation_time),
        filetime_to_system_time(last_write_time),
    ]
    .into_iter()
    .flatten()
    // A time in the future is no age to go by: the file stays.
    .any(|written| {
        now.duration_since(written)
            .map_or(true, |age| age < min_age)
    })
}

/// Whether `status` means the entry disappeared before we opened it.
pub(crate) fn is_gone_status(status: i32) -> bool {
    status == STATUS_OBJECT_NAME_NOT_FOUND
        || status == STATUS_OBJECT_PATH_NOT_FOUND
        || status == STATUS_DELETE_PENDING
}

/// Whether `status` means a parent handle turned into a reparse point or
/// redirected a child open outside its verified parent directory.
pub(crate) fn is_reparse_abort_status(status: i32) -> bool {
    status == STATUS_REPARSE_POINT_ENCOUNTERED
}

/// Open a child file/reparse-point handle for deletion relative to `parent`,
/// requesting `FILE_WRITE_ATTRIBUTES` when permitted so read-only files can be
/// unlinked even on filesystems without `FileDispositionInfoEx`.
pub(crate) fn open_child_for_delete(
    parent: HANDLE,
    name_utf16: &[u16],
) -> Result<OwnedHandle, i32> {
    match open_relative(
        parent,
        name_utf16,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_ALL,
        0,
    ) {
        Ok(handle) => Ok(handle),
        Err(status)
            if is_gone_status(status)
                || is_reparse_abort_status(status)
                || status == STATUS_OPLOCK_BREAK_IN_PROGRESS =>
        {
            Err(status)
        }
        Err(_) => open_relative(
            parent,
            name_utf16,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_ALL,
            0,
        ),
    }
}

/// Open a child directory handle relative to `parent` without `FILE_SHARE_DELETE`
/// so it cannot be renamed or swapped while being swept. Returns the handle and
/// whether `DELETE` access was granted (if another process holds the folder as a
/// working directory without `FILE_SHARE_DELETE`, falls back to read/list-only
/// so unlocked files inside can still be swept).
pub(crate) fn open_child_dir(
    parent: HANDLE,
    name_utf16: &[u16],
) -> Result<(OwnedHandle, bool), i32> {
    match open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    ) {
        Ok(handle) => return Ok((handle, true)),
        Err(status)
            if is_gone_status(status)
                || is_reparse_abort_status(status)
                || status == STATUS_OPLOCK_BREAK_IN_PROGRESS =>
        {
            return Err(status);
        }
        Err(_) => {}
    }
    match open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    ) {
        Ok(handle) => return Ok((handle, true)),
        Err(status)
            if is_gone_status(status)
                || is_reparse_abort_status(status)
                || status == STATUS_OPLOCK_BREAK_IN_PROGRESS =>
        {
            return Err(status);
        }
        Err(_) => {}
    }
    open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    )
    .map(|handle| (handle, false))
}

/// Open a child directory handle relative to `parent` without `FILE_SHARE_DELETE`
/// for read/list-only traversal (when the caller does not intend to remove the
/// subdirectory itself).
pub(crate) fn open_child_dir_readonly(
    parent: HANDLE,
    name_utf16: &[u16],
) -> Result<OwnedHandle, i32> {
    open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    )
}

/// Delete a single regular (non-directory, non-reparse) file named `file_name`
/// inside `dir` without following any symlink or junction along `dir` or on the
/// file itself.
pub(crate) fn delete_named_regular_file(dir: &Path, file_name: &str) -> bool {
    let Ok(dir_handle) = open_dir_no_follow(dir, true) else {
        return false;
    };
    let name_utf16: Vec<u16> = OsString::from(file_name).encode_wide().collect();
    let Ok(file_handle) = open_child_for_delete(dir_handle.as_raw(), &name_utf16) else {
        return false;
    };
    if !is_handle_within_root(dir_handle.as_raw(), file_handle.as_raw()) {
        return false;
    }
    let Some(info) = file_info(file_handle.as_raw()) else {
        return false;
    };
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return false;
    }
    delete_by_handle(file_handle.as_raw(), info.dwFileAttributes)
}

/// Delete regular (non-directory, non-reparse) files inside an already-open
/// directory handle whose file names satisfy `matches`, without recursing and
/// without touching any reparse point.
pub(crate) fn clean_matching_files_in_handle(
    dir: &OwnedHandle,
    matches: &dyn Fn(&str) -> bool,
) -> CleanStats {
    let mut stats = CleanStats::default();
    if !is_verified_non_reparse_dir(dir.as_raw()) {
        return stats;
    }
    for entry in DirEntries::new(dir.as_raw()) {
        if !is_verified_non_reparse_dir(dir.as_raw()) {
            break;
        }
        let name = OsString::from_wide(&entry.name_utf16);
        if !matches(&name.to_string_lossy()) {
            continue;
        }
        if entry.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        match open_child_for_delete(dir.as_raw(), &entry.name_utf16) {
            Ok(handle) => {
                if !is_handle_within_root(dir.as_raw(), handle.as_raw()) {
                    break;
                }
                let Some(info) = file_info(handle.as_raw()) else {
                    stats.skipped_locked += 1;
                    stats.locked_bytes += entry.file_size;
                    continue;
                };
                if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                    != 0
                {
                    continue;
                }
                let len = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
                if delete_by_handle(handle.as_raw(), info.dwFileAttributes) {
                    stats.freed_bytes += len;
                    stats.deleted_files += 1;
                } else {
                    stats.skipped_locked += 1;
                    stats.locked_bytes += len;
                }
            }
            Err(status) if is_reparse_abort_status(status) => break,
            Err(status) if is_gone_status(status) => {}
            Err(_) => {
                stats.skipped_locked += 1;
                stats.locked_bytes += entry.file_size;
            }
        }
    }
    stats
}

/// Count regular (non-directory, non-reparse) files inside `path` whose file
/// names satisfy `matches`, refusing to follow links anywhere along `path` or
/// on any child entry.
pub(crate) fn scan_matching_files_in_dir(
    path: &Path,
    matches: &dyn Fn(&str) -> bool,
) -> (usize, u64) {
    let Ok(dir) = open_dir_no_follow(path, false) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in DirEntries::new(dir.as_raw()) {
        if entry.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        let name = OsString::from_wide(&entry.name_utf16);
        if matches(&name.to_string_lossy()) {
            count += 1;
            bytes = bytes.saturating_add(entry.file_size);
        }
    }
    (count, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_READ_DATA};
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
    const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const REQUEST_OPLOCK_CURRENT_VERSION: u16 = 1;
    const REQUEST_OPLOCK_INPUT_FLAG_REQUEST: u32 = 0x0000_0001;
    const OPLOCK_LEVEL_CACHE_READ: u32 = 0x0000_0001;
    const OPLOCK_LEVEL_CACHE_HANDLE: u32 = 0x0000_0002;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: HANDLE,
    }

    #[repr(C)]
    struct RequestOplockInputBuffer {
        structure_version: u16,
        structure_length: u16,
        requested_oplock_level: u32,
        flags: u32,
    }

    #[repr(C)]
    struct RequestOplockOutputBuffer {
        structure_version: u16,
        structure_length: u16,
        original_oplock_level: u32,
        new_oplock_level: u32,
        flags: u32,
        access_mode: u32,
        share_mode: u16,
        _pad: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            hdevice: HANDLE,
            dwiocontrolcode: u32,
            lpinbuffer: *const c_void,
            ninbuffersize: u32,
            lpoutbuffer: *mut c_void,
            noutbuffersize: u32,
            lpbytesreturned: *mut u32,
            lpoverlapped: *mut c_void,
        ) -> i32;
        fn CancelIoEx(h_file: HANDLE, lp_overlapped: *mut c_void) -> i32;
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("winmedic_safe_fs_{tag}_{}_{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn to_utf16(s: &str) -> Vec<u16> {
        OsString::from(s).encode_wide().collect()
    }

    /// Convert an existing empty directory into an NTFS mount point pointing at
    /// `target` via `FSCTL_SET_REPARSE_POINT` (unprivileged, uses only
    /// `FILE_WRITE_ATTRIBUTES`).
    fn set_mount_point(dir: &Path, target: &Path) {
        let dir_wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let raw = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            raw,
            INVALID_HANDLE_VALUE,
            "open dir for FSCTL_SET_REPARSE_POINT failed: {}",
            std::io::Error::last_os_error()
        );
        let handle = OwnedHandle(raw);

        let print_str = target.to_string_lossy();
        let subst_str = format!(r"\??\{print_str}");
        let subst_u16: Vec<u16> = OsString::from(&subst_str).encode_wide().collect();
        let print_u16: Vec<u16> = OsString::from(print_str.as_ref()).encode_wide().collect();

        let subst_bytes = (subst_u16.len() * 2) as u16;
        let print_bytes = (print_u16.len() * 2) as u16;
        let print_offset = subst_bytes + 2;
        let path_buf_bytes = print_offset + print_bytes + 2;
        let reparse_data_len = 8 + path_buf_bytes;

        let mut buf: Vec<u8> = Vec::with_capacity(8 + reparse_data_len as usize);
        buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend_from_slice(&reparse_data_len.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
        buf.extend_from_slice(&subst_bytes.to_le_bytes()); // SubstituteNameLength
        buf.extend_from_slice(&print_offset.to_le_bytes()); // PrintNameOffset
        buf.extend_from_slice(&print_bytes.to_le_bytes()); // PrintNameLength
        for u in &subst_u16 {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
        for u in &print_u16 {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());

        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle.as_raw(),
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr().cast(),
                buf.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            ok,
            0,
            "FSCTL_SET_REPARSE_POINT failed: {}",
            std::io::Error::last_os_error()
        );
    }

    fn delete_mount_point(dir: &Path) {
        let dir_wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let raw = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return;
        }
        let handle = OwnedHandle(raw);
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        let mut returned: u32 = 0;
        unsafe {
            let _ = DeviceIoControl(
                handle.as_raw(),
                FSCTL_DELETE_REPARSE_POINT,
                buf.as_ptr().cast(),
                buf.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            );
        }
    }

    #[test]
    fn direct_child_and_descendant_nt_path_checks_enforce_boundaries() {
        let vol_root = to_utf16(r"\Device\HarddiskVolume3");
        let vol_child = to_utf16(r"\Device\HarddiskVolume3\Users");
        assert!(is_direct_child_nt_path(&vol_root, &vol_child));
        assert!(is_descendant_nt_path(&vol_root, &vol_child));

        let stage = to_utf16(r"\Device\HarddiskVolume3\Temp\stage");
        let direct = to_utf16(r"\Device\HarddiskVolume3\TEMP\STAGE\target.txt");
        let nested = to_utf16(r"\Device\HarddiskVolume3\Temp\stage\sub\target.txt");
        let sibling_prefix = to_utf16(r"\Device\HarddiskVolume3\Temp\stage2\target.txt");
        let victim = to_utf16(r"\Device\HarddiskVolume3\VictimParent\target.txt");
        let other_vol = to_utf16(r"\Device\HarddiskVolume4\Temp\stage\target.txt");

        assert!(is_direct_child_nt_path(&stage, &direct));
        assert!(is_descendant_nt_path(&stage, &direct));

        assert!(!is_direct_child_nt_path(&stage, &nested));
        assert!(is_descendant_nt_path(&stage, &nested));

        assert!(!is_direct_child_nt_path(&stage, &sibling_prefix));
        assert!(!is_descendant_nt_path(&stage, &sibling_prefix));

        assert!(!is_direct_child_nt_path(&stage, &victim));
        assert!(!is_descendant_nt_path(&stage, &victim));

        assert!(!is_direct_child_nt_path(&stage, &stage));
        assert!(!is_descendant_nt_path(&stage, &stage));

        assert!(!is_direct_child_nt_path(&stage, &other_vol));
        assert!(!is_descendant_nt_path(&stage, &other_vol));
    }

    #[test]
    fn open_relative_rejects_in_place_reparse_point_mount_on_open_dir_handle() {
        let td = TempDir::new("reparse_swap");
        let stage = td.path().join("stage");
        let victim = td.path().join("victim");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        let secret = victim.join("secret.txt");
        std::fs::write(&secret, b"protected").unwrap();

        // Hold `stage` open without FILE_SHARE_DELETE, just like sweep_dir_handle.
        let stage_handle = open_dir_no_follow(&stage, true).expect("open clean stage dir");
        assert!(is_verified_non_reparse_dir(stage_handle.as_raw()));

        // Convert the already-open directory into a mount point pointing at `victim`.
        set_mount_point(&stage, &victim);

        // Pre-open & relative-open checks must detect the reparse point and refuse.
        assert!(!is_verified_non_reparse_dir(stage_handle.as_raw()));
        let secret_name = to_utf16("secret.txt");
        assert_eq!(
            open_child_for_delete(stage_handle.as_raw(), &secret_name).err(),
            Some(STATUS_REPARSE_POINT_ENCOUNTERED)
        );
        assert_eq!(
            open_child_dir(stage_handle.as_raw(), &secret_name).err(),
            Some(STATUS_REPARSE_POINT_ENCOUNTERED)
        );

        let stats = clean_matching_files_in_handle(&stage_handle, &|_| true);
        assert_eq!(stats.deleted_files, 0);
        assert_eq!(std::fs::read(&secret).unwrap(), b"protected");

        // Even if the attacker removes the mount point right after an out-of-tree
        // handle was obtained, post-open NT-path containment still rejects it.
        delete_mount_point(&stage);
        assert!(is_verified_non_reparse_dir(stage_handle.as_raw()));

        let victim_dir = open_dir_no_follow(&victim, false).expect("open victim dir");
        let victim_file = open_relative(
            victim_dir.as_raw(),
            &secret_name,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_ALL,
            0,
        )
        .expect("open victim file inside victim dir");
        assert_eq!(
            verify_direct_child(stage_handle.as_raw(), victim_file.as_raw()),
            Err(STATUS_REPARSE_POINT_ENCOUNTERED)
        );
        assert!(!is_handle_within_root(
            stage_handle.as_raw(),
            victim_file.as_raw()
        ));
        assert_eq!(std::fs::read(&secret).unwrap(), b"protected");
    }

    #[test]
    fn open_relative_does_not_block_on_oplocked_file() {
        let td = TempDir::new("oplock");
        let stage = td.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let trigger = stage.join("trigger.txt");
        let normal = stage.join("normal.txt");
        std::fs::write(&trigger, b"oplock me").unwrap();
        std::fs::write(&normal, b"regular").unwrap();

        // Open trigger.txt without FILE_SHARE_DELETE and acquire an RH handle
        // oplock — the exact setup that would otherwise block `NtCreateFile`
        // with `DELETE` access indefinitely until the oplock holder releases it.
        let trigger_wide: Vec<u16> = trigger.as_os_str().encode_wide().chain(Some(0)).collect();
        let raw_trigger = unsafe {
            CreateFileW(
                trigger_wide.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(raw_trigger, INVALID_HANDLE_VALUE);
        let trigger_handle = OwnedHandle(raw_trigger);

        let raw_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert!(!raw_event.is_null());
        let event_handle = OwnedHandle(raw_event);

        let input = RequestOplockInputBuffer {
            structure_version: REQUEST_OPLOCK_CURRENT_VERSION,
            structure_length: size_of::<RequestOplockInputBuffer>() as u16,
            requested_oplock_level: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE,
            flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
        };
        let mut output = Box::new(RequestOplockOutputBuffer {
            structure_version: REQUEST_OPLOCK_CURRENT_VERSION,
            structure_length: size_of::<RequestOplockOutputBuffer>() as u16,
            original_oplock_level: 0,
            new_oplock_level: 0,
            flags: 0,
            access_mode: 0,
            share_mode: 0,
            _pad: 0,
        });
        let mut overlapped = Box::new(Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: event_handle.as_raw(),
        });
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                trigger_handle.as_raw(),
                FSCTL_REQUEST_OPLOCK,
                (&raw const input).cast(),
                size_of::<RequestOplockInputBuffer>() as u32,
                (&raw mut *output).cast(),
                size_of::<RequestOplockOutputBuffer>() as u32,
                &mut returned,
                (&raw mut *overlapped).cast(),
            )
        };
        assert_eq!(ok, 0, "oplock request should pend asynchronously");
        assert_eq!(unsafe { GetLastError() }, ERROR_IO_PENDING);

        let stage_handle = open_dir_no_follow(&stage, true).expect("open stage");
        // Opening trigger.txt for delete must return immediately (never block
        // waiting on the unreleased oplock) and fail closed.
        let started = std::time::Instant::now();
        let trigger_res = open_child_for_delete(stage_handle.as_raw(), &to_utf16("trigger.txt"));
        assert!(
            trigger_res.is_err(),
            "oplocked handle without FILE_SHARE_DELETE must not open for delete"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "open_child_for_delete blocked on oplock for {:?}",
            started.elapsed()
        );

        // Unrelated normal files in the same directory still open cleanly.
        let normal_handle = open_child_for_delete(stage_handle.as_raw(), &to_utf16("normal.txt"))
            .expect("normal file should open cleanly");
        assert!(is_handle_within_root(
            stage_handle.as_raw(),
            normal_handle.as_raw()
        ));

        // Cancel/wait for the pending overlapped request before dropping buffers.
        unsafe {
            let _ = CancelIoEx(trigger_handle.as_raw(), (&raw mut *overlapped).cast());
            let _ = WaitForSingleObject(event_handle.as_raw(), 2_000);
        }
        drop(trigger_handle);
    }

    #[test]
    fn clean_path_contents_unlinks_child_junction_without_touching_target() {
        let td = TempDir::new("child_junction");
        let root = td.path().join("root");
        let link = root.join("link_to_victim");
        let victim = td.path().join("victim");
        std::fs::create_dir_all(&link).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        let keep = victim.join("keep.txt");
        std::fs::write(&keep, b"must survive").unwrap();
        set_mount_point(&link, &victim);

        let stats = super::super::sweep::clean_path_contents(&root);
        assert_eq!(stats.deleted_files, 1);
        assert!(!link.exists(), "junction entry itself should be unlinked");
        assert_eq!(
            std::fs::read(&keep).unwrap(),
            b"must survive",
            "junction target must never be modified or deleted"
        );
    }
}
