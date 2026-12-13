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
//!    `NtCreateFile` with `FILE_OPEN_REPARSE_POINT`, verifying its attributes
//!    on the opened handle via `GetFileInformationByHandle`, and deleting it
//!    through that same handle via `SetFileInformationByHandle`.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, Prefix};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, OPEN_EXISTING, SYNCHRONIZE,
    SetFileInformationByHandle,
};

use super::sweep::CleanStats;

const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const FILE_OPEN: u32 = 1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056u32 as i32;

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

/// Open a single child name relative to an already-open parent directory handle
/// without following any reparse point on that component.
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
    if status >= 0 && !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        Ok(OwnedHandle(handle))
    } else {
        Err(status)
    }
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

/// Open a child file/reparse-point handle for deletion relative to `parent`,
/// requesting `FILE_WRITE_ATTRIBUTES` when permitted so read-only files can be
/// unlinked even on filesystems without `FileDispositionInfoEx`.
pub(crate) fn open_child_for_delete(
    parent: HANDLE,
    name_utf16: &[u16],
) -> Result<OwnedHandle, i32> {
    open_relative(
        parent,
        name_utf16,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_ALL,
        0,
    )
    .or_else(|_| {
        open_relative(
            parent,
            name_utf16,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_ALL,
            0,
        )
    })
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
    if let Ok(handle) = open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    ) {
        return Ok((handle, true));
    }
    if let Ok(handle) = open_relative(
        parent,
        name_utf16,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
        FILE_SHARE_NO_DELETE,
        0,
    ) {
        return Ok((handle, true));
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
    for entry in DirEntries::new(dir.as_raw()) {
        let name = OsString::from_wide(&entry.name_utf16);
        if !matches(&name.to_string_lossy()) {
            continue;
        }
        if entry.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        match open_child_for_delete(dir.as_raw(), &entry.name_utf16) {
            Ok(handle) => {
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
