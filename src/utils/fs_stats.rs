//! Shared directory measurement and reparse-proof file I/O helpers.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

thread_local! {
    static WALK_CANCEL: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

fn walk_cancelled() -> bool {
    WALK_CANCEL.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    })
}

struct ScopedWalkCancel(Option<Arc<AtomicBool>>);

impl ScopedWalkCancel {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        Self(WALK_CANCEL.with(|slot| slot.borrow_mut().replace(flag)))
    }
}

impl Drop for ScopedWalkCancel {
    fn drop(&mut self) {
        let prev = self.0.take();
        WALK_CANCEL.with(|slot| *slot.borrow_mut() = prev);
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Format a byte count using binary (1024-based) units.
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirStats {
    pub bytes: u64,
    pub files: usize,
}

/// True if neither `path` nor any ancestor is a symlink or junction (fails closed on errors).
pub fn reached_without_link(path: &Path) -> bool {
    path.ancestors()
        .filter(|part| !part.as_os_str().is_empty())
        .all(|part| match part.symlink_metadata() {
            Ok(meta) => !meta.file_type().is_symlink(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        })
}

pub(crate) fn is_reparse_meta(meta: &std::fs::Metadata) -> bool {
    crate::utils::acl::is_reparse_metadata(meta)
}

pub(crate) fn is_reparse_path(path: &Path) -> bool {
    crate::utils::acl::is_reparse_path(path)
}

pub(crate) fn is_plain_file(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| !is_reparse_meta(&meta) && meta.is_file())
}

/// Holds verified directory handles open without `FILE_SHARE_DELETE`.
#[derive(Debug)]
pub(crate) enum PinnedDir {
    #[allow(dead_code)]
    App(crate::utils::acl::PinnedAppDir),
}

/// Pin `dir` without `FILE_SHARE_DELETE`; `%ProgramData%\WinMedic` routes through the ACL gatekeeper.
pub(crate) fn open_pinned_dir(dir: &Path, create: bool) -> std::io::Result<(PinnedDir, PathBuf)> {
    let pinned = match crate::utils::known_folders::classify_app_dir(dir) {
        crate::utils::known_folders::AppDirMatch::Root(root) => crate::utils::acl::open_app_dir_at(
            &root,
            None,
            crate::utils::acl::DirAccess::AdminOnly,
            create,
            true,
        )?,
        crate::utils::known_folders::AppDirMatch::Subdir { root, sub, access } => {
            crate::utils::acl::open_app_dir_at(&root, Some(&sub), access, create, true)?
        }
        crate::utils::known_folders::AppDirMatch::NestedDisallowed => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to open unexpected nested path inside WinMedic data dir: {}",
                    dir.display()
                ),
            ));
        }
        crate::utils::known_folders::AppDirMatch::Outside => {
            crate::utils::acl::pin_dir(dir, create, crate::utils::acl::DirAccess::AdminOnly, false)?
        }
    };
    let canonical = pinned.path().to_path_buf();
    Ok((PinnedDir::App(pinned), canonical))
}

/// Open `canonical_dir.join(name)` non-following and verify final path inside pinned dir.
pub(crate) fn open_verified_file(
    canonical_dir: &Path,
    name: &OsStr,
    opts: &mut OpenOptions,
    extra_flags: u32,
) -> std::io::Result<File> {
    crate::utils::acl::open_verified_file_in_dir(canonical_dir, name, opts, extra_flags, false)
}

#[cfg(windows)]
pub(crate) fn mark_handle_delete_on_close(file: &File) -> std::io::Result<()> {
    crate::utils::acl::mark_handle_delete_on_close(file)
}

/// Delete a verified plain file inside a pinned directory by open handle.
pub(crate) fn remove_verified_file(canonical_dir: &Path, name: &OsStr) -> std::io::Result<()> {
    crate::utils::acl::remove_verified_file_in_dir(canonical_dir, name)
}

#[cfg(windows)]
fn build_file_rename_info(
    target: &Path,
    anonymous: windows_sys::Win32::Storage::FileSystem::FILE_RENAME_INFO_0,
) -> std::io::Result<(Vec<u64>, u32)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_RENAME_INFO;

    let wide_name: Vec<u16> = target.as_os_str().encode_wide().collect();
    if wide_name.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rename target path is empty",
        ));
    }
    let name_bytes = wide_name
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rename target path is too long",
            )
        })?;
    let header_len = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let total_bytes = header_len + (wide_name.len() + 1) * std::mem::size_of::<u16>();
    let total_bytes_u32 = u32::try_from(total_bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rename target path is too long",
        )
    })?;
    let mut buf = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
    let info_ptr = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        (*info_ptr).Anonymous = anonymous;
        (*info_ptr).RootDirectory = std::ptr::null_mut();
        (*info_ptr).FileNameLength = name_bytes;
        let dst = std::ptr::addr_of_mut!((*info_ptr).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide_name.as_ptr(), dst, wide_name.len());
        *dst.add(wide_name.len()) = 0;
    }
    Ok((buf, total_bytes_u32))
}

#[cfg(windows)]
fn rename_open_handle(file: &File, target: &Path) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_RENAME_INFO, FILE_RENAME_INFO_0, FileRenameInfo, FileRenameInfoEx,
        SetFileInformationByHandle,
    };

    const REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    const POSIX_SEMANTICS: u32 = 0x0000_0002;
    let (mut buf, total_bytes) = build_file_rename_info(
        target,
        FILE_RENAME_INFO_0 {
            Flags: REPLACE_IF_EXISTS | POSIX_SEMANTICS,
        },
    )?;
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfoEx,
            buf.as_ptr().cast(),
            total_bytes,
        )
    } != 0
    {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    let fallback = matches!(
        err.raw_os_error().map(|code| code as u32),
        Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    );
    if !fallback {
        return Err(err);
    }
    unsafe {
        (*buf.as_mut_ptr().cast::<FILE_RENAME_INFO>()).Anonymous =
            FILE_RENAME_INFO_0 { ReplaceIfExists: 1 };
    }
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            buf.as_ptr().cast(),
            total_bytes,
        )
    } != 0
    {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Rename an open `DELETE`-access handle to `target` without replacing an existing entry.
#[cfg(windows)]
pub(crate) fn rename_open_handle_no_replace(file: &File, target: &Path) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_RENAME_INFO_0, FileRenameInfo, SetFileInformationByHandle,
    };

    let (buf, total_bytes) =
        build_file_rename_info(target, FILE_RENAME_INFO_0 { ReplaceIfExists: 0 })?;
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            buf.as_ptr().cast(),
            total_bytes,
        )
    } != 0
    {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Read a bounded UTF-8 file without following symlinks or junctions.
pub fn read_to_string_bounded_no_follow(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::Read;

    let mut opts = OpenOptions::new();
    opts.read(true);
    let file = match open_no_follow(path, &mut opts) {
        Ok(file) => file,
        Err(err) if crate::utils::acl::is_os_access_denied(&err) && reached_without_link(path) => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => return Err(err),
            };
            let require_admin_acl = match crate::utils::known_folders::classify_app_dir(parent) {
                crate::utils::known_folders::AppDirMatch::Root(_)
                | crate::utils::known_folders::AppDirMatch::Subdir { .. } => true,
                crate::utils::known_folders::AppDirMatch::NestedDisallowed => return Err(err),
                crate::utils::known_folders::AppDirMatch::Outside => false,
            };
            crate::utils::acl::open_read_only_file_beneath_restricted_parent(
                path,
                require_admin_acl,
            )?
        }
        Err(err) => return Err(err),
    };
    if file.metadata()?.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds the {} byte limit", path.display(), max_bytes),
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds the {} byte limit", path.display(), max_bytes),
        ));
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn validate_no_link_and_parts(path: &Path) -> std::io::Result<(&Path, &OsStr)> {
    if !reached_without_link(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is or lies behind a link or junction", path.display()),
        ));
    }
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, file_name))
}

/// Open `path` without following symlinks or junctions, pinning its parent directory.
pub fn open_no_follow(path: &Path, opts: &mut OpenOptions) -> std::io::Result<File> {
    let (parent, file_name) = validate_no_link_and_parts(path)?;
    let (_pinned_dir, canonical_dir) = open_pinned_dir(parent, false)?;
    open_verified_file(&canonical_dir, file_name, opts, 0)
}

/// Atomically write `bytes` to `path` via a unique sibling temp file, refusing reparse points.
pub fn write_atomic_no_follow(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_no_follow_inner(path, bytes, None)
}

/// Atomically write `bytes` granting `Users` read access when inside `%ProgramData%\WinMedic`.
pub fn write_atomic_no_follow_users_read(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let (parent, _) = validate_no_link_and_parts(path)?;
    #[cfg(windows)]
    let sddl = match crate::utils::known_folders::classify_app_dir(parent) {
        crate::utils::known_folders::AppDirMatch::Root(_)
        | crate::utils::known_folders::AppDirMatch::Subdir { .. } => {
            Some(crate::utils::acl::SDDL_FILE_ADMIN_WRITE_USERS_READ)
        }
        _ => None,
    };
    #[cfg(not(windows))]
    let sddl: Option<&str> = {
        let _ = parent;
        None
    };
    write_atomic_no_follow_inner(path, bytes, sddl)
}

#[cfg(all(test, windows))]
pub(crate) fn write_atomic_no_follow_with_sddl(
    path: &Path,
    bytes: &[u8],
    sddl: &str,
) -> std::io::Result<()> {
    write_atomic_no_follow_inner(path, bytes, Some(sddl))
}

fn write_atomic_no_follow_inner(
    path: &Path,
    bytes: &[u8],
    file_sddl: Option<&str>,
) -> std::io::Result<()> {
    let (parent, file_name) = validate_no_link_and_parts(path)?;
    let create_parent = path.parent().is_some_and(|p| !p.as_os_str().is_empty());
    let (_pinned_dir, canonical_dir) = open_pinned_dir(parent, create_parent)?;
    let target_path = canonical_dir.join(file_name);
    if is_reparse_path(&target_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is a link or junction", target_path.display()),
        ));
    }
    let tmp_name = unique_temp_name(file_name);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_WRITE};

        let mut tmp_file = if let Some(sddl) = file_sddl {
            crate::utils::acl::create_new_file_with_sddl(
                &canonical_dir,
                &tmp_name,
                FILE_GENERIC_WRITE | DELETE,
                0,
                sddl,
            )?
        } else {
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create_new(true)
                .access_mode(FILE_GENERIC_WRITE | DELETE)
                .share_mode(0);
            open_verified_file(&canonical_dir, &tmp_name, &mut opts, 0)?
        };
        if let Err(e) = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all()) {
            let _ = mark_handle_delete_on_close(&tmp_file);
            return Err(e);
        }
        if is_reparse_path(&target_path) {
            let _ = mark_handle_delete_on_close(&tmp_file);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", target_path.display()),
            ));
        }
        rename_open_handle(&tmp_file, &target_path).inspect_err(|_| {
            let _ = mark_handle_delete_on_close(&tmp_file);
        })
    }
    #[cfg(not(windows))]
    {
        let _ = file_sddl;
        let tmp_path = canonical_dir.join(&tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = open_verified_file(&canonical_dir, &tmp_name, &mut opts, 0)?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = remove_verified_file(&canonical_dir, &tmp_name);
            return Err(e);
        }
        drop(file);
        if is_reparse_path(&target_path) {
            let _ = remove_verified_file(&canonical_dir, &tmp_name);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", target_path.display()),
            ));
        }
        std::fs::rename(&tmp_path, &target_path).inspect_err(|_| {
            let _ = remove_verified_file(&canonical_dir, &tmp_name);
        })
    }
}

fn unique_temp_name(file_name: &OsStr) -> OsString {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(dur.as_nanos());
    }
    let mut name = file_name.to_owned();
    name.push(format!(
        ".tmp-{}-{:016x}",
        std::process::id(),
        hasher.finish()
    ));
    name
}

/// Recursively total bytes and files under `path` without following links or failing on access errors.
pub fn dir_stats_recursive(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    tree_stats(path)
}

fn tree_stats(path: &Path) -> DirStats {
    if walk_cancelled() {
        return DirStats::default();
    }
    let mut stats = DirStats::default();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if walk_cancelled() {
                break;
            }
            let p = entry.path();
            if let Ok(meta) = p.symlink_metadata() {
                if meta.is_file() || meta.is_symlink() {
                    stats.bytes = stats.bytes.saturating_add(meta.len());
                    stats.files = stats.files.saturating_add(1);
                } else if meta.is_dir() {
                    let sub = tree_stats(&p);
                    stats.bytes = stats.bytes.saturating_add(sub.bytes);
                    stats.files = stats.files.saturating_add(sub.files);
                }
            }
        }
    }
    stats
}

/// Measure `dirs` on a blocking thread; dropping the future cancels the walk between entries.
pub async fn measure_dirs<F>(dirs: Vec<PathBuf>, measure: F) -> DirStats
where
    F: Fn(&Path) -> DirStats + Send + 'static,
{
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancelled));
    tokio::task::spawn_blocking(move || {
        let _scope = ScopedWalkCancel::enter(Arc::clone(&cancelled));
        let mut total = DirStats::default();
        for dir in &dirs {
            if cancelled.load(Ordering::Acquire) {
                break;
            }
            let stats = measure(dir);
            total.bytes = total.bytes.saturating_add(stats.bytes);
            total.files = total.files.saturating_add(stats.files);
        }
        total
    })
    .await
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;
    use std::fs::File;

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    #[tokio::test]
    async fn dir_stats_measure_dirs_and_format_bytes() {
        let root = TempDir::new("fs_stats_walk");
        root.write_file("a/one.bin", [0u8; 10]);
        root.write_file("a/b/two.bin", [0u8; 20]);
        root.write_file("c/three.bin", [0u8; 30]);
        let walked = dir_stats_recursive(root.path());
        assert_eq!((walked.files, walked.bytes), (3, 60));
        assert_eq!(
            dir_stats_recursive(Path::new(r"Z:\winmedic\missing")),
            DirStats::default()
        );
        assert_eq!(
            measure_dirs(vec![root.path().to_path_buf()], dir_stats_recursive).await,
            walked
        );

        for (b, expected) in [
            (0, "0 B"),
            (512, "512 B"),
            (1024, "1.0 KB"),
            (1024 * 1024, "1.0 MB"),
            (1024 * 1024 * 1024, "1.00 GB"),
            (u64::MAX, "17179869184.00 GB"),
        ] {
            assert_eq!(format_bytes(b), expected);
        }
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_junction_guards_for_stats_open_write_pin_and_remove() {
        let root = TempDir::new("fs_stats_zone_a");
        let victim = root.create_dir("victim/inner");
        root.write_file("victim/inner/keep.docx", [0u8; 10]);
        let dir = root.create_dir("logs");
        root.write_file("logs/old.log", b"bye");
        root.write_file("outside.txt", b"keep");
        let link = root.join("link");
        junction(&link, &root.join("victim"));
        let entry_link = dir.join("link.log");
        junction(&entry_link, &root.join("victim"));

        assert!(
            reached_without_link(&victim) && reached_without_link(&root.join("missing/deeper"))
        );
        assert!(!reached_without_link(&link) && !reached_without_link(&link.join("inner")));
        assert_eq!(dir_stats_recursive(&link), DirStats::default());

        fn err_kind<T>(r: std::io::Result<T>) -> std::io::ErrorKind {
            r.err().unwrap().kind()
        }
        assert_eq!(
            err_kind(write_atomic_no_follow(&link.join("out.txt"), b"x")),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            err_kind(write_atomic_no_follow(&entry_link, b"evil")),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(!root.join("victim/out.txt").exists());

        let target = dir.join("sub/state.json");
        write_atomic_no_follow(&target, b"v1").unwrap();
        let _reader = File::open(&target).unwrap();
        write_atomic_no_follow(&target, b"v2").unwrap();
        drop(_reader);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "v2");

        let mut opts = OpenOptions::new();
        opts.read(true);
        assert_eq!(
            err_kind(open_no_follow(&link.join("inner/keep.docx"), &mut opts)),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(open_no_follow(&victim.join("keep.docx"), &mut opts).is_ok());

        let (_pinned, canon) = open_pinned_dir(&dir, false).unwrap();
        assert!(crate::utils::acl::same_final_path(&dir, &canon));
        assert!(std::fs::rename(&dir, root.join("logs_moved")).is_err());
        remove_verified_file(&canon, OsStr::new("old.log")).unwrap();
        assert!(!dir.join("old.log").exists());
        assert_eq!(
            err_kind(remove_verified_file(&canon, OsStr::new("link.log"))),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            err_kind(remove_verified_file(&canon, OsStr::new(r"..\outside.txt"))),
            std::io::ErrorKind::InvalidInput
        );
        assert!(root.join("outside.txt").exists());
        drop(_pinned);

        assert_eq!(
            err_kind(open_pinned_dir(&link.join("new"), true)),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(!root.join("victim/new").exists());
        std::fs::remove_dir(&entry_link).unwrap();
        std::fs::remove_dir(&link).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_bounded_read_and_deny_read_parent() {
        let dir = TempDir::new("fs_stats_bounded_acl");
        let restricted = dir.create_dir("WinMedic");
        let logs = dir.create_dir(r"WinMedic\logs");
        let victim = dir.create_dir("victim");
        let small = logs.join("small.json");
        let large = logs.join("large.json");
        let direct = restricted.join("last_scan.json");
        std::fs::write(&small, r#"{"ok":true}"#).unwrap();
        std::fs::write(&large, "x".repeat(128)).unwrap();
        write_atomic_no_follow_with_sddl(&direct, br#"{"direct":true}"#, "D:P(A;;FA;;;WD)")
            .unwrap();
        std::fs::write(victim.join("s.json"), b"{}").unwrap();
        let child_junc = logs.join("link.json");
        junction(&child_junc, &victim);

        assert_eq!(
            read_to_string_bounded_no_follow(&small, 64).unwrap(),
            r#"{"ok":true}"#
        );
        let read_kind = |p: &Path| read_to_string_bounded_no_follow(p, 64).unwrap_err().kind();
        assert_eq!(read_kind(&large), std::io::ErrorKind::InvalidData);
        assert_eq!(read_kind(&logs.join("nope")), std::io::ErrorKind::NotFound);

        let _guard = crate::utils::acl::DenyReadDirGuard::apply(&restricted, &[&logs, &direct]);
        assert_eq!(
            read_to_string_bounded_no_follow(&small, 64).unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(
            read_to_string_bounded_no_follow(&direct, 64).unwrap(),
            r#"{"direct":true}"#
        );
        assert_eq!(read_kind(&child_junc), std::io::ErrorKind::PermissionDenied);
        let (_pin, _) = open_pinned_dir(&logs, false).unwrap();
        assert!(std::fs::rename(&restricted, dir.join("WinMedic_moved")).is_err());
        drop(_pin);
        drop(_guard);
        let _ = std::fs::remove_dir(&child_junc);
    }

    #[tokio::test]
    async fn dropping_measure_dirs_stops_subsequent_walks() {
        use std::sync::atomic::AtomicUsize;
        let started = Arc::new(tokio::sync::Notify::new());
        let s2 = Arc::clone(&started);
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let r2 = Arc::clone(&release);
        let visited = Arc::new(AtomicUsize::new(0));
        let v2 = Arc::clone(&visited);
        let h = tokio::spawn(measure_dirs(
            vec!["d1".into(), "d2".into(), "d3".into()],
            move |_| {
                if v2.fetch_add(1, Ordering::SeqCst) == 0 {
                    s2.notify_one();
                    let mut ready = r2.0.lock().unwrap();
                    while !*ready {
                        ready = r2.1.wait(ready).unwrap();
                    }
                }
                DirStats { bytes: 1, files: 1 }
            },
        ));
        started.notified().await;
        h.abort();
        let _ = h.await;
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(visited.load(Ordering::SeqCst), 1);
    }
}
