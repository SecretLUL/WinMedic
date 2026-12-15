//! Shared directory measurement.
//!
//! Several diagnostic modules need "how big is this tree, and how many files".
//! They used to each carry their own `read_dir` loop, which drifted apart on the
//! questions that actually matter — junction traversal, whether unreadable
//! subtrees abort the walk, and where the byte-to-megabyte rounding happens.
//! One implementation, one set of answers.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

thread_local! {
    /// Active cancellation flag for a `measure_dirs` blocking walk on this thread.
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
        let prev = WALK_CANCEL.with(|slot| slot.borrow_mut().replace(flag));
        Self(prev)
    }
}

impl Drop for ScopedWalkCancel {
    fn drop(&mut self) {
        let prev = self.0.take();
        WALK_CANCEL.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Format a byte count into a concise human-readable string (`B`, `KB`, `MB`,
/// or `GB`) using binary (1024-based) units.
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

/// File count and total size of a directory tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirStats {
    pub bytes: u64,
    pub files: usize,
}

/// Whether `path` is reached without a link: neither it nor a folder above it
/// is a symbolic link or a junction.
///
/// Every walk that measures or deletes asks this about the folder it starts
/// in. The walks never follow a link they find inside a folder, but the
/// folder they were sent to was opened as it was. Several of those sit in
/// the user's profile (`%LOCALAPPDATA%\CrashDumps`, the browser caches,
/// `%TEMP%`), where any program of the user can put a junction to another
/// folder in their place or on the way to them. The scan then measured that
/// folder and the repair emptied it, as Administrator.
///
/// A folder that is reached through a link somebody set up on purpose, such
/// as a profile moved to another drive with a junction, is left alone as
/// well: the two cannot be told apart.
pub fn reached_without_link(path: &Path) -> bool {
    path.ancestors()
        .filter(|part| !part.as_os_str().is_empty())
        .all(|part| match part.symlink_metadata() {
            Ok(meta) => !meta.file_type().is_symlink(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            // Fail closed on PermissionDenied or other metadata errors so an
            // unreadable reparse point is never treated as link-free.
            Err(_) => false,
        })
}

/// Open `path` using `opts` without following a symlink or directory junction
/// anywhere along `path` or on its final component.
pub fn open_no_follow(path: &Path, opts: &mut OpenOptions) -> std::io::Result<File> {
    if !reached_without_link(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is or lies behind a link or junction", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is a link or junction", path.display()),
            ));
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        opts.open(path)
    }
}

/// Atomically write `bytes` to `path` using a unique sibling temporary file
/// created with `create_new(true)` and `FILE_FLAG_OPEN_REPARSE_POINT`,
/// refusing to traverse or overwrite any symlink or directory junction.
pub fn write_atomic_no_follow(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if !reached_without_link(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is or lies behind a link or junction", path.display()),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if !reached_without_link(parent) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is or lies behind a link or junction", parent.display()),
            ));
        }
        std::fs::create_dir_all(parent)?;
        if !reached_without_link(parent) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is or lies behind a link or junction", parent.display()),
            ));
        }
    }

    let tmp_path = unique_temp_sibling(path);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = open_no_follow(&tmp_path, &mut opts)?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if !reached_without_link(path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is or lies behind a link or junction", path.display()),
        ));
    }
    std::fs::rename(&tmp_path, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp_path);
    })
}

fn unique_temp_sibling(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(dur.as_nanos());
    }
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".tmp-{}-{:016x}",
        std::process::id(),
        hasher.finish()
    ));
    PathBuf::from(name)
}

/// Recursively total the file count and byte size under `path`.
///
/// Deliberate behaviours, relied on by every caller:
///
/// - `symlink_metadata` is used rather than `metadata`, so symlinks and Windows
///   directory junctions are measured as the links they are and never followed.
///   A junction pointing back at an ancestor would otherwise recurse forever.
/// - A `path` that is itself a link, or lies behind one, counts as empty; see
///   [`reached_without_link`].
/// - An unreadable directory contributes zero instead of failing the walk.
///   Callers measure system locations where access-denied subtrees are routine.
/// - Totals are returned in bytes; rounding to larger units is the caller's job,
///   so per-file truncation can never silently discard small files.
pub fn dir_stats_recursive(path: &Path) -> DirStats {
    if !reached_without_link(path) {
        return DirStats::default();
    }
    tree_stats(path)
}

/// The walk behind [`dir_stats_recursive`], for a folder that is no link.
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

/// Measure each tree in `dirs` with `measure` and total the results, on a
/// blocking thread.
///
/// The walks are synchronous and can run for minutes over locations that hold
/// hundreds of thousands of files. Run inline they would pin a Tokio worker,
/// and having no await point they would make the calling task un-abortable:
/// cancelling a scan (`JoinSet::shutdown`) would wait for the whole walk. The
/// caller awaits the blocking task instead, and dropping this future signals
/// the blocking thread to stop between directories and between entries of
/// [`dir_stats_recursive`] so cancelled walks unwind promptly.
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
    use std::fs::{File, create_dir_all};
    use std::io::Write;

    #[test]
    fn test_dir_stats_recursive_counts_nested_files() {
        let root = std::env::temp_dir().join(format!("winmedic_fs_stats_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        create_dir_all(root.join("sub/deep")).unwrap();
        File::create(root.join("a.bin"))
            .unwrap()
            .write_all(&[0u8; 10])
            .unwrap();
        File::create(root.join("sub/b.bin"))
            .unwrap()
            .write_all(&[0u8; 20])
            .unwrap();
        File::create(root.join("sub/deep/c.bin"))
            .unwrap()
            .write_all(&[0u8; 30])
            .unwrap();

        let stats = dir_stats_recursive(&root);
        assert_eq!(stats.files, 3);
        assert_eq!(stats.bytes, 60);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_dir_stats_recursive_missing_path_is_zero() {
        let stats = dir_stats_recursive(Path::new(r"Z:\winmedic\does\not\exist"));
        assert_eq!(stats, DirStats::default());
    }

    /// A junction made with `mklink /J`, which needs no special rights. No
    /// window.
    fn junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// A folder that is a junction, or lies behind one, is not measured: what
    /// it points at is somebody else's.
    #[test]
    fn a_folder_reached_through_a_junction_is_not_measured() {
        let root =
            std::env::temp_dir().join(format!("winmedic_fs_stats_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        create_dir_all(root.join("victim/inner")).unwrap();
        File::create(root.join("victim/inner/keep.docx"))
            .unwrap()
            .write_all(&[0u8; 10])
            .unwrap();
        junction(&root.join("link"), &root.join("victim"));

        assert!(reached_without_link(&root.join("victim/inner")));
        assert_eq!(dir_stats_recursive(&root.join("victim")).files, 1);
        // The junction itself, and a folder on the far side of it.
        assert!(!reached_without_link(&root.join("link")));
        assert!(!reached_without_link(&root.join("link/inner")));
        assert_eq!(dir_stats_recursive(&root.join("link")), DirStats::default());
        assert_eq!(
            dir_stats_recursive(&root.join("link/inner")),
            DirStats::default()
        );
        // A path that does not exist is no link.
        assert!(reached_without_link(&root.join("missing/deeper")));

        // The junction itself, not what it points at.
        std::fs::remove_dir(root.join("link")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The blocking walk totals exactly what the synchronous one does, and
    /// several trees add up, each one counted once.
    #[tokio::test]
    async fn measuring_on_a_blocking_thread_matches_the_walker() {
        let root =
            std::env::temp_dir().join(format!("winmedic_fs_stats_async_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        create_dir_all(root.join("a/b")).unwrap();
        create_dir_all(root.join("c")).unwrap();
        File::create(root.join("a/one.bin"))
            .unwrap()
            .write_all(&[0u8; 10])
            .unwrap();
        File::create(root.join("a/b/two.bin"))
            .unwrap()
            .write_all(&[0u8; 20])
            .unwrap();
        File::create(root.join("c/three.bin"))
            .unwrap()
            .write_all(&[0u8; 30])
            .unwrap();

        let walked = dir_stats_recursive(&root);
        let measured = measure_dirs(vec![root.clone()], dir_stats_recursive).await;
        assert_eq!(measured, walked);

        // "a" holds 10 + 20 bytes in two files, and it lies inside "root" too.
        let both = measure_dirs(vec![root.clone(), root.join("a")], dir_stats_recursive).await;
        assert_eq!(both.bytes, walked.bytes + 30);
        assert_eq!(both.files, walked.files + 2);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn write_atomic_no_follow_rejects_paths_through_junctions() {
        let root =
            std::env::temp_dir().join(format!("winmedic_fs_stats_write_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        create_dir_all(root.join("victim")).unwrap();
        junction(&root.join("link"), &root.join("victim"));

        let err = write_atomic_no_follow(&root.join("link/out.txt"), b"data").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!root.join("victim/out.txt").exists());

        write_atomic_no_follow(&root.join("victim/ok.txt"), b"hello").unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("victim/ok.txt")).unwrap(),
            "hello"
        );

        std::fs::remove_dir(root.join("link")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn format_bytes_scales_units_cleanly() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
    }

    #[tokio::test]
    async fn dropping_measure_dirs_stops_remaining_directories_promptly() {
        use std::sync::atomic::AtomicUsize;

        let started = Arc::new(tokio::sync::Notify::new());
        let started_for_walk = Arc::clone(&started);
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let release_for_walk = Arc::clone(&release);
        let visited = Arc::new(AtomicUsize::new(0));
        let visited_for_walk = Arc::clone(&visited);

        let dirs = vec![
            PathBuf::from("dir_1"),
            PathBuf::from("dir_2"),
            PathBuf::from("dir_3"),
        ];
        let handle = tokio::spawn(measure_dirs(dirs, move |_| {
            let count = visited_for_walk.fetch_add(1, Ordering::SeqCst);
            if count == 0 {
                started_for_walk.notify_one();
                let (lock, cvar) = &*release_for_walk;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cvar.wait(ready).unwrap();
                }
            }
            DirStats { bytes: 1, files: 1 }
        }));

        started.notified().await;
        // Abort the future while directory 1 is still running; directories 2 & 3
        // must not be entered once directory 1 returns.
        handle.abort();
        let _ = handle.await;

        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            visited.load(Ordering::SeqCst),
            1,
            "cancelled measure_dirs must stop before starting subsequent directories"
        );
    }
}
