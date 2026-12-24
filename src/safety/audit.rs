#[cfg(all(windows, test))]
use crate::utils::acl;
use crate::utils::fs_stats;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Active append-only JSONL history filename inside the log directory.
pub const HISTORY_FILE_NAME: &str = "history.jsonl";
/// Default maximum size in bytes before rotating log files (5 MB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// How many entries "Recent activity" shows.
pub const RECENT_ENTRIES: usize = 10;
/// How much of the history's end is read first. An entry is about 225 bytes
/// on the development PC (17,232 in 3.9 MB), so this holds some 290.
const FIRST_WINDOW_BYTES: u64 = 64 * 1024;
/// Upper bound on bytes scanned from the tail of `history.jsonl` so a corrupt
/// multi-gigabyte file can never exhaust memory (64 MiB).
pub const MAX_HISTORY_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of rotated log backup files to keep.
pub const MAX_ROTATED_FILES: usize = 5;
/// The status of an entry written before a repair starts. The entry with its
/// result follows; when none does, WinMedic or the PC went down during it.
pub const STARTED: &str = "STARTED";

/// Result of a bounded, pinned tail read of a JSONL history file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryTail {
    /// Up to `limit` entries in chronological order (oldest first), with
    /// finished [`STARTED`] entries collapsed.
    pub entries: Vec<AuditEntry>,
    /// `true` when additional entries or unparsed bytes exist before the
    /// returned slice.
    pub truncated: bool,
    /// `false` when the history directory or file does not exist yet.
    pub file_present: bool,
}

/// Structured failure returned when reading an audit history file fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryReadError {
    /// Path is or lies behind a symlink/junction, or access was denied.
    UnsafeOrDenied(String),
    /// Any other filesystem or I/O error.
    Io(String),
}

impl std::fmt::Display for HistoryReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsafeOrDenied(detail) | Self::Io(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for HistoryReadError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub action_type: String, // "SCAN", "FIX", "BACKUP", "RESTORE", "DRYRUN"
    pub module_id: String,
    pub title: String,
    pub status: String, // "SUCCESS", "FAILED", "WARNING", "INFO", "STARTED"
    pub details: String,
    /// How long the action took in milliseconds, when measured. Omitted from
    /// JSON when absent so existing log consumers see the same schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Where the record of every scan, repair, simulation and rollback goes.
///
/// [`Default`] is the inert logger, like the other seams in
/// [`crate::app::DesktopHost`]: `cargo test` builds dozens of engines and
/// apps, and every scan and repair they run used to land in the developer's
/// own `%ProgramData%\WinMedic\logs\audit.log`. Only the entry points that work
/// on the real machine pass [`AuditLogger::real`].
///
/// Building a logger touches no file. The folder is created by the first
/// entry, so a logger that is built and never written to leaves nothing
/// behind.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    /// `None` for the inert logger, which records nothing and has no history.
    log_dir: Option<PathBuf>,
    max_file_size: u64,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::inert()
    }
}

impl AuditLogger {
    /// The log in `%ProgramData%\WinMedic\logs`.
    pub fn real() -> Self {
        Self::with_dir_and_size(Self::real_dir(), MAX_LOG_FILE_BYTES)
    }

    /// Records nothing and has no history. The default.
    pub fn inert() -> Self {
        Self {
            log_dir: None,
            max_file_size: MAX_LOG_FILE_BYTES,
        }
    }

    pub fn with_dir_and_size(log_dir: PathBuf, max_file_size: u64) -> Self {
        Self {
            log_dir: Some(log_dir),
            max_file_size,
        }
    }

    fn real_dir() -> PathBuf {
        crate::utils::known_folders::app_logs_dir()
    }

    /// Whether entries are written anywhere at all.
    pub fn is_live(&self) -> bool {
        self.log_dir.is_some()
    }

    /// The folder the log is written to; `None` for the inert logger.
    pub fn log_dir(&self) -> Option<&Path> {
        self.log_dir.as_deref()
    }

    /// Rotate files if the base file exceeds `max_file_size`.
    /// e.g. for "history.jsonl":
    /// history.4.jsonl -> history.5.jsonl
    /// history.3.jsonl -> history.4.jsonl
    /// ...
    /// history.jsonl -> history.1.jsonl
    ///
    /// Caller must hold `canonical_dir` pinned open without `FILE_SHARE_DELETE`
    /// so no ancestor can be swapped for a junction during rotation.
    ///
    /// Serialized with an exclusive lock file (`share_mode(0)` +
    /// `FILE_FLAG_DELETE_ON_CLOSE` on Windows) so concurrent GUI and
    /// `winmedic --scan` processes cannot shift generations twice and drop a
    /// rotated file.
    fn rotate_if_needed(&self, canonical_dir: &Path, filename: &str, ext: &str) {
        let base_path = canonical_dir.join(format!("{}.{}", filename, ext));
        let aside = canonical_dir.join(format!("{}.0.{}", filename, ext));
        let needs_rotate = plain_file_len(&base_path).is_some_and(|len| len >= self.max_file_size)
            || is_plain_file(&aside);
        if !needs_rotate {
            return;
        }

        let Some(_lock) = acquire_rotation_lock(canonical_dir, filename, ext) else {
            return;
        };

        // Re-check under the exclusive lock so a second writer that raced on
        // the size check does not rotate a freshly created file.
        if aside.symlink_metadata().is_err() {
            let still_over =
                plain_file_len(&base_path).is_some_and(|len| len >= self.max_file_size);
            if !still_over || std::fs::rename(&base_path, &aside).is_err() {
                return;
            }
        } else if !is_plain_file(&aside) {
            return;
        }

        let oldest = canonical_dir.join(format!("{}.{}.{}", filename, MAX_ROTATED_FILES, ext));
        if is_plain_file(&oldest) {
            let _ = std::fs::remove_file(oldest);
        }

        // Shift rotated files without touching or overwriting planted symlinks/reparse points.
        for i in (1..MAX_ROTATED_FILES).rev() {
            let src = canonical_dir.join(format!("{}.{}.{}", filename, i, ext));
            let dst = canonical_dir.join(format!("{}.{}.{}", filename, i + 1, ext));
            if is_plain_file(&src) && !is_reparse_path(&dst) {
                let _ = std::fs::rename(src, dst);
            }
        }

        let first_backup = canonical_dir.join(format!("{}.1.{}", filename, ext));
        if is_plain_file(&aside) && !is_reparse_path(&first_backup) {
            let _ = std::fs::rename(&aside, first_backup);
        }
    }

    /// Append an entry in O(1) time to append-only JSONL and formatted text log.
    pub fn log(
        &self,
        action_type: &str,
        module_id: &str,
        title: &str,
        status: &str,
        details: &str,
    ) {
        self.write_entry(action_type, module_id, title, status, details, None);
    }

    /// Like [`Self::log`], recording how long the action took in both
    /// `audit.log` and `history.jsonl` without altering `details`.
    pub fn log_timed(
        &self,
        action_type: &str,
        module_id: &str,
        title: &str,
        status: &str,
        details: &str,
        duration: std::time::Duration,
    ) {
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.write_entry(action_type, module_id, title, status, details, Some(ms));
    }

    /// Record that an action is about to start, so that one the PC does not
    /// survive leaves a trace too. Returns whether the entry was written; the
    /// inert logger has nothing to write and says yes.
    pub fn log_started(&self, action_type: &str, module_id: &str, title: &str) -> bool {
        self.write_entry(action_type, module_id, title, STARTED, "", None)
    }

    /// Returns whether both logs took the entry.
    fn write_entry(
        &self,
        action_type: &str,
        module_id: &str,
        title: &str,
        status: &str,
        details: &str,
        duration_ms: Option<u64>,
    ) -> bool {
        let Some(dir) = self.log_dir.as_deref() else {
            return true;
        };
        // Hold the log directory open without FILE_SHARE_DELETE for the whole
        // write + rotation sequence and verify GetFinalPathNameByHandleW so no
        // unprivileged process can swap `logs` (or an ancestor) for a junction.
        let Some((_pinned_dir, canonical_dir)) = open_pinned_log_dir(dir, true) else {
            return false;
        };
        Self::migrate_legacy_json_pinned(&canonical_dir);

        let entry = AuditEntry {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            action_type: action_type.to_string(),
            module_id: module_id.to_string(),
            title: title.to_string(),
            status: status.to_string(),
            details: details.to_string(),
            duration_ms,
        };

        self.rotate_if_needed(&canonical_dir, "audit", "log");
        let took = duration_ms
            .map(|ms| format!(" ({})", format_audit_duration(ms)))
            .unwrap_or_default();
        let line = format!(
            "[{}] [{}] [{}] {} -> {}{} | {}\n",
            entry.timestamp,
            entry.action_type,
            entry.module_id,
            entry.title,
            entry.status,
            took,
            entry.details
        );

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let text_written = open_verified_file(&canonical_dir, "audit.log", &mut opts, 0)
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .is_ok();

        self.rotate_if_needed(&canonical_dir, "history", "jsonl");
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let entry_written = open_verified_file(&canonical_dir, "history.jsonl", &mut opts, 0)
            .and_then(|mut f| append_entry(&mut f, &entry))
            .is_ok();
        text_written && entry_written
    }

    /// Read up to the last `limit` structured entries from this logger's
    /// active `history.jsonl` without following symlinks/junctions or mutating
    /// disk state.
    pub fn read_tail(&self, limit: usize) -> Result<HistoryTail, HistoryReadError> {
        let Some(dir) = self.log_dir.as_deref() else {
            return Ok(HistoryTail {
                entries: Vec::new(),
                truncated: false,
                file_present: false,
            });
        };
        Self::read_tail_from(&dir.join(HISTORY_FILE_NAME), limit)
    }

    /// Read up to the last `limit` structured entries from `path` using a
    /// pinned directory handle, non-following file open, bounded tail window
    /// (capped at [`MAX_HISTORY_SCAN_BYTES`]), torn UTF-8 recovery, glued JSON
    /// line recovery, and finished-[`STARTED`] collapsing.
    ///
    /// A missing directory or file returns `Ok(HistoryTail { file_present: false, .. })`;
    /// symlink/junction paths or I/O failures return a typed [`HistoryReadError`].
    pub fn read_tail_from(path: &Path, limit: usize) -> Result<HistoryTail, HistoryReadError> {
        read_tail_from_bounded(path, limit, MAX_HISTORY_SCAN_BYTES)
    }

    /// The end of the history, oldest first: at least the last
    /// [`RECENT_ENTRIES`], when the file holds that many.
    ///
    /// For the window's "Recent activity". [`Self::get_history`] was read
    /// there, at the end of every scan and repair and whenever Settings
    /// opened: the whole file, up to 5 MB, parsed on the UI thread and every
    /// entry kept, to show ten (#281).
    pub fn recent_history(&self) -> Vec<AuditEntry> {
        // At most every second entry is a start that is left out.
        without_finished_starts(self.history_end(|entries| entries.len() >= 2 * RECENT_ENTRIES))
    }

    /// The end of the history that reaches back to `since` (`%Y-%m-%d
    /// %H:%M:%S`, or an offset-bearing timestamp), oldest first, for a report
    /// of what one run did. It starts with an entry older than `since` unless
    /// the file holds none: the caller picks its own.
    ///
    /// If rotation occurred mid-run (so active `history.jsonl` is empty or its
    /// oldest entry is already `>= since`), also reads the tail of
    /// `history.1.jsonl` (and any in-flight `history.0.jsonl`) so entries from
    /// earlier in the run are never lost.
    pub fn history_since(&self, since: &str) -> Vec<AuditEntry> {
        let Some(dir) = self.log_dir.as_deref() else {
            return Vec::new();
        };
        Self::migrate_legacy_json_if_needed(dir);
        let active = read_file_end(&dir.join("history.jsonl"), |entries| {
            entries
                .first()
                .is_some_and(|oldest| !timestamp_ge(&oldest.timestamp, since))
        });

        let reached_before = active
            .first()
            .is_some_and(|oldest| !timestamp_ge(&oldest.timestamp, since));
        if reached_before {
            return without_finished_starts(active);
        }

        let mut combined = Vec::new();
        for rotated in ["history.1.jsonl", "history.0.jsonl"] {
            let path = dir.join(rotated);
            if path.exists() {
                let older = read_file_end(&path, |entries| {
                    entries
                        .first()
                        .is_some_and(|oldest| !timestamp_ge(&oldest.timestamp, since))
                });
                combined.extend(older);
            }
        }
        combined.extend(active);
        without_finished_starts(combined)
    }

    /// The entries at the end of the active file, oldest first: read from a
    /// window at its end that grows until `enough` says so or it is the
    /// whole file.
    fn history_end(&self, enough: impl Fn(&[AuditEntry]) -> bool) -> Vec<AuditEntry> {
        let Some(dir) = self.log_dir.as_deref() else {
            return Vec::new();
        };
        Self::migrate_legacy_json_if_needed(dir);
        read_file_end(&dir.join("history.jsonl"), enough)
    }

    /// Read all of the active history file, in chronological order. What the
    /// window shows and a report carries comes from
    /// [`Self::recent_history`] and [`Self::history_since`], which read its
    /// end only.
    ///
    /// Each line is read as a stream of entries: up to 0.8.0, two writers
    /// appending at the same moment could glue their entries onto one line
    /// (see `append_entry`), and reading one entry per line skipped it whole.
    /// A damaged entry costs the rest of its line.
    pub fn get_history(&self) -> Vec<AuditEntry> {
        let mut entries = Vec::new();
        let Some(dir) = self.log_dir.as_deref() else {
            return entries;
        };
        Self::migrate_legacy_json_if_needed(dir);
        let history_file = dir.join("history.jsonl");

        read_entries(&history_file, None, &mut entries);
        entries
    }

    /// Every entry on a line that holds `needle`, from the rotated files and
    /// the active one, oldest first.
    ///
    /// For a module that asks what WinMedic itself did weeks ago, which
    /// [`Self::get_history`] cannot answer: it reads the active file only,
    /// and all of it. Here a line that cannot match is not parsed, so six
    /// files of 5 MB cost a search and little else. A line that holds
    /// several entries (see [`Self::get_history`]) gives all of them: the
    /// caller still looks at each entry.
    pub fn history_mentioning(&self, needle: &str) -> Vec<AuditEntry> {
        let mut entries = Vec::new();
        let Some(dir) = self.log_dir.as_deref() else {
            return entries;
        };
        // `history.0.jsonl` is the active file of a rotation that was cut
        // off: newer than every numbered one.
        let rotated = (0..=MAX_ROTATED_FILES)
            .rev()
            .map(|generation| dir.join(format!("history.{generation}.jsonl")));
        for file in rotated.chain([dir.join("history.jsonl")]) {
            read_entries(&file, Some(needle), &mut entries);
        }
        entries
    }

    /// Migrate legacy history.json to history.jsonl if present, verifying
    /// through pinned non-following handles that neither `dir` nor
    /// `history.json` is a symlink or junction before reading or deleting it.
    fn migrate_legacy_json_if_needed(dir: &Path) {
        let Some((_pinned_dir, canonical_dir)) = open_pinned_log_dir(dir, false) else {
            return;
        };
        Self::migrate_legacy_json_pinned(&canonical_dir);
    }

    fn migrate_legacy_json_pinned(canonical_dir: &Path) {
        let jsonl_file = canonical_dir.join("history.jsonl");
        if jsonl_file.symlink_metadata().is_ok() {
            return;
        }
        let legacy_path = canonical_dir.join("history.json");
        if !is_plain_file(&legacy_path) {
            return;
        }

        let mut read_opts = OpenOptions::new();
        read_opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
            // Request DELETE on the exact handle we read and exclude concurrent
            // openers so `history.json` cannot be swapped before disposal.
            read_opts
                .access_mode(FILE_GENERIC_READ | DELETE)
                .share_mode(0);
        }
        let Ok(mut legacy_file) =
            open_verified_file(canonical_dir, "history.json", &mut read_opts, 0)
        else {
            return;
        };

        let mut content = String::new();
        if legacy_file.read_to_string(&mut content).is_ok()
            && let Ok(legacy_entries) = serde_json::from_str::<Vec<AuditEntry>>(&content)
        {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            if let Ok(mut f) = open_verified_file(canonical_dir, "history.jsonl", &mut opts, 0) {
                for entry in &legacy_entries {
                    let _ = append_entry(&mut f, entry);
                }
            }
        }

        // Delete the exact verified legacy handle (zero TOCTOU).
        #[cfg(windows)]
        {
            let _ = mark_handle_delete_on_close(&legacy_file);
        }
        #[cfg(not(windows))]
        {
            drop(legacy_file);
            if is_plain_file(&legacy_path) {
                let _ = std::fs::remove_file(&legacy_path);
            }
        }
    }

    pub fn get_raw_log(&self) -> String {
        let Some(dir) = self.log_dir.as_deref() else {
            return String::new();
        };
        let Some((_pinned_dir, canonical_dir)) = open_pinned_log_dir(dir, false) else {
            return String::new();
        };
        let mut opts = OpenOptions::new();
        opts.read(true);
        let Ok(mut f) = open_verified_file(&canonical_dir, "audit.log", &mut opts, 0) else {
            return String::new();
        };
        let mut out = String::new();
        let _ = f.read_to_string(&mut out);
        out
    }
}

fn is_reparse_path(path: &Path) -> bool {
    fs_stats::is_reparse_path(path)
}

fn is_plain_file(path: &Path) -> bool {
    fs_stats::is_plain_file(path)
}

fn plain_file_len(path: &Path) -> Option<u64> {
    let meta = path.symlink_metadata().ok()?;
    (!fs_stats::is_reparse_meta(&meta) && meta.is_file()).then_some(meta.len())
}

/// Pin `dir` open without `FILE_SHARE_DELETE` (preventing any unprivileged
/// process from renaming or swapping `dir` or its ancestors into a junction)
/// and verify its `GetFinalPathNameByHandleW` matches `dir` directly.
fn open_pinned_log_dir(dir: &Path, create: bool) -> Option<(fs_stats::PinnedDir, PathBuf)> {
    fs_stats::open_pinned_dir(dir, create).ok()
}

/// Open `canonical_dir.join(name)` without following reparse points and verify
/// the opened handle is a plain file whose final path matches the expected
/// path inside the pinned directory.
fn open_verified_file(
    canonical_dir: &Path,
    name: &str,
    opts: &mut OpenOptions,
    extra_flags: u32,
) -> std::io::Result<File> {
    fs_stats::open_verified_file(canonical_dir, std::ffi::OsStr::new(name), opts, extra_flags)
}

/// Mark an already-open verified file handle for deletion on close via
/// `SetFileInformationByHandle(FileDispositionInfo)`.
#[cfg(windows)]
fn mark_handle_delete_on_close(file: &File) -> std::io::Result<()> {
    fs_stats::mark_handle_delete_on_close(file)
}

/// Acquire an exclusive non-blocking rotation lock in the pinned `canonical_dir`
/// for `<filename>.<ext>`. Returns `None` if another writer holds the lock or
/// if a symlink/reparse point is present at the lock path.
fn acquire_rotation_lock(canonical_dir: &Path, filename: &str, ext: &str) -> Option<File> {
    let lock_name = format!(".{filename}.{ext}.rotate.lock");
    if is_reparse_path(&canonical_dir.join(&lock_name)) {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(windows)]
    let extra_flags = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
        opts.share_mode(0);
        FILE_FLAG_DELETE_ON_CLOSE
    };
    #[cfg(not(windows))]
    let extra_flags = 0;

    open_verified_file(canonical_dir, &lock_name, &mut opts, extra_flags).ok()
}

fn map_history_io_err(err: std::io::Error) -> HistoryReadError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        HistoryReadError::UnsafeOrDenied(err.to_string())
    } else {
        HistoryReadError::Io(err.to_string())
    }
}

/// Open `path` for reading through a pinned parent directory without following
/// reparse points or junctions. Returns `Ok(None)` when either the directory
/// or the file does not exist yet.
fn open_history_file_pinned(
    path: &Path,
) -> Result<Option<(fs_stats::PinnedDir, File)>, HistoryReadError> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| HistoryReadError::Io("history path has no file name".to_string()))?;

    let (pinned, canonical_dir) = match fs_stats::open_pinned_dir(dir, false) {
        Ok(pair) => pair,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(map_history_io_err(err)),
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    match fs_stats::open_verified_file(&canonical_dir, name, &mut opts, 0) {
        Ok(file) => Ok(Some((pinned, file))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(map_history_io_err(err)),
    }
}

/// Read the tail of one JSONL file on a single pinned open handle, growing the
/// window up to `max_scan_bytes` until `transform_and_enough` is satisfied or
/// the entire file (or cap) has been scanned.
fn read_tail_windowed(
    file: &mut File,
    len: u64,
    max_scan_bytes: u64,
    transform_and_enough: impl Fn(Vec<AuditEntry>) -> (Vec<AuditEntry>, bool),
) -> Result<(Vec<AuditEntry>, bool), HistoryReadError> {
    let mut window = FIRST_WINDOW_BYTES.min(max_scan_bytes.max(1));
    loop {
        let capped = window >= max_scan_bytes;
        let effective_window = window.min(max_scan_bytes);
        let start = len.saturating_sub(effective_window);
        let whole_file = start == 0;

        file.seek(SeekFrom::Start(start))
            .map_err(map_history_io_err)?;
        let mut reader = BufReader::new(&*file);
        if start > 0 {
            let mut discard = Vec::new();
            reader
                .read_until(b'\n', &mut discard)
                .map_err(map_history_io_err)?;
        }

        let mut entries = Vec::new();
        entries_from(reader, None, &mut entries);
        let (entries, enough) = transform_and_enough(entries);
        if whole_file || enough || capped {
            return Ok((entries, whole_file));
        }
        window = window.saturating_mul(4);
    }
}

/// Bounded tail read with configurable scan cap (used by [`AuditLogger::read_tail_from`]
/// and unit tests).
fn read_tail_from_bounded(
    path: &Path,
    limit: usize,
    max_scan_bytes: u64,
) -> Result<HistoryTail, HistoryReadError> {
    let Some((_pinned, mut file)) = open_history_file_pinned(path)? else {
        return Ok(HistoryTail {
            entries: Vec::new(),
            truncated: false,
            file_present: false,
        });
    };

    let len = file.metadata().map_err(map_history_io_err)?.len();
    if limit == 0 {
        return Ok(HistoryTail {
            entries: Vec::new(),
            truncated: len > 0,
            file_present: true,
        });
    }

    let (mut entries, whole_file) = read_tail_windowed(&mut file, len, max_scan_bytes, |raw| {
        let collapsed = without_finished_starts(raw);
        let enough = collapsed.len() >= limit;
        (collapsed, enough)
    })?;
    let dropped = entries.len() > limit;
    if dropped {
        entries.drain(0..entries.len() - limit);
    }
    Ok(HistoryTail {
        entries,
        truncated: !whole_file || dropped,
        file_present: true,
    })
}

/// Read the tail of one JSONL file, growing the window until `enough` holds or
/// the entire file (up to [`MAX_HISTORY_SCAN_BYTES`]) has been read.
fn read_file_end(path: &Path, enough: impl Fn(&[AuditEntry]) -> bool) -> Vec<AuditEntry> {
    let Ok(Some((_pinned, mut file))) = open_history_file_pinned(path) else {
        return Vec::new();
    };
    let Ok(len) = file.metadata().map(|meta| meta.len()) else {
        return Vec::new();
    };
    read_tail_windowed(&mut file, len, MAX_HISTORY_SCAN_BYTES, |entries| {
        let done = enough(&entries);
        (entries, done)
    })
    .map(|(entries, _)| entries)
    .unwrap_or_default()
}

/// Compare two audit timestamps, using UTC instants when both carry an offset
/// (e.g. RFC3339 or `%Y-%m-%d %H:%M:%S %:z`, safe across DST fallbacks) and
/// falling back to lexicographical comparison for legacy local timestamps.
pub(crate) fn timestamp_ge(entry_ts: &str, since: &str) -> bool {
    match (parse_utc_timestamp(entry_ts), parse_utc_timestamp(since)) {
        (Some(a), Some(b)) => a.cmp(&b) != Ordering::Less,
        _ => entry_ts >= since,
    }
}

fn parse_utc_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .or_else(|_| DateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S %:z"))
        .or_else(|_| DateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S %z"))
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Add the entries of the JSONL file `path` to `entries`, in the file's
/// order; with a `needle`, only those on a line that holds it. A file that
/// is not there, or is a link/junction, adds nothing.
fn read_entries(path: &Path, needle: Option<&str>, entries: &mut Vec<AuditEntry>) {
    if let Ok(Some((_pinned, file))) = open_history_file_pinned(path) {
        entries_from(BufReader::new(file), needle, entries);
    }
}

/// Add the entries `reader` gives to `entries`; with a `needle`, only those
/// on a line that holds it.
fn entries_from(mut reader: impl BufRead, needle: Option<&str>, entries: &mut Vec<AuditEntry>) {
    let mut line = Vec::new();
    // Line by line as bytes: `lines()` gives an error for a line that is not
    // UTF-8, such as a write a power cut tore in the middle of a character,
    // and the loop ended there. Every later entry was written and never
    // shown or exported, until the file rotated.
    while reader
        .read_until(b'\n', &mut line)
        .is_ok_and(|read| read > 0)
    {
        let text = String::from_utf8_lossy(&line);
        if needle.is_none_or(|needle| text.contains(needle)) {
            entries.extend(
                serde_json::Deserializer::from_str(&text)
                    .into_iter::<AuditEntry>()
                    .map_while(Result::ok),
            );
        }
        drop(text);
        line.clear();
    }
}

/// Append `entry` and its line break with one write. As two writes, another
/// writer's entry could land in between: both on one line, an empty line
/// after them.
fn append_entry(file: &mut File, entry: &AuditEntry) -> std::io::Result<()> {
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');
    file.write_all(line.as_bytes())
}

/// `entries` (oldest first) without the [`STARTED`] ones whose result
/// follows: a finished repair is one line, and a start that is left is a
/// repair that never got to its end.
pub fn without_finished_starts(entries: Vec<AuditEntry>) -> Vec<AuditEntry> {
    let mut results = std::collections::HashSet::new();
    let keep: Vec<bool> = entries
        .iter()
        .rev()
        .map(|entry| {
            let action = (&entry.action_type, &entry.module_id, &entry.title);
            if entry.status == STARTED {
                !results.remove(&action)
            } else {
                results.insert(action);
                true
            }
        })
        .collect();
    entries
        .into_iter()
        .zip(keep.into_iter().rev())
        .filter_map(|(entry, keep)| keep.then_some(entry))
        .collect()
}

/// Human-readable duration for `audit.log` lines (`450ms`, `12s`, `4m 12s`).
fn format_audit_duration(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        let secs = ms / 1000;
        if secs < 60 {
            format!("{secs}s")
        } else {
            format!("{}m {:02}s", secs / 60, secs % 60)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_logger_records_nothing() {
        let logger = AuditLogger::default();
        logger.log("FIX", "storage", "Temp Cleanup", "SUCCESS", "Freed 500MB");

        assert!(!logger.is_live());
        assert!(logger.log_dir().is_none());
        assert!(logger.get_history().is_empty());
        assert!(logger.get_raw_log().is_empty());
    }

    /// Built, not written to: nothing on disk changes. The folder appears
    /// with the first entry.
    #[test]
    fn building_a_logger_touches_no_file() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_lazy_dir");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        assert!(!temp_dir.exists());

        logger.log("SCAN", "network", "Network", "SUCCESS", "");
        assert!(temp_dir.join("audit.log").exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn the_real_log_lives_in_program_data() {
        // Built, not written to: building touches no file.
        let logger = AuditLogger::real();

        assert!(logger.is_live());
        assert_eq!(
            logger.log_dir().unwrap(),
            crate::utils::known_folders::app_logs_dir().as_path()
        );
    }

    /// No test may write the developer's own audit log. Every scan and
    /// repair a test ran used to end up in `%ProgramData%\WinMedic\logs`, among
    /// the entries of the real runs the log exists for.
    #[test]
    fn no_test_in_the_tree_writes_the_real_audit_log() {
        let offenders =
            crate::utils::test_guard::integration_test_lines_mentioning("AuditLogger::real(");

        assert!(
            offenders.is_empty(),
            "these tests would write the audit log of the machine running the suite; \
             use AuditLogger::with_dir_and_size with a temp directory instead: {:?}",
            offenders
        );
    }

    /// The doc comment promises that a damaged entry costs the rest of its
    /// line. A line that is not UTF-8 cost every entry after it.
    #[test]
    fn a_line_torn_inside_a_character_hides_no_later_entry() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_torn_line");
        let _ = std::fs::remove_dir_all(&temp_dir);
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);

        logger.log("SCAN", "network", "Before", "SUCCESS", "");
        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(temp_dir.join("history.jsonl"))
                .unwrap();
            // "ä" is C3 A4; the write ended after the first byte.
            file.write_all(b"{\"timestamp\":\"2026-11-12 10:00:00\",\"title\":\"Ger\xC3\n")
                .unwrap();
        }
        logger.log("SCAN", "network", "After", "SUCCESS", "");

        let titles: Vec<String> = logger.get_history().into_iter().map(|e| e.title).collect();
        assert_eq!(titles, ["Before", "After"]);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// A history of `count` entries, one a second from 10:00:00 on, each
    /// about 1 KB: the first window holds some sixty of them.
    fn long_history(name: &str, count: u32) -> (PathBuf, AuditLogger) {
        let temp_dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let mut file = File::create(temp_dir.join("history.jsonl")).unwrap();
        let start = chrono::NaiveDate::from_ymd_opt(2026, 11, 13)
            .unwrap()
            .and_hms_opt(10, 0, 0)
            .unwrap();
        for n in 0..count {
            append_entry(
                &mut file,
                &AuditEntry {
                    timestamp: (start + chrono::TimeDelta::seconds(n.into()))
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string(),
                    action_type: "SCAN".to_string(),
                    module_id: "network".to_string(),
                    title: format!("Entry {n}"),
                    status: "SUCCESS".to_string(),
                    details: "ä".repeat(450),
                    duration_ms: None,
                },
            )
            .unwrap();
        }
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        (temp_dir, logger)
    }

    /// The window shows ten entries and read the whole file for them, up to
    /// 5 MB at the end of every scan and repair (#281).
    #[test]
    fn recent_activity_reads_only_the_end_of_the_history() {
        let (temp_dir, logger) = long_history("winmedic_audit_test_recent", 1000);
        let all = logger.get_history();
        assert_eq!(all.len(), 1000);
        assert!(
            std::fs::metadata(temp_dir.join("history.jsonl"))
                .unwrap()
                .len()
                > 900_000
        );

        let recent = logger.recent_history();
        // The end of the file, whole entries in the file's order, and far
        // from all of it. The window starts inside a line of two-byte
        // characters: that line is left out, not read as an entry.
        assert!(
            (RECENT_ENTRIES..100).contains(&recent.len()),
            "{}",
            recent.len()
        );
        assert_eq!(recent[..], all[all.len() - recent.len()..]);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// A file shorter than the window is read whole, and one with fewer
    /// entries than the window shows gives what it has.
    #[test]
    fn a_short_history_is_read_whole() {
        let (temp_dir, logger) = long_history("winmedic_audit_test_short", 3);
        assert_eq!(logger.recent_history(), logger.get_history());
        assert_eq!(logger.history_since("2026-11-13 00:00:00").len(), 3);
        assert_eq!(logger.recent_history().len(), 3);

        let _ = std::fs::remove_dir_all(&temp_dir);
        assert!(logger.recent_history().is_empty());
        assert!(logger.history_since("2026-11-13 00:00:00").is_empty());
    }

    /// A report carries what its run did, however much that was: the end
    /// that is read grows until it reaches back before the run.
    #[test]
    fn a_report_gets_every_entry_since_its_run_started() {
        let (temp_dir, logger) = long_history("winmedic_audit_test_since", 1000);
        let all = logger.get_history();
        // Entry 850 is some 140 KB from the end: outside the first window of
        // 64 KB, inside the second of 256 KB.
        let since = all[850].timestamp.clone();

        let read = logger.history_since(&since);
        assert!(read.len() < all.len(), "{}", read.len());
        assert!(read[0].timestamp < since, "{}", read[0].timestamp);
        let of_the_run: Vec<&AuditEntry> = read.iter().filter(|e| e.timestamp >= since).collect();
        assert_eq!(of_the_run.len(), 150);
        assert_eq!(of_the_run[0].title, "Entry 850");

        // A run that started before the first entry gets the whole file.
        assert_eq!(logger.history_since("2026-01-01 00:00:00"), all);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// While another program holds the log open, it cannot be renamed. Each
    /// entry then deleted one old generation.
    #[cfg(windows)]
    #[test]
    fn a_log_that_cannot_be_moved_costs_no_old_generation() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_held_log");
        let _ = std::fs::remove_dir_all(&temp_dir);
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 64);

        logger.log(
            "SCAN",
            "network",
            "First",
            "SUCCESS",
            "long enough to pass 64 bytes",
        );
        for generation in 1..=MAX_ROTATED_FILES {
            for (name, ext) in [("history", "jsonl"), ("audit", "log")] {
                std::fs::write(temp_dir.join(format!("{name}.{generation}.{ext}")), "old").unwrap();
            }
        }
        // FILE_SHARE_READ | FILE_SHARE_WRITE, and not FILE_SHARE_DELETE,
        // which a rename needs: what a viewer that follows the file does.
        let held: Vec<File> = ["history.jsonl", "audit.log"]
            .iter()
            .map(|name| {
                OpenOptions::new()
                    .read(true)
                    .share_mode(0x3)
                    .open(temp_dir.join(name))
                    .unwrap()
            })
            .collect();

        for _ in 0..MAX_ROTATED_FILES + 1 {
            logger.log("SCAN", "network", "More", "SUCCESS", "");
        }
        for generation in 1..=MAX_ROTATED_FILES {
            for (name, ext) in [("history", "jsonl"), ("audit", "log")] {
                let old = temp_dir.join(format!("{name}.{generation}.{ext}"));
                assert_eq!(
                    std::fs::read_to_string(&old).ok().as_deref(),
                    Some("old"),
                    "{}",
                    old.display()
                );
            }
        }
        // The entries were still written, to the file that could not move.
        assert_eq!(logger.get_history().len(), MAX_ROTATED_FILES + 2);

        // Let go, the next entry rotates as it always did.
        drop(held);
        logger.log("SCAN", "network", "Rotates", "SUCCESS", "");
        assert!(
            std::fs::read_to_string(temp_dir.join("history.1.jsonl"))
                .unwrap()
                .contains("First")
        );
        assert!(!temp_dir.join("history.0.jsonl").exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_audit_logger_append_and_read_jsonl() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_append");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        logger.log(
            "SCAN",
            "system_integrity",
            "SFC Scan",
            "SUCCESS",
            "All clean",
        );
        logger.log("FIX", "storage", "Temp Cleanup", "SUCCESS", "Freed 500MB");

        let history = logger.get_history();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].module_id, "system_integrity");
        assert_eq!(history[1].module_id, "storage");

        let raw = logger.get_raw_log();
        assert!(raw.contains("SFC Scan"));
        assert!(raw.contains("Temp Cleanup"));

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// Writers appending at the same moment, as the window and a
    /// `winmedic --scan` can: every entry stays on a line of its own.
    #[test]
    fn writers_at_the_same_moment_keep_one_entry_per_line() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_writers");
        let _ = std::fs::remove_dir_all(&temp_dir);
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);

        std::thread::scope(|s| {
            for writer in 0..8 {
                let logger = &logger;
                s.spawn(move || {
                    for entry in 0..100 {
                        let title = format!("Writer {writer}, entry {entry}");
                        logger.log("SCAN", "test_mod", &title, "SUCCESS", "");
                    }
                });
            }
        });

        let text = std::fs::read_to_string(temp_dir.join("history.jsonl")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 800);
        for line in lines {
            assert!(
                serde_json::from_str::<AuditEntry>(line).is_ok(),
                "not one entry: {line}"
            );
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// The first 24 lines of the development PC's history.jsonl, written on
    /// 14 August 2026 by tests running side by side: 25 entries, five lines
    /// with two to four of them glued together, eight empty lines. One entry
    /// per line read 11 of them.
    const GLUED_LINES: &[u8] = include_bytes!("../../tests/fixtures/files/history_glued_lines.bin");

    #[test]
    fn entries_glued_onto_one_line_are_all_read() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_glued");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(temp_dir.join("history.jsonl"), GLUED_LINES).unwrap();

        let history =
            AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES).get_history();

        assert_eq!(history.len(), 25);
        // The first glued line, in the order it was written.
        assert_eq!(history[4].module_id, "storage");
        assert_eq!(history[5].module_id, "system_integrity");
        assert_eq!(history[5].title, "System-Integrität (DISM / SFC / VSS)");
        // The last line holds four.
        let last = history.last().unwrap();
        assert_eq!(
            (last.module_id.as_str(), last.timestamp.as_str()),
            ("windows_updates", "2026-08-14 17:06:39")
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// A damaged entry costs the rest of its line, not the entries after it.
    #[test]
    fn a_damaged_entry_costs_only_the_rest_of_its_line() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_damaged");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let text = String::from_utf8(GLUED_LINES.to_vec()).unwrap();
        let first = text.lines().next().unwrap();
        let damaged = format!("{first}{{\"timestamp\":\"2026-08-14\n{first}\n");
        std::fs::write(temp_dir.join("history.jsonl"), damaged).unwrap();

        let history =
            AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES).get_history();

        assert_eq!(history.len(), 2);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_audit_logger_rotation() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_rotation");
        let _ = std::fs::remove_dir_all(&temp_dir);

        // Low threshold to force rotation quickly (e.g. 150 bytes)
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 150);

        for i in 0..10 {
            logger.log(
                "FIX",
                "test_mod",
                &format!("Fix #{}", i),
                "SUCCESS",
                "Details for rotation test",
            );
        }

        let rotated_file = temp_dir.join("history.1.jsonl");
        assert!(rotated_file.exists());

        let active_file = temp_dir.join("history.jsonl");
        assert!(active_file.exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_audit_logger_legacy_migration() {
        let temp_dir = std::env::temp_dir().join("winmedic_audit_test_migration");
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);

        let legacy_file = temp_dir.join("history.json");
        let sample = vec![AuditEntry {
            timestamp: "2026-01-01 12:00:00".to_string(),
            action_type: "SCAN".to_string(),
            module_id: "legacy_module".to_string(),
            title: "Legacy Title".to_string(),
            status: "SUCCESS".to_string(),
            details: "Legacy Details".to_string(),
            duration_ms: None,
        }];
        std::fs::write(&legacy_file, serde_json::to_string(&sample).unwrap()).unwrap();

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        let history = logger.get_history();
        assert!(!legacy_file.exists());
        assert!(temp_dir.join("history.jsonl").exists());

        assert_eq!(history.len(), 1);
        assert_eq!(history[0].module_id, "legacy_module");

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// A question about what WinMedic did long ago reaches the rotated
    /// files, oldest first, and parses only the lines that can answer it.
    #[test]
    fn history_mentioning_reads_every_generation_oldest_first() {
        let temp_dir =
            std::env::temp_dir().join(format!("winmedic_audit_mention_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let line = |details: &str| {
            let mut line = serde_json::to_string(&AuditEntry {
                timestamp: "2026-08-22 00:11:46".to_string(),
                action_type: "FIX".to_string(),
                module_id: "scheduled_tasks".to_string(),
                title: "t".to_string(),
                status: "SUCCESS".to_string(),
                details: details.to_string(),
                duration_ms: None,
            })
            .unwrap();
            line.push('\n');
            line
        };
        let write = |name: &str, text: String| std::fs::write(temp_dir.join(name), text).unwrap();
        write(
            &format!("history.{MAX_ROTATED_FILES}.jsonl"),
            line("needle oldest") + "not json but with a needle\n",
        );
        write("history.2.jsonl", line("other") + &line("needle second"));
        // A rotation that was cut off left the active file here.
        write("history.0.jsonl", line("needle aside"));
        write("history.jsonl", line("needle newest") + &line("other"));

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        let found: Vec<String> = logger
            .history_mentioning("needle")
            .into_iter()
            .map(|entry| entry.details)
            .collect();
        assert_eq!(
            found,
            [
                "needle oldest",
                "needle second",
                "needle aside",
                "needle newest"
            ]
        );
        // The window's history still reads the active file, all of it.
        assert_eq!(logger.get_history().len(), 2);
        assert!(AuditLogger::inert().history_mentioning("needle").is_empty());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn history_since_spans_mid_run_rotation() {
        let temp_dir =
            std::env::temp_dir().join(format!("winmedic_audit_since_rot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let make = |ts: &str, title: &str| AuditEntry {
            timestamp: ts.to_string(),
            action_type: "FIX".to_string(),
            module_id: "network".to_string(),
            title: title.to_string(),
            status: "SUCCESS".to_string(),
            details: String::new(),
            duration_ms: None,
        };
        {
            let mut old = File::create(temp_dir.join("history.1.jsonl")).unwrap();
            append_entry(&mut old, &make("2026-11-13 09:59:00", "Before run")).unwrap();
            append_entry(&mut old, &make("2026-11-13 10:00:05", "Early in run")).unwrap();
        }
        {
            let mut active = File::create(temp_dir.join("history.jsonl")).unwrap();
            append_entry(&mut active, &make("2026-11-13 10:01:00", "After rotation")).unwrap();
        }

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        let entries = logger.history_since("2026-11-13 10:00:00");
        let titles: Vec<&str> = entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Before run", "Early in run", "After rotation"]);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// A repair the PC did not survive left no trace. Its start is written
    /// first now, and only a start without a result is shown.
    #[test]
    fn only_a_repair_that_never_ended_keeps_its_start() {
        let temp_dir =
            std::env::temp_dir().join(format!("winmedic_audit_started_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);

        // The first try at "A" was cut off, the second ended.
        for (title, result) in [("A", None), ("B", Some("FAILED")), ("A", Some("SUCCESS"))] {
            assert!(logger.log_started("FIX", "network", title));
            if let Some(status) = result {
                logger.log("FIX", "network", title, status, "");
            }
        }
        assert_eq!(logger.get_history().len(), 5);
        for shown in [
            logger.recent_history(),
            logger.history_since("2026-01-01 00:00:00"),
        ] {
            let shown: Vec<_> = shown.iter().map(|e| (&*e.title, &*e.status)).collect();
            assert_eq!(shown, [("A", STARTED), ("B", "FAILED"), ("A", "SUCCESS")]);
        }

        // A file where the folder belongs: nothing can be written, and the
        // caller hears of it.
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::write(&temp_dir, b"").unwrap();
        assert!(!logger.log_started("FIX", "network", "A"));
        assert!(AuditLogger::inert().log_started("FIX", "network", "A"));
        let _ = std::fs::remove_file(temp_dir);
    }

    #[test]
    fn concurrent_rotation_preserves_valid_jsonl_without_panic() {
        let temp_dir = std::env::temp_dir().join(format!(
            "winmedic_audit_concurrent_rot_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), 120);

        std::thread::scope(|s| {
            for t in 0..4 {
                let logger = &logger;
                s.spawn(move || {
                    for i in 0..25 {
                        logger.log("FIX", "test", &format!("T{t}-{i}"), "SUCCESS", "payload");
                    }
                });
            }
        });

        let all = logger.history_mentioning("payload");
        assert!(!all.is_empty());
        assert!(temp_dir.join("history.jsonl").exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn unwritable_log_dir_fails_silently_without_panic() {
        let blocker =
            std::env::temp_dir().join(format!("winmedic_audit_blocker_{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, "not a directory").unwrap();

        let logger = AuditLogger::with_dir_and_size(blocker.clone(), MAX_LOG_FILE_BYTES);
        logger.log("SCAN", "test", "Title", "SUCCESS", "Details");
        assert!(logger.get_history().is_empty());

        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn timestamp_ge_orders_dst_offset_timestamps_by_utc_instant() {
        // 02:30 +02:00 is 00:30 UTC; 02:15 +01:00 (after autumn DST fallback)
        // is 01:15 UTC — strictly AFTER 02:30 +02:00 despite the smaller clock.
        assert!(timestamp_ge(
            "2026-10-25 02:15:00 +01:00",
            "2026-10-25 02:30:00 +02:00"
        ));
        assert!(!timestamp_ge(
            "2026-10-25 02:30:00 +02:00",
            "2026-10-25 02:15:00 +01:00"
        ));
    }

    #[test]
    fn log_timed_records_duration_without_changing_details() {
        let temp_dir =
            std::env::temp_dir().join(format!("winmedic_audit_timed_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let logger = AuditLogger::with_dir_and_size(temp_dir.clone(), MAX_LOG_FILE_BYTES);
        logger.log_timed(
            "FIX",
            "system_cleaner",
            "WinSxS cleanup",
            "SUCCESS",
            "StartComponentCleanup finished",
            std::time::Duration::from_secs(125),
        );

        let history = logger.get_history();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].details, "StartComponentCleanup finished");
        assert_eq!(history[0].duration_ms, Some(125_000));

        let text = std::fs::read_to_string(temp_dir.join("audit.log")).unwrap();
        assert!(
            text.contains("SUCCESS (2m 05s) | StartComponentCleanup finished"),
            "{text}"
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    #[cfg(windows)]
    #[test]
    fn junction_log_dir_and_parent_junction_are_rejected() {
        let base = std::env::temp_dir().join(format!(
            "winmedic_audit_junction_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();

        // 1. Direct junction as the log dir.
        let direct_link = base.join("logs_link");
        make_junction(&direct_link, &victim);
        let logger = AuditLogger::with_dir_and_size(direct_link.clone(), 64);
        logger.log("FIX", "storage", "ShouldNotWrite", "SUCCESS", "payload");
        assert!(logger.get_history().is_empty());
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 0);
        let _ = std::fs::remove_dir(&direct_link);

        // 2. Parent directory is a junction (`WinMedic -> victim`, log dir `WinMedic\logs`).
        let parent_link = base.join("WinMedic");
        make_junction(&parent_link, &victim);
        let nested_logger = AuditLogger::with_dir_and_size(parent_link.join("logs"), 64);
        nested_logger.log("FIX", "storage", "ShouldNotCreate", "SUCCESS", "payload");
        assert!(!victim.join("logs").exists());
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 0);

        let _ = std::fs::remove_dir(&parent_link);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn pinned_log_dir_blocks_concurrent_rename_and_rejects_reparse_history_json() {
        let base = std::env::temp_dir().join(format!(
            "winmedic_audit_pin_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let log_dir = base.join("logs");
        let victim = base.join("victim");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "precious").unwrap();

        // While pinned, renaming or removing `log_dir` must fail (blocks parent-swap TOCTOU).
        {
            let (_pinned, canonical) = open_pinned_log_dir(&log_dir, false).unwrap();
            assert!(
                std::fs::rename(&log_dir, base.join("logs_swapped")).is_err(),
                "pinned log directory must block rename"
            );
            assert!(acl::same_final_path(&log_dir, &canonical));
        }

        // Planting a reparse point (junction) at `history.json` must NOT be
        // read or deleted by legacy migration, and `victim` stays intact.
        let planted_legacy = log_dir.join("history.json");
        make_junction(&planted_legacy, &victim);
        let logger = AuditLogger::with_dir_and_size(log_dir.clone(), MAX_LOG_FILE_BYTES);
        assert!(logger.get_history().is_empty());
        assert!(
            planted_legacy.symlink_metadata().is_ok(),
            "reparse point at history.json must not be unlinked/followed"
        );
        assert!(victim.join("keep.txt").exists());
        assert!(!log_dir.join("history.jsonl").exists());

        let _ = std::fs::remove_dir(&planted_legacy);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn zone_a_read_tail_handles_missing_torn_utf8_glued_started_limits_and_cap() {
        let base = std::env::temp_dir().join(format!(
            "winmedic_audit_tail_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        // 1. Inert logger and missing directory/file return file_present = false.
        assert_eq!(
            AuditLogger::inert().read_tail(10),
            Ok(HistoryTail {
                entries: Vec::new(),
                truncated: false,
                file_present: false,
            })
        );
        let missing_logger = AuditLogger::with_dir_and_size(base.clone(), MAX_LOG_FILE_BYTES);
        assert_eq!(
            missing_logger.read_tail(10),
            Ok(HistoryTail {
                entries: Vec::new(),
                truncated: false,
                file_present: false,
            })
        );
        assert!(!base.exists());

        // 2. Build a file with torn UTF-8, glued JSON lines, finished STARTED,
        //    and an unfinished STARTED (10 effective entries: e0..e8 + unfinished).
        std::fs::create_dir_all(&base).unwrap();
        let history_path = base.join(HISTORY_FILE_NAME);
        let make = |title: &str, status: &str| AuditEntry {
            timestamp: "2026-12-20 10:00:00".to_string(),
            action_type: "FIX".to_string(),
            module_id: "network".to_string(),
            title: title.to_string(),
            status: status.to_string(),
            details: "d".repeat(64),
            duration_ms: None,
        };
        let mut raw = Vec::new();
        // Finished STARTED pair collapses into a single entry ("e0").
        raw.extend(serde_json::to_vec(&make("e0", STARTED)).unwrap());
        raw.push(b'\n');
        raw.extend(serde_json::to_vec(&make("e0", "SUCCESS")).unwrap());
        raw.push(b'\n');
        // Torn UTF-8 line in the middle.
        raw.extend_from_slice(b"{\"timestamp\":\"2026-12-20\",\"title\":\"torn\xC3\n");
        // Glued pair on one line ("e1", "e2").
        raw.extend(serde_json::to_vec(&make("e1", "SUCCESS")).unwrap());
        raw.extend(serde_json::to_vec(&make("e2", "SUCCESS")).unwrap());
        raw.push(b'\n');
        for i in 3..9 {
            raw.extend(serde_json::to_vec(&make(&format!("e{i}"), "SUCCESS")).unwrap());
            raw.push(b'\n');
        }
        // Unfinished STARTED stays visible at the end.
        raw.extend(serde_json::to_vec(&make("unfinished", STARTED)).unwrap());
        raw.push(b'\n');
        std::fs::write(&history_path, &raw).unwrap();

        let logger = AuditLogger::with_dir_and_size(base.clone(), MAX_LOG_FILE_BYTES);
        for (case, limit, expected_len, expected_truncated, expected_first, expected_last) in [
            ("zero", 0, 0, true, None, None),
            ("small", 3, 3, true, Some("e7"), Some("unfinished")),
            ("exact", 10, 10, false, Some("e0"), Some("unfinished")),
            ("over", 50, 10, false, Some("e0"), Some("unfinished")),
        ] {
            let tail = logger.read_tail(limit).unwrap();
            assert!(tail.file_present, "{case}");
            assert_eq!(tail.entries.len(), expected_len, "{case}");
            assert_eq!(tail.truncated, expected_truncated, "{case}");
            assert_eq!(
                tail.entries.first().map(|e| e.title.as_str()),
                expected_first,
                "{case}"
            );
            assert_eq!(
                tail.entries.last().map(|e| e.title.as_str()),
                expected_last,
                "{case}"
            );
        }

        // 3. Scan cap stops window growth and marks `truncated = true`.
        let capped = read_tail_from_bounded(&history_path, 50, 400).unwrap();
        assert!(capped.file_present);
        assert!(capped.truncated);
        assert!(capped.entries.len() < 10);
        assert_eq!(
            capped.entries.last().map(|e| e.title.as_str()),
            Some("unfinished")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_read_tail_rejects_ntfs_junctions_with_typed_error() {
        let base = std::env::temp_dir().join(format!(
            "winmedic_audit_tail_junc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join(HISTORY_FILE_NAME), b"{}\n").unwrap();

        let link_dir = base.join("link_logs");
        make_junction(&link_dir, &target);
        let dir_err = AuditLogger::with_dir_and_size(link_dir.clone(), MAX_LOG_FILE_BYTES)
            .read_tail(5)
            .unwrap_err();
        assert!(matches!(dir_err, HistoryReadError::UnsafeOrDenied(_)));
        let _ = std::fs::remove_dir(&link_dir);

        let real_dir = base.join("real_logs");
        std::fs::create_dir_all(&real_dir).unwrap();
        let file_link = real_dir.join(HISTORY_FILE_NAME);
        make_junction(&file_link, &target);
        let file_err = AuditLogger::read_tail_from(&file_link, 5).unwrap_err();
        assert!(matches!(file_err, HistoryReadError::UnsafeOrDenied(_)));
        let _ = std::fs::remove_dir(&file_link);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_audit_reads_succeed_beneath_deny_read_parent_and_reject_junctions() {
        let dir = crate::utils::test_tmp::TempDir::new("audit_deny_read_parent");
        let restricted_root = dir.create_dir("WinMedic");
        let logs = dir.create_dir(r"WinMedic\logs");
        let victim = dir.create_dir("victim");
        std::fs::write(victim.join(HISTORY_FILE_NAME), b"{}\n").unwrap();

        let logger = AuditLogger::with_dir_and_size(logs.clone(), MAX_LOG_FILE_BYTES);
        logger.log("SCAN", "network", "DNS Check", "SUCCESS", "ok");

        let junc_logs = restricted_root.join("junc_logs");
        make_junction(&junc_logs, &victim);

        let _guard = acl::DenyReadDirGuard::apply(&restricted_root, &[&logs]);

        // Unelevated read-only inspection (`read_tail`, `get_history`,
        // `get_raw_log`) succeeds even though the parent root denies read.
        let tail = logger
            .read_tail(10)
            .expect("read_tail must succeed beneath deny-read parent");
        assert!(tail.file_present);
        assert_eq!(tail.entries.len(), 1);
        assert_eq!(tail.entries[0].module_id, "network");
        assert_eq!(tail.entries[0].status, "SUCCESS");

        let all = logger.get_history();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].module_id, "network");
        assert!(!logger.get_raw_log().is_empty());

        // Missing file inside a readable child returns file_present = false.
        let missing = AuditLogger::read_tail_from(&logs.join("absent.jsonl"), 10).unwrap();
        assert!(!missing.file_present);
        assert!(missing.entries.is_empty());

        // Junction child under the deny-read parent still fails closed.
        let junc_err = AuditLogger::with_dir_and_size(junc_logs.clone(), MAX_LOG_FILE_BYTES)
            .read_tail(10)
            .expect_err("junction logs dir must fail closed");
        assert!(matches!(junc_err, HistoryReadError::UnsafeOrDenied(_)));

        drop(_guard);
        let _ = std::fs::remove_dir(&junc_logs);
    }
}
