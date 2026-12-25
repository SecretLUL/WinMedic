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

/// Audit log destination; defaults to inert so tests never write `%ProgramData%`.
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

    /// Tail entries (oldest first) covering at least [`RECENT_ENTRIES`].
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
    use crate::utils::test_tmp::TempDir;

    const GLUED_LINES: &[u8] = include_bytes!("../../tests/fixtures/files/history_glued_lines.bin");

    fn entry(ts: &str, module_id: &str, title: &str, status: &str, details: &str) -> AuditEntry {
        AuditEntry {
            timestamp: ts.into(),
            action_type: "FIX".into(),
            module_id: module_id.into(),
            title: title.into(),
            status: status.into(),
            details: details.into(),
            duration_ms: None,
        }
    }

    fn logger_at(dir: &Path, max_bytes: u64) -> AuditLogger {
        AuditLogger::with_dir_and_size(dir.to_path_buf(), max_bytes)
    }

    fn long_history(label: &str, count: u32) -> (TempDir, AuditLogger) {
        let dir = TempDir::new(label);
        let mut file = File::create(dir.join(HISTORY_FILE_NAME)).unwrap();
        let start = chrono::NaiveDate::from_ymd_opt(2026, 11, 13)
            .unwrap()
            .and_hms_opt(10, 0, 0)
            .unwrap();
        for n in 0..count {
            let ts = (start + chrono::TimeDelta::seconds(n.into()))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
            append_entry(
                &mut file,
                &entry(
                    &ts,
                    "network",
                    &format!("Entry {n}"),
                    "SUCCESS",
                    &"ä".repeat(450),
                ),
            )
            .unwrap();
        }
        let logger = logger_at(dir.path(), MAX_LOG_FILE_BYTES);
        (dir, logger)
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    fn seams_lazy_dir_and_unwritable_dir() {
        let inert = AuditLogger::default();
        inert.log("FIX", "storage", "Temp Cleanup", "SUCCESS", "Freed 500MB");
        assert!(!inert.is_live() && inert.log_dir().is_none());
        assert!(inert.get_history().is_empty() && inert.get_raw_log().is_empty());
        assert!(inert.history_mentioning("x").is_empty());
        assert!(inert.log_started("FIX", "network", "A"));

        let real = AuditLogger::real();
        assert!(real.is_live());
        assert_eq!(
            real.log_dir().unwrap(),
            crate::utils::known_folders::app_logs_dir().as_path()
        );
        assert!(
            crate::utils::test_guard::integration_test_lines_mentioning("AuditLogger::real(")
                .is_empty()
        );

        let base = TempDir::new("audit_lazy");
        let lazy_dir = base.join("logs");
        let lazy = logger_at(&lazy_dir, MAX_LOG_FILE_BYTES);
        assert!(!lazy_dir.exists());
        lazy.log("SCAN", "network", "Network", "SUCCESS", "");
        assert!(lazy_dir.join("audit.log").exists());

        let blocker = base.join("blocker");
        std::fs::write(&blocker, "not a directory").unwrap();
        let blocked = logger_at(&blocker, MAX_LOG_FILE_BYTES);
        blocked.log("SCAN", "test", "Title", "SUCCESS", "Details");
        assert!(blocked.get_history().is_empty());
        assert!(!blocked.log_started("FIX", "network", "A"));
    }

    #[test]
    fn append_timed_started_and_legacy_migration() {
        let dir = TempDir::new("audit_append_timed");
        let logger = logger_at(dir.path(), MAX_LOG_FILE_BYTES);
        logger.log("SCAN", "system_integrity", "SFC", "SUCCESS", "ok");
        logger.log_timed(
            "FIX",
            "system_cleaner",
            "WinSxS",
            "SUCCESS",
            "done",
            std::time::Duration::from_secs(125),
        );
        let hist = logger.get_history();
        assert_eq!(
            (hist[0].module_id.as_str(), hist[1].duration_ms),
            ("system_integrity", Some(125_000))
        );
        assert_eq!(hist[1].details, "done");
        assert!(logger.get_raw_log().contains("SUCCESS (2m 05s) | done"));

        let sdir = TempDir::new("audit_started");
        let sl = logger_at(sdir.path(), MAX_LOG_FILE_BYTES);
        for (title, status) in [("A", None), ("B", Some("FAILED")), ("A", Some("SUCCESS"))] {
            assert!(sl.log_started("FIX", "network", title));
            if let Some(st) = status {
                sl.log("FIX", "network", title, st, "");
            }
        }
        assert_eq!(sl.get_history().len(), 5);
        for shown in [sl.recent_history(), sl.history_since("2026-01-01 00:00:00")] {
            let pairs: Vec<_> = shown.iter().map(|e| (&*e.title, &*e.status)).collect();
            assert_eq!(pairs, [("A", STARTED), ("B", "FAILED"), ("A", "SUCCESS")]);
        }

        let mdir = TempDir::new("audit_migration");
        let legacy = mdir.join("history.json");
        let sample = vec![entry(
            "2026-01-01 12:00:00",
            "legacy_module",
            "T",
            "SUCCESS",
            "D",
        )];
        std::fs::write(&legacy, serde_json::to_string(&sample).unwrap()).unwrap();
        let migrated = logger_at(mdir.path(), MAX_LOG_FILE_BYTES).get_history();
        assert!(!legacy.exists() && mdir.join(HISTORY_FILE_NAME).exists());
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].module_id, "legacy_module");
    }

    #[test]
    fn torn_utf8_glued_and_damaged_lines_recover() {
        let dir = TempDir::new("audit_torn");
        let logger = logger_at(dir.path(), MAX_LOG_FILE_BYTES);
        logger.log("SCAN", "network", "Before", "SUCCESS", "");
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.join(HISTORY_FILE_NAME))
                .unwrap();
            f.write_all(b"{\"timestamp\":\"2026-11-12 10:00:00\",\"title\":\"Ger\xC3\n")
                .unwrap();
        }
        logger.log("SCAN", "network", "After", "SUCCESS", "");
        let titles: Vec<_> = logger.get_history().into_iter().map(|e| e.title).collect();
        assert_eq!(titles, ["Before", "After"]);

        let gdir = TempDir::new("audit_glued");
        std::fs::write(gdir.join(HISTORY_FILE_NAME), GLUED_LINES).unwrap();
        let hist = logger_at(gdir.path(), MAX_LOG_FILE_BYTES).get_history();
        assert_eq!(hist.len(), 25);
        assert_eq!(
            (hist[4].module_id.as_str(), hist[5].module_id.as_str()),
            ("storage", "system_integrity")
        );
        let last = hist.last().unwrap();
        assert_eq!(
            (last.module_id.as_str(), last.timestamp.as_str()),
            ("windows_updates", "2026-08-14 17:06:39")
        );

        let ddir = TempDir::new("audit_damaged");
        let first = std::str::from_utf8(GLUED_LINES)
            .unwrap()
            .lines()
            .next()
            .unwrap();
        std::fs::write(
            ddir.join(HISTORY_FILE_NAME),
            format!("{first}{{\"timestamp\":\"2026-08-14\n{first}\n"),
        )
        .unwrap();
        assert_eq!(
            logger_at(ddir.path(), MAX_LOG_FILE_BYTES)
                .get_history()
                .len(),
            2
        );
    }

    #[test]
    fn windowed_history_rotation_span_and_dst_ordering() {
        let (_dir, logger) = long_history("audit_recent", 1000);
        let all = logger.get_history();
        let recent = logger.recent_history();
        assert!((RECENT_ENTRIES..100).contains(&recent.len()));
        assert_eq!(recent[..], all[all.len() - recent.len()..]);

        let since = all[850].timestamp.clone();
        let read = logger.history_since(&since);
        assert!(read.len() < all.len() && read[0].timestamp < since);
        let of_run: Vec<_> = read.iter().filter(|e| e.timestamp >= since).collect();
        assert_eq!((of_run.len(), of_run[0].title.as_str()), (150, "Entry 850"));
        assert_eq!(logger.history_since("2026-01-01 00:00:00"), all);

        let (sdir, slogger) = long_history("audit_short", 3);
        assert_eq!(slogger.recent_history(), slogger.get_history());
        assert_eq!(slogger.history_since("2026-11-13 00:00:00").len(), 3);
        drop(sdir);
        assert!(slogger.recent_history().is_empty());

        let rdir = TempDir::new("audit_since_rot");
        let mut old = File::create(rdir.join("history.1.jsonl")).unwrap();
        append_entry(
            &mut old,
            &entry("2026-11-13 09:59:00", "network", "Before", "SUCCESS", ""),
        )
        .unwrap();
        append_entry(
            &mut old,
            &entry("2026-11-13 10:00:05", "network", "Early", "SUCCESS", ""),
        )
        .unwrap();
        let mut active = File::create(rdir.join(HISTORY_FILE_NAME)).unwrap();
        append_entry(
            &mut active,
            &entry("2026-11-13 10:01:00", "network", "After", "SUCCESS", ""),
        )
        .unwrap();
        let titles: Vec<_> = logger_at(rdir.path(), MAX_LOG_FILE_BYTES)
            .history_since("2026-11-13 10:00:00")
            .into_iter()
            .map(|e| e.title)
            .collect();
        assert_eq!(titles, ["Before", "Early", "After"]);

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
    fn rotation_concurrency_and_mentioning_oldest_first() {
        let dir = TempDir::new("audit_rot_conc");
        let logger = logger_at(dir.path(), 120);
        std::thread::scope(|s| {
            for t in 0..8 {
                let logger = &logger;
                s.spawn(move || {
                    for i in 0..25 {
                        logger.log("FIX", "test", &format!("T{t}-{i}"), "SUCCESS", "payload");
                    }
                });
            }
        });
        assert!(dir.join(HISTORY_FILE_NAME).exists() && dir.join("history.1.jsonl").exists());
        assert!(!logger.history_mentioning("payload").is_empty());

        let mdir = TempDir::new("audit_mention");
        let line = |d: &str| {
            format!(
                "{}\n",
                serde_json::to_string(&entry("2026-08-22 00:11:46", "tasks", "t", "SUCCESS", d))
                    .unwrap()
            )
        };
        std::fs::write(
            mdir.join(format!("history.{MAX_ROTATED_FILES}.jsonl")),
            line("needle oldest") + "bad needle\n",
        )
        .unwrap();
        std::fs::write(
            mdir.join("history.2.jsonl"),
            line("other") + &line("needle second"),
        )
        .unwrap();
        std::fs::write(mdir.join("history.0.jsonl"), line("needle aside")).unwrap();
        std::fs::write(
            mdir.join(HISTORY_FILE_NAME),
            line("needle newest") + &line("other"),
        )
        .unwrap();
        let ml = logger_at(mdir.path(), MAX_LOG_FILE_BYTES);
        let found: Vec<_> = ml
            .history_mentioning("needle")
            .into_iter()
            .map(|e| e.details)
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
        assert_eq!(ml.get_history().len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn held_log_preserves_rotated_generations_until_released() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = TempDir::new("audit_held_log");
        let logger = logger_at(dir.path(), 64);
        logger.log(
            "SCAN",
            "network",
            "First",
            "SUCCESS",
            "long enough to pass 64 bytes",
        );
        for generation in 1..=MAX_ROTATED_FILES {
            for (n, ext) in [("history", "jsonl"), ("audit", "log")] {
                std::fs::write(dir.join(format!("{n}.{generation}.{ext}")), "old").unwrap();
            }
        }
        let held: Vec<File> = [HISTORY_FILE_NAME, "audit.log"]
            .iter()
            .map(|n| {
                OpenOptions::new()
                    .read(true)
                    .share_mode(0x3)
                    .open(dir.join(n))
                    .unwrap()
            })
            .collect();
        for _ in 0..MAX_ROTATED_FILES + 1 {
            logger.log("SCAN", "network", "More", "SUCCESS", "");
        }
        for generation in 1..=MAX_ROTATED_FILES {
            for (n, ext) in [("history", "jsonl"), ("audit", "log")] {
                assert_eq!(
                    std::fs::read_to_string(dir.join(format!("{n}.{generation}.{ext}")))
                        .ok()
                        .as_deref(),
                    Some("old")
                );
            }
        }
        assert_eq!(logger.get_history().len(), MAX_ROTATED_FILES + 2);
        drop(held);
        logger.log("SCAN", "network", "Rotates", "SUCCESS", "");
        assert!(
            std::fs::read_to_string(dir.join("history.1.jsonl"))
                .unwrap()
                .contains("First")
        );
        assert!(!dir.join("history.0.jsonl").exists());
    }

    #[test]
    fn zone_a_read_tail_handles_missing_torn_glued_started_limits_and_cap() {
        let dir = TempDir::new("audit_tail");
        let empty = HistoryTail {
            entries: Vec::new(),
            truncated: false,
            file_present: false,
        };
        assert_eq!(AuditLogger::inert().read_tail(10), Ok(empty.clone()));
        let missing = dir.join("missing");
        assert_eq!(
            logger_at(&missing, MAX_LOG_FILE_BYTES).read_tail(10),
            Ok(empty)
        );
        assert!(!missing.exists());

        let path = dir.join(HISTORY_FILE_NAME);
        let mk = |t: &str, s: &str| {
            serde_json::to_vec(&entry(
                "2026-12-20 10:00:00",
                "network",
                t,
                s,
                &"d".repeat(64),
            ))
            .unwrap()
        };
        let mut raw = Vec::new();
        for b in [mk("e0", STARTED), mk("e0", "SUCCESS")] {
            raw.extend(b);
            raw.push(b'\n');
        }
        raw.extend_from_slice(b"{\"timestamp\":\"2026-12-20\",\"title\":\"torn\xC3\n");
        raw.extend(mk("e1", "SUCCESS"));
        raw.extend(mk("e2", "SUCCESS"));
        raw.push(b'\n');
        for i in 3..9 {
            raw.extend(mk(&format!("e{i}"), "SUCCESS"));
            raw.push(b'\n');
        }
        raw.extend(mk("unfinished", STARTED));
        raw.push(b'\n');
        std::fs::write(&path, raw).unwrap();

        let logger = logger_at(dir.path(), MAX_LOG_FILE_BYTES);
        for (case, limit, len, trunc, first, last) in [
            ("zero", 0, 0, true, None, None),
            ("small", 3, 3, true, Some("e7"), Some("unfinished")),
            ("exact", 10, 10, false, Some("e0"), Some("unfinished")),
            ("over", 50, 10, false, Some("e0"), Some("unfinished")),
        ] {
            let tail = logger.read_tail(limit).unwrap();
            assert!(
                tail.file_present && tail.truncated == trunc && tail.entries.len() == len,
                "{case}"
            );
            assert_eq!(
                tail.entries.first().map(|e| e.title.as_str()),
                first,
                "{case}"
            );
            assert_eq!(
                tail.entries.last().map(|e| e.title.as_str()),
                last,
                "{case}"
            );
        }

        let capped = read_tail_from_bounded(&path, 50, 400).unwrap();
        assert!(capped.file_present && capped.truncated && capped.entries.len() < 10);
        assert_eq!(
            capped.entries.last().map(|e| e.title.as_str()),
            Some("unfinished")
        );
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_junctions_pinning_and_deny_read_parent() {
        let base = TempDir::new("audit_junc_pin");
        let victim = base.create_dir("victim");
        std::fs::write(victim.join("keep.txt"), "precious").unwrap();
        std::fs::write(victim.join(HISTORY_FILE_NAME), b"{}\n").unwrap();

        // Direct & parent junctions fail closed on both writes and typed tail reads.
        let direct = base.join("logs_link");
        make_junction(&direct, &victim);
        let dl = logger_at(&direct, 64);
        dl.log("FIX", "storage", "No", "SUCCESS", "p");
        assert!(dl.get_history().is_empty());
        assert!(matches!(
            dl.read_tail(5),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        let _ = std::fs::remove_dir(&direct);

        let parent = base.join("WinMedic_junc");
        make_junction(&parent, &victim);
        logger_at(&parent.join("logs"), 64).log("FIX", "storage", "No", "SUCCESS", "p");
        assert!(!victim.join("logs").exists());
        let _ = std::fs::remove_dir(&parent);

        // Pinned log dir blocks rename; reparse at history.json / history.jsonl fails closed.
        let logs = base.create_dir("logs");
        {
            let (_pin, canon) = open_pinned_log_dir(&logs, false).unwrap();
            assert!(std::fs::rename(&logs, base.join("logs_swapped")).is_err());
            assert!(acl::same_final_path(&logs, &canon));
        }
        let planted_legacy = logs.join("history.json");
        make_junction(&planted_legacy, &victim);
        assert!(
            logger_at(&logs, MAX_LOG_FILE_BYTES)
                .get_history()
                .is_empty()
        );
        assert!(
            planted_legacy.symlink_metadata().is_ok() && !logs.join(HISTORY_FILE_NAME).exists()
        );
        let _ = std::fs::remove_dir(&planted_legacy);

        let file_link = logs.join(HISTORY_FILE_NAME);
        make_junction(&file_link, &victim);
        assert!(matches!(
            AuditLogger::read_tail_from(&file_link, 5),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        let _ = std::fs::remove_dir(&file_link);

        // Unelevated reads succeed beneath deny-read parent while junction children fail closed.
        let root = base.create_dir("WinMedic_restricted");
        let sub_logs = base.create_dir(r"WinMedic_restricted\logs");
        let sl = logger_at(&sub_logs, MAX_LOG_FILE_BYTES);
        sl.log("SCAN", "network", "DNS", "SUCCESS", "ok");
        let junc_child = root.join("junc_logs");
        make_junction(&junc_child, &victim);
        let _guard = acl::DenyReadDirGuard::apply(&root, &[&sub_logs]);

        let tail = sl.read_tail(10).unwrap();
        assert!(tail.file_present && tail.entries.len() == 1);
        assert_eq!(
            (
                tail.entries[0].module_id.as_str(),
                tail.entries[0].status.as_str()
            ),
            ("network", "SUCCESS")
        );
        assert_eq!(sl.get_history().len(), 1);
        assert!(!sl.get_raw_log().is_empty());
        assert!(
            !AuditLogger::read_tail_from(&sub_logs.join("absent.jsonl"), 10)
                .unwrap()
                .file_present
        );
        assert!(matches!(
            logger_at(&junc_child, MAX_LOG_FILE_BYTES).read_tail(10),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        drop(_guard);
        let _ = std::fs::remove_dir(&junc_child);
    }
}
