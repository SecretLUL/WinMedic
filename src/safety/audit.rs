#[cfg(all(windows, test))]
use crate::utils::acl;
use crate::utils::fs_stats;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const HISTORY_FILE_NAME: &str = "history.jsonl";
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
pub const RECENT_ENTRIES: usize = 10;
const FIRST_WINDOW_BYTES: u64 = 64 * 1024;
pub const MAX_HISTORY_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ROTATED_FILES: usize = 5;
/// Status written before a repair starts; unmatched entries indicate interruption.
pub const STARTED: &str = "STARTED";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryTail {
    pub entries: Vec<AuditEntry>,
    pub truncated: bool,
    pub file_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryReadError {
    UnsafeOrDenied(String),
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
    pub action_type: String,
    pub module_id: String,
    pub title: String,
    pub status: String,
    pub details: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Audit log destination; defaults to inert so tests never write `%ProgramData%`.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    log_dir: Option<PathBuf>,
    max_file_size: u64,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::inert()
    }
}

impl AuditLogger {
    pub fn real() -> Self {
        Self::with_dir_and_size(
            crate::utils::known_folders::app_logs_dir(),
            MAX_LOG_FILE_BYTES,
        )
    }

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

    pub fn is_live(&self) -> bool {
        self.log_dir.is_some()
    }

    pub fn log_dir(&self) -> Option<&Path> {
        self.log_dir.as_deref()
    }

    // Serialized by an exclusive lock file inside pinned `canonical_dir` so concurrent processes cannot double-rotate.
    fn rotate_if_needed(&self, canonical_dir: &Path, filename: &str, ext: &str) {
        let base_path = canonical_dir.join(format!("{filename}.{ext}"));
        let aside = canonical_dir.join(format!("{filename}.0.{ext}"));
        let needs_rotate = plain_file_len(&base_path).is_some_and(|len| len >= self.max_file_size)
            || fs_stats::is_plain_file(&aside);
        if !needs_rotate {
            return;
        }
        let Some(_lock) = acquire_rotation_lock(canonical_dir, filename, ext) else {
            return;
        };
        if aside.symlink_metadata().is_err() {
            let still_over =
                plain_file_len(&base_path).is_some_and(|len| len >= self.max_file_size);
            if !still_over || std::fs::rename(&base_path, &aside).is_err() {
                return;
            }
        } else if !fs_stats::is_plain_file(&aside) {
            return;
        }
        let oldest = canonical_dir.join(format!("{filename}.{MAX_ROTATED_FILES}.{ext}"));
        if fs_stats::is_plain_file(&oldest) {
            let _ = std::fs::remove_file(oldest);
        }
        for i in (1..MAX_ROTATED_FILES).rev() {
            let src = canonical_dir.join(format!("{filename}.{i}.{ext}"));
            let dst = canonical_dir.join(format!("{filename}.{}.{ext}", i + 1));
            if fs_stats::is_plain_file(&src) && !fs_stats::is_reparse_path(&dst) {
                let _ = std::fs::rename(src, dst);
            }
        }
        let first_backup = canonical_dir.join(format!("{filename}.1.{ext}"));
        if fs_stats::is_plain_file(&aside) && !fs_stats::is_reparse_path(&first_backup) {
            let _ = std::fs::rename(&aside, first_backup);
        }
    }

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

    pub fn log_started(&self, action_type: &str, module_id: &str, title: &str) -> bool {
        self.write_entry(action_type, module_id, title, STARTED, "", None)
    }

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
        let Ok((_pinned_dir, canonical_dir)) = fs_stats::open_pinned_dir(dir, true) else {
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

    pub fn read_tail_from(path: &Path, limit: usize) -> Result<HistoryTail, HistoryReadError> {
        read_tail_from_bounded(path, limit, MAX_HISTORY_SCAN_BYTES)
    }

    pub fn recent_history(&self) -> Vec<AuditEntry> {
        without_finished_starts(self.history_end(|entries| entries.len() >= 2 * RECENT_ENTRIES))
    }

    /// History reaching back to `since`, checking rotated `history.1/0.jsonl` if needed.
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
        if active
            .first()
            .is_some_and(|oldest| !timestamp_ge(&oldest.timestamp, since))
        {
            return without_finished_starts(active);
        }
        let mut combined = Vec::new();
        for rotated in ["history.1.jsonl", "history.0.jsonl"] {
            let path = dir.join(rotated);
            if path.exists() {
                combined.extend(read_file_end(&path, |entries| {
                    entries
                        .first()
                        .is_some_and(|oldest| !timestamp_ge(&oldest.timestamp, since))
                }));
            }
        }
        combined.extend(active);
        without_finished_starts(combined)
    }

    fn history_end(&self, enough: impl Fn(&[AuditEntry]) -> bool) -> Vec<AuditEntry> {
        let Some(dir) = self.log_dir.as_deref() else {
            return Vec::new();
        };
        Self::migrate_legacy_json_if_needed(dir);
        read_file_end(&dir.join("history.jsonl"), enough)
    }

    pub fn get_history(&self) -> Vec<AuditEntry> {
        let mut entries = Vec::new();
        let Some(dir) = self.log_dir.as_deref() else {
            return entries;
        };
        Self::migrate_legacy_json_if_needed(dir);
        read_entries(&dir.join("history.jsonl"), None, &mut entries);
        entries
    }

    pub fn history_mentioning(&self, needle: &str) -> Vec<AuditEntry> {
        let mut entries = Vec::new();
        let Some(dir) = self.log_dir.as_deref() else {
            return entries;
        };
        // `history.0.jsonl` is an interrupted rotation's active file (newer than numbered ones).
        let rotated = (0..=MAX_ROTATED_FILES)
            .rev()
            .map(|g| dir.join(format!("history.{g}.jsonl")));
        for file in rotated.chain([dir.join("history.jsonl")]) {
            read_entries(&file, Some(needle), &mut entries);
        }
        entries
    }

    fn migrate_legacy_json_if_needed(dir: &Path) {
        if let Ok((_pinned_dir, canonical_dir)) = fs_stats::open_pinned_dir(dir, false) {
            Self::migrate_legacy_json_pinned(&canonical_dir);
        }
    }

    fn migrate_legacy_json_pinned(canonical_dir: &Path) {
        if canonical_dir
            .join("history.jsonl")
            .symlink_metadata()
            .is_ok()
        {
            return;
        }
        let legacy_path = canonical_dir.join("history.json");
        if !fs_stats::is_plain_file(&legacy_path) {
            return;
        }
        let mut read_opts = OpenOptions::new();
        read_opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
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
        #[cfg(windows)]
        {
            let _ = fs_stats::mark_handle_delete_on_close(&legacy_file);
        }
        #[cfg(not(windows))]
        {
            drop(legacy_file);
            if fs_stats::is_plain_file(&legacy_path) {
                let _ = std::fs::remove_file(&legacy_path);
            }
        }
    }

    pub fn get_raw_log(&self) -> String {
        let Some(dir) = self.log_dir.as_deref() else {
            return String::new();
        };
        let Ok((_pinned_dir, canonical_dir)) = fs_stats::open_pinned_dir(dir, false) else {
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

#[cfg(test)]
fn open_pinned_log_dir(dir: &Path, create: bool) -> Option<(fs_stats::PinnedDir, PathBuf)> {
    fs_stats::open_pinned_dir(dir, create).ok()
}

fn plain_file_len(path: &Path) -> Option<u64> {
    let meta = path.symlink_metadata().ok()?;
    (!fs_stats::is_reparse_meta(&meta) && meta.is_file()).then_some(meta.len())
}

fn open_verified_file(
    canonical_dir: &Path,
    name: &str,
    opts: &mut OpenOptions,
    extra_flags: u32,
) -> std::io::Result<File> {
    fs_stats::open_verified_file(canonical_dir, std::ffi::OsStr::new(name), opts, extra_flags)
}

fn acquire_rotation_lock(canonical_dir: &Path, filename: &str, ext: &str) -> Option<File> {
    let lock_name = format!(".{filename}.{ext}.rotate.lock");
    if fs_stats::is_reparse_path(&canonical_dir.join(&lock_name)) {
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

fn read_tail_windowed(
    file: &mut File,
    len: u64,
    max_scan_bytes: u64,
    transform_and_enough: impl Fn(Vec<AuditEntry>) -> (Vec<AuditEntry>, bool),
) -> Result<(Vec<AuditEntry>, bool), HistoryReadError> {
    let mut window = FIRST_WINDOW_BYTES.min(max_scan_bytes.max(1));
    loop {
        let capped = window >= max_scan_bytes;
        let start = len.saturating_sub(window.min(max_scan_bytes));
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

fn read_entries(path: &Path, needle: Option<&str>, entries: &mut Vec<AuditEntry>) {
    if let Ok(Some((_pinned, file))) = open_history_file_pinned(path) {
        entries_from(BufReader::new(file), needle, entries);
    }
}

fn entries_from(mut reader: impl BufRead, needle: Option<&str>, entries: &mut Vec<AuditEntry>) {
    let mut line = Vec::new();
    // Read raw bytes so a torn UTF-8 write does not abort reading later entries.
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

// Single write prevents concurrent entries from interleaving with the trailing newline.
fn append_entry(file: &mut File, entry: &AuditEntry) -> std::io::Result<()> {
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');
    file.write_all(line.as_bytes())
}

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

fn format_audit_duration(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{}s", ms / 1000)
    } else {
        format!("{}m {:02}s", ms / 60_000, (ms / 1000) % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;

    const GLUED_LINES: &[u8] = include_bytes!("../../tests/fixtures/files/history_glued_lines.bin");

    fn entry(ts: &str, m: &str, title: &str, status: &str, details: &str) -> AuditEntry {
        AuditEntry {
            timestamp: ts.into(),
            action_type: "FIX".into(),
            module_id: m.into(),
            title: title.into(),
            status: status.into(),
            details: details.into(),
            duration_ms: None,
        }
    }
    fn logger_at(dir: &Path, max_bytes: u64) -> AuditLogger {
        AuditLogger::with_dir_and_size(dir.to_path_buf(), max_bytes)
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
        let out = std::process::Command::new(cmd)
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    #[test]
    fn seams_append_started_and_legacy_migration() {
        let inert = AuditLogger::default();
        inert.log("FIX", "s", "T", "SUCCESS", "d");
        assert!(!inert.is_live() && inert.get_history().is_empty());
        assert_eq!(
            AuditLogger::real().log_dir().unwrap(),
            crate::utils::known_folders::app_logs_dir().as_path()
        );
        let base = TempDir::new("audit_core");
        let l = logger_at(&base.join("logs"), MAX_LOG_FILE_BYTES);
        l.log_timed(
            "FIX",
            "c",
            "W",
            "SUCCESS",
            "done",
            std::time::Duration::from_secs(125),
        );
        assert!(l.log_started("FIX", "net", "A"));
        l.log("FIX", "net", "A", "FAILED", "");
        assert!(l.log_started("FIX", "net", "Open"));
        assert_eq!(l.get_history()[0].duration_ms, Some(125_000));
        let st: Vec<_> = l.recent_history().into_iter().map(|e| e.status).collect();
        assert_eq!(st, ["SUCCESS", "FAILED", STARTED]);
        let md = base.create_dir("mig");
        let leg = md.join("history.json");
        let data =
            serde_json::to_string(&[entry("2026-01-01 12:00:00", "leg", "T", "OK", "D")]).unwrap();
        std::fs::write(&leg, data).unwrap();
        assert_eq!(
            logger_at(&md, MAX_LOG_FILE_BYTES).get_history()[0].module_id,
            "leg"
        );
        assert!(!leg.exists() && md.join(HISTORY_FILE_NAME).exists());
    }

    #[test]
    fn glued_fixture_torn_utf8_rotation_and_timestamps() {
        let dir = TempDir::new("audit_glued");
        std::fs::write(dir.join(HISTORY_FILE_NAME), GLUED_LINES).unwrap();
        let h = logger_at(dir.path(), MAX_LOG_FILE_BYTES).get_history();
        assert_eq!(
            (h.len(), h[4].module_id.as_str(), h[5].module_id.as_str()),
            (25, "storage", "system_integrity")
        );
        let tl = logger_at(&dir.create_dir("torn"), MAX_LOG_FILE_BYTES);
        tl.log("SCAN", "n", "Before", "SUCCESS", "");
        OpenOptions::new()
            .append(true)
            .open(dir.join("torn").join(HISTORY_FILE_NAME))
            .unwrap()
            .write_all(b"{\"t\":\"Ger\xC3\n")
            .unwrap();
        tl.log("SCAN", "n", "After", "SUCCESS", "");
        assert_eq!(tl.get_history().len(), 2);
        let rdir = dir.create_dir("rot");
        let rl = logger_at(&rdir, 120);
        for i in 0..20 {
            rl.log("FIX", "t", &format!("T{i}"), "SUCCESS", "needle");
        }
        assert!(
            rdir.join("history.1.jsonl").exists() && !rl.history_mentioning("needle").is_empty()
        );
    }

    #[cfg(windows)]
    #[test]
    fn held_log_preserves_rotated_generations_until_released() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = TempDir::new("audit_held");
        let l = logger_at(dir.path(), 64);
        l.log(
            "SCAN",
            "n",
            "First",
            "SUCCESS",
            "long enough to pass 64 bytes",
        );
        for g in 1..=MAX_ROTATED_FILES {
            std::fs::write(dir.join(format!("history.{g}.jsonl")), "old").unwrap();
        }
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0x3)
            .open(dir.join(HISTORY_FILE_NAME))
            .unwrap();
        for _ in 0..MAX_ROTATED_FILES + 1 {
            l.log("SCAN", "n", "More", "SUCCESS", "");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("history.1.jsonl")).unwrap(),
            "old"
        );
        drop(held);
        l.log("SCAN", "n", "Rot", "SUCCESS", "");
        assert!(
            std::fs::read_to_string(dir.join("history.1.jsonl"))
                .unwrap()
                .contains("First")
        );
    }

    #[test]
    fn zone_a_read_tail_limits_and_cap() {
        let dir = TempDir::new("audit_tail");
        let empty = HistoryTail {
            entries: vec![],
            truncated: false,
            file_present: false,
        };
        assert_eq!(AuditLogger::inert().read_tail(10), Ok(empty.clone()));
        let path = dir.join(HISTORY_FILE_NAME);
        let mk = |t: &str, s: &str| {
            serde_json::to_vec(&entry("2026-12-20 10:00:00", "n", t, s, &"d".repeat(64))).unwrap()
        };
        let mut raw = Vec::new();
        for b in [
            mk("e0", STARTED),
            mk("e0", "SUCCESS"),
            b"{\"t\":\"torn\xC3".to_vec(),
        ] {
            raw.extend(b);
            raw.push(b'\n');
        }
        for i in 1..6 {
            raw.extend(mk(&format!("e{i}"), "SUCCESS"));
            raw.push(b'\n');
        }
        std::fs::write(&path, raw).unwrap();
        let l = logger_at(dir.path(), MAX_LOG_FILE_BYTES);
        for (lim, len, tr) in [(0, 0, true), (3, 3, true), (10, 6, false)] {
            let t = l.read_tail(lim).unwrap();
            assert!(t.file_present && t.truncated == tr && t.entries.len() == len);
        }
        assert!(read_tail_from_bounded(&path, 50, 300).unwrap().truncated);
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_junctions_pinning_and_deny_read_parent() {
        let base = TempDir::new("audit_junc");
        let victim = base.create_dir("victim");
        std::fs::write(victim.join(HISTORY_FILE_NAME), b"{}\n").unwrap();
        let direct = base.join("link");
        make_junction(&direct, &victim);
        assert!(matches!(
            logger_at(&direct, 64).read_tail(5),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        let _ = std::fs::remove_dir(&direct);
        let logs = base.create_dir("logs");
        let (_pin, canon) = open_pinned_log_dir(&logs, false).unwrap();
        assert!(
            std::fs::rename(&logs, base.join("sw")).is_err() && acl::same_final_path(&logs, &canon)
        );
        drop(_pin);
        let flink = logs.join(HISTORY_FILE_NAME);
        make_junction(&flink, &victim);
        assert!(matches!(
            AuditLogger::read_tail_from(&flink, 5),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        let _ = std::fs::remove_dir(&flink);
        let root = base.create_dir("restricted");
        let sub = base.create_dir(r"restricted\logs");
        let sl = logger_at(&sub, MAX_LOG_FILE_BYTES);
        sl.log("SCAN", "n", "DNS", "SUCCESS", "ok");
        let jc = root.join("junc");
        make_junction(&jc, &victim);
        let _guard = acl::DenyReadDirGuard::apply(&root, &[&sub]);
        assert_eq!(sl.read_tail(10).unwrap().entries.len(), 1);
        assert!(matches!(
            logger_at(&jc, MAX_LOG_FILE_BYTES).read_tail(10),
            Err(HistoryReadError::UnsafeOrDenied(_))
        ));
        drop(_guard);
        let _ = std::fs::remove_dir(&jc);
    }
}
