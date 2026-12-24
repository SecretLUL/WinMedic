//! Before/after scan snapshot persistence and delta calculation.
//!
//! Stores a compact summary of the last completed diagnostic scan in
//! `%ProgramData%\WinMedic\last_scan_snapshot.json` (kept separate from
//! `last_scan.json`, which holds the GUI's full [`crate::app::ScanState`])
//! behind an inert-by-default [`ScanSnapshotStore`] seam so tests never read
//! or overwrite the host machine's ProgramData directory.

use crate::engine::issue::{Issue, Severity};
use crate::utils::fs_stats::{read_to_string_bounded_no_follow, write_atomic_no_follow};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// File name of the compact scan snapshot inside `%ProgramData%\WinMedic`.
///
/// Deliberately distinct from `last_scan.json` (`crate::app::ScanState`), so
/// headless CLI runs and GUI state persistence never overwrite each other.
pub const SCAN_SNAPSHOT_FILE_NAME: &str = "last_scan_snapshot.json";

/// Maximum accepted `last_scan_snapshot.json` file size (4 MiB).
pub const MAX_SCAN_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;

/// Schema format version for [`ScanSnapshot`].
const SNAPSHOT_FORMAT: u32 = 1;

fn default_format() -> u32 {
    SNAPSHOT_FORMAT
}

/// Compact representation of one finding recorded in a [`ScanSnapshot`] or
/// surfaced inside a [`ScanDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotIssue {
    pub id: String,
    pub module_id: String,
    pub title: String,
    pub severity: Severity,
}

impl SnapshotIssue {
    pub fn from_issue(issue: &Issue) -> Self {
        Self {
            id: issue.id.clone(),
            module_id: issue.module_id.clone(),
            title: issue.title.clone(),
            severity: issue.severity,
        }
    }
}

impl From<&Issue> for SnapshotIssue {
    fn from(issue: &Issue) -> Self {
        Self::from_issue(issue)
    }
}

/// Compact snapshot of a completed diagnostic scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshot {
    /// Schema format version for forward/backward compatibility (currently `1`).
    #[serde(default = "default_format")]
    pub format: u32,
    /// Local timestamp when the scan completed (`YYYY-MM-DD HH:MM:SS`).
    pub timestamp: String,
    /// Overall health score (0-100) recorded at scan completion.
    pub health_score: u8,
    /// Open (unfixed) findings from the scan, deduplicated by `id` in stable order.
    pub issues: Vec<SnapshotIssue>,
    /// Forward before/after diff that led into this snapshot, if an earlier
    /// baseline existed when it was saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_diff: Option<ScanDiff>,
}

impl ScanSnapshot {
    /// Capture a snapshot from `issues` and `health_score` using the current
    /// local timestamp. Already-fixed issues (`issue.is_fixed`) are omitted.
    pub fn from_issues(issues: &[Issue], health_score: u8) -> Self {
        Self::from_issues_at(
            issues,
            health_score,
            Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        )
    }

    /// Capture a snapshot with an explicit timestamp (useful for deterministic
    /// tests and callers that already stamped the scan).
    pub fn from_issues_at(
        issues: &[Issue],
        health_score: u8,
        timestamp: impl Into<String>,
    ) -> Self {
        let mut seen = HashSet::new();
        let mut compact = Vec::new();
        for issue in issues {
            if issue.is_fixed {
                continue;
            }
            if seen.insert(issue.id.clone()) {
                compact.push(SnapshotIssue::from_issue(issue));
            }
        }
        Self {
            format: SNAPSHOT_FORMAT,
            timestamp: timestamp.into(),
            health_score,
            issues: compact,
            previous_diff: None,
        }
    }

    /// Attach the forward diff that led into this snapshot.
    pub fn with_previous_diff(mut self, diff: Option<ScanDiff>) -> Self {
        self.previous_diff = diff;
        self
    }

    /// Whether `self` and `other` capture the exact same scan state (timestamp,
    /// health score, and open finding list), ignoring `previous_diff` metadata.
    pub fn same_scan_state(&self, other: &Self) -> bool {
        self.timestamp == other.timestamp
            && self.health_score == other.health_score
            && self.issues == other.issues
    }

    /// Compute the [`ScanDiff`] from `self` (the previous scan) to `current`.
    pub fn diff_against(&self, current: &ScanSnapshot) -> ScanDiff {
        ScanDiff::compute(self, current)
    }
}

/// Before/after delta between two completed scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDiff {
    /// Timestamp of the previous baseline scan (`YYYY-MM-DD HH:MM:SS`).
    pub previous_timestamp: String,
    /// Health score of the previous scan (0-100).
    pub previous_health_score: u8,
    /// Timestamp of the current scan (`YYYY-MM-DD HH:MM:SS`).
    pub current_timestamp: String,
    /// Health score of the current scan (0-100).
    pub current_health_score: u8,
    /// Findings present in the previous scan that are no longer open.
    pub resolved: Vec<SnapshotIssue>,
    /// Findings open in both scans (carrying the current scan's title/severity).
    pub persisting: Vec<SnapshotIssue>,
    /// Findings newly detected in the current scan.
    pub new: Vec<SnapshotIssue>,
}

impl ScanDiff {
    /// Compute the delta from `previous` to `current`, preserving each scan's
    /// finding order within `resolved`, `persisting`, and `new`.
    pub fn compute(previous: &ScanSnapshot, current: &ScanSnapshot) -> Self {
        let prev_ids: HashSet<&str> = previous.issues.iter().map(|i| i.id.as_str()).collect();
        let curr_ids: HashSet<&str> = current.issues.iter().map(|i| i.id.as_str()).collect();

        let resolved: Vec<SnapshotIssue> = previous
            .issues
            .iter()
            .filter(|i| !curr_ids.contains(i.id.as_str()))
            .cloned()
            .collect();

        let mut persisting = Vec::new();
        let mut new = Vec::new();
        for issue in &current.issues {
            if prev_ids.contains(issue.id.as_str()) {
                persisting.push(issue.clone());
            } else {
                new.push(issue.clone());
            }
        }

        Self {
            previous_timestamp: previous.timestamp.clone(),
            previous_health_score: previous.health_score,
            current_timestamp: current.timestamp.clone(),
            current_health_score: current.health_score,
            resolved,
            persisting,
            new,
        }
    }

    /// Signed change in health score (`current - previous`).
    pub fn health_score_delta(&self) -> i16 {
        i16::from(self.current_health_score) - i16::from(self.previous_health_score)
    }

    /// Concise single-line human summary suitable for CLI output, banners, and
    /// reports.
    pub fn summary_line(&self) -> String {
        let delta = self.health_score_delta();
        let delta_str = if delta > 0 {
            format!("+{delta}")
        } else {
            delta.to_string()
        };
        format!(
            "Compared to {}: {} resolved, {} persisting, {} new (health {} -> {}, {})",
            self.previous_timestamp,
            self.resolved.len(),
            self.persisting.len(),
            self.new.len(),
            self.previous_health_score,
            self.current_health_score,
            delta_str
        )
    }
}

/// Inert-by-default persistence seam for [`ScanSnapshot`].
///
/// [`Default`] and [`Self::inert`] perform no filesystem I/O, ensuring tests
/// never read or mutate `%ProgramData%\WinMedic`. Production entry points opt in
/// explicitly via [`Self::real`], while tests can target a sandboxed path via
/// [`Self::at_path`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSnapshotStore {
    path: Option<PathBuf>,
}

impl ScanSnapshotStore {
    /// Inert store that always loads `None` and treats saves as a no-op.
    pub fn inert() -> Self {
        Self { path: None }
    }

    /// Live store pointing to `%ProgramData%\WinMedic\last_scan_snapshot.json`.
    pub fn real() -> Self {
        let path = Some(crate::utils::known_folders::app_data_dir().join(SCAN_SNAPSHOT_FILE_NAME));
        Self { path }
    }

    /// Store backed by an explicit file path (e.g. inside a temporary test
    /// directory).
    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    /// Whether this store is configured to read and write on disk.
    pub fn is_live(&self) -> bool {
        self.path.is_some()
    }

    /// The backing file path, if live.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Load the previously persisted snapshot, returning `None` if inert,
    /// missing, unreadable, behind a link/junction, oversized, corrupt, or
    /// from an incompatible schema format.
    pub fn load(&self) -> Option<ScanSnapshot> {
        let path = self.path.as_deref()?;
        let raw = read_to_string_bounded_no_follow(path, MAX_SCAN_SNAPSHOT_BYTES).ok()?;
        let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let snapshot: ScanSnapshot = serde_json::from_str(clean).ok()?;
        (snapshot.format == SNAPSHOT_FORMAT).then_some(snapshot)
    }

    /// Persist `snapshot` atomically without following symlinks or junctions.
    /// Returns `Ok(())` without touching disk when inert.
    pub fn save(&self, snapshot: &ScanSnapshot) -> Result<(), String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let json = serde_json::to_string_pretty(snapshot)
            .map_err(|e| format!("could not serialize scan snapshot: {e}"))?;
        write_atomic_no_follow(path, json.as_bytes())
            .map_err(|e| format!("could not write {}: {e}", path.display()))
    }

    /// Load the previous snapshot (if any), compute the [`ScanDiff`] against
    /// `current`, and persist `current` as the new baseline.
    ///
    /// Both the computed diff and the save result are returned so a disk-write
    /// error never discards the diff for the caller.
    pub fn diff_and_save(&self, current: &ScanSnapshot) -> (Option<ScanDiff>, Result<(), String>) {
        let diff = self
            .load()
            .map(|previous| ScanDiff::compute(&previous, current));
        let to_save = current.clone().with_previous_diff(diff.clone());
        let saved = self.save(&to_save);
        (diff, saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;
    use crate::utils::test_tmp::TempDir;

    fn sample_issue(id: &str, module_id: &str, title: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            module_id,
            title,
            "Category",
            severity,
            RiskScore::Low,
            "Desc",
            "Details",
            "Fix",
            vec!["Step".to_string()],
        )
    }

    #[test]
    fn default_store_is_inert_and_never_touches_disk() {
        let store = ScanSnapshotStore::default();
        assert!(!store.is_live());
        assert_eq!(store.path(), None);
        assert_eq!(store.load(), None);

        let snap = ScanSnapshot::from_issues_at(
            &[sample_issue(
                "a",
                "network",
                "DNS failed",
                Severity::Warning,
            )],
            90,
            "2026-12-12 10:00:00",
        );
        assert_eq!(store.save(&snap), Ok(()));
        assert_eq!(store.load(), None);
        let (diff, saved) = store.diff_and_save(&snap);
        assert_eq!(diff, None);
        assert_eq!(saved, Ok(()));
    }

    #[test]
    fn real_store_points_into_winmedic_program_data_with_distinct_filename() {
        let store = ScanSnapshotStore::real();
        let path = store
            .path()
            .expect("real store should resolve ProgramData path");
        assert!(store.is_live());
        assert_eq!(
            path,
            crate::utils::known_folders::app_data_dir()
                .join(SCAN_SNAPSHOT_FILE_NAME)
                .as_path()
        );
        assert_ne!(
            SCAN_SNAPSHOT_FILE_NAME,
            crate::app::scan_state::SCAN_STATE_FILE_NAME,
            "must not collide with GUI ScanState file"
        );
    }

    #[test]
    fn snapshot_omits_fixed_issues_and_deduplicates_by_id() {
        let mut fixed = sample_issue("a", "network", "Fixed DNS", Severity::Warning);
        fixed.is_fixed = true;
        let open1 = sample_issue("b", "storage", "Temp bloat", Severity::Info);
        let open2 = sample_issue("b", "storage", "Duplicate id", Severity::Warning);
        let open3 = sample_issue("c", "system_integrity", "DISM corrupt", Severity::Critical);

        let snap =
            ScanSnapshot::from_issues_at(&[fixed, open1, open2, open3], 73, "2026-12-12 11:00:00");
        assert_eq!(snap.health_score, 73);
        assert_eq!(snap.timestamp, "2026-12-12 11:00:00");
        assert_eq!(snap.issues.len(), 2);
        assert_eq!(snap.issues[0].id, "b");
        assert_eq!(snap.issues[1].id, "c");
    }

    #[test]
    fn diff_classifies_resolved_persisting_and_new_findings() {
        let prev = ScanSnapshot::from_issues_at(
            &[
                sample_issue(
                    "net_dns_failure",
                    "network",
                    "DNS broken",
                    Severity::Warning,
                ),
                sample_issue(
                    "sys_dism_corrupt",
                    "system_integrity",
                    "DISM corrupt",
                    Severity::Critical,
                ),
            ],
            65,
            "2026-12-12 09:00:00",
        );
        let curr = ScanSnapshot::from_issues_at(
            &[
                sample_issue(
                    "sys_dism_corrupt",
                    "system_integrity",
                    "DISM corrupt (updated)",
                    Severity::Critical,
                ),
                sample_issue(
                    "storage_ssd_trim_disabled",
                    "storage",
                    "SSD TRIM disabled",
                    Severity::Warning,
                ),
            ],
            65,
            "2026-12-12 12:00:00",
        );

        let diff = prev.diff_against(&curr);
        assert_eq!(diff.previous_timestamp, "2026-12-12 09:00:00");
        assert_eq!(diff.current_timestamp, "2026-12-12 12:00:00");
        assert_eq!(diff.health_score_delta(), 0);

        assert_eq!(diff.resolved.len(), 1);
        assert_eq!(diff.resolved[0].id, "net_dns_failure");

        assert_eq!(diff.persisting.len(), 1);
        assert_eq!(diff.persisting[0].id, "sys_dism_corrupt");
        assert_eq!(diff.persisting[0].title, "DISM corrupt (updated)");

        assert_eq!(diff.new.len(), 1);
        assert_eq!(diff.new[0].id, "storage_ssd_trim_disabled");

        let json = serde_json::to_string(&diff).unwrap();
        let restored: ScanDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, diff);
    }

    #[test]
    fn store_round_trips_diff_and_save_and_handles_corrupt_or_bom_files() {
        let dir = TempDir::new("scan_diff_store");
        let path = dir.join(SCAN_SNAPSHOT_FILE_NAME);
        let store = ScanSnapshotStore::at_path(&path);
        assert!(store.is_live());

        let first = ScanSnapshot::from_issues_at(
            &[
                sample_issue("a", "network", "Issue A", Severity::Critical),
                sample_issue("b", "tweaks", "Issue B", Severity::Warning),
            ],
            65,
            "2026-12-12 08:00:00",
        );
        let (diff1, save1) = store.diff_and_save(&first);
        assert_eq!(diff1, None);
        assert_eq!(save1, Ok(()));
        assert_eq!(store.load(), Some(first));

        let second = ScanSnapshot::from_issues_at(
            &[sample_issue("b", "tweaks", "Issue B", Severity::Warning)],
            90,
            "2026-12-12 09:30:00",
        );
        let (diff2, save2) = store.diff_and_save(&second);
        assert_eq!(save2, Ok(()));
        let diff2 = diff2.expect("second scan should produce diff against first");
        assert_eq!(diff2.resolved.len(), 1);
        assert_eq!(diff2.resolved[0].id, "a");
        assert_eq!(diff2.persisting.len(), 1);
        assert_eq!(diff2.persisting[0].id, "b");
        assert!(diff2.new.is_empty());
        assert_eq!(diff2.health_score_delta(), 25);
        assert_eq!(
            diff2.summary_line(),
            "Compared to 2026-12-12 08:00:00: 1 resolved, 1 persisting, 0 new (health 65 -> 90, +25)"
        );
        let stored_second = store.load().expect("second snapshot persisted");
        assert_eq!(stored_second.previous_diff, Some(diff2));
        assert!(stored_second.same_scan_state(&second));
        assert!(
            !stored_second.same_scan_state(&ScanSnapshot::from_issues_at(
                &[],
                100,
                "2026-12-12 09:30:00"
            ))
        );

        // UTF-8 BOM and legacy JSON without previous_diff are tolerated on load.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend(serde_json::to_vec(&second).unwrap());
        std::fs::write(&path, with_bom).unwrap();
        assert_eq!(store.load(), Some(second));

        // Corrupt JSON or incompatible schema version returns None safely.
        std::fs::write(&path, "{corrupt").unwrap();
        assert_eq!(store.load(), None);

        std::fs::write(
            &path,
            r#"{"format":99,"timestamp":"2026-12-12","health_score":100,"issues":[]}"#,
        )
        .unwrap();
        assert_eq!(store.load(), None);

        // Oversized snapshot file is rejected before deserialization (#12).
        std::fs::write(&path, vec![b' '; (MAX_SCAN_SNAPSHOT_BYTES as usize) + 64]).unwrap();
        assert_eq!(store.load(), None);
    }

    #[cfg(windows)]
    #[test]
    fn store_load_refuses_junction_parent() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("scan_diff_junction");
        let real = dir.create_dir("real");
        let snap = ScanSnapshot::from_issues_at(&[], 100, "2026-12-12 08:00:00");
        ScanSnapshotStore::at_path(real.join(SCAN_SNAPSHOT_FILE_NAME))
            .save(&snap)
            .unwrap();

        let link = dir.join("link");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let linked_store = ScanSnapshotStore::at_path(link.join(SCAN_SNAPSHOT_FILE_NAME));
        assert_eq!(linked_store.load(), None);

        let _ = std::fs::remove_dir(&link);
    }
}
