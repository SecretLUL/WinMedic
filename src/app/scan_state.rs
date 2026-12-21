//! Persistence for the latest scan state across app restarts.
//!
//! Stores the diagnosed issues, module statuses, health index and timestamp
//! in `%ProgramData%\WinMedic\last_scan.json`.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use super::archive::split;
use super::state::{carry_over, keep_waiting};
use crate::config::ArchivedFinding;
use crate::engine::issue::{Issue, Severity};
use crate::engine::runner::DiagnosticEngine;
use crate::modules::clock_restart::RESTART_OVERDUE;
use crate::modules::windows_updates::REBOOT_PENDING;
use crate::modules::{ModuleStatus, NotChecked};

pub const SCAN_STATE_FILE_NAME: &str = "last_scan.json";

/// Maximum accepted `last_scan.json` file size (16 MiB).
pub const MAX_SCAN_STATE_BYTES: u64 = 16 * 1024 * 1024;

/// Raised whenever an older file would be read wrongly. 1: findings say
/// whether they are advice; before that, advice read as a repairable finding
/// and a repair run failed on it.
const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanState {
    /// A file from before [`FORMAT`] reads as 0 and is not loaded: the next
    /// scan replaces it.
    #[serde(default)]
    pub format: u32,
    pub timestamp: String,
    /// Of the findings shown, without the archived ones.
    pub health_score: u8,
    pub issues: Vec<Issue>,
    /// The findings the user archived, kept so that one brought back is
    /// shown at once rather than after the next scan.
    #[serde(default)]
    pub archived_issues: Vec<Issue>,
    pub module_statuses: Vec<(String, String, String, ModuleStatus)>,
    /// What checks that finished left unchecked, see
    /// [`crate::modules::DiagnosticModule::not_checked`].
    #[serde(default)]
    pub not_checked: Vec<NotChecked>,
    #[serde(default)]
    pub scan_duration_secs: Option<u64>,
    #[serde(default)]
    pub boot_time_secs: Option<u64>,
    /// Windows' boot counter when the scan was saved, see [`current_boot_id`].
    #[serde(default)]
    pub boot_id: Option<u32>,
}

/// Windows' boot counter, one more on every start: `BootId` under
/// `PrefetchParameters`, readable without Administrator rights.
///
/// The boot time `sysinfo` reports is "now minus uptime", cut to seconds, so
/// a clock correction, a wake from sleep or a second's rounding moved it, and
/// restarts that were still due counted as done.
pub fn current_boot_id() -> Option<u32> {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
        )
        .and_then(|key| key.get_value("BootId"))
        .ok()
}

/// When Windows started, in seconds since 1970, or `None` when `sysinfo`
/// cannot tell: on Windows that is a system clock set before 1970.
pub fn current_boot_time() -> Option<u64> {
    sysinfo::System::boot_time().ok()
}

/// How far a file without a boot counter lets the boot time drift before it
/// counts as a restart.
const BOOT_TIME_TOLERANCE_SECS: u64 = 10 * 60;

/// Whether Windows has started again since `saved` was written.
///
/// A boot time that is not known, then or now, is not a restart: a restart
/// counted by mistake drops the repairs that still wait for the real one.
pub fn restarted_since(
    saved: &ScanState,
    boot_id: Option<u32>,
    boot_time_secs: Option<u64>,
) -> bool {
    match (saved.boot_id, boot_id) {
        (Some(then), Some(now)) => then != now,
        _ => saved
            .boot_time_secs
            .zip(boot_time_secs)
            .is_some_and(|(then, now)| now > then + BOOT_TIME_TOLERANCE_SECS),
    }
}

impl ScanState {
    pub fn new(
        health_score: u8,
        issues: Vec<Issue>,
        module_statuses: Vec<(String, String, String, ModuleStatus)>,
        scan_duration_secs: Option<u64>,
    ) -> Self {
        Self {
            format: FORMAT,
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            health_score,
            issues,
            archived_issues: Vec::new(),
            module_statuses,
            not_checked: Vec::new(),
            scan_duration_secs,
            boot_time_secs: current_boot_time(),
            boot_id: current_boot_id(),
        }
    }

    /// What the same scan left unchecked.
    pub fn with_not_checked(mut self, not_checked: Vec<NotChecked>) -> Self {
        self.not_checked = not_checked;
        self
    }

    /// The findings of the same scan that the user archived.
    pub fn with_archived(mut self, archived_issues: Vec<Issue>) -> Self {
        self.archived_issues = archived_issues;
        self
    }

    /// This scan with what was decided against `previous`, the scan saved
    /// before it, carried over while Windows has not restarted since: what
    /// the user unticked, the repairs that wait for the restart, why a repair
    /// failed. The background scan saves over the window's results, and
    /// used to drop the repairs waiting for the restart from them. After a
    /// restart this scan stands as it is.
    pub fn carrying_over(
        mut self,
        previous: Option<ScanState>,
        archived: &[ArchivedFinding],
    ) -> Self {
        let Some(previous) = previous
            .filter(|previous| !restarted_since(previous, self.boot_id, self.boot_time_secs))
        else {
            return self;
        };
        let mut known = previous.issues;
        known.extend(previous.archived_issues);
        let mut all = std::mem::take(&mut self.issues);
        all.append(&mut self.archived_issues);
        carry_over(&mut all, &known);
        keep_waiting(&mut all, &known);
        (self.issues, self.archived_issues) = split(all, archived);
        self.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
        self
    }

    pub fn file_path() -> PathBuf {
        crate::utils::known_folders::app_data_dir().join(SCAN_STATE_FILE_NAME)
    }

    pub fn load() -> Option<Self> {
        Self::load_from(&Self::file_path())
    }

    pub fn load_from(path: &Path) -> Option<Self> {
        let data =
            crate::utils::fs_stats::read_to_string_bounded_no_follow(path, MAX_SCAN_STATE_BYTES)
                .ok()?;
        let clean = data.strip_prefix('\u{feff}').unwrap_or(&data);
        let mut state: Self = serde_json::from_str(clean)
            .ok()
            .filter(|state: &Self| state.format == FORMAT)?;
        for issue in state.issues.iter_mut().chain(&mut state.archived_issues) {
            upgrade(issue);
        }
        Some(state)
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        Self::save_to(self, &Self::file_path())
    }

    /// Write atomically without following symlinks or directory junctions.
    ///
    /// The window and the WinMedicHelper task both write this file, and the
    /// window re-reads it every second. Using `write_atomic_no_follow` avoids
    /// partial reads and prevents an unprivileged NTFS junction in
    /// `%ProgramData%\WinMedic` (or a predictable temp path) from redirecting an
    /// elevated write.
    pub fn save_to(&self, path: &Path) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::utils::fs_stats::write_atomic_no_follow(path, json.as_bytes())
    }
}

/// A finding as an older WinMedic saved it, made to read as this one's.
fn upgrade(issue: &mut Issue) {
    // Up to 0.8.0 the restart Windows waits for was a repair. It is advice
    // now, and its repair is gone: a ticked one would fail.
    if issue.id == REBOOT_PENDING {
        issue.advice_only = true;
        issue.is_selected = false;
    }
    // So was an overdue restart with Fast Startup off: its repair changed
    // nothing, then waited for the restart as if it had. Advice now, and one
    // "repaired" waits for nothing: the restart settles it as advice.
    if issue.id == RESTART_OVERDUE && issue.severity == Severity::Info {
        issue.advice_only = true;
        issue.is_selected = false;
        issue.requires_reboot = false;
        issue.is_reboot_pending = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;
    use crate::utils::test_tmp::TempDir;

    fn finding(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "storage",
            id,
            "Storage",
            severity,
            RiskScore::Low,
            "",
            "",
            "",
            vec![],
        )
    }

    #[test]
    fn serialization_round_trip_and_legacy_migrations() {
        let dir = TempDir::new("scan_state_rt");
        let tmp = dir.join("scan.json");

        // 1. Round-trip with archived issues, module statuses, duration, and not_checked.
        let issue = finding("test_iss", Severity::Critical);
        let mut archived = issue.clone();
        archived.id = "archived_iss".to_string();
        let statuses = vec![(
            "storage".to_string(),
            "Storage".to_string(),
            "[DSK]".to_string(),
            ModuleStatus::Critical(1),
        )];
        let state = ScanState::new(75, vec![issue], statuses, Some(12))
            .with_archived(vec![archived])
            .with_not_checked(NotChecked::of("storage", &["Not checked.".to_string()]));
        state.save_to(&tmp).unwrap();

        let loaded = ScanState::load_from(&tmp).expect("loads saved state");
        assert_eq!(loaded.health_score, 75);
        assert_eq!(loaded.issues[0].id, "test_iss");
        assert_eq!(loaded.archived_issues[0].id, "archived_iss");
        assert_eq!(loaded.module_statuses.len(), 1);
        assert_eq!(loaded.scan_duration_secs, Some(12));
        assert_eq!(loaded.not_checked[0].module_id, "storage");

        // Older file lacking not_checked loads cleanly; file lacking format is rejected.
        let mut older = serde_json::to_value(&state).unwrap();
        assert_eq!(older["format"], FORMAT);
        older.as_object_mut().unwrap().remove("not_checked");
        std::fs::write(&tmp, older.to_string()).unwrap();
        assert!(ScanState::load_from(&tmp).unwrap().not_checked.is_empty());

        older.as_object_mut().unwrap().remove("format");
        std::fs::write(&tmp, older.to_string()).unwrap();
        assert!(ScanState::load_from(&tmp).is_none());

        // 2. Legacy 0.8.0 REBOOT_PENDING loads as advice while keeping is_reboot_pending.
        let mut ticked = crate::modules::windows_updates::reboot_pending_finding("w", "e");
        ticked.advice_only = false;
        ticked.is_selected = true;
        let mut waiting = ticked.clone();
        waiting.is_selected = false;
        waiting.is_reboot_pending = true;
        for (saved, waits) in [(ticked, false), (waiting, true)] {
            ScanState::new(90, vec![saved], Vec::new(), None)
                .save_to(&tmp)
                .unwrap();
            let loaded = ScanState::load_from(&tmp).unwrap().issues.remove(0);
            assert!(loaded.advice_only && !loaded.will_repair());
            assert_eq!(loaded.is_reboot_pending, waits);
        }

        // 3. Legacy 0.8.0 RESTART_OVERDUE: Info migrates to advice (shown & archived); Warning stays.
        let legacy_overdue = |sev| finding(RESTART_OVERDUE, sev).with_requires_reboot(true);
        let mut info_ticked = legacy_overdue(Severity::Info);
        info_ticked.is_selected = true;
        let mut info_waiting = info_ticked.clone();
        info_waiting.is_selected = false;
        info_waiting.is_reboot_pending = true;
        for saved in [info_ticked, info_waiting] {
            ScanState::new(90, vec![saved.clone()], Vec::new(), None)
                .with_archived(vec![saved])
                .save_to(&tmp)
                .unwrap();
            let loaded = ScanState::load_from(&tmp).unwrap();
            for issue in loaded.issues.iter().chain(&loaded.archived_issues) {
                assert!(issue.advice_only && !issue.will_repair());
                assert!(!issue.requires_reboot && !issue.is_reboot_pending);
            }
        }
        let warning = legacy_overdue(Severity::Warning);
        ScanState::new(90, vec![warning.clone()], Vec::new(), None)
            .save_to(&tmp)
            .unwrap();
        assert_eq!(ScanState::load_from(&tmp).unwrap().issues, [warning]);
    }

    #[test]
    fn carrying_over_keeps_waiting_repairs_until_reboot() {
        let archived = [ArchivedFinding {
            id: "storage_dirty_bit".to_string(),
            title: "Dirty bit".to_string(),
            archived_at: "2026-10-09".to_string(),
        }];
        let saved_by_window = |boot_id| {
            let mut page_file = finding("pagefile_disabled", Severity::Warning);
            page_file.is_reboot_pending = true;
            page_file.is_selected = false;
            let mut dirty_bit = page_file.clone();
            dirty_bit.id = "storage_dirty_bit".to_string();
            ScanState {
                boot_id: Some(boot_id),
                ..ScanState::new(90, vec![page_file], Vec::new(), None)
                    .with_archived(vec![dirty_bit])
            }
        };
        let fresh = || {
            let (shown, hidden) = split(
                vec![
                    finding("storage_dirty_bit", Severity::Warning),
                    finding("dns", Severity::Warning),
                ],
                &archived,
            );
            ScanState {
                boot_id: Some(835),
                ..ScanState::new(90, shown, Vec::new(), None).with_archived(hidden)
            }
        };

        let merged = fresh().carrying_over(Some(saved_by_window(835)), &archived);
        let ids = |issues: &[Issue]| issues.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&merged.issues), ["dns", "pagefile_disabled"]);
        assert_eq!(ids(&merged.archived_issues), ["storage_dirty_bit"]);
        assert!(merged.issues[1].is_reboot_pending);
        assert!(
            merged.archived_issues[0].is_reboot_pending && !merged.archived_issues[0].is_selected
        );
        assert_eq!(
            merged.health_score,
            DiagnosticEngine::calculate_health_score(&merged.issues)
        );

        let after_restart = fresh().carrying_over(Some(saved_by_window(834)), &archived);
        assert_eq!(ids(&after_restart.issues), ["dns"]);
        assert!(!after_restart.archived_issues[0].is_reboot_pending);
    }

    #[test]
    fn host_reports_boot_counter_and_boot_time() {
        assert!(current_boot_id().is_some_and(|id| id > 0));
        assert!(current_boot_time().is_some_and(|secs| secs > 1_700_000_000));
    }

    #[test]
    fn restarted_since_handles_boot_counter_drift_and_unknown_times() {
        let b = 1_790_000_000;
        let state = |boot_id, boot_time_secs| ScanState {
            boot_id,
            boot_time_secs,
            ..ScanState::new(100, Vec::new(), Vec::new(), None)
        };
        for (saved_id, saved_time, cur_id, cur_time, expected) in [
            (Some(835), Some(b), Some(835), Some(b + 3), false),
            (Some(835), Some(b), Some(836), Some(b), true),
            (Some(835), None, Some(836), None, true),
            (Some(835), None, Some(835), None, false),
            (None, Some(b), Some(836), Some(b + 1), false),
            (None, Some(b), None, Some(b + 90), false),
            (None, Some(b), None, Some(b + 3600), true),
            (None, None, Some(1), Some(b), false),
            (None, Some(b), None, None, false),
            (None, Some(b), Some(836), None, false),
            (None, None, None, None, false),
            (Some(835), Some(b), None, None, false),
        ] {
            assert_eq!(
                restarted_since(&state(saved_id, saved_time), cur_id, cur_time),
                expected,
                "saved=({saved_id:?},{saved_time:?}) cur=({cur_id:?},{cur_time:?})"
            );
        }
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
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

    #[test]
    fn save_load_nested_dir_bounds_and_file_path() {
        assert_eq!(
            ScanState::file_path(),
            crate::utils::known_folders::app_data_dir().join(SCAN_STATE_FILE_NAME)
        );

        let root = TempDir::new("scan_state_io");
        let target = root.join("nested").join(SCAN_STATE_FILE_NAME);
        ScanState::new(88, Vec::new(), Vec::new(), Some(4))
            .save_to(&target)
            .expect("save into nested dir");
        assert_eq!(ScanState::load_from(&target).unwrap().health_score, 88);
        let entries: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), SCAN_STATE_FILE_NAME);

        let huge = root.write_file(
            "huge.json",
            vec![b' '; (MAX_SCAN_STATE_BYTES as usize) + 64],
        );
        assert!(ScanState::load_from(&huge).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn save_and_load_reject_ntfs_junctions() {
        let root = TempDir::new("scan_state_junction");
        let victim = root.create_dir("victim");
        let link = root.join("link");
        make_junction(&link, &victim);

        let state = ScanState::new(92, Vec::new(), Vec::new(), Some(5));
        let direct_err = state
            .save_to(&link.join(SCAN_STATE_FILE_NAME))
            .expect_err("junction parent must be rejected");
        assert_eq!(direct_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!victim.join(SCAN_STATE_FILE_NAME).exists());

        let nested_err = state
            .save_to(&link.join("sub").join(SCAN_STATE_FILE_NAME))
            .expect_err("junction ancestor must be rejected");
        assert_eq!(nested_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!victim.join("sub").exists());

        // load_from also rejects a valid scan state accessed through an NTFS junction.
        let good = victim.join(SCAN_STATE_FILE_NAME);
        ScanState::new(95, Vec::new(), Vec::new(), Some(2))
            .save_to(&good)
            .unwrap();
        assert!(ScanState::load_from(&link.join(SCAN_STATE_FILE_NAME)).is_none());

        std::fs::remove_dir(&link).unwrap();
    }
}
