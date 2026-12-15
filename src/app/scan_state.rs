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
    /// `%APPDATA%\WinMedic` (or a predictable temp path) from redirecting an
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

    #[test]
    fn test_scan_state_serialization_round_trip() {
        let tmp = std::env::temp_dir().join(format!(
            "winmedic_scan_state_test_{}.json",
            std::process::id()
        ));
        let issue = Issue::new(
            "test_iss",
            "storage",
            "Corrupted volume",
            "Storage",
            Severity::Critical,
            RiskScore::High,
            "Desc",
            "Details",
            "Fix",
            vec!["Step 1".to_string()],
        );
        let statuses = vec![(
            "storage".to_string(),
            "Storage".to_string(),
            "[DSK]".to_string(),
            ModuleStatus::Critical(1),
        )];

        let mut archived = issue.clone();
        archived.id = "archived_iss".to_string();
        let state = ScanState::new(75, vec![issue], statuses, Some(12))
            .with_archived(vec![archived])
            .with_not_checked(NotChecked::of("storage", &["Not checked.".to_string()]));
        state.save_to(&tmp).unwrap();

        let loaded = ScanState::load_from(&tmp).expect("should load saved scan state");
        assert_eq!(loaded.health_score, 75);
        assert_eq!(loaded.issues.len(), 1);
        assert_eq!(loaded.issues[0].id, "test_iss");
        assert_eq!(loaded.archived_issues.len(), 1);
        assert_eq!(loaded.archived_issues[0].id, "archived_iss");
        assert_eq!(loaded.module_statuses.len(), 1);
        assert_eq!(loaded.scan_duration_secs, Some(12));
        assert_eq!(loaded.not_checked.len(), 1);
        assert_eq!(loaded.not_checked[0].module_id, "storage");
        assert_eq!(loaded.not_checked[0].note, "Not checked.");

        // A file written before the notes existed has none.
        let mut older = serde_json::to_value(&state).unwrap();
        older.as_object_mut().unwrap().remove("not_checked");
        std::fs::write(&tmp, older.to_string()).unwrap();
        let loaded = ScanState::load_from(&tmp).expect("an older file still loads");
        assert!(loaded.not_checked.is_empty());

        let _ = std::fs::remove_file(&tmp);
    }

    /// A v0.5.0 file has no format and no advice flags; loading it would
    /// offer advice for repair.
    #[test]
    fn a_file_from_an_older_format_is_not_loaded() {
        let tmp = std::env::temp_dir().join(format!(
            "winmedic_scan_state_old_{}.json",
            std::process::id()
        ));
        let mut state = ScanState::new(90, Vec::new(), Vec::new(), None);
        let current = serde_json::to_value(&state).unwrap();
        assert_eq!(current["format"], FORMAT);

        state.format = 0;
        let mut old = serde_json::to_value(&state).unwrap();
        old.as_object_mut().unwrap().remove("format");
        std::fs::write(&tmp, old.to_string()).unwrap();

        assert!(ScanState::load_from(&tmp).is_none());
        let _ = std::fs::remove_file(&tmp);
    }

    /// A scan saved by 0.8.0 offered Windows' pending restart as a repair:
    /// ticked, or "repaired" and waiting for the restart. It loads as advice,
    /// and one that waits keeps waiting.
    #[test]
    fn a_pending_restart_saved_as_a_repair_loads_as_advice() {
        let tmp = std::env::temp_dir().join(format!(
            "winmedic_scan_state_reboot_{}.json",
            std::process::id()
        ));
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
        let _ = std::fs::remove_file(&tmp);
    }

    /// The overdue restart as 0.8.0 saved it, with Fast Startup off (`Info`)
    /// or on (`Warning`): a repair either way.
    fn restart_overdue_saved_by_0_8_0(severity: Severity) -> Issue {
        Issue::new(
            RESTART_OVERDUE,
            "clock_restart",
            "Windows has not restarted in 20 days",
            "Clock & Restart",
            severity,
            RiskScore::Low,
            "Desc",
            "Details",
            "Restart Windows (nothing is changed)",
            vec!["Restart Windows".to_string()],
        )
        .with_requires_reboot(true)
    }

    /// With Fast Startup off, 0.8.0 offered the overdue restart as a repair
    /// that changed nothing: ticked, or "repaired" and waiting for the
    /// restart, shown or archived. It loads as advice that waits for nothing.
    /// With Fast Startup on it stays the repair that turns Fast Startup off.
    #[test]
    fn an_overdue_restart_saved_as_a_repair_loads_as_advice() {
        let tmp = std::env::temp_dir().join(format!(
            "winmedic_scan_state_overdue_{}.json",
            std::process::id()
        ));
        let mut ticked = restart_overdue_saved_by_0_8_0(Severity::Info);
        ticked.is_selected = true;
        let mut waiting = ticked.clone();
        waiting.is_selected = false;
        waiting.is_reboot_pending = true;

        for saved in [ticked, waiting] {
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

        let warning = restart_overdue_saved_by_0_8_0(Severity::Warning);
        ScanState::new(90, vec![warning.clone()], Vec::new(), None)
            .save_to(&tmp)
            .unwrap();
        assert_eq!(ScanState::load_from(&tmp).unwrap().issues, [warning]);
        let _ = std::fs::remove_file(&tmp);
    }

    fn finding(id: &str) -> Issue {
        Issue::new(
            id,
            "storage",
            id,
            "Storage",
            Severity::Warning,
            RiskScore::Low,
            "",
            "",
            "",
            vec![],
        )
    }

    /// What the window saved: the page file waiting for the restart, and the
    /// dirty bit waiting for it and archived.
    fn saved_by_the_window(boot_id: u32) -> ScanState {
        let mut page_file = finding("pagefile_disabled");
        page_file.is_reboot_pending = true;
        page_file.is_selected = false;
        let mut dirty_bit = page_file.clone();
        dirty_bit.id = "storage_dirty_bit".to_string();
        ScanState {
            boot_id: Some(boot_id),
            ..ScanState::new(90, vec![page_file], Vec::new(), None).with_archived(vec![dirty_bit])
        }
    }

    /// The background scan saves over the window's results. Until Windows
    /// restarts, a repair that waits for the restart keeps waiting, whether
    /// the scan reports it again or not; after the restart the scan stands.
    #[test]
    fn a_background_scan_keeps_the_repairs_waiting_until_windows_restarts() {
        let archived = [crate::config::ArchivedFinding {
            id: "storage_dirty_bit".to_string(),
            title: "Dirty bit".to_string(),
            archived_at: "2026-10-09".to_string(),
        }];
        let fresh = || {
            let (shown, hidden) = split(
                vec![finding("storage_dirty_bit"), finding("dns")],
                &archived,
            );
            ScanState {
                boot_id: Some(835),
                ..ScanState::new(90, shown, Vec::new(), None).with_archived(hidden)
            }
        };

        let merged = fresh().carrying_over(Some(saved_by_the_window(835)), &archived);
        let ids = |issues: &[Issue]| issues.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&merged.issues), ["dns", "pagefile_disabled"]);
        assert_eq!(ids(&merged.archived_issues), ["storage_dirty_bit"]);
        assert!(merged.issues[1].is_reboot_pending);
        assert!(merged.archived_issues[0].is_reboot_pending);
        assert!(!merged.archived_issues[0].is_selected);
        assert_eq!(
            merged.health_score,
            DiagnosticEngine::calculate_health_score(&merged.issues)
        );

        let after_restart = fresh().carrying_over(Some(saved_by_the_window(834)), &archived);
        assert_eq!(ids(&after_restart.issues), ["dns"]);
        assert!(!after_restart.archived_issues[0].is_reboot_pending);
    }

    #[test]
    fn this_machine_has_a_boot_counter() {
        assert!(current_boot_id().is_some_and(|id| id > 0));
    }

    fn saved(boot_id: Option<u32>, boot_time_secs: Option<u64>) -> ScanState {
        ScanState {
            boot_id,
            boot_time_secs,
            ..ScanState::new(100, Vec::new(), Vec::new(), None)
        }
    }

    #[test]
    fn the_boot_counter_decides_whether_windows_restarted() {
        let boot = 1_790_000_000;
        assert!(!restarted_since(
            &saved(Some(835), Some(boot)),
            Some(835),
            Some(boot + 3)
        ));
        assert!(restarted_since(
            &saved(Some(835), Some(boot)),
            Some(836),
            Some(boot)
        ));
        // The counter needs no boot time.
        assert!(restarted_since(&saved(Some(835), None), Some(836), None));
        assert!(!restarted_since(&saved(Some(835), None), Some(835), None));
    }

    /// A file saved before the counter was, compared by boot time: a clock
    /// correction or a wake from sleep moves that by seconds, not a restart.
    #[test]
    fn without_a_counter_the_boot_time_may_drift() {
        let boot = 1_790_000_000;
        let old = saved(None, Some(boot));
        assert!(!restarted_since(&old, Some(836), Some(boot + 1)));
        assert!(!restarted_since(&old, None, Some(boot + 90)));
        assert!(restarted_since(&old, None, Some(boot + 3600)));
        assert!(!restarted_since(&saved(None, None), Some(1), Some(boot)));
    }

    /// `sysinfo` 0.40 can fail to tell the boot time. Read as 0, as a missing
    /// one was, it could never be later than the saved one; that stays so.
    #[test]
    fn a_boot_time_that_is_not_known_is_not_a_restart() {
        let boot = 1_790_000_000;
        assert!(!restarted_since(&saved(None, Some(boot)), None, None));
        assert!(!restarted_since(&saved(None, Some(boot)), Some(836), None));
        assert!(!restarted_since(&saved(None, None), None, None));
        assert!(!restarted_since(&saved(Some(835), Some(boot)), None, None));
    }

    #[test]
    fn this_machine_knows_when_it_started() {
        assert!(current_boot_time().is_some_and(|secs| secs > 1_700_000_000));
    }

    #[test]
    fn save_to_creates_missing_parent_and_leaves_no_temp_files() {
        let root =
            std::env::temp_dir().join(format!("winmedic_scan_state_nested_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("nested").join(SCAN_STATE_FILE_NAME);
        let state = ScanState::new(88, Vec::new(), Vec::new(), Some(4));

        state.save_to(&target).expect("save into nested dir");
        assert_eq!(ScanState::load_from(&target).unwrap().health_score, 88);

        let entries: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), SCAN_STATE_FILE_NAME);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn save_to_rejects_ntfs_junction_parent_and_ancestor() {
        use std::os::windows::process::CommandExt;

        let root = std::env::temp_dir().join(format!(
            "winmedic_scan_state_junction_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let victim = root.join("victim");
        let link = root.join("link");
        std::fs::create_dir_all(&victim).unwrap();

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&victim)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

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

        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_path_lives_under_program_data_and_load_from_rejects_oversized_and_junctions() {
        assert_eq!(
            ScanState::file_path(),
            crate::utils::known_folders::app_data_dir().join(SCAN_STATE_FILE_NAME)
        );

        let root =
            std::env::temp_dir().join(format!("winmedic_scan_state_bounds_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real = root.join("real");
        std::fs::create_dir_all(&real).unwrap();

        let huge = real.join("huge.json");
        std::fs::write(&huge, vec![b' '; (MAX_SCAN_STATE_BYTES as usize) + 64]).unwrap();
        assert!(ScanState::load_from(&huge).is_none());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let good = real.join(SCAN_STATE_FILE_NAME);
            ScanState::new(95, Vec::new(), Vec::new(), Some(2))
                .save_to(&good)
                .unwrap();
            let link = root.join("link");
            let made =
                std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                    .args(["/c", "mklink", "/J"])
                    .arg(&link)
                    .arg(&real)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
            assert!(made.status.success());
            assert!(
                ScanState::load_from(&link.join(SCAN_STATE_FILE_NAME)).is_none(),
                "load_from must reject files behind a junction"
            );
            std::fs::remove_dir(&link).unwrap();
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
