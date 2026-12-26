//! Persistence for the latest scan state in `%ProgramData%\WinMedic\last_scan.json`.

use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::ScanDiff;
use crate::modules::clock_restart::RESTART_OVERDUE;
use crate::modules::windows_updates::REBOOT_PENDING;
use crate::modules::{ModuleStatus, NotChecked};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SCAN_STATE_FILE_NAME: &str = "last_scan.json";
pub const MAX_SCAN_STATE_BYTES: u64 = 16 * 1024 * 1024;
// Schema 1 records `advice_only`; older files read as format 0 and are rejected.
const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStateLoadError {
    Missing { path: PathBuf },
    UnsafeOrDenied { path: PathBuf, detail: String },
    Corrupt { path: PathBuf, detail: String },
    IncompatibleFormat { path: PathBuf, found: u32 },
    Io { path: PathBuf, detail: String },
}

impl std::fmt::Display for ScanStateLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { path } => write!(f, "scan state not found at '{}'", path.display()),
            Self::UnsafeOrDenied { path, detail } => write!(
                f,
                "refusing to read scan state at '{}': {detail}",
                path.display()
            ),
            Self::Corrupt { path, detail } => {
                write!(f, "scan state at '{}' is invalid: {detail}", path.display())
            }
            Self::IncompatibleFormat { path, found } => write!(
                f,
                "scan state at '{}' uses incompatible format version {found}",
                path.display()
            ),
            Self::Io { path, detail } => write!(
                f,
                "failed to read scan state at '{}': {detail}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ScanStateLoadError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanState {
    #[serde(default)]
    pub format: u32,
    pub timestamp: String,
    pub health_score: u8,
    pub issues: Vec<Issue>,
    #[serde(default)]
    pub archived_issues: Vec<Issue>,
    pub module_statuses: Vec<(String, String, String, ModuleStatus)>,
    #[serde(default)]
    pub not_checked: Vec<NotChecked>,
    #[serde(default)]
    pub scan_duration_secs: Option<u64>,
    #[serde(default)]
    pub boot_time_secs: Option<u64>,
    #[serde(default)]
    pub boot_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_diff: Option<ScanDiff>,
}

/// Windows boot counter (`PrefetchParameters\BootId`), immune to sleep/clock drift.
pub fn current_boot_id() -> Option<u32> {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters")
        .and_then(|key| key.get_value("BootId"))
        .ok()
}

pub fn current_boot_time() -> Option<u64> {
    sysinfo::System::boot_time().ok()
}

const BOOT_TIME_TOLERANCE_SECS: u64 = 10 * 60;

// Unknown boot counters/times never count as a restart, keeping pending repairs safe.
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
            scan_diff: None,
        }
    }

    pub fn with_not_checked(mut self, not_checked: Vec<NotChecked>) -> Self {
        self.not_checked = not_checked;
        self
    }
    pub fn with_archived(mut self, archived_issues: Vec<Issue>) -> Self {
        self.archived_issues = archived_issues;
        self
    }
    pub fn with_scan_diff(mut self, scan_diff: Option<ScanDiff>) -> Self {
        self.scan_diff = scan_diff;
        self
    }
    pub fn file_path() -> PathBuf {
        crate::utils::known_folders::app_data_dir().join(SCAN_STATE_FILE_NAME)
    }
    pub fn load() -> Option<Self> {
        Self::load_from(&Self::file_path())
    }
    pub fn load_from(path: &Path) -> Option<Self> {
        Self::load_from_checked(path).ok()
    }

    pub fn load_from_checked(path: &Path) -> Result<Self, ScanStateLoadError> {
        let data =
            crate::utils::fs_stats::read_to_string_bounded_no_follow(path, MAX_SCAN_STATE_BYTES)
                .map_err(|err| match err.kind() {
                    std::io::ErrorKind::NotFound => ScanStateLoadError::Missing {
                        path: path.to_path_buf(),
                    },
                    std::io::ErrorKind::PermissionDenied => ScanStateLoadError::UnsafeOrDenied {
                        path: path.to_path_buf(),
                        detail: err.to_string(),
                    },
                    std::io::ErrorKind::InvalidData => ScanStateLoadError::Corrupt {
                        path: path.to_path_buf(),
                        detail: err.to_string(),
                    },
                    _ => ScanStateLoadError::Io {
                        path: path.to_path_buf(),
                        detail: err.to_string(),
                    },
                })?;
        let clean = data.strip_prefix('\u{feff}').unwrap_or(&data);
        let mut state: Self =
            serde_json::from_str(clean).map_err(|err| ScanStateLoadError::Corrupt {
                path: path.to_path_buf(),
                detail: err.to_string(),
            })?;
        if state.format != FORMAT {
            return Err(ScanStateLoadError::IncompatibleFormat {
                path: path.to_path_buf(),
                found: state.format,
            });
        }
        for issue in state.issues.iter_mut().chain(&mut state.archived_issues) {
            upgrade(issue);
        }
        Ok(state)
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        Self::save_to(self, &Self::file_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::utils::fs_stats::write_atomic_no_follow_users_read(path, json.as_bytes())
    }
}

// Convert legacy saved reboot/overdue findings to advice-only so repairs never fail.
fn upgrade(issue: &mut Issue) {
    if issue.id == REBOOT_PENDING {
        issue.advice_only = true;
        issue.is_selected = false;
    }
    if issue.id == RESTART_OVERDUE && issue.severity == Severity::Info {
        issue.advice_only = true;
        issue.is_selected = false;
        issue.requires_reboot = false;
        issue.is_reboot_pending = false;
    }
}

pub(crate) fn carry_over(fresh: &mut [Issue], known: &[Issue]) {
    for issue in fresh {
        let Some(prev) = known.iter().find(|i| i.id == issue.id) else {
            continue;
        };
        if prev.is_reboot_pending {
            issue.is_reboot_pending = true;
            issue.is_selected = false;
        } else if !prev.is_fixed {
            issue.is_selected = prev.is_selected && !issue.advice_only;
        }
        if issue.fix_error.is_none() {
            issue.fix_error = prev.fix_error.clone();
        }
    }
}

pub(super) fn settle_after_restart(issues: &mut [Issue]) {
    for issue in issues.iter_mut().filter(|i| {
        super::state::waits_for_restart(i) || (i.id == RESTART_OVERDUE && i.advice_only)
    }) {
        issue.is_reboot_pending = false;
        issue.is_fixed = true;
    }
}

impl super::state::App {
    pub(super) fn reconcile_module_statuses(
        defaults: &[(String, String, String, ModuleStatus)],
        saved: &[(String, String, String, ModuleStatus)],
    ) -> Vec<(String, String, String, ModuleStatus)> {
        defaults
            .iter()
            .map(|(id, name, icon, default)| {
                let st = saved
                    .iter()
                    .find(|(sid, ..)| sid == id)
                    .map_or(default, |(.., s)| s);
                (id.clone(), name.clone(), icon.clone(), st.clone())
            })
            .collect()
    }

    pub fn save_scan_state(&self) {
        if self.host.persistence_enabled()
            && !self.scan.is_scanning
            && let Some(state) = self.scan_to_save()
        {
            let _ = self.host.save_scan_state(&state);
        }
    }

    pub(super) fn scan_to_save(&self) -> Option<ScanState> {
        let timestamp = self.scan.last_timestamp.clone()?;
        let mut s = ScanState::new(
            self.health_score(),
            self.issues.clone(),
            self.module_statuses.clone(),
            self.scan.duration.map(|d| d.as_secs()),
        )
        .with_archived(self.scan.archived_issues.clone())
        .with_not_checked(self.scan.not_checked.clone())
        .with_scan_diff(self.scan.last_diff.clone());
        s.timestamp = timestamp;
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_helpers::test_issue;
    use crate::utils::test_tmp::TempDir;

    #[test]
    fn round_trip_and_legacy_upgrades() {
        let dir = TempDir::new("scan_state_rt");
        let tmp = dir.join("nested").join(SCAN_STATE_FILE_NAME);
        let issue = test_issue("test_iss", "storage", Severity::Critical);
        let prev = crate::engine::scan_diff::ScanSnapshot::from_issues_at(
            &[test_issue("old", "storage", Severity::Warning)],
            90,
            "2026-12-19 08:00:00",
        );
        let curr = crate::engine::scan_diff::ScanSnapshot::from_issues_at(
            std::slice::from_ref(&issue),
            75,
            "2026-12-19 09:00:00",
        );
        let diff = prev.diff_against(&curr);
        let state = ScanState::new(75, vec![issue], vec![], Some(12))
            .with_archived(vec![test_issue("arch", "storage", Severity::Info)])
            .with_not_checked(NotChecked::of("storage", &["Not checked.".into()]))
            .with_scan_diff(Some(diff.clone()));
        state.save_to(&tmp).unwrap();

        let loaded = ScanState::load_from(&tmp).unwrap();
        assert_eq!(
            (
                loaded.health_score,
                loaded.scan_duration_secs,
                loaded.scan_diff
            ),
            (75, Some(12), Some(diff))
        );
        assert_eq!(loaded.archived_issues[0].id, "arch");

        let mut legacy = crate::modules::windows_updates::reboot_pending_finding("w", "e");
        legacy.advice_only = false;
        legacy.is_selected = true;
        let mut overdue =
            test_issue(RESTART_OVERDUE, "storage", Severity::Info).with_requires_reboot(true);
        overdue.is_reboot_pending = true;
        ScanState::new(90, vec![legacy, overdue], vec![], None)
            .save_to(&tmp)
            .unwrap();
        let up = ScanState::load_from(&tmp).unwrap();
        assert!(up.issues[0].advice_only && !up.issues[0].will_repair());
        assert!(up.issues[1].advice_only && !up.issues[1].is_reboot_pending);
    }

    #[test]
    fn host_boot_id_and_restarted_since_matrix() {
        assert!(current_boot_id().is_some_and(|id| id > 0));
        assert!(current_boot_time().is_some_and(|s| s > 1_700_000_000));
        let b = 1_790_000_000;
        for (sid, st, cid, ct, exp) in [
            (Some(10), Some(b), Some(10), Some(b + 3), false),
            (Some(10), Some(b), Some(11), Some(b), true),
            (None, Some(b), None, Some(b + 90), false),
            (None, Some(b), None, Some(b + 3600), true),
            (None, None, Some(1), Some(b), false),
            (Some(10), Some(b), None, None, false),
            (None, Some(b), Some(11), None, false),
        ] {
            let s = ScanState {
                boot_id: sid,
                boot_time_secs: st,
                ..ScanState::new(100, vec![], vec![], None)
            };
            assert_eq!(restarted_since(&s, cid, ct), exp);
        }
    }

    #[cfg(windows)]
    #[test]
    fn save_and_load_reject_ntfs_junctions() {
        let root = TempDir::new("scan_state_junction");
        let victim = root.create_dir("victim");
        let link = root.join("link");
        crate::app::test_helpers::make_junction(&link, &victim);
        let state = ScanState::new(92, vec![], vec![], Some(5));
        assert_eq!(
            state
                .save_to(&link.join(SCAN_STATE_FILE_NAME))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            state
                .save_to(&link.join("sub").join(SCAN_STATE_FILE_NAME))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(!victim.join(SCAN_STATE_FILE_NAME).exists());
        state.save_to(&victim.join(SCAN_STATE_FILE_NAME)).unwrap();
        assert!(matches!(
            ScanState::load_from_checked(&link.join(SCAN_STATE_FILE_NAME)),
            Err(ScanStateLoadError::UnsafeOrDenied { .. })
        ));
        std::fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn zone_a_load_from_checked_typed_errors_and_bom() {
        let dir = TempDir::new("scan_state_checked");
        let path = dir.join(SCAN_STATE_FILE_NAME);
        assert!(matches!(
            ScanState::load_from_checked(&path),
            Err(ScanStateLoadError::Missing { .. })
        ));

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(serde_json::to_vec(&ScanState::new(82, vec![], vec![], Some(3))).unwrap());
        std::fs::write(&path, bom).unwrap();
        assert_eq!(
            ScanState::load_from_checked(&path).unwrap().health_score,
            82
        );

        type LoadErrorCase<'a> = (&'a str, Vec<u8>, fn(&ScanStateLoadError) -> bool);
        let cases: &[LoadErrorCase<'_>] = &[
            ("corrupt", b"{bad".to_vec(), |e| matches!(e, ScanStateLoadError::Corrupt { .. })),
            ("utf8", vec![0xFF, 0xFE], |e| matches!(e, ScanStateLoadError::Corrupt { .. })),
            ("huge", vec![b' '; (MAX_SCAN_STATE_BYTES as usize) + 16], |e| matches!(e, ScanStateLoadError::Corrupt { .. })),
            ("future", br#"{"format":99,"timestamp":"t","health_score":100,"issues":[],"module_statuses":[]}"#.to_vec(), |e| matches!(e, ScanStateLoadError::IncompatibleFormat { found: 99, .. })),
            ("no_fmt", br#"{"timestamp":"t","health_score":100,"issues":[],"module_statuses":[]}"#.to_vec(), |e| matches!(e, ScanStateLoadError::IncompatibleFormat { found: 0, .. })),
        ];
        for (name, bytes, check) in cases {
            std::fs::write(&path, bytes).unwrap();
            let err = ScanState::load_from_checked(&path).unwrap_err();
            assert!(check(&err), "{name}: {err:?}");
        }
    }
}
