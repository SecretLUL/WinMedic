use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE_NAME: &str = "config.json";
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

pub fn is_prerelease_version(version: &str) -> bool {
    version.contains('-')
}

pub fn is_prerelease_build() -> bool {
    is_prerelease_version(env!("CARGO_PKG_VERSION"))
}

/// Outcome of loading `config.json`, distinguishing missing from corrupt files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigStatus {
    Missing,
    Loaded,
    Corrupt {
        error: String,
        quarantined: Option<PathBuf>,
    },
    LeftInPlace {
        error: String,
    },
}

impl ConfigStatus {
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Missing | Self::Loaded => None,
            Self::Corrupt {
                error,
                quarantined: Some(path),
            } => Some(format!(
                "Settings could not be read ({}). Defaults are in effect; \
                 the previous file was preserved at {}.",
                error,
                path.display()
            )),
            Self::Corrupt {
                error,
                quarantined: None,
            } => Some(format!(
                "Settings could not be read ({}) and the file could not be \
                 moved aside. Defaults are in effect and saving will overwrite it.",
                error
            )),
            Self::LeftInPlace { error } => Some(format!(
                "Settings could not be read ({}). This run uses the defaults; \
                 the file was left as it is.",
                error
            )),
        }
    }

    pub fn is_corrupt(&self) -> bool {
        matches!(self, Self::Corrupt { .. } | Self::LeftInPlace { .. })
    }
}

struct ParseError {
    message: String,
    quarantinable: bool,
}

/// Move a corrupt config file aside using handle-based no-replace rename inside a pinned dir.
fn quarantine(path: &Path) -> Result<PathBuf, std::io::Error> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    let (_pinned_dir, canonical_dir) = crate::utils::fs_stats::open_pinned_dir(dir, false)?;

    let mut opts = std::fs::OpenOptions::new();
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES};
    opts.access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(0);
    let source =
        crate::utils::fs_stats::open_verified_file(&canonical_dir, file_name, &mut opts, 0)?;
    let name_str = file_name.to_string_lossy();
    let stamp = Local::now().format("%Y%m%d_%H%M%S");
    let mut counter: u32 = 0;

    loop {
        let candidate_name = if counter == 0 {
            format!("{name_str}.corrupt-{stamp}")
        } else {
            format!("{name_str}.corrupt-{stamp}-{counter}")
        };
        let dest = canonical_dir.join(&candidate_name);
        if dest.symlink_metadata().is_ok() {
            counter = counter.checked_add(1).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "too many quarantined config files",
                )
            })?;
            continue;
        }
        let rename_res = crate::utils::fs_stats::rename_open_handle_no_replace(&source, &dest);
        match rename_res {
            Ok(()) => return Ok(dir.join(candidate_name)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                counter = counter.checked_add(1).ok_or(e)?;
            }
            Err(e) => return Err(e),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchivedFinding {
    pub id: String,
    pub title: String,
    pub archived_at: String,
}

#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingId {
    CreateVssBeforeRepair,
    AutoBackupRegistry,
    AutoRestartServices,
    CheckForUpdates,
    TempCleanThresholdMb,
    MaxEventLogHours,
    VerboseLogging,
    ShareUsageData,
    CheckForPrereleases,
}

impl SettingId {
    pub const ALL: [SettingId; 9] = [
        SettingId::CreateVssBeforeRepair,
        SettingId::AutoBackupRegistry,
        SettingId::AutoRestartServices,
        SettingId::CheckForUpdates,
        SettingId::TempCleanThresholdMb,
        SettingId::MaxEventLogHours,
        SettingId::VerboseLogging,
        SettingId::ShareUsageData,
        SettingId::CheckForPrereleases,
    ];

    pub const fn from_index(index: usize) -> Option<Self> {
        if index < Self::ALL.len() {
            Some(Self::ALL[index])
        } else {
            None
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn is_numeric(self) -> bool {
        matches!(self, Self::TempCleanThresholdMb | Self::MaxEventLogHours)
    }
}

#[repr(usize)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn from_index(index: usize) -> Option<Self> {
        if index < Self::ALL.len() {
            Some(Self::ALL[index])
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub auto_restart_services: bool,
    pub create_vss_before_repair: bool,
    pub auto_backup_registry: bool,
    pub temp_clean_threshold_mb: u64,
    pub max_event_log_hours: u32,
    pub check_for_updates: bool,
    pub check_for_prereleases: bool,
    pub verbose_logging: bool,
    pub advanced_mode: bool,
    pub archived_findings: Vec<ArchivedFinding>,
    pub crashes_offered_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Legacy PC-wide opt-in from pre-1.2 configs; never grants consent to accounts automatically.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub share_usage_data: bool,
    /// Per-account anonymous usage-data consent keyed by Windows account SID (`S-1-5-...`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub share_usage_data_by_account: BTreeMap<String, bool>,
    pub theme: ThemePreference,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            auto_restart_services: true,
            create_vss_before_repair: true,
            auto_backup_registry: true,
            temp_clean_threshold_mb: 500,
            max_event_log_hours: 24,
            check_for_updates: true,
            check_for_prereleases: is_prerelease_build(),
            verbose_logging: false,
            advanced_mode: false,
            archived_findings: Vec::new(),
            crashes_offered_until: None,
            share_usage_data: false,
            share_usage_data_by_account: BTreeMap::new(),
            theme: ThemePreference::System,
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        crate::utils::known_folders::app_data_dir().join(CONFIG_FILE_NAME)
    }

    pub fn load_reporting() -> (Self, ConfigStatus) {
        Self::load_from(&Self::config_path())
    }

    /// Load config from `path`, quarantining corrupt (but never untrusted) files.
    pub fn load_from(path: &Path) -> (Self, ConfigStatus) {
        match Self::parse_file(path) {
            Ok(Some(config)) => (config, ConfigStatus::Loaded),
            Ok(None) => (Self::default(), ConfigStatus::Missing),
            Err(ParseError {
                message,
                quarantinable,
            }) => (
                Self::default(),
                ConfigStatus::Corrupt {
                    error: message,
                    quarantined: quarantinable.then(|| quarantine(path).ok()).flatten(),
                },
            ),
        }
    }

    pub fn read_reporting() -> (Self, ConfigStatus) {
        Self::read_from(&Self::config_path())
    }

    /// Read config for headless/CLI runs without quarantining a corrupt file.
    pub fn read_from(path: &Path) -> (Self, ConfigStatus) {
        match Self::parse_file(path) {
            Ok(Some(config)) => (config, ConfigStatus::Loaded),
            Ok(None) => (Self::default(), ConfigStatus::Missing),
            Err(ParseError { message, .. }) => (
                Self::default(),
                ConfigStatus::LeftInPlace { error: message },
            ),
        }
    }

    fn parse_file(path: &Path) -> Result<Option<Self>, ParseError> {
        let data = match crate::utils::fs_stats::read_to_string_bounded_no_follow(
            path,
            MAX_CONFIG_BYTES,
        ) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(ParseError {
                    message: format!("refusing to read {}: {}", path.display(), e),
                    quarantinable: false,
                });
            }
            Err(e) => {
                return Err(ParseError {
                    message: format!("could not read {}: {}", path.display(), e),
                    quarantinable: e.kind() == std::io::ErrorKind::InvalidData,
                });
            }
        };
        // Strip UTF-8 BOM written by PowerShell 5.1 / Notepad so serde_json accepts it.
        serde_json::from_str::<Self>(data.strip_prefix('\u{feff}').unwrap_or(&data))
            .map(|mut cfg| {
                cfg.temp_clean_threshold_mb = cfg.temp_clean_threshold_mb.clamp(
                    Self::TEMP_CLEAN_THRESHOLD_MIN_MB,
                    Self::TEMP_CLEAN_THRESHOLD_MAX_MB,
                );
                cfg.max_event_log_hours = cfg
                    .max_event_log_hours
                    .clamp(Self::MAX_EVENT_LOG_HOURS_MIN, Self::MAX_EVENT_LOG_HOURS_MAX);
                Some(cfg)
            })
            .map_err(|e| ParseError {
                message: format!("{} is malformed: {}", CONFIG_FILE_NAME, e),
                quarantinable: true,
            })
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        self.save_to(&Self::config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self)?;
        crate::utils::fs_stats::write_atomic_no_follow(path, json.as_bytes())
    }

    pub const TEMP_CLEAN_THRESHOLD_MIN_MB: u64 = 100;
    pub const TEMP_CLEAN_THRESHOLD_MAX_MB: u64 = 100_000;
    pub const MAX_EVENT_LOG_HOURS_MIN: u32 = 1;
    pub const MAX_EVENT_LOG_HOURS_MAX: u32 = 720;
    pub const SETTING_COUNT: usize = SettingId::ALL.len();

    pub fn usage_data_consent_for(&self, account_sid: Option<&str>) -> Option<bool> {
        account_sid.and_then(|sid| self.share_usage_data_by_account.get(sid).copied())
    }

    /// Fail-closed per-account consent check; never inherits another account's or legacy PC-wide opt-in.
    pub fn shares_usage_data_for(&self, account_sid: Option<&str>) -> bool {
        self.usage_data_consent_for(account_sid).unwrap_or(false)
    }

    pub fn set_usage_data_for(&mut self, account_sid: Option<&str>, share: bool) -> bool {
        let Some(sid) = account_sid else {
            return false;
        };
        let prev = self
            .share_usage_data_by_account
            .insert(sid.to_string(), share);
        let cleared_legacy = std::mem::take(&mut self.share_usage_data);
        prev != Some(share) || cleared_legacy
    }

    /// True when this account has not recorded its own consent yet on a PC with prior consent state.
    pub fn needs_account_usage_consent(&self, account_sid: Option<&str>) -> bool {
        let Some(sid) = account_sid else {
            return false;
        };
        !self.share_usage_data_by_account.contains_key(sid)
            && (self.share_usage_data || !self.share_usage_data_by_account.is_empty())
    }

    pub fn describe_id(&self, id: SettingId) -> (&'static str, String, &'static str) {
        self.describe_id_for(id, None)
    }

    pub fn describe_id_for(
        &self,
        id: SettingId,
        account_sid: Option<&str>,
    ) -> (&'static str, String, &'static str) {
        let on_off = |b: bool| if b { "ON" } else { "OFF" }.to_string();
        match id {
            SettingId::CreateVssBeforeRepair => (
                "Create a restore point before repairs",
                on_off(self.create_vss_before_repair),
                "",
            ),
            SettingId::AutoBackupRegistry => (
                "Back up the registry before changing it",
                on_off(self.auto_backup_registry),
                "Exports .reg files for rollback",
            ),
            SettingId::AutoRestartServices => (
                "Restart services automatically",
                on_off(self.auto_restart_services),
                "Skipping disables automatic service fixes",
            ),
            SettingId::CheckForUpdates => (
                "Check for updates automatically",
                on_off(self.check_for_updates),
                "Checks GitHub on startup",
            ),
            SettingId::CheckForPrereleases => (
                "Search for pre-releases",
                on_off(self.check_for_prereleases),
                "Experimental preview builds",
            ),
            SettingId::TempCleanThresholdMb => (
                "Cleanup / temp size threshold",
                format!("{} MB", self.temp_clean_threshold_mb),
                "Report temp files above this size",
            ),
            SettingId::MaxEventLogHours => (
                "Event log analysis window",
                format!("{} h", self.max_event_log_hours),
                "How far back crash events are read",
            ),
            SettingId::VerboseLogging => (
                "Enable verbose / debug logs",
                on_off(self.verbose_logging),
                "Records commands, output, and timings",
            ),
            SettingId::ShareUsageData => (
                "Share anonymous usage data",
                on_off(self.shares_usage_data_for(account_sid)),
                "Anonymous counts only — no names or files (this Windows account only)",
            ),
        }
    }

    pub fn toggle_id(&mut self, id: SettingId) -> bool {
        match id {
            SettingId::CreateVssBeforeRepair => self.create_vss_before_repair ^= true,
            SettingId::AutoBackupRegistry => self.auto_backup_registry ^= true,
            SettingId::AutoRestartServices => self.auto_restart_services ^= true,
            SettingId::CheckForUpdates => self.check_for_updates ^= true,
            SettingId::CheckForPrereleases => self.check_for_prereleases ^= true,
            SettingId::VerboseLogging => self.verbose_logging ^= true,
            SettingId::ShareUsageData => self.share_usage_data ^= true,
            SettingId::TempCleanThresholdMb | SettingId::MaxEventLogHours => return false,
        }
        true
    }

    pub fn adjust_id(&mut self, id: SettingId, increase: bool) -> bool {
        let step = |cur: u64, delta: u64, min: u64, max: u64| {
            if increase {
                cur.saturating_add(delta)
            } else {
                cur.saturating_sub(delta)
            }
            .clamp(min, max)
        };
        match id {
            SettingId::TempCleanThresholdMb => {
                let new = step(
                    self.temp_clean_threshold_mb,
                    100,
                    Self::TEMP_CLEAN_THRESHOLD_MIN_MB,
                    Self::TEMP_CLEAN_THRESHOLD_MAX_MB,
                );
                let changed = new != self.temp_clean_threshold_mb;
                self.temp_clean_threshold_mb = new;
                changed
            }
            SettingId::MaxEventLogHours => {
                let new = step(
                    u64::from(self.max_event_log_hours),
                    6,
                    u64::from(Self::MAX_EVENT_LOG_HOURS_MIN),
                    u64::from(Self::MAX_EVENT_LOG_HOURS_MAX),
                ) as u32;
                let changed = new != self.max_event_log_hours;
                self.max_event_log_hours = new;
                changed
            }
            other => self.toggle_id(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;

    fn corrupt_copies(dir: &Path) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".corrupt-"))
            })
            .collect();
        found.sort();
        found
    }

    #[test]
    fn load_save_roundtrip_bom_and_partial_json() {
        let dir = TempDir::new("config_io");
        let path = dir.join(CONFIG_FILE_NAME);
        let (cfg, status) = AppConfig::load_from(&path);
        assert_eq!(cfg, AppConfig::default());
        assert_eq!(status, ConfigStatus::Missing);
        assert!(!status.is_corrupt() && status.warning().is_none());

        let mut cfg = AppConfig::default();
        cfg.toggle_id(SettingId::CreateVssBeforeRepair);
        cfg.adjust_id(SettingId::TempCleanThresholdMb, true);
        cfg.archived_findings.push(ArchivedFinding {
            id: r"dev_problem_USB\VID_046D".into(),
            title: "BRIO".into(),
            archived_at: "2026-10-09".into(),
        });
        cfg.save_to(&path).unwrap();
        let (loaded, status) = AppConfig::load_from(&path);
        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(loaded, cfg);

        // No leftover .tmp files after atomic save.
        assert!(dir.names().iter().all(|n| !n.ends_with(".tmp")));

        // UTF-8 BOM and partial older JSON load without quarantine.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(
            br#"{"create_vss_before_repair": false, "max_event_log_hours": 48, "future": true}"#,
        );
        std::fs::write(&path, bom).unwrap();
        let (partial, status) = AppConfig::load_from(&path);
        assert_eq!(status, ConfigStatus::Loaded);
        assert!(!partial.create_vss_before_repair && partial.max_event_log_hours == 48);
        assert_eq!(partial.temp_clean_threshold_mb, 500);
        assert!(corrupt_copies(dir.path()).is_empty());
    }

    #[test]
    fn corrupt_oversized_and_read_from_quarantine_behavior() {
        let dir = TempDir::new("config_corrupt");
        let path = dir.join(CONFIG_FILE_NAME);
        std::fs::write(&path, r#"{"create_vss_before_repair": false"#).unwrap();

        // Non-GUI read_from leaves damaged file in place for the window to surface.
        let (cfg, rstatus) = AppConfig::read_from(&path);
        assert!(matches!(rstatus, ConfigStatus::LeftInPlace { .. }));
        assert_eq!(cfg, AppConfig::default());
        assert!(path.exists() && corrupt_copies(dir.path()).is_empty());

        // load_from quarantines without clobbering earlier backups.
        let (_, first) = AppConfig::load_from(&path);
        assert!(matches!(
            first,
            ConfigStatus::Corrupt {
                quarantined: Some(_),
                ..
            }
        ));
        assert!(!path.exists());
        std::fs::write(&path, "").unwrap();
        let (_, second) = AppConfig::load_from(&path);
        assert!(second.is_corrupt());
        assert_eq!(corrupt_copies(dir.path()).len(), 2);

        // Oversized config file is rejected cleanly.
        std::fs::write(&path, vec![b' '; (MAX_CONFIG_BYTES as usize) + 64]).unwrap();
        assert!(
            matches!(AppConfig::read_from(&path).1, ConfigStatus::LeftInPlace { ref error } if error.contains("exceeds"))
        );
        assert!(matches!(
            AppConfig::load_from(&path).1,
            ConfigStatus::Corrupt {
                quarantined: Some(_),
                ..
            }
        ));
        assert_eq!(
            AppConfig::config_path(),
            crate::utils::known_folders::app_data_dir().join(CONFIG_FILE_NAME)
        );
    }

    #[cfg(windows)]
    #[test]
    fn load_from_refuses_to_quarantine_config_behind_junction() {
        use std::os::windows::process::CommandExt;
        let base = TempDir::new("config_junction");
        let target = base.create_dir("target");
        let victim = target.join(CONFIG_FILE_NAME);
        std::fs::write(&victim, "[1, 2, 3]").unwrap();
        let link = base.join("WinMedic");
        assert!(
            std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .creation_flags(0x0800_0000)
                .status()
                .unwrap()
                .success()
        );
        let (_, status) = AppConfig::load_from(&link.join(CONFIG_FILE_NAME));
        assert!(matches!(
            status,
            ConfigStatus::Corrupt {
                quarantined: None,
                ..
            }
        ));
        assert!(victim.exists());
        let _ = std::fs::remove_dir(&link);
    }

    #[test]
    fn defaults_settings_clamping_and_privacy_flags() {
        let mut cfg = AppConfig::default();
        assert!(cfg.create_vss_before_repair && cfg.auto_backup_registry && cfg.check_for_updates);
        assert!(!cfg.share_usage_data && !cfg.advanced_mode && !cfg.verbose_logging);
        assert_eq!(cfg.theme, ThemePreference::System);
        assert_eq!(cfg.check_for_prereleases, is_prerelease_build());
        assert!(is_prerelease_version("1.0.0-pre.1") && !is_prerelease_version("1.0.0"));

        assert_eq!(SettingId::ALL.len(), AppConfig::SETTING_COUNT);
        for (idx, id) in SettingId::ALL.into_iter().enumerate() {
            assert_eq!(SettingId::from_index(idx), Some(id));
            assert!(!cfg.describe_id(id).0.is_empty());
            if id.is_numeric() {
                assert!(!cfg.toggle_id(id) && cfg.adjust_id(id, true));
            } else {
                assert!(cfg.toggle_id(id) && cfg.toggle_id(id));
            }
        }
        assert_eq!(SettingId::from_index(SettingId::ALL.len()), None);
        for (idx, pref) in ThemePreference::ALL.into_iter().enumerate() {
            assert_eq!(ThemePreference::from_index(idx), Some(pref));
        }

        // Numeric bounds on adjust and deserialize.
        for _ in 0..50 {
            cfg.adjust_id(SettingId::TempCleanThresholdMb, false);
            cfg.adjust_id(SettingId::MaxEventLogHours, false);
        }
        assert_eq!(
            (cfg.temp_clean_threshold_mb, cfg.max_event_log_hours),
            (100, 1)
        );
        cfg.temp_clean_threshold_mb = u64::MAX;
        cfg.max_event_log_hours = u32::MAX;
        cfg.adjust_id(SettingId::TempCleanThresholdMb, true);
        cfg.adjust_id(SettingId::MaxEventLogHours, true);
        assert_eq!(
            (cfg.temp_clean_threshold_mb, cfg.max_event_log_hours),
            (100_000, 720)
        );

        let dir = TempDir::new("config_clamp");
        let path = dir.join(CONFIG_FILE_NAME);
        std::fs::write(
            &path,
            format!(
                r#"{{"temp_clean_threshold_mb": {}, "max_event_log_hours": {}}}"#,
                u64::MAX,
                u32::MAX
            ),
        )
        .unwrap();
        let (clamped, _) = AppConfig::load_from(&path);
        assert_eq!(
            (clamped.temp_clean_threshold_mb, clamped.max_event_log_hours),
            (100_000, 720)
        );

        // Per-account usage consent is isolated by SID and never inherits legacy global opt-in.
        let (sid_a, sid_b) = (Some("S-1-5-21-1-1-1-1001"), Some("S-1-5-21-1-1-1-1002"));
        let mut acct = AppConfig {
            share_usage_data: true,
            ..AppConfig::default()
        };
        assert!(!acct.shares_usage_data_for(sid_a) && acct.needs_account_usage_consent(sid_a));
        assert!(!acct.shares_usage_data_for(None) && !acct.needs_account_usage_consent(None));
        assert!(acct.set_usage_data_for(sid_a, true));
        assert!(
            acct.shares_usage_data_for(sid_a)
                && !acct.shares_usage_data_for(sid_b)
                && !acct.share_usage_data
                && acct.needs_account_usage_consent(sid_b)
        );
        assert_eq!(
            acct.describe_id_for(SettingId::ShareUsageData, sid_a).1,
            "ON"
        );
        assert_eq!(
            acct.describe_id_for(SettingId::ShareUsageData, sid_b).1,
            "OFF"
        );
        acct.save_to(&path).unwrap();
        let (reloaded, _) = AppConfig::load_from(&path);
        assert_eq!(reloaded, acct);
    }
}
