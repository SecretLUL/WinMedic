use chrono::Local;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// File name of the config file inside `%ProgramData%\WinMedic`.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// Maximum accepted `config.json` file size (1 MiB).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Whether a SemVer string represents a pre-release build (contains a `-` suffix).
pub fn is_prerelease_version(version: &str) -> bool {
    version.contains('-')
}

/// Whether this WinMedic binary is a pre-release build (`vX.Y.Z-pre.N`).
pub fn is_prerelease_build() -> bool {
    is_prerelease_version(env!("CARGO_PKG_VERSION"))
}

/// What [`AppConfig::load_from`] found on disk.
///
/// The distinction between [`Self::Missing`] and [`Self::Corrupt`] is the point
/// of this type. Collapsing both into "use the defaults" is what previously let
/// a truncated write silently re-enable settings the user had deliberately
/// turned off, with nothing shown to say it had happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigStatus {
    /// No config file yet — the normal first run. Defaults apply, silently.
    Missing,
    /// Read and parsed from disk.
    Loaded,
    /// A file was there but could not be used. Defaults apply, and the
    /// unreadable file was preserved at `quarantined` unless moving it aside
    /// failed too.
    Corrupt {
        error: String,
        quarantined: Option<PathBuf>,
    },
    /// A file was there but could not be used, and this run left it where it
    /// is ([`AppConfig::read_from`]). Defaults apply for this run only.
    LeftInPlace { error: String },
}

impl ConfigStatus {
    /// Message worth putting in front of the user, if any.
    ///
    /// `Missing` and `Loaded` are both unremarkable, so neither produces one.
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

/// Internal error returned by [`AppConfig::parse_file`], separating
/// quarantinable file corruption from untrusted paths (links, junctions, or
/// untrusted directory ACLs) that must never be renamed.
struct ParseError {
    message: String,
    quarantinable: bool,
}

/// Move an unusable config file aside, returning where it was preserved.
///
/// Pins the parent directory without `FILE_SHARE_DELETE` (going through the
/// central admin-only gatekeeper when under `%ProgramData%\WinMedic`), opens
/// the source file non-following with `DELETE` access, and renames that exact
/// verified handle without replacing an existing destination.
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES};
        opts.access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(0);
    }
    #[cfg(not(windows))]
    {
        opts.read(true);
    }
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
        #[cfg(windows)]
        let rename_res = crate::utils::fs_stats::rename_open_handle_no_replace(&source, &dest);
        #[cfg(not(windows))]
        let rename_res = {
            drop(source);
            std::fs::rename(canonical_dir.join(file_name), &dest)
        };
        match rename_res {
            Ok(()) => return Ok(dir.join(candidate_name)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                counter = counter.checked_add(1).ok_or(e)?;
                #[cfg(not(windows))]
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "quarantine destination already exists",
                ));
            }
            Err(e) => return Err(e),
        }
    }
}

/// A finding the user archived. It stays out of the list, the counts, the
/// health score and every repair run until Settings brings it back.
///
/// Keyed by the finding's id, which names the device, task or drive it is
/// about and so stays the same from one scan to the next. The title is kept
/// so Settings can name it without a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchivedFinding {
    pub id: String,
    pub title: String,
    /// The day it was archived, `YYYY-MM-DD`.
    pub archived_at: String,
}

/// Identifies one editable setting exposed in the Settings view.
///
/// Replaces raw positional `usize` indices (`0..10`) with compiler-checked
/// exhaustiveness across config descriptions, toggles, numeric adjustments,
/// and Settings page layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingId {
    /// 0: Create a VSS system restore point before repairs.
    CreateVssBeforeRepair,
    /// 1: Export affected registry keys before modifying them.
    AutoBackupRegistry,
    /// 2: Automatically stop and restart Windows services during fixes.
    AutoRestartServices,
    /// 3: Check GitHub for newer WinMedic releases at startup.
    CheckForUpdates,
    /// 4: Temp/junk file reporting threshold in megabytes.
    TempCleanThresholdMb,
    /// 5: Event log lookback window in hours.
    MaxEventLogHours,
    /// 6: Emit verbose diagnostic traces in scan/repair logs.
    VerboseLogging,
    /// 7: Run automated background scans via WinMedicHelper.
    HelperEnabled,
    /// 8: How often WinMedicHelper scans in hours.
    HelperFrequencyHours,
    /// 9: Share anonymous usage counts after a scan or repair.
    ShareUsageData,
    /// 10: Include pre-release builds when checking GitHub for updates.
    CheckForPrereleases,
}

impl SettingId {
    /// Every editable setting, in canonical index order (`0..11`).
    pub const ALL: [SettingId; 11] = [
        SettingId::CreateVssBeforeRepair,
        SettingId::AutoBackupRegistry,
        SettingId::AutoRestartServices,
        SettingId::CheckForUpdates,
        SettingId::TempCleanThresholdMb,
        SettingId::MaxEventLogHours,
        SettingId::VerboseLogging,
        SettingId::HelperEnabled,
        SettingId::HelperFrequencyHours,
        SettingId::ShareUsageData,
        SettingId::CheckForPrereleases,
    ];

    /// Resolve a positional setting index (`0..11`) to its [`SettingId`].
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::CreateVssBeforeRepair),
            1 => Some(Self::AutoBackupRegistry),
            2 => Some(Self::AutoRestartServices),
            3 => Some(Self::CheckForUpdates),
            4 => Some(Self::TempCleanThresholdMb),
            5 => Some(Self::MaxEventLogHours),
            6 => Some(Self::VerboseLogging),
            7 => Some(Self::HelperEnabled),
            8 => Some(Self::HelperFrequencyHours),
            9 => Some(Self::ShareUsageData),
            10 => Some(Self::CheckForPrereleases),
            _ => None,
        }
    }

    /// The canonical positional index (`0..11`) for this setting.
    pub const fn index(self) -> usize {
        match self {
            Self::CreateVssBeforeRepair => 0,
            Self::AutoBackupRegistry => 1,
            Self::AutoRestartServices => 2,
            Self::CheckForUpdates => 3,
            Self::TempCleanThresholdMb => 4,
            Self::MaxEventLogHours => 5,
            Self::VerboseLogging => 6,
            Self::HelperEnabled => 7,
            Self::HelperFrequencyHours => 8,
            Self::ShareUsageData => 9,
            Self::CheckForPrereleases => 10,
        }
    }

    /// Whether this setting holds a numeric threshold/interval rather than a boolean toggle.
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::TempCleanThresholdMb | Self::MaxEventLogHours | Self::HelperFrequencyHours
        )
    }
}

/// Preferred window color scheme.
///
/// `System` follows Windows' light/dark app theme; `Light` and `Dark` force
/// the corresponding Fluent Petrol/Teal palette.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    /// All supported preferences in UI display order.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// Human-readable label shown in Settings.
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    /// Zero-based index matching [`Self::ALL`].
    pub const fn index(self) -> usize {
        match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }

    /// Resolve a zero-based index back to a [`ThemePreference`].
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::System),
            1 => Some(Self::Light),
            2 => Some(Self::Dark),
            _ => None,
        }
    }

    /// Next preference in display order, wrapping around.
    pub const fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }
}

/// Persistent user configuration.
///
/// Every field is `#[serde(default)]` so that config files written by older or
/// newer WinMedic versions still load instead of silently falling back to the
/// complete default set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Restart Windows services automatically when a fix requires stopping them.
    /// When disabled, fixes that would leave a service stopped refuse to run.
    pub auto_restart_services: bool,
    /// Create a VSS system restore point before applying any repair.
    pub create_vss_before_repair: bool,
    /// Export affected registry keys to a `.reg` file before modifying them.
    /// When disabled, registry fixes run without a safety net.
    pub auto_backup_registry: bool,
    /// Report temp/junk files as an issue once they exceed this many megabytes.
    pub temp_clean_threshold_mb: u64,
    /// How far back crash and hardware-error events are read.
    pub max_event_log_hours: u32,
    /// Check for newer WinMedic releases on GitHub upon startup.
    pub check_for_updates: bool,
    /// Include pre-release previews when checking GitHub for updates.
    /// Defaults to `true` on pre-release builds and `false` on stable builds;
    /// inactive while `check_for_updates` is `false`.
    pub check_for_prereleases: bool,
    /// Emit detailed diagnostic traces and debug logs during scan and repair.
    pub verbose_logging: bool,
    /// Run automated diagnostic scans in the background via WinMedicHelper.
    pub helper_enabled: bool,
    /// How often WinMedicHelper scans in the background (hours).
    pub helper_frequency_hours: u32,
    /// Show the whole Scan & Repair page — ticks, filters, the detail pane,
    /// the logs, simulation — instead of Easy mode's short list. Switched with
    /// F7 or the button next to "Export report", not from the settings list.
    pub advanced_mode: bool,
    /// Findings the user archived, oldest first.
    pub archived_findings: Vec<ArchivedFinding>,
    /// When the window last looked for WinMedic's own crashes, each of which
    /// it offers once (#236). Not a setting.
    pub crashes_offered_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Send anonymous usage data after a scan or a repair
    /// ([`crate::utils::usage_data`]). Off until the user says yes: a config
    /// written before the question existed, and one of a user who was never
    /// asked, load as off.
    pub share_usage_data: bool,
    /// Preferred window color scheme (`system`, `light`, `dark`).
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
            helper_enabled: false,
            helper_frequency_hours: 24,
            advanced_mode: false,
            archived_findings: Vec::new(),
            crashes_offered_until: None,
            share_usage_data: false,
            theme: ThemePreference::System,
        }
    }
}

impl AppConfig {
    /// Standard path for `config.json`: `%ProgramData%\WinMedic\config.json`.
    pub fn config_path() -> PathBuf {
        crate::utils::known_folders::app_data_dir().join(CONFIG_FILE_NAME)
    }

    /// Load the config, discarding any information about how it went.
    ///
    /// Prefer [`Self::load_reporting`] anywhere the result can be shown to the
    /// user — this variant cannot tell a first run apart from a corrupt file.
    pub fn load() -> Self {
        Self::load_reporting().0
    }

    /// Load the config from the standard location, reporting what happened.
    pub fn load_reporting() -> (Self, ConfigStatus) {
        Self::load_from(&Self::config_path())
    }

    /// Load the config from an explicit path.
    ///
    /// This is the seam the tests use so they operate on a sandbox rather than
    /// the real `%ProgramData%\WinMedic\config.json`.
    ///
    /// An unusable file is moved aside before the caller gets a chance to save
    /// over it, so a hand edit with one missing brace costs the user their
    /// settings for this session but never the file itself. Untrusted paths
    /// (links, junctions, or directories failing the admin-only gatekeeper) are
    /// never quarantined.
    pub fn load_from(path: &Path) -> (Self, ConfigStatus) {
        match Self::parse_file(path) {
            Ok(Some(config)) => (config, ConfigStatus::Loaded),
            Ok(None) => (Self::default(), ConfigStatus::Missing),
            Err(ParseError {
                message,
                quarantinable,
            }) => {
                let quarantined = if quarantinable {
                    quarantine(path).ok()
                } else {
                    None
                };
                (
                    Self::default(),
                    ConfigStatus::Corrupt {
                        error: message,
                        quarantined,
                    },
                )
            }
        }
    }

    /// Read the config from the standard location for a run without a
    /// window. See [`Self::read_from`].
    pub fn read_reporting() -> (Self, ConfigStatus) {
        Self::read_from(&Self::config_path())
    }

    /// Read the config without moving an unusable file aside.
    ///
    /// For the runs without a window: the background scan and the command
    /// line. They used [`Self::load_from`], so the first of them to meet a
    /// damaged file moved it aside and said so on a stderr nobody reads. The
    /// window then found no file, which is a first run and no warning: the
    /// settings were back to defaults, the archive was empty and the
    /// background scan was off, with nothing shown. Left in place, the file is
    /// still there for the window, which sets it aside and says so.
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

    /// The config in `path`; `None` when there is no file, and what was wrong
    /// when there is one that cannot be used.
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

        // PowerShell 5.1's `Set-Content -Encoding UTF8` and Notepad's "UTF-8 with
        // BOM" start the file with a byte order mark, which serde_json rejects:
        // such a file was moved aside as corrupt.
        serde_json::from_str::<Self>(data.strip_prefix('\u{feff}').unwrap_or(&data))
            .map(|mut cfg| {
                cfg.temp_clean_threshold_mb = cfg.temp_clean_threshold_mb.clamp(
                    Self::TEMP_CLEAN_THRESHOLD_MIN_MB,
                    Self::TEMP_CLEAN_THRESHOLD_MAX_MB,
                );
                cfg.max_event_log_hours = cfg
                    .max_event_log_hours
                    .clamp(Self::MAX_EVENT_LOG_HOURS_MIN, Self::MAX_EVENT_LOG_HOURS_MAX);
                cfg.helper_frequency_hours = cfg.helper_frequency_hours.clamp(
                    Self::HELPER_FREQUENCY_HOURS_MIN,
                    Self::HELPER_FREQUENCY_HOURS_MAX,
                );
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

    /// Persist the config to an explicit path, atomically and without
    /// following symlinks or directory junctions.
    ///
    /// The write goes to a unique temp file created with `create_new` that is
    /// then renamed over the target, so an interrupted save leaves the
    /// previous config intact and concurrent writers cannot collide.
    pub fn save_to(&self, path: &Path) -> Result<(), std::io::Error> {
        let json = serde_json::to_string_pretty(self)?;
        crate::utils::fs_stats::write_atomic_no_follow(path, json.as_bytes())
    }

    /// Single-source-of-truth numeric bounds shared between config load/adjust
    /// clamps and the GUI `SettingInput` validator.
    pub const TEMP_CLEAN_THRESHOLD_MIN_MB: u64 = 100;
    pub const TEMP_CLEAN_THRESHOLD_MAX_MB: u64 = 100_000;
    pub const MAX_EVENT_LOG_HOURS_MIN: u32 = 1;
    pub const MAX_EVENT_LOG_HOURS_MAX: u32 = 720;
    pub const HELPER_FREQUENCY_HOURS_MIN: u32 = 1;
    pub const HELPER_FREQUENCY_HOURS_MAX: u32 = 720;

    /// Number of editable settings exposed in the settings tab.
    pub const SETTING_COUNT: usize = SettingId::ALL.len();

    /// The index of "Share anonymous usage data", which Settings shows only
    /// in a build that has somewhere to send it.
    pub const USAGE_DATA_SETTING: usize = SettingId::ShareUsageData.index();

    /// Human readable label, current value and explanation for setting `id`.
    pub fn describe_id(&self, id: SettingId) -> (&'static str, String, &'static str) {
        let on_off = |b: bool| {
            if b {
                "ON".to_string()
            } else {
                "OFF".to_string()
            }
        };
        match id {
            SettingId::CreateVssBeforeRepair => (
                "Create a VSS restore point before repairs",
                on_off(self.create_vss_before_repair),
                "Creates a Windows System Restore point before every repair run. [Space/Enter] Toggle.",
            ),
            SettingId::AutoBackupRegistry => (
                "Back up the registry before changing it",
                on_off(self.auto_backup_registry),
                "Exports affected keys as a .reg file. When OFF, registry fixes run without a safety net. [Space/Enter] Toggle.",
            ),
            SettingId::AutoRestartServices => (
                "Restart services automatically",
                on_off(self.auto_restart_services),
                "Lets fixes stop and restart Windows services. When OFF, such fixes are skipped. [Space/Enter] Toggle.",
            ),
            SettingId::CheckForUpdates => (
                "Check for updates automatically",
                on_off(self.check_for_updates),
                "Asks GitHub for a newer WinMedic at startup. [Space/Enter] Toggle.",
            ),
            SettingId::CheckForPrereleases => (
                "Search for pre-releases",
                on_off(self.check_for_prereleases),
                "Experimental preview builds that may be unfinished or unstable. Requires automatic update checks to be on. [Space/Enter] Toggle.",
            ),
            SettingId::TempCleanThresholdMb => (
                "Cleanup / temp size threshold",
                format!("{} MB", self.temp_clean_threshold_mb),
                "Temp files, caches, and logs are reported as an issue past this total size. [Enter] Custom value, [+/-] ±100 MB.",
            ),
            SettingId::MaxEventLogHours => (
                "Event log analysis window",
                format!("{} h", self.max_event_log_hours),
                "How far back crash and hardware-error events are read. [Enter] Custom value, [+/-] ±6 h.",
            ),
            SettingId::VerboseLogging => (
                "Enable verbose / debug logs",
                on_off(self.verbose_logging),
                "Adds every command, its output and timings to the scan and repair logs. [Space/Enter] Toggle.",
            ),
            SettingId::HelperEnabled => (
                "WinMedicHelper background scan",
                on_off(self.helper_enabled),
                "Scans while you are signed in, even when WinMedic is closed. Not on battery power. [Space/Enter] Toggle.",
            ),
            SettingId::HelperFrequencyHours => (
                "WinMedicHelper scan frequency",
                format!("{} h", self.helper_frequency_hours),
                "How often the background scan runs: every 1-23 hours or every whole number of days. [Enter] Custom value, [+/-] ±6 h / ±1 day.",
            ),
            SettingId::ShareUsageData => (
                "Share anonymous usage data",
                on_off(self.share_usage_data),
                "Sends counts after a scan or a repair: which checks found something, which repairs failed. No names, no files. [Space/Enter] Toggle.",
            ),
        }
    }

    /// Whether setting `id` is currently interactive.
    ///
    /// `CheckForPrereleases` depends on `check_for_updates` and is disabled
    /// (greyed out) whenever automatic update checks are switched off.
    pub fn is_setting_enabled(&self, id: SettingId) -> bool {
        match id {
            SettingId::CheckForPrereleases => self.check_for_updates,
            _ => true,
        }
    }

    /// Toggle the boolean setting `id`. Returns `false` for numeric or disabled settings.
    pub fn toggle_id(&mut self, id: SettingId) -> bool {
        if !self.is_setting_enabled(id) {
            return false;
        }
        match id {
            SettingId::CreateVssBeforeRepair => {
                self.create_vss_before_repair = !self.create_vss_before_repair
            }
            SettingId::AutoBackupRegistry => self.auto_backup_registry = !self.auto_backup_registry,
            SettingId::AutoRestartServices => {
                self.auto_restart_services = !self.auto_restart_services
            }
            SettingId::CheckForUpdates => self.check_for_updates = !self.check_for_updates,
            SettingId::CheckForPrereleases => {
                self.check_for_prereleases = !self.check_for_prereleases
            }
            SettingId::VerboseLogging => self.verbose_logging = !self.verbose_logging,
            SettingId::HelperEnabled => self.helper_enabled = !self.helper_enabled,
            SettingId::ShareUsageData => self.share_usage_data = !self.share_usage_data,
            SettingId::TempCleanThresholdMb
            | SettingId::MaxEventLogHours
            | SettingId::HelperFrequencyHours => return false,
        }
        true
    }

    /// Increase (`increase == true`) or decrease the numeric setting `id`, or
    /// toggle a boolean setting. Returns `true` if anything changed.
    pub fn adjust_id(&mut self, id: SettingId, increase: bool) -> bool {
        match id {
            SettingId::TempCleanThresholdMb => {
                let new = if increase {
                    self.temp_clean_threshold_mb
                        .saturating_add(100)
                        .min(Self::TEMP_CLEAN_THRESHOLD_MAX_MB)
                } else {
                    self.temp_clean_threshold_mb
                        .saturating_sub(100)
                        .max(Self::TEMP_CLEAN_THRESHOLD_MIN_MB)
                };
                let changed = new != self.temp_clean_threshold_mb;
                self.temp_clean_threshold_mb = new;
                changed
            }
            SettingId::MaxEventLogHours => {
                let new = if increase {
                    self.max_event_log_hours
                        .saturating_add(6)
                        .min(Self::MAX_EVENT_LOG_HOURS_MAX)
                } else {
                    self.max_event_log_hours
                        .saturating_sub(6)
                        .max(Self::MAX_EVENT_LOG_HOURS_MIN)
                };
                let changed = new != self.max_event_log_hours;
                self.max_event_log_hours = new;
                changed
            }
            SettingId::HelperFrequencyHours => {
                // Task Scheduler repeats every 1-23 hours or every whole number
                // of days, so past a day the step is a day: 24 + 6 h has no
                // schedule.
                let current = self.helper_frequency_hours.clamp(
                    Self::HELPER_FREQUENCY_HOURS_MIN,
                    Self::HELPER_FREQUENCY_HOURS_MAX,
                );
                let new = if increase && current < 24 {
                    (current + 6).min(24)
                } else if increase {
                    ((current / 24 + 1) * 24).min(Self::HELPER_FREQUENCY_HOURS_MAX)
                } else if current > 24 {
                    (current - 1) / 24 * 24
                } else {
                    current
                        .saturating_sub(6)
                        .max(Self::HELPER_FREQUENCY_HOURS_MIN)
                };
                let changed = new != self.helper_frequency_hours;
                self.helper_frequency_hours = new;
                changed
            }
            other => self.toggle_id(other),
        }
    }

    /// Human readable label, current value and explanation for setting `index`.
    pub fn setting_row(&self, index: usize) -> Option<(&'static str, String, &'static str)> {
        SettingId::from_index(index).map(|id| self.describe_id(id))
    }

    /// Toggle the boolean setting at `index`. Returns true if anything changed.
    pub fn toggle_setting(&mut self, index: usize) -> bool {
        SettingId::from_index(index).is_some_and(|id| self.toggle_id(id))
    }

    /// Increase (`increase == true`) or decrease the numeric setting at `index`.
    /// Returns true if anything changed.
    pub fn adjust_setting(&mut self, index: usize, increase: bool) -> bool {
        SettingId::from_index(index).is_some_and(|id| self.adjust_id(id, increase))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal scoped temp directory; the crate has no dev-dependency on `tempfile`.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "winmedic_config_{}_{}_{:?}",
                label,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("failed to create temp dir");
            Self { path }
        }

        fn config(&self) -> PathBuf {
            self.path.join(CONFIG_FILE_NAME)
        }

        /// Files the quarantine routine left behind.
        fn corrupt_copies(&self) -> Vec<PathBuf> {
            let mut found: Vec<PathBuf> = std::fs::read_dir(&self.path)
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
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn missing_file_is_not_reported_as_corrupt() {
        let dir = TempDir::new("missing");
        let (cfg, status) = AppConfig::load_from(&dir.config());

        // A first run must stay silent — there is nothing wrong with it.
        assert_eq!(status, ConfigStatus::Missing);
        assert!(!status.is_corrupt());
        assert_eq!(status.warning(), None);
        assert_eq!(cfg, AppConfig::default());
        assert!(dir.corrupt_copies().is_empty());
    }

    #[test]
    fn saved_config_round_trips_through_disk() {
        let dir = TempDir::new("roundtrip");
        let mut cfg = AppConfig::default();
        cfg.toggle_setting(0); // create_vss_before_repair -> false
        cfg.adjust_setting(4, true); // threshold -> 600

        cfg.save_to(&dir.config()).unwrap();
        let (loaded, status) = AppConfig::load_from(&dir.config());

        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(status.warning(), None);
        assert_eq!(loaded, cfg);
        assert!(!loaded.create_vss_before_repair);
    }

    #[test]
    fn archived_findings_round_trip_through_disk() {
        let dir = TempDir::new("archived");
        let mut cfg = AppConfig::default();
        cfg.archived_findings.push(ArchivedFinding {
            id: "dev_problem_USB\\VID_046D".to_string(),
            title: "Logitech BRIO has no driver".to_string(),
            archived_at: "2026-10-09".to_string(),
        });

        cfg.save_to(&dir.config()).unwrap();
        let (loaded, status) = AppConfig::load_from(&dir.config());

        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(loaded.archived_findings, cfg.archived_findings);
    }

    /// Every config.json written before archiving existed.
    #[test]
    fn a_config_without_archived_findings_loads() {
        let dir = TempDir::new("no_archive");
        std::fs::write(
            dir.config(),
            r#"{ "create_vss_before_repair": false, "advanced_mode": true }"#,
        )
        .unwrap();

        let (cfg, status) = AppConfig::load_from(&dir.config());

        assert_eq!(status, ConfigStatus::Loaded);
        assert!(cfg.archived_findings.is_empty());
        assert!(!cfg.create_vss_before_repair && cfg.advanced_mode);
    }

    #[test]
    fn malformed_file_is_reported_and_preserved() {
        let dir = TempDir::new("malformed");
        // A hand edit that dropped a brace — indistinguishable from "no file"
        // under the old load(), which is exactly the bug.
        std::fs::write(dir.config(), r#"{"create_vss_before_repair": false"#).unwrap();

        let (cfg, status) = AppConfig::load_from(&dir.config());

        assert!(status.is_corrupt());
        assert!(status.warning().is_some());
        // Defaults apply, which means the setting the user turned *off* is back
        // on — precisely why this has to be visible rather than silent.
        assert_eq!(cfg, AppConfig::default());
        assert!(cfg.create_vss_before_repair);

        // The original bytes still exist under a quarantined name.
        let preserved = dir.corrupt_copies();
        assert_eq!(preserved.len(), 1, "expected exactly one quarantined file");
        assert!(
            std::fs::read_to_string(&preserved[0])
                .unwrap()
                .contains("create_vss_before_repair")
        );
        // And the unusable file is gone from the live path, so the next save
        // writes a clean config rather than appending to wreckage.
        assert!(!dir.config().exists());
    }

    /// The background scan or a `--scan` meets the damaged file before the
    /// window does. It moved the file aside, and the window then saw a first
    /// run: defaults, an empty archive, and no word about it.
    #[test]
    fn a_run_without_a_window_leaves_a_damaged_file_for_the_window() {
        let dir = TempDir::new("left_in_place");
        std::fs::write(dir.config(), r#"{"helper_enabled": true"#).unwrap();

        let (cfg, status) = AppConfig::read_from(&dir.config());
        assert!(
            matches!(status, ConfigStatus::LeftInPlace { .. }),
            "{status:?}"
        );
        assert!(status.warning().unwrap().contains("left as it is"));
        assert_eq!(cfg, AppConfig::default());
        assert!(dir.config().exists());
        assert!(dir.corrupt_copies().is_empty());

        // The window, started afterwards, still finds it and says so.
        let (_, status) = AppConfig::load_from(&dir.config());
        assert!(matches!(
            status,
            ConfigStatus::Corrupt {
                quarantined: Some(_),
                ..
            }
        ));
        assert!(status.warning().is_some());

        // A file that is fine, and none at all, read as they load.
        let dir = TempDir::new("left_in_place_fine");
        assert_eq!(AppConfig::read_from(&dir.config()).1, ConfigStatus::Missing);
        AppConfig::default().save_to(&dir.config()).unwrap();
        assert_eq!(AppConfig::read_from(&dir.config()).1, ConfigStatus::Loaded);
    }

    /// What PowerShell 5.1 writes with `Set-Content -Encoding UTF8`.
    #[test]
    fn a_byte_order_mark_is_not_corruption() {
        let dir = TempDir::new("bom");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(br#"{"create_vss_before_repair": false}"#);
        std::fs::write(dir.config(), bytes).unwrap();

        let (cfg, status) = AppConfig::load_from(&dir.config());

        assert_eq!(status, ConfigStatus::Loaded);
        assert!(!cfg.create_vss_before_repair);
        assert!(dir.corrupt_copies().is_empty());
    }

    #[test]
    fn truncated_file_is_treated_as_corrupt() {
        let dir = TempDir::new("truncated");
        // What a crash mid-write leaves behind.
        std::fs::write(dir.config(), "").unwrap();

        let (cfg, status) = AppConfig::load_from(&dir.config());

        assert!(status.is_corrupt());
        assert_eq!(cfg, AppConfig::default());
        assert_eq!(dir.corrupt_copies().len(), 1);
    }

    #[test]
    fn quarantine_does_not_clobber_an_earlier_quarantine() {
        let dir = TempDir::new("twice");

        std::fs::write(dir.config(), "first broken").unwrap();
        let (_, first) = AppConfig::load_from(&dir.config());
        assert!(first.is_corrupt());

        std::fs::write(dir.config(), "second broken").unwrap();
        let (_, second) = AppConfig::load_from(&dir.config());
        assert!(second.is_corrupt());

        // Both failures happen inside the same second, so the collision
        // counter is what keeps the first one from being overwritten.
        let preserved = dir.corrupt_copies();
        assert_eq!(preserved.len(), 2);
        let contents: Vec<String> = preserved
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .collect();
        assert!(contents.contains(&"first broken".to_string()));
        assert!(contents.contains(&"second broken".to_string()));
    }

    #[test]
    fn save_leaves_no_temp_file_behind() {
        let dir = TempDir::new("atomic");
        AppConfig::default().save_to(&dir.config()).unwrap();

        let leftovers: Vec<PathBuf> = std::fs::read_dir(&dir.path)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file left behind: {:?}",
            leftovers
        );
    }

    #[test]
    fn save_replaces_an_existing_config_without_a_partial_window() {
        let dir = TempDir::new("replace");
        std::fs::write(dir.config(), r#"{"temp_clean_threshold_mb": 999}"#).unwrap();

        let cfg = AppConfig {
            temp_clean_threshold_mb: 4242,
            ..Default::default()
        };
        cfg.save_to(&dir.config()).unwrap();

        let (loaded, status) = AppConfig::load_from(&dir.config());
        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(loaded.temp_clean_threshold_mb, 4242);
    }

    #[test]
    fn partial_json_still_loads_cleanly() {
        // Distinct from corruption: a config written by an older version is
        // valid JSON with fields missing, and must not be quarantined.
        let dir = TempDir::new("partial");
        std::fs::write(dir.config(), r#"{"max_event_log_hours": 48}"#).unwrap();

        let (cfg, status) = AppConfig::load_from(&dir.config());
        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(cfg.max_event_log_hours, 48);
        assert_eq!(cfg.temp_clean_threshold_mb, 500);
        assert!(dir.corrupt_copies().is_empty());
    }

    #[test]
    fn test_default_config() {
        let cfg = AppConfig::default();
        assert!(cfg.create_vss_before_repair);
        assert!(cfg.auto_restart_services);
        assert!(cfg.auto_backup_registry);
        assert!(cfg.check_for_updates);
        assert!(!cfg.verbose_logging);
        assert_eq!(cfg.max_event_log_hours, 24);
        assert_eq!(cfg.temp_clean_threshold_mb, 500);
        assert_eq!(cfg.theme, ThemePreference::System);
    }

    #[test]
    fn theme_preference_defaults_and_round_trips_through_disk() {
        assert_eq!(ThemePreference::default(), ThemePreference::System);

        // Config written before `theme` existed loads as `System`.
        let older: AppConfig = serde_json::from_str(r#"{"check_for_updates": true}"#).unwrap();
        assert_eq!(older.theme, ThemePreference::System);

        let dir = TempDir::new("theme");
        for (index, pref) in ThemePreference::ALL.into_iter().enumerate() {
            assert_eq!(pref.index(), index);
            assert_eq!(ThemePreference::from_index(index), Some(pref));
            assert!(!pref.label().is_empty());

            let cfg = AppConfig {
                theme: pref,
                ..Default::default()
            };
            cfg.save_to(&dir.config()).unwrap();
            let (loaded, status) = AppConfig::load_from(&dir.config());
            assert_eq!(status, ConfigStatus::Loaded);
            assert_eq!(loaded.theme, pref);
        }
        assert_eq!(ThemePreference::from_index(3), None);
        assert_eq!(ThemePreference::System.next(), ThemePreference::Light);
        assert_eq!(ThemePreference::Light.next(), ThemePreference::Dark);
        assert_eq!(ThemePreference::Dark.next(), ThemePreference::System);
    }

    #[test]
    fn test_partial_config_keeps_defaults() {
        // Empty JSON and older configs missing newer fields must load with defaults,
        // and unknown future fields must be ignored cleanly.
        let empty: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, AppConfig::default());

        let cfg: AppConfig = serde_json::from_str(
            r#"{"temp_clean_threshold_mb": 1234, "future_unknown_flag": true}"#,
        )
        .unwrap();
        assert_eq!(cfg.temp_clean_threshold_mb, 1234);
        assert_eq!(cfg.max_event_log_hours, 24);
        assert!(cfg.create_vss_before_repair);
        assert!(cfg.check_for_updates);
        assert!(!cfg.verbose_logging);
    }

    #[test]
    fn test_config_roundtrip() {
        let mut cfg = AppConfig::default();
        cfg.toggle_setting(0);
        cfg.toggle_setting(3);
        cfg.toggle_setting(6);
        cfg.adjust_setting(4, true);
        let json = serde_json::to_string(&cfg).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, restored);
        assert!(!restored.create_vss_before_repair);
        assert!(!restored.check_for_updates);
        assert!(restored.verbose_logging);
        assert_eq!(restored.temp_clean_threshold_mb, 600);
    }

    /// Nobody shares usage data without having said so: not a new user, and
    /// not one whose config was written before the question existed.
    #[test]
    fn usage_data_is_off_until_it_is_switched_on() {
        assert!(!AppConfig::default().share_usage_data);
        let older: AppConfig = serde_json::from_str(r#"{"check_for_updates": true}"#).unwrap();
        assert!(!older.share_usage_data);

        let mut cfg = AppConfig::default();
        assert!(cfg.toggle_setting(AppConfig::USAGE_DATA_SETTING));
        assert!(cfg.share_usage_data);
        assert_eq!(
            cfg.setting_row(AppConfig::USAGE_DATA_SETTING).unwrap().1,
            "ON"
        );
        let json = serde_json::to_string(&cfg).unwrap();
        let restored: AppConfig = serde_json::from_str(&json).unwrap();
        assert!(
            restored.share_usage_data,
            "and the choice survives a restart"
        );
    }

    /// Easy mode is where a first start lands, and so does a config written
    /// before the two modes existed.
    #[test]
    fn a_new_or_older_config_opens_in_easy_mode() {
        assert!(!AppConfig::default().advanced_mode);
        let older: AppConfig = serde_json::from_str(r#"{"autostart": true}"#).unwrap();
        assert!(!older.advanced_mode);
        let chosen: AppConfig = serde_json::from_str(r#"{"advanced_mode": true}"#).unwrap();
        assert!(chosen.advanced_mode, "and the choice survives a restart");
    }

    #[test]
    fn test_every_setting_index_is_described() {
        let cfg = AppConfig::default();
        for i in 0..AppConfig::SETTING_COUNT {
            assert!(cfg.setting_row(i).is_some(), "setting {} has no label", i);
        }
        assert!(cfg.setting_row(AppConfig::SETTING_COUNT).is_none());
    }

    #[test]
    fn test_numeric_settings_have_floors() {
        let mut cfg = AppConfig::default();
        for _ in 0..50 {
            cfg.adjust_setting(4, false);
            cfg.adjust_setting(5, false);
        }
        assert_eq!(cfg.temp_clean_threshold_mb, 100);
        assert_eq!(cfg.max_event_log_hours, 1);
    }

    #[test]
    fn test_toggle_update_setting() {
        let mut cfg = AppConfig::default();
        assert!(cfg.check_for_updates);
        assert!(cfg.toggle_setting(3));
        assert!(!cfg.check_for_updates);
        assert!(cfg.toggle_setting(3));
        assert!(cfg.check_for_updates);

        // Adjusting a boolean setting delegates to toggle, and out-of-bounds indices return false.
        assert!(cfg.adjust_setting(3, false));
        assert!(!cfg.check_for_updates);
        assert!(cfg.adjust_setting(3, true));
        assert!(cfg.check_for_updates);
        assert!(!cfg.toggle_setting(AppConfig::SETTING_COUNT));
        assert!(!cfg.toggle_setting(99));
        assert!(!cfg.adjust_setting(AppConfig::SETTING_COUNT, true));
        assert!(!cfg.adjust_setting(usize::MAX, false));
    }

    #[test]
    fn test_toggle_verbose_logging_setting() {
        let mut cfg = AppConfig::default();
        assert!(!cfg.verbose_logging);
        assert!(cfg.toggle_setting(6));
        assert!(cfg.verbose_logging);
        assert_eq!(cfg.setting_row(6).unwrap().1, "ON");
        assert!(cfg.toggle_setting(6));
        assert!(!cfg.verbose_logging);
        assert_eq!(cfg.setting_row(6).unwrap().1, "OFF");
    }

    #[test]
    fn test_helper_settings() {
        let mut cfg = AppConfig::default();
        assert!(!cfg.helper_enabled);
        assert_eq!(cfg.helper_frequency_hours, 24);

        assert!(cfg.toggle_setting(7));
        assert!(cfg.helper_enabled);
        assert_eq!(cfg.setting_row(7).unwrap().1, "ON");

        assert!(cfg.adjust_setting(8, true));
        assert_eq!(
            cfg.helper_frequency_hours, 48,
            "past a day the step is a day"
        );
        assert_eq!(cfg.setting_row(8).unwrap().1, "48 h");

        assert!(cfg.adjust_setting(8, false));
        assert!(cfg.adjust_setting(8, false));
        assert_eq!(cfg.helper_frequency_hours, 18);

        for _ in 0..20 {
            cfg.adjust_setting(8, false);
        }
        assert_eq!(cfg.helper_frequency_hours, 1);
    }

    #[test]
    fn test_adjust_setting_does_not_overflow_max_values() {
        let mut cfg = AppConfig {
            temp_clean_threshold_mb: u64::MAX,
            max_event_log_hours: u32::MAX,
            ..Default::default()
        };
        assert!(cfg.adjust_setting(4, true));
        assert_eq!(cfg.temp_clean_threshold_mb, 100_000);
        assert!(cfg.adjust_setting(5, true));
        assert_eq!(cfg.max_event_log_hours, 720);

        let dir = TempDir::new("clamp_load");
        std::fs::write(
            dir.config(),
            format!(
                r#"{{"temp_clean_threshold_mb": {}, "max_event_log_hours": {}, "helper_frequency_hours": 0}}"#,
                u64::MAX,
                u32::MAX
            ),
        )
        .unwrap();
        let (loaded, status) = AppConfig::load_from(&dir.config());
        assert_eq!(status, ConfigStatus::Loaded);
        assert_eq!(loaded.temp_clean_threshold_mb, 100_000);
        assert_eq!(loaded.max_event_log_hours, 720);
        assert_eq!(loaded.helper_frequency_hours, 1);
    }

    #[test]
    fn setting_id_indices_and_typed_methods_match_all_ten_settings() {
        assert_eq!(SettingId::ALL.len(), AppConfig::SETTING_COUNT);
        for (expected_idx, id) in SettingId::ALL.into_iter().enumerate() {
            assert_eq!(id.index(), expected_idx);
            assert_eq!(SettingId::from_index(expected_idx), Some(id));
        }
        assert_eq!(SettingId::from_index(SettingId::ALL.len()), None);
        assert_eq!(
            SettingId::ShareUsageData.index(),
            AppConfig::USAGE_DATA_SETTING
        );

        let mut cfg = AppConfig::default();
        for id in SettingId::ALL {
            assert_eq!(cfg.setting_row(id.index()), Some(cfg.describe_id(id)));
            if id.is_numeric() {
                assert!(!cfg.toggle_id(id));
                assert!(cfg.adjust_id(id, true));
            } else {
                assert!(cfg.toggle_id(id));
                assert!(cfg.toggle_id(id));
            }
        }
    }

    #[test]
    fn prerelease_setting_defaults_by_version_and_is_disabled_when_updates_are_off() {
        assert!(is_prerelease_version("1.0.0-pre.1"));
        assert!(is_prerelease_version("0.20.0-rc.1"));
        assert!(!is_prerelease_version("1.0.0"));
        assert!(!is_prerelease_version("0.19.0"));

        let mut cfg = AppConfig::default();
        assert_eq!(cfg.check_for_prereleases, is_prerelease_build());
        assert!(cfg.is_setting_enabled(SettingId::CheckForPrereleases));

        // Turning off automatic update checks disables toggling pre-releases.
        cfg.check_for_updates = false;
        assert!(!cfg.is_setting_enabled(SettingId::CheckForPrereleases));
        let before = cfg.check_for_prereleases;
        assert!(!cfg.toggle_id(SettingId::CheckForPrereleases));
        assert!(!cfg.adjust_id(SettingId::CheckForPrereleases, true));
        assert_eq!(cfg.check_for_prereleases, before);

        // Turning automatic update checks back on re-enables toggling pre-releases.
        cfg.check_for_updates = true;
        assert!(cfg.is_setting_enabled(SettingId::CheckForPrereleases));
        assert!(cfg.toggle_id(SettingId::CheckForPrereleases));
        assert_eq!(cfg.check_for_prereleases, !before);

        // Older config files without `check_for_prereleases` deserialize cleanly.
        let older: AppConfig = serde_json::from_str(r#"{"check_for_updates": true}"#).unwrap();
        assert_eq!(older.check_for_prereleases, is_prerelease_build());
    }

    #[cfg(windows)]
    #[test]
    fn load_from_refuses_to_quarantine_config_behind_junction() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let base = crate::utils::test_tmp::TempDir::new("config_junction_quarantine");
        let target = base.path().join("target_service");
        std::fs::create_dir_all(&target).unwrap();
        let victim = target.join(CONFIG_FILE_NAME);
        std::fs::write(&victim, "[1, 2, 3]").unwrap();

        let junction = base.path().join("WinMedic");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed");

        let (_cfg, status) = AppConfig::load_from(&junction.join(CONFIG_FILE_NAME));
        assert!(
            matches!(
                status,
                ConfigStatus::Corrupt {
                    quarantined: None,
                    ..
                }
            ),
            "junction config must not be quarantined: {status:?}"
        );
        assert!(
            victim.exists(),
            "victim config.json behind junction must remain untouched"
        );
        let _ = std::fs::remove_dir(&junction);
    }

    #[test]
    fn config_path_lives_under_program_data_and_oversized_file_is_rejected() {
        assert_eq!(
            AppConfig::config_path(),
            crate::utils::known_folders::app_data_dir().join(CONFIG_FILE_NAME)
        );

        let base = crate::utils::test_tmp::TempDir::new("config_oversized");
        let path = base.join(CONFIG_FILE_NAME);
        let huge = vec![b' '; (MAX_CONFIG_BYTES as usize) + 64];
        std::fs::write(&path, huge).unwrap();

        let (_cfg, status) = AppConfig::read_from(&path);
        assert!(
            matches!(status, ConfigStatus::LeftInPlace { ref error } if error.contains("exceeds")),
            "oversized config must fail cleanly: {status:?}"
        );
        assert!(path.exists(), "read_from must leave file in place");

        let (_cfg, load_status) = AppConfig::load_from(&path);
        assert!(
            matches!(
                load_status,
                ConfigStatus::Corrupt {
                    quarantined: Some(_),
                    ..
                }
            ),
            "oversized plain config should be quarantined on load_from: {load_status:?}"
        );
    }
}
