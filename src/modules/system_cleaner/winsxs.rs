//! WinSxS component store DISM analysis parsing, timing, and persistence constants.

use crate::modules::DISM_NO_RESTART;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

/// Parsed results from `dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WinSxSAnalysis {
    pub cleanup_recommended: bool,
    /// Parsed count of reclaimable packages (`0` when absent or zero — check
    /// [`Self::parsed_reclaimable_packages`] to distinguish `Some(0)` from
    /// unparseable DISM output).
    pub reclaimable_packages: u32,
    /// `Some(n)` when DISM's reclaimable-packages line was parsed; `None` when
    /// the output did not contain a parseable package count (e.g. unexpected or
    /// unrecognised locale output).
    pub parsed_reclaimable_packages: Option<u32>,
    pub reported_size: Option<String>,
    pub backups_size: Option<String>,
    pub cache_size: Option<String>,
}

/// Read the component store without changing it.
///
/// `/English` is not cosmetic. DISM prints in the Windows display language, so
/// without it the parser would need the labels of every language Windows ships
/// in. Pinning the output language leaves it one set to know, whatever locale
/// it runs on. The German labels below stay as a fallback for a DISM build that
/// ignores the switch. [`DISM_NO_RESTART`]: while an update waits for a
/// restart, the analysis asks for one.
pub(super) const DISM_ANALYZE_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/AnalyzeComponentStore",
    "/English",
];

/// How long the analysis above may take before it is given up.
pub(super) const DISM_ANALYZE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// How long a WinSxS package count during a repair may take before it is
/// skipped.
///
/// The cleanup itself (`StartComponentCleanup`) has already finished when the
/// post-cleanup recount runs, and the scan's count is reused when it is fresh.
/// On a PC where `AnalyzeComponentStore` takes 10+ minutes, blocking the
/// repair for another 15 minutes just to count leftover packages makes the
/// finished repair look hung; three minutes is enough for normal PCs and lets
/// slow ones finish cleanly without discarding the completed cleanup.
pub(super) const DISM_VERIFY_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// Shown when DISM exited 0/3010 but its output could not be parsed.
pub(super) const WINSXS_UNPARSEABLE_NOT_CHECKED: &str =
    "The component store was not checked: DISM's analysis output could not be read.";

/// The sentence the window shows after a scan whose analysis did not finish.
pub(super) fn store_not_checked(reason: &str, limit: Duration) -> String {
    if crate::utils::cmd::is_timeout(reason) {
        format!(
            "The component store was not checked: DISM's analysis took longer than {} minutes.",
            limit.as_secs() / 60
        )
    } else {
        "The component store was not checked: DISM's analysis did not finish.".to_string()
    }
}

/// Remove the superseded packages the analysis above counted.
pub(super) const DISM_CLEANUP_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/StartComponentCleanup",
    "/English",
];

/// How many reclaimable packages the last `StartComponentCleanup` left, as a
/// decimal number, in `CleanerPaths::data_dir`.
pub const WINSXS_PACKAGES_LEFT_FILE: &str = "winsxs_packages_left.txt";

/// Where the cleaner remembers how many seconds the last finished component
/// store analysis took: one decimal number, in `CleanerPaths::data_dir`.
pub const WINSXS_ANALYSIS_SECONDS_FILE: &str = "winsxs_analysis_seconds.txt";

/// Where the cleaner keeps the short-term cached result of the last finished
/// `DISM /AnalyzeComponentStore` together with the CBS store-state markers,
/// in `CleanerPaths::data_dir` (#279).
pub const WINSXS_ANALYSIS_CACHE_FILE: &str = "winsxs_analysis_cache.json";

/// Conservative upper bound for reusing a cached WinSxS analysis while the
/// long-term CBS marker captures in #279 are still pending. Keeping the TTL
/// at 24 hours prevents stale results across Windows' 30-day superseded-package
/// ageing window while still avoiding repeated multi-minute scans on the same day.
pub const WINSXS_CACHE_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Schema version for [`CachedWinSxSAnalysis`].
const WINSXS_CACHE_VERSION: u32 = 1;

const CBS_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";
const CBS_PACKAGES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
const CBS_REBOOT_PENDING_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
const CBS_REBOOT_IN_PROGRESS_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress";
const CBS_PACKAGES_PENDING_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending";
const CBS_SESSIONS_PENDING_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\SessionsPending";
const WU_REBOOT_REQUIRED_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";

/// Snapshot of the Windows Component Based Servicing (CBS) registry markers
/// used to decide whether a cached [`WinSxSAnalysis`] is still valid (#279).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStoreState {
    /// `HKLM\...\Component Based Servicing\LastModified_UTC`
    /// (e.g. `"2026/12/13/09:38:48"`).
    pub last_modified_utc: String,
    /// Number of subkeys under `Component Based Servicing\Packages`.
    pub packages_subkeys: u32,
    /// Last-write FILETIME (100-ns ticks since 1601-01-01 UTC) of
    /// `Component Based Servicing\Packages`.
    pub packages_last_write_ft: u64,
    /// Whether any servicing or Windows Update pending-reboot signal is active.
    /// While true, cached analyses are neither written nor reused.
    pub pending_servicing: bool,
}

impl ComponentStoreState {
    /// Whether this snapshot is complete and quiet enough to cache against.
    pub fn is_cacheable(&self) -> bool {
        !self.pending_servicing && !self.last_modified_utc.trim().is_empty()
    }
}

/// Persisted short-term cache entry for `DISM /AnalyzeComponentStore` (#279).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedWinSxSAnalysis {
    pub version: u32,
    /// UTC Unix timestamp (seconds) when the DISM analysis finished.
    pub captured_at_unix: i64,
    pub state: ComponentStoreState,
    pub analysis: WinSxSAnalysis,
}

impl CachedWinSxSAnalysis {
    pub fn new(
        captured_at_unix: i64,
        state: ComponentStoreState,
        analysis: WinSxSAnalysis,
    ) -> Self {
        Self {
            version: WINSXS_CACHE_VERSION,
            captured_at_unix,
            state,
            analysis,
        }
    }

    /// Return the cached analysis if and only if the schema matches, both
    /// snapshots are cacheable and identical, the entry is within `max_age`
    /// (and not from the future), and a package count was parsed.
    pub fn reusable_for(
        &self,
        current: &ComponentStoreState,
        now_unix: i64,
        max_age: Duration,
    ) -> Option<&WinSxSAnalysis> {
        if self.version != WINSXS_CACHE_VERSION {
            return None;
        }
        if !current.is_cacheable() || !self.state.is_cacheable() || self.state != *current {
            return None;
        }
        let age = now_unix.checked_sub(self.captured_at_unix)?;
        if age < 0 || (age as u64) > max_age.as_secs() {
            return None;
        }
        self.analysis.parsed_reclaimable_packages?;
        Some(&self.analysis)
    }
}

/// Whether `subkey` under `root` exists and holds at least one entry (or
/// refused to be counted, which is treated conservatively as non-empty).
fn key_is_non_empty(root: &RegKey, subkey: &str) -> bool {
    match root.open_subkey_with_flags(subkey, KEY_READ) {
        Ok(key) => match key.query_info() {
            Ok(info) => info.sub_keys + info.values > 0,
            Err(_) => true,
        },
        Err(_) => false,
    }
}

/// Read [`ComponentStoreState`] from an arbitrary registry root (the live
/// `HKEY_LOCAL_MACHINE` in production, or a temporary app-key hive in tests).
///
/// Returns `None` if `LastModified_UTC` or `Packages` metadata cannot be read:
/// missing markers always fall back to running DISM.
pub(crate) fn read_component_store_state_from_root(root: &RegKey) -> Option<ComponentStoreState> {
    let cbs = root.open_subkey_with_flags(CBS_KEY, KEY_READ).ok()?;
    let last_modified_utc: String = cbs.get_value("LastModified_UTC").ok()?;
    if last_modified_utc.trim().is_empty() {
        return None;
    }

    let packages = root
        .open_subkey_with_flags(CBS_PACKAGES_KEY, KEY_READ)
        .ok()?;
    let info = packages.query_info().ok()?;
    let packages_last_write_ft = (u64::from(info.last_write_time.dwHighDateTime) << 32)
        | u64::from(info.last_write_time.dwLowDateTime);

    let sessions_exclusive = root
        .open_subkey_with_flags(CBS_SESSIONS_PENDING_KEY, KEY_READ)
        .ok()
        .and_then(|key| key.get_value::<u32, _>("Exclusive").ok())
        .is_some_and(|v| v != 0);

    let pending_servicing = key_is_non_empty(root, CBS_REBOOT_PENDING_KEY)
        || root
            .open_subkey_with_flags(CBS_REBOOT_IN_PROGRESS_KEY, KEY_READ)
            .is_ok()
        || key_is_non_empty(root, CBS_PACKAGES_PENDING_KEY)
        || sessions_exclusive
        || root
            .open_subkey_with_flags(WU_REBOOT_REQUIRED_KEY, KEY_READ)
            .is_ok();

    Some(ComponentStoreState {
        last_modified_utc,
        packages_subkeys: info.sub_keys,
        packages_last_write_ft,
        pending_servicing,
    })
}

/// Read the live Windows Component Based Servicing markers from `HKLM`.
pub fn read_live_component_store_state() -> Option<ComponentStoreState> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    read_component_store_state_from_root(&hklm)
}

/// The guess while nothing is remembered: the two minutes the step text
/// promised until #328.
pub(super) const ANALYSIS_EXPECTED_DEFAULT: Duration = Duration::from_secs(120);

/// Where the cleaner's bar stands when the analysis starts: everything
/// before it takes seconds.
pub(super) const ANALYSIS_STARTS_AT: u8 = 10;
/// Where the bar waits for an analysis that takes longer than expected.
pub(super) const ANALYSIS_WAITS_AT: u8 = 95;

/// The cleaner's bar after `elapsed` of an analysis expected to take
/// `expected`: by the clock from [`ANALYSIS_STARTS_AT`] to
/// [`ANALYSIS_WAITS_AT`], where it stays until DISM is through.
pub(super) fn analysis_percent(elapsed: Duration, expected: Duration) -> u8 {
    let done = (elapsed.as_secs_f64() / expected.as_secs_f64().max(1.0)).min(1.0);
    let range = f64::from(ANALYSIS_WAITS_AT - ANALYSIS_STARTS_AT);
    ANALYSIS_STARTS_AT + (done * range) as u8
}

/// "4m 52s", for the step text.
pub(super) fn minutes_and_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

/// Parse DISM `/AnalyzeComponentStore` output supporting English and German outputs.
pub fn parse_winsxs_analysis(output: &str) -> WinSxSAnalysis {
    let mut analysis = WinSxSAnalysis::default();

    for line in output.lines() {
        let lower = line.to_lowercase();
        let trimmed = lower.trim();

        if trimmed.contains("cleanup recommended")
            || trimmed.contains("bereinigung des komponentenspeichers empfohlen")
        {
            if let Some((_, val)) = line.split_once(':') {
                let v = val.trim().to_lowercase();
                if v == "yes" || v == "ja" || v == "true" || v == "1" {
                    analysis.cleanup_recommended = true;
                }
            }
        } else if trimmed.contains("reclaimable packages")
            || trimmed.contains("wiederverwendbaren pakete")
        {
            if let Some((_, val)) = line.split_once(':') {
                let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(num) = digits.parse::<u32>() {
                    analysis.reclaimable_packages = num;
                    analysis.parsed_reclaimable_packages = Some(num);
                }
            }
        } else if trimmed.contains("explorer reported size") || trimmed.contains("laut explorer") {
            if let Some((_, val)) = line.split_once(':') {
                analysis.reported_size = Some(val.trim().to_string());
            }
        } else if trimmed.contains("backups and disabled features")
            || trimmed.contains("sicherungen und deaktivierte features")
        {
            if let Some((_, val)) = line.split_once(':') {
                analysis.backups_size = Some(val.trim().to_string());
            }
        } else if (trimmed.contains("cache and temporary data")
            || trimmed.contains("cache und temporäre daten"))
            && let Some((_, val)) = line.split_once(':')
        {
            analysis.cache_size = Some(val.trim().to_string());
        }
    }

    analysis
}
