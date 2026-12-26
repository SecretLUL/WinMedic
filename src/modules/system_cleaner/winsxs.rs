//! WinSxS component store DISM analysis parsing, timing, and cache constants.

use crate::modules::DISM_NO_RESTART;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

/// Parsed results from `dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WinSxSAnalysis {
    pub cleanup_recommended: bool,
    pub reclaimable_packages: u32,
    /// `None` when DISM output lacked a parseable package count.
    pub parsed_reclaimable_packages: Option<u32>,
    pub reported_size: Option<String>,
    pub backups_size: Option<String>,
    pub cache_size: Option<String>,
}

/// `/English` pins DISM's output language; German labels remain as fallback.
pub(super) const DISM_ANALYZE_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/AnalyzeComponentStore",
    "/English",
];
pub(super) const DISM_CLEANUP_ARGS: &[&str] = &[
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/StartComponentCleanup",
    "/English",
];

pub(super) const DISM_ANALYZE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Shorter recount limit so a finished cleanup never looks hung waiting on DISM.
pub(super) const DISM_VERIFY_TIMEOUT: Duration = Duration::from_secs(3 * 60);
pub(super) const ANALYSIS_EXPECTED_DEFAULT: Duration = Duration::from_secs(120);
pub(super) const ANALYSIS_STARTS_AT: u8 = 10;
pub(super) const ANALYSIS_WAITS_AT: u8 = 95;

pub(super) const WINSXS_UNPARSEABLE_NOT_CHECKED: &str =
    "The component store was not checked: DISM's analysis output could not be read.";

pub const WINSXS_PACKAGES_LEFT_FILE: &str = "winsxs_packages_left.txt";
pub const WINSXS_ANALYSIS_SECONDS_FILE: &str = "winsxs_analysis_seconds.txt";
pub const WINSXS_ANALYSIS_CACHE_FILE: &str = "winsxs_analysis_cache.json";
/// Conservative 24h TTL to avoid stale results across servicing windows.
pub const WINSXS_CACHE_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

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

/// Snapshot of CBS registry markers validating a cached [`WinSxSAnalysis`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStoreState {
    pub last_modified_utc: String,
    pub packages_subkeys: u32,
    pub packages_last_write_ft: u64,
    pub pending_servicing: bool,
}

impl ComponentStoreState {
    pub fn is_cacheable(&self) -> bool {
        !self.pending_servicing && !self.last_modified_utc.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedWinSxSAnalysis {
    pub version: u32,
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

    pub fn reusable_for(
        &self,
        current: &ComponentStoreState,
        now_unix: i64,
        max_age: Duration,
    ) -> Option<&WinSxSAnalysis> {
        if self.version != WINSXS_CACHE_VERSION
            || !current.is_cacheable()
            || !self.state.is_cacheable()
            || self.state != *current
        {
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

fn key_is_non_empty(root: &RegKey, subkey: &str) -> bool {
    root.open_subkey_with_flags(subkey, KEY_READ)
        .is_ok_and(|key| {
            key.query_info()
                .map_or(true, |info| info.sub_keys + info.values > 0)
        })
}

/// Read CBS markers from `root`; returns `None` if required markers are missing.
pub(crate) fn read_component_store_state_from_root(root: &RegKey) -> Option<ComponentStoreState> {
    let cbs = root.open_subkey_with_flags(CBS_KEY, KEY_READ).ok()?;
    let last_modified_utc: String = cbs.get_value("LastModified_UTC").ok()?;
    if last_modified_utc.trim().is_empty() {
        return None;
    }
    let info = root
        .open_subkey_with_flags(CBS_PACKAGES_KEY, KEY_READ)
        .ok()?
        .query_info()
        .ok()?;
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

pub fn read_live_component_store_state() -> Option<ComponentStoreState> {
    read_component_store_state_from_root(&RegKey::predef(HKEY_LOCAL_MACHINE))
}

pub(super) fn analysis_percent(elapsed: Duration, expected: Duration) -> u8 {
    let done = (elapsed.as_secs_f64() / expected.as_secs_f64().max(1.0)).min(1.0);
    ANALYSIS_STARTS_AT + (done * f64::from(ANALYSIS_WAITS_AT - ANALYSIS_STARTS_AT)) as u8
}

pub(super) fn minutes_and_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

/// Parse DISM `/AnalyzeComponentStore` output (English and German labels).
pub fn parse_winsxs_analysis(output: &str) -> WinSxSAnalysis {
    let mut analysis = WinSxSAnalysis::default();
    for line in output.lines() {
        let Some((_, val)) = line.split_once(':') else {
            continue;
        };
        let trimmed = line.to_lowercase();
        let trimmed = trimmed.trim();
        let val = val.trim();
        if trimmed.contains("cleanup recommended")
            || trimmed.contains("bereinigung des komponentenspeichers empfohlen")
        {
            analysis.cleanup_recommended |=
                matches!(val.to_lowercase().as_str(), "yes" | "ja" | "true" | "1");
        } else if trimmed.contains("reclaimable packages")
            || trimmed.contains("wiederverwendbaren pakete")
        {
            let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(num) = digits.parse::<u32>() {
                analysis.reclaimable_packages = num;
                analysis.parsed_reclaimable_packages = Some(num);
            }
        } else if trimmed.contains("explorer reported size") || trimmed.contains("laut explorer") {
            analysis.reported_size = Some(val.to_string());
        } else if trimmed.contains("backups and disabled features")
            || trimmed.contains("sicherungen und deaktivierte features")
        {
            analysis.backups_size = Some(val.to_string());
        } else if trimmed.contains("cache and temporary data")
            || trimmed.contains("cache und temporäre daten")
        {
            analysis.cache_size = Some(val.to_string());
        }
    }
    analysis
}
