//! WinSxS component store DISM analysis parsing, timing, and persistence constants.

use crate::modules::DISM_NO_RESTART;
use std::time::Duration;

/// Parsed results from `dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
