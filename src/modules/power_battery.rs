//! Modern Standby (S0ix) wake-loop diagnostics, active `powercfg /requests`
//! sleep blockers, and laptop battery wear health checks.
//!
//! All findings produced by this module are calm, actionable `with_advice_only()`
//! diagnostics with [`BY_HAND`] steps — WinMedic does not blindly disable wake
//! devices, force-override driver power requests, or alter battery firmware.
//!
//! Language-neutral design:
//! - Event logs (`Microsoft-Windows-Power-Troubleshooter` Event `1`,
//!   `Microsoft-Windows-Kernel-Power` Events `506`/`507`) are queried as XML
//!   (`wevtutil qe ... /f:xml`) and parsed via `utils::event_xml`.
//! - `powercfg /requests` recognizes English ALL-CAPS section headers
//!   (`DISPLAY:`, `SYSTEM:`, `AWAYMODE:`, `EXECUTION:`, `PERFBOOST:`,
//!   `ACTIVELOCKSCREEN:`), German `AUSFÜHRUNG:` (`de-DE\powercfg.exe.mui` ID
//!   1449), and invariant bracketed caller tags (`[DRIVER]`, `[PROCESS]`,
//!   `[SERVICE]`, `[LEGACY KERNEL CALLER]`), resetting the active section on
//!   any unrecognized header so localized sections never leak into the previous
//!   section and never matching localized empty-section strings (`None.` /
//!   `Keine.`).
//! - Laptop battery capacity (`root\WMI` `BatteryStaticData` vs.
//!   `BatteryFullChargedCapacity` + `Win32_Battery`) is queried via PowerShell
//!   CIM JSON. Desktops and VMs with no battery skip cleanly with zero findings
//!   and zero `Unchecked` notes.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, logged_at, read_events, system_log_query};
use chrono::{DateTime, Local, TimeDelta, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Finding ID for recurring aborted/short Modern Standby (S0ix) sleep sessions
/// or rapid wake loops.
pub const MODERN_STANDBY_WAKE_LOOP_ID: &str = "power_modern_standby_wake_loop";

/// Finding ID for active `powercfg /requests` callers blocking sleep/display off.
pub const SLEEP_REQUESTS_ACTIVE_ID: &str = "power_sleep_requests_active";

/// Finding ID for worn or WMI-degraded laptop batteries.
pub const BATTERY_WEAR_ID: &str = "power_battery_wear";

pub const POWER_TROUBLESHOOTER_PROVIDER: &str = "Microsoft-Windows-Power-Troubleshooter";
pub const KERNEL_POWER_PROVIDER: &str = "Microsoft-Windows-Kernel-Power";

/// Lookback window for Modern Standby and wake-loop event analysis (7 days).
pub const POWER_LOOKBACK_DAYS: u64 = 7;

/// Maximum duration (seconds) of a Modern Standby / sleep session considered
/// aborted or unexpectedly short.
pub const SHORT_SLEEP_MAX_SECS: i64 = 180;

/// Maximum duration (seconds) of a rapid sleep/wake cycle inside a wake-loop
/// burst (even if exit reason reports lid/HID input, e.g. faulty lid sensor or
/// phantom mouse wake).
pub const RAPID_BURST_SLEEP_MAX_SECS: i64 = 60;

/// Sliding time window (seconds) used to detect rapid wake-loop bursts.
pub const RAPID_BURST_WINDOW_SECS: i64 = 1800;

/// Minimum count of short/aborted sleep sessions required to raise a finding.
pub const MIN_WAKE_LOOP_EVENTS: usize = 3;

/// Battery wear percentage thresholds (advice-only).
pub const BATTERY_WEAR_WARNING_PERCENT: f64 = 40.0;
pub const BATTERY_WEAR_CRITICAL_PERCENT: f64 = 50.0;

/// Upper sanity cap on reported battery capacity in mWh (1,000 Wh) to ignore
/// bogus firmware sentinel values such as `0xFFFFFFFF`.
const MAX_SANE_CAPACITY_MWH: u64 = 1_000_000;

const POWER_TROUBLESHOOTER_NOT_CHECKED: &str = "Wake-source history (Power-Troubleshooter Event 1) was not checked: the System event log could not be read.";
const MODERN_STANDBY_NOT_CHECKED: &str = "Modern Standby sleep sessions (Kernel-Power Events 506/507) were not checked: the System event log could not be read.";
const POWER_REQUESTS_NOT_CHECKED: &str =
    "Active sleep blockers (powercfg /requests) were not checked: powercfg did not report them.";
const BATTERY_HEALTH_NOT_CHECKED: &str =
    "Laptop battery health was not checked: WMI battery information could not be queried.";

/// Language-neutral PowerShell CIM query for laptop battery health.
///
/// Queries `Win32_Battery` first: on desktops and VMs with zero batteries,
/// returns `has_battery = false` immediately so no `Unchecked` note or finding
/// is raised. When at least one battery is present, queries `root/WMI`
/// `BatteryStaticData` (`DesignedCapacity`) and `BatteryFullChargedCapacity`
/// (`FullChargedCapacity`) and pairs them by `InstanceName`.
pub const BATTERY_HEALTH_SCRIPT: &str = r#"try {
  $win32 = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop)
} catch {
  [PSCustomObject]@{ ok = $false; has_battery = $false; wmi_ok = $false; error = $_.Exception.Message; wmi_batteries = @(); win32_batteries = @() } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
if ($win32.Count -eq 0) {
  [PSCustomObject]@{ ok = $true; has_battery = $false; wmi_ok = $true; wmi_batteries = @(); win32_batteries = @() } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
$w32List = @($win32 | ForEach-Object {
  [PSCustomObject]@{
    device_id = [string]$_.DeviceID
    name = [string]$_.Name
    status = [string]$_.Status
    battery_status = if ($null -ne $_.BatteryStatus) { [uint16]$_.BatteryStatus } else { $null }
  }
})
$wmiOk = $false
$wmiList = @()
try {
  $staticData = @(Get-CimInstance -Namespace 'root/WMI' -ClassName BatteryStaticData -ErrorAction Stop)
  $fullData = @(Get-CimInstance -Namespace 'root/WMI' -ClassName BatteryFullChargedCapacity -ErrorAction Stop)
  $wmiOk = $true
  $fullByInst = @{}
  foreach ($f in $fullData) {
    if ($null -ne $f.InstanceName) {
      $fullByInst[$f.InstanceName.ToLowerInvariant()] = [uint64]$f.FullChargedCapacity
    }
  }
  foreach ($s in $staticData) {
    $inst = [string]$s.InstanceName
    $key = $inst.ToLowerInvariant()
    $fullCap = if ($fullByInst.ContainsKey($key)) { [uint64]$fullByInst[$key] } else { [uint64]0 }
    $wmiList += [PSCustomObject]@{
      instance = $inst
      designed_mwh = if ($null -ne $s.DesignedCapacity) { [uint64]$s.DesignedCapacity } else { [uint64]0 }
      full_charged_mwh = $fullCap
    }
  }
} catch {}
[PSCustomObject]@{
  ok = $true
  has_battery = $true
  wmi_ok = $wmiOk
  wmi_batteries = $wmiList
  win32_batteries = $w32List
} | ConvertTo-Json -Depth 5 -Compress"#;

/// `wevtutil` arguments for `Microsoft-Windows-Power-Troubleshooter` Event `1`
/// over the last [`POWER_LOOKBACK_DAYS`] days, as XML.
pub fn power_troubleshooter_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{POWER_TROUBLESHOOTER_PROVIDER}'] and EventID=1"),
        POWER_LOOKBACK_DAYS * 86_400_000,
        100,
    )
}

/// `wevtutil` arguments for `Microsoft-Windows-Kernel-Power` Events `506` and
/// `507` (Modern Standby enter/exit) over the last [`POWER_LOOKBACK_DAYS`]
/// days, as XML.
pub fn modern_standby_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{KERNEL_POWER_PROVIDER}'] and (EventID=506 or EventID=507)"),
        POWER_LOOKBACK_DAYS * 86_400_000,
        200,
    )
}

/// Human-readable label for a numeric `Kernel-Power` Event `507` `Reason` code.
///
/// Mapped from the Windows ETW manifest `Pop:MapCsEnterExitReason`
/// (`Microsoft-Windows-Kernel-Power`). The raw numeric `code` is always
/// preserved in the returned string so unknown or build-specific codes remain
/// truthful.
pub fn modern_standby_exit_reason_label(code: u32) -> String {
    match code {
        0 => "Unknown (0)".to_string(),
        1 => "Power Button (1)".to_string(),
        2 => "Remote Connection (2)".to_string(),
        3 => "Monitor Power (SC_MONITORPOWER) (3)".to_string(),
        4 => "User Input (4)".to_string(),
        5 => "AC/DC Display Burst (5)".to_string(),
        6 => "User Display Burst (6)".to_string(),
        7 => "PoSetSystemState (7)".to_string(),
        8 => "SetThreadExecutionState (8)".to_string(),
        9 => "Full Wake (9)".to_string(),
        10 => "Session Unlock (10)".to_string(),
        11 => "Screen Off Request (11)".to_string(),
        12 => "Idle Timeout (12)".to_string(),
        13 => "Policy Change (13)".to_string(),
        14 => "Sleep Button (14)".to_string(),
        15 => "Lid (15)".to_string(),
        16 => "Battery Count Change (16)".to_string(),
        17 => "Grace Period (17)".to_string(),
        18 => "Graphics PnP Operation (18)".to_string(),
        19 => "Dynamic Partitioning (19)".to_string(),
        20 => "Sleep, Hibernate, or Shutdown (20)".to_string(),
        21 => "System Idle Timeout (21)".to_string(),
        22 => "Proximity Sensor (22)".to_string(),
        23 => "Thermal Standby (23)".to_string(),
        24 => "Resume PDC (24)".to_string(),
        25 => "Resume from Hibernate (25)".to_string(),
        26 => "Terminal Arrival/Departure (26)".to_string(),
        27 => "PDC Signal (27)".to_string(),
        28 => "AC/DC Display Burst Suppressed (28)".to_string(),
        29 => "Transition to System Sleep State S4/S5 (29)".to_string(),
        30 => "WinRT (30)".to_string(),
        31 => "Input Keyboard (31)".to_string(),
        32 => "Input Mouse (32)".to_string(),
        33 => "Input Touchpad (33)".to_string(),
        34 => "Input Pen (34)".to_string(),
        35 => "Input Accelerometer (35)".to_string(),
        36 => "Input HID Device (36)".to_string(),
        37 => "Input User Present (37)".to_string(),
        38 => "Input Session Switch (38)".to_string(),
        39 => "Input Initialization (39)".to_string(),
        40 => "PDC Signal: Windows Mobile Power Notification (40)".to_string(),
        41 => "PDC Signal: Windows Mobile Shell (41)".to_string(),
        42 => "PDC Signal: Hey Cortana (42)".to_string(),
        43 => "PDC Signal: Holographic Shell (43)".to_string(),
        44 => "Fingerprint (Windows Biometric Framework) (44)".to_string(),
        45 => "Directed DRIPS (45)".to_string(),
        46 => "Monitor Dim (46)".to_string(),
        47 => "Builtin Panel (47)".to_string(),
        48 => "Display Required Undim (48)".to_string(),
        49 => "Battery Count Change Suppressed (49)".to_string(),
        50 => "Transition From Sleep (50)".to_string(),
        51 => "Terminal Initialization (51)".to_string(),
        54 => "Input Touch (54)".to_string(),
        55 => "Austerity Battery Drain Budget Exceeded (55)".to_string(),
        other => format!("Exit Reason {other}"),
    }
}

/// Whether a `Kernel-Power` Event `507` numeric exit reason (`Pop:MapCsEnterExitReason`)
/// represents normal direct user interaction (power/sleep button, lid,
/// keyboard/mouse/touchpad/pen/HID/touch input, user present, or fingerprint).
pub fn is_user_standby_exit_reason(code: u32) -> bool {
    matches!(
        code,
        1 | 4 | 14 | 15 | 31 | 32 | 33 | 34 | 36 | 37 | 44 | 54
    )
}

/// A paired Modern Standby session (`Kernel-Power` 506 enter -> 507 exit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModernStandbySession {
    pub entered_at: DateTime<Utc>,
    pub exited_at: DateTime<Utc>,
    pub duration_secs: i64,
    pub exit_reason: Option<u32>,
}

/// Pair chronological `Kernel-Power` Event `506` (enter Modern Standby) and
/// `507` (exit Modern Standby) records into sessions.
pub fn pair_modern_standby_sessions(events: &[EventRecord]) -> Vec<ModernStandbySession> {
    let mut ordered: Vec<(DateTime<Utc>, &EventRecord)> = events
        .iter()
        .filter(|e| e.provider == KERNEL_POWER_PROVIDER && matches!(e.event_id, 506 | 507))
        .filter_map(|e| logged_at(e).map(|ts| (ts, e)))
        .collect();
    ordered.sort_by_key(|(ts, e)| (*ts, e.event_id));

    let mut sessions = Vec::new();
    let mut entered: Option<DateTime<Utc>> = None;
    for (ts, ev) in ordered {
        match ev.event_id {
            506 => {
                entered = Some(ts);
            }
            507 => {
                if let Some(start) = entered.take() {
                    let duration_secs = (ts - start).num_seconds();
                    if duration_secs >= 0 {
                        let exit_reason =
                            ev.data("Reason").and_then(|s| s.trim().parse::<u32>().ok());
                        sessions.push(ModernStandbySession {
                            entered_at: start,
                            exited_at: ts,
                            duration_secs,
                            exit_reason,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    sessions
}

/// One parsed `Microsoft-Windows-Power-Troubleshooter` Event `1` wake record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeRecord {
    pub sleep_time: Option<DateTime<Utc>>,
    pub wake_time: Option<DateTime<Utc>>,
    pub duration_secs: Option<i64>,
    pub wake_source_type: Option<u32>,
    pub wake_source_text: String,
    pub wake_timer_owner: Option<String>,
}

impl WakeRecord {
    pub fn source_label(&self) -> String {
        if let Some(owner) = self
            .wake_timer_owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("Wake Timer ({owner})");
        }
        let text = self.wake_source_text.trim();
        if !text.is_empty() && !text.eq_ignore_ascii_case("unknown") {
            return text.to_string();
        }
        // Mapped from the Windows ETW manifest `pots:mapWakeSource`
        // (`Microsoft-Windows-Power-Troubleshooter` Event 1).
        match self.wake_source_type {
            Some(0) => "Unknown wake source (type 0)".to_string(),
            Some(1) => "Power Button (type 1)".to_string(),
            Some(2) => "Sleep Button (type 2)".to_string(),
            Some(3) => "S4 Doze to Hibernate (type 3)".to_string(),
            Some(4) => "Predicted Presence User Return (type 4)".to_string(),
            Some(5) => "Device wake (type 5)".to_string(),
            Some(6) => "Wake Timer (type 6)".to_string(),
            Some(7) => "Wake Timer (Legacy Driver) (type 7)".to_string(),
            Some(8) => "Unknown, possibly timer (type 8)".to_string(),
            Some(other) => format!("Wake source type {other}"),
            None => "Unknown wake source".to_string(),
        }
    }

    fn is_user_button(&self) -> bool {
        matches!(self.wake_source_type, Some(1 | 2))
            && self
                .wake_timer_owner
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
    }
}

pub fn parse_power_troubleshooter_events(events: &[EventRecord]) -> Vec<WakeRecord> {
    events
        .iter()
        .filter(|e| e.provider == POWER_TROUBLESHOOTER_PROVIDER && e.event_id == 1)
        .map(|ev| {
            let sleep_time = ev
                .data("SleepTime")
                .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|t| t.with_timezone(&Utc));
            let wake_time = ev
                .data("WakeTime")
                .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|t| t.with_timezone(&Utc))
                .or_else(|| logged_at(ev));
            let duration_secs = match (sleep_time, wake_time) {
                (Some(s), Some(w)) => {
                    let secs = (w - s).num_seconds();
                    (secs >= 0).then_some(secs)
                }
                _ => None,
            };
            let wake_source_type = ev
                .data("WakeSourceType")
                .and_then(|s| s.trim().parse::<u32>().ok());
            let wake_source_text = ev
                .data("WakeSourceText")
                .unwrap_or_default()
                .trim()
                .to_string();
            let wake_timer_owner = ev
                .data("WakeTimerOwner")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            WakeRecord {
                sleep_time,
                wake_time,
                duration_secs,
                wake_source_type,
                wake_source_text,
                wake_timer_owner,
            }
        })
        .collect()
}

/// Return original slice indices of events participating in at least one rapid
/// burst of `min_count` or more events within `window_secs`, preserving
/// original slice order, or `None` when no rapid burst occurred.
fn rapid_burst_indices(
    items: &[(usize, DateTime<Utc>)],
    window_secs: i64,
    min_count: usize,
) -> Option<Vec<usize>> {
    if min_count == 0 || items.len() < min_count {
        return None;
    }
    let mut ordered = items.to_vec();
    ordered.sort_by_key(|&(idx, ts)| (ts, idx));

    let window = TimeDelta::seconds(window_secs);
    let mut in_burst = vec![false; ordered.len()];
    let mut has_burst = false;
    let mut left = 0usize;
    for right in 0..ordered.len() {
        while ordered[right].1 - ordered[left].1 > window {
            left += 1;
        }
        if right - left + 1 >= min_count {
            has_burst = true;
            in_burst[left..=right].fill(true);
        }
    }
    if !has_burst {
        return None;
    }
    let mut selected: Vec<usize> = ordered
        .into_iter()
        .zip(in_burst)
        .filter_map(|((orig_idx, _), keep)| keep.then_some(orig_idx))
        .collect();
    selected.sort_unstable();
    Some(selected)
}

/// Combine qualifying non-user events (when they meet `min_count`) with any
/// rapid-burst events, deduplicating overlapping events while preserving
/// original slice order.
fn merge_qualifying_indices(
    non_user_indices: &[usize],
    burst_indices: Option<&[usize]>,
    min_count: usize,
) -> Vec<usize> {
    let mut indices = Vec::new();
    if non_user_indices.len() >= min_count {
        indices.extend_from_slice(non_user_indices);
    }
    if let Some(burst) = burst_indices {
        indices.extend_from_slice(burst);
    }
    indices.sort_unstable();
    indices.dedup();
    indices
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WakeLoopSummary<'a> {
    standby_sessions: Vec<&'a ModernStandbySession>,
    wake_records: Vec<&'a WakeRecord>,
    exit_reason_counts: BTreeMap<String, usize>,
    wake_source_counts: BTreeMap<String, usize>,
    primary_cause: String,
    incident_count: usize,
    network_wake: bool,
}

fn summarize_wake_loops<'a>(
    sessions: &'a [ModernStandbySession],
    wakes: &'a [WakeRecord],
) -> Option<WakeLoopSummary<'a>> {
    // 1. Aborted / short Modern Standby sessions with non-user exit reasons.
    let aborted_standby_indices: Vec<usize> = sessions
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| {
            (s.duration_secs <= SHORT_SLEEP_MAX_SECS
                && s.exit_reason
                    .is_none_or(|r| !is_user_standby_exit_reason(r)))
            .then_some(idx)
        })
        .collect();

    // 2. Rapid Modern Standby wake-loop bursts (<= 60s sleep, even if HID/lid).
    let rapid_standby: Vec<(usize, DateTime<Utc>)> = sessions
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| {
            (s.duration_secs <= RAPID_BURST_SLEEP_MAX_SECS).then_some((idx, s.exited_at))
        })
        .collect();
    let standby_burst = rapid_burst_indices(
        &rapid_standby,
        RAPID_BURST_WINDOW_SECS,
        MIN_WAKE_LOOP_EVENTS,
    );

    // 3. Unexpected short sleeps from Power-Troubleshooter Event 1.
    let short_wake_indices: Vec<usize> = wakes
        .iter()
        .enumerate()
        .filter_map(|(idx, w)| {
            (w.duration_secs
                .is_some_and(|secs| secs <= SHORT_SLEEP_MAX_SECS)
                && !w.is_user_button())
            .then_some(idx)
        })
        .collect();

    let rapid_wakes: Vec<(usize, DateTime<Utc>)> = wakes
        .iter()
        .enumerate()
        .filter_map(|(idx, w)| {
            w.duration_secs
                .filter(|&secs| secs <= RAPID_BURST_SLEEP_MAX_SECS)
                .and(w.wake_time)
                .map(|t| (idx, t))
        })
        .collect();
    let wake_burst =
        rapid_burst_indices(&rapid_wakes, RAPID_BURST_WINDOW_SECS, MIN_WAKE_LOOP_EVENTS);

    let standby_indices = merge_qualifying_indices(
        &aborted_standby_indices,
        standby_burst.as_deref(),
        MIN_WAKE_LOOP_EVENTS,
    );
    let wake_indices = merge_qualifying_indices(
        &short_wake_indices,
        wake_burst.as_deref(),
        MIN_WAKE_LOOP_EVENTS,
    );
    if standby_indices.is_empty() && wake_indices.is_empty() {
        return None;
    }

    let standby_sessions: Vec<&ModernStandbySession> =
        standby_indices.into_iter().map(|i| &sessions[i]).collect();
    let mut exit_reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in &standby_sessions {
        let label = s
            .exit_reason
            .map(modern_standby_exit_reason_label)
            .unwrap_or_else(|| "Unknown Exit Reason".to_string());
        *exit_reason_counts.entry(label).or_insert(0) += 1;
    }

    let wake_records: Vec<&WakeRecord> = wake_indices.into_iter().map(|i| &wakes[i]).collect();
    let mut wake_source_counts: BTreeMap<String, usize> = BTreeMap::new();
    for w in &wake_records {
        *wake_source_counts.entry(w.source_label()).or_insert(0) += 1;
    }

    let top_reason = exit_reason_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(label, _)| label.clone());
    let top_wake_source = wake_source_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(label, _)| label.clone());

    let primary_cause = match (&top_wake_source, &top_reason) {
        (Some(src), Some(reason)) => format!("{src} / {reason}"),
        (Some(src), None) => src.clone(),
        (None, Some(reason)) => reason.clone(),
        (None, None) => "repeated short sleep exits".to_string(),
    };

    let incident_count = standby_sessions.len().max(wake_records.len());

    let network_wake = top_reason
        .as_deref()
        .is_some_and(|r| r.contains("Remote Connection"))
        || top_wake_source.as_deref().is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("network")
                || lower.contains("ethernet")
                || lower.contains("wi-fi")
                || lower.contains("wifi")
                || lower.contains("wireless")
                || lower.contains("gbe")
        });

    Some(WakeLoopSummary {
        standby_sessions,
        wake_records,
        exit_reason_counts,
        wake_source_counts,
        primary_cause,
        incident_count,
        network_wake,
    })
}

/// Build an advice-only finding for recurring aborted Modern Standby sessions
/// or wake loops, or `None` when sleep/wake history looks normal.
pub fn modern_standby_wake_loop_finding(
    module_id: &str,
    sessions: &[ModernStandbySession],
    wakes: &[WakeRecord],
) -> Option<Issue> {
    let summary = summarize_wake_loops(sessions, wakes)?;
    let primary_cause = &summary.primary_cause;
    let incident_count = summary.incident_count;

    let mut details = Vec::new();
    if !summary.standby_sessions.is_empty() {
        details.push(format!(
            "Aborted/short Modern Standby sessions (Kernel-Power 506/507, last {POWER_LOOKBACK_DAYS} days): {}",
            summary.standby_sessions.len()
        ));
        for (reason, count) in &summary.exit_reason_counts {
            details.push(format!("  Exit reason: {reason} x{count}"));
        }
        for s in summary.standby_sessions.iter().rev().take(5) {
            let when = s.exited_at.with_timezone(&Local).format("%Y-%m-%d %H:%M");
            let reason = s
                .exit_reason
                .map(modern_standby_exit_reason_label)
                .unwrap_or_else(|| "Unknown".to_string());
            details.push(format!(
                "  {when}  slept {}s -> exited ({reason})",
                s.duration_secs
            ));
        }
    }
    if !summary.wake_records.is_empty() {
        details.push(format!(
            "Short sleep/wake resumes (Power-Troubleshooter Event 1, last {POWER_LOOKBACK_DAYS} days): {}",
            summary.wake_records.len()
        ));
        for (src, count) in &summary.wake_source_counts {
            details.push(format!("  Wake source: {src} x{count}"));
        }
    }

    let mut steps = vec![
        format!(
            "{BY_HAND}Inspect the primary wake trigger ({primary_cause}) by running 'powercfg /lastwake' and 'powercfg /sleepstudy' in an elevated terminal"
        ),
        format!(
            "{BY_HAND}Check armed wake devices with 'powercfg /devicequery wake_armed' and disable 'Allow this device to wake the computer' in Device Manager for noisy USB, network, or HID devices"
        ),
        format!(
            "{BY_HAND}Check scheduled wake timers with 'powercfg /waketimers' and review Windows Power Options -> Sleep -> Allow wake timers"
        ),
    ];
    if summary.network_wake {
        steps.push(format!(
            "{BY_HAND}Disable Wake-on-LAN / Wake on Pattern Match in your Wi-Fi or Ethernet adapter's Advanced properties in Device Manager"
        ));
    }

    Some(
        Issue::new(
            MODERN_STANDBY_WAKE_LOOP_ID,
            module_id,
            format!(
                "Modern Standby / sleep wake loop detected ({incident_count} short sleep sessions in {POWER_LOOKBACK_DAYS} days)"
            ),
            "Power & Battery",
            Severity::Warning,
            RiskScore::Low,
            format!(
                "Windows repeatedly exited sleep or Modern Standby (S0ix) after only seconds to minutes (most frequent trigger: {primary_cause}). Wake loops drain laptop batteries while the lid is closed, cause heat buildup in bags, and prevent deep sleep."
            ),
            details.join("\n"),
            format!("Investigate the wake source ({primary_cause}) using powercfg /sleepstudy and disable unnecessary wake-armed devices or wake timers"),
            steps,
        )
        .with_advice_only(),
    )
}

/// Active sleep-blocking section from `powercfg /requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerRequestSection {
    Display,
    System,
    AwayMode,
    Execution,
    PerfBoost,
    ActiveLockScreen,
}

impl PowerRequestSection {
    fn from_header(line: &str) -> Option<Self> {
        let header = line.trim().strip_suffix(':')?.trim();
        match header {
            "DISPLAY" => Some(Self::Display),
            "SYSTEM" => Some(Self::System),
            "AWAYMODE" => Some(Self::AwayMode),
            // German Windows (`de-DE\powercfg.exe.mui`, resource ID 1449)
            // localizes `EXECUTION:` as `AUSFÜHRUNG:` while leaving the other
            // section headers in English.
            "EXECUTION" | "AUSFÜHRUNG" => Some(Self::Execution),
            "PERFBOOST" => Some(Self::PerfBoost),
            "ACTIVELOCKSCREEN" => Some(Self::ActiveLockScreen),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Display => "DISPLAY",
            Self::System => "SYSTEM",
            Self::AwayMode => "AWAYMODE",
            Self::Execution => "EXECUTION",
            Self::PerfBoost => "PERFBOOST",
            Self::ActiveLockScreen => "ACTIVELOCKSCREEN",
        }
    }

    /// Whether this section actively blocks sleep or turning off the display.
    /// `PERFBOOST` and `ACTIVELOCKSCREEN` do not prevent normal sleep entry.
    pub fn blocks_sleep(self) -> bool {
        matches!(
            self,
            Self::Display | Self::System | Self::AwayMode | Self::Execution
        )
    }
}

/// One active caller parsed from `powercfg /requests`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerRequestEntry {
    pub section: PowerRequestSection,
    /// Invariant caller tag without brackets: `DRIVER`, `PROCESS`, `SERVICE`,
    /// `LEGACY KERNEL CALLER`, etc.
    pub caller_kind: String,
    /// Caller name/path printed after `[KIND]`.
    pub caller: String,
    /// Optional detail line directly beneath the caller entry.
    pub detail: Option<String>,
}

/// Parse an invariant `[CALLER_KIND] <caller>` line from `powercfg /requests`.
fn parse_request_caller_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('[')?;
    let end = rest.find(']')?;
    let kind = rest[..end].trim();
    if kind.is_empty()
        || !kind
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, ' ' | '_' | '-'))
    {
        return None;
    }
    let caller = rest[end + 1..].trim();
    if caller.is_empty() {
        return None;
    }
    Some((kind.to_string(), caller.to_string()))
}

/// Whether `line` looks like an unrecognized (e.g. localized) `powercfg /requests`
/// section header such as `EXÉCUTION:` or `実行:`.
///
/// Section headers end with `:` (or fullwidth `：`), do not start with `[`,
/// contain no path separators, and contain at least one letter with no
/// lowercase letters (covering ALL-CAPS Latin/Cyrillic/Greek headers and
/// uncased CJK headers while ignoring mixed-case detail lines).
fn is_unrecognized_section_header(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with('[') {
        return false;
    }
    let Some(header) = trimmed
        .strip_suffix(':')
        .or_else(|| trimmed.strip_suffix('：'))
        .map(str::trim)
    else {
        return false;
    };
    !header.is_empty()
        && !header.contains(['\\', '/'])
        && header.chars().any(char::is_alphabetic)
        && !header.chars().any(char::is_lowercase)
}

/// Language-neutral parser for `powercfg /requests` output.
///
/// Recognizes English ALL-CAPS section headers (`DISPLAY:`, `SYSTEM:`,
/// `AWAYMODE:`, `EXECUTION:`, `PERFBOOST:`, `ACTIVELOCKSCREEN:`), German
/// `AUSFÜHRUNG:` (resource ID 1449), and invariant bracketed caller tags
/// (`[DRIVER]`, `[PROCESS]`, `[SERVICE]`, `[LEGACY KERNEL CALLER]`).
/// Unrecognized section headers (e.g. localized headers in other languages)
/// reset the active section so their entries fail safe instead of leaking into
/// the preceding section. Localized empty-section words (`None.`, `Keine.`,
/// `Aucun.`) do not start with `[` and are ignored safely.
///
/// Returns `Err` if stdout contains no recognized section headers at all so
/// error/refused output is never misread as "no blockers".
pub fn parse_powercfg_requests(output: &str) -> Result<Vec<PowerRequestEntry>, String> {
    let mut current_section: Option<PowerRequestSection> = None;
    let mut saw_header = false;
    let mut entries: Vec<PowerRequestEntry> = Vec::new();
    let mut expecting_detail_for_last = false;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            expecting_detail_for_last = false;
            continue;
        }
        if let Some(sec) = PowerRequestSection::from_header(trimmed) {
            saw_header = true;
            current_section = Some(sec);
            expecting_detail_for_last = false;
            continue;
        }
        if is_unrecognized_section_header(trimmed) {
            current_section = None;
            expecting_detail_for_last = false;
            continue;
        }
        let Some(section) = current_section else {
            continue;
        };
        if let Some((caller_kind, caller)) = parse_request_caller_line(trimmed) {
            if section.blocks_sleep() && !caller.to_ascii_lowercase().contains("winmedic") {
                entries.push(PowerRequestEntry {
                    section,
                    caller_kind,
                    caller,
                    detail: None,
                });
                expecting_detail_for_last = true;
            } else {
                expecting_detail_for_last = false;
            }
            continue;
        }
        if expecting_detail_for_last
            && let Some(last) = entries.last_mut()
            && last.detail.is_none()
        {
            last.detail = Some(trimmed.to_string());
        }
        expecting_detail_for_last = false;
    }

    if !saw_header {
        return Err(
            "powercfg /requests output did not contain any recognized section headers".to_string(),
        );
    }
    Ok(entries)
}

/// Build an advice-only finding for active `powercfg /requests` sleep blockers.
pub fn sleep_requests_finding(module_id: &str, entries: &[PowerRequestEntry]) -> Option<Issue> {
    if entries.is_empty() {
        return None;
    }

    let has_system_driver_or_service = entries.iter().any(|e| {
        matches!(
            e.section,
            PowerRequestSection::System | PowerRequestSection::AwayMode
        ) && matches!(
            e.caller_kind.as_str(),
            "DRIVER" | "SERVICE" | "LEGACY KERNEL CALLER"
        )
    });
    let severity = if has_system_driver_or_service {
        Severity::Warning
    } else {
        Severity::Info
    };

    let primary = &entries[0];
    let mut details = vec![format!(
        "Active powercfg /requests sleep blockers: {}",
        entries.len()
    )];
    for entry in entries.iter().take(10) {
        details.push(format!(
            "  {}: [{}] {}",
            entry.section.name(),
            entry.caller_kind,
            entry.caller
        ));
        if let Some(ref note) = entry.detail {
            details.push(format!("    {note}"));
        }
    }

    let steps = vec![
        format!(
            "{BY_HAND}Review the active sleep blocker '[{}] {}' ({}) by running 'powercfg /requests' in an elevated terminal",
            primary.caller_kind,
            primary.caller,
            primary.section.name()
        ),
        format!(
            "{BY_HAND}Close any active media playback, audio stream, or background transfer holding the power request and check whether it clears"
        ),
        format!(
            "{BY_HAND}If a stuck driver or service keeps blocking sleep indefinitely, update that driver or configure a targeted 'powercfg /requestsoverride' rule"
        ),
    ];

    Some(
        Issue::new(
            SLEEP_REQUESTS_ACTIVE_ID,
            module_id,
            format!(
                "Active sleep blocker detected: [{}] {}",
                primary.caller_kind, primary.caller
            ),
            "Power & Battery",
            severity,
            RiskScore::Low,
            format!(
                "Windows currently has {} active power request(s) preventing idle sleep or display timeout, led by [{}] {} in {}. While a running video, audio stream, or backup legitimately holds a request briefly, a stuck driver or service request stops the PC from sleeping.",
                entries.len(),
                primary.caller_kind,
                primary.caller,
                primary.section.name()
            ),
            details.join("\n"),
            format!(
                "Check [{}] {} with 'powercfg /requests' and close or update the blocker if it stays stuck",
                primary.caller_kind, primary.caller
            ),
            steps,
        )
        .with_advice_only(),
    )
}

/// Deserialize a PowerShell `ConvertTo-Json` field that may be `null`, a single
/// JSON object (PowerShell 5.1 collapses 1-element arrays), or an array.
fn deserialize_vec_or_one<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<T>, _>>()
            .map_err(serde::de::Error::custom),
        other => serde_json::from_value(other)
            .map(|one| vec![one])
            .map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WmiBatteryCapacity {
    #[serde(default)]
    pub instance: String,
    #[serde(default)]
    pub designed_mwh: u64,
    #[serde(default)]
    pub full_charged_mwh: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Win32BatteryInfo {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub battery_status: Option<u16>,
}

/// Parsed JSON response from [`BATTERY_HEALTH_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BatteryQueryResult {
    pub ok: bool,
    #[serde(default)]
    pub has_battery: bool,
    #[serde(default)]
    pub wmi_ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, deserialize_with = "deserialize_vec_or_one")]
    pub wmi_batteries: Vec<WmiBatteryCapacity>,
    #[serde(default, deserialize_with = "deserialize_vec_or_one")]
    pub win32_batteries: Vec<Win32BatteryInfo>,
}

pub fn parse_battery_query_json(stdout: &str) -> Result<BatteryQueryResult, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Battery CIM query returned empty output".to_string());
    }
    serde_json::from_str(trimmed).map_err(|e| format!("Could not parse battery health JSON: {e}"))
}

/// Compute wear percentage (`0.0..=100.0`) from designed and full-charged
/// capacities in mWh, returning `None` if firmware reported invalid/zero
/// sentinel values.
pub fn battery_wear_percent(designed_mwh: u64, full_charged_mwh: u64) -> Option<f64> {
    if designed_mwh == 0
        || full_charged_mwh == 0
        || designed_mwh > MAX_SANE_CAPACITY_MWH
        || full_charged_mwh > designed_mwh.saturating_mul(2)
    {
        return None;
    }
    if full_charged_mwh >= designed_mwh {
        return Some(0.0);
    }
    let lost = (designed_mwh - full_charged_mwh) as f64;
    Some((lost / designed_mwh as f64) * 100.0)
}

/// Whether a `Win32_Battery.Status` invariant CIM enum value indicates a
/// degraded or failing battery.
pub fn is_degraded_battery_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "degraded" | "error" | "pred fail" | "nonrecover" | "stressed" | "service"
    )
}

/// Evaluated health outcome for the battery query.
#[derive(Debug, Clone, PartialEq)]
pub enum BatteryHealthVerdict {
    /// Desktop / VM without a battery — skip cleanly with zero findings and
    /// zero `Unchecked` notes.
    NoBattery,
    /// Battery present and within healthy wear/status bounds.
    Healthy,
    /// Battery present, but WMI capacity could not be read and no degraded
    /// `Win32_Battery` status was reported — caller should record `Unchecked`.
    Unchecked(String),
    /// Battery wear >= 40% (Warning) or >= 50% / degraded WMI status (Critical).
    Finding(Box<Issue>),
}

pub fn evaluate_battery_health(
    module_id: &str,
    result: &BatteryQueryResult,
) -> BatteryHealthVerdict {
    if !result.ok {
        return BatteryHealthVerdict::Unchecked(
            result
                .error
                .clone()
                .unwrap_or_else(|| "Win32_Battery query failed".to_string()),
        );
    }
    if !result.has_battery || result.win32_batteries.is_empty() {
        return BatteryHealthVerdict::NoBattery;
    }

    let degraded_statuses: Vec<&Win32BatteryInfo> = result
        .win32_batteries
        .iter()
        .filter(|b| is_degraded_battery_status(&b.status))
        .collect();

    let mut measured: Vec<(&WmiBatteryCapacity, f64)> = Vec::new();
    for b in &result.wmi_batteries {
        if let Some(wear) = battery_wear_percent(b.designed_mwh, b.full_charged_mwh) {
            measured.push((b, wear));
        }
    }

    let worst_wear = measured.iter().max_by(|a, b| a.1.total_cmp(&b.1)).copied();

    let is_critical = !degraded_statuses.is_empty()
        || worst_wear.is_some_and(|(_, wear)| wear >= BATTERY_WEAR_CRITICAL_PERCENT);
    let is_warning = worst_wear.is_some_and(|(_, wear)| wear >= BATTERY_WEAR_WARNING_PERCENT);

    if !is_critical && !is_warning {
        if !result.wmi_ok {
            return BatteryHealthVerdict::Unchecked(
                "root\\WMI BatteryStaticData / BatteryFullChargedCapacity could not be read"
                    .to_string(),
            );
        }
        return BatteryHealthVerdict::Healthy;
    }

    let severity = if is_critical {
        Severity::Critical
    } else {
        Severity::Warning
    };

    let title = match (worst_wear, !degraded_statuses.is_empty()) {
        (Some((_, wear)), true) if wear >= BATTERY_WEAR_WARNING_PERCENT => format!(
            "Laptop battery is severely worn ({wear:.0}% wear) and reports a degraded status"
        ),
        (Some((_, wear)), true) => {
            let status = degraded_statuses[0].status.trim();
            format!("Laptop battery reports degraded WMI health status ({status}, {wear:.0}% wear)")
        }
        (Some((_, wear)), false) => {
            format!("Laptop battery wear is high ({wear:.0}% capacity lost)")
        }
        (None, true) => {
            let status = degraded_statuses[0].status.trim();
            format!("Laptop battery reports degraded WMI health status ({status})")
        }
        (None, false) => unreachable!(),
    };

    let description = match (worst_wear, !degraded_statuses.is_empty()) {
        (Some((bat, wear)), true) if wear >= BATTERY_WEAR_WARNING_PERCENT => format!(
            "Windows reports a degraded battery status ('{}') and reduced charge capacity: {} mWh full-charged out of {} mWh designed ({wear:.1}% wear). Lithium-ion batteries degrade naturally over charge cycles; heavy wear reduces runtime and can cause sudden shutdowns under load.",
            degraded_statuses[0].status.trim(),
            bat.full_charged_mwh,
            bat.designed_mwh
        ),
        (Some((bat, wear)), true) => format!(
            "Win32_Battery reports status '{}' even though measured capacity is {} mWh full-charged out of {} mWh designed ({wear:.1}% wear). Check battery health with your laptop manufacturer's diagnostics and back up work regularly while unplugged.",
            degraded_statuses[0].status.trim(),
            bat.full_charged_mwh,
            bat.designed_mwh
        ),
        (Some((bat, wear)), false) => format!(
            "Your laptop battery now holds {} mWh at full charge compared to its original {} mWh design capacity ({wear:.1}% wear). This is normal chemical aging over time, but above {:.0}% wear you may notice noticeably shorter unplugged runtime or faster percentage drops.",
            bat.full_charged_mwh,
            bat.designed_mwh,
            if is_critical {
                BATTERY_WEAR_CRITICAL_PERCENT
            } else {
                BATTERY_WEAR_WARNING_PERCENT
            }
        ),
        (None, true) => format!(
            "Win32_Battery reports status '{}' for battery '{}'. Consider backing up work regularly while unplugged and checking battery health with your laptop manufacturer's diagnostics.",
            degraded_statuses[0].status.trim(),
            degraded_statuses[0].name.trim()
        ),
        (None, false) => unreachable!(),
    };

    let mut details = Vec::new();
    for (bat, wear) in &measured {
        let remaining_pct = 100.0 - wear;
        details.push(format!(
            "Battery [{}]: full-charged {} mWh / designed {} mWh ({remaining_pct:.1}% health, {wear:.1}% wear)",
            if bat.instance.is_empty() {
                "Primary"
            } else {
                bat.instance.as_str()
            },
            bat.full_charged_mwh,
            bat.designed_mwh
        ));
    }
    for info in &result.win32_batteries {
        let label = if info.name.trim().is_empty() {
            info.device_id.trim()
        } else {
            info.name.trim()
        };
        let bs = info
            .battery_status
            .map(|c| format!(", BatteryStatus={c}"))
            .unwrap_or_default();
        details.push(format!(
            "Win32_Battery [{}]: Status={}{bs}",
            if label.is_empty() { "Battery" } else { label },
            if info.status.trim().is_empty() {
                "Unknown"
            } else {
                info.status.trim()
            }
        ));
    }

    let steps = vec![
        format!(
            "{BY_HAND}Generate a detailed battery history report with 'powercfg /batteryreport' to see cycle count and capacity trend"
        ),
        format!(
            "{BY_HAND}Run your laptop manufacturer's built-in battery diagnostics / calibration tool (e.g. Lenovo Vantage, Dell SupportAssist, HP UEFI Diagnostics)"
        ),
        format!(
            "{BY_HAND}Plan a battery replacement if unplugged runtime is no longer adequate, and stop using the battery immediately if you notice case swelling or unusual heat"
        ),
    ];

    BatteryHealthVerdict::Finding(Box::new(
        Issue::new(
            BATTERY_WEAR_ID,
            module_id,
            title,
            "Power & Battery",
            severity,
            RiskScore::Low,
            description,
            details.join("\n"),
            "Run 'powercfg /batteryreport' and consider battery calibration or replacement if runtime is insufficient",
            steps,
        )
        .with_advice_only(),
    ))
}

pub struct PowerBatteryModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    not_checked: crate::modules::Unchecked,
}

impl PowerBatteryModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            runner,
            not_checked: Default::default(),
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for PowerBatteryModule {
    fn id(&self) -> &'static str {
        "power_battery"
    }

    fn name(&self) -> &'static str {
        "Power, Modern Standby & Battery"
    }

    fn description(&self) -> &'static str {
        "Diagnoses Modern Standby (S0ix) wake loops, active powercfg /requests sleep blockers, and laptop battery wear"
    }

    fn icon(&self) -> &'static str {
        "[PWR]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        let mut issues = Vec::new();
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);

        send_progress(
            &progress_tx,
            self.id(),
            20,
            "Checking Modern Standby (S0ix) and wake-loop history...",
            Some("Querying Power-Troubleshooter Event 1 and Kernel-Power Events 506/507..."),
        )
        .await;

        let pt_query = power_troubleshooter_query();
        let pt_args: Vec<&str> = pt_query.iter().map(String::as_str).collect();
        let wakes = match read_events(
            dbg.run(
                &self.runner,
                "wevtutil.exe",
                &pt_args,
                Duration::from_secs(15),
            )
            .await,
        ) {
            Ok(events) => {
                let parsed = parse_power_troubleshooter_events(&events);
                dbg.kv("power_troubleshooter_events", parsed.len().to_string())
                    .await;
                parsed
            }
            Err(err) => {
                self.not_checked.push(POWER_TROUBLESHOOTER_NOT_CHECKED);
                dbg.warn(format!("Power-Troubleshooter Event 1 query failed: {err}"))
                    .await;
                Vec::new()
            }
        };

        let ms_query = modern_standby_query();
        let ms_args: Vec<&str> = ms_query.iter().map(String::as_str).collect();
        let sessions = match read_events(
            dbg.run(
                &self.runner,
                "wevtutil.exe",
                &ms_args,
                Duration::from_secs(15),
            )
            .await,
        ) {
            Ok(events) => {
                let paired = pair_modern_standby_sessions(&events);
                dbg.kv("modern_standby_sessions", paired.len().to_string())
                    .await;
                paired
            }
            Err(err) => {
                self.not_checked.push(MODERN_STANDBY_NOT_CHECKED);
                dbg.warn(format!("Kernel-Power 506/507 query failed: {err}"))
                    .await;
                Vec::new()
            }
        };

        if let Some(issue) = modern_standby_wake_loop_finding(self.id(), &sessions, &wakes) {
            issues.push(issue);
        }

        send_progress(
            &progress_tx,
            self.id(),
            55,
            "Checking active sleep blockers (powercfg /requests)...",
            Some("Running powercfg /requests..."),
        )
        .await;

        match dbg
            .run(
                &self.runner,
                "powercfg.exe",
                &["/requests"],
                Duration::from_secs(10),
            )
            .await
        {
            Ok(out) if out.success => match parse_powercfg_requests(&out.stdout) {
                Ok(entries) => {
                    dbg.kv("active_sleep_requests", entries.len().to_string())
                        .await;
                    if let Some(issue) = sleep_requests_finding(self.id(), &entries) {
                        issues.push(issue);
                    }
                }
                Err(err) => {
                    self.not_checked.push(POWER_REQUESTS_NOT_CHECKED);
                    dbg.warn(format!("powercfg /requests parse failed: {err}"))
                        .await;
                }
            },
            Ok(out) => {
                self.not_checked.push(POWER_REQUESTS_NOT_CHECKED);
                dbg.warn(format!(
                    "powercfg /requests failed (exit code {:?}): {}",
                    out.exit_code,
                    out.stderr.lines().next().unwrap_or("").trim()
                ))
                .await;
            }
            Err(err) => {
                self.not_checked.push(POWER_REQUESTS_NOT_CHECKED);
                dbg.warn(format!("powercfg /requests could not run: {err}"))
                    .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            80,
            "Checking laptop battery health via WMI...",
            Some("Querying Win32_Battery and root\\WMI battery capacity..."),
        )
        .await;

        match self
            .runner
            .query_powershell(BATTERY_HEALTH_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(out) if out.success => match parse_battery_query_json(&out.stdout) {
                Ok(parsed) => match evaluate_battery_health(self.id(), &parsed) {
                    BatteryHealthVerdict::NoBattery => {
                        dbg.kv("battery_health", "no battery present (desktop/VM skipped)")
                            .await;
                    }
                    BatteryHealthVerdict::Healthy => {
                        dbg.kv("battery_health", "healthy").await;
                    }
                    BatteryHealthVerdict::Unchecked(why) => {
                        self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED);
                        dbg.warn(format!("Battery health unchecked: {why}")).await;
                    }
                    BatteryHealthVerdict::Finding(issue) => {
                        issues.push(*issue);
                    }
                },
                Err(err) => {
                    self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED);
                    dbg.warn(format!("Battery health JSON parse failed: {err}"))
                        .await;
                }
            },
            Ok(out) => {
                self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED);
                dbg.warn(format!(
                    "Battery health CIM query failed (exit code {:?}): {}",
                    out.exit_code,
                    out.stderr.lines().next().unwrap_or("").trim()
                ))
                .await;
            }
            Err(err) => {
                self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED);
                dbg.warn(format!("Battery health CIM query error: {err}"))
                    .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Power, Modern Standby and battery diagnostics complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            MODERN_STANDBY_WAKE_LOOP_ID | SLEEP_REQUESTS_ACTIVE_ID | BATTERY_WEAR_ID => {
                Err(format!(
                    "Finding '{issue_id}' is advice-only and has no automated repair; follow the manual troubleshooting steps."
                ))
            }
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }
}

#[cfg(test)]
#[path = "power_battery_tests.rs"]
mod tests;
