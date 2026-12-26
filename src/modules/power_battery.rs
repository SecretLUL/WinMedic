//! Advice-only Modern Standby (S0ix) wake loops, `powercfg /requests` blockers, and battery wear diagnostics.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, parse_ps_json};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, logged_at, read_events, system_log_query};
use chrono::{DateTime, Local, TimeDelta, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub const MODERN_STANDBY_WAKE_LOOP_ID: &str = "power_modern_standby_wake_loop";
pub const SLEEP_REQUESTS_ACTIVE_ID: &str = "power_sleep_requests_active";
pub const BATTERY_WEAR_ID: &str = "power_battery_wear";
pub const POWER_TROUBLESHOOTER_PROVIDER: &str = "Microsoft-Windows-Power-Troubleshooter";
pub const KERNEL_POWER_PROVIDER: &str = "Microsoft-Windows-Kernel-Power";
pub const POWER_LOOKBACK_DAYS: u64 = 7;
pub const SHORT_SLEEP_MAX_SECS: i64 = 180;
pub const RAPID_BURST_SLEEP_MAX_SECS: i64 = 60;
pub const RAPID_BURST_WINDOW_SECS: i64 = 1800;
pub const MIN_WAKE_LOOP_EVENTS: usize = 3;
pub const BATTERY_WEAR_WARNING_PERCENT: f64 = 40.0;
pub const BATTERY_WEAR_CRITICAL_PERCENT: f64 = 50.0;
const MAX_SANE_CAPACITY_MWH: u64 = 1_000_000;

const POWER_TROUBLESHOOTER_NOT_CHECKED: &str = "Wake-source history (Power-Troubleshooter Event 1) was not checked: the System event log could not be read.";
const MODERN_STANDBY_NOT_CHECKED: &str = "Modern Standby sleep sessions (Kernel-Power Events 506/507) were not checked: the System event log could not be read.";
const POWER_REQUESTS_NOT_CHECKED: &str =
    "Active sleep blockers (powercfg /requests) were not checked: powercfg did not report them.";
const BATTERY_HEALTH_NOT_CHECKED: &str =
    "Laptop battery health was not checked: WMI battery information could not be queried.";

/// Queries `Win32_Battery` first so desktops/VMs without batteries return `has_battery = false` cleanly.
pub const BATTERY_HEALTH_SCRIPT: &str = r#"try { $win32 = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop) } catch { [PSCustomObject]@{ ok = $false; has_battery = $false; wmi_ok = $false; error = $_.Exception.Message; wmi_batteries = @(); win32_batteries = @() } | ConvertTo-Json -Depth 4 -Compress; exit 0 }; if ($win32.Count -eq 0) { [PSCustomObject]@{ ok = $true; has_battery = $false; wmi_ok = $true; wmi_batteries = @(); win32_batteries = @() } | ConvertTo-Json -Depth 4 -Compress; exit 0 }; $w32 = @($win32 | ForEach-Object { [PSCustomObject]@{ device_id = [string]$_.DeviceID; name = [string]$_.Name; status = [string]$_.Status; battery_status = if ($null -ne $_.BatteryStatus) { [uint16]$_.BatteryStatus } else { $null } } }); $wmiOk = $false; $wmi = @(); try { $sd = @(Get-CimInstance -Namespace 'root/WMI' -ClassName BatteryStaticData -ErrorAction Stop); $fd = @(Get-CimInstance -Namespace 'root/WMI' -ClassName BatteryFullChargedCapacity -ErrorAction Stop); $wmiOk = $true; $by = @{}; foreach ($f in $fd) { if ($null -ne $f.InstanceName) { $by[$f.InstanceName.ToLowerInvariant()] = [uint64]$f.FullChargedCapacity } }; $wmi = @($sd | ForEach-Object { $i = [string]$_.InstanceName; $k = $i.ToLowerInvariant(); [PSCustomObject]@{ instance = $i; designed_mwh = if ($null -ne $_.DesignedCapacity) { [uint64]$_.DesignedCapacity } else { [uint64]0 }; full_charged_mwh = if ($by.ContainsKey($k)) { [uint64]$by[$k] } else { [uint64]0 } } }) } catch {}; [PSCustomObject]@{ ok = $true; has_battery = $true; wmi_ok = $wmiOk; wmi_batteries = @($wmi); win32_batteries = @($w32) } | ConvertTo-Json -Depth 5 -Compress"#;

/// ETW `Pop:MapCsEnterExitReason` and `pots:mapWakeSource` tables (numeric codes always retained).
const EXIT_REASONS: &str = "0=Unknown;1=Power Button;2=Remote Connection;3=Monitor Power (SC_MONITORPOWER);4=User Input;5=AC/DC Display Burst;6=User Display Burst;7=PoSetSystemState;8=SetThreadExecutionState;9=Full Wake;10=Session Unlock;11=Screen Off Request;12=Idle Timeout;13=Policy Change;14=Sleep Button;15=Lid;16=Battery Count Change;17=Grace Period;18=Graphics PnP Operation;19=Dynamic Partitioning;20=Sleep, Hibernate, or Shutdown;21=System Idle Timeout;22=Proximity Sensor;23=Thermal Standby;24=Resume PDC;25=Resume from Hibernate;26=Terminal Arrival/Departure;27=PDC Signal;28=AC/DC Display Burst Suppressed;29=Transition to System Sleep State S4/S5;30=WinRT;31=Input Keyboard;32=Input Mouse;33=Input Touchpad;34=Input Pen;35=Input Accelerometer;36=Input HID Device;37=Input User Present;38=Input Session Switch;39=Input Initialization;40=PDC Signal: Windows Mobile Power Notification;41=PDC Signal: Windows Mobile Shell;42=PDC Signal: Hey Cortana;43=PDC Signal: Holographic Shell;44=Fingerprint (Windows Biometric Framework);45=Directed DRIPS;46=Monitor Dim;47=Builtin Panel;48=Display Required Undim;49=Battery Count Change Suppressed;50=Transition From Sleep;51=Terminal Initialization;54=Input Touch;55=Austerity Battery Drain Budget Exceeded";
const WAKE_SOURCES: &str = "0=Unknown wake source;1=Power Button;2=Sleep Button;3=S4 Doze to Hibernate;4=Predicted Presence User Return;5=Device wake;6=Wake Timer;7=Wake Timer (Legacy Driver);8=Unknown, possibly timer";

fn label_from(
    table: &'static str,
    code: u32,
    fmt: impl Fn(&str) -> String,
    fallback: String,
) -> String {
    let key = code.to_string();
    table
        .split(';')
        .filter_map(|e| e.split_once('='))
        .find(|&(k, _)| k == key)
        .map_or(fallback, |(_, v)| fmt(v))
}

pub fn power_troubleshooter_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{POWER_TROUBLESHOOTER_PROVIDER}'] and EventID=1"),
        POWER_LOOKBACK_DAYS * 86_400_000,
        100,
    )
}
pub fn modern_standby_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{KERNEL_POWER_PROVIDER}'] and (EventID=506 or EventID=507)"),
        POWER_LOOKBACK_DAYS * 86_400_000,
        200,
    )
}
pub fn modern_standby_exit_reason_label(code: u32) -> String {
    label_from(
        EXIT_REASONS,
        code,
        |v| format!("{v} ({code})"),
        format!("Exit Reason {code}"),
    )
}
pub fn is_user_standby_exit_reason(code: u32) -> bool {
    matches!(
        code,
        1 | 4 | 14 | 15 | 31 | 32 | 33 | 34 | 36 | 37 | 44 | 54
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModernStandbySession {
    pub entered_at: DateTime<Utc>,
    pub exited_at: DateTime<Utc>,
    pub duration_secs: i64,
    pub exit_reason: Option<u32>,
}

pub fn pair_modern_standby_sessions(events: &[EventRecord]) -> Vec<ModernStandbySession> {
    let mut ordered: Vec<_> = events
        .iter()
        .filter(|e| e.provider == KERNEL_POWER_PROVIDER && matches!(e.event_id, 506 | 507))
        .filter_map(|e| logged_at(e).map(|ts| (ts, e)))
        .collect();
    ordered.sort_by_key(|(ts, e)| (*ts, e.event_id));
    let (mut sessions, mut entered) = (Vec::new(), None);
    for (ts, ev) in ordered {
        match ev.event_id {
            506 => entered = Some(ts),
            507 => {
                if let Some(start) = entered.take()
                    && (ts - start).num_seconds() >= 0
                {
                    sessions.push(ModernStandbySession {
                        entered_at: start,
                        exited_at: ts,
                        duration_secs: (ts - start).num_seconds(),
                        exit_reason: ev.data("Reason").and_then(|s| s.trim().parse().ok()),
                    });
                }
            }
            _ => {}
        }
    }
    sessions
}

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
        self.wake_source_type.map_or_else(
            || "Unknown wake source".into(),
            |c| {
                label_from(
                    WAKE_SOURCES,
                    c,
                    |v| format!("{v} (type {c})"),
                    format!("Wake source type {c}"),
                )
            },
        )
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
    let ts = |s: &str| {
        DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|t| t.with_timezone(&Utc))
    };
    events
        .iter()
        .filter(|e| e.provider == POWER_TROUBLESHOOTER_PROVIDER && e.event_id == 1)
        .map(|ev| {
            let sleep_time = ev.data("SleepTime").and_then(ts);
            let wake_time = ev.data("WakeTime").and_then(ts).or_else(|| logged_at(ev));
            let duration_secs = sleep_time
                .zip(wake_time)
                .map(|(s, w)| (w - s).num_seconds())
                .filter(|&n| n >= 0);
            WakeRecord {
                sleep_time,
                wake_time,
                duration_secs,
                wake_source_type: ev
                    .data("WakeSourceType")
                    .and_then(|s| s.trim().parse().ok()),
                wake_source_text: ev.data("WakeSourceText").unwrap_or_default().trim().into(),
                wake_timer_owner: ev
                    .data("WakeTimerOwner")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            }
        })
        .collect()
}

fn qualifying_indices(non_user: Vec<usize>, mut rapid: Vec<(usize, DateTime<Utc>)>) -> Vec<usize> {
    let mut out = if non_user.len() >= MIN_WAKE_LOOP_EVENTS {
        non_user
    } else {
        Vec::new()
    };
    if rapid.len() >= MIN_WAKE_LOOP_EVENTS {
        rapid.sort_by_key(|&(i, ts)| (ts, i));
        let win = TimeDelta::seconds(RAPID_BURST_WINDOW_SECS);
        let (mut keep, mut left) = (vec![false; rapid.len()], 0);
        for right in 0..rapid.len() {
            while rapid[right].1 - rapid[left].1 > win {
                left += 1;
            }
            if right - left + 1 >= MIN_WAKE_LOOP_EVENTS {
                keep[left..=right].fill(true);
            }
        }
        out.extend(
            rapid
                .into_iter()
                .zip(keep)
                .filter_map(|((i, _), k)| k.then_some(i)),
        );
    }
    out.sort_unstable();
    out.dedup();
    out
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
    let s_idx = qualifying_indices(
        sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                (s.duration_secs <= SHORT_SLEEP_MAX_SECS
                    && s.exit_reason
                        .is_none_or(|r| !is_user_standby_exit_reason(r)))
                .then_some(i)
            })
            .collect(),
        sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                (s.duration_secs <= RAPID_BURST_SLEEP_MAX_SECS).then_some((i, s.exited_at))
            })
            .collect(),
    );
    let w_idx = qualifying_indices(
        wakes
            .iter()
            .enumerate()
            .filter_map(|(i, w)| {
                (w.duration_secs.is_some_and(|d| d <= SHORT_SLEEP_MAX_SECS) && !w.is_user_button())
                    .then_some(i)
            })
            .collect(),
        wakes
            .iter()
            .enumerate()
            .filter_map(|(i, w)| {
                w.duration_secs
                    .filter(|&d| d <= RAPID_BURST_SLEEP_MAX_SECS)
                    .and(w.wake_time)
                    .map(|t| (i, t))
            })
            .collect(),
    );
    if s_idx.is_empty() && w_idx.is_empty() {
        return None;
    }
    let standby_sessions: Vec<_> = s_idx.into_iter().map(|i| &sessions[i]).collect();
    let wake_records: Vec<_> = w_idx.into_iter().map(|i| &wakes[i]).collect();
    let mut exit_reason_counts = BTreeMap::new();
    for s in &standby_sessions {
        *exit_reason_counts
            .entry(
                s.exit_reason
                    .map(modern_standby_exit_reason_label)
                    .unwrap_or_else(|| "Unknown Exit Reason".into()),
            )
            .or_insert(0) += 1;
    }
    let mut wake_source_counts = BTreeMap::new();
    for w in &wake_records {
        *wake_source_counts.entry(w.source_label()).or_insert(0) += 1;
    }
    let top_r = exit_reason_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(l, _)| l.clone());
    let top_s = wake_source_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(l, _)| l.clone());
    let primary_cause = match (&top_s, &top_r) {
        (Some(s), Some(r)) => format!("{s} / {r}"),
        (Some(s), None) => s.clone(),
        (None, Some(r)) => r.clone(),
        (None, None) => "repeated short sleep exits".into(),
    };
    let network_wake = top_r
        .as_deref()
        .is_some_and(|r| r.contains("Remote Connection"))
        || top_s.as_deref().is_some_and(|s| {
            ["network", "ethernet", "wi-fi", "wifi", "wireless", "gbe"]
                .iter()
                .any(|k| s.to_ascii_lowercase().contains(k))
        });
    Some(WakeLoopSummary {
        incident_count: standby_sessions.len().max(wake_records.len()),
        standby_sessions,
        wake_records,
        exit_reason_counts,
        wake_source_counts,
        primary_cause,
        network_wake,
    })
}

#[allow(clippy::too_many_arguments)]
fn advice(
    id: &str,
    module_id: &str,
    title: String,
    sev: Severity,
    desc: String,
    details: String,
    rec: String,
    steps: Vec<String>,
) -> Issue {
    let issue = Issue::new(
        id,
        module_id,
        title,
        "Power & Battery",
        sev,
        RiskScore::Low,
        desc,
        details,
        rec,
        steps,
    )
    .with_advice_only();
    let kind = crate::utils::usage_data::fix_kind(&issue.id);
    issue
        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
        .with_fix_kind(kind)
}

pub fn modern_standby_wake_loop_finding(
    module_id: &str,
    sessions: &[ModernStandbySession],
    wakes: &[WakeRecord],
) -> Option<Issue> {
    let s = summarize_wake_loops(sessions, wakes)?;
    let cause = &s.primary_cause;
    let mut details = Vec::new();
    if !s.standby_sessions.is_empty() {
        details.push(format!("Aborted/short Modern Standby sessions (Kernel-Power 506/507, last {POWER_LOOKBACK_DAYS} days): {}", s.standby_sessions.len()));
        details.extend(
            s.exit_reason_counts
                .iter()
                .map(|(r, c)| format!("  Exit reason: {r} x{c}")),
        );
        for x in s.standby_sessions.iter().rev().take(5) {
            let when = x.exited_at.with_timezone(&Local).format("%Y-%m-%d %H:%M");
            let reason = x
                .exit_reason
                .map(modern_standby_exit_reason_label)
                .unwrap_or_else(|| "Unknown".into());
            details.push(format!(
                "  {when}  slept {}s -> exited ({reason})",
                x.duration_secs
            ));
        }
    }
    if !s.wake_records.is_empty() {
        details.push(format!("Short sleep/wake resumes (Power-Troubleshooter Event 1, last {POWER_LOOKBACK_DAYS} days): {}", s.wake_records.len()));
        details.extend(
            s.wake_source_counts
                .iter()
                .map(|(src, c)| format!("  Wake source: {src} x{c}")),
        );
    }
    let mut steps = vec![
        format!(
            "{BY_HAND}Inspect the primary wake trigger ({cause}) with 'powercfg /lastwake' and 'powercfg /sleepstudy'"
        ),
        format!(
            "{BY_HAND}Check 'powercfg /devicequery wake_armed' and disable wake permission on noisy USB, network, or HID devices"
        ),
        format!("{BY_HAND}Check scheduled wake timers with 'powercfg /waketimers'"),
    ];
    if s.network_wake {
        steps.push(format!("{BY_HAND}Disable Wake-on-LAN / Wake on Pattern Match in your network adapter's Advanced properties"));
    }
    let title = format!(
        "Modern Standby / sleep wake loop detected ({} short sleep sessions in {POWER_LOOKBACK_DAYS} days)",
        s.incident_count
    );
    let desc = format!(
        "Windows repeatedly exited sleep or Modern Standby (S0ix) after seconds to minutes (most frequent trigger: {cause}). Wake loops drain battery while closed and prevent deep sleep."
    );
    Some(advice(
        MODERN_STANDBY_WAKE_LOOP_ID,
        module_id,
        title,
        Severity::Warning,
        desc,
        details.join("\n"),
        format!("Investigate wake source ({cause}) with powercfg /sleepstudy"),
        steps,
    ))
}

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
        match line.trim().strip_suffix(':')?.trim() {
            "DISPLAY" => Some(Self::Display),
            "SYSTEM" => Some(Self::System),
            "AWAYMODE" => Some(Self::AwayMode),
            // German Windows localizes only `EXECUTION:` as `AUSFÜHRUNG:` (MUI ID 1449).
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
    pub fn blocks_sleep(self) -> bool {
        matches!(
            self,
            Self::Display | Self::System | Self::AwayMode | Self::Execution
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerRequestEntry {
    pub section: PowerRequestSection,
    pub caller_kind: String,
    pub caller: String,
    pub detail: Option<String>,
}

/// Resets active section on unknown localized ALL-CAPS/CJK headers so entries never leak.
fn is_unknown_header(line: &str) -> bool {
    !line.starts_with('[')
        && line
            .strip_suffix(':')
            .or_else(|| line.strip_suffix('：'))
            .map(str::trim)
            .is_some_and(|h| {
                !h.is_empty()
                    && !h.contains(['\\', '/'])
                    && h.chars().any(char::is_alphabetic)
                    && !h.chars().any(char::is_lowercase)
            })
}

pub fn parse_powercfg_requests(output: &str) -> Result<Vec<PowerRequestEntry>, String> {
    let (mut cur, mut saw, mut want_detail) = (None, false, false);
    let mut entries: Vec<PowerRequestEntry> = Vec::new();
    for raw in output.lines().map(str::trim) {
        if raw.is_empty() {
            want_detail = false;
            continue;
        }
        if let Some(sec) = PowerRequestSection::from_header(raw) {
            saw = true;
            cur = Some(sec);
            want_detail = false;
        } else if is_unknown_header(raw) {
            cur = None;
            want_detail = false;
        } else if let Some(section) = cur {
            let parsed = raw
                .strip_prefix('[')
                .and_then(|r| r.find(']').map(|e| (r[..e].trim(), r[e + 1..].trim())))
                .filter(|(k, c)| {
                    !k.is_empty()
                        && !c.is_empty()
                        && k.chars().all(|ch| {
                            ch.is_ascii_uppercase()
                                || ch.is_ascii_digit()
                                || matches!(ch, ' ' | '_' | '-')
                        })
                });
            if let Some((k, c)) = parsed {
                want_detail =
                    section.blocks_sleep() && !c.to_ascii_lowercase().contains("winmedic");
                if want_detail {
                    entries.push(PowerRequestEntry {
                        section,
                        caller_kind: k.into(),
                        caller: c.into(),
                        detail: None,
                    });
                }
            } else {
                if want_detail
                    && let Some(last) = entries.last_mut()
                    && last.detail.is_none()
                {
                    last.detail = Some(raw.into());
                }
                want_detail = false;
            }
        }
    }
    saw.then_some(entries).ok_or_else(|| {
        "powercfg /requests output did not contain any recognized section headers".into()
    })
}

pub fn sleep_requests_finding(module_id: &str, entries: &[PowerRequestEntry]) -> Option<Issue> {
    let p = entries.first()?;
    let warn = entries.iter().any(|e| {
        matches!(
            e.section,
            PowerRequestSection::System | PowerRequestSection::AwayMode
        ) && matches!(
            e.caller_kind.as_str(),
            "DRIVER" | "SERVICE" | "LEGACY KERNEL CALLER"
        )
    });
    let mut details = format!(
        "Active powercfg /requests sleep blockers: {}",
        entries.len()
    );
    for e in entries.iter().take(10) {
        details.push_str(&format!(
            "\n  {}: [{}] {}",
            e.section.name(),
            e.caller_kind,
            e.caller
        ));
        if let Some(n) = &e.detail {
            details.push_str(&format!("\n    {n}"));
        }
    }
    let (k, c, sec, n) = (&p.caller_kind, &p.caller, p.section.name(), entries.len());
    let steps = vec![
        format!(
            "{BY_HAND}Review '[{k}] {c}' ({sec}) with 'powercfg /requests' in an elevated terminal"
        ),
        format!(
            "{BY_HAND}Close active media playback, audio streams, or background transfers holding the request"
        ),
        format!(
            "{BY_HAND}If a driver or service stays stuck, update it or add a targeted 'powercfg /requestsoverride' rule"
        ),
    ];
    Some(advice(
        SLEEP_REQUESTS_ACTIVE_ID,
        module_id,
        format!("Active sleep blocker detected: [{k}] {c}"),
        if warn {
            Severity::Warning
        } else {
            Severity::Info
        },
        format!(
            "Windows has {n} active power request(s) blocking idle sleep or display off, led by [{k}] {c} in {sec}."
        ),
        details,
        format!("Check [{k}] {c} with 'powercfg /requests'"),
        steps,
    ))
}

/// PowerShell 5.1 collapses 1-element nested arrays into a bare JSON object.
fn vec_or_one<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(
    de: D,
) -> Result<Vec<T>, D::Error> {
    match serde_json::Value::deserialize(de)? {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => items.into_iter().map(serde_json::from_value).collect(),
        other => serde_json::from_value(other).map(|one| vec![one]),
    }
    .map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct WmiBatteryCapacity {
    pub instance: String,
    pub designed_mwh: u64,
    pub full_charged_mwh: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Win32BatteryInfo {
    pub device_id: String,
    pub name: String,
    pub status: String,
    pub battery_status: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BatteryQueryResult {
    pub ok: bool,
    #[serde(default)]
    pub has_battery: bool,
    #[serde(default)]
    pub wmi_ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, deserialize_with = "vec_or_one")]
    pub wmi_batteries: Vec<WmiBatteryCapacity>,
    #[serde(default, deserialize_with = "vec_or_one")]
    pub win32_batteries: Vec<Win32BatteryInfo>,
}

pub fn parse_battery_query_json(stdout: &str) -> Result<BatteryQueryResult, String> {
    parse_ps_json(stdout)
}

pub fn battery_wear_percent(designed_mwh: u64, full_charged_mwh: u64) -> Option<f64> {
    if designed_mwh == 0
        || full_charged_mwh == 0
        || designed_mwh > MAX_SANE_CAPACITY_MWH
        || full_charged_mwh > designed_mwh.saturating_mul(2)
    {
        return None;
    }
    Some(if full_charged_mwh >= designed_mwh {
        0.0
    } else {
        ((designed_mwh - full_charged_mwh) as f64 / designed_mwh as f64) * 100.0
    })
}

pub fn is_degraded_battery_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "degraded" | "error" | "pred fail" | "nonrecover" | "stressed" | "service"
    )
}

#[derive(Debug, Clone, PartialEq)]
pub enum BatteryHealthVerdict {
    NoBattery,
    Healthy,
    Unchecked(String),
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
                .unwrap_or_else(|| "Win32_Battery query failed".into()),
        );
    }
    if !result.has_battery || result.win32_batteries.is_empty() {
        return BatteryHealthVerdict::NoBattery;
    }
    let degraded: Vec<_> = result
        .win32_batteries
        .iter()
        .filter(|b| is_degraded_battery_status(&b.status))
        .collect();
    let measured: Vec<_> = result
        .wmi_batteries
        .iter()
        .filter_map(|b| battery_wear_percent(b.designed_mwh, b.full_charged_mwh).map(|w| (b, w)))
        .collect();
    let worst = measured.iter().max_by(|a, b| a.1.total_cmp(&b.1)).copied();
    let critical =
        !degraded.is_empty() || worst.is_some_and(|(_, w)| w >= BATTERY_WEAR_CRITICAL_PERCENT);
    if !critical && !worst.is_some_and(|(_, w)| w >= BATTERY_WEAR_WARNING_PERCENT) {
        return if result.wmi_ok {
            BatteryHealthVerdict::Healthy
        } else {
            BatteryHealthVerdict::Unchecked("root\\WMI battery capacity could not be read".into())
        };
    }
    let (title, desc) = match (worst, degraded.first()) {
        (Some((b, w)), Some(d)) if w >= BATTERY_WEAR_WARNING_PERCENT => {
            let (st, full, des) = (d.status.trim(), b.full_charged_mwh, b.designed_mwh);
            (
                format!(
                    "Laptop battery is severely worn ({w:.0}% wear) and reports a degraded status"
                ),
                format!(
                    "Degraded status ('{st}') with {full} mWh full-charged / {des} mWh designed ({w:.1}% wear)."
                ),
            )
        }
        (Some((b, w)), Some(d)) => {
            let (st, full, des) = (d.status.trim(), b.full_charged_mwh, b.designed_mwh);
            (
                format!("Laptop battery reports degraded WMI health status ({st}, {w:.0}% wear)"),
                format!(
                    "Win32_Battery reports '{st}' with {full} mWh full-charged / {des} mWh designed ({w:.1}% wear)."
                ),
            )
        }
        (Some((b, w)), None) => {
            let (full, des) = (b.full_charged_mwh, b.designed_mwh);
            (
                format!("Laptop battery wear is high ({w:.0}% capacity lost)"),
                format!(
                    "Battery holds {full} mWh full-charged vs {des} mWh designed ({w:.1}% wear), reducing unplugged runtime."
                ),
            )
        }
        (None, Some(d)) => {
            let (st, name) = (d.status.trim(), d.name.trim());
            (
                format!("Laptop battery reports degraded WMI health status ({st})"),
                format!(
                    "Win32_Battery reports status '{st}' for '{name}'. Run manufacturer diagnostics."
                ),
            )
        }
        (None, None) => unreachable!(),
    };
    let mut details: Vec<String> = measured
        .iter()
        .map(|(b, w)| {
            format!(
                "Battery [{}]: {} / {} mWh ({:.1}% health, {w:.1}% wear)",
                if b.instance.is_empty() {
                    "Primary"
                } else {
                    &b.instance
                },
                b.full_charged_mwh,
                b.designed_mwh,
                100.0 - w
            )
        })
        .collect();
    for info in &result.win32_batteries {
        let lbl = [info.name.trim(), info.device_id.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("Battery");
        let st = Some(info.status.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown");
        let bs = info
            .battery_status
            .map(|c| format!(", BatteryStatus={c}"))
            .unwrap_or_default();
        details.push(format!("Win32_Battery [{lbl}]: Status={st}{bs}"));
    }
    let steps = vec![
        format!("{BY_HAND}Run 'powercfg /batteryreport' to review cycle count and capacity trend"),
        format!("{BY_HAND}Run your manufacturer's battery diagnostics or calibration tool"),
        format!(
            "{BY_HAND}Plan replacement if runtime is inadequate; stop using immediately if swollen or overheating"
        ),
    ];
    let sev = if critical {
        Severity::Critical
    } else {
        Severity::Warning
    };
    BatteryHealthVerdict::Finding(Box::new(advice(
        BATTERY_WEAR_ID,
        module_id,
        title,
        sev,
        desc,
        details.join("\n"),
        "Run 'powercfg /batteryreport' and inspect battery health".into(),
        steps,
    )))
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

    async fn read_ev(&self, dbg: &DebugTrace, args: Vec<String>, note: &str) -> Vec<EventRecord> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        read_events(
            dbg.run(&self.runner, "wevtutil.exe", &refs, Duration::from_secs(15))
                .await,
        )
        .unwrap_or_else(|_| {
            self.not_checked.push(note);
            Vec::new()
        })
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

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        let mut issues = Vec::new();
        let dbg = DebugTrace::scan(self.id(), tx.clone(), self.config.verbose_logging);
        send_progress(
            &tx,
            self.id(),
            20,
            "Checking Modern Standby (S0ix) and wake-loop history...",
            None,
        )
        .await;
        let wakes = parse_power_troubleshooter_events(
            &self
                .read_ev(
                    &dbg,
                    power_troubleshooter_query(),
                    POWER_TROUBLESHOOTER_NOT_CHECKED,
                )
                .await,
        );
        let sessions = pair_modern_standby_sessions(
            &self
                .read_ev(&dbg, modern_standby_query(), MODERN_STANDBY_NOT_CHECKED)
                .await,
        );
        issues.extend(modern_standby_wake_loop_finding(
            self.id(),
            &sessions,
            &wakes,
        ));

        send_progress(
            &tx,
            self.id(),
            55,
            "Checking active sleep blockers (powercfg /requests)...",
            None,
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
            .ok()
            .filter(|o| o.success)
            .map(|o| parse_powercfg_requests(&o.stdout))
        {
            Some(Ok(entries)) => issues.extend(sleep_requests_finding(self.id(), &entries)),
            _ => self.not_checked.push(POWER_REQUESTS_NOT_CHECKED),
        }

        send_progress(
            &tx,
            self.id(),
            80,
            "Checking laptop battery health via WMI...",
            None,
        )
        .await;
        match self
            .runner
            .query_powershell(BATTERY_HEALTH_SCRIPT, Duration::from_secs(20))
            .await
            .ok()
            .filter(|o| o.success)
            .and_then(|o| parse_battery_query_json(&o.stdout).ok())
        {
            Some(parsed) => match evaluate_battery_health(self.id(), &parsed) {
                BatteryHealthVerdict::Finding(i) => issues.push(*i),
                BatteryHealthVerdict::Unchecked(w) => {
                    self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED);
                    dbg.warn(w).await;
                }
                BatteryHealthVerdict::NoBattery | BatteryHealthVerdict::Healthy => {}
            },
            None => self.not_checked.push(BATTERY_HEALTH_NOT_CHECKED),
        }
        send_progress(
            &tx,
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
