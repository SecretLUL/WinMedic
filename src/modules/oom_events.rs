//! Low virtual memory (out-of-commit / OOM) diagnostics from Windows
//! Resource Exhaustion Detector Event 2004.
//!
//! When the system commit charge approaches the commit limit (physical RAM
//! plus page file), Windows logs `Microsoft-Windows-Resource-Exhaustion-Detector`
//! Event 2004 in the System event log. Unlike classic EventData-based events,
//! Event 2004 stores its payload under `<UserData><MemoryExhaustionInfo>`:
//! `<SystemInfo>` (commit limit/charge, physical RAM, kernel pools) and
//! `<ProcessInfo>/<Process_1..N>` (top commit-consuming processes).
//!
//! Everything parsed here is language-neutral XML (`wevtutil qe ... /f:xml`).
//! Process names are reduced to sanitized basenames and `<Computer>` /
//! `<Security>` fields are never extracted, so findings stay safe to share
//! through `Copy for AI` without leaking usernames or sensitive paths.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::utils::cmd::{CmdOutput, CommandRunner};
use crate::utils::event_xml::{system_log_query, unescape};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::time::Duration;

/// Event log provider that records low virtual memory exhaustion diagnostics.
pub(crate) const OOM_PROVIDER: &str = "Microsoft-Windows-Resource-Exhaustion-Detector";

/// Event ID emitted in the System log when Windows diagnoses low virtual memory.
pub(crate) const OOM_EVENT_ID: u32 = 2004;

/// Lookback window for low virtual memory events (30 days).
pub(crate) const OOM_LOOKBACK_DAYS: u64 = 30;

/// Maximum number of Event 2004 records requested from `wevtutil`.
pub(crate) const OOM_EVENT_LIMIT: usize = 50;

/// Finding ID for aggregated low virtual memory events under `crash_analysis`.
pub(crate) const OOM_ISSUE_ID: &str = "crash_oom_virtual_memory";

/// User-facing `not_checked` note when Event 2004 cannot be queried.
pub(crate) const OOM_NOT_CHECKED: &str = "Low virtual memory events (Resource-Exhaustion-Detector Event 2004) were not checked: the System event log could not be read.";

/// Number of top commit-consuming processes extracted per Event 2004 record.
const TOP_PROCESSES: usize = 3;

/// Number of Event 2004 records needed in [`OOM_LOOKBACK_DAYS`] to escalate
/// from Warning to Critical severity.
const CRITICAL_EVENT_THRESHOLD: usize = 3;

/// Maximum length kept for a sanitized process name.
const MAX_PROCESS_NAME_CHARS: usize = 80;

/// Maximum length kept for a sanitized file version string.
const MAX_VERSION_CHARS: usize = 48;

/// Maximum description length matching `ai_prompt.rs`'s `MAX_DESCRIPTION_CHARS`.
const MAX_DESCRIPTION_CHARS: usize = 320;

/// Maximum number of earlier events listed as one-line summaries after the
/// detailed latest event (keeps `technical_details` within `ai_prompt.rs`'s
/// 18-line / 1400-char high-signal diagnostic budget).
const MAX_EARLIER_EVENTS: usize = 4;

/// Maximum number of recurring offenders shown in technical details.
const MAX_RECURRING_CONSUMERS: usize = 3;

/// One top commit-consuming process extracted from Event 2004 `<ProcessInfo>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OomProcess {
    /// Sanitized executable image name (basename only, never a user path).
    pub(crate) name: String,
    pub(crate) pid: Option<u32>,
    pub(crate) commit_bytes: u64,
    pub(crate) handle_count: Option<u32>,
    pub(crate) version: Option<String>,
}

/// One parsed `Microsoft-Windows-Resource-Exhaustion-Detector` Event 2004.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OomEvent {
    /// Raw UTC RFC 3339 timestamp (`System/TimeCreated/@SystemTime`, falling
    /// back to `ExhaustionEventInfo/Time`).
    pub(crate) time_created: Option<String>,
    pub(crate) logged: Option<DateTime<Utc>>,
    pub(crate) system_commit_limit_bytes: Option<u64>,
    pub(crate) system_commit_charge_bytes: Option<u64>,
    pub(crate) process_commit_charge_bytes: Option<u64>,
    pub(crate) physical_memory_size_bytes: Option<u64>,
    pub(crate) physical_memory_usage_bytes: Option<u64>,
    pub(crate) paged_pool_bytes: Option<u64>,
    pub(crate) non_paged_pool_bytes: Option<u64>,
    pub(crate) process_count: Option<u32>,
    /// Up to 3 processes sorted by `commit_bytes` descending.
    pub(crate) top_processes: Vec<OomProcess>,
}

impl OomEvent {
    /// UTC timestamp label matching `EventRecord::summary()`, e.g.
    /// `"2026-12-15 18:42:11 UTC"`.
    pub(crate) fn timestamp_label(&self) -> String {
        if let Some(ts) = self.logged {
            return ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
        self.time_created
            .as_deref()
            .map(|t| format!("{} UTC", t.get(..19).unwrap_or(t).replace('T', " ")))
            .unwrap_or_else(|| "unknown time".to_string())
    }

    /// Rounded commit utilization percentage (`charge / limit`), if both are
    /// present and `limit > 0`.
    pub(crate) fn commit_percent(&self) -> Option<u64> {
        let charge = self.system_commit_charge_bytes?;
        let limit = self.system_commit_limit_bytes?;
        if limit == 0 {
            return None;
        }
        let rounded =
            (u128::from(charge).saturating_mul(100) + u128::from(limit) / 2) / u128::from(limit);
        Some(rounded.min(u128::from(u64::MAX)) as u64)
    }
}

/// System log `wevtutil` query for Event 2004 over the last
/// [`OOM_LOOKBACK_DAYS`] days, newest first.
pub(crate) fn oom_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{OOM_PROVIDER}'] and EventID={OOM_EVENT_ID}"),
        OOM_LOOKBACK_DAYS * 86_400_000,
        OOM_EVENT_LIMIT,
    )
}

/// Read and parse Event 2004 records from a `wevtutil qe` result.
///
/// Checks execution errors and non-zero exit codes first so a failed or
/// refused query is never mistaken for an empty (healthy) event log.
pub(crate) fn read_oom_events(output: Result<CmdOutput, String>) -> Result<Vec<OomEvent>, String> {
    let out = output.map_err(|e| format!("wevtutil could not be run: {e}"))?;
    if !out.success {
        let message = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(format!(
            "wevtutil refused the event log query (exit code {}): {}",
            out.exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "none".to_string()),
            message.lines().next().unwrap_or("")
        ));
    }
    Ok(parse_oom_events(&out.stdout))
}

/// Parse all `Microsoft-Windows-Resource-Exhaustion-Detector` Event 2004
/// records from `wevtutil /f:xml` output.
pub(crate) fn parse_oom_events(xml: &str) -> Vec<OomEvent> {
    let mut events = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_element(rest, "Event") {
        let body = &rest[start..];
        let end = body
            .find("</Event>")
            .map(|at| at + "</Event>".len())
            .unwrap_or(body.len());
        if let Some(event) = parse_single_event(&body[..end]) {
            events.push(event);
        }
        rest = &body[end..];
    }
    events
}

fn parse_single_event(event_xml: &str) -> Option<OomEvent> {
    let system = element_text(event_xml, "System")?;
    let provider = start_tag(system, "Provider")
        .and_then(|tag| attribute(tag, "Name"))
        .unwrap_or_default();
    let event_id: u32 = element_text(system, "EventID")
        .and_then(|id| id.trim().parse().ok())
        .unwrap_or(0);
    if provider != OOM_PROVIDER || event_id != OOM_EVENT_ID {
        return None;
    }

    let system_time = start_tag(system, "TimeCreated").and_then(|tag| attribute(tag, "SystemTime"));
    let info = element_text(event_xml, "MemoryExhaustionInfo");

    let exhaustion_time = info
        .and_then(|section| element_text(section, "ExhaustionEventInfo"))
        .and_then(|section| element_text(section, "Time"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(unescape);

    let time_created = system_time.or(exhaustion_time);
    let logged = time_created
        .as_deref()
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let sys_info = info.and_then(|section| element_text(section, "SystemInfo"));
    let parse_u64 = |tag: &str| {
        sys_info
            .and_then(|s| element_text(s, tag))
            .and_then(|v| v.trim().parse::<u64>().ok())
    };
    let parse_u32 = |tag: &str| {
        sys_info
            .and_then(|s| element_text(s, tag))
            .and_then(|v| v.trim().parse::<u32>().ok())
    };

    let top_processes = info
        .and_then(|section| element_text(section, "ProcessInfo"))
        .map(parse_top_processes)
        .unwrap_or_default();

    Some(OomEvent {
        time_created,
        logged,
        system_commit_limit_bytes: parse_u64("SystemCommitLimit"),
        system_commit_charge_bytes: parse_u64("SystemCommitCharge"),
        process_commit_charge_bytes: parse_u64("ProcessCommitCharge"),
        physical_memory_size_bytes: parse_u64("PhysicalMemorySize"),
        physical_memory_usage_bytes: parse_u64("PhysicalMemoryUsage"),
        paged_pool_bytes: parse_u64("PagedPoolUsage"),
        non_paged_pool_bytes: parse_u64("NonPagedPoolUsage"),
        process_count: parse_u32("Processes"),
        top_processes,
    })
}

fn parse_top_processes(process_info: &str) -> Vec<OomProcess> {
    let mut processes = Vec::new();
    let mut rest = process_info;
    while let Some(at) = rest.find("<Process_") {
        let after_prefix = &rest[at + "<Process_".len()..];
        let digits_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            rest = after_prefix;
            continue;
        }
        let after_digits = &after_prefix[digits_len..];
        let valid_boundary = after_digits
            .chars()
            .next()
            .is_some_and(|c| matches!(c, ' ' | '>' | '/' | '\t' | '\r' | '\n'));
        if !valid_boundary {
            rest = after_digits;
            continue;
        }
        let tag_name = format!("Process_{}", &after_prefix[..digits_len]);
        let element = &rest[at..];
        let Some(tag_end) = element.find('>') else {
            break;
        };
        if element[..tag_end].ends_with('/') {
            rest = &element[tag_end + 1..];
            continue;
        }
        let content = &element[tag_end + 1..];
        let close_tag = format!("</{tag_name}>");
        let Some(close_at) = content.find(&close_tag) else {
            break;
        };
        let block = &content[..close_at];
        if let Some(proc_info) = parse_process_block(block) {
            processes.push(proc_info);
        }
        rest = &content[close_at + close_tag.len()..];
    }

    // Sort descending by commit charge; Rust's sort preserves original order on ties.
    processes.sort_by_key(|a| std::cmp::Reverse(a.commit_bytes));
    processes.truncate(TOP_PROCESSES);
    processes
}

fn parse_process_block(block: &str) -> Option<OomProcess> {
    let raw_name = element_text(block, "Name")
        .map(unescape)
        .unwrap_or_default();
    let pid = element_text(block, "ID").and_then(|v| v.trim().parse::<u32>().ok());
    let commit_bytes = element_text(block, "CommitCharge")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let handle_count =
        element_text(block, "HandleCount").and_then(|v| v.trim().parse::<u32>().ok());
    let version = element_text(block, "Version")
        .map(unescape)
        .and_then(|v| sanitize_version(&v));

    let cleaned_name = sanitize_process_name(&raw_name);
    // Skip empty placeholder slots Windows emits (e.g. `<Name/><ID>0</ID><CommitCharge>0</CommitCharge>`).
    if cleaned_name.is_none() && commit_bytes == 0 && pid.unwrap_or(0) == 0 {
        return None;
    }

    Some(OomProcess {
        name: cleaned_name.unwrap_or_else(|| "unknown".to_string()),
        pid: pid.filter(|&p| p != 0),
        commit_bytes,
        handle_count,
        version,
    })
}

/// Sanitize an executable name from an event record so full paths, usernames,
/// SIDs, email addresses, or control characters can never leak into findings or
/// `Copy for AI`.
fn sanitize_process_name(raw: &str) -> Option<String> {
    let first_line = raw.split(['\r', '\n']).next().unwrap_or_default();
    let trimmed = first_line.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or("").trim();
    let cleaned: String = basename.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty()
        || cleaned == "."
        || cleaned == ".."
        || cleaned.contains('@')
        || starts_with_sid_prefix(cleaned)
    {
        return None;
    }
    Some(truncate_chars(cleaned, MAX_PROCESS_NAME_CHARS))
}

fn starts_with_sid_prefix(text: &str) -> bool {
    text.as_bytes()
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"S-1-5-21-"))
}

/// Keep only compact, path-free version tokens; discard `0.0.0.0` or anything
/// containing separators, spaces, or `@`.
fn sanitize_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "0.0.0.0"
        || trimmed.chars().count() > MAX_VERSION_CHARS
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Build an advice-only `crash_analysis` finding summarizing Event 2004 low
/// virtual memory events, commit context, and top 3 commit-consuming processes.
pub(crate) fn oom_finding(module_id: &str, events: &[OomEvent]) -> Option<Issue> {
    if events.is_empty() {
        return None;
    }

    // Order newest first so the detailed block always covers the latest event.
    let mut ordered: Vec<&OomEvent> = events.iter().collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.logged));

    let count = ordered.len();
    let count_label = if count >= OOM_EVENT_LIMIT {
        format!("{count} or more")
    } else {
        count.to_string()
    };
    let severity = if count >= CRITICAL_EVENT_THRESHOLD {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let title = if count == 1 {
        format!("Low virtual memory detected (1 event in the last {OOM_LOOKBACK_DAYS} days)")
    } else {
        format!(
            "Low virtual memory detected ({count_label} events in the last {OOM_LOOKBACK_DAYS} days)"
        )
    };

    let recurring = recurring_top_consumers(&ordered);
    let latest = ordered[0];
    let description = build_description(latest, &recurring, count);
    let details = build_technical_details(&ordered, &count_label, &recurring);
    let steps = build_fix_steps(latest, &recurring);

    Some(
        Issue::new(
            OOM_ISSUE_ID,
            module_id,
            title,
            "Hardware & Stability",
            severity,
            RiskScore::Low,
            description,
            details,
            "Inspect the top commit-consuming app(s) for memory leaks and verify page file settings",
            steps,
        )
        .with_advice_only(),
    )
}

/// Query the System event log for Event 2004 and return any resulting
/// advice-only finding. Returns `Err` if `wevtutil` failed or refused the query
/// so callers record [`OOM_NOT_CHECKED`] instead of treating it as healthy.
pub(crate) async fn oom_findings(
    runner: &dyn CommandRunner,
    module_id: &str,
) -> Result<Vec<Issue>, String> {
    let query = oom_events_query();
    let args: Vec<&str> = query.iter().map(String::as_str).collect();
    let events = read_oom_events(
        runner
            .run("wevtutil.exe", &args, Duration::from_secs(15))
            .await,
    )?;
    Ok(oom_finding(module_id, &events).into_iter().collect())
}

/// Processes appearing among the top consumers in at least two Event 2004
/// records (counted once per event, case-insensitively).
fn recurring_top_consumers(events: &[&OomEvent]) -> Vec<(String, usize)> {
    if events.len() < 2 {
        return Vec::new();
    }
    let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for event in events {
        let mut seen = Vec::new();
        for proc_info in &event.top_processes {
            let key = proc_info.name.to_ascii_lowercase();
            if key == "unknown" || seen.contains(&key) {
                continue;
            }
            seen.push(key.clone());
            counts
                .entry(key)
                .and_modify(|(_, c)| *c += 1)
                .or_insert_with(|| (proc_info.name.clone(), 1));
        }
    }
    let mut repeated: Vec<(String, usize)> =
        counts.into_values().filter(|(_, c)| *c >= 2).collect();
    repeated.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    repeated.truncate(MAX_RECURRING_CONSUMERS);
    repeated
}

fn build_description(
    latest: &OomEvent,
    recurring: &[(String, usize)],
    total_events: usize,
) -> String {
    let mut desc =
        "Windows ran out of virtual memory (RAM plus page file commit limit).".to_string();
    if latest.top_processes.is_empty() {
        desc.push_str(" No process breakdown was recorded in the event XML.");
    } else {
        let list: Vec<String> = latest
            .top_processes
            .iter()
            .take(TOP_PROCESSES)
            .map(|p| {
                format!(
                    "{} ({})",
                    truncate_chars(&p.name, 32),
                    format_bytes(p.commit_bytes)
                )
            })
            .collect();
        desc.push_str(&format!(" Latest top consumers: {}.", list.join(", ")));
    }
    if let Some((name, seen)) = recurring.first() {
        desc.push_str(&format!(
            " {} appeared in {seen}/{total_events} events (possible memory leak).",
            truncate_chars(name, 32)
        ));
    }
    truncate_chars(&desc, MAX_DESCRIPTION_CHARS)
}

fn build_technical_details(
    ordered: &[&OomEvent],
    count_label: &str,
    recurring: &[(String, usize)],
) -> String {
    let mut lines = vec![format!(
        "{OOM_PROVIDER} Event {OOM_EVENT_ID} (last {OOM_LOOKBACK_DAYS} days): {count_label}"
    )];

    if !recurring.is_empty() {
        let total = ordered.len();
        let items: Vec<String> = recurring
            .iter()
            .map(|(name, seen)| format!("{name} ({seen}/{total} events)"))
            .collect();
        lines.push(format!("Recurring top consumers: {}", items.join(", ")));
    }

    let latest = ordered[0];
    lines.push(format!("Latest event ({}):", latest.timestamp_label()));

    if let Some(commit_line) = format_commit_line(latest) {
        lines.push(format!("  {commit_line}"));
    }
    if let Some(mem_line) = format_memory_and_pools_line(latest) {
        lines.push(format!("  {mem_line}"));
    }
    if latest.top_processes.is_empty() {
        lines.push("  Top processes: none recorded".to_string());
    } else {
        for (idx, proc_info) in latest.top_processes.iter().enumerate() {
            lines.push(format!(
                "  Top {}: {}",
                idx + 1,
                format_process_detail(proc_info)
            ));
        }
    }

    if ordered.len() > 1 {
        lines.push("Earlier events:".to_string());
        for event in ordered.iter().skip(1).take(MAX_EARLIER_EVENTS) {
            lines.push(format!("  {}", format_compact_event(event)));
        }
        let omitted = ordered.len().saturating_sub(1 + MAX_EARLIER_EVENTS);
        if omitted > 0 {
            lines.push(format!("  (+{omitted} older event(s) omitted)"));
        }
    }

    lines.join("\n")
}

fn format_commit_line(event: &OomEvent) -> Option<String> {
    let mut parts = Vec::new();
    match (
        event.system_commit_charge_bytes,
        event.system_commit_limit_bytes,
    ) {
        (Some(charge), Some(limit)) => {
            if let Some(pct) = event.commit_percent() {
                parts.push(format!(
                    "Commit: {} / {} ({pct}%)",
                    format_bytes(charge),
                    format_bytes(limit)
                ));
            } else {
                parts.push(format!(
                    "Commit: {} / {}",
                    format_bytes(charge),
                    format_bytes(limit)
                ));
            }
        }
        (Some(charge), None) => parts.push(format!("Commit charge: {}", format_bytes(charge))),
        (None, Some(limit)) => parts.push(format!("Commit limit: {}", format_bytes(limit))),
        (None, None) => {}
    }
    if let Some(proc_commit) = event.process_commit_charge_bytes {
        parts.push(format!("Process commit: {}", format_bytes(proc_commit)));
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

fn format_memory_and_pools_line(event: &OomEvent) -> Option<String> {
    let mut parts = Vec::new();
    match (
        event.physical_memory_usage_bytes,
        event.physical_memory_size_bytes,
    ) {
        (Some(used), Some(total)) => {
            parts.push(format!(
                "RAM: {} / {}",
                format_bytes(used),
                format_bytes(total)
            ));
        }
        (None, Some(total)) => parts.push(format!("RAM: {}", format_bytes(total))),
        (Some(used), None) => parts.push(format!("RAM used: {}", format_bytes(used))),
        (None, None) => {}
    }
    match (event.paged_pool_bytes, event.non_paged_pool_bytes) {
        (Some(paged), Some(non_paged)) => parts.push(format!(
            "Pools: paged {}, non-paged {}",
            format_bytes(paged),
            format_bytes(non_paged)
        )),
        (Some(paged), None) => parts.push(format!("Paged pool: {}", format_bytes(paged))),
        (None, Some(non_paged)) => {
            parts.push(format!("Non-paged pool: {}", format_bytes(non_paged)))
        }
        (None, None) => {}
    }
    if let Some(count) = event.process_count {
        parts.push(format!("Processes: {count}"));
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

fn format_process_detail(proc_info: &OomProcess) -> String {
    let mut meta = Vec::new();
    if let Some(pid) = proc_info.pid {
        meta.push(format!("PID {pid}"));
    }
    if let Some(ref version) = proc_info.version {
        meta.push(format!("v{version}"));
    }
    let header = if meta.is_empty() {
        proc_info.name.clone()
    } else {
        format!("{} ({})", proc_info.name, meta.join(", "))
    };
    let mut detail = format!("{header} - {} commit", format_bytes(proc_info.commit_bytes));
    if let Some(handles) = proc_info.handle_count {
        detail.push_str(&format!(" ({handles} handles)"));
    }
    detail
}

fn format_compact_event(event: &OomEvent) -> String {
    let mut parts = vec![event.timestamp_label()];
    if let (Some(charge), Some(limit)) = (
        event.system_commit_charge_bytes,
        event.system_commit_limit_bytes,
    ) {
        let pct = event
            .commit_percent()
            .map(|p| format!(" ({p}%)"))
            .unwrap_or_default();
        parts.push(format!(
            "Commit {} / {}{pct}",
            format_bytes(charge),
            format_bytes(limit)
        ));
    }
    if !event.top_processes.is_empty() {
        let top: Vec<String> = event
            .top_processes
            .iter()
            .map(|p| format!("{} ({})", p.name, format_bytes(p.commit_bytes)))
            .collect();
        parts.push(format!("Top: {}", top.join(", ")));
    }
    parts.join(" | ")
}

fn build_fix_steps(latest: &OomEvent, recurring: &[(String, usize)]) -> Vec<String> {
    let primary = recurring
        .first()
        .map(|(name, _)| name.as_str())
        .or_else(|| {
            latest
                .top_processes
                .first()
                .map(|p| p.name.as_str())
                .filter(|name| *name != "unknown")
        });

    let first_step = match primary {
        Some(name) => format!(
            "{BY_HAND}Watch {name} in Task Manager -> Details -> Commit size and update or reinstall it if memory keeps growing"
        ),
        None => format!(
            "{BY_HAND}Check Task Manager -> Details -> Commit size to identify apps with growing virtual memory usage"
        ),
    };

    vec![
        first_step,
        format!(
            "{BY_HAND}Check Virtual Memory settings (sysdm.cpl -> Advanced -> Performance Settings -> Advanced -> Virtual memory) and prefer 'System managed size' on a drive with free space"
        ),
        format!(
            "{BY_HAND}Close unused heavy workloads (browser tabs, VMs/WSL, IDEs) or add physical RAM if commit charge routinely exceeds installed RAM"
        ),
        format!(
            "{BY_HAND}If commit stays high without large user processes, inspect Paged and Non-paged pool in Task Manager -> Performance -> Memory for a driver leak"
        ),
    ]
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes as f64 >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{cut}...")
}

/// Where the element `name` starts — `<name` followed by whitespace, `>`, or
/// `/`, so `<System` does not match `<SystemInfo>` and `<Event` does not match
/// `<EventID>`.
fn find_element(text: &str, name: &str) -> Option<usize> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(at) = text[from..].find(&open) {
        let start = from + at;
        match text[start + open.len()..].chars().next() {
            Some(' ' | '>' | '/' | '\t' | '\r' | '\n') => return Some(start),
            _ => from = start + open.len(),
        }
    }
    None
}

fn start_tag<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = find_element(text, name)?;
    let tag = &text[start..];
    Some(&tag[..tag.find('>')?])
}

fn element_text<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let element = &text[find_element(text, name)?..];
    let tag_end = element.find('>')?;
    if element[..tag_end].ends_with('/') {
        return Some("");
    }
    let content = &element[tag_end + 1..];
    let end = content.find(&format!("</{name}>"))?;
    Some(&content[..end])
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let pattern = format!("{name}={quote}");
        let mut from = 0;
        while let Some(rel) = tag[from..].find(&pattern) {
            let at = from + rel;
            let preceded_by_ws = at > 0
                && tag[..at]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace);
            if preceded_by_ws {
                let value = &tag[at + pattern.len()..];
                let end = value.find(quote)?;
                return Some(unescape(&value[..end]));
            }
            from = at + pattern.len();
        }
    }
    None
}

#[cfg(test)]
#[path = "oom_events_tests.rs"]
mod tests;
