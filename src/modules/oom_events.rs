//! Out-of-commit diagnostics from Resource-Exhaustion-Detector Event 2004.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::utils::cmd::{CmdOutput, CommandRunner};
use crate::utils::event_xml::{system_log_query, unescape};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

pub(crate) const OOM_PROVIDER: &str = "Microsoft-Windows-Resource-Exhaustion-Detector";
pub(crate) const OOM_EVENT_ID: u32 = 2004;
pub(crate) const OOM_LOOKBACK_DAYS: u64 = 30;
pub(crate) const OOM_EVENT_LIMIT: usize = 50;
pub(crate) const OOM_ISSUE_ID: &str = "crash_oom_virtual_memory";
pub(crate) const OOM_NOT_CHECKED: &str = "Low virtual memory events (Resource-Exhaustion-Detector Event 2004) were not checked: the System event log could not be read.";

const TOP_PROCESSES: usize = 3;
const CRITICAL_THRESHOLD: usize = 3;
const MAX_NAME_CHARS: usize = 80;
const MAX_VERSION_CHARS: usize = 48;
const MAX_DESCRIPTION_CHARS: usize = 320;
const MAX_EARLIER: usize = 4;
const MAX_RECURRING: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OomProcess {
    pub(crate) name: String,
    pub(crate) pid: Option<u32>,
    pub(crate) commit_bytes: u64,
    pub(crate) handle_count: Option<u32>,
    pub(crate) version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OomEvent {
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
    pub(crate) top_processes: Vec<OomProcess>,
}

impl OomEvent {
    pub(crate) fn timestamp_label(&self) -> String {
        if let Some(ts) = self.logged {
            return ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
        self.time_created.as_deref().map_or_else(
            || "unknown time".to_string(),
            |t| format!("{} UTC", t.get(..19).unwrap_or(t).replace('T', " ")),
        )
    }

    pub(crate) fn commit_percent(&self) -> Option<u64> {
        let (charge, limit) = (
            self.system_commit_charge_bytes?,
            self.system_commit_limit_bytes?,
        );
        (limit > 0).then(|| {
            let pct = (u128::from(charge).saturating_mul(100) + u128::from(limit) / 2)
                / u128::from(limit);
            pct.min(u128::from(u64::MAX)) as u64
        })
    }
}

pub(crate) fn oom_events_query() -> Vec<String> {
    let filter = format!("Provider[@Name='{OOM_PROVIDER}'] and EventID={OOM_EVENT_ID}");
    system_log_query(&filter, OOM_LOOKBACK_DAYS * 86_400_000, OOM_EVENT_LIMIT)
}

pub(crate) fn read_oom_events(
    output: Result<CmdOutput, crate::utils::error::OpError>,
) -> Result<Vec<OomEvent>, String> {
    let out = output.map_err(|e| format!("wevtutil could not be run: {e}"))?;
    if !out.success {
        let code = out
            .exit_code
            .map_or_else(|| "none".into(), |c| c.to_string());
        let line = out.error_detail().lines().next().unwrap_or("");
        return Err(format!(
            "wevtutil refused the event log query (exit code {code}): {line}"
        ));
    }
    Ok(parse_oom_events(&out.stdout))
}

pub(crate) fn parse_oom_events(xml: &str) -> Vec<OomEvent> {
    let (mut events, mut rest) = (Vec::new(), xml);
    while let Some(start) = find_element(rest, "Event") {
        let body = &rest[start..];
        let end = body.find("</Event>").map_or(body.len(), |at| at + 8);
        events.extend(parse_single_event(&body[..end]));
        rest = &body[end..];
    }
    events
}

fn tag_num<T: FromStr>(section: Option<&str>, tag: &str) -> Option<T> {
    element_text(section?, tag)?.trim().parse().ok()
}

fn parse_single_event(xml: &str) -> Option<OomEvent> {
    let sys = element_text(xml, "System")?;
    let prov = start_tag(sys, "Provider")
        .and_then(|t| attribute(t, "Name"))
        .unwrap_or_default();
    if prov != OOM_PROVIDER || tag_num::<u32>(Some(sys), "EventID").unwrap_or(0) != OOM_EVENT_ID {
        return None;
    }
    let info = element_text(xml, "MemoryExhaustionInfo");
    let sys_info = info.and_then(|s| element_text(s, "SystemInfo"));
    let time_created = start_tag(sys, "TimeCreated")
        .and_then(|t| attribute(t, "SystemTime"))
        .or_else(|| {
            let ex = info.and_then(|s| element_text(s, "ExhaustionEventInfo"))?;
            let raw = element_text(ex, "Time")?.trim();
            (!raw.is_empty()).then(|| unescape(raw))
        });
    let logged = time_created
        .as_deref()
        .and_then(|r| DateTime::parse_from_rfc3339(r).ok())
        .map(|dt| dt.with_timezone(&Utc));
    Some(OomEvent {
        time_created,
        logged,
        system_commit_limit_bytes: tag_num(sys_info, "SystemCommitLimit"),
        system_commit_charge_bytes: tag_num(sys_info, "SystemCommitCharge"),
        process_commit_charge_bytes: tag_num(sys_info, "ProcessCommitCharge"),
        physical_memory_size_bytes: tag_num(sys_info, "PhysicalMemorySize"),
        physical_memory_usage_bytes: tag_num(sys_info, "PhysicalMemoryUsage"),
        paged_pool_bytes: tag_num(sys_info, "PagedPoolUsage"),
        non_paged_pool_bytes: tag_num(sys_info, "NonPagedPoolUsage"),
        process_count: tag_num(sys_info, "Processes"),
        top_processes: info
            .and_then(|s| element_text(s, "ProcessInfo"))
            .map(parse_top_processes)
            .unwrap_or_default(),
    })
}

fn parse_top_processes(process_info: &str) -> Vec<OomProcess> {
    let (mut procs, mut rest) = (Vec::new(), process_info);
    while let Some(at) = rest.find("<Process_") {
        let after = &rest[at + 9..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let tail = &after[digits..];
        if digits == 0 || !tail.chars().next().is_some_and(is_tag_boundary) {
            rest = tail;
            continue;
        }
        let close = format!("</Process_{}>", &after[..digits]);
        let elem = &rest[at..];
        let Some(tag_end) = elem.find('>') else { break };
        if elem[..tag_end].ends_with('/') {
            rest = &elem[tag_end + 1..];
            continue;
        }
        let content = &elem[tag_end + 1..];
        let Some(close_at) = content.find(&close) else {
            break;
        };
        procs.extend(parse_process_block(&content[..close_at]));
        rest = &content[close_at + close.len()..];
    }
    procs.sort_by_key(|a| std::cmp::Reverse(a.commit_bytes));
    procs.truncate(TOP_PROCESSES);
    procs
}

fn parse_process_block(block: &str) -> Option<OomProcess> {
    let raw_name = element_text(block, "Name")
        .map(unescape)
        .unwrap_or_default();
    let pid: Option<u32> = tag_num(Some(block), "ID");
    let commit_bytes = tag_num(Some(block), "CommitCharge").unwrap_or(0);
    let name = sanitize_process_name(&raw_name);
    // Skip empty placeholder slots emitted by Windows.
    if name.is_none() && commit_bytes == 0 && pid.unwrap_or(0) == 0 {
        return None;
    }
    Some(OomProcess {
        name: name.unwrap_or_else(|| "unknown".into()),
        pid: pid.filter(|&p| p != 0),
        commit_bytes,
        handle_count: tag_num(Some(block), "HandleCount"),
        version: element_text(block, "Version")
            .map(unescape)
            .and_then(|v| sanitize_version(&v)),
    })
}

/// Keeps only a sanitized executable basename so paths, SIDs, or emails never leak.
fn sanitize_process_name(raw: &str) -> Option<String> {
    let line = raw.split(['\r', '\n']).next()?.trim().trim_matches('"');
    let base = line.rsplit(['\\', '/']).next()?.trim();
    let cleaned: String = base.chars().filter(|c| !c.is_control()).collect();
    let s = cleaned.trim();
    let is_sid = s
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"S-1-5-21-"));
    (!s.is_empty() && !matches!(s, "." | "..") && !s.contains('@') && !is_sid)
        .then(|| truncate_chars(s, MAX_NAME_CHARS))
}

fn sanitize_version(raw: &str) -> Option<String> {
    let s = raw.trim();
    let ok = !s.is_empty()
        && s != "0.0.0.0"
        && s.chars().count() <= MAX_VERSION_CHARS
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
    ok.then(|| s.to_string())
}

pub(crate) fn oom_finding(module_id: &str, events: &[OomEvent]) -> Option<Issue> {
    if events.is_empty() {
        return None;
    }
    let mut ordered: Vec<&OomEvent> = events.iter().collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.logged));
    let count = ordered.len();
    let count_label = if count >= OOM_EVENT_LIMIT {
        format!("{count} or more")
    } else {
        count.to_string()
    };
    let severity = if count >= CRITICAL_THRESHOLD {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let title = format!(
        "Low virtual memory detected ({} in the last {OOM_LOOKBACK_DAYS} days)",
        if count == 1 {
            "1 event".into()
        } else {
            format!("{count_label} events")
        }
    );
    let recurring = recurring_top_consumers(&ordered);
    let latest = ordered[0];
    let primary = recurring.first().map(|(n, _)| n.as_str()).or_else(|| {
        latest
            .top_processes
            .first()
            .map(|p| p.name.as_str())
            .filter(|n| *n != "unknown")
    });
    let first_step = match primary {
        Some(n) => format!(
            "{BY_HAND}Watch {n} in Task Manager -> Details -> Commit size and update or reinstall it if memory keeps growing"
        ),
        None => format!(
            "{BY_HAND}Check Task Manager -> Details -> Commit size to identify apps with growing virtual memory usage"
        ),
    };
    let steps = vec![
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
    ];
    Some(
        Issue::new(
            OOM_ISSUE_ID,
            module_id,
            title,
            "Hardware & Stability",
            severity,
            RiskScore::Low,
            build_description(latest, &recurring, count),
            build_details(&ordered, &count_label, &recurring),
            "Inspect the top commit-consuming app(s) for memory leaks and verify page file settings",
            steps,
        )
        .with_advice_only()
        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
        .with_fix_kind("crash_oom_virtual_memory"),
    )
}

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

fn recurring_top_consumers(events: &[&OomEvent]) -> Vec<(String, usize)> {
    if events.len() < 2 {
        return Vec::new();
    }
    let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for ev in events {
        let mut seen = Vec::new();
        for p in &ev.top_processes {
            let key = p.name.to_ascii_lowercase();
            if key != "unknown" && !seen.contains(&key) {
                seen.push(key.clone());
                counts
                    .entry(key)
                    .and_modify(|(_, c)| *c += 1)
                    .or_insert_with(|| (p.name.clone(), 1));
            }
        }
    }
    let mut repeated: Vec<_> = counts.into_values().filter(|(_, c)| *c >= 2).collect();
    repeated.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    repeated.truncate(MAX_RECURRING);
    repeated
}

fn build_description(latest: &OomEvent, recurring: &[(String, usize)], total: usize) -> String {
    let mut desc =
        "Windows ran out of virtual memory (RAM plus page file commit limit).".to_string();
    if latest.top_processes.is_empty() {
        desc.push_str(" No process breakdown was recorded in the event XML.");
    } else {
        let list: Vec<_> = latest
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
            " {} appeared in {seen}/{total} events (possible memory leak).",
            truncate_chars(name, 32)
        ));
    }
    truncate_chars(&desc, MAX_DESCRIPTION_CHARS)
}

fn pair_part(
    label: &str,
    solo: &str,
    a: Option<u64>,
    b: Option<u64>,
    suffix: Option<String>,
) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(format!(
            "{label}: {} / {}{}",
            format_bytes(x),
            format_bytes(y),
            suffix.unwrap_or_default()
        )),
        (Some(x), None) => Some(format!("{solo}: {}", format_bytes(x))),
        (None, Some(y)) => Some(format!("{label}: {}", format_bytes(y))),
        (None, None) => None,
    }
}

fn build_details(
    ordered: &[&OomEvent],
    count_label: &str,
    recurring: &[(String, usize)],
) -> String {
    let mut lines = vec![format!(
        "{OOM_PROVIDER} Event {OOM_EVENT_ID} (last {OOM_LOOKBACK_DAYS} days): {count_label}"
    )];
    if !recurring.is_empty() {
        let items: Vec<_> = recurring
            .iter()
            .map(|(n, s)| format!("{n} ({s}/{} events)", ordered.len()))
            .collect();
        lines.push(format!("Recurring top consumers: {}", items.join(", ")));
    }
    let latest = ordered[0];
    lines.push(format!("Latest event ({}):", latest.timestamp_label()));
    let pct = latest.commit_percent().map(|p| format!(" ({p}%)"));
    let commit: Vec<_> = pair_part(
        "Commit",
        "Commit charge",
        latest.system_commit_charge_bytes,
        latest.system_commit_limit_bytes,
        pct,
    )
    .into_iter()
    .chain(
        latest
            .process_commit_charge_bytes
            .map(|p| format!("Process commit: {}", format_bytes(p))),
    )
    .collect();
    if !commit.is_empty() {
        lines.push(format!("  {}", commit.join(" | ")));
    }
    let pools = match (latest.paged_pool_bytes, latest.non_paged_pool_bytes) {
        (Some(p), Some(np)) => Some(format!(
            "Pools: paged {}, non-paged {}",
            format_bytes(p),
            format_bytes(np)
        )),
        (Some(p), None) => Some(format!("Paged pool: {}", format_bytes(p))),
        (None, Some(np)) => Some(format!("Non-paged pool: {}", format_bytes(np))),
        (None, None) => None,
    };
    let mem: Vec<_> = pair_part(
        "RAM",
        "RAM used",
        latest.physical_memory_usage_bytes,
        latest.physical_memory_size_bytes,
        None,
    )
    .into_iter()
    .chain(pools)
    .chain(latest.process_count.map(|c| format!("Processes: {c}")))
    .collect();
    if !mem.is_empty() {
        lines.push(format!("  {}", mem.join(" | ")));
    }
    if latest.top_processes.is_empty() {
        lines.push("  Top processes: none recorded".into());
    } else {
        for (i, p) in latest.top_processes.iter().enumerate() {
            let meta: Vec<_> = p
                .pid
                .map(|id| format!("PID {id}"))
                .into_iter()
                .chain(p.version.as_ref().map(|v| format!("v{v}")))
                .collect();
            let header = if meta.is_empty() {
                p.name.clone()
            } else {
                format!("{} ({})", p.name, meta.join(", "))
            };
            let handles = p
                .handle_count
                .map(|h| format!(" ({h} handles)"))
                .unwrap_or_default();
            lines.push(format!(
                "  Top {}: {header} - {} commit{handles}",
                i + 1,
                format_bytes(p.commit_bytes)
            ));
        }
    }
    if ordered.len() > 1 {
        lines.push("Earlier events:".into());
        for ev in ordered.iter().skip(1).take(MAX_EARLIER) {
            let mut parts = vec![ev.timestamp_label()];
            if let (Some(c), Some(l)) =
                (ev.system_commit_charge_bytes, ev.system_commit_limit_bytes)
            {
                let p = ev
                    .commit_percent()
                    .map(|v| format!(" ({v}%)"))
                    .unwrap_or_default();
                parts.push(format!(
                    "Commit {} / {}{p}",
                    format_bytes(c),
                    format_bytes(l)
                ));
            }
            if !ev.top_processes.is_empty() {
                let top: Vec<_> = ev
                    .top_processes
                    .iter()
                    .map(|p| format!("{} ({})", p.name, format_bytes(p.commit_bytes)))
                    .collect();
                parts.push(format!("Top: {}", top.join(", ")));
            }
            lines.push(format!("  {}", parts.join(" | ")));
        }
        let omitted = ordered.len().saturating_sub(1 + MAX_EARLIER);
        if omitted > 0 {
            lines.push(format!("  (+{omitted} older event(s) omitted)"));
        }
    }
    lines.join("\n")
}

fn format_bytes(bytes: u64) -> String {
    for (unit, scale) in [("GiB", 1u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
        if bytes >= scale {
            return format!("{:.1} {unit}", bytes as f64 / scale as f64);
        }
    }
    format!("{bytes} B")
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!(
            "{}...",
            text.chars().take(max.saturating_sub(3)).collect::<String>()
        )
    }
}

fn is_tag_boundary(c: char) -> bool {
    matches!(c, ' ' | '>' | '/' | '\t' | '\r' | '\n')
}

/// Finds `<name` with a tag boundary so `<System` does not match `<SystemInfo>`.
fn find_element(text: &str, name: &str) -> Option<usize> {
    let (open, mut from) = (format!("<{name}"), 0);
    while let Some(at) = text[from..].find(&open) {
        let start = from + at;
        if text[start + open.len()..]
            .chars()
            .next()
            .is_some_and(is_tag_boundary)
        {
            return Some(start);
        }
        from = start + open.len();
    }
    None
}

fn start_tag<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let tag = &text[find_element(text, name)?..];
    Some(&tag[..tag.find('>')?])
}

fn element_text<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let elem = &text[find_element(text, name)?..];
    let tag_end = elem.find('>')?;
    if elem[..tag_end].ends_with('/') {
        return Some("");
    }
    let content = &elem[tag_end + 1..];
    Some(&content[..content.find(&format!("</{name}>"))?])
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let (pattern, mut from) = (format!("{name}={quote}"), 0);
        while let Some(rel) = tag[from..].find(&pattern) {
            let at = from + rel;
            if at > 0
                && tag[..at]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace)
            {
                let value = &tag[at + pattern.len()..];
                return Some(unescape(&value[..value.find(quote)?]));
            }
            from = at + pattern.len();
        }
    }
    None
}

#[cfg(test)]
#[path = "oom_events_tests.rs"]
mod tests;
