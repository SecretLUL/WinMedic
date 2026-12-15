//! Memory Integrity (Core Isolation / HVCI) incompatible driver diagnostics.
//!
//! Parses `Microsoft-Windows-CodeIntegrity/Operational` XML events:
//! - **Event 3004**: Driver failed Code Integrity / image or page-hash validation.
//! - **Event 3033**: Code Integrity blocked a driver that failed signing / HVCI
//!   compatibility requirements (filtered strictly to `.sys` / `.inf` driver
//!   artifacts so user-mode `.dll` / `.exe` CIG blocks never produce false
//!   positives).
//! - **Event 3089**: Correlated signature details (`PublisherName`, `IssuerName`,
//!   `PageHash`, `SignatureType`, `VerificationError`, `NotValidAfter`), matched
//!   to `3004`/`3033` records by `Correlation/@ActivityID`, filename, or close
//!   timestamp.
//!
//! Detected drivers are deduplicated case-insensitively and optionally enriched
//! with service, vendor, version, and `.inf` package metadata when available.
//! Emits a structured `with_advice_only()` finding with `BY_HAND` remediation
//! steps (update or uninstall the driver package properly; never delete `.sys`
//! files blindly).

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::event_xml::{self, EventRecord};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

pub const HVCI_BLOCKERS_ID: &str = "tweak_hvci_incompatible_drivers";
pub const HVCI_BLOCKERS_NOT_CHECKED: &str = "Memory Integrity (HVCI) driver blockers were not checked: the CodeIntegrity event log could not be read.";

pub const CODE_INTEGRITY_LOG: &str = "Microsoft-Windows-CodeIntegrity/Operational";
pub const CODE_INTEGRITY_PROVIDER: &str = "Microsoft-Windows-CodeIntegrity";
pub const CODE_INTEGRITY_EVENT_IDS: &[u32] = &[3004, 3033, 3089];

/// Default lookback window: 30 days in milliseconds.
pub const DEFAULT_LOOKBACK_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum CodeIntegrity XML events fetched per scan.
pub const DEFAULT_MAX_EVENTS: usize = 100;

/// Maximum timestamp delta (seconds) for fallback correlation between Event 3089
/// and its parent 3004/3033 event when `<Correlation ActivityID=...>` is absent.
const CORRELATION_WINDOW_SECS: i64 = 5;

const ZERO_GUID: &str = "{00000000-0000-0000-0000-000000000000}";

/// Build the `wevtutil` arguments to query CodeIntegrity Events `3004`, `3033`,
/// and `3089` as XML.
pub fn hvci_event_query(lookback_ms: u64, max_events: usize) -> Vec<String> {
    let filter = format!(
        "Provider[@Name='{CODE_INTEGRITY_PROVIDER}'] and (EventID=3004 or EventID=3033 or EventID=3089) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
    );
    event_xml::event_query(CODE_INTEGRITY_LOG, &filter, max_events)
}

/// One deduplicated driver identified as blocking HVCI / Memory Integrity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HvciBlockerDriver {
    /// Driver file name (e.g. `elbycdio.sys` or `oem42.inf`).
    pub filename: String,
    /// Full device or Windows path from the event log.
    pub device_path: String,
    /// CodeIntegrity event IDs observed for this driver (`3004`, `3033`).
    pub event_ids: Vec<u32>,
    /// Total number of blocking events recorded in the window.
    pub occurrences: usize,
    /// Most recent UTC timestamp (`SystemTime`) observed.
    pub latest_time: Option<String>,
    /// NTSTATUS / error code reported in the event (e.g. `0xc0000428`).
    pub status: Option<String>,
    /// Vendor or signer publisher (`PublisherName` from Event 3089 or file/INF metadata).
    pub vendor: Option<String>,
    /// Signing certificate issuer (`IssuerName` from Event 3089).
    pub issuer: Option<String>,
    /// Published INF package (e.g. `oem42.inf`), if known.
    pub package_inf: Option<String>,
    /// Driver file/package version, if enriched.
    pub driver_version: Option<String>,
    /// Kernel driver service name (e.g. `ElbyCDIO`), if enriched.
    pub service_name: Option<String>,
    /// Whether the driver carried valid page hashes (`PageHash` from Event 3089).
    pub page_hash: Option<bool>,
    /// Numeric `SignatureType` from Event 3089.
    pub signature_type: Option<u32>,
    /// Numeric `VerificationError` from Event 3089.
    pub verification_error: Option<u32>,
    /// Certificate expiration (`NotValidAfter` from Event 3089).
    pub not_valid_after: Option<String>,
    /// Current on-disk presence from enrichment (`Some(false)` = provably removed,
    /// `Some(true)` = still present, `None` = unknown / enrichment unavailable).
    pub file_exists: Option<bool>,
    /// Current on-disk UTC `LastWriteTime` (RFC 3339) from enrichment, used to
    /// drop findings once the user has updated the driver after the last block event.
    pub file_last_write_utc: Option<String>,
}

/// Human-readable label for CodeIntegrity `SignatureType` enum values.
pub fn signature_type_label(sig_type: u32) -> &'static str {
    match sig_type {
        0 => "Unsigned",
        1 => "Enterprise",
        2 => "Custom1",
        3 => "Custom2",
        4 => "Authenticode",
        5 => "Custom3",
        6 => "DynamicCodeGeneration",
        7 => "Store",
        8 => "Antimalware",
        9 => "MicrosoftStore",
        10 => "Custom4",
        11 => "Custom5",
        12 => "Microsoft",
        13 => "Windows",
        14 => "WHQL",
        _ => "Other",
    }
}

/// Normalize a raw `FileNameBuffer` or driver `PathName` value by stripping
/// NUL bytes, whitespace, and surrounding double quotes.
fn clean_event_path(raw: &str) -> String {
    raw.trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .trim_matches('"')
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string()
}

/// Extract the final filename component of a Windows or NT device path.
pub fn extract_driver_filename(path: &str) -> Option<String> {
    let cleaned = clean_event_path(path);
    if cleaned.is_empty() {
        return None;
    }
    let name = cleaned.rsplit(['\\', '/']).next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Whether `path` refers to a driver whose exact filename matches
/// `expected_filename` (case-insensitively), trimming quotes and requiring a
/// path separator boundary so suffix-sharing names like `mouhid.sys` or
/// `HDAudBus.sys` never match `hid.sys` or `bus.sys`.
pub fn driver_path_matches_filename(path: &str, expected_filename: &str) -> bool {
    let expected = clean_event_path(expected_filename);
    if expected.is_empty() {
        return false;
    }
    extract_driver_filename(path).is_some_and(|name| name.eq_ignore_ascii_case(&expected))
}

/// Whether `path` points to a kernel driver or driver package artifact
/// (`.sys` or `.inf`, case-insensitive).
///
/// User-mode `.dll` / `.exe` files blocked under CodeIntegrity Event 3033 (e.g.
/// CIG / ACG browser or LSASS DLL blocks) are deliberately excluded.
pub fn is_driver_artifact_path(path: &str) -> bool {
    let Some(name) = extract_driver_filename(path) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".sys") || lower.ends_with(".inf")
}

/// Extract `<Correlation ActivityID='...'/>` from each `<Event>...</Event>` block
/// in `xml`, aligned 1-to-1 with [`event_xml::parse_events`].
fn extract_activity_ids(xml: &str) -> Vec<Option<String>> {
    let mut ids = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_event_open(rest) {
        let body = &rest[start..];
        let end = body
            .find("</Event>")
            .map(|at| at + "</Event>".len())
            .unwrap_or(body.len());
        ids.push(extract_single_activity_id(&body[..end]));
        rest = &body[end..];
    }
    ids
}

fn find_event_open(text: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = text[from..].find("<Event") {
        let start = from + at;
        match text[start + "<Event".len()..].chars().next() {
            Some(' ' | '>' | '/' | '\t' | '\r' | '\n') => return Some(start),
            _ => from = start + "<Event".len(),
        }
    }
    None
}

fn find_correlation_open(text: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = text[from..].find("<Correlation") {
        let start = from + at;
        match text[start + "<Correlation".len()..].chars().next() {
            Some(' ' | '>' | '/' | '\t' | '\r' | '\n') => return Some(start),
            _ => from = start + "<Correlation".len(),
        }
    }
    None
}

fn extract_single_activity_id(event_xml: &str) -> Option<String> {
    let corr_pos = find_correlation_open(event_xml)?;
    let corr_slice = &event_xml[corr_pos..];
    let tag_end = corr_slice.find('>')?;
    let tag = &corr_slice[..tag_end];
    for quote in ['\'', '"'] {
        let needle = format!("ActivityID={quote}");
        let mut from = 0;
        while let Some(rel) = tag[from..].find(&needle) {
            let at = from + rel;
            let preceded_by_ws =
                at > 0 && matches!(tag.as_bytes()[at - 1], b' ' | b'\t' | b'\r' | b'\n');
            if preceded_by_ws {
                let value = &tag[at + needle.len()..];
                if let Some(end) = value.find(quote) {
                    let id = value[..end].trim();
                    if !id.is_empty() && !id.eq_ignore_ascii_case(ZERO_GUID) {
                        return Some(id.to_string());
                    }
                }
                break;
            }
            from = at + needle.len();
        }
    }
    None
}

#[derive(Debug, Clone)]
struct SignatureInfo {
    activity_id: Option<String>,
    filename_lower: Option<String>,
    logged: Option<DateTime<Utc>>,
    publisher: Option<String>,
    issuer: Option<String>,
    page_hash: Option<bool>,
    signature_type: Option<u32>,
    verification_error: Option<u32>,
    not_valid_after: Option<String>,
}

fn parse_optional_bool(raw: Option<&str>) -> Option<bool> {
    let s = raw?.trim();
    if s.eq_ignore_ascii_case("true") || s == "1" {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") || s == "0" {
        Some(false)
    } else {
        None
    }
}

fn parse_optional_u32(raw: Option<&str>) -> Option<u32> {
    let s = raw?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn non_empty_field(event: &EventRecord, names: &[&str]) -> Option<String> {
    for &name in names {
        if let Some(val) = event.data(name) {
            let cleaned = clean_event_path(val);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn parse_signature_event(event: &EventRecord, activity_id: Option<String>) -> SignatureInfo {
    let filename_lower = non_empty_field(event, &["FileNameBuffer", "FileName"])
        .and_then(|p| extract_driver_filename(&p))
        .map(|n| n.to_ascii_lowercase());
    SignatureInfo {
        activity_id,
        filename_lower,
        logged: event_xml::logged_at(event),
        publisher: non_empty_field(event, &["PublisherName", "SignerName"]),
        issuer: non_empty_field(event, &["IssuerName"]),
        page_hash: parse_optional_bool(event.data("PageHash")),
        signature_type: parse_optional_u32(event.data("SignatureType")),
        verification_error: parse_optional_u32(event.data("VerificationError")),
        not_valid_after: non_empty_field(event, &["NotValidAfter"]),
    }
}

#[derive(Debug, Clone)]
struct RawBlockEvent {
    event_id: u32,
    activity_id: Option<String>,
    logged: Option<DateTime<Utc>>,
    time_created: Option<String>,
    device_path: String,
    filename: String,
    filename_lower: String,
    status: Option<String>,
    package_inf: Option<String>,
    publisher: Option<String>,
    issuer: Option<String>,
    page_hash: Option<bool>,
    signature_type: Option<u32>,
    verification_error: Option<u32>,
    not_valid_after: Option<String>,
    /// True once at least one Event 3089 matched this block event via exact
    /// `<Correlation ActivityID=...>` equality, preventing fallback heuristics
    /// from polluting or overwriting its signature metadata.
    exact_sig_matched: bool,
}

impl RawBlockEvent {
    fn apply_signature(&mut self, sig: &SignatureInfo) {
        if self.publisher.is_none() {
            self.publisher = sig.publisher.clone();
        }
        if self.issuer.is_none() {
            self.issuer = sig.issuer.clone();
        }
        // Any signature reporting PageHash=false is a strong HVCI incompatibility signal.
        match (self.page_hash, sig.page_hash) {
            (_, Some(false)) => self.page_hash = Some(false),
            (None, Some(true)) => self.page_hash = Some(true),
            _ => {}
        }
        if self.signature_type.is_none() {
            self.signature_type = sig.signature_type;
        }
        match (self.verification_error, sig.verification_error) {
            (None, Some(v)) => self.verification_error = Some(v),
            (Some(0), Some(v)) if v != 0 => self.verification_error = Some(v),
            _ => {}
        }
        if self.not_valid_after.is_none() {
            self.not_valid_after = sig.not_valid_after.clone();
        }
    }
}

/// Parse `Microsoft-Windows-CodeIntegrity/Operational` XML output for Events
/// `3004`, `3033`, and `3089`, correlating signature metadata and deduplicating
/// incompatible `.sys` / `.inf` drivers.
pub fn parse_hvci_blockers_xml(xml: &str) -> Vec<HvciBlockerDriver> {
    let records = event_xml::parse_events(xml);
    let activity_ids = extract_activity_ids(xml);

    let mut block_events: Vec<RawBlockEvent> = Vec::new();
    let mut sig_events: Vec<SignatureInfo> = Vec::new();
    let mut discarded_activity_ids: HashSet<String> = HashSet::new();

    for (idx, record) in records.iter().enumerate() {
        if !record
            .provider
            .eq_ignore_ascii_case(CODE_INTEGRITY_PROVIDER)
        {
            continue;
        }
        let activity_id = activity_ids.get(idx).cloned().flatten();
        match record.event_id {
            3004 | 3033 => {
                let Some(path) = non_empty_field(record, &["FileNameBuffer", "FileName"]) else {
                    if let Some(aid) = activity_id {
                        discarded_activity_ids.insert(aid.to_ascii_lowercase());
                    }
                    continue;
                };
                if !is_driver_artifact_path(&path) {
                    if let Some(aid) = activity_id {
                        discarded_activity_ids.insert(aid.to_ascii_lowercase());
                    }
                    continue;
                }
                let Some(filename) = extract_driver_filename(&path) else {
                    if let Some(aid) = activity_id {
                        discarded_activity_ids.insert(aid.to_ascii_lowercase());
                    }
                    continue;
                };
                let filename_lower = filename.to_ascii_lowercase();
                let package_inf = non_empty_field(record, &["InfName", "PackageName"])
                    .or_else(|| filename_lower.ends_with(".inf").then(|| filename.clone()));
                block_events.push(RawBlockEvent {
                    event_id: record.event_id,
                    activity_id,
                    logged: event_xml::logged_at(record),
                    time_created: record.time_created.clone(),
                    device_path: path,
                    filename,
                    filename_lower,
                    status: non_empty_field(record, &["Status", "ErrorCode"]),
                    package_inf,
                    publisher: non_empty_field(record, &["PublisherName", "SignerName"]),
                    issuer: non_empty_field(record, &["IssuerName"]),
                    page_hash: parse_optional_bool(record.data("PageHash")),
                    signature_type: parse_optional_u32(record.data("SignatureType")),
                    verification_error: parse_optional_u32(record.data("VerificationError")),
                    not_valid_after: non_empty_field(record, &["NotValidAfter"]),
                    exact_sig_matched: false,
                });
            }
            3089 => {
                sig_events.push(parse_signature_event(record, activity_id));
            }
            _ => {}
        }
    }

    // Correlate each 3089 signature event with its matching 3004/3033 driver event.
    // Pass 1: exact ActivityID correlation (and discard 3089 events known to belong
    // to filtered-out non-driver .dll/.exe events so they can never pollute drivers).
    let mut sig_handled = vec![false; sig_events.len()];
    for (sig_idx, sig) in sig_events.iter().enumerate() {
        if sig
            .activity_id
            .as_deref()
            .is_some_and(|aid| discarded_activity_ids.contains(&aid.to_ascii_lowercase()))
        {
            sig_handled[sig_idx] = true;
            continue;
        }
        if sig
            .filename_lower
            .as_deref()
            .is_some_and(|f| !is_driver_artifact_path(f))
        {
            sig_handled[sig_idx] = true;
            continue;
        }
        if let Some(ref sig_aid) = sig.activity_id {
            for ev in &mut block_events {
                if ev
                    .activity_id
                    .as_deref()
                    .is_some_and(|aid| aid.eq_ignore_ascii_case(sig_aid))
                {
                    ev.apply_signature(sig);
                    ev.exact_sig_matched = true;
                    sig_handled[sig_idx] = true;
                }
            }
        }
    }

    // Pass 2: fallback filename / timestamp correlation for unmatched 3089 events.
    // Never correlate two events carrying different non-empty ActivityIDs and never
    // overwrite a driver event that already received an exact ActivityID match.
    for (sig_idx, sig) in sig_events.iter().enumerate() {
        if sig_handled[sig_idx] {
            continue;
        }
        let mut matched = false;
        // 2. Direct filename correlation when 3089 carries FileNameBuffer/FileName.
        if let Some(ref sig_file) = sig.filename_lower {
            for ev in &mut block_events {
                let conflicting_aid = sig.activity_id.is_some() && ev.activity_id.is_some();
                if !ev.exact_sig_matched && !conflicting_aid && ev.filename_lower == *sig_file {
                    ev.apply_signature(sig);
                    matched = true;
                }
            }
        }
        if matched {
            continue;
        }
        // 3. Fallback: closest 3004/3033 driver event within +/- CORRELATION_WINDOW_SECS,
        // only when ActivityID is absent on the 3089 event or on the blocker event and
        // the blocker has no exact ActivityID match yet.
        if let Some(sig_ts) = sig.logged {
            let best_idx = block_events
                .iter()
                .enumerate()
                .filter_map(|(i, ev)| {
                    if ev.exact_sig_matched {
                        return None;
                    }
                    if sig.activity_id.is_some() && ev.activity_id.is_some() {
                        return None;
                    }
                    let delta = (ev.logged? - sig_ts).num_seconds().abs();
                    (delta <= CORRELATION_WINDOW_SECS).then_some((delta, i))
                })
                .min_by_key(|&(delta, i)| (delta, i))
                .map(|(_, i)| i);
            if let Some(i) = best_idx {
                block_events[i].apply_signature(sig);
            }
        }
    }

    // Deduplicate by lowercase driver filename while preserving richest evidence.
    let mut by_name: BTreeMap<String, (Option<DateTime<Utc>>, HvciBlockerDriver)> = BTreeMap::new();
    for ev in block_events {
        let entry = by_name.entry(ev.filename_lower.clone()).or_insert_with(|| {
            (
                ev.logged,
                HvciBlockerDriver {
                    filename: ev.filename.clone(),
                    device_path: ev.device_path.clone(),
                    event_ids: Vec::new(),
                    occurrences: 0,
                    latest_time: ev.time_created.clone(),
                    status: ev.status.clone(),
                    vendor: ev.publisher.clone(),
                    issuer: ev.issuer.clone(),
                    package_inf: ev.package_inf.clone(),
                    driver_version: None,
                    service_name: None,
                    page_hash: ev.page_hash,
                    signature_type: ev.signature_type,
                    verification_error: ev.verification_error,
                    not_valid_after: ev.not_valid_after.clone(),
                    file_exists: None,
                    file_last_write_utc: None,
                },
            )
        });

        let (best_ts, driver) = entry;
        driver.occurrences += 1;
        if !driver.event_ids.contains(&ev.event_id) {
            driver.event_ids.push(ev.event_id);
            driver.event_ids.sort_unstable();
        }
        if ev.logged > *best_ts {
            *best_ts = ev.logged;
            driver.latest_time = ev.time_created;
            driver.device_path = ev.device_path;
        }
        if driver.status.is_none() {
            driver.status = ev.status;
        }
        if driver.vendor.is_none() {
            driver.vendor = ev.publisher;
        }
        if driver.issuer.is_none() {
            driver.issuer = ev.issuer;
        }
        if driver.package_inf.is_none() {
            driver.package_inf = ev.package_inf;
        }
        if driver.page_hash != Some(false) && ev.page_hash.is_some() {
            driver.page_hash = ev.page_hash;
        }
        if driver.signature_type.is_none() {
            driver.signature_type = ev.signature_type;
        }
        match (driver.verification_error, ev.verification_error) {
            (None, Some(v)) => driver.verification_error = Some(v),
            (Some(0), Some(v)) if v != 0 => driver.verification_error = Some(v),
            _ => {}
        }
        if driver.not_valid_after.is_none() {
            driver.not_valid_after = ev.not_valid_after;
        }
    }

    let mut drivers: Vec<HvciBlockerDriver> = by_name.into_values().map(|(_, d)| d).collect();
    drivers.sort_by(|a, b| {
        b.occurrences.cmp(&a.occurrences).then_with(|| {
            a.filename
                .to_ascii_lowercase()
                .cmp(&b.filename.to_ascii_lowercase())
        })
    });
    drivers
}

/// Build a safe PowerShell enrichment and current-state script that checks
/// whether each blocked driver file still exists on disk, reads its UTC
/// `LastWriteTime` and `VersionInfo`, and queries `Win32_SystemDriver` and
/// `Win32_PnPSignedDriver` (every runtime value quoted via [`ps_single_quoted`]).
pub fn build_driver_enrichment_script(drivers: &[HvciBlockerDriver]) -> String {
    let target_entries = drivers
        .iter()
        .map(|d| {
            format!(
                "@{{ file = {}; path = {} }}",
                ps_single_quoted(&d.filename),
                ps_single_quoted(&d.device_path)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"$targets = @({target_entries})
$winDir = Split-Path ([Environment]::SystemDirectory) -Parent
$sysDrivers = @()
try {{ $sysDrivers = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop) }} catch {{}}
$pnpDrivers = @()
try {{ $pnpDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop) }} catch {{}}
$results = foreach ($t in $targets) {{
  $f = $t.file
  $rawPath = $t.path.Trim().Trim('"').Trim()
  $svc = $sysDrivers | Where-Object {{
    if (-not $_.PathName) {{ return $false }}
    $pn = $_.PathName.Trim().Trim('"').Trim()
    if (-not $pn) {{ return $false }}
    if ($pn -match '^\\\?\?\\(.+)$') {{ $pn = $Matches[1] }}
    elseif ($pn -match '^\\SystemRoot\\(.+)$') {{ $pn = Join-Path $winDir $Matches[1] }}
    $base = ($pn -split '[\\/]')[-1]
    $base -and $base.Equals($f, [System.StringComparison]::OrdinalIgnoreCase)
  }} | Select-Object -First 1
  $pnp = $null
  if ($f.EndsWith('.inf', [System.StringComparison]::OrdinalIgnoreCase)) {{
    $pnp = $pnpDrivers | Where-Object {{ $_.InfName -and $_.InfName.Equals($f, [System.StringComparison]::OrdinalIgnoreCase) }} | Select-Object -First 1
  }} elseif ($svc -and $svc.Name) {{
    $pnp = $pnpDrivers | Where-Object {{ $_.DeviceName -and $_.InfName -and $_.InfName.ToLowerInvariant().StartsWith('oem') -and ($_.DeviceName -eq $svc.DisplayName) }} | Select-Object -First 1
  }}
  $resolved = ''
  if ($rawPath -match '^[A-Za-z]:\\') {{
    $resolved = $rawPath
  }} elseif ($rawPath -match '^\\\?\?\\([A-Za-z]:\\.+)$') {{
    $resolved = $Matches[1]
  }} elseif ($rawPath -match '^\\SystemRoot\\(.+)$') {{
    $resolved = Join-Path $winDir $Matches[1]
  }} elseif ($rawPath -match '^\\Device\\[^\\]+\\Windows\\(.+)$') {{
    $resolved = Join-Path $winDir $Matches[1]
  }} elseif ($svc -and $svc.PathName) {{
    $sp = $svc.PathName.Trim().Trim('"').Trim()
    if ($sp -match '^[A-Za-z]:\\') {{
      $resolved = $sp
    }} elseif ($sp -match '^\\\?\?\\([A-Za-z]:\\.+)$') {{
      $resolved = $Matches[1]
    }} elseif ($sp -match '^\\SystemRoot\\(.+)$') {{
      $resolved = Join-Path $winDir $Matches[1]
    }} elseif ($sp -match '^system32\\(.+)$') {{
      $resolved = Join-Path $winDir $sp
    }}
  }} elseif (-not ($rawPath -match '[\\/]')) {{
    if ($f.EndsWith('.inf', [System.StringComparison]::OrdinalIgnoreCase)) {{
      $resolved = Join-Path $winDir ('INF\' + $f)
    }} else {{
      $resolved = Join-Path ([Environment]::SystemDirectory) ('drivers\' + $f)
    }}
  }}
  $fileExists = $null
  $lastWriteUtc = ''
  $company = ''; $version = ''
  if ($resolved) {{
    try {{
      if (Test-Path -LiteralPath $resolved -ErrorAction Stop) {{
        $fileExists = $true
        $item = Get-Item -LiteralPath $resolved -ErrorAction Stop
        $lastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
        $vi = $item.VersionInfo
        if ($vi.CompanyName) {{ $company = $vi.CompanyName.Trim() }}
        if ($vi.FileVersion) {{ $version = $vi.FileVersion.Trim() }}
      }} else {{
        $drive = Split-Path -Qualifier $resolved -ErrorAction SilentlyContinue
        if ($drive -and (Test-Path -LiteralPath ($drive + '\') -ErrorAction Stop)) {{
          $fileExists = $false
        }}
      }}
    }} catch {{}}
  }}
  if (-not $company -and $pnp -and $pnp.DriverProviderName) {{ $company = [string]$pnp.DriverProviderName }}
  if (-not $version -and $pnp -and $pnp.DriverVersion) {{ $version = [string]$pnp.DriverVersion }}
  [PSCustomObject]@{{
    file = $f
    vendor = $company
    version = $version
    service = $(if ($svc) {{ [string]$svc.Name }} else {{ '' }})
    inf = $(if ($pnp -and $pnp.InfName) {{ [string]$pnp.InfName }} else {{ '' }})
    file_exists = $fileExists
    last_write_utc = $lastWriteUtc
  }}
}}
@($results) | ConvertTo-Json -Depth 3 -Compress"#
    )
}

#[derive(Debug, Deserialize)]
struct RawDriverEnrichment {
    #[serde(default)]
    file: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    service: String,
    #[serde(default)]
    inf: String,
    #[serde(default)]
    file_exists: Option<bool>,
    #[serde(default)]
    last_write_utc: Option<String>,
}

/// Merge JSON emitted by [`build_driver_enrichment_script`] into `drivers`.
pub fn apply_enrichment_json(drivers: &mut [HvciBlockerDriver], json: &str) -> Result<(), String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let items: Vec<RawDriverEnrichment> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed)
            .map_err(|e| format!("Could not parse driver enrichment JSON array: {e}"))?
    } else if trimmed.starts_with('{') {
        let single: RawDriverEnrichment = serde_json::from_str(trimmed)
            .map_err(|e| format!("Could not parse driver enrichment JSON object: {e}"))?;
        vec![single]
    } else {
        return Err("Unexpected driver enrichment payload".to_string());
    };

    for item in items {
        let Some(driver) = drivers
            .iter_mut()
            .find(|d| d.filename.eq_ignore_ascii_case(item.file.trim()))
        else {
            continue;
        };
        let vendor = item.vendor.trim();
        if driver.vendor.is_none() && !vendor.is_empty() {
            driver.vendor = Some(vendor.to_string());
        }
        let version = item.version.trim();
        if driver.driver_version.is_none() && !version.is_empty() {
            driver.driver_version = Some(version.to_string());
        }
        let service = item.service.trim();
        if driver.service_name.is_none() && !service.is_empty() {
            driver.service_name = Some(service.to_string());
        }
        let inf = item.inf.trim();
        if driver.package_inf.is_none() && !inf.is_empty() {
            driver.package_inf = Some(inf.to_string());
        }
        if item.file_exists.is_some() {
            driver.file_exists = item.file_exists;
        }
        if let Some(ts) = item
            .last_write_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            driver.file_last_write_utc = Some(ts.to_string());
        }
    }
    Ok(())
}

/// Drop drivers that are no longer active blockers so the finding stays
/// repaired after the user updates or uninstalls an incompatible driver:
/// - `file_exists == Some(false)`: the driver binary is provably gone from disk.
/// - `file_exists == Some(true)` and `file_last_write_utc` is strictly newer
///   than `latest_time`: the driver binary was updated after the last block event.
/// - `file_exists == None` (or timestamps unavailable): kept fail-safe.
pub fn retain_active_blockers(drivers: &mut Vec<HvciBlockerDriver>) {
    drivers.retain(|driver| match driver.file_exists {
        Some(false) => false,
        Some(true) => {
            let updated_since_block = driver
                .file_last_write_utc
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .zip(
                    driver
                        .latest_time
                        .as_deref()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok()),
                )
                .is_some_and(|(mtime, blocked_at)| {
                    mtime.with_timezone(&Utc) > blocked_at.with_timezone(&Utc)
                });
            !updated_since_block
        }
        None => true,
    });
}

fn format_driver_detail(driver: &HvciBlockerDriver) -> String {
    let mut parts = Vec::new();
    let vendor = driver.vendor.as_deref().unwrap_or("unknown vendor");
    parts.push(format!("Driver: {} ({vendor})", driver.filename));
    parts.push(format!("  Path: {}", driver.device_path));
    if let Some(ref inf) = driver.package_inf {
        parts.push(format!("  Package: {inf}"));
    }
    if let Some(ref svc) = driver.service_name {
        parts.push(format!("  Service: {svc}"));
    }
    if let Some(ref ver) = driver.driver_version {
        parts.push(format!("  Version: {ver}"));
    }
    let ev_ids = driver
        .event_ids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let last_seen = driver
        .latest_time
        .as_deref()
        .map(|t| format!("{} UTC", t.get(..19).unwrap_or(t).replace('T', " ")))
        .unwrap_or_else(|| "unknown time".to_string());
    parts.push(format!(
        "  CodeIntegrity events: {ev_ids} ({}x, latest: {last_seen})",
        driver.occurrences
    ));
    let mut sig_notes = Vec::new();
    if let Some(ref status) = driver.status {
        sig_notes.push(format!("Status={status}"));
    }
    if let Some(ph) = driver.page_hash {
        sig_notes.push(format!("PageHash={ph}"));
    }
    if let Some(st) = driver.signature_type {
        sig_notes.push(format!("SignatureType={st} ({})", signature_type_label(st)));
    }
    if let Some(ve) = driver.verification_error {
        sig_notes.push(format!("VerificationError={ve}"));
    }
    if let Some(ref issuer) = driver.issuer {
        sig_notes.push(format!("Issuer={issuer}"));
    }
    if let Some(ref exp) = driver.not_valid_after {
        sig_notes.push(format!("CertValidUntil={exp}"));
    }
    if !sig_notes.is_empty() {
        parts.push(format!("  Signing: {}", sig_notes.join(", ")));
    }
    parts.join("\n")
}

/// Build the structured `with_advice_only()` finding for detected HVCI blockers.
pub fn hvci_blockers_issue(drivers: &[HvciBlockerDriver]) -> Issue {
    let count = drivers.len();
    let title = if count == 1 {
        format!(
            "Incompatible driver '{}' blocks Memory Integrity (HVCI)",
            drivers[0].filename
        )
    } else {
        format!("{count} incompatible drivers block Memory Integrity (HVCI)")
    };

    let summary_list: Vec<String> = drivers
        .iter()
        .map(|d| match (&d.vendor, &d.package_inf) {
            (Some(v), Some(inf)) => format!("{} ({v}, {inf})", d.filename),
            (Some(v), None) => format!("{} ({v})", d.filename),
            (None, Some(inf)) => format!("{} ({inf})", d.filename),
            (None, None) => d.filename.clone(),
        })
        .collect();

    let details = drivers
        .iter()
        .map(format_driver_detail)
        .collect::<Vec<_>>()
        .join("\n");

    let known_infs: Vec<&str> = drivers
        .iter()
        .filter_map(|d| d.package_inf.as_deref())
        .collect();
    let uninstall_hint = if known_infs.is_empty() {
        "If the hardware or program is no longer used, uninstall its software first, then locate its published package with 'pnputil /enum-drivers' and remove it cleanly with 'pnputil /delete-driver oemXX.inf /uninstall'.".to_string()
    } else {
        format!(
            "If the hardware or program is no longer used, uninstall its software first, then remove its driver package cleanly with: {}",
            known_infs
                .iter()
                .map(|inf| format!("pnputil /delete-driver {inf} /uninstall"))
                .collect::<Vec<_>>()
                .join(" ; ")
        )
    };

    let steps = vec![
        format!(
            "{BY_HAND}Check for updated HVCI-compatible driver versions from the vendor or Windows Update for: {}.",
            summary_list.join(", ")
        ),
        format!("{BY_HAND}{uninstall_hint}"),
        format!(
            "{BY_HAND}NEVER delete .sys files blindly from C:\\Windows\\System32\\drivers — removing a registered kernel driver file without uninstalling its driver package or service can prevent Windows from booting."
        ),
        format!(
            "{BY_HAND}Restart Windows after updating or uninstalling the incompatible driver(s), then enable Memory Integrity under Windows Security -> Device security -> Core isolation -> Memory integrity."
        ),
    ];

    Issue::new(
        HVCI_BLOCKERS_ID,
        "tweaks",
        title,
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::Low,
        format!(
            "Windows Code Integrity logged {} legacy or incompatible kernel driver(s) ({}) that prevent Memory Integrity (HVCI / Core Isolation) from turning on or fail code-integrity verification. Update or properly uninstall the affected driver package(s).",
            count,
            summary_list.join(", ")
        ),
        details,
        "Update or cleanly uninstall the incompatible driver package(s) via the vendor installer, Device Manager, or pnputil",
        steps,
    )
    .with_advice_only()
}

/// Scan `Microsoft-Windows-CodeIntegrity/Operational` for HVCI driver blockers.
pub(crate) async fn scan(runner: &dyn CommandRunner, not_checked: &Unchecked) -> Vec<Issue> {
    let args = hvci_event_query(DEFAULT_LOOKBACK_MS, DEFAULT_MAX_EVENTS);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = runner
        .run("wevtutil.exe", &arg_refs, Duration::from_secs(20))
        .await;

    // Validate exit code via `event_xml::read_events` first so refused/denied
    // queries are recorded as Unchecked rather than silently healthy.
    let xml = match out {
        Ok(ref cmd_out) if cmd_out.success => cmd_out.stdout.clone(),
        other => {
            let _ = event_xml::read_events(other);
            not_checked.push(HVCI_BLOCKERS_NOT_CHECKED);
            return Vec::new();
        }
    };

    let mut drivers = parse_hvci_blockers_xml(&xml);
    if drivers.is_empty() {
        return Vec::new();
    }

    // Best-effort enrichment & current-state check (never fails the scan; keeps
    // XML-detected drivers when enrichment fails or state is unknown).
    let script = build_driver_enrichment_script(&drivers);
    if let Ok(enrich_out) = runner
        .query_powershell(&script, Duration::from_secs(15))
        .await
        && enrich_out.success
        && apply_enrichment_json(&mut drivers, &enrich_out.stdout).is_ok()
    {
        retain_active_blockers(&mut drivers);
    }

    if drivers.is_empty() {
        return Vec::new();
    }

    vec![hvci_blockers_issue(&drivers)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};

    // Real Windows 11 CodeIntegrity/Operational capture containing user-mode .dll
    // Event 3033 and ActivityID-correlated Event 3089 signature records.
    const REAL_CODE_INTEGRITY_3033_3089: &[u8] =
        include_bytes!("../../../tests/fixtures/events/wevtutil_code_integrity_3033_3089.bin");

    // Constructed XML fixture for kernel .sys HVCI blocks (3004/3033 + 3089):
    // no legacy HVCI-blocking kernel drivers are installed on the capture host.
    const CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED: &str = r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3004</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-10T14:22:01.1000000Z'/>
    <Correlation ActivityID='{11111111-aaaa-bbbb-cccc-222222222222}'/>
  </System>
  <EventData>
    <Data Name='FileNameLength'>59</Data>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\elbycdio.sys</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3089</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime='2026-12-10T14:22:01.1050000Z'/>
    <Correlation ActivityID='{11111111-aaaa-bbbb-cccc-222222222222}'/>
  </System>
  <EventData>
    <Data Name='TotalSignatureCount'>1</Data>
    <Data Name='Signature'>0</Data>
    <Data Name='PageHash'>false</Data>
    <Data Name='SignatureType'>4</Data>
    <Data Name='VerificationError'>11</Data>
    <Data Name='PublisherName'>Elaborate Bytes AG</Data>
    <Data Name='IssuerName'>VeriSign Class 3 Code Signing 2010 CA</Data>
    <Data Name='NotValidAfter'>2018-06-01T23:59:59Z</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3033</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-09T09:10:00.000Z'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\SystemRoot\System32\drivers\ELBYCDIO.SYS</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3033</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-10T15:00:00.000Z'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\SomeApp\overlay.dll</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3033</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-10T16:00:00.000Z'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\legacycam.sys</Data>
    <Data Name='Status'>0xc0000603</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>
    <EventID>3089</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime='2026-12-10T16:00:01.000Z'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='SignatureType'>0</Data>
    <Data Name='PublisherName'>OldCam Devices Ltd.</Data>
  </EventData>
</Event>
"#;

    #[tokio::test]
    async fn driver_enrichment_script_parses_in_powershell_with_safe_quoting() {
        let script = build_driver_enrichment_script(&[
            HvciBlockerDriver {
                filename: "elbycdio.sys".to_string(),
                device_path:
                    r"\Device\HarddiskVolume3\Windows\System32\DriverStore\FileRepository\elby_1.0\elbycdio.sys"
                        .to_string(),
                ..Default::default()
            },
            HvciBlockerDriver {
                filename: "weird'name$(calc).sys".to_string(),
                device_path: r"\SystemRoot\System32\drivers\weird'name$(calc).sys".to_string(),
                ..Default::default()
            },
        ]);
        assert!(script.contains("'weird''name$(calc).sys'"), "{script}");
        assert!(
            script.contains(r"DriverStore\FileRepository\elby_1.0\elbycdio.sys"),
            "{script}"
        );
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    }

    #[tokio::test]
    async fn parses_real_captured_code_integrity_3033_3089_without_false_positives() {
        let xml = decode_output_in(REAL_CODE_INTEGRITY_3033_3089, CodePage::of("wevtutil.exe"));
        let raw_events = event_xml::parse_events(&xml);
        assert!(
            raw_events.iter().any(|e| e.event_id == 3033),
            "fixture must contain real Event 3033"
        );
        assert!(
            raw_events.iter().any(|e| e.event_id == 3089),
            "fixture must contain real ActivityID-correlated Event 3089"
        );
        // Real 3033 on the host is a user-mode .dll (not .sys/.inf) -> zero false positives.
        assert!(parse_hvci_blockers_xml(&xml).is_empty());

        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(xml));
        let not_checked = Unchecked::default();
        let issues = scan(&mock, &not_checked).await;
        assert!(issues.is_empty(), "{issues:?}");
        assert!(not_checked.notes().is_empty(), "{:?}", not_checked.notes());
    }

    #[test]
    fn parses_deduplicates_correlates_3089_and_ignores_non_driver_dlls() {
        let drivers = parse_hvci_blockers_xml(CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED);
        // overlay.dll must be excluded; elbycdio.sys deduplicated across 3004 + 3033;
        // legacycam.sys correlated via timestamp fallback.
        assert_eq!(drivers.len(), 2, "{drivers:?}");

        let elby = &drivers[0];
        assert_eq!(elby.filename, "elbycdio.sys");
        assert_eq!(elby.occurrences, 2);
        assert_eq!(elby.event_ids, vec![3004, 3033]);
        assert_eq!(elby.vendor.as_deref(), Some("Elaborate Bytes AG"));
        assert_eq!(
            elby.issuer.as_deref(),
            Some("VeriSign Class 3 Code Signing 2010 CA")
        );
        assert_eq!(elby.page_hash, Some(false));
        assert_eq!(elby.signature_type, Some(4));
        assert_eq!(elby.verification_error, Some(11));
        assert_eq!(elby.status.as_deref(), Some("0xc0000428"));

        let cam = &drivers[1];
        assert_eq!(cam.filename, "legacycam.sys");
        assert_eq!(cam.occurrences, 1);
        assert_eq!(cam.event_ids, vec![3033]);
        assert_eq!(cam.vendor.as_deref(), Some("OldCam Devices Ltd."));
        assert_eq!(cam.page_hash, Some(false));
        assert_eq!(cam.signature_type, Some(0));
    }

    #[test]
    fn filters_driver_artifacts_to_sys_and_inf_only() {
        assert!(is_driver_artifact_path(
            r"\Device\HarddiskVolume3\Windows\System32\drivers\foo.sys"
        ));
        assert!(is_driver_artifact_path(r"C:\Windows\INF\oem42.INF"));
        assert!(!is_driver_artifact_path(r"C:\Program Files\App\hook.dll"));
        assert!(!is_driver_artifact_path(r"C:\Tools\helper.exe"));
        assert!(!is_driver_artifact_path(""));
    }

    #[tokio::test]
    async fn scan_enriches_and_emits_advice_only_finding_with_by_hand_steps() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "wevtutil.exe",
            CmdOutput::ok(CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED),
        );
        mock.add_response(
            "Win32_SystemDriver",
            CmdOutput::ok(
                r#"[{"file":"elbycdio.sys","vendor":"Elaborate Bytes AG","version":"6.1.4.0","service":"ElbyCDIO","inf":"oem19.inf","file_exists":true,"last_write_utc":"2020-01-15T12:00:00.0000000Z"},{"file":"legacycam.sys","vendor":"OldCam Devices Ltd.","version":"1.0.2.0","service":"LegacyCam","inf":"oem42.inf","file_exists":true,"last_write_utc":"2026-12-10T16:00:00.0000000Z"}]"#,
            ),
        );

        let not_checked = Unchecked::default();
        let issues = scan(&mock, &not_checked).await;
        assert!(not_checked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, HVCI_BLOCKERS_ID);
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.risk_score, RiskScore::Low);
        assert!(issue.advice_only);
        assert!(!issue.is_selected);
        assert!(!issue.requires_reboot);
        assert!(issue.technical_details.contains("elbycdio.sys"));
        assert!(issue.technical_details.contains("Elaborate Bytes AG"));
        assert!(issue.technical_details.contains("oem19.inf"));
        assert!(issue.technical_details.contains("PageHash=false"));
        assert!(issue.technical_details.contains("legacycam.sys"));
        assert!(issue.technical_details.contains("oem42.inf"));
        assert!(
            issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)),
            "{:?}",
            issue.fix_steps
        );
        assert!(
            issue
                .fix_steps
                .iter()
                .any(|s| s.contains("pnputil /delete-driver oem19.inf /uninstall")),
            "{:?}",
            issue.fix_steps
        );
        assert!(
            issue
                .fix_steps
                .iter()
                .any(|s| s.contains("NEVER delete .sys files blindly")),
            "{:?}",
            issue.fix_steps
        );
    }

    #[tokio::test]
    async fn scan_drops_removed_or_updated_drivers_and_keeps_unknown_or_failed_enrichment() {
        // Case 1: One driver removed (file_exists=false) and one updated after its last block
        // event (last_write_utc > 2026-12-10T16:00:00Z) -> finding stays repaired (empty).
        let mock_repaired = MockCommandRunner::new();
        mock_repaired.add_response(
            "wevtutil.exe",
            CmdOutput::ok(CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED),
        );
        mock_repaired.add_response(
            "Win32_SystemDriver",
            CmdOutput::ok(
                r#"[{"file":"elbycdio.sys","file_exists":false,"last_write_utc":""},{"file":"legacycam.sys","file_exists":true,"last_write_utc":"2026-12-11T08:00:00.0000000Z"}]"#,
            ),
        );
        let nc1 = Unchecked::default();
        let issues1 = scan(&mock_repaired, &nc1).await;
        assert!(issues1.is_empty(), "{issues1:?}");
        assert!(nc1.notes().is_empty());

        // Case 2: One driver removed, one driver has file_exists=null (unknown) -> only the
        // unknown driver is retained fail-safe.
        let mock_mixed = MockCommandRunner::new();
        mock_mixed.add_response(
            "wevtutil.exe",
            CmdOutput::ok(CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED),
        );
        mock_mixed.add_response(
            "Win32_SystemDriver",
            CmdOutput::ok(
                r#"[{"file":"elbycdio.sys","file_exists":false,"last_write_utc":""},{"file":"legacycam.sys","file_exists":null,"last_write_utc":""}]"#,
            ),
        );
        let nc2 = Unchecked::default();
        let issues2 = scan(&mock_mixed, &nc2).await;
        assert_eq!(issues2.len(), 1);
        assert!(issues2[0].technical_details.contains("legacycam.sys"));
        assert!(!issues2[0].technical_details.contains("elbycdio.sys"));

        // Case 3: Enrichment PowerShell query fails -> keep XML-detected drivers fail-safe.
        let mock_fail = MockCommandRunner::new();
        mock_fail.add_response(
            "wevtutil.exe",
            CmdOutput::ok(CODE_INTEGRITY_BLOCKERS_XML_CONSTRUCTED),
        );
        mock_fail.add_response("Win32_SystemDriver", CmdOutput::failed(1, "CIM error"));
        let nc3 = Unchecked::default();
        let issues3 = scan(&mock_fail, &nc3).await;
        assert_eq!(issues3.len(), 1);
        assert!(issues3[0].technical_details.contains("elbycdio.sys"));
        assert!(issues3[0].technical_details.contains("legacycam.sys"));
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_code_integrity_log_query_fails() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "wevtutil.exe",
            CmdOutput::failed(15007, "The specified channel could not be found."),
        );

        let not_checked = Unchecked::default();
        let issues = scan(&mock, &not_checked).await;
        assert!(issues.is_empty());
        assert_eq!(not_checked.notes(), vec![HVCI_BLOCKERS_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn scan_returns_empty_when_no_driver_blockers_exist() {
        let mock = MockCommandRunner::new();
        // Only a user-mode DLL block -> zero driver blockers, enrichment not even run.
        let dll_only = "<Event xmlns='x'><System><Provider Name='Microsoft-Windows-CodeIntegrity'/><EventID>3033</EventID></System>\
            <EventData><Data Name='FileNameBuffer'>\\Device\\HarddiskVolume3\\Program Files\\App\\mod.dll</Data></EventData></Event>";
        mock.add_response("wevtutil.exe", CmdOutput::ok(dll_only));

        let not_checked = Unchecked::default();
        let issues = scan(&mock, &not_checked).await;
        assert!(issues.is_empty());
        assert!(not_checked.notes().is_empty());
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("Win32_SystemDriver")),
            "Enrichment must not run when no driver blockers exist: {:?}",
            mock.executed()
        );
    }

    #[test]
    fn driver_path_matching_handles_quotes_and_rejects_suffix_collisions() {
        assert_eq!(
            extract_driver_filename(r#""C:\Windows\System32\drivers\hid.sys""#).as_deref(),
            Some("hid.sys")
        );
        assert_eq!(
            extract_driver_filename(r#""\??\C:\Program Files\Vendor\hid.sys""#).as_deref(),
            Some("hid.sys")
        );
        assert!(driver_path_matches_filename(
            r#""C:\Windows\System32\drivers\hid.sys""#,
            "hid.sys"
        ));
        assert!(driver_path_matches_filename(
            r"\SystemRoot\System32\drivers\HID.SYS",
            "hid.sys"
        ));
        assert!(driver_path_matches_filename(
            r#""\??\C:\Windows\System32\drivers\bus.sys""#,
            "bus.sys"
        ));
        // Suffix collisions MUST NOT match.
        assert!(!driver_path_matches_filename(
            r"C:\Windows\System32\drivers\mouhid.sys",
            "hid.sys"
        ));
        assert!(!driver_path_matches_filename(
            r"C:\Windows\System32\drivers\kbdhid.sys",
            "hid.sys"
        ));
        assert!(!driver_path_matches_filename(
            r"C:\Windows\System32\drivers\HDAudBus.sys",
            "bus.sys"
        ));
    }

    #[test]
    fn enrichment_powershell_filter_matches_quoted_paths_and_rejects_suffix_collisions() {
        let script = build_driver_enrichment_script(&[
            HvciBlockerDriver {
                filename: "hid.sys".to_string(),
                device_path: r#""C:\Program Files\Vendor\hid.sys""#.to_string(),
                ..Default::default()
            },
            HvciBlockerDriver {
                filename: "ntdrv.sys".to_string(),
                device_path: r#""\??\C:\Drivers\ntdrv.sys""#.to_string(),
                ..Default::default()
            },
        ]);
        // Both `$t.path` and `Win32_SystemDriver.PathName` must strip surrounding quotes,
        // normalize `\??\` / `\SystemRoot\`, extract the exact basename, and compare with
        // OrdinalIgnoreCase rather than suffix `EndsWith`.
        assert!(script.contains(r#"$rawPath = $t.path.Trim().Trim('"').Trim()"#));
        assert!(script.contains(r#"$pn = $_.PathName.Trim().Trim('"').Trim()"#));
        assert!(script.contains(r"$base = ($pn -split '[\\/]')[-1]"));
        assert!(
            script.contains(
                "$base -and $base.Equals($f, [System.StringComparison]::OrdinalIgnoreCase)"
            )
        );
        assert!(
            !script.contains("PathName.EndsWith("),
            "enrichment script must not use suffix EndsWith matching: {script}"
        );
    }

    #[test]
    fn unrelated_dll_3089_events_never_pollute_kernel_drivers_via_timestamp_fallback() {
        // 1. a.sys ({AAA}) without its own 3089 + overlay.dll 3033 & 3089 ({BBB}) 1s later:
        //    {BBB} must never pollute a.sys.
        let xml_no_own_sig = r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3004</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.000Z'/>
    <Correlation ActivityID='{aaaaaaaa-1111-1111-1111-111111111111}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\a.sys</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3033</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:01.000Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\App\overlay.dll</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:01.050Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='VerificationError'>11</Data>
    <Data Name='PublisherName'>Unrelated DLL Vendor</Data>
    <Data Name='IssuerName'>Unrelated DLL CA</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:02.000Z'/>
    <Correlation ActivityID='{cccccccc-3333-3333-3333-333333333333}'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='VerificationError'>24</Data>
    <Data Name='PublisherName'>Orphan Foreign Activity Vendor</Data>
  </EventData>
</Event>
"#;
        let drivers = parse_hvci_blockers_xml(xml_no_own_sig);
        assert_eq!(drivers.len(), 1, "{drivers:?}");
        assert_eq!(drivers[0].filename, "a.sys");
        assert_eq!(drivers[0].vendor, None);
        assert_eq!(drivers[0].issuer, None);
        assert_eq!(drivers[0].page_hash, None);
        assert_eq!(drivers[0].verification_error, None);

        // 2. a.sys ({AAA}) WITH its own exact-ActivityID 3089 (PageHash=true, VerificationError=0),
        //    plus an unattributed 3089 (no ActivityID, PageHash=false, VerificationError=99) appearing
        //    BEFORE {AAA}'s 3089 and a {BBB} .dll 3089 -> exact match wins and is never overwritten.
        let xml_with_own_sig = r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.500Z'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='VerificationError'>99</Data>
    <Data Name='PublisherName'>Noisy Unattributed Vendor</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3004</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.000Z'/>
    <Correlation ActivityID='{aaaaaaaa-1111-1111-1111-111111111111}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\a.sys</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.010Z'/>
    <Correlation ActivityID='{aaaaaaaa-1111-1111-1111-111111111111}'/>
  </System>
  <EventData>
    <Data Name='PageHash'>true</Data>
    <Data Name='VerificationError'>0</Data>
    <Data Name='PublisherName'>Real Driver Vendor</Data>
    <Data Name='IssuerName'>Real Driver CA</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3033</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:01.000Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\App\overlay.dll</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:01.010Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='VerificationError'>11</Data>
    <Data Name='PublisherName'>Unrelated DLL Vendor</Data>
  </EventData>
</Event>
"#;
        let drivers2 = parse_hvci_blockers_xml(xml_with_own_sig);
        assert_eq!(drivers2.len(), 1, "{drivers2:?}");
        assert_eq!(drivers2[0].vendor.as_deref(), Some("Real Driver Vendor"));
        assert_eq!(drivers2[0].issuer.as_deref(), Some("Real Driver CA"));
        assert_eq!(drivers2[0].page_hash, Some(true));
        assert_eq!(drivers2[0].verification_error, Some(0));

        // 3. Blocker WITHOUT ActivityID + discarded .dll 3033 & 3089 WITH {BBB} within 1s:
        //    {BBB} is known to belong to the discarded .dll, so it must NOT pollute the driver.
        let xml_discarded_aid = r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3033</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.000Z'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\legacy.sys</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3033</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.500Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\App\overlay.dll</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.600Z'/>
    <Correlation ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'/>
  </System>
  <EventData>
    <Data Name='PageHash'>false</Data>
    <Data Name='PublisherName'>Unrelated DLL Vendor</Data>
  </EventData>
</Event>
"#;
        let drivers3 = parse_hvci_blockers_xml(xml_discarded_aid);
        assert_eq!(drivers3.len(), 1, "{drivers3:?}");
        assert_eq!(drivers3[0].filename, "legacy.sys");
        assert_eq!(drivers3[0].vendor, None);
        assert_eq!(drivers3[0].page_hash, None);
    }

    #[test]
    fn extract_single_activity_id_ignores_related_activity_id_attribute() {
        let rel = "{11111111-1111-1111-1111-111111111111}";
        let real = "{22222222-2222-2222-2222-222222222222}";

        // Only RelatedActivityID present (single or double quotes) -> None.
        assert_eq!(
            extract_single_activity_id(&format!(
                "<Event><System><Correlation RelatedActivityID='{rel}'/></System></Event>"
            )),
            None
        );
        assert_eq!(
            extract_single_activity_id(&format!(
                r#"<Event><System><Correlation RelatedActivityID="{rel}"/></System></Event>"#
            )),
            None
        );

        // RelatedActivityID appears BEFORE ActivityID -> returns real ActivityID.
        assert_eq!(
            extract_single_activity_id(&format!(
                "<Event><System><Correlation RelatedActivityID='{rel}' ActivityID='{real}'/></System></Event>"
            ))
            .as_deref(),
            Some(real)
        );
        assert_eq!(
            extract_single_activity_id(&format!(
                "<Event><System><Correlation\n\tRelatedActivityID='{rel}'\n\tActivityID=\"{real}\"/></System></Event>"
            ))
            .as_deref(),
            Some(real)
        );

        // ActivityID before RelatedActivityID -> returns real ActivityID.
        assert_eq!(
            extract_single_activity_id(&format!(
                "<Event><System><Correlation ActivityID='{real}' RelatedActivityID='{rel}'/></System></Event>"
            ))
            .as_deref(),
            Some(real)
        );

        // Zero ActivityID with non-zero RelatedActivityID -> None.
        assert_eq!(
            extract_single_activity_id(&format!(
                "<Event><System><Correlation RelatedActivityID='{rel}' ActivityID='{ZERO_GUID}'/></System></Event>"
            )),
            None
        );

        // End-to-end XML correlation matches real ActivityID, never RelatedActivityID.
        let xml = format!(
            r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3004</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.000Z'/>
    <Correlation RelatedActivityID='{rel}' ActivityID='{real}'/>
  </System>
  <EventData>
    <Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\target.sys</Data>
    <Data Name='Status'>0xc0000428</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.010Z'/>
    <Correlation ActivityID='{rel}'/>
  </System>
  <EventData>
    <Data Name='PublisherName'>Wrong Related Vendor</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-CodeIntegrity'/>
    <EventID>3089</EventID>
    <TimeCreated SystemTime='2026-12-10T10:00:00.020Z'/>
    <Correlation ActivityID='{real}'/>
  </System>
  <EventData>
    <Data Name='PublisherName'>Real Activity Vendor</Data>
  </EventData>
</Event>
"#
        );
        let drivers = parse_hvci_blockers_xml(&xml);
        assert_eq!(drivers.len(), 1, "{drivers:?}");
        assert_eq!(drivers[0].filename, "target.sys");
        assert_eq!(drivers[0].vendor.as_deref(), Some("Real Activity Vendor"));
    }
}
