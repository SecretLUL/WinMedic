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
        // Direct filename correlation when 3089 carries FileNameBuffer/FileName.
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
        // Closest 3004/3033 driver event within +/- CORRELATION_WINDOW_SECS,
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

    // Failed or refused wevtutil queries must be recorded as Unchecked rather
    // than silently healthy.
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

    const REAL_CODE_INTEGRITY_3033_3089: &[u8] =
        include_bytes!("../../../tests/fixtures/events/wevtutil_code_integrity_3033_3089.bin");

    fn ci_event(id: u32, time: &str, corr: &str, data: &str) -> String {
        let corr_xml = if corr.is_empty() {
            String::new()
        } else {
            format!("<Correlation {corr}/>")
        };
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-CodeIntegrity'/><EventID>{id}</EventID><TimeCreated SystemTime='{time}'/>{corr_xml}</System><EventData>{data}</EventData></Event>"
        )
    }

    fn blockers_xml() -> String {
        let a = "ActivityID='{11111111-aaaa-bbbb-cccc-222222222222}'";
        [
            ci_event(3004, "2026-12-10T14:22:01.100Z", a, r"<Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\elbycdio.sys</Data><Data Name='Status'>0xc0000428</Data>"),
            ci_event(3089, "2026-12-10T14:22:01.105Z", a, "<Data Name='PageHash'>false</Data><Data Name='SignatureType'>4</Data><Data Name='VerificationError'>11</Data><Data Name='PublisherName'>Elaborate Bytes AG</Data><Data Name='IssuerName'>VeriSign Class 3 Code Signing 2010 CA</Data>"),
            ci_event(3033, "2026-12-09T09:10:00.000Z", "", r"<Data Name='FileNameBuffer'>\SystemRoot\System32\drivers\ELBYCDIO.SYS</Data><Data Name='Status'>0xc0000428</Data>"),
            ci_event(3033, "2026-12-10T15:00:00.000Z", "", r"<Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\SomeApp\overlay.dll</Data><Data Name='Status'>0xc0000428</Data>"),
            ci_event(3033, "2026-12-10T16:00:00.000Z", "", r"<Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Windows\System32\drivers\legacycam.sys</Data><Data Name='Status'>0xc0000603</Data>"),
            ci_event(3089, "2026-12-10T16:00:01.000Z", "", "<Data Name='PageHash'>false</Data><Data Name='SignatureType'>0</Data><Data Name='PublisherName'>OldCam Devices Ltd.</Data>"),
        ].concat()
    }

    #[tokio::test]
    async fn enrichment_script_parses_with_safe_quoting_and_exact_basename_match() {
        let script = build_driver_enrichment_script(&[
            HvciBlockerDriver { filename: "elbycdio.sys".into(), device_path: r"\Device\HarddiskVolume3\Windows\System32\DriverStore\FileRepository\elby_1.0\elbycdio.sys".into(), ..Default::default() },
            HvciBlockerDriver { filename: "weird'name$(calc).sys".into(), device_path: r"\SystemRoot\System32\drivers\weird'name$(calc).sys".into(), ..Default::default() },
        ]);
        assert!(script.contains("'weird''name$(calc).sys'"));
        assert!(script.contains("OrdinalIgnoreCase") && !script.contains("PathName.EndsWith("));
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    }

    #[tokio::test]
    async fn parses_real_code_integrity_fixture_and_blockers_xml() {
        let xml = decode_output_in(REAL_CODE_INTEGRITY_3033_3089, CodePage::of("wevtutil.exe"));
        let raw = event_xml::parse_events(&xml);
        assert!(raw.iter().any(|e| e.event_id == 3033) && raw.iter().any(|e| e.event_id == 3089));
        assert!(parse_hvci_blockers_xml(&xml).is_empty());

        let m = MockCommandRunner::new();
        m.add_response("wevtutil.exe", CmdOutput::ok(xml));
        let nc = Unchecked::default();
        assert!(scan(&m, &nc).await.is_empty() && nc.notes().is_empty());

        let drivers = parse_hvci_blockers_xml(&blockers_xml());
        assert_eq!(drivers.len(), 2);
        assert_eq!(
            (
                drivers[0].filename.as_str(),
                drivers[0].occurrences,
                drivers[0].event_ids.as_slice()
            ),
            ("elbycdio.sys", 2, &[3004, 3033][..])
        );
        assert_eq!(
            (
                drivers[0].vendor.as_deref(),
                drivers[0].page_hash,
                drivers[0].signature_type,
                drivers[0].verification_error
            ),
            (Some("Elaborate Bytes AG"), Some(false), Some(4), Some(11))
        );
        assert_eq!(
            (drivers[1].filename.as_str(), drivers[1].vendor.as_deref()),
            ("legacycam.sys", Some("OldCam Devices Ltd."))
        );
    }

    #[tokio::test]
    async fn scan_enriches_filters_updated_and_handles_failures() {
        let xml = blockers_xml();
        for (case, drv_json, expect_drivers) in [
            (
                "enriched",
                Ok(
                    r#"[{"file":"elbycdio.sys","vendor":"Elaborate Bytes AG","inf":"oem19.inf","file_exists":true,"last_write_utc":"2020-01-15T12:00:00Z"},{"file":"legacycam.sys","vendor":"OldCam Devices Ltd.","inf":"oem42.inf","file_exists":true,"last_write_utc":"2026-12-10T16:00:00Z"}]"#,
                ),
                &["elbycdio.sys", "legacycam.sys"][..],
            ),
            (
                "removed_and_updated",
                Ok(
                    r#"[{"file":"elbycdio.sys","file_exists":false,"last_write_utc":""},{"file":"legacycam.sys","file_exists":true,"last_write_utc":"2026-12-11T08:00:00Z"}]"#,
                ),
                &[][..],
            ),
            (
                "unknown_kept_failsafe",
                Ok(
                    r#"[{"file":"elbycdio.sys","file_exists":false,"last_write_utc":""},{"file":"legacycam.sys","file_exists":null,"last_write_utc":""}]"#,
                ),
                &["legacycam.sys"][..],
            ),
            (
                "enrichment_failed_failsafe",
                Err("CIM error"),
                &["elbycdio.sys", "legacycam.sys"][..],
            ),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("wevtutil.exe", CmdOutput::ok(&xml));
            m.add_response(
                "Win32_SystemDriver",
                match drv_json {
                    Ok(j) => CmdOutput::ok(j),
                    Err(e) => CmdOutput::failed(1, e),
                },
            );
            let nc = Unchecked::default();
            let issues = scan(&m, &nc).await;
            assert!(nc.notes().is_empty(), "{case}");
            if expect_drivers.is_empty() {
                assert!(issues.is_empty(), "{case}: {issues:?}");
            } else {
                let i = &issues[0];
                assert_eq!(
                    (
                        i.id.as_str(),
                        i.severity,
                        i.risk_score,
                        i.advice_only,
                        i.is_selected
                    ),
                    (
                        HVCI_BLOCKERS_ID,
                        Severity::Warning,
                        RiskScore::Low,
                        true,
                        false
                    ),
                    "{case}"
                );
                assert!(i.fix_steps.iter().all(|s| s.starts_with(BY_HAND)), "{case}");
                for d in expect_drivers {
                    assert!(i.technical_details.contains(d), "{case}: missing {d}");
                }
            }
        }

        let fail = MockCommandRunner::new();
        fail.add_response("wevtutil.exe", CmdOutput::failed(15007, "missing channel"));
        let nc = Unchecked::default();
        assert!(scan(&fail, &nc).await.is_empty());
        assert_eq!(nc.notes(), vec![HVCI_BLOCKERS_NOT_CHECKED]);

        let dll_only = MockCommandRunner::new();
        dll_only.add_response("wevtutil.exe", CmdOutput::ok(ci_event(3033, "2026-12-10T10:00:00Z", "", r"<Data Name='FileNameBuffer'>\Device\HarddiskVolume3\Program Files\App\mod.dll</Data>")));
        assert!(scan(&dll_only, &Unchecked::default()).await.is_empty());
        assert!(
            !dll_only
                .executed()
                .iter()
                .any(|c| c.contains("Win32_SystemDriver"))
        );
    }

    #[test]
    fn path_matching_and_activity_id_correlation_prevent_cross_contamination() {
        for (path, expected) in [
            (
                r"\Device\HarddiskVolume3\Windows\System32\drivers\foo.sys",
                true,
            ),
            (r"C:\Windows\INF\oem42.INF", true),
            (r"C:\Program Files\App\hook.dll", false),
            (r"C:\Tools\helper.exe", false),
            ("", false),
        ] {
            assert_eq!(is_driver_artifact_path(path), expected, "{path}");
        }
        assert!(driver_path_matches_filename(
            r#""\??\C:\Windows\System32\drivers\bus.sys""#,
            "bus.sys"
        ));
        assert!(!driver_path_matches_filename(
            r"C:\Windows\System32\drivers\mouhid.sys",
            "hid.sys"
        ));
        assert!(!driver_path_matches_filename(
            r"C:\Windows\System32\drivers\HDAudBus.sys",
            "bus.sys"
        ));

        let rel = "{11111111-1111-1111-1111-111111111111}";
        let real = "{22222222-2222-2222-2222-222222222222}";
        let dll_aid = "ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'";
        let drv_aid = "ActivityID='{aaaaaaaa-1111-1111-1111-111111111111}'";

        for (corr, expected) in [
            (format!("RelatedActivityID='{rel}'"), None),
            (
                format!("RelatedActivityID='{rel}' ActivityID='{real}'"),
                Some(real),
            ),
            (
                format!("ActivityID='{real}' RelatedActivityID='{rel}'"),
                Some(real),
            ),
            (
                format!("RelatedActivityID='{rel}' ActivityID='{ZERO_GUID}'"),
                None,
            ),
        ] {
            assert_eq!(
                extract_single_activity_id(&format!(
                    "<Event><System><Correlation {corr}/></System></Event>"
                ))
                .as_deref(),
                expected,
                "{corr}"
            );
        }

        let no_own = [
            ci_event(
                3004,
                "2026-12-10T10:00:00.000Z",
                drv_aid,
                r"<Data Name='FileNameBuffer'>\SystemRoot\System32\drivers\a.sys</Data>",
            ),
            ci_event(
                3033,
                "2026-12-10T10:00:01.000Z",
                dll_aid,
                r"<Data Name='FileNameBuffer'>\Program Files\App\overlay.dll</Data>",
            ),
            ci_event(
                3089,
                "2026-12-10T10:00:01.050Z",
                dll_aid,
                "<Data Name='PublisherName'>DLL Vendor</Data>",
            ),
        ]
        .concat();
        assert_eq!(parse_hvci_blockers_xml(&no_own)[0].vendor, None);

        let exact = [
            ci_event(
                3089,
                "2026-12-10T10:00:00.500Z",
                "",
                "<Data Name='PublisherName'>Noisy Vendor</Data>",
            ),
            ci_event(
                3004,
                "2026-12-10T10:00:00.000Z",
                &format!("RelatedActivityID='{rel}' ActivityID='{real}'"),
                r"<Data Name='FileNameBuffer'>\SystemRoot\System32\drivers\target.sys</Data>",
            ),
            ci_event(
                3089,
                "2026-12-10T10:00:00.010Z",
                &format!("ActivityID='{rel}'"),
                "<Data Name='PublisherName'>Wrong Related</Data>",
            ),
            ci_event(
                3089,
                "2026-12-10T10:00:00.020Z",
                &format!("ActivityID='{real}'"),
                "<Data Name='PublisherName'>Real Vendor</Data>",
            ),
        ]
        .concat();
        assert_eq!(
            parse_hvci_blockers_xml(&exact)[0].vendor.as_deref(),
            Some("Real Vendor")
        );

        let discarded = [
            ci_event(
                3033,
                "2026-12-10T10:00:00.000Z",
                "",
                r"<Data Name='FileNameBuffer'>\SystemRoot\System32\drivers\legacy.sys</Data>",
            ),
            ci_event(
                3033,
                "2026-12-10T10:00:00.500Z",
                dll_aid,
                r"<Data Name='FileNameBuffer'>\Program Files\App\overlay.dll</Data>",
            ),
            ci_event(
                3089,
                "2026-12-10T10:00:00.600Z",
                dll_aid,
                "<Data Name='PublisherName'>DLL Vendor</Data>",
            ),
        ]
        .concat();
        assert_eq!(parse_hvci_blockers_xml(&discarded)[0].vendor, None);
    }
}
