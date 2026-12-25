//! Memory Integrity (HVCI) incompatible driver diagnostics from CodeIntegrity events 3004/3033/3089.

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
pub const DEFAULT_LOOKBACK_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const DEFAULT_MAX_EVENTS: usize = 100;
const CORRELATION_WINDOW_SECS: i64 = 5;
const ZERO_GUID: &str = "{00000000-0000-0000-0000-000000000000}";

pub fn hvci_event_query(lookback_ms: u64, max_events: usize) -> Vec<String> {
    let filter = format!(
        "Provider[@Name='{CODE_INTEGRITY_PROVIDER}'] and (EventID=3004 or EventID=3033 or EventID=3089) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
    );
    event_xml::event_query(CODE_INTEGRITY_LOG, &filter, max_events)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HvciBlockerDriver {
    pub filename: String,
    pub device_path: String,
    pub event_ids: Vec<u32>,
    pub occurrences: usize,
    pub latest_time: Option<String>,
    pub status: Option<String>,
    pub vendor: Option<String>,
    pub issuer: Option<String>,
    pub package_inf: Option<String>,
    pub driver_version: Option<String>,
    pub service_name: Option<String>,
    pub page_hash: Option<bool>,
    pub signature_type: Option<u32>,
    pub verification_error: Option<u32>,
    pub not_valid_after: Option<String>,
    pub file_exists: Option<bool>,
    pub file_last_write_utc: Option<String>,
}

pub fn signature_type_label(sig_type: u32) -> &'static str {
    const L: &[&str] = &[
        "Unsigned",
        "Enterprise",
        "Custom1",
        "Custom2",
        "Authenticode",
        "Custom3",
        "DynamicCodeGeneration",
        "Store",
        "Antimalware",
        "MicrosoftStore",
        "Custom4",
        "Custom5",
        "Microsoft",
        "Windows",
        "WHQL",
    ];
    L.get(sig_type as usize).copied().unwrap_or("Other")
}

fn clean(raw: &str) -> String {
    raw.trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .trim_matches('"')
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string()
}

pub fn extract_driver_filename(path: &str) -> Option<String> {
    let name = clean(path).rsplit(['\\', '/']).next()?.trim().to_string();
    (!name.is_empty()).then_some(name)
}

pub fn driver_path_matches_filename(path: &str, expected: &str) -> bool {
    let e = clean(expected);
    !e.is_empty() && extract_driver_filename(path).is_some_and(|n| n.eq_ignore_ascii_case(&e))
}

/// Only `.sys` / `.inf` artifacts; excludes user-mode `.dll` / `.exe` CIG blocks under Event 3033.
pub fn is_driver_artifact_path(path: &str) -> bool {
    extract_driver_filename(path).is_some_and(|n| {
        let l = n.to_ascii_lowercase();
        l.ends_with(".sys") || l.ends_with(".inf")
    })
}

fn find_open_tag(text: &str, tag: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = text[from..].find(tag) {
        let start = from + at;
        if matches!(
            text[start + tag.len()..].chars().next(),
            Some(' ' | '>' | '/' | '\t' | '\r' | '\n')
        ) {
            return Some(start);
        }
        from = start + tag.len();
    }
    None
}

fn extract_single_activity_id(event_xml: &str) -> Option<String> {
    let slice = &event_xml[find_open_tag(event_xml, "<Correlation")?..];
    let tag = &slice[..slice.find('>')?];
    for q in ['\'', '"'] {
        let needle = format!("ActivityID={q}");
        let mut from = 0;
        while let Some(rel) = tag[from..].find(&needle) {
            let at = from + rel;
            if at > 0 && matches!(tag.as_bytes()[at - 1], b' ' | b'\t' | b'\r' | b'\n') {
                let val = &tag[at + needle.len()..];
                let id = val[..val.find(q)?].trim();
                return (!id.is_empty() && !id.eq_ignore_ascii_case(ZERO_GUID))
                    .then(|| id.to_string());
            }
            from = at + needle.len();
        }
    }
    None
}

fn extract_activity_ids(xml: &str) -> Vec<Option<String>> {
    let (mut ids, mut rest) = (Vec::new(), xml);
    while let Some(start) = find_open_tag(rest, "<Event") {
        let body = &rest[start..];
        let end = body
            .find("</Event>")
            .map_or(body.len(), |i| i + "</Event>".len());
        ids.push(extract_single_activity_id(&body[..end]));
        rest = &body[end..];
    }
    ids
}

fn opt_bool(raw: Option<&str>) -> Option<bool> {
    let s = raw?.trim();
    if s.eq_ignore_ascii_case("true") || s == "1" {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") || s == "0" {
        Some(false)
    } else {
        None
    }
}

fn opt_u32(raw: Option<&str>) -> Option<u32> {
    let s = raw?.trim();
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .map_or_else(|| s.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
}

fn field(ev: &EventRecord, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|&n| ev.data(n).map(clean).filter(|s| !s.is_empty()))
}

struct SigInfo {
    activity_id: Option<String>,
    file_lower: Option<String>,
    logged: Option<DateTime<Utc>>,
    publisher: Option<String>,
    issuer: Option<String>,
    page_hash: Option<bool>,
    sig_type: Option<u32>,
    ver_err: Option<u32>,
    not_after: Option<String>,
}

struct RawBlock {
    event_id: u32,
    activity_id: Option<String>,
    logged: Option<DateTime<Utc>>,
    time: Option<String>,
    path: String,
    file: String,
    file_lower: String,
    status: Option<String>,
    inf: Option<String>,
    publisher: Option<String>,
    issuer: Option<String>,
    page_hash: Option<bool>,
    sig_type: Option<u32>,
    ver_err: Option<u32>,
    not_after: Option<String>,
    exact_sig: bool,
}

fn fill_opt<T>(d: &mut Option<T>, s: Option<T>) {
    if d.is_none() {
        *d = s;
    }
}

impl RawBlock {
    fn apply_sig(&mut self, s: &SigInfo) {
        fill_opt(&mut self.publisher, s.publisher.clone());
        fill_opt(&mut self.issuer, s.issuer.clone());
        fill_opt(&mut self.sig_type, s.sig_type);
        fill_opt(&mut self.not_after, s.not_after.clone());
        if matches!(
            (self.page_hash, s.page_hash),
            (_, Some(false)) | (None, Some(true))
        ) {
            self.page_hash = s.page_hash;
        }
        if self.ver_err.is_none()
            || matches!((self.ver_err, s.ver_err), (Some(0), Some(v)) if v != 0)
        {
            self.ver_err = s.ver_err;
        }
    }
}

pub fn parse_hvci_blockers_xml(xml: &str) -> Vec<HvciBlockerDriver> {
    let records = event_xml::parse_events(xml);
    let aids = extract_activity_ids(xml);
    let (mut blocks, mut sigs, mut discarded) = (
        Vec::<RawBlock>::new(),
        Vec::<SigInfo>::new(),
        HashSet::<String>::new(),
    );

    for (idx, r) in records.iter().enumerate() {
        if !r.provider.eq_ignore_ascii_case(CODE_INTEGRITY_PROVIDER) {
            continue;
        }
        let aid = aids.get(idx).cloned().flatten();
        match r.event_id {
            3004 | 3033 => {
                let path = field(r, &["FileNameBuffer", "FileName"]);
                let valid = path
                    .as_deref()
                    .filter(|p| is_driver_artifact_path(p))
                    .and_then(extract_driver_filename);
                let (Some(path), Some(file)) = (path, valid) else {
                    if let Some(a) = aid {
                        discarded.insert(a.to_ascii_lowercase());
                    }
                    continue;
                };
                let fl = file.to_ascii_lowercase();
                let inf = field(r, &["InfName", "PackageName"])
                    .or_else(|| fl.ends_with(".inf").then(|| file.clone()));
                blocks.push(RawBlock {
                    event_id: r.event_id,
                    activity_id: aid,
                    logged: event_xml::logged_at(r),
                    time: r.time_created.clone(),
                    path,
                    file,
                    file_lower: fl,
                    status: field(r, &["Status", "ErrorCode"]),
                    inf,
                    publisher: field(r, &["PublisherName", "SignerName"]),
                    issuer: field(r, &["IssuerName"]),
                    page_hash: opt_bool(r.data("PageHash")),
                    sig_type: opt_u32(r.data("SignatureType")),
                    ver_err: opt_u32(r.data("VerificationError")),
                    not_after: field(r, &["NotValidAfter"]),
                    exact_sig: false,
                });
            }
            3089 => sigs.push(SigInfo {
                activity_id: aid,
                file_lower: field(r, &["FileNameBuffer", "FileName"])
                    .and_then(|p| extract_driver_filename(&p))
                    .map(|n| n.to_ascii_lowercase()),
                logged: event_xml::logged_at(r),
                publisher: field(r, &["PublisherName", "SignerName"]),
                issuer: field(r, &["IssuerName"]),
                page_hash: opt_bool(r.data("PageHash")),
                sig_type: opt_u32(r.data("SignatureType")),
                ver_err: opt_u32(r.data("VerificationError")),
                not_after: field(r, &["NotValidAfter"]),
            }),
            _ => {}
        }
    }

    // Pass 1: exact ActivityID match; drop 3089 events owned by filtered-out non-driver events.
    let mut handled = vec![false; sigs.len()];
    for (i, s) in sigs.iter().enumerate() {
        if s.activity_id
            .as_deref()
            .is_some_and(|a| discarded.contains(&a.to_ascii_lowercase()))
            || s.file_lower
                .as_deref()
                .is_some_and(|f| !is_driver_artifact_path(f))
        {
            handled[i] = true;
            continue;
        }
        if let Some(ref sa) = s.activity_id {
            for b in &mut blocks {
                if b.activity_id
                    .as_deref()
                    .is_some_and(|ba| ba.eq_ignore_ascii_case(sa))
                {
                    b.apply_sig(s);
                    b.exact_sig = true;
                    handled[i] = true;
                }
            }
        }
    }
    // Pass 2: fallback filename then nearest timestamp without overwriting exact ActivityID matches.
    for (i, s) in sigs.iter().enumerate() {
        if handled[i] {
            continue;
        }
        let mut hit = false;
        if let Some(ref sf) = s.file_lower {
            for b in &mut blocks {
                if !b.exact_sig
                    && !(s.activity_id.is_some() && b.activity_id.is_some())
                    && b.file_lower == *sf
                {
                    b.apply_sig(s);
                    hit = true;
                }
            }
        }
        if !hit && let Some(ts) = s.logged {
            if let Some(bi) = blocks
                .iter()
                .enumerate()
                .filter_map(|(bi, b)| {
                    if b.exact_sig || (s.activity_id.is_some() && b.activity_id.is_some()) {
                        return None;
                    }
                    let d = (b.logged? - ts).num_seconds().abs();
                    (d <= CORRELATION_WINDOW_SECS).then_some((d, bi))
                })
                .min_by_key(|&(d, bi)| (d, bi))
                .map(|(_, bi)| bi)
            {
                blocks[bi].apply_sig(s);
            }
        }
    }

    let mut by_name = BTreeMap::<String, (Option<DateTime<Utc>>, HvciBlockerDriver)>::new();
    for ev in blocks {
        let (best_ts, d) = by_name.entry(ev.file_lower.clone()).or_insert_with(|| {
            (
                ev.logged,
                HvciBlockerDriver {
                    filename: ev.file.clone(),
                    device_path: ev.path.clone(),
                    latest_time: ev.time.clone(),
                    status: ev.status.clone(),
                    vendor: ev.publisher.clone(),
                    issuer: ev.issuer.clone(),
                    package_inf: ev.inf.clone(),
                    page_hash: ev.page_hash,
                    signature_type: ev.sig_type,
                    verification_error: ev.ver_err,
                    not_valid_after: ev.not_after.clone(),
                    ..Default::default()
                },
            )
        });
        d.occurrences += 1;
        if !d.event_ids.contains(&ev.event_id) {
            d.event_ids.push(ev.event_id);
            d.event_ids.sort_unstable();
        }
        if ev.logged > *best_ts {
            *best_ts = ev.logged;
            d.latest_time = ev.time;
            d.device_path = ev.path;
        }
        fill_opt(&mut d.status, ev.status);
        fill_opt(&mut d.vendor, ev.publisher);
        fill_opt(&mut d.issuer, ev.issuer);
        fill_opt(&mut d.package_inf, ev.inf);
        fill_opt(&mut d.signature_type, ev.sig_type);
        fill_opt(&mut d.not_valid_after, ev.not_after);
        if d.page_hash != Some(false) && ev.page_hash.is_some() {
            d.page_hash = ev.page_hash;
        }
        if d.verification_error.is_none()
            || matches!((d.verification_error, ev.ver_err), (Some(0), Some(v)) if v != 0)
        {
            d.verification_error = ev.ver_err;
        }
    }
    let mut out: Vec<_> = by_name.into_values().map(|(_, d)| d).collect();
    out.sort_by(|a, b| {
        b.occurrences.cmp(&a.occurrences).then_with(|| {
            a.filename
                .to_ascii_lowercase()
                .cmp(&b.filename.to_ascii_lowercase())
        })
    });
    out
}

pub fn build_driver_enrichment_script(drivers: &[HvciBlockerDriver]) -> String {
    let entries = drivers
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
        r#"$targets = @({entries})
$winDir = Split-Path ([Environment]::SystemDirectory) -Parent
$sysDrivers = @(); try {{ $sysDrivers = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop) }} catch {{}}
$pnpDrivers = @(); try {{ $pnpDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop) }} catch {{}}
$results = foreach ($t in $targets) {{
  $f = $t.file; $rawPath = $t.path.Trim().Trim('"').Trim()
  $svc = $sysDrivers | Where-Object {{
    if (-not $_.PathName) {{ return $false }}
    $pn = $_.PathName.Trim().Trim('"').Trim()
    if ($pn -match '^\\\?\?\\(.+)$') {{ $pn = $Matches[1] }} elseif ($pn -match '^\\SystemRoot\\(.+)$') {{ $pn = Join-Path $winDir $Matches[1] }}
    $base = ($pn -split '[\\/]')[-1]; $base -and $base.Equals($f, [System.StringComparison]::OrdinalIgnoreCase)
  }} | Select-Object -First 1
  $pnp = $null
  if ($f.EndsWith('.inf', [System.StringComparison]::OrdinalIgnoreCase)) {{ $pnp = $pnpDrivers | Where-Object {{ $_.InfName -and $_.InfName.Equals($f, [System.StringComparison]::OrdinalIgnoreCase) }} | Select-Object -First 1 }}
  elseif ($svc -and $svc.Name) {{ $pnp = $pnpDrivers | Where-Object {{ $_.DeviceName -and $_.InfName -and $_.InfName.ToLowerInvariant().StartsWith('oem') -and ($_.DeviceName -eq $svc.DisplayName) }} | Select-Object -First 1 }}
  $resolved = ''
  if ($rawPath -match '^[A-Za-z]:\\') {{ $resolved = $rawPath }}
  elseif ($rawPath -match '^\\\?\?\\([A-Za-z]:\\.+)$') {{ $resolved = $Matches[1] }}
  elseif ($rawPath -match '^\\SystemRoot\\(.+)$') {{ $resolved = Join-Path $winDir $Matches[1] }}
  elseif ($rawPath -match '^\\Device\\[^\\]+\\Windows\\(.+)$') {{ $resolved = Join-Path $winDir $Matches[1] }}
  elseif ($svc -and $svc.PathName) {{
    $sp = $svc.PathName.Trim().Trim('"').Trim()
    if ($sp -match '^[A-Za-z]:\\') {{ $resolved = $sp }} elseif ($sp -match '^\\\?\?\\([A-Za-z]:\\.+)$') {{ $resolved = $Matches[1] }} elseif ($sp -match '^\\SystemRoot\\(.+)$') {{ $resolved = Join-Path $winDir $Matches[1] }} elseif ($sp -match '^system32\\(.+)$') {{ $resolved = Join-Path $winDir $sp }}
  }} elseif (-not ($rawPath -match '[\\/]')) {{
    $resolved = if ($f.EndsWith('.inf', [System.StringComparison]::OrdinalIgnoreCase)) {{ Join-Path $winDir ('INF\' + $f) }} else {{ Join-Path ([Environment]::SystemDirectory) ('drivers\' + $f) }}
  }}
  $fileExists = $null; $lastWriteUtc = ''; $company = ''; $version = ''
  if ($resolved) {{
    try {{
      if (Test-Path -LiteralPath $resolved -ErrorAction Stop) {{
        $fileExists = $true; $item = Get-Item -LiteralPath $resolved -ErrorAction Stop
        $lastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
        if ($item.VersionInfo.CompanyName) {{ $company = $item.VersionInfo.CompanyName.Trim() }}
        if ($item.VersionInfo.FileVersion) {{ $version = $item.VersionInfo.FileVersion.Trim() }}
      }} else {{
        $drive = Split-Path -Qualifier $resolved -ErrorAction SilentlyContinue
        if ($drive -and (Test-Path -LiteralPath ($drive + '\') -ErrorAction Stop)) {{ $fileExists = $false }}
      }}
    }} catch {{}}
  }}
  if (-not $company -and $pnp -and $pnp.DriverProviderName) {{ $company = [string]$pnp.DriverProviderName }}
  if (-not $version -and $pnp -and $pnp.DriverVersion) {{ $version = [string]$pnp.DriverVersion }}
  [PSCustomObject]@{{ file = $f; vendor = $company; version = $version; service = $(if ($svc) {{ [string]$svc.Name }} else {{ '' }}); inf = $(if ($pnp -and $pnp.InfName) {{ [string]$pnp.InfName }} else {{ '' }}); file_exists = $fileExists; last_write_utc = $lastWriteUtc }}
}}
@($results) | ConvertTo-Json -Depth 3 -Compress"#
    )
}

#[derive(Debug, Deserialize)]
struct RawEnrich {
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

pub fn apply_enrichment_json(drivers: &mut [HvciBlockerDriver], json: &str) -> Result<(), String> {
    let t = json.trim();
    if t.is_empty() {
        return Ok(());
    }
    let e = |e| format!("Could not parse driver enrichment JSON: {e}");
    let items: Vec<RawEnrich> = if t.starts_with('[') {
        serde_json::from_str(t).map_err(e)?
    } else if t.starts_with('{') {
        vec![serde_json::from_str(t).map_err(e)?]
    } else {
        return Err("Unexpected driver enrichment payload".into());
    };
    for it in items {
        let Some(d) = drivers
            .iter_mut()
            .find(|d| d.filename.eq_ignore_ascii_case(it.file.trim()))
        else {
            continue;
        };
        for (dst, src) in [
            (&mut d.vendor, &it.vendor),
            (&mut d.driver_version, &it.version),
            (&mut d.service_name, &it.service),
            (&mut d.package_inf, &it.inf),
        ] {
            if dst.is_none() && !src.trim().is_empty() {
                *dst = Some(src.trim().into());
            }
        }
        d.file_exists = it.file_exists.or(d.file_exists);
        if let Some(ts) = it
            .last_write_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            d.file_last_write_utc = Some(ts.into());
        }
    }
    Ok(())
}

/// Drops drivers provably removed or updated after their latest block event; keeps unknown state.
pub fn retain_active_blockers(drivers: &mut Vec<HvciBlockerDriver>) {
    drivers.retain(|d| match d.file_exists {
        Some(false) => false,
        Some(true) => !d
            .file_last_write_utc
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .zip(
                d.latest_time
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok()),
            )
            .is_some_and(|(m, b)| m.with_timezone(&Utc) > b.with_timezone(&Utc)),
        None => true,
    });
}

fn format_driver_detail(d: &HvciBlockerDriver) -> String {
    let mut lines = vec![
        format!(
            "Driver: {} ({})",
            d.filename,
            d.vendor.as_deref().unwrap_or("unknown vendor")
        ),
        format!("  Path: {}", d.device_path),
    ];
    for (k, v) in [
        ("Package", &d.package_inf),
        ("Service", &d.service_name),
        ("Version", &d.driver_version),
    ] {
        if let Some(s) = v {
            lines.push(format!("  {k}: {s}"));
        }
    }
    let ids = d
        .event_ids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let seen = d.latest_time.as_deref().map_or("unknown time".into(), |t| {
        format!("{} UTC", t.get(..19).unwrap_or(t).replace('T', " "))
    });
    lines.push(format!(
        "  CodeIntegrity events: {ids} ({}x, latest: {seen})",
        d.occurrences
    ));
    let mut sig = Vec::new();
    for (k, v) in [
        ("Status", d.status.as_deref()),
        ("Issuer", d.issuer.as_deref()),
        ("CertValidUntil", d.not_valid_after.as_deref()),
    ] {
        if let Some(s) = v {
            sig.push(format!("{k}={s}"));
        }
    }
    if let Some(ph) = d.page_hash {
        sig.push(format!("PageHash={ph}"));
    }
    if let Some(st) = d.signature_type {
        sig.push(format!("SignatureType={st} ({})", signature_type_label(st)));
    }
    if let Some(ve) = d.verification_error {
        sig.push(format!("VerificationError={ve}"));
    }
    if !sig.is_empty() {
        lines.push(format!("  Signing: {}", sig.join(", ")));
    }
    lines.join("\n")
}

pub fn hvci_blockers_issue(drivers: &[HvciBlockerDriver]) -> Issue {
    let n = drivers.len();
    let title = if n == 1 {
        format!(
            "Incompatible driver '{}' blocks Memory Integrity (HVCI)",
            drivers[0].filename
        )
    } else {
        format!("{n} incompatible drivers block Memory Integrity (HVCI)")
    };
    let list: Vec<_> = drivers.iter().map(|d| d.filename.clone()).collect();
    let infs: Vec<_> = drivers
        .iter()
        .filter_map(|d| d.package_inf.as_deref())
        .map(|i| format!("pnputil /delete-driver {i} /uninstall"))
        .collect();
    let uninstall = if infs.is_empty() {
        "Uninstall unused driver software, then run pnputil /delete-driver oemXX.inf /uninstall."
            .into()
    } else {
        format!(
            "Uninstall unused driver software, then run: {}",
            infs.join(" ; ")
        )
    };
    super::tweak_issue(
        HVCI_BLOCKERS_ID, title, Severity::Warning, RiskScore::Low,
        format!("Code Integrity logged {n} incompatible kernel driver(s) ({}) blocking Memory Integrity (HVCI).", list.join(", ")),
        drivers.iter().map(format_driver_detail).collect::<Vec<_>>().join("\n"),
        "Update or cleanly uninstall the incompatible driver package(s)",
        vec![format!("{BY_HAND}Update HVCI-compatible drivers for: {}.", list.join(", ")), format!("{BY_HAND}{uninstall}"), format!("{BY_HAND}NEVER delete .sys files blindly from System32\\drivers."), format!("{BY_HAND}Restart Windows, then enable Memory Integrity.")],
    ).with_advice_only()
}

pub(crate) async fn scan(runner: &dyn CommandRunner, not_checked: &Unchecked) -> Vec<Issue> {
    let args = hvci_event_query(DEFAULT_LOOKBACK_MS, DEFAULT_MAX_EVENTS);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let xml = match runner
        .run("wevtutil.exe", &refs, Duration::from_secs(20))
        .await
    {
        Ok(out) if out.success => out.stdout,
        other => {
            let _ = event_xml::read_events(other);
            not_checked.push(HVCI_BLOCKERS_NOT_CHECKED);
            return vec![];
        }
    };
    let mut drivers = parse_hvci_blockers_xml(&xml);
    if drivers.is_empty() {
        return vec![];
    }
    let script = build_driver_enrichment_script(&drivers);
    if let Ok(out) = runner
        .query_powershell(&script, Duration::from_secs(15))
        .await
        && out.success
        && apply_enrichment_json(&mut drivers, &out.stdout).is_ok()
    {
        retain_active_blockers(&mut drivers);
    }
    if drivers.is_empty() {
        vec![]
    } else {
        vec![hvci_blockers_issue(&drivers)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};

    const REAL_CI: &[u8] =
        include_bytes!("../../../tests/fixtures/events/wevtutil_code_integrity_3033_3089.bin");
    fn ev(id: u32, t: &str, c: &str, d: &str) -> String {
        let corr = if c.is_empty() {
            String::new()
        } else {
            format!("<Correlation {c}/>")
        };
        format!(
            "<Event><System><Provider Name='Microsoft-Windows-CodeIntegrity'/><EventID>{id}</EventID><TimeCreated SystemTime='{t}'/>{corr}</System><EventData>{d}</EventData></Event>"
        )
    }

    #[tokio::test]
    async fn hvci_fixture_scan_and_guards() {
        let s = build_driver_enrichment_script(&[HvciBlockerDriver {
            filename: "a'$(x).sys".into(),
            device_path: r"\SystemRoot\System32\drivers\a'$(x).sys".into(),
            ..Default::default()
        }]);
        assert!(
            s.contains("'a''$(x).sys'")
                && crate::utils::cmd::powershell_parse_errors(&s).await == 0
        );
        assert!(
            parse_hvci_blockers_xml(&decode_output_in(REAL_CI, CodePage::of("wevtutil.exe")))
                .is_empty()
        );
        let a = "ActivityID='{11111111-aaaa-bbbb-cccc-222222222222}'";
        let xml = [
            ev(
                3004,
                "2026-12-10T14:22:01Z",
                a,
                r"<Data Name='FileNameBuffer'>\Windows\System32\drivers\elbycdio.sys</Data>",
            ),
            ev(
                3089,
                "2026-12-10T14:22:01Z",
                a,
                "<Data Name='PageHash'>false</Data><Data Name='PublisherName'>Elaborate</Data>",
            ),
            ev(
                3033,
                "2026-12-10T15:00:00Z",
                "",
                r"<Data Name='FileNameBuffer'>\App\overlay.dll</Data>",
            ),
            ev(
                3033,
                "2026-12-10T16:00:00Z",
                "",
                r"<Data Name='FileNameBuffer'>\drivers\legacy.sys</Data>",
            ),
        ]
        .concat();
        for (j, exp) in [
            (
                Ok(
                    r#"[{"file":"elbycdio.sys","inf":"oem19.inf","file_exists":true,"last_write_utc":"2020-01-01T00:00:00Z"}]"#,
                ),
                true,
            ),
            (
                Ok(
                    r#"[{"file":"elbycdio.sys","file_exists":false},{"file":"legacy.sys","file_exists":true,"last_write_utc":"2026-12-11T00:00:00Z"}]"#,
                ),
                false,
            ),
            (Err("err"), true),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("wevtutil.exe", CmdOutput::ok(&xml));
            m.add_response(
                "Win32_SystemDriver",
                match j {
                    Ok(x) => CmdOutput::ok(x),
                    Err(e) => CmdOutput::failed(1, e),
                },
            );
            let i = scan(&m, &Unchecked::default()).await;
            assert_eq!(!i.is_empty(), exp);
            if exp {
                assert!(
                    i[0].id == HVCI_BLOCKERS_ID
                        && i[0].advice_only
                        && i[0].fix_steps.iter().all(|x| x.starts_with(BY_HAND))
                );
            }
        }
        let f = MockCommandRunner::new();
        f.add_response("wevtutil.exe", CmdOutput::failed(15007, "m"));
        let nc = Unchecked::default();
        assert!(scan(&f, &nc).await.is_empty() && nc.notes() == vec![HVCI_BLOCKERS_NOT_CHECKED]);
        assert!(
            is_driver_artifact_path(r"C:\a.sys")
                && !is_driver_artifact_path(r"C:\a.dll")
                && !driver_path_matches_filename(r"C:\HDAudBus.sys", "bus.sys")
        );
        let da = "ActivityID='{bbbbbbbb-2222-2222-2222-222222222222}'";
        let dxml = [
            ev(
                3033,
                "2026-12-10T10:00:00Z",
                "",
                r"<Data Name='FileNameBuffer'>\drivers\a.sys</Data>",
            ),
            ev(
                3033,
                "2026-12-10T10:00:00Z",
                da,
                r"<Data Name='FileNameBuffer'>\a.dll</Data>",
            ),
            ev(
                3089,
                "2026-12-10T10:00:00Z",
                da,
                "<Data Name='PublisherName'>DLL</Data>",
            ),
        ]
        .concat();
        assert_eq!(parse_hvci_blockers_xml(&dxml)[0].vendor, None);
    }
}
