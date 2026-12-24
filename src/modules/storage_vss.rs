//! VSS shadow storage diagnostics and opt-in resize repair for `%SystemDrive%`.
//!
//! Insufficient Volume Shadow Copy Service (VSS) shadow storage causes System
//! Restore points to vanish silently or fail to create (`volsnap` Event 36).
//! This module queries `vssadmin list shadowstorage /for=<drive>` using
//! language-neutral structural + numeric parsing (handling EN/DE and other
//! display languages, including `UNBOUNDED` / `UNBEGRENZT`), cross-checks
//! recent `volsnap` Event 36 entries via `wevtutil` XML, and offers an opt-in
//! `vssadmin resize shadowstorage` repair with mandatory read-back verification.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::Repaired;
use crate::utils::cmd::CommandRunner;
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, read_events, system_log_query};
use crate::utils::fs_stats::format_bytes;
use std::sync::Arc;
use std::time::Duration;

/// Finding ID for cramped or exhausted VSS shadow storage on `%SystemDrive%`.
pub const ISSUE_ID: &str = "storage_vss_shadowstorage_low";

/// Shown in `not_checked` when `vssadmin list shadowstorage` failed, timed out,
/// or returned unparseable output.
pub const NOT_CHECKED_VSS_STORAGE: &str =
    "VSS shadow storage allocation was not checked: vssadmin did not return a readable result.";

/// Shown in `not_checked` when `wevtutil` refused or failed the `volsnap` Event
/// 36 query.
pub const NOT_CHECKED_VOLSNAP_EVENTS: &str = "VSS shadow copy exhaustion events (volsnap 36) were not checked: the System event log could not be read.";

const KIB: u64 = 1024;
const MIB: u64 = KIB * 1024;
const GIB: u64 = MIB * 1024;
const TIB: u64 = GIB * 1024;
const PIB: u64 = TIB * 1024;

/// Shadow storage max size strictly below this byte threshold is considered
/// severely cramped on volumes larger than [`LARGE_VOLUME_THRESHOLD_BYTES`].
pub const CRAMPED_MIN_BYTES: u64 = GIB;

/// Volume size above which a shadow storage cap below [`CRAMPED_MIN_BYTES`] is
/// considered severely cramped.
pub const LARGE_VOLUME_THRESHOLD_BYTES: u64 = 50 * GIB;

/// Percentage floor below which a capped shadow storage allocation is
/// considered cramped (provided absolute max size is below
/// [`ABSOLUTE_SUFFICIENT_CAP_BYTES`] so multi-terabyte drives with generous
/// absolute caps are not falsely flagged).
pub const CRAMPED_MIN_PERCENT: u8 = 2;

/// Absolute maximum shadow storage cap at or above which a sub-2% percentage
/// on a very large drive (e.g. 20 GiB on a 2 TiB volume) is not flagged
/// without `volsnap` Event 36 evidence.
pub const ABSOLUTE_SUFFICIENT_CAP_BYTES: u64 = 10 * GIB;

/// Shadow storage cap below this byte floor escalates severity to Critical
/// even without `volsnap` Event 36 evidence.
const CRITICAL_MIN_BYTES: u64 = 512 * MIB;

/// Maximum percentage WinMedic will automatically resize shadow storage to.
/// If `volsnap` Event 36 still occurs at or above this percentage, the finding
/// becomes advice-only rather than allocating an unbounded slice of the disk.
const MAX_AUTO_RESIZE_PERCENT: u8 = 20;

/// XPath filter for `volsnap` Event 36 ("shadow copy storage could not grow
/// due to a user imposed limit").
const VOLSNAP_EVENT_36_FILTER: &str = "Provider[@Name='volsnap'] and EventID=36";

pub const VOLSNAP_LOOKBACK_DAYS: u64 = 30;
const VOLSNAP_EVENT_LIMIT: usize = 10;
const VSSADMIN_TIMEOUT: Duration = Duration::from_secs(20);
const WEVTUTIL_TIMEOUT: Duration = Duration::from_secs(15);

/// Parsed maximum shadow storage limit from `vssadmin list shadowstorage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowMaxSpace {
    Unbounded,
    Bounded { bytes: u64, percent: Option<u8> },
}

/// Parsed shadow storage association for one volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStorageInfo {
    /// Volume being shadowed, e.g. `"C:"` if a drive letter was printed, or
    /// the raw volume device path (`\\?\Volume{...}\`).
    pub for_volume: String,
    /// Target drive letter if present in `For volume: (C:)...`.
    pub for_drive: Option<String>,
    /// Diff-area storage volume, e.g. `"C:"` or raw volume device path.
    pub storage_volume: String,
    /// Storage volume drive letter if present in `Shadow Copy Storage volume: (C:)...`.
    pub storage_drive: Option<String>,
    pub used_bytes: u64,
    pub used_percent: Option<u8>,
    pub allocated_bytes: u64,
    pub allocated_percent: Option<u8>,
    pub max_space: ShadowMaxSpace,
}

impl ShadowStorageInfo {
    /// Target volume argument suitable for `vssadmin resize shadowstorage /on=<spec>`.
    ///
    /// Prefers the parsed storage drive letter (e.g. `"D:"`), then a validated
    /// `\\?\Volume{<guid>}\` device path extracted from `storage_volume` (for
    /// letterless or folder-mounted diff-area volumes), and falls back to
    /// `fallback_drive` only when neither is available.
    pub fn on_drive<'a>(&'a self, fallback_drive: &'a str) -> &'a str {
        if let Some(drive) = self.storage_drive.as_deref() {
            return drive;
        }
        if let Some(guid_path) = extract_volume_guid_path(&self.storage_volume) {
            return guid_path;
        }
        fallback_drive
    }
}

/// Outcome of parsing `vssadmin list shadowstorage /for=<drive>` stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VssParseOutcome {
    /// One or more shadow storage associations were parsed cleanly.
    Found(Vec<ShadowStorageInfo>),
    /// `vssadmin` explicitly reported that no shadow storage association exists
    /// for the queried volume.
    NoAssociation,
    /// Output could not be safely interpreted (fail-safe -> `Unchecked`).
    Unparseable,
}

#[derive(Debug, Clone, Default)]
pub struct VssScanResult {
    pub issue: Option<Issue>,
    pub not_checked: Vec<String>,
}

/// Normalize a Windows drive specifier such as `"C:"`, `"c:\\"`, or `"C"` to
/// `"C:"`. Rejects anything that is not a single ASCII drive letter.
pub fn normalize_drive(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    match bytes {
        [letter] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:", (*letter as char).to_ascii_uppercase()))
        }
        [letter, b':'] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:", (*letter as char).to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// Build the `wevtutil.exe` arguments for querying `volsnap` Event 36 in the
/// System log over the last [`VOLSNAP_LOOKBACK_DAYS`] days as XML.
pub fn volsnap_event_36_query() -> Vec<String> {
    system_log_query(
        VOLSNAP_EVENT_36_FILTER,
        VOLSNAP_LOOKBACK_DAYS * 24 * 3_600_000,
        VOLSNAP_EVENT_LIMIT,
    )
}

/// Whether a `volsnap` Event 36 record applies to `target_drive` (e.g. `"C:"`).
///
/// Windows logs the affected volume drive letter (such as `"C:"`) in one of
/// the unnamed `<Data>` fields. If an event explicitly names one or more drive
/// letters and none matches `target_drive`, it belongs to another volume and
/// is excluded; if no drive letter appears in the payload, it is kept
/// conservatively.
pub fn event_matches_drive(event: &EventRecord, target_drive: &str) -> bool {
    if !event.provider.eq_ignore_ascii_case("volsnap") || event.event_id != 36 {
        return false;
    }
    let Some(target) = normalize_drive(target_drive) else {
        return false;
    };
    let mut saw_any_drive = false;
    for (_, value) in &event.data {
        let trimmed = value.trim();
        if let Some(drive) = extract_drive_token(trimmed) {
            saw_any_drive = true;
            if drive.eq_ignore_ascii_case(&target) {
                return true;
            }
        }
    }
    !saw_any_drive
}

/// Extract a drive specifier like `"C:"` from a `<Data>` payload such as `"C:"`
/// or `"C:\\"` or `"\\??\\C:"`.
fn extract_drive_token(text: &str) -> Option<String> {
    let stripped = text
        .trim()
        .trim_start_matches(r"\??\")
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\');
    normalize_drive(stripped)
}

/// Parse `vssadmin list shadowstorage /for=<drive>` stdout in a
/// language-neutral way.
///
/// Every shadow storage association printed by `vssadmin` across Windows
/// display languages follows a fixed 5-line structural block:
/// 1. `For volume` line containing `\\?\Volume{...}` (and usually `(C:)`)
/// 2. `Shadow Copy Storage volume` line containing `\\?\Volume{...}`
/// 3. `Used` space: `<size> <unit> (<pct>%)`
/// 4. `Allocated` space: `<size> <unit> (<pct>%)`
/// 5. `Maximum` space: `<size> <unit> (<pct>%)` or `UNBOUNDED` / `UNBEGRENZT`
///    (or another locale's unbounded keyword with `>= 100%` and no byte quantity)
pub fn parse_vssadmin_shadowstorage(stdout: &str) -> VssParseOutcome {
    let lines: Vec<&str> = stdout.lines().collect();
    let mut associations = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        if contains_volume_guid(lines[i]) {
            let for_line = lines[i];
            let Some((storage_idx, storage_line)) = lines
                .iter()
                .enumerate()
                .skip(i + 1)
                .take(4)
                .find(|(_, line)| contains_volume_guid(line))
            else {
                return VssParseOutcome::Unparseable;
            };

            let mut metric_values: Vec<&str> = Vec::with_capacity(3);
            let mut cursor = storage_idx + 1;
            while cursor < lines.len() && metric_values.len() < 3 {
                let raw = lines[cursor].trim();
                if raw.is_empty() {
                    if !metric_values.is_empty() {
                        break;
                    }
                    cursor += 1;
                    continue;
                }
                if contains_volume_guid(raw) {
                    break;
                }
                if let Some((_, rhs)) = raw.split_once(':') {
                    metric_values.push(rhs.trim());
                }
                cursor += 1;
            }

            if metric_values.len() != 3 {
                return VssParseOutcome::Unparseable;
            }

            let Some((used_bytes, used_percent)) = parse_space_bytes_and_percent(metric_values[0])
            else {
                return VssParseOutcome::Unparseable;
            };
            let Some((allocated_bytes, allocated_percent)) =
                parse_space_bytes_and_percent(metric_values[1])
            else {
                return VssParseOutcome::Unparseable;
            };
            let Some(max_space) = parse_max_space(metric_values[2]) else {
                return VssParseOutcome::Unparseable;
            };

            let (for_drive, for_volume) = extract_volume_spec(for_line);
            let (storage_drive, storage_volume) = extract_volume_spec(storage_line);
            associations.push(ShadowStorageInfo {
                for_volume,
                for_drive,
                storage_volume,
                storage_drive,
                used_bytes,
                used_percent,
                allocated_bytes,
                allocated_percent,
                max_space,
            });
            i = cursor;
        } else {
            i += 1;
        }
    }

    if !associations.is_empty() {
        return VssParseOutcome::Found(associations);
    }

    if is_known_no_association_message(stdout) {
        VssParseOutcome::NoAssociation
    } else {
        VssParseOutcome::Unparseable
    }
}

fn contains_volume_guid(line: &str) -> bool {
    line.to_ascii_lowercase().contains(r"\\?\volume{")
}

/// Extract `(Option<"C:">, volume_display)` from a `vssadmin` volume line like
/// `   For volume: (C:)\\?\Volume{...}\`,
/// `   Shadow Copy Storage volume: \\?\Volume{...}\`,
/// `   Shadow Copy Storage volume: (\\?\Volume{...}\)\\?\Volume{...}\`, or
/// `   Shadow Copy Storage volume: (C:\ShadowMount\)\\?\Volume{...}\`.
fn extract_volume_spec(line: &str) -> (Option<String>, String) {
    let rhs = line.split_once(':').map_or(line, |(_, rest)| rest).trim();
    let drive = extract_parenthesized_drive(rhs);
    let display = drive
        .clone()
        .or_else(|| extract_volume_guid_path(rhs).map(str::to_string))
        .unwrap_or_else(|| rhs.to_string());
    (drive, display)
}

fn extract_parenthesized_drive(text: &str) -> Option<String> {
    let open = text.find('(')?;
    let rest = &text[open + 1..];
    let close = rest.find(')')?;
    normalize_drive(&rest[..close])
}

/// Extract and strictly validate a canonical Windows volume GUID path
/// (`\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`) from `text`.
///
/// Accepts either a bare volume GUID path or one preceded by a parenthesized
/// display prefix such as `(C:\ShadowMount\)\\?\Volume{...}\` or Windows'
/// letterless `(\\?\Volume{...}\)\\?\Volume{...}\` format, rejecting any
/// trailing text, non-hex characters, missing trailing backslash, or
/// unparenthesized prefix.
fn extract_volume_guid_path(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let start = lower.rfind(r"\\?\volume{")?;
    let before = trimmed[..start].trim();
    if !before.is_empty() && !(before.starts_with('(') && before.ends_with(')')) {
        return None;
    }
    let candidate = &trimmed[start..];
    is_valid_volume_guid_path(candidate).then_some(candidate)
}

fn is_valid_volume_guid_path(candidate: &str) -> bool {
    const PREFIX_LEN: usize = r"\\?\Volume{".len();
    const GUID_LEN: usize = 36;
    const TOTAL_LEN: usize = PREFIX_LEN + GUID_LEN + 2;

    let bytes = candidate.as_bytes();
    if bytes.len() != TOTAL_LEN {
        return false;
    }
    if !bytes[..PREFIX_LEN].eq_ignore_ascii_case(br"\\?\Volume{")
        || bytes[TOTAL_LEN - 2] != b'}'
        || bytes[TOTAL_LEN - 1] != b'\\'
    {
        return false;
    }
    let guid = &bytes[PREFIX_LEN..PREFIX_LEN + GUID_LEN];
    guid.iter().enumerate().all(|(idx, b)| match idx {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

fn is_known_no_association_message(stdout: &str) -> bool {
    let lower = stdout.to_lowercase();
    lower.contains("no items found that satisfy the query")
        || lower.contains("keine elemente gefunden")
        || lower.contains("keine ergebnisse für die abfrage gefunden")
}

/// Trailing parenthesized percentage stripped from a `vssadmin` metric value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrailingPercent {
    /// Value in `0..=100`.
    Within100(u8),
    /// All-digit percentage strictly greater than `100` (e.g. `105%`, `3749%`,
    /// or `3623414811%`, emitted by `vssadmin` for `UNBOUNDED` volumes or when
    /// a bounded cap exceeds the shadowed volume's size).
    Over100,
}

impl TrailingPercent {
    fn as_u8(self) -> Option<u8> {
        match self {
            Self::Within100(pct) => Some(pct),
            Self::Over100 => None,
        }
    }

    fn is_at_least_100(self) -> bool {
        matches!(self, Self::Within100(100) | Self::Over100)
    }
}

/// Extract and strip a trailing parenthesized all-digit percentage such as
/// `(1%)`, `(100 %)`, `(105%)`, or `(3623414811%)`.
fn split_trailing_percent(value: &str) -> (&str, Option<TrailingPercent>) {
    let trimmed = value.trim();
    if let Some(open) = trimmed.rfind('(')
        && trimmed.ends_with(')')
    {
        let inner = trimmed[open + 1..trimmed.len() - 1].trim();
        if let Some(num_str) = inner.strip_suffix('%') {
            let digits = num_str.trim();
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let pct = match digits.parse::<u8>() {
                    Ok(pct) if pct <= 100 => TrailingPercent::Within100(pct),
                    _ => TrailingPercent::Over100,
                };
                return (trimmed[..open].trim(), Some(pct));
            }
        }
    }
    (trimmed, None)
}

/// Parse `<number> <unit>` + optional `(<pct>%)` into `(bytes, Option<pct>)`.
/// Percentages above `100%` are stripped cleanly and reported as `None`.
fn parse_space_bytes_and_percent(rhs: &str) -> Option<(u64, Option<u8>)> {
    let (amount_part, pct) = split_trailing_percent(rhs);
    let bytes = parse_byte_quantity(amount_part)?;
    Some((bytes, pct.and_then(TrailingPercent::as_u8)))
}

/// Parse the maximum shadow storage line value, handling both bounded sizes
/// (`5.00 GB (1%)`, `512,50 MB (0%)`, `0 bytes (0%)`, `47,6 GB (3749%)`) and
/// unbounded values (`UNBOUNDED`, `UNBOUNDED (100%)`, `UNBOUNDED (3623414811%)`,
/// `UNBEGRENZT (100%)`, or any other locale's unbounded keyword paired with
/// `>= 100%` and no numeric size).
fn parse_max_space(rhs: &str) -> Option<ShadowMaxSpace> {
    let (amount_part, pct) = split_trailing_percent(rhs);
    let upper = amount_part.trim().to_ascii_uppercase();
    if upper == "UNBOUNDED" || upper == "UNBEGRENZT" {
        return Some(ShadowMaxSpace::Unbounded);
    }
    if let Some(bytes) = parse_byte_quantity(amount_part) {
        return Some(ShadowMaxSpace::Bounded {
            bytes,
            percent: pct.and_then(TrailingPercent::as_u8),
        });
    }
    // Language-neutral fallback for non-EN/DE locales: a non-empty word with no
    // ASCII digits paired with `>= 100%` is `vssadmin`'s localized UNBOUNDED
    // (real Windows prints both `(100%)` and overflowed values like
    // `(3623414811%)`).
    if pct.is_some_and(TrailingPercent::is_at_least_100)
        && !amount_part.is_empty()
        && !amount_part.chars().any(|c| c.is_ascii_digit())
    {
        return Some(ShadowMaxSpace::Unbounded);
    }
    None
}

/// Parse a size string such as `"1.23 GB"`, `"1,50 GB"`, `"512 MB"`,
/// `"0 bytes"`, `"1024 KB"`, or `"2.5 TB"` into bytes.
pub fn parse_byte_quantity(input: &str) -> Option<u64> {
    let cleaned = input.replace(['\u{00A0}', '\u{202F}'], " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Split leading numeric token (digits, `.`, `,`) from the trailing unit.
    let split_at = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ','))
        .unwrap_or(trimmed.len());
    let num_str = trimmed[..split_at].trim();
    let unit_str = trimmed[split_at..].trim();
    if num_str.is_empty() || unit_str.is_empty() {
        return None;
    }

    let multiplier: u64 = match unit_str.to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" | "octet" | "octets" => 1,
        "kb" | "kib" | "ko" => KIB,
        "mb" | "mib" | "mo" => MIB,
        "gb" | "gib" | "go" => GIB,
        "tb" | "tib" | "to" => TIB,
        "pb" | "pib" | "po" => PIB,
        _ => return None,
    };

    let value = parse_localized_decimal(num_str, multiplier == 1)?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let scaled = value * (multiplier as f64);
    if scaled > u64::MAX as f64 {
        return None;
    }
    Some(scaled.round() as u64)
}

/// Parse a decimal number that may use `.` or `,` as decimal/thousands
/// separator (e.g. `"1.23"`, `"1,23"`, `"1,024.50"`, `"1.024,50"`).
fn parse_localized_decimal(raw: &str, integer_unit: bool) -> Option<f64> {
    if !raw.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let has_dot = raw.contains('.');
    let has_comma = raw.contains(',');
    let normalized = match (has_dot, has_comma) {
        (false, false) => raw.to_string(),
        (true, false) => {
            if raw.matches('.').count() > 1 {
                raw.replace('.', "")
            } else {
                raw.to_string()
            }
        }
        (false, true) => {
            let count = raw.matches(',').count();
            if count > 1 {
                raw.replace(',', "")
            } else if integer_unit
                && raw
                    .split_once(',')
                    .is_some_and(|(lhs, rhs)| !lhs.is_empty() && lhs != "0" && rhs.len() == 3)
            {
                // e.g. "1,024 bytes" in English
                raw.replace(',', "")
            } else {
                // e.g. "1,50 GB" in German
                raw.replace(',', ".")
            }
        }
        (true, true) => {
            let last_dot = raw.rfind('.').unwrap_or(0);
            let last_comma = raw.rfind(',').unwrap_or(0);
            if last_comma > last_dot {
                // European: "1.024,50"
                raw.replace('.', "").replace(',', ".")
            } else {
                // US/UK: "1,024.50"
                raw.replace(',', "")
            }
        }
    };
    normalized.parse::<f64>().ok()
}

fn effective_cap_percent(
    max_bytes: u64,
    reported_percent: Option<u8>,
    volume_total_bytes: Option<u64>,
) -> Option<u8> {
    if let Some(total) = volume_total_bytes.filter(|&t| t > 0) {
        let pct = ((max_bytes as f64 / total as f64) * 100.0).floor();
        Some(pct.clamp(0.0, 100.0) as u8)
    } else {
        reported_percent
    }
}

/// Compute a safe, strictly larger target percentage for
/// `vssadmin resize shadowstorage /maxsize=<target>%`.
///
/// Returns `None` when shadow storage is already `Unbounded`, when neither
/// `volume_total_bytes` nor a reported `percent` is known (refusing to guess
/// and risk shrinking shadow storage), or when the current cap is already at
/// or above `MAX_AUTO_RESIZE_PERCENT`.
pub fn recommended_resize_percent(
    max_space: ShadowMaxSpace,
    volume_total_bytes: Option<u64>,
) -> Option<u8> {
    let ShadowMaxSpace::Bounded { bytes, percent } = max_space else {
        return None;
    };

    // Use ceiling when computing current % from volume bytes so a 4.6% cap
    // steps up to 10% instead of risking a no-op or shrink at 5%.
    // When `volume_total_bytes` is unavailable, `vssadmin`'s reported integer
    // percentage is truncated (e.g. 4.6% prints as 4%), so add 1 to avoid
    // shrinking or no-oping at a tier boundary. If `percent` is also absent,
    // refuse to guess a percentage target.
    let current_pct = if let Some(total) = volume_total_bytes.filter(|&t| t > 0) {
        let exact = (bytes as f64 / total as f64) * 100.0;
        let ceil = exact.ceil().clamp(0.0, 100.0) as u8;
        percent.map_or(ceil, |p| p.max(ceil))
    } else {
        percent?.saturating_add(1)
    };

    let target = if current_pct < 5 {
        Some(5)
    } else if current_pct < 10 {
        Some(10)
    } else if current_pct < 15 {
        Some(15)
    } else if current_pct < MAX_AUTO_RESIZE_PERCENT {
        Some(MAX_AUTO_RESIZE_PERCENT)
    } else {
        None
    }?;

    // Final invariant: when the volume size is known, never recommend a target
    // whose byte size fails to strictly exceed the current cap.
    if let Some(total) = volume_total_bytes.filter(|&t| t > 0) {
        let estimated_target_bytes = ((total as u128) * (target as u128) / 100) as u64;
        if estimated_target_bytes <= bytes {
            return None;
        }
    }

    Some(target)
}

/// Pick the association matching `target_drive` (e.g. `"C:"`), or the single
/// returned association when `vssadmin /for=<drive>` printed only one.
fn select_association<'a>(
    associations: &'a [ShadowStorageInfo],
    target_drive: &str,
) -> Option<&'a ShadowStorageInfo> {
    associations
        .iter()
        .find(|info| {
            info.for_drive
                .as_deref()
                .is_some_and(|d| d.eq_ignore_ascii_case(target_drive))
        })
        .or_else(|| (associations.len() == 1).then(|| &associations[0]))
}

/// Evaluate parsed shadow storage and recent `volsnap` Event 36 records into
/// an optional [`Issue`].
pub fn evaluate_vss_shadow_storage(
    module_id: &str,
    system_drive: &str,
    info: &ShadowStorageInfo,
    volume_total_bytes: Option<u64>,
    volsnap_events: &[EventRecord],
) -> Option<Issue> {
    let ShadowMaxSpace::Bounded {
        bytes: max_bytes,
        percent: reported_pct,
    } = info.max_space
    else {
        return None;
    };

    let matching_events: Vec<&EventRecord> = volsnap_events
        .iter()
        .filter(|ev| event_matches_drive(ev, system_drive))
        .collect();
    let has_volsnap_36 = !matching_events.is_empty();

    let eff_pct = effective_cap_percent(max_bytes, reported_pct, volume_total_bytes);
    let cramped_by_bytes = max_bytes < CRAMPED_MIN_BYTES
        && volume_total_bytes.is_none_or(|total| total > LARGE_VOLUME_THRESHOLD_BYTES);
    let cramped_by_percent = eff_pct.is_some_and(|pct| pct < CRAMPED_MIN_PERCENT)
        && max_bytes < ABSOLUTE_SUFFICIENT_CAP_BYTES;

    if !cramped_by_bytes && !cramped_by_percent && !has_volsnap_36 {
        return None;
    }

    let drive = normalize_drive(system_drive).unwrap_or_else(|| system_drive.to_string());
    let on_drive = info.on_drive(&drive);
    let max_label = format_bytes(max_bytes);
    let pct_label = eff_pct
        .or(reported_pct)
        .map(|p| format!(" ({p}%)"))
        .unwrap_or_default();

    let severity = if has_volsnap_36 || max_bytes < CRITICAL_MIN_BYTES {
        Severity::Critical
    } else {
        Severity::Warning
    };

    let mut details_lines = vec![
        format!("Volume: {}", info.for_volume),
        format!("Shadow storage volume: {}", info.storage_volume),
        format!(
            "Used: {}{}",
            format_bytes(info.used_bytes),
            info.used_percent
                .map(|p| format!(" ({p}%)"))
                .unwrap_or_default()
        ),
        format!(
            "Allocated: {}{}",
            format_bytes(info.allocated_bytes),
            info.allocated_percent
                .map(|p| format!(" ({p}%)"))
                .unwrap_or_default()
        ),
        format!("Maximum: {max_label}{pct_label}"),
    ];
    if let Some(total) = volume_total_bytes {
        details_lines.push(format!("Volume size: {}", format_bytes(total)));
    }
    if has_volsnap_36 {
        details_lines.push(format!(
            "Recent volsnap Event 36 occurrences (last {VOLSNAP_LOOKBACK_DAYS} days): {}",
            matching_events.len()
        ));
        for ev in matching_events.iter().take(5) {
            details_lines.push(format!("  {}", ev.summary()));
        }
    }
    let technical_details = details_lines.join("\n");

    let reason_sentence = if has_volsnap_36 {
        format!(
            "Windows logged {} shadow-copy exhaustion event(s) (volsnap Event 36) in the last {VOLSNAP_LOOKBACK_DAYS} days while maximum VSS shadow storage on {drive} is capped at {max_label}{pct_label}. System Restore points are being aborted or deleted early.",
            matching_events.len()
        )
    } else {
        format!(
            "Maximum VSS shadow storage on {drive} is capped at {max_label}{pct_label}, which is too small to reliably hold Windows System Restore points and VSS snapshots."
        )
    };

    let title = if has_volsnap_36 {
        format!(
            "VSS shadow storage on {drive} exhausted (capped at {max_label}{pct_label}, volsnap Event 36)"
        )
    } else {
        format!("VSS shadow storage on {drive} is severely limited ({max_label}{pct_label} max)")
    };

    let Some(target_pct) = recommended_resize_percent(info.max_space, volume_total_bytes) else {
        // Already >= 20% capped (or percentage cannot be determined safely): advice only.
        let skip_reason = if eff_pct.is_none() {
            format!(
                "{reason_sentence} The current percentage of {drive} could not be determined, so automatic percentage-based expansion is skipped to avoid shrinking shadow storage."
            )
        } else {
            format!(
                "{reason_sentence} Shadow storage is already capped at {MAX_AUTO_RESIZE_PERCENT}% or more, so automatic expansion is skipped to avoid filling the drive."
            )
        };
        return Some(
            Issue::new(
                ISSUE_ID,
                module_id,
                title,
                "Storage & File System",
                severity,
                RiskScore::High,
                skip_reason,
                technical_details,
                format!(
                    "Review free space and shadow storage usage on {drive} manually via vssadmin"
                ),
                vec![
                    format!(
                        "{BY_HAND}Run 'vssadmin list shadowstorage /for={drive}' in an elevated terminal to inspect current usage"
                    ),
                    format!(
                        "{BY_HAND}Free disk space on {drive} or adjust the shadow storage limit manually in System Protection settings"
                    ),
                ],
            )
            .with_advice_only()
            .with_repair_phase(RepairPhase::StorageAndCleanup),
        );
    };

    Some(
        Issue::new(
            ISSUE_ID,
            module_id,
            title,
            "Storage & File System",
            severity,
            RiskScore::High,
            format!(
                "{reason_sentence} Raising the maximum shadow storage limit allows Windows to keep System Restore points intact without evicting them."
            ),
            technical_details,
            format!(
                "Increase VSS shadow storage maximum on {drive} to {target_pct}% via vssadmin"
            ),
            vec![
                format!(
                    "Run vssadmin resize shadowstorage /for={drive} /on={on_drive} /maxsize={target_pct}%"
                ),
                format!(
                    "Verify the updated limit with vssadmin list shadowstorage /for={drive}"
                ),
            ],
        )
        .with_benefit(RepairBenefit::Recovery)
        .with_pace(RepairPace::Quick)
        .with_repair_phase(RepairPhase::StorageAndCleanup),
    )
}

async fn query_vss_shadow_storage(
    runner: &Arc<dyn CommandRunner>,
    drive: &str,
    dbg: &DebugTrace,
) -> Result<VssParseOutcome, String> {
    let for_arg = format!("/for={drive}");
    let out = dbg
        .run(
            runner,
            "vssadmin.exe",
            &["list", "shadowstorage", &for_arg],
            VSSADMIN_TIMEOUT,
        )
        .await?;
    if !out.success {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(format!(
            "vssadmin list shadowstorage failed (exit code {:?}): {}",
            out.exit_code,
            detail.lines().next().unwrap_or("")
        ));
    }
    Ok(parse_vssadmin_shadowstorage(&out.stdout))
}

/// Scan `%SystemDrive%` VSS shadow storage allocation and recent `volsnap`
/// Event 36 exhaustion logs.
///
/// Failed, refused, or unparseable queries record an `Unchecked` note instead
/// of reporting a healthy state.
pub async fn scan_vss_shadow_storage(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    system_drive: &str,
    volume_total_bytes: Option<u64>,
    dbg: &DebugTrace,
) -> VssScanResult {
    let mut result = VssScanResult::default();
    let Some(drive) = normalize_drive(system_drive) else {
        result.not_checked.push(NOT_CHECKED_VSS_STORAGE.to_string());
        dbg.warn(format!(
            "invalid system drive for VSS check: {system_drive}"
        ))
        .await;
        return result;
    };

    let info = match query_vss_shadow_storage(runner, &drive, dbg).await {
        Ok(VssParseOutcome::Found(list)) => match select_association(&list, &drive) {
            Some(matched) => matched.clone(),
            None => {
                result.not_checked.push(NOT_CHECKED_VSS_STORAGE.to_string());
                dbg.warn(format!(
                    "vssadmin returned {} association(s), none matching {drive}",
                    list.len()
                ))
                .await;
                return result;
            }
        },
        Ok(VssParseOutcome::NoAssociation) => {
            dbg.kv("vss_shadowstorage", "no association configured")
                .await;
            return result;
        }
        Ok(VssParseOutcome::Unparseable) => {
            result.not_checked.push(NOT_CHECKED_VSS_STORAGE.to_string());
            dbg.warn("vssadmin list shadowstorage output could not be parsed")
                .await;
            return result;
        }
        Err(err) => {
            result.not_checked.push(NOT_CHECKED_VSS_STORAGE.to_string());
            dbg.warn(err).await;
            return result;
        }
    };

    let query = volsnap_event_36_query();
    let query_refs: Vec<&str> = query.iter().map(String::as_str).collect();
    let volsnap_events = match read_events(
        dbg.run(runner, "wevtutil.exe", &query_refs, WEVTUTIL_TIMEOUT)
            .await,
    ) {
        Ok(events) => events,
        Err(err) => {
            result
                .not_checked
                .push(NOT_CHECKED_VOLSNAP_EVENTS.to_string());
            dbg.warn(err).await;
            Vec::new()
        }
    };

    result.issue = evaluate_vss_shadow_storage(
        module_id,
        &drive,
        &info,
        volume_total_bytes,
        &volsnap_events,
    );
    result
}

/// Repair cramped VSS shadow storage on `system_drive` via
/// `vssadmin resize shadowstorage` followed by mandatory read-back
/// verification confirming the maximum size increased.
pub async fn fix_vss_shadow_storage(
    runner: &Arc<dyn CommandRunner>,
    system_drive: &str,
    volume_total_bytes: Option<u64>,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    dbg.section("resizing VSS shadow storage").await;
    let drive = normalize_drive(system_drive).ok_or_else(|| {
        format!("Invalid system drive specifier for VSS resize: '{system_drive}'")
    })?;

    let before = match query_vss_shadow_storage(runner, &drive, dbg).await? {
        VssParseOutcome::Found(list) => {
            select_association(&list, &drive).cloned().ok_or_else(|| {
                format!("vssadmin did not return a shadow storage association matching {drive}.")
            })?
        }
        VssParseOutcome::NoAssociation => {
            return Err(format!(
                "No VSS shadow storage association exists for {drive}; enable System Protection first."
            ));
        }
        VssParseOutcome::Unparseable => {
            return Err(format!(
                "Could not read the current VSS shadow storage limit for {drive} from vssadmin."
            ));
        }
    };

    let ShadowMaxSpace::Bounded {
        bytes: before_bytes,
        percent: before_pct,
    } = before.max_space
    else {
        return Ok(Repaired::NothingToRemove(format!(
            "VSS shadow storage on {drive} is already set to UNBOUNDED."
        )));
    };

    let target_pct = recommended_resize_percent(before.max_space, volume_total_bytes).ok_or_else(
        || {
            if volume_total_bytes.filter(|&t| t > 0).is_none() && before_pct.is_none() {
                format!(
                    "Could not determine the current VSS shadow storage percentage on {drive} (current cap is {}, volume size unavailable and vssadmin omitted the percentage), so automatic resize was skipped to avoid shrinking shadow storage.",
                    format_bytes(before_bytes),
                )
            } else {
                let eff = effective_cap_percent(before_bytes, before_pct, volume_total_bytes)
                    .or(before_pct)
                    .unwrap_or(MAX_AUTO_RESIZE_PERCENT);
                format!(
                    "VSS shadow storage on {drive} is already capped at {} ({eff}%), which is at or above the automatic resize limit of {MAX_AUTO_RESIZE_PERCENT}%.",
                    format_bytes(before_bytes),
                )
            }
        },
    )?;

    if let Some(total) = volume_total_bytes.filter(|&t| t > 0) {
        let estimated_target_bytes = ((total as u128) * (target_pct as u128) / 100) as u64;
        if estimated_target_bytes <= before_bytes {
            return Err(format!(
                "Refusing to resize VSS shadow storage on {drive} to {target_pct}% ({}): target would not exceed the current limit of {}.",
                format_bytes(estimated_target_bytes),
                format_bytes(before_bytes),
            ));
        }
    }

    let on_drive = before.on_drive(&drive).to_string();
    let for_arg = format!("/for={drive}");
    let on_arg = format!("/on={on_drive}");
    let maxsize_arg = format!("/maxsize={target_pct}%");

    let resize_out = dbg
        .run(
            runner,
            "vssadmin.exe",
            &["resize", "shadowstorage", &for_arg, &on_arg, &maxsize_arg],
            VSSADMIN_TIMEOUT,
        )
        .await
        .map_err(|err| format!("vssadmin could not be started to resize shadow storage: {err}"))?;
    if !resize_out.success {
        let detail = if resize_out.stderr.trim().is_empty() {
            resize_out.stdout.trim()
        } else {
            resize_out.stderr.trim()
        };
        return Err(format!(
            "vssadmin resize shadowstorage failed (exit code {:?}): {}",
            resize_out.exit_code, detail
        ));
    }

    // Mandatory read-back verification: confirm the cap actually increased.
    let after = match query_vss_shadow_storage(runner, &drive, dbg).await {
        Ok(VssParseOutcome::Found(list)) => select_association(&list, &drive).cloned().ok_or_else(
            || {
                format!(
                    "vssadmin resize reported success, but read-back returned no association for {drive}."
                )
            },
        )?,
        Ok(VssParseOutcome::NoAssociation | VssParseOutcome::Unparseable) => {
            return Err(format!(
                "vssadmin resize reported success, but the updated VSS shadow storage limit for {drive} could not be verified."
            ));
        }
        Err(err) => {
            return Err(format!(
                "vssadmin resize reported success, but read-back verification failed: {err}"
            ));
        }
    };

    match after.max_space {
        ShadowMaxSpace::Unbounded => Ok(Repaired::Changed(format!(
            "VSS shadow storage maximum on {drive} increased from {} to UNBOUNDED (verified).",
            format_bytes(before_bytes)
        ))),
        ShadowMaxSpace::Bounded {
            bytes: after_bytes,
            percent: after_pct,
        } if after_bytes > before_bytes => {
            let pct_suffix = after_pct.map(|p| format!(" ({p}%)")).unwrap_or_default();
            Ok(Repaired::Changed(format!(
                "VSS shadow storage maximum on {drive} increased from {} to {}{pct_suffix} (verified).",
                format_bytes(before_bytes),
                format_bytes(after_bytes)
            )))
        }
        ShadowMaxSpace::Bounded {
            bytes: after_bytes,
            percent: after_pct,
        } => Err(format!(
            "vssadmin resize shadowstorage reported success, but read-back still shows maximum size {} ({:?}%) which did not increase from {}.",
            format_bytes(after_bytes),
            after_pct,
            format_bytes(before_bytes)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};

    // Constructed samples: `vssadmin list shadowstorage` requires elevation
    // (cannot be captured unelevated on desktop) and `volsnap` Event 36 only
    // occurs after actual shadow storage exhaustion. Replace with raw elevated
    // captures in `tests/fixtures/console/` when available.

    const SAMPLE_EN_CRAMPED_CONSTRUCTED: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 256.00 MB (0%)
   Allocated Shadow Copy Storage space: 320.00 MB (0%)
   Maximum Shadow Copy Storage space: 512.00 MB (0%)
";

    const SAMPLE_EN_RESIZED_CONSTRUCTED: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 256.00 MB (0%)
   Allocated Shadow Copy Storage space: 320.00 MB (0%)
   Maximum Shadow Copy Storage space: 25.00 GB (5%)
";

    const SAMPLE_DE_CRAMPED_CONSTRUCTED: &str = "\
vssadmin 1.1 - Verwaltungsbefehlszeilenprogramm des Volumeschattenkopie-Dienstes
(C) Copyright 2001-2013 Microsoft Corp.

Schattenkopie-Speicherassoziation
   Für Volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Schattenkopie-Speichervolume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Verwendeter Schattenkopie-Speicherbereich: 0 Bytes (0%)
   Zugewiesener Schattenkopie-Speicherbereich: 320,00 MB (0%)
   Maximaler Schattenkopie-Speicherbereich: 1,50 GB (1%)
";

    const SAMPLE_DE_UNBOUNDED_CONSTRUCTED: &str = "\
vssadmin 1.1 - Verwaltungsbefehlszeilenprogramm des Volumeschattenkopie-Dienstes
(C) Copyright 2001-2013 Microsoft Corp.

Schattenkopie-Speicherassoziation
   Für Volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Schattenkopie-Speichervolume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Verwendeter Schattenkopie-Speicherbereich: 2,40 GB (0%)
   Zugewiesener Schattenkopie-Speicherbereich: 3,00 GB (0%)
   Maximaler Schattenkopie-Speicherbereich: UNBEGRENZT (100%)
";

    const SAMPLE_FR_UNBOUNDED_CONSTRUCTED: &str = "\
vssadmin 1.1 - Outil en ligne de commande d'administration du service de cliché instantané de volume
(C) Copyright 2001-2013 Microsoft Corp.

Association de stockage de clichés instantanés
   Pour le volume : (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Volume de stockage de clichés instantanés : (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Espace de stockage de clichés instantanés utilisé : 1,20 Go (0 %)
   Espace de stockage de clichés instantanés alloué : 1,50 Go (0 %)
   Espace de stockage de clichés instantanés maximal : ILLIMITÉ (100 %)
";

    const VOLSNAP_36_XML_C_CONSTRUCTED: &str = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='volsnap'/>
    <EventID Qualifiers='49158'>36</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-10T10:00:00.0000000Z'/>
  </System>
  <EventData>
    <Data>\\Device\\HarddiskVolumeShadowCopy1</Data>
    <Data>C:</Data>
  </EventData>
</Event>";

    const VOLSNAP_36_XML_D_CONSTRUCTED: &str = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='volsnap'/>
    <EventID Qualifiers='49158'>36</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-10T10:00:00.0000000Z'/>
  </System>
  <EventData>
    <Data>\\Device\\HarddiskVolumeShadowCopy2</Data>
    <Data>D:</Data>
  </EventData>
</Event>";

    #[test]
    fn parses_en_and_de_bounded_and_unbounded_outputs() {
        let VssParseOutcome::Found(en) =
            parse_vssadmin_shadowstorage(SAMPLE_EN_CRAMPED_CONSTRUCTED)
        else {
            panic!("expected EN association");
        };
        assert_eq!(en.len(), 1);
        assert_eq!(en[0].for_drive.as_deref(), Some("C:"));
        assert_eq!(en[0].storage_drive.as_deref(), Some("C:"));
        assert_eq!(en[0].used_bytes, 256 * MIB);
        assert_eq!(en[0].allocated_bytes, 320 * MIB);
        assert_eq!(
            en[0].max_space,
            ShadowMaxSpace::Bounded {
                bytes: 512 * MIB,
                percent: Some(0)
            }
        );

        let VssParseOutcome::Found(de) =
            parse_vssadmin_shadowstorage(SAMPLE_DE_CRAMPED_CONSTRUCTED)
        else {
            panic!("expected DE association");
        };
        assert_eq!(de[0].used_bytes, 0);
        assert_eq!(de[0].allocated_bytes, 320 * MIB);
        assert_eq!(
            de[0].max_space,
            ShadowMaxSpace::Bounded {
                bytes: (1.5 * GIB as f64) as u64,
                percent: Some(1)
            }
        );

        let VssParseOutcome::Found(de_unbounded) =
            parse_vssadmin_shadowstorage(SAMPLE_DE_UNBOUNDED_CONSTRUCTED)
        else {
            panic!("expected DE unbounded");
        };
        assert_eq!(de_unbounded[0].max_space, ShadowMaxSpace::Unbounded);

        let VssParseOutcome::Found(fr_unbounded) =
            parse_vssadmin_shadowstorage(SAMPLE_FR_UNBOUNDED_CONSTRUCTED)
        else {
            panic!("expected FR unbounded");
        };
        assert_eq!(fr_unbounded[0].max_space, ShadowMaxSpace::Unbounded);
    }

    #[test]
    fn parses_no_association_and_rejects_garbled_output() {
        let cases = [
            (
                "en_no_items",
                "vssadmin 1.1\nNo items found that satisfy the query.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "de_win10_11_real_message",
                "vssadmin 1.1 - Verwaltungsbefehlszeilenprogramm des Volumeschattenkopie-Dienstes\n\
                 (C) Copyright 2001-2013 Microsoft Corp.\n\n\
                 Es wurde keine Ergebnisse für die Abfrage gefunden.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "de_case_insensitive",
                "vssadmin 1.1\nES WURDE KEINE ERGEBNISSE FÜR DIE ABFRAGE GEFUNDEN.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "de_keine_elemente",
                "vssadmin 1.1\nEs wurden keine Elemente gefunden, die der Abfrage entsprechen.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "unexpected_localized_error",
                "Error: unexpected localized garbage",
                VssParseOutcome::Unparseable,
            ),
            ("empty_output", "", VssParseOutcome::Unparseable),
        ];

        for (case, input, expected) in cases {
            assert_eq!(parse_vssadmin_shadowstorage(input), expected, "case={case}");
        }
    }

    #[test]
    fn parses_percentages_above_100_for_unbounded_and_bounded_shadowstorage() {
        let make_block = |used: &str, allocated: &str, max: &str| {
            format!(
                "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n\
                 (C) Copyright 2001-2013 Microsoft Corp.\n\n\
                 Shadow Copy Storage association\n\
                    For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\n\
                    Shadow Copy Storage volume: (D:)\\\\?\\Volume{{66666666-7777-8888-9999-aaaaaaaaaaaa}}\\\n\
                    Used Shadow Copy Storage space: {used}\n\
                    Allocated Shadow Copy Storage space: {allocated}\n\
                    Maximum Shadow Copy Storage space: {max}\n"
            )
        };

        let expected_47_6_gib = (47.6 * GIB as f64).round() as u64;

        let valid_cases = [
            (
                "en_unbounded_3623414811_pct",
                "256.00 MB (0%)",
                "320.00 MB (0%)",
                "UNBOUNDED (3623414811%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "en_unbounded_922107872_pct",
                "0 bytes (0%)",
                "0 bytes (0%)",
                "UNBOUNDED (922107872%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "de_unbounded_huge_pct",
                "2,40 GB (0%)",
                "3,00 GB (0%)",
                "UNBEGRENZT (3623414811%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "fr_localized_unbounded_huge_pct",
                "1,20 Go (0 %)",
                "1,50 Go (0 %)",
                "ILLIMITÉ (3623414811 %)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "es_localized_unbounded_huge_pct",
                "1.00 GB (0%)",
                "2.00 GB (0%)",
                "SIN LÍMITE (922107872%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "de_bounded_3749_pct",
                "1,00 GB (78%)",
                "2,00 GB (157%)",
                "47,6 GB (3749%)",
                Some(78),
                None,
                ShadowMaxSpace::Bounded {
                    bytes: expected_47_6_gib,
                    percent: None,
                },
            ),
            (
                "en_bounded_105_pct_in_u8_range",
                "120.00 GB (120%)",
                "150.00 GB (150%)",
                "200.00 GB (105%)",
                None,
                None,
                ShadowMaxSpace::Bounded {
                    bytes: 200 * GIB,
                    percent: None,
                },
            ),
        ];

        for (case, used, alloc, max, expected_used_pct, expected_alloc_pct, expected_max) in
            valid_cases
        {
            let stdout = make_block(used, alloc, max);
            let VssParseOutcome::Found(list) = parse_vssadmin_shadowstorage(&stdout) else {
                panic!("expected Found for case={case}");
            };
            assert_eq!(list.len(), 1, "case={case}");
            assert_eq!(list[0].used_percent, expected_used_pct, "case={case}");
            assert_eq!(list[0].allocated_percent, expected_alloc_pct, "case={case}");
            assert_eq!(list[0].max_space, expected_max, "case={case}");
            assert!(
                evaluate_vss_shadow_storage("storage", "C:", &list[0], None, &[]).is_none(),
                "case={case} without volsnap Event 36 must be healthy"
            );
        }

        // Bounded cap > 100% with volsnap Event 36 and unknown volume size must
        // stay advice-only and never recommend a shrinking percentage target.
        let VssParseOutcome::Found(bounded_list) = parse_vssadmin_shadowstorage(&make_block(
            "1,00 GB (78%)",
            "2,00 GB (157%)",
            "47,6 GB (3749%)",
        )) else {
            panic!("expected Found for 47,6 GB (3749%)");
        };
        assert_eq!(
            recommended_resize_percent(bounded_list[0].max_space, None),
            None
        );
        let events = crate::utils::event_xml::parse_events(VOLSNAP_36_XML_C_CONSTRUCTED);
        let issue = evaluate_vss_shadow_storage("storage", "C:", &bounded_list[0], None, &events)
            .expect("volsnap Event 36 should surface an advice-only issue");
        assert!(issue.advice_only);
        assert_eq!(issue.id, ISSUE_ID);

        // Localized non-numeric words with < 100% or malformed parenthesized
        // suffixes must still fail safe as Unparseable.
        let invalid_cases = [
            ("localized_word_50_pct", "ILLIMITÉ (50%)"),
            ("unknown_word_no_pct", "UNKNOWN"),
            ("negative_pct", "5.00 GB (-5%)"),
            ("empty_pct", "5.00 GB (%)"),
            ("non_numeric_paren", "5.00 GB (approx)"),
        ];

        for (case, bad_max) in invalid_cases {
            let stdout = make_block("100.00 MB (0%)", "200.00 MB (0%)", bad_max);
            assert_eq!(
                parse_vssadmin_shadowstorage(&stdout),
                VssParseOutcome::Unparseable,
                "case={case}"
            );
        }
    }

    #[test]
    fn normalize_drive_and_event_matching_work_strictly() {
        assert_eq!(normalize_drive("c:").as_deref(), Some("C:"));
        assert_eq!(normalize_drive("D:\\").as_deref(), Some("D:"));
        assert_eq!(normalize_drive("C: & calc.exe"), None);
        assert_eq!(normalize_drive(""), None);

        let ev_c = crate::utils::event_xml::parse_events(VOLSNAP_36_XML_C_CONSTRUCTED);
        let ev_d = crate::utils::event_xml::parse_events(VOLSNAP_36_XML_D_CONSTRUCTED);
        assert!(event_matches_drive(&ev_c[0], "C:"));
        assert!(!event_matches_drive(&ev_c[0], "D:"));
        assert!(!event_matches_drive(&ev_d[0], "C:"));
        assert!(event_matches_drive(&ev_d[0], "D:"));
    }

    #[tokio::test]
    async fn scan_flags_cramped_storage_with_high_risk_unticked_and_storage_phase() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("vssadmin.exe", CmdOutput::ok(SAMPLE_EN_CRAMPED_CONSTRUCTED));
        runner.add_response("wevtutil.exe", CmdOutput::ok(""));

        let res = scan_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;

        assert!(res.not_checked.is_empty());
        let issue = res.issue.expect("cramped shadow storage must raise issue");
        assert_eq!(issue.id, ISSUE_ID);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(
            !issue.is_selected,
            "High-risk VSS resize must start unticked"
        );
        assert!(!issue.requires_reboot);
        assert!(!issue.advice_only);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(issue.severity, Severity::Warning);
        assert!(issue.fix_steps[0].contains("/maxsize=5%"));
    }

    #[tokio::test]
    async fn scan_flags_volsnap_36_even_at_5_percent_and_targets_10_percent() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("vssadmin.exe", CmdOutput::ok(SAMPLE_EN_RESIZED_CONSTRUCTED));
        runner.add_response("wevtutil.exe", CmdOutput::ok(VOLSNAP_36_XML_C_CONSTRUCTED));

        let res = scan_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;

        let issue = res
            .issue
            .expect("volsnap Event 36 with 5% cap must raise issue");
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert!(issue.fix_steps[0].contains("/maxsize=10%"));
    }

    #[tokio::test]
    async fn scan_ignores_unbounded_and_healthy_allocations() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response(
            "vssadmin.exe",
            CmdOutput::ok(SAMPLE_DE_UNBOUNDED_CONSTRUCTED),
        );
        runner.add_response("wevtutil.exe", CmdOutput::ok(VOLSNAP_36_XML_C_CONSTRUCTED));

        let res = scan_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;
        assert!(res.issue.is_none(), "UNBOUNDED must never be flagged");
        assert!(res.not_checked.is_empty());

        // Healthy 5% (25 GiB on 500 GiB) with no Event 36 on C: (only D:)
        let runner2 = Arc::new(MockCommandRunner::new());
        runner2.add_response("vssadmin.exe", CmdOutput::ok(SAMPLE_EN_RESIZED_CONSTRUCTED));
        runner2.add_response("wevtutil.exe", CmdOutput::ok(VOLSNAP_36_XML_D_CONSTRUCTED));
        let res2 = scan_vss_shadow_storage(
            &(runner2 as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;
        assert!(
            res2.issue.is_none(),
            "5% cap without C: Event 36 is healthy"
        );
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_vssadmin_refused_or_unparseable() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response(
            "vssadmin.exe",
            CmdOutput::failed(
                1,
                "Error: You don't have the correct permissions to run this command.",
            ),
        );
        let res = scan_vss_shadow_storage(
            &(runner as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;
        assert!(res.issue.is_none());
        assert_eq!(res.not_checked, vec![NOT_CHECKED_VSS_STORAGE.to_string()]);

        let runner_bad = Arc::new(MockCommandRunner::new());
        runner_bad.add_response("vssadmin.exe", CmdOutput::ok("unrecognized output"));
        let res_bad = scan_vss_shadow_storage(
            &(runner_bad as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;
        assert!(res_bad.issue.is_none());
        assert_eq!(
            res_bad.not_checked,
            vec![NOT_CHECKED_VSS_STORAGE.to_string()]
        );
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_wevtutil_refused_but_still_checks_vssadmin() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("vssadmin.exe", CmdOutput::ok(SAMPLE_EN_RESIZED_CONSTRUCTED));
        runner.add_response("wevtutil.exe", CmdOutput::failed(5, "Access denied"));

        let res = scan_vss_shadow_storage(
            &(runner as Arc<dyn CommandRunner>),
            "storage",
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await;
        assert!(res.issue.is_none());
        assert_eq!(
            res.not_checked,
            vec![NOT_CHECKED_VOLSNAP_EVENTS.to_string()]
        );
    }

    #[tokio::test]
    async fn fix_resizes_and_verifies_increased_max_size() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response(
            "list shadowstorage",
            CmdOutput::ok(SAMPLE_EN_CRAMPED_CONSTRUCTED),
        );
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized."),
        );
        runner.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(SAMPLE_EN_RESIZED_CONSTRUCTED),
        );

        let res = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .expect("resize should succeed and verify");

        let Repaired::Changed(msg) = res else {
            panic!("expected Repaired::Changed, got {res:?}");
        };
        assert!(msg.contains("verified"), "{msg}");
        let cmds = runner.executed();
        assert!(
            cmds.iter().any(|c| c.contains(
                "vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=5%"
            )),
            "unexpected commands: {cmds:?}"
        );
        assert_eq!(
            cmds.iter()
                .filter(|c| c.contains("list shadowstorage"))
                .count(),
            2,
            "must read before and verify after resize"
        );
    }

    #[tokio::test]
    async fn fix_fails_honestly_when_readback_shows_unchanged_limit() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response(
            "list shadowstorage",
            CmdOutput::ok(SAMPLE_EN_CRAMPED_CONSTRUCTED),
        );
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized."),
        );

        let err = fix_vss_shadow_storage(
            &(runner as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("did not increase"), "{err}");
    }

    #[tokio::test]
    async fn fix_returns_nothing_to_remove_when_already_unbounded() {
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response(
            "list shadowstorage",
            CmdOutput::ok(SAMPLE_DE_UNBOUNDED_CONSTRUCTED),
        );

        let res = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .expect("unbounded should not error");
        assert!(matches!(res, Repaired::NothingToRemove(_)), "{res:?}");
        assert!(
            !runner
                .executed()
                .iter()
                .any(|c| c.contains("resize shadowstorage")),
            "must not run resize when already UNBOUNDED"
        );
    }

    #[test]
    fn high_cap_with_volsnap_36_becomes_advice_only_with_by_hand_steps() {
        let info = ShadowStorageInfo {
            for_volume: "C:".to_string(),
            for_drive: Some("C:".to_string()),
            storage_volume: "C:".to_string(),
            storage_drive: Some("C:".to_string()),
            used_bytes: 95 * GIB,
            used_percent: Some(19),
            allocated_bytes: 100 * GIB,
            allocated_percent: Some(20),
            max_space: ShadowMaxSpace::Bounded {
                bytes: 100 * GIB,
                percent: Some(20),
            },
        };
        let events = crate::utils::event_xml::parse_events(VOLSNAP_36_XML_C_CONSTRUCTED);
        let issue = evaluate_vss_shadow_storage("storage", "C:", &info, Some(500 * GIB), &events)
            .expect("should report advice-only finding");
        assert!(issue.advice_only);
        assert!(!issue.is_selected);
        assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    }

    #[test]
    fn large_drive_with_generous_absolute_cap_is_not_falsely_flagged() {
        // 4 TiB volume with 20 GiB cap (0.5%): generous absolute cap, no Event 36 -> healthy.
        let info = ShadowStorageInfo {
            for_volume: "C:".to_string(),
            for_drive: Some("C:".to_string()),
            storage_volume: "C:".to_string(),
            storage_drive: Some("C:".to_string()),
            used_bytes: 2 * GIB,
            used_percent: Some(0),
            allocated_bytes: 4 * GIB,
            allocated_percent: Some(0),
            max_space: ShadowMaxSpace::Bounded {
                bytes: 20 * GIB,
                percent: Some(0),
            },
        };
        assert!(
            evaluate_vss_shadow_storage("storage", "C:", &info, Some(4 * TIB), &[]).is_none(),
            "20 GiB absolute cap on 4 TiB drive must not false-positive without Event 36"
        );
    }

    #[tokio::test]
    async fn fix_preserves_distinct_storage_volume_on_drive_and_handles_resize_error() {
        let on_d_constructed = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (D:)\\\\?\\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 300.00 MB (0%)
";
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("list shadowstorage", CmdOutput::ok(on_d_constructed));
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::failed(1, "Access denied"),
        );

        let err = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("Access denied"), "{err}");
        assert!(
            runner
                .executed()
                .iter()
                .any(|c| c.contains("/for=C: /on=D: /maxsize=5%")),
            "must target actual /on=D: storage volume: {:?}",
            runner.executed()
        );
    }

    #[test]
    fn recommended_resize_percent_handles_truncated_percent_and_missing_percent_safely() {
        // 23 GiB on 500 GiB = 4.6%, which vssadmin prints truncated as "(4%)".
        // Both with volume size and without, target must step up to 10% (never 5%).
        let truncated_4_pct = ShadowMaxSpace::Bounded {
            bytes: 23 * GIB,
            percent: Some(4),
        };
        assert_eq!(
            recommended_resize_percent(truncated_4_pct, Some(500 * GIB)),
            Some(10)
        );
        assert_eq!(recommended_resize_percent(truncated_4_pct, None), Some(10));

        // 50 GiB with omitted "(N%)" suffix:
        // - Without volume size, must refuse (None) instead of defaulting to 0% -> 5%.
        // - With 500 GiB volume size (10%), steps up to 15%.
        // - With 200 GiB volume size (25%), already >= 20% -> None.
        let omitted_pct = ShadowMaxSpace::Bounded {
            bytes: 50 * GIB,
            percent: None,
        };
        assert_eq!(recommended_resize_percent(omitted_pct, None), None);
        assert_eq!(
            recommended_resize_percent(omitted_pct, Some(500 * GIB)),
            Some(15)
        );
        assert_eq!(
            recommended_resize_percent(omitted_pct, Some(200 * GIB)),
            None
        );
    }

    #[tokio::test]
    async fn fix_refuses_to_shrink_when_percent_and_volume_size_are_both_absent() {
        let no_pct_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 12.00 GB
   Allocated Shadow Copy Storage space: 15.00 GB
   Maximum Shadow Copy Storage space: 50.00 GB
";
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("list shadowstorage", CmdOutput::ok(no_pct_output));

        let err = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            None,
            &DebugTrace::disabled(),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("could not determine") || err.contains("Could not determine"),
            "expected unknown-percentage refusal, got: {err}"
        );
        assert!(
            !runner
                .executed()
                .iter()
                .any(|c| c.contains("resize shadowstorage")),
            "must never invoke vssadmin resize when volume size and percent are both unknown: {:?}",
            runner.executed()
        );
    }

    #[test]
    fn evaluate_marks_unknown_percentage_as_advice_only_without_claiming_20_percent() {
        let info = ShadowStorageInfo {
            for_volume: "C:".to_string(),
            for_drive: Some("C:".to_string()),
            storage_volume: "C:".to_string(),
            storage_drive: Some("C:".to_string()),
            used_bytes: 12 * GIB,
            used_percent: None,
            allocated_bytes: 15 * GIB,
            allocated_percent: None,
            max_space: ShadowMaxSpace::Bounded {
                bytes: 50 * GIB,
                percent: None,
            },
        };
        let events = crate::utils::event_xml::parse_events(VOLSNAP_36_XML_C_CONSTRUCTED);
        let issue = evaluate_vss_shadow_storage("storage", "C:", &info, None, &events)
            .expect("volsnap Event 36 should still surface an advice-only issue");
        assert!(issue.advice_only);
        assert!(
            issue.description.contains("could not be determined"),
            "unexpected description: {}",
            issue.description
        );
        assert!(
            !issue.description.contains("20%"),
            "must not falsely claim >= 20% when percentage is unknown: {}",
            issue.description
        );
    }

    #[tokio::test]
    async fn letterless_storage_volume_uses_guid_path_for_evaluate_and_fix() {
        const STORAGE_GUID: &str = r"\\?\Volume{22222222-3333-4444-5555-666666666666}\";
        let before_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: \\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 300.00 MB (0%)
";
        let after_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: \\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 25.00 GB (5%)
";

        let VssParseOutcome::Found(list) = parse_vssadmin_shadowstorage(before_output) else {
            panic!("expected letterless association to parse");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].for_drive.as_deref(), Some("C:"));
        assert_eq!(list[0].storage_drive, None);
        assert_eq!(list[0].storage_volume, STORAGE_GUID);
        assert_eq!(list[0].on_drive("C:"), STORAGE_GUID);

        let issue = evaluate_vss_shadow_storage("storage", "C:", &list[0], Some(500 * GIB), &[])
            .expect("cramped letterless shadow storage should raise issue");
        assert!(
            issue.fix_steps[0].contains(&format!("/for=C: /on={STORAGE_GUID} /maxsize=5%")),
            "fix step must target the letterless storage GUID: {:?}",
            issue.fix_steps
        );

        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("list shadowstorage", CmdOutput::ok(before_output));
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized."),
        );
        runner.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(after_output),
        );

        let res = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .expect("resize on letterless storage volume should succeed");
        assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        assert!(
            runner.executed().iter().any(|c| c.contains(&format!(
                "vssadmin.exe resize shadowstorage /for=C: /on={STORAGE_GUID} /maxsize=5%"
            ))),
            "expected /on={STORAGE_GUID} in executed commands: {:?}",
            runner.executed()
        );
    }

    #[tokio::test]
    async fn parenthesized_letterless_storage_volume_uses_guid_path_for_evaluate_and_fix() {
        // Real `vssadmin list shadowstorage` formats letterless volumes as
        // `(<display_name>)<guid_path>`, repeating the GUID inside parentheses.
        const STORAGE_GUID: &str = r"\\?\Volume{22222222-3333-4444-5555-666666666666}\";
        let before_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (\\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\)\\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 300.00 MB (0%)
";
        let after_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (\\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\)\\\\?\\Volume{22222222-3333-4444-5555-666666666666}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 25.00 GB (5%)
";

        let raw_line = r"   Shadow Copy Storage volume: (\\?\Volume{22222222-3333-4444-5555-666666666666}\)\\?\Volume{22222222-3333-4444-5555-666666666666}\";
        let (drive, display) = extract_volume_spec(raw_line);
        assert_eq!(drive, None);
        assert_eq!(display, STORAGE_GUID);

        let VssParseOutcome::Found(list) = parse_vssadmin_shadowstorage(before_output) else {
            panic!("expected parenthesized letterless association to parse");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].for_drive.as_deref(), Some("C:"));
        assert_eq!(list[0].storage_drive, None);
        assert_eq!(list[0].storage_volume, STORAGE_GUID);
        assert_eq!(list[0].on_drive("C:"), STORAGE_GUID);

        let issue = evaluate_vss_shadow_storage("storage", "C:", &list[0], Some(500 * GIB), &[])
            .expect("cramped parenthesized letterless shadow storage should raise issue");
        assert!(
            issue.fix_steps[0].contains(&format!("/for=C: /on={STORAGE_GUID} /maxsize=5%")),
            "fix step must target clean storage GUID: {:?}",
            issue.fix_steps
        );

        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("list shadowstorage", CmdOutput::ok(before_output));
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized."),
        );
        runner.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(after_output),
        );

        let res = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .expect("resize on parenthesized letterless storage volume should succeed");
        assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        assert!(
            runner.executed().iter().any(|c| c.contains(&format!(
                "vssadmin.exe resize shadowstorage /for=C: /on={STORAGE_GUID} /maxsize=5%"
            ))),
            "expected clean /on={STORAGE_GUID} in executed commands: {:?}",
            runner.executed()
        );
    }

    #[tokio::test]
    async fn folder_mounted_storage_volume_strips_mount_prefix_and_uses_guid_path() {
        const STORAGE_GUID: &str = r"\\?\Volume{33333333-4444-5555-6666-777777777777}\";
        let before_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:\\ShadowMount\\)\\\\?\\Volume{33333333-4444-5555-6666-777777777777}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 300.00 MB (0%)
";
        let after_output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:\\ShadowMount\\)\\\\?\\Volume{33333333-4444-5555-6666-777777777777}\\
   Used Shadow Copy Storage space: 100.00 MB (0%)
   Allocated Shadow Copy Storage space: 200.00 MB (0%)
   Maximum Shadow Copy Storage space: 25.00 GB (5%)
";

        let VssParseOutcome::Found(list) = parse_vssadmin_shadowstorage(before_output) else {
            panic!("expected folder-mounted association to parse");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].storage_drive, None);
        assert_eq!(
            list[0].storage_volume, STORAGE_GUID,
            "mount-point prefix must be stripped from storage_volume"
        );
        assert_eq!(list[0].on_drive("C:"), STORAGE_GUID);

        // Non-ASCII folder mount point with nested parentheses must also parse cleanly.
        let unicode_line = r"   Schattenkopie-Speichervolume: (C:\Program Files (x86)\Übung\)\\?\Volume{33333333-4444-5555-6666-777777777777}\";
        let (drive, display) = extract_volume_spec(unicode_line);
        assert_eq!(drive, None);
        assert_eq!(display, STORAGE_GUID);

        let issue = evaluate_vss_shadow_storage("storage", "C:", &list[0], Some(500 * GIB), &[])
            .expect("cramped folder-mounted shadow storage should raise issue");
        assert!(
            issue.fix_steps[0].contains(&format!("/for=C: /on={STORAGE_GUID} /maxsize=5%")),
            "fix step must use clean GUID without mount prefix: {:?}",
            issue.fix_steps
        );
        assert!(
            !issue.fix_steps[0].contains("ShadowMount"),
            "mount prefix must not leak into vssadmin /on= argument: {:?}",
            issue.fix_steps
        );

        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("list shadowstorage", CmdOutput::ok(before_output));
        runner.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized."),
        );
        runner.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(after_output),
        );

        let res = fix_vss_shadow_storage(
            &(runner.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .expect("resize on folder-mounted storage volume should succeed");
        assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        assert!(
            runner.executed().iter().any(|c| c.contains(&format!(
                "vssadmin.exe resize shadowstorage /for=C: /on={STORAGE_GUID} /maxsize=5%"
            ))),
            "expected clean /on={STORAGE_GUID}: {:?}",
            runner.executed()
        );
    }

    #[test]
    fn on_drive_preserves_drive_letters_and_falls_back_safely_on_malformed_guid() {
        let make_info = |storage_drive: Option<&str>, storage_volume: &str| ShadowStorageInfo {
            for_volume: "C:".to_string(),
            for_drive: Some("C:".to_string()),
            storage_volume: storage_volume.to_string(),
            storage_drive: storage_drive.map(str::to_string),
            used_bytes: 100 * MIB,
            used_percent: Some(0),
            allocated_bytes: 200 * MIB,
            allocated_percent: Some(0),
            max_space: ShadowMaxSpace::Bounded {
                bytes: 300 * MIB,
                percent: Some(0),
            },
        };

        // Normal same-drive and distinct drive-letter associations remain unchanged.
        assert_eq!(make_info(Some("C:"), "C:").on_drive("C:"), "C:");
        assert_eq!(make_info(Some("D:"), "D:").on_drive("C:"), "D:");
        // Even if storage_volume holds a raw GUID, an explicit drive letter takes precedence.
        assert_eq!(
            make_info(
                Some("D:"),
                r"\\?\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\"
            )
            .on_drive("C:"),
            "D:"
        );

        // Manually constructed struct with folder-mount or repeated-GUID prefix still extracts clean GUID.
        assert_eq!(
            make_info(
                None,
                r"(C:\ShadowMount\)\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\"
            )
            .on_drive("C:"),
            r"\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\"
        );
        assert_eq!(
            make_info(
                None,
                r"(\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\)\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\"
            )
            .on_drive("C:"),
            r"\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\"
        );

        // Malformed, injected, or missing GUID tokens must fall back safely to fallback_drive.
        for bad in [
            "",
            "C:\\ShadowMount\\",
            r"\\?\Volume{not-a-valid-guid}\",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}",
            r"\\?\Volume{22222222-3333-4444-5555-66666666666}\",
            r"\\?\Volume{gggggggg-3333-4444-5555-666666666666}\",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\ & calc.exe",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\extra",
            r"evil \\?\Volume{22222222-3333-4444-5555-666666666666}\",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\ /maxsize=UNBOUNDED",
            r"(\\?\Volume{22222222-3333-4444-5555-666666666666}\)",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\\\?\Volume{33333333-4444-5555-6666-777777777777}\",
        ] {
            assert_eq!(
                extract_volume_guid_path(bad),
                None,
                "must reject malformed/injected volume spec: {bad:?}"
            );
            assert_eq!(
                make_info(None, bad).on_drive("C:"),
                "C:",
                "must fall back safely for malformed/missing GUID: {bad:?}"
            );
        }
    }
}
