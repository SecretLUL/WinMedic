//! VSS shadow storage diagnostics and opt-in resize repair for `%SystemDrive%`.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::Repaired;
use crate::utils::cmd::{CmdOutput, CommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, read_events, system_log_query};
use crate::utils::fs_stats::format_bytes;
use std::sync::Arc;
use std::time::Duration;

pub const ISSUE_ID: &str = "storage_vss_shadowstorage_low";
pub const NOT_CHECKED_VSS_STORAGE: &str =
    "VSS shadow storage allocation was not checked: vssadmin did not return a readable result.";
pub const NOT_CHECKED_VOLSNAP_EVENTS: &str = "VSS shadow copy exhaustion events (volsnap 36) were not checked: the System event log could not be read.";

const MIB: u64 = 1024 * 1024;
const GIB: u64 = MIB * 1024;
pub const CRAMPED_MIN_BYTES: u64 = GIB;
pub const LARGE_VOLUME_THRESHOLD_BYTES: u64 = 50 * GIB;
pub const CRAMPED_MIN_PERCENT: u8 = 2;
pub const ABSOLUTE_SUFFICIENT_CAP_BYTES: u64 = 10 * GIB;
pub const VOLSNAP_LOOKBACK_DAYS: u64 = 30;
const CRITICAL_MIN_BYTES: u64 = 512 * MIB;
const MAX_AUTO_RESIZE_PERCENT: u8 = 20;
const VSSADMIN_TIMEOUT: Duration = Duration::from_secs(20);
const WEVTUTIL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowMaxSpace {
    Unbounded,
    Bounded { bytes: u64, percent: Option<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStorageInfo {
    pub for_volume: String,
    pub for_drive: Option<String>,
    pub storage_volume: String,
    pub storage_drive: Option<String>,
    pub used_bytes: u64,
    pub used_percent: Option<u8>,
    pub allocated_bytes: u64,
    pub allocated_percent: Option<u8>,
    pub max_space: ShadowMaxSpace,
}

impl ShadowStorageInfo {
    /// Returns `/on=` target: drive letter, validated volume GUID path, or `fallback_drive`.
    pub fn on_drive<'a>(&'a self, fallback_drive: &'a str) -> &'a str {
        self.storage_drive
            .as_deref()
            .or_else(|| extract_volume_guid_path(&self.storage_volume))
            .unwrap_or(fallback_drive)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VssParseOutcome {
    Found(Vec<ShadowStorageInfo>),
    NoAssociation,
    Unparseable,
}

#[derive(Debug, Clone, Default)]
pub struct VssScanResult {
    pub issue: Option<Issue>,
    pub not_checked: Vec<String>,
}

pub fn normalize_drive(input: &str) -> Option<String> {
    match input.trim().trim_end_matches(['\\', '/']).as_bytes() {
        [letter] | [letter, b':'] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:", (*letter as char).to_ascii_uppercase()))
        }
        _ => None,
    }
}

pub fn volsnap_event_36_query() -> Vec<String> {
    system_log_query(
        "Provider[@Name='volsnap'] and EventID=36",
        VOLSNAP_LOOKBACK_DAYS * 86_400_000,
        10,
    )
}

/// Keeps events matching `target_drive`, or conservatively keeps events naming no drive.
pub fn event_matches_drive(ev: &EventRecord, drive: &str) -> bool {
    if !ev.provider.eq_ignore_ascii_case("volsnap") || ev.event_id != 36 {
        return false;
    }
    let Some(t) = normalize_drive(drive) else {
        return false;
    };
    let mut saw = false;
    for (_, v) in &ev.data {
        let s = v
            .trim()
            .trim_start_matches(r"\??\")
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\');
        if let Some(d) = normalize_drive(s) {
            saw = true;
            if d.eq_ignore_ascii_case(&t) {
                return true;
            }
        }
    }
    !saw
}

/// Language-neutral parser for `vssadmin list shadowstorage` 5-line blocks.
pub fn parse_vssadmin_shadowstorage(stdout: &str) -> VssParseOutcome {
    let lines: Vec<&str> = stdout.lines().collect();
    let (mut found, mut i) = (Vec::new(), 0);
    while i < lines.len() {
        if !has_guid(lines[i]) {
            i += 1;
            continue;
        }
        let Some((si, sl)) = lines
            .iter()
            .enumerate()
            .skip(i + 1)
            .take(4)
            .find(|(_, l)| has_guid(l))
        else {
            return VssParseOutcome::Unparseable;
        };
        let mut end = si + 1;
        let v: Vec<&str> = lines[si + 1..]
            .iter()
            .enumerate()
            .map(|(o, l)| (o, l.trim()))
            .skip_while(|(_, l)| l.is_empty())
            .take_while(|(_, l)| !l.is_empty() && !has_guid(l))
            .filter_map(|(o, l)| {
                l.split_once(':').map(|(_, r)| {
                    end = si + 2 + o;
                    r.trim()
                })
            })
            .take(3)
            .collect();
        if v.len() != 3 {
            return VssParseOutcome::Unparseable;
        }
        let (
            Some((used_bytes, used_percent)),
            Some((allocated_bytes, allocated_percent)),
            Some(max_space),
        ) = (parse_space(v[0]), parse_space(v[1]), parse_max_space(v[2]))
        else {
            return VssParseOutcome::Unparseable;
        };
        let ((for_drive, for_volume), (storage_drive, storage_volume)) =
            (vol_spec(lines[i]), vol_spec(sl));
        found.push(ShadowStorageInfo {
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
        i = end;
    }
    if !found.is_empty() {
        return VssParseOutcome::Found(found);
    }
    let low = stdout.to_lowercase();
    let none_msgs = [
        "no items found that satisfy the query",
        "keine elemente gefunden",
        "keine ergebnisse für die abfrage gefunden",
    ];
    if none_msgs.iter().any(|m| low.contains(m)) {
        VssParseOutcome::NoAssociation
    } else {
        VssParseOutcome::Unparseable
    }
}

fn has_guid(l: &str) -> bool {
    l.to_ascii_lowercase().contains(r"\\?\volume{")
}

fn vol_spec(line: &str) -> (Option<String>, String) {
    let r = line.split_once(':').map_or(line, |(_, x)| x).trim();
    let d = r
        .find('(')
        .and_then(|o| r[o + 1..].find(')').map(|c| &r[o + 1..o + 1 + c]))
        .and_then(normalize_drive);
    let disp = d
        .clone()
        .or_else(|| extract_volume_guid_path(r).map(str::to_string))
        .unwrap_or_else(|| r.into());
    (d, disp)
}

/// Validates canonical `\\?\Volume{GUID}\` paths, optionally preceded by a `(prefix)`.
fn extract_volume_guid_path(text: &str) -> Option<&str> {
    let t = text.trim();
    let start = t.to_ascii_lowercase().rfind(r"\\?\volume{")?;
    let pre = t[..start].trim();
    if !pre.is_empty() && !(pre.starts_with('(') && pre.ends_with(')')) {
        return None;
    }
    let c = &t[start..];
    let b = c.as_bytes();
    const P: usize = 11;
    let hex_ok = |(i, x): (usize, &u8)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            *x == b'-'
        } else {
            x.is_ascii_hexdigit()
        }
    };
    (b.len() == P + 38
        && b[..P].eq_ignore_ascii_case(br"\\?\Volume{")
        && b[P + 36] == b'}'
        && b[P + 37] == b'\\'
        && b[P..P + 36].iter().enumerate().all(hex_ok))
    .then_some(c)
}

/// `vssadmin` emits overflowed values >100% for UNBOUNDED or oversized caps; `None` represents >100%.
fn split_trailing_percent(val: &str) -> (&str, Option<Option<u8>>, bool) {
    let t = val.trim();
    let Some(o) = t.rfind('(').filter(|_| t.ends_with(')')) else {
        return (t, None, false);
    };
    let Some(d) = t[o + 1..t.len() - 1]
        .trim()
        .strip_suffix('%')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    else {
        return (t, None, false);
    };
    match d.parse::<u8>() {
        Ok(p) if p <= 100 => (t[..o].trim(), Some(Some(p)), p == 100),
        _ => (t[..o].trim(), Some(None), true),
    }
}

fn parse_space(rhs: &str) -> Option<(u64, Option<u8>)> {
    let (amt, pct, _) = split_trailing_percent(rhs);
    Some((parse_byte_quantity(amt)?, pct.flatten()))
}

fn parse_max_space(rhs: &str) -> Option<ShadowMaxSpace> {
    let (amt, pct, ge_100) = split_trailing_percent(rhs);
    if matches!(
        amt.trim().to_ascii_uppercase().as_str(),
        "UNBOUNDED" | "UNBEGRENZT"
    ) {
        return Some(ShadowMaxSpace::Unbounded);
    }
    if let Some(bytes) = parse_byte_quantity(amt) {
        return Some(ShadowMaxSpace::Bounded {
            bytes,
            percent: pct.flatten(),
        });
    }
    (ge_100 && !amt.is_empty() && !amt.chars().any(|c| c.is_ascii_digit()))
        .then_some(ShadowMaxSpace::Unbounded)
}

pub fn parse_byte_quantity(input: &str) -> Option<u64> {
    let cleaned = input.replace(['\u{00A0}', '\u{202F}'], " ");
    let t = cleaned.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ','))
        .unwrap_or(t.len());
    let (num, unit) = (t[..split].trim(), t[split..].trim());
    if num.is_empty() || unit.is_empty() || !num.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let mult = match unit.to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" | "octet" | "octets" => 1u64,
        "kb" | "kib" | "ko" => 1024,
        "mb" | "mib" | "mo" => MIB,
        "gb" | "gib" | "go" => GIB,
        "tb" | "tib" | "to" => GIB * 1024,
        "pb" | "pib" | "po" => GIB * MIB,
        _ => return None,
    };
    let norm = match (num.matches('.').count(), num.matches(',').count()) {
        (0 | 1, 0) => num.to_string(),
        (_, 0) => num.replace('.', ""),
        (0, 1)
            if mult == 1
                && num
                    .split_once(',')
                    .is_some_and(|(l, r)| !l.is_empty() && l != "0" && r.len() == 3) =>
        {
            num.replace(',', "")
        }
        (0, 1) => num.replace(',', "."),
        (0, _) => num.replace(',', ""),
        _ if num.rfind(',') > num.rfind('.') => num.replace('.', "").replace(',', "."),
        _ => num.replace(',', ""),
    };
    let val: f64 = norm.parse().ok()?;
    let s = val * (mult as f64);
    (val.is_finite() && val >= 0.0 && s <= u64::MAX as f64).then_some(s.round() as u64)
}

/// Returns next strictly larger target % (5/10/15/20), or `None` if unsafe or already >=20%.
pub fn recommended_resize_percent(max_space: ShadowMaxSpace, total: Option<u64>) -> Option<u8> {
    let ShadowMaxSpace::Bounded { bytes, percent } = max_space else {
        return None;
    };
    let total = total.filter(|&t| t > 0);
    let cur = match total {
        Some(t) => percent
            .unwrap_or(0)
            .max(((bytes as f64 / t as f64) * 100.0).ceil().clamp(0.0, 100.0) as u8),
        None => percent?.saturating_add(1),
    };
    let target = [5, 10, 15, MAX_AUTO_RESIZE_PERCENT]
        .into_iter()
        .find(|&s| cur < s)?;
    if total.is_some_and(|t| ((t as u128) * (target as u128) / 100) as u64 <= bytes) {
        return None;
    }
    Some(target)
}

fn select_assoc<'a>(list: &'a [ShadowStorageInfo], drive: &str) -> Option<&'a ShadowStorageInfo> {
    list.iter()
        .find(|i| {
            i.for_drive
                .as_deref()
                .is_some_and(|d| d.eq_ignore_ascii_case(drive))
        })
        .or_else(|| (list.len() == 1).then(|| &list[0]))
}

pub fn evaluate_vss_shadow_storage(
    mid: &str,
    sys_drive: &str,
    info: &ShadowStorageInfo,
    total: Option<u64>,
    events: &[EventRecord],
) -> Option<Issue> {
    let ShadowMaxSpace::Bounded {
        bytes: max_b,
        percent: rep,
    } = info.max_space
    else {
        return None;
    };
    let hits: Vec<_> = events
        .iter()
        .filter(|e| event_matches_drive(e, sys_drive))
        .collect();
    let has_36 = !hits.is_empty();
    let eff = total
        .filter(|&t| t > 0)
        .map(|t| {
            ((max_b as f64 / t as f64) * 100.0)
                .floor()
                .clamp(0.0, 100.0) as u8
        })
        .or(rep);
    let cramped = (max_b < CRAMPED_MIN_BYTES
        && total.is_none_or(|t| t > LARGE_VOLUME_THRESHOLD_BYTES))
        || (eff.is_some_and(|p| p < CRAMPED_MIN_PERCENT) && max_b < ABSOLUTE_SUFFICIENT_CAP_BYTES);
    if !cramped && !has_36 {
        return None;
    }

    let d = normalize_drive(sys_drive).unwrap_or_else(|| sys_drive.to_string());
    let (ml, pl) = (
        format_bytes(max_b),
        eff.or(rep).map(|p| format!(" ({p}%)")).unwrap_or_default(),
    );
    let sev = if has_36 || max_b < CRITICAL_MIN_BYTES {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let fp = |b, p: Option<u8>| {
        format!(
            "{}{}",
            format_bytes(b),
            p.map(|v| format!(" ({v}%)")).unwrap_or_default()
        )
    };
    let (us, als) = (
        fp(info.used_bytes, info.used_percent),
        fp(info.allocated_bytes, info.allocated_percent),
    );
    let mut details = format!(
        "Volume: {}\nShadow storage volume: {}\nUsed: {us}\nAllocated: {als}\nMaximum: {ml}{pl}",
        info.for_volume, info.storage_volume
    );
    if let Some(t) = total {
        details.push_str(&format!("\nVolume size: {}", format_bytes(t)));
    }
    if has_36 {
        details.push_str(&format!(
            "\nRecent volsnap Event 36 (last {VOLSNAP_LOOKBACK_DAYS} days): {}",
            hits.len()
        ));
        for e in hits.iter().take(5) {
            details.push_str(&format!("\n  {}", e.summary()));
        }
    }
    let count = hits.len();
    let (title, reason) = if has_36 {
        (
            format!("VSS shadow storage on {d} exhausted (capped at {ml}{pl}, volsnap Event 36)"),
            format!(
                "Windows logged {count} volsnap Event 36 occurrence(s) in the last {VOLSNAP_LOOKBACK_DAYS} days while VSS shadow storage on {d} is capped at {ml}{pl}."
            ),
        )
    } else {
        (
            format!("VSS shadow storage on {d} is severely limited ({ml}{pl} max)"),
            format!(
                "Maximum VSS shadow storage on {d} is capped at {ml}{pl}, too small to reliably hold System Restore points."
            ),
        )
    };
    let resize_pct = recommended_resize_percent(info.max_space, total);
    let (desc, rec, steps) = match resize_pct {
        Some(pct) => (
            format!("{reason} Raising the maximum limit helps keep System Restore points intact."),
            format!("Increase VSS shadow storage on {d} to {pct}%"),
            vec![
                format!(
                    "Run vssadmin resize shadowstorage /for={d} /on={} /maxsize={pct}%",
                    info.on_drive(&d)
                ),
                format!("Verify with vssadmin list shadowstorage /for={d}"),
            ],
        ),
        None => (
            format!(
                "{reason} {}",
                if eff.is_none() {
                    "Current percentage is unknown; automatic resize is skipped."
                } else {
                    "Already at or above the automatic resize limit."
                }
            ),
            format!("Review VSS shadow storage on {d} manually"),
            vec![
                format!(
                    "{BY_HAND}Run 'vssadmin list shadowstorage /for={d}' in an elevated terminal"
                ),
                format!(
                    "{BY_HAND}Free space or adjust shadow storage in System Protection settings"
                ),
            ],
        ),
    };
    let issue = Issue::new(
        ISSUE_ID,
        mid,
        title,
        "Storage & File System",
        sev,
        RiskScore::High,
        desc,
        details,
        rec,
        steps,
    )
    .with_repair_phase(RepairPhase::StorageAndCleanup);
    Some(if resize_pct.is_some() {
        issue
            .with_benefit(RepairBenefit::Recovery)
            .with_pace(RepairPace::Quick)
    } else {
        issue.with_advice_only()
    })
}

fn err_line(o: &CmdOutput) -> &str {
    (if o.stderr.trim().is_empty() {
        &o.stdout
    } else {
        &o.stderr
    })
    .trim()
    .lines()
    .next()
    .unwrap_or("")
}

async fn fetch_assoc(
    r: &Arc<dyn CommandRunner>,
    d: &str,
    dbg: &DebugTrace,
) -> Result<Option<ShadowStorageInfo>, String> {
    let arg = format!("/for={d}");
    let out = dbg
        .run(
            r,
            "vssadmin.exe",
            &["list", "shadowstorage", &arg],
            VSSADMIN_TIMEOUT,
        )
        .await?;
    if !out.success {
        return Err(format!(
            "vssadmin list failed ({:?}): {}",
            out.exit_code,
            err_line(&out)
        ));
    }
    match parse_vssadmin_shadowstorage(&out.stdout) {
        VssParseOutcome::Found(l) => select_assoc(&l, d)
            .cloned()
            .map(Some)
            .ok_or_else(|| format!("no association for {d}")),
        VssParseOutcome::NoAssociation => Ok(None),
        VssParseOutcome::Unparseable => Err(format!("unparseable vssadmin output for {d}")),
    }
}

pub async fn scan_vss_shadow_storage(
    r: &Arc<dyn CommandRunner>,
    mid: &str,
    sys_d: &str,
    tot: Option<u64>,
    dbg: &DebugTrace,
) -> VssScanResult {
    let mut res = VssScanResult::default();
    let Some(d) = normalize_drive(sys_d) else {
        res.not_checked.push(NOT_CHECKED_VSS_STORAGE.into());
        return res;
    };
    let info = match fetch_assoc(r, &d, dbg).await {
        Ok(Some(i)) => i,
        Ok(None) => return res,
        Err(e) => {
            res.not_checked.push(NOT_CHECKED_VSS_STORAGE.into());
            dbg.warn(e).await;
            return res;
        }
    };
    let q = volsnap_event_36_query();
    let refs: Vec<&str> = q.iter().map(String::as_str).collect();
    let evs = read_events(dbg.run(r, "wevtutil.exe", &refs, WEVTUTIL_TIMEOUT).await)
        .unwrap_or_else(|_| {
            res.not_checked.push(NOT_CHECKED_VOLSNAP_EVENTS.into());
            Vec::new()
        });
    res.issue = evaluate_vss_shadow_storage(mid, &d, &info, tot, &evs);
    res
}

/// Resizes VSS shadow storage and verifies via read-back that the cap increased.
pub async fn fix_vss_shadow_storage(
    r: &Arc<dyn CommandRunner>,
    sys_d: &str,
    tot: Option<u64>,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    let d = normalize_drive(sys_d).ok_or_else(|| format!("Invalid system drive: '{sys_d}'"))?;
    let before = fetch_assoc(r, &d, dbg)
        .await?
        .ok_or_else(|| format!("No VSS association for {d}."))?;
    let ShadowMaxSpace::Bounded {
        bytes: b0,
        percent: p0,
    } = before.max_space
    else {
        return Ok(Repaired::NothingToRemove(format!(
            "VSS shadow storage on {d} is already UNBOUNDED."
        )));
    };
    let target = recommended_resize_percent(before.max_space, tot).ok_or_else(|| {
        let cur = format_bytes(b0);
        if tot.filter(|&t| t > 0).is_none() && p0.is_none() {
            format!("Unknown VSS % on {d} ({cur}); skipped.")
        } else {
            format!("VSS shadow storage on {d} is >= {MAX_AUTO_RESIZE_PERCENT}% ({cur}).")
        }
    })?;
    let (fa, oa, ma) = (
        format!("/for={d}"),
        format!("/on={}", before.on_drive(&d)),
        format!("/maxsize={target}%"),
    );
    let out = dbg
        .run(
            r,
            "vssadmin.exe",
            &["resize", "shadowstorage", &fa, &oa, &ma],
            VSSADMIN_TIMEOUT,
        )
        .await
        .map_err(|e| format!("vssadmin spawn failed: {e}"))?;
    if !out.success {
        return Err(format!(
            "vssadmin resize failed ({:?}): {}",
            out.exit_code,
            err_line(&out)
        ));
    }
    let after = fetch_assoc(r, &d, dbg)
        .await?
        .ok_or_else(|| format!("read-back returned no association for {d}."))?;
    let b0_s = format_bytes(b0);
    match after.max_space {
        ShadowMaxSpace::Unbounded => Ok(Repaired::Changed(format!(
            "VSS on {d}: {b0_s} -> UNBOUNDED (verified)."
        ))),
        ShadowMaxSpace::Bounded { bytes, percent } if bytes > b0 => {
            let (bs, ps) = (
                format_bytes(bytes),
                percent.map(|p| format!(" ({p}%)")).unwrap_or_default(),
            );
            Ok(Repaired::Changed(format!(
                "VSS on {d}: {b0_s} -> {bs}{ps} (verified)."
            )))
        }
        ShadowMaxSpace::Bounded { bytes, percent } => Err(format!(
            "read-back shows {} ({percent:?}%), not above {b0_s}.",
            format_bytes(bytes)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::MockCommandRunner;

    fn vss_block(for_vol: &str, store_vol: &str, used: &str, alloc: &str, max: &str) -> String {
        format!(
            "vssadmin 1.1\nShadow Copy Storage association\n   For volume: {for_vol}\n   Shadow Copy Storage volume: {store_vol}\n   Used Shadow Copy Storage space: {used}\n   Allocated Shadow Copy Storage space: {alloc}\n   Maximum Shadow Copy Storage space: {max}\n"
        )
    }
    const C_GUID: &str = r"(C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\";
    const SAMPLE_EN_CRAMPED: &str = "vssadmin 1.1\nShadow Copy Storage association\n   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Used Shadow Copy Storage space: 256.00 MB (0%)\n   Allocated Shadow Copy Storage space: 320.00 MB (0%)\n   Maximum Shadow Copy Storage space: 512.00 MB (0%)\n";
    const SAMPLE_EN_RESIZED: &str = "vssadmin 1.1\nShadow Copy Storage association\n   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Used Shadow Copy Storage space: 256.00 MB (0%)\n   Allocated Shadow Copy Storage space: 320.00 MB (0%)\n   Maximum Shadow Copy Storage space: 25.00 GB (5%)\n";
    const SAMPLE_DE_UNBOUNDED: &str = "vssadmin 1.1\nSchattenkopie-Speicherassoziation\n   Für Volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Schattenkopie-Speichervolume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\n   Verwendeter Schattenkopie-Speicherbereich: 2,40 GB (0%)\n   Zugewiesener Schattenkopie-Speicherbereich: 3,00 GB (0%)\n   Maximaler Schattenkopie-Speicherbereich: UNBEGRENZT (100%)\n";

    fn volsnap_36(drive: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='volsnap'/><EventID>36</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-10T10:00:00.0000000Z'/></System><EventData><Data>\\Device\\HarddiskVolumeShadowCopy1</Data><Data>{drive}</Data></EventData></Event>"
        )
    }
    fn info_with(drive: Option<&str>, vol: &str, max: ShadowMaxSpace) -> ShadowStorageInfo {
        ShadowStorageInfo {
            for_volume: "C:".into(),
            for_drive: Some("C:".into()),
            storage_volume: vol.into(),
            storage_drive: drive.map(str::to_string),
            used_bytes: 100 * MIB,
            used_percent: Some(0),
            allocated_bytes: 200 * MIB,
            allocated_percent: Some(0),
            max_space: max,
        }
    }

    #[test]
    fn parser_locales_no_association_and_over_100_percent() {
        let VssParseOutcome::Found(en) = parse_vssadmin_shadowstorage(SAMPLE_EN_CRAMPED) else {
            panic!()
        };
        assert_eq!(
            (en[0].used_bytes, en[0].allocated_bytes, en[0].max_space),
            (
                256 * MIB,
                320 * MIB,
                ShadowMaxSpace::Bounded {
                    bytes: 512 * MIB,
                    percent: Some(0)
                }
            )
        );
        let VssParseOutcome::Found(de_l) = parse_vssadmin_shadowstorage(&vss_block(
            C_GUID,
            C_GUID,
            "0 Bytes (0%)",
            "320,00 MB (0%)",
            "1,50 GB (1%)",
        )) else {
            panic!()
        };
        assert_eq!(
            de_l[0].max_space,
            ShadowMaxSpace::Bounded {
                bytes: (1.5 * GIB as f64) as u64,
                percent: Some(1)
            }
        );
        let VssParseOutcome::Found(unb) = parse_vssadmin_shadowstorage(SAMPLE_DE_UNBOUNDED) else {
            panic!()
        };
        assert_eq!(unb[0].max_space, ShadowMaxSpace::Unbounded);

        for (raw, want) in [
            (
                "vssadmin 1.1\nNo items found that satisfy the query.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "vssadmin 1.1\nEs wurde keine Ergebnisse für die Abfrage gefunden.\n",
                VssParseOutcome::NoAssociation,
            ),
            (
                "vssadmin 1.1\nEs wurden keine Elemente gefunden, die der Abfrage entsprechen.\n",
                VssParseOutcome::NoAssociation,
            ),
            ("Error: garbage", VssParseOutcome::Unparseable),
            ("", VssParseOutcome::Unparseable),
        ] {
            assert_eq!(parse_vssadmin_shadowstorage(raw), want);
        }
        for (used, alloc, max, wu, wa, wm) in [
            (
                "256.00 MB (0%)",
                "320.00 MB (0%)",
                "UNBOUNDED (3623414811%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "2,40 GB (0%)",
                "3,00 GB (0%)",
                "UNBEGRENZT (3623414811%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "1,20 Go (0 %)",
                "1,50 Go (0 %)",
                "ILLIMITÉ (3623414811 %)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "1.00 GB (0%)",
                "2.00 GB (0%)",
                "SIN LÍMITE (922107872%)",
                Some(0),
                Some(0),
                ShadowMaxSpace::Unbounded,
            ),
            (
                "1,00 GB (78%)",
                "2,00 GB (157%)",
                "47,6 GB (3749%)",
                Some(78),
                None,
                ShadowMaxSpace::Bounded {
                    bytes: (47.6 * GIB as f64).round() as u64,
                    percent: None,
                },
            ),
            (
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
        ] {
            let VssParseOutcome::Found(l) =
                parse_vssadmin_shadowstorage(&vss_block(C_GUID, C_GUID, used, alloc, max))
            else {
                panic!("{max}")
            };
            assert_eq!(
                (l[0].used_percent, l[0].allocated_percent, l[0].max_space),
                (wu, wa, wm)
            );
            assert!(evaluate_vss_shadow_storage("storage", "C:", &l[0], None, &[]).is_none());
        }
        for bad in [
            "ILLIMITÉ (50%)",
            "UNKNOWN",
            "5.00 GB (-5%)",
            "5.00 GB (%)",
            "5.00 GB (approx)",
        ] {
            assert_eq!(
                parse_vssadmin_shadowstorage(&vss_block(
                    C_GUID,
                    C_GUID,
                    "100 MB (0%)",
                    "200 MB (0%)",
                    bad
                )),
                VssParseOutcome::Unparseable
            );
        }
        assert_eq!(
            (
                normalize_drive("c:").as_deref(),
                normalize_drive("D:\\").as_deref(),
                normalize_drive("C: & calc.exe"),
                normalize_drive("")
            ),
            (Some("C:"), Some("D:"), None, None)
        );
        let ev_c = crate::utils::event_xml::parse_events(&volsnap_36("C:"));
        assert!(event_matches_drive(&ev_c[0], "C:") && !event_matches_drive(&ev_c[0], "D:"));
    }

    #[tokio::test]
    async fn scan_thresholds_unchecked_and_advice_guards() {
        let scan = |vss: CmdOutput, wevt: CmdOutput| async move {
            let r = Arc::new(MockCommandRunner::new());
            r.add_response("vssadmin.exe", vss);
            r.add_response("wevtutil.exe", wevt);
            scan_vss_shadow_storage(
                &(r as Arc<dyn CommandRunner>),
                "storage",
                "C:",
                Some(500 * GIB),
                &DebugTrace::disabled(),
            )
            .await
        };
        let i = scan(CmdOutput::ok(SAMPLE_EN_CRAMPED), CmdOutput::ok(""))
            .await
            .issue
            .unwrap();
        assert_eq!(
            (
                i.id.as_str(),
                i.risk_score,
                i.severity,
                i.is_selected,
                i.effective_repair_phase()
            ),
            (
                ISSUE_ID,
                RiskScore::High,
                Severity::Warning,
                false,
                RepairPhase::StorageAndCleanup
            )
        );
        assert!(i.fix_steps[0].contains("/maxsize=5%"));
        let i36 = scan(
            CmdOutput::ok(SAMPLE_EN_RESIZED),
            CmdOutput::ok(volsnap_36("C:")),
        )
        .await
        .issue
        .unwrap();
        assert!(
            i36.severity == Severity::Critical
                && !i36.is_selected
                && i36.fix_steps[0].contains("/maxsize=10%")
        );
        assert!(
            scan(
                CmdOutput::ok(SAMPLE_DE_UNBOUNDED),
                CmdOutput::ok(volsnap_36("C:"))
            )
            .await
            .issue
            .is_none()
        );
        assert!(
            scan(
                CmdOutput::ok(SAMPLE_EN_RESIZED),
                CmdOutput::ok(volsnap_36("D:"))
            )
            .await
            .issue
            .is_none()
        );
        assert_eq!(
            scan(CmdOutput::failed(1, "denied"), CmdOutput::ok(""))
                .await
                .not_checked,
            [NOT_CHECKED_VSS_STORAGE]
        );
        assert_eq!(
            scan(CmdOutput::ok("garbage"), CmdOutput::ok(""))
                .await
                .not_checked,
            [NOT_CHECKED_VSS_STORAGE]
        );
        assert_eq!(
            scan(
                CmdOutput::ok(SAMPLE_EN_RESIZED),
                CmdOutput::failed(5, "denied")
            )
            .await
            .not_checked,
            [NOT_CHECKED_VOLSNAP_EVENTS]
        );

        let evs = crate::utils::event_xml::parse_events(&volsnap_36("C:"));
        let hi = evaluate_vss_shadow_storage(
            "storage",
            "C:",
            &info_with(
                Some("C:"),
                "C:",
                ShadowMaxSpace::Bounded {
                    bytes: 100 * GIB,
                    percent: Some(20),
                },
            ),
            Some(500 * GIB),
            &evs,
        )
        .unwrap();
        assert!(
            hi.advice_only
                && !hi.is_selected
                && hi.fix_steps.iter().all(|s| s.starts_with(BY_HAND))
        );
        let ui = evaluate_vss_shadow_storage(
            "storage",
            "C:",
            &info_with(
                Some("C:"),
                "C:",
                ShadowMaxSpace::Bounded {
                    bytes: 50 * GIB,
                    percent: None,
                },
            ),
            None,
            &evs,
        )
        .unwrap();
        assert!(ui.advice_only && !ui.description.contains("20%"));
        assert!(
            evaluate_vss_shadow_storage(
                "storage",
                "C:",
                &info_with(
                    Some("C:"),
                    "C:",
                    ShadowMaxSpace::Bounded {
                        bytes: 20 * GIB,
                        percent: Some(0)
                    }
                ),
                Some(4 * 1024 * GIB),
                &[]
            )
            .is_none()
        );
    }

    #[test]
    fn recommended_resize_percent_and_guid_sanitization() {
        let trunc = ShadowMaxSpace::Bounded {
            bytes: 23 * GIB,
            percent: Some(4),
        };
        assert_eq!(
            (
                recommended_resize_percent(trunc, Some(500 * GIB)),
                recommended_resize_percent(trunc, None)
            ),
            (Some(10), Some(10))
        );
        let omit = ShadowMaxSpace::Bounded {
            bytes: 50 * GIB,
            percent: None,
        };
        assert_eq!(
            (
                recommended_resize_percent(omit, None),
                recommended_resize_percent(omit, Some(500 * GIB)),
                recommended_resize_percent(omit, Some(200 * GIB))
            ),
            (None, Some(15), None)
        );
        assert_eq!(
            info_with(
                Some("D:"),
                r"\\?\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\",
                ShadowMaxSpace::Unbounded
            )
            .on_drive("C:"),
            "D:"
        );
        for prefix in [
            r"(C:\ShadowMount\)",
            r"(\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\)",
        ] {
            let full = format!(r"{prefix}\\?\Volume{{abcdef01-2345-6789-abcd-ef0123456789}}\");
            assert_eq!(
                info_with(None, &full, ShadowMaxSpace::Unbounded).on_drive("C:"),
                r"\\?\Volume{abcdef01-2345-6789-abcd-ef0123456789}\"
            );
        }
        for bad in [
            "",
            r"C:\ShadowMount\",
            r"\\?\Volume{not-a-valid-guid}\",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\ & calc.exe",
            r"\\?\Volume{22222222-3333-4444-5555-666666666666}\ /maxsize=UNBOUNDED",
            r"(\\?\Volume{22222222-3333-4444-5555-666666666666}\)",
        ] {
            assert_eq!(
                (
                    extract_volume_guid_path(bad),
                    info_with(None, bad, ShadowMaxSpace::Unbounded).on_drive("C:")
                ),
                (None, "C:"),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn fix_verifies_readback_handles_unbounded_and_preserves_target_volume() {
        let r = Arc::new(MockCommandRunner::new());
        r.add_response("list shadowstorage", CmdOutput::ok(SAMPLE_EN_CRAMPED));
        r.add_response("resize shadowstorage", CmdOutput::ok("ok"));
        r.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(SAMPLE_EN_RESIZED),
        );
        let res = fix_vss_shadow_storage(
            &(r.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .unwrap();
        assert!(
            matches!(res, Repaired::Changed(_))
                && r.executed()
                    .iter()
                    .any(|c| c.contains("/for=C: /on=C: /maxsize=5%"))
        );
        assert_eq!(
            r.executed()
                .iter()
                .filter(|c| c.contains("list shadowstorage"))
                .count(),
            2
        );

        let ru = Arc::new(MockCommandRunner::new());
        ru.add_response("list shadowstorage", CmdOutput::ok(SAMPLE_EN_CRAMPED));
        ru.add_response("resize shadowstorage", CmdOutput::ok("ok"));
        assert!(
            fix_vss_shadow_storage(
                &(ru as Arc<dyn CommandRunner>),
                "C:",
                Some(500 * GIB),
                &DebugTrace::disabled()
            )
            .await
            .is_err()
        );

        let rb = Arc::new(MockCommandRunner::new());
        rb.add_response("list shadowstorage", CmdOutput::ok(SAMPLE_DE_UNBOUNDED));
        let res = fix_vss_shadow_storage(
            &(rb.clone() as Arc<dyn CommandRunner>),
            "C:",
            Some(500 * GIB),
            &DebugTrace::disabled(),
        )
        .await
        .unwrap();
        assert!(
            matches!(res, Repaired::NothingToRemove(_))
                && !rb.executed().iter().any(|c| c.contains("resize"))
        );

        let rn = Arc::new(MockCommandRunner::new());
        rn.add_response(
            "list shadowstorage",
            CmdOutput::ok(vss_block(
                C_GUID, C_GUID, "12.00 GB", "15.00 GB", "50.00 GB",
            )),
        );
        assert!(
            fix_vss_shadow_storage(
                &(rn.clone() as Arc<dyn CommandRunner>),
                "C:",
                None,
                &DebugTrace::disabled()
            )
            .await
            .is_err()
                && !rn.executed().iter().any(|c| c.contains("resize"))
        );

        const GUID_2: &str = r"\\?\Volume{22222222-3333-4444-5555-666666666666}\";
        for (store_vol, want_on) in [
            (
                r"(D:)\\?\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\",
                "D:",
            ),
            (GUID_2, GUID_2),
            (
                r"(\\?\Volume{22222222-3333-4444-5555-666666666666}\)\\?\Volume{22222222-3333-4444-5555-666666666666}\",
                GUID_2,
            ),
            (
                r"(C:\ShadowMount\)\\?\Volume{22222222-3333-4444-5555-666666666666}\",
                GUID_2,
            ),
        ] {
            let rm = Arc::new(MockCommandRunner::new());
            rm.add_response(
                "list shadowstorage",
                CmdOutput::ok(vss_block(
                    C_GUID,
                    store_vol,
                    "100 MB (0%)",
                    "200 MB (0%)",
                    "300 MB (0%)",
                )),
            );
            rm.add_response("resize shadowstorage", CmdOutput::ok("ok"));
            rm.add_response_after(
                "resize shadowstorage",
                "list shadowstorage",
                CmdOutput::ok(vss_block(
                    C_GUID,
                    store_vol,
                    "100 MB (0%)",
                    "200 MB (0%)",
                    "25.00 GB (5%)",
                )),
            );
            let res = fix_vss_shadow_storage(
                &(rm.clone() as Arc<dyn CommandRunner>),
                "C:",
                Some(500 * GIB),
                &DebugTrace::disabled(),
            )
            .await
            .unwrap();
            assert!(
                matches!(res, Repaired::Changed(_))
                    && rm
                        .executed()
                        .iter()
                        .any(|c| c.contains(&format!("/for=C: /on={want_on} /maxsize=5%")))
            );
        }
    }
}
