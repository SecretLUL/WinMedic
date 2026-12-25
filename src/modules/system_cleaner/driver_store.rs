//! Superseded OEM driver package diagnostics and opt-in Driver Store cleanup.
//!
//! Windows retains older third-party driver packages in
//! `%SystemRoot%\System32\DriverStore\FileRepository` after graphics, chipset,
//! or network driver updates. Removing packages indiscriminately is dangerous
//! (it can break unplugged peripherals or rollback paths), so this module
//! enforces strict safety invariants:
//!
//! - Enumerates OEM packages via `pnputil.exe /enum-drivers` using
//!   language-neutral structural parsing (plus XML fallback).
//! - Cross-checks against currently bound PnP devices via CIM
//!   `Win32_PnPSignedDriver`.
//! - ONLY flags packages that are **provably superseded**: same Provider, same
//!   Class GUID, same Original INF (hardware family), same optional Extension ID,
//!   strictly older numeric Driver Version than an actively bound `oemXX.inf`,
//!   and NEVER an `oemXX.inf` currently bound to any device.
//! - Measures reclaimable sizes exclusively through an inert `sys_root` /
//!   `DriverStore\FileRepository` seam (or injected measurer in tests).
//! - Deletes via `pnputil.exe /delete-driver oemXX.inf` **strictly without
//!   `/force`**, followed by mandatory read-back verification via
//!   `pnputil.exe /enum-drivers`.

use crate::engine::issue::{Issue, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::Repaired;
use crate::utils::cmd::{CmdOutput, CommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::fs_stats::{
    dir_stats_recursive, format_bytes, open_no_follow, reached_without_link,
};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Finding ID for reclaimable superseded OEM packages in the Driver Store.
pub const ISSUE_ID: &str = "sys_clean_driver_store";

/// Minimum total reclaimable size before raising a Driver Store cleanup finding.
pub const MIN_REPORTABLE_DRIVER_STORE_BYTES: u64 = 100 * 1024 * 1024;

/// Shown in `not_checked` when `pnputil /enum-drivers` failed or returned
/// unparseable output.
pub const NOT_CHECKED_ENUM_DRIVERS: &str =
    "Driver Store packages were not checked: pnputil did not return a readable driver list.";

/// Shown in `not_checked` when `Win32_PnPSignedDriver` failed or returned no
/// bound drivers (fail-safe: never flag drivers without knowing what is bound).
pub const NOT_CHECKED_BOUND_DEVICES: &str =
    "Active PnP driver bindings were not checked: Win32_PnPSignedDriver could not be read.";

/// Language-independent CIM query returning currently bound PnP drivers as
/// `InfName|DriverProviderName|ClassGuid|DriverVersion|DeviceID`.
pub const BOUND_DRIVERS_SCRIPT: &str = "Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.InfName } | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.InfName, $_.DriverProviderName, $_.ClassGuid, $_.DriverVersion, $_.DeviceID }";

const PNPUTIL_TIMEOUT: Duration = Duration::from_secs(30);
const BOUND_DRIVERS_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_INF_READ_BYTES: u64 = 128 * 1024;

/// Numeric 4-part Windows driver version (`major.minor.build.revision`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DriverVersion(pub u32, pub u32, pub u32, pub u32);

impl std::fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0, self.1, self.2, self.3)
    }
}

/// One third-party OEM driver package parsed from `pnputil /enum-drivers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OemDriverPackage {
    /// Lowercase published INF name, e.g. `"oem12.inf"`.
    pub published_name: String,
    /// Lowercase original INF file name, e.g. `"nv_dispig.inf"`.
    pub original_name: String,
    /// Provider string as reported by Windows, e.g. `"NVIDIA"`.
    pub provider: String,
    /// Optional human-readable class name, e.g. `"Display"`.
    pub class_name: Option<String>,
    /// Lowercase braced class GUID, e.g. `"{4d36e968-e325-11ce-bfc1-08002be10318}"`.
    pub class_guid: String,
    /// Optional lowercase braced Extension ID for extension INFs.
    pub extension_id: Option<String>,
    /// Optional driver date string from `Driver Version`, e.g. `"03/15/2026"`.
    pub driver_date: Option<String>,
    /// Parsed 4-part numeric driver version.
    pub version: DriverVersion,
}

/// One bound PnP driver row parsed from [`BOUND_DRIVERS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundPnpDriver {
    pub inf_name: String,
    pub provider: String,
    pub class_guid: String,
    pub version: Option<DriverVersion>,
    pub device_id: String,
}

/// A provably superseded OEM driver package paired with the actively bound
/// package that supersedes it and its measured size on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersededDriver {
    pub package: OemDriverPackage,
    pub superseded_by_inf: String,
    pub superseded_by_version: DriverVersion,
    pub size_bytes: u64,
}

/// Result of [`scan_driver_store`] / [`scan_driver_store_with_seam`].
#[derive(Debug, Clone, Default)]
pub struct DriverStoreScanResult {
    pub issue: Option<Issue>,
    pub superseded: Vec<SupersededDriver>,
    pub not_checked: Vec<String>,
}

/// Optional test seam for measuring the on-disk size of each OEM package
/// without touching `C:\Windows\System32\DriverStore\FileRepository`.
pub type PackageSizeMeasurer =
    Arc<dyn Fn(&[OemDriverPackage]) -> HashMap<String, u64> + Send + Sync>;

/// Resolve `<sys_root>\System32\DriverStore\FileRepository`, returning `None`
/// when `sys_root` is empty (as in [`super::CleanerPaths::inert`]).
pub fn discover_driver_store_repo(sys_root: &Path) -> Option<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return None;
    }
    Some(
        sys_root
            .join("System32")
            .join("DriverStore")
            .join("FileRepository"),
    )
}

/// Whether `name` is strictly a valid third-party published OEM INF filename
/// (`oem<digits>.inf`, ASCII case-insensitive).
///
/// Rejects inbox INFs, path separators, flags, and whitespace so
/// `pnputil /delete-driver` can never be handed anything unexpected.
pub fn is_valid_oem_inf(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("oem") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".inf") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `value` is a braced UUID `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
fn normalize_braced_guid(value: &str) -> Option<String> {
    let s = value.trim();
    if s.len() != 38 || !s.starts_with('{') || !s.ends_with('}') {
        return None;
    }
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match idx {
            0 => {
                if b != b'{' {
                    return None;
                }
            }
            37 => {
                if b != b'}' {
                    return None;
                }
            }
            9 | 14 | 19 | 24 => {
                if b != b'-' {
                    return None;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return None;
                }
            }
        }
    }
    Some(s.to_ascii_lowercase())
}

/// Parse a dotted numeric Windows driver version (`a.b.c.d`, or 2-3 parts
/// zero-padded on the right).
pub fn parse_driver_version(input: &str) -> Option<DriverVersion> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    let mut nums = [0u32; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[idx] = part.parse::<u32>().ok()?;
    }
    Some(DriverVersion(nums[0], nums[1], nums[2], nums[3]))
}

/// Parse a strictly 4-part dotted numeric Windows driver version (`a.b.c.d`).
///
/// Used as an undated language-neutral fallback in `parse_pnputil_block` so
/// 2-part metadata fields such as `Class Version: 4.0` / `Klassenversion: 4.0`
/// are never mistaken for `Driver Version`.
fn parse_four_part_driver_version(input: &str) -> Option<DriverVersion> {
    let trimmed = input.trim();
    if trimmed.split('.').count() != 4 {
        return None;
    }
    parse_driver_version(trimmed)
}

/// Parse a dated `pnputil` Driver Version value such as
/// `"03/15/2026 32.0.15.6636"` (or `"2026-03-15 32.0.15.6636"`).
fn parse_pnputil_dated_version(value: &str) -> Option<(String, DriverVersion)> {
    let tokens: Vec<&str> = value.split_whitespace().collect();
    match tokens.as_slice() {
        [date, ver] if looks_like_date(date) => {
            Some(((*date).to_string(), parse_driver_version(ver)?))
        }
        _ => None,
    }
}

/// Parse a `pnputil` Driver Version value such as `"03/15/2026 32.0.15.6636"`
/// (or `"2026-03-15 32.0.15.6636"`, or a bare version on a known Driver Version
/// field) into `(Option<date>, DriverVersion)`.
fn parse_pnputil_date_and_version(value: &str) -> Option<(Option<String>, DriverVersion)> {
    if let Some((date, ver)) = parse_pnputil_dated_version(value) {
        return Some((Some(date), ver));
    }
    let tokens: Vec<&str> = value.split_whitespace().collect();
    match tokens.as_slice() {
        [ver] => Some((None, parse_driver_version(ver)?)),
        _ => None,
    }
}

fn is_class_or_whcp_version_key(key_lower: &str) -> bool {
    key_lower.contains("class version")
        || key_lower.contains("klassenversion")
        || key_lower.contains("whcp")
}

fn is_driver_version_key(key_lower: &str) -> bool {
    key_lower.contains("driver version") || key_lower.contains("treiberversion")
}

fn looks_like_date(token: &str) -> bool {
    let sep = if token.contains('/') {
        '/'
    } else if token.contains('-') {
        '-'
    } else {
        return false;
    };
    let parts: Vec<&str> = token.split(sep).collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn looks_like_inf_filename(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && !trimmed.contains(['\\', '/', ' ', '\t'])
        && trimmed.to_ascii_lowercase().ends_with(".inf")
}

/// Parse `pnputil.exe /enum-drivers` output (text in any display language, or
/// XML if supplied).
///
/// Returns `None` when the output is neither a valid driver listing nor a
/// recognized empty OEM driver store message, so callers record `Unchecked`
/// instead of assuming the store is empty.
pub fn parse_pnputil_enum_drivers(stdout: &str) -> Option<Vec<OemDriverPackage>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.contains("<Driver") && trimmed.contains("<PublishedName>") {
        let xml_pkgs = parse_pnputil_xml(trimmed);
        return (!xml_pkgs.is_empty()).then_some(xml_pkgs);
    }

    // Group lines into blocks starting at every line whose value after `:` is
    // `oem<digits>.inf` (language-neutral record delimiter).
    let mut blocks: Vec<Vec<(String, String)>> = Vec::new();
    let mut current: Vec<(String, String)> = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_string();
        let val = val.trim().to_string();
        if is_valid_oem_inf(&val) && !current.is_empty() {
            blocks.push(std::mem::take(&mut current));
        }
        if is_valid_oem_inf(&val) || !current.is_empty() {
            current.push((key, val));
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }

    if blocks.is_empty() {
        let lower = stdout.to_lowercase();
        if lower.contains("no third-party driver packages")
            || lower.contains("keine drittanbieter-treiberpakete")
            || lower.contains("microsoft pnp utility")
            || lower.contains("microsoft-pnp-hilfsprogramm")
        {
            // Banner alone is not enough; require an explicit empty-store message.
            if lower.contains("no third-party")
                || lower.contains("no driver packages")
                || lower.contains("keine drittanbieter")
                || lower.contains("keine treiberpakete")
            {
                return Some(Vec::new());
            }
        }
        return None;
    }

    let mut packages = Vec::new();
    for block in &blocks {
        if let Some(pkg) = parse_pnputil_block(block) {
            packages.push(pkg);
        }
    }

    // If pnputil printed OEM blocks but NONE could be parsed cleanly, treat as
    // unparseable rather than silently returning an empty store.
    if packages.is_empty() {
        None
    } else {
        Some(packages)
    }
}

fn parse_pnputil_block(fields: &[(String, String)]) -> Option<OemDriverPackage> {
    let mut published_name: Option<String> = None;
    let mut original_name: Option<String> = None;
    let mut original_idx: Option<usize> = None;
    let mut provider: Option<String> = None;
    let mut class_name: Option<String> = None;
    let mut class_guid: Option<String> = None;
    let mut class_guid_idx: Option<usize> = None;
    let mut extension_id: Option<String> = None;
    let mut driver_date: Option<String> = None;
    let mut version: Option<DriverVersion> = None;
    let mut undated_version_fallback: Option<DriverVersion> = None;

    for (idx, (key, val)) in fields.iter().enumerate() {
        let key_lower = key.to_lowercase();

        if published_name.is_none() && is_valid_oem_inf(val) {
            published_name = Some(val.to_ascii_lowercase());
            continue;
        }

        if key_lower.contains("extension id") || key_lower.contains("erweiterungs-id") {
            if let Some(guid) = normalize_braced_guid(val) {
                extension_id = Some(guid);
            }
            continue;
        }

        if let Some(guid) = normalize_braced_guid(val) {
            if key_lower.contains("class guid")
                || key_lower.contains("klassen-guid")
                || class_guid.is_none()
            {
                class_guid = Some(guid);
                class_guid_idx = Some(idx);
            } else if extension_id.is_none() {
                extension_id = Some(guid);
            }
            continue;
        }

        // Skip non-driver version lines (`Class Version` / `Klassenversion`,
        // `WHCP Version` / `WHCP-Version`) so e.g. `Klassenversion: 4.0` is
        // never consumed before `Treiberversion: 06/21/2006 10.0.26100.1`.
        if is_class_or_whcp_version_key(&key_lower) {
            continue;
        }

        if is_driver_version_key(&key_lower) {
            if let Some((date, ver)) = parse_pnputil_date_and_version(val) {
                driver_date = date;
                version = Some(ver);
            }
            continue;
        }

        // Language-neutral match: `pnputil /enum-drivers` prints Driver Version
        // as `<date> <version>`, whereas Class Version (in any locale) is a
        // bare 2-part version (`4.0`, `2.0`). Require a dated version here and
        // only fall back to a bare 4-part version if no dated version appears.
        if version.is_none()
            && let Some((date, ver)) = parse_pnputil_dated_version(val)
        {
            driver_date = Some(date);
            version = Some(ver);
            continue;
        }

        if version.is_none()
            && undated_version_fallback.is_none()
            && let Some(ver) = parse_four_part_driver_version(val)
        {
            undated_version_fallback = Some(ver);
            continue;
        }

        if original_name.is_none() && looks_like_inf_filename(val) && !is_valid_oem_inf(val) {
            original_name = Some(val.to_ascii_lowercase());
            original_idx = Some(idx);
            continue;
        }

        if key_lower.contains("provider") || key_lower.contains("anbieter") {
            if !val.is_empty() {
                provider = Some(val.clone());
            }
            continue;
        }

        if key_lower.contains("class name") || key_lower.contains("klassenname") {
            if !val.is_empty() {
                class_name = Some(val.clone());
            }
            continue;
        }
    }

    // Language-neutral positional fallbacks matching pnputil's canonical field
    // order: Published Name -> Original Name -> Provider Name -> Class Name ->
    // Class GUID -> Driver Version -> Signer Name.
    if provider.is_none()
        && let Some(orig_i) = original_idx
        && let Some((_, val)) = fields.get(orig_i + 1)
        && !val.is_empty()
        && normalize_braced_guid(val).is_none()
        && parse_pnputil_date_and_version(val).is_none()
        && !looks_like_inf_filename(val)
    {
        provider = Some(val.clone());
    }

    if class_name.is_none()
        && let Some(guid_i) = class_guid_idx
        && guid_i >= 3
        && let Some((_, val)) = fields.get(guid_i - 1)
        && !val.is_empty()
        && provider.as_deref() != Some(val.as_str())
    {
        class_name = Some(val.clone());
    }

    Some(OemDriverPackage {
        published_name: published_name?,
        original_name: original_name?,
        provider: provider.filter(|p| !p.trim().is_empty())?,
        class_name,
        class_guid: class_guid?,
        extension_id,
        driver_date,
        version: version.or(undated_version_fallback)?,
    })
}

fn xml_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let rest = &block[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim())
}

fn parse_pnputil_xml(xml: &str) -> Vec<OemDriverPackage> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Driver") {
        let body = &rest[start..];
        let Some(end) = body.find("</Driver>") else {
            break;
        };
        let chunk = &body[..end];
        let published = xml_tag_text(chunk, "PublishedName")
            .filter(|v| is_valid_oem_inf(v))
            .map(|v| v.to_ascii_lowercase());
        let original = xml_tag_text(chunk, "OriginalName")
            .filter(|v| looks_like_inf_filename(v) && !is_valid_oem_inf(v))
            .map(|v| v.to_ascii_lowercase());
        let provider = xml_tag_text(chunk, "ProviderName")
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let class_name = xml_tag_text(chunk, "ClassName")
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let class_guid = xml_tag_text(chunk, "ClassGuid").and_then(normalize_braced_guid);
        let extension_id = xml_tag_text(chunk, "ExtensionId").and_then(normalize_braced_guid);
        let date_ver =
            xml_tag_text(chunk, "DriverVersion").and_then(parse_pnputil_date_and_version);

        if let (
            Some(published_name),
            Some(original_name),
            Some(provider),
            Some(class_guid),
            Some((driver_date, version)),
        ) = (published, original, provider, class_guid, date_ver)
        {
            out.push(OemDriverPackage {
                published_name,
                original_name,
                provider,
                class_name,
                class_guid,
                extension_id,
                driver_date,
                version,
            });
        }
        rest = &body[end + "</Driver>".len()..];
    }
    out
}

/// Parse lines from [`BOUND_DRIVERS_SCRIPT`] (`InfName|Provider|ClassGuid|Version|DeviceID`).
pub fn parse_bound_drivers(stdout: &str) -> Vec<BoundPnpDriver> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut fields = trimmed.splitn(5, '|').map(str::trim);
            let inf_name = fields.next()?.to_ascii_lowercase();
            if !looks_like_inf_filename(&inf_name) {
                return None;
            }
            let provider = fields.next().unwrap_or("").to_string();
            let class_guid = fields
                .next()
                .and_then(normalize_braced_guid)
                .unwrap_or_default();
            let version = fields.next().and_then(parse_driver_version);
            let device_id = fields.next().unwrap_or("").to_string();
            Some(BoundPnpDriver {
                inf_name,
                provider,
                class_guid,
                version,
                device_id,
            })
        })
        .collect()
}

/// Identify strictly superseded OEM driver packages.
///
/// Safety invariants enforced here:
/// 1. Any `oemXX.inf` present in `bound_drivers` is NEVER flagged.
/// 2. A candidate is flagged ONLY if an actively bound `oemYY.inf` in `packages`
///    shares the exact same `(provider, class_guid, original_name, extension_id)`
///    AND has a strictly newer numeric [`DriverVersion`] (`bound.version > candidate.version`).
/// 3. Unbound driver families (e.g. disconnected printers or USB peripherals
///    whose `original_name` has no actively bound device) are NEVER flagged.
pub fn find_superseded_drivers(
    packages: &[OemDriverPackage],
    bound_drivers: &[BoundPnpDriver],
    size_by_published: &HashMap<String, u64>,
) -> Vec<SupersededDriver> {
    let bound_infs: HashSet<String> = bound_drivers
        .iter()
        .map(|d| d.inf_name.to_ascii_lowercase())
        .collect();

    // Map each actively bound family key -> highest actively bound (version, inf).
    type FamilyKey = (String, String, String, Option<String>);
    let family_key = |pkg: &OemDriverPackage| -> FamilyKey {
        (
            pkg.provider.trim().to_ascii_lowercase(),
            pkg.class_guid.to_ascii_lowercase(),
            pkg.original_name.to_ascii_lowercase(),
            pkg.extension_id.clone(),
        )
    };

    let mut highest_bound_by_family: HashMap<FamilyKey, (DriverVersion, String)> = HashMap::new();
    for pkg in packages {
        if !bound_infs.contains(&pkg.published_name) {
            continue;
        }
        let key = family_key(pkg);
        highest_bound_by_family
            .entry(key)
            .and_modify(|existing| {
                if pkg.version > existing.0 {
                    *existing = (pkg.version, pkg.published_name.clone());
                }
            })
            .or_insert_with(|| (pkg.version, pkg.published_name.clone()));
    }

    let mut superseded = Vec::new();
    for pkg in packages {
        if !is_valid_oem_inf(&pkg.published_name) {
            continue;
        }
        // Invariant 1: never flag any currently bound OEM INF.
        if bound_infs.contains(&pkg.published_name) {
            continue;
        }
        // Invariant 2 & 3: must match an actively bound package in the exact
        // same family with a strictly newer version.
        let key = family_key(pkg);
        if let Some((bound_ver, bound_inf)) = highest_bound_by_family.get(&key)
            && pkg.version < *bound_ver
        {
            let size_bytes = size_by_published
                .get(&pkg.published_name)
                .copied()
                .unwrap_or(0);
            superseded.push(SupersededDriver {
                package: pkg.clone(),
                superseded_by_inf: bound_inf.clone(),
                superseded_by_version: *bound_ver,
                size_bytes,
            });
        }
    }

    // Deterministic order: largest packages first, then published name.
    superseded.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.package.published_name.cmp(&b.package.published_name))
    });
    superseded
}

/// Parse `DriverVer = MM/DD/YYYY, x.y.z.w` from an INF file's text.
pub fn parse_inf_driver_ver(inf_text: &str) -> Option<(Option<String>, DriverVersion)> {
    for raw_line in inf_text.lines() {
        let line = raw_line.split(';').next().unwrap_or("").trim();
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if !lhs.trim().eq_ignore_ascii_case("driverver") {
            continue;
        }
        let mut parts = rhs.split(',').map(str::trim);
        let first = parts.next()?;
        let second = parts.next();
        match second {
            Some(ver_part) => {
                if let Some(ver) = parse_driver_version(ver_part) {
                    let date = looks_like_date(first).then(|| first.to_string());
                    return Some((date, ver));
                }
            }
            None => {
                if let Some(ver) = parse_driver_version(first) {
                    return Some((None, ver));
                }
            }
        }
    }
    None
}

/// Read up to [`MAX_INF_READ_BYTES`] from `path` without following symlinks or
/// junctions, decoding UTF-8, UTF-16LE, or UTF-16BE transparently.
fn read_inf_text_no_follow(path: &Path) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let file = open_no_follow(path, &mut opts).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_INF_READ_BYTES).read_to_end(&mut bytes).ok()?;
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else {
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        Some(String::from_utf8_lossy(slice).into_owned())
    }
}

/// Measure package directory sizes inside an explicit `FileRepository`
/// directory for the given `packages`, matching each folder to its package via
/// `<original_name>_*` folder prefix and the INF's `DriverVer` version.
///
/// Refuses to traverse junctions or symlinks. Returns an empty map if
/// `repo_dir` is missing, unreadable, or lies behind a link.
pub fn measure_driver_packages_in_repo(
    repo_dir: &Path,
    packages: &[OemDriverPackage],
) -> HashMap<String, u64> {
    let mut sizes = HashMap::new();
    if packages.is_empty() || repo_dir.as_os_str().is_empty() || !reached_without_link(repo_dir) {
        return sizes;
    }

    let wanted_originals: HashSet<&str> =
        packages.iter().map(|p| p.original_name.as_str()).collect();

    let Ok(entries) = std::fs::read_dir(repo_dir) else {
        return sizes;
    };

    type RepoPackageKey = (String, DriverVersion);
    type DatedFolderSize = (Option<String>, u64);

    // Group package directories by `(original_name_lower, version)`.
    let mut folder_sizes: HashMap<RepoPackageKey, Vec<DatedFolderSize>> = HashMap::new();

    for entry in entries.flatten() {
        let folder = entry.path();
        let Ok(meta) = folder.symlink_metadata() else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some(&orig_name) = wanted_originals
            .iter()
            .find(|orig| dir_name.starts_with(&format!("{orig}_")))
        else {
            continue;
        };

        let inf_path = folder.join(orig_name);
        let Some(inf_text) = read_inf_text_no_follow(&inf_path) else {
            continue;
        };
        let Some((date, ver)) = parse_inf_driver_ver(&inf_text) else {
            continue;
        };
        let bytes = dir_stats_recursive(&folder).bytes;
        folder_sizes
            .entry((orig_name.to_string(), ver))
            .or_default()
            .push((date, bytes));
    }

    // Match each package to at most one folder so sizes are never double-counted.
    for pkg in packages {
        let key = (pkg.original_name.clone(), pkg.version);
        if let Some(candidates) = folder_sizes.get_mut(&key) {
            let pick = pkg
                .driver_date
                .as_deref()
                .and_then(|d| {
                    candidates
                        .iter()
                        .position(|(cd, _)| cd.as_deref() == Some(d))
                })
                .or_else(|| (!candidates.is_empty()).then_some(0));
            if let Some(idx) = pick {
                let (_, bytes) = candidates.remove(idx);
                sizes.insert(pkg.published_name.clone(), bytes);
            }
        }
    }

    sizes
}

/// Build the [`Issue`] for superseded OEM driver packages when their combined
/// reclaimable size meets or exceeds `min_bytes`.
pub fn driver_store_finding(
    module_id: &str,
    superseded: &[SupersededDriver],
    min_bytes: u64,
) -> Option<Issue> {
    if superseded.is_empty() {
        return None;
    }
    let total_bytes: u64 = superseded
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    if total_bytes < min_bytes {
        return None;
    }

    let count = superseded.len();
    let total_fmt = format_bytes(total_bytes);

    let details = superseded
        .iter()
        .map(|item| {
            let class_label = item
                .package
                .class_name
                .as_deref()
                .unwrap_or(&item.package.class_guid);
            format!(
                "{} ({}, {}, {}, v{}) -> superseded by {} (v{}) [{}]",
                item.package.published_name,
                item.package.original_name,
                item.package.provider,
                class_label,
                item.package.version,
                item.superseded_by_inf,
                item.superseded_by_version,
                format_bytes(item.size_bytes),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut steps =
        vec!["Re-enumerate Driver Store packages and active PnP device bindings".to_string()];
    for item in superseded.iter().take(6) {
        steps.push(format!(
            "Run pnputil.exe /delete-driver {} (without /force; superseded by {})",
            item.package.published_name, item.superseded_by_inf
        ));
    }
    if superseded.len() > 6 {
        steps.push(format!(
            "Delete the remaining {} superseded OEM package(s) without /force",
            superseded.len() - 6
        ));
    }
    steps.push("Verify removal with pnputil.exe /enum-drivers".to_string());

    Some(
        Issue::new(
            ISSUE_ID,
            module_id,
            format!(
                "Superseded Driver Store packages ({total_fmt} across {count} old OEM package(s))"
            ),
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::High,
            format!(
                "The Windows Driver Store holds {count} older third-party driver package(s) ({total_fmt}) that have been superseded by newer versions actively bound to your hardware. Removing them frees disk space; rolling back to those older driver versions in Device Manager will require downloading them again. Actively bound drivers and unbound device families are never touched."
            ),
            details,
            format!(
                "Remove {count} superseded OEM driver package(s) safely via pnputil /delete-driver (without /force)"
            ),
            steps,
        )
        .with_reclaimable_bytes(total_bytes)
        .with_deletes_files(true)
        .with_pace(RepairPace::Quick)
        .with_repair_phase(RepairPhase::StorageAndCleanup),
    )
}

/// Extract every `oem<digits>.inf` filename appearing anywhere in raw
/// `pnputil /enum-drivers` output, independent of full block parsing.
///
/// Used during post-delete read-back verification so a still-present target
/// sitting inside a malformed or unexpected block can never be falsely
/// reported as removed.
pub fn extract_all_oem_infs_raw(stdout: &str) -> HashSet<String> {
    let mut found = HashSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((_, rhs)) = trimmed.split_once(':') {
            let val = rhs.trim();
            if is_valid_oem_inf(val) {
                found.insert(val.to_ascii_lowercase());
            }
        }
        // Also scan XML tags or whitespace/punctuation-delimited tokens so
        // malformed lines without `:` or XML `<PublishedName>` are caught.
        for token in trimmed.split(|c: char| {
            c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | ',' | ';' | ':' | '(' | ')')
        }) {
            if is_valid_oem_inf(token) {
                found.insert(token.to_ascii_lowercase());
            }
        }
    }
    found
}

fn first_error_line(out: &CmdOutput) -> &str {
    let stream = if out.stderr.trim().is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    stream
        .lines()
        .find(|line| !line.trim().is_empty())
        .map_or("", str::trim)
}

async fn run_pnputil_enum_drivers(
    runner: &Arc<dyn CommandRunner>,
    dbg: &DebugTrace,
) -> Result<String, String> {
    let out = dbg
        .run(runner, "pnputil.exe", &["/enum-drivers"], PNPUTIL_TIMEOUT)
        .await?;
    if !out.success {
        return Err(format!(
            "pnputil /enum-drivers failed (exit code {:?}): {}",
            out.exit_code,
            first_error_line(&out)
        ));
    }
    Ok(out.stdout)
}

async fn query_oem_drivers(
    runner: &Arc<dyn CommandRunner>,
    dbg: &DebugTrace,
) -> Result<Vec<OemDriverPackage>, String> {
    let stdout = run_pnputil_enum_drivers(runner, dbg).await?;
    parse_pnputil_enum_drivers(&stdout)
        .ok_or_else(|| "pnputil /enum-drivers output could not be parsed".to_string())
}

/// Read back every `oem<digits>.inf` still present in `pnputil /enum-drivers`
/// raw stdout without depending on full block parsing.
async fn query_remaining_oem_infs_raw(
    runner: &Arc<dyn CommandRunner>,
    dbg: &DebugTrace,
) -> Result<HashSet<String>, String> {
    let stdout = run_pnputil_enum_drivers(runner, dbg).await?;
    let raw_infs = extract_all_oem_infs_raw(&stdout);
    if raw_infs.is_empty() {
        // Accept an empty set ONLY when stdout is a recognized empty-store
        // response; blank or garbled output fails verification honestly.
        match parse_pnputil_enum_drivers(&stdout) {
            Some(empty) if empty.is_empty() => Ok(raw_infs),
            _ => Err("pnputil /enum-drivers read-back output could not be verified".to_string()),
        }
    } else {
        Ok(raw_infs)
    }
}

async fn query_bound_drivers(
    runner: &Arc<dyn CommandRunner>,
    dbg: &DebugTrace,
) -> Result<Vec<BoundPnpDriver>, String> {
    let out = runner
        .query_powershell(BOUND_DRIVERS_SCRIPT, BOUND_DRIVERS_TIMEOUT)
        .await?;
    if !out.success {
        return Err(format!(
            "Win32_PnPSignedDriver query failed (exit code {:?}): {}",
            out.exit_code,
            first_error_line(&out)
        ));
    }
    let drivers = parse_bound_drivers(&out.stdout);
    if drivers.is_empty() {
        dbg.warn("Win32_PnPSignedDriver returned zero bound drivers — failing safe")
            .await;
        return Err("Win32_PnPSignedDriver returned no bound drivers".to_string());
    }
    Ok(drivers)
}

/// Identify superseded OEM packages and measure only those candidates on disk
/// (or via an injected test seam) before sorting by size.
async fn find_and_size_superseded_drivers(
    packages: &[OemDriverPackage],
    bound: &[BoundPnpDriver],
    repo_dir: Option<PathBuf>,
    measurer: Option<PackageSizeMeasurer>,
) -> Vec<SupersededDriver> {
    // Filter superseded packages first so we only measure superseded packages
    // on disk rather than walking the entire DriverStore repository.
    let candidates = find_superseded_drivers(packages, bound, &HashMap::new());
    if candidates.is_empty() {
        return Vec::new();
    }

    let candidate_pkgs: Vec<OemDriverPackage> =
        candidates.iter().map(|c| c.package.clone()).collect();
    let sizes = if let Some(measure) = measurer {
        measure(&candidate_pkgs)
    } else if let Some(repo) = repo_dir {
        tokio::task::spawn_blocking(move || measure_driver_packages_in_repo(&repo, &candidate_pkgs))
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };

    find_superseded_drivers(packages, bound, &sizes)
}

/// Scan the Driver Store for provably superseded OEM packages using `sys_root`
/// to locate `System32\DriverStore\FileRepository`.
///
/// When `sys_root` is empty (`CleanerPaths::inert()`), no host filesystem is
/// scanned and sizes evaluate to 0 bytes.
pub async fn scan_driver_store(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    sys_root: &Path,
    dbg: &DebugTrace,
) -> DriverStoreScanResult {
    scan_driver_store_with_seam(
        runner,
        module_id,
        discover_driver_store_repo(sys_root),
        MIN_REPORTABLE_DRIVER_STORE_BYTES,
        None,
        dbg,
    )
    .await
}

/// Scan with explicit repository path, byte floor, and optional size-measurer
/// seam for deterministic unit testing.
pub async fn scan_driver_store_with_seam(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    repo_dir: Option<PathBuf>,
    min_bytes: u64,
    measurer: Option<PackageSizeMeasurer>,
    dbg: &DebugTrace,
) -> DriverStoreScanResult {
    let mut result = DriverStoreScanResult::default();

    let packages = match query_oem_drivers(runner, dbg).await {
        Ok(pkgs) => pkgs,
        Err(err) => {
            result
                .not_checked
                .push(NOT_CHECKED_ENUM_DRIVERS.to_string());
            dbg.warn(err).await;
            return result;
        }
    };

    if packages.is_empty() {
        return result;
    }

    let bound = match query_bound_drivers(runner, dbg).await {
        Ok(b) => b,
        Err(err) => {
            result
                .not_checked
                .push(NOT_CHECKED_BOUND_DEVICES.to_string());
            dbg.warn(err).await;
            return result;
        }
    };

    let superseded = find_and_size_superseded_drivers(&packages, &bound, repo_dir, measurer).await;
    result.issue = driver_store_finding(module_id, &superseded, min_bytes);
    result.superseded = superseded;
    result
}

/// Remove provably superseded OEM driver packages via
/// `pnputil.exe /delete-driver oemXX.inf` (strictly WITHOUT `/force`), then
/// verify removal by reading back `pnputil.exe /enum-drivers`.
pub async fn fix_driver_store(
    runner: &Arc<dyn CommandRunner>,
    sys_root: &Path,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    fix_driver_store_with_seam(runner, discover_driver_store_repo(sys_root), None, dbg).await
}

/// Repair entrypoint with explicit repository path and optional size measurer
/// seam for deterministic tests.
pub async fn fix_driver_store_with_seam(
    runner: &Arc<dyn CommandRunner>,
    repo_dir: Option<PathBuf>,
    measurer: Option<PackageSizeMeasurer>,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    dbg.section("cleaning superseded Driver Store packages")
        .await;

    let packages = query_oem_drivers(runner, dbg)
        .await
        .map_err(|err| format!("Cannot clean Driver Store: {err}"))?;
    let bound = query_bound_drivers(runner, dbg)
        .await
        .map_err(|err| format!("Cannot verify active PnP driver bindings before cleanup: {err}"))?;

    let targets = find_and_size_superseded_drivers(&packages, &bound, repo_dir, measurer).await;
    if targets.is_empty() {
        return Ok(Repaired::NothingToRemove(
            "No superseded third-party driver packages remain in the Driver Store.".to_string(),
        ));
    }

    let mut delete_errors: HashMap<String, String> = HashMap::new();
    for item in &targets {
        let inf = &item.package.published_name;
        if !is_valid_oem_inf(inf) {
            continue;
        }
        // SAFETY: strictly NEVER pass `/force`. If Windows reports the driver
        // is still referenced by a device (including a disconnected one), let
        // pnputil refuse cleanly rather than breaking hardware.
        match dbg
            .run(
                runner,
                "pnputil.exe",
                &["/delete-driver", inf],
                PNPUTIL_TIMEOUT,
            )
            .await
        {
            Ok(out) if out.success => {}
            Ok(out) => {
                delete_errors.insert(
                    inf.clone(),
                    format!("exit code {:?}: {}", out.exit_code, first_error_line(&out)),
                );
            }
            Err(err) => {
                delete_errors.insert(inf.clone(), err);
            }
        }
    }

    // Mandatory read-back verification via raw `oem<digits>.inf` scan of
    // `pnputil.exe /enum-drivers` stdout so a still-present target inside a
    // malformed block can never be falsely confirmed removed.
    let remaining_infs = query_remaining_oem_infs_raw(runner, dbg)
        .await
        .map_err(|err| {
            format!("pnputil /delete-driver finished, but read-back verification failed: {err}")
        })?;

    let mut confirmed_removed: Vec<&SupersededDriver> = Vec::new();
    let mut still_present: Vec<String> = Vec::new();
    for item in &targets {
        let inf = &item.package.published_name;
        if remaining_infs.contains(inf) {
            let why = delete_errors
                .get(inf)
                .map(|e| format!("{inf} ({e})"))
                .unwrap_or_else(|| format!("{inf} (still listed by pnputil after deletion)"));
            still_present.push(why);
        } else {
            confirmed_removed.push(item);
        }
    }

    let freed_bytes: u64 = confirmed_removed
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let removed_names: Vec<&str> = confirmed_removed
        .iter()
        .map(|i| i.package.published_name.as_str())
        .collect();

    if still_present.is_empty() {
        let size_note = if freed_bytes > 0 {
            format!(", ~{} freed", format_bytes(freed_bytes))
        } else {
            String::new()
        };
        return Ok(Repaired::Changed(format!(
            "Removed {} superseded OEM driver package(s) ({}{size_note}) — verified via pnputil.",
            confirmed_removed.len(),
            removed_names.join(", "),
        )));
    }

    if confirmed_removed.is_empty() {
        return Err(format!(
            "Failed to remove superseded driver package(s) without /force: {}",
            still_present.join("; ")
        ));
    }

    Err(format!(
        "Partially cleaned Driver Store: removed {} package(s) ({}), but {} package(s) could not be removed without /force: {}",
        confirmed_removed.len(),
        removed_names.join(", "),
        still_present.len(),
        still_present.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::MockCommandRunner;
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;

    const DISP: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
    const EXT: &str = "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}";
    const PNP_EN: &str = concat!(
        "Published Name: oem12.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\n",
        "Class GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 03/15/2026 32.0.15.6636\n\n",
        "Published Name: oem4.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\n",
        "Class GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 08/12/2025 32.0.15.6081\n\n",
        "Published Name: oem8.inf\nOriginal Name: nvhda.inf\nProvider Name: NVIDIA\n",
        "Class GUID: {4d36e96c-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 05/01/2025 1.4.0.1\n\n",
        "Published Name: oem20.inf\nOriginal Name: brother_prn.inf\nProvider Name: Brother\n",
        "Class GUID: {4d36e979-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 01/10/2024 4.2.0.0\n",
    );
    const PNP_AFTER: &str = concat!(
        "Published Name: oem12.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\n",
        "Class GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 03/15/2026 32.0.15.6636\n\n",
        "Published Name: oem8.inf\nOriginal Name: nvhda.inf\nProvider Name: NVIDIA\n",
        "Class GUID: {4d36e96c-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 05/01/2025 1.4.0.1\n\n",
        "Published Name: oem20.inf\nOriginal Name: brother_prn.inf\nProvider Name: Brother\n",
        "Class GUID: {4d36e979-e325-11ce-bfc1-08002be10318}\n",
        "Driver Version: 01/10/2024 4.2.0.0\n",
    );
    const BOUND: &str = concat!(
        "oem12.inf|NVIDIA|{4d36e968-e325-11ce-bfc1-08002be10318}|32.0.15.6636|PCI\\1\n",
        "oem8.inf|NVIDIA|{4d36e96c-e325-11ce-bfc1-08002be10318}|1.4.0.1|HDA\\1\n",
        "display.inf|Microsoft|{4d36e968-e325-11ce-bfc1-08002be10318}|10.0.22621.1|ROOT\\1\n",
    );

    fn pkg(inf: &str, guid: &str, ext: Option<&str>, v: DriverVersion) -> OemDriverPackage {
        OemDriverPackage {
            published_name: inf.into(),
            original_name: "nv_dispig.inf".into(),
            provider: "NVIDIA".into(),
            class_name: None,
            class_guid: guid.into(),
            extension_id: ext.map(str::to_string),
            driver_date: Some("01/01/2026".into()),
            version: v,
        }
    }

    fn bound_drv(inf: &str, guid: &str, v: DriverVersion) -> BoundPnpDriver {
        BoundPnpDriver {
            inf_name: inf.into(),
            provider: "NVIDIA".into(),
            class_guid: guid.into(),
            version: Some(v),
            device_id: "PCI\\TEST".into(),
        }
    }

    fn pnp_runner(pnp: &str, bound: &str) -> Arc<MockCommandRunner> {
        let r = Arc::new(MockCommandRunner::new());
        r.add_response("pnputil.exe /enum-drivers", CmdOutput::ok(pnp));
        r.add_response("Win32_PnPSignedDriver", CmdOutput::ok(bound));
        r
    }

    async fn run_fix(r: &Arc<MockCommandRunner>) -> Result<Repaired, String> {
        let c: Arc<dyn CommandRunner> = r.clone();
        fix_driver_store_with_seam(&c, None, None, &DebugTrace::disabled()).await
    }

    fn no_force(cmds: &[String]) -> bool {
        !cmds
            .iter()
            .any(|c| c.to_ascii_lowercase().contains("/force"))
    }

    #[test]
    fn parses_en_de_fr_and_xml_language_neutrally() {
        let de = concat!(
            "Veröffentlichter Name: oem12.inf\nOriginalname: nv_dispig.inf\n",
            "Anbietername: NVIDIA\nKlassen-GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
            "Treiberversion: 03/15/2026 32.0.15.6636\n\n",
            "Veröffentlichter Name: oem4.inf\nOriginalname: nv_dispig.inf\n",
            "Anbietername: NVIDIA\nKlassen-GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
            "Treiberversion: 08/12/2025 32.0.15.6081\n",
        );
        let fr = concat!(
            "Nom publié : oem12.inf\nNom d'origine : nv_dispig.inf\nNom du fournisseur : NVIDIA\n",
            "GUID de classe : {4d36e968-e325-11ce-bfc1-08002be10318}\n",
            "Version du pilote : 03/15/2026 32.0.15.6636\n",
        );
        let xml = concat!(
            "<Drivers><Driver><PublishedName>oem99.inf</PublishedName>",
            "<OriginalName>netwtw08.inf</OriginalName><ProviderName>Intel</ProviderName>",
            "<ClassGuid>{4d36e972-e325-11ce-bfc1-08002be10318}</ClassGuid>",
            "<DriverVersion>01/05/2026 23.10.0.8</DriverVersion></Driver></Drivers>",
        );
        let v_nv = DriverVersion(32, 0, 15, 6636);
        let v_in = DriverVersion(23, 10, 0, 8);
        for (inp, n, inf, ver) in [
            (PNP_EN, 4, "oem12.inf", v_nv),
            (de, 2, "oem12.inf", v_nv),
            (fr, 1, "oem12.inf", v_nv),
            (xml, 1, "oem99.inf", v_in),
        ] {
            let p = parse_pnputil_enum_drivers(inp).unwrap();
            assert_eq!(
                (p.len(), p[0].published_name.as_str(), p[0].version),
                (n, inf, ver)
            );
        }
    }

    #[test]
    fn safety_rules_and_extension_id_isolation() {
        let mut pkgs = parse_pnputil_enum_drivers(PNP_EN).unwrap();
        pkgs.push(pkg("oem15.inf", DISP, None, DriverVersion(32, 0, 15, 7000)));
        pkgs.push(pkg("oem16.inf", DISP, None, DriverVersion(32, 0, 15, 6636)));
        pkgs.push(pkg("oem3.inf", DISP, None, DriverVersion(31, 0, 15, 4601)));
        let mut bound = parse_bound_drivers(BOUND);
        bound.push(bound_drv("oem3.inf", DISP, DriverVersion(31, 0, 15, 4601)));
        let sizes = HashMap::from([("oem4.inf".into(), 650 * 1024 * 1024)]);

        let sup = find_superseded_drivers(&pkgs, &bound, &sizes);
        assert_eq!(sup.len(), 1);
        assert_eq!(sup[0].package.published_name, "oem4.inf");
        assert_eq!(sup[0].superseded_by_inf, "oem12.inf");
        assert_eq!(sup[0].size_bytes, 650 * 1024 * 1024);

        let e1 = "{11111111-1111-1111-1111-111111111111}";
        let e2 = "{22222222-2222-2222-2222-222222222222}";
        let ep = [
            pkg("oem10.inf", EXT, Some(e1), DriverVersion(2, 0, 0, 0)),
            pkg("oem11.inf", EXT, Some(e2), DriverVersion(1, 0, 0, 0)),
        ];
        let eb = [bound_drv("oem10.inf", EXT, DriverVersion(2, 0, 0, 0))];
        assert!(find_superseded_drivers(&ep, &eb, &HashMap::new()).is_empty());
    }

    #[test]
    fn temp_repo_utf8_utf16_and_oem_validation() {
        let tmp = TempDir::new("driver_store_repo");
        let repo = tmp.create_dir("Windows/System32/DriverStore/FileRepository");
        let old_dir = repo.join("nv_dispig.inf_amd64_1111111111111111");
        std::fs::create_dir_all(&old_dir).unwrap();
        let inf = "[Version]\r\nDriverVer = 08/12/2025, 32.0.15.6081 ; c\r\n";
        std::fs::write(old_dir.join("nv_dispig.inf"), inf).unwrap();
        std::fs::write(old_dir.join("nvlddmkm.sys"), vec![0u8; 4096]).unwrap();

        let new_dir = repo.join("nv_dispig.inf_amd64_2222222222222222");
        std::fs::create_dir_all(&new_dir).unwrap();
        let mut u16 = vec![0xFFu8, 0xFEu8];
        for u in "[Version]\r\nDriverVer=03/15/2026,32.0.15.6636\r\n".encode_utf16() {
            u16.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(new_dir.join("nv_dispig.inf"), u16).unwrap();
        std::fs::write(new_dir.join("nvlddmkm.sys"), vec![0u8; 99999]).unwrap();

        let old_pkg = parse_pnputil_enum_drivers(PNP_EN).unwrap()[1].clone();
        let exp = dir_stats_recursive(&old_dir).bytes;
        let got = measure_driver_packages_in_repo(&repo, &[old_pkg]);
        assert_eq!(got.get("oem4.inf").copied(), Some(exp));
        assert!((4096..10_000).contains(&exp));

        assert_eq!(discover_driver_store_repo(Path::new("")), None);
        for (name, ok) in [
            ("oem4.inf", true),
            ("OEM123.INF", true),
            ("display.inf", false),
            ("oem4.inf /force", false),
            ("..\\oem4.inf", false),
        ] {
            assert_eq!(is_valid_oem_inf(name), ok, "{name}");
        }
    }

    #[tokio::test]
    async fn scan_floor_metadata_and_unchecked() {
        let rc: Arc<dyn CommandRunner> = pnp_runner(PNP_EN, BOUND);
        let sz = |b: u64| -> PackageSizeMeasurer {
            Arc::new(move |ps| ps.iter().map(|p| (p.published_name.clone(), b)).collect())
        };
        let trace = DebugTrace::disabled();
        let f = MIN_REPORTABLE_DRIVER_STORE_BYTES;
        let res = scan_driver_store_with_seam(
            &rc,
            "system_cleaner",
            None,
            f,
            Some(sz(450 << 20)),
            &trace,
        )
        .await;
        assert!(res.not_checked.is_empty());
        let i = res.issue.unwrap();
        assert_eq!((i.id.as_str(), i.risk_score), (ISSUE_ID, RiskScore::High));
        assert!(!i.is_selected && !i.requires_reboot && i.deletes_files);
        assert_eq!(i.reclaimable_bytes, Some(450 << 20));
        assert_eq!(i.effective_repair_phase(), RepairPhase::StorageAndCleanup);

        let small =
            scan_driver_store_with_seam(&rc, "system_cleaner", None, f, Some(sz(50 << 20)), &trace)
                .await;
        assert!(small.issue.is_none());

        let r_err = Arc::new(MockCommandRunner::new());
        r_err.add_response("pnputil.exe", CmdOutput::failed(5, "Access denied"));
        for (runner, exp) in [
            (r_err, NOT_CHECKED_ENUM_DRIVERS),
            (pnp_runner(PNP_EN, ""), NOT_CHECKED_BOUND_DEVICES),
        ] {
            let c: Arc<dyn CommandRunner> = runner;
            let res = scan_driver_store(&c, "system_cleaner", Path::new(""), &trace).await;
            assert!(res.issue.is_none() && res.not_checked == [exp]);
        }
    }

    #[tokio::test]
    async fn fix_no_force_readback_and_partial_failure() {
        let r = pnp_runner(PNP_EN, BOUND);
        r.add_response("pnputil.exe /delete-driver oem4.inf", CmdOutput::ok("ok"));
        r.add_response_after(
            "/delete-driver oem4.inf",
            "pnputil.exe /enum-drivers",
            CmdOutput::ok(PNP_AFTER),
        );
        assert!(
            matches!(run_fix(&r).await.unwrap(), Repaired::Changed(m) if m.contains("oem4.inf"))
        );
        let cmds = r.executed();
        assert!(
            cmds.iter()
                .any(|c| c == "pnputil.exe /delete-driver oem4.inf")
        );
        assert!(no_force(&cmds) && !cmds.iter().any(|c| c.contains("oem12.inf")));

        let r_none = pnp_runner(PNP_AFTER, BOUND);
        assert!(matches!(
            run_fix(&r_none).await.unwrap(),
            Repaired::NothingToRemove(_)
        ));

        let bad = format!("{PNP_AFTER}\nPublished Name: oem4.inf\nOriginal Name: nv_dispig.inf\n");
        for after in [PNP_EN.to_string(), bad] {
            let rs = Arc::new(MockCommandRunner::new());
            rs.add_response("Win32_PnPSignedDriver", CmdOutput::ok(BOUND));
            rs.add_response("pnputil.exe /delete-driver oem4.inf", CmdOutput::ok("ok"));
            rs.add_sequence(
                "pnputil.exe /enum-drivers",
                [Ok(CmdOutput::ok(PNP_EN)), Ok(CmdOutput::ok(after))],
            );
            assert!(run_fix(&rs).await.unwrap_err().contains("oem4.inf"));
        }

        let oem5 = concat!(
            "Published Name: oem5.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\n",
            "Class GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\n",
            "Driver Version: 06/01/2025 32.0.15.5500\n",
        );
        let rp = Arc::new(MockCommandRunner::new());
        rp.add_response("Win32_PnPSignedDriver", CmdOutput::ok(BOUND));
        rp.add_response("pnputil.exe /delete-driver oem4.inf", CmdOutput::ok("ok"));
        rp.add_response(
            "pnputil.exe /delete-driver oem5.inf",
            CmdOutput::failed(259, "in use"),
        );
        let seq = [
            Ok(CmdOutput::ok(format!("{PNP_EN}\n{oem5}"))),
            Ok(CmdOutput::ok(format!("{PNP_AFTER}\n{oem5}"))),
        ];
        rp.add_sequence("pnputil.exe /enum-drivers", seq);
        let err = run_fix(&rp).await.unwrap_err();
        assert!(err.contains("oem4.inf") && err.contains("oem5.inf") && no_force(&rp.executed()));
    }

    #[test]
    fn real_de_pnputil_and_cim_fixtures_and_class_version_guard() {
        let pnp_raw = include_bytes!("../../../tests/fixtures/console/pnputil_enum_drivers_de.bin");
        let pnp_text = decode_output_in(pnp_raw, CodePage::of("pnputil.exe"));
        let parsed = parse_pnputil_enum_drivers(&pnp_text).unwrap();
        assert!(!parsed.is_empty());
        assert_eq!(parsed.len(), extract_all_oem_infs_raw(&pnp_text).len());

        let ext = parsed
            .iter()
            .find(|p| p.published_name == "oem51.inf")
            .unwrap();
        assert_eq!(
            (ext.original_name.as_str(), ext.provider.as_str()),
            ("amdafd.inf", "AMD")
        );
        assert_eq!(ext.class_guid, EXT);
        assert_eq!(
            ext.extension_id.as_deref(),
            Some("{749c0fb3-1916-4f9d-9a9c-d3876af81ec2}")
        );
        assert_eq!(ext.version, DriverVersion(26, 20, 0, 1));

        for (inf, orig, date, ver) in [
            (
                "oem103.inf",
                "prnms001.inf",
                "06/21/2006",
                DriverVersion(10, 0, 26100, 1),
            ),
            (
                "oem78.inf",
                "prnms006.inf",
                "11/29/2016",
                DriverVersion(16, 0, 7629, 4000),
            ),
            (
                "oem102.inf",
                "prnms009.inf",
                "06/21/2006",
                DriverVersion(10, 0, 26100, 4484),
            ),
            (
                "oem64.inf",
                "usbmmidd.inf",
                "08/31/2021",
                DriverVersion(2, 0, 0, 1),
            ),
        ] {
            let p = parsed.iter().find(|p| p.published_name == inf).unwrap();
            assert_eq!(
                (
                    p.original_name.as_str(),
                    p.driver_date.as_deref(),
                    p.version
                ),
                (orig, Some(date), ver)
            );
        }
        assert!(parsed.iter().all(|p| p.driver_date.is_some()));

        let en_fr = concat!(
            "Published Name: oem103.inf\nOriginal Name: prnms001.inf\nProvider Name: Microsoft\n",
            "Class GUID: {4d36e979-e325-11ce-bfc1-08002be10318}\nClass Version: 4.0\n",
            "Driver Version: 06/21/2006 10.0.26100.1\n\n",
            "Nom publié : oem78.inf\nNom d'origine : prnms006.inf\nNom du fournisseur : Microsoft\n",
            "GUID de classe : {4d36e979-e325-11ce-bfc1-08002be10318}\nVersion de classe : 4.0\n",
            "Version du pilote : 11/29/2016 16.0.7629.4000\n",
        );
        let ef = parse_pnputil_enum_drivers(en_fr).unwrap();
        assert_eq!(ef.len(), 2);
        assert_eq!(
            (ef[0].driver_date.as_deref(), ef[0].version),
            (Some("06/21/2006"), DriverVersion(10, 0, 26100, 1))
        );
        assert_eq!(
            (ef[1].driver_date.as_deref(), ef[1].version),
            (Some("11/29/2016"), DriverVersion(16, 0, 7629, 4000))
        );
        let no_ver = "Published Name: oem103.inf\nOriginal Name: p.inf\nProvider Name: M\nClass GUID: {4d36e979-e325-11ce-bfc1-08002be10318}\nClass Version: 4.0\n";
        assert!(parse_pnputil_enum_drivers(no_ver).is_none());

        let cim_raw =
            include_bytes!("../../../tests/fixtures/console/powershell_pnp_signed_drivers.bin");
        let bound = parse_bound_drivers(&decode_output_in(cim_raw, CodePage::of("powershell")));
        assert!(bound.len() >= 100);
        let bound_infs: HashSet<&str> = bound.iter().map(|b| b.inf_name.as_str()).collect();
        assert!(bound_infs.contains("oem74.inf"));
        for item in find_superseded_drivers(&parsed, &bound, &HashMap::new()) {
            assert!(!bound_infs.contains(item.package.published_name.as_str()));
        }
    }
}
