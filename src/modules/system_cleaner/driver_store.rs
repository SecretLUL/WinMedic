//! Superseded OEM driver package diagnostics and safe Driver Store cleanup.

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

pub const ISSUE_ID: &str = "sys_clean_driver_store";
pub const MIN_REPORTABLE_DRIVER_STORE_BYTES: u64 = 100 * 1024 * 1024;
pub const NOT_CHECKED_ENUM_DRIVERS: &str =
    "Driver Store packages were not checked: pnputil did not return a readable driver list.";
pub const NOT_CHECKED_BOUND_DEVICES: &str =
    "Active PnP driver bindings were not checked: Win32_PnPSignedDriver could not be read.";
/// Language-independent CIM query returning bound PnP drivers as pipe-delimited rows.
pub const BOUND_DRIVERS_SCRIPT: &str = "Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.InfName } | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.InfName, $_.DriverProviderName, $_.ClassGuid, $_.DriverVersion, $_.DeviceID }";

const PNPUTIL_TIMEOUT: Duration = Duration::from_secs(30);
const BOUND_DRIVERS_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_INF_READ_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DriverVersion(pub u32, pub u32, pub u32, pub u32);

impl std::fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0, self.1, self.2, self.3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OemDriverPackage {
    pub published_name: String,
    pub original_name: String,
    pub provider: String,
    pub class_name: Option<String>,
    pub class_guid: String,
    pub extension_id: Option<String>,
    pub driver_date: Option<String>,
    pub version: DriverVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundPnpDriver {
    pub inf_name: String,
    pub provider: String,
    pub class_guid: String,
    pub version: Option<DriverVersion>,
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersededDriver {
    pub package: OemDriverPackage,
    pub superseded_by_inf: String,
    pub superseded_by_version: DriverVersion,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DriverStoreScanResult {
    pub issue: Option<Issue>,
    pub superseded: Vec<SupersededDriver>,
    pub not_checked: Vec<String>,
}

pub type PackageSizeMeasurer =
    Arc<dyn Fn(&[OemDriverPackage]) -> HashMap<String, u64> + Send + Sync>;

/// Resolve `<sys_root>\System32\DriverStore\FileRepository`; empty roots return `None`.
pub fn discover_driver_store_repo(sys_root: &Path) -> Option<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return None;
    }
    Some(sys_root.join(r"System32\DriverStore\FileRepository"))
}

/// Strictly match `oem<digits>.inf` so inbox INFs or flags can never reach `pnputil`.
pub fn is_valid_oem_inf(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn normalize_braced_guid(value: &str) -> Option<String> {
    let s = value.trim();
    if s.len() != 38 || !s.starts_with('{') || !s.ends_with('}') {
        return None;
    }
    let valid = s.as_bytes().iter().enumerate().all(|(i, &b)| match i {
        0 => b == b'{',
        37 => b == b'}',
        9 | 14 | 19 | 24 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    valid.then(|| s.to_ascii_lowercase())
}

/// Parse a 2-to-4-part dotted numeric driver version, zero-padding on the right.
pub fn parse_driver_version(input: &str) -> Option<DriverVersion> {
    let parts: Vec<&str> = input.trim().split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    let mut nums = [0u32; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some(DriverVersion(nums[0], nums[1], nums[2], nums[3]))
}

/// Undated fallback requires 4 parts so `Class Version: 4.0` is never matched.
fn parse_four_part_driver_version(input: &str) -> Option<DriverVersion> {
    (input.trim().split('.').count() == 4)
        .then(|| parse_driver_version(input))
        .flatten()
}

fn parse_pnputil_dated_version(value: &str) -> Option<(String, DriverVersion)> {
    match value.split_whitespace().collect::<Vec<_>>().as_slice() {
        [date, ver] if looks_like_date(date) => {
            Some(((*date).to_string(), parse_driver_version(ver)?))
        }
        _ => None,
    }
}

fn parse_pnputil_date_and_version(value: &str) -> Option<(Option<String>, DriverVersion)> {
    if let Some((date, ver)) = parse_pnputil_dated_version(value) {
        return Some((Some(date), ver));
    }
    match value.split_whitespace().collect::<Vec<_>>().as_slice() {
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
    let t = value.trim();
    !t.is_empty() && !t.contains(['\\', '/', ' ', '\t']) && t.to_ascii_lowercase().ends_with(".inf")
}

/// Parse `pnputil.exe /enum-drivers` text (any locale) or XML; `None` if unreadable.
pub fn parse_pnputil_enum_drivers(stdout: &str) -> Option<Vec<OemDriverPackage>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("<Driver") && trimmed.contains("<PublishedName>") {
        let xml_pkgs = parse_pnputil_xml(trimmed);
        return (!xml_pkgs.is_empty()).then_some(xml_pkgs);
    }

    // Group lines starting at each `oem<digits>.inf` value (language-neutral delimiter).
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
        let (key, val) = (key.trim().to_string(), val.trim().to_string());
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
        let is_empty_msg = lower.contains("no third-party")
            || lower.contains("no driver packages")
            || lower.contains("keine drittanbieter")
            || lower.contains("keine treiberpakete");
        return is_empty_msg.then(Vec::new);
    }

    let packages: Vec<OemDriverPackage> = blocks
        .iter()
        .filter_map(|b| parse_pnputil_block(b))
        .collect();
    (!packages.is_empty()).then_some(packages)
}

fn parse_pnputil_block(fields: &[(String, String)]) -> Option<OemDriverPackage> {
    let (mut published_name, mut original_name, mut provider, mut class_name) =
        (None, None, None, None);
    let (mut class_guid, mut extension_id, mut driver_date) = (None, None, None);
    let (mut version, mut undated_fallback) = (None, None);
    let (mut original_idx, mut class_guid_idx) = (None, None);

    for (idx, (key, val)) in fields.iter().enumerate() {
        let key_lower = key.to_lowercase();
        if published_name.is_none() && is_valid_oem_inf(val) {
            published_name = Some(val.to_ascii_lowercase());
        } else if key_lower.contains("extension id") || key_lower.contains("erweiterungs-id") {
            if let Some(guid) = normalize_braced_guid(val) {
                extension_id = Some(guid);
            }
        } else if let Some(guid) = normalize_braced_guid(val) {
            if key_lower.contains("class guid")
                || key_lower.contains("klassen-guid")
                || class_guid.is_none()
            {
                class_guid = Some(guid);
                class_guid_idx = Some(idx);
            } else if extension_id.is_none() {
                extension_id = Some(guid);
            }
        } else if is_class_or_whcp_version_key(&key_lower) {
            continue;
        } else if is_driver_version_key(&key_lower) {
            if let Some((date, ver)) = parse_pnputil_date_and_version(val) {
                driver_date = date;
                version = Some(ver);
            }
        } else if version.is_none()
            && let Some((date, ver)) = parse_pnputil_dated_version(val)
        {
            driver_date = Some(date);
            version = Some(ver);
        } else if version.is_none()
            && undated_fallback.is_none()
            && let Some(ver) = parse_four_part_driver_version(val)
        {
            undated_fallback = Some(ver);
        } else if original_name.is_none() && looks_like_inf_filename(val) && !is_valid_oem_inf(val)
        {
            original_name = Some(val.to_ascii_lowercase());
            original_idx = Some(idx);
        } else if (key_lower.contains("provider") || key_lower.contains("anbieter"))
            && !val.is_empty()
        {
            provider = Some(val.clone());
        } else if (key_lower.contains("class name") || key_lower.contains("klassenname"))
            && !val.is_empty()
        {
            class_name = Some(val.clone());
        }
    }

    // Positional fallbacks for canonical pnputil field order in unknown locales.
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
        version: version.or(undated_fallback)?,
    })
}

fn xml_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let rest = &block[block.find(&open)? + open.len()..];
    Some(rest[..rest.find(&format!("</{tag}>"))?].trim())
}

fn parse_pnputil_xml(xml: &str) -> Vec<OemDriverPackage> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Driver") {
        let body = &rest[start..];
        let Some(end) = body.find("</Driver>") else {
            break;
        };
        let tag = |t| xml_tag_text(&body[..end], t);
        if let (
            Some(published_name),
            Some(original_name),
            Some(provider),
            Some(class_guid),
            Some((driver_date, version)),
        ) = (
            tag("PublishedName")
                .filter(|v| is_valid_oem_inf(v))
                .map(str::to_ascii_lowercase),
            tag("OriginalName")
                .filter(|v| looks_like_inf_filename(v) && !is_valid_oem_inf(v))
                .map(str::to_ascii_lowercase),
            tag("ProviderName")
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned),
            tag("ClassGuid").and_then(normalize_braced_guid),
            tag("DriverVersion").and_then(parse_pnputil_date_and_version),
        ) {
            out.push(OemDriverPackage {
                published_name,
                original_name,
                provider,
                class_name: tag("ClassName")
                    .filter(|v| !v.is_empty())
                    .map(ToOwned::to_owned),
                class_guid,
                extension_id: tag("ExtensionId").and_then(normalize_braced_guid),
                driver_date,
                version,
            });
        }
        rest = &body[end + "</Driver>".len()..];
    }
    out
}

pub fn parse_bound_drivers(stdout: &str) -> Vec<BoundPnpDriver> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(5, '|').map(str::trim);
            let inf_name = fields.next()?.to_ascii_lowercase();
            if !looks_like_inf_filename(&inf_name) {
                return None;
            }
            Some(BoundPnpDriver {
                inf_name,
                provider: fields.next().unwrap_or("").to_string(),
                class_guid: fields
                    .next()
                    .and_then(normalize_braced_guid)
                    .unwrap_or_default(),
                version: fields.next().and_then(parse_driver_version),
                device_id: fields.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// Only flag unbound OEM packages strictly older than an actively bound match
/// with identical `(provider, class_guid, original_name, extension_id)`.
pub fn find_superseded_drivers(
    packages: &[OemDriverPackage],
    bound_drivers: &[BoundPnpDriver],
    size_by_published: &HashMap<String, u64>,
) -> Vec<SupersededDriver> {
    let bound_infs: HashSet<String> = bound_drivers
        .iter()
        .map(|d| d.inf_name.to_ascii_lowercase())
        .collect();
    let family_key = |pkg: &OemDriverPackage| {
        (
            pkg.provider.trim().to_ascii_lowercase(),
            pkg.class_guid.to_ascii_lowercase(),
            pkg.original_name.to_ascii_lowercase(),
            pkg.extension_id.clone(),
        )
    };

    let mut highest_bound: HashMap<_, (DriverVersion, String)> = HashMap::new();
    for pkg in packages
        .iter()
        .filter(|p| bound_infs.contains(&p.published_name))
    {
        highest_bound
            .entry(family_key(pkg))
            .and_modify(|e| {
                if pkg.version > e.0 {
                    *e = (pkg.version, pkg.published_name.clone());
                }
            })
            .or_insert_with(|| (pkg.version, pkg.published_name.clone()));
    }

    let mut superseded: Vec<SupersededDriver> = packages
        .iter()
        .filter(|p| is_valid_oem_inf(&p.published_name) && !bound_infs.contains(&p.published_name))
        .filter_map(|pkg| {
            let (bound_ver, bound_inf) = highest_bound.get(&family_key(pkg))?;
            (pkg.version < *bound_ver).then(|| SupersededDriver {
                package: pkg.clone(),
                superseded_by_inf: bound_inf.clone(),
                superseded_by_version: *bound_ver,
                size_bytes: size_by_published
                    .get(&pkg.published_name)
                    .copied()
                    .unwrap_or(0),
            })
        })
        .collect();
    superseded.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.package.published_name.cmp(&b.package.published_name))
    });
    superseded
}

pub fn parse_inf_driver_ver(inf_text: &str) -> Option<(Option<String>, DriverVersion)> {
    for raw_line in inf_text.lines() {
        let Some((lhs, rhs)) = raw_line
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .split_once('=')
        else {
            continue;
        };
        if !lhs.trim().eq_ignore_ascii_case("driverver") {
            continue;
        }
        let mut parts = rhs.split(',').map(str::trim);
        let first = parts.next()?;
        if let Some(ver_part) = parts.next() {
            if let Some(ver) = parse_driver_version(ver_part) {
                return Some((looks_like_date(first).then(|| first.to_string()), ver));
            }
        } else if let Some(ver) = parse_driver_version(first) {
            return Some((None, ver));
        }
    }
    None
}

fn read_inf_text_no_follow(path: &Path) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let mut bytes = Vec::new();
    open_no_follow(path, &mut opts)
        .ok()?
        .take(MAX_INF_READ_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let decode = |f: fn([u8; 2]) -> u16| {
        String::from_utf16_lossy(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(f)
                .collect::<Vec<_>>(),
        )
    };
    Some(if bytes.starts_with(&[0xFF, 0xFE]) {
        decode(u16::from_le_bytes)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        decode(u16::from_be_bytes)
    } else {
        String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes))
            .into_owned()
    })
}

/// Measure `FileRepository` folders matching `packages` without following links.
pub fn measure_driver_packages_in_repo(
    repo_dir: &Path,
    packages: &[OemDriverPackage],
) -> HashMap<String, u64> {
    let mut sizes = HashMap::new();
    if packages.is_empty() || repo_dir.as_os_str().is_empty() || !reached_without_link(repo_dir) {
        return sizes;
    }
    let wanted: HashSet<&str> = packages.iter().map(|p| p.original_name.as_str()).collect();
    let Ok(entries) = std::fs::read_dir(repo_dir) else {
        return sizes;
    };
    type DriverFolderSizes = HashMap<(String, DriverVersion), Vec<(Option<String>, u64)>>;
    let mut folder_sizes: DriverFolderSizes = HashMap::new();
    for entry in entries.flatten() {
        let folder = entry.path();
        let Ok(meta) = folder.symlink_metadata() else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some(&orig_name) = wanted
            .iter()
            .find(|orig| dir_name.starts_with(&format!("{orig}_")))
        else {
            continue;
        };
        let Some(inf_text) = read_inf_text_no_follow(&folder.join(orig_name)) else {
            continue;
        };
        let Some((date, ver)) = parse_inf_driver_ver(&inf_text) else {
            continue;
        };
        folder_sizes
            .entry((orig_name.to_string(), ver))
            .or_default()
            .push((date, dir_stats_recursive(&folder).bytes));
    }
    // Consume each matched folder once so sizes are never double-counted.
    for pkg in packages {
        if let Some(cands) = folder_sizes.get_mut(&(pkg.original_name.clone(), pkg.version)) {
            let pick = pkg
                .driver_date
                .as_deref()
                .and_then(|d| cands.iter().position(|(cd, _)| cd.as_deref() == Some(d)))
                .or_else(|| (!cands.is_empty()).then_some(0));
            if let Some(idx) = pick {
                sizes.insert(pkg.published_name.clone(), cands.remove(idx).1);
            }
        }
    }
    sizes
}

pub fn driver_store_finding(
    module_id: &str,
    superseded: &[SupersededDriver],
    min_bytes: u64,
) -> Option<Issue> {
    let total_bytes: u64 = superseded
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    if superseded.is_empty() || total_bytes < min_bytes {
        return None;
    }
    let count = superseded.len();
    let total_fmt = format_bytes(total_bytes);
    let details = superseded
        .iter()
        .map(|item| {
            format!(
                "{} ({}, {}, {}, v{}) -> superseded by {} (v{}) [{}]",
                item.package.published_name,
                item.package.original_name,
                item.package.provider,
                item.package
                    .class_name
                    .as_deref()
                    .unwrap_or(&item.package.class_guid),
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
            format!("Superseded Driver Store packages ({total_fmt} across {count} old OEM package(s))"),
            "System & Cache Cleaner",
            Severity::Info,
            RiskScore::High,
            format!("The Windows Driver Store holds {count} older third-party driver package(s) ({total_fmt}) that have been superseded by newer versions actively bound to your hardware. Removing them frees disk space; rolling back to those older driver versions in Device Manager will require downloading them again. Actively bound drivers and unbound device families are never touched."),
            details,
            format!("Remove {count} superseded OEM driver package(s) safely via pnputil /delete-driver (without /force)"),
            steps,
        )
        .with_reclaimable_bytes(total_bytes)
        .with_deletes_files(true)
        .with_pace(RepairPace::Quick)
        .with_repair_phase(RepairPhase::StorageAndCleanup),
    )
}

/// Raw `oem<digits>.inf` scan so read-back catches targets in malformed blocks.
pub fn extract_all_oem_infs_raw(stdout: &str) -> HashSet<String> {
    let mut found = HashSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((_, rhs)) = trimmed.split_once(':')
            && is_valid_oem_inf(rhs)
        {
            found.insert(rhs.trim().to_ascii_lowercase());
        }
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
        .find(|l| !l.trim().is_empty())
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

async fn query_remaining_oem_infs_raw(
    runner: &Arc<dyn CommandRunner>,
    dbg: &DebugTrace,
) -> Result<HashSet<String>, String> {
    let stdout = run_pnputil_enum_drivers(runner, dbg).await?;
    let raw_infs = extract_all_oem_infs_raw(&stdout);
    if !raw_infs.is_empty()
        || matches!(parse_pnputil_enum_drivers(&stdout), Some(e) if e.is_empty())
    {
        Ok(raw_infs)
    } else {
        Err("pnputil /enum-drivers read-back output could not be verified".to_string())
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

async fn find_and_size_superseded_drivers(
    packages: &[OemDriverPackage],
    bound: &[BoundPnpDriver],
    repo_dir: Option<PathBuf>,
    measurer: Option<PackageSizeMeasurer>,
) -> Vec<SupersededDriver> {
    let candidates = find_superseded_drivers(packages, bound, &HashMap::new());
    if candidates.is_empty() {
        return Vec::new();
    }
    let candidate_pkgs: Vec<OemDriverPackage> = candidates.into_iter().map(|c| c.package).collect();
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

pub async fn fix_driver_store(
    runner: &Arc<dyn CommandRunner>,
    sys_root: &Path,
    dbg: &DebugTrace,
) -> Result<Repaired, String> {
    fix_driver_store_with_seam(runner, discover_driver_store_repo(sys_root), None, dbg).await
}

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
        .map_err(|e| format!("Cannot clean Driver Store: {e}"))?;
    let bound = query_bound_drivers(runner, dbg)
        .await
        .map_err(|e| format!("Cannot verify active PnP driver bindings before cleanup: {e}"))?;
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
        // SAFETY: strictly never pass `/force`.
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

    let remaining_infs = query_remaining_oem_infs_raw(runner, dbg)
        .await
        .map_err(|err| {
            format!("pnputil /delete-driver finished, but read-back verification failed: {err}")
        })?;

    let (mut confirmed_removed, mut still_present) = (Vec::new(), Vec::new());
    for item in &targets {
        let inf = &item.package.published_name;
        if remaining_infs.contains(inf) {
            still_present.push(
                delete_errors
                    .get(inf)
                    .map(|e| format!("{inf} ({e})"))
                    .unwrap_or_else(|| format!("{inf} (still listed by pnputil after deletion)")),
            );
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
        Err(format!(
            "Failed to remove superseded driver package(s) without /force: {}",
            still_present.join("; ")
        ))
    } else {
        Err(format!(
            "Partially cleaned Driver Store: removed {} package(s) ({}), but {} package(s) could not be removed without /force: {}",
            confirmed_removed.len(),
            removed_names.join(", "),
            still_present.len(),
            still_present.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::MockCommandRunner;
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;

    const EXT: &str = "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}";
    const PNP_EN: &str = "Published Name: oem12.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\nClass GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\nDriver Version: 03/15/2026 32.0.15.6636\n\nPublished Name: oem4.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\nClass GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\nDriver Version: 08/12/2025 32.0.15.6081\n";
    const PNP_AFTER: &str = "Published Name: oem12.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\nClass GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\nDriver Version: 03/15/2026 32.0.15.6636\n";
    const BOUND: &str =
        "oem12.inf|NVIDIA|{4d36e968-e325-11ce-bfc1-08002be10318}|32.0.15.6636|PCI\\1\n";

    fn pnp_runner(pnp: &str, bound: &str) -> Arc<MockCommandRunner> {
        let r = Arc::new(MockCommandRunner::new());
        r.add_response("pnputil.exe /enum-drivers", CmdOutput::ok(pnp));
        r.add_response("Win32_PnPSignedDriver", CmdOutput::ok(bound));
        r
    }

    #[test]
    fn parses_locales_safety_rules_and_real_fixtures() {
        let de = "Veröffentlichter Name: oem12.inf\nOriginalname: nv_dispig.inf\nAnbietername: NVIDIA\nKlassen-GUID: {4d36e968-e325-11ce-bfc1-08002be10318}\nTreiberversion: 03/15/2026 32.0.15.6636\n";
        let xml = "<Drivers><Driver><PublishedName>oem99.inf</PublishedName><OriginalName>netwtw08.inf</OriginalName><ProviderName>Intel</ProviderName><ClassGuid>{4d36e972-e325-11ce-bfc1-08002be10318}</ClassGuid><DriverVersion>01/05/2026 23.10.0.8</DriverVersion></Driver></Drivers>";
        let pkgs = parse_pnputil_enum_drivers(PNP_EN).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(
            parse_pnputil_enum_drivers(de).unwrap()[0].published_name,
            "oem12.inf"
        );
        assert_eq!(
            parse_pnputil_enum_drivers(xml).unwrap()[0].published_name,
            "oem99.inf"
        );
        assert!(
            parse_pnputil_enum_drivers("Published Name: oem1.inf\nClass Version: 4.0\n").is_none()
        );

        let bound = parse_bound_drivers(BOUND);
        let sup = find_superseded_drivers(
            &pkgs,
            &bound,
            &HashMap::from([("oem4.inf".into(), 650 << 20)]),
        );
        assert_eq!(sup.len(), 1);
        assert_eq!(sup[0].package.published_name, "oem4.inf");
        assert!(
            is_valid_oem_inf("oem4.inf")
                && !is_valid_oem_inf("display.inf")
                && !is_valid_oem_inf("oem4.inf /force")
        );

        let (mut p1, mut p2) = (pkgs[0].clone(), pkgs[1].clone());
        p1.class_guid = EXT.into();
        p1.extension_id = Some("{1}".into());
        p2.class_guid = EXT.into();
        p2.extension_id = Some("{2}".into());
        let eb = [BoundPnpDriver {
            inf_name: p1.published_name.clone(),
            provider: "NVIDIA".into(),
            class_guid: EXT.into(),
            version: Some(p1.version),
            device_id: "PCI\\T".into(),
        }];
        assert!(find_superseded_drivers(&[p1, p2], &eb, &HashMap::new()).is_empty());

        let tmp = TempDir::new("ds_repo");
        let repo = tmp.create_dir("DriverStore/FileRepository");
        let d = repo.join("nv_dispig.inf_amd64_1111");
        std::fs::create_dir_all(&d).unwrap();
        let mut u16 = vec![0xFFu8, 0xFEu8];
        "[Version]\r\nDriverVer=08/12/2025,32.0.15.6081\r\n"
            .encode_utf16()
            .for_each(|u| u16.extend_from_slice(&u.to_le_bytes()));
        std::fs::write(d.join("nv_dispig.inf"), u16).unwrap();
        assert_eq!(
            measure_driver_packages_in_repo(&repo, &[pkgs[1].clone()])
                .get("oem4.inf")
                .copied(),
            Some(dir_stats_recursive(&d).bytes)
        );

        let pnp_text = decode_output_in(
            include_bytes!("../../../tests/fixtures/console/pnputil_enum_drivers_de.bin"),
            CodePage::of("pnputil.exe"),
        );
        let parsed = parse_pnputil_enum_drivers(&pnp_text).unwrap();
        assert_eq!(parsed.len(), extract_all_oem_infs_raw(&pnp_text).len());
        let rb = parse_bound_drivers(&decode_output_in(
            include_bytes!("../../../tests/fixtures/console/powershell_pnp_signed_drivers.bin"),
            CodePage::of("powershell"),
        ));
        assert!(
            rb.len() >= 100
                && find_superseded_drivers(&parsed, &rb, &HashMap::new())
                    .iter()
                    .all(|i| !rb.iter().any(|b| b.inf_name == i.package.published_name))
        );
    }

    #[tokio::test]
    async fn scan_and_fix_no_force_readback() {
        let rc: Arc<dyn CommandRunner> = pnp_runner(PNP_EN, BOUND);
        let sz: PackageSizeMeasurer = Arc::new(|ps| {
            ps.iter()
                .map(|p| (p.published_name.clone(), 450 << 20))
                .collect()
        });
        let trace = DebugTrace::disabled();
        let i = scan_driver_store_with_seam(
            &rc,
            "system_cleaner",
            None,
            MIN_REPORTABLE_DRIVER_STORE_BYTES,
            Some(sz),
            &trace,
        )
        .await
        .issue
        .unwrap();
        assert_eq!(
            (i.id.as_str(), i.risk_score, i.is_selected),
            (ISSUE_ID, RiskScore::High, false)
        );

        let r = pnp_runner(PNP_EN, BOUND);
        r.add_response("pnputil.exe /delete-driver oem4.inf", CmdOutput::ok("ok"));
        r.add_response_after(
            "/delete-driver oem4.inf",
            "pnputil.exe /enum-drivers",
            CmdOutput::ok(PNP_AFTER),
        );
        let c: Arc<dyn CommandRunner> = r.clone();
        assert!(matches!(
            fix_driver_store_with_seam(&c, None, None, &trace)
                .await
                .unwrap(),
            Repaired::Changed(_)
        ));
        assert!(
            !r.executed()
                .iter()
                .any(|x| x.to_ascii_lowercase().contains("/force"))
        );

        let rs = pnp_runner(PNP_EN, BOUND);
        rs.add_response("pnputil.exe /delete-driver oem4.inf", CmdOutput::ok("ok"));
        assert!(
            fix_driver_store_with_seam(&(rs as Arc<dyn CommandRunner>), None, None, &trace)
                .await
                .is_err()
        );
    }
}
