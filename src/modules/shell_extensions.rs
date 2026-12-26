//! Detects and blocks Explorer crashes caused by third-party shell extensions (Application Error 1000).

use crate::engine::issue::{BY_HAND, Issue, RepairPace, RiskScore, Severity};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, ps_single_quoted, windows_root};
use crate::utils::event_xml::{EventRecord, event_query, read_events};
use crate::utils::registry::{
    self, BackupSpec, RegData, RegKeyValues, RegView, SafeRegistry, SetValueOp,
};
pub use crate::utils::registry::{
    SHELL_EXTENSIONS_BLOCKED_KEY as BLOCKED_KEY,
    SHELL_EXTENSIONS_BLOCKED_PREFIX as BLOCKED_BY_WINMEDIC,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

pub(crate) const APP_ERROR_PROVIDER: &str = "Application Error";
const CRASH_DAYS: u64 = 30;
const MIN_CRASHES: usize = 2;
pub const ID_PREFIX: &str = "crash_shellext_";

const MACHINE_WIDE_VARIABLES: &[&str] = &[
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

pub(crate) fn app_crashes_query_for_days(days: u64) -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{APP_ERROR_PROVIDER}'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {}]",
            days * 86_400_000
        ),
        300,
    )
}

pub fn app_crashes_query() -> Vec<String> {
    app_crashes_query_for_days(CRASH_DAYS)
}

pub(crate) async fn query_app_crash_events(
    runner: &dyn CommandRunner,
    days: u64,
) -> Result<Vec<EventRecord>, String> {
    let query = app_crashes_query_for_days(days);
    let args: Vec<&str> = query.iter().map(String::as_str).collect();
    read_events(
        runner
            .run("wevtutil.exe", &args, Duration::from_secs(20))
            .await,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellExtCrash {
    pub module_path: String,
    pub crashes: usize,
    pub versions: Vec<String>,
}

impl ShellExtCrash {
    pub fn file_name(&self) -> &str {
        file_name(&self.module_path)
    }

    pub fn crashes_of(&self, version: &str) -> usize {
        crashes_of_version(&self.versions, version)
    }

    pub fn issue_id(&self) -> String {
        let slug: String = self
            .file_name()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let digest = Sha256::digest(self.module_path.to_lowercase().as_bytes());
        let short_hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        format!("{ID_PREFIX}{slug}_{short_hash}")
    }
}

pub(crate) fn file_name(path: &str) -> &str {
    path.trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
}

pub(crate) fn is_rooted_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\"
}

pub(crate) fn crashes_of_version(versions: &[String], version: &str) -> usize {
    let expected = version.trim();
    versions.iter().filter(|v| v.trim() == expected).count()
}

pub(crate) fn format_vendor_label(company: &str, product: &str) -> Option<String> {
    let (company, product) = (company.trim(), product.trim());
    if product.is_empty() {
        return (!company.is_empty()).then(|| company.to_string());
    }
    Some(if company.is_empty() || product.contains(company) {
        product.to_string()
    } else {
        format!("{product} ({company})")
    })
}

pub fn shell_extension_crashes(events: &[EventRecord], windows_dir: &str) -> Vec<ShellExtCrash> {
    let windows = format!(
        "{}\\",
        windows_dir.trim_end_matches('\\').to_ascii_lowercase()
    );
    let mut found: Vec<ShellExtCrash> = Vec::new();
    for crash in events
        .iter()
        .filter(|e| e.provider == APP_ERROR_PROVIDER && e.event_id == 1000)
        .filter_map(EventRecord::app_crash)
        .filter(|c| c.app.eq_ignore_ascii_case("explorer.exe"))
    {
        let Some(path) = crash.module_path.map(str::trim) else {
            continue;
        };
        // Require a rooted drive path so bare WER names cannot bypass the Windows filter.
        if !is_rooted_drive_path(path) || path.to_ascii_lowercase().starts_with(&windows) {
            continue;
        }
        match found
            .iter_mut()
            .find(|c| c.module_path.eq_ignore_ascii_case(path))
        {
            Some(known) => {
                known.crashes += 1;
                known.versions.push(crash.module_version.to_string());
            }
            None => found.push(ShellExtCrash {
                module_path: path.to_string(),
                crashes: 1,
                versions: vec![crash.module_version.to_string()],
            }),
        }
    }
    found.retain(|c| c.crashes >= MIN_CRASHES);
    found
}

fn version_info_script(path: &str) -> String {
    format!(
        "$v = (Get-Item -LiteralPath {} -ErrorAction Stop).VersionInfo; '{{0}}|{{1}}|{{2}}.{{3}}.{{4}}.{{5}}' -f $v.CompanyName, $v.ProductName, $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart",
        ps_single_quoted(path)
    )
}

pub fn file_version(version_info: &str) -> Option<String> {
    let line = version_info.lines().find(|l| l.contains('|'))?;
    let version = line.rsplit('|').next()?.trim();
    let numeric = version.split('.').all(|n| n.parse::<u32>().is_ok());
    (line.matches('|').count() >= 2 && numeric && version != "0.0.0.0").then(|| version.to_string())
}

pub fn program_name(version_info: &str) -> Option<String> {
    let line = version_info.lines().find(|l| l.contains('|'))?;
    let mut fields = line.splitn(3, '|');
    format_vendor_label(fields.next()?, fields.next()?)
}

async fn program_of(runner: &dyn CommandRunner, path: &str) -> (String, Option<String>) {
    let info = match runner
        .run_powershell(&version_info_script(path), Duration::from_secs(15))
        .await
    {
        Ok(out) if out.success => out.stdout,
        _ => String::new(),
    };
    let program = program_name(&info).unwrap_or_else(|| {
        Path::new(path)
            .parent()
            .and_then(Path::file_name)
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| "an unknown program".to_string())
    });
    (program, file_version(&info))
}

fn finding(module_id: &str, crash: &ShellExtCrash, program: &str, backing_up: bool) -> Issue {
    let block_step = if backing_up {
        format!("Block the add-on under {BLOCKED_KEY} (after a registry backup)")
    } else {
        format!("Block the add-on under {BLOCKED_KEY}")
    };
    let mut issue = Issue::new(
        crash.issue_id(),
        module_id,
        format!("Explorer keeps crashing in {}, an add-on of {program}", crash.file_name()),
        "Hardware & Stability",
        Severity::Warning,
        RiskScore::Medium,
        format!(
            "Explorer crashed {} times in the last {CRASH_DAYS} days inside {}, an add-on of {program}: the taskbar and open folders disappear and come back. Updating or uninstalling {program} fixes it. Blocking the add-on stops the crashes without uninstalling; its menu entries disappear.",
            crash.crashes,
            crash.file_name()
        ),
        format!("Application Error 1000, AppName explorer.exe\nModulePath: {}\nCrashes: {}", crash.module_path, crash.crashes),
        format!("Update or uninstall {program}, or block its Explorer add-on"),
        vec![
            format!("{BY_HAND}Update or uninstall {program}: Settings -> Apps -> Installed apps"),
            block_step,
            format!("{BY_HAND}Sign out or restart for Explorer to leave it out"),
        ],
    )
    .with_pace(RepairPace::Quick)
    .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
    .with_fix_kind("crash_shellext");
    issue.is_selected = false;
    issue
}

async fn crashes(
    runner: &dyn CommandRunner,
    windows_dir: &str,
) -> Result<Vec<ShellExtCrash>, String> {
    let events = query_app_crash_events(runner, CRASH_DAYS).await?;
    Ok(shell_extension_crashes(&events, windows_dir))
}

pub async fn findings(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    module_id: &str,
    windows_dir: &str,
    backing_up: bool,
) -> Result<Vec<Issue>, String> {
    let mut issues = Vec::new();
    for crash in crashes(runner, windows_dir).await? {
        if left_to_block(reg, &crash.module_path)
            .await
            .is_ok_and(|l| l.is_empty())
        {
            continue;
        }
        let (program, installed) = program_of(runner, &crash.module_path).await;
        // Ignore old crashes when the DLL has already been updated to a newer version.
        if installed.is_some_and(|v| crash.crashes_of(&v) < MIN_CRASHES) {
            continue;
        }
        issues.push(finding(module_id, &crash, &program, backing_up));
    }
    Ok(issues)
}

/// Expands machine-wide `%VAR%` references; returns `None` for per-user or unknown vars.
fn expand_variables(path: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let var = &after[..end];
        if var.eq_ignore_ascii_case("SystemRoot") || var.eq_ignore_ascii_case("windir") {
            out.push_str(&windows_root().to_string_lossy());
        } else if MACHINE_WIDE_VARIABLES
            .iter()
            .any(|n| n.eq_ignore_ascii_case(var))
        {
            out.push_str(&std::env::var(var).ok()?);
        } else {
            return None;
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(prefix) = raw.get(..8)
        && prefix.eq_ignore_ascii_case(r"\\?\UNC\")
    {
        return format!(r"\\{}", &raw[8..]);
    }
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        let b = rest.as_bytes();
        if b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/')
        {
            return rest.to_string();
        }
    }
    raw.to_string()
}

fn normalize_module_path(raw: &str) -> String {
    strip_verbatim_prefix(raw.trim().trim_matches('"')).replace('/', "\\")
}

fn segment_matches_mangled(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let (mut ca, mut cb) = (a.chars(), b.chars());
    loop {
        match (ca.next(), cb.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                // `?` only stands in for an unmappable non-ASCII character.
                let ok = match (x, y) {
                    ('?', '?') => true,
                    ('?', c) | (c, '?') => !c.is_ascii(),
                    _ => x.to_lowercase().eq(y.to_lowercase()),
                };
                if !ok {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Bounded segment-wise match for `?`-mangled paths; never degrades to bare filename matching.
fn matches_mangled_path(a: &str, b: &str) -> bool {
    if [a, b]
        .iter()
        .any(|p| p.starts_with(r"\\?\") || p.starts_with(r"\\.\"))
        || !is_rooted_drive_path(a)
        || !is_rooted_drive_path(b)
        || !a.as_bytes()[0].eq_ignore_ascii_case(&b.as_bytes()[0])
    {
        return false;
    }
    let (sa, sb): (Vec<&str>, Vec<&str>) = (a.split('\\').collect(), b.split('\\').collect());
    if sa.len() != sb.len()
        || sa.len() < 2
        || [sa.last(), sb.last()]
            .iter()
            .any(|s| s.is_some_and(|l| l.chars().all(|c| c == '?')))
    {
        return false;
    }
    sa.iter()
        .zip(sb.iter())
        .all(|(x, y)| segment_matches_mangled(x, y))
}

fn names_module(data: &str, module_path: &str) -> bool {
    let data = data.trim().trim_matches('"');
    let module_path = normalize_module_path(module_path);
    // Reject bare filenames so core COM DLLs in System32 are never matched.
    if !data.contains('\\') || !module_path.contains('\\') {
        return false;
    }
    let Some(expanded) = expand_variables(data) else {
        if let Some((_, rest)) = data.split_once('%').and_then(|(_, r)| r.split_once('%'))
            && rest.starts_with('\\')
            && rest[1..].contains('\\')
        {
            return module_path
                .to_lowercase()
                .ends_with(&rest.replace('/', "\\").to_lowercase());
        }
        return false;
    };
    let registered = normalize_module_path(&expanded);
    if registered.contains('?') || module_path.contains('?') {
        return matches_mangled_path(&registered, &module_path);
    }
    registered.to_lowercase() == module_path.to_lowercase()
        || matches!((std::fs::canonicalize(&registered), std::fs::canonicalize(&module_path)), (Ok(a), Ok(b)) if a == b)
}

fn normalized_registered_identity(data: &str) -> String {
    let trimmed = data.trim().trim_matches('"');
    match expand_variables(trimmed) {
        Some(expanded) => normalize_module_path(&expanded).to_lowercase(),
        None => trimmed.replace('/', "\\").to_lowercase(),
    }
}

/// Filters matching CLSIDs; fails closed when `?`-mangled paths match multiple distinct DLLs.
pub(crate) fn clsids_from_pairs(entries: &[(String, String)], module_path: &str) -> Vec<String> {
    let matched: Vec<(&str, String)> = entries
        .iter()
        .filter(|(clsid, data)| clsid.starts_with('{') && names_module(data, module_path))
        .map(|(clsid, data)| (clsid.as_str(), normalized_registered_identity(data)))
        .collect();
    if normalize_module_path(module_path).contains('?')
        && let Some((_, first)) = matched.first()
        && matched.iter().any(|(_, path)| path != first)
    {
        return Vec::new();
    }
    let mut clsids: Vec<String> = matched.into_iter().map(|(c, _)| c.to_string()).collect();
    clsids.sort_unstable_by_key(|c| c.to_ascii_uppercase());
    clsids.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    clsids
}

pub fn clsids_of(keys: &[RegKeyValues], module_path: &str) -> Vec<String> {
    let mut pairs = Vec::new();
    for key in keys {
        if !key.key.to_ascii_lowercase().ends_with("\\inprocserver32") {
            continue;
        }
        let mut parts = key.key.rsplit('\\');
        parts.next();
        let Some(clsid) = parts.next().filter(|c| c.starts_with('{')) else {
            continue;
        };
        pairs.extend(
            key.values
                .iter()
                .map(|v| (clsid.to_string(), v.data.clone())),
        );
    }
    clsids_from_pairs(&pairs, module_path)
}

async fn registered_clsids(reg: &SafeRegistry, module_path: &str) -> Result<Vec<String>, String> {
    let pairs = reg
        .find_clsid_inproc_servers(file_name(module_path))
        .await
        .map_err(|e| e.to_string())?;
    Ok(clsids_from_pairs(&pairs, module_path))
}

async fn not_blocked_with_key_state(
    reg: &SafeRegistry,
    clsids: &[String],
) -> Result<(bool, Vec<String>), String> {
    let query = reg
        .query_key(BLOCKED_KEY, RegView::Default, false)
        .await
        .map_err(|e| e.to_string())?;
    let key_existed = query.is_some();
    let blocked = query.unwrap_or_default();
    let to_block = clsids
        .iter()
        .filter(|c| registry::find(&blocked, BLOCKED_KEY, c).is_none())
        .cloned()
        .collect();
    Ok((key_existed, to_block))
}

async fn left_to_block(reg: &SafeRegistry, module_path: &str) -> Result<Vec<String>, String> {
    let clsids = registered_clsids(reg, module_path).await?;
    if clsids.is_empty() {
        return Ok(clsids);
    }
    Ok(not_blocked_with_key_state(reg, &clsids).await?.1)
}

pub async fn block(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    issue_id: &str,
    windows_dir: &str,
    backup_dir: Option<&Path>,
) -> Result<String, String> {
    let Some(crash) = crashes(runner, windows_dir)
        .await?
        .into_iter()
        .find(|c| c.issue_id() == issue_id)
    else {
        return Err(
            "Explorer no longer keeps crashing in that module - nothing was changed.".to_string(),
        );
    };
    let dll = crash.file_name().to_string();
    let (_, installed) = program_of(runner, &crash.module_path).await;
    if let Some(version) = installed
        && crash.crashes_of(&version) < MIN_CRASHES
    {
        return Err(format!(
            "{dll} has been updated since those crashes (installed version {version}) - nothing was changed."
        ));
    }
    let clsids = registered_clsids(reg, &crash.module_path).await?;
    if clsids.is_empty() {
        return Err(format!(
            "{dll} is not registered as an Explorer add-on under any CLSID, so there is nothing to block. Update or uninstall the program it belongs to."
        ));
    }
    let (blocked_key_existed, to_block) = not_blocked_with_key_state(reg, &clsids).await?;
    if to_block.is_empty() {
        return Err(format!(
            "{dll} is blocked already - nothing was changed. Sign out or restart for Explorer to leave it out."
        ));
    }
    let ops: Vec<SetValueOp> = to_block
        .iter()
        .map(|clsid| {
            SetValueOp::named(
                BLOCKED_KEY,
                clsid,
                RegData::Sz(format!("{BLOCKED_BY_WINMEDIC}{dll}")),
                RegView::Default,
            )
        })
        .collect();
    match backup_dir {
        Some(dir) if blocked_key_existed => {
            let safe = reg
                .clone()
                .with_backup_dir(dir.to_path_buf())
                .with_auto_backup(true);
            let backups = [BackupSpec::key(
                BLOCKED_KEY,
                RegView::Default,
                format!("Before blocking {dll}"),
            )];
            safe.set_values_verified(&ops, &backups)
                .await
                .map_err(|e| e.to_string())?;
        }
        Some(dir) => {
            // Anchor an absent-key record before creating Blocked so Undo can clean it up.
            let (dir_owned, added, desc) = (
                dir.to_path_buf(),
                to_block.clone(),
                format!("Before blocking {dll}"),
            );
            tokio::task::spawn_blocking(move || {
                RegBackupManager::with_dir(dir_owned).record_absent_key_backup(BLOCKED_KEY, &added, Some(BLOCKED_BY_WINMEDIC), &desc)
            })
            .await
            .map_err(|e| format!("Absent-key backup task failed: {e}"))?
            .map_err(|e| format!("Aborted: the registry backup of '{BLOCKED_KEY}' failed ({e}). Nothing was changed."))?;
            reg.clone()
                .with_auto_backup(false)
                .set_values_verified(&ops, &[])
                .await
                .map_err(|e| e.to_string())?;
        }
        None => {
            reg.clone()
                .with_auto_backup(false)
                .set_values_verified(&ops, &[])
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(format!(
        "Blocked {} Explorer add-on(s) of {dll}: {}. Sign out or restart for Explorer to leave it out. To undo, delete these values under {BLOCKED_KEY}.",
        to_block.len(),
        to_block.join(", ")
    ))
}

#[cfg(test)]
#[path = "shell_extensions_tests.rs"]
mod tests;
