//! Explorer crashing in a program's add-on (a shell extension).
//!
//! Explorer loads the context menu handlers, icon overlays and preview
//! handlers other programs install. When one of them crashes, Explorer goes
//! with it: the taskbar and every open folder vanish and come back. Windows
//! logs each crash as Application Error 1000, with the module it crashed in
//! and that module's path, which is where the program is named.
//!
//! What decides is language-neutral: the event id, `AppName`, `ModulePath`,
//! the CLSID keys an extension is registered under.

use crate::engine::issue::{BY_HAND, Issue, RepairPace, RiskScore, Severity};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, ps_single_quoted, windows_root};
use crate::utils::event_xml::{EventRecord, event_query, read_events};
use crate::utils::registry::{self, RegKeyValues};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

const APP_ERROR_PROVIDER: &str = "Application Error";
/// How far back Explorer's crashes are looked for.
const CRASH_DAYS: u64 = 30;
/// One crash may be bad luck.
const MIN_CRASHES: usize = 2;

/// Where Explorer is told not to load an extension: a value named after its
/// CLSID.
pub const BLOCKED_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// How the data of every value [`BLOCKED_KEY`] got from WinMedic starts. A
/// rollback tells WinMedic's own blocks from other programs' by it.
pub const BLOCKED_BY_WINMEDIC: &str = "Blocked by WinMedic: ";
/// Where extensions are registered, for every user and for this one.
const CLSID_KEYS: [&str; 2] = [
    r"HKLM\SOFTWARE\Classes\CLSID",
    r"HKCU\Software\Classes\CLSID",
];

/// The findings' id prefix; the DLL's file name follows.
pub const ID_PREFIX: &str = "crash_shellext_";

/// The newest program crashes of the last [`CRASH_DAYS`], from the
/// Application log.
pub fn app_crashes_query() -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{APP_ERROR_PROVIDER}'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {}]",
            CRASH_DAYS * 86_400_000
        ),
        300,
    )
}

/// A module outside Windows that Explorer crashed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellExtCrash {
    pub module_path: String,
    pub crashes: usize,
    /// The module's version at each crash, as the event has it.
    pub versions: Vec<String>,
}

impl ShellExtCrash {
    /// `7-zip.dll`.
    pub fn file_name(&self) -> &str {
        file_name(&self.module_path)
    }

    /// How many of the crashes happened in `version` of the module.
    pub fn crashes_of(&self, version: &str) -> usize {
        self.versions.iter().filter(|v| v.trim() == version).count()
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

fn file_name(path: &str) -> &str {
    path.trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
}

/// The modules outside `windows_dir` that Explorer crashed in at least
/// [`MIN_CRASHES`] times. A crash inside Windows' own files is not an
/// extension's, and a crash without a module path names nothing.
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
        .filter(|crash| crash.app.eq_ignore_ascii_case("explorer.exe"))
    {
        let Some(path) = crash.module_path.map(str::trim) else {
            continue;
        };
        // Require a rooted absolute drive path (`X:\...`) so bare DLL names
        // (e.g. `shell32.dll`, `combase.dll`, `unknown`) logged by WER cannot
        // bypass the `C:\Windows\` filter and match Windows COM CLSIDs.
        let bytes = path.as_bytes();
        let is_rooted_drive =
            bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\";
        if !is_rooted_drive || path.to_ascii_lowercase().starts_with(&windows) {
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

/// Prints `company|product|file version` of the file at `path` from its
/// version resource, which the maker writes and Windows does not translate.
/// The version is the four numbers an Application Error event calls
/// `ModuleVersion`, `16.0.20527.20016`.
fn version_info_script(path: &str) -> String {
    format!(
        "$v = (Get-Item -LiteralPath {} -ErrorAction Stop).VersionInfo; '{{0}}|{{1}}|{{2}}.{{3}}.{{4}}.{{5}}' -f $v.CompanyName, $v.ProductName, $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart",
        ps_single_quoted(path)
    )
}

/// The file version in what [`version_info_script`] printed; `None` when the
/// file has none (`0.0.0.0`).
pub fn file_version(version_info: &str) -> Option<String> {
    let line = version_info.lines().find(|l| l.contains('|'))?;
    let version = line.rsplit('|').next()?.trim();
    let numbers = version.split('.').all(|n| n.parse::<u32>().is_ok());
    (line.matches('|').count() >= 2 && numbers && version != "0.0.0.0").then(|| version.to_string())
}

/// `Microsoft Office (Microsoft Corporation)` from what
/// [`version_info_script`] printed; `None` when it names nothing.
pub fn program_name(version_info: &str) -> Option<String> {
    let line = version_info.lines().find(|l| l.contains('|'))?;
    let mut fields = line.splitn(3, '|');
    let (company, product) = (fields.next()?.trim(), fields.next()?.trim());
    if product.is_empty() {
        return (!company.is_empty()).then(|| company.to_string());
    }
    if company.is_empty() || product.contains(company) {
        return Some(product.to_string());
    }
    Some(format!("{product} ({company})"))
}

/// Who made the module, its version resource or else the folder it is in,
/// and the version of the file that is there now, if it could be read.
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
            .map(|folder| folder.to_string_lossy().into_owned())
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
        format!(
            "Explorer keeps crashing in {}, an add-on of {program}",
            crash.file_name()
        ),
        "Hardware & Stability",
        Severity::Warning,
        RiskScore::Medium,
        format!(
            "Explorer crashed {} times in the last {CRASH_DAYS} days inside {}, an add-on of {program}: the taskbar and open folders disappear and come back. Updating or uninstalling {program} fixes it. Blocking the add-on stops the crashes without uninstalling; its menu entries disappear.",
            crash.crashes,
            crash.file_name()
        ),
        format!(
            "Application Error 1000, AppName explorer.exe\nModulePath: {}\nCrashes: {}",
            crash.module_path, crash.crashes
        ),
        format!("Update or uninstall {program}, or block its Explorer add-on"),
        vec![
            format!("{BY_HAND}Update or uninstall {program}: Settings -> Apps -> Installed apps"),
            block_step,
            format!("{BY_HAND}Sign out or restart for Explorer to leave it out"),
        ],
    )
    .with_pace(RepairPace::Quick);
    // Uninstalling the program is the better repair; blocking is a choice.
    issue.is_selected = false;
    issue
}

async fn crashes(
    runner: &dyn CommandRunner,
    windows_dir: &str,
) -> Result<Vec<ShellExtCrash>, String> {
    let query = app_crashes_query();
    let query: Vec<&str> = query.iter().map(String::as_str).collect();
    let events = read_events(
        runner
            .run("wevtutil.exe", &query, Duration::from_secs(20))
            .await,
    )?;
    Ok(shell_extension_crashes(&events, windows_dir))
}

/// One finding per module outside Windows that Explorer keeps crashing in.
pub async fn findings(
    runner: &dyn CommandRunner,
    module_id: &str,
    windows_dir: &str,
    backing_up: bool,
) -> Result<Vec<Issue>, String> {
    let mut issues = Vec::new();
    for crash in crashes(runner, windows_dir).await? {
        // The crashes stay in the log for 30 days after the add-on was
        // blocked or its program uninstalled, while Explorer no longer loads
        // it and neither repair can do more. A registry that cannot be read
        // leaves the crashes standing; the repair reads it again.
        if left_to_block(runner, &crash.module_path)
            .await
            .is_ok_and(|left| left.is_empty())
        {
            continue;
        }
        let (program, installed) = program_of(runner, &crash.module_path).await;
        // The first advice is to update the program. After that the file is
        // another version, and the crashes of the old one say nothing about
        // it: they stayed in the log and brought the finding back for 30
        // days (#273). A version that could not be read leaves them
        // standing.
        if installed.is_some_and(|version| crash.crashes_of(&version) < MIN_CRASHES) {
            continue;
        }
        issues.push(finding(module_id, &crash, &program, backing_up));
    }
    Ok(issues)
}

/// Machine-wide environment variables safe to expand in the elevated session.
/// Per-user variables (`%LOCALAPPDATA%`, `%USERPROFILE%`, etc.) belong to the
/// account that owns the profile and must not be expanded with the elevated
/// admin's environment.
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

/// Expand machine-wide `%VAR%` references; `None` if an unknown or per-user
/// variable is encountered.
fn expand_variables(path: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let var_name = &after[..end];
        if var_name.eq_ignore_ascii_case("SystemRoot") || var_name.eq_ignore_ascii_case("windir") {
            out.push_str(&windows_root().to_string_lossy());
        } else if MACHINE_WIDE_VARIABLES
            .iter()
            .any(|name| name.eq_ignore_ascii_case(var_name))
        {
            out.push_str(&std::env::var(var_name).ok()?);
        } else {
            return None;
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Strip Windows verbatim/device prefixes (`\\?\UNC\`, `\\?\X:\`, `\\.\X:\`)
/// so COM registrations such as `\\?\C:\...\ShellExt.dll` normalize to regular
/// paths instead of triggering `?`-mangled matching.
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
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return rest.to_string();
        }
    }
    raw.to_string()
}

fn normalize_module_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    strip_verbatim_prefix(trimmed).replace('/', "\\")
}

fn segment_matches_mangled(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let mut chars_a = a.chars();
    let mut chars_b = b.chars();
    loop {
        match (chars_a.next(), chars_b.next()) {
            (None, None) => return true,
            (Some(ca), Some(cb)) => {
                let matched = if ca == '?' && cb == '?' {
                    true
                } else if ca == '?' {
                    // Windows code pages preserve 7-bit ASCII verbatim; `?`
                    // only stands in for an unmappable non-ASCII character.
                    !cb.is_ascii()
                } else if cb == '?' {
                    !ca.is_ascii()
                } else {
                    ca.to_lowercase().eq(cb.to_lowercase())
                };
                if !matched {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Bounded segment-wise wildcard match for paths where console/code-page
/// conversion replaced unmappable non-ASCII characters with `?`.
///
/// Never degrades to bare-filename matching: both paths must be rooted drive
/// paths on the same drive with identical directory depth, every non-`?`
/// character must match, and `?` only matches a single non-ASCII character
/// within the same path segment.
fn matches_mangled_path(a: &str, b: &str) -> bool {
    if a.starts_with(r"\\?\")
        || a.starts_with(r"\\.\")
        || b.starts_with(r"\\?\")
        || b.starts_with(r"\\.\")
    {
        return false;
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let rooted =
        |bytes: &[u8]| bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\";
    if !rooted(ab) || !rooted(bb) || !ab[0].eq_ignore_ascii_case(&bb[0]) {
        return false;
    }
    let segs_a: Vec<&str> = a.split('\\').collect();
    let segs_b: Vec<&str> = b.split('\\').collect();
    if segs_a.len() != segs_b.len() || segs_a.len() < 2 {
        return false;
    }
    if segs_a.last().is_some_and(|s| s.chars().all(|c| c == '?'))
        || segs_b.last().is_some_and(|s| s.chars().all(|c| c == '?'))
    {
        return false;
    }
    segs_a
        .iter()
        .zip(segs_b.iter())
        .all(|(sa, sb)| segment_matches_mangled(sa, sb))
}

/// Whether the registry's `data` names the file at `module_path`.
///
/// The registry may hold the path with `%ProgramFiles%`, a verbatim `\\?\`
/// prefix, different case, non-ASCII Unicode, or a short name, so machine-wide
/// variables are expanded, verbatim prefixes are stripped, Unicode case is
/// ignored, and two spellings that lead to one file match. Code-page-mangled
/// `?` paths use bounded segment-wise matching and never fall back to bare
/// filename matching across directories.
fn names_module(data: &str, module_path: &str) -> bool {
    let data = data.trim().trim_matches('"');
    let module_path = normalize_module_path(module_path);
    // Never fall back to filename-only matching for bare filenames: Windows
    // registers core COM DLLs (combase.dll, mscoree.dll, etc.) as bare
    // InprocServer32 values that COM resolves from System32.
    if !data.contains('\\') || !module_path.contains('\\') {
        return false;
    }
    let Some(expanded) = expand_variables(data) else {
        // Per-user or unknown variable: compare the trailing relative path
        // after the variable only when it includes at least one subfolder
        // segment (so `%USERPROFILE%\ext.dll` cannot match an arbitrary folder).
        if let Some((_, rest)) = data.split_once('%').and_then(|(_, r)| r.split_once('%'))
            && rest.starts_with('\\')
            && rest[1..].contains('\\')
        {
            let suffix = rest.replace('/', "\\").to_lowercase();
            return module_path.to_lowercase().ends_with(&suffix);
        }
        return false;
    };
    let registered = normalize_module_path(&expanded);
    if registered.contains('?') || module_path.contains('?') {
        return matches_mangled_path(&registered, &module_path);
    }
    registered.to_lowercase() == module_path.to_lowercase()
        || matches!(
            (
                std::fs::canonicalize(&registered),
                std::fs::canonicalize(&module_path)
            ),
            (Ok(a), Ok(b)) if a == b
        )
}

fn normalized_registered_identity(data: &str) -> String {
    let trimmed = data.trim().trim_matches('"');
    match expand_variables(trimmed) {
        Some(expanded) => normalize_module_path(&expanded).to_lowercase(),
        None => trimmed.replace('/', "\\").to_lowercase(),
    }
}

/// Filter `(clsid, inproc_server_value)` pairs matching `module_path`, sorted
/// and deduplicated case-insensitively.
///
/// When `module_path` contains a code-page replacement `?`, fail closed if
/// multiple distinct registered DLL paths match so ambiguous wildcards never
/// block an unrelated shell extension.
pub(crate) fn clsids_from_pairs(entries: &[(String, String)], module_path: &str) -> Vec<String> {
    let matched: Vec<(&str, String)> = entries
        .iter()
        .filter(|(clsid, data)| clsid.starts_with('{') && names_module(data, module_path))
        .map(|(clsid, data)| (clsid.as_str(), normalized_registered_identity(data)))
        .collect();
    if normalize_module_path(module_path).contains('?')
        && let Some((_, first_path)) = matched.first()
        && matched.iter().any(|(_, path)| path != first_path)
    {
        return Vec::new();
    }
    let mut clsids: Vec<String> = matched
        .into_iter()
        .map(|(clsid, _)| clsid.to_string())
        .collect();
    clsids.sort_unstable_by_key(|c| c.to_ascii_uppercase());
    clsids.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    clsids
}

/// The CLSIDs whose in-process server is the file at `module_path`, among
/// the keys `reg query /s /d /f` found; see [`names_module`].
pub fn clsids_of(keys: &[RegKeyValues], module_path: &str) -> Vec<String> {
    let mut pairs = Vec::new();
    for key in keys {
        if !key.key.to_ascii_lowercase().ends_with("\\inprocserver32") {
            continue;
        }
        let mut parts = key.key.rsplit('\\');
        parts.next();
        let Some(clsid) = parts.next().filter(|clsid| clsid.starts_with('{')) else {
            continue;
        };
        for value in &key.values {
            pairs.push((clsid.to_string(), value.data.clone()));
        }
    }
    clsids_from_pairs(&pairs, module_path)
}

/// Enumerate `(clsid, InprocServer32 default value)` directly from Windows
/// registry hives with full UTF-16 Unicode fidelity (avoiding `reg.exe` OEM
/// code-page mangling on non-ASCII paths).
#[cfg(windows)]
fn read_clsid_pairs_winreg() -> Result<Vec<(String, String)>, String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

    let mut pairs = Vec::new();
    let roots = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID"),
        (HKEY_CURRENT_USER, r"Software\Classes\CLSID"),
    ];
    for (hive, subkey) in roots {
        let clsid_root = match RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Could not open {subkey}: {e}")),
        };
        for name in clsid_root.enum_keys().flatten() {
            if !name.starts_with('{') {
                continue;
            }
            let Ok(inproc) =
                clsid_root.open_subkey_with_flags(format!(r"{name}\InprocServer32"), KEY_READ)
            else {
                continue;
            };
            if let Ok(default_val) = inproc.get_value::<String, _>("") {
                pairs.push((name, default_val));
            }
        }
    }
    Ok(pairs)
}

fn is_reg_access_or_fatal_error(stderr: &str) -> bool {
    let lower = stderr.to_lowercase();
    [
        "access is denied",
        "access denied",
        "zugriff verweigert",
        "zugriff wurde verweigert",
        "accès refusé",
        "acceso denegado",
        "invalid syntax",
        "invalid key name",
        "corrupt",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// The CLSIDs the DLL at `module_path` is registered under, for every user
/// and for this one. On a live Windows runner reads directly via `winreg` for
/// full Unicode fidelity; on a mock runner falls back to `reg.exe query`.
async fn registered_clsids(
    runner: &dyn CommandRunner,
    module_path: &str,
) -> Result<Vec<String>, String> {
    #[cfg(windows)]
    if runner.registry_string_values(BLOCKED_KEY).is_some() {
        let target = module_path.to_string();
        return tokio::task::spawn_blocking(move || {
            let pairs = read_clsid_pairs_winreg()?;
            Ok(clsids_from_pairs(&pairs, &target))
        })
        .await
        .map_err(|e| format!("CLSID enumeration failed: {e}"))?;
    }

    let dll = file_name(module_path);
    let mut clsids = Vec::new();
    for root in CLSID_KEYS {
        let out = runner
            .run(
                "reg.exe",
                &["query", root, "/s", "/d", "/f", dll],
                Duration::from_secs(60),
            )
            .await?;
        match out.exit_code {
            Some(0) => clsids.extend(clsids_of(
                &registry::parse_reg_query(&out.stdout),
                module_path,
            )),
            Some(1) if !is_reg_access_or_fatal_error(&out.stderr) => {}
            code => {
                return Err(format!(
                    "reg query {root} /f {dll} failed (exit code {code:?}): {}",
                    out.stderr.trim()
                ));
            }
        }
    }
    clsids.sort_unstable_by_key(|c| c.to_ascii_uppercase());
    clsids.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    Ok(clsids)
}

/// The CLSIDs among `clsids` the Blocked key does not hold.
async fn not_blocked(runner: &dyn CommandRunner, clsids: &[String]) -> Result<Vec<String>, String> {
    let blocked = registry::query(runner, BLOCKED_KEY, false)
        .await?
        .unwrap_or_default();
    Ok(clsids
        .iter()
        .filter(|clsid| registry::find(&blocked, BLOCKED_KEY, clsid).is_none())
        .cloned()
        .collect())
}

/// What blocking `dll` would still change: the CLSIDs it is registered
/// under that the Blocked key does not hold. Empty when every one is
/// blocked, and when the DLL is no longer registered.
async fn left_to_block(
    runner: &dyn CommandRunner,
    module_path: &str,
) -> Result<Vec<String>, String> {
    let clsids = registered_clsids(runner, module_path).await?;
    if clsids.is_empty() {
        return Ok(clsids);
    }
    not_blocked(runner, &clsids).await
}

/// Block every extension the crashing DLL is registered as: re-check its
/// installed version, back the Blocked key up when `backup_dir` is `Some`,
/// add a value per CLSID, and read the key back.
pub async fn block(
    runner: &dyn CommandRunner,
    issue_id: &str,
    windows_dir: &str,
    backup_dir: Option<&Path>,
) -> Result<String, String> {
    let Some(crash) = crashes(runner, windows_dir)
        .await?
        .into_iter()
        .find(|c| c.issue_id() == issue_id)
    else {
        // Here and below: a repair that changed nothing is not one.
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
    let clsids = registered_clsids(runner, &crash.module_path).await?;
    if clsids.is_empty() {
        return Err(format!(
            "{dll} is not registered as an Explorer add-on under any CLSID, so there is nothing to block. Update or uninstall the program it belongs to."
        ));
    }
    let to_block = not_blocked(runner, &clsids).await?;
    if to_block.is_empty() {
        return Err(format!(
            "{dll} is blocked already - nothing was changed. Sign out or restart for Explorer to leave it out."
        ));
    }
    if let Some(backup_dir) = backup_dir
        && registry::query(runner, BLOCKED_KEY, false).await?.is_some()
    {
        RegBackupManager::with_dir(backup_dir.to_path_buf())
            .export_key_with(runner, BLOCKED_KEY, &format!("Before blocking {dll}"))
            .await
            .map_err(|e| {
                format!("Aborted: the registry backup of the Blocked key failed ({e}). Nothing was changed.")
            })?;
    }
    for clsid in &to_block {
        let out = runner
            .run(
                "reg.exe",
                &[
                    "add",
                    BLOCKED_KEY,
                    "/v",
                    clsid,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &format!("{BLOCKED_BY_WINMEDIC}{dll}"),
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "{clsid} could not be blocked (reg add exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
    }
    let missing = not_blocked(runner, &to_block).await?;
    if !missing.is_empty() {
        return Err(format!(
            "reg add ran, but the Blocked key does not hold {}.",
            missing.join(", ")
        ));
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
