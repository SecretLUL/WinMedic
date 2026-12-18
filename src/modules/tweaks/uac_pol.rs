//! UAC (`EnableLUA`), local Group Policy (`Registry.pol`), and orphaned
//! third-party antivirus (`root\SecurityCenter2\AntiVirusProduct`) checks.
//!
//! Covers three security-health checks:
//! 1. **Disabled UAC (`tweak_uac_disabled`):** detects
//!    `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA == 0`
//!    via an injectable [`UacRegistry`] seam. Repair is opt-in
//!    (`RiskScore::High`, unticked by default, reboot required), saves an
//!    anchored single-value `.reg` backup via [`RegBackupManager::backup_dword_value`]
//!    when `config.auto_backup_registry` is enabled, sets `EnableLUA = 1`, and
//!    reads the value back to verify.
//! 2. **Corrupt or 0-byte local Group Policy (`tweak_pol_machine_corrupt`,
//!    `tweak_pol_user_corrupt`):** checks `Machine\Registry.pol` and
//!    `User\Registry.pol` for the `[MS-GPREG]` 8-byte binary header
//!    `PReg\x01\x00\x00\x00` via an injectable [`PolicyFs`] seam. Missing
//!    files are normal and never flagged. Repair is opt-in (`RiskScore::High`,
//!    unticked by default), quarantines a copy of the corrupt file into the
//!    WinMedic backup folder, removes it, runs `gpupdate.exe /force`, and reads
//!    it back to confirm it is gone or has a valid header.
//! 3. **Orphaned third-party AV registrations (`tweak_orphaned_av_registration`):**
//!    advice-only check querying `root\SecurityCenter2\AntiVirusProduct` via
//!    language-neutral PowerShell CIM JSON. Built-in Windows Defender, empty
//!    paths, URIs, unknown environment tokens, non-fixed/network/removable
//!    drives, and unreadable paths are ignored. Systems without
//!    `SecurityCenter2` (e.g. Windows Server) are skipped cleanly.
//!
//! Note on repair phases: all repairable findings in this module pin
//! [`RepairPhase::PoliciesAndServices`], so no new `RepairPhase` variant is
//! needed.

use crate::engine::issue::{BY_HAND, Issue, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::system_info::on_fixed_drive;
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const UAC_DISABLED_ID: &str = "tweak_uac_disabled";
pub const POL_MACHINE_CORRUPT_ID: &str = "tweak_pol_machine_corrupt";
pub const POL_USER_CORRUPT_ID: &str = "tweak_pol_user_corrupt";
pub const ORPHANED_AV_ID: &str = "tweak_orphaned_av_registration";

pub const UAC_POLICY_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const ENABLE_LUA_VALUE: &str = "EnableLUA";

/// `[MS-GPREG]` binary header required at the start of every valid `Registry.pol`.
pub const PREG_HEADER: &[u8; 8] = b"PReg\x01\x00\x00\x00";

/// Microsoft Defender's canonical `instanceGuid` in `root\SecurityCenter2`.
pub const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

/// Safety cap for reading/quarantining a corrupt `Registry.pol` into memory.
pub const MAX_POL_BACKUP_BYTES: u64 = 32 * 1024 * 1024;

pub const UAC_NOT_CHECKED: &str = "User Account Control (UAC) status was not checked: EnableLUA could not be read from the registry.";
pub const POL_NOT_CHECKED: &str =
    "Some local Group Policy (Registry.pol) files were not checked: the file could not be read.";
pub const ORPHANED_AV_NOT_CHECKED: &str = "Orphaned third-party antivirus registrations were not checked: SecurityCenter2 could not be queried.";

/// Language-neutral CIM/PowerShell query for `root\SecurityCenter2\AntiVirusProduct`.
///
/// Emits compressed JSON with `namespace_missing = true` when WMI reports
/// `InvalidNamespace`/`InvalidClass` (or HRESULT `0x8004100e`/`0x80041010`),
/// matching Windows Server SKUs without `SecurityCenter2` without inspecting
/// localized error text.
pub const AV_PRODUCTS_SCRIPT: &str = r#"try {
  $items = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
    $state = if ($null -ne $_.productState) { [uint32]$_.productState } else { $null }
    [PSCustomObject]@{
      display_name = [string]$_.displayName
      instance_guid = [string]$_.instanceGuid
      product_state = $state
      path_to_signed_product_exe = [string]$_.pathToSignedProductExe
      path_to_signed_reporting_exe = [string]$_.pathToSignedReportingExe
    }
  })
  [PSCustomObject]@{ ok = $true; namespace_missing = $false; products = $items } | ConvertTo-Json -Depth 4 -Compress
} catch {
  $errId = [string]$_.FullyQualifiedErrorId
  $native = [string]$_.Exception.NativeErrorCode
  $missing = ($native -in @('InvalidNamespace', 'InvalidClass')) -or ($errId -match '0x8004100e|0x80041010')
  [PSCustomObject]@{ ok = $false; namespace_missing = [bool]$missing; error_id = $errId; error = [string]$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}"#;

/// Target paths used by `uac_pol` checks and repairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UacPolPaths {
    pub machine_pol: PathBuf,
    pub user_pol: PathBuf,
    pub backup_dir: PathBuf,
    pub windows_root: PathBuf,
}

impl UacPolPaths {
    pub fn new(
        machine_pol: PathBuf,
        user_pol: PathBuf,
        backup_dir: PathBuf,
        windows_root: PathBuf,
    ) -> Self {
        Self {
            machine_pol,
            user_pol,
            backup_dir,
            windows_root,
        }
    }
}

/// Injectable registry seam for reading and restoring `EnableLUA` without
/// touching the host registry in unit tests.
pub trait UacRegistry: Send + Sync {
    /// Read a `REG_DWORD` value at `key\name`, or `Ok(None)` when absent or not
    /// stored as a 4-byte `REG_DWORD`.
    fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String>;

    /// Write a `REG_DWORD` value at `key\name`.
    fn write_dword(&self, key: &str, name: &str, value: u32) -> Result<(), String>;
}

/// Production Win32 (`winreg`) implementation backed by the 64-bit HKLM view.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32UacRegistry;

fn parse_hklm_subkey(key: &str) -> Result<&str, String> {
    let trimmed = key.trim_end_matches('\\');
    for prefix in [r"HKLM\", r"HKEY_LOCAL_MACHINE\"] {
        if trimmed
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            return Ok(&trimmed[prefix.len()..]);
        }
    }
    Err(format!("Unsupported HKLM registry key path: {key}"))
}

impl UacRegistry for Win32UacRegistry {
    fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
        use winreg::RegKey;
        use winreg::enums::RegType::REG_DWORD;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

        let subkey = parse_hklm_subkey(key)?;
        let opened = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
        {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{key} could not be read: {e}")),
        };
        match opened.get_raw_value(name) {
            Ok(raw) => {
                if raw.vtype == REG_DWORD
                    && let Ok(bytes) = <[u8; 4]>::try_from(raw.bytes.as_ref())
                {
                    Ok(Some(u32::from_le_bytes(bytes)))
                } else {
                    Ok(None)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{key}\\{name} could not be read: {e}")),
        }
    }

    fn write_dword(&self, key: &str, name: &str, value: u32) -> Result<(), String> {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY};

        let subkey = parse_hklm_subkey(key)?;
        let opened = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(subkey, KEY_SET_VALUE | KEY_WOW64_64KEY)
            .map_err(|e| format!("{key} could not be opened for writing: {e}"))?;
        opened
            .set_value(name, &value)
            .map_err(|e| format!("{key}\\{name} could not be written: {e}"))
    }
}

/// Outcome of reading a `Registry.pol` file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolFileRead {
    /// File does not exist (normal on machines without local Group Policy).
    Missing,
    /// File exists; carries its byte length and up to its first 8 bytes.
    Present { len: u64, header: Vec<u8> },
}

/// Classified corruption state of an existing `Registry.pol` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolCorruption {
    /// File exists on disk with 0 bytes.
    Empty,
    /// File exists with fewer than 8 bytes or without the `PReg\x01\x00\x00\x00` header.
    InvalidHeader { len: u64, actual_header: Vec<u8> },
}

/// Injectable filesystem seam for local Group Policy (`Registry.pol`) checks
/// and quarantine repair so unit tests never touch `%SystemRoot%`.
pub trait PolicyFs: Send + Sync {
    fn read_pol(&self, path: &Path) -> Result<PolFileRead, String>;
    fn read_all(&self, path: &Path) -> Result<Vec<u8>, String>;
    fn remove_file(&self, path: &Path) -> Result<(), String>;
}

/// Production filesystem implementation refusing symlinks, junctions, and
/// non-regular files.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPolicyFs;

fn ensure_regular_non_reparse_file(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{} could not be inspected: {e}", path.display())),
    };
    #[cfg(windows)]
    let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    #[cfg(not(windows))]
    let is_reparse = meta.file_type().is_symlink();
    if is_reparse {
        return Err(format!("{} is a symbolic link or junction", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(Some(meta))
}

impl PolicyFs for StdPolicyFs {
    fn read_pol(&self, path: &Path) -> Result<PolFileRead, String> {
        let Some(meta) = ensure_regular_non_reparse_file(path)? else {
            return Ok(PolFileRead::Missing);
        };
        let len = meta.len();
        if len == 0 {
            return Ok(PolFileRead::Present {
                len: 0,
                header: Vec::new(),
            });
        }
        let mut file = std::fs::File::open(path)
            .map_err(|e| format!("{} could not be opened: {e}", path.display()))?;
        let mut buf = [0u8; 8];
        let mut filled = 0usize;
        while filled < buf.len() {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{} could not be read: {e}", path.display())),
            }
        }
        Ok(PolFileRead::Present {
            len,
            header: buf[..filled].to_vec(),
        })
    }

    fn read_all(&self, path: &Path) -> Result<Vec<u8>, String> {
        let Some(meta) = ensure_regular_non_reparse_file(path)? else {
            return Err(format!("{} does not exist", path.display()));
        };
        if meta.len() > MAX_POL_BACKUP_BYTES {
            return Err(format!(
                "{} is {} bytes, exceeding the {} byte automatic backup limit",
                path.display(),
                meta.len(),
                MAX_POL_BACKUP_BYTES
            ));
        }
        let file = std::fs::File::open(path)
            .map_err(|e| format!("{} could not be opened: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_POL_BACKUP_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_POL_BACKUP_BYTES {
            return Err(format!(
                "{} exceeded the {} byte automatic backup limit while being read",
                path.display(),
                MAX_POL_BACKUP_BYTES
            ));
        }
        Ok(bytes)
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        if ensure_regular_non_reparse_file(path)?.is_none() {
            return Ok(());
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("{} could not be removed: {e}", path.display()))
    }
}

/// Result of probing whether a candidate executable path exists on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbe {
    /// A file (non-directory) exists at the path.
    Exists,
    /// Confirmed absent (`NotFound`) or a directory prefix (skipped by Windows loader).
    Missing,
    /// Could not be determined (permission denied, locked volume, I/O error).
    Unknown,
}

/// Injectable filesystem probe seam so orphaned-AV tests never touch host paths.
pub trait PathExistence: Send + Sync {
    fn probe(&self, path: &Path) -> PathProbe;
}

/// Production existence probe distinguishing confirmed `NotFound` from errors.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPathExistence;

impl PathExistence for StdPathExistence {
    fn probe(&self, path: &Path) -> PathProbe {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => PathProbe::Missing,
            Ok(_) => PathProbe::Exists,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PathProbe::Missing,
            Err(_) => PathProbe::Unknown,
        }
    }
}

/// Collection of injectable OS seams for [`scan`] and [`fix`].
///
/// Use [`Self::production`] only in live runtime wiring and [`Self::inert`] in
/// mock-runner unit tests that do not opt into these checks.
#[derive(Clone, Default)]
pub struct UacPolSeams {
    pub uac_registry: Option<Arc<dyn UacRegistry>>,
    pub policy_fs: Option<Arc<dyn PolicyFs>>,
    pub path_probe: Option<Arc<dyn PathExistence>>,
}

impl UacPolSeams {
    pub fn production() -> Self {
        Self {
            uac_registry: Some(Arc::new(Win32UacRegistry)),
            policy_fs: Some(Arc::new(StdPolicyFs)),
            path_probe: Some(Arc::new(StdPathExistence)),
        }
    }

    pub fn inert() -> Self {
        Self::default()
    }
}

/// Known Windows system directories used to expand standard environment tokens
/// in `SecurityCenter2` executable paths without reading arbitrary host
/// environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownRoots {
    pub system_drive: String,
    pub windows_root: PathBuf,
    pub program_files: PathBuf,
    pub program_files_x86: PathBuf,
    pub program_data: PathBuf,
}

impl KnownRoots {
    pub fn from_windows_root(windows_root: &Path) -> Self {
        let drive = super::system_drive_letter(windows_root);
        let drive_root = PathBuf::from(format!(r"{drive}\"));
        Self {
            system_drive: drive,
            windows_root: windows_root.to_path_buf(),
            program_files: drive_root.join("Program Files"),
            program_files_x86: drive_root.join("Program Files (x86)"),
            program_data: drive_root.join("ProgramData"),
        }
    }
}

/// Decoded `WSC_SECURITY_PRODUCT_STATE` from bits 12..=15 of `productState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvProductState {
    Off,
    On,
    Snoozed,
    Expired,
    Unknown(u8),
}

impl AvProductState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
            Self::Snoozed => "Snoozed",
            Self::Expired => "Expired",
            Self::Unknown(_) => "Unknown",
        }
    }
}

/// Decode bits 12..=15 (`(productState >> 12) & 0xF`) of a `SecurityCenter2`
/// `productState` bitmask.
pub fn decode_av_product_state(product_state: u32) -> AvProductState {
    match ((product_state >> 12) & 0xF) as u8 {
        0x0 => AvProductState::Off,
        0x1 => AvProductState::On,
        0x2 => AvProductState::Snoozed,
        0x3 => AvProductState::Expired,
        other => AvProductState::Unknown(other),
    }
}

/// One `root\SecurityCenter2\AntiVirusProduct` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvProduct {
    pub display_name: String,
    pub instance_guid: String,
    pub product_state: Option<u32>,
    pub path_to_signed_product_exe: String,
    pub path_to_signed_reporting_exe: String,
}

/// Parsed outcome of [`AV_PRODUCTS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvQueryResult {
    /// `root\SecurityCenter2` or `AntiVirusProduct` does not exist on this OS
    /// (for example Windows Server).
    NamespaceUnavailable,
    Products(Vec<AvProduct>),
}

/// Third-party antivirus registration whose executable path(s) on a local fixed
/// drive no longer exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanedAvProduct {
    pub product: AvProduct,
    pub missing_paths: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct RawAvQuery {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    namespace_missing: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_id: Option<String>,
    #[serde(default)]
    products: serde_json::Value,
}

/// Parse the JSON emitted by [`AV_PRODUCTS_SCRIPT`].
pub fn parse_av_products_json(stdout: &str) -> Result<AvQueryResult, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("SecurityCenter2 AntiVirusProduct query returned empty output".to_string());
    }
    let raw: RawAvQuery = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse SecurityCenter2 AntiVirusProduct JSON: {e}"))?;
    if !raw.ok {
        if raw.namespace_missing {
            return Ok(AvQueryResult::NamespaceUnavailable);
        }
        let detail = raw
            .error
            .filter(|s| !s.trim().is_empty())
            .or_else(|| raw.error_id.filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "unknown CIM error".to_string());
        return Err(format!(
            "SecurityCenter2 AntiVirusProduct query failed: {detail}"
        ));
    }

    let objects: Vec<&serde_json::Map<String, serde_json::Value>> = match &raw.products {
        serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(map) => vec![map],
        _ => Vec::new(),
    };

    let get_str = |obj: &serde_json::Map<String, serde_json::Value>, key: &str| {
        obj.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };

    let products = objects
        .into_iter()
        .map(|obj| AvProduct {
            display_name: get_str(obj, "display_name"),
            instance_guid: get_str(obj, "instance_guid"),
            product_state: obj
                .get("product_state")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok()),
            path_to_signed_product_exe: get_str(obj, "path_to_signed_product_exe"),
            path_to_signed_reporting_exe: get_str(obj, "path_to_signed_reporting_exe"),
        })
        .collect();

    Ok(AvQueryResult::Products(products))
}

/// Evaluate a `Registry.pol` read result against the `[MS-GPREG]` 8-byte header.
pub fn evaluate_pol_file(read: &PolFileRead) -> Option<PolCorruption> {
    match read {
        PolFileRead::Missing => None,
        PolFileRead::Present { len: 0, .. } => Some(PolCorruption::Empty),
        PolFileRead::Present { len, header } => {
            if header.get(..PREG_HEADER.len()) == Some(PREG_HEADER.as_slice()) {
                None
            } else {
                Some(PolCorruption::InvalidHeader {
                    len: *len,
                    actual_header: header.clone(),
                })
            }
        }
    }
}

/// Whether `product` represents built-in Windows/Microsoft Defender.
pub fn is_builtin_defender(product: &AvProduct) -> bool {
    if product
        .instance_guid
        .trim()
        .eq_ignore_ascii_case(DEFENDER_GUID)
    {
        return true;
    }
    let prod = product
        .path_to_signed_product_exe
        .trim()
        .to_ascii_lowercase();
    if prod.starts_with("windowsdefender://") {
        return true;
    }
    let rep = product
        .path_to_signed_reporting_exe
        .trim()
        .replace('/', "\\")
        .to_ascii_lowercase();
    rep.ends_with(r"\windows defender\msmpeng.exe")
}

fn expand_known_env_prefix(raw: &str, roots: &KnownRoots) -> String {
    let trimmed = raw.trim();
    let mappings: [(&str, String); 8] = [
        (
            "%SystemRoot%",
            roots
                .windows_root
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        (
            "%windir%",
            roots
                .windows_root
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        ("%SystemDrive%", roots.system_drive.clone()),
        (
            "%ProgramFiles%",
            roots
                .program_files
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        (
            "%ProgramFiles(x86)%",
            roots
                .program_files_x86
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        (
            "%ProgramW6432%",
            roots
                .program_files
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        (
            "%ProgramData%",
            roots
                .program_data
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
        (
            "%ALLUSERSPROFILE%",
            roots
                .program_data
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string(),
        ),
    ];
    for (token, target) in &mappings {
        if trimmed
            .get(..token.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(token))
        {
            let rest = &trimmed[token.len()..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                return format!("{target}{rest}");
            }
        }
    }
    trimmed.to_string()
}

fn word_ends(text: &str) -> impl Iterator<Item = usize> + '_ {
    text.char_indices()
        .filter(|&(at, c)| {
            c.is_whitespace() && at > 0 && !text[..at].ends_with(char::is_whitespace)
        })
        .map(|(at, _)| at)
        .chain(std::iter::once(text.len()))
}

fn has_illegal_path_char(segment: &str) -> bool {
    segment
        .chars()
        .any(|c| matches!(c, ':' | '?' | '*' | '<' | '>' | '"' | '|'))
}

enum CandidateParse {
    /// Empty field or URI scheme (e.g. `wsc://...`) — not a local file path.
    Skip,
    /// Contains unknown environment variable tokens or non-fixed/non-local path;
    /// fail safe so the product is never flagged.
    FailSafe,
    /// Concrete local fixed-drive candidate executable path(s).
    LocalFixed {
        primary: PathBuf,
        candidates: Vec<PathBuf>,
    },
}

fn parse_av_exe_candidate(
    raw: &str,
    roots: &KnownRoots,
    drive_type: &dyn Fn(char) -> u32,
) -> CandidateParse {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("://") {
        return CandidateParse::Skip;
    }

    let (primary_str, candidate_strs) = match trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.split_once('"'))
    {
        Some((quoted, _)) => {
            let expanded = expand_known_env_prefix(quoted, roots);
            if expanded.is_empty() {
                return CandidateParse::Skip;
            }
            (expanded.clone(), vec![expanded])
        }
        None => {
            let expanded = expand_known_env_prefix(trimmed, roots);
            let mut prefixes = Vec::new();
            let mut prev = 0;
            for (idx, end) in word_ends(&expanded).enumerate() {
                if idx > 0 && has_illegal_path_char(&expanded[prev..end]) {
                    break;
                }
                let prefix = expanded[..end].to_string();
                if !prefix.is_empty() {
                    prefixes.push(prefix);
                }
                prev = end;
            }
            let Some(primary) = prefixes
                .iter()
                .find(|p| {
                    let lower = p.to_ascii_lowercase();
                    [".exe", ".com", ".dll"]
                        .iter()
                        .any(|ext| lower.ends_with(ext))
                })
                .or_else(|| prefixes.last())
                .cloned()
            else {
                return CandidateParse::Skip;
            };
            (primary, prefixes)
        }
    };

    if candidate_strs.iter().any(|c| c.contains('%')) {
        return CandidateParse::FailSafe;
    }

    let primary = PathBuf::from(primary_str);
    if !primary.is_absolute() || !on_fixed_drive(&primary, drive_type) {
        return CandidateParse::FailSafe;
    }

    CandidateParse::LocalFixed {
        primary,
        candidates: candidate_strs.into_iter().map(PathBuf::from).collect(),
    }
}

/// Filter `products` down to third-party antivirus registrations whose
/// executable path(s) on a local fixed drive are confirmed missing.
pub fn find_orphaned_av_products(
    products: &[AvProduct],
    roots: &KnownRoots,
    drive_type: &dyn Fn(char) -> u32,
    path_probe: &dyn PathExistence,
) -> Vec<OrphanedAvProduct> {
    let mut orphaned = Vec::new();

    for product in products {
        if is_builtin_defender(product) {
            continue;
        }
        let mut missing_paths = Vec::new();
        let mut skip_product = false;

        for raw in [
            product.path_to_signed_product_exe.as_str(),
            product.path_to_signed_reporting_exe.as_str(),
        ] {
            match parse_av_exe_candidate(raw, roots, drive_type) {
                CandidateParse::Skip => {}
                CandidateParse::FailSafe => {
                    skip_product = true;
                    break;
                }
                CandidateParse::LocalFixed {
                    primary,
                    candidates,
                } => {
                    let mut all_missing = true;
                    for candidate in &candidates {
                        match path_probe.probe(candidate) {
                            PathProbe::Exists | PathProbe::Unknown => {
                                all_missing = false;
                                break;
                            }
                            PathProbe::Missing => {}
                        }
                    }
                    if !all_missing {
                        skip_product = true;
                        break;
                    }
                    if !missing_paths.iter().any(|p: &PathBuf| {
                        p.to_string_lossy()
                            .eq_ignore_ascii_case(&primary.to_string_lossy())
                    }) {
                        missing_paths.push(primary);
                    }
                }
            }
        }

        if !skip_product && !missing_paths.is_empty() {
            orphaned.push(OrphanedAvProduct {
                product: product.clone(),
                missing_paths,
            });
        }
    }

    orphaned
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolScope {
    Machine,
    User,
}

impl PolScope {
    fn issue_id(self) -> &'static str {
        match self {
            Self::Machine => POL_MACHINE_CORRUPT_ID,
            Self::User => POL_USER_CORRUPT_ID,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Machine => "Machine",
            Self::User => "User",
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }

    fn path(self, paths: &UacPolPaths) -> &Path {
        match self {
            Self::Machine => &paths.machine_pol,
            Self::User => &paths.user_pol,
        }
    }
}

fn format_header_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "(empty)".to_string()
    } else {
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn build_uac_issue(config: &ModuleConfig, backup_dir: &Path) -> Issue {
    let mut steps = Vec::new();
    if config.auto_backup_registry {
        steps.push(format!(
            "Save an anchored single-value backup of {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} in {}",
            backup_dir.display()
        ));
    }
    steps.push(format!(
        "Set {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} (REG_DWORD) to 1"
    ));
    steps.push(format!(
        "Re-read {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} and confirm it equals 1"
    ));
    steps.push("Restart Windows for User Account Control to take effect".to_string());

    let mut issue = Issue::new(
        UAC_DISABLED_ID,
        "tweaks",
        "User Account Control (UAC) is disabled",
        "Tweaks & Policies",
        Severity::Critical,
        RiskScore::High,
        "User Account Control (EnableLUA) is set to 0. Disabling UAC removes Windows' built-in administrator elevation boundary and breaks Microsoft Store apps and other AppContainer-based Windows components.",
        format!("{UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 0x0 (expected 0x1)"),
        "Back up EnableLUA, restore it to 1, and restart Windows",
        steps,
    )
    .with_requires_reboot(true)
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

fn build_pol_issue(
    scope: PolScope,
    pol_path: &Path,
    corruption: &PolCorruption,
    backup_dir: &Path,
) -> Issue {
    let path_display = pol_path.display();
    let (title_kind, detail_reason) = match corruption {
        PolCorruption::Empty => (
            "is empty (0 bytes)",
            "File size: 0 bytes (expected 8-byte header 'PReg\\x01\\x00\\x00\\x00')".to_string(),
        ),
        PolCorruption::InvalidHeader { len, actual_header } => (
            "has a corrupt header",
            format!(
                "File size: {len} byte(s)\nActual header bytes: {}\nExpected header bytes: {}",
                format_header_hex(actual_header),
                format_header_hex(PREG_HEADER),
            ),
        ),
    };

    let steps = vec![
        format!(
            "Back up and quarantine the corrupt {path_display} into {}",
            backup_dir.display()
        ),
        format!("Remove the corrupt {path_display}"),
        "Run gpupdate.exe /force to refresh local Group Policy".to_string(),
        format!(
            "Re-read {path_display} and confirm it is absent or begins with a valid PReg header"
        ),
    ];

    let mut issue = Issue::new(
        scope.issue_id(),
        "tweaks",
        format!(
            "Local {} Group Policy file (Registry.pol) {title_kind}",
            scope.label()
        ),
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::High,
        format!(
            "{path_display} {title_kind}. A damaged or 0-byte local Registry.pol file breaks Group Policy processing, causing gpupdate failures and stopping Windows Update or security policies from applying cleanly."
        ),
        format!("Path: {path_display}\n{detail_reason}"),
        format!(
            "Quarantine the corrupt {} Registry.pol file into backups, remove it, and run gpupdate /force",
            scope.label()
        ),
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

fn build_orphaned_av_issue(orphaned: &[OrphanedAvProduct]) -> Issue {
    let any_active_or_snoozed = orphaned.iter().any(|entry| {
        matches!(
            entry.product.product_state.map(decode_av_product_state),
            Some(AvProductState::On | AvProductState::Snoozed)
        )
    });
    let severity = if any_active_or_snoozed {
        Severity::Warning
    } else {
        Severity::Info
    };

    let mut details = Vec::new();
    let mut steps = vec![
        format!(
            "{BY_HAND}Check Settings -> Apps / Programs and Features (and run the vendor's official removal tool if applicable) to ensure the antivirus is fully uninstalled."
        ),
        format!(
            "{BY_HAND}Reboot Windows and confirm in Windows Security -> Virus & threat protection whether Microsoft Defender or your active antivirus is healthy."
        ),
    ];

    for entry in orphaned {
        let name = if entry.product.display_name.is_empty() {
            "(unnamed product)"
        } else {
            &entry.product.display_name
        };
        let state_text = entry
            .product
            .product_state
            .map(|raw| format!("{} (0x{raw:06X})", decode_av_product_state(raw).label()))
            .unwrap_or_else(|| "unknown".to_string());
        let missing = entry
            .missing_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        details.push(format!(
            "Product: {name}\nGUID: {}\nState: {state_text}\nMissing executable(s): {missing}",
            entry.product.instance_guid
        ));
        if !entry.product.instance_guid.is_empty() {
            let quoted_guid = ps_single_quoted(&entry.product.instance_guid);
            steps.push(format!(
                "{BY_HAND}Only if '{name}' is definitely uninstalled, remove its stale SecurityCenter2 record from an elevated PowerShell prompt: Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | Where-Object {{ $_.instanceGuid -eq {quoted_guid} }} | Remove-CimInstance"
            ));
        }
    }

    let count = orphaned.len();
    Issue::new(
        ORPHANED_AV_ID,
        "tweaks",
        format!("{count} orphaned third-party antivirus registration(s) in Windows Security"),
        "Tweaks & Policies",
        severity,
        RiskScore::Low,
        "Windows Security Center (root\\SecurityCenter2) still lists one or more third-party antivirus products whose executable paths on a local fixed drive no longer exist. Leftover registrations can suppress Microsoft Defender or confuse firewall/AV health checks. WinMedic leaves SecurityCenter2 untouched and only reports this finding for manual cleanup.",
        details.join("\n\n"),
        "Finish uninstalling leftover antivirus products or manually remove confirmed stale SecurityCenter2 entries",
        steps,
    )
    .with_advice_only()
}

/// Whether `issue_id` is a repairable finding handled by [`fix`].
pub(crate) fn handles_issue(issue_id: &str) -> bool {
    matches!(
        issue_id,
        UAC_DISABLED_ID | POL_MACHINE_CORRUPT_ID | POL_USER_CORRUPT_ID
    )
}

async fn read_uac_async(reg: Arc<dyn UacRegistry>) -> Result<Option<u32>, String> {
    tokio::task::spawn_blocking(move || reg.read_dword(UAC_POLICY_KEY, ENABLE_LUA_VALUE))
        .await
        .map_err(|e| format!("UAC registry read task failed: {e}"))?
}

async fn write_uac_async(reg: Arc<dyn UacRegistry>, value: u32) -> Result<(), String> {
    tokio::task::spawn_blocking(move || reg.write_dword(UAC_POLICY_KEY, ENABLE_LUA_VALUE, value))
        .await
        .map_err(|e| format!("UAC registry write task failed: {e}"))?
}

async fn read_pol_async(fs: Arc<dyn PolicyFs>, path: PathBuf) -> Result<PolFileRead, String> {
    tokio::task::spawn_blocking(move || fs.read_pol(&path))
        .await
        .map_err(|e| format!("Registry.pol inspection task failed: {e}"))?
}

/// Scan UAC (`EnableLUA`), local Group Policy (`Registry.pol`), and orphaned
/// third-party AV registrations using the injected `seams`.
///
/// Any seam left as `None` is skipped silently so mock tests that do not opt
/// into these checks incur zero OS side effects and zero spurious commands.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    paths: &UacPolPaths,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
    seams: &UacPolSeams,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let mut issues = Vec::new();

    // 1. Disabled UAC (EnableLUA == 0)
    if let Some(reg) = &seams.uac_registry {
        match read_uac_async(Arc::clone(reg)).await {
            Ok(Some(0)) => issues.push(build_uac_issue(config, &paths.backup_dir)),
            Ok(_) => {}
            Err(_) => not_checked.push(UAC_NOT_CHECKED),
        }
    }

    // 2. Corrupt or 0-byte local Group Policy Registry.pol files
    if let Some(fs) = &seams.policy_fs {
        let mut pol_unchecked = false;
        for scope in [PolScope::Machine, PolScope::User] {
            let path = scope.path(paths);
            match read_pol_async(Arc::clone(fs), path.to_path_buf()).await {
                Ok(read) => {
                    if let Some(corruption) = evaluate_pol_file(&read) {
                        issues.push(build_pol_issue(scope, path, &corruption, &paths.backup_dir));
                    }
                }
                Err(_) => pol_unchecked = true,
            }
        }
        if pol_unchecked {
            not_checked.push(POL_NOT_CHECKED);
        }
    }

    // 3. Orphaned third-party AV registrations (advice-only)
    if let Some(path_probe) = &seams.path_probe {
        let query_res = runner
            .query_powershell(AV_PRODUCTS_SCRIPT, Duration::from_secs(20))
            .await;
        match query_res {
            Ok(out) if out.success => match parse_av_products_json(&out.stdout) {
                Ok(AvQueryResult::NamespaceUnavailable) => {}
                Ok(AvQueryResult::Products(products)) => {
                    let roots = KnownRoots::from_windows_root(&paths.windows_root);
                    let orphaned =
                        find_orphaned_av_products(&products, &roots, drive_type, &**path_probe);
                    if !orphaned.is_empty() {
                        issues.push(build_orphaned_av_issue(&orphaned));
                    }
                }
                Err(_) => not_checked.push(ORPHANED_AV_NOT_CHECKED),
            },
            Ok(_) | Err(_) => not_checked.push(ORPHANED_AV_NOT_CHECKED),
        }
    }

    issues
}

/// Apply an opt-in repair for [`UAC_DISABLED_ID`], [`POL_MACHINE_CORRUPT_ID`],
/// or [`POL_USER_CORRUPT_ID`].
pub(crate) async fn fix(
    issue_id: &str,
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    paths: &UacPolPaths,
    seams: &UacPolSeams,
) -> Result<String, String> {
    match issue_id {
        UAC_DISABLED_ID => fix_uac(config, &paths.backup_dir, seams).await,
        POL_MACHINE_CORRUPT_ID => fix_pol(PolScope::Machine, runner, paths, seams).await,
        POL_USER_CORRUPT_ID => fix_pol(PolScope::User, runner, paths, seams).await,
        ORPHANED_AV_ID => Err(
            "Orphaned third-party antivirus registrations are advice-only and are never modified automatically."
                .to_string(),
        ),
        _ => Err(format!("Unknown UAC / Group Policy issue id: {issue_id}")),
    }
}

async fn fix_uac(
    config: &ModuleConfig,
    backup_dir: &Path,
    seams: &UacPolSeams,
) -> Result<String, String> {
    let Some(reg) = &seams.uac_registry else {
        return Err("UAC registry backend is not configured for this tweaks module.".to_string());
    };

    let current = read_uac_async(Arc::clone(reg)).await.map_err(|e| {
        format!("Could not read {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} ({e}). Nothing was changed.")
    })?;
    match current {
        Some(0) => {}
        Some(_) | None => {
            return Ok(
                "User Account Control (EnableLUA) is already enabled - nothing to change."
                    .to_string(),
            );
        }
    }

    let backup_path = if config.auto_backup_registry {
        let dir = backup_dir.to_path_buf();
        let record = tokio::task::spawn_blocking(move || {
            RegBackupManager::with_dir(dir).backup_dword_value(
                UAC_POLICY_KEY,
                ENABLE_LUA_VALUE,
                0,
                "Before re-enabling User Account Control (EnableLUA = 1)",
            )
        })
        .await
        .map_err(|e| format!("Aborted: registry backup task failed ({e}). Nothing was changed."))?
        .map_err(|e| {
            format!(
                "Aborted: the registry backup of '{UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE}' failed ({e}). Nothing was changed."
            )
        })?;
        Some(record.file_path)
    } else {
        None
    };

    let backup_suffix = backup_path
        .as_deref()
        .map(|p| format!(" Backup saved at {p}."))
        .unwrap_or_default();

    write_uac_async(Arc::clone(reg), 1).await.map_err(|e| {
        format!("Could not set {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} to 1 ({e}).{backup_suffix}")
    })?;

    let after = read_uac_async(Arc::clone(reg)).await.map_err(|e| {
        format!(
            "Wrote {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 1, but could not re-read it to verify ({e}).{backup_suffix}"
        )
    })?;
    if after != Some(1) {
        return Err(format!(
            "Wrote {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 1, but read-back returned {} instead of 1.{backup_suffix}",
            after.map_or_else(|| "nothing".to_string(), |v| format!("0x{v:x}"))
        ));
    }

    Ok(format!(
        "Re-enabled User Account Control ({UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 1).{backup_suffix} Restart Windows for the change to take effect."
    ))
}

async fn fix_pol(
    scope: PolScope,
    runner: &dyn CommandRunner,
    paths: &UacPolPaths,
    seams: &UacPolSeams,
) -> Result<String, String> {
    let Some(fs) = &seams.policy_fs else {
        return Err(
            "Group Policy filesystem backend is not configured for this tweaks module.".to_string(),
        );
    };

    let pol_path = scope.path(paths).to_path_buf();
    let before = read_pol_async(Arc::clone(fs), pol_path.clone())
        .await
        .map_err(|e| {
            format!(
                "Could not inspect {} ({e}). Nothing was changed.",
                pol_path.display()
            )
        })?;
    if evaluate_pol_file(&before).is_none() {
        return Ok(format!(
            "{} is absent or already has a valid PReg header - nothing to change.",
            pol_path.display()
        ));
    }
    if let PolFileRead::Present { len, .. } = before
        && len > MAX_POL_BACKUP_BYTES
    {
        return Err(format!(
            "Aborted: {} is {len} bytes (above the {MAX_POL_BACKUP_BYTES} byte automatic quarantine limit). Inspect it manually. Nothing was changed.",
            pol_path.display()
        ));
    }

    let fs_read = Arc::clone(fs);
    let path_for_read = pol_path.clone();
    let bytes = tokio::task::spawn_blocking(move || fs_read.read_all(&path_for_read))
        .await
        .map_err(|e| format!("Aborted: Registry.pol read task failed ({e}). Nothing was changed."))?
        .map_err(|e| {
            format!(
                "Aborted: could not read {} for quarantine ({e}). Nothing was changed.",
                pol_path.display()
            )
        })?;

    let backup_name = format!(
        "pol_{}_{}.Registry.pol.bak",
        scope.slug(),
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    );
    let backup_dir = paths.backup_dir.clone();
    let backup_path = tokio::task::spawn_blocking(move || {
        RegBackupManager::with_dir(backup_dir).save_copy(&backup_name, &bytes)
    })
    .await
    .map_err(|e| {
        format!("Aborted: Registry.pol quarantine task failed ({e}). Nothing was changed.")
    })?
    .map_err(|e| {
        format!(
            "Aborted: could not quarantine {} into backups ({e}). Nothing was changed.",
            pol_path.display()
        )
    })?;

    let fs_rm = Arc::clone(fs);
    let path_for_rm = pol_path.clone();
    tokio::task::spawn_blocking(move || fs_rm.remove_file(&path_for_rm))
        .await
        .map_err(|e| {
            format!(
                "Registry.pol removal task failed ({e}). Quarantine copy saved at {}.",
                backup_path.display()
            )
        })?
        .map_err(|e| {
            format!(
                "Could not remove corrupt {} ({e}). Quarantine copy saved at {}.",
                pol_path.display(),
                backup_path.display()
            )
        })?;

    let gpupdate_warning = match runner
        .run("gpupdate.exe", &["/force"], Duration::from_secs(60))
        .await
    {
        Ok(out) if out.success => None,
        Ok(out) => {
            let detail = [out.stderr.trim(), out.stdout.trim()]
                .join(" ")
                .trim()
                .to_string();
            let code = out
                .exit_code
                .map_or_else(|| "unknown".to_string(), |c| c.to_string());
            Some(if detail.is_empty() {
                format!("gpupdate /force exited with code {code}")
            } else {
                format!("gpupdate /force exited with code {code}: {detail}")
            })
        }
        Err(e) => Some(format!("gpupdate /force failed to run: {e}")),
    };

    let after = read_pol_async(Arc::clone(fs), pol_path.clone())
        .await
        .map_err(|e| {
            let extra = gpupdate_warning
                .as_deref()
                .map(|w| format!(" Warning: {w}."))
                .unwrap_or_default();
            format!(
                "Removed corrupt {}, but could not re-read it to verify ({e}). Quarantine copy saved at {}.{extra}",
                pol_path.display(),
                backup_path.display()
            )
        })?;
    if evaluate_pol_file(&after).is_some() {
        let extra = gpupdate_warning
            .as_deref()
            .map(|w| format!(" ({w})"))
            .unwrap_or_default();
        return Err(format!(
            "{} is still empty or has an invalid header after quarantine and gpupdate /force{extra}. Quarantine copy saved at {}.",
            pol_path.display(),
            backup_path.display()
        ));
    }

    let state_note = match after {
        PolFileRead::Missing => "removed",
        PolFileRead::Present { .. } => "recreated with a valid PReg header",
    };
    let warning_suffix = gpupdate_warning
        .as_deref()
        .map(|w| format!(" Note: {w}; run `gpupdate /force` manually or restart Windows."))
        .unwrap_or_default();

    Ok(format!(
        "Quarantined corrupt {} Registry.pol to {} and verified {} is {state_note}.{warning_suffix}",
        scope.label(),
        backup_path.display(),
        pol_path.display()
    ))
}

#[cfg(test)]
#[path = "uac_pol_tests.rs"]
mod tests;
