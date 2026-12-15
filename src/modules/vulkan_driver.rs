//! Khronos Vulkan ICD driver health and stale registry cleanup.
//!
//! Windows' Vulkan loader reads registered Installable Client Drivers (ICDs)
//! from two registry keys:
//! - `HKLM\SOFTWARE\Khronos\Vulkan\Drivers` (64-bit)
//! - `HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers` (32-bit / WOW64)
//!
//! Per the Khronos Vulkan Loader specification, each value name is the full
//! path to an ICD `.json` manifest and its `REG_DWORD` data is `0` when
//! active; any non-zero DWORD disables the entry and is ignored here.
//!
//! When an active entry's `.json` manifest or the `ICD.library_path` DLL it
//! references is provably missing on a local fixed drive, we cross-check
//! connected graphics adapters' driver keys (`VulkanDriverName`,
//! `VulkanDriverNameWow`, and active DriverStore package folders):
//! - If the broken entry belongs to an active GPU's driver package, emit an
//!   advice-only finding advising a clean GPU driver reinstall.
//! - If it is a dead leftover from an uninstalled/old GPU driver, offer a
//!   `RiskScore::High` (unticked) cleanup repair that backs up the value via
//!   [`RegBackupManager`], deletes the registry value, and verifies removal by
//!   reading it back.
//!
//! Entries on network shares, removable/mapped drives, or inaccessible/locked
//! volumes are never flagged.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::Repaired;
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, windows_root};
use crate::utils::pnp::{PnpDevice, slug};
use crate::utils::registry::{self, RegKeyValues, RegValue};
use crate::utils::system_info::{DriveTypeSource, on_fixed_drive, real_drive_type};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// 64-bit Khronos Vulkan ICD registry key.
pub const VULKAN_DRIVERS_KEY_X64: &str = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
/// 32-bit (WOW64) Khronos Vulkan ICD registry key.
pub const VULKAN_DRIVERS_KEY_X86: &str = r"HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers";

/// Finding ID prefix for dead/orphaned Khronos Vulkan ICD entries (repairable).
pub const ORPHAN_ID_PREFIX: &str = "dev_vulkan_orphan_";
/// Finding ID prefix for broken Vulkan drivers belonging to an active GPU (advice-only).
pub const ACTIVE_ID_PREFIX: &str = "dev_vulkan_driver_";

/// Unchecked note emitted when Vulkan ICD keys or active GPU driver keys
/// cannot be inspected.
pub const VULKAN_NOT_CHECKED: &str = "Vulkan ICD driver entries were not checked: the Khronos Vulkan or GPU driver registry keys could not be read.";

/// Setup class GUID of Windows display adapters (same as `opengl_driver`).
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
const CLASS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Class";

/// Registry values in a display adapter's driver key that hold DriverStore
/// package paths.
const GPU_PATH_VALUES: &[&str] = &[
    "VulkanDriverName",
    "VulkanDriverNameWow",
    "UserModeDriverName",
    "UserModeDriverNameWow",
    "OpenGLDriverName",
    "OpenGLDriverNameWow",
    "D3DVendorName",
    "D3DVendorNameWoW",
    "OpenGLVendorName",
    "OpenGLVendorNameWow",
];

/// Architecture view of a Khronos Vulkan `Drivers` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VulkanArch {
    X64,
    X86,
}

impl VulkanArch {
    pub fn key(self) -> &'static str {
        match self {
            Self::X64 => VULKAN_DRIVERS_KEY_X64,
            Self::X86 => VULKAN_DRIVERS_KEY_X86,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::X64 => "64-bit",
            Self::X86 => "32-bit",
        }
    }

    fn id_tag(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }

    fn system_dir_name(self) -> &'static str {
        match self {
            Self::X64 => "System32",
            Self::X86 => "SysWOW64",
        }
    }
}

/// Result of probing a file on disk without confusing volume/access errors
/// with a genuinely missing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCheck {
    Present,
    Missing,
    Inaccessible,
}

/// Injectable filesystem seam so tests inspect temp dirs or simulated
/// inaccessible volumes with zero host OS side effects.
pub trait VulkanFs: Send + Sync {
    fn check_file(&self, path: &Path) -> FileCheck;
    fn read_to_string(&self, path: &Path) -> Result<String, String>;
}

/// Production [`VulkanFs`] using `Path::try_exists` (so locked/damaged volumes
/// return [`FileCheck::Inaccessible`], never [`FileCheck::Missing`]).
#[derive(Debug, Default)]
pub struct RealVulkanFs;

impl VulkanFs for RealVulkanFs {
    fn check_file(&self, path: &Path) -> FileCheck {
        match path.try_exists() {
            Ok(true) => FileCheck::Present,
            Ok(false) => FileCheck::Missing,
            Err(_) => FileCheck::Inaccessible,
        }
    }

    fn read_to_string(&self, path: &Path) -> Result<String, String> {
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Injectable UTF-16 registry seam for reading Khronos Vulkan ICD keys and
/// verifying value existence without `reg.exe` console OEM codepage mangling.
pub trait VulkanRegistry: Send + Sync {
    /// Read all `REG_DWORD` values under `key_path` with full UTF-16 fidelity.
    fn read_dword_values(&self, key_path: &str) -> Result<Vec<RegValue>, String>;
    /// Check whether a value named `value_name` exists under `key_path` using
    /// exact UTF-16 lookup.
    fn value_exists(&self, key_path: &str, value_name: &str) -> Result<bool, String>;
}

/// Host environment dependencies injected into Vulkan ICD scanning and repair.
#[derive(Clone)]
pub struct VulkanEnv {
    pub drive_type: DriveTypeSource,
    pub windows_root: PathBuf,
    pub fs: Arc<dyn VulkanFs>,
    registry: Option<Arc<dyn VulkanRegistry>>,
}

impl VulkanEnv {
    /// Environment backed by this Windows PC's real drive table, `%SystemRoot%`,
    /// and filesystem.
    pub fn for_this_pc() -> Self {
        Self {
            drive_type: real_drive_type(),
            windows_root: windows_root(),
            fs: Arc::new(RealVulkanFs),
            registry: None,
        }
    }

    /// Construct a custom environment for deterministic tests.
    pub fn custom(
        drive_type: DriveTypeSource,
        windows_root: PathBuf,
        fs: Arc<dyn VulkanFs>,
    ) -> Self {
        Self {
            drive_type,
            windows_root,
            fs,
            registry: None,
        }
    }

    /// Inject a custom UTF-16 [`VulkanRegistry`] seam (for tests exercising
    /// native Unicode registry reads and read-back verification without
    /// touching host HKLM).
    pub fn with_registry(mut self, registry: Arc<dyn VulkanRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }
}

/// Why an active Khronos Vulkan ICD registry entry is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokenReason {
    /// The registered `.json` manifest file does not exist on a fixed drive.
    ManifestMissing,
    /// The `.json` manifest exists, but its `ICD.library_path` DLL does not
    /// exist on a fixed drive.
    LibraryMissing {
        library_path_raw: String,
        resolved_path: PathBuf,
    },
}

/// One broken active Khronos Vulkan ICD entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenVulkanIcd {
    pub arch: VulkanArch,
    /// Exact registry value name (the manifest path as stored in the registry).
    pub manifest_path: String,
    pub reason: BrokenReason,
}

impl BrokenVulkanIcd {
    pub fn manifest_file_name(&self) -> &str {
        self.manifest_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&self.manifest_path)
    }

    /// Stable finding ID for an orphaned Vulkan ICD entry.
    pub fn orphan_issue_id(&self) -> String {
        orphan_issue_id(self.arch, &self.manifest_path)
    }
}

/// Stable finding ID for an orphaned Vulkan ICD entry under `arch`.
pub fn orphan_issue_id(arch: VulkanArch, manifest_path: &str) -> String {
    let file = manifest_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(manifest_path);
    let file_slug: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let digest = Sha256::digest(manifest_path.to_lowercase().as_bytes());
    let short_hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{ORPHAN_ID_PREFIX}{}_{file_slug}_{short_hash}",
        arch.id_tag()
    )
}

/// Stable finding ID for an active graphics card whose Vulkan ICD is broken.
pub fn active_gpu_issue_id(card: &PnpDevice) -> String {
    format!("{ACTIVE_ID_PREFIX}{}", slug(&card.instance_id))
}

/// Parse the `ICD.library_path` string from a Khronos Vulkan ICD JSON manifest.
pub fn parse_icd_library_path(json_text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json_text).ok()?;
    let raw = value
        .get("ICD")
        .and_then(|icd| icd.get("library_path"))
        .and_then(|lp| lp.as_str())?
        .trim();
    (!raw.is_empty()).then(|| raw.to_string())
}

/// Normalize a Windows path lexically (collapsing `.` and `..` components) so
/// relative paths like `C:\Dir\.\amdvlk64.dll` or `C:\Dir\sub\..\amdvlk64.dll`
/// compare and display cleanly without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_has_unjudgeable_chars(raw: &str) -> bool {
    raw.contains(['%', '?', '\0'])
}

/// Whether a relative path inside `<SystemRoot>\System32` is exempt from
/// Windows WOW64 file-system redirection.
///
/// Per Microsoft's WOW64 File System Redirector rules, 32-bit processes
/// accessing `%windir%\System32` are redirected to `SysWOW64` except for these
/// shared subdirectories (notably `DriverStore`, where DCH 32-bit and 64-bit
/// GPU drivers both live).
fn is_wow64_exempt_system32_subpath(rest: &[&std::ffi::OsStr]) -> bool {
    let Some(first) = rest.first().and_then(|s| s.to_str()) else {
        return false;
    };
    if first.eq_ignore_ascii_case("driverstore")
        || first.eq_ignore_ascii_case("catroot")
        || first.eq_ignore_ascii_case("catroot2")
        || first.eq_ignore_ascii_case("logfiles")
        || first.eq_ignore_ascii_case("spool")
    {
        return true;
    }
    first.eq_ignore_ascii_case("drivers")
        && rest
            .get(1)
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("etc"))
}

fn component_eq_ignore_ascii_case(a: Component<'_>, b: Component<'_>) -> bool {
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            let sa = pa.as_os_str().to_string_lossy();
            let sb = pb.as_os_str().to_string_lossy();
            let sa = sa.strip_prefix(r"\\?\").unwrap_or(&sa);
            let sb = sb.strip_prefix(r"\\?\").unwrap_or(&sb);
            sa.eq_ignore_ascii_case(sb)
        }
        (Component::RootDir, Component::RootDir) => true,
        (Component::Normal(na), Component::Normal(nb)) => na
            .to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy()),
        _ => a == b,
    }
}

/// Apply Windows WOW64 file-system redirection for 32-bit (`VulkanArch::X86`)
/// paths under `<SystemRoot>\System32\...` (redirected to `SysWOW64\...`,
/// excluding WOW64-exempt subdirectories such as `DriverStore`) and
/// `<SystemRoot>\Sysnative\...` (resolved to `System32\...`).
///
/// Returns `None` for 64-bit entries or paths not subject to WOW64 redirection.
fn wow64_redirected_path(windows_root: &Path, arch: VulkanArch, path: &Path) -> Option<PathBuf> {
    if arch != VulkanArch::X86 {
        return None;
    }
    let norm_root = normalize_lexical(windows_root);
    let norm_path = normalize_lexical(path);
    let root_comps: Vec<Component<'_>> = norm_root.components().collect();
    let path_comps: Vec<Component<'_>> = norm_path.components().collect();

    if root_comps.is_empty() || path_comps.len() <= root_comps.len() + 1 {
        return None;
    }
    if !root_comps
        .iter()
        .zip(&path_comps)
        .all(|(&rc, &pc)| component_eq_ignore_ascii_case(rc, pc))
    {
        return None;
    }

    let Component::Normal(sys_seg) = path_comps[root_comps.len()] else {
        return None;
    };
    let sys_seg = sys_seg.to_string_lossy();
    let tail: Vec<&std::ffi::OsStr> = path_comps[root_comps.len() + 1..]
        .iter()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(*s),
            _ => None,
        })
        .collect();
    if tail.is_empty() || tail.len() != path_comps.len() - (root_comps.len() + 1) {
        return None;
    }

    let target_dir = if sys_seg.eq_ignore_ascii_case("system32") {
        if is_wow64_exempt_system32_subpath(&tail) {
            return None;
        }
        "SysWOW64"
    } else if sys_seg.eq_ignore_ascii_case("sysnative") {
        "System32"
    } else {
        return None;
    };

    let mut redirected = norm_root.join(target_dir);
    for seg in tail {
        redirected.push(seg);
    }
    Some(redirected)
}

/// Resolve `path` as seen by a process of `arch`, applying WOW64 redirection
/// for 32-bit entries referencing `<SystemRoot>\System32\...` or `Sysnative\...`.
fn effective_icd_path(env: &VulkanEnv, arch: VulkanArch, path: &Path) -> PathBuf {
    let normalized = normalize_lexical(path);
    wow64_redirected_path(&env.windows_root, arch, &normalized).unwrap_or(normalized)
}

/// Inspect a single active (`DWORD == 0`) Khronos Vulkan ICD entry against
/// `env`. Returns `Some(BrokenReason)` only when the manifest or its target
/// DLL is provably missing on a local fixed drive.
pub fn check_icd_entry(
    env: &VulkanEnv,
    arch: VulkanArch,
    manifest_path: &str,
) -> Option<BrokenReason> {
    let trimmed = manifest_path.trim();
    if trimmed.is_empty() || path_has_unjudgeable_chars(trimmed) {
        return None;
    }
    let manifest = Path::new(trimmed);
    if !manifest.is_absolute() || !on_fixed_drive(manifest, &*env.drive_type) {
        return None;
    }
    let effective_manifest = effective_icd_path(env, arch, manifest);
    if !on_fixed_drive(&effective_manifest, &*env.drive_type) {
        return None;
    }

    match env.fs.check_file(&effective_manifest) {
        FileCheck::Missing => return Some(BrokenReason::ManifestMissing),
        FileCheck::Inaccessible => return None,
        FileCheck::Present => {}
    }

    let Ok(json_text) = env.fs.read_to_string(&effective_manifest) else {
        // Locked/unreadable manifest file: never flag as missing.
        return None;
    };
    let library_raw = parse_icd_library_path(&json_text)?;
    if path_has_unjudgeable_chars(&library_raw) {
        return None;
    }

    let has_separator = library_raw.contains(['\\', '/']);
    let lib_as_path = Path::new(&library_raw);

    if has_separator && lib_as_path.is_absolute() {
        if !on_fixed_drive(lib_as_path, &*env.drive_type) {
            return None;
        }
        let effective_lib = effective_icd_path(env, arch, lib_as_path);
        if !on_fixed_drive(&effective_lib, &*env.drive_type) {
            return None;
        }
        return match env.fs.check_file(&effective_lib) {
            FileCheck::Missing => Some(BrokenReason::LibraryMissing {
                library_path_raw: library_raw,
                resolved_path: effective_lib,
            }),
            FileCheck::Present | FileCheck::Inaccessible => None,
        };
    }

    let manifest_dir = effective_manifest.parent()?;
    let beside_manifest = effective_icd_path(env, arch, &manifest_dir.join(&library_raw));
    if !on_fixed_drive(&beside_manifest, &*env.drive_type) {
        return None;
    }

    if has_separator {
        return match env.fs.check_file(&beside_manifest) {
            FileCheck::Missing => Some(BrokenReason::LibraryMissing {
                library_path_raw: library_raw,
                resolved_path: beside_manifest,
            }),
            FileCheck::Present | FileCheck::Inaccessible => None,
        };
    }

    // Bare filename (e.g. "nvoglv64.dll"): Windows LoadLibrary searches both
    // the manifest directory and System32 / SysWOW64. Only flag when provably
    // missing from both locations on fixed drives.
    let system_candidate = normalize_lexical(
        &env.windows_root
            .join(arch.system_dir_name())
            .join(&library_raw),
    );
    if !on_fixed_drive(&system_candidate, &*env.drive_type) {
        return None;
    }
    match (
        env.fs.check_file(&beside_manifest),
        env.fs.check_file(&system_candidate),
    ) {
        (FileCheck::Missing, FileCheck::Missing) => Some(BrokenReason::LibraryMissing {
            library_path_raw: library_raw,
            resolved_path: beside_manifest,
        }),
        _ => None,
    }
}

/// Filter `values` from a Khronos `Drivers` key to active (`REG_DWORD == 0`)
/// manifest paths, ignoring disabled (non-zero), non-DWORD, empty, and
/// `(Default)` placeholder entries.
pub fn active_icd_paths(values: &[RegValue]) -> Vec<String> {
    values
        .iter()
        .filter(|v| {
            !v.name.is_empty()
                && !(v.name.starts_with('(') && v.name.ends_with(')'))
                && v.kind.eq_ignore_ascii_case("REG_DWORD")
                && v.number() == Some(0)
        })
        .map(|v| v.name.clone())
        .collect()
}

/// Enumerate `REG_DWORD` values from an open [`winreg::RegKey`] with full
/// UTF-16 Unicode fidelity.
#[cfg(windows)]
fn read_dword_values_in_key(key: &winreg::RegKey) -> Vec<RegValue> {
    use winreg::enums::RegType::REG_DWORD;
    use winreg::types::FromRegValue;

    let mut out = Vec::new();
    for (name, val) in key.enum_values().flatten() {
        if val.vtype != REG_DWORD || name.is_empty() {
            continue;
        }
        if let Ok(num) = u32::from_reg_value(&val) {
            out.push(RegValue {
                name,
                kind: "REG_DWORD".to_string(),
                data: format!("0x{num:x}"),
            });
        }
    }
    out
}

/// Check whether `value_name` exists in an open [`winreg::RegKey`] using exact
/// UTF-16 lookup (`RegQueryValueExW`), avoiding console OEM codepage mangling.
#[cfg(windows)]
fn value_exists_in_key(
    key: &winreg::RegKey,
    key_path: &str,
    value_name: &str,
) -> Result<bool, String> {
    match key.get_raw_value(value_name) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{key_path}\\{value_name} could not be read: {e}")),
    }
}

/// Open an HKLM Vulkan registry key in the 64-bit view (`KEY_WOW64_64KEY`),
/// returning `Ok(None)` when the key does not exist.
#[cfg(windows)]
fn open_hklm_key_winreg(key_path: &str) -> Result<Option<winreg::RegKey>, String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let subkey = key_path
        .strip_prefix(r"HKLM\")
        .or_else(|| key_path.strip_prefix(r"HKEY_LOCAL_MACHINE\"))
        .ok_or_else(|| format!("Unsupported registry hive for Vulkan key: {key_path}"))?;

    match winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(k) => Ok(Some(k)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{key_path} could not be read: {e}")),
    }
}

/// Enumerate `REG_DWORD` values directly via `winreg` with full UTF-16 Unicode
/// fidelity on live Windows.
#[cfg(windows)]
fn read_dword_values_winreg(key_path: &str) -> Result<Vec<RegValue>, String> {
    Ok(open_hklm_key_winreg(key_path)?
        .map(|key| read_dword_values_in_key(&key))
        .unwrap_or_default())
}

/// Check whether `value_name` exists directly via `winreg` (`RegQueryValueExW`)
/// with full UTF-16 Unicode fidelity on live Windows.
#[cfg(windows)]
fn value_exists_winreg(key_path: &str, value_name: &str) -> Result<bool, String> {
    let Some(key) = open_hklm_key_winreg(key_path)? else {
        return Ok(false);
    };
    value_exists_in_key(&key, key_path, value_name)
}

/// Read all values under one Khronos Vulkan `Drivers` key. Prefers an injected
/// [`VulkanRegistry`], uses `winreg` on a live runner for full UTF-16 fidelity,
/// and falls back to `reg.exe query` on mock runners.
async fn read_vulkan_key_values(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
    arch: VulkanArch,
) -> Result<Vec<RegValue>, String> {
    let key = arch.key();
    if let Some(reg) = env.registry.clone() {
        let owned_key = key.to_string();
        return tokio::task::spawn_blocking(move || reg.read_dword_values(&owned_key))
            .await
            .map_err(|e| format!("Vulkan registry read failed: {e}"))?;
    }

    #[cfg(windows)]
    if runner.registry_string_values(key).is_some() {
        let owned_key = key.to_string();
        return tokio::task::spawn_blocking(move || read_dword_values_winreg(&owned_key))
            .await
            .map_err(|e| format!("Vulkan registry read failed: {e}"))?;
    }

    let Some(keys) = registry::query(runner, key, false).await? else {
        return Ok(Vec::new());
    };
    let wanted = registry::expand_hive(key);
    Ok(keys
        .into_iter()
        .find(|k| registry::expand_hive(&k.key).eq_ignore_ascii_case(&wanted))
        .map(|k| k.values)
        .unwrap_or_default())
}

/// Check whether `value_name` still exists under `key`. Prefers an injected
/// [`VulkanRegistry`], uses `winreg` (UTF-16) on a live runner so non-OEM
/// Unicode paths are never mangled by `reg.exe query`, and falls back to
/// `registry::query_value` on mock runners.
async fn vulkan_value_exists(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
    key: &str,
    value_name: &str,
) -> Result<bool, String> {
    if let Some(reg) = env.registry.clone() {
        let owned_key = key.to_string();
        let owned_value = value_name.to_string();
        return tokio::task::spawn_blocking(move || reg.value_exists(&owned_key, &owned_value))
            .await
            .map_err(|e| format!("Vulkan registry read-back failed: {e}"))?;
    }

    #[cfg(windows)]
    if runner.registry_string_values(key).is_some() {
        let owned_key = key.to_string();
        let owned_value = value_name.to_string();
        return tokio::task::spawn_blocking(move || value_exists_winreg(&owned_key, &owned_value))
            .await
            .map_err(|e| format!("Vulkan registry read-back failed: {e}"))?;
    }

    Ok(registry::query_value(runner, key, value_name)
        .await?
        .is_some())
}

/// Whether `device` is a connected display adapter (graphics card), regardless
/// of whether Device Manager currently reports a problem code for it.
fn is_display_adapter(device: &PnpDevice) -> bool {
    device.class.eq_ignore_ascii_case("Display") || has_display_driver_key(&device.driver)
}

fn has_display_driver_key(driver: &str) -> bool {
    driver.split_once('\\').is_some_and(|(class, number)| {
        class.eq_ignore_ascii_case(DISPLAY_CLASS)
            && number.len() == 4
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Extract the lowercase `...\DriverStore\FileRepository\<package>` folder
/// prefix from a path inside the Windows Driver Store, if applicable.
fn driver_store_package_dir(path: &str) -> Option<String> {
    let normalized = path.trim().replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let marker = r"\driverstore\filerepository\";
    let idx = lower.find(marker)?;
    let after_marker = idx + marker.len();
    let rest = &lower[after_marker..];
    let pkg_end = rest.find('\\').unwrap_or(rest.len());
    if pkg_end == 0 {
        return None;
    }
    Some(lower[..after_marker + pkg_end].to_string())
}

fn canonical_compare_path(path: &str) -> String {
    normalize_lexical(Path::new(&path.trim().replace('/', "\\")))
        .to_string_lossy()
        .to_ascii_lowercase()
}

/// Active GPU driver metadata used to tell whether a broken Vulkan ICD belongs
/// to an installed graphics card or is a stale leftover.
#[derive(Debug, Clone)]
struct ActiveGpuContext {
    card: PnpDevice,
    driver_key: String,
    provider: String,
    driver_version: String,
    inf_path: String,
    vulkan_manifests: Vec<String>,
    driver_store_packages: Vec<String>,
}

impl ActiveGpuContext {
    fn from_driver_key(card: &PnpDevice, driver_key: String, values: &RegKeyValues) -> Self {
        let get_str = |name: &str| {
            values
                .value(name)
                .map(|v| v.data.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("?")
                .to_string()
        };
        let provider = values
            .value("ProviderName")
            .map(|v| v.data.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("the graphics card's maker")
            .to_string();

        let mut vulkan_manifests = Vec::new();
        for name in ["VulkanDriverName", "VulkanDriverNameWow"] {
            if let Some(val) = values.value(name) {
                for entry in val.data.split(r"\0") {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() {
                        vulkan_manifests.push(canonical_compare_path(trimmed));
                    }
                }
            }
        }

        let mut driver_store_packages = Vec::new();
        for &name in GPU_PATH_VALUES {
            if let Some(val) = values.value(name) {
                for entry in val.data.split(r"\0") {
                    if let Some(pkg) = driver_store_package_dir(entry)
                        && !driver_store_packages.contains(&pkg)
                    {
                        driver_store_packages.push(pkg);
                    }
                }
            }
        }

        Self {
            card: card.clone(),
            driver_key,
            provider,
            driver_version: get_str("DriverVersion"),
            inf_path: get_str("InfPath"),
            vulkan_manifests,
            driver_store_packages,
        }
    }

    fn owns_broken_icd(&self, broken: &BrokenVulkanIcd, windows_root: &Path) -> bool {
        let canonical_for_arch = |raw: &str| {
            let trimmed = raw.trim().replace('/', "\\");
            let path = Path::new(&trimmed);
            let resolved = wow64_redirected_path(windows_root, broken.arch, path)
                .unwrap_or_else(|| normalize_lexical(path));
            resolved.to_string_lossy().to_ascii_lowercase()
        };
        let manifest_norm = canonical_compare_path(&broken.manifest_path);
        let manifest_effective = canonical_for_arch(&broken.manifest_path);
        if self.vulkan_manifests.iter().any(|m| {
            m == &manifest_norm
                || m == &manifest_effective
                || canonical_for_arch(m) == manifest_effective
        }) {
            return true;
        }
        if let Some(pkg) = driver_store_package_dir(&broken.manifest_path)
            && self.driver_store_packages.iter().any(|p| p == &pkg)
        {
            return true;
        }
        if let BrokenReason::LibraryMissing { resolved_path, .. } = &broken.reason
            && let Some(pkg) = driver_store_package_dir(&resolved_path.to_string_lossy())
            && self.driver_store_packages.iter().any(|p| p == &pkg)
        {
            return true;
        }
        false
    }
}

async fn load_active_gpus(
    runner: &dyn CommandRunner,
    devices: &[PnpDevice],
) -> Result<Vec<ActiveGpuContext>, String> {
    let mut gpus = Vec::new();
    for card in devices.iter().filter(|d| is_display_adapter(d)) {
        if !has_display_driver_key(&card.driver) {
            continue;
        }
        let key = format!(r"{CLASS_KEY}\{}", card.driver);
        let wanted = registry::expand_hive(&key);
        let Some(keys) = registry::query(runner, &key, false).await? else {
            continue;
        };
        if let Some(values) = keys
            .into_iter()
            .find(|found| registry::expand_hive(&found.key).eq_ignore_ascii_case(&wanted))
        {
            gpus.push(ActiveGpuContext::from_driver_key(card, key, &values));
        }
    }
    Ok(gpus)
}

fn describe_broken_reason(broken: &BrokenVulkanIcd) -> String {
    match &broken.reason {
        BrokenReason::ManifestMissing => {
            format!(
                "{} ({}): {} - manifest JSON does not exist",
                broken.arch.key(),
                broken.arch.label(),
                broken.manifest_path
            )
        }
        BrokenReason::LibraryMissing {
            library_path_raw,
            resolved_path,
        } => {
            format!(
                "{} ({}): {} - ICD.library_path \"{}\" -> {} does not exist",
                broken.arch.key(),
                broken.arch.label(),
                broken.manifest_path,
                library_path_raw,
                resolved_path.display()
            )
        }
    }
}

fn active_gpu_finding(
    module_id: &str,
    gpu: &ActiveGpuContext,
    broken_list: &[&BrokenVulkanIcd],
) -> Issue {
    let label = gpu.card.label();
    let mut details = format!(
        "Graphics card: {}\nInstance ID: {}\nDriver: {} {} ({})\nDriver key: {}",
        if gpu.card.name.is_empty() {
            "(no name)"
        } else {
            &gpu.card.name
        },
        gpu.card.instance_id,
        gpu.provider,
        gpu.driver_version,
        gpu.inf_path,
        gpu.driver_key
    );
    for broken in broken_list {
        details.push('\n');
        details.push_str(&describe_broken_reason(broken));
    }

    Issue::new(
        active_gpu_issue_id(&gpu.card),
        module_id,
        format!("Windows cannot load the Vulkan driver of {label}"),
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::High,
        format!(
            "An active Khronos Vulkan ICD registry entry for {label} points to a missing manifest JSON or missing Vulkan driver DLL. Games and programs that use Vulkan may fail to start or fall back unexpectedly, even while Direct3D still works."
        ),
        details,
        format!(
            "Perform a clean reinstall of the graphics driver from {}",
            gpu.provider
        ),
        vec![
            format!(
                "{BY_HAND}Download the latest graphics driver for {label} from {}",
                gpu.provider
            ),
            format!(
                "{BY_HAND}Perform a clean graphics driver reinstall (optionally removing the broken driver package with DDU in Safe Mode first) so the Vulkan ICD manifest and DLL are restored"
            ),
            format!("{BY_HAND}Restart Windows after reinstalling the graphics driver"),
        ],
    )
    .with_advice_only()
}

fn orphan_icd_finding(module_id: &str, broken: &BrokenVulkanIcd, backing_up: bool) -> Issue {
    let key = broken.arch.key();
    let file = broken.manifest_file_name();
    let reason_summary = match &broken.reason {
        BrokenReason::ManifestMissing => {
            format!(
                "the manifest file {} does not exist on disk",
                broken.manifest_path
            )
        }
        BrokenReason::LibraryMissing { resolved_path, .. } => {
            format!(
                "its manifest {} points to a missing Vulkan DLL ({})",
                broken.manifest_path,
                resolved_path.display()
            )
        }
    };

    let mut steps = Vec::new();
    if backing_up {
        steps.push(format!(
            "Back up \"{}\" of {key} to the registry backups",
            broken.manifest_path
        ));
    }
    steps.push(format!(
        "reg delete \"{key}\" /v \"{}\" /f",
        broken.manifest_path
    ));
    steps.push("Read the Vulkan Drivers registry key back to confirm removal".to_string());

    let mut issue = Issue::new(
        broken.orphan_issue_id(),
        module_id,
        format!("Dead Vulkan ICD registry entry ({}): {file}", broken.arch.label()),
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::High,
        format!(
            "An active {} Khronos Vulkan driver entry ({file}) points to a leftover from an uninstalled or old graphics driver where {reason_summary}. Stale Vulkan ICD entries can cause Vulkan loader errors or startup delays in games and graphics applications.",
            broken.arch.label()
        ),
        format!(
            "{}\nRegistry value: \"{}\" = REG_DWORD 0x0 (active)\nActive GPU match: none (stale/orphaned leftover)",
            describe_broken_reason(broken),
            broken.manifest_path
        ),
        if backing_up {
            "Back up and remove the dead Vulkan ICD registry entry".to_string()
        } else {
            "Remove the dead Vulkan ICD registry entry".to_string()
        },
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::Leftovers)
    .with_pace(RepairPace::Quick);
    issue.is_selected = false;
    issue
}

async fn collect_broken_icds(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
) -> Result<Vec<BrokenVulkanIcd>, String> {
    let mut broken = Vec::new();
    for arch in [VulkanArch::X64, VulkanArch::X86] {
        let values = read_vulkan_key_values(runner, env, arch).await?;
        for manifest_path in active_icd_paths(&values) {
            if let Some(reason) = check_icd_entry(env, arch, &manifest_path) {
                broken.push(BrokenVulkanIcd {
                    arch,
                    manifest_path,
                    reason,
                });
            }
        }
    }
    Ok(broken)
}

/// Inspect both 64-bit and 32-bit Khronos Vulkan ICD registry keys and return
/// findings for broken entries (advice-only for active GPUs, repairable high-risk
/// unticked findings for stale/orphaned leftovers).
pub async fn findings(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
    devices: &[PnpDevice],
    module_id: &str,
    backing_up: bool,
) -> Result<Vec<Issue>, String> {
    let broken = collect_broken_icds(runner, env).await?;
    if broken.is_empty() {
        return Ok(Vec::new());
    }

    let active_gpus = load_active_gpus(runner, devices).await?;
    let mut issues = Vec::new();
    let mut by_gpu: BTreeMap<usize, Vec<&BrokenVulkanIcd>> = BTreeMap::new();
    let mut orphans: Vec<&BrokenVulkanIcd> = Vec::new();

    for entry in &broken {
        if let Some(gpu_idx) = active_gpus
            .iter()
            .position(|gpu| gpu.owns_broken_icd(entry, &env.windows_root))
        {
            by_gpu.entry(gpu_idx).or_default().push(entry);
        } else {
            orphans.push(entry);
        }
    }

    for (gpu_idx, entries) in by_gpu {
        issues.push(active_gpu_finding(
            module_id,
            &active_gpus[gpu_idx],
            &entries,
        ));
    }
    for entry in orphans {
        issues.push(orphan_icd_finding(module_id, entry, backing_up));
    }

    Ok(issues)
}

/// Remove a dead/orphaned Khronos Vulkan ICD registry value after re-verifying
/// it is still active (`DWORD 0`), broken on a fixed drive, and not owned by an
/// active GPU; backs up via [`RegBackupManager`] when `backups` is `Some` and
/// verifies deletion via read-back.
pub async fn repair_status(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<Repaired, String> {
    let arch = if issue_id.starts_with(&format!("{ORPHAN_ID_PREFIX}x64_")) {
        VulkanArch::X64
    } else if issue_id.starts_with(&format!("{ORPHAN_ID_PREFIX}x86_")) {
        VulkanArch::X86
    } else {
        return Err(format!("Unknown repairable Vulkan issue id: {issue_id}"));
    };

    let key = arch.key();
    let values = read_vulkan_key_values(runner, env, arch).await?;
    let Some(manifest_path) = active_icd_paths(&values)
        .into_iter()
        .find(|path| orphan_issue_id(arch, path) == issue_id)
    else {
        return Ok(Repaired::NothingToRemove(format!(
            "The Vulkan ICD entry is no longer active in {key} - nothing was changed."
        )));
    };

    let Some(reason) = check_icd_entry(env, arch, &manifest_path) else {
        return Ok(Repaired::NothingToRemove(format!(
            "The Vulkan ICD files for '{manifest_path}' are present or not provably missing now - nothing was changed."
        )));
    };

    let broken = BrokenVulkanIcd {
        arch,
        manifest_path: manifest_path.clone(),
        reason,
    };

    let devices = runner.connected_devices().await?;
    let active_gpus = load_active_gpus(runner, &devices).await?;
    if let Some(gpu) = active_gpus
        .iter()
        .find(|gpu| gpu.owns_broken_icd(&broken, &env.windows_root))
    {
        return Err(format!(
            "The Vulkan ICD entry '{manifest_path}' belongs to active graphics card {} now. Reinstall the graphics driver from {} instead. Nothing was changed.",
            gpu.card.label(),
            gpu.provider
        ));
    }

    if let Some(dir) = backups {
        RegBackupManager::with_dir(dir.to_path_buf())
            .export_value_with(
                runner,
                key,
                &manifest_path,
                &format!(
                    "Before removing dead {} Vulkan ICD entry {}",
                    arch.label(),
                    broken.manifest_file_name()
                ),
            )
            .await
            .map_err(|e| {
                format!(
                    "Aborted: the registry backup of {key}\\{manifest_path} failed ({e}). Nothing was changed."
                )
            })?;
    }

    let del_out = runner
        .run(
            "reg.exe",
            &["delete", key, "/v", &manifest_path, "/f"],
            Duration::from_secs(10),
        )
        .await?;
    if !del_out.success {
        return Err(format!(
            "Could not delete '{manifest_path}' from {key} (reg delete exit code {:?}): {}",
            del_out.exit_code,
            del_out.stderr.trim()
        ));
    }

    let still_present = vulkan_value_exists(runner, env, key, &manifest_path)
        .await
        .map_err(|e| {
            format!(
                "Deleted '{manifest_path}' from {key}, but the entry could not be read back: {e}"
            )
        })?;
    if still_present {
        return Err(format!(
            "reg delete ran, but '{manifest_path}' is still present under {key}."
        ));
    }

    Ok(Repaired::Changed(format!(
        "Removed dead {} Vulkan ICD entry '{}' from {key}.{}",
        arch.label(),
        broken.manifest_file_name(),
        if backups.is_some() {
            " The removed entry was saved to the registry backups."
        } else {
            ""
        }
    )))
}

/// Convenience wrapper around [`repair_status`] returning `Result<String, String>`.
pub async fn repair(
    runner: &dyn CommandRunner,
    env: &VulkanEnv,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<String, String> {
    repair_status(runner, env, issue_id, backups)
        .await
        .map(|repaired| match repaired {
            Repaired::Changed(msg) | Repaired::NothingToRemove(msg) => msg,
        })
}

#[cfg(test)]
#[path = "vulkan_driver_tests.rs"]
mod tests;

#[cfg(test)]
mod wow64_and_unicode_tests {
    use super::*;
    use crate::modules::opengl_driver::test_support as ogl;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::system_info::DRIVE_FIXED;
    use crate::utils::test_tmp::TempDir;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct VirtualFs {
        files: HashMap<String, String>,
    }

    impl VirtualFs {
        fn new() -> Self {
            Self {
                files: HashMap::new(),
            }
        }

        fn add(&mut self, path: &str, contents: &str) {
            self.files
                .insert(canonical_compare_path(path), contents.to_string());
        }
    }

    impl VulkanFs for VirtualFs {
        fn check_file(&self, path: &Path) -> FileCheck {
            if self
                .files
                .contains_key(&canonical_compare_path(&path.to_string_lossy()))
            {
                FileCheck::Present
            } else {
                FileCheck::Missing
            }
        }

        fn read_to_string(&self, path: &Path) -> Result<String, String> {
            self.files
                .get(&canonical_compare_path(&path.to_string_lossy()))
                .cloned()
                .ok_or_else(|| format!("missing: {}", path.display()))
        }
    }

    fn fixed_c_only() -> DriveTypeSource {
        Arc::new(|letter| if letter == 'C' { DRIVE_FIXED } else { 1 })
    }

    fn env_with_fs(fs: VirtualFs) -> VulkanEnv {
        VulkanEnv::custom(fixed_c_only(), PathBuf::from(r"C:\Windows"), Arc::new(fs))
    }

    #[test]
    fn x86_wow64_redirects_system32_manifest_and_absolute_library_to_syswow64() {
        let mut fs = VirtualFs::new();

        // 1. 32-bit manifest registered under C:\Windows\System32\nv-vk32.json
        //    whose real manifest and relative DLL live in C:\Windows\SysWOW64\.
        fs.add(
            r"C:\Windows\SysWOW64\nv-vk32.json",
            r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\nvoglv32.dll"}}"#,
        );
        fs.add(r"C:\Windows\SysWOW64\nvoglv32.dll", "dll32");

        // 2. 32-bit manifest outside System32 whose absolute library_path
        //    points to C:\WINDOWS\system32\igvk32.dll while the real 32-bit DLL
        //    lives in C:\Windows\SysWOW64\igvk32.dll.
        fs.add(
            r"C:\Drivers\Intel\igvk32.json",
            r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\WINDOWS\\system32\\igvk32.dll"}}"#,
        );
        fs.add(r"C:\Windows\SysWOW64\igvk32.dll", "dll32");

        // 3. 32-bit manifest under System32\DriverStore (WOW64-exempt!) lives
        //    literally in System32\DriverStore, NOT SysWOW64\DriverStore.
        fs.add(
            r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.json",
            r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\vk32.dll"}}"#,
        );
        fs.add(
            r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.dll",
            "dll32",
        );

        // 4. 32-bit manifest in System32 whose file ONLY exists in native
        //    System32 (missing in SysWOW64) -> genuinely broken for 32-bit apps.
        fs.add(
            r"C:\Windows\System32\only64.json",
            r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\only64.dll"}}"#,
        );

        // 5. 32-bit manifest with absolute System32 library_path missing from
        //    SysWOW64 (even though a 64-bit DLL exists in System32).
        fs.add(
            r"C:\Drivers\Broken32\vk.json",
            r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\Windows\\System32\\missing32.dll"}}"#,
        );
        fs.add(r"C:\Windows\System32\missing32.dll", "dll64");

        let env = env_with_fs(fs);

        // Healthy x86 entries via WOW64 redirection (no false positives)
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, r"C:\Windows\System32\nv-vk32.json"),
            None,
            "x86 manifest in System32 redirected to SysWOW64 must be healthy"
        );
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, r"c:\WINDOWS\system32\nv-vk32.json"),
            None,
            "case-insensitive System32 path must redirect to SysWOW64"
        );
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, r"C:\Drivers\Intel\igvk32.json"),
            None,
            "x86 absolute library_path under System32 redirected to SysWOW64 must be healthy"
        );
        assert_eq!(
            check_icd_entry(
                &env,
                VulkanArch::X86,
                r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.json"
            ),
            None,
            "System32\\DriverStore is WOW64-exempt and must resolve literally"
        );

        // Missing from SysWOW64 -> broken for x86 (with SysWOW64 resolved_path)
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, r"C:\Windows\System32\only64.json"),
            Some(BrokenReason::ManifestMissing)
        );
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, r"C:\Drivers\Broken32\vk.json"),
            Some(BrokenReason::LibraryMissing {
                library_path_raw: r"C:\Windows\System32\missing32.dll".to_string(),
                resolved_path: PathBuf::from(r"C:\Windows\SysWOW64\missing32.dll"),
            })
        );

        // 64-bit entries must NEVER redirect System32 -> SysWOW64
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X64, r"C:\Windows\System32\nv-vk32.json"),
            Some(BrokenReason::ManifestMissing)
        );
    }

    #[test]
    fn active_gpu_ownership_matches_wow64_equivalent_system32_and_syswow64_paths() {
        let gpu = ActiveGpuContext {
            card: ogl::card(),
            driver_key: ogl::KEY.to_string(),
            provider: "AMD".to_string(),
            driver_version: "1.0".to_string(),
            inf_path: "oem.inf".to_string(),
            vulkan_manifests: vec![canonical_compare_path(r"C:\Windows\SysWOW64\nv-vk32.json")],
            driver_store_packages: Vec::new(),
        };
        let broken_sys32 = BrokenVulkanIcd {
            arch: VulkanArch::X86,
            manifest_path: r"C:\Windows\System32\nv-vk32.json".to_string(),
            reason: BrokenReason::ManifestMissing,
        };
        assert!(
            gpu.owns_broken_icd(&broken_sys32, Path::new(r"C:\Windows")),
            "active GPU's SysWOW64 VulkanDriverNameWow must match x86 System32 entry"
        );

        let broken_x64 = BrokenVulkanIcd {
            arch: VulkanArch::X64,
            manifest_path: r"C:\Windows\System32\nv-vk32.json".to_string(),
            reason: BrokenReason::ManifestMissing,
        };
        assert!(
            !gpu.owns_broken_icd(&broken_x64, Path::new(r"C:\Windows")),
            "64-bit System32 entry must not alias SysWOW64"
        );
    }

    struct InMemoryVulkanReg {
        values: Mutex<HashMap<String, Vec<RegValue>>>,
    }

    impl InMemoryVulkanReg {
        fn new(key: &str, entries: Vec<RegValue>) -> Self {
            let mut map = HashMap::new();
            map.insert(key.to_ascii_lowercase(), entries);
            Self {
                values: Mutex::new(map),
            }
        }

        fn remove(&self, key: &str, value_name: &str) {
            if let Some(list) = self
                .values
                .lock()
                .unwrap()
                .get_mut(&key.to_ascii_lowercase())
            {
                list.retain(|v| v.name != value_name);
            }
        }
    }

    impl VulkanRegistry for InMemoryVulkanReg {
        fn read_dword_values(&self, key_path: &str) -> Result<Vec<RegValue>, String> {
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(&key_path.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default())
        }

        fn value_exists(&self, key_path: &str, value_name: &str) -> Result<bool, String> {
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(&key_path.to_ascii_lowercase())
                .is_some_and(|list| list.iter().any(|v| v.name == value_name)))
        }
    }

    #[cfg(windows)]
    #[test]
    fn winreg_helpers_preserve_non_oem_unicode_paths_in_isolated_temp_hive() {
        let dir = TempDir::new("vulkan_unicode_hive");
        let hive_path = dir.join("vulkan_test.dat");
        let root = winreg::RegKey::load_app_key(&hive_path, false).expect("load temp app hive");
        let (drivers_key, _) = root
            .create_subkey(r"Khronos\Vulkan\Drivers")
            .expect("create Drivers key");

        let unicode_paths = [
            r"C:\Users\Łukasz\Drivers\vk_pl.json",
            r"C:\Драйверы\Вулкан\vk_ru.json",
            r"C:\ドライバ\火山\vk_jp.json",
        ];
        for path in unicode_paths {
            drivers_key
                .set_value(path, &0u32)
                .expect("write unicode DWORD");
        }

        let read = read_dword_values_in_key(&drivers_key);
        let active = active_icd_paths(&read);
        for path in unicode_paths {
            assert!(
                active.iter().any(|p| p == path),
                "UTF-16 winreg read must preserve {path:?}; got {active:?}"
            );
            assert!(
                value_exists_in_key(&drivers_key, VULKAN_DRIVERS_KEY_X64, path).unwrap(),
                "value_exists_in_key must find {path:?}"
            );
        }

        // Delete each Unicode value and verify exact UTF-16 read-back reports false.
        for path in unicode_paths {
            drivers_key
                .delete_value(path)
                .expect("delete unicode value");
            assert!(
                !value_exists_in_key(&drivers_key, VULKAN_DRIVERS_KEY_X64, path).unwrap(),
                "value_exists_in_key must return false after deleting {path:?}"
            );
        }
    }

    #[tokio::test]
    async fn repair_uses_utf16_registry_readback_for_non_oem_unicode_paths() {
        let unicode_paths = [
            r"C:\Users\Łukasz\Drivers\vk_pl.json",
            r"C:\Драйверы\Вулкан\vk_ru.json",
            r"C:\ドライバ\火山\vk_jp.json",
        ];

        for unicode_path in unicode_paths {
            // 1. Delete succeeds, but value actually REMAINS in the UTF-16
            //    registry while a hypothetical `reg.exe query` would have
            //    mangled the name and returned None. repair_status MUST catch
            //    that the entry is still present and MUST NOT call reg.exe query.
            let reg = Arc::new(InMemoryVulkanReg::new(
                VULKAN_DRIVERS_KEY_X64,
                vec![RegValue {
                    name: unicode_path.to_string(),
                    kind: "REG_DWORD".to_string(),
                    data: "0x0".to_string(),
                }],
            ));
            let env = env_with_fs(VirtualFs::new()).with_registry(reg.clone());
            let mock = MockCommandRunner::new();
            mock.set_devices(vec![ogl::card()]);
            ogl::answer_for_the_key(&mock, &[]);
            mock.add_response("reg.exe delete", CmdOutput::ok(""));

            let id = orphan_issue_id(VulkanArch::X64, unicode_path);
            let err = repair_status(&mock, &env, &id, None)
                .await
                .expect_err("must detect undeleted Unicode value via UTF-16 read-back");
            assert!(err.contains("still present"), "{err}");
            assert!(
                !mock
                    .executed()
                    .iter()
                    .any(|c| c.starts_with(&format!("reg.exe query {VULKAN_DRIVERS_KEY_X64}"))),
                "must not fall back to OEM-mangling reg.exe query when UTF-16 registry is active: {:?}",
                mock.executed()
            );

            // 2. Now actually remove the value from the UTF-16 registry when
            //    reg delete runs -> repair succeeds cleanly.
            struct RemovingRunner {
                inner: MockCommandRunner,
                reg: Arc<InMemoryVulkanReg>,
                key: String,
                value_name: String,
            }

            #[async_trait::async_trait]
            impl CommandRunner for RemovingRunner {
                async fn run(
                    &self,
                    program: &str,
                    args: &[&str],
                    timeout: Duration,
                ) -> Result<CmdOutput, String> {
                    if program == "reg.exe" && args.first() == Some(&"delete") {
                        self.reg.remove(&self.key, &self.value_name);
                    }
                    self.inner.run(program, args, timeout).await
                }

                async fn run_streaming(
                    &self,
                    program: &str,
                    args: &[&str],
                    log_tx: Option<tokio::sync::mpsc::Sender<String>>,
                    timeout: Duration,
                ) -> Result<CmdOutput, String> {
                    self.inner
                        .run_streaming(program, args, log_tx, timeout)
                        .await
                }

                async fn connected_devices(&self) -> Result<Vec<PnpDevice>, String> {
                    self.inner.connected_devices().await
                }
            }

            let inner = MockCommandRunner::new();
            inner.set_devices(vec![ogl::card()]);
            ogl::answer_for_the_key(&inner, &[]);
            inner.add_response("reg.exe delete", CmdOutput::ok(""));
            let runner = RemovingRunner {
                inner,
                reg: reg.clone(),
                key: VULKAN_DRIVERS_KEY_X64.to_string(),
                value_name: unicode_path.to_string(),
            };

            let res = repair_status(&runner, &env, &id, None)
                .await
                .expect("Unicode orphan repair should succeed");
            assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        }
    }
}
