//! Khronos Vulkan ICD driver health and stale registry cleanup.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::Repaired;
use crate::utils::cmd::{CommandRunner, windows_root};
use crate::utils::pnp::{PnpDevice, slug};
use crate::utils::registry::{
    self, BackupSpec, RegKeyValues, RegValue, RegView, RegistryStore, SafeRegistry,
};
use crate::utils::system_info::{DriveTypeSource, on_fixed_drive, real_drive_type};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub const VULKAN_DRIVERS_KEY_X64: &str = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
pub const VULKAN_DRIVERS_KEY_X86: &str = r"HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers";
pub const ORPHAN_ID_PREFIX: &str = "dev_vulkan_orphan_";
pub const ACTIVE_ID_PREFIX: &str = "dev_vulkan_driver_";
pub const VULKAN_NOT_CHECKED: &str = "Vulkan ICD driver entries were not checked: the Khronos Vulkan or GPU driver registry keys could not be read.";
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
const CLASS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Class";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VulkanArch {
    X64,
    X86,
}
impl VulkanArch {
    pub fn key(self) -> &'static str {
        [VULKAN_DRIVERS_KEY_X64, VULKAN_DRIVERS_KEY_X86][self as usize]
    }
    pub fn label(self) -> &'static str {
        ["64-bit", "32-bit"][self as usize]
    }
    fn id_tag(self) -> &'static str {
        ["x64", "x86"][self as usize]
    }
    fn sys_dir(self) -> &'static str {
        ["System32", "SysWOW64"][self as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCheck {
    Present,
    Missing,
    Inaccessible,
}
pub trait VulkanFs: Send + Sync {
    fn check_file(&self, path: &Path) -> FileCheck;
    fn read_to_string(&self, path: &Path) -> Result<String, String>;
}
#[derive(Debug, Default)]
pub struct RealVulkanFs;
impl VulkanFs for RealVulkanFs {
    fn check_file(&self, p: &Path) -> FileCheck {
        match p.try_exists() {
            Ok(true) => FileCheck::Present,
            Ok(false) => FileCheck::Missing,
            Err(_) => FileCheck::Inaccessible,
        }
    }
    fn read_to_string(&self, p: &Path) -> Result<String, String> {
        std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
    }
}

#[derive(Clone)]
pub struct VulkanEnv {
    pub drive_type: DriveTypeSource,
    pub windows_root: PathBuf,
    pub fs: Arc<dyn VulkanFs>,
    registry: Option<Arc<dyn RegistryStore>>,
}
impl VulkanEnv {
    pub fn for_this_pc() -> Self {
        Self::custom(real_drive_type(), windows_root(), Arc::new(RealVulkanFs))
    }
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
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = Some(registry);
        self
    }
    fn safe_reg(&self, fb: &SafeRegistry) -> SafeRegistry {
        self.registry.as_ref().map_or_else(
            || fb.clone(),
            |s| {
                SafeRegistry::new(Arc::clone(s))
                    .with_backup_dir(fb.backup_dir().into())
                    .with_auto_backup(fb.auto_backup())
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokenReason {
    ManifestMissing,
    LibraryMissing {
        library_path_raw: String,
        resolved_path: PathBuf,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenVulkanIcd {
    pub arch: VulkanArch,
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
    pub fn orphan_issue_id(&self) -> String {
        orphan_issue_id(self.arch, &self.manifest_path)
    }
}

pub fn orphan_issue_id(arch: VulkanArch, path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let slug: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let hash: String = Sha256::digest(path.to_lowercase().as_bytes())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{ORPHAN_ID_PREFIX}{}_{slug}_{hash}", arch.id_tag())
}
pub fn active_gpu_issue_id(card: &PnpDevice) -> String {
    format!("{ACTIVE_ID_PREFIX}{}", slug(&card.instance_id))
}
pub fn parse_icd_library_path(json_text: &str) -> Option<String> {
    let raw = serde_json::from_str::<serde_json::Value>(json_text)
        .ok()?
        .get("ICD")?
        .get("library_path")?
        .as_str()?
        .trim()
        .to_string();
    (!raw.is_empty()).then_some(raw)
}

fn norm_lex(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c.as_os_str());
                }
            }
            x => out.push(x.as_os_str()),
        }
    }
    out
}
fn bad_chars(raw: &str) -> bool {
    raw.contains(['%', '?', '\0'])
}
/// Shared `System32` subdirectories exempt from WOW64 redirection.
fn wow64_exempt(rest: &[&std::ffi::OsStr]) -> bool {
    let Some(f) = rest.first().and_then(|s| s.to_str()) else {
        return false;
    };
    ["driverstore", "catroot", "catroot2", "logfiles", "spool"]
        .iter()
        .any(|e| f.eq_ignore_ascii_case(e))
        || (f.eq_ignore_ascii_case("drivers")
            && rest
                .get(1)
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("etc")))
}
fn comp_eq(a: Component<'_>, b: Component<'_>) -> bool {
    match (a, b) {
        (Component::Prefix(x), Component::Prefix(y)) => {
            let (sx, sy) = (
                x.as_os_str().to_string_lossy(),
                y.as_os_str().to_string_lossy(),
            );
            sx.strip_prefix(r"\\?\")
                .unwrap_or(&sx)
                .eq_ignore_ascii_case(sy.strip_prefix(r"\\?\").unwrap_or(&sy))
        }
        (Component::RootDir, Component::RootDir) => true,
        (Component::Normal(x), Component::Normal(y)) => x
            .to_string_lossy()
            .eq_ignore_ascii_case(&y.to_string_lossy()),
        _ => a == b,
    }
}
/// Apply WOW64 redirection for 32-bit paths under `System32` or `Sysnative`.
fn wow64_redirect(root: &Path, arch: VulkanArch, path: &Path) -> Option<PathBuf> {
    if arch != VulkanArch::X86 {
        return None;
    }
    let (nr, np) = (norm_lex(root), norm_lex(path));
    let (rc, pc): (Vec<_>, Vec<_>) = (nr.components().collect(), np.components().collect());
    if rc.is_empty()
        || pc.len() <= rc.len() + 1
        || !rc.iter().zip(&pc).all(|(&r, &p)| comp_eq(r, p))
    {
        return None;
    }
    let Component::Normal(seg) = pc[rc.len()] else {
        return None;
    };
    let seg = seg.to_string_lossy();
    let tail: Vec<_> = pc[rc.len() + 1..]
        .iter()
        .filter_map(|c| {
            if let Component::Normal(s) = c {
                Some(*s)
            } else {
                None
            }
        })
        .collect();
    if tail.is_empty() || tail.len() != pc.len() - rc.len() - 1 {
        return None;
    }
    let dst = if seg.eq_ignore_ascii_case("system32") && !wow64_exempt(&tail) {
        "SysWOW64"
    } else if seg.eq_ignore_ascii_case("sysnative") {
        "System32"
    } else {
        return None;
    };
    Some(tail.into_iter().fold(nr.join(dst), |p, s| p.join(s)))
}
fn eff_path(env: &VulkanEnv, arch: VulkanArch, path: &Path) -> PathBuf {
    let n = norm_lex(path);
    wow64_redirect(&env.windows_root, arch, &n).unwrap_or(n)
}

/// Returns `Some(BrokenReason)` only when the manifest or DLL is provably missing on a fixed drive.
pub fn check_icd_entry(
    env: &VulkanEnv,
    arch: VulkanArch,
    manifest_path: &str,
) -> Option<BrokenReason> {
    let t = manifest_path.trim();
    if t.is_empty() || bad_chars(t) {
        return None;
    }
    let mp = Path::new(t);
    if !mp.is_absolute() || !on_fixed_drive(mp, &*env.drive_type) {
        return None;
    }
    let eff = eff_path(env, arch, mp);
    if !on_fixed_drive(&eff, &*env.drive_type) {
        return None;
    }
    match env.fs.check_file(&eff) {
        FileCheck::Missing => return Some(BrokenReason::ManifestMissing),
        FileCheck::Inaccessible => return None,
        FileCheck::Present => {}
    }
    let raw = parse_icd_library_path(&env.fs.read_to_string(&eff).ok()?)?;
    if bad_chars(&raw) {
        return None;
    }
    let (sep, lp) = (raw.contains(['\\', '/']), Path::new(&raw));
    let miss = |p: PathBuf| BrokenReason::LibraryMissing {
        library_path_raw: raw.clone(),
        resolved_path: p,
    };
    if sep && lp.is_absolute() {
        if !on_fixed_drive(lp, &*env.drive_type) {
            return None;
        }
        let el = eff_path(env, arch, lp);
        return (on_fixed_drive(&el, &*env.drive_type)
            && env.fs.check_file(&el) == FileCheck::Missing)
            .then(|| miss(el));
    }
    let beside = eff_path(env, arch, &eff.parent()?.join(&raw));
    if !on_fixed_drive(&beside, &*env.drive_type) {
        return None;
    }
    if sep {
        return (env.fs.check_file(&beside) == FileCheck::Missing).then(|| miss(beside));
    }
    // Bare filenames resolve against both the manifest directory and System32/SysWOW64.
    let sys = norm_lex(&env.windows_root.join(arch.sys_dir()).join(&raw));
    (on_fixed_drive(&sys, &*env.drive_type)
        && env.fs.check_file(&beside) == FileCheck::Missing
        && env.fs.check_file(&sys) == FileCheck::Missing)
        .then(|| miss(beside))
}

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

async fn read_vulkan_key_values(
    reg: &SafeRegistry,
    env: &VulkanEnv,
    arch: VulkanArch,
) -> Result<Vec<RegValue>, String> {
    let key = arch.key();
    let Some(keys) = env
        .safe_reg(reg)
        .query_key(key, RegView::Wow64_64, false)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(Vec::new());
    };
    let want = registry::expand_hive(key);
    Ok(keys
        .into_iter()
        .find(|k| registry::expand_hive(&k.key).eq_ignore_ascii_case(&want))
        .map(|k| k.values)
        .unwrap_or_default())
}

fn has_display_driver_key(d: &str) -> bool {
    d.split_once('\\').is_some_and(|(c, n)| {
        c.eq_ignore_ascii_case(DISPLAY_CLASS)
            && n.len() == 4
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}
fn ds_pkg(path: &str) -> Option<String> {
    let l = path.trim().replace('/', "\\").to_ascii_lowercase();
    let a = l.find(r"\driverstore\filerepository\")? + r"\driverstore\filerepository\".len();
    let e = l[a..].find('\\').unwrap_or(l.len() - a);
    (e > 0).then(|| l[..a + e].to_string())
}
fn canonical_compare_path(p: &str) -> String {
    norm_lex(Path::new(&p.trim().replace('/', "\\")))
        .to_string_lossy()
        .to_ascii_lowercase()
}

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
    fn from_key(card: &PnpDevice, driver_key: String, vals: &RegKeyValues) -> Self {
        let get = |n: &str, fb: &str| {
            vals.value(n)
                .map(|v| v.data.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(fb)
                .to_string()
        };
        let mut vulkan_manifests = Vec::new();
        for n in ["VulkanDriverName", "VulkanDriverNameWow"] {
            if let Some(v) = vals.value(n) {
                vulkan_manifests.extend(
                    v.data
                        .split(r"\0")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(canonical_compare_path),
                );
            }
        }
        let mut driver_store_packages = Vec::new();
        for n in GPU_PATH_VALUES {
            if let Some(v) = vals.value(n) {
                for p in v.data.split(r"\0").filter_map(ds_pkg) {
                    if !driver_store_packages.contains(&p) {
                        driver_store_packages.push(p);
                    }
                }
            }
        }
        Self {
            card: card.clone(),
            driver_key,
            provider: get("ProviderName", "the graphics card's maker"),
            driver_version: get("DriverVersion", "?"),
            inf_path: get("InfPath", "?"),
            vulkan_manifests,
            driver_store_packages,
        }
    }
    fn owns_broken_icd(&self, b: &BrokenVulkanIcd, root: &Path) -> bool {
        let ca = |r: &str| {
            let t = r.trim().replace('/', "\\");
            let p = Path::new(&t);
            wow64_redirect(root, b.arch, p)
                .unwrap_or_else(|| norm_lex(p))
                .to_string_lossy()
                .to_ascii_lowercase()
        };
        let (mn, me) = (
            canonical_compare_path(&b.manifest_path),
            ca(&b.manifest_path),
        );
        if self
            .vulkan_manifests
            .iter()
            .any(|m| m == &mn || m == &me || ca(m) == me)
        {
            return true;
        }
        let hp =
            |p: &str| ds_pkg(p).is_some_and(|k| self.driver_store_packages.iter().any(|s| s == &k));
        hp(&b.manifest_path)
            || matches!(&b.reason, BrokenReason::LibraryMissing { resolved_path, .. } if hp(&resolved_path.to_string_lossy()))
    }
}

async fn load_gpus(
    reg: &SafeRegistry,
    devices: &[PnpDevice],
) -> Result<Vec<ActiveGpuContext>, String> {
    let mut gpus = Vec::new();
    for card in devices.iter().filter(|d| has_display_driver_key(&d.driver)) {
        let key = format!(r"{CLASS_KEY}\{}", card.driver);
        let want = registry::expand_hive(&key);
        let Some(keys) = reg
            .query_key(&key, RegView::Default, false)
            .await
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        if let Some(v) = keys
            .into_iter()
            .find(|f| registry::expand_hive(&f.key).eq_ignore_ascii_case(&want))
        {
            gpus.push(ActiveGpuContext::from_key(card, key, &v));
        }
    }
    Ok(gpus)
}

fn describe_broken(b: &BrokenVulkanIcd) -> String {
    let (k, l, m) = (b.arch.key(), b.arch.label(), &b.manifest_path);
    match &b.reason {
        BrokenReason::ManifestMissing => format!("{k} ({l}): {m} - manifest JSON does not exist"),
        BrokenReason::LibraryMissing {
            library_path_raw,
            resolved_path,
        } => format!(
            "{k} ({l}): {m} - ICD.library_path \"{library_path_raw}\" -> {} does not exist",
            resolved_path.display()
        ),
    }
}

fn active_gpu_finding(mod_id: &str, gpu: &ActiveGpuContext, list: &[&BrokenVulkanIcd]) -> Issue {
    let label = gpu.card.label();
    let name = if gpu.card.name.is_empty() {
        "(no name)"
    } else {
        &gpu.card.name
    };
    let mut details = format!(
        "Graphics card: {name}\nInstance ID: {}\nDriver: {} {} ({})\nDriver key: {}",
        gpu.card.instance_id, gpu.provider, gpu.driver_version, gpu.inf_path, gpu.driver_key
    );
    for b in list {
        details.push('\n');
        details.push_str(&describe_broken(b));
    }
    let steps = vec![
        format!(
            "{BY_HAND}Download the latest graphics driver for {label} from {}",
            gpu.provider
        ),
        format!(
            "{BY_HAND}Perform a clean graphics driver reinstall (optionally removing the broken driver package with DDU in Safe Mode first) so the Vulkan ICD manifest and DLL are restored"
        ),
        format!("{BY_HAND}Restart Windows after reinstalling the graphics driver"),
    ];
    let desc = format!(
        "An active Khronos Vulkan ICD registry entry for {label} points to a missing manifest JSON or missing Vulkan driver DLL. Games and programs that use Vulkan may fail to start or fall back unexpectedly, even while Direct3D still works."
    );
    Issue::new(
        active_gpu_issue_id(&gpu.card),
        mod_id,
        format!("Windows cannot load the Vulkan driver of {label}"),
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::High,
        desc,
        details,
        format!(
            "Perform a clean reinstall of the graphics driver from {}",
            gpu.provider
        ),
        steps,
    )
    .with_advice_only()
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_fix_kind("dev_vulkan_driver")
}

fn orphan_icd_finding(mod_id: &str, b: &BrokenVulkanIcd, backup: bool) -> Issue {
    let (key, label, file) = (b.arch.key(), b.arch.label(), b.manifest_file_name());
    let why = match &b.reason {
        BrokenReason::ManifestMissing => format!(
            "the manifest file {} does not exist on disk",
            b.manifest_path
        ),
        BrokenReason::LibraryMissing { resolved_path, .. } => format!(
            "its manifest {} points to a missing Vulkan DLL ({})",
            b.manifest_path,
            resolved_path.display()
        ),
    };
    let mut steps = if backup {
        vec![format!(
            "Back up \"{}\" of {key} to the registry backups",
            b.manifest_path
        )]
    } else {
        Vec::new()
    };
    steps.extend([
        format!("reg delete \"{key}\" /v \"{}\" /f", b.manifest_path),
        "Read the Vulkan Drivers registry key back to confirm removal".into(),
    ]);
    let rec = if backup {
        "Back up and remove the dead Vulkan ICD registry entry"
    } else {
        "Remove the dead Vulkan ICD registry entry"
    };
    let desc = format!(
        "An active {label} Khronos Vulkan driver entry ({file}) points to a leftover from an uninstalled or old graphics driver where {why}. Stale Vulkan ICD entries can cause Vulkan loader errors or startup delays in games and graphics applications."
    );
    let details = format!(
        "{}\nRegistry value: \"{}\" = REG_DWORD 0x0 (active)\nActive GPU match: none (stale/orphaned leftover)",
        describe_broken(b),
        b.manifest_path
    );
    let mut issue = Issue::new(
        b.orphan_issue_id(),
        mod_id,
        format!("Dead Vulkan ICD registry entry ({label}): {file}"),
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::High,
        desc,
        details,
        rec,
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_fix_kind("dev_vulkan_orphan")
    .with_benefit(RepairBenefit::Leftovers)
    .with_pace(RepairPace::Quick);
    issue.is_selected = false;
    issue
}

pub async fn findings(
    reg: &SafeRegistry,
    env: &VulkanEnv,
    devices: &[PnpDevice],
    mod_id: &str,
    backing_up: bool,
) -> Result<Vec<Issue>, String> {
    let mut broken = Vec::new();
    for arch in [VulkanArch::X64, VulkanArch::X86] {
        for mp in active_icd_paths(&read_vulkan_key_values(reg, env, arch).await?) {
            if let Some(reason) = check_icd_entry(env, arch, &mp) {
                broken.push(BrokenVulkanIcd {
                    arch,
                    manifest_path: mp,
                    reason,
                });
            }
        }
    }
    if broken.is_empty() {
        return Ok(Vec::new());
    }
    let gpus = load_gpus(reg, devices).await?;
    let (mut by_gpu, mut orphans): (
        BTreeMap<usize, Vec<&BrokenVulkanIcd>>,
        Vec<&BrokenVulkanIcd>,
    ) = (BTreeMap::new(), Vec::new());
    for e in &broken {
        match gpus
            .iter()
            .position(|g| g.owns_broken_icd(e, &env.windows_root))
        {
            Some(i) => by_gpu.entry(i).or_default().push(e),
            None => orphans.push(e),
        }
    }
    let mut issues: Vec<Issue> = by_gpu
        .into_iter()
        .map(|(i, e)| active_gpu_finding(mod_id, &gpus[i], &e))
        .collect();
    issues.extend(
        orphans
            .into_iter()
            .map(|e| orphan_icd_finding(mod_id, e, backing_up)),
    );
    Ok(issues)
}

pub async fn repair_status(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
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
    let Some(mp) = active_icd_paths(&read_vulkan_key_values(reg, env, arch).await?)
        .into_iter()
        .find(|p| orphan_issue_id(arch, p) == issue_id)
    else {
        return Ok(Repaired::NothingToRemove(format!(
            "The Vulkan ICD entry is no longer active in {key} - nothing was changed."
        )));
    };
    let Some(reason) = check_icd_entry(env, arch, &mp) else {
        return Ok(Repaired::NothingToRemove(format!(
            "The Vulkan ICD files for '{mp}' are present or not provably missing now - nothing was changed."
        )));
    };
    let broken = BrokenVulkanIcd {
        arch,
        manifest_path: mp.clone(),
        reason,
    };
    let devices = runner.connected_devices().await?;
    if let Some(g) = load_gpus(reg, &devices)
        .await?
        .iter()
        .find(|g| g.owns_broken_icd(&broken, &env.windows_root))
    {
        return Err(format!(
            "The Vulkan ICD entry '{mp}' belongs to active graphics card {} now. Reinstall the graphics driver from {} instead. Nothing was changed.",
            g.card.label(),
            g.provider
        ));
    }
    let mut eff = env.safe_reg(reg);
    let spec = match backups {
        Some(dir) => {
            eff = eff.with_backup_dir(dir.into()).with_auto_backup(true);
            Some(BackupSpec::value(
                key,
                &mp,
                RegView::Wow64_64,
                format!(
                    "Before removing dead {} Vulkan ICD entry {}",
                    arch.label(),
                    broken.manifest_file_name()
                ),
            ))
        }
        None => {
            eff = eff.with_auto_backup(false);
            None
        }
    };
    eff.delete_value_verified(key, &mp, RegView::Wow64_64, spec)
        .await
        .map_err(|e| e.to_string())?;
    let note = if backups.is_some() {
        " The removed entry was saved to the registry backups."
    } else {
        ""
    };
    Ok(Repaired::Changed(format!(
        "Removed dead {} Vulkan ICD entry '{}' from {key}.{note}",
        arch.label(),
        broken.manifest_file_name()
    )))
}

pub async fn repair(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    env: &VulkanEnv,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<String, String> {
    repair_status(runner, reg, env, issue_id, backups)
        .await
        .map(|r| match r {
            Repaired::Changed(m) | Repaired::NothingToRemove(m) => m,
        })
}

#[cfg(test)]
#[path = "vulkan_driver_tests.rs"]
mod tests;
