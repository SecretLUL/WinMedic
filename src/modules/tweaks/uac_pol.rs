//! UAC (`EnableLUA`), local Group Policy (`Registry.pol`), and orphaned third-party AV checks.

use crate::engine::issue::{BY_HAND, Issue, RepairPhase, RiskScore, Severity};
use crate::modules::registry_startup::{
    CandidateParseConfig, all_candidates_missing, parse_command_candidates,
};
use crate::modules::{ModuleConfig, Unchecked};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::registry::{BackupSpec, RegData, RegView, RegistryStore, SafeRegistry};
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
pub const PREG_HEADER: &[u8; 8] = b"PReg\x01\x00\x00\x00";
pub const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";
pub const MAX_POL_BACKUP_BYTES: u64 = 32 * 1024 * 1024;
pub const UAC_NOT_CHECKED: &str = "User Account Control (UAC) status was not checked: EnableLUA could not be read from the registry.";
pub const POL_NOT_CHECKED: &str =
    "Some local Group Policy (Registry.pol) files were not checked: the file could not be read.";
pub const ORPHANED_AV_NOT_CHECKED: &str = "Orphaned third-party antivirus registrations were not checked: SecurityCenter2 could not be queried.";

/// Reports `namespace_missing = true` on Windows Server SKUs lacking `SecurityCenter2`.
pub const AV_PRODUCTS_SCRIPT: &str = r#"try {
  $items = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
    $state = if ($null -ne $_.productState) { [uint32]$_.productState } else { $null }
    [PSCustomObject]@{ display_name = [string]$_.displayName; instance_guid = [string]$_.instanceGuid; product_state = $state; path_to_signed_product_exe = [string]$_.pathToSignedProductExe; path_to_signed_reporting_exe = [string]$_.pathToSignedReportingExe }
  })
  [PSCustomObject]@{ ok = $true; namespace_missing = $false; products = $items } | ConvertTo-Json -Depth 4 -Compress
} catch {
  $errId = [string]$_.FullyQualifiedErrorId; $native = [string]$_.Exception.NativeErrorCode
  $missing = ($native -in @('InvalidNamespace', 'InvalidClass')) -or ($errId -match '0x8004100e|0x80041010')
  [PSCustomObject]@{ ok = $false; namespace_missing = [bool]$missing; error_id = $errId; error = [string]$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}"#;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolFileRead {
    Missing,
    Present { len: u64, header: Vec<u8> },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolCorruption {
    Empty,
    InvalidHeader { len: u64, actual_header: Vec<u8> },
}

pub trait PolicyFs: Send + Sync {
    fn read_pol(&self, path: &Path) -> Result<PolFileRead, String>;
    fn read_all(&self, path: &Path) -> Result<Vec<u8>, String>;
    fn remove_file(&self, path: &Path) -> Result<(), String>;
}

/// Refuses symlinks, junctions, and non-regular files via `utils::acl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPolicyFs;
impl PolicyFs for StdPolicyFs {
    fn read_pol(&self, path: &Path) -> Result<PolFileRead, String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        let mut f = match crate::utils::acl::open_file_no_follow(path, &mut opts, false) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PolFileRead::Missing),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let len = f.metadata().map_err(err)?.len();
        if len == 0 {
            return Ok(PolFileRead::Present {
                len: 0,
                header: vec![],
            });
        }
        let (mut buf, mut n) = ([0u8; 8], 0usize);
        while n < 8 {
            match f.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(err(e)),
            }
        }
        Ok(PolFileRead::Present {
            len,
            header: buf[..n].to_vec(),
        })
    }
    fn read_all(&self, path: &Path) -> Result<Vec<u8>, String> {
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        let f = crate::utils::acl::open_file_no_follow(path, &mut opts, false).map_err(err)?;
        let mut b = Vec::new();
        if f.metadata().map_err(err)?.len() > MAX_POL_BACKUP_BYTES {
            return Err("Exceeds backup limit".into());
        }
        f.take(MAX_POL_BACKUP_BYTES + 1)
            .read_to_end(&mut b)
            .map_err(err)?;
        if b.len() as u64 > MAX_POL_BACKUP_BYTES {
            return Err("Exceeds backup limit".into());
        }
        Ok(b)
    }
    fn remove_file(&self, path: &Path) -> Result<(), String> {
        match crate::utils::acl::remove_file_no_follow(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbe {
    Exists,
    Missing,
    Unknown,
}
pub trait PathExistence: Send + Sync {
    fn probe(&self, path: &Path) -> PathProbe;
}
#[derive(Debug, Default, Clone, Copy)]
pub struct StdPathExistence;
impl PathExistence for StdPathExistence {
    fn probe(&self, path: &Path) -> PathProbe {
        match std::fs::metadata(path) {
            Ok(m) if m.is_dir() => PathProbe::Missing,
            Ok(_) => PathProbe::Exists,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PathProbe::Missing,
            Err(_) => PathProbe::Unknown,
        }
    }
}

#[derive(Clone, Default)]
pub struct UacPolSeams {
    pub uac_registry: Option<Arc<dyn RegistryStore>>,
    pub policy_fs: Option<Arc<dyn PolicyFs>>,
    pub path_probe: Option<Arc<dyn PathExistence>>,
}
impl UacPolSeams {
    pub fn production(reg: Arc<dyn RegistryStore>) -> Self {
        Self {
            uac_registry: Some(reg),
            policy_fs: Some(Arc::new(StdPolicyFs)),
            path_probe: Some(Arc::new(StdPathExistence)),
        }
    }
    pub fn inert() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownRoots {
    pub system_drive: String,
    pub windows_root: PathBuf,
    pub program_files: PathBuf,
    pub program_files_x86: PathBuf,
    pub program_data: PathBuf,
}
impl KnownRoots {
    pub fn from_windows_root(w: &Path) -> Self {
        let d = super::system_drive_letter(w);
        let r = PathBuf::from(format!(r"{d}\"));
        Self {
            system_drive: d,
            windows_root: w.to_path_buf(),
            program_files: r.join("Program Files"),
            program_files_x86: r.join("Program Files (x86)"),
            program_data: r.join("ProgramData"),
        }
    }
}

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
pub fn decode_av_product_state(s: u32) -> AvProductState {
    match ((s >> 12) & 0xF) as u8 {
        0 => AvProductState::Off,
        1 => AvProductState::On,
        2 => AvProductState::Snoozed,
        3 => AvProductState::Expired,
        x => AvProductState::Unknown(x),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvProduct {
    pub display_name: String,
    pub instance_guid: String,
    pub product_state: Option<u32>,
    pub path_to_signed_product_exe: String,
    pub path_to_signed_reporting_exe: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvQueryResult {
    NamespaceUnavailable,
    Products(Vec<AvProduct>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanedAvProduct {
    pub product: AvProduct,
    pub missing_paths: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct RawAv {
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

pub fn parse_av_products_json(stdout: &str) -> Result<AvQueryResult, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("Empty AV JSON".into());
    }
    let raw: RawAv = serde_json::from_str(t).map_err(|e| format!("Invalid AV JSON: {e}"))?;
    if !raw.ok {
        return if raw.namespace_missing {
            Ok(AvQueryResult::NamespaceUnavailable)
        } else {
            Err(format!(
                "SecurityCenter2 failed: {}",
                raw.error.or(raw.error_id).unwrap_or_default()
            ))
        };
    }
    let objs: Vec<_> = match &raw.products {
        serde_json::Value::Array(a) => a.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(m) => vec![m],
        _ => vec![],
    };
    let gs = |o: &serde_json::Map<String, serde_json::Value>, k| {
        o.get(k)
            .and_then(|v| v.as_str())
            .map_or("", str::trim)
            .to_string()
    };
    Ok(AvQueryResult::Products(
        objs.into_iter()
            .map(|o| AvProduct {
                display_name: gs(o, "display_name"),
                instance_guid: gs(o, "instance_guid"),
                product_state: o
                    .get("product_state")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u32::try_from(n).ok()),
                path_to_signed_product_exe: gs(o, "path_to_signed_product_exe"),
                path_to_signed_reporting_exe: gs(o, "path_to_signed_reporting_exe"),
            })
            .collect(),
    ))
}

pub fn evaluate_pol_file(read: &PolFileRead) -> Option<PolCorruption> {
    match read {
        PolFileRead::Missing => None,
        PolFileRead::Present { len: 0, .. } => Some(PolCorruption::Empty),
        PolFileRead::Present { len, header } if header.get(..8) != Some(PREG_HEADER.as_slice()) => {
            Some(PolCorruption::InvalidHeader {
                len: *len,
                actual_header: header.clone(),
            })
        }
        _ => None,
    }
}

pub fn is_builtin_defender(p: &AvProduct) -> bool {
    p.instance_guid.trim().eq_ignore_ascii_case(DEFENDER_GUID)
        || p.path_to_signed_product_exe
            .trim()
            .to_ascii_lowercase()
            .starts_with("windowsdefender://")
        || p.path_to_signed_reporting_exe
            .trim()
            .replace('/', "\\")
            .to_ascii_lowercase()
            .ends_with(r"\windows defender\msmpeng.exe")
}

fn expand_env(raw: &str, roots: &KnownRoots) -> String {
    let t = raw.trim();
    if !t.starts_with('%') {
        return t.into();
    }
    for (tok, path) in [
        ("%SystemRoot%", Some(&roots.windows_root)),
        ("%windir%", Some(&roots.windows_root)),
        ("%SystemDrive%", None),
        ("%ProgramFiles%", Some(&roots.program_files)),
        ("%ProgramFiles(x86)%", Some(&roots.program_files_x86)),
        ("%ProgramW6432%", Some(&roots.program_files)),
        ("%ProgramData%", Some(&roots.program_data)),
        ("%ALLUSERSPROFILE%", Some(&roots.program_data)),
    ] {
        if let Some(rest) = t.get(tok.len()..)
            && t[..tok.len()].eq_ignore_ascii_case(tok)
            && (rest.is_empty() || rest.starts_with(['\\', '/']))
        {
            return format!(
                "{}{rest}",
                path.map_or_else(
                    || roots.system_drive.clone(),
                    |p| p.to_string_lossy().trim_end_matches(['\\', '/']).into()
                )
            );
        }
    }
    t.into()
}

pub fn find_orphaned_av_products(
    products: &[AvProduct],
    roots: &KnownRoots,
    drive_type: &dyn Fn(char) -> u32,
    probe: &dyn PathExistence,
) -> Vec<OrphanedAvProduct> {
    let cfg = CandidateParseConfig {
        primary_extensions: &[".exe", ".com", ".dll"],
        implicit_extensions: &[],
    };
    let mut out = Vec::new();
    for p in products.iter().filter(|p| !is_builtin_defender(p)) {
        let (mut miss, mut skip) = (Vec::<PathBuf>::new(), false);
        for raw in [
            p.path_to_signed_product_exe.trim(),
            p.path_to_signed_reporting_exe.trim(),
        ]
        .into_iter()
        .filter(|s| !s.is_empty() && !s.contains("://"))
        {
            let Some(c) = parse_command_candidates(raw, &cfg, |s| expand_env(s, roots)) else {
                continue;
            };
            if c.candidates
                .iter()
                .any(|x| x.to_string_lossy().contains('%'))
                || !c.primary.is_absolute()
                || !on_fixed_drive(&c.primary, drive_type)
                || !all_candidates_missing(&c.candidates, |x| probe.probe(x) == PathProbe::Missing)
            {
                skip = true;
                break;
            }
            if !miss.iter().any(|x| {
                x.to_string_lossy()
                    .eq_ignore_ascii_case(&c.primary.to_string_lossy())
            }) {
                miss.push(c.primary);
            }
        }
        if !skip && !miss.is_empty() {
            out.push(OrphanedAvProduct {
                product: p.clone(),
                missing_paths: miss,
            });
        }
    }
    out
}

#[derive(Clone, Copy)]
enum PolScope {
    Machine,
    User,
}
impl PolScope {
    fn meta(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Machine => (POL_MACHINE_CORRUPT_ID, "Machine", "machine"),
            Self::User => (POL_USER_CORRUPT_ID, "User", "user"),
        }
    }
    fn path(self, p: &UacPolPaths) -> &Path {
        match self {
            Self::Machine => &p.machine_pol,
            Self::User => &p.user_pol,
        }
    }
}

pub(crate) fn handles_issue(id: &str) -> bool {
    matches!(
        id,
        UAC_DISABLED_ID | POL_MACHINE_CORRUPT_ID | POL_USER_CORRUPT_ID
    )
}
async fn read_pol_async(fs: Arc<dyn PolicyFs>, p: PathBuf) -> Result<PolFileRead, String> {
    tokio::task::spawn_blocking(move || fs.read_pol(&p))
        .await
        .map_err(|e| e.to_string())?
}

pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    cfg: &ModuleConfig,
    paths: &UacPolPaths,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
    seams: &UacPolSeams,
    nc: &Unchecked,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    if let Some(reg) = &seams.uac_registry {
        match SafeRegistry::new(Arc::clone(reg))
            .read_dword(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64)
            .await
        {
            Ok(Some(0)) => {
                let mut steps = Vec::new();
                if cfg.auto_backup_registry {
                    steps.push(format!(
                        "Back up {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} in {}",
                        paths.backup_dir.display()
                    ));
                }
                steps.extend([
                    format!("Set {UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 1"),
                    "Read EnableLUA back to verify".into(),
                    "Restart Windows".into(),
                ]);
                let mut i = super::tweak_issue(
                    UAC_DISABLED_ID,
                    "User Account Control (UAC) is disabled",
                    Severity::Critical,
                    RiskScore::High,
                    "EnableLUA is 0, removing the elevation boundary and breaking Store apps.",
                    format!("{UAC_POLICY_KEY}\\{ENABLE_LUA_VALUE} = 0x0"),
                    "Back up EnableLUA, restore it to 1, and restart Windows",
                    steps,
                )
                .with_requires_reboot(true)
                .with_repair_phase(RepairPhase::PoliciesAndServices);
                i.is_selected = false;
                issues.push(i);
            }
            Ok(_) => {}
            Err(_) => nc.push(UAC_NOT_CHECKED),
        }
    }
    if let Some(fs) = &seams.policy_fs {
        let mut gap = false;
        for s in [PolScope::Machine, PolScope::User] {
            let (id, label, _) = s.meta();
            let p = s.path(paths);
            match read_pol_async(Arc::clone(fs), p.to_path_buf()).await {
                Ok(r) => {
                    if let Some(c) = evaluate_pol_file(&r) {
                        let pd = p.display();
                        let kind = match c {
                            PolCorruption::Empty => "is empty (0 bytes)",
                            PolCorruption::InvalidHeader { .. } => "has a corrupt header",
                        };
                        let mut i = super::tweak_issue(id, format!("Local {label} Group Policy file (Registry.pol) {kind}"), Severity::Warning, RiskScore::High, format!("{pd} {kind}, breaking Group Policy processing."), format!("Path: {pd}\n{c:?}"), format!("Quarantine corrupt {label} Registry.pol, remove it, and run gpupdate /force"), vec![format!("Quarantine {pd} into {}", paths.backup_dir.display()), format!("Remove {pd}"), "Run gpupdate.exe /force".into(), format!("Verify {pd} is absent or valid")]).with_repair_phase(RepairPhase::PoliciesAndServices);
                        i.is_selected = false;
                        issues.push(i);
                    }
                }
                Err(_) => gap = true,
            }
        }
        if gap {
            nc.push(POL_NOT_CHECKED);
        }
    }
    if let Some(probe) = &seams.path_probe {
        match runner
            .query_powershell(AV_PRODUCTS_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(o) if o.success => match parse_av_products_json(&o.stdout) {
                Ok(AvQueryResult::NamespaceUnavailable) => {}
                Ok(AvQueryResult::Products(ps)) => {
                    let orph = find_orphaned_av_products(
                        &ps,
                        &KnownRoots::from_windows_root(&paths.windows_root),
                        drive_type,
                        &**probe,
                    );
                    if !orph.is_empty() {
                        let warn = orph.iter().any(|e| {
                            matches!(
                                e.product.product_state.map(decode_av_product_state),
                                Some(AvProductState::On | AvProductState::Snoozed)
                            )
                        });
                        let (mut det, mut steps) = (
                            vec![],
                            vec![
                                format!(
                                    "{BY_HAND}Ensure the AV is uninstalled via Settings or vendor removal tool."
                                ),
                                format!("{BY_HAND}Reboot and check Windows Security."),
                            ],
                        );
                        for e in &orph {
                            let name = if e.product.display_name.is_empty() {
                                "(unnamed)"
                            } else {
                                &e.product.display_name
                            };
                            det.push(format!(
                                "Product: {name}\nGUID: {}",
                                e.product.instance_guid
                            ));
                            if !e.product.instance_guid.is_empty() {
                                steps.push(format!(
                                    "{BY_HAND}Only if '{name}' is definitely uninstalled, remove its stale SecurityCenter2 record from an elevated PowerShell prompt: Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | Where-Object {{ $_.instanceGuid -eq {} }} | Remove-CimInstance",
                                    ps_single_quoted(&e.product.instance_guid)
                                ));
                            }
                        }
                        issues.push(super::tweak_issue(ORPHANED_AV_ID, format!("{} orphaned third-party antivirus registration(s)", orph.len()), if warn { Severity::Warning } else { Severity::Info }, RiskScore::Low, "Windows Security Center lists third-party AV products whose fixed-drive executables are missing.", det.join("\n\n"), "Manually finish uninstalling or remove stale SecurityCenter2 entries", steps).with_advice_only());
                    }
                }
                Err(_) => nc.push(ORPHANED_AV_NOT_CHECKED),
            },
            _ => nc.push(ORPHANED_AV_NOT_CHECKED),
        }
    }
    issues
}

pub(crate) async fn fix(
    id: &str,
    runner: &dyn CommandRunner,
    cfg: &ModuleConfig,
    paths: &UacPolPaths,
    seams: &UacPolSeams,
) -> Result<String, String> {
    match id {
        UAC_DISABLED_ID => {
            let reg = seams
                .uac_registry
                .as_ref()
                .ok_or("UAC registry backend not configured.")?;
            let safe = SafeRegistry::new(Arc::clone(reg))
                .with_backup_dir(paths.backup_dir.clone())
                .with_auto_backup(cfg.auto_backup_registry);
            if safe
                .read_dword(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64)
                .await
                .map_err(|e| e.to_string())?
                != Some(0)
            {
                return Ok("UAC is already enabled - nothing to change.".into());
            }
            let rec = safe
                .set_value_verified(
                    UAC_POLICY_KEY,
                    ENABLE_LUA_VALUE,
                    &RegData::Dword(1),
                    RegView::Wow64_64,
                    Some(BackupSpec::value(
                        UAC_POLICY_KEY,
                        ENABLE_LUA_VALUE,
                        RegView::Wow64_64,
                        "Before re-enabling UAC",
                    )),
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "Re-enabled UAC.{} Restart Windows.",
                rec.map_or(String::new(), |r| format!(" Backup: {}.", r.file_path))
            ))
        }
        POL_MACHINE_CORRUPT_ID | POL_USER_CORRUPT_ID => {
            let scope = if id == POL_MACHINE_CORRUPT_ID {
                PolScope::Machine
            } else {
                PolScope::User
            };
            let fs = seams
                .policy_fs
                .as_ref()
                .ok_or("Policy FS not configured.")?;
            let (_, label, slug) = scope.meta();
            let pol = scope.path(paths).to_path_buf();
            let before = read_pol_async(Arc::clone(fs), pol.clone()).await?;
            if evaluate_pol_file(&before).is_none() {
                return Ok("Registry.pol is absent or valid.".into());
            }
            if let PolFileRead::Present { len, .. } = before
                && len > MAX_POL_BACKUP_BYTES
            {
                return Err("Exceeds quarantine limit.".into());
            }
            let (fr, pr) = (Arc::clone(fs), pol.clone());
            let bytes = tokio::task::spawn_blocking(move || fr.read_all(&pr))
                .await
                .map_err(|e| e.to_string())??;
            let (name, bd) = (
                format!(
                    "pol_{slug}_{}.Registry.pol.bak",
                    chrono::Local::now().format("%Y%m%d_%H%M%S")
                ),
                paths.backup_dir.clone(),
            );
            let bak = tokio::task::spawn_blocking(move || {
                RegBackupManager::with_dir(bd).save_copy(&name, &bytes)
            })
            .await
            .map_err(|e| e.to_string())??;
            let (fm, pm) = (Arc::clone(fs), pol.clone());
            tokio::task::spawn_blocking(move || fm.remove_file(&pm))
                .await
                .map_err(|e| e.to_string())??;
            let gp_warn = match runner
                .run("gpupdate.exe", &["/force"], Duration::from_secs(60))
                .await
            {
                Ok(o) if o.success => "",
                _ => " Note: gpupdate /force failed.",
            };
            let after = read_pol_async(Arc::clone(fs), pol.clone()).await?;
            if evaluate_pol_file(&after).is_some() {
                return Err(format!(
                    "Registry.pol is still corrupt (quarantine: {}).",
                    bak.display()
                ));
            }
            Ok(format!(
                "Quarantined corrupt {label} Registry.pol to {}.{gp_warn}",
                bak.display()
            ))
        }
        ORPHANED_AV_ID => Err("Orphaned AV registrations are advice-only.".into()),
        _ => Err(format!("Unknown UAC/Pol id: {id}")),
    }
}

#[cfg(test)]
#[path = "uac_pol_tests.rs"]
mod tests;
