//! Offline `SYSTEM` hive checks: disabled critical services and recently
//! modified boot-start (`Start = 0`) kernel drivers.

use super::OfflineModule;
use super::target::OfflineTarget;
use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::{DiagnosticModule, ModuleProgress, send_progress};
use crate::utils::registry::{self, RegKeyValues};
use chrono::{DateTime, Utc};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc::Sender;

pub const OFFLINE_RECENT_BOOT_DRIVERS_ID: &str = "offline_recent_boot_drivers";

/// Lookback window for recently modified `Start = 0` boot-start drivers (7 days).
pub const BOOT_DRIVER_RECENT_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Injectable wall-clock provider for deterministic unit tests.
pub type ClockFn = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Injectable file modification-time reader for deterministic unit tests.
pub type FileMtimeFn = Arc<dyn Fn(&Path) -> Option<SystemTime> + Send + Sync>;

pub fn default_clock() -> ClockFn {
    Arc::new(SystemTime::now)
}

pub fn default_file_mtime() -> FileMtimeFn {
    Arc::new(|path| {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        meta.modified().ok()
    })
}

/// Core Windows inbox boot-start drivers excluded from the "recently modified
/// boot-start driver" rescue heuristic so routine Windows Update servicing of
/// inbox kernel/storage drivers does not drown out newly installed third-party
/// boot-killing drivers.
const INBOX_BOOT_DRIVERS: &[&str] = &[
    "acpi.sys",
    "acpiex.sys",
    "amdppm.sys",
    "atapi.sys",
    "ataport.sys",
    "classpnp.sys",
    "clfs.sys",
    "clipsp.sys",
    "cng.sys",
    "crashdmp.sys",
    "disk.sys",
    "dumpfve.sys",
    "ehstorclass.sys",
    "fileinfo.sys",
    "fltmgr.sys",
    "fs_rec.sys",
    "fvevol.sys",
    "fwpkclnt.sys",
    "hvboot.sys",
    "hwpolicy.sys",
    "intelpep.sys",
    "iorate.sys",
    "ksecdd.sys",
    "ksecpkg.sys",
    "mountmgr.sys",
    "msisadrv.sys",
    "msrpc.sys",
    "mup.sys",
    "ndis.sys",
    "netio.sys",
    "ntfs.sys",
    "partmgr.sys",
    "pci.sys",
    "pcw.sys",
    "pdc.sys",
    "rdyboost.sys",
    "spaceport.sys",
    "storahci.sys",
    "stornvme.sys",
    "storport.sys",
    "tcpip.sys",
    "tm.sys",
    "tpm.sys",
    "vdrvroot.sys",
    "volmgr.sys",
    "volmgrx.sys",
    "volsnap.sys",
    "wdboot.sys",
    "werkernel.sys",
    "wfplwfs.sys",
    "wmilib.sys",
    "wof.sys",
];

/// Critical Windows services checked in the offline `SYSTEM` hive (`Start == 4`).
struct CriticalOfflineService {
    name: &'static str,
    display: &'static str,
    severity: Severity,
    default_start: &'static str,
    impact: &'static str,
}

const CRITICAL_OFFLINE_SERVICES: &[CriticalOfflineService] = &[
    CriticalOfflineService {
        name: "RpcSs",
        display: "Remote Procedure Call (RPC)",
        severity: Severity::Critical,
        default_start: "2 (Automatic)",
        impact: "Core Windows components and boot/logon subsystems depend on RPC; disabling it prevents Windows from functioning.",
    },
    CriticalOfflineService {
        name: "EventLog",
        display: "Windows Event Log",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Windows cannot record crash, boot, or service failures while EventLog is disabled.",
    },
    CriticalOfflineService {
        name: "TrustedInstaller",
        display: "Windows Modules Installer",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "DISM, SFC, and Windows Update servicing operations cannot repair or install components.",
    },
    CriticalOfflineService {
        name: "wuauserv",
        display: "Windows Update",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "Security updates, driver downloads, and online DISM repairs cannot run.",
    },
    CriticalOfflineService {
        name: "VSS",
        display: "Volume Shadow Copy",
        severity: Severity::Warning,
        default_start: "3 (Manual)",
        impact: "System Restore points and shadow-copy backups cannot be created.",
    },
    CriticalOfflineService {
        name: "Dhcp",
        display: "DHCP Client",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Network adapters cannot obtain IP addresses automatically from a router.",
    },
    CriticalOfflineService {
        name: "Dnscache",
        display: "DNS Client",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Domain name resolution fails across Windows and applications.",
    },
    CriticalOfflineService {
        name: "WinDefend",
        display: "Microsoft Defender Antivirus",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Built-in antivirus protection is disabled in the offline installation.",
    },
    CriticalOfflineService {
        name: "BFE",
        display: "Base Filtering Engine",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Windows Firewall and IPsec networking depend on BFE.",
    },
    CriticalOfflineService {
        name: "CryptSvc",
        display: "Cryptographic Services",
        severity: Severity::Warning,
        default_start: "2 (Automatic)",
        impact: "Signature verification, Windows Update, and TLS certificate validation fail.",
    },
];

/// A boot-start (`Start = 0`) kernel driver whose `.sys` image under
/// `<WindowsDir>\System32\drivers\` or
/// `<WindowsDir>\System32\DriverStore\FileRepository\` was modified within
/// [`BOOT_DRIVER_RECENT_WINDOW`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentBootDriver {
    pub service_name: String,
    pub file_name: String,
    pub image_path: String,
    pub resolved_path: PathBuf,
    pub modified: SystemTime,
}

/// Whether `file_name` is a known standard Windows inbox boot-critical driver.
pub fn is_inbox_boot_driver(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    INBOX_BOOT_DRIVERS.contains(&lower.as_str())
}

/// Whether `service_name` is a single safe Windows service key name with no
/// path separators (`\` or `/`), drive colons, traversal segments (`.` / `..`),
/// or control characters.
fn is_safe_service_name(service_name: &str) -> bool {
    let trimmed = service_name.trim();
    if trimmed.is_empty()
        || trimmed != service_name
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['\\', '/', ':'])
        || trimmed.chars().any(char::is_control)
    {
        return false;
    }
    let mut components = Path::new(trimmed).components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// Resolve a `SYSTEM\<ControlSet>\Services\<ServiceName>` driver's `ImagePath`
/// to a `.sys` file under `<windows_dir>\System32\drivers\` or
/// `<windows_dir>\System32\DriverStore\FileRepository\`.
pub fn resolve_offline_driver_path(
    windows_dir: &Path,
    service_name: &str,
    image_path: Option<&str>,
) -> Option<PathBuf> {
    if !is_safe_service_name(service_name) {
        return None;
    }

    let (base_dir, rel_under_base) = match image_path.map(str::trim).filter(|s| !s.is_empty()) {
        None => (
            windows_dir.join("System32").join("drivers"),
            format!("{service_name}.sys"),
        ),
        Some(raw) => extract_driver_root_and_relative_path(windows_dir, raw)?,
    };

    if rel_under_base.is_empty()
        || rel_under_base.contains('/')
        || rel_under_base.chars().any(char::is_control)
    {
        return None;
    }

    let mut resolved = base_dir.clone();
    for part in rel_under_base.split(['\\', '/']) {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return None;
        }
        let mut comps = Path::new(part).components();
        if !matches!(
            (comps.next(), comps.next()),
            (Some(std::path::Component::Normal(_)), None)
        ) {
            return None;
        }
        resolved.push(part);
    }

    if !resolved.starts_with(&base_dir) {
        return None;
    }

    let ext_is_sys = resolved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sys"));
    ext_is_sys.then_some(resolved)
}

fn extract_driver_root_and_relative_path(
    windows_dir: &Path,
    raw: &str,
) -> Option<(PathBuf, String)> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let cleaned = raw.trim().trim_matches('"').replace('/', "\\");
    // Explicitly reject UNC (`\\host\share`, `//host/share`) and device-namespace
    // (`\\.\...`) prefixes; only permit `\\?\<Drive>:\...` verbatim local paths
    // and `\??\<Drive>:\...` NT object paths (never `\??\UNC\...`).
    let stripped = if let Some(rest) = cleaned
        .strip_prefix(r"\??\")
        .or_else(|| cleaned.strip_prefix(r"\\?\"))
    {
        let bytes = rest.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return None;
        }
        rest
    } else if cleaned.starts_with(r"\\") {
        return None;
    } else {
        cleaned.as_str()
    };
    let lower = stripped.to_ascii_lowercase();

    let roots: [(&str, PathBuf); 2] = [
        (
            r"system32\drivers\",
            windows_dir.join("System32").join("drivers"),
        ),
        (
            r"system32\driverstore\filerepository\",
            windows_dir
                .join("System32")
                .join("DriverStore")
                .join("FileRepository"),
        ),
    ];

    for (subroot, base_dir) in &roots {
        for lead in [r"\systemroot\", r"%systemroot%\", r"%windir%\", "", r"\"] {
            let prefix = format!("{lead}{subroot}");
            if lower.starts_with(&prefix) {
                return Some((base_dir.clone(), stripped[prefix.len()..].to_string()));
            }
        }

        // Handle `<Drive>:\Windows\<subroot><rest>` (e.g. `C:\Windows\System32\drivers\foo.sys`).
        let bytes = lower.as_bytes();
        let drive_prefix = format!(r":\windows\{subroot}");
        if bytes.len() > 1 + drive_prefix.len()
            && bytes[0].is_ascii_alphabetic()
            && lower[1..].starts_with(&drive_prefix)
        {
            return Some((
                base_dir.clone(),
                stripped[1 + drive_prefix.len()..].to_string(),
            ));
        }
    }

    None
}

fn expand_hklm(key: &str) -> String {
    if let Some(rest) = key.strip_prefix(r"HKLM\") {
        format!(r"HKEY_LOCAL_MACHINE\{rest}")
    } else {
        key.to_string()
    }
}

/// Inspect parsed `<mount_key>\<ControlSet>\Services` keys for boot-start
/// (`Start = 0`) kernel/file-system drivers whose `.sys` file under
/// `<windows_dir>\System32\drivers\` or
/// `<windows_dir>\System32\DriverStore\FileRepository\` was modified within
/// [`BOOT_DRIVER_RECENT_WINDOW`] (7 days) of `now`.
pub fn find_recent_boot_drivers(
    keys: &[RegKeyValues],
    services_key: &str,
    windows_dir: &Path,
    now: SystemTime,
    mtime_fn: &dyn Fn(&Path) -> Option<SystemTime>,
) -> Vec<RecentBootDriver> {
    let prefix = format!(r"{}\", expand_hklm(services_key).to_ascii_lowercase());
    let mut hits = Vec::new();

    for entry in keys {
        let key_expanded = expand_hklm(&entry.key);
        let key_lower = key_expanded.to_ascii_lowercase();
        let Some(rest_len_offset) = key_lower.strip_prefix(&prefix).map(|_| prefix.len()) else {
            continue;
        };
        let service_name = &key_expanded[rest_len_offset..];
        if !is_safe_service_name(service_name) {
            continue;
        }

        // Must be SERVICE_BOOT_START (Start == 0).
        if entry.value("Start").and_then(|v| v.number()) != Some(0) {
            continue;
        }

        // When Type is present, require kernel (1) or file-system (2) driver.
        if let Some(svc_type) = entry.value("Type").and_then(|v| v.number())
            && !matches!(svc_type, 1 | 2)
        {
            continue;
        }

        let raw_image_path = entry.value("ImagePath").map(|v| v.data.as_str());
        let Some(resolved_path) =
            resolve_offline_driver_path(windows_dir, service_name, raw_image_path)
        else {
            continue;
        };

        let Some(file_name) = resolved_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };

        if is_inbox_boot_driver(&file_name) {
            continue;
        }

        let Some(modified) = mtime_fn(&resolved_path) else {
            continue;
        };

        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age > BOOT_DRIVER_RECENT_WINDOW {
            continue;
        }

        let display_image_path = raw_image_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!(r"System32\drivers\{file_name}"));

        hits.push(RecentBootDriver {
            service_name: service_name.to_string(),
            file_name,
            image_path: display_image_path,
            resolved_path,
            modified,
        });
    }

    hits.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.service_name.cmp(&b.service_name))
    });
    hits
}

fn format_utc_timestamp(ts: SystemTime, now: SystemTime) -> String {
    let dt: DateTime<Utc> = ts.into();
    let age_label = match now.duration_since(ts) {
        Ok(age) if age.as_secs() < 3600 => format!("{} min ago", age.as_secs() / 60),
        Ok(age) if age.as_secs() < 86_400 => format!("{} hour(s) ago", age.as_secs() / 3600),
        Ok(age) => format!("{} day(s) ago", age.as_secs() / 86_400),
        Err(_) => "recent".to_string(),
    };
    format!("{} ({age_label})", dt.format("%Y-%m-%d %H:%M:%S UTC"))
}

/// Build the high-priority `advice_only` rescue finding naming recently
/// modified `Start = 0` boot-start drivers. Never disables boot drivers
/// automatically.
pub fn recent_boot_drivers_issue(
    module_id: &str,
    target: &OfflineTarget,
    control_set: &str,
    drivers: &[RecentBootDriver],
    now: SystemTime,
) -> Issue {
    let driver_names: Vec<&str> = drivers.iter().map(|d| d.file_name.as_str()).collect();
    let title = if drivers.len() == 1 {
        format!(
            "Recently modified boot-start driver detected: {} (Start = 0)",
            drivers[0].file_name
        )
    } else {
        format!(
            "{} recently modified boot-start drivers detected (Start = 0)",
            drivers.len()
        )
    };

    let mut details = vec![format!(
        "Offline SYSTEM hive ({control_set}\\Services) boot-start (Start = 0) drivers modified within the last 7 days:"
    )];
    for drv in drivers {
        details.push(format!(
            "- {} | Service: {} | ImagePath: {} | File: {} | Modified: {}",
            drv.file_name,
            drv.service_name,
            drv.image_path,
            drv.resolved_path.display(),
            format_utc_timestamp(drv.modified, now)
        ));
    }

    let first_service = drivers
        .first()
        .map(|d| d.service_name.as_str())
        .unwrap_or("<ServiceName>");

    Issue::new(
        OFFLINE_RECENT_BOOT_DRIVERS_ID,
        module_id,
        title,
        "Offline Drivers",
        Severity::Critical,
        RiskScore::High,
        format!(
            "Found {} non-inbox boot-start (Start = 0) kernel driver(s) modified in the last 7 days ({}). Boot-start drivers load before Windows starts and a buggy update (for example antivirus, anti-cheat, or storage filter driver) can cause an immediate boot-time BSOD (INACCESSIBLE_BOOT_DEVICE / SYSTEM_THREAD_EXCEPTION_NOT_HANDLED). WinMedic never disables boot-start drivers automatically because disabling a required storage driver can prevent booting.",
            drivers.len(),
            driver_names.join(", ")
        ),
        details.join("\n"),
        "Identify whether one of these newly modified boot-start drivers caused the boot failure and roll it back in Safe Mode or disable only the confirmed culprit in WinRE",
        vec![
            format!(
                "{BY_HAND}Review the listed driver filename(s), service name(s), image path(s), and modified timestamp(s) to identify a third-party driver installed right before Windows stopped booting."
            ),
            format!(
                "{BY_HAND}Try booting into Safe Mode or restoring a System Restore point first so the offending driver can be uninstalled cleanly."
            ),
            format!(
                "{BY_HAND}Only if Windows cannot boot at all: back up {} first, load it into HKLM\\OfflineSys in WinRE regedit, set ONLY the confirmed third-party culprit's HKLM\\OfflineSys\\{control_set}\\Services\\{first_service}\\Start from 0 to 4 (Disabled), unload the hive, and never disable core disk/storage controller drivers.",
                target.system_hive().display()
            ),
        ],
    )
    .with_advice_only()
}

impl OfflineModule {
    pub(super) async fn check_system_hive(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let mut issues = Vec::new();
        let hive_path = self.target.system_hive();
        send_progress(
            progress_tx,
            self.id(),
            65,
            "Inspecting offline SYSTEM registry hive (read-only)...",
            Some(&format!("Loading {}...", hive_path.display())),
        )
        .await;

        let guard = match self.mount_hive("SYSTEM", &hive_path).await {
            Ok(guard) => guard,
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline SYSTEM hive was not checked: could not mount hive ({err})."
                ));
                return issues;
            }
        };

        let mount = guard.mount_key().to_string();
        let inspect_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            res = self.inspect_system_hive_mounted(&mount) => Some(res),
        };

        let unload_res = if let Some(found) = inspect_res {
            issues.extend(found);
            guard.unload().await
        } else {
            guard.unload_after_cancel().await
        };

        if let Err(err) = unload_res {
            self.not_checked.push(format!(
                "Warning: offline SYSTEM hive unload reported an error ({err})."
            ));
        }

        issues
    }

    async fn inspect_system_hive_mounted(&self, mount_key: &str) -> Vec<Issue> {
        let mut issues = Vec::new();
        let control_set = self.resolve_control_set(mount_key).await;

        for svc in CRITICAL_OFFLINE_SERVICES {
            if self.cancel.is_cancelled() {
                break;
            }
            let key = format!(r"{mount_key}\{control_set}\Services\{}", svc.name);
            match registry::query_value(&*self.runner, &key, "Start").await {
                Ok(Some(val)) if val.number() == Some(4) => {
                    issues.push(
                        Issue::new(
                            format!("offline_svc_disabled_{}", svc.name.to_ascii_lowercase()),
                            self.id(),
                            format!(
                                "Offline service '{}' ({}) is disabled",
                                svc.display, svc.name
                            ),
                            "Offline Services",
                            svc.severity,
                            RiskScore::Medium,
                            format!(
                                "In the offline SYSTEM hive ({control_set}), service '{}' has Start = 4 (Disabled). {}",
                                svc.name, svc.impact
                            ),
                            format!(
                                r"HKLM\SYSTEM\{control_set}\Services\{}\Start = 0x4 (Disabled)",
                                svc.name
                            ),
                            format!(
                                "Restore Start to {} in the offline SYSTEM hive or after booting into Safe Mode",
                                svc.default_start
                            ),
                            vec![
                                format!(
                                    "Load {} into HKLM\\OfflineSys in WinRE regedit / reg.exe",
                                    self.target.system_hive().display()
                                ),
                                format!(
                                    r"Set HKLM\OfflineSys\{control_set}\Services\{}\Start to {} and unload the hive",
                                    svc.name, svc.default_start
                                ),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    self.not_checked.push(
                        "One or more offline services could not be read from the SYSTEM hive."
                            .to_string(),
                    );
                }
            }
        }

        if !self.cancel.is_cancelled() {
            let services_key = format!(r"{mount_key}\{control_set}\Services");
            match registry::query(&*self.runner, &services_key, true).await {
                Ok(Some(keys)) => {
                    let now = (self.clock)();
                    let recent = find_recent_boot_drivers(
                        &keys,
                        &services_key,
                        &self.target.windows_dir,
                        now,
                        &*self.file_mtime,
                    );
                    if !recent.is_empty() {
                        issues.push(recent_boot_drivers_issue(
                            self.id(),
                            &self.target,
                            &control_set,
                            &recent,
                            now,
                        ));
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    self.not_checked.push(
                        "Offline boot-start drivers were not checked: could not enumerate Services in the SYSTEM hive."
                            .to_string(),
                    );
                }
            }
        }

        issues
    }

    async fn resolve_control_set(&self, mount_key: &str) -> String {
        let select_key = format!(r"{mount_key}\Select");
        match registry::query_value(&*self.runner, &select_key, "Current").await {
            Ok(Some(val)) => match val.number() {
                Some(n) if (1..=999).contains(&n) => format!("ControlSet{n:03}"),
                _ => "ControlSet001".to_string(),
            },
            _ => "ControlSet001".to_string(),
        }
    }
}
