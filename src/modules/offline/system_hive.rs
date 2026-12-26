//! Offline `SYSTEM` hive checks: disabled critical services and recent boot-start drivers.

use super::OfflineModule;
use super::target::OfflineTarget;
use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::windows_rules::policies::OFFLINE_CRITICAL_SERVICES;
use crate::modules::windows_rules::{RuleTarget, ServiceTarget, evaluate_service_rule};
use crate::modules::{DiagnosticModule, ModuleProgress};
use crate::utils::registry::{self, RegKeyValues};
use chrono::{DateTime, Utc};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc::Sender;

pub const OFFLINE_RECENT_BOOT_DRIVERS_ID: &str = "offline_recent_boot_drivers";
pub const BOOT_DRIVER_RECENT_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
pub type ClockFn = Arc<dyn Fn() -> SystemTime + Send + Sync>;
pub type FileMtimeFn = Arc<dyn Fn(&Path) -> Option<SystemTime> + Send + Sync>;

pub fn default_clock() -> ClockFn {
    Arc::new(SystemTime::now)
}
pub fn default_file_mtime() -> FileMtimeFn {
    Arc::new(|p| {
        std::fs::metadata(p)
            .ok()
            .filter(|m| m.is_file())?
            .modified()
            .ok()
    })
}

// Inbox boot drivers excluded so Windows Update servicing does not mask third-party culprits.
const INBOX_BOOT_DRIVERS: &str = "acpi.sys acpiex.sys amdppm.sys atapi.sys ataport.sys classpnp.sys clfs.sys clipsp.sys cng.sys crashdmp.sys disk.sys dumpfve.sys ehstorclass.sys fileinfo.sys fltmgr.sys fs_rec.sys fvevol.sys fwpkclnt.sys hvboot.sys hwpolicy.sys intelpep.sys iorate.sys ksecdd.sys ksecpkg.sys mountmgr.sys msisadrv.sys msrpc.sys mup.sys ndis.sys netio.sys ntfs.sys partmgr.sys pci.sys pcw.sys pdc.sys rdyboost.sys spaceport.sys storahci.sys stornvme.sys storport.sys tcpip.sys tm.sys tpm.sys vdrvroot.sys volmgr.sys volmgrx.sys volsnap.sys wdboot.sys werkernel.sys wfplwfs.sys wmilib.sys wof.sys";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentBootDriver {
    pub service_name: String,
    pub file_name: String,
    pub image_path: String,
    pub resolved_path: PathBuf,
    pub modified: SystemTime,
}

pub fn is_inbox_boot_driver(file_name: &str) -> bool {
    INBOX_BOOT_DRIVERS
        .split(' ')
        .any(|d| d.eq_ignore_ascii_case(file_name))
}

fn is_single_normal(seg: &str) -> bool {
    let mut c = Path::new(seg).components();
    matches!((c.next(), c.next()), (Some(Component::Normal(_)), None))
}

fn is_safe_service_name(name: &str) -> bool {
    let t = name.trim();
    !t.is_empty()
        && t == name
        && t != "."
        && t != ".."
        && !t.contains(['\\', '/', ':'])
        && !t.chars().any(char::is_control)
        && is_single_normal(t)
}

/// Resolve a driver `ImagePath` strictly under `System32\drivers\` or `DriverStore\FileRepository\`.
pub fn resolve_offline_driver_path(
    win_dir: &Path,
    svc: &str,
    image_path: Option<&str>,
) -> Option<PathBuf> {
    if !is_safe_service_name(svc) {
        return None;
    }
    let (base, rel) = match image_path.map(str::trim).filter(|s| !s.is_empty()) {
        None => (win_dir.join(r"System32\drivers"), format!("{svc}.sys")),
        Some(raw) => extract_driver_root_and_rel(win_dir, raw)?,
    };
    if rel.is_empty() || rel.contains('/') || rel.chars().any(char::is_control) {
        return None;
    }
    let mut out = base.clone();
    for part in rel.split(['\\', '/']) {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains(':')
            || !is_single_normal(part)
        {
            return None;
        }
        out.push(part);
    }
    let is_sys = out
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sys"));
    (out.starts_with(&base) && is_sys).then_some(out)
}

fn extract_driver_root_and_rel(win_dir: &Path, raw: &str) -> Option<(PathBuf, String)> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let cleaned = raw.trim().trim_matches('"').replace('/', "\\");
    // Reject UNC and `\\.\` device paths; allow only drive-rooted `\??\<D>:\` or `\\?\<D>:\`.
    let stripped = if let Some(r) = cleaned
        .strip_prefix(r"\??\")
        .or_else(|| cleaned.strip_prefix(r"\\?\"))
    {
        let b = r.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return None;
        }
        r
    } else if cleaned.starts_with(r"\\") {
        return None;
    } else {
        cleaned.as_str()
    };
    let lower = stripped.to_ascii_lowercase();
    for (sub, base) in [
        (r"system32\drivers\", win_dir.join(r"System32\drivers")),
        (
            r"system32\driverstore\filerepository\",
            win_dir.join(r"System32\DriverStore\FileRepository"),
        ),
    ] {
        for lead in [r"\systemroot\", r"%systemroot%\", r"%windir%\", "", r"\"] {
            let pfx = format!("{lead}{sub}");
            if lower.starts_with(&pfx) {
                return Some((base, stripped[pfx.len()..].to_string()));
            }
        }
        let dp = format!(r":\windows\{sub}");
        let b = lower.as_bytes();
        if b.len() > 1 + dp.len() && b[0].is_ascii_alphabetic() && lower[1..].starts_with(&dp) {
            return Some((base, stripped[1 + dp.len()..].to_string()));
        }
    }
    None
}

fn expand_hklm(key: &str) -> String {
    key.strip_prefix(r"HKLM\")
        .map_or_else(|| key.to_string(), |r| format!(r"HKEY_LOCAL_MACHINE\{r}"))
}

/// Find non-inbox `Start = 0` kernel/FS drivers modified within [`BOOT_DRIVER_RECENT_WINDOW`].
pub fn find_recent_boot_drivers(
    keys: &[RegKeyValues],
    services_key: &str,
    win_dir: &Path,
    now: SystemTime,
    mtime_fn: &dyn Fn(&Path) -> Option<SystemTime>,
) -> Vec<RecentBootDriver> {
    let pfx = format!(r"{}\", expand_hklm(services_key).to_ascii_lowercase());
    let mut hits = Vec::new();
    for e in keys {
        let k = expand_hklm(&e.key);
        if !k.to_ascii_lowercase().starts_with(&pfx) {
            continue;
        }
        let name = &k[pfx.len()..];
        if !is_safe_service_name(name)
            || e.value("Start").and_then(|v| v.number()) != Some(0)
            || e.value("Type")
                .and_then(|v| v.number())
                .is_some_and(|t| !matches!(t, 1 | 2))
        {
            continue;
        }
        let raw_ip = e.value("ImagePath").map(|v| v.data.as_str());
        let Some(path) = resolve_offline_driver_path(win_dir, name, raw_ip) else {
            continue;
        };
        let Some(file_name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if is_inbox_boot_driver(&file_name) {
            continue;
        }
        let Some(modified) = mtime_fn(&path) else {
            continue;
        };
        if now
            .duration_since(modified)
            .is_ok_and(|a| a <= BOOT_DRIVER_RECENT_WINDOW)
        {
            let image_path = raw_ip
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!(r"System32\drivers\{file_name}"), str::to_string);
            hits.push(RecentBootDriver {
                service_name: name.into(),
                file_name,
                image_path,
                resolved_path: path,
                modified,
            });
        }
    }
    hits.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.service_name.cmp(&b.service_name))
    });
    hits
}

pub fn recent_boot_drivers_issue(
    module_id: &str,
    target: &OfflineTarget,
    cs: &str,
    drivers: &[RecentBootDriver],
    now: SystemTime,
) -> Issue {
    let names: Vec<&str> = drivers.iter().map(|d| d.file_name.as_str()).collect();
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
        "Offline SYSTEM hive ({cs}\\Services) boot-start (Start = 0) drivers modified within 7 days:"
    )];
    for d in drivers {
        let dt: DateTime<Utc> = d.modified.into();
        let age = match now.duration_since(d.modified) {
            Ok(a) if a.as_secs() < 3600 => format!("{} min ago", a.as_secs() / 60),
            Ok(a) if a.as_secs() < 86_400 => format!("{} hour(s) ago", a.as_secs() / 3600),
            Ok(a) => format!("{} day(s) ago", a.as_secs() / 86_400),
            Err(_) => "recent".into(),
        };
        details.push(format!(
            "- {} | Service: {} | ImagePath: {} | File: {} | Modified: {} ({age})",
            d.file_name,
            d.service_name,
            d.image_path,
            d.resolved_path.display(),
            dt.format("%Y-%m-%d %H:%M:%S UTC")
        ));
    }
    let first = drivers
        .first()
        .map_or("<ServiceName>", |d| d.service_name.as_str());
    Issue::new(
        OFFLINE_RECENT_BOOT_DRIVERS_ID, module_id, title, "Offline Drivers", Severity::Critical, RiskScore::High,
        format!("Found {} non-inbox boot-start (Start = 0) driver(s) modified in the last 7 days ({}). WinMedic never disables boot-start drivers automatically.", drivers.len(), names.join(", ")),
        details.join("\n"),
        "Identify and roll back the culprit driver in Safe Mode or disable only the confirmed culprit in WinRE",
        vec![
            format!("{BY_HAND}Review driver filenames, services, paths, and timestamps for a recent third-party install."),
            format!("{BY_HAND}Boot Safe Mode or restore a System Restore point to uninstall the culprit cleanly."),
            format!("{BY_HAND}If unbootable: back up {}, load into HKLM\\OfflineSys, set ONLY culprit HKLM\\OfflineSys\\{cs}\\Services\\{first}\\Start to 4, unload; never disable core storage drivers.", target.system_hive().display()),
        ],
    ).with_advice_only()
    .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
    .with_fix_kind("other")
}

impl OfflineModule {
    pub(super) async fn check_system_hive(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let hive = self.target.system_hive();
        self.inspect_hive("SYSTEM", &hive, progress_tx, 65, |m| async move {
            self.inspect_system_mounted(&m).await
        })
        .await
    }

    async fn inspect_system_mounted(&self, mk: &str) -> Vec<Issue> {
        let mut issues = Vec::new();
        let cs =
            match registry::query_value(&*self.runner, &format!(r"{mk}\Select"), "Current").await {
                Ok(Some(v)) => match v.number() {
                    Some(n) if (1..=999).contains(&n) => format!("ControlSet{n:03}"),
                    _ => "ControlSet001".into(),
                },
                _ => "ControlSet001".into(),
            };
        let rt = RuleTarget::OfflineHive(&*self.runner, mk, Some(&cs));
        let st = ServiceTarget::Registry(&rt);
        for svc in OFFLINE_CRITICAL_SERVICES {
            if self.cancel.is_cancelled() {
                break;
            }
            match evaluate_service_rule(&st, svc).await {
                Ok(true) => {
                    let def = format!("{} ({})", svc.restore.start_value(), svc.restore.label());
                    issues.push(Issue::new(
                        format!("offline_svc_disabled_{}", svc.name.to_ascii_lowercase()), self.id(),
                        format!("Offline service '{}' ({}) is disabled", svc.display, svc.name),
                        "Offline Services", svc.severity, RiskScore::Medium,
                        format!("Offline SYSTEM hive ({cs}) sets '{}' Start = 4 (Disabled). {}", svc.name, svc.impact),
                        format!(r"HKLM\SYSTEM\{cs}\Services\{}\Start = 0x4 (Disabled)", svc.name),
                        format!("Restore Start to {def} in offline SYSTEM hive or Safe Mode"),
                        vec![
                            format!("Load {} into HKLM\\OfflineSys in WinRE", self.target.system_hive().display()),
                            format!(r"Set HKLM\OfflineSys\{cs}\Services\{}\Start to {def} and unload", svc.name),
                        ],
                    ).with_advice_only()
                    .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
                    .with_fix_kind("other"));
                }
                Ok(false) => {}
                Err(_) => self
                    .not_checked
                    .push("One or more offline services could not be read from SYSTEM hive."),
            }
        }
        if !self.cancel.is_cancelled() {
            let sk = format!(r"{mk}\{cs}\Services");
            match registry::query(&*self.runner, &sk, true).await {
                Ok(Some(keys)) => {
                    let now = (self.clock)();
                    let recent = find_recent_boot_drivers(
                        &keys,
                        &sk,
                        &self.target.windows_dir,
                        now,
                        &*self.file_mtime,
                    );
                    if !recent.is_empty() {
                        issues.push(recent_boot_drivers_issue(
                            self.id(),
                            &self.target,
                            &cs,
                            &recent,
                            now,
                        ));
                    }
                }
                Ok(None) => {}
                Err(_) => self.not_checked.push(
                    "Offline boot-start drivers were not checked: could not enumerate Services.",
                ),
            }
        }
        issues
    }
}
