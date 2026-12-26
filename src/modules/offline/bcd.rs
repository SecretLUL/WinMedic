//! Offline BCD store discovery, live-volume guard, scan, and repair.

use super::OfflineModule;
use super::target::{OfflineTarget, strip_verbatim_prefix};
use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::windows_rules::bcd::{
    BcdElement, BcdEvalMode, BcdTrap, evaluate_bcd, parse_bcdedit_enum,
};
pub use crate::modules::windows_rules::bcd::{BcdState as OfflineBcdState, parse_bcd_integer};
use crate::modules::{DiagnosticModule, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use chrono::Local;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub const OFFLINE_BCD_ID_PREFIX: &str = "offline_bcd_";
pub const OFFLINE_BCD_SAFEBOOT_ID: &str = "offline_bcd_safeboot";
pub const OFFLINE_BCD_NUMPROC_ID: &str = "offline_bcd_numproc";
pub const OFFLINE_BCD_TRUNCATE_MEMORY_ID: &str = "offline_bcd_truncatememory";
pub const OFFLINE_BCD_REMOVE_MEMORY_ID: &str = "offline_bcd_removememory";

const BCD_TIMEOUT: Duration = Duration::from_secs(15);
const BCD_MAP: &[(&str, BcdElement)] = &[
    (OFFLINE_BCD_SAFEBOOT_ID, BcdElement::SafeBoot),
    (OFFLINE_BCD_NUMPROC_ID, BcdElement::NumProc),
    (OFFLINE_BCD_TRUNCATE_MEMORY_ID, BcdElement::TruncateMemory),
    (OFFLINE_BCD_REMOVE_MEMORY_ID, BcdElement::RemoveMemory),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcdStoreDiscovery {
    Found(PathBuf),
    SkippedLiveVolume(PathBuf),
    NotFound,
}

fn drive_letter_of(path: &Path) -> Option<u8> {
    let raw = path.to_string_lossy();
    let p = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(&raw);
    let b = p.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| b[0].to_ascii_uppercase())
}

// Only canonicalize drive-rooted paths so relative/UNC/volume-GUID paths fail closed.
fn resolve_vol(path: &Path) -> PathBuf {
    if drive_letter_of(path).is_none() {
        return path.to_path_buf();
    }
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    let mut cur = path.parent();
    while let Some(a) = cur {
        if a.as_os_str().is_empty() || a.parent().is_none() {
            break;
        }
        if let Ok(c) = std::fs::canonicalize(a) {
            return c;
        }
        cur = a.parent();
    }
    path.to_path_buf()
}

pub fn is_on_live_system_volume(candidate: &Path, live_windows_root: &Path) -> bool {
    match (
        drive_letter_of(&resolve_vol(candidate)),
        drive_letter_of(&resolve_vol(live_windows_root)),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

pub fn is_winre_ramdisk_path(path: &Path) -> bool {
    drive_letter_of(path) == Some(b'X')
}

pub fn discover_offline_bcd_store(
    target: &OfflineTarget,
    override_path: Option<&Path>,
    live_windows_root: &Path,
) -> BcdStoreDiscovery {
    if let Some(ex) = override_path {
        if is_on_live_system_volume(ex, live_windows_root) {
            return BcdStoreDiscovery::SkippedLiveVolume(ex.to_path_buf());
        }
        return if ex.is_file() {
            BcdStoreDiscovery::Found(ex.to_path_buf())
        } else {
            BcdStoreDiscovery::NotFound
        };
    }
    let mut roots = vec![target.boot_dir.as_path()];
    if target.image_root != target.boot_dir {
        roots.push(target.image_root.as_path());
    }
    let mut skipped = None;
    for root in roots {
        if is_on_live_system_volume(root, live_windows_root) {
            skipped.get_or_insert_with(|| root.to_path_buf());
            continue;
        }
        for rel in [r"EFI\Microsoft\Boot\BCD", r"Boot\BCD"] {
            let cand = root.join(rel);
            if cand.is_file() {
                return if is_on_live_system_volume(&cand, live_windows_root) {
                    BcdStoreDiscovery::SkippedLiveVolume(cand)
                } else {
                    BcdStoreDiscovery::Found(cand)
                };
            }
        }
    }
    skipped.map_or(
        BcdStoreDiscovery::NotFound,
        BcdStoreDiscovery::SkippedLiveVolume,
    )
}

pub fn parse_offline_bcd_enum(stdout: &str) -> Result<OfflineBcdState, String> {
    parse_bcdedit_enum(stdout, 0)
}
fn bcd_el(id: &str) -> Option<BcdElement> {
    BCD_MAP.iter().find_map(|(k, e)| (*k == id).then_some(*e))
}
pub fn offline_bcd_element_for_issue(id: &str) -> Option<&'static str> {
    bcd_el(id).map(BcdElement::name)
}
pub fn offline_bcd_element_still_active(state: &OfflineBcdState, id: &str) -> bool {
    bcd_el(id).is_some_and(|e| e.is_active(state))
}

pub fn offline_bcd_issues(
    module_id: &str,
    bcd_path: &Path,
    state: &OfflineBcdState,
    backup: bool,
) -> Vec<Issue> {
    let bcd = bcd_path.display().to_string();
    let bl = "Keep BitLocker recovery key handy before changing BCD.";
    evaluate_bcd(state, BcdEvalMode::Offline)
        .into_iter()
        .filter_map(|trap| {
            let (id, title, sev, desc, ev, el, benefit) = match trap {
                BcdTrap::SafeBoot { mode } => (OFFLINE_BCD_SAFEBOOT_ID, format!("Offline BCD entry is locked to Safe Mode (safeboot = {mode})"), Severity::Critical, format!("{{default}} has 'safeboot' set, forcing Safe Mode and blocking normal drivers/login. {bl}"), format!("safeboot = {mode}"), BcdElement::SafeBoot, RepairBenefit::WindowsParts),
                BcdTrap::NumProc { cap, .. } => (OFFLINE_BCD_NUMPROC_ID, format!("Offline BCD entry caps CPU cores (numproc = {cap})"), Severity::Warning, format!("{{default}} caps CPUs with 'numproc = {cap}', risking boot failure after hardware changes. {bl}"), format!("numproc = {cap}"), BcdElement::NumProc, RepairBenefit::WindowsParts),
                BcdTrap::TruncateMemory { limit_bytes } => {
                    let mib = limit_bytes / (1024 * 1024);
                    (OFFLINE_BCD_TRUNCATE_MEMORY_ID, format!("Offline BCD entry restricts usable RAM (truncatememory = {mib} MiB)"), Severity::Critical, format!("{{default}} limits RAM via 'truncatememory' ({mib} MiB / 0x{limit_bytes:X}). {bl}"), format!("truncatememory = 0x{limit_bytes:X} ({limit_bytes} bytes)"), BcdElement::TruncateMemory, RepairBenefit::Memory)
                }
                BcdTrap::RemoveMemory { removed_mb } => (OFFLINE_BCD_REMOVE_MEMORY_ID, format!("Offline BCD entry hides {removed_mb} MB of RAM (removememory)"), Severity::Warning, format!("{{default}} hides {removed_mb} MB RAM via 'removememory'. {bl}"), format!("removememory = {removed_mb} MB"), BcdElement::RemoveMemory, RepairBenefit::Memory),
                _ => return None,
            };
            let n = el.name();
            let mut steps = Vec::new();
            if backup { steps.push(format!("Back up offline BCD store ({bcd})")); }
            steps.push(format!("bcdedit.exe /store \"{bcd}\" /deletevalue {{default}} {n}"));
            steps.push(format!("Re-query bcdedit.exe /store \"{bcd}\" /enum {{default}} to verify '{n}' is removed"));
            let mut issue = Issue::new(id, module_id, title, "Offline Boot", sev, RiskScore::High, desc, format!("Offline BCD store: {bcd}\n{{default}} {ev}"), format!("Back up the offline BCD store and remove '{n}' from {{default}}"), steps)
                .with_benefit(benefit)
                .with_repair_phase(RepairPhase::PoliciesAndServices);
            let kind = crate::utils::usage_data::fix_kind(&issue.id);
            issue = issue.with_fix_kind(kind);
            issue.is_selected = false;
            Some(issue)
        })
        .collect()
}

impl OfflineModule {
    fn resolve_bcd_store(&self) -> Result<PathBuf, String> {
        match discover_offline_bcd_store(
            &self.target,
            self.bcd_store_override.as_deref(),
            &self.live_windows_root,
        ) {
            BcdStoreDiscovery::Found(p) => Ok(p),
            BcdStoreDiscovery::SkippedLiveVolume(r) => Err(format!(
                "target boot volume '{}' shares the live host system drive, skipped to protect live BCD.",
                r.display()
            )),
            BcdStoreDiscovery::NotFound => {
                Err("no BCD file found under EFI\\Microsoft\\Boot\\BCD or Boot\\BCD.".into())
            }
        }
    }

    pub(super) async fn read_offline_bcd(
        &self,
        bcd_path: &Path,
    ) -> Result<OfflineBcdState, String> {
        let arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        let out = self
            .run_ok(
                "bcdedit.exe",
                &["/store", &arg, "/enum", "{default}"],
                BCD_TIMEOUT,
                &format!("bcdedit /store {arg} /enum {{default}}"),
            )
            .await?;
        parse_offline_bcd_enum(&out.stdout)
    }

    pub(super) async fn check_offline_bcd(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let bcd_path = match self.resolve_bcd_store() {
            Ok(p) => p,
            Err(e) => {
                self.not_checked
                    .push(format!("Offline BCD store was not checked: {e}"));
                return Vec::new();
            }
        };
        send_progress(
            progress_tx,
            self.id(),
            50,
            "Checking offline BCD store for boot traps...",
            Some(&format!("Inspecting {}...", bcd_path.display())),
        )
        .await;
        match self.read_offline_bcd(&bcd_path).await {
            Ok(s) => offline_bcd_issues(self.id(), &bcd_path, &s, self.auto_backup_registry),
            Err(e) => {
                self.not_checked
                    .push(format!("Offline BCD store was not checked: {e}."));
                Vec::new()
            }
        }
    }

    pub(super) async fn fix_offline_bcd(&self, issue_id: &str) -> Result<String, String> {
        let el = offline_bcd_element_for_issue(issue_id)
            .ok_or_else(|| format!("Unknown offline BCD issue id: {issue_id}"))?;
        let bcd_path = self
            .resolve_bcd_store()
            .map_err(|e| format!("Refused: {e} Nothing was changed."))?;
        let before = self.read_offline_bcd(&bcd_path).await?;
        if !offline_bcd_element_still_active(&before, issue_id) {
            return Ok(format!(
                "Offline BCD element '{el}' is already absent from {{default}}."
            ));
        }
        let backup_note = if self.auto_backup_registry {
            let raw = std::fs::read(&bcd_path).map_err(|e| {
                format!("Aborted: could not read BCD {} ({e}).", bcd_path.display())
            })?;
            let name = format!(
                "offline_bcd_{}_{el}.bcd",
                Local::now().format("%Y%m%d_%H%M%S")
            );
            let saved = RegBackupManager::with_dir(self.backup_dir.clone())
                .save_copy(&name, &raw)
                .map_err(|e| format!("Aborted: could not save BCD backup ({e})."))?;
            let ram = if is_winre_ramdisk_path(&saved) {
                " (X:\\ is volatile WinRE RAM disk — copy off before rebooting.)"
            } else {
                ""
            };
            format!(" Backup saved to {}.{ram}", saved.display())
        } else {
            String::new()
        };
        let arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        self.run_ok(
            "bcdedit.exe",
            &["/store", &arg, "/deletevalue", "{default}", el],
            BCD_TIMEOUT,
            &format!("bcdedit /deletevalue {el}"),
        )
        .await?;
        let after = self
            .read_offline_bcd(&bcd_path)
            .await
            .map_err(|e| format!("Read-back verification failed for {arg} ({e})."))?;
        if offline_bcd_element_still_active(&after, issue_id) {
            return Err(format!(
                "bcdedit accepted delete, but '{el}' is still active in {{default}}."
            ));
        }
        Ok(format!(
            "Removed '{el}' from offline BCD {{default}} ({arg}) and verified via read-back.{backup_note}"
        ))
    }
}
