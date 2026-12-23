//! Offline BCD store discovery, live-volume protection, scan, and repair.
//!
//! Pure BCD parsing and trap evaluation delegate to
//! [`crate::modules::windows_rules::bcd`].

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

/// Result of locating the offline target's BCD store file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcdStoreDiscovery {
    /// Found a safe offline BCD store file not on the running OS volume.
    Found(PathBuf),
    /// A candidate boot root or override path resides on the live OS system
    /// drive (for example `--offline C:\Windows.old` on a `C:\Windows` host),
    /// so BCD inspection/mutation was skipped to avoid touching the live host
    /// BCD store.
    SkippedLiveVolume(PathBuf),
    /// No BCD store file was found under the target boot/image volume.
    NotFound,
}

fn drive_letter_of(path: &Path) -> Option<u8> {
    let raw = path.to_string_lossy();
    let plain = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(&raw);
    let bytes = plain.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(bytes[0].to_ascii_uppercase())
    } else {
        None
    }
}

/// Resolve `path` on disk when it already carries an explicit drive letter so
/// junctions, symlinks, and device paths (`\\.\C:\...`) map to their real
/// volume before drive comparison.
///
/// Paths without an explicit drive letter (relative paths, `.`, `\`,
/// `\Windows.old`, UNC shares, volume GUID paths) are returned as-is without
/// consulting the ambient current working directory so
/// [`is_on_live_system_volume`] fails closed regardless of which drive the
/// process happens to run from.
fn resolve_for_volume_check(path: &Path) -> PathBuf {
    if drive_letter_of(path).is_none() {
        return path.to_path_buf();
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path.parent();
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() || ancestor.parent().is_none() {
            break;
        }
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            return canon;
        }
        cur = ancestor.parent();
    }
    path.to_path_buf()
}

/// Whether `candidate` shares the drive letter of the running host's
/// `live_windows_root` (e.g. `C:\` when `live_windows_root` is `C:\Windows`),
/// or its volume identity cannot be determined safely.
///
/// Fails **closed**: returns `true` whenever either path resolves to no clear
/// drive letter (relative paths, `\Windows.old`, UNC shares, volume GUID
/// paths) so offline BCD inspection/mutation never touches the live host BCD
/// store by mistake.
pub fn is_on_live_system_volume(candidate: &Path, live_windows_root: &Path) -> bool {
    let resolved_candidate = resolve_for_volume_check(candidate);
    let resolved_live = resolve_for_volume_check(live_windows_root);
    match (
        drive_letter_of(&resolved_candidate),
        drive_letter_of(&resolved_live),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// Whether `path` sits on WinRE's volatile RAM disk (`X:\`).
pub fn is_winre_ramdisk_path(path: &Path) -> bool {
    drive_letter_of(path) == Some(b'X')
}

/// Discover the offline BCD store path on the target's boot/image volume,
/// rejecting any root or override path on the running host's system volume.
///
/// Never probes the running host's `C:\Boot\BCD` or unrelated volumes: if a
/// target resides on the same volume as `live_windows_root` (for example
/// `--offline C:\Windows.old` on a `C:\Windows` BIOS/MBR host), returns
/// [`BcdStoreDiscovery::SkippedLiveVolume`] so callers record `Unchecked` and
/// never mutate the live host BCD store.
pub fn discover_offline_bcd_store(
    target: &OfflineTarget,
    override_path: Option<&Path>,
    live_windows_root: &Path,
) -> BcdStoreDiscovery {
    if let Some(explicit) = override_path {
        if is_on_live_system_volume(explicit, live_windows_root) {
            return BcdStoreDiscovery::SkippedLiveVolume(explicit.to_path_buf());
        }
        return if explicit.is_file() {
            BcdStoreDiscovery::Found(explicit.to_path_buf())
        } else {
            BcdStoreDiscovery::NotFound
        };
    }

    let mut roots = vec![target.boot_dir.as_path()];
    if target.image_root != target.boot_dir {
        roots.push(target.image_root.as_path());
    }

    let mut skipped_live: Option<PathBuf> = None;
    for root in roots {
        if is_on_live_system_volume(root, live_windows_root) {
            skipped_live.get_or_insert_with(|| root.to_path_buf());
            continue;
        }
        for rel in [r"EFI\Microsoft\Boot\BCD", r"Boot\BCD"] {
            let candidate = root.join(rel);
            if candidate.is_file() {
                if is_on_live_system_volume(&candidate, live_windows_root) {
                    return BcdStoreDiscovery::SkippedLiveVolume(candidate);
                }
                return BcdStoreDiscovery::Found(candidate);
            }
        }
    }

    match skipped_live {
        Some(root) => BcdStoreDiscovery::SkippedLiveVolume(root),
        None => BcdStoreDiscovery::NotFound,
    }
}

/// Language-neutral parser for `bcdedit.exe /store <bcd_path> /enum {default}`.
pub fn parse_offline_bcd_enum(stdout: &str) -> Result<OfflineBcdState, String> {
    parse_bcdedit_enum(stdout, 0)
}

fn offline_bcd_element_enum(issue_id: &str) -> Option<BcdElement> {
    match issue_id {
        OFFLINE_BCD_SAFEBOOT_ID => Some(BcdElement::SafeBoot),
        OFFLINE_BCD_NUMPROC_ID => Some(BcdElement::NumProc),
        OFFLINE_BCD_TRUNCATE_MEMORY_ID => Some(BcdElement::TruncateMemory),
        OFFLINE_BCD_REMOVE_MEMORY_ID => Some(BcdElement::RemoveMemory),
        _ => None,
    }
}

/// Map an `offline_bcd_*` issue ID to the ASCII element name passed to
/// `bcdedit.exe /store <bcd_path> /deletevalue {default} <element>`.
pub fn offline_bcd_element_for_issue(issue_id: &str) -> Option<&'static str> {
    offline_bcd_element_enum(issue_id).map(BcdElement::name)
}

/// Whether the element behind `issue_id` is still active in `state` after a
/// `bcdedit /store <bcd_path> /deletevalue {default} <element>` repair.
pub fn offline_bcd_element_still_active(state: &OfflineBcdState, issue_id: &str) -> bool {
    offline_bcd_element_enum(issue_id).is_some_and(|el| el.is_active(state))
}

/// Build findings for all BCD boot traps detected in the offline `{default}`
/// boot entry. Every BCD repair is `RiskScore::High`, starts unticked
/// (`is_selected = false`), and runs in [`RepairPhase::PoliciesAndServices`].
pub fn offline_bcd_issues(
    module_id: &str,
    bcd_path: &Path,
    state: &OfflineBcdState,
    auto_backup_registry: bool,
) -> Vec<Issue> {
    let bcd_display = bcd_path.display().to_string();

    let make_steps = |element: &str| {
        let mut steps = Vec::new();
        if auto_backup_registry {
            steps.push(format!(
                "Back up the offline BCD store file ({bcd_display}) to WinMedic backups"
            ));
        }
        steps.push(format!(
            "bcdedit.exe /store \"{bcd_display}\" /deletevalue {{default}} {element}"
        ));
        steps.push(format!(
            "Re-query bcdedit.exe /store \"{bcd_display}\" /enum {{default}} and confirm '{element}' is removed"
        ));
        steps
    };

    evaluate_bcd(state, BcdEvalMode::Offline)
        .into_iter()
        .filter_map(|trap| {
            let mut issue = match trap {
                BcdTrap::SafeBoot { mode } => Issue::new(
                    OFFLINE_BCD_SAFEBOOT_ID,
                    module_id,
                    format!("Offline BCD entry is locked to Safe Mode (safeboot = {mode})"),
                    "Offline Boot",
                    Severity::Critical,
                    RiskScore::High,
                    "The offline Windows {default} boot entry has 'safeboot' enabled, forcing every startup into Safe Mode. A stuck Safe Mode flag commonly causes login failures (e.g. PIN/Windows Hello unavailable) or prevents normal drivers and networking from loading. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy before changing BCD settings.",
                    format!("Offline BCD store: {bcd_display}\n{{default}} safeboot = {mode}"),
                    "Back up the offline BCD store and remove 'safeboot' from {default}",
                    make_steps(BcdElement::SafeBoot.name()),
                )
                .with_benefit(RepairBenefit::WindowsParts)
                .with_repair_phase(RepairPhase::PoliciesAndServices),
                BcdTrap::NumProc { cap, .. } => Issue::new(
                    OFFLINE_BCD_NUMPROC_ID,
                    module_id,
                    format!("Offline BCD entry caps CPU cores (numproc = {cap})"),
                    "Offline Boot",
                    Severity::Warning,
                    RiskScore::High,
                    format!(
                        "The offline Windows {{default}} boot entry explicitly sets 'numproc = {cap}' (typically left behind by msconfig -> Boot -> Advanced Options). Setting numproc does not speed up booting and can prevent Windows from booting after CPU/BIOS changes or lock the system to fewer cores. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy."
                    ),
                    format!("Offline BCD store: {bcd_display}\n{{default}} numproc = {cap}"),
                    "Back up the offline BCD store and remove 'numproc' from {default}",
                    make_steps(BcdElement::NumProc.name()),
                )
                .with_benefit(RepairBenefit::WindowsParts)
                .with_repair_phase(RepairPhase::PoliciesAndServices),
                BcdTrap::TruncateMemory { limit_bytes } => {
                    let mib = limit_bytes / (1024 * 1024);
                    Issue::new(
                        OFFLINE_BCD_TRUNCATE_MEMORY_ID,
                        module_id,
                        format!("Offline BCD entry restricts usable RAM (truncatememory = {mib} MiB)"),
                        "Offline Boot",
                        Severity::Critical,
                        RiskScore::High,
                        format!(
                            "The offline Windows {{default}} boot entry sets 'truncatememory' ({mib} MiB / 0x{limit_bytes:X}), usually set by 'Maximum memory' in msconfig. A too-low memory cap immediately causes a boot-time BSOD (BAD_SYSTEM_CONFIG_INFO) or makes Windows fail to start. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy."
                        ),
                        format!(
                            "Offline BCD store: {bcd_display}\n{{default}} truncatememory = 0x{limit_bytes:X} ({limit_bytes} bytes)"
                        ),
                        "Back up the offline BCD store and remove 'truncatememory' from {default}",
                        make_steps(BcdElement::TruncateMemory.name()),
                    )
                    .with_benefit(RepairBenefit::Memory)
                    .with_repair_phase(RepairPhase::PoliciesAndServices)
                }
                BcdTrap::RemoveMemory { removed_mb } => Issue::new(
                    OFFLINE_BCD_REMOVE_MEMORY_ID,
                    module_id,
                    format!("Offline BCD entry hides {removed_mb} MB of RAM (removememory)"),
                    "Offline Boot",
                    Severity::Warning,
                    RiskScore::High,
                    format!(
                        "The offline Windows {{default}} boot entry sets 'removememory = {removed_mb}' MB, hiding physical RAM from Windows at boot time and potentially preventing startup if too little memory remains. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy."
                    ),
                    format!("Offline BCD store: {bcd_display}\n{{default}} removememory = {removed_mb} MB"),
                    "Back up the offline BCD store and remove 'removememory' from {default}",
                    make_steps(BcdElement::RemoveMemory.name()),
                )
                .with_benefit(RepairBenefit::Memory)
                .with_repair_phase(RepairPhase::PoliciesAndServices),
                _ => return None,
            };
            issue.is_selected = false;
            Some(issue)
        })
        .collect()
}

impl OfflineModule {
    pub(super) async fn read_offline_bcd(
        &self,
        bcd_path: &Path,
    ) -> Result<OfflineBcdState, String> {
        let bcd_arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        let out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/store", &bcd_arg, "/enum", "{default}"],
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "bcdedit /store {bcd_arg} /enum {{default}} failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }
        parse_offline_bcd_enum(&out.stdout)
    }

    pub(super) async fn check_offline_bcd(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let bcd_path = match discover_offline_bcd_store(
            &self.target,
            self.bcd_store_override.as_deref(),
            &self.live_windows_root,
        ) {
            BcdStoreDiscovery::Found(path) => path,
            BcdStoreDiscovery::SkippedLiveVolume(root) => {
                self.not_checked.push(format!(
                    "Offline BCD store was not checked: target boot volume '{}' shares the live host system drive, skipped to avoid modifying the running OS's BCD store.",
                    root.display()
                ));
                return Vec::new();
            }
            BcdStoreDiscovery::NotFound => {
                self.not_checked.push(
                    "Offline BCD store was not checked: no BCD file was found under the target boot volume (EFI\\Microsoft\\Boot\\BCD or Boot\\BCD)."
                        .to_string(),
                );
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
            Ok(state) => {
                offline_bcd_issues(self.id(), &bcd_path, &state, self.auto_backup_registry)
            }
            Err(err) => {
                self.not_checked
                    .push(format!("Offline BCD store was not checked: {err}."));
                Vec::new()
            }
        }
    }

    pub(super) async fn fix_offline_bcd(&self, issue_id: &str) -> Result<String, String> {
        let element = offline_bcd_element_for_issue(issue_id)
            .ok_or_else(|| format!("Unknown offline BCD issue id: {issue_id}"))?;
        let bcd_path = match discover_offline_bcd_store(
            &self.target,
            self.bcd_store_override.as_deref(),
            &self.live_windows_root,
        ) {
            BcdStoreDiscovery::Found(path) => path,
            BcdStoreDiscovery::SkippedLiveVolume(root) => {
                return Err(format!(
                    "Refused: offline BCD root '{}' shares the live host system drive. Nothing was changed to avoid modifying the running OS's BCD store.",
                    root.display()
                ));
            }
            BcdStoreDiscovery::NotFound => {
                return Err(
                    "Offline BCD store could not be found under the target boot volume (EFI\\Microsoft\\Boot\\BCD or Boot\\BCD)."
                        .to_string(),
                );
            }
        };

        let before = self.read_offline_bcd(&bcd_path).await?;
        if !offline_bcd_element_still_active(&before, issue_id) {
            return Ok(format!(
                "Offline BCD element '{element}' is already absent from {{default}} — nothing to change."
            ));
        }

        let backup_note = if self.auto_backup_registry {
            let raw = std::fs::read(&bcd_path).map_err(|e| {
                format!(
                    "Aborted: could not read offline BCD store {} for backup ({e}). Nothing was changed.",
                    bcd_path.display()
                )
            })?;
            let backup_name = format!(
                "offline_bcd_{}_{}.bcd",
                Local::now().format("%Y%m%d_%H%M%S"),
                element
            );
            let saved = RegBackupManager::with_dir(self.backup_dir.clone())
                .save_copy(&backup_name, &raw)
                .map_err(|e| {
                    format!(
                        "Aborted: could not save offline BCD backup ({e}). Nothing was changed."
                    )
                })?;
            let ramdisk_note = if is_winre_ramdisk_path(&saved) {
                " Note: X:\\ is WinRE's volatile RAM disk — copy this backup to a persistent drive before rebooting."
            } else {
                ""
            };
            format!(
                " A BCD backup was saved to {}.{ramdisk_note}",
                saved.display()
            )
        } else {
            String::new()
        };

        let bcd_arg = strip_verbatim_prefix(&bcd_path.to_string_lossy());
        let out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/store", &bcd_arg, "/deletevalue", "{default}", element],
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "bcdedit /store {bcd_arg} /deletevalue {{default}} {element} failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }

        let after = self.read_offline_bcd(&bcd_path).await.map_err(|err| {
            format!(
                "bcdedit removed '{element}', but read-back verification of {bcd_arg} failed ({err})."
            )
        })?;
        if offline_bcd_element_still_active(&after, issue_id) {
            return Err(format!(
                "bcdedit accepted the delete, but '{element}' is still active in the offline BCD {{default}} entry."
            ));
        }

        Ok(format!(
            "Removed '{element}' from the offline BCD {{default}} entry ({bcd_arg}) and verified via read-back.{backup_note}"
        ))
    }
}
