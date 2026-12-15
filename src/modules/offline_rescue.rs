//! Boot-killer diagnostic checks, parsers, and issue builders for the
//! Offline / WinRE module (`--offline <WindowsDir>`).
//!
//! Covers four WinRE rescue areas targeting an offline Windows image without
//! touching the running host OS:
//! 1. Stuck update boot-loops (`<WindowsDir>\WinSxS\pending.xml` and
//!    `DISM /Image:<root> /English /NoRestart /Get-Packages` reporting pending
//!    or failed servicing states) -> `DISM /Cleanup-Image /RevertPendingActions`
//!    (`RepairPhase::ComponentStore`, `RiskScore::High`, unticked).
//! 2. Offline BCD traps (`safeboot`, `numproc`, `truncatememory`,
//!    `removememory`) in the target's BCD store ->
//!    `bcdedit /store <bcd_path> /deletevalue {default} <element>`
//!    (`RepairPhase::PoliciesAndServices`, `RiskScore::High`, unticked).
//! 3. Offline `SOFTWARE` hive `Winlogon\Shell` and `Winlogon\Userinit`
//!    corruption -> backup + restore defaults (`explorer.exe` /
//!    `C:\Windows\system32\userinit.exe,`) + read-back under guaranteed
//!    `reg unload` (`RepairPhase::PoliciesAndServices`, `RiskScore::High`,
//!    unticked).
//! 4. Offline `SYSTEM` hive recently modified boot-start (`Start = 0`) kernel
//!    drivers (modified within the last 7 days under
//!    `<WindowsDir>\System32\drivers\`) -> high-priority `advice_only` rescue
//!    guidance with `BY_HAND` steps (never disables boot drivers automatically).

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::DISM_NO_RESTART;
use crate::modules::offline::OfflineTarget;
use crate::utils::registry::RegKeyValues;
use chrono::{DateTime, Utc};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const OFFLINE_PENDING_UPDATES_ID: &str = "offline_pending_updates";
pub const OFFLINE_BCD_ID_PREFIX: &str = "offline_bcd_";
pub const OFFLINE_BCD_SAFEBOOT_ID: &str = "offline_bcd_safeboot";
pub const OFFLINE_BCD_NUMPROC_ID: &str = "offline_bcd_numproc";
pub const OFFLINE_BCD_TRUNCATE_MEMORY_ID: &str = "offline_bcd_truncatememory";
pub const OFFLINE_BCD_REMOVE_MEMORY_ID: &str = "offline_bcd_removememory";
pub const OFFLINE_WINLOGON_SHELL_ID: &str = "offline_winlogon_shell";
pub const OFFLINE_WINLOGON_USERINIT_ID: &str = "offline_winlogon_userinit";
pub const OFFLINE_RECENT_BOOT_DRIVERS_ID: &str = "offline_recent_boot_drivers";

/// Default Windows desktop shell restored when repairing `Winlogon\Shell`.
pub const DEFAULT_WINLOGON_SHELL: &str = "explorer.exe";

/// Default Windows logon initiator restored when repairing `Winlogon\Userinit`.
///
/// Even when an offline Windows volume is mounted as `D:\Windows` in WinRE,
/// Windows boots itself as `C:\Windows`, so the canonical default retains
/// `C:\Windows\system32\userinit.exe,` (including the trailing comma).
pub const DEFAULT_WINLOGON_USERINIT: &str = r"C:\Windows\system32\userinit.exe,";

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

// =============================================================================
// 1. Stuck update boot-loop detection & offline revert
// =============================================================================

/// A package reported by `DISM /Image:<root> /English /NoRestart /Get-Packages`
/// in a pending or failed servicing state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPackage {
    pub identity: String,
    pub state: String,
}

/// Combined pending-servicing evidence from `<WindowsDir>\WinSxS\pending.xml`
/// and `DISM /Get-Packages`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingUpdateState {
    pub pending_xml_path: Option<PathBuf>,
    pub pending_xml_bytes: Option<u64>,
    pub pending_packages: Vec<PendingPackage>,
}

impl PendingUpdateState {
    pub fn has_pending(&self) -> bool {
        self.pending_xml_path.is_some() || !self.pending_packages.is_empty()
    }
}

/// Arguments for `dism.exe /Image:<root> /English /NoRestart /Get-Packages`.
pub fn dism_get_packages_args(target: &OfflineTarget) -> Vec<String> {
    vec![
        format!("/Image:{}", target.image_root_arg()),
        "/English".to_string(),
        DISM_NO_RESTART.to_string(),
        "/Get-Packages".to_string(),
    ]
}

/// Arguments for `dism.exe /Image:<root> /English /NoRestart /Cleanup-Image /RevertPendingActions`.
pub fn dism_revert_pending_args(target: &OfflineTarget) -> Vec<String> {
    vec![
        format!("/Image:{}", target.image_root_arg()),
        "/English".to_string(),
        DISM_NO_RESTART.to_string(),
        "/Cleanup-Image".to_string(),
        "/RevertPendingActions".to_string(),
    ]
}

/// Check whether `<WindowsDir>\WinSxS\pending.xml` exists on disk.
///
/// Returns `Ok(Some(size_bytes))` when present, `Ok(None)` when absent, and
/// `Err(...)` when the filesystem could not be queried (e.g. access denied).
pub fn inspect_pending_xml(path: &Path) -> Result<Option<u64>, String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("could not inspect {}: {err}", path.display())),
    }
}

/// Whether a `DISM /English /Get-Packages` state represents a stuck, pending,
/// or failed servicing transition.
fn is_pending_package_state(state: &str) -> bool {
    let lower = state.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    matches!(
        lower.as_str(),
        "install pending"
            | "uninstall pending"
            | "partially installed"
            | "install failed"
            | "uninstall failed"
    ) || lower.split_whitespace().any(|word| word == "pending")
}

/// Parse `DISM /Image:<root> /English /NoRestart /Get-Packages` stdout and
/// return all packages in a pending or failed servicing state.
///
/// Returns `Err` when stdout does not contain recognizable English DISM
/// package-listing output so callers record `Unchecked` instead of falsely
/// assuming the image is healthy.
pub fn parse_dism_pending_packages(stdout: &str) -> Result<Vec<PendingPackage>, String> {
    let mut pending = Vec::new();
    let mut current_identity: Option<String> = None;
    let mut recognized = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("packages listing:")
            || lower.contains("the operation completed successfully")
            || lower.starts_with("no packages")
        {
            recognized = true;
            continue;
        }

        // Standard key : value format emitted by `DISM /English /Get-Packages`.
        if let Some((key, value)) = line.split_once(':') {
            let key_norm = key.trim().to_ascii_lowercase();
            let val_trim = value.trim();
            if key_norm == "package identity" {
                recognized = true;
                current_identity = (!val_trim.is_empty()).then(|| val_trim.to_string());
                continue;
            }
            if key_norm == "state" {
                recognized = true;
                if is_pending_package_state(val_trim) {
                    let identity = current_identity
                        .take()
                        .unwrap_or_else(|| "<unknown package>".to_string());
                    pending.push(PendingPackage {
                        identity,
                        state: val_trim.to_string(),
                    });
                } else {
                    current_identity = None;
                }
                continue;
            }
        }

        // Table format fallback (`Package Identity | State | Release Type | Install Time`).
        if line.contains('|') {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() >= 2 {
                if cols[0].eq_ignore_ascii_case("package identity")
                    && cols[1].eq_ignore_ascii_case("state")
                {
                    recognized = true;
                    continue;
                }
                if !cols[0].is_empty() && !cols[0].chars().all(|c| c == '-') {
                    recognized = true;
                    if is_pending_package_state(cols[1]) {
                        pending.push(PendingPackage {
                            identity: cols[0].to_string(),
                            state: cols[1].to_string(),
                        });
                    }
                }
            }
        }
    }

    if !recognized {
        return Err(
            "DISM /Get-Packages returned no recognizable English package listing".to_string(),
        );
    }

    Ok(pending)
}

/// Whether `DISM /Image:<root> /English /NoRestart /Cleanup-Image /RevertPendingActions`
/// stdout indicates that DISM deferred completing the revert until the target
/// Windows installation's next boot.
///
/// NOTE: Exact offline `/RevertPendingActions` wording has not yet been
/// captured from a live broken WinRE image; this matches the documented
/// English phrases conservatively so a deferred revert is not misreported as a
/// hard failure while a silent no-op still fails read-back verification.
pub fn dism_revert_deferred_to_boot(stdout: &str) -> bool {
    let lower = stdout.to_ascii_lowercase();
    lower.contains("after the next boot")
        || lower.contains("on the next boot")
        || lower.contains("next reboot")
        || (lower.contains("will be reverted")
            && (lower.contains("boot") || lower.contains("reboot") || lower.contains("restart")))
        || lower.contains("restart required")
}

/// Build the `offline_pending_updates` finding.
///
/// Placed in [`RepairPhase::ComponentStore`] (before `offline_dism_corrupt` in
/// scan order, and before `RepairPhase::SystemFiles` offline SFC) because
/// reverting pending WinSxS transactions operates on the component store and
/// unblocks subsequent `/RestoreHealth` and SFC repairs.
pub fn pending_updates_issue(
    module_id: &str,
    target: &OfflineTarget,
    state: &PendingUpdateState,
) -> Issue {
    let revert_cmd = format!("dism.exe {}", dism_revert_pending_args(target).join(" "));
    let mut details = Vec::new();
    if let Some(ref xml_path) = state.pending_xml_path {
        let size_note = state
            .pending_xml_bytes
            .map(|b| format!(" ({b} bytes)"))
            .unwrap_or_default();
        details.push(format!(
            "Pending servicing file present: {}{}",
            xml_path.display(),
            size_note
        ));
    }
    if !state.pending_packages.is_empty() {
        details.push(format!(
            "DISM /Get-Packages reported {} pending/failed package(s):",
            state.pending_packages.len()
        ));
        for pkg in &state.pending_packages {
            details.push(format!("  - {} [{}]", pkg.identity, pkg.state));
        }
    }

    let mut issue = Issue::new(
        OFFLINE_PENDING_UPDATES_ID,
        module_id,
        "Offline Windows image has stuck pending updates (boot-loop risk)",
        "Offline Updates",
        Severity::Critical,
        RiskScore::High,
        "The offline Windows installation has unfinished update transactions queued in WinSxS (pending.xml and/or Install/Uninstall Pending packages). A broken or interrupted update transaction commonly traps Windows in an endless boot or 'Undoing changes' loop.",
        details.join("\n"),
        format!("Revert pending servicing actions offline via {revert_cmd}"),
        vec![
            revert_cmd,
            "Verify WinSxS\\pending.xml is gone and DISM /Get-Packages reports no remaining pending packages".to_string(),
        ],
    )
    .with_benefit(RepairBenefit::Updates)
    .with_pace(RepairPace::Minutes)
    .with_repair_phase(RepairPhase::ComponentStore);
    issue.is_selected = false;
    issue
}

// =============================================================================
// 2. Offline BCD traps (`safeboot`, `numproc`, `truncatememory`, `removememory`)
// =============================================================================

/// Parsed boot-killer settings from an offline BCD store's `{default}` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfflineBcdState {
    pub safeboot: Option<String>,
    pub numproc: Option<u64>,
    pub truncatememory: Option<u64>,
    pub removememory: Option<u64>,
}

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

/// Parse a decimal or `0x`-prefixed hexadecimal BCD integer.
pub fn parse_bcd_integer(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn looks_like_bcd_guid(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 38
        && bytes[0] == b'{'
        && bytes[37] == b'}'
        && bytes[9] == b'-'
        && bytes[14] == b'-'
        && bytes[19] == b'-'
        && bytes[24] == b'-'
        && bytes[1..37]
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

/// Language-neutral parser for `bcdedit.exe /store <bcd_path> /enum {default}`.
///
/// BCD trap element names (`safeboot`, `numproc`, `truncatememory`,
/// `removememory`) are ASCII across all Windows display languages, while
/// standard row labels (`identifier`, `device`, `path`, `osdevice`,
/// `systemroot`) are localized. Recognition checks language-independent tokens
/// (`{default}`, GUIDs, `partition=`, `vhd=`, `locate=`, `ramdisk=`,
/// `\winload.`) in addition to ASCII element names.
pub fn parse_offline_bcd_enum(stdout: &str) -> Result<OfflineBcdState, String> {
    let mut state = OfflineBcdState::default();
    let mut saw_bcd_entry = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rest = line[name.len()..].trim();
        if rest.is_empty() {
            continue;
        }
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower == "{default}"
            || looks_like_bcd_guid(&rest_lower)
            || rest_lower.starts_with("partition=")
            || rest_lower.starts_with("vhd=")
            || rest_lower.starts_with("locate=")
            || rest_lower.starts_with("ramdisk=")
            || rest_lower.contains(r"\winload.")
        {
            saw_bcd_entry = true;
        }

        match name.to_ascii_lowercase().as_str() {
            "identifier" | "device" | "path" | "osdevice" | "systemroot" => {
                saw_bcd_entry = true;
            }
            "safeboot" => {
                saw_bcd_entry = true;
                state.safeboot = Some(rest.to_string());
            }
            "numproc" => {
                saw_bcd_entry = true;
                state.numproc = parse_bcd_integer(rest);
            }
            "truncatememory" => {
                saw_bcd_entry = true;
                state.truncatememory = parse_bcd_integer(rest);
            }
            "removememory" => {
                saw_bcd_entry = true;
                state.removememory = parse_bcd_integer(rest);
            }
            _ => {}
        }
    }

    if !saw_bcd_entry {
        return Err("bcdedit /store ... /enum {default} returned no recognizable BCD entry".into());
    }
    Ok(state)
}

/// Map an `offline_bcd_*` issue ID to the ASCII element name passed to
/// `bcdedit.exe /store <bcd_path> /deletevalue {default} <element>`.
pub fn offline_bcd_element_for_issue(issue_id: &str) -> Option<&'static str> {
    match issue_id {
        OFFLINE_BCD_SAFEBOOT_ID => Some("safeboot"),
        OFFLINE_BCD_NUMPROC_ID => Some("numproc"),
        OFFLINE_BCD_TRUNCATE_MEMORY_ID => Some("truncatememory"),
        OFFLINE_BCD_REMOVE_MEMORY_ID => Some("removememory"),
        _ => None,
    }
}

/// Whether the element behind `issue_id` is still active in `state` after a
/// `bcdedit /store <bcd_path> /deletevalue {default} <element>` repair.
pub fn offline_bcd_element_still_active(state: &OfflineBcdState, issue_id: &str) -> bool {
    match issue_id {
        OFFLINE_BCD_SAFEBOOT_ID => state.safeboot.is_some(),
        OFFLINE_BCD_NUMPROC_ID => state.numproc.is_some(),
        OFFLINE_BCD_TRUNCATE_MEMORY_ID => state.truncatememory.is_some(),
        OFFLINE_BCD_REMOVE_MEMORY_ID => state.removememory.is_some_and(|mb| mb > 0),
        _ => false,
    }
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
    let mut issues = Vec::new();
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

    if let Some(ref mode) = state.safeboot {
        let mut issue = Issue::new(
            OFFLINE_BCD_SAFEBOOT_ID,
            module_id,
            format!("Offline BCD entry is locked to Safe Mode (safeboot = {mode})"),
            "Offline Boot",
            Severity::Critical,
            RiskScore::High,
            "The offline Windows {default} boot entry has 'safeboot' enabled, forcing every startup into Safe Mode. A stuck Safe Mode flag commonly causes login failures (e.g. PIN/Windows Hello unavailable) or prevents normal drivers and networking from loading. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy before changing BCD settings.",
            format!("Offline BCD store: {bcd_display}\n{{default}} safeboot = {mode}"),
            "Back up the offline BCD store and remove 'safeboot' from {default}",
            make_steps("safeboot"),
        )
        .with_benefit(RepairBenefit::WindowsParts)
        .with_repair_phase(RepairPhase::PoliciesAndServices);
        issue.is_selected = false;
        issues.push(issue);
    }

    if let Some(cap) = state.numproc {
        let mut issue = Issue::new(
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
            make_steps("numproc"),
        )
        .with_benefit(RepairBenefit::WindowsParts)
        .with_repair_phase(RepairPhase::PoliciesAndServices);
        issue.is_selected = false;
        issues.push(issue);
    }

    if let Some(limit) = state.truncatememory {
        let mib = limit / (1024 * 1024);
        let mut issue = Issue::new(
            OFFLINE_BCD_TRUNCATE_MEMORY_ID,
            module_id,
            format!("Offline BCD entry restricts usable RAM (truncatememory = {mib} MiB)"),
            "Offline Boot",
            Severity::Critical,
            RiskScore::High,
            format!(
                "The offline Windows {{default}} boot entry sets 'truncatememory' ({mib} MiB / 0x{limit:X}), usually set by 'Maximum memory' in msconfig. A too-low memory cap immediately causes a boot-time BSOD (BAD_SYSTEM_CONFIG_INFO) or makes Windows fail to start. If BitLocker is enabled on the target PC, keep the 48-digit recovery key handy."
            ),
            format!(
                "Offline BCD store: {bcd_display}\n{{default}} truncatememory = 0x{limit:X} ({limit} bytes)"
            ),
            "Back up the offline BCD store and remove 'truncatememory' from {default}",
            make_steps("truncatememory"),
        )
        .with_benefit(RepairBenefit::Memory)
        .with_repair_phase(RepairPhase::PoliciesAndServices);
        issue.is_selected = false;
        issues.push(issue);
    }

    if let Some(removed_mb) = state.removememory
        && removed_mb > 0
    {
        let mut issue = Issue::new(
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
            make_steps("removememory"),
        )
        .with_benefit(RepairBenefit::Memory)
        .with_repair_phase(RepairPhase::PoliciesAndServices);
        issue.is_selected = false;
        issues.push(issue);
    }

    issues
}

// =============================================================================
// 3. Offline `SOFTWARE` hive `Winlogon\Shell` & `Userinit` validation/issues
// =============================================================================

/// Whether a single comma-separated `Winlogon\Userinit` token refers to the
/// standard Windows `userinit.exe` executable (never an arbitrary/UNC folder).
fn is_standard_userinit_token(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains(';') {
        return false;
    }
    let normalized = trimmed.replace('/', "\\").to_ascii_lowercase();
    normalized == "userinit.exe"
        || normalized == r"%systemroot%\system32\userinit.exe"
        || normalized == r"%windir%\system32\userinit.exe"
        || (normalized.len() == r"c:\windows\system32\userinit.exe".len()
            && normalized.as_bytes()[0].is_ascii_alphabetic()
            && &normalized[1..] == r":\windows\system32\userinit.exe")
}

/// Returns `true` when `userinit_value` contains the standard Windows
/// `userinit.exe` entry (such as `C:\Windows\system32\userinit.exe,`).
///
/// Empty values, missing `userinit.exe`, or redirected paths outside
/// `Windows\System32` return `false` because Windows immediately signs the
/// user back out (login loop) when `userinit.exe` does not launch.
pub fn is_valid_winlogon_userinit(userinit_value: &str) -> bool {
    userinit_value.split(',').any(is_standard_userinit_token)
}

/// Build the repairable `offline_winlogon_shell` finding (`RiskScore::High`,
/// unticked, [`RepairPhase::PoliciesAndServices`]).
pub fn offline_winlogon_shell_issue(
    module_id: &str,
    target: &OfflineTarget,
    raw_value: &str,
    auto_backup_registry: bool,
) -> Issue {
    let mut steps = vec![format!(
        "Mount offline SOFTWARE hive ({}) under a temporary HKLM key",
        target.software_hive().display()
    )];
    if auto_backup_registry {
        steps.push(
            "Export the existing offline Winlogon key to a manual-restore .reg backup file in WinMedic backups"
                .to_string(),
        );
    }
    steps.push(format!(
        r"Set Microsoft\Windows NT\CurrentVersion\Winlogon\Shell (REG_SZ) to '{DEFAULT_WINLOGON_SHELL}'"
    ));
    steps.push(
        "Read Winlogon\\Shell back to verify, then unload the offline SOFTWARE hive".to_string(),
    );

    let mut issue = Issue::new(
        OFFLINE_WINLOGON_SHELL_ID,
        module_id,
        "Offline Winlogon Shell is corrupted or modified (desktop may not load)",
        "Offline Shell",
        Severity::Critical,
        RiskScore::High,
        "Winlogon\\Shell in the offline SOFTWARE hive is empty or does not point to explorer.exe. Windows may boot to a black screen or launch an unintended executable instead of the desktop.",
        format!(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell = '{raw_value}'"
        ),
        format!(
            "Back up and restore Winlogon\\Shell to '{DEFAULT_WINLOGON_SHELL}' in the offline SOFTWARE hive"
        ),
        steps,
    )
    .with_benefit(RepairBenefit::WindowsParts)
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

/// Build the repairable `offline_winlogon_userinit` finding (`RiskScore::High`,
/// unticked, [`RepairPhase::PoliciesAndServices`]).
pub fn offline_winlogon_userinit_issue(
    module_id: &str,
    target: &OfflineTarget,
    raw_value: &str,
    auto_backup_registry: bool,
) -> Issue {
    let mut steps = vec![format!(
        "Mount offline SOFTWARE hive ({}) under a temporary HKLM key",
        target.software_hive().display()
    )];
    if auto_backup_registry {
        steps.push(
            "Export the existing offline Winlogon key to a manual-restore .reg backup file in WinMedic backups"
                .to_string(),
        );
    }
    steps.push(format!(
        r"Set Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit (REG_SZ) to '{DEFAULT_WINLOGON_USERINIT}'"
    ));
    steps.push(
        "Read Winlogon\\Userinit back to verify, then unload the offline SOFTWARE hive".to_string(),
    );

    let mut issue = Issue::new(
        OFFLINE_WINLOGON_USERINIT_ID,
        module_id,
        "Offline Winlogon Userinit is missing userinit.exe (sign-in loop risk)",
        "Offline Shell",
        Severity::Critical,
        RiskScore::High,
        "Winlogon\\Userinit in the offline SOFTWARE hive is empty or does not include userinit.exe. Without userinit.exe, Windows immediately signs the user back out right after entering the password.",
        format!(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit = '{raw_value}'"
        ),
        format!(
            "Back up and restore Winlogon\\Userinit to '{DEFAULT_WINLOGON_USERINIT}' in the offline SOFTWARE hive"
        ),
        steps,
    )
    .with_benefit(RepairBenefit::WindowsParts)
    .with_repair_phase(RepairPhase::PoliciesAndServices);
    issue.is_selected = false;
    issue
}

// =============================================================================
// 4. Offline `SYSTEM` hive recently modified boot-start (`Start = 0`) drivers
// =============================================================================

/// A boot-start (`Start = 0`) kernel driver whose `.sys` image under
/// `<WindowsDir>\System32\drivers\` was modified within the last 7 days.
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
/// `<windows_dir>\System32\DriverStore\FileRepository\` (DCH run-from-driver-store
/// boot drivers such as `iaStorVD.sys` or modern antivirus filters).
///
/// Handles standard Windows driver `ImagePath` forms (`system32\drivers\foo.sys`,
/// `\SystemRoot\System32\drivers\foo.sys`, `%SystemRoot%\System32\drivers\foo.sys`,
/// `\??\C:\Windows\System32\drivers\foo.sys`, `C:\Windows\System32\drivers\foo.sys`,
/// `System32\DriverStore\FileRepository\...\foo.sys`, or absent `ImagePath`
/// defaulting to `<service_name>.sys`) and rejects forward-slash/backslash path
/// traversal (`..`), UNC/network paths (`//host/share`, `\\host\share`,
/// `\??\UNC\...`), invalid service names, and non-`.sys` targets.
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
/// `<windows_dir>\System32\drivers\` was modified within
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
        // Direct child of Services only (skip \Parameters, \Enum, \Security, etc.)
        // and reject forward-slash / traversal / colon-bearing service names.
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

    // Newest modified first, then service name for deterministic output.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::registry;

    // Constructed samples (not yet captured from live elevated DISM/bcdedit —
    // see the read-only maintainer capture script in the PR/handoff notes).
    const DISM_GET_PACKAGES_CONSTRUCTED: &str = "\
Deployment Image Servicing and Management tool\r\n\
Version: 10.0.22621.2792\r\n\
\r\n\
Image Version: 10.0.22621.3007\r\n\
\r\n\
Packages listing:\r\n\
\r\n\
Package Identity : Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.3007.1.5\r\n\
State : Install Pending\r\n\
Release Type : Security Update\r\n\
Install Time : \r\n\
\r\n\
Package Identity : Package_for_KB5034441~31bf3856ad364e35~amd64~~22621.1.1.0\r\n\
State : Uninstall Pending\r\n\
Release Type : Update\r\n\
Install Time : \r\n\
\r\n\
Package Identity : Microsoft-Windows-Client-LanguagePack-Package~amd64~en-US~10.0.22621.1\r\n\
State : Installed\r\n\
Release Type : Language Pack\r\n\
Install Time : 1/10/2024 8:00 AM\r\n\
\r\n\
Package Identity : Microsoft-Windows-Fod-Optional~amd64~~10.0.22621.1\r\n\
State : Staged\r\n\
Release Type : OnDemand Pack\r\n\
\r\n\
Package Identity : Package_for_OldRollup~amd64~~22621.2500.1.0\r\n\
State : Superseded\r\n\
Release Type : Security Update\r\n\
\r\n\
The operation completed successfully.\r\n";

    // Constructed German bcdedit /enum {default} sample (requires elevation to capture live).
    const BCDEDIT_ENUM_DE_TRAPS_CONSTRUCTED: &str = "\
Windows-Startladeprogramm\r\n\
-------------------------\r\n\
Bezeichner              {default}\r\n\
Gerät                   partition=D:\r\n\
Pfad                    \\WINDOWS\\system32\\winload.efi\r\n\
safeboot                Minimal\r\n\
numproc                 2\r\n\
truncatememory          0x10000000\r\n\
removememory            512\r\n";

    #[test]
    fn parse_dism_pending_packages_detects_pending_and_ignores_installed() {
        let pending = parse_dism_pending_packages(DISM_GET_PACKAGES_CONSTRUCTED)
            .expect("valid constructed DISM output");
        assert_eq!(pending.len(), 2, "{pending:?}");
        assert_eq!(
            pending[0],
            PendingPackage {
                identity: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.3007.1.5".into(),
                state: "Install Pending".into(),
            }
        );
        assert_eq!(
            pending[1],
            PendingPackage {
                identity: "Package_for_KB5034441~31bf3856ad364e35~amd64~~22621.1.1.0".into(),
                state: "Uninstall Pending".into(),
            }
        );

        // Table format and failed state (constructed sample).
        let table_constructed = "\
Package Identity | State | Release Type | Install Time\r\n\
-------------------------------------------------------\r\n\
Package_for_BadUpdate~amd64~~10.0.1 | Install Failed | Update | \r\n\
Package_for_GoodUpdate~amd64~~10.0.1 | Installed | Update | 2026-01-01\r\n";
        let table_pending =
            parse_dism_pending_packages(table_constructed).expect("valid table output");
        assert_eq!(table_pending.len(), 1);
        assert_eq!(table_pending[0].state, "Install Failed");

        // Clean image returns empty Vec.
        let clean_constructed = "Packages listing:\r\nPackage Identity : PkgA\r\nState : Installed\r\nThe operation completed successfully.\r\n";
        assert!(
            parse_dism_pending_packages(clean_constructed)
                .unwrap()
                .is_empty()
        );

        // Garbled/empty output returns Err (never treated as healthy).
        assert!(parse_dism_pending_packages("").is_err());
        assert!(parse_dism_pending_packages("Error: 740 Elevated permissions required").is_err());

        // Deferred-to-next-boot detection.
        assert!(dism_revert_deferred_to_boot(
            "Reverting pending actions from the image....\r\nThe pending actions will be reverted after the next boot.\r\n"
        ));
        assert!(!dism_revert_deferred_to_boot(
            "The operation completed successfully.\r\n"
        ));
    }

    #[test]
    fn parse_offline_bcd_enum_handles_en_de_and_traps() {
        let state = parse_offline_bcd_enum(BCDEDIT_ENUM_DE_TRAPS_CONSTRUCTED)
            .expect("constructed German bcdedit output should parse");
        assert_eq!(state.safeboot.as_deref(), Some("Minimal"));
        assert_eq!(state.numproc, Some(2));
        assert_eq!(state.truncatememory, Some(0x1000_0000));
        assert_eq!(state.removememory, Some(512));

        // Clean German output recognized by GUID + winload.efi (constructed sample).
        let clean_de_constructed = "\
Windows-Startladeprogramm\r\n\
-------------------------\r\n\
Bezeichner              {a1b2c3d4-e5f6-11ee-8000-001122334455}\r\n\
Gerät                   partition=D:\r\n\
Pfad                    \\WINDOWS\\system32\\winload.efi\r\n";
        let clean =
            parse_offline_bcd_enum(clean_de_constructed).expect("clean German entry should parse");
        assert_eq!(clean, OfflineBcdState::default());

        // Unrecognized/error output fails honestly.
        assert!(
            parse_offline_bcd_enum("The boot configuration data store could not be opened.")
                .is_err()
        );
    }

    #[test]
    fn bcd_discovery_skips_live_system_volume_even_for_secondary_windows_folder() {
        // `--offline C:\Windows.old` derives root `C:\` which matches the live
        // host `C:\Windows` volume -> must return SkippedLiveVolume, never Found.
        let windows_old = OfflineTarget::from_parts(
            PathBuf::from(r"C:\Windows.old"),
            PathBuf::from(r"C:\"),
            PathBuf::from(r"C:\"),
        );
        assert_eq!(
            discover_offline_bcd_store(&windows_old, None, Path::new(r"C:\Windows")),
            BcdStoreDiscovery::SkippedLiveVolume(PathBuf::from(r"C:\"))
        );

        // Explicit override on live system drive is also rejected.
        assert_eq!(
            discover_offline_bcd_store(
                &windows_old,
                Some(Path::new(r"C:\Boot\BCD")),
                Path::new(r"C:\Windows")
            ),
            BcdStoreDiscovery::SkippedLiveVolume(PathBuf::from(r"C:\Boot\BCD"))
        );

        assert!(is_winre_ramdisk_path(Path::new(
            r"X:\ProgramData\WinMedic\backups"
        )));
        assert!(!is_winre_ramdisk_path(Path::new(
            r"C:\ProgramData\WinMedic\backups"
        )));
    }

    #[test]
    fn winlogon_userinit_validation_detects_missing_and_hijacked_values() {
        assert!(is_valid_winlogon_userinit(
            r"C:\Windows\system32\userinit.exe,"
        ));
        assert!(is_valid_winlogon_userinit(
            r"C:\WINDOWS\System32\Userinit.exe"
        ));
        assert!(is_valid_winlogon_userinit(
            r"D:\Windows\system32\userinit.exe,"
        ));
        assert!(is_valid_winlogon_userinit(
            r"%SystemRoot%\system32\userinit.exe,"
        ));
        assert!(is_valid_winlogon_userinit(
            r"%windir%\system32\userinit.exe,"
        ));
        assert!(is_valid_winlogon_userinit("userinit.exe,"));
        assert!(is_valid_winlogon_userinit(
            r"C:\Windows\system32\userinit.exe, C:\Program Files\Corp\helper.exe,"
        ));

        assert!(!is_valid_winlogon_userinit(""));
        assert!(!is_valid_winlogon_userinit("   ,  "));
        assert!(!is_valid_winlogon_userinit("cmd.exe"));
        assert!(!is_valid_winlogon_userinit(r"C:\Temp\userinit.exe,"));
        assert!(!is_valid_winlogon_userinit(
            r"\\attacker\share\windows\system32\userinit.exe,"
        ));
        assert!(!is_valid_winlogon_userinit(
            r"1:\windows\system32\userinit.exe,"
        ));
    }

    #[test]
    fn driver_path_resolution_and_recent_boot_driver_filtering() {
        let win = PathBuf::from(r"X:\OfflineWin");
        assert_eq!(
            resolve_offline_driver_path(&win, "BadDrv", Some(r"system32\drivers\baddrv.sys")),
            Some(win.join(r"System32\drivers\baddrv.sys"))
        );
        assert_eq!(
            resolve_offline_driver_path(
                &win,
                "BadDrv",
                Some(r"\SystemRoot\System32\drivers\sub\baddrv.sys")
            ),
            Some(win.join(r"System32\drivers\sub\baddrv.sys"))
        );
        assert_eq!(
            resolve_offline_driver_path(
                &win,
                "BadDrv",
                Some(r"\??\C:\Windows\System32\drivers\baddrv.sys")
            ),
            Some(win.join(r"System32\drivers\baddrv.sys"))
        );
        assert_eq!(
            resolve_offline_driver_path(&win, "DefaultDrv", None),
            Some(win.join(r"System32\drivers\DefaultDrv.sys"))
        );
        // DCH run-from-driver-store boot drivers under DriverStore\FileRepository.
        assert_eq!(
            resolve_offline_driver_path(
                &win,
                "iaStorVD",
                Some(r"System32\DriverStore\FileRepository\iastorvd.inf_amd64_1234\iaStorVD.sys")
            ),
            Some(
                win.join(
                    r"System32\DriverStore\FileRepository\iastorvd.inf_amd64_1234\iaStorVD.sys"
                )
            )
        );
        // Reject path traversal (both drivers and DriverStore) and non-.sys files.
        assert_eq!(
            resolve_offline_driver_path(&win, "Evil", Some(r"system32\drivers\..\..\evil.sys")),
            None
        );
        assert_eq!(
            resolve_offline_driver_path(
                &win,
                "EvilDch",
                Some(r"System32\DriverStore\FileRepository\..\..\evil.sys")
            ),
            None
        );
        assert_eq!(
            resolve_offline_driver_path(&win, "NotSys", Some(r"system32\drivers\foo.dll")),
            None
        );

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
        let two_days_ago = now - Duration::from_secs(2 * 86_400);
        let ten_days_ago = now - Duration::from_secs(10 * 86_400);

        let reg_dump = concat!(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\BadBootDrv\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\badboot.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\OldBootDrv\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\oldboot.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\NTFS\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x2\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\ntfs.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\DemandDrv\r\n",
            "    Start    REG_DWORD    0x3\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32\\drivers\\demand.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\BadBootDrv\\Parameters\r\n",
            "    Start    REG_DWORD    0x0\r\n",
        );

        let parsed = registry::parse_reg_query(reg_dump);
        let mtime = |p: &Path| match p.file_name()?.to_str()? {
            "badboot.sys" | "ntfs.sys" | "demand.sys" => Some(two_days_ago),
            "oldboot.sys" => Some(ten_days_ago),
            _ => None,
        };

        let hits = find_recent_boot_drivers(
            &parsed,
            r"HKLM\WinMedicOffline_TEST_SYSTEM\ControlSet001\Services",
            &win,
            now,
            &mtime,
        );
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].service_name, "BadBootDrv");
        assert_eq!(hits[0].file_name, "badboot.sys");
        assert_eq!(hits[0].modified, two_days_ago);
    }

    #[test]
    fn live_volume_check_handles_device_paths_relative_paths_and_fails_closed() {
        let live = Path::new(r"C:\Windows");

        // Standard, verbatim, and device-namespace paths on the live volume.
        assert!(is_on_live_system_volume(Path::new(r"C:\Windows.old"), live));
        assert!(is_on_live_system_volume(
            Path::new(r"\\?\C:\Windows.old"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r"\\.\C:\Windows.old"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r"\\.\c:\Boot\BCD"),
            live
        ));

        // Relative, root-relative (including existing `\` and `.` regardless of
        // CWD drive), UNC, and volume-GUID paths must fail closed.
        assert!(is_on_live_system_volume(Path::new(r"\"), live));
        assert!(is_on_live_system_volume(Path::new("."), live));
        assert!(is_on_live_system_volume(
            Path::new(r"\WinMedicNonExistentWindowsOld"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r".\WinMedicNonExistentWindowsOld"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Boot\BCD"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r"\\server\share\Boot\BCD"),
            live
        ));
        assert!(is_on_live_system_volume(
            Path::new(r"D:\Boot\BCD"),
            Path::new(r"\WinMedicNonExistentLiveWindows")
        ));

        // Distinct explicit drive letter is allowed.
        assert!(!is_on_live_system_volume(
            Path::new(r"Q:\WinMedicOfflineRoot"),
            live
        ));
        assert!(!is_on_live_system_volume(
            Path::new(r"\\?\Q:\WinMedicOfflineRoot\Boot\BCD"),
            live
        ));
        assert!(!is_on_live_system_volume(
            Path::new(r"\\.\Q:\WinMedicOfflineRoot\Boot\BCD"),
            live
        ));

        // discover_offline_bcd_store must also fail closed on relative / device roots.
        let device_target = OfflineTarget::from_parts(
            PathBuf::from(r"\\.\C:\Windows.old"),
            PathBuf::from(r"\\.\C:\"),
            PathBuf::from(r"\\.\C:\"),
        );
        assert!(matches!(
            discover_offline_bcd_store(&device_target, None, live),
            BcdStoreDiscovery::SkippedLiveVolume(_)
        ));

        let root_rel_target = OfflineTarget::from_parts(
            PathBuf::from(r"\Windows.old"),
            PathBuf::from(r"\"),
            PathBuf::from(r"\"),
        );
        assert!(matches!(
            discover_offline_bcd_store(&root_rel_target, None, live),
            BcdStoreDiscovery::SkippedLiveVolume(_)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn bcd_discovery_follows_junction_and_blocks_live_volume_target() {
        use crate::utils::test_tmp::TempDir;
        use std::os::windows::process::CommandExt;

        let dir = TempDir::new("offline_bcd_junction");
        let real_root = dir.create_dir("real_root");
        let bcd_dir = real_root.join("Boot");
        std::fs::create_dir_all(&bcd_dir).unwrap();
        let bcd_file = bcd_dir.join("BCD");
        std::fs::write(&bcd_file, b"fake-bcd").unwrap();

        let junction = dir.join("mnt_link");
        let status =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&junction)
                .arg(&real_root)
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {:?}",
            String::from_utf8_lossy(&status.stderr)
        );

        let target = OfflineTarget::from_parts(
            junction.join("Windows.old"),
            junction.clone(),
            junction.clone(),
        );
        // Live Windows root shares the temp directory's drive -> junction must
        // resolve to the same volume and return SkippedLiveVolume.
        let temp_drive_live = std::fs::canonicalize(&real_root).unwrap();
        assert!(matches!(
            discover_offline_bcd_store(&target, None, &temp_drive_live),
            BcdStoreDiscovery::SkippedLiveVolume(_)
        ));
        assert!(matches!(
            discover_offline_bcd_store(
                &target,
                Some(&junction.join(r"Boot\BCD")),
                &temp_drive_live
            ),
            BcdStoreDiscovery::SkippedLiveVolume(_)
        ));

        // Against a different live drive sentinel, the junction resolves cleanly.
        assert!(matches!(
            discover_offline_bcd_store(&target, None, Path::new(r"Z:\WinMedicLiveTest")),
            BcdStoreDiscovery::Found(_)
        ));
    }

    #[test]
    fn driver_path_resolution_rejects_forward_slash_traversal_and_unc_coercion() {
        let win = PathBuf::from(r"X:\OfflineWin");

        // Hostile service_name values (registry key names may legally contain `/`
        // on Windows, which previously bypassed backslash-only splitting when
        // ImagePath was absent and caused `PathBuf::push` UNC replacement or `..`
        // traversal).
        for bad_service in [
            "//attacker/share/evil",
            "//127.0.0.1/c$/evil",
            "/evil",
            "../../evil",
            "../../../Windows/System32/evil",
            "sub/evil",
            r"sub\evil",
            "..",
            ".",
            "",
            "C:evil",
            "bad\0name",
            " bad",
        ] {
            assert_eq!(
                resolve_offline_driver_path(&win, bad_service, None),
                None,
                "must reject hostile service_name with absent ImagePath: {bad_service:?}"
            );
            assert_eq!(
                resolve_offline_driver_path(&win, bad_service, Some(r"system32\drivers\legit.sys")),
                None,
                "must reject hostile service_name even with explicit ImagePath: {bad_service:?}"
            );
        }

        // Hostile ImagePath values with forward-slash traversal or UNC coercion.
        for bad_image in [
            "system32/drivers/../../evil.sys",
            "System32/DriverStore/FileRepository/../../evil.sys",
            "system32/drivers/./evil.sys",
            "system32/drivers///attacker/share/evil.sys",
            "//attacker/share/evil.sys",
            "//attacker/share/system32/drivers/evil.sys",
            r"\\attacker\share\system32\drivers\evil.sys",
            r"\??\UNC\attacker\share\windows\system32\drivers\evil.sys",
            r"\\?\UNC\attacker\share\windows\system32\drivers\evil.sys",
            "//?/UNC/attacker/share/windows/system32/drivers/evil.sys",
            "//./C:/Windows/System32/drivers/evil.sys",
            r"\\.\C:\Windows\System32\drivers\evil.sys",
            "system32/drivers/evil.sys:ads",
            "system32/drivers/evil\0.sys",
        ] {
            assert_eq!(
                resolve_offline_driver_path(&win, "GoodSvc", Some(bad_image)),
                None,
                "must reject hostile ImagePath: {bad_image:?}"
            );
        }

        // Benign forward-slash local ImagePath still resolves safely under drivers.
        assert_eq!(
            resolve_offline_driver_path(&win, "GoodSvc", Some("system32/drivers/sub/good.sys")),
            Some(win.join(r"System32\drivers\sub\good.sys"))
        );
        assert_eq!(
            resolve_offline_driver_path(
                &win,
                "GoodSvc",
                Some("C:/Windows/System32/drivers/good.sys")
            ),
            Some(win.join(r"System32\drivers\good.sys"))
        );

        // End-to-end `find_recent_boot_drivers`: hostile service keys containing `/`
        // (with absent ImagePath) or hostile ImagePaths must never reach `mtime_fn`.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
        let one_hour_ago = now - Duration::from_secs(3600);
        let hostile_reg = concat!(
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\//attacker/share/evil\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\../../../evil\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\UncImgSvc\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    //attacker/share/evil.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\TravImgSvc\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32/drivers/../../evil.sys\r\n",
            "\r\n",
            "HKEY_LOCAL_MACHINE\\WinMedicOffline_TEST_SYSTEM\\ControlSet001\\Services\\LegitDrv\r\n",
            "    Start    REG_DWORD    0x0\r\n",
            "    Type    REG_DWORD    0x1\r\n",
            "    ImagePath    REG_EXPAND_SZ    system32/drivers/legit.sys\r\n",
        );

        let parsed = registry::parse_reg_query(hostile_reg);
        let probed = std::sync::Mutex::new(Vec::<PathBuf>::new());
        let mtime = |p: &Path| {
            probed.lock().unwrap().push(p.to_path_buf());
            Some(one_hour_ago)
        };

        let hits = find_recent_boot_drivers(
            &parsed,
            r"HKLM\WinMedicOffline_TEST_SYSTEM\ControlSet001\Services",
            &win,
            now,
            &mtime,
        );
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].service_name, "LegitDrv");
        assert_eq!(
            *probed.lock().unwrap(),
            vec![win.join(r"System32\drivers\legit.sys")],
            "mtime_fn must never be called on UNC or traversed paths"
        );
    }
}
