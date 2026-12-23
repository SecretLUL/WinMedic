//! Offline Windows servicing: DISM (`/CheckHealth`, `/RestoreHealth`,
//! `/Get-Packages`, `/RevertPendingActions`), `WinSxS\pending.xml`, `CBS.log`,
//! and offline SFC (`/SCANNOW /OFFBOOTDIR=... /OFFWINDIR=... /OFFLOGFILE=...`)
//! using the central [`crate::utils::acl`] pinned-directory gatekeeper.

use super::OfflineModule;
use super::target::{OfflineTarget, strip_verbatim_prefix};
use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::system_integrity::{
    ComponentStoreHealth, SfcOutcome, cbs_unrepaired_corruption, last_sfc_run, scannow_finished,
    sfc_message, sfc_outcome,
};
use crate::modules::{
    DISM_NO_RESTART, DiagnosticModule, ModuleProgress, SERVICING_TIMEOUT, dism_finished,
    send_progress,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub const OFFLINE_PENDING_UPDATES_ID: &str = "offline_pending_updates";

/// Tail window read from `<WindowsDir>\Logs\CBS\CBS.log` (matches online
/// `SystemIntegrityModule`).
const OFFLINE_CBS_TAIL_BYTES: u64 = 64 * 1024;
const OFFLINE_DISM_CHECK_TIMEOUT: Duration = Duration::from_secs(120);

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

fn read_tail_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(max_bytes)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Default directory for temporary offline `sfc.exe /OFFLOGFILE=...` logs in
/// production: `%ProgramData%\WinMedic\offline_sfc`, created with an
/// Administrators/SYSTEM-only ACL so unprivileged users cannot pre-create,
/// redirect, or swap the log file.
pub(super) fn default_offline_sfc_log_dir() -> PathBuf {
    crate::safety::reg_backup::program_data()
        .join("WinMedic")
        .join("offline_sfc")
}

/// Generate a 128-bit unpredictable hex nonce for temporary `/OFFLOGFILE=` names.
fn random_sfc_log_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    h1.write_u64(seq);
    h1.write_u128(nanos);

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u128(nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h2.write_u64(seq.wrapping_add(1));
    h2.write_u32(std::process::id());

    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

/// RAII guard for an offline `sfc.exe /OFFLOGFILE=...` path.
///
/// Holds the containing directory (and, under `%ProgramData%\WinMedic`, its
/// parent folder) pinned open without `FILE_SHARE_DELETE` via the central `acl`
/// gatekeeper for the duration of the SFC run so no other process can swap the
/// directory for a junction, and removes the temporary log file safely on drop
/// through a verified non-following handle.
pub(super) struct OfflineSfcLogGuard {
    pinned_dir: crate::utils::acl::PinnedDir,
    file_name: std::ffi::OsString,
    path: PathBuf,
}

impl OfflineSfcLogGuard {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for OfflineSfcLogGuard {
    fn drop(&mut self) {
        let _ = self.pinned_dir.remove_file(&self.file_name);
    }
}

pub(super) fn prepare_offline_sfc_log(
    dir: &Path,
    require_admin_acl: bool,
) -> Result<OfflineSfcLogGuard, String> {
    // When admin ACL enforcement is enabled and `dir` sits beneath a non-root
    // parent folder other than `%ProgramData%` (such as
    // `%ProgramData%\WinMedic\offline_sfc`), pin and ACL-verify that parent
    // BEFORE creating `dir` via `acl::open_app_dir_at`.
    let program_data = crate::safety::reg_backup::program_data();
    let pinned_dir = if require_admin_acl
        && let Some(parent) = dir.parent()
        && parent.parent().is_some()
        && !parent
            .to_string_lossy()
            .eq_ignore_ascii_case(&program_data.to_string_lossy())
        && let Some(leaf) = dir.file_name().and_then(|n| n.to_str())
    {
        crate::utils::acl::open_app_dir_at(
            parent,
            Some(leaf),
            crate::utils::acl::DirAccess::AdminOnly,
            true,
            true,
        )
    } else {
        crate::utils::acl::pin_dir(
            dir,
            true,
            crate::utils::acl::DirAccess::AdminOnly,
            require_admin_acl,
        )
    }
    .map_err(|e| {
        format!(
            "Refusing to use offline SFC log folder '{}': {e}",
            dir.display()
        )
    })?;

    // Reserve a fresh, unpredictable filename with `create_new(true)` via the
    // pinned directory gatekeeper (`FILE_FLAG_OPEN_REPARSE_POINT` +
    // `same_final_path`) so a pre-planted file or link can never be reused.
    let mut reserved: Option<std::ffi::OsString> = None;
    for _ in 0..16 {
        let file_name = std::ffi::OsString::from(format!(
            "winmedic_offline_sfc_{}.log",
            random_sfc_log_nonce()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        match pinned_dir.open_file(&file_name, &mut opts, 0, false) {
            Ok(file) => {
                // Close the handle so `sfc.exe` can write to the reserved file.
                drop(file);
                reserved = Some(file_name);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Could not create offline SFC log file '{}': {e}",
                    pinned_dir.path().join(&file_name).display()
                ));
            }
        }
    }

    let file_name = reserved.ok_or_else(|| {
        format!(
            "Could not allocate a unique offline SFC log file under '{}'.",
            pinned_dir.path().display()
        )
    })?;
    let path = pinned_dir.path().join(&file_name);

    Ok(OfflineSfcLogGuard {
        pinned_dir,
        file_name,
        path,
    })
}

/// Read back the temporary `/OFFLOGFILE=` without following reparse points and,
/// in production, verify that only Administrators/SYSTEM can modify it.
pub(super) fn read_verified_sfc_log(
    path: &Path,
    require_admin_acl: bool,
) -> Result<String, String> {
    use std::io::Read;

    let mut file = match crate::utils::acl::open_locked_read_file(path, require_admin_acl) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => {
            return Err(format!(
                "Could not open offline SFC log '{}': {e}",
                path.display()
            ));
        }
    };

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read offline SFC log '{}': {e}", path.display()))?;
    Ok(crate::utils::decode::decode_output(&bytes))
}

impl OfflineModule {
    /// DISM CheckHealth arguments for this offline target.
    pub fn dism_check_args(&self) -> Vec<String> {
        vec![
            "/English".to_string(),
            format!("/Image:{}", self.target.image_root_arg()),
            "/Cleanup-Image".to_string(),
            "/CheckHealth".to_string(),
        ]
    }

    /// DISM RestoreHealth arguments for this offline target.
    pub fn dism_restore_args(&self) -> Vec<String> {
        vec![
            "/English".to_string(),
            format!("/Image:{}", self.target.image_root_arg()),
            "/Cleanup-Image".to_string(),
            "/RestoreHealth".to_string(),
        ]
    }

    /// SFC offline repair arguments for this offline target.
    pub fn sfc_scannow_args(&self) -> Vec<String> {
        vec![
            "/SCANNOW".to_string(),
            format!("/OFFBOOTDIR={}", self.target.boot_dir_arg()),
            format!("/OFFWINDIR={}", self.target.windows_dir_arg()),
        ]
    }

    /// SFC offline repair arguments including a dedicated `/OFFLOGFILE=` so the
    /// CBS/SR outcome can be verified reliably instead of trusting exit code 0.
    pub fn sfc_scannow_args_with_log(&self, log_path: &Path) -> Vec<String> {
        let mut args = self.sfc_scannow_args();
        args.push(format!(
            "/OFFLOGFILE={}",
            strip_verbatim_prefix(&log_path.to_string_lossy())
        ));
        args
    }

    pub(super) async fn check_pending_updates(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        let mut state = PendingUpdateState::default();
        let pending_xml = self.target.winsxs_pending_xml();
        match inspect_pending_xml(&pending_xml) {
            Ok(Some(bytes)) => {
                state.pending_xml_path = Some(pending_xml);
                state.pending_xml_bytes = Some(bytes);
            }
            Ok(None) => {}
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline WinSxS\\pending.xml was not checked ({err})."
                ));
            }
        }

        let args = dism_get_packages_args(&self.target);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            10,
            "Checking offline image for stuck pending updates...",
            Some(&format!("Running dism.exe {}...", args.join(" "))),
        )
        .await;

        match self
            .runner
            .run("dism.exe", &arg_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(out) if dism_finished(&out) => match parse_dism_pending_packages(&out.stdout) {
                Ok(pkgs) => state.pending_packages = pkgs,
                Err(reason) => {
                    self.not_checked.push(format!(
                        "Offline pending packages were not checked: {reason}."
                    ));
                }
            },
            Ok(out) => {
                self.not_checked.push(format!(
                    "Offline pending packages were not checked: DISM /Get-Packages failed (exit code {:?}).",
                    out.exit_code
                ));
            }
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline pending packages were not checked: DISM could not run ({err})."
                ));
            }
        }

        state
            .has_pending()
            .then(|| pending_updates_issue(self.id(), &self.target, &state))
    }

    pub(super) async fn check_dism(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        let args = self.dism_check_args();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            25,
            "Checking offline component store (DISM /CheckHealth)...",
            Some(&format!("Running dism.exe {}...", args.join(" "))),
        )
        .await;

        match self
            .runner
            .run("dism.exe", &arg_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(out) => match ComponentStoreHealth::from_dism(&out) {
                ComponentStoreHealth::Repairable => {
                    let restore_cmd = format!("dism.exe {}", self.dism_restore_args().join(" "));
                    Some(
                        Issue::new(
                            "offline_dism_corrupt",
                            self.id(),
                            "Offline Windows component store is corrupted",
                            "Offline Integrity",
                            Severity::Critical,
                            RiskScore::Low,
                            "DISM reports that the offline Windows component store (WinSxS) is damaged and can be repaired.",
                            out.stdout,
                            format!("Repair the offline component store via {restore_cmd}"),
                            vec![restore_cmd],
                        )
                        .with_benefit(RepairBenefit::SystemFiles)
                        .with_pace(RepairPace::Long)
                        .with_repair_phase(RepairPhase::ComponentStore),
                    )
                }
                ComponentStoreHealth::NotRepairable => Some(
                    Issue::new(
                        "offline_dism_unrepairable",
                        self.id(),
                        "Offline Windows component store cannot be repaired",
                        "Offline Integrity",
                        Severity::Critical,
                        RiskScore::High,
                        "DISM reports that the offline component store is damaged beyond automatic repair. Back up personal files and run an in-place reinstall or clean install from Windows installation media.",
                        out.stdout,
                        "Back up user data and reinstall Windows from installation media",
                        vec![
                            "Back up personal files from the offline drive first".to_string(),
                            "Reinstall Windows from a matching Windows installation USB stick"
                                .to_string(),
                        ],
                    )
                    .with_advice_only(),
                ),
                ComponentStoreHealth::Healthy => None,
                ComponentStoreHealth::Unknown(reason) => {
                    self.not_checked.push(format!(
                        "Offline component store was not checked: DISM gave no verdict ({reason})."
                    ));
                    None
                }
            },
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline component store was not checked: DISM could not run ({err})."
                ));
                None
            }
        }
    }

    pub(super) fn check_cbs_log(&self, dism_repairable: bool) -> Option<Issue> {
        let sfc_cmd = format!("sfc.exe {}", self.sfc_scannow_args().join(" "));
        let cbs_path = self.target.cbs_log();
        match read_tail_file(&cbs_path, OFFLINE_CBS_TAIL_BYTES) {
            Ok(tail) => {
                let scope = last_sfc_run(&tail).unwrap_or(&tail);
                if let Some(evidence) = cbs_unrepaired_corruption(scope) {
                    return Some(
                        Issue::new(
                            "offline_sfc_corrupt",
                            self.id(),
                            "Offline system files show integrity violations (CBS.log)",
                            "Offline Integrity",
                            Severity::Warning,
                            RiskScore::Low,
                            "The offline Windows CBS.log records unrepaired integrity errors on protected system files.",
                            format!("Found in {}:\n{evidence}", cbs_path.display()),
                            format!("Run offline SFC repair: {sfc_cmd}"),
                            vec![sfc_cmd],
                        )
                        .with_benefit(RepairBenefit::SystemFiles)
                        .with_pace(RepairPace::Long)
                        .with_repair_phase(RepairPhase::SystemFiles),
                    );
                }
            }
            Err(_) if !dism_repairable => {
                self.not_checked.push(
                    "Offline CBS.log was not checked: Logs\\CBS\\CBS.log could not be read."
                        .to_string(),
                );
            }
            Err(_) => {}
        }

        if dism_repairable {
            return Some(
                Issue::new(
                    "offline_sfc_corrupt",
                    self.id(),
                    "Offline system files should be verified after component store repair",
                    "Offline Integrity",
                    Severity::Warning,
                    RiskScore::Low,
                    "Because the offline component store is damaged, running offline System File Checker (SFC) right after DISM restores any corrupted system files.",
                    format!(
                        "Offline component store reported repairable corruption on {}",
                        self.target.windows_dir.display()
                    ),
                    format!("Run offline SFC repair after DISM: {sfc_cmd}"),
                    vec![sfc_cmd],
                )
                .with_benefit(RepairBenefit::SystemFiles)
                .with_pace(RepairPace::Long)
                .with_repair_phase(RepairPhase::SystemFiles),
            );
        }

        None
    }

    pub(super) async fn fix_dism(&self, log_tx: Option<Sender<String>>) -> Result<String, String> {
        let args = self.dism_restore_args();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("dism.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if dism_finished(&out) {
            Ok(format!(
                "Offline DISM repaired the component store at {}.",
                self.target.image_root_arg()
            ))
        } else {
            let detail = out
                .stderr
                .lines()
                .chain(out.stdout.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("no error detail reported");
            Err(format!(
                "Offline DISM /RestoreHealth failed (exit code {:?}): {detail}",
                out.exit_code
            ))
        }
    }

    pub(super) async fn fix_sfc(&self, log_tx: Option<Sender<String>>) -> Result<String, String> {
        let log_guard = prepare_offline_sfc_log(&self.sfc_log_dir, self.require_admin_sfc_log_dir)?;

        let args = self.sfc_scannow_args_with_log(log_guard.path());
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("sfc.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if !out.success {
            let detail = out
                .stderr
                .lines()
                .chain(out.stdout.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("SFC reported an execution error");
            return Err(format!(
                "Offline SFC failed (exit code {:?}): {detail}",
                out.exit_code
            ));
        }

        let read_path = log_guard.path().to_path_buf();
        let require_admin_acl = self.require_admin_sfc_log_dir;
        let run_log = tokio::task::spawn_blocking(move || {
            read_verified_sfc_log(&read_path, require_admin_acl)
        })
        .await
        .map_err(|e| format!("Could not read offline SFC verification log: {e}"))??;

        match sfc_outcome(&run_log) {
            SfcOutcome::Intact { .. } if !scannow_finished(&run_log) => Err(format!(
                "Offline SFC stopped before checking every file on {} (exit code {:?}): {}",
                self.target.windows_dir_arg(),
                out.exit_code,
                sfc_message(&out.stdout)
            )),
            SfcOutcome::Intact { repaired } if repaired.is_empty() => Ok(format!(
                "Offline SFC checked every protected system file on {} and left none damaged.",
                self.target.windows_dir_arg()
            )),
            SfcOutcome::Intact { repaired } => Ok(format!(
                "Offline SFC repaired {} damaged system file(s) on {}: {}.",
                repaired.len(),
                self.target.windows_dir_arg(),
                repaired
                    .iter()
                    .map(|path| path.rsplit('\\').next().unwrap_or(path))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            SfcOutcome::Unrepaired(evidence) => Err(format!(
                "Offline SFC could not repair every damaged file on {}. Repair the offline component store first (DISM /RestoreHealth), then run SFC again.\n{evidence}",
                self.target.windows_dir_arg()
            )),
            SfcOutcome::NotRun => Err(format!(
                "Offline SFC checked no files on {} (exit code {:?}): {}",
                self.target.windows_dir_arg(),
                out.exit_code,
                sfc_message(&out.stdout)
            )),
        }
    }

    pub(super) async fn fix_pending_updates(
        &self,
        log_tx: Option<Sender<String>>,
    ) -> Result<String, String> {
        let args = dism_revert_pending_args(&self.target);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("dism.exe", &arg_refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if !dism_finished(&out) {
            let detail = out
                .stderr
                .lines()
                .chain(out.stdout.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("no error detail reported");
            return Err(format!(
                "Offline DISM /RevertPendingActions failed (exit code {:?}): {detail}",
                out.exit_code
            ));
        }

        let deferred_to_boot = out.exit_code == Some(crate::modules::DISM_DONE_RESTART_PENDING)
            || dism_revert_deferred_to_boot(&out.stdout);

        let pending_xml = self.target.winsxs_pending_xml();
        let xml_present = match inspect_pending_xml(&pending_xml) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) if deferred_to_boot => {
                return Ok(format!(
                    "Scheduled pending update revert on {} for the target's next boot (pending.xml could not be re-read: {err}). Boot the target Windows installation and re-scan afterwards.",
                    self.target.image_root_arg()
                ));
            }
            Err(err) => {
                return Err(format!(
                    "DISM /RevertPendingActions completed, but pending.xml could not be verified ({err})."
                ));
            }
        };

        let verify_args = dism_get_packages_args(&self.target);
        let verify_refs: Vec<&str> = verify_args.iter().map(String::as_str).collect();
        let remaining_packages = match self
            .runner
            .run("dism.exe", &verify_refs, OFFLINE_DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(verify_out) if dism_finished(&verify_out) => {
                match parse_dism_pending_packages(&verify_out.stdout) {
                    Ok(pkgs) => Ok(pkgs),
                    Err(reason) => Err(format!(
                        "read-back verification could not parse DISM /Get-Packages ({reason})"
                    )),
                }
            }
            Ok(verify_out) => Err(format!(
                "read-back verification via DISM /Get-Packages failed (exit code {:?})",
                verify_out.exit_code
            )),
            Err(err) => Err(format!(
                "read-back verification via DISM /Get-Packages failed ({err})"
            )),
        };

        match (xml_present, remaining_packages) {
            (false, Ok(pkgs)) if pkgs.is_empty() => Ok(format!(
                "Reverted stuck pending update actions on {} and verified no pending packages or WinSxS\\pending.xml remain.",
                self.target.image_root_arg()
            )),
            _ if deferred_to_boot => Ok(format!(
                "Scheduled pending update revert on {} for the target's next boot (DISM deferred completion until startup, so WinSxS\\pending.xml or pending packages remain until the target boots). Restart into the target Windows installation and re-scan afterwards.",
                self.target.image_root_arg()
            )),
            (true, _) => Err(format!(
                "DISM /RevertPendingActions completed without scheduling a boot-time revert, but {} is still present on disk — pending actions were not cleared.",
                pending_xml.display()
            )),
            (false, Ok(remaining)) => {
                let list: Vec<String> = remaining
                    .iter()
                    .map(|p| format!("{} [{}]", p.identity, p.state))
                    .collect();
                Err(format!(
                    "DISM /RevertPendingActions completed without scheduling a boot-time revert, but pending packages still remain: {}",
                    list.join(", ")
                ))
            }
            (false, Err(reason)) => Err(format!(
                "DISM /RevertPendingActions completed, but {reason}."
            )),
        }
    }
}
