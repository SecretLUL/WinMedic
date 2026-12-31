//! Offline servicing: DISM, `pending.xml`, `CBS.log`, and pinned-ACL offline SFC.

use super::OfflineModule;
use super::target::{OfflineTarget, strip_verbatim_prefix};
use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::system_integrity::{
    ComponentStoreHealth, SfcOutcome, cbs_unrepaired_corruption, last_sfc_run, scannow_finished,
    sfc_message, sfc_outcome,
};
use crate::modules::{
    DISM_DONE_RESTART_PENDING, DISM_NO_RESTART, DiagnosticModule, ModuleProgress,
    SERVICING_TIMEOUT, dism_finished, send_progress,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub const OFFLINE_PENDING_UPDATES_ID: &str = "offline_pending_updates";
const CBS_TAIL_BYTES: u64 = 64 * 1024;
const DISM_CHECK_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPackage {
    pub identity: String,
    pub state: String,
}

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

fn dism_args(t: &OfflineTarget, extra: &[&str]) -> Vec<String> {
    let mut v = vec![
        format!("/Image:{}", t.image_root_arg()),
        "/English".into(),
        DISM_NO_RESTART.into(),
    ];
    v.extend(extra.iter().map(|s| (*s).to_string()));
    v
}
pub fn dism_get_packages_args(t: &OfflineTarget) -> Vec<String> {
    dism_args(t, &["/Get-Packages"])
}
pub fn dism_revert_pending_args(t: &OfflineTarget) -> Vec<String> {
    dism_args(t, &["/Cleanup-Image", "/RevertPendingActions"])
}

pub fn inspect_pending_xml(path: &Path) -> Result<Option<u64>, String> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(m.is_file().then_some(m.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not inspect {}: {e}", path.display())),
    }
}

fn is_pending_state(state: &str) -> bool {
    let l = state.trim().to_ascii_lowercase();
    !l.is_empty()
        && (matches!(
            l.as_str(),
            "install pending"
                | "uninstall pending"
                | "partially installed"
                | "install failed"
                | "uninstall failed"
        ) || l.split_whitespace().any(|w| w == "pending"))
}

/// Parse `DISM /English /Get-Packages` output; `Err` when unrecognized so callers record `Unchecked`.
pub fn parse_dism_pending_packages(stdout: &str) -> Result<Vec<PendingPackage>, String> {
    let (mut pending, mut cur_id, mut ok) = (Vec::new(), None, false);
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("packages listing:")
            || lower.contains("the operation completed successfully")
            || lower.starts_with("no packages")
        {
            ok = true;
        } else if let Some((k, v)) = line.split_once(':') {
            let (kn, vt) = (k.trim().to_ascii_lowercase(), v.trim());
            if kn == "package identity" {
                ok = true;
                cur_id = (!vt.is_empty()).then(|| vt.to_string());
            } else if kn == "state" {
                ok = true;
                if is_pending_state(vt) {
                    pending.push(PendingPackage {
                        identity: cur_id.take().unwrap_or_else(|| "<unknown package>".into()),
                        state: vt.to_string(),
                    });
                } else {
                    cur_id = None;
                }
            }
        } else if line.contains('|') {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() >= 2
                && !(cols[0].eq_ignore_ascii_case("package identity")
                    && cols[1].eq_ignore_ascii_case("state"))
                && !cols[0].is_empty()
                && !cols[0].chars().all(|c| c == '-')
            {
                ok = true;
                if is_pending_state(cols[1]) {
                    pending.push(PendingPackage {
                        identity: cols[0].to_string(),
                        state: cols[1].to_string(),
                    });
                }
            } else if cols.len() >= 2 && cols[0].eq_ignore_ascii_case("package identity") {
                ok = true;
            }
        }
    }
    ok.then_some(pending)
        .ok_or_else(|| "DISM /Get-Packages returned no recognizable English package listing".into())
}

pub fn dism_revert_deferred_to_boot(stdout: &str) -> bool {
    let l = stdout.to_ascii_lowercase();
    l.contains("after the next boot")
        || l.contains("on the next boot")
        || l.contains("next reboot")
        || l.contains("restart required")
        || (l.contains("will be reverted")
            && (l.contains("boot") || l.contains("reboot") || l.contains("restart")))
}

pub fn pending_updates_issue(
    module_id: &str,
    target: &OfflineTarget,
    state: &PendingUpdateState,
) -> Issue {
    let cmd = format!("dism.exe {}", dism_revert_pending_args(target).join(" "));
    let mut details = Vec::new();
    if let Some(ref p) = state.pending_xml_path {
        details.push(format!(
            "Pending servicing file present: {}{}",
            p.display(),
            state
                .pending_xml_bytes
                .map_or_else(String::new, |b| format!(" ({b} bytes)"))
        ));
    }
    if !state.pending_packages.is_empty() {
        details.push(format!(
            "DISM /Get-Packages reported {} pending/failed package(s):",
            state.pending_packages.len()
        ));
        details.extend(
            state
                .pending_packages
                .iter()
                .map(|p| format!("  - {} [{}]", p.identity, p.state)),
        );
    }
    let mut issue = Issue::new(
        OFFLINE_PENDING_UPDATES_ID, module_id,
        "Offline Windows image has stuck pending updates (boot-loop risk)",
        "Offline Updates", Severity::Critical, RiskScore::High,
        "The offline Windows image has unfinished update transactions in WinSxS (pending.xml / pending packages).",
        details.join("\n"),
        format!("Revert pending servicing actions offline via {cmd}"),
        vec![cmd, "Verify WinSxS\\pending.xml is gone and no pending packages remain".into()],
    )
    .with_benefit(RepairBenefit::Updates)
    .with_pace(RepairPace::Minutes)
    .with_repair_phase(RepairPhase::ComponentStore)
    .with_fix_kind("other");
    issue.is_selected = false;
    issue
}

pub(super) fn default_offline_sfc_log_dir() -> PathBuf {
    crate::safety::reg_backup::program_data().join(r"WinMedic\offline_sfc")
}

fn random_nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let (seq, pid) = (SEQ.fetch_add(1, Ordering::Relaxed), std::process::id());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let (mut h1, mut h2) = (
        std::collections::hash_map::RandomState::new().build_hasher(),
        std::collections::hash_map::RandomState::new().build_hasher(),
    );
    h1.write_u32(pid);
    h1.write_u64(seq);
    h1.write_u128(nanos);
    h2.write_u128(nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h2.write_u64(seq.wrapping_add(1));
    h2.write_u32(pid);
    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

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
    use crate::utils::acl::{DirAccess, open_app_dir_at, pin_dir};
    let pd = crate::safety::reg_backup::program_data();
    // Pin and ACL-verify parent before creating `dir` under a non-root parent.
    let pinned_dir = if require_admin_acl
        && let Some(parent) = dir.parent()
        && parent.parent().is_some()
        && !parent
            .to_string_lossy()
            .eq_ignore_ascii_case(&pd.to_string_lossy())
        && let Some(leaf) = dir.file_name().and_then(|n| n.to_str())
    {
        open_app_dir_at(parent, Some(leaf), DirAccess::AdminOnly, true, true)
    } else {
        pin_dir(dir, true, DirAccess::AdminOnly, require_admin_acl)
    }
    .map_err(|e| format!("Refusing offline SFC log folder '{}': {e}", dir.display()))?;
    for _ in 0..16 {
        let name = std::ffi::OsString::from(format!("winmedic_offline_sfc_{}.log", random_nonce()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        match pinned_dir.open_file(&name, &mut opts, 0, false) {
            Ok(f) => {
                drop(f);
                let path = pinned_dir.path().join(&name);
                return Ok(OfflineSfcLogGuard {
                    pinned_dir,
                    file_name: name,
                    path,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Could not create offline SFC log '{}': {e}",
                    pinned_dir.path().join(&name).display()
                ));
            }
        }
    }
    Err(format!(
        "Could not allocate unique offline SFC log under '{}'.",
        pinned_dir.path().display()
    ))
}

pub(super) fn read_verified_sfc_log(
    path: &Path,
    require_admin_acl: bool,
) -> Result<String, String> {
    use std::io::Read;
    let mut f = match crate::utils::acl::open_locked_read_file(path, require_admin_acl) {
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
    f.read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read offline SFC log '{}': {e}", path.display()))?;
    Ok(crate::utils::decode::decode_output(&bytes))
}

impl OfflineModule {
    fn dism_health_args(&self, op: &str) -> Vec<String> {
        vec![
            "/English".into(),
            format!("/Image:{}", self.target.image_root_arg()),
            "/Cleanup-Image".into(),
            op.into(),
        ]
    }
    pub fn dism_check_args(&self) -> Vec<String> {
        self.dism_health_args("/CheckHealth")
    }
    pub fn dism_restore_args(&self) -> Vec<String> {
        self.dism_health_args("/RestoreHealth")
    }
    pub fn sfc_scannow_args(&self) -> Vec<String> {
        vec![
            "/SCANNOW".into(),
            format!("/OFFBOOTDIR={}", self.target.boot_dir_arg()),
            format!("/OFFWINDIR={}", self.target.windows_dir_arg()),
        ]
    }
    pub fn sfc_scannow_args_with_log(&self, log_path: &Path) -> Vec<String> {
        let mut a = self.sfc_scannow_args();
        a.push(format!(
            "/OFFLOGFILE={}",
            strip_verbatim_prefix(&log_path.to_string_lossy())
        ));
        a
    }

    pub(super) async fn check_pending_updates(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        let mut state = PendingUpdateState::default();
        let xml = self.target.winsxs_pending_xml();
        match inspect_pending_xml(&xml) {
            Ok(Some(b)) => {
                state.pending_xml_path = Some(xml);
                state.pending_xml_bytes = Some(b);
            }
            Ok(None) => {}
            Err(e) => self.not_checked.push(format!(
                "Offline WinSxS\\pending.xml was not checked ({e})."
            )),
        }
        let args = dism_get_packages_args(&self.target);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            10,
            "Checking offline image for pending updates...",
            Some(&format!("dism.exe {}", args.join(" "))),
        )
        .await;
        match self.runner.run("dism.exe", &refs, DISM_CHECK_TIMEOUT).await {
            Ok(o) if dism_finished(&o) => match parse_dism_pending_packages(&o.stdout) {
                Ok(p) => state.pending_packages = p,
                Err(r) => self
                    .not_checked
                    .push(format!("Offline pending packages not checked: {r}.")),
            },
            Ok(o) => self.not_checked.push(format!(
                "Offline pending packages not checked: DISM failed (exit code {:?}).",
                o.exit_code
            )),
            Err(e) => self
                .not_checked
                .push(format!("Offline pending packages not checked: {e}.")),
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
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        send_progress(
            progress_tx,
            self.id(),
            25,
            "Checking offline component store...",
            Some(&format!("dism.exe {}", args.join(" "))),
        )
        .await;
        let out = match self.runner.run("dism.exe", &refs, DISM_CHECK_TIMEOUT).await {
            Ok(o) => o,
            Err(e) => {
                self.not_checked
                    .push(format!("Offline component store not checked: {e}."));
                return None;
            }
        };
        match ComponentStoreHealth::from_dism(&out) {
            ComponentStoreHealth::Repairable => {
                let cmd = format!("dism.exe {}", self.dism_restore_args().join(" "));
                Some(Issue::new("offline_dism_corrupt", self.id(), "Offline Windows component store is corrupted", "Offline Integrity", Severity::Critical, RiskScore::Low, "DISM reports the offline WinSxS component store is repairable.", out.stdout, format!("Repair via {cmd}"), vec![cmd]).with_benefit(RepairBenefit::SystemFiles).with_pace(RepairPace::Long).with_repair_phase(RepairPhase::ComponentStore).with_fix_kind("other"))
            }
            ComponentStoreHealth::NotRepairable => Some(Issue::new("offline_dism_unrepairable", self.id(), "Offline Windows component store cannot be repaired", "Offline Integrity", Severity::Critical, RiskScore::High, "DISM reports damage beyond automatic repair; back up data and reinstall Windows.", out.stdout, "Back up user data and reinstall Windows", vec!["Back up personal files first".into(), "Reinstall Windows from installation media".into()]).with_advice_only().with_repair_phase(RepairPhase::ComponentStore).with_fix_kind("other")),
            ComponentStoreHealth::Healthy => None,
            ComponentStoreHealth::Unknown(r) => { self.not_checked.push(format!("Offline component store not checked: DISM gave no verdict ({r}).")); None }
        }
    }

    pub(super) fn check_cbs_log(&self, dism_repairable: bool) -> Option<Issue> {
        use std::io::{Read, Seek, SeekFrom};
        let cmd = format!("sfc.exe {}", self.sfc_scannow_args().join(" "));
        let cbs = self.target.cbs_log();
        let mk = |title, desc, ev| {
            Issue::new(
                "offline_sfc_corrupt",
                self.id(),
                title,
                "Offline Integrity",
                Severity::Warning,
                RiskScore::Low,
                desc,
                ev,
                format!("Run offline SFC: {cmd}"),
                vec![cmd.clone()],
            )
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_repair_phase(RepairPhase::SystemFiles)
            .with_fix_kind("other")
        };
        let tail = std::fs::File::open(&cbs).and_then(|mut f| {
            let len = f.metadata()?.len();
            f.seek(SeekFrom::Start(len.saturating_sub(CBS_TAIL_BYTES)))?;
            let mut b = Vec::new();
            f.read_to_end(&mut b)?;
            Ok(String::from_utf8_lossy(&b).into_owned())
        });
        match tail {
            Ok(t) => {
                if let Some(ev) = cbs_unrepaired_corruption(last_sfc_run(&t).unwrap_or(&t)) {
                    return Some(mk(
                        "Offline system files show integrity violations (CBS.log)",
                        "CBS.log records unrepaired protected system file errors.",
                        format!("Found in {}:\n{ev}", cbs.display()),
                    ));
                }
            }
            Err(_) if !dism_repairable => {
                self.not_checked.push("Offline CBS.log could not be read.")
            }
            Err(_) => {}
        }
        dism_repairable.then(|| {
            mk(
                "Offline system files should be verified after component store repair",
                "Run offline SFC after DISM to restore corrupted system files.",
                format!(
                    "Repairable component store on {}",
                    self.target.windows_dir.display()
                ),
            )
        })
    }

    pub(super) async fn fix_dism(&self, log_tx: Option<Sender<String>>) -> Result<String, String> {
        let args = self.dism_restore_args();
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("dism.exe", &refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if dism_finished(&out) {
            Ok(format!(
                "Offline DISM repaired the component store at {}.",
                self.target.image_root_arg()
            ))
        } else {
            Err(format!(
                "Offline DISM /RestoreHealth failed (exit code {:?}): {}",
                out.exit_code,
                match out.error_line() {
                    "" => "no error detail",
                    line => line,
                }
            ))
        }
    }

    pub(super) async fn fix_sfc(&self, log_tx: Option<Sender<String>>) -> Result<String, String> {
        let guard = prepare_offline_sfc_log(&self.sfc_log_dir, self.require_admin_sfc_log_dir)?;
        let args = self.sfc_scannow_args_with_log(guard.path());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("sfc.exe", &refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if !out.success {
            return Err(format!(
                "Offline SFC failed (exit code {:?}): {}",
                out.exit_code,
                match out.error_line() {
                    "" => "SFC error",
                    line => line,
                }
            ));
        }
        let (p, req) = (guard.path().to_path_buf(), self.require_admin_sfc_log_dir);
        let log = tokio::task::spawn_blocking(move || read_verified_sfc_log(&p, req))
            .await
            .map_err(|e| format!("Could not read SFC log: {e}"))??;
        let win = self.target.windows_dir_arg();
        match sfc_outcome(&log) {
            SfcOutcome::Intact { .. } if !scannow_finished(&log) => Err(format!(
                "Offline SFC stopped early on {win}: {}",
                sfc_message(&out.stdout)
            )),
            SfcOutcome::Intact { repaired } if repaired.is_empty() => {
                Ok(format!("Offline SFC checked {win}; no files damaged."))
            }
            SfcOutcome::Intact { repaired } => Ok(format!(
                "Offline SFC repaired {} file(s) on {win}: {}.",
                repaired.len(),
                repaired
                    .iter()
                    .map(|s| s.rsplit('\\').next().unwrap_or(s))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            SfcOutcome::Unrepaired(ev) => Err(format!(
                "Offline SFC could not repair every file on {win}. Run DISM first.\n{ev}"
            )),
            SfcOutcome::NotRun => Err(format!(
                "Offline SFC checked no files on {win}: {}",
                sfc_message(&out.stdout)
            )),
        }
    }

    pub(super) async fn fix_pending_updates(
        &self,
        log_tx: Option<Sender<String>>,
    ) -> Result<String, String> {
        let args = dism_revert_pending_args(&self.target);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .runner
            .run_streaming("dism.exe", &refs, log_tx, SERVICING_TIMEOUT)
            .await?;
        if !dism_finished(&out) {
            return Err(format!(
                "Offline DISM /RevertPendingActions failed (exit code {:?}): {}",
                out.exit_code,
                match out.error_line() {
                    "" => "no error detail",
                    line => line,
                }
            ));
        }
        let deferred = out.exit_code == Some(DISM_DONE_RESTART_PENDING)
            || dism_revert_deferred_to_boot(&out.stdout);
        let (root, xml) = (
            self.target.image_root_arg(),
            self.target.winsxs_pending_xml(),
        );
        let xml_present = match inspect_pending_xml(&xml) {
            Ok(opt) => opt.is_some(),
            Err(e) if deferred => {
                return Ok(format!(
                    "Scheduled pending update revert on {root} for next boot (pending.xml unreadable: {e})."
                ));
            }
            Err(e) => {
                return Err(format!(
                    "DISM finished, but pending.xml could not be verified ({e})."
                ));
            }
        };
        let vargs = dism_get_packages_args(&self.target);
        let vrefs: Vec<&str> = vargs.iter().map(String::as_str).collect();
        let rem = match self
            .runner
            .run("dism.exe", &vrefs, DISM_CHECK_TIMEOUT)
            .await
        {
            Ok(vo) if dism_finished(&vo) => parse_dism_pending_packages(&vo.stdout)
                .map_err(|r| format!("could not parse DISM /Get-Packages ({r})")),
            Ok(vo) => Err(format!(
                "DISM /Get-Packages failed (exit code {:?})",
                vo.exit_code
            )),
            Err(e) => Err(format!("DISM /Get-Packages failed ({e})")),
        };
        match (xml_present, rem) {
            (false, Ok(p)) if p.is_empty() => Ok(format!(
                "Reverted pending updates on {root} and verified clean."
            )),
            _ if deferred => Ok(format!(
                "Scheduled pending update revert on {root} for next boot; re-scan after booting."
            )),
            (true, _) => Err(format!(
                "{} still present after /RevertPendingActions.",
                xml.display()
            )),
            (false, Ok(p)) => Err(format!(
                "Pending packages remain: {}",
                p.iter()
                    .map(|x| format!("{} [{}]", x.identity, x.state))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            (false, Err(r)) => Err(format!(
                "DISM completed, but read-back verification failed: {r}."
            )),
        }
    }
}
