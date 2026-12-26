use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::system_cleaner::{clean_path_contents, cleanup_result, sweep_blocking};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, console_lines, send_progress,
};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::event_xml::{
    DEFENDER_SIGNATURES, EventRecord, STORE_SERVICE, WU_PROVIDER, logged_at, read_events,
    system_log_query,
};
use crate::utils::fs_stats::{dir_stats_recursive, format_bytes, measure_dirs};
use crate::utils::service::{
    self, EnableError, EnableStartOutcome, RestartOutcome, SERVICE_DISABLED, SERVICE_STOPPED,
    ScopedStopError, ScopedStopOutput, ScopedStopPolicy, StartAfterEnable, StartMode,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

/// Injectable pending-reboot registry source so tests do not read live `HKLM`.
pub type RebootSignalsSource = Arc<dyn Fn() -> RebootSignals + Send + Sync>;

pub struct WindowsUpdatesModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    download_dir: PathBuf,
    component_dirs: [PathBuf; 2],
    reboot_signals: RebootSignalsSource,
    not_checked: crate::modules::Unchecked,
}

const CAT: &str = "Windows Update & Services";
const SERVICE_NOT_CHECKED: &str =
    "A service Windows Update needs was not checked: Windows did not report how it starts.";
const FAILED_UPDATES_NOT_CHECKED: &str =
    "Updates that keep failing were not checked: the event log could not be read.";
const CACHE_SERVICES: [&str; 3] = ["wuauserv", "bits", "cryptsvc"];
const SERVICE_LABELS: [(&str, &str); 3] = [
    ("wuauserv", "Windows Update service"),
    ("bits", "Background Intelligent Transfer Service (BITS)"),
    ("cryptsvc", "Cryptographic Services"),
];
pub const REBOOT_PENDING: &str = "wu_reboot_pending";
pub const UPDATE_RESET: &str = "wu_update_reset";
const CBS_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
const WU_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
const SM_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const FAILED_UPDATE_DAYS: u64 = 30;
const MIN_FAILURES: usize = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebootSignals {
    pub cbs_pending_entries: Option<u32>,
    pub wu_reboot_required: bool,
    pub pending_file_renames: usize,
}

/// Only non-empty CBS `RebootPending` keys and WU `RebootRequired` count; empty CBS keys
/// and `PendingFileRenameOperations` are routinely left behind after reboots.
pub fn pending_reboot_reason(s: &RebootSignals) -> Option<String> {
    let mut ev = Vec::new();
    if let Some(n) = s.cbs_pending_entries
        && n > 0
    {
        let word = if n == 1 { "entry" } else { "entries" };
        ev.push(format!("HKLM\\{CBS_KEY} holds {n} queued {word}"));
    }
    if s.wu_reboot_required {
        ev.push(format!("HKLM\\{WU_KEY} exists"));
    }
    (!ev.is_empty()).then(|| ev.join(" | "))
}

fn read_reboot_signals() -> RebootSignals {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    // Treat an unreadable open CBS key as pending rather than clean.
    let cbs = hklm
        .open_subkey_with_flags(CBS_KEY, KEY_READ)
        .ok()
        .map(|k| k.query_info().map(|i| i.sub_keys + i.values).unwrap_or(1));
    let wu = hklm.open_subkey_with_flags(WU_KEY, KEY_READ).is_ok();
    let renames = hklm
        .open_subkey_with_flags(SM_KEY, KEY_READ)
        .ok()
        .and_then(|k| {
            k.get_value::<Vec<String>, _>("PendingFileRenameOperations")
                .ok()
        })
        .map(|ops| ops.iter().filter(|o| !o.trim().is_empty()).count())
        .unwrap_or(0);
    RebootSignals {
        cbs_pending_entries: cbs,
        wu_reboot_required: wu,
        pending_file_renames: renames,
    }
}

fn no_pending_reboot_log(s: &RebootSignals) -> String {
    let mut log = "No queued restart work found.".to_string();
    if s.cbs_pending_entries == Some(0) {
        log.push_str(
            " The empty CBS RebootPending key is a leftover Windows never removes and does not count.",
        );
    }
    if s.pending_file_renames > 0 {
        log.push_str(&format!(
            " PendingFileRenameOperations lists {} file operation(s); installers queue them too, and the boot can leave them behind, so they do not count.",
            s.pending_file_renames
        ));
    }
    log
}

#[allow(clippy::too_many_arguments)]
fn wu_issue(
    id: impl Into<String>,
    mod_id: &str,
    title: impl Into<String>,
    sev: Severity,
    risk: RiskScore,
    desc: impl Into<String>,
    details: impl Into<String>,
    rec: impl Into<String>,
    steps: Vec<String>,
) -> Issue {
    let issue = Issue::new(id, mod_id, title, CAT, sev, risk, desc, details, rec, steps);
    let phase = crate::engine::issue::RepairPhase::classify(&issue);
    let kind = crate::utils::usage_data::fix_kind(&issue.id);
    issue.with_repair_phase(phase).with_fix_kind(kind)
}

pub fn reboot_pending_finding(module_id: &str, evidence: &str) -> Issue {
    wu_issue(
        REBOOT_PENDING,
        module_id,
        "System reboot pending after updates",
        Severity::Info,
        RiskScore::Low,
        "Windows reports a reboot pending from a previously installed update or driver package. Some updates cannot continue until the machine restarts.",
        format!("Found in the registry: {evidence}"),
        "Restart Windows after the repairs to finish the pending installations",
        Vec::new(),
    )
    .with_advice_only()
}

pub fn install_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{WU_PROVIDER}'] and (EventID=19 or EventID=20)"),
        FAILED_UPDATE_DAYS * 24 * 3_600_000,
        500,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedUpdate {
    pub title: String,
    pub error_code: String,
    pub failures: usize,
}

/// Updates that failed at least `MIN_FAILURES` times since the last successful install,
/// excluding Store apps and Defender signatures.
pub fn failing_updates(events: &[EventRecord]) -> Vec<FailedUpdate> {
    let rel: Vec<&EventRecord> = events
        .iter()
        .filter(|e| e.provider == WU_PROVIDER && matches!(e.event_id, 19 | 20))
        .filter(|e| {
            e.data("serviceGuid")
                .is_none_or(|s| !s.eq_ignore_ascii_case(STORE_SERVICE))
        })
        .filter(|e| {
            e.data("updateTitle")
                .is_none_or(|t| !t.contains(DEFENDER_SIGNATURES))
        })
        .collect();
    let last_ok = rel
        .iter()
        .filter(|e| e.event_id == 19)
        .filter_map(|e| logged_at(e))
        .max();
    let mut failed: Vec<(String, FailedUpdate, chrono::DateTime<chrono::Utc>)> = Vec::new();
    for ev in rel.iter().filter(|e| e.event_id == 20) {
        let Some(when) = logged_at(ev) else { continue };
        if last_ok.is_some_and(|ok| when <= ok) {
            continue;
        }
        let title = ev.data("updateTitle").unwrap_or("").to_string();
        let error_code = ev.data("errorCode").unwrap_or("").to_string();
        let key = ev
            .data("updateGuid")
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| title.clone());
        match failed.iter_mut().find(|(k, _, _)| *k == key) {
            Some((_, u, newest)) => {
                u.failures += 1;
                if when > *newest {
                    (*newest, u.error_code) = (when, error_code);
                }
            }
            None => failed.push((
                key,
                FailedUpdate {
                    title,
                    error_code,
                    failures: 1,
                },
                when,
            )),
        }
    }
    failed
        .into_iter()
        .map(|(_, u, _)| u)
        .filter(|u| u.failures >= MIN_FAILURES)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureCause {
    ComponentStore,
    DiskFull,
    Connection,
    Clock,
    ServiceDisabled,
    Other,
}

const CAUSE_CODES: [(&str, FailureCause); 19] = [
    ("0x800f081f", FailureCause::ComponentStore),
    ("0x800f0831", FailureCause::ComponentStore),
    ("0x80073712", FailureCause::ComponentStore),
    ("0x80070570", FailureCause::ComponentStore),
    ("0x8007000d", FailureCause::ComponentStore),
    ("0x80070070", FailureCause::DiskFull),
    ("0x80070027", FailureCause::DiskFull),
    ("0x80072ee2", FailureCause::Connection),
    ("0x80072efd", FailureCause::Connection),
    ("0x80072efe", FailureCause::Connection),
    ("0x80072ee7", FailureCause::Connection),
    ("0x8024402c", FailureCause::Connection),
    ("0x8024401c", FailureCause::Connection),
    ("0x80244022", FailureCause::Connection),
    ("0x8024402f", FailureCause::Connection),
    ("0x80240438", FailureCause::Connection),
    ("0x800f0906", FailureCause::Connection),
    ("0x80072f8f", FailureCause::Clock),
    ("0x80070422", FailureCause::ServiceDisabled),
];

impl FailureCause {
    pub fn of(code: &str) -> Self {
        let lower = code.trim().to_ascii_lowercase();
        CAUSE_CODES
            .iter()
            .find(|(c, _)| *c == lower)
            .map_or(Self::Other, |(_, f)| *f)
    }

    fn meta(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::ComponentStore => (
                "wu_failed_component_store",
                "Windows' component store, which every update is installed from, is damaged. DISM repairs it; System Integrity offers that repair when its check finds the damage.",
                "DISM /Online /Cleanup-Image /RestoreHealth",
            ),
            Self::DiskFull => (
                "wu_failed_disk_full",
                "The drive ran out of space while the update was installed.",
                "Free space on C: (System & Cache Cleaner)",
            ),
            Self::Connection => (
                "wu_failed_connection",
                "Windows Update could not reach Microsoft's servers. The usual causes are what the Network and Tweaks checks look for: a proxy nothing answers at, hosts entries that block the update servers, DNS.",
                "Repair what the Network & DNS and Tweaks & Policies checks find",
            ),
            Self::Clock => (
                "wu_failed_clock",
                "The secure connection to the update servers failed, which a wrong clock causes.",
                "Set the clock right (Clock & Restart)",
            ),
            Self::ServiceDisabled => (
                "wu_failed_service",
                "A service Windows Update needs is disabled.",
                "Set the disabled services back (Windows Update & Services, Tweaks & Policies)",
            ),
            Self::Other => (UPDATE_RESET, "", ""),
        }
    }
}

fn earlier_copies(dir: &Path) -> Vec<PathBuf> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.winmedic-", name.to_string_lossy()).to_ascii_lowercase();
    std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&prefix)
                && e.file_type().is_ok_and(|k| k.is_dir())
        })
        .map(|e| e.path())
        .collect()
}

fn next_backup_path(dir: &Path, suffix: &str) -> PathBuf {
    let base = dir.file_name().unwrap_or_default().to_string_lossy();
    let cand = dir.with_file_name(format!("{base}.{suffix}"));
    if !cand.exists() {
        return cand;
    }
    (2u32..)
        .map(|n| dir.with_file_name(format!("{base}.{suffix}-{n}")))
        .find(|p| !p.exists())
        .unwrap()
}

/// `0x80070103` means the offered driver is already installed or older; skip resetting.
pub fn failed_update_findings(module_id: &str, failed: &[FailedUpdate]) -> Vec<Issue> {
    let failed: Vec<&FailedUpdate> = failed
        .iter()
        .filter(|u| !u.error_code.trim().eq_ignore_ascii_case("0x80070103"))
        .collect();
    let mut causes: Vec<FailureCause> = failed
        .iter()
        .map(|u| FailureCause::of(&u.error_code))
        .collect();
    causes.sort_unstable();
    causes.dedup();
    causes.into_iter().map(|cause| {
        let updates: Vec<&FailedUpdate> = failed.iter().copied().filter(|u| FailureCause::of(&u.error_code) == cause).collect();
        let list = updates.iter().map(|u| format!("{} - {} ({} failures)", u.title, u.error_code, u.failures)).collect::<Vec<_>>().join("\n");
        let title = match updates.as_slice() {
            [one] => format!("'{}' keeps failing to install", one.title),
            many => format!("{} updates keep failing to install", many.len()),
        };
        if cause == FailureCause::Other {
            let desc = "Windows Update tried again and again and failed each time. Resetting its components makes it start over with a fresh download folder and signature catalog. The update history in Settings is empty afterwards; the installed updates stay.";
            let steps = ["Stop wuauserv, bits and cryptsvc, after the running services that depend on them", r"Rename %SystemRoot%\SoftwareDistribution and %SystemRoot%\System32\catroot2", "Delete any earlier .winmedic-* backup copies of those folders after the rename succeeds", "Start the services again"].into_iter().map(String::from).collect();
            let mut issue = wu_issue(UPDATE_RESET, module_id, title, Severity::Warning, RiskScore::Medium, desc, list, "Reset Windows Update's components", steps).with_benefit(RepairBenefit::Updates).with_deletes_files(true);
            issue.is_selected = false;
            return issue;
        }
        let (id, why, step) = cause.meta();
        wu_issue(id, module_id, title, Severity::Warning, RiskScore::Low, format!("Windows Update tried again and again and failed each time. {why}"), list, step, vec![step.into(), "Run Windows Update again".into()]).with_advice_only()
    }).collect()
}

fn map_stop_error(err: ScopedStopError<String>, disallowed: &str, stop_note: &str) -> String {
    let note = |r: &RestartOutcome| {
        r.error_note(
            "The stopped services were started again.",
            "Restart Windows to start them.",
            "Restart Windows if updates fail.",
        )
    };
    match err {
        ScopedStopError::RestartDisallowed => disallowed.into(),
        ScopedStopError::StopFailed { error, restart } => {
            format!("{error}, {stop_note}. {}", note(&restart))
        }
        ScopedStopError::WorkFailed { error, restart } => format!("{error} {}", note(&restart)),
        ScopedStopError::NotInstalled(s)
        | ScopedStopError::Disabled(s)
        | ScopedStopError::ConfigQueryFailed { error: s, .. } => s,
    }
}

async fn emit(tx: Option<&Sender<String>>, line: impl Into<String>) {
    if let Some(tx) = tx {
        let _ = tx.send(line.into()).await;
    }
}

impl WindowsUpdatesModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }
    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let root = crate::utils::cmd::windows_root();
        Self {
            config,
            runner,
            download_dir: root.join(r"SoftwareDistribution\Download"),
            component_dirs: [
                root.join("SoftwareDistribution"),
                root.join(r"System32\catroot2"),
            ],
            reboot_signals: Arc::new(read_reboot_signals),
            not_checked: Default::default(),
        }
    }
    pub fn with_component_dirs(mut self, dirs: [PathBuf; 2]) -> Self {
        self.component_dirs = dirs;
        self
    }
    pub fn with_download_dir(mut self, dir: PathBuf) -> Self {
        self.download_dir = dir;
        self
    }
    pub fn with_reboot_signals(mut self, source: RebootSignalsSource) -> Self {
        self.reboot_signals = source;
        self
    }

    async fn with_cache_services<T, F, Fut>(
        &self,
        log_tx: Option<&Sender<String>>,
        disallowed: &str,
        stop_note: &str,
        work: F,
    ) -> Result<ScopedStopOutput<T>, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        if self.config.auto_restart_services {
            emit(log_tx, "Stopping the Windows Update services...").await;
        }
        let policy = ScopedStopPolicy {
            auto_restart_services: self.config.auto_restart_services,
            require_enabled: false,
        };
        service::with_stopped_services(self.runner.clone(), &CACHE_SERVICES, policy, work)
            .await
            .map_err(|e| map_stop_error(e, disallowed, stop_note))
    }

    async fn reset_components(&self, log_tx: Option<&Sender<String>>) -> Result<String, String> {
        let disallowed = "Skipped: the reset requires stopping and restarting wuauserv, bits and cryptsvc. Turn on 'Restart services automatically' in the settings.";
        let ScopedStopOutput { value: (renamed, cleared), restart } = self.with_cache_services(log_tx, disallowed, "so nothing was renamed", || async {
            // Snapshot prior backups now, but only delete them after both renames succeed.
            let prior: Vec<PathBuf> = self.component_dirs.iter().flat_map(|d| earlier_copies(d)).collect();
            let suffix = format!("winmedic-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
            let mut renamed: Vec<(PathBuf, PathBuf)> = Vec::new();
            for dir in &self.component_dirs {
                if !dir.exists() { continue; }
                let to = next_backup_path(dir, &suffix);
                emit(log_tx, format!("Renaming {} to {}...", dir.display(), to.display())).await;
                if let Err(e) = std::fs::rename(dir, &to) {
                    let note = if renamed.iter().rev().all(|(f, t)| std::fs::rename(t, f).is_ok()) { "Nothing was changed." } else { "The folder renamed before it could not be renamed back either." };
                    return Err(format!("{} could not be renamed ({e}); a service or another program still uses it. {note}", dir.display()));
                }
                renamed.push((dir.clone(), to));
            }
            let mut cleared = 0;
            for old in prior {
                emit(log_tx, format!("Deleting {} from an earlier reset...", old.display())).await;
                if sweep_blocking(move || std::fs::remove_dir_all(&old).is_ok()).await.unwrap_or(false) { cleared += 1; }
            }
            emit(log_tx, "Starting the Windows Update services again...").await;
            Ok((renamed, cleared))
        }).await?;
        let moved = renamed
            .iter()
            .map(|(f, t)| format!("{} -> {}", f.display(), t.display()))
            .collect::<Vec<_>>()
            .join(", ");
        let cnote = if cleared > 0 {
            format!(" {cleared} folder(s) an earlier reset had renamed were deleted.")
        } else {
            String::new()
        };
        match restart {
            RestartOutcome::AllRunning => Ok(format!(
                "Windows Update's components were reset ({moved}) and its services run. Run Windows Update now; the next scan shows whether the update installs. The update history in Settings starts empty. Once updates install again, the renamed folders can be deleted.{cnote}"
            )),
            RestartOutcome::NotRunning(nr) => Err(format!(
                "The components were reset ({moved}), but these services did not start again: {}. Restart Windows to start them.",
                RestartOutcome::format_not_running(&nr)
            )),
            RestartOutcome::VerifyFailed(e) => Err(e),
        }
    }

    async fn clean_update_cache(&self, log_tx: Option<&Sender<String>>) -> Result<String, String> {
        let disallowed = "Skipped: emptying the update cache requires stopping and restarting wuauserv, bits and cryptsvc. Turn on 'Restart services automatically' in the settings.";
        let ScopedStopOutput {
            value: stats,
            restart,
        } = self
            .with_cache_services(
                log_tx,
                disallowed,
                "so the cache was left alone",
                || async {
                    emit(log_tx, "Emptying SoftwareDistribution\\Download...").await;
                    let dir = self.download_dir.clone();
                    let stats = sweep_blocking(move || clean_path_contents(&dir))
                        .await
                        .ok_or_else(|| {
                            "The cache sweep stopped before it was through.".to_string()
                        })?;
                    emit(log_tx, "Starting the Windows Update services again...").await;
                    Ok::<_, String>(stats)
                },
            )
            .await?;
        match restart {
            RestartOutcome::AllRunning => cleanup_result(
                "Update download cache emptied, services started again",
                stats,
            ),
            RestartOutcome::NotRunning(nr) => Err(format!(
                "The cache was emptied ({} freed), but these services did not start again: {}. Restart Windows to start them.",
                format_bytes(stats.freed_bytes),
                RestartOutcome::format_not_running(&nr)
            )),
            RestartOutcome::VerifyFailed(e) => Err(e),
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for WindowsUpdatesModule {
    fn id(&self) -> &'static str {
        "windows_updates"
    }
    fn name(&self) -> &'static str {
        CAT
    }
    fn description(&self) -> &'static str {
        "Checks update caches (SoftwareDistribution/Catroot2), services (BITS, wuauserv), update blockers and updates that keep failing"
    }
    fn icon(&self) -> &'static str {
        "[UPD]"
    }
    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();
        let prog = async |pct, msg: &str, detail: Option<&str>| {
            send_progress(&progress_tx, self.id(), pct, msg, detail).await
        };
        prog(
            15,
            "Checking the Windows Update services (wuauserv, bits, cryptsvc)...",
            Some("Querying service status..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        for (svc, name) in SERVICE_LABELS {
            match service::start_type(&*self.runner, svc).await {
                Ok(Some(SERVICE_DISABLED)) => {
                    let mut steps = vec![format!("sc config {svc} start= demand")];
                    if self.config.auto_restart_services {
                        steps.push(format!("net start {svc}"));
                    }
                    issues.push(wu_issue(format!("wu_svc_disabled_{svc}"), self.id(), format!("Service '{name}' is disabled"), Severity::Critical, RiskScore::Medium, format!("The system service '{name}' ({svc}) is disabled. Without it Windows cannot install security updates."), format!("sc qc {svc}: START_TYPE 4 (DISABLED)"), format!("Reset service '{svc}' to start type 'Manual/Demand'"), steps).with_benefit(RepairBenefit::Updates));
                }
                Ok(Some(_)) => {
                    prog(
                        35,
                        &format!("Service '{svc}' enabled"),
                        Some(&format!("Service '{name}' ({svc}) is not disabled.")),
                    )
                    .await
                }
                Ok(None) | Err(_) => {
                    self.not_checked.push(SERVICE_NOT_CHECKED);
                    prog(
                        35,
                        &format!("Service '{svc}' not checked"),
                        Some(&format!(
                            "sc qc {svc} reported no start type; the service was not checked."
                        )),
                    )
                    .await;
                }
            }
        }
        prog(
            55,
            "Checking SoftwareDistribution cache integrity...",
            Some("Checking SoftwareDistribution\\Download..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        if self.download_dir.exists() {
            // Recursive walk summing bytes before converting to MB so small files count.
            let stats = measure_dirs(vec![self.download_dir.clone()], dir_stats_recursive).await;
            let (mb, count) = (stats.bytes / (1024 * 1024), stats.files);
            if mb > 5000 {
                let steps = ["Temporarily stop the Windows Update services and the running services that depend on them", "Empty the temporary download cache", "Restart the services cleanly"].into_iter().map(String::from).collect();
                issues.push(wu_issue("wu_cache_bloat", self.id(), format!("Windows Update download cache is oversized ({mb} MB)"), Severity::Warning, RiskScore::Low, format!("The 'SoftwareDistribution\\Download' folder holds {count} temporary update files totalling {mb} MB that are no longer needed or have been orphaned."), format!("Files: {count}, total size: {mb} MB"), "Safely clean the SoftwareDistribution download folder", steps).with_reclaimable_bytes(stats.bytes).with_deletes_files(true));
            } else {
                prog(
                    75,
                    "Update cache unremarkable",
                    Some(&format!(
                        "SoftwareDistribution cache: {mb} MB ({count} packages)."
                    )),
                )
                .await;
            }
        }
        prog(
            85,
            "Checking for a pending system reboot...",
            Some("Checking the RebootPending registry keys..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        let signals = (self.reboot_signals)();
        match pending_reboot_reason(&signals) {
            Some(ev) => issues.push(reboot_pending_finding(self.id(), &ev)),
            None => {
                prog(
                    95,
                    "No pending update reboots",
                    Some(&no_pending_reboot_log(&signals)),
                )
                .await
            }
        }
        prog(
            95,
            "Checking for updates that keep failing...",
            Some("Reading Windows Update's install events (19 and 20)..."),
        )
        .await;
        let query = install_events_query();
        let args: Vec<&str> = query.iter().map(String::as_str).collect();
        match read_events(
            self.runner
                .run("wevtutil.exe", &args, Duration::from_secs(15))
                .await,
        ) {
            Ok(events) => {
                let failed = failing_updates(&events);
                if failed.is_empty() {
                    let msg = format!(
                        "No update failed twice since the last install in the last {FAILED_UPDATE_DAYS} days (Store apps and Defender signatures not counted)."
                    );
                    prog(98, "No update keeps failing", Some(&msg)).await;
                }
                issues.extend(failed_update_findings(self.id(), &failed));
            }
            Err(err) => {
                self.not_checked.push(FAILED_UPDATES_NOT_CHECKED);
                prog(98, "Failed updates not checked", Some(&err)).await;
            }
        }
        prog(100, "Windows Update diagnostics complete", None).await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let log_tx = console_lines(issue_id, progress_tx.as_ref());
        if let Some(svc) = issue_id.strip_prefix("wu_svc_disabled_") {
            // Allowlist services because issue_id may originate from an untrusted saved scan.
            if !CACHE_SERVICES.contains(&svc) {
                return Err(format!("Unknown issue ID: {issue_id}"));
            }
            let out = service::enable_service(&*self.runner, svc, StartMode::Demand, StartAfterEnable::IfAllowed(self.config.auto_restart_services)).await.map_err(|e| match e {
                EnableError::ConfigFailed(s) | EnableError::ReadbackFailed(s) => s,
                EnableError::StillDisabled => format!("Windows accepted the change but '{svc}' is still disabled - a group policy may enforce it"),
                EnableError::ServiceMissing => format!("Windows accepted the change for '{svc}' but its start type could not be verified (service not found)"),
            })?;
            return Ok(match out.start {
                EnableStartOutcome::SkippedByPolicy | EnableStartOutcome::NotRequested => format!(
                    "Service '{svc}' was set to start type 'Manual'. Starting it was skipped because 'Restart services automatically' is off in the settings."
                ),
                EnableStartOutcome::Running(_) => {
                    format!("Service '{svc}' was set to start type 'Manual' and started.")
                }
                EnableStartOutcome::NotRunning(st) => {
                    let why = match st {
                        Some(SERVICE_STOPPED) => "it is stopped".into(),
                        Some(o) => format!("state {o}"),
                        None => "its state is unknown".into(),
                    };
                    format!(
                        "Service '{svc}' was set to start type 'Manual', but it did not start ({why}). Windows starts a Manual service when something needs it."
                    )
                }
                EnableStartOutcome::StateUnverified(e) => format!(
                    "Service '{svc}' was set to start type 'Manual'; whether it started could not be checked: {e}"
                ),
            });
        }
        match issue_id {
            "wu_cache_bloat" => self.clean_update_cache(log_tx.as_ref()).await,
            UPDATE_RESET => self.reset_components(log_tx.as_ref()).await,
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }
}

#[cfg(test)]
#[path = "windows_updates_tests.rs"]
mod tests;
