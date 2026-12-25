use crate::config::AppConfig;
use crate::engine::issue::{Issue, Severity};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, Repaired, get_all_modules,
    get_all_modules_with_runner,
};
use crate::safety::audit::AuditLogger;
use crate::safety::restore_point::{RestorePointOutcome, RestorePointService};
use crate::utils::cmd::{CommandRunner, describe_os_error};
use crate::utils::crash_log::Running;
use crate::utils::debug_log::{
    DebugTag, extract_os_error_code, render_debug_kv, render_debug_line,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Sender, channel};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Maximum time to wait for a progress-forwarding task to drain once all
/// producer futures have finished. Normal runs close their senders and drain
/// in under a millisecond; this bound prevents an infinite hang if a module or
/// detached thread ever leaks a `Sender` clone.
const PROGRESS_DRAIN_LIMIT: Duration = Duration::from_millis(500);

/// Maximum time to wait for a per-module progress flush barrier before
/// emitting `ModuleFinished` / `ModuleFailed`.
const SCAN_FLUSH_LIMIT: Duration = Duration::from_millis(250);

async fn drain_forward_handle(mut handle: tokio::task::JoinHandle<()>, limit: Duration) {
    if tokio::time::timeout(limit, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

struct ScanTaskOutput {
    mod_id: String,
    mod_name: String,
    result: Result<(Vec<Issue>, Vec<String>), String>,
    elapsed: Duration,
}

async fn forward_scan_progress(
    prog: ModuleProgress,
    steps: &HashMap<String, Running>,
    finished: &Mutex<HashSet<String>>,
    event_tx: &Sender<ScanEvent>,
) {
    let already_done = finished
        .lock()
        .is_ok_and(|set| set.contains(&prog.module_id));
    if already_done && !prog.is_log_only() {
        return;
    }
    if !prog.is_log_only()
        && let Some(running) = steps.get(&prog.module_id)
    {
        running.set_step(&prog.current_step);
    }
    let _ = event_tx.send(ScanEvent::ModuleProgressUpdate(prog)).await;
}

fn spawn_scan_progress_forwarder(
    steps: HashMap<String, Running>,
    finished: Arc<Mutex<HashSet<String>>>,
    event_tx: Sender<ScanEvent>,
    flush_capacity: usize,
) -> (
    Sender<ModuleProgress>,
    Sender<oneshot::Sender<()>>,
    tokio::task::JoinHandle<()>,
) {
    let (prog_tx, mut prog_rx) = channel::<ModuleProgress>(100);
    let (flush_tx, mut flush_rx) = channel::<oneshot::Sender<()>>(flush_capacity.max(1));
    let handle = tokio::spawn(async move {
        let mut flush_closed = false;
        loop {
            tokio::select! {
                biased;
                maybe_prog = prog_rx.recv() => {
                    match maybe_prog {
                        Some(prog) => {
                            forward_scan_progress(prog, &steps, &finished, &event_tx).await;
                        }
                        None => {
                            while let Ok(ack) = flush_rx.try_recv() {
                                let _ = ack.send(());
                            }
                            break;
                        }
                    }
                }
                maybe_ack = flush_rx.recv(), if !flush_closed => {
                    match maybe_ack {
                        Some(ack) => {
                            while let Ok(prog) = prog_rx.try_recv() {
                                forward_scan_progress(prog, &steps, &finished, &event_tx).await;
                            }
                            let _ = ack.send(());
                        }
                        None => flush_closed = true,
                    }
                }
            }
        }
    });
    (prog_tx, flush_tx, handle)
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    ModuleStarted(String),
    ModuleProgressUpdate(ModuleProgress),
    ModuleFinished {
        module_id: String,
        issues: Vec<Issue>,
        /// [`crate::modules::DiagnosticModule::not_checked`] of this scan.
        not_checked: Vec<String>,
    },
    ModuleFailed {
        module_id: String,
        error: String,
    },
    ScanCancelled {
        completed_modules: usize,
        total_modules: usize,
    },
    ScanCompleted {
        total_issues: usize,
        health_score: u8,
    },
}

#[derive(Debug, Clone)]
pub enum RepairEvent {
    /// Emitted instead of [`RepairEvent::VssStarted`] when running a simulation.
    DryRunStarted {
        issue_count: usize,
    },
    VssStarted,
    VssCompleted {
        success: bool,
        message: String,
    },
    /// Windows created no restore point, so nothing was repaired: the run
    /// ends here. The window asks whether to repair without one, the command
    /// line leaves that to `--no-vss`.
    RestorePointMissing {
        message: String,
    },
    FixStarted {
        issue_id: String,
        title: String,
    },
    /// A multi-phase repair moved to a new sub-step (for example WinSxS
    /// verifying the component store after `StartComponentCleanup` finished).
    FixStep {
        issue_id: String,
        step: String,
    },
    FixOutput {
        issue_id: String,
        line: String,
    },
    FixFinished {
        issue_id: String,
        result: Result<Repaired, String>,
    },
    /// The running repair was stopped because the user cancelled the run.
    /// Emitted instead of [`Self::FixFinished`] so cancellation is never
    /// counted as a repair failure.
    FixCancelled {
        issue_id: String,
    },
    RepairsCancelled {
        fixed_count: usize,
        failed_count: usize,
        remaining: usize,
    },
    AllRepairsCompleted {
        fixed_count: usize,
        failed_count: usize,
    },
}

/// Boxed future returned by a [`PostRepairCleanup`] hook.
pub type CleanupFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Post-repair cleanup seam executed by [`DiagnosticEngine::run_repairs`] after
/// every live repair run — on normal completion, cancellation, and
/// restore-point aborts.
///
/// Inert on every engine constructor so unit tests never touch host Windows
/// services or mounted ISOs. Only live entry points
/// ([`crate::app::RealDesktopHost`] via [`crate::app::DesktopHost::build_engine`]
/// and [`crate::cli::run_headless_command`]) opt in via
/// [`DiagnosticEngine::with_post_repair_cleanup`].
#[derive(Clone)]
pub struct PostRepairCleanup {
    action: Option<Arc<dyn Fn() -> CleanupFuture + Send + Sync>>,
}

impl PostRepairCleanup {
    /// Inert cleanup seam (default): performs zero OS work.
    pub fn inert() -> Self {
        Self { action: None }
    }

    /// Live Windows cleanup: waits for any services stopped by a cancelled
    /// repair to restart and for any mounted Windows ISOs to dismount.
    pub fn real() -> Self {
        Self::custom(|| {
            Box::pin(async {
                tokio::join!(
                    crate::utils::service::started_again(crate::utils::service::START_AGAIN_LIMIT),
                    crate::modules::system_integrity::pending_dismounts(Duration::from_secs(60)),
                );
            })
        })
    }

    /// Custom cleanup hook for tests (zero OS side effects).
    pub fn custom<F>(hook: F) -> Self
    where
        F: Fn() -> CleanupFuture + Send + Sync + 'static,
    {
        Self {
            action: Some(Arc::new(hook)),
        }
    }

    /// Whether this cleanup seam performs work when a live repair run ends.
    pub fn is_live(&self) -> bool {
        self.action.is_some()
    }

    async fn run(&self) {
        if let Some(ref action) = self.action {
            action().await;
        }
    }
}

/// Final outcome category for a single selected issue in a repair run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueRepairDisposition {
    /// Live repair changed the system and settled the issue.
    Fixed { message: String },
    /// Live repair ran and found nothing Windows would remove.
    NothingToRemove { reason: String },
    /// Live repair succeeded and requires a Windows restart to finalize.
    RebootPending { message: String },
    /// Dry-run simulation produced a planned step summary (issue untouched).
    Simulated { message: String },
    /// Repair failed with an error message.
    Failed { error: String },
    /// Repair was cancelled while running (`was_started: true`) or never started
    /// because the run was cancelled earlier (`was_started: false`).
    Cancelled { reason: String, was_started: bool },
    /// Repair was not started because Windows created no restore point.
    SkippedVssMissing { reason: String },
}

/// Authoritative per-issue result produced by [`DiagnosticEngine::run_repairs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRepairOutcome {
    pub issue_id: String,
    pub module_id: String,
    pub title: String,
    pub disposition: IssueRepairDisposition,
    /// Final `is_fixed` value applied to the issue (`false` in dry-run).
    pub is_fixed: bool,
    /// Final `is_reboot_pending` value applied to the issue.
    pub is_reboot_pending: bool,
    /// Final `is_selected` value applied to the issue.
    pub is_selected: bool,
    /// Final `fix_error` value of the engine's own copy of the issue. For
    /// [`IssueRepairDisposition::SkippedVssMissing`] it is a note, not a failed
    /// repair, and [`RepairRunOutcome::apply_to_issues`] leaves it out.
    pub fix_error: Option<String>,
    /// Final `nothing_to_remove` note applied to the issue.
    pub nothing_to_remove: Option<String>,
    /// Elapsed time spent executing this issue's repair step, if it ran.
    pub elapsed: Option<Duration>,
}

impl IssueRepairOutcome {
    fn from_issue(
        issue: &Issue,
        disposition: IssueRepairDisposition,
        elapsed: Option<Duration>,
    ) -> Self {
        Self {
            issue_id: issue.id.clone(),
            module_id: issue.module_id.clone(),
            title: issue.title.clone(),
            disposition,
            is_fixed: issue.is_fixed,
            is_reboot_pending: issue.is_reboot_pending,
            is_selected: issue.is_selected,
            fix_error: issue.fix_error.clone(),
            nothing_to_remove: issue.nothing_to_remove.clone(),
            elapsed,
        }
    }
}

/// Outcome of the pre-repair Windows System Restore (VSS) checkpoint gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VssRunOutcome {
    /// Whether `restore_point.create(...)` was actually invoked.
    pub requested: bool,
    /// Whether restore point creation succeeded (`Some(true)`), failed (`Some(false)`),
    /// or did not complete (`None`).
    pub success: Option<bool>,
    /// True when remaining repairs were aborted because no restore point could be created.
    pub missing_aborted: bool,
    /// Status or failure message reported by VSS or its prerequisite check.
    pub message: Option<String>,
    /// Elapsed time spent creating the restore point, when attempted.
    pub elapsed: Option<Duration>,
}

/// How the overall repair run terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairTermination {
    Completed,
    Cancelled { remaining: usize },
    RestorePointMissing,
}

/// Complete structured outcome returned by [`DiagnosticEngine::run_repairs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRunOutcome {
    pub dry_run: bool,
    pub termination: RepairTermination,
    pub fixed_count: usize,
    /// Total failed/unrepaired count (attempted failures plus unstarted issues
    /// blocked by a missing restore point).
    pub failed_count: usize,
    pub vss: VssRunOutcome,
    /// Per-issue outcomes in execution order (followed by any unstarted selected
    /// issues in their planned phase order).
    pub issues: Vec<IssueRepairOutcome>,
}

impl RepairRunOutcome {
    /// `(fixed_count, failed_count)` summary tuple.
    pub fn counts(&self) -> (usize, usize) {
        (self.fixed_count, self.failed_count)
    }

    /// Whether the repair run terminated due to cancellation.
    pub fn is_cancelled(&self) -> bool {
        matches!(self.termination, RepairTermination::Cancelled { .. })
    }

    /// Number of issues that actually ran and failed (excluding issues never
    /// started because a restore point was missing).
    pub fn attempted_failed_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|item| matches!(item.disposition, IssueRepairDisposition::Failed { .. }))
            .count()
    }

    /// Apply the authoritative final per-issue repair state to `target`.
    ///
    /// Dry-run outcomes leave `target` completely untouched. A repair that was
    /// never started for want of a restore point has not failed, so it keeps
    /// the `fix_error` it had.
    pub fn apply_to_issues(&self, target: &mut [Issue]) {
        if self.dry_run {
            return;
        }
        for outcome in &self.issues {
            if let Some(issue) = target.iter_mut().find(|i| i.id == outcome.issue_id) {
                issue.is_fixed = outcome.is_fixed;
                issue.is_reboot_pending = outcome.is_reboot_pending;
                issue.is_selected = outcome.is_selected;
                if !matches!(
                    outcome.disposition,
                    IssueRepairDisposition::SkippedVssMissing { .. }
                ) {
                    issue.fix_error = outcome.fix_error.clone();
                }
                issue.nothing_to_remove = outcome.nothing_to_remove.clone();
            }
        }
    }
}

/// How a repair run should behave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairOptions {
    /// Create a VSS restore point before touching anything, and repair
    /// nothing when Windows creates none.
    pub create_vss: bool,
    /// Report what each fix *would* do without executing it.
    pub dry_run: bool,
    /// Output detailed debug logs during repairs.
    pub verbose_logging: bool,
}

impl RepairOptions {
    pub fn from_config(config: &AppConfig, dry_run: bool) -> Self {
        Self {
            create_vss: config.create_vss_before_repair,
            dry_run,
            verbose_logging: config.verbose_logging,
        }
    }
}

impl Default for RepairOptions {
    fn default() -> Self {
        Self {
            create_vss: true,
            dry_run: false,
            verbose_logging: false,
        }
    }
}

/// Verbose tracing for the repair loop itself.
///
/// The modules trace through [`crate::utils::debug_log::DebugTrace`], which
/// writes into their own progress channel. The engine sits one level above that
/// and owns the repair event channel instead, so it renders the same line
/// format into [`RepairEvent::FixOutput`].
struct RepairTrace<'a> {
    event_tx: &'a Sender<RepairEvent>,
    issue_id: String,
    enabled: bool,
}

impl<'a> RepairTrace<'a> {
    fn new(event_tx: &'a Sender<RepairEvent>, issue_id: impl Into<String>, enabled: bool) -> Self {
        Self {
            event_tx,
            issue_id: issue_id.into(),
            enabled,
        }
    }

    async fn send(&self, line: String) {
        let _ = self
            .event_tx
            .send(RepairEvent::FixOutput {
                issue_id: self.issue_id.clone(),
                line,
            })
            .await;
    }

    async fn emit(&self, tag: DebugTag, message: impl AsRef<str>) {
        if !self.enabled {
            return;
        }
        self.send(render_debug_line(tag, message.as_ref())).await;
    }

    async fn section(&self, title: &str) {
        self.emit(DebugTag::Step, format!("--- {} ---", title))
            .await;
    }

    async fn kv(&self, key: &str, value: impl AsRef<str>) {
        if !self.enabled {
            return;
        }
        self.send(render_debug_kv(key, value.as_ref())).await;
    }

    async fn data(&self, message: impl AsRef<str>) {
        self.emit(DebugTag::Data, message).await;
    }

    async fn warn(&self, message: impl AsRef<str>) {
        self.emit(DebugTag::Warn, message).await;
    }

    async fn hint(&self, message: impl AsRef<str>) {
        self.emit(DebugTag::Hint, message).await;
    }

    async fn time(&self, message: impl AsRef<str>) {
        self.emit(DebugTag::Time, message).await;
    }

    /// Spell out a failed repair: the message, and what it means if the failure
    /// came from Windows refusing to start the tool rather than from the tool.
    async fn explain_failure(&self, error: &str) {
        if !self.enabled {
            return;
        }
        self.warn(format!("repair reported: {}", error)).await;

        if error.trim().is_empty() || error.trim().ends_with(':') {
            self.hint(
                "the failure message is empty - the underlying command discarded its own error text before WinMedic could read it",
            )
            .await;
        }

        if let Some(code) = extract_os_error_code(error) {
            match describe_os_error(code) {
                Some(desc) => {
                    if !error.contains(desc.name) {
                        self.hint(format!(
                            "os error {} is {}: {}",
                            code, desc.name, desc.meaning
                        ))
                        .await;
                    }
                    for cause in desc.likely_causes {
                        self.hint(format!("  possible cause: {}", cause)).await;
                    }
                }
                None => {
                    self.hint(format!("os error {} has no stored explanation", code))
                        .await;
                }
            }
        }
    }
}

/// Selects a subset of registered diagnostic modules by canonical module ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleFilter {
    /// Run only the listed module IDs (in engine registration order).
    Only(Vec<String>),
    /// Run every registered module except the listed module IDs.
    Skip(Vec<String>),
}

impl ModuleFilter {
    /// Parse a comma-separated module ID list, trimming whitespace, ignoring
    /// empty items, and deduplicating ASCII case-insensitively while
    /// preserving the caller's spelling and first-seen order.
    pub fn parse_id_list(raw: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut ids = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                ids.push(trimmed.to_string());
            }
        }
        ids
    }
}

/// Validation failure when resolving a [`ModuleFilter`] against an engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleFilterError {
    /// The flag was passed, but contained no module IDs after trimming empty items.
    Empty {
        flag: &'static str,
        valid_ids: Vec<&'static str>,
    },
    /// One or more module IDs are not registered on the engine.
    Unknown {
        unknown_ids: Vec<String>,
        valid_ids: Vec<&'static str>,
    },
    /// `--skip` excluded every registered module, leaving nothing to scan.
    AllExcluded { valid_ids: Vec<&'static str> },
}

impl std::fmt::Display for ModuleFilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty { flag, valid_ids } => write!(
                f,
                "{flag} requires at least one module ID. Valid module IDs: {}",
                valid_ids.join(", ")
            ),
            Self::Unknown {
                unknown_ids,
                valid_ids,
            } => write!(
                f,
                "Unknown module ID(s): {}. Valid module IDs: {}",
                unknown_ids.join(", "),
                valid_ids.join(", ")
            ),
            Self::AllExcluded { valid_ids } => write!(
                f,
                "--skip excluded all modules; nothing left to run. Valid module IDs: {}",
                valid_ids.join(", ")
            ),
        }
    }
}

impl std::error::Error for ModuleFilterError {}

pub struct DiagnosticEngine {
    modules: Vec<Arc<dyn DiagnosticModule>>,
    /// Where scans and repairs are recorded. Inert on every constructor for
    /// the same reason as `restore_point`; the entry points opt in through
    /// [`DiagnosticEngine::with_audit_log`].
    audit_logger: AuditLogger,
    pub verbose_logging: bool,
    /// Where the pre-repair restore point comes from.
    ///
    /// Inert on every constructor, so an engine built anywhere — a test, a
    /// benchmark, a future tool — cannot run `Checkpoint-Computer` on the
    /// machine it happens to be running on. The entry points opt in through
    /// [`DiagnosticEngine::with_restore_points`].
    restore_point: RestorePointService,
    /// Post-repair cleanup hook (restarting stopped services and dismounting
    /// mounted ISOs) run deterministically at the end of every live repair run.
    /// Inert on every constructor; live entry points opt in via
    /// [`DiagnosticEngine::with_post_repair_cleanup`].
    post_repair_cleanup: PostRepairCleanup,
}

impl DiagnosticEngine {
    pub fn new(config: &AppConfig) -> Self {
        Self::from_modules(
            get_all_modules(&ModuleConfig::from(config)),
            config.verbose_logging,
        )
    }

    pub fn with_runner(config: &AppConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::from_modules(
            get_all_modules_with_runner(&ModuleConfig::from(config), runner),
            config.verbose_logging,
        )
    }

    fn from_modules(modules: Vec<Arc<dyn DiagnosticModule>>, verbose_logging: bool) -> Self {
        Self {
            modules,
            audit_logger: AuditLogger::inert(),
            verbose_logging,
            restore_point: RestorePointService::inert(),
            post_repair_cleanup: PostRepairCleanup::inert(),
        }
    }

    /// Choose where `run_repairs` gets its restore point from.
    ///
    /// Only the two entry points that repair a real machine pass
    /// [`RestorePointService::real`] here — the desktop front end (through
    /// [`crate::app::RealDesktopHost`]) and the headless CLI.
    pub fn with_restore_points(mut self, service: RestorePointService) -> Self {
        self.restore_point = service;
        self
    }

    /// Whether a repair run on this engine would really ask Windows for a
    /// checkpoint.
    pub fn creates_real_restore_points(&self) -> bool {
        self.restore_point.is_live()
    }

    /// Choose where scans and repairs are recorded.
    ///
    /// Only the entry points that work on a real machine pass
    /// [`AuditLogger::real`] here, the same two as for restore points.
    pub fn with_audit_log(mut self, logger: AuditLogger) -> Self {
        self.audit_logger = logger;
        self
    }

    /// Whether scans and repairs on this engine are recorded anywhere.
    pub fn records_audit_log(&self) -> bool {
        self.audit_logger.is_live()
    }

    /// Configure the post-repair cleanup seam run after live repair runs.
    ///
    /// Only the live entry points pass [`PostRepairCleanup::real`]; tests keep
    /// the inert default or inject [`PostRepairCleanup::custom`].
    pub fn with_post_repair_cleanup(mut self, cleanup: PostRepairCleanup) -> Self {
        self.post_repair_cleanup = cleanup;
        self
    }

    /// Whether this engine runs a post-repair cleanup hook after live repairs.
    pub fn runs_post_repair_cleanup(&self) -> bool {
        self.post_repair_cleanup.is_live()
    }

    /// Build an engine over an explicit module list.
    ///
    /// Lets a caller substitute modules that are pointed somewhere other than
    /// the live system — which is how tests exercise `run_repairs` end to end
    /// without the file-deleting fixes reaching the real machine.
    pub fn with_modules(modules: Vec<Arc<dyn DiagnosticModule>>) -> Self {
        Self::from_modules(modules, false)
    }

    pub fn modules(&self) -> &[Arc<dyn DiagnosticModule>] {
        &self.modules
    }

    /// Resolve `filter` against the modules registered on this engine using
    /// ASCII case-insensitive ID matching, preserving registration order.
    pub fn filter_modules(
        &self,
        filter: &ModuleFilter,
    ) -> Result<Vec<Arc<dyn DiagnosticModule>>, ModuleFilterError> {
        let mut valid_ids: Vec<&'static str> = self.modules.iter().map(|m| m.id()).collect();
        valid_ids.sort_unstable();
        valid_ids.dedup();

        let (flag, requested, is_only) = match filter {
            ModuleFilter::Only(ids) => ("--only", ids.as_slice(), true),
            ModuleFilter::Skip(ids) => ("--skip", ids.as_slice(), false),
        };

        if requested.is_empty() {
            return Err(ModuleFilterError::Empty { flag, valid_ids });
        }

        let unknown_ids: Vec<String> = requested
            .iter()
            .filter(|id| !valid_ids.iter().any(|valid| valid.eq_ignore_ascii_case(id)))
            .cloned()
            .collect();
        if !unknown_ids.is_empty() {
            return Err(ModuleFilterError::Unknown {
                unknown_ids,
                valid_ids,
            });
        }

        let selected: Vec<Arc<dyn DiagnosticModule>> = self
            .modules
            .iter()
            .filter(|module| {
                let matched = requested
                    .iter()
                    .any(|id| module.id().eq_ignore_ascii_case(id));
                if is_only { matched } else { !matched }
            })
            .cloned()
            .collect();

        if selected.is_empty() {
            return Err(ModuleFilterError::AllExcluded { valid_ids });
        }

        Ok(selected)
    }

    /// Calculate the 0..=100 health score from open (unfixed) issues.
    pub fn calculate_health_score(issues: &[Issue]) -> u8 {
        let mut score: i32 = 100;
        for issue in issues {
            if !issue.is_fixed {
                match issue.severity {
                    Severity::Critical => score -= 25,
                    Severity::Warning => score -= 10,
                    Severity::Info => score -= 2,
                }
            }
        }
        score.clamp(0, 100) as u8
    }

    /// Run full diagnostic scan across all modules concurrently.
    ///
    /// Modules are executed in parallel via a Tokio `JoinSet`. Cancelling
    /// `cancel` aborts the running tasks and drops the active module futures,
    /// which in turn drops child process handles — `kill_on_drop` then
    /// terminates long-running tools such as DISM or SFC. Issues collected by
    /// already finished modules are kept and returned.
    pub async fn run_scan(
        &self,
        event_tx: Sender<ScanEvent>,
        cancel: CancellationToken,
    ) -> Vec<Issue> {
        self.run_scan_modules(&self.modules, event_tx, cancel).await
    }

    /// Run a diagnostic scan filtered by [`ModuleFilter`], keeping this
    /// engine's audit logger, verbose setting, and restore point service.
    pub async fn run_scan_filtered(
        &self,
        filter: &ModuleFilter,
        event_tx: Sender<ScanEvent>,
        cancel: CancellationToken,
    ) -> Result<Vec<Issue>, ModuleFilterError> {
        let selected = self.filter_modules(filter)?;
        Ok(self.run_scan_modules(&selected, event_tx, cancel).await)
    }

    /// Run a diagnostic scan across an explicit slice of modules concurrently.
    pub async fn run_scan_modules(
        &self,
        modules: &[Arc<dyn DiagnosticModule>],
        event_tx: Sender<ScanEvent>,
        cancel: CancellationToken,
    ) -> Vec<Issue> {
        let mut all_issues = Vec::new();
        let total_modules = modules.len();

        if cancel.is_cancelled() {
            let _ = event_tx
                .send(ScanEvent::ScanCancelled {
                    completed_modules: 0,
                    total_modules,
                })
                .await;
            return all_issues;
        }

        if self.verbose_logging {
            let _ = event_tx
                .send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
                    module_id: "engine".to_string(),
                    progress_percent: 0,
                    current_step: "Verbose diagnostic mode enabled".to_string(),
                    log_message: Some(render_debug_line(
                        DebugTag::Step,
                        &format!("--- scan run: {} modules in parallel ---", total_modules),
                    )),
                }))
                .await;
        }

        // What a crash log names when a check panics: the check, and the step
        // its progress last named.
        let running: HashMap<String, Running> = modules
            .iter()
            .map(|m| {
                (
                    m.id().to_string(),
                    Running::new(format!("check '{}'", m.id())),
                )
            })
            .collect();
        let finished_modules = Arc::new(Mutex::new(HashSet::<String>::new()));
        let (prog_tx, flush_tx, forward_handle) = spawn_scan_progress_forwarder(
            running.clone(),
            Arc::clone(&finished_modules),
            event_tx.clone(),
            total_modules,
        );

        let mut set = JoinSet::new();
        // A module that panics leaves no result to name it by, only its task.
        let mut module_of_task = HashMap::new();
        for module in modules {
            let mod_id = module.id().to_string();
            let mod_name = module.name().to_string();
            let module = Arc::clone(module);
            let p_tx = prog_tx.clone();
            let verbose = self.verbose_logging;

            let _ = event_tx
                .send(ScanEvent::ModuleStarted(mod_id.clone()))
                .await;

            let named = (mod_id.clone(), mod_name.clone());
            let check = running
                .get(&mod_id)
                .cloned()
                .unwrap_or_else(|| Running::new(format!("check '{mod_id}'")));
            let task = set.spawn(check.scope(async move {
                if verbose {
                    let _ = p_tx
                        .send(ModuleProgress {
                            module_id: mod_id.clone(),
                            progress_percent: 0,
                            current_step: format!("Starting {} check", mod_name),
                            log_message: Some(render_debug_line(
                                DebugTag::Step,
                                &format!("module '{}' ({}) spawned", mod_name, mod_id),
                            )),
                        })
                        .await;
                }
                let module_started = Instant::now();
                let result = module
                    .scan(Some(p_tx))
                    .await
                    .map(|issues| (issues, module.not_checked()));
                ScanTaskOutput {
                    mod_id,
                    mod_name,
                    result,
                    elapsed: module_started.elapsed(),
                }
            }));
            module_of_task.insert(task.id(), named);
        }
        // Drop the extra sender reference so prog_rx closes once all module tasks complete
        drop(prog_tx);

        let mut completed_modules = 0;

        while !set.is_empty() {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    set.shutdown().await;
                    drop(flush_tx);
                    drain_forward_handle(forward_handle, PROGRESS_DRAIN_LIMIT).await;
                    let target = if modules.len() == self.modules.len() {
                        "all"
                    } else {
                        "filtered"
                    };
                    self.audit_logger.log(
                        "SCAN",
                        target,
                        "System diagnostics",
                        "WARNING",
                        &format!(
                            "Scan cancelled by the user after {}/{} modules.",
                            completed_modules, total_modules
                        ),
                    );
                    let _ = event_tx
                        .send(ScanEvent::ScanCancelled {
                            completed_modules,
                            total_modules,
                        })
                        .await;
                    return all_issues;
                }
                res = set.join_next() => {
                    let Some(join_result) = res else { break };
                    completed_modules += 1;
                    // Flush any progress updates already queued in `prog_rx`
                    // before emitting `ModuleFinished` / `ModuleFailed` so
                    // late progress events cannot arrive after completion.
                    let (ack_tx, ack_rx) = oneshot::channel();
                    if flush_tx.send(ack_tx).await.is_ok() {
                        let _ = tokio::time::timeout(SCAN_FLUSH_LIMIT, ack_rx).await;
                    }
                    self.handle_scan_join_result(
                        join_result,
                        &mut module_of_task,
                        &finished_modules,
                        &event_tx,
                        &mut all_issues,
                    )
                    .await;
                }
            }
        }

        drop(flush_tx);
        drain_forward_handle(forward_handle, PROGRESS_DRAIN_LIMIT).await;

        let total = all_issues.len();
        let health = Self::calculate_health_score(&all_issues);
        let _ = event_tx
            .send(ScanEvent::ScanCompleted {
                total_issues: total,
                health_score: health,
            })
            .await;

        all_issues
    }

    async fn handle_scan_join_result(
        &self,
        join_result: Result<ScanTaskOutput, tokio::task::JoinError>,
        module_of_task: &mut HashMap<tokio::task::Id, (String, String)>,
        finished_modules: &Mutex<HashSet<String>>,
        event_tx: &Sender<ScanEvent>,
        all_issues: &mut Vec<Issue>,
    ) {
        match join_result {
            Ok(output) => {
                if let Ok(mut done) = finished_modules.lock() {
                    done.insert(output.mod_id.clone());
                }
                match output.result {
                    Ok(scan_ok) => {
                        let issues = self
                            .record_module_finished(
                                event_tx,
                                &output.mod_id,
                                &output.mod_name,
                                scan_ok,
                                output.elapsed,
                            )
                            .await;
                        all_issues.extend(issues);
                    }
                    Err(err) => {
                        self.record_module_failed(
                            event_tx,
                            &output.mod_id,
                            &output.mod_name,
                            err,
                            Some(output.elapsed),
                        )
                        .await;
                    }
                }
            }
            Err(join_err) => {
                // A check that panicked; the release build unwinds
                // too (#224). The module's findings are missing
                // just as when its check is refused, so it is
                // reported the same way: logged here, it left the
                // run looking complete.
                let Some((mod_id, mod_name)) = module_of_task.remove(&join_err.id()) else {
                    eprintln!("Scan task was aborted or failed: {}", join_err);
                    return;
                };
                if let Ok(mut done) = finished_modules.lock() {
                    done.insert(mod_id.clone());
                }
                let err = format!("The check stopped unexpectedly: {}", join_err);
                self.record_module_failed(event_tx, &mod_id, &mod_name, err, None)
                    .await;
            }
        }
    }

    async fn record_module_finished(
        &self,
        event_tx: &Sender<ScanEvent>,
        mod_id: &str,
        mod_name: &str,
        (issues, not_checked): (Vec<Issue>, Vec<String>),
        elapsed: Duration,
    ) -> Vec<Issue> {
        if self.verbose_logging {
            let (crit, warn, info) = Severity::counts(&issues);
            let _ = event_tx
                .send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
                    module_id: mod_id.to_string(),
                    progress_percent: 100,
                    current_step: "Module finished".to_string(),
                    log_message: Some(render_debug_line(
                        DebugTag::Exit,
                        &format!(
                            "module '{}' finished: {} findings (critical {}, warning {}, info {})",
                            mod_id,
                            issues.len(),
                            crit,
                            warn,
                            info
                        ),
                    )),
                }))
                .await;
        }

        let not_checked_count = not_checked.len();
        let _ = event_tx
            .send(ScanEvent::ModuleFinished {
                module_id: mod_id.to_string(),
                issues: issues.clone(),
                not_checked,
            })
            .await;

        let summary = if not_checked_count > 0 {
            format!(
                "Scan completed with {} issues detected ({} part(s) not checked).",
                issues.len(),
                not_checked_count
            )
        } else {
            format!("Scan completed with {} issues detected.", issues.len())
        };
        self.audit_logger
            .log_timed("SCAN", mod_id, mod_name, "SUCCESS", &summary, elapsed);

        issues
    }

    async fn record_module_failed(
        &self,
        event_tx: &Sender<ScanEvent>,
        mod_id: &str,
        mod_name: &str,
        err: String,
        elapsed: Option<Duration>,
    ) {
        if self.verbose_logging && elapsed.is_some() {
            let mut lines = vec![render_debug_line(
                DebugTag::Warn,
                &format!("module '{}' aborted: {}", mod_id, err),
            )];
            if let Some(code) = extract_os_error_code(&err)
                && let Some(desc) = describe_os_error(code)
            {
                lines.push(render_debug_line(
                    DebugTag::Hint,
                    &format!("{} - {}", desc.name, desc.meaning),
                ));
            }
            for line in lines {
                let _ = event_tx
                    .send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
                        module_id: mod_id.to_string(),
                        progress_percent: 100,
                        current_step: "Module failed".to_string(),
                        log_message: Some(line),
                    }))
                    .await;
            }
        }

        let _ = event_tx
            .send(ScanEvent::ModuleFailed {
                module_id: mod_id.to_string(),
                error: err.clone(),
            })
            .await;

        let details = format!("Scan error: {}", err);
        match elapsed {
            Some(elapsed) => {
                self.audit_logger
                    .log_timed("SCAN", mod_id, mod_name, "FAILED", &details, elapsed);
            }
            None => {
                self.audit_logger
                    .log("SCAN", mod_id, mod_name, "FAILED", &details);
            }
        }
    }

    /// Execute (or simulate) repairs for the selected issues in deterministic
    /// dependency-phase order, returning the complete structured outcome.
    ///
    /// Live runs always execute the configured [`PostRepairCleanup`] seam
    /// before emitting the terminal [`RepairEvent`] and returning — covering
    /// normal completion, cancellation, and restore-point aborts identically.
    pub async fn run_repairs(
        &self,
        issues: &mut [Issue],
        options: RepairOptions,
        event_tx: Sender<RepairEvent>,
        cancel: CancellationToken,
    ) -> RepairRunOutcome {
        let outcome = self
            .run_repairs_inner(issues, options, &event_tx, cancel)
            .await;
        if !options.dry_run {
            self.post_repair_cleanup.run().await;
        }
        self.emit_terminal_repair_event(&event_tx, &outcome).await;
        outcome
    }

    async fn emit_terminal_repair_event(
        &self,
        event_tx: &Sender<RepairEvent>,
        outcome: &RepairRunOutcome,
    ) {
        let event = match outcome.termination {
            RepairTermination::Completed => RepairEvent::AllRepairsCompleted {
                fixed_count: outcome.fixed_count,
                failed_count: outcome.failed_count,
            },
            RepairTermination::Cancelled { remaining } => RepairEvent::RepairsCancelled {
                fixed_count: outcome.fixed_count,
                failed_count: outcome.failed_count,
                remaining,
            },
            RepairTermination::RestorePointMissing => RepairEvent::RestorePointMissing {
                message: outcome.vss.message.clone().unwrap_or_default(),
            },
        };
        let _ = event_tx.send(event).await;
    }

    async fn run_repairs_inner(
        &self,
        issues: &mut [Issue],
        options: RepairOptions,
        event_tx: &Sender<RepairEvent>,
        cancel: CancellationToken,
    ) -> RepairRunOutcome {
        let mut order = repair_order(issues);
        let pending = order.len();

        let run_trace = RepairTrace::new(event_tx, "engine", options.verbose_logging);
        let mut run = RepairRun::new(self, options, event_tx, &cancel, pending);
        run.log_repair_env(&run_trace).await;

        if options.dry_run {
            let _ = event_tx
                .send(RepairEvent::DryRunStarted {
                    issue_count: pending,
                })
                .await;
            self.audit_logger.log(
                "DRYRUN",
                "engine",
                "Repair simulation",
                "INFO",
                &format!(
                    "Simulation started for {} selected issues. Nothing was changed.",
                    pending
                ),
            );
        } else if pending == 0 {
            // The restore point comes before the first repair, and there is
            // none. `--auto-fix` on a PC with nothing ticked switched System
            // Protection on and created a point on every run, pushing older
            // ones out, and reported "Nothing was repaired" when Windows
            // created none (#264).
            run_trace
                .hint("nothing is selected, so no restore point is created")
                .await;
        } else if options.create_vss {
            match run
                .prepare_vss_and_restore_point(issues, order, &run_trace)
                .await
            {
                Ok((next_run, remaining_order)) => {
                    run = next_run;
                    order = remaining_order;
                }
                Err(early_outcome) => return early_outcome,
            }
        }

        match run
            .run_batch(issues, &order, &[], |processed, remaining| {
                format!("Cancelled after {processed} repairs ({remaining} still open).")
            })
            .await
        {
            Ok((run, _)) => run.into_completed(),
            Err(cancelled) => cancelled,
        }
    }

    async fn execute_single_repair(
        &self,
        issue: &mut Issue,
        processed: usize,
        pending: usize,
        options: RepairOptions,
        event_tx: &Sender<RepairEvent>,
        cancel: &CancellationToken,
    ) -> (SingleRepairOutcome, IssueRepairOutcome) {
        let _ = event_tx
            .send(RepairEvent::FixStarted {
                issue_id: issue.id.clone(),
                title: issue.title.clone(),
            })
            .await;

        let trace = RepairTrace::new(event_tx, issue.id.clone(), options.verbose_logging);
        trace
            .section(&format!("fix {} ({}/{})", issue.id, processed, pending))
            .await;
        trace.kv("module", &issue.module_id).await;
        trace
            .kv("phase", issue.effective_repair_phase().label())
            .await;
        trace.kv("category", &issue.category).await;
        trace
            .kv(
                "severity / risk",
                format!("{:?} / {:?}", issue.severity, issue.risk_score),
            )
            .await;
        trace.kv("detected", &issue.technical_details).await;
        trace.kv("planned action", &issue.recommended_fix).await;
        for (idx, step) in issue.fix_steps.iter().enumerate() {
            trace.data(format!("  step {}: {}", idx + 1, step)).await;
        }
        if issue.fix_steps.is_empty() {
            trace
                .data("  (the module records no individual steps)")
                .await;
        }

        if options.dry_run {
            let message = self.simulate_fix(issue, event_tx).await;
            let outcome = IssueRepairOutcome::from_issue(
                issue,
                IssueRepairDisposition::Simulated { message },
                None,
            );
            return (SingleRepairOutcome::Fixed, outcome);
        }

        let mod_opt = self.modules.iter().find(|m| m.id() == issue.module_id);
        let Some(module) = mod_opt else {
            let err_msg = "Module not found".to_string();
            let err_result = Err(err_msg.clone());
            issue.record_repair(&err_result);
            self.audit_logger
                .log("FIX", &issue.module_id, &issue.title, "FAILED", &err_msg);
            let _ = event_tx
                .send(RepairEvent::FixFinished {
                    issue_id: issue.id.clone(),
                    result: err_result,
                })
                .await;
            let outcome = IssueRepairOutcome::from_issue(
                issue,
                IssueRepairDisposition::Failed {
                    error: err_msg.clone(),
                },
                Some(Duration::ZERO),
            );
            return (SingleRepairOutcome::Failed(err_msg), outcome);
        };

        let (prog_tx, mut prog_rx) = channel::<FixProgress>(50);
        let evt_tx_clone = event_tx.clone();
        let issue_id_clone = issue.id.clone();
        // What a crash log names when the repair panics: the repair, and
        // the line of its output it got to.
        let running = Running::new(format!("repair '{}' of {}", issue.id, issue.module_id));
        let steps = running.clone();

        let forward_handle = tokio::spawn(async move {
            while let Some(prog) = prog_rx.recv().await {
                if !prog.step_description.is_empty() {
                    steps.set_step(&prog.step_description);
                    let _ = evt_tx_clone
                        .send(RepairEvent::FixStep {
                            issue_id: issue_id_clone.clone(),
                            step: prog.step_description,
                        })
                        .await;
                }
                if let Some(line) = prog.console_line {
                    steps.set_step(&line);
                    let _ = evt_tx_clone
                        .send(RepairEvent::FixOutput {
                            issue_id: issue_id_clone.clone(),
                            line,
                        })
                        .await;
                }
            }
        });

        if !self
            .audit_logger
            .log_started("FIX", &issue.module_id, &issue.title)
        {
            let _ = event_tx
                .send(RepairEvent::FixOutput {
                    issue_id: issue.id.clone(),
                    line: "[WARNING] The audit log could not be written, so this repair may be missing from it.".to_string(),
                })
                .await;
        }

        let fix_started = Instant::now();
        // In a task of its own, so that a repair that panics is reported
        // as failed, as a check that panics is, and the run goes on to the
        // next one (#224). The module receives the cancellation token via
        // `repair_cancellable` so a repair that already completed its main
        // work (such as WinSxS during post-cleanup verification) can stop
        // its verification tool and still report success.
        let repair = {
            let module = Arc::clone(module);
            let issue_id = issue.id.clone();
            let cancel_for_task = cancel.clone();
            tokio::spawn(running.scope(async move {
                module
                    .repair_cancellable(&issue_id, Some(prog_tx), cancel_for_task)
                    .await
            }))
        };
        let outcome = match repair.await {
            Ok(outcome) => outcome,
            Err(panicked) => Some(Err(format!("The repair stopped unexpectedly: {panicked}"))),
        };

        drain_forward_handle(forward_handle, PROGRESS_DRAIN_LIMIT).await;

        let fix_elapsed = fix_started.elapsed();
        trace
            .time(format!("fix returned after {:.2?}", fix_elapsed))
            .await;

        let Some(result) = outcome else {
            let reason = "Repair cancelled by the user.".to_string();
            issue.is_fixed = false;
            issue.is_reboot_pending = false;
            issue.fix_error = Some(reason.clone());
            let _ = event_tx
                .send(RepairEvent::FixCancelled {
                    issue_id: issue.id.clone(),
                })
                .await;
            self.audit_logger.log_timed(
                "FIX",
                &issue.module_id,
                &issue.title,
                "WARNING",
                &reason,
                fix_elapsed,
            );
            let issue_outcome = IssueRepairOutcome::from_issue(
                issue,
                IssueRepairDisposition::Cancelled {
                    reason,
                    was_started: true,
                },
                Some(fix_elapsed),
            );
            return (SingleRepairOutcome::Cancelled, issue_outcome);
        };

        issue.record_repair(&result);
        // A repair that found nothing to remove counts as done: nothing
        // failed, and the finding is settled.
        let (status, details, outcome_kind, disposition) = match &result {
            Ok(Repaired::NothingToRemove(why)) => (
                "SUCCESS",
                Repaired::NothingToRemove(why.clone()).message(),
                SingleRepairOutcome::Fixed,
                IssueRepairDisposition::NothingToRemove {
                    reason: why.clone(),
                },
            ),
            Ok(Repaired::Changed(msg)) if issue.is_reboot_pending => (
                "SUCCESS",
                msg.clone(),
                SingleRepairOutcome::Fixed,
                IssueRepairDisposition::RebootPending {
                    message: msg.clone(),
                },
            ),
            Ok(Repaired::Changed(msg)) => (
                "SUCCESS",
                msg.clone(),
                SingleRepairOutcome::Fixed,
                IssueRepairDisposition::Fixed {
                    message: msg.clone(),
                },
            ),
            Err(err) => {
                trace.explain_failure(err).await;
                (
                    "FAILED",
                    err.clone(),
                    SingleRepairOutcome::Failed(err.clone()),
                    IssueRepairDisposition::Failed { error: err.clone() },
                )
            }
        };

        let issue_outcome = IssueRepairOutcome::from_issue(issue, disposition, Some(fix_elapsed));

        let _ = event_tx
            .send(RepairEvent::FixFinished {
                issue_id: issue.id.clone(),
                result,
            })
            .await;

        self.audit_logger.log_timed(
            "FIX",
            &issue.module_id,
            &issue.title,
            status,
            &details,
            fix_elapsed,
        );

        (outcome_kind, issue_outcome)
    }

    /// Report the planned steps for `issue` without touching the system.
    ///
    /// Deliberately leaves `is_fixed` untouched so a simulation never makes the
    /// health score look better than the machine actually is.
    async fn simulate_fix(&self, issue: &Issue, event_tx: &Sender<RepairEvent>) -> String {
        let emit = |line: String| async {
            let _ = event_tx
                .send(RepairEvent::FixOutput {
                    issue_id: issue.id.clone(),
                    line,
                })
                .await;
        };

        emit(format!("[SIMULATION] Planned: {}", issue.recommended_fix)).await;
        for (idx, step) in issue.fix_steps.iter().enumerate() {
            emit(format!("[SIMULATION]   {}. {}", idx + 1, step)).await;
        }
        if issue.fix_steps.is_empty() {
            emit("[SIMULATION]   (no individual steps recorded)".to_string()).await;
        }

        let message = simulation_summary(&issue.fix_steps);

        let _ = event_tx
            .send(RepairEvent::FixFinished {
                issue_id: issue.id.clone(),
                result: Ok(Repaired::Changed(message.clone())),
            })
            .await;

        self.audit_logger
            .log("DRYRUN", &issue.module_id, &issue.title, "INFO", &message);

        message
    }
}

struct RepairRun<'a> {
    engine: &'a DiagnosticEngine,
    options: RepairOptions,
    event_tx: &'a Sender<RepairEvent>,
    cancel: &'a CancellationToken,
    pending: usize,
    fixed_count: usize,
    failed_count: usize,
    processed: usize,
    vss: VssRunOutcome,
    outcomes: Vec<IssueRepairOutcome>,
}

impl<'a> RepairRun<'a> {
    fn new(
        engine: &'a DiagnosticEngine,
        options: RepairOptions,
        event_tx: &'a Sender<RepairEvent>,
        cancel: &'a CancellationToken,
        pending: usize,
    ) -> Self {
        Self {
            engine,
            options,
            event_tx,
            cancel,
            pending,
            fixed_count: 0,
            failed_count: 0,
            processed: 0,
            vss: VssRunOutcome::default(),
            outcomes: Vec::with_capacity(pending),
        }
    }

    async fn log_repair_env(&self, run_trace: &RepairTrace<'_>) {
        run_trace.section("repair run environment").await;
        run_trace.kv("winmedic", env!("CARGO_PKG_VERSION")).await;
        run_trace.kv("architecture", std::env::consts::ARCH).await;
        run_trace
            .kv(
                "mode",
                if self.options.dry_run {
                    "simulation"
                } else {
                    "live repair"
                },
            )
            .await;
        run_trace
            .kv(
                "restore point",
                match (
                    self.options.create_vss && !self.options.dry_run,
                    self.engine.restore_point.is_live(),
                ) {
                    (true, true) => "requested before the first repair",
                    (true, false) => "engine has no restore point service - none will be created",
                    (false, _) => "skipped",
                },
            )
            .await;
        run_trace
            .kv("selected repairs", self.pending.to_string())
            .await;
    }

    fn into_completed(self) -> RepairRunOutcome {
        RepairRunOutcome {
            dry_run: self.options.dry_run,
            termination: RepairTermination::Completed,
            fixed_count: self.fixed_count,
            failed_count: self.failed_count,
            vss: self.vss,
            issues: self.outcomes,
        }
    }

    fn into_cancelled(
        mut self,
        issues: &[Issue],
        remaining_slices: &[&[usize]],
    ) -> RepairRunOutcome {
        for slice in remaining_slices {
            push_unstarted_cancelled(&mut self.outcomes, issues, slice);
        }
        RepairRunOutcome {
            dry_run: self.options.dry_run,
            termination: RepairTermination::Cancelled {
                remaining: self.pending.saturating_sub(self.processed),
            },
            fixed_count: self.fixed_count,
            failed_count: self.failed_count,
            vss: self.vss,
            issues: self.outcomes,
        }
    }

    fn into_cancelled_with_audit(
        self,
        issues: &[Issue],
        remaining_slices: &[&[usize]],
        audit_details: &str,
    ) -> RepairRunOutcome {
        self.engine
            .audit_logger
            .log("FIX", "engine", "Repair run", "WARNING", audit_details);
        self.into_cancelled(issues, remaining_slices)
    }

    fn abort_vss_missing(
        mut self,
        issues: &mut [Issue],
        unstarted_order: &[usize],
        note: &str,
        audit_details: &str,
    ) -> RepairRunOutcome {
        for &idx in unstarted_order {
            issues[idx].fix_error = Some(note.to_string());
            self.outcomes.push(IssueRepairOutcome::from_issue(
                &issues[idx],
                IssueRepairDisposition::SkippedVssMissing {
                    reason: note.to_string(),
                },
                None,
            ));
        }
        self.engine
            .audit_logger
            .log("FIX", "engine", "Repair run", "WARNING", audit_details);
        self.vss.missing_aborted = true;
        RepairRunOutcome {
            dry_run: false,
            termination: RepairTermination::RestorePointMissing,
            fixed_count: self.fixed_count,
            failed_count: self.failed_count + unstarted_order.len(),
            vss: self.vss,
            issues: self.outcomes,
        }
    }

    /// Execute `batch` of selected issue indices in order, recording `trailing`
    /// indices as unstarted if cancelled mid-batch.
    ///
    /// Pre-step cancellation emits a run-level `"Repair run"` audit entry via
    /// `cancel_audit`. Mid-step [`SingleRepairOutcome::Cancelled`]
    /// intentionally skips that duplicate audit entry because
    /// `execute_single_repair` already logged the cancelled issue.
    async fn run_batch(
        mut self,
        issues: &mut [Issue],
        batch: &[usize],
        trailing: &[usize],
        cancel_audit: impl Fn(usize, usize) -> String,
    ) -> Result<(Self, Option<(usize, String)>), RepairRunOutcome> {
        let mut first_error: Option<(usize, String)> = None;
        for (pos, &idx) in batch.iter().enumerate() {
            if self.cancel.is_cancelled() {
                let remaining = self.pending.saturating_sub(self.processed);
                let details = cancel_audit(self.processed, remaining);
                return Err(self.into_cancelled_with_audit(
                    issues,
                    &[&batch[pos..], trailing],
                    &details,
                ));
            }
            self.processed += 1;
            let (step_outcome, issue_outcome) = self
                .engine
                .execute_single_repair(
                    &mut issues[idx],
                    self.processed,
                    self.pending,
                    self.options,
                    self.event_tx,
                    self.cancel,
                )
                .await;
            self.outcomes.push(issue_outcome);
            match step_outcome {
                SingleRepairOutcome::Fixed => self.fixed_count += 1,
                SingleRepairOutcome::Failed(err) => {
                    self.failed_count += 1;
                    if first_error.is_none() {
                        first_error = Some((idx, err));
                    }
                }
                SingleRepairOutcome::Cancelled => {
                    return Err(self.into_cancelled(issues, &[&batch[pos + 1..], trailing]));
                }
            }
        }
        Ok((self, first_error))
    }

    async fn prepare_vss_and_restore_point(
        mut self,
        issues: &mut [Issue],
        order: Vec<usize>,
        run_trace: &RepairTrace<'_>,
    ) -> Result<(Self, Vec<usize>), RepairRunOutcome> {
        if self.cancel.is_cancelled() {
            let details = format!(
                "Cancelled before creating restore point ({} still open).",
                self.pending
            );
            return Err(self.into_cancelled_with_audit(issues, &[&order], &details));
        }

        // Special case: if the Volume Shadow Copy (VSS) service itself is
        // disabled or VSS shadow storage is cramped and selected for repair
        // in this run, repair them first (in phase order: VSS service
        // before shadow storage resize) so Windows can actually create the
        // restore point. Never silently bypass restore-point protection if
        // a prerequisite fails.
        let (vss_indices, remaining_order): (Vec<usize>, Vec<usize>) = order
            .into_iter()
            .partition(|&idx| is_vss_prerequisite_repair(&issues[idx]));

        let mut vss_repair_error: Option<(bool, String)> = None;
        if !vss_indices.is_empty() {
            run_trace
                .hint(
                    "VSS prerequisite repair selected; preparing VSS before creating the restore point",
                )
                .await;
            let (next_self, first_err) = self
                .run_batch(issues, &vss_indices, &remaining_order, |_, remaining| {
                    format!("Cancelled before creating restore point ({remaining} still open).")
                })
                .await?;
            self = next_self;
            vss_repair_error = first_err.map(|(idx, err)| {
                (
                    issues[idx]
                        .id
                        .eq_ignore_ascii_case("storage_vss_shadowstorage_low"),
                    err,
                )
            });
        }

        if let Some((is_shadow_storage, vss_err)) = vss_repair_error {
            if !remaining_order.is_empty() {
                let message = if is_shadow_storage {
                    format!(
                        "VSS shadow storage could not be expanded ({vss_err}), so no restore point could be created."
                    )
                } else {
                    format!(
                        "Volume Shadow Copy (VSS) could not be enabled ({vss_err}), so no restore point could be created."
                    )
                };
                run_trace
                    .hint(
                        "no remaining repair runs without a new restore point unless the user says so",
                    )
                    .await;
                let _ = self
                    .event_tx
                    .send(RepairEvent::VssCompleted {
                        success: false,
                        message: message.clone(),
                    })
                    .await;
                self.engine.audit_logger.log(
                    "BACKUP",
                    "vss",
                    "System Restore Point",
                    "WARNING",
                    &message,
                );
                let unstarted = remaining_order.len();
                let note = format!("Nothing else was repaired: {message}");
                let audit_details =
                    format!("{note} {unstarted} remaining selected repairs were not started.");
                self.vss.success = Some(false);
                self.vss.message = Some(message);
                return Err(self.abort_vss_missing(
                    issues,
                    &remaining_order,
                    &note,
                    &audit_details,
                ));
            }
        } else if remaining_order.is_empty() {
            // Only VSS itself was selected and it has now been enabled;
            // there are no further repairs left to protect with a point.
            run_trace
                .hint("VSS was the only selected repair; no restore point is needed after it")
                .await;
        } else {
            self = self
                .create_restore_point_gate(issues, &remaining_order, run_trace)
                .await?;
        }

        Ok((self, remaining_order))
    }

    async fn create_restore_point_gate(
        mut self,
        issues: &mut [Issue],
        order: &[usize],
        run_trace: &RepairTrace<'_>,
    ) -> Result<Self, RepairRunOutcome> {
        self.vss.requested = true;
        let _ = self.event_tx.send(RepairEvent::VssStarted).await;
        let vss_started = Instant::now();
        let vss_outcome = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            res = self
                .engine
                .restore_point
                .create("WinMedic Auto-Restore Point (before repairs)") => Some(res),
        };
        let Some(vss_res) = vss_outcome else {
            self.vss.elapsed = Some(vss_started.elapsed());
            let remaining = self.pending.saturating_sub(self.processed);
            let details =
                format!("Cancelled while creating restore point ({remaining} still open).");
            return Err(self.into_cancelled_with_audit(issues, &[order], &details));
        };
        let vss_took = vss_started.elapsed();
        self.vss.elapsed = Some(vss_took);
        self.vss.success = Some(vss_res.success);
        self.vss.message = Some(vss_res.message.clone());
        run_trace
            .time(format!("restore point took {:.2?}", vss_took))
            .await;
        if !vss_res.success {
            run_trace.explain_failure(&vss_res.message).await;
        }
        let _ = self
            .event_tx
            .send(RepairEvent::VssCompleted {
                success: vss_res.success,
                message: vss_res.message.clone(),
            })
            .await;

        self.engine.audit_logger.log(
            "BACKUP",
            "vss",
            "System Restore Point",
            if vss_res.success {
                "SUCCESS"
            } else {
                "WARNING"
            },
            &vss_res.audit_details(vss_took),
        );

        // A repair run promises a restore point first. Without a new one,
        // going on is the user's decision, not the engine's. An engine with
        // no restore point service (the tests) was never asked for one.
        if !vss_res.success && vss_res.outcome != RestorePointOutcome::NotRequested {
            run_trace
                .hint("no repair runs without a new restore point unless the user says so")
                .await;
            let unstarted = order.len();
            let note = if self.fixed_count == 0 {
                format!("Nothing was repaired: {}", vss_res.message)
            } else {
                format!("No further repairs were started: {}", vss_res.message)
            };
            let audit_details = format!("{note} {unstarted} selected repairs were not started.");
            return Err(self.abort_vss_missing(issues, order, &note, &audit_details));
        }

        Ok(self)
    }
}

fn push_unstarted_cancelled(
    outcomes: &mut Vec<IssueRepairOutcome>,
    issues: &[Issue],
    remaining_indices: &[usize],
) {
    let reason = "Repair was not started because the run was cancelled.";
    for &idx in remaining_indices {
        outcomes.push(IssueRepairOutcome::from_issue(
            &issues[idx],
            IssueRepairDisposition::Cancelled {
                reason: reason.to_string(),
                was_started: false,
            },
            None,
        ));
    }
}

enum SingleRepairOutcome {
    Fixed,
    Failed(String),
    Cancelled,
}

/// Indices of selected, repairable issues sorted stably by [`RepairPhase`]
/// and intra-phase dependency rank.
///
/// Sorting indices rather than mutating the caller's slice preserves display
/// order for UI/tests while executing every repair in dependency-phase order.
///
/// [`RepairPhase`]: crate::engine::issue::RepairPhase
pub(crate) fn repair_order(issues: &[Issue]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..issues.len())
        .filter(|&idx| issues[idx].will_repair())
        .collect();
    order.sort_by_cached_key(|&idx| {
        let issue = &issues[idx];
        let phase = issue.effective_repair_phase();
        (phase, phase.intra_phase_rank_for(issue))
    });
    order
}

/// Whether `issue` prepares Volume Shadow Copy (`VSS`) or its shadow storage
/// allocation, which Windows System Restore depends on to create a pre-repair
/// checkpoint.
fn is_vss_prerequisite_repair(issue: &Issue) -> bool {
    issue.id.eq_ignore_ascii_case("sys_vss_disabled")
        || issue.id.eq_ignore_ascii_case("tweak_svc_disabled_vss")
        || issue
            .id
            .eq_ignore_ascii_case("storage_vss_shadowstorage_low")
}

/// The last line of a simulated repair: how many of its steps the repair
/// takes, and how many are left to the user ([`BY_HAND`]).
///
/// [`BY_HAND`]: crate::engine::issue::BY_HAND
fn simulation_summary(steps: &[String]) -> String {
    let by_hand = steps
        .iter()
        .filter(|step| step.starts_with(crate::engine::issue::BY_HAND))
        .count();
    let yours = if by_hand > 0 {
        format!("; {by_hand} more are yours to take by hand")
    } else {
        String::new()
    };
    format!(
        "Simulation: {} step(s) would run{yours}. Nothing was changed.",
        steps.len() - by_hand
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{BY_HAND, RiskScore, Severity};
    use crate::utils::crash_log::running_now;
    use crate::utils::debug_log::parse_debug_line;
    use crate::utils::test_tmp::TempDir;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MODULE_COUNT: usize = 17;
    const LIVE: RepairOptions = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };
    const VSS: RepairOptions = RepairOptions {
        create_vss: true,
        ..LIVE
    };

    fn iss(id: &str, module_id: &str, sev: Severity, reboot: bool) -> Issue {
        let mut i = Issue::new(
            id,
            module_id,
            id,
            "Cat",
            sev,
            RiskScore::Low,
            "D",
            "Det",
            "Fix",
            vec!["S1".into()],
        )
        .with_requires_reboot(reboot);
        i.is_selected = true;
        i
    }

    fn wi(id: &str, module_id: &str, reboot: bool) -> Issue {
        iss(id, module_id, Severity::Warning, reboot)
    }

    fn answered() -> Issue {
        wi("answers_issue", "answers", false)
    }

    fn samples() -> Vec<Issue> {
        vec![
            iss("test_1", "system_integrity", Severity::Critical, false),
            wi("test_2", "storage", false),
        ]
    }

    fn drain_repair(rx: &mut tokio::sync::mpsc::Receiver<RepairEvent>) -> Vec<RepairEvent> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    fn drain_scan(rx: &mut tokio::sync::mpsc::Receiver<ScanEvent>) -> Vec<ScanEvent> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    macro_rules! stub_mod {
        ($ty:ty, |$s:ident| $id:expr, $($item:item),+ $(,)?) => {
            #[async_trait::async_trait]
            impl DiagnosticModule for $ty {
                fn id(&self) -> &'static str { let $s = self; $id }
                fn name(&self) -> &'static str { let $s = self; $id }
                fn description(&self) -> &'static str { "" }
                fn icon(&self) -> &'static str { "" }
                $($item)+
            }
        };
        ($ty:ty, $id:expr, $($item:item),+ $(,)?) => {
            #[async_trait::async_trait]
            impl DiagnosticModule for $ty {
                fn id(&self) -> &'static str { $id }
                fn name(&self) -> &'static str { $id }
                fn description(&self) -> &'static str { "" }
                fn icon(&self) -> &'static str { "" }
                $($item)+
            }
        };
    }

    struct Answers(Result<&'static str, &'static str>);
    struct Panics;
    struct Names;
    struct FindsNothing;
    struct RecMod {
        id: &'static str,
        log: Arc<Mutex<Vec<String>>>,
        fail: Vec<&'static str>,
    }

    stub_mod!(
        Answers,
        "answers",
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![])
        },
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            self.0.map(str::to_string).map_err(str::to_string)
        }
    );
    stub_mod!(
        Panics,
        "panics",
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            panic!("unexpected tool output")
        },
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            panic!("unexpected tool output")
        }
    );
    stub_mod!(
        Names,
        "names",
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![iss(
                &running_now().unwrap_or_default(),
                "names",
                Severity::Warning,
                false,
            )])
        },
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            Ok(running_now().unwrap_or_default())
        }
    );
    stub_mod!(
        FindsNothing,
        "finds_nothing",
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![])
        },
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            Err("use repair()".into())
        },
        async fn repair(
            &self,
            _: &str,
            _: Option<Sender<FixProgress>>,
        ) -> Result<Repaired, String> {
            Ok(Repaired::NothingToRemove("kept".into()))
        }
    );
    stub_mod!(
        RecMod,
        |s| s.id,
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![])
        },
        async fn fix(&self, id: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            self.log.lock().unwrap().push(id.into());
            if self.fail.contains(&id) {
                Err(format!("{id} failed"))
            } else {
                Ok(format!("{id} ok"))
            }
        }
    );

    fn rec(id: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Arc<dyn DiagnosticModule> {
        Arc::new(RecMod {
            id,
            log: log.clone(),
            fail: vec![],
        })
    }

    #[test]
    fn health_score_defaults_and_simulation_summary() {
        let mut issues = samples();
        assert_eq!(DiagnosticEngine::calculate_health_score(&issues), 65);
        issues[0].is_fixed = true;
        assert_eq!(DiagnosticEngine::calculate_health_score(&issues), 90);

        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        for eng in [
            DiagnosticEngine::from_modules(vec![], false),
            DiagnosticEngine::with_runner(&AppConfig::default(), mock),
            DiagnosticEngine::with_modules(vec![]),
        ] {
            assert!(!eng.records_audit_log() && !eng.runs_post_repair_cleanup());
        }

        let s = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(simulation_summary(&s(&["a", "b"])).contains("2 step(s)"));
        let mixed = simulation_summary(&s(&["a", &format!("{BY_HAND}manual")]));
        assert!(mixed.contains("1 step(s)") && mixed.contains("1 more"));
    }

    #[tokio::test]
    async fn dry_run_leaves_issues_untouched_skips_vss_and_audits() {
        let dir = TempDir::new("dry_run");
        let logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
        let engine = DiagnosticEngine::with_modules(vec![]).with_audit_log(logger.clone());
        let mut issues = samples();
        let (tx, mut rx) = channel(64);
        let out = engine
            .run_repairs(
                &mut issues,
                RepairOptions {
                    dry_run: true,
                    ..VSS
                },
                tx,
                CancellationToken::new(),
            )
            .await;
        assert!(out.counts() == (2, 0) && issues.iter().all(|i| !i.is_fixed));
        assert_eq!(DiagnosticEngine::calculate_health_score(&issues), 65);
        let evts = drain_repair(&mut rx);
        assert!(
            evts.iter()
                .any(|e| matches!(e, RepairEvent::DryRunStarted { issue_count: 2 }))
        );
        assert!(!evts.iter().any(|e| matches!(e, RepairEvent::VssStarted)));
        assert!(
            logger
                .get_history()
                .iter()
                .any(|e| e.action_type == "DRYRUN")
        );
    }

    #[tokio::test]
    async fn crash_log_names_and_panic_isolation_in_scan_and_repair() {
        let named = DiagnosticEngine::with_modules(vec![Arc::new(Names)]);
        let (tx, _rx) = channel(16);
        let mut issues = named.run_scan(tx, CancellationToken::new()).await;
        assert_eq!(issues[0].title, "check 'names'");
        let (tx, mut rx) = channel(16);
        named
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;
        let expected = format!("repair '{}' of names", issues[0].id);
        assert!(drain_repair(&mut rx).iter().any(|e| matches!(e, RepairEvent::FixFinished { result: Ok(Repaired::Changed(m)), .. } if m == &expected)));

        let engine =
            DiagnosticEngine::with_modules(vec![Arc::new(Panics), Arc::new(Answers(Ok("ok")))]);
        let mut issues = vec![wi("p", "panics", false), answered()];
        let (tx, mut rx) = channel(32);
        let out = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;
        assert_eq!(out.counts(), (1, 1));
        assert!(
            issues[0]
                .fix_error
                .as_deref()
                .is_some_and(|e| e.contains("unexpected tool output"))
                && issues[1].is_fixed
        );
        assert!(drain_repair(&mut rx).iter().any(|e| matches!(
            e,
            RepairEvent::AllRepairsCompleted {
                fixed_count: 1,
                failed_count: 1
            }
        )));

        let (stx, mut srx) = channel(32);
        engine.run_scan(stx, CancellationToken::new()).await;
        let sevts = drain_scan(&mut srx);
        assert!(sevts.iter().any(
            |e| matches!(e, ScanEvent::ModuleFinished { module_id, .. } if module_id == "answers")
        ));
        assert!(sevts.iter().any(|e| matches!(e, ScanEvent::ModuleFailed { module_id, error } if module_id == "panics" && error.contains("unexpected tool output"))));
    }

    #[tokio::test]
    async fn restore_point_gates_audit_timing_and_nothing_to_repair() {
        for (case, svc, status, counts, fixed) in [
            (
                "created",
                RestorePointService::created(),
                "SUCCESS",
                (1, 0),
                true,
            ),
            (
                "declined",
                RestorePointService::declined(),
                "WARNING",
                (0, 1),
                false,
            ),
        ] {
            let dir = TempDir::new(case);
            let logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
            let eng = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("ok")))])
                .with_restore_points(svc)
                .with_audit_log(logger.clone());
            let mut issues = vec![answered()];
            let (tx, mut rx) = channel(32);
            assert_eq!(
                eng.run_repairs(&mut issues, VSS, tx, CancellationToken::new())
                    .await
                    .counts(),
                counts,
                "{case}"
            );
            assert_eq!(issues[0].is_fixed, fixed, "{case}");
            let b = logger
                .get_history()
                .into_iter()
                .find(|e| e.action_type == "BACKUP" && e.module_id == "vss")
                .unwrap();
            assert!(
                b.status == status && b.details.ends_with(" s)"),
                "{case}: {b:?}"
            );
            let evts = drain_repair(&mut rx);
            assert_eq!(
                evts.iter()
                    .any(|e| matches!(e, RepairEvent::RestorePointMissing { .. })),
                !fixed,
                "{case}"
            );
            if !fixed {
                assert!(
                    !evts
                        .iter()
                        .any(|e| matches!(e, RepairEvent::FixStarted { .. }))
                );
            }
        }

        let eng = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("ok")))])
            .with_restore_points(RestorePointService::declined());
        let mut unticked = answered();
        unticked.is_selected = false;
        let (tx, mut rx) = channel(32);
        assert_eq!(
            eng.run_repairs(
                &mut vec![answered().with_advice_only(), unticked],
                VSS,
                tx,
                CancellationToken::new()
            )
            .await
            .counts(),
            (0, 0)
        );
        assert!(!drain_repair(&mut rx).iter().any(|e| matches!(
            e,
            RepairEvent::VssStarted | RepairEvent::RestorePointMissing { .. }
        )));
        let (tx, _rx) = channel(16);
        assert_eq!(
            eng.run_repairs(&mut vec![answered()], LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (1, 0)
        );
    }

    #[tokio::test]
    async fn repair_dispositions_and_unknown_module() {
        let dir = TempDir::new("dispositions");
        let log = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);

        let err = "sc config wuauserv failed: denied";
        let mut failed = vec![answered()];
        let (tx, mut rx) = channel(32);
        let out = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Err(err)))])
            .with_audit_log(log.clone())
            .run_repairs(&mut failed, LIVE, tx, CancellationToken::new())
            .await;
        assert!(
            out.counts() == (0, 1)
                && !failed[0].is_fixed
                && failed[0].fix_error.as_deref() == Some(err)
        );
        assert!(
            drain_repair(&mut rx)
                .iter()
                .any(|e| matches!(e, RepairEvent::FixFinished { result: Err(m), .. } if m == err))
        );
        assert!(
            log.get_history()
                .iter()
                .any(|e| e.action_type == "FIX" && e.status == "FAILED" && e.details == err)
        );

        let mut reboot = vec![wi("answers_issue", "answers", true)];
        let (tx, _rx) = channel(16);
        assert_eq!(
            DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("restart")))])
                .run_repairs(&mut reboot, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (1, 0)
        );
        assert!(reboot[0].is_reboot_pending && !reboot[0].is_fixed && !reboot[0].will_repair());

        let mut ntr = vec![wi("i", "finds_nothing", true)];
        let (tx, mut rx) = channel(16);
        assert_eq!(
            DiagnosticEngine::with_modules(vec![Arc::new(FindsNothing)])
                .run_repairs(&mut ntr, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (1, 0)
        );
        assert!(
            ntr[0].is_fixed
                && !ntr[0].is_reboot_pending
                && ntr[0].fix_error.is_none()
                && ntr[0].nothing_to_remove.is_some()
        );
        assert!(drain_repair(&mut rx).iter().any(|e| matches!(
            e,
            RepairEvent::FixFinished {
                result: Ok(Repaired::NothingToRemove(_)),
                ..
            }
        )));

        let mut ghost = vec![wi("g", "no_such_module", false)];
        let (tx, _rx) = channel(16);
        assert_eq!(
            DiagnosticEngine::with_modules(vec![])
                .with_audit_log(log.clone())
                .run_repairs(&mut ghost, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (0, 1)
        );
        assert!(ghost[0].fix_error.as_deref() == Some("Module not found"));
        assert!(
            log.get_history()
                .iter()
                .any(|e| e.status == "FAILED" && e.module_id == "no_such_module")
        );
    }

    #[tokio::test]
    async fn cancellation_stops_repairs_vss_and_scan() {
        let eng = DiagnosticEngine::with_modules(vec![])
            .with_restore_points(RestorePointService::pending());
        for (case, opts) in [("live", LIVE), ("vss", VSS)] {
            let mut issues = samples();
            let (tx, mut rx) = channel(32);
            let cancel = CancellationToken::new();
            cancel.cancel();
            assert_eq!(
                eng.run_repairs(&mut issues, opts, tx, cancel)
                    .await
                    .counts(),
                (0, 0),
                "{case}"
            );
            let evts = drain_repair(&mut rx);
            assert!(
                !evts.iter().any(|e| matches!(e, RepairEvent::VssStarted)),
                "{case}"
            );
            assert!(
                evts.iter()
                    .any(|e| matches!(e, RepairEvent::RepairsCancelled { remaining: 2, .. })),
                "{case}"
            );
        }

        let (tx, mut rx) = channel(32);
        let cancel = CancellationToken::new();
        let trig = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trig.cancel();
        });
        assert_eq!(
            eng.run_repairs(&mut samples(), VSS, tx, cancel)
                .await
                .counts(),
            (0, 0)
        );
        let evts = drain_repair(&mut rx);
        assert!(evts.iter().any(|e| matches!(e, RepairEvent::VssStarted)));
        assert!(
            evts.iter()
                .any(|e| matches!(e, RepairEvent::RepairsCancelled { remaining: 2, .. }))
        );

        let scan_eng = DiagnosticEngine::with_runner(
            &AppConfig::default(),
            Arc::new(crate::utils::cmd::MockCommandRunner::new()),
        );
        let (stx, mut srx) = channel(200);
        let scancel = CancellationToken::new();
        scancel.cancel();
        assert!(scan_eng.run_scan(stx, scancel).await.is_empty());
        assert!(drain_scan(&mut srx).iter().any(|e| matches!(
            e,
            ScanEvent::ScanCancelled {
                completed_modules: 0,
                total_modules: MODULE_COUNT
            }
        )));
    }

    #[tokio::test]
    async fn full_scan_mock_runner_and_verbose_trace() {
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let eng = DiagnosticEngine::with_runner(
            &AppConfig {
                verbose_logging: true,
                ..Default::default()
            },
            mock,
        );
        let (tx, mut rx) = channel(200);
        let drain = tokio::spawn(async move {
            let (mut s, mut d, mut c, mut dbg) = (0usize, 0usize, false, false);
            while let Some(evt) = rx.recv().await {
                match evt {
                    ScanEvent::ModuleStarted(_) => s += 1,
                    ScanEvent::ModuleFinished { .. } | ScanEvent::ModuleFailed { .. } => d += 1,
                    ScanEvent::ScanCompleted { .. } => c = true,
                    ScanEvent::ModuleProgressUpdate(p)
                        if p.log_message
                            .as_deref()
                            .is_some_and(|l| parse_debug_line(l).is_some()) =>
                    {
                        dbg = true
                    }
                    _ => {}
                }
            }
            (s, d, c, dbg)
        });
        let _ = eng.run_scan(tx, CancellationToken::new()).await;
        assert_eq!(
            drain.await.unwrap(),
            (MODULE_COUNT, MODULE_COUNT, true, true)
        );

        use crate::utils::cmd::{CmdOutput, MockCommandRunner};
        use crate::utils::service::test_support::sc_qc_output;
        let m = MockCommandRunner::new();
        m.add_response(
            "dism.exe",
            CmdOutput::ok(
                "The component store is repairable. The operation completed successfully.",
            ),
        );
        for (svc, st) in [("wuauserv", 4), ("vss", 4), ("bits", 2), ("cryptsvc", 2)] {
            m.add_response(&format!("qc {svc}"), CmdOutput::ok(sc_qc_output(svc, st)));
        }
        m.add_response("dirty query C:", CmdOutput::ok("Volume - C: is clean"));
        m.add_response("Get-PhysicalDisk", CmdOutput::ok("S1|eui.1|Healthy|OK|SSD"));
        m.add_response("Resolve-DnsName", CmdOutput::ok("8.8.8.8"));
        m.add_response(
            "Protocol_Catalog9",
            CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
                "../../tests/fixtures/console/reg_query_winsock_catalog.bin"
            ))),
        );
        m.add_response("Level=1", CmdOutput::ok(""));
        m.add_response("WHEA-Logger", CmdOutput::ok(""));
        let r: Arc<dyn CommandRunner> = Arc::new(m);
        let mut mods =
            get_all_modules_with_runner(&ModuleConfig::from(&AppConfig::default()), r.clone());
        mods.retain(|x| x.id() != "system_integrity");
        let nowhere = std::env::temp_dir().join("winmedic-engine-test-no-such-file");
        mods.push(Arc::new(
            crate::modules::system_integrity::SystemIntegrityModule::with_runner_and_cbs_log(
                r,
                nowhere.clone(),
            )
            .with_reagent_xml(nowhere)
            .with_downloads(None),
        ));
        let (tx, mut rx) = channel(200);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let issues = DiagnosticEngine::with_modules(mods)
            .run_scan(tx, CancellationToken::new())
            .await;
        let _ = drain.await;
        for id in [
            "sys_dism_corrupt",
            "wu_svc_disabled_wuauserv",
            "sys_vss_disabled",
        ] {
            assert!(issues.iter().any(|i| i.id == id), "{id}");
        }
    }

    #[tokio::test]
    async fn repair_trace_verbose_and_silent() {
        let (tx, mut rx) = channel(64);
        let trace = RepairTrace::new(&tx, "storage_dirty_bit", true);
        for msg in [
            "Failed to spawn 'chkdsk.exe': Access is denied. (os error 5)",
            "Failed to empty the Recycle Bin:",
        ] {
            trace.explain_failure(msg).await;
            let lines: Vec<_> = drain_repair(&mut rx)
                .into_iter()
                .filter_map(|e| match e {
                    RepairEvent::FixOutput { line, .. } => Some(line),
                    _ => None,
                })
                .collect();
            assert!(!lines.is_empty() && lines.iter().all(|l| parse_debug_line(l).is_some()));
        }
        let (stx, mut srx) = channel(16);
        let silent = RepairTrace::new(&stx, "m", false);
        silent.section("x").await;
        silent.kv("k", "v").await;
        silent.explain_failure("boom").await;
        assert!(srx.try_recv().is_err());
    }

    #[tokio::test]
    async fn deterministic_phase_order_and_phase1_tiers() {
        let log = Arc::new(Mutex::new(vec![]));
        let mods = [
            "clock_restart",
            "network",
            "tweaks",
            "windows_updates",
            "system_cleaner",
            "storage",
            "system_integrity",
        ]
        .into_iter()
        .map(|id| rec(id, &log))
        .collect();
        let mut issues: Vec<_> = [
            ("storage_dirty_bit", "storage", true),
            ("sys_sfc_corrupt", "system_integrity", false),
            ("sys_dism_corrupt", "system_integrity", false),
            ("storage_ssd_trim_disabled", "storage", false),
            ("sys_clean_system_temp", "system_cleaner", false),
            ("wu_svc_disabled_wuauserv", "windows_updates", false),
            ("tweak_bcd_numproc", "tweaks", true),
            ("tweak_hosts_blocks_windows", "tweaks", false),
            ("net_nrpt_orphaned", "network", false),
            ("clock_offset", "clock_restart", false),
            ("net_winsock_corrupt", "network", true),
        ]
        .into_iter()
        .map(|(id, m, rb)| wi(id, m, rb))
        .collect();
        let (tx, _rx) = channel(128);
        assert_eq!(
            DiagnosticEngine::with_modules(mods)
                .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (11, 0)
        );
        assert_eq!(
            *log.lock().unwrap(),
            [
                "tweak_hosts_blocks_windows",
                "net_nrpt_orphaned",
                "clock_offset",
                "wu_svc_disabled_wuauserv",
                "tweak_bcd_numproc",
                "storage_ssd_trim_disabled",
                "sys_clean_system_temp",
                "sys_dism_corrupt",
                "sys_sfc_corrupt",
                "storage_dirty_bit",
                "net_winsock_corrupt",
            ]
        );

        let mut scrambled: Vec<_> = [
            ("clock_offset", "clock_restart", false),
            ("tweak_svc_bthserv", "tweaks", false),
            ("net_dns_failure", "network", false),
            ("tweak_hosts_blocks_windows", "tweaks", false),
            ("net_nrpt_orphaned", "network", false),
            ("tweak_svc_dnscache", "tweaks", true),
            ("tweak_svc_w32time", "tweaks", false),
            ("tweak_svc_dhcp", "tweaks", false),
            ("tweak_svc_nsi", "tweaks", false),
            ("tweak_svc_wcmsvc", "tweaks", false),
            ("tweak_svc_wlansvc", "tweaks", false),
        ]
        .into_iter()
        .map(|(id, m, rb)| wi(id, m, rb))
        .collect();
        let order = |xs: &[Issue]| -> Vec<String> {
            repair_order(xs)
                .into_iter()
                .map(|i| xs[i].id.clone())
                .collect()
        };
        assert_eq!(
            order(&scrambled),
            [
                "tweak_svc_w32time",
                "tweak_svc_dhcp",
                "tweak_svc_nsi",
                "tweak_svc_wcmsvc",
                "tweak_svc_wlansvc",
                "net_dns_failure",
                "tweak_hosts_blocks_windows",
                "net_nrpt_orphaned",
                "clock_offset",
                "tweak_svc_bthserv",
                "tweak_svc_dnscache",
            ]
        );
        scrambled.reverse();
        let rev = order(&scrambled);
        let pos = |id: &str| rev.iter().position(|x| x == id).unwrap();
        for svc in [
            "tweak_svc_w32time",
            "tweak_svc_dhcp",
            "tweak_svc_nsi",
            "tweak_svc_wcmsvc",
            "tweak_svc_wlansvc",
        ] {
            for mid in [
                "tweak_hosts_blocks_windows",
                "net_dns_failure",
                "net_nrpt_orphaned",
            ] {
                assert!(pos(svc) < pos(mid) && pos(mid) < pos("clock_offset"));
            }
        }
        assert!(
            pos("clock_offset") < pos("tweak_svc_bthserv")
                && pos("clock_offset") < pos("tweak_svc_dnscache")
        );
    }

    #[tokio::test]
    async fn vss_prerequisites_and_abort_paths() {
        let mk =
            |log: &Arc<Mutex<Vec<String>>>, fail: Vec<&'static str>, rp: RestorePointService| {
                DiagnosticEngine::with_modules(vec![
                    Arc::new(RecMod {
                        id: "system_integrity",
                        log: log.clone(),
                        fail,
                    }),
                    rec("storage", log),
                    rec("network", log),
                ])
                .with_restore_points(rp)
            };
        let log = Arc::new(Mutex::new(vec![]));
        let (tx, mut rx) = channel(64);
        let mut i1 = vec![
            wi("storage_vss_shadowstorage_low", "storage", false),
            wi("net_dns_failure", "network", false),
            wi("sys_vss_disabled", "system_integrity", false),
        ];
        assert_eq!(
            mk(&log, vec![], RestorePointService::created())
                .run_repairs(&mut i1, VSS, tx, CancellationToken::new())
                .await
                .counts(),
            (3, 0)
        );
        let tl: Vec<_> = drain_repair(&mut rx)
            .into_iter()
            .filter_map(|e| match e {
                RepairEvent::FixStarted { issue_id, .. } => Some(format!("fix:{issue_id}")),
                RepairEvent::VssStarted => Some("vss:start".into()),
                RepairEvent::VssCompleted { success, .. } => Some(format!("vss:done:{success}")),
                _ => None,
            })
            .collect();
        assert_eq!(
            tl,
            [
                "fix:sys_vss_disabled",
                "fix:storage_vss_shadowstorage_low",
                "vss:start",
                "vss:done:true",
                "fix:net_dns_failure"
            ]
        );

        for (case, fail, rp, inp, counts, ran, missing) in [
            (
                "vss_fix_fail",
                vec!["sys_vss_disabled"],
                RestorePointService::created(),
                vec![
                    wi("net_dns_failure", "network", false),
                    wi("sys_vss_disabled", "system_integrity", false),
                ],
                (0, 2),
                vec!["sys_vss_disabled"],
                true,
            ),
            (
                "vss_ok_rp_declined",
                vec![],
                RestorePointService::declined(),
                vec![
                    wi("net_dns_failure", "network", false),
                    wi("sys_vss_disabled", "system_integrity", false),
                ],
                (1, 1),
                vec!["sys_vss_disabled"],
                true,
            ),
            (
                "vss_only",
                vec![],
                RestorePointService::declined(),
                vec![wi("sys_vss_disabled", "system_integrity", false)],
                (1, 0),
                vec!["sys_vss_disabled"],
                false,
            ),
        ] {
            let l = Arc::new(Mutex::new(vec![]));
            let mut xs = inp;
            let (tx, mut rx) = channel(64);
            assert_eq!(
                mk(&l, fail, rp)
                    .run_repairs(&mut xs, VSS, tx, CancellationToken::new())
                    .await
                    .counts(),
                counts,
                "{case}"
            );
            assert_eq!(*l.lock().unwrap(), ran, "{case}");
            assert_eq!(
                drain_repair(&mut rx)
                    .iter()
                    .any(|e| matches!(e, RepairEvent::RestorePointMissing { .. })),
                missing,
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn streaming_repair_leaked_sender_and_scan_progress_flush() {
        struct Leaker {
            leaked: Mutex<Option<Sender<String>>>,
        }
        stub_mod!(
            Leaker,
            "leaker",
            async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
                Ok(vec![])
            },
            async fn fix(
                &self,
                id: &str,
                p: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                let tx = crate::modules::console_lines(id, p.as_ref()).unwrap();
                let _ = tx.send("line".into()).await;
                *self.leaked.lock().unwrap() = Some(tx);
                Ok("ok".into())
            }
        );
        let (tx, mut rx) = channel(64);
        let out = tokio::time::timeout(
            Duration::from_secs(3),
            DiagnosticEngine::with_modules(vec![Arc::new(Leaker {
                leaked: Mutex::new(None),
            })])
            .run_repairs(
                &mut vec![wi("sys_dism_corrupt", "leaker", false)],
                LIVE,
                tx,
                CancellationToken::new(),
            ),
        )
        .await
        .unwrap();
        let evts = drain_repair(&mut rx);
        assert!(
            out.counts() == (1, 0)
                && evts
                    .iter()
                    .any(|e| matches!(e, RepairEvent::FixOutput { line, .. } if line == "line"))
        );
        assert!(evts.iter().any(|e| matches!(e, RepairEvent::FixFinished { issue_id, result: Ok(_) } if issue_id == "sys_dism_corrupt")));

        struct Burst;
        stub_mod!(
            Burst,
            "burst",
            async fn scan(&self, p: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
                for pct in [10u8, 40, 85] {
                    let _ = p
                        .as_ref()
                        .unwrap()
                        .send(ModuleProgress {
                            module_id: "burst".into(),
                            progress_percent: pct,
                            current_step: String::new(),
                            log_message: None,
                        })
                        .await;
                }
                Ok(vec![])
            },
            async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
                Ok(String::new())
            }
        );
        let (stx, mut srx) = channel(64);
        let _ = DiagnosticEngine::with_modules(vec![Arc::new(Burst)])
            .run_scan(stx, CancellationToken::new())
            .await;
        let (mut fin, mut cnt) = (false, 0usize);
        for e in drain_scan(&mut srx) {
            match e {
                ScanEvent::ModuleProgressUpdate(p) if p.module_id == "burst" => {
                    assert!(!fin);
                    cnt += 1;
                }
                ScanEvent::ModuleFinished { module_id, .. } if module_id == "burst" => fin = true,
                _ => {}
            }
        }
        assert!(fin && cnt == 3);
    }

    #[tokio::test]
    async fn module_filter_and_filtered_scan_audit_cancel() {
        assert_eq!(
            ModuleFilter::parse_id_list(" network , , STORAGE,Network,  tweaks ,"),
            ["network", "STORAGE", "tweaks"]
        );
        assert!(ModuleFilter::parse_id_list("  , , \t ").is_empty());
        let log = Arc::new(Mutex::new(vec![]));
        let dir = TempDir::new("filtered");
        let logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
        let mut eng = DiagnosticEngine::with_modules(vec![
            rec("storage", &log),
            rec("network", &log),
            rec("tweaks", &log),
        ])
        .with_audit_log(logger.clone());
        eng.verbose_logging = true;

        for (flt, want) in [
            (
                ModuleFilter::Only(vec!["TWEAKS".into(), "storage".into()]),
                vec!["storage", "tweaks"],
            ),
            (
                ModuleFilter::Skip(vec!["Network".into()]),
                vec!["storage", "tweaks"],
            ),
        ] {
            assert_eq!(
                eng.filter_modules(&flt)
                    .unwrap()
                    .iter()
                    .map(|m| m.id())
                    .collect::<Vec<_>>(),
                want
            );
        }
        for bad in [
            ModuleFilter::Only(vec![]),
            ModuleFilter::Skip(vec![]),
            ModuleFilter::Only(vec!["network".into(), "Bogus".into()]),
            ModuleFilter::Skip(vec!["storage".into(), "network".into(), "tweaks".into()]),
        ] {
            assert!(eng.filter_modules(&bad).is_err());
        }
        let (btx, mut brx) = channel(16);
        assert!(
            eng.run_scan_filtered(
                &ModuleFilter::Only(vec!["missing".into()]),
                btx,
                CancellationToken::new()
            )
            .await
            .is_err()
                && brx.try_recv().is_err()
        );

        let (tx, mut rx) = channel(64);
        assert!(
            eng.run_scan_filtered(
                &ModuleFilter::Skip(vec!["tweaks".into()]),
                tx,
                CancellationToken::new()
            )
            .await
            .unwrap()
            .is_empty()
        );
        let mut started: Vec<_> = drain_scan(&mut rx)
            .into_iter()
            .filter_map(|e| match e {
                ScanEvent::ModuleStarted(id) => Some(id),
                _ => None,
            })
            .collect();
        started.sort_unstable();
        assert_eq!(started, ["network", "storage"]);
        let mut audited: Vec<_> = logger
            .get_history()
            .into_iter()
            .filter(|e| e.action_type == "SCAN")
            .map(|e| e.module_id)
            .collect();
        audited.sort_unstable();
        assert_eq!(audited, ["network", "storage"]);

        struct Slow;
        stub_mod!(
            Slow,
            "slow",
            async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(vec![])
            },
            async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
                Ok(String::new())
            }
        );
        let clog =
            AuditLogger::with_dir_and_size(TempDir::new("flt_cancel").join("logs"), 1024 * 1024);
        let ceng = DiagnosticEngine::with_modules(vec![Arc::new(Slow), rec("other", &log)])
            .with_audit_log(clog.clone());
        let cancel = CancellationToken::new();
        let tok = cancel.clone();
        let (ctx, mut crx) = channel(32);
        let task = tokio::spawn(async move {
            ceng.run_scan_filtered(&ModuleFilter::Only(vec!["slow".into()]), ctx, tok)
                .await
        });
        while let Some(e) = crx.recv().await {
            if matches!(e, ScanEvent::ModuleStarted(ref id) if id == "slow") {
                cancel.cancel();
                break;
            }
        }
        let _ = task.await.unwrap().unwrap();
        assert!(
            clog.get_history()
                .iter()
                .any(|e| e.action_type == "SCAN" && e.module_id == "filtered")
        );
    }

    #[tokio::test]
    async fn repair_run_outcome_apply_parity_and_post_repair_cleanup() {
        let eng = DiagnosticEngine::with_modules(vec![
            Arc::new(Answers(Ok("ok"))),
            Arc::new(FindsNothing),
        ])
        .with_restore_points(RestorePointService::created());
        let orig = vec![
            answered(),
            wi("r", "answers", true),
            wi("n", "finds_nothing", false),
            wi("m", "absent", false),
        ];
        let (mut issues, mut mirror) = (orig.clone(), orig.clone());
        let (tx, _rx) = channel(64);
        let out = eng
            .run_repairs(&mut issues, VSS, tx, CancellationToken::new())
            .await;
        assert_eq!(
            (out.termination, out.counts(), out.attempted_failed_count()),
            (RepairTermination::Completed, (3, 1), 1)
        );
        assert!(
            out.vss.requested
                && out.vss.success == Some(true)
                && !out.vss.missing_aborted
                && out.vss.elapsed.is_some()
        );
        assert!(matches!(
            out.issues[0].disposition,
            IssueRepairDisposition::Fixed { .. }
        ));
        assert!(matches!(
            out.issues[1].disposition,
            IssueRepairDisposition::RebootPending { .. }
        ));
        assert!(matches!(
            out.issues[2].disposition,
            IssueRepairDisposition::NothingToRemove { .. }
        ));
        assert!(matches!(
            out.issues[3].disposition,
            IssueRepairDisposition::Failed { .. }
        ));
        out.apply_to_issues(&mut mirror);
        assert_eq!(mirror, issues);

        let mk_cl = |c: &Arc<AtomicUsize>| {
            let c = Arc::clone(c);
            PostRepairCleanup::custom(move || {
                let c = Arc::clone(&c);
                Box::pin(async move {
                    c.fetch_add(1, Ordering::SeqCst);
                })
            })
        };
        let base = vec![answered()];
        for (case, opts, pre_cancel, calls_want, term, counts, leave_same) in [
            (
                "live",
                LIVE,
                false,
                1usize,
                RepairTermination::Completed,
                (1, 0),
                false,
            ),
            (
                "dry_run",
                RepairOptions {
                    dry_run: true,
                    ..LIVE
                },
                false,
                0,
                RepairTermination::Completed,
                (1, 0),
                true,
            ),
            (
                "pre_cancel",
                LIVE,
                true,
                1,
                RepairTermination::Cancelled { remaining: 1 },
                (0, 0),
                true,
            ),
            (
                "vss_missing",
                VSS,
                false,
                1,
                RepairTermination::RestorePointMissing,
                (0, 1),
                true,
            ),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let e = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("ok")))])
                .with_restore_points(RestorePointService::declined())
                .with_post_repair_cleanup(mk_cl(&calls));
            assert!(e.runs_post_repair_cleanup(), "{case}");
            let cancel = CancellationToken::new();
            if pre_cancel {
                cancel.cancel();
            }
            let (mut target, mut copy) = (base.clone(), base.clone());
            let (tx, _rx) = channel(16);
            let o = e.run_repairs(&mut target, opts, tx, cancel).await;
            assert_eq!(
                (o.termination, o.counts(), calls.load(Ordering::SeqCst)),
                (term, counts, calls_want),
                "{case}"
            );
            if leave_same {
                o.apply_to_issues(&mut copy);
                assert_eq!(copy, base, "{case}");
            }
        }

        struct Blocking(Arc<tokio::sync::Notify>);
        stub_mod!(
            Blocking,
            "blocking",
            async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
                Ok(vec![])
            },
            async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
                Ok("ok".into())
            },
            async fn repair_cancellable(
                &self,
                _: &str,
                _: Option<Sender<FixProgress>>,
                cancel: CancellationToken,
            ) -> Option<Result<Repaired, String>> {
                self.0.notify_one();
                cancel.cancelled().await;
                None
            }
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let trig = cancel.clone();
        let wait = Arc::clone(&started);
        tokio::spawn(async move {
            wait.notified().await;
            trig.cancel();
        });
        let (tx, mut rx) = channel(16);
        let o = DiagnosticEngine::with_modules(vec![Arc::new(Blocking(started))])
            .with_post_repair_cleanup(mk_cl(&calls))
            .run_repairs(&mut vec![wi("i", "blocking", false)], LIVE, tx, cancel)
            .await;
        assert_eq!(
            (calls.load(Ordering::SeqCst), o.termination),
            (1, RepairTermination::Cancelled { remaining: 0 })
        );
        assert!(matches!(
            o.issues[0].disposition,
            IssueRepairDisposition::Cancelled {
                was_started: true,
                ..
            }
        ));
        assert!(
            drain_repair(&mut rx)
                .iter()
                .any(|e| matches!(e, RepairEvent::RepairsCancelled { .. }))
        );
    }
}
