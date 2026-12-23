use crate::config::AppConfig;
use crate::engine::issue::{Issue, RepairPhase, Severity};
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
use std::collections::HashSet;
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

async fn forward_scan_progress(
    prog: ModuleProgress,
    steps: &std::collections::HashMap<String, Running>,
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
/// every live repair run — both on normal completion and on cancellation.
///
/// Inert on every engine constructor so unit tests never touch host Windows
/// services or mounted ISOs. Only live entry points
/// ([`crate::app::RealDesktopHost::build_engine`] and [`crate::cli::run_headless`])
/// opt in via [`DiagnosticEngine::with_post_repair_cleanup`].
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
        Self {
            modules,
            audit_logger: AuditLogger::inert(),
            verbose_logging: false,
            restore_point: RestorePointService::inert(),
            post_repair_cleanup: PostRepairCleanup::inert(),
        }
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

    /// Calculate health score (0-100) based on detected issues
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
            self.finish_cancelled_scan(&event_tx, 0, total_modules)
                .await;
            return all_issues;
        }

        let (prog_tx, mut prog_rx) = channel::<ModuleProgress>(100);
        let evt_tx_clone = event_tx.clone();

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
        let running: std::collections::HashMap<String, Running> = modules
            .iter()
            .map(|m| {
                (
                    m.id().to_string(),
                    Running::new(format!("check '{}'", m.id())),
                )
            })
            .collect();
        let steps = running.clone();
        let finished_modules = Arc::new(Mutex::new(HashSet::<String>::new()));
        let finished_for_fwd = Arc::clone(&finished_modules);
        let (flush_tx, mut flush_rx) = channel::<oneshot::Sender<()>>(total_modules.max(1));
        let forward_handle = tokio::spawn(async move {
            let mut flush_closed = false;
            loop {
                tokio::select! {
                    biased;
                    maybe_prog = prog_rx.recv() => {
                        match maybe_prog {
                            Some(prog) => {
                                forward_scan_progress(
                                    prog,
                                    &steps,
                                    &finished_for_fwd,
                                    &evt_tx_clone,
                                )
                                .await;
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
                                    forward_scan_progress(
                                        prog,
                                        &steps,
                                        &finished_for_fwd,
                                        &evt_tx_clone,
                                    )
                                    .await;
                                }
                                let _ = ack.send(());
                            }
                            None => flush_closed = true,
                        }
                    }
                }
            }
        });

        let mut set = JoinSet::new();
        // A module that panics leaves no result to name it by, only its task.
        let mut module_of_task = std::collections::HashMap::new();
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
                let result = module.scan(Some(p_tx)).await;
                let result = result.map(|issues| (issues, module.not_checked()));
                (mod_id, mod_name, result, module_started.elapsed())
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
                    self.audit_logger.log(
                        "SCAN",
                        if modules.len() == self.modules.len() {
                            "all"
                        } else {
                            "filtered"
                        },
                        "System diagnostics",
                        "WARNING",
                        &format!(
                            "Scan cancelled by the user after {}/{} modules.",
                            completed_modules, total_modules
                        ),
                    );
                    self.finish_cancelled_scan(&event_tx, completed_modules, total_modules)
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
                    match join_result {
                        Ok((mod_id, mod_name, scan_result, elapsed)) => {
                            if let Ok(mut done) = finished_modules.lock() {
                                done.insert(mod_id.clone());
                            }
                            match scan_result {
                                Ok((issues, not_checked)) => {
                                    if self.verbose_logging {
                                        let crit = issues
                                            .iter()
                                            .filter(|i| i.severity == Severity::Critical)
                                            .count();
                                        let warn = issues
                                            .iter()
                                            .filter(|i| i.severity == Severity::Warning)
                                            .count();
                                        let info = issues
                                            .iter()
                                            .filter(|i| i.severity == Severity::Info)
                                            .count();
                                        let _ = event_tx
                                            .send(ScanEvent::ModuleProgressUpdate(
                                                ModuleProgress {
                                                    module_id: mod_id.clone(),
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
                                                },
                                            ))
                                            .await;
                                    }

                                    let not_checked_count = not_checked.len();
                                    let _ = event_tx
                                        .send(ScanEvent::ModuleFinished {
                                            module_id: mod_id.clone(),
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
                                        format!(
                                            "Scan completed with {} issues detected.",
                                            issues.len()
                                        )
                                    };
                                    self.audit_logger.log_timed(
                                        "SCAN",
                                        &mod_id,
                                        &mod_name,
                                        "SUCCESS",
                                        &summary,
                                        elapsed,
                                    );

                                    all_issues.extend(issues);
                                }
                                Err(err) => {
                                    if self.verbose_logging {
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
                                                .send(ScanEvent::ModuleProgressUpdate(
                                                    ModuleProgress {
                                                        module_id: mod_id.clone(),
                                                        progress_percent: 100,
                                                        current_step: "Module failed".to_string(),
                                                        log_message: Some(line),
                                                    },
                                                ))
                                                .await;
                                        }
                                    }

                                    let _ = event_tx
                                        .send(ScanEvent::ModuleFailed {
                                            module_id: mod_id.clone(),
                                            error: err.clone(),
                                        })
                                        .await;

                                    self.audit_logger.log_timed(
                                        "SCAN",
                                        &mod_id,
                                        &mod_name,
                                        "FAILED",
                                        &format!("Scan error: {}", err),
                                        elapsed,
                                    );
                                }
                            }
                        }
                        Err(join_err) => {
                            // A check that panicked; the release build unwinds
                            // too (#224). The module's findings are missing
                            // just as when its check is refused, so it is
                            // reported the same way: logged here, it left the
                            // run looking complete.
                            let Some((mod_id, mod_name)) = module_of_task.remove(&join_err.id())
                            else {
                                eprintln!("Scan task was aborted or failed: {}", join_err);
                                continue;
                            };
                            if let Ok(mut done) = finished_modules.lock() {
                                done.insert(mod_id.clone());
                            }
                            let err = format!("The check stopped unexpectedly: {}", join_err);
                            let _ = event_tx
                                .send(ScanEvent::ModuleFailed {
                                    module_id: mod_id.clone(),
                                    error: err.clone(),
                                })
                                .await;
                            self.audit_logger.log(
                                "SCAN",
                                &mod_id,
                                &mod_name,
                                "FAILED",
                                &format!("Scan error: {}", err),
                            );
                        }
                    }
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

    async fn finish_cancelled_scan(
        &self,
        event_tx: &Sender<ScanEvent>,
        completed_modules: usize,
        total_modules: usize,
    ) {
        let _ = event_tx
            .send(ScanEvent::ScanCancelled {
                completed_modules,
                total_modules,
            })
            .await;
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
        run_trace.section("repair run environment").await;
        run_trace.kv("winmedic", env!("CARGO_PKG_VERSION")).await;
        run_trace.kv("architecture", std::env::consts::ARCH).await;
        run_trace
            .kv(
                "mode",
                if options.dry_run {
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
                    options.create_vss && !options.dry_run,
                    self.restore_point.is_live(),
                ) {
                    (true, true) => "requested before the first repair",
                    (true, false) => "engine has no restore point service - none will be created",
                    (false, _) => "skipped",
                },
            )
            .await;
        run_trace.kv("selected repairs", pending.to_string()).await;

        let mut fixed_count = 0;
        let mut failed_count = 0;
        let mut processed = 0;
        let mut vss = VssRunOutcome::default();
        let mut outcomes: Vec<IssueRepairOutcome> = Vec::with_capacity(pending);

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
            if cancel.is_cancelled() {
                push_unstarted_cancelled(&mut outcomes, issues, &order);
                self.audit_logger.log(
                    "FIX",
                    "engine",
                    "Repair run",
                    "WARNING",
                    &format!("Cancelled before creating restore point ({pending} still open)."),
                );
                return RepairRunOutcome {
                    dry_run: false,
                    termination: RepairTermination::Cancelled { remaining: pending },
                    fixed_count: 0,
                    failed_count: 0,
                    vss,
                    issues: outcomes,
                };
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
            order = remaining_order;

            let mut vss_repair_error: Option<(bool, String)> = None;
            if !vss_indices.is_empty() {
                run_trace
                    .hint(
                        "VSS prerequisite repair selected; preparing VSS before creating the restore point",
                    )
                    .await;
                for (vss_pos, &idx) in vss_indices.iter().enumerate() {
                    if cancel.is_cancelled() {
                        push_unstarted_cancelled(&mut outcomes, issues, &vss_indices[vss_pos..]);
                        push_unstarted_cancelled(&mut outcomes, issues, &order);
                        let remaining = pending.saturating_sub(processed);
                        self.audit_logger.log(
                            "FIX",
                            "engine",
                            "Repair run",
                            "WARNING",
                            &format!(
                                "Cancelled before creating restore point ({remaining} still open)."
                            ),
                        );
                        return RepairRunOutcome {
                            dry_run: false,
                            termination: RepairTermination::Cancelled { remaining },
                            fixed_count,
                            failed_count,
                            vss,
                            issues: outcomes,
                        };
                    }
                    processed += 1;
                    let is_shadow_storage = issues[idx]
                        .id
                        .eq_ignore_ascii_case("storage_vss_shadowstorage_low");
                    let (step_outcome, issue_outcome) = self
                        .execute_single_repair(
                            &mut issues[idx],
                            processed,
                            pending,
                            options,
                            event_tx,
                            &cancel,
                        )
                        .await;
                    outcomes.push(issue_outcome);
                    match step_outcome {
                        SingleRepairOutcome::Fixed => fixed_count += 1,
                        SingleRepairOutcome::Failed(err) => {
                            failed_count += 1;
                            if vss_repair_error.is_none() {
                                vss_repair_error = Some((is_shadow_storage, err));
                            }
                        }
                        SingleRepairOutcome::Cancelled => {
                            push_unstarted_cancelled(
                                &mut outcomes,
                                issues,
                                &vss_indices[vss_pos + 1..],
                            );
                            push_unstarted_cancelled(&mut outcomes, issues, &order);
                            return RepairRunOutcome {
                                dry_run: false,
                                termination: RepairTermination::Cancelled {
                                    remaining: pending.saturating_sub(processed),
                                },
                                fixed_count,
                                failed_count,
                                vss,
                                issues: outcomes,
                            };
                        }
                    }
                }
            }

            if let Some((is_shadow_storage, vss_err)) = vss_repair_error {
                if !order.is_empty() {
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
                        .hint("no remaining repair runs without a new restore point unless the user says so")
                        .await;
                    let _ = event_tx
                        .send(RepairEvent::VssCompleted {
                            success: false,
                            message: message.clone(),
                        })
                        .await;
                    self.audit_logger.log(
                        "BACKUP",
                        "vss",
                        "System Restore Point",
                        "WARNING",
                        &message,
                    );
                    let unstarted = order.len();
                    let note = format!("Nothing else was repaired: {message}");
                    for &idx in &order {
                        issues[idx].fix_error = Some(note.clone());
                        outcomes.push(IssueRepairOutcome::from_issue(
                            &issues[idx],
                            IssueRepairDisposition::SkippedVssMissing {
                                reason: note.clone(),
                            },
                            None,
                        ));
                    }
                    self.audit_logger.log(
                        "FIX",
                        "engine",
                        "Repair run",
                        "WARNING",
                        &format!("{note} {unstarted} remaining selected repairs were not started."),
                    );
                    vss.success = Some(false);
                    vss.missing_aborted = true;
                    vss.message = Some(message);
                    return RepairRunOutcome {
                        dry_run: false,
                        termination: RepairTermination::RestorePointMissing,
                        fixed_count,
                        failed_count: failed_count + unstarted,
                        vss,
                        issues: outcomes,
                    };
                }
            } else if order.is_empty() {
                // Only VSS itself was selected and it has now been enabled;
                // there are no further repairs left to protect with a point.
                run_trace
                    .hint("VSS was the only selected repair; no restore point is needed after it")
                    .await;
            } else {
                vss.requested = true;
                let _ = event_tx.send(RepairEvent::VssStarted).await;
                let vss_started = Instant::now();
                let vss_outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    res = self
                        .restore_point
                        .create("WinMedic Auto-Restore Point (before repairs)") => Some(res),
                };
                let Some(vss_res) = vss_outcome else {
                    vss.elapsed = Some(vss_started.elapsed());
                    push_unstarted_cancelled(&mut outcomes, issues, &order);
                    let remaining = pending.saturating_sub(processed);
                    self.audit_logger.log(
                        "FIX",
                        "engine",
                        "Repair run",
                        "WARNING",
                        &format!(
                            "Cancelled while creating restore point ({remaining} still open)."
                        ),
                    );
                    return RepairRunOutcome {
                        dry_run: false,
                        termination: RepairTermination::Cancelled { remaining },
                        fixed_count,
                        failed_count,
                        vss,
                        issues: outcomes,
                    };
                };
                let vss_took = vss_started.elapsed();
                vss.elapsed = Some(vss_took);
                vss.success = Some(vss_res.success);
                vss.message = Some(vss_res.message.clone());
                run_trace
                    .time(format!("restore point took {:.2?}", vss_took))
                    .await;
                if !vss_res.success {
                    run_trace.explain_failure(&vss_res.message).await;
                }
                let _ = event_tx
                    .send(RepairEvent::VssCompleted {
                        success: vss_res.success,
                        message: vss_res.message.clone(),
                    })
                    .await;

                self.audit_logger.log(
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
                    let note = if fixed_count == 0 {
                        format!("Nothing was repaired: {}", vss_res.message)
                    } else {
                        format!("No further repairs were started: {}", vss_res.message)
                    };
                    for &idx in &order {
                        issues[idx].fix_error = Some(note.clone());
                        outcomes.push(IssueRepairOutcome::from_issue(
                            &issues[idx],
                            IssueRepairDisposition::SkippedVssMissing {
                                reason: note.clone(),
                            },
                            None,
                        ));
                    }
                    self.audit_logger.log(
                        "FIX",
                        "engine",
                        "Repair run",
                        "WARNING",
                        &format!("{note} {unstarted} selected repairs were not started."),
                    );
                    vss.missing_aborted = true;
                    return RepairRunOutcome {
                        dry_run: false,
                        termination: RepairTermination::RestorePointMissing,
                        fixed_count,
                        failed_count: failed_count + unstarted,
                        vss,
                        issues: outcomes,
                    };
                }
            }
        }

        for (pos, &idx) in order.iter().enumerate() {
            if cancel.is_cancelled() {
                push_unstarted_cancelled(&mut outcomes, issues, &order[pos..]);
                let remaining = pending.saturating_sub(processed);
                self.audit_logger.log(
                    "FIX",
                    "engine",
                    "Repair run",
                    "WARNING",
                    &format!("Cancelled after {processed} repairs ({remaining} still open)."),
                );
                return RepairRunOutcome {
                    dry_run: options.dry_run,
                    termination: RepairTermination::Cancelled { remaining },
                    fixed_count,
                    failed_count,
                    vss,
                    issues: outcomes,
                };
            }

            processed += 1;
            let (step_outcome, issue_outcome) = self
                .execute_single_repair(
                    &mut issues[idx],
                    processed,
                    pending,
                    options,
                    event_tx,
                    &cancel,
                )
                .await;
            outcomes.push(issue_outcome);
            match step_outcome {
                SingleRepairOutcome::Fixed => fixed_count += 1,
                SingleRepairOutcome::Failed(_) => failed_count += 1,
                SingleRepairOutcome::Cancelled => {
                    push_unstarted_cancelled(&mut outcomes, issues, &order[pos + 1..]);
                    return RepairRunOutcome {
                        dry_run: options.dry_run,
                        termination: RepairTermination::Cancelled {
                            remaining: pending.saturating_sub(processed),
                        },
                        fixed_count,
                        failed_count,
                        vss,
                        issues: outcomes,
                    };
                }
            }
        }

        RepairRunOutcome {
            dry_run: options.dry_run,
            termination: RepairTermination::Completed,
            fixed_count,
            failed_count,
            vss,
            issues: outcomes,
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
    order.sort_by_key(|&idx| {
        let issue = &issues[idx];
        (
            issue.effective_repair_phase(),
            RepairPhase::intra_phase_rank(issue),
        )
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
    use crate::engine::issue::{RiskScore, Severity};
    use crate::utils::crash_log::running_now;
    use crate::utils::debug_log::parse_debug_line;

    /// Deliberately a literal rather than `get_all_modules().len()`: derived
    /// from the registry these assertions would be tautologies, and would stop
    /// noticing a module that quietly fell out of it.
    const MODULE_COUNT: usize = 17;

    fn sample_issues() -> Vec<Issue> {
        vec![
            Issue::new(
                "test_1",
                "system_integrity",
                "Critical Issue",
                "Category",
                Severity::Critical,
                RiskScore::Low,
                "Description",
                "Details",
                "Fix",
                vec!["Step 1".to_string()],
            ),
            Issue::new(
                "test_2",
                "storage",
                "Warning Issue",
                "Category",
                Severity::Warning,
                RiskScore::Low,
                "Description",
                "Details",
                "Fix",
                vec!["Step 1".to_string()],
            ),
        ]
    }

    #[test]
    fn test_health_score_calculation() {
        let mut issues = sample_issues();

        // 100 - 25 (Critical) - 10 (Warning) = 65
        let score = DiagnosticEngine::calculate_health_score(&issues);
        assert_eq!(score, 65);

        // After fixing the critical issue: 100 - 10 = 90
        issues[0].is_fixed = true;
        let score_after_fix = DiagnosticEngine::calculate_health_score(&issues);
        assert_eq!(score_after_fix, 90);
    }

    /// A step for the user to take is not one the repair "would run".
    #[test]
    fn a_simulation_counts_only_the_steps_the_repair_takes() {
        use crate::engine::issue::BY_HAND;
        let steps = |steps: &[&str]| steps.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            simulation_summary(&steps(&["reg delete x", "net start y"])),
            "Simulation: 2 step(s) would run. Nothing was changed."
        );
        let by_hand = format!("{BY_HAND}Lower the memory frequency in BIOS");
        assert_eq!(
            simulation_summary(&steps(&["bcdedit /bootsequence {memdiag}", &by_hand])),
            "Simulation: 1 step(s) would run; 1 more are yours to take by hand. Nothing was changed."
        );
    }

    #[tokio::test]
    async fn test_dry_run_does_not_mark_issues_fixed() {
        let engine = DiagnosticEngine::with_modules(Vec::new());
        let mut issues = sample_issues();
        let (tx, mut rx) = channel::<RepairEvent>(100);

        let options = RepairOptions {
            create_vss: true,
            dry_run: true,
            verbose_logging: false,
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.fixed_count, 2, "both issues should be simulated");
        assert_eq!(outcome.failed_count, 0);
        assert!(
            issues.iter().all(|i| !i.is_fixed),
            "a simulation must not mark anything as fixed"
        );
        assert_eq!(
            DiagnosticEngine::calculate_health_score(&issues),
            65,
            "health score must be unaffected by a simulation"
        );

        let mut saw_dry_run_start = false;
        let mut saw_vss = false;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::DryRunStarted { issue_count } => {
                    saw_dry_run_start = true;
                    assert_eq!(issue_count, 2);
                }
                RepairEvent::VssStarted => saw_vss = true,
                _ => {}
            }
        }
        assert!(saw_dry_run_start);
        assert!(!saw_vss, "a simulation must not create a restore point");
    }

    /// Every constructor records nothing, so a test that runs a scan or a
    /// repair leaves the developer's own audit log alone.
    #[test]
    fn a_default_engine_records_nothing() {
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());

        assert!(!DiagnosticEngine::from_modules(Vec::new(), false).records_audit_log());
        assert!(!DiagnosticEngine::with_runner(&AppConfig::default(), mock).records_audit_log());
        assert!(!DiagnosticEngine::with_modules(Vec::new()).records_audit_log());
    }

    /// The logger an entry point hands the engine is the one a run writes to.
    #[tokio::test]
    async fn a_run_is_recorded_in_the_log_it_was_given() {
        let dir =
            std::env::temp_dir().join(format!("winmedic_engine_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
        let engine = DiagnosticEngine::with_modules(Vec::new()).with_audit_log(logger.clone());
        let (tx, _rx) = channel::<RepairEvent>(100);

        let options = RepairOptions {
            create_vss: false,
            dry_run: true,
            verbose_logging: false,
        };
        engine
            .run_repairs(&mut sample_issues(), options, tx, CancellationToken::new())
            .await;

        let history = logger.get_history();
        assert!(
            history
                .iter()
                .any(|e| e.action_type == "DRYRUN" && e.title == "Repair simulation"),
            "{:?}",
            history
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A module whose every repair answers `self.0`, so a test sees what the
    /// engine makes of that answer and nothing reaches the machine.
    struct Answers(Result<&'static str, &'static str>);

    #[async_trait::async_trait]
    impl DiagnosticModule for Answers {
        fn id(&self) -> &'static str {
            "answers"
        }
        fn name(&self) -> &'static str {
            "Answers"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn icon(&self) -> &'static str {
            ""
        }
        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            Ok(Vec::new())
        }
        async fn fix(
            &self,
            _issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            self.0.map(str::to_string).map_err(str::to_string)
        }
    }

    /// A module whose check and repair panic, as a parser meeting output it
    /// did not expect can.
    struct Panics;

    #[async_trait::async_trait]
    impl DiagnosticModule for Panics {
        fn id(&self) -> &'static str {
            "panics"
        }
        fn name(&self) -> &'static str {
            "Panics"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn icon(&self) -> &'static str {
            ""
        }
        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            panic!("unexpected tool output")
        }
        async fn fix(
            &self,
            _issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            panic!("unexpected tool output")
        }
    }

    /// A module that reports what a crash log would name as running: in the
    /// title of its finding, and as the message of its repair.
    struct Names;

    #[async_trait::async_trait]
    impl DiagnosticModule for Names {
        fn id(&self) -> &'static str {
            "names"
        }
        fn name(&self) -> &'static str {
            "Names"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn icon(&self) -> &'static str {
            ""
        }
        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            Ok(vec![Issue::new(
                "names_issue",
                "names",
                running_now().unwrap_or_default(),
                "Category",
                Severity::Warning,
                RiskScore::Low,
                "",
                "",
                "",
                vec![],
            )])
        }
        async fn fix(
            &self,
            _issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            Ok(running_now().unwrap_or_default())
        }
    }

    #[tokio::test]
    async fn a_check_and_a_repair_run_under_their_names_for_the_crash_log() {
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Names)]);
        let (tx, _rx) = channel::<ScanEvent>(50);
        let mut issues = engine.run_scan(tx, CancellationToken::new()).await;
        assert_eq!(issues[0].title, "check 'names'");

        let (tx, mut rx) = channel::<RepairEvent>(50);
        engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;
        let mut finished = None;
        while let Ok(evt) = rx.try_recv() {
            if let RepairEvent::FixFinished { result, .. } = evt {
                finished = Some(result);
            }
        }
        assert_eq!(
            finished,
            Some(Ok(Repaired::Changed(
                "repair 'names_issue' of names".to_string()
            )))
        );
    }

    /// A repair that panics fails like one that returned an error, and the
    /// run goes on to the next one (#224). The window waits for the run's end,
    /// which a panic that took the run with it would never send.
    #[tokio::test]
    async fn a_repair_that_panics_is_reported_as_failed_and_the_run_goes_on() {
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(Panics),
            Arc::new(Answers(Ok("repaired"))),
        ]);
        let panicking = Issue::new(
            "panics_issue",
            "panics",
            "Panicking issue",
            "Category",
            Severity::Warning,
            RiskScore::Low,
            "Description",
            "Details",
            "Fix",
            vec![],
        );
        let mut issues = vec![panicking, answered_issue()];
        let (tx, mut rx) = channel::<RepairEvent>(100);

        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 1));
        assert!(
            issues[0].fix_error.as_deref().is_some_and(|e| {
                e.starts_with("The repair stopped unexpectedly: ")
                    && e.contains("unexpected tool output")
            }),
            "{:?}",
            issues[0].fix_error
        );
        assert!(issues[1].is_fixed);
        let mut completed = None;
        while let Ok(evt) = rx.try_recv() {
            if let RepairEvent::AllRepairsCompleted {
                fixed_count,
                failed_count,
            } = evt
            {
                completed = Some((fixed_count, failed_count));
            }
        }
        assert_eq!(completed, Some((1, 1)));
    }

    /// A check that panics counts as failed, like one that was refused, and
    /// so reaches the exit code; it used to be only printed.
    #[tokio::test]
    async fn a_check_that_panics_is_reported_as_failed() {
        let engine =
            DiagnosticEngine::with_modules(vec![Arc::new(Panics), Arc::new(Answers(Ok("")))]);
        let (tx, mut rx) = channel::<ScanEvent>(50);
        engine.run_scan(tx, CancellationToken::new()).await;

        let mut failed = Vec::new();
        let mut finished = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            match evt {
                ScanEvent::ModuleFailed { module_id, error } => failed.push((module_id, error)),
                ScanEvent::ModuleFinished { module_id, .. } => finished.push(module_id),
                _ => {}
            }
        }
        assert_eq!(finished, ["answers"]);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].0, "panics");
        assert!(
            failed[0].1.contains("unexpected tool output"),
            "{}",
            failed[0].1
        );
    }

    /// Without a new restore point nothing is repaired, and the run says why.
    #[tokio::test]
    async fn no_repair_runs_when_windows_creates_no_restore_point() {
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("repaired")))])
            .with_restore_points(RestorePointService::declined());
        let mut issues = vec![answered_issue()];
        let (tx, mut rx) = channel(50);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };

        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(
            outcome.counts(),
            (0, 1),
            "the exit code counts it as failed"
        );
        let mut missing = None;
        while let Ok(event) = rx.try_recv() {
            match event {
                RepairEvent::FixStarted { .. } => panic!("a repair started"),
                RepairEvent::RestorePointMissing { message } => missing = Some(message),
                _ => {}
            }
        }
        assert!(missing.is_some_and(|m| m.contains("restore point")));
        assert!(!issues[0].is_fixed);
        assert!(
            issues[0]
                .fix_error
                .as_deref()
                .is_some_and(|e| e.starts_with("Nothing was repaired: ")),
            "{:?}",
            issues[0].fix_error
        );
    }

    /// The details of the run's `BACKUP` entry in the audit log, and the
    /// entries of the run, with the restore point coming from `service`.
    async fn restore_point_audit_entry(
        name: &str,
        service: RestorePointService,
    ) -> (
        crate::safety::audit::AuditEntry,
        Vec<crate::safety::audit::AuditEntry>,
        Vec<Issue>,
    ) {
        let dir =
            std::env::temp_dir().join(format!("winmedic_engine_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("repaired")))])
            .with_restore_points(service)
            .with_audit_log(logger.clone());
        let mut issues = vec![answered_issue()];
        let (tx, _rx) = channel(50);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };

        engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        let history = logger.get_history();
        let text = std::fs::read_to_string(dir.join("audit.log")).unwrap();
        let _ = std::fs::remove_dir_all(dir);
        let backup = history
            .iter()
            .find(|e| e.action_type == "BACKUP" && e.module_id == "vss")
            .unwrap_or_else(|| panic!("no BACKUP entry: {history:?}"))
            .clone();
        // The line a person reads says the same as the entry.
        assert!(
            text.lines().any(|line| line.ends_with(&format!(
                "[BACKUP] [vss] System Restore Point -> {} | {}",
                backup.status, backup.details
            ))),
            "{text}"
        );
        (backup, history, issues)
    }

    /// ` (12 s)` at the end of `details`, after `message`. The time is the
    /// one the run measured, so the test does not say which number it is.
    fn assert_ends_with_seconds(details: &str, message: &str) {
        let seconds = details
            .strip_prefix(message)
            .and_then(|rest| rest.strip_prefix(" ("))
            .and_then(|rest| rest.strip_suffix(" s)"));
        assert!(
            seconds.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
            "{details}"
        );
    }

    /// #319. The audit log says how long a restore point took that was
    /// created.
    #[tokio::test]
    async fn the_audit_log_says_how_long_the_restore_point_took() {
        let (backup, _, issues) =
            restore_point_audit_entry("vss_created", RestorePointService::created()).await;

        assert_eq!(backup.status, "SUCCESS");
        assert_ends_with_seconds(&backup.details, "A VSS restore point was created.");
        assert!(issues[0].is_fixed, "the repairs ran after it");
    }

    /// #319. And how long one took that Windows did not create. The time is
    /// in that entry only: not in the run's own entry, and not in what the
    /// window shows for the repairs that did not start.
    #[tokio::test]
    async fn the_audit_log_says_how_long_a_missing_restore_point_took() {
        let (backup, history, issues) =
            restore_point_audit_entry("vss_declined", RestorePointService::declined()).await;
        let message = RestorePointOutcome::Throttled.message();

        assert_eq!(backup.status, "WARNING");
        assert_ends_with_seconds(&backup.details, &message);

        let nothing_repaired = format!("Nothing was repaired: {message}");
        assert_eq!(
            issues[0].fix_error.as_deref(),
            Some(nothing_repaired.as_str())
        );
        let run = history
            .iter()
            .find(|e| e.action_type == "FIX" && e.module_id == "engine")
            .unwrap_or_else(|| panic!("no entry for the run: {history:?}"));
        assert_eq!(
            run.details,
            format!("{nothing_repaired} 1 selected repairs were not started.")
        );
    }

    /// #264. A run with nothing to repair asks Windows for no restore point:
    /// advice is not repaired, and neither is an unticked finding.
    #[tokio::test]
    async fn a_run_with_nothing_to_repair_creates_no_restore_point() {
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("repaired")))])
            .with_restore_points(RestorePointService::declined());
        let mut unticked = answered_issue();
        unticked.is_selected = false;
        let mut issues = vec![answered_issue().with_advice_only(), unticked];
        let (tx, mut rx) = channel(50);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };

        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (0, 0));
        let mut completed = false;
        while let Ok(event) = rx.try_recv() {
            match event {
                RepairEvent::VssStarted | RepairEvent::RestorePointMissing { .. } => {
                    panic!("a restore point was asked for: {event:?}")
                }
                RepairEvent::AllRepairsCompleted { .. } => completed = true,
                _ => {}
            }
        }
        assert!(completed);
        assert!(issues.iter().all(|i| i.fix_error.is_none()));
    }

    /// Told to go on without one, the run repairs.
    #[tokio::test]
    async fn without_a_restore_point_requested_the_repairs_run() {
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("repaired")))])
            .with_restore_points(RestorePointService::declined());
        let mut issues = vec![answered_issue()];
        let (tx, _rx) = channel(50);

        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 0));
    }

    fn answered_issue() -> Issue {
        Issue::new(
            "answers_issue",
            "answers",
            "Answered issue",
            "Category",
            Severity::Warning,
            RiskScore::Low,
            "Description",
            "Details",
            "Fix",
            vec![],
        )
    }

    const LIVE: RepairOptions = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };

    /// A failed repair stays failed on the issue, in the events and in the
    /// audit log, and counts towards the failures the exit code is made of.
    #[tokio::test]
    async fn a_failed_repair_is_reported_as_failed() {
        let dir =
            std::env::temp_dir().join(format!("winmedic_engine_failed_fix_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
        let error = "sc config wuauserv failed: Zugriff verweigert";
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Err(error)))])
            .with_audit_log(logger.clone());
        let mut issues = vec![answered_issue()];
        let (tx, mut rx) = channel::<RepairEvent>(100);

        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (0, 1));
        assert!(!issues[0].is_fixed);
        assert_eq!(issues[0].fix_error.as_deref(), Some(error));

        let mut finished = None;
        let mut completed = None;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::FixFinished { result, .. } => finished = Some(result),
                RepairEvent::AllRepairsCompleted {
                    fixed_count,
                    failed_count,
                } => completed = Some((fixed_count, failed_count)),
                _ => {}
            }
        }
        assert_eq!(finished, Some(Err(error.to_string())));
        assert_eq!(completed, Some((0, 1)));

        let history = logger.get_history();
        assert!(
            history
                .iter()
                .any(|e| e.action_type == "FIX" && e.status == "FAILED" && e.details == error),
            "{:?}",
            history
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A repair that takes effect at the next restart counts as done, but
    /// leaves the issue pending rather than fixed, and out of the next run.
    #[tokio::test]
    async fn a_repair_that_needs_a_restart_stays_pending() {
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok(
            "Takes effect after a restart.",
        )))]);
        let mut issue = answered_issue().with_requires_reboot(true);
        issue.is_selected = true;
        let mut issues = vec![issue];
        let (tx, _rx) = channel::<RepairEvent>(100);

        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 0));
        assert!(issues[0].is_reboot_pending);
        assert!(!issues[0].is_fixed);
        assert!(!issues[0].will_repair());
    }

    /// Why [`FindsNothing`] removes nothing.
    const KEPT: &str = "Windows keeps both packages.";

    /// A module whose every repair runs and finds nothing to remove, as the
    /// WinSxS cleanup does on a PC whose only reclaimable packages are the
    /// 24H2 checkpoint update and its FoD metadata.
    struct FindsNothing;

    #[async_trait::async_trait]
    impl DiagnosticModule for FindsNothing {
        fn id(&self) -> &'static str {
            "finds_nothing"
        }
        fn name(&self) -> &'static str {
            "Finds nothing"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn icon(&self) -> &'static str {
            ""
        }
        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            Ok(Vec::new())
        }
        async fn fix(
            &self,
            _issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            Err("the engine asks repair(), not fix()".to_string())
        }
        async fn repair(
            &self,
            _issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<Repaired, String> {
            Ok(Repaired::NothingToRemove(KEPT.to_string()))
        }
    }

    /// A repair that found nothing to remove did not fail (#228): the finding
    /// is settled and says why, nothing waits for a restart, and neither the
    /// audit log nor the exit code counts a failure.
    #[tokio::test]
    async fn a_repair_with_nothing_to_remove_is_settled_not_failed() {
        let dir = std::env::temp_dir().join(format!(
            "winmedic_engine_nothing_to_remove_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(FindsNothing)])
            .with_audit_log(logger.clone());
        let mut issues = vec![Issue {
            module_id: "finds_nothing".to_string(),
            is_selected: true,
            ..answered_issue().with_requires_reboot(true)
        }];
        let (tx, mut rx) = channel::<RepairEvent>(100);

        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 0));
        assert!(issues[0].is_fixed);
        assert!(!issues[0].is_reboot_pending);
        assert_eq!(issues[0].fix_error, None);
        assert_eq!(issues[0].nothing_to_remove.as_deref(), Some(KEPT));

        let mut finished = None;
        while let Ok(evt) = rx.try_recv() {
            if let RepairEvent::FixFinished { result, .. } = evt {
                finished = Some(result);
            }
        }
        assert_eq!(
            finished,
            Some(Ok(Repaired::NothingToRemove(KEPT.to_string())))
        );

        let history = logger.get_history();
        assert!(
            history.iter().any(|e| e.action_type == "FIX"
                && e.status == "SUCCESS"
                && e.details == format!("Nothing to remove: {KEPT}")),
            "{history:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn test_cancelled_repairs_stop_before_first_fix() {
        let engine = DiagnosticEngine::with_modules(Vec::new());
        let mut issues = sample_issues();
        let (tx, mut rx) = channel::<RepairEvent>(100);

        let cancel = CancellationToken::new();
        cancel.cancel();

        let options = RepairOptions {
            create_vss: false,
            dry_run: false,
            verbose_logging: false,
        };
        let outcome = engine.run_repairs(&mut issues, options, tx, cancel).await;

        assert_eq!(outcome.counts(), (0, 0));
        assert!(issues.iter().all(|i| !i.is_fixed));

        let mut cancelled_remaining = None;
        while let Ok(evt) = rx.try_recv() {
            if let RepairEvent::RepairsCancelled { remaining, .. } = evt {
                cancelled_remaining = Some(remaining);
            }
        }
        assert_eq!(cancelled_remaining, Some(2));
    }

    #[tokio::test]
    async fn test_cancelled_repairs_with_create_vss_stop_before_and_during_vss() {
        // 1. Pre-cancelled before VSS starts: never enters VSS.
        let engine = DiagnosticEngine::with_modules(Vec::new())
            .with_restore_points(RestorePointService::pending());
        let mut issues = sample_issues();
        let (tx, mut rx) = channel::<RepairEvent>(100);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let options = RepairOptions {
            create_vss: true,
            dry_run: false,
            verbose_logging: false,
        };
        let outcome = engine.run_repairs(&mut issues, options, tx, cancel).await;
        assert_eq!(outcome.counts(), (0, 0));
        let mut saw_vss = false;
        let mut cancelled_remaining = None;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::VssStarted => saw_vss = true,
                RepairEvent::RepairsCancelled { remaining, .. } => {
                    cancelled_remaining = Some(remaining)
                }
                _ => {}
            }
        }
        assert!(!saw_vss, "pre-cancelled run must not start VSS");
        assert_eq!(cancelled_remaining, Some(2));

        // 2. Cancelled mid-VSS: aborts waiting on slow VSS and emits RepairsCancelled.
        let (tx2, mut rx2) = channel::<RepairEvent>(100);
        let cancel2 = CancellationToken::new();
        let trigger = cancel2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            trigger.cancel();
        });
        let outcome2 = engine.run_repairs(&mut issues, options, tx2, cancel2).await;
        assert_eq!(outcome2.counts(), (0, 0));
        let mut saw_vss2 = false;
        let mut cancelled_remaining2 = None;
        while let Ok(evt) = rx2.try_recv() {
            match evt {
                RepairEvent::VssStarted => saw_vss2 = true,
                RepairEvent::RepairsCancelled { remaining, .. } => {
                    cancelled_remaining2 = Some(remaining)
                }
                _ => {}
            }
        }
        assert!(saw_vss2);
        assert_eq!(cancelled_remaining2, Some(2));
    }

    #[tokio::test]
    async fn test_unknown_module_records_fix_error_and_audit_entry() {
        let dir = std::env::temp_dir().join(format!(
            "winmedic_runner_unknown_mod_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let audit = AuditLogger::with_dir_and_size(dir.clone(), 1024 * 1024);
        let engine = DiagnosticEngine::with_modules(Vec::new()).with_audit_log(audit.clone());

        let mut issues = vec![Issue::new(
            "ghost_issue",
            "no_such_module",
            "Ghost issue",
            "Ghost",
            Severity::Warning,
            RiskScore::Low,
            "Desc",
            "Tech",
            "Fix",
            vec![],
        )];
        let (tx, _rx) = channel::<RepairEvent>(32);
        let options = RepairOptions {
            create_vss: false,
            dry_run: false,
            verbose_logging: false,
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (0, 1));
        assert_eq!(issues[0].fix_error.as_deref(), Some("Module not found"));
        let history = audit.get_history();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, "FAILED");
        assert_eq!(history[0].module_id, "no_such_module");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_cancelled_scan_reports_progress() {
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let engine = DiagnosticEngine::with_runner(&AppConfig::default(), mock);
        let (tx, mut rx) = channel::<ScanEvent>(200);

        let cancel = CancellationToken::new();
        cancel.cancel();

        let issues = engine.run_scan(tx, cancel).await;
        assert!(issues.is_empty());

        let mut cancelled = None;
        while let Ok(evt) = rx.try_recv() {
            if let ScanEvent::ScanCancelled {
                completed_modules,
                total_modules,
            } = evt
            {
                cancelled = Some((completed_modules, total_modules));
            }
        }
        assert_eq!(cancelled, Some((0, MODULE_COUNT)));
    }

    #[tokio::test]
    async fn test_run_scan_emits_events_and_completes() {
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let engine = DiagnosticEngine::with_runner(&AppConfig::default(), mock);
        let (tx, mut rx) = channel::<ScanEvent>(200);
        let drain = tokio::spawn(async move {
            let mut events = Vec::new();
            while let Some(evt) = rx.recv().await {
                events.push(evt);
            }
            events
        });

        let _issues = engine.run_scan(tx, CancellationToken::new()).await;
        let events = drain.await.expect("event collector task should complete");

        let mut started_modules = Vec::new();
        let mut finished_or_failed = 0;
        let mut saw_completed = false;

        for evt in events {
            match evt {
                ScanEvent::ModuleStarted(id) => started_modules.push(id),
                ScanEvent::ModuleFinished { .. } | ScanEvent::ModuleFailed { .. } => {
                    finished_or_failed += 1;
                }
                ScanEvent::ScanCompleted { .. } => saw_completed = true,
                _ => {}
            }
        }

        assert_eq!(
            started_modules.len(),
            MODULE_COUNT,
            "every registered module should start"
        );
        assert_eq!(
            finished_or_failed, MODULE_COUNT,
            "every registered module should finish or fail"
        );
        assert!(saw_completed, "scan should emit ScanCompleted");
    }

    #[tokio::test]
    async fn test_diagnostic_engine_with_mock_runner() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};

        let mock = MockCommandRunner::new();
        // Mock DISM corruption
        mock.add_response(
            "dism.exe",
            CmdOutput::ok(
                "The component store is repairable. The operation completed successfully.",
            ),
        );
        // Mock disabled Windows Update and VSS services, in real `sc qc` output
        use crate::utils::service::test_support::sc_qc_output;
        mock.add_response("qc wuauserv", CmdOutput::ok(sc_qc_output("wuauserv", 4)));
        mock.add_response("qc vss", CmdOutput::ok(sc_qc_output("vss", 4)));
        mock.add_response("qc bits", CmdOutput::ok(sc_qc_output("bits", 2)));
        mock.add_response("qc cryptsvc", CmdOutput::ok(sc_qc_output("cryptsvc", 2)));
        mock.add_response("dirty query C:", CmdOutput::ok("Volume - C: is clean"));
        mock.add_response("Get-PhysicalDisk", CmdOutput::ok("S1|eui.1|Healthy|OK|SSD"));
        mock.add_response("Resolve-DnsName", CmdOutput::ok("8.8.8.8"));
        mock.add_response(
            "Protocol_Catalog9",
            CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
                "../../tests/fixtures/console/reg_query_winsock_catalog.bin"
            ))),
        );
        mock.add_response("Level=1", CmdOutput::ok(""));
        mock.add_response("WHEA-Logger", CmdOutput::ok(""));

        // The integrity module reads no CBS.log or ReAgent.xml of the machine
        // running the tests: what DISM last wrote there decides whether
        // "repairable" is damage.
        let runner: Arc<dyn CommandRunner> = Arc::new(mock);
        let mut modules =
            get_all_modules_with_runner(&ModuleConfig::from(&AppConfig::default()), runner.clone());
        modules.retain(|module| module.id() != "system_integrity");
        let nowhere = std::env::temp_dir().join("winmedic-engine-test-no-such-file");
        modules.push(Arc::new(
            crate::modules::system_integrity::SystemIntegrityModule::with_runner_and_cbs_log(
                runner,
                nowhere.clone(),
            )
            .with_reagent_xml(nowhere)
            .with_downloads(None),
        ));
        let engine = DiagnosticEngine::with_modules(modules);
        let (tx, mut rx) = channel::<ScanEvent>(200);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let issues = engine.run_scan(tx, CancellationToken::new()).await;
        let _ = drain.await;

        // Should detect DISM corruption and disabled WU / VSS services
        assert!(issues.iter().any(|i| i.id == "sys_dism_corrupt"));
        assert!(issues.iter().any(|i| i.id == "wu_svc_disabled_wuauserv"));
        assert!(issues.iter().any(|i| i.id == "sys_vss_disabled"));
    }

    #[tokio::test]
    async fn test_verbose_scan_and_repair_emits_debug_logs() {
        let config = AppConfig {
            verbose_logging: true,
            ..Default::default()
        };
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let engine = DiagnosticEngine::with_runner(&config, mock);
        assert!(engine.verbose_logging);

        let (tx, mut rx) = channel::<ScanEvent>(200);
        let drain = tokio::spawn(async move {
            let mut saw_debug_log = false;
            while let Some(evt) = rx.recv().await {
                if let ScanEvent::ModuleProgressUpdate(prog) = evt
                    && let Some(log) = prog.log_message
                    && parse_debug_line(&log).is_some()
                {
                    saw_debug_log = true;
                }
            }
            saw_debug_log
        });
        let _issues = engine.run_scan(tx, CancellationToken::new()).await;

        let saw_debug_log = drain.await.expect("event collector task should complete");
        assert!(
            saw_debug_log,
            "verbose scan should emit lines the UI recognises as traces"
        );
    }

    /// Verbose mode is what the user reaches for once a repair has failed, so
    /// the failing path in particular has to say what went wrong and what the
    /// error code means — not just repeat the message.
    #[tokio::test]
    async fn a_failed_repair_is_explained_in_the_verbose_log() {
        let (tx, mut rx) = channel::<RepairEvent>(200);
        let trace = RepairTrace::new(&tx, "storage_dirty_bit", true);

        trace
            .explain_failure("Failed to spawn command 'chkdsk.exe': Access is denied. (os error 5)")
            .await;

        let mut lines = Vec::new();
        while let Ok(RepairEvent::FixOutput { line, .. }) = rx.try_recv() {
            lines.push(line);
        }

        assert!(
            lines.iter().all(|l| parse_debug_line(l).is_some()),
            "every explanation line must be tagged as a trace: {:?}",
            lines
        );
        let joined = lines.join("\n");
        assert!(joined.contains("ACCESS_DENIED"), "{}", joined);
        assert!(joined.contains("never started"), "{}", joined);
        assert!(
            joined.contains("security driver"),
            "the likely causes must be listed: {}",
            joined
        );
    }

    /// An empty failure message is the specific case that sent the user looking
    /// at the log in the first place, so it gets called out by name.
    #[tokio::test]
    async fn an_empty_failure_message_is_called_out() {
        let (tx, mut rx) = channel::<RepairEvent>(200);
        let trace = RepairTrace::new(&tx, "sys_clean_recycle_bin", true);

        trace
            .explain_failure("Failed to empty the Recycle Bin:")
            .await;

        let mut joined = String::new();
        while let Ok(RepairEvent::FixOutput { line, .. }) = rx.try_recv() {
            joined.push_str(&line);
            joined.push('\n');
        }
        assert!(
            joined.contains("discarded its own error text"),
            "{}",
            joined
        );
    }

    #[tokio::test]
    async fn a_trace_stays_silent_when_verbose_logging_is_off() {
        let (tx, mut rx) = channel::<RepairEvent>(16);
        let trace = RepairTrace::new(&tx, "storage_dirty_bit", false);

        trace.section("nothing").await;
        trace.kv("key", "value").await;
        trace.explain_failure("boom (os error 5)").await;

        assert!(rx.try_recv().is_err());
    }

    /// A recording test module that records every repaired `issue_id` in
    /// execution order into a shared log, optionally failing specific IDs.
    struct RecordingModule {
        id: &'static str,
        log: Arc<std::sync::Mutex<Vec<String>>>,
        fail_ids: Vec<&'static str>,
    }

    impl RecordingModule {
        fn new(id: &'static str, log: Arc<std::sync::Mutex<Vec<String>>>) -> Self {
            Self {
                id,
                log,
                fail_ids: Vec::new(),
            }
        }

        fn failing(
            id: &'static str,
            log: Arc<std::sync::Mutex<Vec<String>>>,
            fail_ids: Vec<&'static str>,
        ) -> Self {
            Self { id, log, fail_ids }
        }
    }

    #[async_trait::async_trait]
    impl DiagnosticModule for RecordingModule {
        fn id(&self) -> &'static str {
            self.id
        }
        fn name(&self) -> &'static str {
            self.id
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn icon(&self) -> &'static str {
            ""
        }
        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            Ok(Vec::new())
        }
        async fn fix(
            &self,
            issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            self.log.lock().unwrap().push(issue_id.to_string());
            if self.fail_ids.contains(&issue_id) {
                Err(format!("{issue_id} failed"))
            } else {
                Ok(format!("{issue_id} fixed"))
            }
        }
    }

    fn phase_issue(id: &str, module_id: &str, requires_reboot: bool) -> Issue {
        let mut issue = Issue::new(
            id,
            module_id,
            id,
            "Category",
            Severity::Warning,
            RiskScore::Low,
            "Desc",
            "Details",
            "Fix",
            vec!["Step".to_string()],
        )
        .with_requires_reboot(requires_reboot);
        issue.is_selected = true;
        issue
    }

    #[tokio::test]
    async fn run_repairs_executes_in_deterministic_phase_order_preserving_stability() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let modules: Vec<Arc<dyn DiagnosticModule>> = vec![
            Arc::new(RecordingModule::new("clock_restart", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
            Arc::new(RecordingModule::new("tweaks", log.clone())),
            Arc::new(RecordingModule::new("windows_updates", log.clone())),
            Arc::new(RecordingModule::new("system_cleaner", log.clone())),
            Arc::new(RecordingModule::new("storage", log.clone())),
            Arc::new(RecordingModule::new("system_integrity", log.clone())),
        ];
        let engine = DiagnosticEngine::with_modules(modules);

        // Deliberately scrambled reverse/interleaved scan completion order:
        let mut issues = vec![
            phase_issue("storage_dirty_bit", "storage", true), // Phase 6
            phase_issue("sys_sfc_corrupt", "system_integrity", false), // Phase 5
            phase_issue("sys_dism_corrupt", "system_integrity", false), // Phase 4
            phase_issue("storage_ssd_trim_disabled", "storage", false), // Phase 3 (a)
            phase_issue("sys_clean_system_temp", "system_cleaner", false), // Phase 3 (b)
            phase_issue("wu_svc_disabled_wuauserv", "windows_updates", false), // Phase 2 (a)
            phase_issue("tweak_bcd_numproc", "tweaks", true),  // Phase 2 (b)
            phase_issue("tweak_hosts_blocks_windows", "tweaks", false), // Phase 1 (a)
            phase_issue("net_nrpt_orphaned", "network", false), // Phase 1 (b)
            phase_issue("clock_offset", "clock_restart", false), // Phase 1 (c)
            phase_issue("net_winsock_corrupt", "network", true), // Phase 6 (b)
        ];

        let (tx, _rx) = channel::<RepairEvent>(200);
        let outcome = engine
            .run_repairs(&mut issues, LIVE, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (11, 0));
        let executed = log.lock().unwrap().clone();
        assert_eq!(
            executed,
            vec![
                // Phase 1 (stable relative order)
                "tweak_hosts_blocks_windows",
                "net_nrpt_orphaned",
                "clock_offset",
                // Phase 2 (stable relative order)
                "wu_svc_disabled_wuauserv",
                "tweak_bcd_numproc",
                // Phase 3 (stable relative order)
                "storage_ssd_trim_disabled",
                "sys_clean_system_temp",
                // Phase 4
                "sys_dism_corrupt",
                // Phase 5
                "sys_sfc_corrupt",
                // Phase 6 (stable relative order)
                "storage_dirty_bit",
                "net_winsock_corrupt",
            ]
        );
    }

    #[test]
    fn phase1_repair_order_puts_network_time_services_before_network_fixes_and_clock_offset() {
        // Worst-case reverse scan completion order: clock_offset first, network
        // and hosts fixes in the middle, prerequisite services last, plus a
        // reboot-requiring service (Dnscache) and Phase 2 Bluetooth service.
        let scrambled = vec![
            phase_issue("clock_offset", "clock_restart", false),
            phase_issue("tweak_svc_bthserv", "tweaks", false),
            phase_issue("net_dns_failure", "network", false),
            phase_issue("tweak_hosts_blocks_windows", "tweaks", false),
            phase_issue("net_nrpt_orphaned", "network", false),
            phase_issue("tweak_svc_dnscache", "tweaks", true),
            phase_issue("tweak_svc_w32time", "tweaks", false),
            phase_issue("tweak_svc_dhcp", "tweaks", false),
            phase_issue("tweak_svc_nsi", "tweaks", false),
            phase_issue("tweak_svc_wcmsvc", "tweaks", false),
            phase_issue("tweak_svc_wlansvc", "tweaks", false),
        ];

        fn ordered_ids(issues: &[Issue]) -> Vec<&str> {
            repair_order(issues)
                .into_iter()
                .map(|idx| issues[idx].id.as_str())
                .collect()
        }

        let forward = ordered_ids(&scrambled);
        assert_eq!(
            forward,
            vec![
                // Tier 0: prerequisite network & time services
                "tweak_svc_w32time",
                "tweak_svc_dhcp",
                "tweak_svc_nsi",
                "tweak_svc_wcmsvc",
                "tweak_svc_wlansvc",
                // Tier 1: hosts & network/DNS/NRPT fixes (stable relative order)
                "net_dns_failure",
                "tweak_hosts_blocks_windows",
                "net_nrpt_orphaned",
                // Tier 2: clock_offset
                "clock_offset",
                // Phase 2: non-Phase-1 services stay after Phase 1
                "tweak_svc_bthserv",
                "tweak_svc_dnscache",
            ]
        );

        // Regardless of input permutation, every tier boundary must hold.
        let mut reversed = scrambled.clone();
        reversed.reverse();
        let rev = ordered_ids(&reversed);
        let pos = |list: &[&str], id: &str| list.iter().position(|&x| x == id).unwrap();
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
                assert!(
                    pos(&rev, svc) < pos(&rev, mid),
                    "{svc} must precede {mid}: {rev:?}"
                );
                assert!(
                    pos(&rev, mid) < pos(&rev, "clock_offset"),
                    "{mid} must precede clock_offset: {rev:?}"
                );
            }
        }
        assert!(pos(&rev, "clock_offset") < pos(&rev, "tweak_svc_bthserv"));
        assert!(pos(&rev, "clock_offset") < pos(&rev, "tweak_svc_dnscache"));
    }

    #[tokio::test]
    async fn vss_disabled_is_repaired_before_creating_restore_point() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::new("system_integrity", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
        ])
        .with_restore_points(RestorePointService::created());

        let mut issues = vec![
            phase_issue("sys_sfc_corrupt", "system_integrity", false),
            phase_issue("net_dns_failure", "network", false),
            phase_issue("sys_vss_disabled", "system_integrity", false),
        ];

        let (tx, mut rx) = channel::<RepairEvent>(100);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (3, 0));

        // Verify event timeline: FixStarted(sys_vss_disabled) -> FixFinished -> VssStarted -> VssCompleted -> net_dns_failure -> sys_sfc_corrupt
        let mut timeline = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::FixStarted { issue_id, .. } => {
                    timeline.push(format!("fix:{issue_id}"));
                }
                RepairEvent::VssStarted => timeline.push("vss:start".to_string()),
                RepairEvent::VssCompleted { success, .. } => {
                    timeline.push(format!("vss:done:{success}"));
                }
                _ => {}
            }
        }
        assert_eq!(
            timeline,
            vec![
                "fix:sys_vss_disabled",
                "vss:start",
                "vss:done:true",
                "fix:net_dns_failure",
                "fix:sys_sfc_corrupt",
            ]
        );
    }

    #[tokio::test]
    async fn failed_vss_repair_blocks_remaining_repairs_when_restore_point_requested() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::failing(
                "system_integrity",
                log.clone(),
                vec!["sys_vss_disabled"],
            )),
            Arc::new(RecordingModule::new("network", log.clone())),
        ])
        .with_restore_points(RestorePointService::created());

        let mut issues = vec![
            phase_issue("net_dns_failure", "network", false),
            phase_issue("sys_vss_disabled", "system_integrity", false),
        ];

        let (tx, mut rx) = channel::<RepairEvent>(100);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (0, 2));
        assert_eq!(
            *log.lock().unwrap(),
            vec!["sys_vss_disabled"],
            "other repairs must not run when VSS could not be enabled"
        );
        assert!(
            issues[0]
                .fix_error
                .as_deref()
                .is_some_and(|e| e.contains("Volume Shadow Copy (VSS) could not be enabled"))
        );

        let mut saw_missing = false;
        while let Ok(evt) = rx.try_recv() {
            if let RepairEvent::RestorePointMissing { message } = evt {
                assert!(message.contains("sys_vss_disabled failed"));
                saw_missing = true;
            }
        }
        assert!(saw_missing, "RestorePointMissing must be emitted");
    }

    #[tokio::test]
    async fn vss_repaired_then_restore_point_declined_stops_remaining_repairs() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::new("system_integrity", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
        ])
        .with_restore_points(RestorePointService::declined());

        let mut issues = vec![
            phase_issue("net_dns_failure", "network", false),
            phase_issue("sys_vss_disabled", "system_integrity", false),
        ];

        let (tx, mut rx) = channel::<RepairEvent>(100);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 1));
        assert_eq!(*log.lock().unwrap(), vec!["sys_vss_disabled"]);
        assert!(issues[1].is_fixed);
        assert!(!issues[0].is_fixed);
        assert!(
            issues[0]
                .fix_error
                .as_deref()
                .is_some_and(|e| e.starts_with("No further repairs were started:"))
        );
        let mut saw_missing = false;
        while let Ok(evt) = rx.try_recv() {
            if matches!(evt, RepairEvent::RestorePointMissing { .. }) {
                saw_missing = true;
            }
        }
        assert!(saw_missing);
    }

    #[tokio::test]
    async fn vss_as_only_selected_repair_completes_without_needing_restore_point() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(RecordingModule::new(
            "system_integrity",
            log.clone(),
        ))])
        .with_restore_points(RestorePointService::declined());

        let mut issues = vec![phase_issue("sys_vss_disabled", "system_integrity", false)];
        let (tx, mut rx) = channel::<RepairEvent>(100);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (1, 0));
        assert!(issues[0].is_fixed);
        while let Ok(evt) = rx.try_recv() {
            assert!(
                !matches!(
                    evt,
                    RepairEvent::VssStarted | RepairEvent::RestorePointMissing { .. }
                ),
                "unexpected restore point event when VSS was the only repair: {evt:?}"
            );
        }
    }

    #[tokio::test]
    async fn vss_shadow_storage_is_expanded_after_vss_service_and_before_restore_point() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::new("system_integrity", log.clone())),
            Arc::new(RecordingModule::new("storage", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
        ])
        .with_restore_points(RestorePointService::created());

        let mut issues = vec![
            phase_issue("storage_vss_shadowstorage_low", "storage", false),
            phase_issue("net_dns_failure", "network", false),
            phase_issue("sys_vss_disabled", "system_integrity", false),
        ];

        let (tx, mut rx) = channel::<RepairEvent>(100);
        let options = RepairOptions {
            create_vss: true,
            ..LIVE
        };
        let outcome = engine
            .run_repairs(&mut issues, options, tx, CancellationToken::new())
            .await;

        assert_eq!(outcome.counts(), (3, 0));

        let mut timeline = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::FixStarted { issue_id, .. } => {
                    timeline.push(format!("fix:{issue_id}"));
                }
                RepairEvent::VssStarted => timeline.push("vss:start".to_string()),
                RepairEvent::VssCompleted { success, .. } => {
                    timeline.push(format!("vss:done:{success}"));
                }
                _ => {}
            }
        }
        assert_eq!(
            timeline,
            vec![
                "fix:sys_vss_disabled",
                "fix:storage_vss_shadowstorage_low",
                "vss:start",
                "vss:done:true",
                "fix:net_dns_failure",
            ]
        );
    }

    /// Regression test for Bug #13: even if a repair module leaks `log_tx`
    /// (from `console_lines`) or a `prog_tx` clone after returning,
    /// `execute_single_repair` must not hang forever awaiting `forward_handle`.
    #[tokio::test]
    async fn streaming_repair_completes_even_when_log_tx_is_leaked() {
        struct LeakingLogModule {
            leaked: Mutex<Option<Sender<String>>>,
        }

        #[async_trait::async_trait]
        impl DiagnosticModule for LeakingLogModule {
            fn id(&self) -> &'static str {
                "leaker"
            }
            fn name(&self) -> &'static str {
                "Leaking Repair"
            }
            fn description(&self) -> &'static str {
                "Test module that leaks console_lines sender"
            }
            fn icon(&self) -> &'static str {
                "[L]"
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                Ok(Vec::new())
            }
            async fn fix(
                &self,
                issue_id: &str,
                progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                let log_tx = crate::modules::console_lines(issue_id, progress_tx.as_ref())
                    .expect("console_lines sender");
                let _ = log_tx.send("Streaming output line".to_string()).await;
                // Intentionally keep `log_tx` alive past `fix()` return to
                // simulate a pipe-reader thread stuck in kernel ReadFile.
                *self.leaked.lock().unwrap() = Some(log_tx);
                Ok("Repaired despite leaked pipe".to_string())
            }
        }

        let module = Arc::new(LeakingLogModule {
            leaked: Mutex::new(None),
        });
        let engine = DiagnosticEngine::with_modules(vec![module.clone()]);
        let mut issues = vec![phase_issue("sys_dism_corrupt", "leaker", false)];
        let (tx, mut rx) = channel::<RepairEvent>(64);

        let completed = tokio::time::timeout(
            Duration::from_secs(3),
            engine.run_repairs(&mut issues, LIVE, tx, CancellationToken::new()),
        )
        .await
        .expect("run_repairs must not hang when log_tx is leaked");

        assert_eq!(completed.counts(), (1, 0));
        assert!(issues[0].is_fixed);

        let mut saw_output = false;
        let mut saw_finished = false;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                RepairEvent::FixOutput { line, .. } if line == "Streaming output line" => {
                    saw_output = true;
                }
                RepairEvent::FixFinished { issue_id, result } if issue_id == "sys_dism_corrupt" => {
                    assert!(result.is_ok());
                    saw_finished = true;
                }
                _ => {}
            }
        }
        assert!(saw_output, "buffered console output should be delivered");
        assert!(saw_finished, "FixFinished must be emitted");
    }

    /// Regression test for Bug #15 (runner side): progress updates sent by a
    /// module right before returning must be flushed BEFORE `ModuleFinished`,
    /// never delivered asynchronously afterwards.
    #[tokio::test]
    async fn scan_flushes_module_progress_before_emitting_module_finished() {
        struct BurstProgressModule;

        #[async_trait::async_trait]
        impl DiagnosticModule for BurstProgressModule {
            fn id(&self) -> &'static str {
                "burst"
            }
            fn name(&self) -> &'static str {
                "Burst Module"
            }
            fn description(&self) -> &'static str {
                "Test module that emits burst progress before returning"
            }
            fn icon(&self) -> &'static str {
                "[B]"
            }
            async fn scan(
                &self,
                progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                if let Some(tx) = progress_tx {
                    for pct in [10u8, 40, 85] {
                        let _ = tx
                            .send(ModuleProgress {
                                module_id: "burst".to_string(),
                                progress_percent: pct,
                                current_step: format!("Step {pct}%"),
                                log_message: None,
                            })
                            .await;
                    }
                }
                Ok(Vec::new())
            }
            async fn fix(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                Ok(String::new())
            }
        }

        let engine = DiagnosticEngine::with_modules(vec![Arc::new(BurstProgressModule)]);
        let (tx, mut rx) = channel::<ScanEvent>(64);
        let _ = engine.run_scan(tx, CancellationToken::new()).await;

        let mut saw_finished = false;
        let mut progress_before_finish = 0usize;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                ScanEvent::ModuleProgressUpdate(p) if p.module_id == "burst" => {
                    assert!(
                        !saw_finished,
                        "late ModuleProgressUpdate ({:?}) arrived after ModuleFinished",
                        p
                    );
                    progress_before_finish += 1;
                }
                ScanEvent::ModuleFinished { module_id, .. } if module_id == "burst" => {
                    saw_finished = true;
                }
                _ => {}
            }
        }
        assert!(saw_finished);
        assert_eq!(progress_before_finish, 3);
    }

    #[test]
    fn module_filter_parse_id_list_trims_skips_empty_and_dedups_case_insensitively() {
        assert_eq!(
            ModuleFilter::parse_id_list(" network , , STORAGE,Network,  tweaks ,"),
            vec!["network", "STORAGE", "tweaks"]
        );
        assert!(ModuleFilter::parse_id_list("").is_empty());
        assert!(ModuleFilter::parse_id_list("  , , \t ").is_empty());
    }

    #[test]
    fn filter_modules_validates_case_insensitively_and_preserves_order() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::new("storage", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
            Arc::new(RecordingModule::new("tweaks", log)),
        ]);

        let only = engine
            .filter_modules(&ModuleFilter::Only(vec![
                "TWEAKS".to_string(),
                "storage".to_string(),
            ]))
            .expect("valid --only filter");
        assert_eq!(
            only.iter().map(|m| m.id()).collect::<Vec<_>>(),
            vec!["storage", "tweaks"],
            "filtered modules must preserve engine registration order"
        );

        let skip = engine
            .filter_modules(&ModuleFilter::Skip(vec!["Network".to_string()]))
            .expect("valid --skip filter");
        assert_eq!(
            skip.iter().map(|m| m.id()).collect::<Vec<_>>(),
            vec!["storage", "tweaks"]
        );

        let empty_only = engine
            .filter_modules(&ModuleFilter::Only(Vec::new()))
            .err()
            .expect("empty --only must fail");
        assert_eq!(
            empty_only.to_string(),
            "--only requires at least one module ID. Valid module IDs: network, storage, tweaks"
        );

        let empty_skip = engine
            .filter_modules(&ModuleFilter::Skip(Vec::new()))
            .err()
            .expect("empty --skip must fail");
        assert_eq!(
            empty_skip.to_string(),
            "--skip requires at least one module ID. Valid module IDs: network, storage, tweaks"
        );

        let unknown = engine
            .filter_modules(&ModuleFilter::Only(vec![
                "network".to_string(),
                "Bogus".to_string(),
                "missing".to_string(),
            ]))
            .err()
            .expect("unknown IDs must fail");
        assert_eq!(
            unknown.to_string(),
            "Unknown module ID(s): Bogus, missing. Valid module IDs: network, storage, tweaks"
        );

        let all_excluded = engine
            .filter_modules(&ModuleFilter::Skip(vec![
                "storage".to_string(),
                "network".to_string(),
                "tweaks".to_string(),
            ]))
            .err()
            .expect("excluding every module must fail");
        assert_eq!(
            all_excluded.to_string(),
            "--skip excluded all modules; nothing left to run. Valid module IDs: network, storage, tweaks"
        );
    }

    #[tokio::test]
    async fn run_scan_filtered_runs_only_selected_modules_and_preserves_audit_and_cancel_target() {
        let dir = crate::utils::test_tmp::TempDir::new("runner_filtered_scan");
        let logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);

        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut engine = DiagnosticEngine::with_modules(vec![
            Arc::new(RecordingModule::new("storage", log.clone())),
            Arc::new(RecordingModule::new("network", log.clone())),
            Arc::new(RecordingModule::new("tweaks", log.clone())),
        ])
        .with_audit_log(logger.clone());
        engine.verbose_logging = true;

        // Invalid filter returns error without starting any module.
        let (bad_tx, mut bad_rx) = channel::<ScanEvent>(16);
        let err = engine
            .run_scan_filtered(
                &ModuleFilter::Only(vec!["no_such_module".to_string()]),
                bad_tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("unknown module must be rejected");
        assert!(err.to_string().contains("no_such_module"));
        assert!(bad_rx.try_recv().is_err());

        // Valid filter runs only selected modules and preserves audit/verbose settings.
        let (tx, mut rx) = channel::<ScanEvent>(64);
        let issues = engine
            .run_scan_filtered(
                &ModuleFilter::Skip(vec!["tweaks".to_string()]),
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("valid filtered scan");
        assert!(issues.is_empty());

        let mut started = Vec::new();
        let mut saw_verbose = false;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                ScanEvent::ModuleStarted(id) => started.push(id),
                ScanEvent::ModuleProgressUpdate(p) if p.module_id == "engine" => {
                    saw_verbose = p
                        .log_message
                        .as_deref()
                        .is_some_and(|line| line.contains("2 modules in parallel"));
                }
                _ => {}
            }
        }
        started.sort_unstable();
        assert_eq!(started, vec!["network", "storage"]);
        assert!(saw_verbose, "verbose_logging must remain active");

        let scanned_ids: Vec<String> = {
            let mut ids: Vec<String> = logger
                .get_history()
                .into_iter()
                .filter(|e| e.action_type == "SCAN")
                .map(|e| e.module_id)
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(scanned_ids, vec!["network", "storage"]);

        // Filtered scan cancelled mid-flight records "filtered" (not "all").
        struct SlowModule;
        #[async_trait::async_trait]
        impl DiagnosticModule for SlowModule {
            fn id(&self) -> &'static str {
                "slow"
            }
            fn name(&self) -> &'static str {
                "Slow"
            }
            fn description(&self) -> &'static str {
                ""
            }
            fn icon(&self) -> &'static str {
                ""
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(Vec::new())
            }
            async fn fix(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                Ok(String::new())
            }
        }

        let cancel_dir = crate::utils::test_tmp::TempDir::new("runner_filtered_cancel");
        let cancel_logger = AuditLogger::with_dir_and_size(cancel_dir.join("logs"), 1024 * 1024);
        let cancel_engine = DiagnosticEngine::with_modules(vec![
            Arc::new(SlowModule),
            Arc::new(RecordingModule::new("other", log)),
        ])
        .with_audit_log(cancel_logger.clone());
        let cancel = CancellationToken::new();
        let cancel_tx = cancel.clone();
        let (c_tx, mut c_rx) = channel::<ScanEvent>(32);
        let scan_task = tokio::spawn(async move {
            cancel_engine
                .run_scan_filtered(
                    &ModuleFilter::Only(vec!["slow".to_string()]),
                    c_tx,
                    cancel_tx,
                )
                .await
        });
        while let Some(evt) = c_rx.recv().await {
            if matches!(evt, ScanEvent::ModuleStarted(ref id) if id == "slow") {
                cancel.cancel();
                break;
            }
        }
        let _ = scan_task.await.unwrap().unwrap();
        assert!(
            cancel_logger
                .get_history()
                .iter()
                .any(|e| e.action_type == "SCAN" && e.module_id == "filtered"),
            "cancelled filtered scan should log module_id 'filtered': {:?}",
            cancel_logger.get_history()
        );
    }

    #[tokio::test]
    async fn repair_run_outcome_preserves_dispositions_vss_and_apply_parity() {
        // 1. Live completion with Fixed, RebootPending, NothingToRemove, and Failed.
        let engine = DiagnosticEngine::with_modules(vec![
            Arc::new(Answers(Ok("fixed ok"))),
            Arc::new(FindsNothing),
        ])
        .with_restore_points(RestorePointService::created());

        let mut reboot = answered_issue().with_requires_reboot(true);
        reboot.id = "answers_reboot".into();
        reboot.is_selected = true;
        let mut ntr = answered_issue();
        ntr.id = "finds_nothing_issue".into();
        ntr.module_id = "finds_nothing".into();
        let mut missing_mod = answered_issue();
        missing_mod.id = "missing_mod_issue".into();
        missing_mod.module_id = "absent".into();

        let original = vec![answered_issue(), reboot, ntr, missing_mod];
        let mut issues = original.clone();
        let mut mirror = original.clone();

        let (tx, _rx) = channel(64);
        let outcome = engine
            .run_repairs(
                &mut issues,
                RepairOptions {
                    create_vss: true,
                    ..LIVE
                },
                tx,
                CancellationToken::new(),
            )
            .await;

        assert_eq!(outcome.termination, RepairTermination::Completed);
        assert_eq!(outcome.counts(), (3, 1));
        assert_eq!(outcome.attempted_failed_count(), 1);
        assert!(outcome.vss.requested && outcome.vss.success == Some(true));
        assert!(!outcome.vss.missing_aborted && outcome.vss.elapsed.is_some());
        assert!(matches!(
            &outcome.issues[0].disposition,
            IssueRepairDisposition::Fixed { .. }
        ));
        assert!(matches!(
            &outcome.issues[1].disposition,
            IssueRepairDisposition::RebootPending { .. }
        ));
        assert!(matches!(
            &outcome.issues[2].disposition,
            IssueRepairDisposition::NothingToRemove { .. }
        ));
        assert!(matches!(
            &outcome.issues[3].disposition,
            IssueRepairDisposition::Failed { .. }
        ));

        outcome.apply_to_issues(&mut mirror);
        assert_eq!(mirror, issues);

        // 2. RestorePointMissing leaves unstarted issues as they were: a repair that never
        //    ran has not failed.
        let vss_engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("fixed ok")))])
            .with_restore_points(RestorePointService::declined());
        let vss_original = vec![answered_issue()];
        let mut vss_issues = vss_original.clone();
        let mut vss_mirror = vss_original.clone();
        let (tx, _rx) = channel(16);
        let vss_outcome = vss_engine
            .run_repairs(
                &mut vss_issues,
                RepairOptions {
                    create_vss: true,
                    ..LIVE
                },
                tx,
                CancellationToken::new(),
            )
            .await;

        assert_eq!(
            vss_outcome.termination,
            RepairTermination::RestorePointMissing
        );
        assert_eq!(vss_outcome.counts(), (0, 1));
        assert_eq!(vss_outcome.attempted_failed_count(), 0);
        assert!(vss_outcome.vss.requested && vss_outcome.vss.missing_aborted);
        assert!(matches!(
            &vss_outcome.issues[0].disposition,
            IssueRepairDisposition::SkippedVssMissing { .. }
        ));
        vss_outcome.apply_to_issues(&mut vss_mirror);
        assert_eq!(vss_mirror, vss_original);

        // 3. Dry-run outcome leaves target issues untouched when applied.
        let mut dry_issues = vss_original.clone();
        let mut dry_mirror = vss_original.clone();
        let (tx, _rx) = channel(16);
        let dry_outcome = vss_engine
            .run_repairs(
                &mut dry_issues,
                RepairOptions {
                    dry_run: true,
                    ..LIVE
                },
                tx,
                CancellationToken::new(),
            )
            .await;
        assert!(dry_outcome.dry_run && dry_outcome.counts() == (1, 0));
        assert!(matches!(
            &dry_outcome.issues[0].disposition,
            IssueRepairDisposition::Simulated { .. }
        ));
        dry_outcome.apply_to_issues(&mut dry_mirror);
        assert_eq!(dry_mirror, vss_original);
    }

    #[tokio::test]
    async fn post_repair_cleanup_seam_runs_on_completion_cancel_and_vss_abort_but_not_dry_run() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Default constructors are always inert.
        assert!(!DiagnosticEngine::with_modules(Vec::new()).runs_post_repair_cleanup());
        assert!(
            !DiagnosticEngine::with_runner(
                &AppConfig::default(),
                Arc::new(crate::utils::cmd::MockCommandRunner::new()),
            )
            .runs_post_repair_cleanup()
        );

        struct BlockingModule {
            started: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl DiagnosticModule for BlockingModule {
            fn id(&self) -> &'static str {
                "blocking"
            }
            fn name(&self) -> &'static str {
                "Blocking"
            }
            fn description(&self) -> &'static str {
                ""
            }
            fn icon(&self) -> &'static str {
                ""
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                Ok(Vec::new())
            }
            async fn fix(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                Ok("ok".into())
            }
            async fn repair_cancellable(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
                cancel: CancellationToken,
            ) -> Option<Result<Repaired, String>> {
                self.started.notify_one();
                cancel.cancelled().await;
                None
            }
        }

        let make_cleanup = |counter: Arc<AtomicUsize>| {
            PostRepairCleanup::custom(move || {
                let counter = Arc::clone(&counter);
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                })
            })
        };

        // Table-driven coverage: (case, dry_run, create_vss, pre_cancel, expected_cleanup_calls, expected_term)
        let cases = [
            (
                "live_completed",
                false,
                false,
                false,
                1usize,
                RepairTermination::Completed,
            ),
            (
                "dry_run_skips_cleanup",
                true,
                false,
                false,
                0,
                RepairTermination::Completed,
            ),
            (
                "live_pre_cancelled",
                false,
                false,
                true,
                1,
                RepairTermination::Cancelled { remaining: 1 },
            ),
            (
                "vss_missing_runs_cleanup",
                false,
                true,
                false,
                1,
                RepairTermination::RestorePointMissing,
            ),
        ];

        for (case, dry_run, create_vss, pre_cancel, expected_calls, expected_term) in cases {
            let calls = Arc::new(AtomicUsize::new(0));
            let engine = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("fixed")))])
                .with_restore_points(RestorePointService::declined())
                .with_post_repair_cleanup(make_cleanup(Arc::clone(&calls)));
            assert!(engine.runs_post_repair_cleanup(), "{case}");

            let mut issues = vec![answered_issue()];
            let cancel = CancellationToken::new();
            if pre_cancel {
                cancel.cancel();
            }
            let (tx, _rx) = channel(16);
            let outcome = engine
                .run_repairs(
                    &mut issues,
                    RepairOptions {
                        create_vss,
                        dry_run,
                        verbose_logging: false,
                    },
                    tx,
                    cancel,
                )
                .await;

            assert_eq!(outcome.termination, expected_term, "{case}");
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls, "{case}");
        }

        // Mid-flight cancellation executes cleanup BEFORE returning outcome and emitting terminal event.
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let engine = DiagnosticEngine::with_modules(vec![Arc::new(BlockingModule {
            started: Arc::clone(&started),
        })])
        .with_post_repair_cleanup(make_cleanup(Arc::clone(&calls)));

        let mut issue = answered_issue();
        issue.module_id = "blocking".into();
        let mut issues = vec![issue];
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let started_wait = Arc::clone(&started);
        tokio::spawn(async move {
            started_wait.notified().await;
            cancel_trigger.cancel();
        });

        let (tx, mut rx) = channel(16);
        let outcome = engine.run_repairs(&mut issues, LIVE, tx, cancel).await;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcome.termination,
            RepairTermination::Cancelled { remaining: 0 }
        );
        assert!(matches!(
            &outcome.issues[0].disposition,
            IssueRepairDisposition::Cancelled {
                was_started: true,
                ..
            }
        ));
        let mut saw_cancelled_evt = false;
        while let Ok(evt) = rx.try_recv() {
            if matches!(evt, RepairEvent::RepairsCancelled { .. }) {
                saw_cancelled_evt = true;
            }
        }
        assert!(saw_cancelled_evt);
    }
}
