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
use crate::utils::static_facts::{StaticFactsCache, StaticSystemFacts};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Sender, channel};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

// Bounds drain wait if a module or detached thread ever leaks a `Sender` clone.
const PROGRESS_DRAIN_LIMIT: Duration = Duration::from_millis(500);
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
        result: Result<Repaired, crate::utils::error::OpError>,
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

pub type CleanupFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Post-repair cleanup seam executed after every live repair run (inert by default).
#[derive(Clone)]
pub struct PostRepairCleanup {
    action: Option<Arc<dyn Fn() -> CleanupFuture + Send + Sync>>,
}

impl PostRepairCleanup {
    pub fn inert() -> Self {
        Self { action: None }
    }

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

    pub fn custom<F>(hook: F) -> Self
    where
        F: Fn() -> CleanupFuture + Send + Sync + 'static,
    {
        Self {
            action: Some(Arc::new(hook)),
        }
    }

    pub fn is_live(&self) -> bool {
        self.action.is_some()
    }

    async fn run(&self) {
        if let Some(ref action) = self.action {
            action().await;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueRepairDisposition {
    Fixed { message: String },
    NothingToRemove { reason: String },
    RebootPending { message: String },
    Simulated { message: String },
    Failed { error: crate::utils::error::OpError },
    Cancelled { reason: String, was_started: bool },
    SkippedVssMissing { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRepairOutcome {
    pub issue_id: String,
    pub module_id: String,
    pub title: String,
    pub disposition: IssueRepairDisposition,
    pub is_fixed: bool,
    pub is_reboot_pending: bool,
    pub is_selected: bool,
    pub fix_error: Option<String>,
    pub nothing_to_remove: Option<String>,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VssRunOutcome {
    pub requested: bool,
    pub success: Option<bool>,
    pub missing_aborted: bool,
    pub message: Option<String>,
    pub elapsed: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairTermination {
    Completed,
    Cancelled { remaining: usize },
    RestorePointMissing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRunOutcome {
    pub dry_run: bool,
    pub termination: RepairTermination,
    pub fixed_count: usize,
    pub failed_count: usize,
    pub vss: VssRunOutcome,
    pub issues: Vec<IssueRepairOutcome>,
}

impl RepairRunOutcome {
    pub fn counts(&self) -> (usize, usize) {
        (self.fixed_count, self.failed_count)
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self.termination, RepairTermination::Cancelled { .. })
    }

    pub fn attempted_failed_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|item| matches!(item.disposition, IssueRepairDisposition::Failed { .. }))
            .count()
    }

    /// Apply final per-issue state to `target` (no-op in dry-run; preserves `fix_error` on VSS skips).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairOptions {
    pub create_vss: bool,
    pub dry_run: bool,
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
        if self.enabled {
            self.send(render_debug_line(tag, message.as_ref())).await;
        }
    }

    async fn section(&self, title: &str) {
        self.emit(DebugTag::Step, format!("--- {title} ---")).await;
    }

    async fn kv(&self, key: &str, value: impl AsRef<str>) {
        if self.enabled {
            self.send(render_debug_kv(key, value.as_ref())).await;
        }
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

    async fn explain_failure(&self, error: &str) {
        if !self.enabled {
            return;
        }
        self.warn(format!("repair reported: {error}")).await;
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
                            "os error {code} is {}: {}",
                            desc.name, desc.meaning
                        ))
                        .await;
                    }
                    for cause in desc.likely_causes {
                        self.hint(format!("  possible cause: {cause}")).await;
                    }
                }
                None => {
                    self.hint(format!("os error {code} has no stored explanation"))
                        .await;
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleFilter {
    Only(Vec<String>),
    Skip(Vec<String>),
}

impl ModuleFilter {
    pub fn parse_id_list(raw: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        raw.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty() && seen.insert(t.to_ascii_lowercase()))
            .map(str::to_string)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleFilterError {
    Empty {
        flag: &'static str,
        valid_ids: Vec<&'static str>,
    },
    Unknown {
        unknown_ids: Vec<String>,
        valid_ids: Vec<&'static str>,
    },
    AllExcluded {
        valid_ids: Vec<&'static str>,
    },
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
    audit_logger: AuditLogger,
    pub verbose_logging: bool,
    restore_point: RestorePointService,
    post_repair_cleanup: PostRepairCleanup,
    static_facts: StaticFactsCache,
}

impl DiagnosticEngine {
    pub fn new(config: &AppConfig) -> Self {
        Self::from_modules(
            get_all_modules(&ModuleConfig::from(config)),
            config.verbose_logging,
        )
        .with_static_facts(crate::utils::static_facts::global_cache())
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
            static_facts: StaticFactsCache::inert(),
        }
    }

    pub fn with_static_facts(mut self, facts: StaticFactsCache) -> Self {
        self.static_facts = facts;
        self
    }

    pub fn static_facts(&self) -> StaticSystemFacts {
        self.static_facts.get_or_init()
    }

    pub fn with_restore_points(mut self, service: RestorePointService) -> Self {
        self.restore_point = service;
        self
    }

    pub fn creates_real_restore_points(&self) -> bool {
        self.restore_point.is_live()
    }

    pub fn with_audit_log(mut self, logger: AuditLogger) -> Self {
        self.audit_logger = logger;
        self
    }

    pub fn records_audit_log(&self) -> bool {
        self.audit_logger.is_live()
    }

    pub fn with_post_repair_cleanup(mut self, cleanup: PostRepairCleanup) -> Self {
        self.post_repair_cleanup = cleanup;
        self
    }

    pub fn runs_post_repair_cleanup(&self) -> bool {
        self.post_repair_cleanup.is_live()
    }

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

    /// Run all modules concurrently; cancelling drops active futures (`kill_on_drop`).
    pub async fn run_scan(
        &self,
        event_tx: Sender<ScanEvent>,
        cancel: CancellationToken,
    ) -> Vec<Issue> {
        self.run_scan_modules(&self.modules, event_tx, cancel).await
    }

    pub async fn run_scan_filtered(
        &self,
        filter: &ModuleFilter,
        event_tx: Sender<ScanEvent>,
        cancel: CancellationToken,
    ) -> Result<Vec<Issue>, ModuleFilterError> {
        let selected = self.filter_modules(filter)?;
        Ok(self.run_scan_modules(&selected, event_tx, cancel).await)
    }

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

        // Populate immutable OS facts once on the first cold scan; mutable state is always queried live.
        let _cold_facts = self.static_facts.get_or_init();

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
                // Report panicking checks as failed so the scan never looks silently complete.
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
            let err = crate::utils::error::OpError::other("Module not found");
            let err_result = Err(err.clone());
            issue.record_repair(&err_result);
            self.audit_logger.log(
                "FIX",
                &issue.module_id,
                &issue.title,
                "FAILED",
                err.as_str(),
            );
            let _ = event_tx
                .send(RepairEvent::FixFinished {
                    issue_id: issue.id.clone(),
                    result: err_result,
                })
                .await;
            let outcome = IssueRepairOutcome::from_issue(
                issue,
                IssueRepairDisposition::Failed { error: err.clone() },
                Some(Duration::ZERO),
            );
            return (SingleRepairOutcome::Failed(err.message), outcome);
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
        // Run in its own task so a panic is reported as failure without aborting remaining repairs.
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
            Err(panicked) => Some(Err(crate::utils::error::OpError::panic(format!(
                "The repair stopped unexpectedly: {panicked}"
            )))),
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
                trace.explain_failure(err.as_str()).await;
                (
                    "FAILED",
                    err.message.clone(),
                    SingleRepairOutcome::Failed(err.message.clone()),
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

        // Repair selected VSS/shadow-storage prerequisites first so checkpoint creation can succeed.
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

/// Selected, repairable issue indices sorted stably by phase and intra-phase rank.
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

fn is_vss_prerequisite_repair(issue: &Issue) -> bool {
    issue.id.eq_ignore_ascii_case("sys_vss_disabled")
        || issue.id.eq_ignore_ascii_case("tweak_svc_disabled_vss")
        || issue
            .id
            .eq_ignore_ascii_case("storage_vss_shadowstorage_low")
}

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
    use crate::utils::test_tmp::TempDir;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LIVE: RepairOptions = RepairOptions {
        create_vss: false,
        dry_run: false,
        verbose_logging: false,
    };
    const VSS: RepairOptions = RepairOptions {
        create_vss: true,
        ..LIVE
    };

    fn wi(id: &str, m: &str, rb: bool) -> Issue {
        let mut i = Issue::new(
            id,
            m,
            id,
            "C",
            Severity::Warning,
            RiskScore::Low,
            "D",
            "t",
            "f",
            vec![],
        )
        .with_requires_reboot(rb);
        i.is_selected = true;
        i
    }
    fn answered() -> Issue {
        wi("answers_issue", "answers", false)
    }
    fn samples() -> Vec<Issue> {
        vec![
            wi("t1", "system_integrity", false),
            wi("t2", "storage", false),
        ]
    }
    fn drain_r(rx: &mut tokio::sync::mpsc::Receiver<RepairEvent>) -> Vec<RepairEvent> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }
    fn drain_s(rx: &mut tokio::sync::mpsc::Receiver<ScanEvent>) -> Vec<ScanEvent> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    macro_rules! stub_mod {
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
            panic!("boom")
        },
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            panic!("boom")
        }
    );
    stub_mod!(
        Names,
        "names",
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![wi(&running_now().unwrap_or_default(), "names", false)])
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
        ) -> Result<Repaired, crate::utils::error::OpError> {
            Ok(Repaired::NothingToRemove("kept".into()))
        }
    );
    #[async_trait::async_trait]
    impl DiagnosticModule for RecMod {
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
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            Ok(vec![])
        }
        async fn fix(&self, id: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            self.log.lock().unwrap().push(id.into());
            if self.fail.contains(&id) {
                Err(format!("{id} failed"))
            } else {
                Ok(format!("{id} ok"))
            }
        }
    }
    fn rec(id: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Arc<dyn DiagnosticModule> {
        Arc::new(RecMod {
            id,
            log: log.clone(),
            fail: vec![],
        })
    }

    #[tokio::test]
    async fn health_score_dry_run_and_panics() {
        let mut issues = samples();
        assert_eq!(DiagnosticEngine::calculate_health_score(&issues), 80);
        issues[0].is_fixed = true;
        assert_eq!(DiagnosticEngine::calculate_health_score(&issues), 90);
        let mock = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        assert!(!DiagnosticEngine::with_runner(&AppConfig::default(), mock).records_audit_log());
        let mixed = simulation_summary(&["a".into(), format!("{BY_HAND}manual")]);
        assert!(mixed.contains("1 step(s)") && mixed.contains("1 more"));

        let dir = TempDir::new("runner_dry");
        let log = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
        let (tx, mut rx) = channel(64);
        let mut iss = samples();
        let out = DiagnosticEngine::with_modules(vec![])
            .with_audit_log(log.clone())
            .run_repairs(
                &mut iss,
                RepairOptions {
                    dry_run: true,
                    ..VSS
                },
                tx,
                CancellationToken::new(),
            )
            .await;
        assert!(out.counts() == (2, 0) && iss.iter().all(|i| !i.is_fixed));
        assert!(
            !drain_r(&mut rx)
                .iter()
                .any(|e| matches!(e, RepairEvent::VssStarted))
        );
        assert!(log.get_history().iter().any(|e| e.action_type == "DRYRUN"));

        let named = DiagnosticEngine::with_modules(vec![Arc::new(Names)]);
        let (tx, _rx) = channel(16);
        let mut n = named.run_scan(tx, CancellationToken::new()).await;
        assert_eq!(n[0].title, "check 'names'");
        let (tx, mut rx) = channel(16);
        named
            .run_repairs(&mut n, LIVE, tx, CancellationToken::new())
            .await;
        let want = format!("repair '{}' of names", n[0].id);
        assert!(drain_r(&mut rx).iter().any(|e| matches!(e, RepairEvent::FixFinished { result: Ok(Repaired::Changed(m)), .. } if m == &want)));

        let pe =
            DiagnosticEngine::with_modules(vec![Arc::new(Panics), Arc::new(Answers(Ok("ok")))]);
        let mut pair = vec![wi("p", "panics", false), answered()];
        let (tx, _rx) = channel(32);
        assert_eq!(
            pe.run_repairs(&mut pair, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (1, 1)
        );
        assert!(
            pair[0]
                .fix_error
                .as_deref()
                .is_some_and(|e| e.contains("boom"))
                && pair[1].is_fixed
        );
        let (stx, mut srx) = channel(32);
        pe.run_scan(stx, CancellationToken::new()).await;
        assert!(drain_s(&mut srx).iter().any(
            |e| matches!(e, ScanEvent::ModuleFailed { module_id, .. } if module_id == "panics")
        ));
    }

    #[tokio::test]
    async fn restore_point_gates_and_vss_prerequisites() {
        for (case, svc, counts, fixed, missing) in [
            (
                "created",
                RestorePointService::created(),
                (1, 0),
                true,
                false,
            ),
            (
                "declined",
                RestorePointService::declined(),
                (0, 1),
                false,
                true,
            ),
        ] {
            let log = AuditLogger::with_dir_and_size(TempDir::new(case).join("l"), 1024 * 1024);
            let eng = DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("ok")))])
                .with_restore_points(svc)
                .with_audit_log(log.clone());
            let (tx, mut rx) = channel(32);
            let mut iss = vec![answered()];
            assert_eq!(
                eng.run_repairs(&mut iss, VSS, tx, CancellationToken::new())
                    .await
                    .counts(),
                counts
            );
            assert_eq!(iss[0].is_fixed, fixed);
            assert_eq!(
                drain_r(&mut rx)
                    .iter()
                    .any(|e| matches!(e, RepairEvent::RestorePointMissing { .. })),
                missing
            );
            assert!(
                log.get_history()
                    .iter()
                    .any(|e| e.action_type == "BACKUP" && e.module_id == "vss")
            );
        }
        let mk = |l: &Arc<Mutex<Vec<String>>>, fail: Vec<&'static str>| {
            DiagnosticEngine::with_modules(vec![
                Arc::new(RecMod {
                    id: "system_integrity",
                    log: l.clone(),
                    fail,
                }),
                rec("storage", l),
                rec("network", l),
            ])
            .with_restore_points(RestorePointService::created())
        };
        let (tx, mut rx) = channel(64);
        let mut i1 = vec![
            wi("storage_vss_shadowstorage_low", "storage", false),
            wi("net_dns_failure", "network", false),
            wi("sys_vss_disabled", "system_integrity", false),
        ];
        assert_eq!(
            mk(&Arc::new(Mutex::new(vec![])), vec![])
                .run_repairs(&mut i1, VSS, tx, CancellationToken::new())
                .await
                .counts(),
            (3, 0)
        );
        let tl: Vec<_> = drain_r(&mut rx)
            .into_iter()
            .filter_map(|e| match e {
                RepairEvent::FixStarted { issue_id, .. } => Some(format!("fix:{issue_id}")),
                RepairEvent::VssStarted => Some("vss".into()),
                _ => None,
            })
            .collect();
        assert_eq!(
            tl,
            [
                "fix:sys_vss_disabled",
                "fix:storage_vss_shadowstorage_low",
                "vss",
                "fix:net_dns_failure"
            ]
        );

        let lf = Arc::new(Mutex::new(vec![]));
        let (tx, mut rx) = channel(64);
        let mut i2 = vec![
            wi("net_dns_failure", "network", false),
            wi("sys_vss_disabled", "system_integrity", false),
        ];
        assert_eq!(
            mk(&lf, vec!["sys_vss_disabled"])
                .run_repairs(&mut i2, VSS, tx, CancellationToken::new())
                .await
                .counts(),
            (0, 2)
        );
        assert_eq!(*lf.lock().unwrap(), ["sys_vss_disabled"]);
        assert!(
            drain_r(&mut rx)
                .iter()
                .any(|e| matches!(e, RepairEvent::RestorePointMissing { .. }))
        );
    }

    #[tokio::test]
    async fn dispositions_phase_order_cancellation_filter_and_cleanup() {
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
        let (mut iss, mut mirror) = (orig.clone(), orig);
        let (tx, _rx) = channel(64);
        let out = eng
            .run_repairs(&mut iss, VSS, tx, CancellationToken::new())
            .await;
        assert_eq!(
            (out.termination, out.counts(), out.attempted_failed_count()),
            (RepairTermination::Completed, (3, 1), 1)
        );
        assert!(iss[1].is_reboot_pending && !iss[1].is_fixed && iss[2].nothing_to_remove.is_some());
        out.apply_to_issues(&mut mirror);
        assert_eq!(mirror, iss);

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
        let mut ordered: Vec<_> = [
            ("storage_dirty_bit", "storage", true),
            ("sys_sfc_corrupt", "system_integrity", false),
            ("sys_dism_corrupt", "system_integrity", false),
            ("sys_clean_system_temp", "system_cleaner", false),
            ("wu_svc_disabled_wuauserv", "windows_updates", false),
            ("tweak_hosts_blocks_windows", "tweaks", false),
            ("clock_offset", "clock_restart", false),
            ("net_winsock_corrupt", "network", true),
        ]
        .into_iter()
        .map(|(id, m, rb)| wi(id, m, rb))
        .collect();
        let (tx, _rx) = channel(64);
        assert_eq!(
            DiagnosticEngine::with_modules(mods)
                .run_repairs(&mut ordered, LIVE, tx, CancellationToken::new())
                .await
                .counts(),
            (8, 0)
        );
        assert_eq!(
            *log.lock().unwrap(),
            [
                "tweak_hosts_blocks_windows",
                "clock_offset",
                "wu_svc_disabled_wuauserv",
                "sys_clean_system_temp",
                "sys_dism_corrupt",
                "sys_sfc_corrupt",
                "storage_dirty_bit",
                "net_winsock_corrupt",
            ]
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (tx, mut rx) = channel(32);
        let c_eng = DiagnosticEngine::with_modules(vec![])
            .with_restore_points(RestorePointService::pending());
        assert_eq!(
            c_eng
                .run_repairs(&mut samples(), VSS, tx, cancel)
                .await
                .counts(),
            (0, 0)
        );
        assert!(
            !drain_r(&mut rx)
                .iter()
                .any(|e| matches!(e, RepairEvent::VssStarted))
        );
        let flt_eng = DiagnosticEngine::with_modules(vec![
            rec("storage", &log),
            rec("network", &log),
            rec("tweaks", &log),
        ]);
        assert_eq!(
            flt_eng
                .filter_modules(&ModuleFilter::Skip(vec!["Network".into()]))
                .unwrap()
                .len(),
            2
        );
        assert!(
            flt_eng
                .filter_modules(&ModuleFilter::Only(vec!["bogus".into()]))
                .is_err()
        );
        for (opts, pre_cancel, want) in [
            (LIVE, false, 1usize),
            (
                RepairOptions {
                    dry_run: true,
                    ..LIVE
                },
                false,
                0,
            ),
            (LIVE, true, 1),
        ] {
            let c = Arc::new(AtomicUsize::new(0));
            let c2 = Arc::clone(&c);
            let tok = CancellationToken::new();
            if pre_cancel {
                tok.cancel();
            }
            let (tx, _rx) = channel(16);
            DiagnosticEngine::with_modules(vec![Arc::new(Answers(Ok("ok")))])
                .with_post_repair_cleanup(PostRepairCleanup::custom(move || {
                    let c = Arc::clone(&c2);
                    Box::pin(async move {
                        c.fetch_add(1, Ordering::SeqCst);
                    })
                }))
                .run_repairs(&mut [answered()], opts, tx, tok)
                .await;
            assert_eq!(c.load(Ordering::SeqCst), want);
        }
    }

    #[tokio::test]
    async fn static_facts_warm_once_while_scans_read_mutable_state_fresh() {
        struct ToggleMod {
            has_issue: Arc<std::sync::atomic::AtomicBool>,
            scan_calls: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl DiagnosticModule for ToggleMod {
            fn id(&self) -> &'static str {
                "toggle"
            }
            fn name(&self) -> &'static str {
                "toggle"
            }
            fn description(&self) -> &'static str {
                ""
            }
            fn icon(&self) -> &'static str {
                ""
            }
            async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
                self.scan_calls.fetch_add(1, Ordering::SeqCst);
                if self.has_issue.load(Ordering::SeqCst) {
                    Ok(vec![wi("mut_issue", "toggle", false)])
                } else {
                    Ok(vec![])
                }
            }
            async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
                Ok("ok".into())
            }
        }

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_ref = Arc::clone(&probe_calls);
        let facts = StaticFactsCache::custom(move || {
            probe_ref.fetch_add(1, Ordering::SeqCst);
            StaticSystemFacts {
                windows_build: Some("Windows 11 Pro 25H2, build 26200.1".into()),
                current_build: Some(26200),
                architecture: "x86_64".into(),
                windows_root: std::path::PathBuf::from(r"C:\Windows"),
                logical_cpus: Some(8),
            }
        });
        let has_issue = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let scan_calls = Arc::new(AtomicUsize::new(0));
        let eng = DiagnosticEngine::with_modules(vec![Arc::new(ToggleMod {
            has_issue: Arc::clone(&has_issue),
            scan_calls: Arc::clone(&scan_calls),
        })])
        .with_static_facts(facts.clone());

        assert!(!facts.is_populated());
        let (tx1, _rx1) = channel(16);
        let first = eng.run_scan(tx1, CancellationToken::new()).await;
        assert_eq!(first.len(), 1);
        assert!(facts.is_populated());
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // Simulate mutable Windows state changing between scans.
        has_issue.store(false, Ordering::SeqCst);
        let (tx2, _rx2) = channel(16);
        let second = eng.run_scan(tx2, CancellationToken::new()).await;
        assert!(second.is_empty());
        assert_eq!(scan_calls.load(Ordering::SeqCst), 2);
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
    }
}
