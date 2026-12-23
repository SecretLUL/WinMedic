// Registered diagnostic modules (17), instantiated in [`all_modules`].
pub mod clock_restart;
pub mod crash_analysis;
pub mod devices;
pub mod event_log;
pub mod network;
pub mod page_file;
pub mod power_battery;
pub mod registry_startup;
pub mod scheduled_tasks;
pub mod search_index;
pub mod shell_folders;
pub mod storage;
pub mod system_cleaner;
pub mod system_integrity;
pub mod tweaks;
pub mod whea_logger;
pub mod windows_updates;

// Helper submodules owned by specific diagnostic modules (kept publicly
// reachable at `crate::modules::<name>` for callers and tests).
/// Core Windows audio service and third-party APO crash checks, for [`devices`] and [`crash_analysis`].
pub mod audio_health;
/// What changed before the crashes began, for [`crash_analysis`].
pub mod crash_timeline;
/// Offline / WinRE diagnostic and repair module (`--offline <WindowsDir>`).
pub mod offline;
/// Low virtual memory (Resource-Exhaustion-Detector Event 2004) diagnostics, for [`crash_analysis`].
pub(crate) mod oom_events;
/// A graphics card whose OpenGL driver Windows cannot find, for [`devices`].
pub mod opengl_driver;
/// Leaves the per-user parts out when WinMedic runs as another account than
/// the one signed in.
mod other_account;
/// Explorer crashing in a program's add-on, for [`crash_analysis`].
pub mod shell_extensions;
/// NVMe/SSD reliability counter and BitLocker / Device Encryption checks, for [`storage`].
pub(crate) mod storage_reliability;
/// VSS shadow storage diagnostics and opt-in resize repair, for [`storage`].
pub mod storage_vss;
/// Vulkan ICD driver manifest checks and orphan cleanup, for [`devices`].
pub mod vulkan_driver;
/// Target-agnostic Windows diagnostic rules (BCD, Winlogon, Profiles, Policies)
/// shared by online [`tweaks`] and offline WinRE [`offline`] checks.
pub mod windows_rules;
pub use system_integrity::{feature_rollback, install_media};
pub use tweaks::service_chain;

use crate::config::AppConfig;
use crate::engine::issue::{Issue, Severity};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// How long a repair through Windows' servicing tools — DISM and SFC — may
/// run.
///
/// DISM /RestoreHealth downloads the files it replaces from Windows Update
/// and went past ten minutes on the development machine, which is where the
/// old limit stopped it. The user can cancel at any time, so this only has to
/// catch a tool that never comes back.
///
/// A repair that is given this hour takes minutes, and Easy mode says so
/// before it starts: set its pace with [`Issue::with_pace`] (read by
/// [`crate::app::preview::Pace::of`]).
pub const SERVICING_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Keeps DISM from asking whether to restart Windows; every DISM call passes
/// it.
///
/// DISM asks when an operation leaves Windows waiting for a restart - while an
/// installed update waits for one, `/AnalyzeComponentStore` does too - and
/// reads the answer from the console (`_getwch`), not from its input. In the
/// console without a window that WinMedic starts it in, nobody can answer:
/// DISM waited until its time ran out, and the analysis was lost for as long
/// as the restart was pending (#222).
pub const DISM_NO_RESTART: &str = "/NoRestart";

/// DISM's exit code for "done, and Windows waits for a restart"
/// (`ERROR_SUCCESS_REBOOT_REQUIRED`). While an installed update waits for one,
/// a run with [`DISM_NO_RESTART`] ends with it instead of 0, its work
/// complete: on the development PC on 2026-10-14 `/AnalyzeComponentStore`
/// did after 85 seconds, with "Reboot required=yes" in dism.log (#222).
pub const DISM_DONE_RESTART_PENDING: i32 = 3010;

/// Whether a DISM run finished, so that its output is its result: exit code
/// 0, or [`DISM_DONE_RESTART_PENDING`]. Every DISM call is judged by this.
pub fn dism_finished(out: &crate::utils::cmd::CmdOutput) -> bool {
    out.success || out.exit_code == Some(DISM_DONE_RESTART_PENDING)
}

/// For the message of a DISM repair that finished: what is left to do when
/// it ended with [`DISM_DONE_RESTART_PENDING`], and nothing otherwise.
pub fn dism_restart_note(out: &crate::utils::cmd::CmdOutput) -> &'static str {
    if out.exit_code == Some(DISM_DONE_RESTART_PENDING) {
        " Restart Windows to finish it."
    } else {
        ""
    }
}

/// The subset of [`AppConfig`] that diagnostic modules need at scan/fix time.
///
/// Modules receive this at construction, so changing a setting means rebuilding
/// the engine rather than threading config through every call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleConfig {
    pub temp_clean_threshold_mb: u64,
    pub max_event_log_hours: u32,
    pub auto_backup_registry: bool,
    pub auto_restart_services: bool,
    pub verbose_logging: bool,
}

impl Default for ModuleConfig {
    fn default() -> Self {
        Self::from(&AppConfig::default())
    }
}

impl From<&AppConfig> for ModuleConfig {
    fn from(cfg: &AppConfig) -> Self {
        Self {
            temp_clean_threshold_mb: cfg.temp_clean_threshold_mb,
            max_event_log_hours: cfg.max_event_log_hours,
            auto_backup_registry: cfg.auto_backup_registry,
            auto_restart_services: cfg.auto_restart_services,
            verbose_logging: cfg.verbose_logging,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleStatus {
    Idle,
    Scanning,
    Passed,
    Warning(usize),
    Critical(usize),
    Failed(String),
}

impl ModuleStatus {
    /// The badge a module that finished earns from the findings it reported.
    ///
    /// Only for a module that finished: one that failed reported nothing, and
    /// counting its findings would call it passed.
    pub fn from_findings<'a>(issues: impl IntoIterator<Item = &'a Issue>) -> Self {
        let (mut critical, mut warnings) = (0, 0);
        for issue in issues {
            match issue.severity {
                Severity::Critical => critical += 1,
                Severity::Warning => warnings += 1,
                Severity::Info => {}
            }
        }
        if critical > 0 {
            Self::Critical(critical)
        } else if warnings > 0 {
            Self::Warning(warnings)
        } else {
            Self::Passed
        }
    }
}

/// A check's own list for [`DiagnosticModule::not_checked`]: emptied when a
/// scan starts, added to where a part of it is given up.
///
/// A sentence here is shown to everyone, in Easy mode too, so it carries no
/// command's error text: that is in the scan log.
#[derive(Default)]
pub struct Unchecked(std::sync::Mutex<Vec<String>>);

impl Unchecked {
    pub fn clear(&self) {
        if let Ok(mut notes) = self.0.lock() {
            notes.clear();
        }
    }

    /// A sentence that is already there is not said twice: a check that
    /// gives up the same step for three services says it once.
    pub fn push(&self, note: impl Into<String>) {
        let note = note.into();
        if let Ok(mut notes) = self.0.lock()
            && !notes.contains(&note)
        {
            notes.push(note);
        }
    }

    pub fn notes(&self) -> Vec<String> {
        self.0.lock().map(|notes| notes.clone()).unwrap_or_default()
    }
}

/// One sentence of [`DiagnosticModule::not_checked`], with the check that
/// said it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotChecked {
    pub module_id: String,
    pub note: String,
}

impl NotChecked {
    /// A check's notes, as the engine reports them, under its id.
    pub fn of(module_id: &str, notes: &[String]) -> Vec<Self> {
        notes
            .iter()
            .map(|note| Self {
                module_id: module_id.to_string(),
                note: note.clone(),
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct ModuleProgress {
    pub module_id: String,
    pub progress_percent: u8,
    pub current_step: String,
    pub log_message: Option<String>,
}

impl ModuleProgress {
    /// An event that carries only a log line, such as a verbose trace.
    ///
    /// It has no percentage and no step, so applying it to a module's bar would
    /// reset the bar. [`Self::is_log_only`] is how the scan tells it apart.
    pub fn log_only(module_id: &str, line: String) -> Self {
        Self {
            module_id: module_id.to_string(),
            progress_percent: 0,
            current_step: String::new(),
            log_message: Some(line),
        }
    }

    /// Whether this event only carries a log line. Every real progress event
    /// names the step its module is on, so an empty step marks a log-only one.
    pub fn is_log_only(&self) -> bool {
        self.current_step.is_empty()
    }
}

/// Emit a progress update for `module_id` on `progress_tx`, if a channel was provided.
pub async fn send_progress(
    progress_tx: &Option<Sender<ModuleProgress>>,
    module_id: &str,
    percent: u8,
    step: &str,
    log: Option<&str>,
) {
    if let Some(tx) = progress_tx {
        let _ = tx
            .send(ModuleProgress {
                module_id: module_id.to_string(),
                progress_percent: percent,
                current_step: step.to_string(),
                log_message: log.map(str::to_string),
            })
            .await;
    }
}

#[derive(Debug, Clone)]
pub struct FixProgress {
    pub issue_id: String,
    pub step_description: String,
    pub is_success: bool,
    pub error: Option<String>,
    pub console_line: Option<String>,
}

/// A channel for a repair command's output that hands every line on to the
/// repair's progress channel, which puts it in the repair log.
///
/// Leaves `step_description` empty so plain command output never replaces the
/// current repair step's title or resets its timer and percentage.
pub fn console_lines(
    issue_id: &str,
    progress_tx: Option<&Sender<FixProgress>>,
) -> Option<Sender<String>> {
    let progress_tx = progress_tx?.clone();
    let issue_id = issue_id.to_string();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(100);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = progress_tx.closed() => break,
                maybe_line = rx.recv() => {
                    let Some(line) = maybe_line else { break };
                    if progress_tx
                        .send(FixProgress {
                            issue_id: issue_id.clone(),
                            step_description: String::new(),
                            is_success: true,
                            error: None,
                            console_line: Some(line),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    Some(tx)
}

/// Announce a new sub-step of a multi-phase repair so the window updates the
/// step title, resets the percentage bar and logs the transition.
pub async fn send_fix_step(progress_tx: &Option<Sender<FixProgress>>, issue_id: &str, step: &str) {
    if let Some(tx) = progress_tx {
        let _ = tx
            .send(FixProgress {
                issue_id: issue_id.to_string(),
                step_description: step.to_string(),
                is_success: true,
                error: None,
                console_line: Some(step.to_string()),
            })
            .await;
    }
}

/// What a repair that did not fail came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repaired {
    /// It changed what the finding is about. The message says what.
    Changed(String),
    /// It ran, but Windows had nothing it would remove. The finding was a
    /// false alarm, not a failure; the message says why.
    NothingToRemove(String),
}

impl Repaired {
    /// The line for the repair log and the audit log.
    pub fn message(&self) -> String {
        match self {
            Self::Changed(message) => message.clone(),
            Self::NothingToRemove(why) => format!("Nothing to remove: {why}"),
        }
    }
}

#[async_trait::async_trait]
pub trait DiagnosticModule: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn icon(&self) -> &'static str;

    /// How much of the scan's overall bar this module's own bar moves,
    /// against the others: a module that takes most of a scan's time counts
    /// for more than one that is through in a second.
    fn scan_weight(&self) -> u32 {
        1
    }

    /// Run diagnostic checks and return any detected issues
    async fn scan(&self, progress_tx: Option<Sender<ModuleProgress>>)
    -> Result<Vec<Issue>, String>;

    /// What the last [`Self::scan`] left unchecked although it finished, one
    /// sentence each, for the user.
    ///
    /// A check that was given up raises no finding, and a scan without the
    /// finding reads as "nothing wrong there". A finding of its own would
    /// count as a problem of the PC and take from its health, on every scan
    /// of a PC too slow for the check.
    fn not_checked(&self) -> Vec<String> {
        Vec::new()
    }

    /// Apply fix for a specific issue id
    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String>;

    /// [`Self::fix`], told apart from a repair that found nothing to remove.
    ///
    /// The engine calls this (through [`Self::repair_cancellable`]). A module
    /// whose repair can come up empty overrides it; any other repair that
    /// succeeded changed something.
    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        self.fix(issue_id, progress_tx).await.map(Repaired::Changed)
    }

    /// [`Self::repair`], run with the repair run's cancellation token.
    ///
    /// Returns `None` when the repair was cancelled before finishing. A module
    /// whose repair has a non-essential verification step after the real work
    /// already succeeded (such as WinSxS recounting packages after
    /// `StartComponentCleanup`) overrides this so cancelling during
    /// verification keeps the completed repair instead of marking it failed.
    async fn repair_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Option<Result<Repaired, String>> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            res = self.repair(issue_id, progress_tx) => Some(res),
        }
    }
}

/// Create every diagnostic module, configured from the user's settings with a specific CommandRunner.
///
/// Uses [`system_cleaner::CleanerPaths::inert`] and [`crate::safety::audit::AuditLogger::inert`]
/// by default so tests and callers injecting a custom runner never scan or touch
/// host directories. Use [`get_all_modules_with_runner_and_paths`] when an
/// explicit [`system_cleaner::CleanerPaths`] (such as `CleanerPaths::rooted_at`)
/// is needed.
pub fn get_all_modules_with_runner(
    cfg: &ModuleConfig,
    runner: Arc<dyn crate::utils::cmd::CommandRunner>,
) -> Vec<Arc<dyn DiagnosticModule>> {
    get_all_modules_with_runner_and_paths(cfg, runner, system_cleaner::CleanerPaths::inert())
}

/// Create every diagnostic module with an explicit [`crate::utils::cmd::CommandRunner`]
/// and [`system_cleaner::CleanerPaths`].
pub fn get_all_modules_with_runner_and_paths(
    cfg: &ModuleConfig,
    runner: Arc<dyn crate::utils::cmd::CommandRunner>,
    cleaner_paths: system_cleaner::CleanerPaths,
) -> Vec<Arc<dyn DiagnosticModule>> {
    all_modules(
        cfg,
        runner,
        cleaner_paths,
        crate::safety::audit::AuditLogger::inert(),
        false,
        false,
    )
}

fn all_modules(
    cfg: &ModuleConfig,
    runner: Arc<dyn crate::utils::cmd::CommandRunner>,
    cleaner_paths: system_cleaner::CleanerPaths,
    history: crate::safety::audit::AuditLogger,
    live: bool,
    other_account: bool,
) -> Vec<Arc<dyn DiagnosticModule>> {
    let registry: Arc<dyn crate::utils::registry::RegistryStore> = if live {
        Arc::new(crate::utils::registry::WindowsRegistryStore::live(
            runner.clone(),
        ))
    } else {
        Arc::new(crate::utils::registry::WindowsRegistryStore::via_runner(
            runner.clone(),
        ))
    };
    let (registry, cleaner_paths) = if other_account {
        let registry: Arc<dyn crate::utils::registry::RegistryStore> =
            Arc::new(other_account::WithoutHkcu(registry));
        (registry, cleaner_paths.without_the_account())
    } else {
        (registry, cleaner_paths)
    };
    let storage_module = {
        let m = storage::StorageModule::with_runner(cfg.clone(), runner.clone());
        if other_account {
            m.without_the_account()
        } else {
            m
        }
    };
    let tweaks_module = {
        let m = tweaks::TweaksModule::with_runner(cfg.clone(), runner.clone());
        if live {
            m.with_live_os_seams(registry.clone())
        } else {
            m.with_registry(registry.clone())
        }
    };
    let modules: Vec<Arc<dyn DiagnosticModule>> = vec![
        Arc::new(
            system_integrity::SystemIntegrityModule::with_runner(runner.clone())
                .restarting_services(cfg.auto_restart_services),
        ),
        Arc::new(windows_updates::WindowsUpdatesModule::with_runner(
            cfg.clone(),
            runner.clone(),
        )),
        Arc::new(
            network::NetworkModule::with_runner(runner.clone())
                .with_registry(registry.clone())
                .backing_up_registry(cfg.auto_backup_registry)
                .restarting_services(cfg.auto_restart_services),
        ),
        Arc::new(event_log::EventLogModule::with_runner(runner.clone())),
        Arc::new(storage_module),
        Arc::new(
            registry_startup::RegistryStartupModule::with_runner(cfg.clone(), runner.clone())
                .with_registry(registry.clone()),
        ),
        Arc::new(system_cleaner::SystemCleanerModule::with_runner_and_paths(
            cfg.clone(),
            runner.clone(),
            cleaner_paths,
        )),
        Arc::new(
            scheduled_tasks::ScheduledTasksModule::with_runner(runner.clone())
                .reading_history(history),
        ),
        Arc::new(
            page_file::PageFileModule::with_runner(runner.clone()).with_registry(registry.clone()),
        ),
        Arc::new(whea_logger::WheaLoggerModule::with_runner(
            cfg.clone(),
            runner.clone(),
        )),
        Arc::new(
            crash_analysis::CrashAnalysisModule::with_runner(cfg.clone(), runner.clone())
                .with_registry(registry.clone()),
        ),
        Arc::new(tweaks_module),
        Arc::new(
            clock_restart::ClockRestartModule::with_runner(cfg.clone(), runner.clone())
                .with_registry(registry.clone()),
        ),
        Arc::new(
            devices::DevicesModule::with_runner(runner.clone())
                .with_registry(registry.clone())
                .restarting_services(cfg.auto_restart_services)
                .backing_up_registry(cfg.auto_backup_registry),
        ),
        Arc::new(
            search_index::SearchIndexModule::with_runner(cfg.clone(), runner.clone())
                .with_registry(registry.clone()),
        ),
        Arc::new(
            shell_folders::ShellFoldersModule::with_runner(cfg.clone(), runner.clone())
                .with_registry(registry),
        ),
        Arc::new(power_battery::PowerBatteryModule::with_runner(
            cfg.clone(),
            runner,
        )),
    ];
    if other_account {
        other_account::leaving_out_the_account(modules)
    } else {
        modules
    }
}

/// Create every diagnostic module, configured from the user's settings using the default OS runner.
///
/// Only here, with the machine's own DISM, does the cleaner remember what its
/// last component store cleanup left, in `%ProgramData%\WinMedic`; built around
/// any other runner it remembers nothing. And only here do the scheduled
/// tasks read the real audit log, for the tasks WinMedic itself switched off:
/// a read, never a write.
pub fn get_all_modules(cfg: &ModuleConfig) -> Vec<Arc<dyn DiagnosticModule>> {
    all_modules(
        cfg,
        Arc::new(crate::utils::cmd::SystemCommandRunner::new()),
        system_cleaner::CleanerPaths::from_env_remembering(),
        crate::safety::audit::AuditLogger::real(),
        true,
        crate::utils::admin::runs_as_another_account(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_progress_delivers_module_progress_or_ignores_none() {
        send_progress(&None, "demo", 10, "Step", None).await;

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        send_progress(&Some(tx), "demo", 42, "Working", Some("detail")).await;
        let msg = rx.recv().await.expect("progress message");
        assert_eq!(msg.module_id, "demo");
        assert_eq!(msg.progress_percent, 42);
        assert_eq!(msg.current_step, "Working");
        assert_eq!(msg.log_message.as_deref(), Some("detail"));
    }

    #[tokio::test]
    async fn get_all_modules_with_runner_uses_inert_cleaner_paths() {
        let runner = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let modules = get_all_modules_with_runner(&ModuleConfig::default(), runner);
        let cleaner = modules
            .into_iter()
            .find(|m| m.id() == "system_cleaner")
            .expect("system_cleaner registered");
        let issues = cleaner.scan(None).await.expect("inert cleaner scan");
        assert!(
            issues.is_empty(),
            "inert CleanerPaths must not discover host files: {issues:?}"
        );
    }

    #[tokio::test]
    async fn get_all_modules_with_runner_passes_auto_backup_registry_to_network() {
        let runner = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        runner.add_response("reg.exe", crate::utils::cmd::CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let modules = get_all_modules_with_runner(&cfg, runner.clone());
        let network = modules
            .into_iter()
            .find(|m| m.id() == "network")
            .expect("network registered");

        let _ = network.fix("net_proxy_active", None).await;
        assert!(
            !runner.executed().iter().any(|cmd| cmd.contains("export")),
            "auto_backup_registry = false must skip reg export in NetworkModule: {:?}",
            runner.executed()
        );
    }

    #[tokio::test]
    async fn console_lines_task_exits_when_progress_receiver_closes_even_if_log_tx_is_held() {
        let (prog_tx, prog_rx) = tokio::sync::mpsc::channel::<FixProgress>(8);
        let log_tx = console_lines("sys_dism_corrupt", Some(&prog_tx)).expect("log_tx created");

        // Drop the downstream receiver while `log_tx` is still held (simulating
        // a leaked pipe-reader thread). The forwarding task must exit promptly
        // and close `log_tx` instead of leaking forever.
        drop(prog_rx);
        drop(prog_tx);

        let closed = tokio::time::timeout(Duration::from_secs(2), log_tx.closed()).await;
        assert!(
            closed.is_ok(),
            "console_lines forwarding task should exit once progress_tx closes"
        );
    }

    /// Running as another account, the checks are built without the account's
    /// registry, and each one with a per-user part says so.
    #[tokio::test]
    async fn as_another_account_no_check_asks_for_hkcu() {
        let build = |other_account: bool| {
            let runner = Arc::new(crate::utils::cmd::MockCommandRunner::new());
            let modules = all_modules(
                &ModuleConfig::default(),
                runner.clone(),
                system_cleaner::CleanerPaths::inert(),
                crate::safety::audit::AuditLogger::inert(),
                false,
                other_account,
            );
            (runner, modules)
        };
        for other_account in [false, true] {
            let (runner, modules) = build(other_account);
            let noted = modules.iter().filter(|m| !m.not_checked().is_empty());
            assert_eq!(noted.count(), if other_account { 6 } else { 0 });
            for module in modules
                .iter()
                .filter(|m| matches!(m.id(), "registry_startup" | "shell_folders" | "tweaks"))
            {
                let _ = module.scan(None).await;
            }
            let asked = runner.executed().iter().any(|cmd| cmd.contains("HKCU"));
            assert_eq!(asked, !other_account, "{:?}", runner.executed());
        }
    }

    #[test]
    fn registered_module_ids_are_unique() {
        let runner = Arc::new(crate::utils::cmd::MockCommandRunner::new());
        let modules = get_all_modules_with_runner(&ModuleConfig::default(), runner);
        assert!(!modules.is_empty());
        let mut seen = std::collections::HashSet::new();
        for module in &modules {
            assert!(!module.id().is_empty());
            assert!(
                seen.insert(module.id()),
                "duplicate module id: {}",
                module.id()
            );
        }
    }
}
