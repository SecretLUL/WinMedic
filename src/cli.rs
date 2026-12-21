//! Command-line argument parsing, headless execution, and `--uninstall`.
//!
//! Extracted from `src/main.rs` into the `winmedic` library so CLI flag
//! parsing, exit codes, headless execution, and `--uninstall --purge` safety
//! checks are covered by unit tests (the binary target has `test = false`
//! because its Windows manifest demands elevation).

use crate::app;
use crate::cli_fix;
use crate::cli_inspect;
use crate::cli_safety;
use crate::config::{AppConfig, ConfigStatus};
use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
use crate::engine::exit_code;
use crate::engine::issue::Issue;
use crate::engine::reporter::DiagnosticReporter;
use crate::engine::runner::{
    DiagnosticEngine, ModuleFilter, RepairEvent, RepairOptions, ScanEvent,
};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot, ScanSnapshotStore};
use crate::modules;
use crate::modules::offline::{
    OfflineModule, OfflineTarget, flush_pending_unloads, unload_all_live_hives_sync,
};
use crate::safety::audit::AuditLogger;
use crate::safety::reg_backup;
use crate::safety::restore_point::RestorePointService;
use crate::utils;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::crash_report::Identity;
use crate::utils::self_remove::remove_own_folder_checked;

use clap::{ArgGroup, Parser};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(
    name = "WinMedic",
    version,
    about = "WinMedic - Advanced Windows Self-Healing & Diagnostic GUI in Rust",
    long_about = "A high-performance Windows utility that automatically diagnoses, categorizes, and safely repairs Windows errors, update stalls, registry bloat, and network issues.

Started with no arguments it opens its desktop window. Every flag below runs headless instead, reporting to the console it was started from.

Read-only inspection commands (--status, --show, --list-modules, --history) do not mutate Windows and can run without Administrator rights (subject to %ProgramData%\\WinMedic file permissions). All scan, repair, backup, rollback, archive, and uninstall commands require Administrator rights.

Exit codes (headless mode):
  0  no open issues above info level (or command succeeded)
  1  open warnings
  2  open critical issues
  3  at least one repair, verification, or rollback failed
  4  started without Administrator privileges
  5  internal error, unreadable state/config, or the --output report could not be written
  6  aborted with Ctrl+C
  7  at least one check could not run, so the findings are incomplete
  8  the command line was not understood or a targeted action was refused; nothing was changed

2 and 3 can also come with an incomplete scan; without --json, the console output names each failed module (\"[X] Module ... failed\").",
    group(
        ArgGroup::new("scan_flow")
            .args(["scan", "auto_fix", "offline", "only", "skip", "output", "output_ai"])
            .multiple(true)
            .conflicts_with("agent_cmd")
    ),
    group(
        ArgGroup::new("agent_cmd")
            .args([
                "status",
                "show",
                "list_modules",
                "history",
                "fix",
                "backups",
                "rollback",
                "archive",
                "unarchive",
            ])
            .multiple(true)
    ),
    group(
        ArgGroup::new("repair_target")
            .args(["auto_fix", "fix"])
            .multiple(false)
    ),
)]
pub struct CliArgs {
    /// Run diagnostic scan in headless CLI mode and output report
    #[arg(short, long)]
    pub scan: bool,

    /// Automatically repair all safe detected issues in headless mode
    #[arg(short, long)]
    pub auto_fix: bool,

    /// Show what would be repaired or rolled back without changing anything (implies a scan when used without --fix or --rollback)
    #[arg(
        short,
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "archive",
            "unarchive",
            "helper",
            "uninstall",
            "purge",
            "no_vss",
            "allow_high_risk",
            "verify",
        ]
    )]
    pub dry_run: bool,

    /// Output results as structured JSON
    #[arg(short, long, conflicts_with_all = ["helper", "uninstall", "purge"])]
    pub json: bool,

    /// Scrub usernames, computer names, domains, user profile paths, SIDs, and URL query secrets from CLI output
    #[arg(long, conflicts_with_all = ["helper", "uninstall", "purge"])]
    pub redact: bool,

    /// Save report to file (.html, .md, or .json based on extension)
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["helper", "uninstall", "purge"])]
    pub output: Option<PathBuf>,

    /// Save a privacy-redacted, AI-ready diagnostic summary to a file
    #[arg(long, value_name = "FILE", conflicts_with_all = ["helper", "uninstall", "purge"])]
    pub output_ai: Option<PathBuf>,

    /// Skip creating a Windows System Restore point before --auto-fix or --fix repairs. Without it, repairs stop before the first one when Windows creates no restore point
    #[arg(
        long,
        requires = "repair_target",
        conflicts_with_all = ["dry_run", "helper", "uninstall", "purge"]
    )]
    pub no_vss: bool,

    /// Run only the specified comma-separated diagnostic modules (e.g. network,storage)
    #[arg(
        long,
        value_name = "MODULE_IDS",
        conflicts_with_all = ["skip", "offline", "helper", "uninstall", "purge"]
    )]
    pub only: Option<String>,

    /// Skip the specified comma-separated diagnostic modules (e.g. tweaks,event_log)
    #[arg(
        long,
        value_name = "MODULE_IDS",
        conflicts_with_all = ["only", "offline", "helper", "uninstall", "purge"]
    )]
    pub skip: Option<String>,

    /// Show compact summary of the last saved scan without rescanning
    #[arg(
        long,
        conflicts_with_all = [
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub status: bool,

    /// Show full untruncated details for one issue ID from the last saved scan
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub show: Option<String>,

    /// List all registered diagnostic module IDs, names, and descriptions
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub list_modules: bool,

    /// Show recent entries from WinMedic's audit history (history.jsonl)
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub history: bool,

    /// With --history: limit output to the most recent N entries (default: 20)
    #[arg(
        long,
        value_name = "N",
        requires = "history",
        conflicts_with_all = [
            "scan_flow",
            "status",
            "show",
            "list_modules",
            "fix",
            "allow_high_risk",
            "verify",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "helper",
            "uninstall",
            "purge",
        ]
    )]
    pub last: Option<usize>,

    /// Repair only the specified issue ID(s) (comma-separated and/or repeated --fix flags)
    #[arg(
        long,
        value_name = "ISSUE_IDS",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub fix: Vec<String>,

    /// With --fix: allow repairing RiskScore::High findings (use only after explicit user confirmation)
    #[arg(
        long,
        requires = "fix",
        conflicts_with_all = [
            "scan_flow",
            "dry_run",
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "helper",
            "uninstall",
            "purge",
        ]
    )]
    pub allow_high_risk: bool,

    /// With --fix: re-scan only affected module(s) after live repairs to verify resolution
    #[arg(
        long,
        requires = "fix",
        conflicts_with_all = [
            "scan_flow",
            "dry_run",
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "helper",
            "uninstall",
            "purge",
        ]
    )]
    pub verify: bool,

    /// List anchored registry backups (with SHA-256 verification) and Windows restore points
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub backups: bool,

    /// Restore an anchored registry backup by ID (combine with --dry-run to verify without importing)
    #[arg(
        long,
        value_name = "BACKUP_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "archive",
            "unarchive",
        ]
    )]
    pub rollback: Option<String>,

    /// Hide an issue ID from future scans, health scores, and repairs
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "unarchive",
        ]
    )]
    pub archive: Option<String>,

    /// Stop hiding a previously archived issue ID
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
        ]
    )]
    pub unarchive: Option<String>,

    /// Run as background diagnostic helper (WinMedicHelper): scan silently, save the results for the window and exit 0. Does nothing while the setting is off.
    #[arg(
        long,
        conflicts_with_all = [
            "scan_flow",
            "agent_cmd",
            "dry_run",
            "json",
            "redact",
            "no_vss",
            "allow_high_risk",
            "verify",
            "last",
            "uninstall",
            "purge",
        ]
    )]
    pub helper: bool,

    /// Remove what WinMedic registered with Windows (the background scan task) and turn its setting off. Run this before deleting winmedic.exe. Settings, logs and registry backups stay unless --purge is given.
    #[arg(
        long,
        conflicts_with_all = [
            "scan_flow",
            "agent_cmd",
            "dry_run",
            "json",
            "redact",
            "no_vss",
            "allow_high_risk",
            "verify",
            "last",
            "helper",
        ]
    )]
    pub uninstall: bool,

    /// With --uninstall: also delete %ProgramData%\WinMedic (settings, logs, reports, and registry backups) and HKLM\SOFTWARE\WinMedic (the registry backups a rollback needs)
    #[arg(
        long,
        requires = "uninstall",
        conflicts_with_all = [
            "scan_flow",
            "agent_cmd",
            "dry_run",
            "json",
            "redact",
            "no_vss",
            "allow_high_risk",
            "verify",
            "last",
            "helper",
        ]
    )]
    pub purge: bool,

    /// Diagnose (and with --auto-fix or --dry-run, repair) an offline Windows installation (e.g. D:\Windows from WinRE or a recovery USB stick)
    #[arg(
        long,
        value_name = "WINDOWS_DIR",
        conflicts_with_all = ["only", "skip", "helper", "uninstall", "purge"]
    )]
    pub offline: Option<PathBuf>,
}

impl CliArgs {
    /// Read-only inspection commands that do not mutate Windows or require elevation.
    pub fn is_read_only_inspection(&self) -> bool {
        self.status || self.show.is_some() || self.list_modules || self.history
    }

    /// Anything that runs without opening the window.
    pub fn is_headless(&self) -> bool {
        self.scan
            || self.auto_fix
            || self.json
            || self.redact
            || self.dry_run
            || self.output.is_some()
            || self.output_ai.is_some()
            || self.no_vss
            || self.only.is_some()
            || self.skip.is_some()
            || self.helper
            || self.offline.is_some()
            || self.status
            || self.show.is_some()
            || self.list_modules
            || self.history
            || self.last.is_some()
            || !self.fix.is_empty()
            || self.allow_high_risk
            || self.verify
            || self.backups
            || self.rollback.is_some()
            || self.archive.is_some()
            || self.unarchive.is_some()
    }

    /// Whether a repair pass (real or simulated) should run.
    pub fn runs_repairs(&self) -> bool {
        self.auto_fix || !self.fix.is_empty() || (self.dry_run && self.rollback.is_none())
    }
}

/// How this run was started, as a crash log says it.
pub fn crash_mode(args: &CliArgs) -> &'static str {
    if args.offline.is_some() {
        "--offline"
    } else if args.helper {
        "helper"
    } else if args.uninstall {
        "--uninstall"
    } else if args.status {
        "--status"
    } else if args.show.is_some() {
        "--show"
    } else if args.list_modules {
        "--list-modules"
    } else if args.history {
        "--history"
    } else if !args.fix.is_empty() {
        if args.dry_run {
            "--dry-run --fix"
        } else {
            "--fix"
        }
    } else if args.backups {
        "--backups"
    } else if args.rollback.is_some() {
        if args.dry_run {
            "--dry-run --rollback"
        } else {
            "--rollback"
        }
    } else if args.archive.is_some() {
        "--archive"
    } else if args.unarchive.is_some() {
        "--unarchive"
    } else if args.auto_fix {
        "--auto-fix"
    } else if args.dry_run {
        "--dry-run"
    } else if args.is_headless() {
        "--scan"
    } else {
        "window"
    }
}

// --------------------------------------------------------------- uninstall

/// System side effects performed by `--uninstall`, abstracted for testing.
pub struct UninstallEnv {
    pub config_path: PathBuf,
    pub backup_dir: PathBuf,
    /// `%APPDATA%\WinMedic`, which a version before 1.1 may have left behind.
    pub legacy_data_dir: Option<PathBuf>,
    pub end_running_helper: Box<dyn Fn()>,
    pub remove_helper_task: Box<dyn Fn() -> Result<(), String>>,
    pub remove_legacy_autostart: Box<dyn Fn() -> Result<bool, String>>,
    pub delete_machine_anchors: Box<dyn Fn() -> Result<bool, String>>,
}

impl UninstallEnv {
    pub fn real() -> Self {
        Self {
            config_path: AppConfig::config_path(),
            backup_dir: reg_backup::default_backup_dir(),
            legacy_data_dir: utils::known_folders::legacy_app_data_dir(),
            end_running_helper: Box::new(utils::background_task::end_running_helper),
            remove_helper_task: Box::new(|| utils::background_task::sync_helper_task(false, 0)),
            remove_legacy_autostart: Box::new(utils::background_task::remove_legacy_autostart),
            delete_machine_anchors: Box::new(reg_backup::delete_machine_anchors),
        }
    }
}

/// `--uninstall`: take out of Windows what WinMedic put there, so deleting the
/// executable leaves nothing behind that points at it.
pub fn run_uninstall(purge: bool) -> u8 {
    run_uninstall_with(purge, &UninstallEnv::real())
}

/// Testable implementation of `--uninstall` / `--uninstall --purge`.
///
/// Validates every purged folder with [`remove_own_folder_checked`] so a
/// non-WinMedic or relative path can never be deleted, ancestor junctions are
/// rejected, and dangling junctions are removed safely as links rather than
/// skipped.
pub fn run_uninstall_with(purge: bool, env: &UninstallEnv) -> u8 {
    let data_dir = env.config_path.parent().map(Path::to_path_buf);
    let mut failures = 0;
    let mut report = |what: &str, result: Result<(), String>| match result {
        Ok(()) => println!("[OK]   {what}"),
        Err(e) => {
            failures += 1;
            eprintln!("[FAIL] {what}: {e}");
        }
    };

    // Stop any WinMedicHelper scan still in flight before deleting the task
    // or data folders (matches GUI self_remove::remove_this_installation).
    (env.end_running_helper)();
    report(
        "Removed the background scan task",
        (env.remove_helper_task)(),
    );
    match (env.remove_legacy_autostart)() {
        Ok(true) => println!("[OK]   Removed the old \"Start with Windows\" entry"),
        Ok(false) => {}
        Err(e) => report("Removed the old \"Start with Windows\" entry", Err(e)),
    }

    if purge {
        let shared_dir = env.backup_dir.parent().map(Path::to_path_buf);
        let mut dirs_to_purge: Vec<PathBuf> = Vec::new();
        let own_dirs = data_dir
            .into_iter()
            .chain(shared_dir)
            .chain(env.legacy_data_dir.clone());
        for dir in own_dirs {
            let duplicate = dirs_to_purge.iter().any(|existing| {
                existing
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&dir.to_string_lossy())
            });
            if !duplicate {
                dirs_to_purge.push(dir);
            }
        }
        for dir in dirs_to_purge {
            let require_admin_acl = matches!(
                utils::known_folders::classify_app_dir(&dir),
                utils::known_folders::AppDirMatch::Root(_)
            );
            match remove_own_folder_checked(&dir, require_admin_acl) {
                Ok(true) => println!("[OK]   Deleted {}", dir.display()),
                Ok(false) => println!("[OK]   Nothing to delete in {}", dir.display()),
                Err(e) => report(&format!("Deleted {}", dir.display()), Err(e)),
            }
        }
        let anchors = format!(r"HKLM\{}", reg_backup::MACHINE_KEY);
        match (env.delete_machine_anchors)() {
            Ok(true) => println!("[OK]   Deleted {anchors}"),
            Ok(false) => println!("[OK]   Nothing to delete in {anchors}"),
            Err(e) => report(&format!("Deleted {anchors}"), Err(e)),
        }
    } else {
        // Leave the settings saying what is now true; otherwise the next
        // start of the window registers the task again.
        let (mut config, config_status) = AppConfig::load_from(&env.config_path);
        if let Some(warning) = config_status.warning() {
            eprintln!("       {warning}");
        }
        config.helper_enabled = false;
        report(
            "Turned the background scan off",
            config.save_to(&env.config_path).map_err(|e| e.to_string()),
        );
        if let Some(dir) = data_dir {
            if env.backup_dir.parent().is_some_and(|p| {
                p.to_string_lossy()
                    .eq_ignore_ascii_case(&dir.to_string_lossy())
            }) {
                println!(
                    "       Settings, logs, and registry backups stay in {} (--purge deletes them).",
                    dir.display()
                );
            } else {
                println!(
                    "       Settings and logs stay in {}, registry backups in {} (--purge deletes them).",
                    dir.display(),
                    env.backup_dir.display()
                );
            }
        }
    }

    if failures == 0 {
        println!("\nwinmedic.exe can be deleted now.");
        exit_code::OK
    } else {
        exit_code::INTERNAL_ERROR
    }
}

// ---------------------------------------------------------------- headless

/// Compute the headless exit code from scan/repair/report outcomes.
pub fn compute_headless_exit_code(
    issues: &[Issue],
    failed_fixes: usize,
    failed_modules: usize,
    cancelled: bool,
    is_helper: bool,
    report_missing: bool,
) -> u8 {
    let code = if cancelled {
        exit_code::CANCELLED
    } else if is_helper && failed_fixes == 0 {
        // Findings are the helper's output, not its failure. Task Scheduler
        // records any other exit as a failed run, which WinMedic's own
        // scheduled-task check would then report against the helper itself.
        exit_code::OK
    } else {
        exit_code::from_issues(issues, failed_fixes, failed_modules)
    };
    if report_missing {
        exit_code::without_report(code)
    } else {
        code
    }
}

/// Callback saving the latest [`app::ScanState`] snapshot during a headless run.
pub type SaveScanStateFn = Box<dyn Fn(&app::ScanState) -> Result<(), String> + Send + Sync>;

/// External dependencies for [`run_headless_with`], keeping production wired to
/// the real machine while allowing unit tests to supply mock engines and
/// sandboxed paths.
pub struct HeadlessEnv {
    pub config: AppConfig,
    pub config_status: ConfigStatus,
    pub audit_logger: AuditLogger,
    pub engine: Arc<DiagnosticEngine>,
    pub cancel: CancellationToken,
    pub check_helper_location: Box<dyn Fn() -> Option<String> + Send + Sync>,
    pub remove_helper_task: Box<dyn Fn() -> Result<(), String> + Send + Sync>,
    pub load_scan_state: Box<dyn Fn() -> Option<app::ScanState> + Send + Sync>,
    pub save_scan_state: SaveScanStateFn,
    pub restart_stopped_services: bool,
    /// Where the compact before/after scan snapshot is persisted. Inert in
    /// tests; wired to [`ScanSnapshotStore::real`] in [`run_headless`].
    pub snapshot_store: ScanSnapshotStore,
    /// Command runner used by `--offline <WindowsDir>` (live OS runner in
    /// [`run_headless`], mock runner in tests).
    pub offline_runner: Arc<dyn CommandRunner>,
    /// Whether `--offline` targets the real OS (allowing synchronous Drop hive
    /// unload fallback when no Tokio runtime is available). Always `false` in tests.
    pub offline_live: bool,
    /// System context and redaction identity used when `--output-ai` renders
    /// an AI diagnostic prompt (injected in tests so host env/registry are never read).
    pub ai_prompt_context: AiPromptContext,
}

/// Run a read-only inspection command (`--status`, `--show`, `--list-modules`,
/// or `--history`) against the live machine's saved files and registered modules.
pub fn run_inspection(args: &CliArgs) -> u8 {
    let outcome = run_inspection_with(args, &cli_inspect::InspectEnv::real());
    emit_inspect_outcome(outcome, args.json)
}

fn run_inspection_with(
    args: &CliArgs,
    env: &cli_inspect::InspectEnv,
) -> cli_inspect::InspectOutcome {
    if let Err(err) = validate_cli_conflicts(args) {
        return cli_inspect::InspectOutcome {
            exit_code: exit_code::USAGE,
            output: err,
            is_error: true,
        };
    }
    let opts = cli_inspect::InspectOptions {
        json: args.json,
        redact: args.redact,
    };
    if args.status {
        cli_inspect::run_status_with(opts, env)
    } else if let Some(ref issue_id) = args.show {
        cli_inspect::run_show_with(issue_id, opts, env)
    } else if args.list_modules {
        cli_inspect::run_list_modules_with(opts, env)
    } else if args.history {
        cli_inspect::run_history_with(args.last, opts, env)
    } else {
        cli_inspect::InspectOutcome {
            exit_code: exit_code::USAGE,
            output: "No inspection command specified.".to_string(),
            is_error: true,
        }
    }
}

fn emit_inspect_outcome(outcome: cli_inspect::InspectOutcome, json: bool) -> u8 {
    if outcome.is_error && !json {
        eprintln!("{}", outcome.output);
    } else {
        println!("{}", outcome.output);
    }
    outcome.exit_code
}

fn emit_safety_outcome(outcome: cli_safety::SafetyCliOutcome, json: bool) -> u8 {
    if json {
        println!("{}", outcome.output);
    } else {
        if !outcome.output.is_empty() {
            println!("{}", outcome.output);
        }
        if let Some(ref err) = outcome.stderr {
            eprintln!("{err}");
        }
    }
    outcome.exit_code
}

/// Run a headless CLI/helper invocation against the real machine.
pub async fn run_headless(args: CliArgs) -> Result<u8, Box<dyn std::error::Error>> {
    if let Err(err) = validate_cli_conflicts(&args) {
        eprintln!("WinMedic: {err}");
        return Ok(exit_code::USAGE);
    }
    if args.is_read_only_inspection() {
        return Ok(run_inspection(&args));
    }
    let safety_opts = cli_safety::SafetyOutputOptions {
        json: args.json,
        redact: args.redact,
    };
    if args.backups {
        let outcome = cli_safety::run_backups(safety_opts).await;
        return Ok(emit_safety_outcome(outcome, args.json));
    }
    if let Some(ref backup_id) = args.rollback {
        let outcome = cli_safety::run_rollback(backup_id, args.dry_run, safety_opts).await;
        return Ok(emit_safety_outcome(outcome, args.json));
    }
    if let Some(ref issue_id) = args.archive {
        let outcome = cli_safety::run_archive(issue_id, safety_opts);
        return Ok(emit_safety_outcome(outcome, args.json));
    }
    if let Some(ref issue_id) = args.unarchive {
        let outcome = cli_safety::run_unarchive(issue_id, safety_opts);
        return Ok(emit_safety_outcome(outcome, args.json));
    }

    // Read, not loaded: a damaged file stays where it is for the window, the
    // one place that can show the user what happened to their settings.
    let (config, config_status) = AppConfig::read_reporting();

    // Ctrl+C cancels the run instead of leaving orphaned DISM/chkdsk children
    // or mounted offline registry hives.
    let cancel = CancellationToken::new();
    let ctrlc_token = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrlc_token.cancel();
        }
    });

    let audit_logger = AuditLogger::real();
    let engine = Arc::new(
        DiagnosticEngine::new(&config)
            .with_restore_points(RestorePointService::real())
            .with_audit_log(audit_logger.clone()),
    );

    let env = HeadlessEnv {
        config,
        config_status,
        audit_logger,
        engine,
        cancel,
        check_helper_location: Box::new(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| utils::background_task::helper_location_problem(&exe))
        }),
        remove_helper_task: Box::new(|| utils::background_task::sync_helper_task(false, 0)),
        load_scan_state: Box::new(app::ScanState::load),
        save_scan_state: Box::new(|state| state.save().map_err(|e| e.to_string())),
        restart_stopped_services: true,
        snapshot_store: ScanSnapshotStore::real(),
        offline_runner: Arc::new(SystemCommandRunner::new()),
        offline_live: true,
        ai_prompt_context: AiPromptContext::for_this_pc(),
    };

    run_headless_with(args, env).await
}

/// Testable headless runner accepting explicit config, engine, audit log, and
/// cancellation token.
pub async fn run_headless_with(
    args: CliArgs,
    env: HeadlessEnv,
) -> Result<u8, Box<dyn std::error::Error>> {
    run_headless_impl(args, env, |json| println!("{json}")).await
}

fn parse_cli_module_filter(args: &CliArgs) -> Result<Option<ModuleFilter>, String> {
    match (args.only.as_deref(), args.skip.as_deref()) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err("--only and --skip cannot be used together.".to_string()),
        (Some(_), None) | (None, Some(_)) if args.offline.is_some() => {
            Err("--only and --skip cannot be used with --offline.".to_string())
        }
        (Some(_), None) | (None, Some(_)) if args.helper => {
            Err("--only and --skip cannot be used with --helper.".to_string())
        }
        (Some(_), None) | (None, Some(_)) if args.uninstall => {
            Err("--only and --skip cannot be used with --uninstall.".to_string())
        }
        (Some(_), None) | (None, Some(_)) if args.purge => {
            Err("--only and --skip cannot be used with --purge.".to_string())
        }
        (Some(raw), None) => Ok(Some(ModuleFilter::Only(ModuleFilter::parse_id_list(raw)))),
        (None, Some(raw)) => Ok(Some(ModuleFilter::Skip(ModuleFilter::parse_id_list(raw)))),
    }
}

fn validate_cli_conflicts(args: &CliArgs) -> Result<(), String> {
    let agent_count = [
        args.status,
        args.show.is_some(),
        args.list_modules,
        args.history,
        !args.fix.is_empty(),
        args.backups,
        args.rollback.is_some(),
        args.archive.is_some(),
        args.unarchive.is_some(),
    ]
    .into_iter()
    .filter(|&active| active)
    .count();
    let has_scan_flow = args.scan
        || args.auto_fix
        || args.offline.is_some()
        || args.only.is_some()
        || args.skip.is_some()
        || args.output.is_some()
        || args.output_ai.is_some();

    if agent_count > 1 {
        return Err("Only one inspection, targeted-repair, backup, rollback, or archive command may be used at a time.".to_string());
    }
    if agent_count > 0 && has_scan_flow {
        return Err("Scan/auto-fix/offline/filter/output flags cannot be combined with --status, --show, --list-modules, --history, --fix, --backups, --rollback, --archive, or --unarchive.".to_string());
    }
    if args.purge && !args.uninstall {
        return Err("--purge requires --uninstall.".to_string());
    }
    if args.helper && args.uninstall {
        return Err("--helper and --uninstall cannot be used together.".to_string());
    }
    let has_any_non_uninstall = agent_count > 0
        || has_scan_flow
        || args.dry_run
        || args.json
        || args.redact
        || args.no_vss
        || args.allow_high_risk
        || args.verify
        || args.last.is_some();
    if (args.helper || args.uninstall || args.purge) && has_any_non_uninstall {
        return Err(
            "--helper, --uninstall, and --purge cannot be combined with other headless flags."
                .to_string(),
        );
    }
    if args.last.is_some() && !args.history {
        return Err("--last requires --history.".to_string());
    }
    if args.no_vss && ((!args.auto_fix && args.fix.is_empty()) || args.dry_run) {
        return Err(
            "--no-vss requires --auto-fix or --fix and cannot be used with --dry-run.".to_string(),
        );
    }
    if (args.allow_high_risk || args.verify) && (args.fix.is_empty() || args.dry_run) {
        return Err(
            "--allow-high-risk and --verify require --fix and cannot be used with --dry-run."
                .to_string(),
        );
    }
    if args.dry_run
        && (args.status
            || args.show.is_some()
            || args.list_modules
            || args.history
            || args.backups
            || args.archive.is_some()
            || args.unarchive.is_some())
    {
        return Err(
            "--dry-run can only be used with scan/auto-fix/offline previews, --fix, or --rollback."
                .to_string(),
        );
    }
    Ok(())
}

fn redact_str<'a>(text: &'a str, redact: bool, identity: &Identity) -> Cow<'a, str> {
    if redact {
        Cow::Owned(cli_inspect::redact_text(text, identity))
    } else {
        Cow::Borrowed(text)
    }
}

const ENUM_JSON_KEYS: &[&str] = &["severity", "risk_score", "benefit", "pace", "repair_phase"];

fn redact_json_preserving_enums(value: &mut serde_json::Value, identity: &Identity) {
    match value {
        serde_json::Value::String(s) => {
            *s = cli_inspect::redact_text(s, identity);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_preserving_enums(item, identity);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if ENUM_JSON_KEYS.contains(&key.as_str()) {
                    continue;
                }
                redact_json_preserving_enums(val, identity);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_json_str(json: &str, identity: &Identity) -> String {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(mut value) => {
            redact_json_preserving_enums(&mut value, identity);
            serde_json::to_string_pretty(&value)
                .unwrap_or_else(|_| cli_inspect::redact_text(json, identity))
        }
        Err(_) => cli_inspect::redact_text(json, identity),
    }
}

fn redact_via_json<T: Serialize + DeserializeOwned + Clone>(value: &T, identity: &Identity) -> T {
    if let Ok(mut json) = serde_json::to_value(value) {
        redact_json_preserving_enums(&mut json, identity);
        if let Ok(redacted) = serde_json::from_value(json) {
            return redacted;
        }
    }
    value.clone()
}

fn emit_scan_json(
    issues: &[Issue],
    health_score: u8,
    audit_entries: &[crate::safety::audit::AuditEntry],
    notes: &[String],
    scan_diff: Option<&ScanDiff>,
    redact: Option<&Identity>,
    emit_json: &mut impl FnMut(&str),
) {
    let raw = DiagnosticReporter::to_json_with_diff(
        issues,
        health_score,
        audit_entries,
        notes,
        scan_diff,
    );
    if let Some(identity) = redact {
        emit_json(&redact_json_str(&raw, identity));
    } else {
        emit_json(&raw);
    }
}

async fn run_headless_impl(
    args: CliArgs,
    env: HeadlessEnv,
    mut emit_json: impl FnMut(&str),
) -> Result<u8, Box<dyn std::error::Error>> {
    // Goes to stderr so it cannot corrupt `--json` output being piped into
    // something. A run using default settings the user did not choose is worth
    // knowing about even in a scripted context.
    if let Some(warning) = env.config_status.warning() {
        eprintln!("WinMedic: {}", warning);
    }
    if let Err(err) = validate_cli_conflicts(&args) {
        eprintln!("WinMedic: {err}");
        return Ok(exit_code::USAGE);
    }
    let module_filter = match parse_cli_module_filter(&args) {
        Ok(filter) => filter,
        Err(err) => {
            eprintln!("WinMedic: {err}");
            return Ok(exit_code::USAGE);
        }
    };
    if !args.fix.is_empty() {
        let fix_opts = cli_fix::CliFixOptions {
            raw_fix_ids: args.fix.clone(),
            dry_run: args.dry_run,
            no_vss: args.no_vss,
            allow_high_risk: args.allow_high_risk,
            verify: args.verify,
            json: args.json,
            redact: args.redact,
        };
        let fix_env = cli_fix::CliFixEnv {
            config: env.config.clone(),
            engine: env.engine.clone(),
            cancel: env.cancel.clone(),
            initial_issues: None,
            restart_stopped_services: env.restart_stopped_services,
            identity: env.ai_prompt_context.identity.clone(),
        };
        let outcome = cli_fix::run_targeted_fix_with(&fix_opts, &fix_env).await;
        if args.json {
            emit_json(&outcome.output);
        } else {
            println!("{}", outcome.output);
        }
        return Ok(outcome.exit_code);
    }
    if args.is_read_only_inspection()
        || args.backups
        || args.rollback.is_some()
        || args.archive.is_some()
        || args.unarchive.is_some()
    {
        return Err(
            "Inspection, backup, rollback, and archive commands must be dispatched via run_inspection / run_headless."
                .into(),
        );
    }
    let is_filtered = module_filter.is_some();
    // A task that outlived its setting — a delete that failed, a config changed
    // elsewhere — must not go on scanning behind the user's back.
    if args.helper && !env.config.helper_enabled {
        return Ok(exit_code::OK);
    }
    // A task an older WinMedic set up for a winmedic.exe that someone besides
    // the administrators can change would start whatever is put in its place
    // with the highest rights. Unless that has happened already, this run
    // takes the task out.
    if args.helper
        && let Some(problem) = (env.check_helper_location)()
    {
        let removed = (env.remove_helper_task)();
        env.audit_logger.log(
            "SCAN",
            "WinMedicHelper",
            "Automated background diagnostic scan",
            "CANCELLED",
            &match removed {
                Ok(()) => format!("The scheduled task was removed: {problem}"),
                Err(e) => format!("{e}: {problem}"),
            },
        );
        return Ok(exit_code::OK);
    }
    let quiet = args.json || args.helper;
    let is_offline = args.offline.is_some();

    let active_engine = if let Some(ref offline_dir) = args.offline {
        let target = match OfflineTarget::from_windows_dir(offline_dir) {
            Ok(target) => target,
            Err(err) => {
                eprintln!("WinMedic: {err}");
                return Ok(exit_code::USAGE);
            }
        };
        let offline_mod = if env.offline_live {
            OfflineModule::real(target, env.cancel.clone())
                .backing_up_registry(env.config.auto_backup_registry)
        } else {
            OfflineModule::with_runner(target, env.offline_runner.clone(), env.cancel.clone())
                .backing_up_registry(env.config.auto_backup_registry)
        };
        let mut engine = DiagnosticEngine::with_modules(vec![Arc::new(offline_mod)])
            .with_audit_log(env.audit_logger.clone());
        engine.verbose_logging = env.config.verbose_logging;
        Arc::new(engine)
    } else {
        env.engine.clone()
    };

    let selected_modules = if let Some(ref filter) = module_filter {
        match active_engine.filter_modules(filter) {
            Ok(modules) => Some(modules),
            Err(err) => {
                eprintln!("WinMedic: {err}");
                return Ok(exit_code::USAGE);
            }
        }
    } else {
        None
    };

    // A report covers what this run did, not the whole audit history.
    let run_started = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let this_run = || {
        DiagnosticReporter::audit_since(&env.audit_logger.history_since(&run_started), &run_started)
    };

    let (tx, mut rx) = channel::<ScanEvent>(100);

    if !quiet {
        DiagnosticReporter::print_banner();
        if let Some(ref offline_dir) = args.offline {
            println!(
                "Starting offline WinMedic diagnostics for {}...\n",
                offline_dir.display()
            );
        } else if let Some(ref selected) = selected_modules {
            let ids = selected
                .iter()
                .map(|m| m.id())
                .collect::<Vec<_>>()
                .join(", ");
            println!("Starting filtered WinMedic diagnostic engine ({ids})...\n");
        } else {
            println!("Starting the WinMedic diagnostic engine...\n");
        }
        if args.dry_run {
            println!("[!] SIMULATION MODE: nothing will be changed.\n");
        }
    }

    let scan_cancel = env.cancel.clone();
    let engine_for_scan = active_engine.clone();
    let scan_modules = selected_modules.clone();
    let scan_started = std::time::Instant::now();
    let engine_handle = tokio::spawn(async move {
        match scan_modules {
            Some(modules) => {
                engine_for_scan
                    .run_scan_modules(&modules, tx, scan_cancel)
                    .await
            }
            None => engine_for_scan.run_scan(tx, scan_cancel).await,
        }
    });

    let mut scan_cancelled = false;
    let mut failed_modules = HashMap::new();
    let mut not_checked = Vec::new();
    while let Some(evt) = rx.recv().await {
        match &evt {
            ScanEvent::ScanCancelled { .. } => scan_cancelled = true,
            ScanEvent::ModuleFinished {
                module_id,
                not_checked: notes,
                ..
            } => not_checked.extend(modules::NotChecked::of(module_id, notes)),
            ScanEvent::ModuleFailed { module_id, error } => {
                failed_modules.insert(module_id.clone(), error.clone());
            }
            _ => {}
        }
        if quiet {
            continue;
        }
        match evt {
            ScanEvent::ModuleStarted(id) => println!("Scanning module '{}'...", id),
            ScanEvent::ModuleProgressUpdate(prog) => {
                if let Some(msg) = prog.log_message {
                    println!(
                        "   └─ {}",
                        redact_str(&msg, args.redact, &env.ai_prompt_context.identity)
                    );
                }
            }
            ScanEvent::ModuleFinished {
                module_id,
                issues,
                not_checked,
            } => {
                println!(
                    "[OK] Module '{}' finished ({} issues found)",
                    module_id,
                    issues.len()
                );
                for note in not_checked {
                    println!(
                        "[!] {}",
                        redact_str(&note, args.redact, &env.ai_prompt_context.identity)
                    );
                }
            }
            ScanEvent::ModuleFailed { module_id, error } => {
                println!(
                    "[X] Module '{}' failed: {}",
                    module_id,
                    redact_str(&error, args.redact, &env.ai_prompt_context.identity)
                );
            }
            ScanEvent::ScanCancelled {
                completed_modules,
                total_modules,
            } => {
                println!(
                    "\n[STOP] Cancelled after {}/{} modules.",
                    completed_modules, total_modules
                );
            }
            ScanEvent::ScanCompleted { .. } => {}
        }
    }

    let notes: Vec<String> = not_checked.iter().map(|n| n.note.clone()).collect();

    // Archived findings are left out of everything below, as in the window:
    // the score, the reports, the repairs and the exit code.
    let raw_issues = engine_handle.await?;
    if is_offline {
        // Ensure any Drop-triggered hive unload completes before exiting or
        // starting offline DISM/SFC repairs.
        flush_pending_unloads(Duration::from_secs(10)).await;
        if env.offline_live {
            unload_all_live_hives_sync();
        }
    }
    let (mut issues, archived) = if is_offline {
        (raw_issues, Vec::new())
    } else {
        app::archive::split(raw_issues, &env.config.archived_findings)
    };

    let health_score = DiagnosticEngine::calculate_health_score(&issues);

    // Before/after scan diff against the previous completed full online scan.
    // Offline, filtered (--only/--skip), cancelled, or failed-module runs
    // never compute a misleading partial diff or overwrite the baseline.
    let mut scan_diff: Option<ScanDiff> = if !is_offline && !is_filtered && !scan_cancelled {
        let current_snapshot = ScanSnapshot::from_issues(&issues, health_score);
        let diff = env
            .snapshot_store
            .load()
            .map(|previous| ScanDiff::compute(&previous, &current_snapshot));
        if failed_modules.is_empty()
            && let Err(err) = env.snapshot_store.save(&current_snapshot)
        {
            eprintln!("WinMedic: could not save scan snapshot: {err}");
        }
        diff
    } else {
        None
    };

    if args.helper && scan_cancelled {
        // A partial scan would replace a complete one with modules that never ran.
        env.audit_logger.log(
            "SCAN",
            "WinMedicHelper",
            "Automated background diagnostic scan",
            "CANCELLED",
            "Interrupted before every module finished; the previous results were kept.",
        );
    } else if args.helper {
        let mut module_statuses = Vec::new();
        for m in env.engine.modules() {
            let status = match failed_modules.get(m.id()) {
                Some(error) => modules::ModuleStatus::Failed(error.clone()),
                None => modules::ModuleStatus::from_findings(
                    issues.iter().filter(|i| i.module_id == m.id()),
                ),
            };
            module_statuses.push((
                m.id().to_string(),
                m.name().to_string(),
                m.icon().to_string(),
                status,
            ));
        }

        let state = app::ScanState::new(
            health_score,
            issues.clone(),
            module_statuses,
            Some(scan_started.elapsed().as_secs()),
        )
        .with_archived(archived.clone())
        .with_not_checked(not_checked)
        .carrying_over((env.load_scan_state)(), &env.config.archived_findings);
        let (status, details) = match (env.save_scan_state)(&state) {
            Err(e) => ("FAILED", format!("The results could not be saved: {e}")),
            Ok(()) if failed_modules.is_empty() => (
                "SUCCESS",
                format!("Health: {}/100, Issues: {}", health_score, issues.len()),
            ),
            Ok(()) => (
                "PARTIAL",
                format!(
                    "Health: {}/100, Issues: {}, failed modules: {}",
                    health_score,
                    issues.len(),
                    failed_modules.len()
                ),
            ),
        };
        env.audit_logger.log(
            "SCAN",
            "WinMedicHelper",
            "Automated background diagnostic scan",
            status,
            &details,
        );
    }

    // With repairs to follow, the JSON document is emitted at the very end so it
    // reflects the post-repair state instead of a snapshot that is already stale.
    let defer_json = args.json && args.runs_repairs() && !scan_cancelled && !args.helper;
    let identity = &env.ai_prompt_context.identity;
    if !args.json && !args.helper {
        if args.redact {
            let safe_issues = redact_via_json(&issues, identity);
            let safe_notes: Vec<String> = notes
                .iter()
                .map(|n| cli_inspect::redact_text(n, identity))
                .collect();
            let safe_diff = scan_diff
                .as_ref()
                .map(|diff| redact_via_json(diff, identity));
            DiagnosticReporter::print_cli_report(
                &safe_issues,
                health_score,
                archived.len(),
                &safe_notes,
            );
            if let Some(ref diff) = safe_diff {
                print_cli_scan_diff(diff);
            }
        } else {
            DiagnosticReporter::print_cli_report(&issues, health_score, archived.len(), &notes);
            if let Some(ref diff) = scan_diff {
                print_cli_scan_diff(diff);
            }
        }
    } else if !defer_json && !args.helper {
        emit_scan_json(
            &issues,
            health_score,
            &this_run(),
            &notes,
            scan_diff.as_ref(),
            args.redact.then_some(identity),
            &mut emit_json,
        );
    }

    let mut failed_fixes = 0;
    let mut repairs_cancelled = false;

    if args.runs_repairs() && !scan_cancelled {
        if !quiet {
            println!(
                "\n{}",
                if args.dry_run {
                    "Simulating repairs (nothing will be changed)..."
                } else {
                    "Starting automatic repairs..."
                }
            );
        }

        let (fix_tx, mut fix_rx) = channel(100);
        let options = RepairOptions {
            create_vss: !is_offline && !args.no_vss && env.config.create_vss_before_repair,
            dry_run: args.dry_run,
            verbose_logging: env.config.verbose_logging,
        };

        let fix_cancel = env.cancel.clone();
        let engine_for_fix = active_engine.clone();
        let mut issues_for_fix = std::mem::take(&mut issues);
        let fix_handle = tokio::spawn(async move {
            let result = engine_for_fix
                .run_repairs(&mut issues_for_fix, options, fix_tx, fix_cancel)
                .await;
            (issues_for_fix, result)
        });

        while let Some(evt) = fix_rx.recv().await {
            if let RepairEvent::RepairsCancelled { .. } = evt {
                repairs_cancelled = true;
            }
            if quiet {
                continue;
            }
            match evt {
                RepairEvent::DryRunStarted { issue_count } => {
                    println!("Simulating {} issue(s).", issue_count)
                }
                RepairEvent::VssStarted => {
                    println!("Creating a Windows System Restore point...")
                }
                RepairEvent::VssCompleted { success, message } => println!(
                    "   └─ VSS Status: {} ({})",
                    if success { "Created" } else { "Notice" },
                    redact_str(&message, args.redact, identity)
                ),
                RepairEvent::RestorePointMissing { message } => println!(
                    "[X] Nothing was repaired: {}\n    Run again with --no-vss to repair without a restore point.",
                    redact_str(&message, args.redact, identity)
                ),
                RepairEvent::FixStarted { title, .. } => {
                    println!("Fix: {}", redact_str(&title, args.redact, identity))
                }
                RepairEvent::FixStep { step, .. } => {
                    println!("   ... {}", redact_str(&step, args.redact, identity))
                }
                RepairEvent::FixOutput { line, .. } => {
                    println!("   [LOG] {}", redact_str(&line, args.redact, identity))
                }
                RepairEvent::FixFinished { result, .. } => match result {
                    Ok(repaired) => println!(
                        "   [OK] {}",
                        redact_str(&repaired.message(), args.redact, identity)
                    ),
                    Err(message) => println!(
                        "   [X] Failed: {}",
                        redact_str(&message, args.redact, identity)
                    ),
                },
                RepairEvent::FixCancelled { .. } => {
                    println!("   [STOP] Cancelled by the user.")
                }
                RepairEvent::RepairsCancelled {
                    fixed_count,
                    failed_count,
                    remaining,
                } => println!(
                    "\n[STOP] Cancelled: {} done, {} failed, {} skipped.",
                    fixed_count, failed_count, remaining
                ),
                RepairEvent::AllRepairsCompleted { .. } => {}
            }
        }

        let (fixed_issues, (fixed, failed)) = fix_handle.await?;
        issues = fixed_issues;
        failed_fixes = failed;
        if !args.dry_run && fixed > 0 {
            // The pre-repair diff reflects the before-repair score and open
            // findings; clear it (matching the GUI) so post-repair reports
            // (--json, --output, --output-ai) do not contradict the updated
            // issues and health score.
            scan_diff = None;
        }
        if is_offline {
            // Ensure any Drop-triggered hive unload from offline repairs (e.g.
            // cancelled Winlogon hive edits) completes before exiting (#5).
            flush_pending_unloads(Duration::from_secs(10)).await;
            if env.offline_live {
                unload_all_live_hives_sync();
            }
        }
        if !is_offline && env.restart_stopped_services {
            tokio::join!(
                utils::service::started_again(utils::service::START_AGAIN_LIMIT),
                modules::system_integrity::pending_dismounts(Duration::from_secs(60)),
            );
        }

        if !quiet {
            println!(
                "\n{}: {} {}, {} failed.\n",
                if args.dry_run {
                    "Simulation finished"
                } else {
                    "Repairs finished"
                },
                fixed,
                if args.dry_run { "planned" } else { "fixed" },
                failed
            );
        }
    }

    if defer_json {
        emit_scan_json(
            &issues,
            DiagnosticEngine::calculate_health_score(&issues),
            &this_run(),
            &notes,
            scan_diff.as_ref(),
            args.redact.then_some(identity),
            &mut emit_json,
        );
    }

    let mut report_missing = false;
    if let Some(ref out_path) = args.output
        && scan_cancelled
    {
        let display = out_path.display().to_string();
        eprintln!(
            "The report was not written to '{}': the scan was cancelled.",
            redact_str(&display, args.redact, identity)
        );
    } else if let Some(ref out_path) = args.output {
        let health = DiagnosticEngine::calculate_health_score(&issues);
        let audit_entries = this_run();
        let save_result = if args.redact {
            let safe_issues = redact_via_json(&issues, identity);
            let safe_audit = redact_via_json(&audit_entries, identity);
            let safe_notes: Vec<String> = notes
                .iter()
                .map(|n| cli_inspect::redact_text(n, identity))
                .collect();
            let safe_diff = scan_diff
                .as_ref()
                .map(|diff| redact_via_json(diff, identity));
            DiagnosticReporter::save_report_with_diff(
                out_path,
                &safe_issues,
                health,
                &safe_audit,
                archived.len(),
                &safe_notes,
                safe_diff.as_ref(),
            )
        } else {
            DiagnosticReporter::save_report_with_diff(
                out_path,
                &issues,
                health,
                &audit_entries,
                archived.len(),
                &notes,
                scan_diff.as_ref(),
            )
        };
        let display = out_path.display().to_string();
        match save_result {
            Ok(()) => {
                if !quiet {
                    println!(
                        "Report saved: {}",
                        redact_str(&display, args.redact, identity)
                    );
                }
            }
            Err(e) => {
                report_missing = true;
                let err_text = e.to_string();
                eprintln!(
                    "Could not save the report to '{}': {}",
                    redact_str(&display, args.redact, identity),
                    redact_str(&err_text, args.redact, identity)
                );
            }
        }
    }

    if let Some(ref ai_path) = args.output_ai
        && scan_cancelled
    {
        let display = ai_path.display().to_string();
        eprintln!(
            "The AI summary was not written to '{}': the scan was cancelled.",
            redact_str(&display, args.redact, identity)
        );
    } else if let Some(ref ai_path) = args.output_ai {
        let health = DiagnosticEngine::calculate_health_score(&issues);
        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &issues,
                health_score: health,
                scan_diff: scan_diff.as_ref(),
                not_checked: &notes,
                archived_count: archived.len(),
            },
            &env.ai_prompt_context,
        );
        let write_result =
            crate::utils::fs_stats::write_atomic_no_follow(ai_path, prompt.as_bytes());
        let display = ai_path.display().to_string();
        match write_result {
            Ok(()) => {
                if !quiet {
                    println!(
                        "AI summary saved: {}",
                        redact_str(&display, args.redact, identity)
                    );
                }
            }
            Err(e) => {
                report_missing = true;
                let err_text = e.to_string();
                eprintln!(
                    "Could not save the AI summary to '{}': {}",
                    redact_str(&display, args.redact, identity),
                    redact_str(&err_text, args.redact, identity)
                );
            }
        }
    }

    let code = compute_headless_exit_code(
        &issues,
        failed_fixes,
        failed_modules.len(),
        scan_cancelled || repairs_cancelled,
        args.helper,
        report_missing,
    );

    if !quiet {
        println!("Exit code {}: {}", code, exit_code::describe(code));
    }

    Ok(code)
}

fn print_cli_scan_diff(diff: &ScanDiff) {
    println!("\n{}", diff.summary_line());
    for item in &diff.resolved {
        println!("  [-] Resolved: {} ({})", item.title, item.id);
    }
    for item in &diff.new {
        println!("  [+] New:      {} ({})", item.title, item.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{RiskScore, Severity};
    use crate::utils::cmd::MockCommandRunner;
    use crate::utils::test_tmp::TempDir;

    fn parse(args: &[&str]) -> Result<CliArgs, clap::Error> {
        CliArgs::try_parse_from(std::iter::once("winmedic").chain(args.iter().copied()))
    }

    #[test]
    fn cli_flags_and_modes_parse_accurately() {
        let default = parse(&[]).unwrap();
        assert!(!default.is_headless());
        assert!(!default.runs_repairs());
        assert_eq!(crash_mode(&default), "window");

        let scan = parse(&["--scan", "--output", "out.html"]).unwrap();
        assert!(scan.is_headless());
        assert!(!scan.runs_repairs());
        assert_eq!(scan.output, Some(PathBuf::from("out.html")));
        assert_eq!(crash_mode(&scan), "--scan");

        let autofix = parse(&["--auto-fix", "--no-vss", "--json"]).unwrap();
        assert!(autofix.is_headless());
        assert!(autofix.runs_repairs());
        assert!(autofix.no_vss);
        assert!(autofix.json);
        assert_eq!(crash_mode(&autofix), "--auto-fix");

        let dry = parse(&["--dry-run"]).unwrap();
        assert!(dry.is_headless());
        assert!(dry.runs_repairs());
        assert_eq!(crash_mode(&dry), "--dry-run");

        let helper = parse(&["--helper"]).unwrap();
        assert!(helper.is_headless());
        assert_eq!(crash_mode(&helper), "helper");

        let uninstall = parse(&["--uninstall", "--purge"]).unwrap();
        assert!(!uninstall.is_headless());
        assert!(uninstall.uninstall && uninstall.purge);
        assert_eq!(crash_mode(&uninstall), "--uninstall");

        // `--purge` without `--uninstall` is rejected with exit code USAGE (8).
        let err = parse(&["--purge"]).unwrap_err();
        assert_eq!(
            exit_code::from_command_line(err.use_stderr()),
            exit_code::USAGE
        );

        // `--help` exits cleanly with exit code OK (0).
        let help = parse(&["--help"]).unwrap_err();
        assert_eq!(
            exit_code::from_command_line(help.use_stderr()),
            exit_code::OK
        );

        let offline = parse(&["--offline", r"D:\Windows", "--auto-fix"]).unwrap();
        assert!(offline.is_headless());
        assert!(offline.runs_repairs());
        assert_eq!(offline.offline, Some(PathBuf::from(r"D:\Windows")));
        assert_eq!(crash_mode(&offline), "--offline");

        let offline_scan = parse(&["--offline", r"D:\Windows"]).unwrap();
        assert!(offline_scan.is_headless());
        assert!(!offline_scan.runs_repairs());

        // `--offline` conflicts with `--helper` and `--uninstall`.
        assert!(parse(&["--offline", r"D:\Windows", "--helper"]).is_err());
        assert!(parse(&["--offline", r"D:\Windows", "--uninstall"]).is_err());

        // `--output-ai` runs headless and conflicts with `--helper` / `--uninstall`.
        let ai_out = parse(&["--output-ai", "ai_prompt.md"]).unwrap();
        assert!(ai_out.is_headless());
        assert!(!ai_out.runs_repairs());
        assert_eq!(ai_out.output_ai, Some(PathBuf::from("ai_prompt.md")));
        assert_eq!(crash_mode(&ai_out), "--scan");
        assert!(parse(&["--output-ai", "ai.md", "--helper"]).is_err());
        assert!(parse(&["--output-ai", "ai.md", "--uninstall"]).is_err());
    }

    #[test]
    fn cli_flag_conflicts_and_requirements_are_consistent() {
        use clap::CommandFactory;
        CliArgs::command().debug_assert();

        // `--helper` must conflict with every other CLI flag.
        let helper_conflicts: &[&[&str]] = &[
            &["--helper", "--scan"],
            &["--helper", "--auto-fix"],
            &["--helper", "--dry-run"],
            &["--helper", "--json"],
            &["--helper", "--output", "out.json"],
            &["--helper", "--output-ai", "ai.md"],
            &["--helper", "--no-vss"],
            &["--helper", "--only", "network"],
            &["--helper", "--skip", "tweaks"],
            &["--helper", "--uninstall"],
            &["--helper", "--purge"],
            &["--helper", "--offline", r"D:\Windows"],
        ];
        for argv in helper_conflicts {
            let err = parse(argv).expect_err(&format!("expected conflict for {argv:?}"));
            assert_eq!(
                exit_code::from_command_line(err.use_stderr()),
                exit_code::USAGE,
                "unexpected exit code for {argv:?}"
            );
        }

        // `--uninstall` (with or without `--purge`) must conflict with every non-uninstall flag.
        let uninstall_conflicts: &[&[&str]] = &[
            &["--uninstall", "--scan"],
            &["--uninstall", "--auto-fix"],
            &["--uninstall", "--dry-run"],
            &["--uninstall", "--json"],
            &["--uninstall", "--output", "out.json"],
            &["--uninstall", "--output-ai", "ai.md"],
            &["--uninstall", "--no-vss"],
            &["--uninstall", "--only", "network"],
            &["--uninstall", "--skip", "tweaks"],
            &["--uninstall", "--helper"],
            &["--uninstall", "--offline", r"D:\Windows"],
            &["--uninstall", "--purge", "--scan"],
            &["--uninstall", "--purge", "--auto-fix"],
            &["--uninstall", "--purge", "--json"],
            &["--uninstall", "--purge", "--only", "network"],
            &["--uninstall", "--purge", "--skip", "tweaks"],
            &["--purge", "--scan"],
            &["--purge", "--auto-fix"],
            &["--purge", "--dry-run"],
            &["--purge", "--json"],
            &["--purge", "--output", "out.json"],
            &["--purge", "--output-ai", "ai.md"],
            &["--purge", "--no-vss"],
            &["--purge", "--only", "network"],
            &["--purge", "--skip", "tweaks"],
            &["--purge", "--offline", r"D:\Windows"],
        ];
        for argv in uninstall_conflicts {
            let err = parse(argv).expect_err(&format!("expected conflict for {argv:?}"));
            assert_eq!(
                exit_code::from_command_line(err.use_stderr()),
                exit_code::USAGE,
                "unexpected exit code for {argv:?}"
            );
        }

        // `--no-vss` requires `--auto-fix` and conflicts with `--dry-run`.
        let no_vss_invalid: &[&[&str]] = &[
            &["--no-vss"],
            &["--scan", "--no-vss"],
            &["--dry-run", "--no-vss"],
            &["--auto-fix", "--dry-run", "--no-vss"],
            &["--json", "--no-vss"],
            &["--offline", r"D:\Windows", "--no-vss"],
        ];
        for argv in no_vss_invalid {
            let err = parse(argv).expect_err(&format!("expected error for {argv:?}"));
            assert_eq!(
                exit_code::from_command_line(err.use_stderr()),
                exit_code::USAGE,
                "unexpected exit code for {argv:?}"
            );
        }

        // Valid combinations continue to parse cleanly.
        assert!(parse(&["--uninstall"]).is_ok());
        assert!(parse(&["--uninstall", "--purge"]).is_ok());
        assert!(parse(&["--auto-fix", "--no-vss"]).is_ok());
        assert!(parse(&["--auto-fix", "--dry-run"]).is_ok());
        assert!(
            parse(&[
                "--scan",
                "--json",
                "--output",
                "r.json",
                "--output-ai",
                "a.md"
            ])
            .is_ok()
        );
        assert!(parse(&["--offline", r"D:\Windows", "--auto-fix", "--no-vss"]).is_ok());
        assert!(parse(&["--offline", r"D:\Windows", "--dry-run"]).is_ok());

        // Defensive: `is_headless()` includes `no_vss` even on hand-built structs.
        let mut synthetic = parse(&[]).unwrap();
        synthetic.no_vss = true;
        assert!(synthetic.is_headless());
    }

    #[test]
    fn uninstall_without_purge_disables_helper_and_keeps_folders() {
        let dir = TempDir::new("cli_uninstall_keep");
        let appdata = dir.create_dir(r"Roaming\WinMedic");
        let config_path = appdata.join("config.json");
        let backup_dir = dir.create_dir(r"ProgramData\WinMedic\backups");
        let legacy = dir.create_dir(r"Legacy\WinMedic");

        let cfg = AppConfig {
            helper_enabled: true,
            ..AppConfig::default()
        };
        cfg.save_to(&config_path).unwrap();

        let env = UninstallEnv {
            config_path: config_path.clone(),
            backup_dir,
            legacy_data_dir: Some(legacy.clone()),
            end_running_helper: Box::new(|| ()),
            remove_helper_task: Box::new(|| Ok(())),
            remove_legacy_autostart: Box::new(|| Ok(true)),
            delete_machine_anchors: Box::new(|| {
                panic!("anchors must not be deleted without --purge")
            }),
        };

        let code = run_uninstall_with(false, &env);
        assert_eq!(code, exit_code::OK);
        let (reloaded, _) = AppConfig::load_from(&config_path);
        assert!(!reloaded.helper_enabled);
        assert!(appdata.exists() && legacy.exists());
    }

    #[test]
    fn uninstall_purge_deletes_own_folders_and_refuses_non_winmedic_paths() {
        let dir = TempDir::new("cli_uninstall_purge");
        let appdata = dir.create_dir(r"Roaming\WinMedic");
        let config_path = appdata.join("config.json");
        std::fs::write(&config_path, "{}").unwrap();
        let snapshot_path = appdata.join(crate::engine::scan_diff::SCAN_SNAPSHOT_FILE_NAME);
        std::fs::write(
            &snapshot_path,
            r#"{"format":1,"timestamp":"2026-12-12 00:00:00","health_score":100,"issues":[]}"#,
        )
        .unwrap();
        let shared = dir.create_dir(r"ProgramData\WinMedic");
        let backup_dir = shared.join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();
        // What a version before 1.1 left in %APPDATA%.
        let legacy = dir.create_dir(r"Legacy\WinMedic");
        std::fs::write(legacy.join("config.json"), "{}").unwrap();

        let env = UninstallEnv {
            config_path,
            backup_dir,
            legacy_data_dir: Some(legacy.clone()),
            end_running_helper: Box::new(|| ()),
            remove_helper_task: Box::new(|| Ok(())),
            remove_legacy_autostart: Box::new(|| Ok(false)),
            delete_machine_anchors: Box::new(|| Ok(true)),
        };

        assert_eq!(run_uninstall_with(true, &env), exit_code::OK);
        assert!(!snapshot_path.exists());
        assert!(!appdata.exists());
        assert!(!shared.exists());
        assert!(!legacy.exists());

        // M1: relative `.\WinMedic` fallback (when dirs::config_dir() returns None)
        // must be refused instead of recursively deleting a relative directory.
        let unsafe_env = UninstallEnv {
            config_path: PathBuf::from(r".\WinMedic\config.json"),
            backup_dir: PathBuf::from(r"C:\NotWinMedic\backups"),
            legacy_data_dir: None,
            end_running_helper: Box::new(|| ()),
            remove_helper_task: Box::new(|| Ok(())),
            remove_legacy_autostart: Box::new(|| Ok(false)),
            delete_machine_anchors: Box::new(|| Ok(false)),
        };
        assert_eq!(
            run_uninstall_with(true, &unsafe_env),
            exit_code::INTERNAL_ERROR
        );
    }

    #[cfg(windows)]
    #[test]
    fn uninstall_purge_removes_dangling_junction_without_skipping() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let dir = TempDir::new("cli_uninstall_dangling");
        let target = dir.create_dir("target_gone");
        let roaming = dir.create_dir("Roaming");
        let dangling = roaming.join("WinMedic");

        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&dangling)
            .arg(&target)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());
        // Remove target so the junction is dangling (`dangling.exists() == false`).
        std::fs::remove_dir(&target).unwrap();
        assert!(!dangling.exists());
        assert!(dangling.symlink_metadata().is_ok());

        let env = UninstallEnv {
            config_path: dangling.join("config.json"),
            backup_dir: dir.join(r"ProgramData\WinMedic\backups"),
            legacy_data_dir: None,
            end_running_helper: Box::new(|| ()),
            remove_helper_task: Box::new(|| Ok(())),
            remove_legacy_autostart: Box::new(|| Ok(false)),
            delete_machine_anchors: Box::new(|| Ok(false)),
        };
        assert_eq!(run_uninstall_with(true, &env), exit_code::OK);
        assert!(
            dangling.symlink_metadata().is_err(),
            "dangling junction must be removed by --purge"
        );
    }

    #[test]
    fn uninstall_ends_running_helper_before_removing_task_and_deleting_folders() {
        use std::sync::Mutex;

        // --uninstall --purge order: end_running_helper -> remove_helper_task ->
        // remove_legacy_autostart -> folder deletion -> delete_machine_anchors.
        let dir = TempDir::new("cli_uninstall_order_purge");
        let appdata = dir.create_dir(r"Roaming\WinMedic");
        let config_path = appdata.join("config.json");
        std::fs::write(&config_path, "{}").unwrap();
        let shared = dir.create_dir(r"ProgramData\WinMedic");
        let backup_dir = shared.join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let env = UninstallEnv {
            config_path,
            backup_dir,
            legacy_data_dir: None,
            end_running_helper: {
                let order = order.clone();
                let appdata = appdata.clone();
                let shared = shared.clone();
                Box::new(move || {
                    assert!(
                        appdata.exists() && shared.exists(),
                        "end_running_helper must run before folders are deleted"
                    );
                    order.lock().unwrap().push("end_running_helper");
                })
            },
            remove_helper_task: {
                let order = order.clone();
                let appdata = appdata.clone();
                Box::new(move || {
                    assert!(
                        appdata.exists(),
                        "remove_helper_task must run before folders are deleted"
                    );
                    order.lock().unwrap().push("remove_helper_task");
                    Ok(())
                })
            },
            remove_legacy_autostart: {
                let order = order.clone();
                Box::new(move || {
                    order.lock().unwrap().push("remove_legacy_autostart");
                    Ok(false)
                })
            },
            delete_machine_anchors: {
                let order = order.clone();
                let appdata = appdata.clone();
                let shared = shared.clone();
                Box::new(move || {
                    assert!(
                        !appdata.exists() && !shared.exists(),
                        "folders must already be deleted before delete_machine_anchors"
                    );
                    order.lock().unwrap().push("delete_machine_anchors");
                    Ok(true)
                })
            },
        };

        assert_eq!(run_uninstall_with(true, &env), exit_code::OK);
        assert_eq!(
            *order.lock().unwrap(),
            vec![
                "end_running_helper",
                "remove_helper_task",
                "remove_legacy_autostart",
                "delete_machine_anchors",
            ]
        );

        // --uninstall without --purge also stops a running helper before removing the task.
        let dir_keep = TempDir::new("cli_uninstall_order_keep");
        let appdata_keep = dir_keep.create_dir(r"Roaming\WinMedic");
        let config_keep = appdata_keep.join("config.json");
        AppConfig {
            helper_enabled: true,
            ..AppConfig::default()
        }
        .save_to(&config_keep)
        .unwrap();

        let keep_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let env_keep = UninstallEnv {
            config_path: config_keep,
            backup_dir: dir_keep.create_dir(r"ProgramData\WinMedic\backups"),
            legacy_data_dir: None,
            end_running_helper: {
                let keep_order = keep_order.clone();
                Box::new(move || keep_order.lock().unwrap().push("end_running_helper"))
            },
            remove_helper_task: {
                let keep_order = keep_order.clone();
                Box::new(move || {
                    keep_order.lock().unwrap().push("remove_helper_task");
                    Ok(())
                })
            },
            remove_legacy_autostart: {
                let keep_order = keep_order.clone();
                Box::new(move || {
                    keep_order.lock().unwrap().push("remove_legacy_autostart");
                    Ok(false)
                })
            },
            delete_machine_anchors: Box::new(|| panic!("must not run without --purge")),
        };

        assert_eq!(run_uninstall_with(false, &env_keep), exit_code::OK);
        assert_eq!(
            *keep_order.lock().unwrap(),
            vec![
                "end_running_helper",
                "remove_helper_task",
                "remove_legacy_autostart",
            ]
        );
    }

    #[test]
    fn compute_headless_exit_code_handles_all_cases() {
        let crit = vec![Issue::new(
            "c1",
            "storage",
            "Critical",
            "Storage",
            Severity::Critical,
            RiskScore::Low,
            "d",
            "t",
            "f",
            vec![],
        )];
        assert_eq!(
            compute_headless_exit_code(&crit, 0, 0, true, false, false),
            exit_code::CANCELLED
        );
        assert_eq!(
            compute_headless_exit_code(&crit, 0, 0, false, true, false),
            exit_code::OK
        );
        assert_eq!(
            compute_headless_exit_code(&crit, 0, 0, false, false, false),
            exit_code::CRITICAL
        );
        assert_eq!(
            compute_headless_exit_code(&crit, 0, 0, false, false, true),
            exit_code::INTERNAL_ERROR
        );
        assert_eq!(
            compute_headless_exit_code(&crit, 1, 0, false, false, true),
            exit_code::FIX_FAILED
        );
    }

    fn test_headless_env(
        dir: &TempDir,
        config: AppConfig,
        cancel: CancellationToken,
    ) -> HeadlessEnv {
        test_headless_env_with_mock(
            dir,
            config,
            cancel,
            Arc::new(MockCommandRunner::with_default_success()),
            ScanSnapshotStore::inert(),
        )
    }

    fn test_headless_env_with_mock(
        dir: &TempDir,
        config: AppConfig,
        cancel: CancellationToken,
        mock: Arc<MockCommandRunner>,
        snapshot_store: ScanSnapshotStore,
    ) -> HeadlessEnv {
        let audit_logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
        let engine = Arc::new(
            DiagnosticEngine::with_runner(&config, mock.clone())
                .with_audit_log(audit_logger.clone()),
        );
        HeadlessEnv {
            config,
            config_status: ConfigStatus::Missing,
            audit_logger,
            engine,
            cancel,
            check_helper_location: Box::new(|| None),
            remove_helper_task: Box::new(|| Ok(())),
            load_scan_state: Box::new(|| None),
            save_scan_state: Box::new(|_| Ok(())),
            restart_stopped_services: false,
            snapshot_store,
            offline_runner: mock,
            offline_live: false,
            ai_prompt_context: AiPromptContext {
                winmedic_version: "0.19.0".to_string(),
                windows_build: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
                architecture: "x64 (x86_64)".to_string(),
                identity: crate::utils::crash_report::Identity {
                    profile: r"C:\Users\TestUser".to_string(),
                    user: "TestUser".to_string(),
                    computer: "TEST-PC".to_string(),
                    domain: String::new(),
                },
            },
        }
    }

    #[tokio::test]
    async fn headless_helper_exits_immediately_when_disabled() {
        let dir = TempDir::new("cli_helper_off");
        let cfg = AppConfig {
            helper_enabled: false,
            ..Default::default()
        };
        let env = test_headless_env(&dir, cfg, CancellationToken::new());
        let args = parse(&["--helper"]).unwrap();
        let code = run_headless_with(args, env).await.unwrap();
        assert_eq!(code, exit_code::OK);
    }

    #[tokio::test]
    async fn headless_cancelled_scan_exits_cancelled_and_preserves_existing_report() {
        let dir = TempDir::new("cli_cancelled");
        let report_path = dir.write_file("report.html", "previous report");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let env = test_headless_env(&dir, AppConfig::default(), cancel);
        let args = parse(&["--scan", "--output", report_path.to_str().unwrap()]).unwrap();
        let code = run_headless_with(args, env).await.unwrap();

        assert_eq!(code, exit_code::CANCELLED);
        assert_eq!(
            std::fs::read_to_string(&report_path).unwrap(),
            "previous report",
            "cancelled scan must not overwrite existing report"
        );
    }

    #[tokio::test]
    async fn headless_scan_writes_json_report_to_output_path() {
        let dir = TempDir::new("cli_scan_json");
        let out_path = dir.join("report.json");
        let env = test_headless_env(&dir, AppConfig::default(), CancellationToken::new());
        let args = parse(&["--scan", "--json", "--output", out_path.to_str().unwrap()]).unwrap();
        let _code = run_headless_with(args, env).await.unwrap();

        let raw = std::fs::read_to_string(&out_path).expect("JSON report should be written");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON report");
        assert!(parsed.get("health_score").is_some());
    }

    #[tokio::test]
    async fn headless_scan_persists_snapshot_and_cancelled_scan_preserves_baseline() {
        let dir = TempDir::new("cli_scan_diff");
        let snap_path = dir.join("last_scan_snapshot.json");
        let store = ScanSnapshotStore::at_path(&snap_path);

        // Run 1: completes and persists snapshot.
        let mock1 = Arc::new(MockCommandRunner::with_default_success());
        let env1 = test_headless_env_with_mock(
            &dir,
            AppConfig::default(),
            CancellationToken::new(),
            mock1,
            store.clone(),
        );
        let args = parse(&["--scan", "--json"]).unwrap();
        let _ = run_headless_with(args.clone(), env1).await.unwrap();
        let first = store
            .load()
            .expect("completed scan should save snapshot to configured store");

        // Run 2 (cancelled): must NOT overwrite the saved baseline.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mock2 = Arc::new(MockCommandRunner::with_default_success());
        let env2 = test_headless_env_with_mock(
            &dir,
            AppConfig::default(),
            cancelled,
            mock2,
            store.clone(),
        );
        let code = run_headless_with(args, env2).await.unwrap();
        assert_eq!(code, exit_code::CANCELLED);
        assert_eq!(store.load(), Some(first));
    }

    fn make_fake_offline_dir(dir: &TempDir) -> PathBuf {
        let win = dir.create_dir("Windows");
        let cfg = dir.create_dir(r"Windows\System32\config");
        std::fs::write(cfg.join("SYSTEM"), b"hive").unwrap();
        std::fs::write(cfg.join("SOFTWARE"), b"hive").unwrap();
        let logs = dir.create_dir(r"Windows\Logs\CBS");
        std::fs::write(logs.join("CBS.log"), b"healthy\n").unwrap();
        win
    }

    #[tokio::test]
    async fn headless_offline_rejects_invalid_target_with_usage_exit_code() {
        let dir = TempDir::new("cli_offline_invalid");
        let mock = Arc::new(MockCommandRunner::new());
        let env = test_headless_env_with_mock(
            &dir,
            AppConfig::default(),
            CancellationToken::new(),
            mock.clone(),
            ScanSnapshotStore::inert(),
        );
        let args = parse(&["--offline", dir.join("MissingWin").to_str().unwrap()]).unwrap();
        let code = run_headless_with(args, env).await.unwrap();
        assert_eq!(code, exit_code::USAGE);
        assert!(
            mock.executed().is_empty(),
            "no commands may run for invalid offline directory"
        );
    }

    #[tokio::test]
    async fn headless_offline_autofix_runs_dism_before_sfc_and_unloads_hives() {
        use crate::utils::cmd::{CmdOutput, CommandRunner};
        use std::time::Duration;
        use tokio::sync::mpsc::Sender;

        struct SfcLogMockRunner(Arc<MockCommandRunner>);

        impl SfcLogMockRunner {
            fn maybe_write_sfc_log(program: &str, args: &[&str]) {
                if program == "sfc.exe"
                    && let Some(log_arg) = args.iter().find_map(|a| a.strip_prefix("/OFFLOGFILE="))
                {
                    std::fs::write(
                        log_arg,
                        include_bytes!("../tests/fixtures/files/cbs_sfc_scannow_repaired.bin"),
                    )
                    .unwrap();
                }
            }
        }

        #[async_trait::async_trait]
        impl CommandRunner for SfcLogMockRunner {
            async fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout_duration: Duration,
            ) -> Result<CmdOutput, String> {
                Self::maybe_write_sfc_log(program, args);
                self.0.run(program, args, timeout_duration).await
            }

            async fn run_streaming(
                &self,
                program: &str,
                args: &[&str],
                log_tx: Option<Sender<String>>,
                timeout_duration: Duration,
            ) -> Result<CmdOutput, String> {
                Self::maybe_write_sfc_log(program, args);
                self.0
                    .run_streaming(program, args, log_tx, timeout_duration)
                    .await
            }
        }

        let dir = TempDir::new("cli_offline_autofix");
        let win = make_fake_offline_dir(&dir);
        let out_path = dir.join("offline_report.json");
        let snap_path = dir.join("should_not_exist.json");

        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "/CheckHealth",
            CmdOutput::ok("The component store is repairable."),
        );
        mock.add_response(
            "/RestoreHealth",
            CmdOutput::ok("The restore operation completed successfully."),
        );
        mock.add_response(
            "/SCANNOW",
            CmdOutput::ok("Windows Resource Protection repaired corrupt files."),
        );
        mock.add_response("reg.exe load ", CmdOutput::ok(""));
        mock.add_response("reg.exe unload ", CmdOutput::ok(""));
        mock.add_response(
            "Winlogon /v Shell",
            CmdOutput::ok(
                "HKEY_LOCAL_MACHINE\\WinMedicOffline_SOFT\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Shell    REG_SZ    explorer.exe\r\n",
            ),
        );
        mock.add_response(
            "reg.exe query ",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: The system was unable to find the specified registry key or value.",
            ),
        );

        let mut env = test_headless_env_with_mock(
            &dir,
            AppConfig::default(),
            CancellationToken::new(),
            mock.clone(),
            ScanSnapshotStore::at_path(&snap_path),
        );
        env.offline_runner = Arc::new(SfcLogMockRunner(mock.clone()));
        let args = parse(&[
            "--offline",
            win.to_str().unwrap(),
            "--auto-fix",
            "--json",
            "--output",
            out_path.to_str().unwrap(),
        ])
        .unwrap();
        let code = run_headless_with(args, env).await.unwrap();
        assert_eq!(
            code,
            exit_code::OK,
            "DISM and SFC repairs both succeeded so exit code must be OK"
        );

        // Offline scans must never overwrite the live machine's scan snapshot.
        assert!(!snap_path.exists());
        assert!(out_path.exists());

        // Verify DISM /RestoreHealth executed before SFC /SCANNOW (Phase 4 -> Phase 5).
        let executed = mock.executed();
        let dism_pos = executed
            .iter()
            .position(|c| c.contains("/RestoreHealth"))
            .expect("DISM /RestoreHealth must run");
        let sfc_pos = executed
            .iter()
            .position(|c| c.contains("/SCANNOW"))
            .expect("SFC /SCANNOW must run");
        assert!(
            dism_pos < sfc_pos,
            "DISM must precede SFC in offline auto-fix: {executed:?}"
        );

        // Verify every reg load was matched by reg unload.
        let load_count = executed
            .iter()
            .filter(|c| c.starts_with("reg.exe load "))
            .count();
        let unload_count = executed
            .iter()
            .filter(|c| c.starts_with("reg.exe unload "))
            .count();
        assert_eq!(load_count, 2);
        assert_eq!(unload_count, 2);
    }

    #[tokio::test]
    async fn headless_output_ai_writes_redacted_prompt_with_diff_and_respects_cancel() {
        let dir = TempDir::new("cli_output_ai");
        let snap_path = dir.join(crate::engine::scan_diff::SCAN_SNAPSHOT_FILE_NAME);
        let store = ScanSnapshotStore::at_path(&snap_path);
        let prev = ScanSnapshot::from_issues_at(
            &[Issue::new(
                "net_dns_failure",
                "network",
                "DNS broken on TEST-PC",
                "Network",
                Severity::Warning,
                RiskScore::Low,
                "desc",
                "details",
                "fix",
                vec![],
            )],
            75,
            "2026-12-12 08:00:00",
        );
        store.save(&prev).unwrap();

        let ai_path = dir.join("ai_summary.md");
        let env = test_headless_env_with_mock(
            &dir,
            AppConfig::default(),
            CancellationToken::new(),
            Arc::new(MockCommandRunner::with_default_success()),
            store.clone(),
        );
        let args = parse(&["--scan", "--output-ai", ai_path.to_str().unwrap()]).unwrap();
        let _code = run_headless_with(args, env).await.unwrap();

        let prompt = std::fs::read_to_string(&ai_path).expect("AI prompt should be written");
        assert!(prompt.starts_with("Help me diagnose and fix this Windows PC"));
        assert!(prompt.contains("Windows 11 Pro 25H2, build 26200.9550"));
        assert!(prompt.contains("## Changes Since Last Scan"));
        assert!(
            !prompt.contains("TEST-PC"),
            "computer name must be redacted"
        );
        assert!(prompt.contains("<computer>"), "{prompt}");

        // Cancelled scan must not overwrite the existing AI summary file.
        let preserved = dir.write_file("preserved_ai.md", "previous ai prompt");
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let env_cancel = test_headless_env(&dir, AppConfig::default(), cancelled);
        let args_cancel = parse(&["--scan", "--output-ai", preserved.to_str().unwrap()]).unwrap();
        let code = run_headless_with(args_cancel, env_cancel).await.unwrap();
        assert_eq!(code, exit_code::CANCELLED);
        assert_eq!(
            std::fs::read_to_string(&preserved).unwrap(),
            "previous ai prompt"
        );
    }

    #[tokio::test]
    async fn headless_autofix_clears_stale_scan_diff_after_repairs_but_keeps_on_dry_run_and_scan() {
        use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress};
        use tokio::sync::mpsc::Sender;

        struct FakeFixModule {
            fix_succeeds: bool,
        }

        #[async_trait::async_trait]
        impl DiagnosticModule for FakeFixModule {
            fn id(&self) -> &'static str {
                "fake_mod"
            }
            fn name(&self) -> &'static str {
                "Fake Module"
            }
            fn description(&self) -> &'static str {
                "Test module"
            }
            fn icon(&self) -> &'static str {
                "*"
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                Ok(vec![Issue::new(
                    "fake_issue_1",
                    "fake_mod",
                    "Broken fake setting",
                    "Tweaks",
                    Severity::Critical,
                    RiskScore::Low,
                    "desc",
                    "details",
                    "fix it",
                    vec!["Apply fake fix".to_string()],
                )])
            }
            async fn fix(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                if self.fix_succeeds {
                    Ok("Fixed fake setting".to_string())
                } else {
                    Err("Simulated repair failure".to_string())
                }
            }
        }

        let make_env = |dir: &TempDir, store: ScanSnapshotStore, fix_succeeds: bool| {
            let audit_logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
            let engine = Arc::new(
                DiagnosticEngine::with_modules(vec![Arc::new(FakeFixModule { fix_succeeds })])
                    .with_audit_log(audit_logger.clone()),
            );
            let mut env = test_headless_env_with_mock(
                dir,
                AppConfig {
                    create_vss_before_repair: false,
                    ..AppConfig::default()
                },
                CancellationToken::new(),
                Arc::new(MockCommandRunner::with_default_success()),
                store,
            );
            env.audit_logger = audit_logger;
            env.engine = engine;
            env
        };

        let seed_baseline = |store: &ScanSnapshotStore| {
            let prev = ScanSnapshot::from_issues_at(
                &[Issue::new(
                    "fake_issue_1",
                    "fake_mod",
                    "Broken fake setting",
                    "Tweaks",
                    Severity::Critical,
                    RiskScore::Low,
                    "desc",
                    "details",
                    "fix it",
                    vec![],
                )],
                75,
                "2026-12-12 08:00:00",
            );
            store.save(&prev).unwrap();
        };

        // 1. Real --auto-fix repairs the issue (fixed == 1) -> stale pre-repair
        //    scan_diff MUST be omitted from --json stdout, --output, and --output-ai.
        let dir_fix = TempDir::new("cli_autofix_clear_diff");
        let store_fix = ScanSnapshotStore::at_path(dir_fix.join("snap.json"));
        seed_baseline(&store_fix);
        let out_fix = dir_fix.join("report.json");
        let ai_fix = dir_fix.join("ai.md");
        let args_fix = parse(&[
            "--auto-fix",
            "--no-vss",
            "--json",
            "--output",
            out_fix.to_str().unwrap(),
            "--output-ai",
            ai_fix.to_str().unwrap(),
        ])
        .unwrap();
        let mut stdout_json_fix = Vec::new();
        let code_fix = run_headless_impl(args_fix, make_env(&dir_fix, store_fix, true), |j| {
            stdout_json_fix.push(j.to_string())
        })
        .await
        .unwrap();
        assert_eq!(code_fix, exit_code::OK);
        assert_eq!(stdout_json_fix.len(), 1);

        for (label, raw) in [
            ("stdout --json", stdout_json_fix[0].as_str()),
            (
                "--output report.json",
                &std::fs::read_to_string(&out_fix).unwrap(),
            ),
        ] {
            let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(doc["health_score"], 100, "{label}: {doc}");
            assert_eq!(doc["issues"][0]["is_fixed"], true, "{label}: {doc}");
            assert!(
                doc.get("scan_diff").is_none(),
                "{label} must omit stale pre-repair scan_diff after repairs: {doc}"
            );
        }
        let ai_fix_text = std::fs::read_to_string(&ai_fix).unwrap();
        assert!(
            !ai_fix_text.contains("## Changes Since Last Scan"),
            "--output-ai must omit stale pre-repair diff after repairs: {ai_fix_text}"
        );

        // 2. --auto-fix --dry-run does not mutate anything -> scan_diff MUST be kept.
        let dir_dry = TempDir::new("cli_dryrun_keep_diff");
        let store_dry = ScanSnapshotStore::at_path(dir_dry.join("snap.json"));
        seed_baseline(&store_dry);
        let out_dry = dir_dry.join("report.json");
        let ai_dry = dir_dry.join("ai.md");
        let args_dry = parse(&[
            "--auto-fix",
            "--dry-run",
            "--json",
            "--output",
            out_dry.to_str().unwrap(),
            "--output-ai",
            ai_dry.to_str().unwrap(),
        ])
        .unwrap();
        let mut stdout_json_dry = Vec::new();
        let _code_dry = run_headless_impl(args_dry, make_env(&dir_dry, store_dry, true), |j| {
            stdout_json_dry.push(j.to_string())
        })
        .await
        .unwrap();
        assert_eq!(stdout_json_dry.len(), 1);

        for (label, raw) in [
            ("dry-run stdout --json", stdout_json_dry[0].as_str()),
            (
                "dry-run --output report.json",
                &std::fs::read_to_string(&out_dry).unwrap(),
            ),
        ] {
            let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
            assert_eq!(doc["health_score"], 75, "{label}: {doc}");
            assert_eq!(doc["issues"][0]["is_fixed"], false, "{label}: {doc}");
            assert!(
                doc.get("scan_diff").is_some(),
                "{label} must retain scan_diff during dry-run: {doc}"
            );
        }
        let ai_dry_text = std::fs::read_to_string(&ai_dry).unwrap();
        assert!(
            ai_dry_text.contains("## Changes Since Last Scan"),
            "dry-run --output-ai must retain scan_diff: {ai_dry_text}"
        );

        // 3. Scan-only (--scan) -> scan_diff MUST be kept.
        let dir_scan = TempDir::new("cli_scan_keep_diff");
        let store_scan = ScanSnapshotStore::at_path(dir_scan.join("snap.json"));
        seed_baseline(&store_scan);
        let out_scan = dir_scan.join("report.json");
        let ai_scan = dir_scan.join("ai.md");
        let args_scan = parse(&[
            "--scan",
            "--json",
            "--output",
            out_scan.to_str().unwrap(),
            "--output-ai",
            ai_scan.to_str().unwrap(),
        ])
        .unwrap();
        let mut stdout_json_scan = Vec::new();
        let _code_scan = run_headless_impl(args_scan, make_env(&dir_scan, store_scan, true), |j| {
            stdout_json_scan.push(j.to_string())
        })
        .await
        .unwrap();
        assert_eq!(stdout_json_scan.len(), 1);
        let scan_doc: serde_json::Value = serde_json::from_str(&stdout_json_scan[0]).unwrap();
        assert!(scan_doc.get("scan_diff").is_some(), "{scan_doc}");
        let out_scan_doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_scan).unwrap()).unwrap();
        assert!(out_scan_doc.get("scan_diff").is_some(), "{out_scan_doc}");
        assert!(
            std::fs::read_to_string(&ai_scan)
                .unwrap()
                .contains("## Changes Since Last Scan")
        );

        // 4. --auto-fix when every repair fails (fixed == 0) -> issues/score unchanged,
        //    so scan_diff remains accurate and is kept.
        let dir_fail = TempDir::new("cli_autofix_fail_keep_diff");
        let store_fail = ScanSnapshotStore::at_path(dir_fail.join("snap.json"));
        seed_baseline(&store_fail);
        let out_fail = dir_fail.join("report.json");
        let args_fail = parse(&[
            "--auto-fix",
            "--no-vss",
            "--json",
            "--output",
            out_fail.to_str().unwrap(),
        ])
        .unwrap();
        let mut stdout_json_fail = Vec::new();
        let code_fail = run_headless_impl(args_fail, make_env(&dir_fail, store_fail, false), |j| {
            stdout_json_fail.push(j.to_string())
        })
        .await
        .unwrap();
        assert_eq!(code_fail, exit_code::FIX_FAILED);
        assert_eq!(stdout_json_fail.len(), 1);
        let fail_doc: serde_json::Value = serde_json::from_str(&stdout_json_fail[0]).unwrap();
        assert_eq!(fail_doc["health_score"], 75);
        assert!(
            fail_doc.get("scan_diff").is_some(),
            "scan_diff must remain when fixed == 0: {fail_doc}"
        );
    }

    #[tokio::test]
    async fn headless_offline_autofix_flushes_pending_hive_unloads_after_repairs() {
        use crate::utils::cmd::CmdOutput;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::mpsc::Sender;

        struct DelayedUnloadCancelRunner {
            cancel: CancellationToken,
            loads: AtomicUsize,
            unloads: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl CommandRunner for DelayedUnloadCancelRunner {
            async fn run(
                &self,
                program: &str,
                args: &[&str],
                _timeout: Duration,
            ) -> Result<CmdOutput, String> {
                let cmd = format!("{program} {}", args.join(" "));
                if program.eq_ignore_ascii_case("reg.exe") && args.first() == Some(&"load") {
                    self.loads.fetch_add(1, Ordering::SeqCst);
                    return Ok(CmdOutput::ok(""));
                }
                if program.eq_ignore_ascii_case("reg.exe") && args.first() == Some(&"unload") {
                    // Simulate a slow `reg.exe unload` so returning before
                    // `flush_pending_unloads` finishes would miss this unload (#5).
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    self.unloads.fetch_add(1, Ordering::SeqCst);
                    return Ok(CmdOutput::ok(""));
                }
                if program.eq_ignore_ascii_case("reg.exe") && args.first() == Some(&"add") {
                    // Cancel mid-repair while the offline SOFTWARE hive is loaded.
                    self.cancel.cancel();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    return Ok(CmdOutput::ok(""));
                }
                if cmd.contains("Winlogon") && cmd.contains("/v Shell") {
                    return Ok(CmdOutput::ok(
                        "HKEY_LOCAL_MACHINE\\WinMedicOffline_SOFT\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Shell    REG_SZ    hijack.exe\r\n",
                    ));
                }
                if cmd.contains("Winlogon") && cmd.contains("/v Userinit") {
                    return Ok(CmdOutput::ok(
                        "HKEY_LOCAL_MACHINE\\WinMedicOffline_SOFT\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Windows\\system32\\userinit.exe,\r\n",
                    ));
                }
                if cmd.contains("/CheckHealth") {
                    return Ok(CmdOutput::ok("No component store corruption detected."));
                }
                Ok(CmdOutput::with_output(
                    1,
                    "",
                    "ERROR: The system was unable to find the specified registry key or value.",
                ))
            }

            async fn run_streaming(
                &self,
                program: &str,
                args: &[&str],
                _log_tx: Option<Sender<String>>,
                timeout: Duration,
            ) -> Result<CmdOutput, String> {
                self.run(program, args, timeout).await
            }
        }

        let dir = TempDir::new("cli_offline_repair_flush");
        let win = make_fake_offline_dir(&dir);
        let cancel = CancellationToken::new();
        let runner = Arc::new(DelayedUnloadCancelRunner {
            cancel: cancel.clone(),
            loads: AtomicUsize::new(0),
            unloads: AtomicUsize::new(0),
        });

        let mut env = test_headless_env_with_mock(
            &dir,
            AppConfig {
                auto_backup_registry: false,
                ..AppConfig::default()
            },
            cancel,
            Arc::new(MockCommandRunner::new()),
            ScanSnapshotStore::inert(),
        );
        env.offline_runner = runner.clone();

        let args = parse(&["--offline", win.to_str().unwrap(), "--auto-fix", "--json"]).unwrap();
        let _code = run_headless_impl(args, env, |_| ()).await.unwrap();

        let loads = runner.loads.load(Ordering::SeqCst);
        let unloads = runner.unloads.load(Ordering::SeqCst);
        assert!(
            loads >= 2,
            "expected hive load during scan and repair, got {loads}"
        );
        assert_eq!(
            unloads, loads,
            "CLI must flush pending offline hive unloads after run_repairs (loads={loads}, unloads={unloads})"
        );
    }

    #[test]
    fn cli_only_and_skip_parse_headless_and_enforce_conflicts() {
        let only = parse(&["--only", " network, , STORAGE, "]).unwrap();
        assert!(only.is_headless(), "--only must run headless, not open GUI");
        assert!(!only.runs_repairs());
        assert_eq!(crash_mode(&only), "--scan");
        assert_eq!(
            parse_cli_module_filter(&only).unwrap(),
            Some(ModuleFilter::Only(vec![
                "network".to_string(),
                "STORAGE".to_string(),
            ]))
        );

        let skip = parse(&["--skip", "tweaks,event_log", "--dry-run"]).unwrap();
        assert!(skip.is_headless(), "--skip must run headless, not open GUI");
        assert!(skip.runs_repairs());
        assert_eq!(crash_mode(&skip), "--dry-run");
        assert_eq!(
            parse_cli_module_filter(&skip).unwrap(),
            Some(ModuleFilter::Skip(vec![
                "tweaks".to_string(),
                "event_log".to_string(),
            ]))
        );

        let autofix = parse(&["--auto-fix", "--no-vss", "--only", "network"]).unwrap();
        assert!(autofix.is_headless());
        assert!(autofix.runs_repairs());
        assert_eq!(crash_mode(&autofix), "--auto-fix");

        assert!(parse(&["--scan", "--only", "network", "--json"]).is_ok());
        assert!(parse(&["--scan", "--skip", "tweaks", "--output", "r.json"]).is_ok());
        assert!(parse(&["--scan", "--only", "network", "--output-ai", "a.md"]).is_ok());

        let conflicts: &[&[&str]] = &[
            &["--only", "network", "--skip", "storage"],
            &["--only", "network", "--offline", r"D:\Windows"],
            &["--skip", "tweaks", "--offline", r"D:\Windows"],
            &["--only", "network", "--helper"],
            &["--skip", "tweaks", "--helper"],
            &["--only", "network", "--uninstall"],
            &["--skip", "tweaks", "--uninstall"],
            &["--only", "network", "--uninstall", "--purge"],
            &["--skip", "tweaks", "--uninstall", "--purge"],
            &["--only", "network", "--purge"],
            &["--skip", "tweaks", "--purge"],
            &["--only", "network", "--no-vss"],
            &["--skip", "tweaks", "--no-vss"],
            &["--only"],
            &["--skip"],
        ];
        for argv in conflicts {
            let err = parse(argv).expect_err(&format!("expected error for {argv:?}"));
            assert_eq!(
                exit_code::from_command_line(err.use_stderr()),
                exit_code::USAGE,
                "unexpected exit code for {argv:?}"
            );
        }

        // Defensive checks for hand-built conflicting CliArgs structs.
        let mut both = parse(&[]).unwrap();
        both.only = Some("network".to_string());
        both.skip = Some("storage".to_string());
        assert!(parse_cli_module_filter(&both).is_err());

        let mut with_offline = parse(&[]).unwrap();
        with_offline.only = Some("network".to_string());
        with_offline.offline = Some(PathBuf::from(r"D:\Windows"));
        assert!(parse_cli_module_filter(&with_offline).is_err());

        let mut with_helper = parse(&[]).unwrap();
        with_helper.skip = Some("tweaks".to_string());
        with_helper.helper = true;
        assert!(parse_cli_module_filter(&with_helper).is_err());
    }

    #[tokio::test]
    async fn headless_only_and_skip_validate_ids_and_preserve_snapshot_and_reports() {
        use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress};
        use std::sync::Mutex;
        use tokio::sync::mpsc::Sender;

        struct SpyModule {
            id: &'static str,
            issue_id: &'static str,
            severity: Severity,
            scanned: Arc<Mutex<Vec<&'static str>>>,
            fixed: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl DiagnosticModule for SpyModule {
            fn id(&self) -> &'static str {
                self.id
            }
            fn name(&self) -> &'static str {
                self.id
            }
            fn description(&self) -> &'static str {
                "Spy module"
            }
            fn icon(&self) -> &'static str {
                "*"
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                self.scanned.lock().unwrap().push(self.id);
                Ok(vec![Issue::new(
                    self.issue_id,
                    self.id,
                    self.id,
                    "Test",
                    self.severity,
                    RiskScore::Low,
                    "desc",
                    "details",
                    "fix",
                    vec!["Apply spy fix".to_string()],
                )])
            }
            async fn fix(
                &self,
                issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                self.fixed.lock().unwrap().push(issue_id.to_string());
                Ok(format!("fixed {issue_id}"))
            }
        }

        let make_spy_env = |dir: &TempDir, store: ScanSnapshotStore| {
            let scanned = Arc::new(Mutex::new(Vec::new()));
            let fixed = Arc::new(Mutex::new(Vec::new()));
            let audit_logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
            let engine = Arc::new(
                DiagnosticEngine::with_modules(vec![
                    Arc::new(SpyModule {
                        id: "network",
                        issue_id: "net_1",
                        severity: Severity::Warning,
                        scanned: scanned.clone(),
                        fixed: fixed.clone(),
                    }),
                    Arc::new(SpyModule {
                        id: "storage",
                        issue_id: "stor_1",
                        severity: Severity::Critical,
                        scanned: scanned.clone(),
                        fixed: fixed.clone(),
                    }),
                ])
                .with_audit_log(audit_logger.clone()),
            );
            let mut env = test_headless_env_with_mock(
                dir,
                AppConfig {
                    create_vss_before_repair: false,
                    ..AppConfig::default()
                },
                CancellationToken::new(),
                Arc::new(MockCommandRunner::with_default_success()),
                store,
            );
            env.audit_logger = audit_logger;
            env.engine = engine;
            (env, scanned, fixed)
        };

        let seed_baseline = |store: &ScanSnapshotStore| {
            let prev = ScanSnapshot::from_issues_at(
                &[
                    Issue::new(
                        "net_1",
                        "network",
                        "Old network warning",
                        "Network",
                        Severity::Warning,
                        RiskScore::Low,
                        "desc",
                        "details",
                        "fix",
                        vec![],
                    ),
                    Issue::new(
                        "stor_1",
                        "storage",
                        "Old storage critical",
                        "Storage",
                        Severity::Critical,
                        RiskScore::Low,
                        "desc",
                        "details",
                        "fix",
                        vec![],
                    ),
                ],
                65,
                "2026-12-12 08:00:00",
            );
            store.save(&prev).unwrap();
            prev
        };

        // 1. Unknown module ID, empty list, all-excluded --skip, and hand-built
        //    conflicting flags all return USAGE (8) without scanning or touching files.
        let dir_err = TempDir::new("cli_filter_invalid");
        let snap_err = ScanSnapshotStore::at_path(dir_err.join("last_scan_snapshot.json"));
        let baseline_err = seed_baseline(&snap_err);
        let kept_report = dir_err.write_file("report.json", "keep");
        let kept_ai = dir_err.write_file("ai.md", "keep");

        let mut hand_built_conflict = parse(&[]).unwrap();
        hand_built_conflict.only = Some("network".to_string());
        hand_built_conflict.helper = true;

        let invalid_cases = [
            parse(&[
                "--scan",
                "--only",
                "bogus",
                "--output",
                kept_report.to_str().unwrap(),
                "--output-ai",
                kept_ai.to_str().unwrap(),
            ])
            .unwrap(),
            parse(&["--scan", "--only", " , , "]).unwrap(),
            parse(&["--scan", "--skip", "   "]).unwrap(),
            parse(&["--scan", "--skip", "network,storage"]).unwrap(),
            hand_built_conflict,
        ];
        for args in invalid_cases {
            let (env, scanned, fixed) = make_spy_env(&dir_err, snap_err.clone());
            let code = run_headless_with(args, env).await.unwrap();
            assert_eq!(code, exit_code::USAGE);
            assert!(scanned.lock().unwrap().is_empty());
            assert!(fixed.lock().unwrap().is_empty());
            assert_eq!(snap_err.load(), Some(baseline_err.clone()));
            assert_eq!(std::fs::read_to_string(&kept_report).unwrap(), "keep");
            assert_eq!(std::fs::read_to_string(&kept_ai).unwrap(), "keep");
        }

        // 2. --only runs only matching modules, preserves snapshot, and omits scan_diff.
        let dir_only = TempDir::new("cli_filter_only");
        let snap_only = ScanSnapshotStore::at_path(dir_only.join("last_scan_snapshot.json"));
        let baseline_only = seed_baseline(&snap_only);
        let ai_only = dir_only.join("ai.md");
        let (env_only, scanned_only, fixed_only) = make_spy_env(&dir_only, snap_only.clone());
        let args_only = parse(&[
            "--scan",
            "--only",
            " Network, ,",
            "--json",
            "--output-ai",
            ai_only.to_str().unwrap(),
        ])
        .unwrap();
        let mut json_only = Vec::new();
        let code_only = run_headless_impl(args_only, env_only, |j| json_only.push(j.to_string()))
            .await
            .unwrap();
        assert_eq!(code_only, exit_code::WARNINGS);
        assert_eq!(*scanned_only.lock().unwrap(), vec!["network"]);
        assert!(fixed_only.lock().unwrap().is_empty());
        assert_eq!(snap_only.load(), Some(baseline_only));
        let doc_only: serde_json::Value = serde_json::from_str(&json_only[0]).unwrap();
        assert_eq!(doc_only["issues"].as_array().unwrap().len(), 1);
        assert_eq!(doc_only["issues"][0]["id"], "net_1");
        assert!(doc_only.get("scan_diff").is_none());
        assert!(
            !std::fs::read_to_string(&ai_only)
                .unwrap()
                .contains("## Changes Since Last Scan")
        );

        // 3. --skip with --dry-run simulates only unskipped modules and preserves snapshot.
        let dir_dry = TempDir::new("cli_filter_skip_dry");
        let snap_dry = ScanSnapshotStore::at_path(dir_dry.join("last_scan_snapshot.json"));
        let baseline_dry = seed_baseline(&snap_dry);
        let (env_dry, scanned_dry, fixed_dry) = make_spy_env(&dir_dry, snap_dry.clone());
        let args_dry = parse(&["--dry-run", "--skip", "storage", "--json"]).unwrap();
        let mut json_dry = Vec::new();
        let code_dry = run_headless_impl(args_dry, env_dry, |j| json_dry.push(j.to_string()))
            .await
            .unwrap();
        assert_eq!(code_dry, exit_code::WARNINGS);
        assert_eq!(*scanned_dry.lock().unwrap(), vec!["network"]);
        assert!(fixed_dry.lock().unwrap().is_empty());
        assert_eq!(snap_dry.load(), Some(baseline_dry));
        let doc_dry: serde_json::Value = serde_json::from_str(&json_dry[0]).unwrap();
        assert_eq!(doc_dry["issues"][0]["id"], "net_1");
        assert_eq!(doc_dry["issues"][0]["is_fixed"], false);
        assert!(doc_dry.get("scan_diff").is_none());

        // 4. --only with --auto-fix repairs only selected module and preserves snapshot.
        let dir_fix = TempDir::new("cli_filter_only_fix");
        let snap_fix = ScanSnapshotStore::at_path(dir_fix.join("last_scan_snapshot.json"));
        let baseline_fix = seed_baseline(&snap_fix);
        let (env_fix, scanned_fix, fixed_fix) = make_spy_env(&dir_fix, snap_fix.clone());
        let audit_fix = env_fix.audit_logger.clone();
        let args_fix = parse(&["--auto-fix", "--no-vss", "--only", "network", "--json"]).unwrap();
        let code_fix = run_headless_impl(args_fix, env_fix, |_| ()).await.unwrap();
        assert_eq!(code_fix, exit_code::OK);
        assert_eq!(*scanned_fix.lock().unwrap(), vec!["network"]);
        assert_eq!(*fixed_fix.lock().unwrap(), vec!["net_1"]);
        assert_eq!(snap_fix.load(), Some(baseline_fix));
        assert!(
            audit_fix
                .get_history()
                .iter()
                .any(|e| e.action_type == "FIX" && e.module_id == "network"),
            "filtered --auto-fix must preserve the engine audit logger"
        );
    }

    #[test]
    fn cli_agent_flags_parse_modes_and_enforce_conflicts() {
        type ModeCase<'a> = (&'a [&'a str], bool, bool, bool, &'a str);
        let valid_cases: &[ModeCase<'_>] = &[
            (&["--status"], true, true, false, "--status"),
            (
                &["--status", "--json", "--redact"],
                true,
                true,
                false,
                "--status",
            ),
            (&["--show", "net_dns"], true, true, false, "--show"),
            (
                &["--show", "net_dns", "--json", "--redact"],
                true,
                true,
                false,
                "--show",
            ),
            (&["--list-modules"], true, true, false, "--list-modules"),
            (
                &["--list-modules", "--json", "--redact"],
                true,
                true,
                false,
                "--list-modules",
            ),
            (&["--history"], true, true, false, "--history"),
            (
                &["--history", "--last", "5", "--json", "--redact"],
                true,
                true,
                false,
                "--history",
            ),
            (&["--fix", "a,b"], true, false, true, "--fix"),
            (
                &[
                    "--fix",
                    "a",
                    "--fix",
                    "b,c",
                    "--verify",
                    "--allow-high-risk",
                    "--no-vss",
                    "--json",
                    "--redact",
                ],
                true,
                false,
                true,
                "--fix",
            ),
            (
                &["--dry-run", "--fix", "a,b", "--json", "--redact"],
                true,
                false,
                true,
                "--dry-run --fix",
            ),
            (&["--backups"], true, false, false, "--backups"),
            (
                &["--backups", "--json", "--redact"],
                true,
                false,
                false,
                "--backups",
            ),
            (
                &["--rollback", "reg_1.reg"],
                true,
                false,
                false,
                "--rollback",
            ),
            (
                &["--dry-run", "--rollback", "reg_1.reg", "--json", "--redact"],
                true,
                false,
                false,
                "--dry-run --rollback",
            ),
            (&["--archive", "net_dns"], true, false, false, "--archive"),
            (
                &["--unarchive", "net_dns", "--json", "--redact"],
                true,
                false,
                false,
                "--unarchive",
            ),
            (
                &["--scan", "--json", "--redact"],
                true,
                false,
                false,
                "--scan",
            ),
            (&["--redact"], true, false, false, "--scan"),
            (
                &["--offline", r"D:\Windows", "--scan", "--redact"],
                true,
                false,
                false,
                "--offline",
            ),
        ];

        for &(argv, headless, read_only, repairs, mode) in valid_cases {
            let parsed = parse(argv).unwrap_or_else(|e| panic!("expected ok for {argv:?}: {e}"));
            assert_eq!(parsed.is_headless(), headless, "is_headless for {argv:?}");
            assert_eq!(
                parsed.is_read_only_inspection(),
                read_only,
                "is_read_only_inspection for {argv:?}"
            );
            assert_eq!(parsed.runs_repairs(), repairs, "runs_repairs for {argv:?}");
            assert_eq!(crash_mode(&parsed), mode, "crash_mode for {argv:?}");
            assert!(
                validate_cli_conflicts(&parsed).is_ok(),
                "validate_cli_conflicts for {argv:?}"
            );
        }

        let repeated = parse(&["--fix", "a", "--fix", "b,c"]).unwrap();
        assert_eq!(repeated.fix, vec!["a", "b,c"]);
        let with_last = parse(&["--history", "--last", "7"]).unwrap();
        assert_eq!(with_last.last, Some(7));

        let invalid_cases: &[&[&str]] = &[
            // Requirements
            &["--last", "5"],
            &["--status", "--last", "5"],
            &["--allow-high-risk"],
            &["--verify"],
            &["--auto-fix", "--allow-high-risk"],
            &["--auto-fix", "--verify"],
            &["--scan", "--allow-high-risk"],
            &["--scan", "--verify"],
            &["--status", "--allow-high-risk"],
            &["--status", "--verify"],
            &["--no-vss"],
            // Incompatible with --dry-run
            &["--fix", "a", "--dry-run", "--allow-high-risk"],
            &["--fix", "a", "--dry-run", "--verify"],
            &["--fix", "a", "--dry-run", "--no-vss"],
            &["--status", "--dry-run"],
            &["--show", "a", "--dry-run"],
            &["--list-modules", "--dry-run"],
            &["--history", "--dry-run"],
            &["--backups", "--dry-run"],
            &["--archive", "a", "--dry-run"],
            &["--unarchive", "a", "--dry-run"],
            // Mutual exclusion among new agent commands
            &["--status", "--show", "a"],
            &["--status", "--list-modules"],
            &["--status", "--history"],
            &["--status", "--fix", "a"],
            &["--status", "--backups"],
            &["--show", "a", "--rollback", "r.reg"],
            &["--list-modules", "--archive", "a"],
            &["--history", "--unarchive", "a"],
            &["--fix", "a", "--backups"],
            &["--fix", "a", "--rollback", "r.reg"],
            &["--fix", "a", "--archive", "a"],
            &["--fix", "a", "--unarchive", "a"],
            &["--backups", "--rollback", "r.reg"],
            &["--backups", "--archive", "a"],
            &["--rollback", "r.reg", "--unarchive", "a"],
            &["--archive", "a", "--unarchive", "a"],
            // Mutual exclusion with scan/auto-fix/filter/output/offline
            &["--status", "--scan"],
            &["--show", "a", "--auto-fix"],
            &["--list-modules", "--only", "network"],
            &["--history", "--skip", "tweaks"],
            &["--fix", "a", "--scan"],
            &["--fix", "a", "--auto-fix"],
            &["--fix", "a", "--only", "network"],
            &["--fix", "a", "--skip", "tweaks"],
            &["--fix", "a", "--offline", r"D:\Windows"],
            &["--fix", "a", "--output", "out.json"],
            &["--fix", "a", "--output-ai", "ai.md"],
            &["--backups", "--scan"],
            &["--rollback", "r.reg", "--offline", r"D:\Windows"],
            &["--archive", "a", "--output", "out.html"],
            &["--unarchive", "a", "--output-ai", "ai.md"],
            // Mutual exclusion with --helper / --uninstall / --purge
            &["--helper", "--status"],
            &["--helper", "--show", "a"],
            &["--helper", "--list-modules"],
            &["--helper", "--history"],
            &["--helper", "--last", "5"],
            &["--helper", "--redact"],
            &["--helper", "--fix", "a"],
            &["--helper", "--allow-high-risk"],
            &["--helper", "--verify"],
            &["--helper", "--backups"],
            &["--helper", "--rollback", "r.reg"],
            &["--helper", "--archive", "a"],
            &["--helper", "--unarchive", "a"],
            &["--uninstall", "--status"],
            &["--uninstall", "--redact"],
            &["--uninstall", "--fix", "a"],
            &["--uninstall", "--backups"],
            &["--uninstall", "--archive", "a"],
            &["--uninstall", "--purge", "--redact"],
            &["--uninstall", "--purge", "--fix", "a"],
            &["--uninstall", "--purge", "--rollback", "r.reg"],
            &["--purge", "--status"],
            &["--purge", "--unarchive", "a"],
        ];

        for argv in invalid_cases {
            let err = parse(argv).expect_err(&format!("expected conflict/error for {argv:?}"));
            assert_eq!(
                exit_code::from_command_line(err.use_stderr()),
                exit_code::USAGE,
                "unexpected exit code for {argv:?}"
            );
        }

        // Defensive checks for hand-built conflicting structs.
        let mut bad_fix = parse(&[]).unwrap();
        bad_fix.fix = vec!["a".to_string()];
        bad_fix.auto_fix = true;
        assert!(validate_cli_conflicts(&bad_fix).is_err());

        let mut bad_last = parse(&[]).unwrap();
        bad_last.last = Some(3);
        assert!(validate_cli_conflicts(&bad_last).is_err());

        let mut bad_verify = parse(&[]).unwrap();
        bad_verify.fix = vec!["a".to_string()];
        bad_verify.dry_run = true;
        bad_verify.verify = true;
        assert!(validate_cli_conflicts(&bad_verify).is_err());
    }

    #[tokio::test]
    async fn headless_fix_and_scan_redact_dispatch_cleanly() {
        use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress};
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::mpsc::Sender;

        struct RedactFixModule {
            fixed: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl DiagnosticModule for RedactFixModule {
            fn id(&self) -> &'static str {
                "redact_mod"
            }
            fn name(&self) -> &'static str {
                "Redact Module"
            }
            fn description(&self) -> &'static str {
                "Test module"
            }
            fn icon(&self) -> &'static str {
                "*"
            }
            async fn scan(
                &self,
                _progress_tx: Option<Sender<ModuleProgress>>,
            ) -> Result<Vec<Issue>, String> {
                if self.fixed.load(Ordering::SeqCst) {
                    return Ok(Vec::new());
                }
                Ok(vec![Issue::new(
                    "redact_issue_1",
                    "redact_mod",
                    r"Issue on TEST-PC for C:\Users\TestUser",
                    "Network",
                    Severity::Warning,
                    RiskScore::Low,
                    "desc for TestUser",
                    r"path C:\Users\TestUser\file.log",
                    "fix on TEST-PC",
                    vec![r"Clean C:\Users\TestUser\file.log".to_string()],
                )])
            }
            async fn fix(
                &self,
                _issue_id: &str,
                _progress_tx: Option<Sender<FixProgress>>,
            ) -> Result<String, String> {
                self.fixed.store(true, Ordering::SeqCst);
                Ok("Repaired on TEST-PC".to_string())
            }
        }

        let make_env = |dir: &TempDir, fixed: Arc<AtomicBool>| {
            let audit_logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
            let engine = Arc::new(
                DiagnosticEngine::with_modules(vec![Arc::new(RedactFixModule { fixed })])
                    .with_audit_log(audit_logger.clone()),
            );
            let mut env = test_headless_env_with_mock(
                dir,
                AppConfig {
                    create_vss_before_repair: false,
                    ..AppConfig::default()
                },
                CancellationToken::new(),
                Arc::new(MockCommandRunner::with_default_success()),
                ScanSnapshotStore::inert(),
            );
            env.audit_logger = audit_logger;
            env.engine = engine;
            env
        };

        // 1. `--scan --json --redact` scrubs identity values while preserving structure.
        let dir_scan = TempDir::new("cli_scan_redact");
        let fixed_scan = Arc::new(AtomicBool::new(false));
        let mut scan_out = Vec::new();
        let code_scan = run_headless_impl(
            parse(&["--scan", "--json", "--redact"]).unwrap(),
            make_env(&dir_scan, fixed_scan.clone()),
            |j| scan_out.push(j.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(code_scan, exit_code::WARNINGS);
        assert_eq!(scan_out.len(), 1);
        assert!(!scan_out[0].contains("TEST-PC"));
        assert!(!scan_out[0].contains("TestUser"));
        let scan_doc: serde_json::Value = serde_json::from_str(&scan_out[0]).unwrap();
        assert_eq!(scan_doc["issues"][0]["id"], "redact_issue_1");
        assert!(!fixed_scan.load(Ordering::SeqCst));

        // 2. `--fix ... --verify --no-vss --json --redact` dispatches to `cli_fix`.
        let dir_fix = TempDir::new("cli_fix_dispatch");
        let fixed_flag = Arc::new(AtomicBool::new(false));
        let mut fix_out = Vec::new();
        let code_fix = run_headless_impl(
            parse(&[
                "--fix",
                "redact_issue_1",
                "--no-vss",
                "--verify",
                "--json",
                "--redact",
            ])
            .unwrap(),
            make_env(&dir_fix, fixed_flag.clone()),
            |j| fix_out.push(j.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(code_fix, exit_code::OK);
        assert!(fixed_flag.load(Ordering::SeqCst));
        assert_eq!(fix_out.len(), 1);
        assert!(!fix_out[0].contains("TEST-PC"));
        assert!(!fix_out[0].contains("TestUser"));
        let fix_doc: serde_json::Value = serde_json::from_str(&fix_out[0]).unwrap();
        assert_eq!(fix_doc["mode"], "repair");
        assert_eq!(fix_doc["results"][0]["issue_id"], "redact_issue_1");
        assert_eq!(fix_doc["results"][0]["verified_resolved"], true);

        // 3. Hand-built `--status` passed directly to `run_inspection_with` returns JSON cleanly.
        let dir_insp = TempDir::new("cli_inspect_dispatch");
        let insp_env = cli_inspect::InspectEnv {
            scan_state_path: dir_insp.join("last_scan.json"),
            snapshot_store: ScanSnapshotStore::inert(),
            history_path: dir_insp.join("history.jsonl"),
            identity: Identity {
                profile: r"C:\Users\TestUser".to_string(),
                user: "TestUser".to_string(),
                computer: "TEST-PC".to_string(),
                domain: String::new(),
            },
            check_reboot_pending: Box::new(cli_inspect::RebootPendingStatus::default),
            list_modules: Box::new(Vec::new),
        };
        let list_outcome =
            run_inspection_with(&parse(&["--list-modules", "--json"]).unwrap(), &insp_env);
        assert_eq!(list_outcome.exit_code, exit_code::OK);
        assert!(!list_outcome.is_error);
        let list_doc: serde_json::Value = serde_json::from_str(&list_outcome.output).unwrap();
        assert_eq!(list_doc["count"], 0);

        // 4. `redact_via_json` preserves enum fields even if identity tokens match enum names.
        let enum_collision = Identity {
            profile: String::new(),
            user: "Info".to_string(),
            computer: "Low".to_string(),
            domain: String::new(),
        };
        let issue = Issue::new(
            "enum_safe_1",
            "network",
            "Info host Low failed",
            "Network",
            Severity::Info,
            RiskScore::Low,
            "desc",
            "details",
            "fix",
            vec![],
        );
        let safe_issue = redact_via_json(&issue, &enum_collision);
        assert_eq!(safe_issue.severity, Severity::Info);
        assert_eq!(safe_issue.risk_score, RiskScore::Low);
        assert!(!safe_issue.title.contains("Info"));
        assert!(!safe_issue.title.contains("Low"));
    }
}
