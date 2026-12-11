//! Command-line argument parsing, headless execution, and `--uninstall`.
//!
//! Extracted from `src/main.rs` into the `winmedic` library so CLI flag
//! parsing, exit codes, headless execution, and `--uninstall --purge` safety
//! checks are covered by unit tests (the binary target has `test = false`
//! because its Windows manifest demands elevation).

use crate::app;
use crate::config::{AppConfig, ConfigStatus};
use crate::engine::exit_code;
use crate::engine::issue::Issue;
use crate::engine::reporter::DiagnosticReporter;
use crate::engine::runner::{DiagnosticEngine, RepairEvent, RepairOptions, ScanEvent};
use crate::modules;
use crate::safety::audit::AuditLogger;
use crate::safety::reg_backup;
use crate::safety::restore_point::RestorePointService;
use crate::utils;
use crate::utils::self_remove::is_own_folder;

use clap::Parser;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(
    name = "WinMedic",
    version,
    about = "WinMedic - Advanced Windows Self-Healing & Diagnostic GUI in Rust",
    long_about = "A high-performance Windows utility that automatically diagnoses, categorizes, and safely repairs Windows errors, update stalls, registry bloat, and network issues.

Started with no arguments it opens its desktop window. Every flag below runs headless instead, reporting to the console it was started from.

Exit codes (headless mode):
  0  no open issues above info level
  1  open warnings
  2  open critical issues
  3  at least one repair failed
  4  started without Administrator privileges
  5  internal error, or the --output report could not be written
  6  aborted with Ctrl+C
  7  at least one check could not run, so the findings are incomplete
  8  the command line was not understood; nothing was run

2 and 3 can also come with an incomplete scan; without --json, the console output names each failed module (\"[X] Module ... failed\")."
)]
pub struct CliArgs {
    /// Run diagnostic scan in headless CLI mode and output report
    #[arg(short, long)]
    pub scan: bool,

    /// Automatically repair all safe detected issues in headless mode
    #[arg(short, long)]
    pub auto_fix: bool,

    /// Show what would be repaired without changing anything (implies a scan)
    #[arg(short, long)]
    pub dry_run: bool,

    /// Output scan results as JSON
    #[arg(short, long)]
    pub json: bool,

    /// Save report to file (.html, .md, or .json based on extension)
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Skip creating a Windows System Restore point before repairs. Without it, repairs stop before the first one when Windows creates no restore point
    #[arg(long)]
    pub no_vss: bool,

    /// Run as background diagnostic helper (WinMedicHelper): scan silently, save the results for the window and exit 0. Does nothing while the setting is off.
    #[arg(long)]
    pub helper: bool,

    /// Remove what WinMedic registered with Windows (the background scan task) and turn its setting off. Run this before deleting winmedic.exe. Settings, logs and registry backups stay unless --purge is given.
    #[arg(long)]
    pub uninstall: bool,

    /// With --uninstall: also delete %APPDATA%\WinMedic (settings, logs, reports), %ProgramData%\WinMedic and HKLM\SOFTWARE\WinMedic (the registry backups a rollback needs)
    #[arg(long, requires = "uninstall")]
    pub purge: bool,
}

impl CliArgs {
    /// Anything that runs without opening the window.
    pub fn is_headless(&self) -> bool {
        self.scan
            || self.auto_fix
            || self.json
            || self.dry_run
            || self.output.is_some()
            || self.helper
    }

    /// Whether a repair pass (real or simulated) should follow the scan.
    pub fn runs_repairs(&self) -> bool {
        self.auto_fix || self.dry_run
    }
}

/// How this run was started, as a crash log says it.
pub fn crash_mode(args: &CliArgs) -> &'static str {
    if args.helper {
        "helper"
    } else if args.uninstall {
        "--uninstall"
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
    pub remove_helper_task: Box<dyn Fn() -> Result<(), String>>,
    pub remove_legacy_autostart: Box<dyn Fn() -> Result<bool, String>>,
    pub delete_machine_anchors: Box<dyn Fn() -> Result<bool, String>>,
}

impl UninstallEnv {
    pub fn real() -> Self {
        Self {
            config_path: AppConfig::config_path(),
            backup_dir: reg_backup::default_backup_dir(),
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
/// Validates every purged folder with [`is_own_folder`] so a missing
/// `%APPDATA%` fallback (e.g. relative `.\WinMedic`) can never be deleted, and
/// removes directories directly without gating on `Path::exists()` so dangling
/// junctions are removed safely as links rather than skipped.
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
        for dir in data_dir.into_iter().chain(shared_dir) {
            if !is_own_folder(&dir) {
                report(
                    &format!("Deleted {}", dir.display()),
                    Err(format!(
                        "refusing to delete {}: it is not a folder of WinMedic",
                        dir.display()
                    )),
                );
                continue;
            }
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => println!("[OK]   Deleted {}", dir.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("[OK]   Nothing to delete in {}", dir.display());
                }
                Err(e) => report(&format!("Deleted {}", dir.display()), Err(e.to_string())),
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
            println!(
                "       Settings and logs stay in {}, registry backups in {} (--purge deletes them).",
                dir.display(),
                env.backup_dir.display()
            );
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
}

/// Run a headless CLI/helper invocation against the real machine.
pub async fn run_headless(args: CliArgs) -> Result<u8, Box<dyn std::error::Error>> {
    // Read, not loaded: a damaged file stays where it is for the window, the
    // one place that can show the user what happened to their settings.
    let (config, config_status) = AppConfig::read_reporting();

    // Ctrl+C cancels the run instead of leaving orphaned DISM/chkdsk children.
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
    };

    run_headless_with(args, env).await
}

/// Testable headless runner accepting explicit config, engine, audit log, and
/// cancellation token.
pub async fn run_headless_with(
    args: CliArgs,
    env: HeadlessEnv,
) -> Result<u8, Box<dyn std::error::Error>> {
    // Goes to stderr so it cannot corrupt `--json` output being piped into
    // something. A run using default settings the user did not choose is worth
    // knowing about even in a scripted context.
    if let Some(warning) = env.config_status.warning() {
        eprintln!("WinMedic: {}", warning);
    }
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

    // A report covers what this run did, not the whole audit history.
    let run_started = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let this_run = || {
        DiagnosticReporter::audit_since(&env.audit_logger.history_since(&run_started), &run_started)
    };

    let (tx, mut rx) = channel::<ScanEvent>(100);

    if !quiet {
        DiagnosticReporter::print_banner();
        println!("Starting the WinMedic diagnostic engine...\n");
        if args.dry_run {
            println!("[!] SIMULATION MODE: nothing will be changed.\n");
        }
    }

    let scan_cancel = env.cancel.clone();
    let engine_for_scan = env.engine.clone();
    let scan_started = std::time::Instant::now();
    let engine_handle =
        tokio::spawn(async move { engine_for_scan.run_scan(tx, scan_cancel).await });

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
                    println!("   └─ {}", msg);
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
                    println!("[!] {note}");
                }
            }
            ScanEvent::ModuleFailed { module_id, error } => {
                println!("[X] Module '{}' failed: {}", module_id, error);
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
    let (mut issues, archived) =
        app::archive::split(engine_handle.await?, &env.config.archived_findings);

    let health_score = DiagnosticEngine::calculate_health_score(&issues);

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
    let defer_json = args.json && args.runs_repairs() && !scan_cancelled;
    if !args.json && !args.helper {
        DiagnosticReporter::print_cli_report(&issues, health_score, archived.len(), &notes);
    } else if !defer_json && !args.helper {
        println!(
            "{}",
            DiagnosticReporter::to_json(&issues, health_score, &this_run(), &notes)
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
            create_vss: !args.no_vss && env.config.create_vss_before_repair,
            dry_run: args.dry_run,
            verbose_logging: env.config.verbose_logging,
        };

        let fix_cancel = env.cancel.clone();
        let engine_for_fix = env.engine.clone();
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
                    message
                ),
                RepairEvent::RestorePointMissing { message } => println!(
                    "[X] Nothing was repaired: {message}\n    Run again with --no-vss to repair without a restore point."
                ),
                RepairEvent::FixStarted { title, .. } => println!("Fix: {}", title),
                RepairEvent::FixStep { step, .. } => println!("   ... {}", step),
                RepairEvent::FixOutput { line, .. } => println!("   [LOG] {}", line),
                RepairEvent::FixFinished { result, .. } => match result {
                    Ok(repaired) => println!("   [OK] {}", repaired.message()),
                    Err(message) => println!("   [X] Failed: {}", message),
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
        if env.restart_stopped_services {
            utils::service::started_again(utils::service::START_AGAIN_LIMIT).await;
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
        println!(
            "{}",
            DiagnosticReporter::to_json(
                &issues,
                DiagnosticEngine::calculate_health_score(&issues),
                &this_run(),
                &notes
            )
        );
    }

    let mut report_missing = false;
    if let Some(ref out_path) = args.output
        && scan_cancelled
    {
        eprintln!(
            "The report was not written to '{}': the scan was cancelled.",
            out_path.display()
        );
    } else if let Some(ref out_path) = args.output {
        let health = DiagnosticEngine::calculate_health_score(&issues);
        let audit_entries = this_run();
        match DiagnosticReporter::save_report(
            out_path,
            &issues,
            health,
            &audit_entries,
            archived.len(),
            &notes,
        ) {
            Ok(()) => {
                if !quiet {
                    println!("Report saved: {}", out_path.display());
                }
            }
            Err(e) => {
                report_missing = true;
                eprintln!(
                    "Could not save the report to '{}': {}",
                    out_path.display(),
                    e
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
    }

    #[test]
    fn uninstall_without_purge_disables_helper_and_keeps_folders() {
        let dir = TempDir::new("cli_uninstall_keep");
        let appdata = dir.create_dir(r"Roaming\WinMedic");
        let config_path = appdata.join("config.json");
        let backup_dir = dir.create_dir(r"ProgramData\WinMedic\backups");

        let cfg = AppConfig {
            helper_enabled: true,
            ..AppConfig::default()
        };
        cfg.save_to(&config_path).unwrap();

        let env = UninstallEnv {
            config_path: config_path.clone(),
            backup_dir,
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
        assert!(appdata.exists());
    }

    #[test]
    fn uninstall_purge_deletes_own_folders_and_refuses_non_winmedic_paths() {
        let dir = TempDir::new("cli_uninstall_purge");
        let appdata = dir.create_dir(r"Roaming\WinMedic");
        let config_path = appdata.join("config.json");
        std::fs::write(&config_path, "{}").unwrap();
        let shared = dir.create_dir(r"ProgramData\WinMedic");
        let backup_dir = shared.join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();

        let env = UninstallEnv {
            config_path,
            backup_dir,
            remove_helper_task: Box::new(|| Ok(())),
            remove_legacy_autostart: Box::new(|| Ok(false)),
            delete_machine_anchors: Box::new(|| Ok(true)),
        };

        assert_eq!(run_uninstall_with(true, &env), exit_code::OK);
        assert!(!appdata.exists());
        assert!(!shared.exists());

        // M1: relative `.\WinMedic` fallback (when dirs::config_dir() returns None)
        // must be refused instead of recursively deleting a relative directory.
        let unsafe_env = UninstallEnv {
            config_path: PathBuf::from(r".\WinMedic\config.json"),
            backup_dir: PathBuf::from(r"C:\NotWinMedic\backups"),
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
        let audit_logger = AuditLogger::with_dir_and_size(dir.join("logs"), 1024 * 1024);
        let mock = Arc::new(MockCommandRunner::with_default_success());
        let engine = Arc::new(
            DiagnosticEngine::with_runner(&config, mock).with_audit_log(audit_logger.clone()),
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
}
