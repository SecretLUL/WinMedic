//! Command-line parsing, typed command resolution, headless execution, and `--uninstall`.

pub mod command;
pub mod output;

pub use command::{
    CliArgs, CliCommand, InspectCommand, IssueIdError, MAX_ISSUE_ID_LEN, SafetyCommand, ScanAction,
    ScanCommand, ScanTarget, TargetedFixCommand, parse_issue_id_list, validate_issue_id,
};
pub use output::{
    CliOutcome, OutputOptions, RedactionError, emit_json_outcome, emit_serializable_outcome,
    redact_json_str, redact_json_value, redact_slice_via_json, redact_str, redact_text,
    redact_value_into, redact_via_json,
};

use crate::config::{AppConfig, ConfigStatus};
use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
use crate::engine::issue::Issue;
use crate::engine::reporter::{DiagnosticReporter, REDACTED_HOSTNAME, ReportInput};
use crate::engine::runner::{
    DiagnosticEngine, PostRepairCleanup, RepairEvent, RepairOptions, ScanEvent,
};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot, ScanSnapshotStore};
use crate::modules::offline::{
    OfflineModule, OfflineTarget, flush_pending_unloads, unload_all_live_hives_sync,
};
use crate::safety::audit::{AuditEntry, AuditLogger};
use crate::safety::restore_point::RestorePointService;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::crash_report::Identity;
use crate::utils::self_remove::remove_own_folder_checked;
use crate::{app, cli_fix, cli_inspect, cli_safety, engine::exit_code, modules, safety, utils};
use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

pub struct UninstallEnv {
    pub config_path: PathBuf,
    pub backup_dir: PathBuf,
    pub legacy_data_dir: Option<PathBuf>,
    pub end_running_helper: Box<dyn Fn()>,
    pub remove_helper_task: Box<dyn Fn() -> Result<bool, String>>,
    pub remove_legacy_autostart: Box<dyn Fn() -> Result<bool, String>>,
    pub delete_machine_anchors: Box<dyn Fn() -> Result<bool, String>>,
}

impl UninstallEnv {
    pub fn real() -> Self {
        Self {
            config_path: AppConfig::config_path(),
            backup_dir: safety::reg_backup::default_backup_dir(),
            legacy_data_dir: utils::known_folders::legacy_app_data_dir(),
            end_running_helper: Box::new(utils::legacy_registrations::end_running_helper),
            remove_helper_task: Box::new(utils::legacy_registrations::remove_helper_task),
            remove_legacy_autostart: Box::new(utils::legacy_registrations::remove_legacy_autostart),
            delete_machine_anchors: Box::new(safety::reg_backup::delete_machine_anchors),
        }
    }
}

pub fn run_retired_helper() -> u8 {
    match utils::legacy_registrations::remove_helper_task() {
        Ok(_) => exit_code::OK,
        Err(e) => {
            eprintln!("WinMedic: {e}");
            exit_code::INTERNAL_ERROR
        }
    }
}

pub fn run_uninstall(purge: bool) -> u8 {
    run_uninstall_with(purge, &UninstallEnv::real())
}

fn log_step(what: &str, res: Result<bool, String>, quiet: bool, fails: &mut usize) {
    match res {
        Ok(true) => println!("[OK]   {what}"),
        Ok(false) if quiet => {}
        Ok(false) => println!("[OK]   Nothing to delete in {what}"),
        Err(e) => {
            *fails += 1;
            eprintln!("[FAIL] {what}: {e}");
        }
    }
}

/// Remove legacy registrations; with `purge`, delete only validated WinMedic folders.
pub fn run_uninstall_with(purge: bool, env: &UninstallEnv) -> u8 {
    let data_dir = env.config_path.parent().map(Path::to_path_buf);
    let mut fails = 0;
    // Stop any running helper before removing its task or purging data folders.
    (env.end_running_helper)();
    log_step(
        "Removed helper task",
        (env.remove_helper_task)(),
        true,
        &mut fails,
    );
    log_step(
        "Removed legacy autostart",
        (env.remove_legacy_autostart)(),
        true,
        &mut fails,
    );
    if purge {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for d in data_dir
            .into_iter()
            .chain(env.backup_dir.parent().map(Path::to_path_buf))
            .chain(env.legacy_data_dir.clone())
        {
            if !dirs
                .iter()
                .any(|x| x.as_os_str().eq_ignore_ascii_case(d.as_os_str()))
            {
                dirs.push(d);
            }
        }
        for dir in dirs {
            let admin = matches!(
                utils::known_folders::classify_app_dir(&dir),
                utils::known_folders::AppDirMatch::Root(_)
            );
            let res = remove_own_folder_checked(&dir, admin);
            let lbl = format!(
                "{} {}",
                if matches!(res, Ok(true)) {
                    "Deleted"
                } else {
                    "Check"
                },
                dir.display()
            );
            log_step(&lbl, res, false, &mut fails);
        }
        let anc = format!(r"HKLM\{}", safety::reg_backup::MACHINE_KEY);
        log_step(&anc, (env.delete_machine_anchors)(), false, &mut fails);
    } else if let Some(dir) = data_dir {
        println!(
            "       Settings and logs stay in {} (--purge deletes them).",
            dir.display()
        );
    }
    if fails == 0 {
        println!("\nwinmedic.exe can be deleted now.");
        exit_code::OK
    } else {
        exit_code::INTERNAL_ERROR
    }
}

pub fn compute_headless_exit_code(
    issues: &[Issue],
    failed_fixes: usize,
    failed_modules: usize,
    cancelled: bool,
    report_missing: bool,
) -> u8 {
    let c = if cancelled {
        exit_code::CANCELLED
    } else {
        exit_code::from_issues(issues, failed_fixes, failed_modules)
    };
    if report_missing {
        exit_code::without_report(c)
    } else {
        c
    }
}

pub struct HeadlessEnv {
    pub config: AppConfig,
    pub config_status: ConfigStatus,
    pub audit_logger: AuditLogger,
    pub engine: Arc<DiagnosticEngine>,
    pub cancel: CancellationToken,
    pub snapshot_store: ScanSnapshotStore,
    pub offline_runner: Arc<dyn CommandRunner>,
    pub offline_live: bool,
    pub ai_prompt_context: AiPromptContext,
}

pub fn run_inspection_command(cmd: &InspectCommand, output: OutputOptions) -> u8 {
    run_inspection_command_with(cmd, output, &cli_inspect::InspectEnv::real()).emit()
}

pub fn run_inspection_command_with(
    cmd: &InspectCommand,
    o: OutputOptions,
    env: &cli_inspect::InspectEnv,
) -> CliOutcome {
    match cmd {
        InspectCommand::Status => cli_inspect::run_status_with(o, env),
        InspectCommand::Show { issue_id } => cli_inspect::run_show_with(issue_id, o, env),
        InspectCommand::ListModules => cli_inspect::run_list_modules_with(o, env),
        InspectCommand::History { last } => cli_inspect::run_history_with(*last, o, env),
    }
}

pub async fn run_headless_command(cmd: CliCommand) -> Result<u8, Box<dyn std::error::Error>> {
    match cmd {
        CliCommand::Inspect { command, output } => Ok(run_inspection_command(&command, output)),
        CliCommand::Safety { command, output } => Ok(match command {
            SafetyCommand::Backups => cli_safety::run_backups(output).await,
            SafetyCommand::Rollback { backup_id, dry_run } => {
                cli_safety::run_rollback(&backup_id, dry_run, output).await
            }
            SafetyCommand::Archive { issue_id } => cli_safety::run_archive(&issue_id, output),
            SafetyCommand::Unarchive { issue_id } => cli_safety::run_unarchive(&issue_id, output),
        }
        .emit()),
        CliCommand::Uninstall { purge } => Ok(run_uninstall(purge)),
        CliCommand::Helper => Ok(run_retired_helper()),
        CliCommand::Gui => Err("GUI mode must be launched via run_gui.".into()),
        cmd @ (CliCommand::Fix(_) | CliCommand::Scan(_)) => {
            let (config, config_status) = AppConfig::read_reporting();
            let (cancel, audit_logger) = (CancellationToken::new(), AuditLogger::real());
            let c = cancel.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    c.cancel();
                }
            });
            let engine = Arc::new(
                DiagnosticEngine::new(&config)
                    .with_restore_points(RestorePointService::real())
                    .with_audit_log(audit_logger.clone())
                    .with_post_repair_cleanup(PostRepairCleanup::real()),
            );
            let env = HeadlessEnv {
                config,
                config_status,
                audit_logger,
                engine,
                cancel,
                snapshot_store: ScanSnapshotStore::real(),
                offline_runner: Arc::new(SystemCommandRunner::new()),
                offline_live: true,
                ai_prompt_context: AiPromptContext::for_this_pc(),
            };
            run_headless_cmd_with(cmd, env, |j| println!("{j}")).await
        }
    }
}

async fn run_headless_cmd_with(
    cmd: CliCommand,
    env: HeadlessEnv,
    mut emit: impl FnMut(&str),
) -> Result<u8, Box<dyn std::error::Error>> {
    if let Some(w) = env.config_status.warning() {
        eprintln!("WinMedic: {w}");
    }
    match cmd {
        CliCommand::Fix(fc) => {
            let fenv = cli_fix::CliFixEnv {
                config: env.config.clone(),
                engine: env.engine.clone(),
                cancel: env.cancel.clone(),
                initial_issues: None,
                identity: env.ai_prompt_context.identity.clone(),
            };
            let out = cli_fix::run_targeted_fix_with(&fc, &fenv).await;
            if fc.output.json {
                if let Some(ref j) = out.stdout {
                    emit(j);
                }
                Ok(out.exit_code)
            } else {
                Ok(out.emit())
            }
        }
        CliCommand::Scan(scan) => run_scan_command(scan, env, emit).await,
        _ => Err("Invalid headless command dispatch.".into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_scan_json(
    issues: &[Issue],
    health_score: u8,
    audit_entries: &[AuditEntry],
    not_checked: &[String],
    scan_diff: Option<&ScanDiff>,
    out: OutputOptions,
    id: &Identity,
    emit: &mut impl FnMut(&str),
) {
    let hostname = out.redact.then_some(REDACTED_HOSTNAME);
    let raw = DiagnosticReporter::render_json(&ReportInput {
        issues,
        health_score,
        audit_entries,
        archived: 0,
        not_checked,
        scan_diff,
        hostname,
    });
    emit(&if out.redact {
        redact_json_str(&raw, id)
    } else {
        raw
    });
}

fn write_art<E: std::fmt::Display>(
    path: &Path,
    lbl: &str,
    out: OutputOptions,
    id: &Identity,
    can: bool,
    f: impl FnOnce(&Path) -> Result<(), E>,
) -> bool {
    let p = redact_str(&path.display().to_string(), out.redact, id).into_owned();
    if can {
        eprintln!("Skipped {lbl} '{p}': scan cancelled.");
        return false;
    }
    match f(path) {
        Ok(()) => {
            if !out.json {
                println!("{lbl} saved: {p}");
            }
            false
        }
        Err(e) => {
            eprintln!(
                "Could not save {lbl} '{p}': {}",
                redact_str(&e.to_string(), out.redact, id)
            );
            true
        }
    }
}

type PrepRep<'a> = (
    Cow<'a, [Issue]>,
    Cow<'a, [String]>,
    Option<Cow<'a, ScanDiff>>,
);

fn prep_rep<'a>(
    i: &'a [Issue],
    n: &'a [String],
    d: Option<&'a ScanDiff>,
    o: OutputOptions,
    id: &Identity,
) -> Result<PrepRep<'a>, RedactionError> {
    if !o.redact {
        return Ok((Cow::Borrowed(i), Cow::Borrowed(n), d.map(Cow::Borrowed)));
    }
    Ok((
        Cow::Owned(redact_slice_via_json(i, id)?),
        Cow::Owned(n.iter().map(|x| redact_text(x, id)).collect()),
        d.map(|x| redact_via_json(x, id).map(Cow::Owned))
            .transpose()?,
    ))
}

async fn flush_hives(off: bool, live: bool) {
    if off {
        flush_pending_unloads(Duration::from_secs(10)).await;
        if live {
            unload_all_live_hives_sync();
        }
    }
}

async fn run_scan_command(
    scan: ScanCommand,
    env: HeadlessEnv,
    mut emit: impl FnMut(&str),
) -> Result<u8, Box<dyn std::error::Error>> {
    let (out, id) = (scan.output, &env.ai_prompt_context.identity);
    let sc = |s: &str| redact_str(s, out.redact, id).into_owned();
    let is_off = matches!(scan.target, ScanTarget::Offline { .. });
    let is_filt = matches!(scan.target, ScanTarget::Online { filter: Some(_) });
    let (runs_rep, dry, no_vss) = (scan.runs_repairs(), scan.is_dry_run(), scan.no_vss());
    let (engine, sel, off_dir) = match (|| -> Result<_, String> {
        Ok(match &scan.target {
            ScanTarget::Offline { windows_dir } => {
                let t = OfflineTarget::from_windows_dir(windows_dir)?;
                let m = if env.offline_live {
                    OfflineModule::real(t, env.cancel.clone())
                } else {
                    OfflineModule::with_runner(t, env.offline_runner.clone(), env.cancel.clone())
                }
                .backing_up_registry(env.config.auto_backup_registry);
                let mut e = DiagnosticEngine::with_modules(vec![Arc::new(m)])
                    .with_audit_log(env.audit_logger.clone());
                e.verbose_logging = env.config.verbose_logging;
                (Arc::new(e), None, Some(windows_dir.as_path()))
            }
            ScanTarget::Online { filter: Some(f) } => (
                env.engine.clone(),
                Some(env.engine.filter_modules(f).map_err(|e| e.to_string())?),
                None,
            ),
            ScanTarget::Online { filter: None } => (env.engine.clone(), None, None),
        })
    })() {
        Ok(v) => v,
        Err(e) => {
            return Ok(
                CliOutcome::stderr(exit_code::USAGE, format!("WinMedic: {}", sc(&e))).emit(),
            );
        }
    };

    let started = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let this_run =
        || DiagnosticReporter::audit_since(&env.audit_logger.history_since(&started), &started);
    let (tx, mut rx) = channel::<ScanEvent>(100);
    if !out.json {
        DiagnosticReporter::print_banner();
        if let Some(d) = off_dir {
            println!("Offline scan: {}\n", sc(&d.display().to_string()));
        } else if let Some(ref s) = sel {
            println!(
                "Filtered scan: {}\n",
                s.iter().map(|m| m.id()).collect::<Vec<_>>().join(", ")
            );
        } else {
            println!("Starting WinMedic scan...\n");
        }
        if dry {
            println!("[!] SIMULATION MODE.\n");
        }
    }
    let (st, se, sm) = (env.cancel.clone(), engine.clone(), sel);
    let sh = tokio::spawn(async move {
        if let Some(m) = sm {
            se.run_scan_modules(&m, tx, st).await
        } else {
            se.run_scan(tx, st).await
        }
    });
    let (mut scan_can, mut failed_mods, mut not_checked) = (false, HashMap::new(), Vec::new());
    while let Some(evt) = rx.recv().await {
        match &evt {
            ScanEvent::ScanCancelled { .. } => scan_can = true,
            ScanEvent::ModuleFinished {
                module_id,
                not_checked: n,
                ..
            } => not_checked.extend(modules::NotChecked::of(module_id, n)),
            ScanEvent::ModuleFailed { module_id, error } => {
                failed_mods.insert(module_id.clone(), error.clone());
            }
            _ => {}
        }
        if out.json {
            continue;
        }
        let mut msg = None;
        match evt {
            ScanEvent::ModuleStarted(m) => msg = Some(format!("Scanning '{m}'...")),
            ScanEvent::ModuleProgressUpdate(p) => {
                msg = p.log_message.map(|m| format!("   └─ {}", sc(&m)))
            }
            ScanEvent::ModuleFinished {
                module_id,
                issues,
                not_checked,
            } => {
                println!("[OK] Module '{module_id}' ({} issues)", issues.len());
                for n in not_checked {
                    println!("[!] {}", sc(&n));
                }
            }
            ScanEvent::ModuleFailed { module_id, error } => {
                msg = Some(format!("[X] Module '{module_id}' failed: {}", sc(&error)))
            }
            ScanEvent::ScanCancelled {
                completed_modules: c,
                total_modules: t,
            } => msg = Some(format!("[STOP] Cancelled {c}/{t}")),
            ScanEvent::ScanCompleted { .. } => {}
        }
        if let Some(m) = msg {
            println!("{m}");
        }
    }
    let raw = sh.await?;
    flush_hives(is_off, env.offline_live).await;
    let notes: Vec<String> = not_checked.into_iter().map(|n| n.note).collect();
    let (mut issues, archived) = if is_off {
        (raw, Vec::new())
    } else {
        app::archive::split(raw, &env.config.archived_findings)
    };
    let score = DiagnosticEngine::calculate_health_score(&issues);
    let mut scan_diff = if is_off || is_filt || scan_can || !failed_mods.is_empty() {
        None
    } else {
        let cur = ScanSnapshot::from_issues(&issues, score);
        let d = env
            .snapshot_store
            .load()
            .map(|p| ScanDiff::compute(&p, &cur));
        if let Err(e) = env.snapshot_store.save(&cur.with_previous_diff(d.clone())) {
            eprintln!("WinMedic: snapshot save: {}", sc(&e));
        }
        d
    };

    let defer = out.json && runs_rep && !scan_can;
    let mut red_err = false;
    if !out.json {
        match prep_rep(&issues, &notes, scan_diff.as_ref(), out, id) {
            Ok((ri, rn, rd)) => {
                DiagnosticReporter::print_cli_report(&ri, score, archived.len(), &rn);
                if let Some(ref d) = rd {
                    println!("\n{}", d.summary_line());
                }
            }
            Err(e) => {
                red_err = true;
                eprintln!("WinMedic: redact failed: {}", sc(&e.to_string()));
            }
        }
    } else if !defer {
        emit_scan_json(
            &issues,
            score,
            &this_run(),
            &notes,
            scan_diff.as_ref(),
            out,
            id,
            &mut emit,
        );
    }

    let (mut failed_fixes, mut rep_can) = (0, false);
    if runs_rep && !scan_can {
        let opts = RepairOptions {
            create_vss: !is_off && !no_vss && env.config.create_vss_before_repair,
            dry_run: dry,
            verbose_logging: env.config.verbose_logging,
        };
        let (ftx, mut frx) = channel(100);
        let (fc, fe) = (env.cancel.clone(), engine.clone());
        let fh = tokio::spawn(async move {
            let o = fe.run_repairs(&mut issues, opts, ftx, fc).await;
            (issues, o)
        });
        while let Some(evt) = frx.recv().await {
            if out.json {
                continue;
            }
            let msg = match evt {
                RepairEvent::DryRunStarted { issue_count: n } => {
                    format!("Simulating {n} issue(s).")
                }
                RepairEvent::VssStarted => "Creating restore point...".into(),
                RepairEvent::VssCompleted { success, message } => {
                    let tag = if success { "OK" } else { "X" };
                    format!("   [{tag}] Restore point: {}", sc(&message))
                }
                RepairEvent::RestorePointMissing { message } => {
                    format!("[X] No restore point: {}", sc(&message))
                }
                RepairEvent::FixStarted { title, .. } => format!("Fix: {}", sc(&title)),
                RepairEvent::FixStep { step, .. } => format!("   ... {}", sc(&step)),
                RepairEvent::FixOutput { line, .. } => format!("   [LOG] {}", sc(&line)),
                RepairEvent::FixFinished { result: Ok(r), .. } => {
                    format!("   [OK] {}", sc(&r.message()))
                }
                RepairEvent::FixFinished { result: Err(m), .. } => {
                    format!("   [X] {}", sc(m.as_str()))
                }
                RepairEvent::FixCancelled { .. } => "   [STOP] Cancelled.".into(),
                RepairEvent::RepairsCancelled {
                    fixed_count: f,
                    failed_count: x,
                    remaining: r,
                } => format!("[STOP] Repairs cancelled: {f} fixed, {x} failed, {r} remaining."),
                RepairEvent::AllRepairsCompleted { .. } => continue,
            };
            println!("{msg}");
        }
        let (rep, ro) = fh.await?;
        let (fixed, failed) = ro.counts();
        flush_hives(is_off, env.offline_live).await;
        if !out.json {
            println!("Done: {fixed} ok, {failed} failed.");
        }
        issues = rep;
        failed_fixes = failed;
        rep_can = ro.is_cancelled();
        if !dry && fixed > 0 {
            scan_diff = None;
        }
    }
    let fscore = DiagnosticEngine::calculate_health_score(&issues);
    if defer {
        emit_scan_json(
            &issues,
            fscore,
            &this_run(),
            &notes,
            scan_diff.as_ref(),
            out,
            id,
            &mut emit,
        );
    }
    let mut miss = red_err;
    if let Some(ref p) = scan.output_report {
        miss |= write_art(
            p,
            "report",
            out,
            id,
            scan_can,
            |path| -> Result<(), String> {
                let ents = this_run();
                let (ri, rn, rd) = prep_rep(&issues, &notes, scan_diff.as_ref(), out, id)
                    .map_err(|e| e.to_string())?;
                let aud: Cow<'_, [AuditEntry]> = if out.redact {
                    Cow::Owned(redact_slice_via_json(&ents, id).map_err(|e| e.to_string())?)
                } else {
                    Cow::Borrowed(&ents)
                };
                let inp = ReportInput {
                    issues: &ri,
                    health_score: fscore,
                    audit_entries: &aud,
                    archived: archived.len(),
                    not_checked: &rn,
                    scan_diff: rd.as_deref(),
                    hostname: out.redact.then_some(REDACTED_HOSTNAME),
                };
                DiagnosticReporter::save_report(path, &inp).map_err(|e| e.to_string())
            },
        );
    }
    if let Some(ref p) = scan.output_ai {
        miss |= write_art(p, "AI summary", out, id, scan_can, |path| {
            let ai_in = AiPromptInput {
                issues: &issues,
                health_score: fscore,
                scan_diff: scan_diff.as_ref(),
                not_checked: &notes,
                archived_count: archived.len(),
            };
            utils::fs_stats::write_atomic_no_follow(
                path,
                build_ai_prompt(&ai_in, &env.ai_prompt_context).as_bytes(),
            )
        });
    }
    let code = compute_headless_exit_code(
        &issues,
        failed_fixes,
        failed_mods.len(),
        scan_can || rep_can,
        miss,
    );
    if !out.json {
        println!("Exit code {code}: {}", exit_code::describe(code));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{RiskScore, Severity};
    use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;
    use clap::Parser;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize as Au, Ordering::SeqCst},
    };
    use tokio::sync::mpsc::Sender;
    type Sc = Arc<Mutex<Vec<&'static str>>>;
    type Md = Arc<dyn DiagnosticModule>;
    fn iss(id: &str, m: &str, s: Severity, t: &str) -> Issue {
        let p = r"C:\Users\TestUser\f";
        Issue::new(id, m, t, "T", s, RiskScore::Low, "d", p, "f", vec![])
    }
    fn jv(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap()
    }
    struct Stub(&'static str, Result<Vec<Issue>, &'static str>, Sc);
    #[async_trait::async_trait]
    impl DiagnosticModule for Stub {
        fn id(&self) -> &'static str {
            self.0
        }
        fn name(&self) -> &'static str {
            self.0
        }
        fn description(&self) -> &'static str {
            "S"
        }
        fn icon(&self) -> &'static str {
            "*"
        }
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            self.2.lock().unwrap().push(self.0);
            self.1.clone().map_err(Into::into)
        }
        async fn fix(&self, _: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            Ok("TEST-PC".into())
        }
    }
    fn m(id: &'static str, r: Result<Vec<Issue>, &'static str>, sc: &Sc) -> Md {
        Arc::new(Stub(id, r, sc.clone()))
    }
    fn env_of(
        d: &TempDir,
        mods: Vec<Md>,
        sn: ScanSnapshotStore,
        c: CancellationToken,
    ) -> HeadlessEnv {
        let audit_logger = AuditLogger::with_dir_and_size(d.join("l"), 1 << 20);
        let mut config = AppConfig::default();
        (config.create_vss_before_repair, config.auto_backup_registry) = (false, false);
        let eng = DiagnosticEngine::with_modules(mods).with_audit_log(audit_logger.clone());
        let id = Identity {
            profile: r"C:\Users\TestUser".into(),
            user: "TestUser".into(),
            computer: "TEST-PC".into(),
            domain: String::new(),
        };
        let ai_prompt_context = AiPromptContext {
            winmedic_version: "1".into(),
            windows_build: "W".into(),
            architecture: "x64".into(),
            identity: id,
        };
        let offline_runner = Arc::new(MockCommandRunner::with_default_success());
        HeadlessEnv {
            config,
            config_status: ConfigStatus::Missing,
            audit_logger,
            engine: Arc::new(eng),
            cancel: c,
            snapshot_store: sn,
            offline_runner,
            offline_live: false,
            ai_prompt_context,
        }
    }
    async fn go(cmd: &str, env: HeadlessEnv) -> (u8, Vec<String>) {
        let mut o = Vec::new();
        let a =
            CliArgs::try_parse_from(std::iter::once("w").chain(cmd.split_whitespace())).unwrap();
        let code =
            run_headless_cmd_with(CliCommand::resolve(a).unwrap(), env, |j| o.push(j.into()))
                .await
                .unwrap();
        (code, o)
    }
    async fn gm(cmd: &str, d: &TempDir, mods: Vec<Md>, sn: ScanSnapshotStore) -> (u8, Vec<String>) {
        go(cmd, env_of(d, mods, sn, CancellationToken::new())).await
    }
    #[test]
    fn uninstall_and_exit_code_contracts() {
        let d = TempDir::new("cli_u");
        let (ad, sh) = (
            d.create_dir(r"Roaming\WinMedic"),
            d.create_dir(r"ProgramData\WinMedic"),
        );
        let leg = d.create_dir(r"Legacy\WinMedic");
        let (cfg, bak) = (ad.join("config.json"), sh.join("backups"));
        AppConfig::default().save_to(&cfg).unwrap();
        std::fs::create_dir_all(&bak).unwrap();
        std::fs::write(leg.join("c"), "{}").unwrap();
        let ord = Arc::new(Mutex::new(Vec::new()));
        let mk = |c, b, l, o: Arc<Mutex<Vec<&'static str>>>| {
            let p = |t| {
                let x = o.clone();
                move || {
                    x.lock().unwrap().push(t);
                    Ok(t == "t" || t == "k")
                }
            };
            let oe = o.clone();
            UninstallEnv {
                config_path: c,
                backup_dir: b,
                legacy_data_dir: l,
                end_running_helper: Box::new(move || oe.lock().unwrap().push("e")),
                remove_helper_task: Box::new(p("t")),
                remove_legacy_autostart: Box::new(p("a")),
                delete_machine_anchors: Box::new(p("k")),
            }
        };
        let keep = mk(cfg.clone(), bak.clone(), Some(leg.clone()), ord.clone());
        assert!(run_uninstall_with(false, &keep) == 0 && ad.exists() && leg.exists());
        ord.lock().unwrap().clear();
        let purge = mk(cfg, bak, Some(leg), ord.clone());
        assert!(run_uninstall_with(true, &purge) == 0 && !ad.exists() && !sh.exists());
        assert_eq!(*ord.lock().unwrap(), ["e", "t", "a", "k"]);
        let bad = mk(
            r".\WinMedic\config.json".into(),
            r"C:\NotWinMedic\b".into(),
            None,
            ord,
        );
        assert_eq!(run_uninstall_with(true, &bad), 5);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let (tgt, lnk) = (d.create_dir("gone"), d.create_dir("R").join("WinMedic"));
            let mut cm = std::process::Command::new("cmd.exe");
            cm.args(["/d", "/c", "mklink", "/J"])
                .arg(&lnk)
                .arg(&tgt)
                .creation_flags(0x0800_0000);
            assert!(cm.output().unwrap().status.success());
            std::fs::remove_dir(&tgt).unwrap();
            let je = mk(
                lnk.join("config.json"),
                lnk.join("backups"),
                None,
                Arc::default(),
            );
            assert!(run_uninstall_with(true, &je) == 0 && lnk.symlink_metadata().is_err());
        }
        let (c, w) = (
            [iss("c", "s", Severity::Critical, "C")],
            [iss("w", "s", Severity::Warning, "W")],
        );
        for (i, ff, fm, can, ms, exp) in [
            (&[][..], 0, 0, false, false, 0),
            (&w[..], 0, 0, false, false, 1),
            (&c[..], 0, 0, false, false, 2),
            (&c[..], 1, 0, false, true, 3),
            (&c[..], 0, 0, false, true, 5),
            (&c[..], 0, 0, true, false, 6),
            (&[][..], 0, 1, false, false, 7),
        ] {
            assert_eq!(compute_headless_exit_code(i, ff, fm, can, ms), exp);
        }
    }
    #[tokio::test]
    async fn headless_scan_fix_diff_redact_and_offline() {
        let (d, sc): (TempDir, Sc) = (TempDir::new("cli_e"), Arc::default());
        let st = ScanSnapshotStore::at_path(d.join("snap.json"));
        let w1 = iss(
            "n1",
            "network",
            Severity::Warning,
            r"TEST-PC C:\Users\TestUser",
        );
        let c1 = iss("s1", "storage", Severity::Critical, "D");
        let (oj, ai, kept) = (
            d.join("r.json"),
            d.join("ai.md"),
            d.write_file("k.html", "prev"),
        );
        let (nw, sw) = (
            m("network", Ok(vec![w1]), &sc),
            m("storage", Ok(vec![c1.clone()]), &sc),
        );
        let cmd = format!(
            "--scan --json --output {} --output-ai {}",
            oj.display(),
            ai.display()
        );
        let (c, _) = gm(&cmd, &d, vec![nw.clone(), sw], st.clone()).await;
        assert!(c == 2 && !std::fs::read_to_string(&ai).unwrap().contains("TEST-PC"));
        let base = st.load().unwrap();
        let can = CancellationToken::new();
        can.cancel();
        let kc = format!("--scan --output {}", kept.display());
        let (cc, _) = go(&kc, env_of(&d, vec![], st.clone(), can)).await;
        let ktxt = std::fs::read_to_string(&kept).unwrap();
        assert!(cc == 6 && ktxt == "prev" && st.load() == Some(base.clone()));
        let es = vec![nw.clone(), m("storage", Err("x"), &sc)];
        let (ic, io) = gm("--scan --json", &d, es, st.clone()).await;
        assert!(
            ic == 7 && jv(&io[0]).get("scan_diff").is_none() && st.load() == Some(base.clone())
        );
        sc.lock().unwrap().clear();
        let bc = gm("--scan --only bogus", &d, vec![nw.clone()], st.clone())
            .await
            .0;
        assert!(bc == 8 && sc.lock().unwrap().is_empty());
        let fs = vec![nw.clone(), m("storage", Ok(vec![c1]), &sc)];
        let (fc, fo) = gm("--scan --only network --json", &d, fs, st.clone()).await;
        assert!(fc == 1 && jv(&fo[0]).get("scan_diff").is_none() && st.load() == Some(base));
        let (_, dout) = gm(
            "--auto-fix --dry-run --json",
            &d,
            vec![nw.clone()],
            st.clone(),
        )
        .await;
        let (ac, aout) = gm("--auto-fix --no-vss --json", &d, vec![nw.clone()], st).await;
        assert!(
            jv(&dout[0]).get("scan_diff").is_some()
                && ac == 0
                && jv(&aout[0]).get("scan_diff").is_none()
        );
        let inert = ScanSnapshotStore::inert;
        for n in ["x.json", "x.md", "x.html"] {
            let p = d.join(n);
            let cmd = format!("--scan --json --redact --output {}", p.display());
            let (rc, ro) = gm(&cmd, &d, vec![nw.clone()], inert()).await;
            let low = std::fs::read_to_string(&p).unwrap().to_lowercase();
            let red = jv(&ro[0])["hostname"] == REDACTED_HOSTNAME;
            assert!(rc == 1 && red && !low.contains("test-pc") && !low.contains("testuser"));
        }
        let (xc, xo) = gm("--fix n1 --no-vss --json --redact", &d, vec![nw], inert()).await;
        assert!(xc == 0 && !xo[0].contains("TEST-PC") && !xo[0].contains("TestUser"));
        struct HR(Arc<Au>, Arc<Au>);
        #[async_trait::async_trait]
        impl CommandRunner for HR {
            async fn run(
                &self,
                p: &str,
                a: &[&str],
                _: Duration,
            ) -> Result<CmdOutput, crate::utils::error::OpError> {
                if p.eq_ignore_ascii_case("reg.exe") {
                    if a.first() == Some(&"load") {
                        self.0.fetch_add(1, SeqCst);
                    }
                    if a.first() == Some(&"unload") {
                        self.1.fetch_add(1, SeqCst);
                    }
                }
                Ok(CmdOutput::ok("No component store corruption detected."))
            }
            async fn run_streaming(
                &self,
                p: &str,
                a: &[&str],
                _: Option<Sender<String>>,
                t: Duration,
            ) -> Result<CmdOutput, crate::utils::error::OpError> {
                self.run(p, a, t).await
            }
        }
        let (ld, ul) = (Arc::new(Au::new(0)), Arc::new(Au::new(0)));
        let mut oenv = env_of(&d, vec![], inert(), CancellationToken::new());
        oenv.offline_runner = Arc::new(HR(ld.clone(), ul.clone()));
        assert_eq!(
            go(&format!("--offline {}", d.join("NoWin").display()), oenv)
                .await
                .0,
            8
        );
        let (win, cfg) = (
            d.create_dir("Windows"),
            d.create_dir(r"Windows\System32\config"),
        );
        for f in ["SYSTEM", "SOFTWARE"] {
            std::fs::write(cfg.join(f), b"h").unwrap();
        }
        let mut renv = env_of(&d, vec![], inert(), CancellationToken::new());
        renv.offline_runner = Arc::new(HR(ld.clone(), ul.clone()));
        let _ = go(
            &format!("--offline {} --auto-fix --json", win.display()),
            renv,
        )
        .await;
        assert!(ld.load(SeqCst) > 0 && ul.load(SeqCst) == ld.load(SeqCst));
    }
}
