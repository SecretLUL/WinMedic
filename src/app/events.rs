//! Draining the scan, repair and background channels into application state.
//!
//! Called on each adaptive timer tick from the front end (`gui::WinMedicRuntime::tick_logic`) —
//! which keeps running even while the window is minimized, so a scan does not
//! appear to stall when it is minimised. Everything here is non-blocking: `try_recv`
//! until empty, never awaiting, so a slow producer cannot stall rendering.

use super::archive::split as split_archived;
use super::state::{AI_COPIED_FEEDBACK_DURATION, App, ModuleScanProgress, carry_over};
use super::{BackgroundEvent, ConfirmRequest, push_bounded_log};
use crate::engine::issue::Issue;
use crate::engine::runner::{DiagnosticEngine, RepairEvent, ScanEvent};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot};
use crate::modules::ModuleStatus;
use crate::utils::progress::percent;
use std::time::Instant;
use tokio::sync::mpsc::error::TryRecvError;

impl App {
    pub fn process_background_events(&mut self) {
        if self
            .overlays
            .ai_copied_at
            .is_some_and(|at| at.elapsed() >= AI_COPIED_FEEDBACK_DURATION)
        {
            self.overlays.ai_copied_at = None;
        }
        self.process_scan_events();
        self.process_repair_events();
        self.process_bg_events();
        self.restart_into_update_when_idle();
    }

    fn module_progress_mut(&mut self, module_id: &str) -> Option<&mut ModuleScanProgress> {
        self.scan
            .module_progress_list
            .iter_mut()
            .find(|m| m.id == module_id)
    }

    /// The overall bar is the mean of the per-module bars, each counted by
    /// its weight.
    ///
    /// Modules run concurrently, so there is no single "current" module whose
    /// progress could stand in for the run — averaging is what makes the bar
    /// keep moving while one module is stuck on a slow external command. The
    /// weight is for the module that takes minutes while the others take
    /// seconds: counted like any other, its whole run was the bar's last few
    /// percent, and a scan stood at 99% for most of its time.
    fn recalculate_scan_progress(&mut self) {
        let total: usize = self
            .scan
            .module_progress_list
            .iter()
            .map(|m| m.weight as usize)
            .sum();
        let sum: usize = self
            .scan
            .module_progress_list
            .iter()
            .map(|m| m.percent as usize * m.weight as usize)
            .sum();
        self.scan.overall_progress = (sum / total.max(1)) as u8;
    }

    fn process_scan_events(&mut self) {
        // Drained into a batch first so that handling an event can reach the
        // rest of `App` — holding the receiver borrowed across the match would
        // pin all of `self` for the duration.
        let mut batch = Vec::new();
        let mut disconnected = false;
        if let Some(ref mut rx) = self.scan.event_rx {
            loop {
                match rx.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }

        #[derive(PartialEq)]
        enum ScanEnd {
            Completed,
            Cancelled,
            Aborted,
        }
        let mut scan_ended = None;
        for event in batch {
            match event {
                ScanEvent::ModuleStarted(mod_id) => {
                    if let Some(module) = self.module_progress_mut(&mod_id) {
                        module.started_at = Some(Instant::now());
                        module.duration = None;
                        module.set_step("Starting up...");
                    }
                }
                ScanEvent::ModuleProgressUpdate(prog) => {
                    // A log-only event has no percentage or step of its own:
                    // applying its zero would reset the module's bar and blank
                    // the step it is on. Likewise, a late progress update that
                    // arrives after a module has already finished/failed or
                    // after the scan ended must never revert its final status
                    // or progress bar.
                    if self.scan.is_scanning
                        && !prog.is_log_only()
                        && let Some(module) = self.module_progress_mut(&prog.module_id)
                        && !module.is_done
                    {
                        module.percent = prog.progress_percent;
                        module.set_step(&prog.current_step);
                    }
                    if let Some(msg) = prog.log_message {
                        push_bounded_log(&mut self.scan.log_messages, msg);
                    }
                    if self.scan.is_scanning {
                        self.recalculate_scan_progress();
                    }
                }
                ScanEvent::ModuleFinished {
                    module_id,
                    mut issues,
                    not_checked,
                } => {
                    self.scan
                        .not_checked
                        .extend(crate::modules::NotChecked::of(&module_id, &not_checked));
                    carry_over(&mut issues, &self.scan.last_findings);
                    // A repair kept waiting since the scan started gives way
                    // to its fresh report, which carries the wait over.
                    let reported = |kept: &Issue| {
                        kept.module_id == module_id && issues.iter().any(|i| i.id == kept.id)
                    };
                    self.issues.retain(|kept| !reported(kept));
                    self.scan.archived_issues.retain(|kept| !reported(kept));
                    let (issues, archived) = split_archived(issues, &self.config.archived_findings);
                    if let Some(module) = self.module_progress_mut(&module_id) {
                        module.percent = 100;
                        module.is_done = true;
                        module.duration = module.started_at.map(|started| started.elapsed());
                        module.set_step(&format!(
                            "Finished - {}",
                            match issues.len() {
                                0 => "nothing to report".to_string(),
                                1 => "1 finding".to_string(),
                                n => format!("{} findings", n),
                            }
                        ));
                    }
                    self.issues.extend(issues);
                    self.scan.archived_issues.extend(archived);
                    // Counting a repair that still waits for the restart, as
                    // the badge does when the scan is loaded again.
                    if let Some(pos) = self.module_statuses.iter().position(|m| m.0 == module_id) {
                        self.module_statuses[pos].3 = ModuleStatus::from_findings(
                            self.issues.iter().filter(|i| i.module_id == module_id),
                        );
                    }
                    self.recalculate_scan_progress();
                    push_bounded_log(
                        &mut self.scan.log_messages,
                        format!("Module '{}' finished.", module_id),
                    );
                }
                ScanEvent::ModuleFailed { module_id, error } => {
                    // A module that gave up is no longer making progress.
                    // Leaving its row mid-bar left it spinning for the rest
                    // of the scan as though it were still working.
                    if let Some(module) = self.module_progress_mut(&module_id) {
                        module.percent = 100;
                        module.is_done = true;
                        module.duration = module.started_at.map(|started| started.elapsed());
                        module.failure = Some(error.clone());
                        module.set_step(&format!("Failed - {}", error));
                    }
                    if let Some(pos) = self.module_statuses.iter().position(|m| m.0 == module_id) {
                        self.module_statuses[pos].3 = ModuleStatus::Failed(error.clone());
                    }
                    self.recalculate_scan_progress();
                    push_bounded_log(
                        &mut self.scan.log_messages,
                        format!("Error in module '{}': {}", module_id, error),
                    );
                }
                ScanEvent::ScanCancelled {
                    completed_modules,
                    total_modules,
                } => {
                    self.scan.is_scanning = false;
                    scan_ended = Some(ScanEnd::Cancelled);
                    // Some checks never ran, so what the others found is no
                    // result: the last complete scan comes back.
                    if let Some(before) = self.scan.before_scan.take() {
                        self.issues = before.issues;
                        self.scan.archived_issues = before.archived_issues;
                        self.module_statuses = before.module_statuses;
                        self.scan.module_progress_list = before.module_progress_list;
                        self.scan.not_checked = before.not_checked;
                        self.scan.health_score = before.health_score;
                        self.scan.last_diff = before.last_diff;
                        self.repair.last_repair = before.last_repair;
                        self.repair.last_simulation = before.last_simulation;
                    } else {
                        // Nothing is running any more, so nothing should still
                        // be animating a step it will never complete.
                        for module in &mut self.scan.module_progress_list {
                            if !module.is_done {
                                module.is_done = true;
                                module.set_step("Cancelled");
                            }
                        }
                    }
                    for item in &mut self.module_statuses {
                        if item.3 == ModuleStatus::Scanning {
                            item.3 = ModuleStatus::Idle;
                        }
                    }
                    let msg = format!(
                        "Scan cancelled after {} of {} checks. {}",
                        completed_modules,
                        total_modules,
                        if self.scan.last_timestamp.is_some() {
                            "The last complete scan is shown."
                        } else {
                            "Nothing was scanned to the end yet."
                        }
                    );
                    push_bounded_log(&mut self.scan.log_messages, format!("[STOP] {}", msg));
                    self.status_message = Some(msg);
                }
                // The engine counted the archived findings too.
                ScanEvent::ScanCompleted { .. } => {
                    self.scan.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
                    self.scan.overall_progress = 100;
                    self.scan.is_scanning = false;
                    scan_ended = Some(ScanEnd::Completed);
                    self.scan.before_scan = None;
                    self.status_message = Some(format!(
                        "Scan finished: {} issues found (health: {}/100)",
                        self.issues.len(),
                        self.scan.health_score
                    ));
                }
            }
        }
        if scan_ended.is_none() && disconnected {
            self.scan.is_scanning = false;
            scan_ended = Some(ScanEnd::Aborted);
            if let Some(before) = self.scan.before_scan.take() {
                self.issues = before.issues;
                self.scan.archived_issues = before.archived_issues;
                self.module_statuses = before.module_statuses;
                self.scan.module_progress_list = before.module_progress_list;
                self.scan.not_checked = before.not_checked;
                self.scan.health_score = before.health_score;
                self.scan.last_diff = before.last_diff;
                self.repair.last_repair = before.last_repair;
                self.repair.last_simulation = before.last_simulation;
            } else {
                for module in &mut self.scan.module_progress_list {
                    if !module.is_done {
                        module.is_done = true;
                        module.set_step("Stopped unexpectedly");
                    }
                }
            }
            for item in &mut self.module_statuses {
                if item.3 == ModuleStatus::Scanning {
                    item.3 = ModuleStatus::Idle;
                }
            }
            let msg = "Diagnostic scan stopped unexpectedly.".to_string();
            push_bounded_log(&mut self.scan.log_messages, format!("[X] {}", msg));
            self.status_message = Some(msg);
        }
        if let Some(end) = scan_ended {
            self.clamp_filtered_selection();
            // Only a scan that ran to its end is one: it gets a time and a
            // duration and is saved. A cancelled one leaves those of the
            // last complete scan, on screen and on disk.
            if end == ScanEnd::Completed {
                // Freeze the clock. Left running, "DIAGNOSTICS COMPLETE"
                // would go on counting up for as long as the app stayed open.
                self.scan.duration = self.scan.started_at.map(|start| start.elapsed());
                let completed_ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                self.scan.last_timestamp = Some(completed_ts.clone());

                // Compute before/after diff against the previously persisted
                // scan snapshot, and update the baseline only when every module
                // completed without failing.
                let snapshot = ScanSnapshot::from_issues_at(
                    &self.issues,
                    self.scan.health_score,
                    completed_ts,
                );
                self.scan.last_diff = self
                    .scan
                    .snapshot_store
                    .load()
                    .map(|previous| ScanDiff::compute(&previous, &snapshot));
                let any_failed = self
                    .module_statuses
                    .iter()
                    .any(|(.., status)| matches!(status, ModuleStatus::Failed(_)));
                if !any_failed {
                    let _ = self.scan.snapshot_store.save(&snapshot);
                }
            }
            self.scan.started_at = None;
            self.scan.last_findings.clear();
            self.scan.event_rx = None;
            self.cancel_token = None;
            self.safety.audit_entries = self.safety.audit_logger.recent_history();
            if end == ScanEnd::Completed {
                self.save_scan_state();
                let report = self.scan_usage_report();
                self.report_usage(report);
            }
            self.catch_up_on_settings();
        }
    }

    /// A step of the repair run begins; its clock and percentage start over.
    fn start_repair_step(&mut self, title: &str) {
        self.repair.current_fix_title = title.to_string();
        self.repair.step_since = Some(Instant::now());
        self.repair.step_percent = None;
    }

    fn end_repair_step(&mut self) {
        self.repair.step_since = None;
        self.repair.step_percent = None;
    }

    /// DISM and SFC redraw their progress on one line, and so does the log:
    /// the step's newest percentage replaces the one before it rather than
    /// adding a line for every tenth of a percent.
    fn push_fix_output(&mut self, line: String) {
        if let Some(step_percent) = percent(&line) {
            let redraw = self.repair.step_percent.is_some()
                && self
                    .repair
                    .console_lines
                    .back()
                    .is_some_and(|last| percent(last).is_some());
            self.repair.step_percent = Some(step_percent);
            if redraw && let Some(last) = self.repair.console_lines.back_mut() {
                *last = line;
                return;
            }
        }
        push_bounded_log(&mut self.repair.console_lines, line);
    }

    fn process_repair_events(&mut self) {
        let mut repair_ended = false;
        let mut repair_recorded = false;
        let mut disconnected = false;
        // Taken out while it drains, so that handling an event can reach the
        // rest of `App`; see `process_scan_events`.
        if let Some(mut rx) = self.repair.event_rx.take() {
            loop {
                let event = match rx.try_recv() {
                    Ok(event) => event,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                };
                match event {
                    RepairEvent::DryRunStarted { issue_count } => {
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            format!(
                                "Simulating {} repair(s) - no restore point needed.",
                                issue_count
                            ),
                        );
                    }
                    RepairEvent::VssStarted => {
                        self.repair.vss_started_at = Some(Instant::now());
                        self.start_repair_step("Creating a restore point");
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            "Creating a Windows System Restore point (VSS)...",
                        );
                    }
                    RepairEvent::VssCompleted {
                        success: _,
                        message,
                    } => {
                        self.repair.vss_seconds = self
                            .repair
                            .vss_started_at
                            .take()
                            .map(|started| started.elapsed().as_secs());
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            format!("VSS: {}", message),
                        );
                    }
                    RepairEvent::RestorePointMissing { message } => {
                        self.repair.is_fixing = false;
                        self.repair.vss_failed = true;
                        repair_ended = true;
                        // Recalculate health score now so any VSS prerequisite
                        // repair that already succeeded before restore-point
                        // creation failed is reflected in both UI and saved
                        // `last_scan.json`.
                        self.scan.health_score =
                            DiagnosticEngine::calculate_health_score(&self.issues);
                        if self.repair.fixed_count > 0 || self.repair.failed_count > 0 {
                            self.record_repair_run();
                        }
                        if self.repair.fixed_count > 0 {
                            let fixed = self.repair.fixed_count;
                            let noun = if fixed == 1 { "repair" } else { "repairs" };
                            push_bounded_log(
                                &mut self.repair.console_lines,
                                format!(
                                    "[STOP] Stopped after {fixed} prerequisite {noun} - no further repairs started: {message}"
                                ),
                            );
                            self.status_message = Some(format!(
                                "Stopped after {fixed} prerequisite {noun}: Windows created no restore point."
                            ));
                        } else {
                            push_bounded_log(
                                &mut self.repair.console_lines,
                                format!("[STOP] Nothing was repaired: {message}"),
                            );
                            self.status_message = Some(
                                "Nothing was repaired: Windows created no restore point."
                                    .to_string(),
                            );
                        }
                        if !self.quit_when_repairs_end {
                            let req = ConfirmRequest::RepairWithoutRestorePoint { reason: message };
                            if self.pending_confirm.is_none() {
                                self.pending_confirm = Some(req);
                            } else {
                                self.overlays.deferred_confirm = Some(req);
                            }
                        }
                    }
                    RepairEvent::FixStarted { issue_id: _, title } => {
                        self.repair.fix_started_at = Some(Instant::now());
                        self.start_repair_step(&title);
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            if self.dry_run {
                                format!("Simulating: {}", title)
                            } else {
                                format!("Repairing: {}", title)
                            },
                        );
                    }
                    RepairEvent::FixStep { issue_id: _, step } => {
                        if self.repair.current_fix_title != step {
                            self.start_repair_step(&step);
                        }
                    }
                    RepairEvent::FixOutput { issue_id: _, line } => {
                        self.push_fix_output(line);
                    }
                    RepairEvent::FixFinished { issue_id, result } => {
                        self.end_repair_step();
                        let fix_secs = self
                            .repair
                            .fix_started_at
                            .take()
                            .map(|started| started.elapsed().as_secs());
                        // A simulation must never flip an issue to "fixed".
                        if !self.dry_run
                            && let Some(issue) = self.issues.iter_mut().find(|i| i.id == issue_id)
                        {
                            issue.record_repair(&result);
                            // Now, not when the run ends: what this repair
                            // did stays on record whatever ends WinMedic
                            // before the last one is through.
                            repair_recorded = true;
                        }
                        // For the usage report: the check's word, the built-in
                        // fix kind, and a count — nothing of the PC itself.
                        if !self.dry_run
                            && let Some(check) = self
                                .issues
                                .iter()
                                .find(|i| i.id == issue_id)
                                .map(|i| i.module_id.clone())
                        {
                            let fix = crate::utils::usage_data::fix_kind(&issue_id);
                            if let Some(secs) = fix_secs
                                && self
                                    .repair
                                    .slowest
                                    .as_ref()
                                    .is_none_or(|(_, _, prev)| secs >= *prev)
                            {
                                self.repair.slowest = Some((check.clone(), fix, secs));
                            }
                            let counts = self.repair.tally.entry(check).or_default();
                            match &result {
                                Ok(_) => counts.repaired += 1,
                                Err(err) => {
                                    counts.failed += 1;
                                    self.repair.last_failed = Some((
                                        fix,
                                        crate::utils::usage_data::failure_reason_kind(err),
                                    ));
                                }
                            }
                        }
                        match result {
                            Ok(repaired) => {
                                self.repair.fixed_count += 1;
                                push_bounded_log(
                                    &mut self.repair.console_lines,
                                    format!("[OK] {}", repaired.message()),
                                );
                            }
                            Err(message) => {
                                self.repair.failed_count += 1;
                                push_bounded_log(
                                    &mut self.repair.console_lines,
                                    format!("[X] Error: {}", message),
                                );
                            }
                        }
                    }
                    RepairEvent::FixCancelled { issue_id } => {
                        self.end_repair_step();
                        let fix_secs = self
                            .repair
                            .fix_started_at
                            .take()
                            .map(|started| started.elapsed().as_secs());
                        if !self.dry_run
                            && let Some(issue) = self.issues.iter_mut().find(|i| i.id == issue_id)
                        {
                            issue.is_fixed = false;
                            issue.is_reboot_pending = false;
                            issue.fix_error = Some("Cancelled by the user.".to_string());
                            repair_recorded = true;
                        }
                        if !self.dry_run
                            && let Some(check) = self
                                .issues
                                .iter()
                                .find(|i| i.id == issue_id)
                                .map(|i| i.module_id.clone())
                        {
                            let fix = crate::utils::usage_data::fix_kind(&issue_id);
                            if let Some(secs) = fix_secs
                                && self
                                    .repair
                                    .slowest
                                    .as_ref()
                                    .is_none_or(|(_, _, prev)| secs >= *prev)
                            {
                                self.repair.slowest = Some((check.clone(), fix, secs));
                            }
                            self.repair.tally.entry(check).or_default().cancelled += 1;
                            self.repair.cancelled_fix = Some(fix);
                        }
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            "[STOP] Repair cancelled by the user.".to_string(),
                        );
                    }
                    RepairEvent::RepairsCancelled {
                        fixed_count,
                        failed_count,
                        remaining,
                    } => {
                        self.repair.is_fixing = false;
                        self.repair.remaining_on_cancel = remaining as u64;
                        repair_ended = true;
                        self.repair.fixed_count = fixed_count;
                        self.repair.failed_count = failed_count;
                        self.record_repair_run();
                        self.scan.health_score =
                            DiagnosticEngine::calculate_health_score(&self.issues);
                        let msg = format!(
                            "Repairs cancelled: {} done, {} failed, {} never attempted.",
                            fixed_count, failed_count, remaining
                        );
                        push_bounded_log(&mut self.repair.console_lines, format!("[STOP] {}", msg));
                        self.status_message = Some(msg);
                    }
                    RepairEvent::AllRepairsCompleted {
                        fixed_count,
                        failed_count,
                    } => {
                        self.repair.is_fixing = false;
                        repair_ended = true;
                        self.repair.fixed_count = fixed_count;
                        self.repair.failed_count = failed_count;
                        self.record_repair_run();
                        self.scan.health_score =
                            DiagnosticEngine::calculate_health_score(&self.issues);
                        self.status_message = Some(if self.dry_run {
                            format!(
                                "Simulation finished: {} repair(s) planned, nothing changed.",
                                fixed_count
                            )
                        } else {
                            format!(
                                "Repairs finished: {} fixed, {} failed",
                                fixed_count, failed_count
                            )
                        });

                        // A restart that is due is offered by the banner and,
                        // in Easy mode, by the page; it never opens a dialog
                        // by itself. A key pressed just as the run ended
                        // would have answered it and restarted the PC at
                        // once, like the update notice below.
                    }
                }
            }
            self.repair.event_rx = Some(rx);
        }
        if !repair_ended && disconnected {
            self.repair.is_fixing = false;
            repair_ended = true;
            self.scan.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
            let msg = "Repairs stopped unexpectedly.".to_string();
            push_bounded_log(&mut self.repair.console_lines, format!("[X] {}", msg));
            self.status_message = Some(msg);
        }
        if repair_recorded && !repair_ended {
            self.save_scan_state();
        }
        if repair_ended {
            if !self.dry_run && self.repair.fixed_count > 0 {
                self.scan.last_diff = None;
            }
            self.repair.current_fix_title.clear();
            self.end_repair_step();
            self.repair.event_rx = None;
            self.cancel_token = None;
            self.safety.audit_entries = self.safety.audit_logger.recent_history();
            self.safety.backup_records = (self.system_actions.list_backups)();
            self.clamp_backup_selection();
            self.save_scan_state();
            if let Some(report) = self.repair_usage_report() {
                self.report_usage(report);
            }
            self.repair.started_at = None;
            self.repair.fix_started_at = None;
            self.repair.vss_started_at = None;
            self.catch_up_on_settings();
            if self.quit_when_repairs_end && !self.is_mutating() {
                self.should_quit = true;
            }
        }
    }

    /// Keep how the run that just ended went, for the header: a simulation
    /// repaired nothing, so it leaves the last real run's counts alone.
    fn record_repair_run(&mut self) {
        if self.dry_run {
            self.repair.last_simulation = Some(self.repair.fixed_count);
        } else {
            self.repair.last_repair = Some((self.repair.fixed_count, self.repair.failed_count));
        }
    }

    fn process_bg_events(&mut self) {
        while let Ok(event) = self.bg_rx.try_recv() {
            match event {
                BackgroundEvent::CrashesFound { logs, events } => {
                    self.offer_crashes(&logs, &events, chrono::Utc::now());
                }
                BackgroundEvent::RestorePointsLoaded(points) => {
                    self.safety.restore_points_loading = false;
                    self.status_message = Some(if points.is_empty() {
                        "No Windows restore points found.".to_string()
                    } else {
                        format!("{} restore points loaded.", points.len())
                    });
                    self.safety.vss_restore_points = points;
                }
                BackgroundEvent::RollbackFinished { success, message } => {
                    self.safety.is_restoring = false;
                    self.status_message = Some(message.clone());
                    self.safety.audit_logger.log(
                        "RESTORE",
                        "reg_backup",
                        "Registry rollback",
                        if success { "SUCCESS" } else { "FAILED" },
                        &message,
                    );
                    self.safety.audit_entries = self.safety.audit_logger.recent_history();
                    self.catch_up_on_settings();
                    if self.quit_when_repairs_end && !self.is_mutating() {
                        self.should_quit = true;
                    }
                }
                BackgroundEvent::UpdateChecked(Some(info)) => {
                    // The check lands at an arbitrary point in the session, so it
                    // never raises the modal by itself. A confirmation dialog
                    // swallows every keystroke and maps `j`/Enter — this app's own
                    // list-navigation keys — onto "open a browser", which would
                    // fire whatever the user happened to press next. Park the
                    // notice and let them open it deliberately with [U].
                    self.status_message = Some(format!(
                        "Update available: v{} (current: v{}) - [U] for details",
                        info.latest_version.trim_start_matches(['v', 'V']),
                        info.current_version.trim_start_matches(['v', 'V'])
                    ));
                    self.available_update = Some(info);
                }
                BackgroundEvent::UpdateChecked(None) => {}
                BackgroundEvent::UpdateInstallStep(step) => {
                    // A step that arrives after the run finished would overwrite
                    // the outcome the user is reading.
                    if self.is_updating {
                        self.update.step = Some(step.clone());
                        self.status_message = Some(step);
                    }
                }
                BackgroundEvent::UpdateDownloaded { received, total } => {
                    // Like a late step: after the run it would bring back a
                    // bar for an update that is over.
                    if self.is_updating {
                        self.update.download = Some((received, total));
                    }
                }
                BackgroundEvent::UpdateInstallFinished {
                    version,
                    release_url,
                    result,
                } => {
                    self.is_updating = false;
                    self.update.step = None;
                    self.update.download = None;
                    let version = version.trim_start_matches(['v', 'V']).to_string();

                    match result {
                        Ok(installed) => {
                            self.safety.audit_logger.log(
                                "UPDATE",
                                "self_update",
                                &format!("Installed WinMedic v{}", version),
                                "SUCCESS",
                                &format!(
                                    "sha256={} | {} | replaced binary parked at {}",
                                    installed.sha256,
                                    installed.signature.summary(),
                                    installed.retired.display()
                                ),
                            );
                            self.available_update = None;
                            let installed_as = match installed.installed.file_name() {
                                Some(name) if installed.installed != installed.replaced => {
                                    format!(" as {}", name.to_string_lossy())
                                }
                                _ => String::new(),
                            };
                            // A run in flight keeps the window open until it
                            // ends; see `restart_into_update_when_idle`.
                            let restart = if self.quit_when_repairs_end {
                                "Closing WinMedic as requested."
                            } else if self.is_busy() {
                                "WinMedic restarts when the current run is finished."
                            } else {
                                "Restarting..."
                            };
                            let mut message = format!(
                                "WinMedic v{version} installed and SHA256-verified{installed_as}. {restart}"
                            );
                            if installed.installed != installed.replaced {
                                // The task and the Run entry still name the
                                // file that is now gone.
                                if let Err(e) = (self.system_actions.reconcile_background)(
                                    &self.config,
                                    &installed.installed,
                                ) {
                                    message.push_str(&format!(
                                        " The background scan still points at the old file: {e}"
                                    ));
                                }
                            }
                            self.status_message = Some(message);
                            if !self.quit_when_repairs_end {
                                self.update.restart_into = Some(installed.installed);
                            }
                        }
                        Err(err) => {
                            self.safety.audit_logger.log(
                                "UPDATE",
                                "self_update",
                                &format!("Did not install WinMedic v{}", version),
                                err.kind(),
                                &err.reason(),
                            );
                            self.fall_back_to_browser(&release_url, &err.reason());
                        }
                    }
                    self.safety.audit_entries = self.safety.audit_logger.recent_history();
                    if self.quit_when_repairs_end && !self.is_mutating() {
                        self.should_quit = true;
                    }
                }
                BackgroundEvent::HelperTaskSynced {
                    seq,
                    setting_id,
                    requested_enabled,
                    base_message,
                    result,
                } => {
                    self.finish_helper_task_sync(
                        seq,
                        setting_id,
                        requested_enabled,
                        base_message,
                        result,
                    );
                }
                BackgroundEvent::BackgroundReconciled(result) => {
                    self.finish_background_reconcile(result);
                }
                BackgroundEvent::ExternalScanChecked { stamp, state } => {
                    self.scan.external_poll_in_flight = false;
                    if self.is_busy() || self.pending_confirm.is_some() {
                        // Do not advance the stamp if we had a new state to take
                        // in, so it is re-checked once the modal/operation ends.
                        if state.is_none() {
                            self.scan.external_file_stamp = stamp;
                        }
                        continue;
                    }
                    self.scan.external_file_stamp = stamp;
                    if let Some(saved) = state
                        && self
                            .scan
                            .last_timestamp
                            .as_deref()
                            .is_none_or(|cur| saved.timestamp.as_str() > cur)
                    {
                        self.take_in_background_scan(saved);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;

#[cfg(test)]
mod regression_tests {
    use super::*;
    use crate::engine::issue::{RiskScore, Severity};
    use crate::modules::{ModuleProgress, Repaired};
    use tokio::sync::mpsc::channel;

    fn sample_issue(id: &str, module_id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            module_id,
            format!("Title for {id}"),
            "Category",
            severity,
            RiskScore::Low,
            "Description",
            "Details",
            "Fix",
            vec![],
        )
    }

    /// Regression test for Bug #15: late `ModuleProgressUpdate` events arriving
    /// after `ModuleFinished`, `ModuleFailed`, or `ScanCompleted` must never
    /// overwrite `percent` or revert `step`.
    #[tokio::test]
    async fn late_module_progress_update_does_not_overwrite_finished_or_failed_module() {
        let mut app = App::new();
        let (tx, rx) = channel::<ScanEvent>(32);
        app.scan.event_rx = Some(rx);
        app.scan.is_scanning = true;
        app.scan.started_at = Some(Instant::now());

        tx.send(ScanEvent::ModuleStarted("network".to_string()))
            .await
            .unwrap();
        tx.send(ScanEvent::ModuleFinished {
            module_id: "network".to_string(),
            issues: vec![],
            not_checked: vec![],
        })
        .await
        .unwrap();
        tx.send(ScanEvent::ModuleFailed {
            module_id: "event_log".to_string(),
            error: "access denied".to_string(),
        })
        .await
        .unwrap();
        // Simulate late buffered progress updates arriving after completion.
        tx.send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
            module_id: "network".to_string(),
            progress_percent: 45,
            current_step: "Stale DNS check...".to_string(),
            log_message: Some("late network log".to_string()),
        }))
        .await
        .unwrap();
        tx.send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
            module_id: "event_log".to_string(),
            progress_percent: 20,
            current_step: "Stale minidump check...".to_string(),
            log_message: None,
        }))
        .await
        .unwrap();
        app.process_background_events();

        let net = app
            .scan
            .module_progress_list
            .iter()
            .find(|m| m.id == "network")
            .unwrap();
        assert!(net.is_done);
        assert_eq!(net.percent, 100);
        assert_eq!(net.step, "Finished - nothing to report");

        let evt = app
            .scan
            .module_progress_list
            .iter()
            .find(|m| m.id == "event_log")
            .unwrap();
        assert!(evt.is_done);
        assert_eq!(evt.percent, 100);
        assert_eq!(evt.step, "Failed - access denied");

        // Even after ScanCompleted, a stray progress update must not move overall_progress.
        tx.send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        })
        .await
        .unwrap();
        tx.send(ScanEvent::ModuleProgressUpdate(ModuleProgress {
            module_id: "storage".to_string(),
            progress_percent: 10,
            current_step: "Stale post-scan step".to_string(),
            log_message: None,
        }))
        .await
        .unwrap();
        app.process_background_events();

        assert!(!app.scan.is_scanning);
        assert_eq!(app.scan.overall_progress, 100);
        let storage = app
            .scan
            .module_progress_list
            .iter()
            .find(|m| m.id == "storage")
            .unwrap();
        assert_ne!(storage.step, "Stale post-scan step");
    }

    /// Regression test for Bug #36 (partial VSS repair): when a VSS prerequisite
    /// repair succeeds before `RestorePointMissing`, `health_score` must be
    /// recalculated, `record_repair_run` must capture the partial run, and the
    /// status/log must not falsely claim "Nothing was repaired".
    #[tokio::test]
    async fn restore_point_missing_after_partial_vss_repair_updates_health_and_status() {
        let mut app = App::new();
        let (tx, rx) = channel::<RepairEvent>(32);
        app.repair.event_rx = Some(rx);
        app.repair.is_fixing = true;
        app.repair.fixed_count = 0;
        app.repair.failed_count = 0;

        let vss_issue = sample_issue("sys_vss_disabled", "system_integrity", Severity::Critical);
        let dns_issue = sample_issue("net_dns_failure", "network", Severity::Critical);
        app.issues = vec![vss_issue, dns_issue];
        let initial_health = DiagnosticEngine::calculate_health_score(&app.issues);
        app.scan.health_score = initial_health;

        // 1. Prerequisite VSS repair succeeds.
        tx.send(RepairEvent::FixStarted {
            issue_id: "sys_vss_disabled".to_string(),
            title: "VSS disabled".to_string(),
        })
        .await
        .unwrap();
        tx.send(RepairEvent::FixFinished {
            issue_id: "sys_vss_disabled".to_string(),
            result: Ok(Repaired::Changed("VSS service enabled.".to_string())),
        })
        .await
        .unwrap();

        // 2. Restore point creation then fails.
        tx.send(RepairEvent::RestorePointMissing {
            message: "System Protection is off".to_string(),
        })
        .await
        .unwrap();
        app.process_background_events();

        let expected_health = DiagnosticEngine::calculate_health_score(&app.issues);
        assert!(
            expected_health > initial_health,
            "fixing a critical VSS finding should raise health score ({initial_health} -> {expected_health})"
        );
        assert_eq!(app.scan.health_score, expected_health);
        assert_eq!(app.repair.last_repair, Some((1, 0)));
        assert!(!app.repair.is_fixing);
        assert!(app.repair.vss_failed);

        let status = app.status_message.as_deref().unwrap_or("");
        assert!(
            !status.contains("Nothing was repaired"),
            "status must reflect the completed prerequisite repair: {status}"
        );
        assert!(status.contains("1 prerequisite repair"), "{status}");
        assert!(
            app.repair
                .console_lines
                .iter()
                .any(|line| line.contains("Stopped after 1 prerequisite repair")),
            "console_lines: {:?}",
            app.repair.console_lines
        );
        assert!(
            !app.repair
                .console_lines
                .iter()
                .any(|line| line.contains("Nothing was repaired")),
            "console_lines must not falsely claim nothing was repaired: {:?}",
            app.repair.console_lines
        );
    }

    /// Regression test for Bug #36 (0-fixed path): when no prerequisite repair
    /// ran before `RestorePointMissing`, status/log keep "Nothing was repaired"
    /// and `last_repair` is not overwritten with `(0, 0)`.
    #[tokio::test]
    async fn restore_point_missing_with_zero_repairs_keeps_nothing_repaired_message() {
        let mut app = App::new();
        let (tx, rx) = channel::<RepairEvent>(32);
        app.repair.event_rx = Some(rx);
        app.repair.is_fixing = true;
        app.repair.fixed_count = 0;
        app.repair.failed_count = 0;
        app.repair.last_repair = None;

        app.issues = vec![sample_issue(
            "net_dns_failure",
            "network",
            Severity::Critical,
        )];
        app.scan.health_score = DiagnosticEngine::calculate_health_score(&app.issues);

        tx.send(RepairEvent::RestorePointMissing {
            message: "System Protection is off".to_string(),
        })
        .await
        .unwrap();
        app.process_background_events();

        assert_eq!(app.repair.last_repair, None);
        assert_eq!(
            app.scan.health_score,
            DiagnosticEngine::calculate_health_score(&app.issues)
        );
        let status = app.status_message.as_deref().unwrap_or("");
        assert!(status.contains("Nothing was repaired"), "{status}");
        assert!(
            app.repair
                .console_lines
                .iter()
                .any(|line| line.contains("[STOP] Nothing was repaired")),
            "console_lines: {:?}",
            app.repair.console_lines
        );
    }
}
