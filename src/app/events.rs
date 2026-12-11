//! Draining the scan, repair and background channels into application state.
//!
//! Called once per frame from the front end, out of `eframe::App::logic` —
//! which runs even while the window is hidden, so a scan does not appear to
//! stall when it is minimised. Everything here is non-blocking: `try_recv`
//! until empty, never awaiting, so a slow producer cannot stall rendering.

use super::archive::split as split_archived;
use super::state::{App, ModuleScanProgress, carry_over};
use super::{BackgroundEvent, ConfirmRequest, push_bounded_log};
use crate::engine::issue::Issue;
use crate::engine::runner::{DiagnosticEngine, RepairEvent, ScanEvent};
use crate::modules::ModuleStatus;
use crate::utils::progress::percent;
use std::time::Instant;
use tokio::sync::mpsc::error::TryRecvError;

impl App {
    pub fn process_background_events(&mut self) {
        self.process_scan_events();
        self.process_repair_events();
        self.process_bg_events();
        self.restart_into_update_when_idle();
    }

    fn module_progress_mut(&mut self, module_id: &str) -> Option<&mut ModuleScanProgress> {
        self.module_progress_list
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
            .module_progress_list
            .iter()
            .map(|m| m.weight as usize)
            .sum();
        let sum: usize = self
            .module_progress_list
            .iter()
            .map(|m| m.percent as usize * m.weight as usize)
            .sum();
        self.scan_overall_progress = (sum / total.max(1)) as u8;
    }

    fn process_scan_events(&mut self) {
        // Drained into a batch first so that handling an event can reach the
        // rest of `App` — holding the receiver borrowed across the match would
        // pin all of `self` for the duration.
        let mut batch = Vec::new();
        let mut disconnected = false;
        if let Some(ref mut rx) = self.scan_event_rx {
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
                        module.set_step("Starting up...");
                    }
                }
                ScanEvent::ModuleProgressUpdate(prog) => {
                    // A log-only event has no percentage or step of its own:
                    // applying its zero would reset the module's bar and blank
                    // the step it is on.
                    if !prog.is_log_only()
                        && let Some(module) = self.module_progress_mut(&prog.module_id)
                    {
                        module.percent = prog.progress_percent;
                        module.set_step(&prog.current_step);
                    }
                    if let Some(msg) = prog.log_message {
                        push_bounded_log(&mut self.scan_log_messages, msg);
                    }
                    self.recalculate_scan_progress();
                }
                ScanEvent::ModuleFinished {
                    module_id,
                    mut issues,
                    not_checked,
                } => {
                    self.not_checked
                        .extend(crate::modules::NotChecked::of(&module_id, &not_checked));
                    carry_over(&mut issues, &self.last_findings);
                    // A repair kept waiting since the scan started gives way
                    // to its fresh report, which carries the wait over.
                    let reported = |kept: &Issue| {
                        kept.module_id == module_id && issues.iter().any(|i| i.id == kept.id)
                    };
                    self.issues.retain(|kept| !reported(kept));
                    self.archived_issues.retain(|kept| !reported(kept));
                    let (issues, archived) = split_archived(issues, &self.config.archived_findings);
                    if let Some(module) = self.module_progress_mut(&module_id) {
                        module.percent = 100;
                        module.is_done = true;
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
                    self.archived_issues.extend(archived);
                    // Counting a repair that still waits for the restart, as
                    // the badge does when the scan is loaded again.
                    if let Some(pos) = self.module_statuses.iter().position(|m| m.0 == module_id) {
                        self.module_statuses[pos].3 = ModuleStatus::from_findings(
                            self.issues.iter().filter(|i| i.module_id == module_id),
                        );
                    }
                    self.recalculate_scan_progress();
                    push_bounded_log(
                        &mut self.scan_log_messages,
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
                        module.failure = Some(error.clone());
                        module.set_step(&format!("Failed - {}", error));
                    }
                    if let Some(pos) = self.module_statuses.iter().position(|m| m.0 == module_id) {
                        self.module_statuses[pos].3 = ModuleStatus::Failed(error.clone());
                    }
                    self.recalculate_scan_progress();
                    push_bounded_log(
                        &mut self.scan_log_messages,
                        format!("Error in module '{}': {}", module_id, error),
                    );
                }
                ScanEvent::ScanCancelled {
                    completed_modules,
                    total_modules,
                } => {
                    self.is_scanning = false;
                    scan_ended = Some(ScanEnd::Cancelled);
                    // Some checks never ran, so what the others found is no
                    // result: the last complete scan comes back.
                    if let Some(before) = self.before_scan.take() {
                        self.issues = before.issues;
                        self.archived_issues = before.archived_issues;
                        self.module_statuses = before.module_statuses;
                        self.not_checked = before.not_checked;
                        self.health_score = before.health_score;
                    }
                    for item in &mut self.module_statuses {
                        if item.3 == ModuleStatus::Scanning {
                            item.3 = ModuleStatus::Idle;
                        }
                    }
                    // Nothing is running any more, so nothing should still
                    // be animating a step it will never complete.
                    for module in &mut self.module_progress_list {
                        if !module.is_done {
                            module.is_done = true;
                            module.set_step("Cancelled");
                        }
                    }
                    let msg = format!(
                        "Scan cancelled after {} of {} checks. {}",
                        completed_modules,
                        total_modules,
                        if self.last_scan_timestamp.is_some() {
                            "The last complete scan is shown."
                        } else {
                            "Nothing was scanned to the end yet."
                        }
                    );
                    push_bounded_log(&mut self.scan_log_messages, format!("[STOP] {}", msg));
                    self.status_message = Some(msg);
                }
                // The engine counted the archived findings too.
                ScanEvent::ScanCompleted { .. } => {
                    self.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
                    self.scan_overall_progress = 100;
                    self.is_scanning = false;
                    scan_ended = Some(ScanEnd::Completed);
                    self.before_scan = None;
                    self.status_message = Some(format!(
                        "Scan finished: {} issues found (health: {}/100)",
                        self.issues.len(),
                        self.health_score
                    ));
                }
            }
        }
        if scan_ended.is_none() && disconnected {
            self.is_scanning = false;
            scan_ended = Some(ScanEnd::Aborted);
            if let Some(before) = self.before_scan.take() {
                self.issues = before.issues;
                self.archived_issues = before.archived_issues;
                self.module_statuses = before.module_statuses;
                self.not_checked = before.not_checked;
                self.health_score = before.health_score;
            }
            for item in &mut self.module_statuses {
                if item.3 == ModuleStatus::Scanning {
                    item.3 = ModuleStatus::Idle;
                }
            }
            for module in &mut self.module_progress_list {
                if !module.is_done {
                    module.is_done = true;
                    module.set_step("Stopped unexpectedly");
                }
            }
            let msg = "Diagnostic scan stopped unexpectedly.".to_string();
            push_bounded_log(&mut self.scan_log_messages, format!("[X] {}", msg));
            self.status_message = Some(msg);
        }
        if let Some(end) = scan_ended {
            // Only a scan that ran to its end is one: it gets a time and a
            // duration and is saved. A cancelled one leaves those of the
            // last complete scan, on screen and on disk.
            if end == ScanEnd::Completed {
                // Freeze the clock. Left running, "DIAGNOSTICS COMPLETE"
                // would go on counting up for as long as the app stayed open.
                self.scan_duration = self.scan_started_at.map(|start| start.elapsed());
                self.last_scan_timestamp =
                    Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
            }
            self.scan_started_at = None;
            self.last_findings.clear();
            self.scan_event_rx = None;
            self.cancel_token = None;
            self.audit_entries = self.audit_logger.recent_history();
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
        self.current_fix_title = title.to_string();
        self.repair_step_since = Some(Instant::now());
        self.repair_step_percent = None;
    }

    fn end_repair_step(&mut self) {
        self.repair_step_since = None;
        self.repair_step_percent = None;
    }

    /// DISM and SFC redraw their progress on one line, and so does the log:
    /// the step's newest percentage replaces the one before it rather than
    /// adding a line for every tenth of a percent.
    fn push_fix_output(&mut self, line: String) {
        if let Some(step_percent) = percent(&line) {
            let redraw = self.repair_step_percent.is_some()
                && self
                    .repair_console_lines
                    .back()
                    .is_some_and(|last| percent(last).is_some());
            self.repair_step_percent = Some(step_percent);
            if redraw && let Some(last) = self.repair_console_lines.back_mut() {
                *last = line;
                return;
            }
        }
        push_bounded_log(&mut self.repair_console_lines, line);
    }

    fn process_repair_events(&mut self) {
        let mut repair_ended = false;
        let mut repair_recorded = false;
        let mut disconnected = false;
        // Taken out while it drains, so that handling an event can reach the
        // rest of `App`; see `process_scan_events`.
        if let Some(mut rx) = self.repair_event_rx.take() {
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
                            &mut self.repair_console_lines,
                            format!(
                                "Simulating {} repair(s) - no restore point needed.",
                                issue_count
                            ),
                        );
                    }
                    RepairEvent::VssStarted => {
                        self.start_repair_step("Creating a restore point");
                        push_bounded_log(
                            &mut self.repair_console_lines,
                            "Creating a Windows System Restore point (VSS)...",
                        );
                    }
                    RepairEvent::VssCompleted {
                        success: _,
                        message,
                    } => {
                        push_bounded_log(
                            &mut self.repair_console_lines,
                            format!("VSS: {}", message),
                        );
                    }
                    RepairEvent::RestorePointMissing { message } => {
                        self.is_fixing = false;
                        repair_ended = true;
                        push_bounded_log(
                            &mut self.repair_console_lines,
                            format!("[STOP] Nothing was repaired: {message}"),
                        );
                        self.status_message = Some(
                            "Nothing was repaired: Windows created no restore point.".to_string(),
                        );
                        if !self.quit_when_repairs_end {
                            let req = ConfirmRequest::RepairWithoutRestorePoint { reason: message };
                            if self.pending_confirm.is_none() {
                                self.pending_confirm = Some(req);
                            } else {
                                self.deferred_confirm = Some(req);
                            }
                        }
                    }
                    RepairEvent::FixStarted { issue_id: _, title } => {
                        self.start_repair_step(&title);
                        push_bounded_log(
                            &mut self.repair_console_lines,
                            if self.dry_run {
                                format!("Simulating: {}", title)
                            } else {
                                format!("Repairing: {}", title)
                            },
                        );
                    }
                    RepairEvent::FixOutput { issue_id: _, line } => {
                        self.push_fix_output(line);
                    }
                    RepairEvent::FixFinished { issue_id, result } => {
                        self.end_repair_step();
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
                        // For the usage report: the check's word and a
                        // count, nothing of the finding itself.
                        if !self.dry_run
                            && let Some(check) = self
                                .issues
                                .iter()
                                .find(|i| i.id == issue_id)
                                .map(|i| i.module_id.clone())
                        {
                            let counts = self.repair_tally.entry(check).or_default();
                            match &result {
                                Ok(_) => counts.0 += 1,
                                Err(_) => counts.1 += 1,
                            }
                        }
                        match result {
                            Ok(repaired) => {
                                self.fixed_count += 1;
                                push_bounded_log(
                                    &mut self.repair_console_lines,
                                    format!("[OK] {}", repaired.message()),
                                );
                            }
                            Err(message) => {
                                self.failed_count += 1;
                                push_bounded_log(
                                    &mut self.repair_console_lines,
                                    format!("[X] Error: {}", message),
                                );
                            }
                        }
                    }
                    RepairEvent::RepairsCancelled {
                        fixed_count,
                        failed_count,
                        remaining,
                    } => {
                        self.is_fixing = false;
                        repair_ended = true;
                        self.fixed_count = fixed_count;
                        self.failed_count = failed_count;
                        self.record_repair_run();
                        self.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
                        let msg = format!(
                            "Repairs cancelled: {} done, {} failed, {} never attempted.",
                            fixed_count, failed_count, remaining
                        );
                        push_bounded_log(&mut self.repair_console_lines, format!("[STOP] {}", msg));
                        self.status_message = Some(msg);
                    }
                    RepairEvent::AllRepairsCompleted {
                        fixed_count,
                        failed_count,
                    } => {
                        self.is_fixing = false;
                        repair_ended = true;
                        self.fixed_count = fixed_count;
                        self.failed_count = failed_count;
                        self.record_repair_run();
                        self.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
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
            self.repair_event_rx = Some(rx);
        }
        if !repair_ended && disconnected {
            self.is_fixing = false;
            repair_ended = true;
            self.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
            let msg = "Repairs stopped unexpectedly.".to_string();
            push_bounded_log(&mut self.repair_console_lines, format!("[X] {}", msg));
            self.status_message = Some(msg);
        }
        if repair_recorded && !repair_ended {
            self.save_scan_state();
        }
        if repair_ended {
            self.current_fix_title.clear();
            self.end_repair_step();
            self.repair_event_rx = None;
            self.cancel_token = None;
            self.audit_entries = self.audit_logger.recent_history();
            self.backup_records = (self.system_actions.list_backups)();
            self.clamp_backup_selection();
            self.save_scan_state();
            if let Some(report) = self.repair_usage_report() {
                self.report_usage(report);
            }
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
            self.last_simulation = Some(self.fixed_count);
        } else {
            self.last_repair = Some((self.fixed_count, self.failed_count));
        }
    }

    fn process_bg_events(&mut self) {
        while let Ok(event) = self.bg_rx.try_recv() {
            match event {
                BackgroundEvent::CrashesFound { logs, events } => {
                    self.offer_crashes(&logs, &events, chrono::Utc::now());
                }
                BackgroundEvent::RestorePointsLoaded(points) => {
                    self.restore_points_loading = false;
                    self.status_message = Some(if points.is_empty() {
                        "No Windows restore points found.".to_string()
                    } else {
                        format!("{} restore points loaded.", points.len())
                    });
                    self.vss_restore_points = points;
                }
                BackgroundEvent::RollbackFinished { success, message } => {
                    self.is_restoring = false;
                    self.status_message = Some(message.clone());
                    self.audit_logger.log(
                        "RESTORE",
                        "reg_backup",
                        "Registry rollback",
                        if success { "SUCCESS" } else { "FAILED" },
                        &message,
                    );
                    self.audit_entries = self.audit_logger.recent_history();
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
                        self.update_step = Some(step.clone());
                        self.status_message = Some(step);
                    }
                }
                BackgroundEvent::UpdateDownloaded { received, total } => {
                    // Like a late step: after the run it would bring back a
                    // bar for an update that is over.
                    if self.is_updating {
                        self.update_download = Some((received, total));
                    }
                }
                BackgroundEvent::UpdateInstallFinished {
                    version,
                    release_url,
                    result,
                } => {
                    self.is_updating = false;
                    self.update_step = None;
                    self.update_download = None;
                    let version = version.trim_start_matches(['v', 'V']).to_string();

                    match result {
                        Ok(installed) => {
                            self.audit_logger.log(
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
                            let restart = if self.is_busy() {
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
                            self.restart_into = Some(installed.installed);
                        }
                        Err(err) => {
                            self.audit_logger.log(
                                "UPDATE",
                                "self_update",
                                &format!("Did not install WinMedic v{}", version),
                                err.kind(),
                                &err.reason(),
                            );
                            self.fall_back_to_browser(&release_url, &err.reason());
                        }
                    }
                    self.audit_entries = self.audit_logger.recent_history();
                    if self.quit_when_repairs_end && !self.is_mutating() {
                        self.should_quit = true;
                    }
                }
                BackgroundEvent::HelperTaskSynced {
                    setting_index,
                    requested_enabled,
                    base_message,
                    result,
                } => {
                    self.finish_helper_task_sync(
                        setting_index,
                        requested_enabled,
                        base_message,
                        result,
                    );
                }
                BackgroundEvent::BackgroundReconciled(result) => {
                    self.finish_background_reconcile(result);
                }
                BackgroundEvent::ExternalScanChecked { stamp, state } => {
                    self.external_scan_poll_in_flight = false;
                    if self.is_busy() || self.pending_confirm.is_some() {
                        // Do not advance the stamp if we had a new state to take
                        // in, so it is re-checked once the modal/operation ends.
                        if state.is_none() {
                            self.external_scan_file_stamp = stamp;
                        }
                        continue;
                    }
                    self.external_scan_file_stamp = stamp;
                    if let Some(saved) = state
                        && self
                            .last_scan_timestamp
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
mod tests {
    use super::*;
    use crate::app::ConfirmRequest;
    use crate::modules::{ModuleProgress, Repaired};
    use crate::safety::audit::AuditLogger;
    use crate::utils::debug_log::DebugTrace;
    use crate::utils::self_update::{InstalledUpdate, SignatureStatus, UpdateFailure};
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::sync::mpsc::channel;

    /// An app with a scan in flight, and the sender feeding it.
    fn scanning_app() -> (App, tokio::sync::mpsc::Sender<ScanEvent>) {
        let mut app = App::new();
        let (tx, rx) = channel::<ScanEvent>(64);
        app.scan_event_rx = Some(rx);
        app.is_scanning = true;
        app.scan_started_at = Some(std::time::Instant::now());
        (app, tx)
    }

    fn progress(module_id: &str, percent: u8, step: &str) -> ScanEvent {
        ScanEvent::ModuleProgressUpdate(ModuleProgress {
            module_id: module_id.to_string(),
            progress_percent: percent,
            current_step: step.to_string(),
            log_message: None,
        })
    }

    fn find<'a>(app: &'a App, id: &str) -> &'a ModuleScanProgress {
        app.module_progress_list
            .iter()
            .find(|m| m.id == id)
            .expect("module is registered")
    }

    /// A verbose trace line is only a log line: it must neither reset the bar
    /// of the module it came from nor restart the clock on the step it is on.
    #[tokio::test]
    async fn a_trace_line_leaves_the_bar_and_the_step_alone() {
        let (mut app, tx) = scanning_app();
        tx.send(progress(
            "storage",
            40,
            "Measuring junk & temp file size...",
        ))
        .await
        .unwrap();
        app.process_background_events();
        let since = find(&app, "storage").step_since;

        // The event the module's trace sink sends, as the scan receives it.
        let (trace_tx, mut trace_rx) = channel::<ModuleProgress>(8);
        DebugTrace::scan("storage", Some(trace_tx), true)
            .data("C:\\Windows\\Temp (directory)")
            .await;
        tx.send(ScanEvent::ModuleProgressUpdate(
            trace_rx.recv().await.unwrap(),
        ))
        .await
        .unwrap();
        app.process_background_events();

        let module = find(&app, "storage");
        assert_eq!(module.percent, 40);
        assert_eq!(module.step, "Measuring junk & temp file size...");
        assert_eq!(module.step_since, since, "and its clock keeps running");
        assert!(
            app.scan_log_messages
                .iter()
                .any(|line| line.ends_with("C:\\Windows\\Temp (directory)")),
            "the line still reaches the log: {:?}",
            app.scan_log_messages
        );
    }

    /// Every module keeps its own step, rather than all of them sharing one
    /// line that showed whichever module reported most recently.
    #[tokio::test]
    async fn each_module_reports_its_own_step() {
        let (mut app, tx) = scanning_app();

        tx.send(progress(
            "system_cleaner",
            10,
            "Analysing the WinSxS store...",
        ))
        .await
        .unwrap();
        tx.send(progress("network", 20, "Testing DNS name resolution..."))
            .await
            .unwrap();
        app.process_background_events();

        assert_eq!(
            find(&app, "system_cleaner").step,
            "Analysing the WinSxS store..."
        );
        assert_eq!(find(&app, "network").step, "Testing DNS name resolution...");
    }

    /// The clock on a step measures the step, not the last event to arrive.
    ///
    /// Modules re-send their current step as they emit log lines; restamping on
    /// every one of those would reset the timer of the very step slow enough to
    /// need it.
    #[tokio::test]
    async fn repeating_a_step_does_not_restart_its_clock() {
        let (mut app, tx) = scanning_app();

        tx.send(progress("system_cleaner", 10, "Analysing..."))
            .await
            .unwrap();
        app.process_background_events();
        let first = find(&app, "system_cleaner").step_since.expect("stamped");

        tx.send(progress("system_cleaner", 10, "Analysing..."))
            .await
            .unwrap();
        app.process_background_events();
        assert_eq!(find(&app, "system_cleaner").step_since, Some(first));

        tx.send(progress("system_cleaner", 22, "Checking the WUDO cache..."))
            .await
            .unwrap();
        app.process_background_events();
        assert!(
            find(&app, "system_cleaner").step_since > Some(first),
            "a genuinely new step does restart it"
        );
    }

    /// A module that gave up has stopped working and must stop looking busy.
    #[tokio::test]
    async fn a_failed_module_is_marked_finished() {
        let (mut app, tx) = scanning_app();

        tx.send(progress("event_log", 15, "Checking for BSOD minidumps..."))
            .await
            .unwrap();
        tx.send(ScanEvent::ModuleFailed {
            module_id: "event_log".to_string(),
            error: "access denied".to_string(),
        })
        .await
        .unwrap();
        app.process_background_events();

        let module = find(&app, "event_log");
        assert!(module.is_done, "it will not report again");
        assert_eq!(module.failure.as_deref(), Some("access denied"));
        assert_eq!(module.step_elapsed(), None, "and its clock has stopped");
    }

    /// The overall bar is the mean of the module bars, so it keeps moving even
    /// while one module sits on a slow external command. The cleaner, whose
    /// component store analysis is most of a scan, counts for more.
    #[tokio::test]
    async fn overall_progress_averages_the_modules_by_their_weight() {
        let (mut app, tx) = scanning_app();
        let weight = find(&app, "system_cleaner").weight as usize;
        assert!(weight > 1);
        assert_eq!(find(&app, "network").weight, 1);
        let total = app.module_progress_list.len() - 1 + weight;

        tx.send(progress("system_cleaner", 10, "Analysing..."))
            .await
            .unwrap();
        tx.send(progress("network", 80, "Checking Winsock..."))
            .await
            .unwrap();
        app.process_background_events();

        assert_eq!(
            app.scan_overall_progress as usize,
            (10 * weight + 80) / total
        );
    }

    /// With every other check through and the analysis halfway, the bar is
    /// not at 99%.
    #[tokio::test]
    async fn the_bar_still_has_room_while_only_the_cleaner_runs() {
        let (mut app, tx) = scanning_app();
        let ids: Vec<String> = app
            .module_progress_list
            .iter()
            .map(|m| m.id.clone())
            .collect();
        for id in ids.iter().filter(|id| *id != "system_cleaner") {
            tx.send(progress(id, 100, "Done")).await.unwrap();
        }
        tx.send(progress("system_cleaner", 50, "Analysing..."))
            .await
            .unwrap();
        app.process_background_events();

        assert!(
            (70..=80).contains(&app.scan_overall_progress),
            "{}",
            app.scan_overall_progress
        );
    }

    // ------------------------------------------------------ in-place updates

    /// An app whose audit log writes to a scratch directory instead of the
    /// developer's own `%APPDATA%\\WinMedic\\logs`.
    fn app_with_scratch_audit_log() -> (App, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "winmedic_events_audit_{}_{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut app = App::new();
        app.audit_logger = AuditLogger::with_dir_and_size(dir.clone(), 5 * 1024 * 1024);
        app.is_updating = true;
        (app, dir)
    }

    fn installed_update() -> InstalledUpdate {
        InstalledUpdate {
            installed: PathBuf::from(r"C:\Tools\winmedic.exe"),
            replaced: PathBuf::from(r"C:\Tools\winmedic.exe"),
            retired: PathBuf::from(r"C:\Tools\winmedic.exe.old-v0.2.0"),
            sha256: "a".repeat(64),
            signature: SignatureStatus::Unsigned,
        }
    }

    /// The process still running is the *old* build, so the new one is started
    /// and this one closes: after "Download and restart" the user is running
    /// the version they just installed.
    #[tokio::test]
    async fn an_installed_update_clears_the_notice_and_restarts_into_it() {
        static STARTED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

        let (mut app, dir) = app_with_scratch_audit_log();
        app.available_update = None;
        app.system_actions.start_installed_update = |exe| {
            *STARTED.lock().unwrap() = Some(exe.to_path_buf());
            Ok(())
        };

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed_update()),
            })
            .unwrap();
        app.process_background_events();

        assert!(!app.is_updating);
        assert!(app.available_update.is_none());
        let message = app.status_message.clone().unwrap();
        assert!(message.contains("v0.2.0"), "{}", message);
        assert!(message.contains("SHA256-verified"), "{}", message);
        assert_eq!(
            STARTED.lock().unwrap().as_deref(),
            Some(std::path::Path::new(r"C:\Tools\winmedic.exe"))
        );
        assert!(app.should_quit);

        // Replacing the binary is exactly the kind of change this tool records.
        let entry = app
            .audit_entries
            .iter()
            .find(|e| e.action_type == "UPDATE")
            .expect("the install was not written to the audit log");
        assert_eq!(entry.status, "SUCCESS");
        assert!(entry.details.contains(&"a".repeat(64)));

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file that took the new release's name says so, the task and the Run
    /// entry follow it, and the restart starts it under that name.
    #[tokio::test]
    async fn a_renamed_install_names_the_new_file_and_moves_the_background_entries() {
        static RETARGETED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
        static STARTED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

        let (mut app, dir) = app_with_scratch_audit_log();
        app.system_actions.reconcile_background = |_, exe| {
            *RETARGETED.lock().unwrap() = Some(exe.to_path_buf());
            Ok(())
        };
        app.system_actions.start_installed_update = |exe| {
            *STARTED.lock().unwrap() = Some(exe.to_path_buf());
            Ok(())
        };
        let mut installed = installed_update();
        installed.replaced = PathBuf::from(r"C:\Tools\winmedic-v0.1.0.exe");
        installed.installed = PathBuf::from(r"C:\Tools\winmedic-v0.2.0.exe");

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed),
            })
            .unwrap();
        app.process_background_events();

        let message = app.status_message.clone().unwrap();
        assert!(message.contains("as winmedic-v0.2.0.exe"), "{message}");
        assert_eq!(
            RETARGETED.lock().unwrap().as_deref(),
            Some(std::path::Path::new(r"C:\Tools\winmedic-v0.2.0.exe"))
        );
        assert_eq!(
            STARTED.lock().unwrap().as_deref(),
            Some(std::path::Path::new(r"C:\Tools\winmedic-v0.2.0.exe"))
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// Closing the window under a repair run would leave the repair half done,
    /// so the restart waits for the run to end.
    #[tokio::test]
    async fn a_run_in_flight_holds_the_restart_until_it_ends() {
        let (mut app, dir) = app_with_scratch_audit_log();
        app.is_fixing = true;

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed_update()),
            })
            .unwrap();
        app.process_background_events();

        assert!(!app.should_quit, "the restart cut the repair run short");
        let message = app.status_message.clone().unwrap();
        assert!(
            message.contains("when the current run is finished"),
            "{message}"
        );

        app.is_fixing = false;
        app.process_background_events();
        assert!(app.should_quit);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// An update that is installed but cannot be started leaves the window
    /// open and says how to get to the new version.
    #[tokio::test]
    async fn a_restart_that_cannot_start_the_update_stays_open_and_says_so() {
        let (mut app, dir) = app_with_scratch_audit_log();
        app.system_actions.start_installed_update = |_| Err("access denied".to_string());

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed_update()),
            })
            .unwrap();
        app.process_background_events();

        assert!(!app.should_quit);
        assert!(app.restart_into.is_none(), "it would retry every frame");
        let message = app.status_message.clone().unwrap();
        assert!(message.contains("access denied"), "{message}");
        assert!(message.contains("Restart WinMedic"), "{message}");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The issue's fourth prerequisite, as a test: any failure ends with the
    /// user in front of the manual download and told why.
    #[tokio::test]
    async fn a_failed_install_falls_back_to_the_release_page_with_the_reason() {
        let (mut app, dir) = app_with_scratch_audit_log();

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Err(UpdateFailure::Verification(
                    "SHA256 mismatch - the release publishes abc, the download hashes to def"
                        .to_string(),
                )),
            })
            .unwrap();
        app.process_background_events();

        assert!(!app.is_updating);
        let message = app.status_message.clone().unwrap();
        assert!(message.contains("SHA256 mismatch"), "{}", message);
        assert!(message.contains("release page"), "{}", message);

        let entry = app
            .audit_entries
            .iter()
            .find(|e| e.action_type == "UPDATE")
            .expect("the refusal was not written to the audit log");
        assert_eq!(entry.status, "VERIFICATION");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The banner's bar: the bytes that arrived against the size the release
    /// stated, and nothing to draw where the release states none.
    #[tokio::test]
    async fn a_running_update_knows_how_far_its_download_is() {
        let mut app = App::new();
        assert_eq!(app.update_download_fraction(), None);

        app.is_updating = true;
        assert_eq!(app.update_download_fraction(), None, "before any bytes");

        for (received, total, fraction) in [
            (0, 16_000_000, Some(0.0)),
            (4_000_000, 16_000_000, Some(0.25)),
            (16_000_000, 16_000_000, Some(1.0)),
            // More than stated is still no more than all of it.
            (17_000_000, 16_000_000, Some(1.0)),
            // A release that does not say: nothing to measure against.
            (4_000_000, 0, None),
        ] {
            app.bg_tx
                .send(BackgroundEvent::UpdateDownloaded { received, total })
                .unwrap();
            app.process_background_events();
            assert_eq!(app.update_download, Some((received, total)));
            assert_eq!(
                app.update_download_fraction(),
                fraction,
                "{received} of {total}"
            );
        }

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallStep(
                "Verifying the SHA256 checksum...".to_string(),
            ))
            .unwrap();
        app.process_background_events();
        assert_eq!(
            app.update_step.as_deref(),
            Some("Verifying the SHA256 checksum...")
        );
    }

    /// Progress that arrives after the run ended belongs to no update, and
    /// the next one starts from nothing.
    #[tokio::test]
    async fn an_update_that_ended_leaves_no_progress_behind() {
        let (mut app, dir) = app_with_scratch_audit_log();
        app.is_updating = true;
        app.update_step = Some("Installing the new binary...".to_string());
        app.update_download = Some((10, 10));

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed_update()),
            })
            .unwrap();
        app.bg_tx
            .send(BackgroundEvent::UpdateDownloaded {
                received: 5,
                total: 10,
            })
            .unwrap();
        app.process_background_events();

        assert_eq!(app.update_step, None);
        assert_eq!(app.update_download, None);
        assert_eq!(app.update_download_fraction(), None);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// A step queued just before the run ended must not overwrite the outcome
    /// the user is now reading.
    #[tokio::test]
    async fn a_late_progress_step_does_not_overwrite_the_outcome() {
        let (mut app, dir) = app_with_scratch_audit_log();

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallStep(
                "Verifying the SHA256 checksum...".to_string(),
            ))
            .unwrap();
        app.process_background_events();
        assert_eq!(
            app.status_message.as_deref(),
            Some("Verifying the SHA256 checksum...")
        );

        app.bg_tx
            .send(BackgroundEvent::UpdateInstallFinished {
                version: "v0.2.0".to_string(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
                    .to_string(),
                result: Ok(installed_update()),
            })
            .unwrap();
        app.bg_tx
            .send(BackgroundEvent::UpdateInstallStep(
                "Installing the new binary...".to_string(),
            ))
            .unwrap();
        app.process_background_events();

        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.contains("Restart")),
            "{:?}",
            app.status_message
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    /// "DIAGNOSTICS COMPLETE - 4:17 elapsed" has to stay at 4:17.
    #[tokio::test]
    async fn the_elapsed_clock_stops_when_the_scan_does() {
        let (mut app, tx) = scanning_app();
        app.scan_started_at = Some(std::time::Instant::now() - Duration::from_secs(90));

        tx.send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        })
        .await
        .unwrap();
        app.process_background_events();

        let frozen = app.scan_elapsed().expect("the run was timed");
        assert!(frozen >= Duration::from_secs(90));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(app.scan_elapsed(), Some(frozen), "and it stays put");
    }

    /// An app repairing `total` findings, and the sender feeding it.
    fn repairing_app(total: usize) -> (App, tokio::sync::mpsc::Sender<RepairEvent>) {
        let mut app = App::new();
        let (tx, rx) = channel::<RepairEvent>(64);
        app.repair_event_rx = Some(rx);
        app.is_fixing = true;
        app.total_to_fix = total;
        (app, tx)
    }

    /// #263. Verbose logging stands for everything the modules are built
    /// with: the registry backup, the service restarts, the thresholds.
    #[tokio::test]
    async fn a_setting_changed_during_a_run_reaches_the_engine_when_it_ends() {
        const VERBOSE_LOGGING: usize = 6;

        let (mut app, tx) = scanning_app();
        app.selected_setting_index = VERBOSE_LOGGING;
        app.toggle_current_setting();
        assert!(app.config.verbose_logging);
        assert!(
            !app.engine.verbose_logging,
            "the running scan keeps its engine"
        );
        tx.send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        })
        .await
        .unwrap();
        app.process_background_events();
        assert!(app.engine.verbose_logging, "after the scan");

        let (mut app, tx) = repairing_app(0);
        app.selected_setting_index = VERBOSE_LOGGING;
        app.toggle_current_setting();
        assert!(
            !app.engine.verbose_logging,
            "the running repair keeps its engine"
        );
        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 0,
            failed_count: 0,
        })
        .await
        .unwrap();
        app.process_background_events();
        assert!(app.engine.verbose_logging, "after the repairs");
    }

    /// #181: a simulation, finished or cancelled, records what it planned
    /// and leaves the last real run's counts alone.
    #[tokio::test]
    async fn a_simulation_leaves_the_last_real_runs_counts_alone() {
        let (mut app, tx) = repairing_app(3);
        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 2,
            failed_count: 1,
        })
        .await
        .unwrap();
        app.process_background_events();
        assert_eq!(app.last_repair, Some((2, 1)));
        assert_eq!(app.last_simulation, None);

        for (end, planned) in [
            (
                RepairEvent::AllRepairsCompleted {
                    fixed_count: 3,
                    failed_count: 0,
                },
                3,
            ),
            (
                RepairEvent::RepairsCancelled {
                    fixed_count: 1,
                    failed_count: 0,
                    remaining: 2,
                },
                1,
            ),
        ] {
            let (tx, rx) = channel::<RepairEvent>(4);
            app.repair_event_rx = Some(rx);
            app.is_fixing = true;
            app.dry_run = true;
            tx.send(end).await.unwrap();
            app.process_background_events();

            assert!(!app.is_fixing);
            assert_eq!(app.last_repair, Some((2, 1)));
            assert_eq!(app.last_simulation, Some(planned));
        }
    }

    /// A run that stopped for want of a restore point asks before it repairs
    /// without one; a yes repairs the same selection with none.
    #[tokio::test]
    async fn a_missing_restore_point_is_a_question_and_yes_repairs_without_one() {
        let (mut app, tx) = repairing_app(1);
        app.issues = vec![crate::engine::issue::Issue::new(
            "sys_dism_corrupt",
            "system_integrity",
            "Damaged component store",
            "System Integrity",
            crate::engine::issue::Severity::Critical,
            crate::engine::issue::RiskScore::Low,
            "Description",
            "Details",
            "Fix",
            vec![],
        )];
        tx.send(RepairEvent::RestorePointMissing {
            message: "Restore point failed: System Protection is off".to_string(),
        })
        .await
        .unwrap();

        app.process_background_events();

        assert!(!app.is_fixing, "the run has ended");
        assert!(!app.issues[0].is_fixed);
        let Some(ConfirmRequest::RepairWithoutRestorePoint { reason }) = &app.pending_confirm
        else {
            panic!("no question: {:?}", app.pending_confirm);
        };
        assert!(reason.contains("System Protection is off"));

        app.confirm_pending_action();
        assert!(app.is_fixing, "yes starts the repairs");
        assert!(
            app.repair_console_lines
                .iter()
                .any(|line| line.contains("without a restore point")),
            "and asks for no restore point: {:?}",
            app.repair_console_lines
        );
    }

    fn output(line: &str) -> RepairEvent {
        RepairEvent::FixOutput {
            issue_id: "sys_dism_corrupt".to_string(),
            line: line.to_string(),
        }
    }

    /// DISM's bar reaches the step, the progress bar and the log, where it
    /// takes one line however often it is redrawn.
    #[tokio::test]
    async fn a_step_follows_its_tools_percentage() {
        let (mut app, tx) = repairing_app(4);
        app.repair_console_lines.clear();
        tx.send(RepairEvent::FixStarted {
            issue_id: "sys_dism_corrupt".to_string(),
            title: "Windows component store is corrupted".to_string(),
        })
        .await
        .unwrap();
        for line in [
            "Image Version: 10.0.26200.9457",
            "[=   10.0%   ]",
            "[==  50.0%   ]",
        ] {
            tx.send(output(line)).await.unwrap();
        }
        app.process_background_events();

        assert_eq!(
            app.current_fix_title,
            "Windows component store is corrupted"
        );
        assert_eq!(app.repair_step_percent, Some(50.0));
        assert!(app.repair_step_elapsed().is_some());
        assert_eq!(app.repair_fraction(), 0.5 / 4.0);
        assert_eq!(
            Vec::from(app.repair_console_lines.clone()),
            [
                "Repairing: Windows component store is corrupted",
                "Image Version: 10.0.26200.9457",
                "[==  50.0%   ]",
            ]
        );

        tx.send(RepairEvent::FixFinished {
            issue_id: "sys_dism_corrupt".to_string(),
            result: Ok(Repaired::Changed("done".to_string())),
        })
        .await
        .unwrap();
        app.process_background_events();
        assert_eq!(app.repair_step_percent, None);
        assert_eq!(app.repair_step_elapsed(), None);
        assert_eq!(app.repair_fraction(), 1.0 / 4.0);
    }

    /// A real DISM run writes its bar as 118 lines; the log keeps one.
    #[tokio::test]
    async fn a_dism_bar_takes_one_line_of_the_log() {
        let captured: &[u8] =
            include_bytes!("../../tests/fixtures/console/dism_scanhealth_progress.bin");
        let mut decoder = crate::utils::decode::LineDecoder::new();
        let mut lines = decoder.push(captured);
        lines.extend(decoder.finish());

        let (mut app, tx) = repairing_app(1);
        app.repair_console_lines.clear();
        tx.send(RepairEvent::FixStarted {
            issue_id: "sys_dism_corrupt".to_string(),
            title: "Windows component store is corrupted".to_string(),
        })
        .await
        .unwrap();
        // Drained as it fills, the way the window does every frame: the
        // channel holds fewer lines than DISM writes.
        for line in lines {
            tx.send(output(&line)).await.unwrap();
            app.process_background_events();
        }

        assert_eq!(app.repair_step_percent, Some(100.0));
        let bars: Vec<&String> = app
            .repair_console_lines
            .iter()
            .filter(|l| l.contains('%'))
            .collect();
        assert_eq!(bars.len(), 1, "{:?}", app.repair_console_lines);
        assert!(bars[0].contains("100.0%"));
        assert!(
            app.repair_console_lines
                .contains(&"The component store is repairable.".to_string())
        );
    }

    /// The next step's first bar is a line of its own, not a redraw of the
    /// last step's.
    #[tokio::test]
    async fn a_new_step_starts_its_own_progress_line() {
        let (mut app, tx) = repairing_app(2);
        app.repair_console_lines.clear();
        for title in ["first", "second"] {
            tx.send(RepairEvent::FixStarted {
                issue_id: title.to_string(),
                title: title.to_string(),
            })
            .await
            .unwrap();
            tx.send(output("[==========100.0%==========]"))
                .await
                .unwrap();
        }
        app.process_background_events();

        let bars = app
            .repair_console_lines
            .iter()
            .filter(|l| l.contains("100.0%"))
            .count();
        assert_eq!(bars, 2);
    }

    /// The dirty bit as the storage module reports it: chkdsk now, the
    /// check itself at the next start.
    fn dirty_bit() -> Issue {
        Issue::new(
            "storage_dirty_bit",
            "storage",
            "File system inconsistency on system drive C: (dirty bit set)",
            "Storage & File System",
            crate::engine::issue::Severity::Critical,
            crate::engine::issue::RiskScore::Medium,
            "Description",
            "Details",
            "Fix",
            vec!["Run chkdsk C: /scan online".to_string()],
        )
        .with_requires_reboot(true)
    }

    /// A repair that ran and waits for the restart to finish.
    fn waiting(mut issue: Issue) -> Issue {
        issue.is_reboot_pending = true;
        issue.is_selected = false;
        issue
    }

    /// `app` scanning again, with no modules: the test feeds it what they
    /// report.
    fn scanning_again(mut app: App) -> (App, tokio::sync::mpsc::Sender<ScanEvent>) {
        // No modules: the scan must not check this machine.
        app.engine = std::sync::Arc::new(DiagnosticEngine::with_modules(Vec::new()));
        app.start_scan();
        assert!(app.is_scanning);
        let (tx, rx) = channel::<ScanEvent>(16);
        app.scan_event_rx = Some(rx);
        (app, tx)
    }

    async fn finish(
        app: &mut App,
        tx: &tokio::sync::mpsc::Sender<ScanEvent>,
        reports: Vec<(&str, Vec<Issue>)>,
    ) {
        for (module_id, issues) in reports {
            tx.send(ScanEvent::ModuleFinished {
                module_id: module_id.to_string(),
                issues,
                not_checked: Vec::new(),
            })
            .await
            .unwrap();
        }
        tx.send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 0,
        })
        .await
        .unwrap();
        app.process_background_events();
    }

    fn page_file_issue(id: &str) -> Issue {
        Issue::new(
            id,
            "page_file",
            "Page file disabled on every drive",
            "Page File & Memory",
            crate::engine::issue::Severity::Warning,
            crate::engine::issue::RiskScore::High,
            "Description",
            "Details",
            "Fix",
            vec!["Step 1".to_string()],
        )
    }

    /// End a repair run in which `first` was repaired and `second` failed.
    async fn repair_run(app: &mut App, first: &str, second: &str) {
        let (tx, rx) = channel::<RepairEvent>(10);
        app.repair_event_rx = Some(rx);
        app.is_fixing = true;
        app.repair_tally.clear();
        tx.send(RepairEvent::FixFinished {
            issue_id: first.to_string(),
            result: Ok(Repaired::Changed("Done.".to_string())),
        })
        .await
        .unwrap();
        tx.send(RepairEvent::FixFinished {
            issue_id: second.to_string(),
            result: Err("access denied".to_string()),
        })
        .await
        .unwrap();
        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 1,
            failed_count: 1,
        })
        .await
        .unwrap();
        app.process_background_events();
    }

    /// A scan and a repair run that ended are each reported once, as the
    /// check's word and counts. A simulation is no repair and reports none.
    #[tokio::test]
    async fn a_finished_scan_and_repair_run_are_reported_when_the_user_agreed() {
        let sent = |app: &mut App| -> serde_json::Value {
            serde_json::from_str(&app.last_usage_report.take().expect("a report")).unwrap()
        };
        let mut app = App::new();
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        app.config.share_usage_data = true;

        let (mut app, tx) = scanning_again(app);
        finish(
            &mut app,
            &tx,
            vec![(
                "page_file",
                vec![page_file_issue("one"), page_file_issue("two")],
            )],
        )
        .await;
        let scan = sent(&mut app);
        assert_eq!(scan[0]["eventName"], "scan");
        assert_eq!(scan[0]["props"]["findings"], 2);
        assert_eq!(scan[0]["props"]["found_page_file"], 2);

        repair_run(&mut app, "one", "two").await;
        let repair = sent(&mut app);
        assert_eq!(repair[0]["eventName"], "repair");
        assert_eq!(repair[0]["props"]["repaired"], 1);
        assert_eq!(repair[0]["props"]["failed"], 1);
        assert_eq!(repair[0]["props"]["repaired_page_file"], 1);
        assert_eq!(repair[0]["props"]["repair_failed_page_file"], 1);
        assert_eq!(repair[0]["sessionId"], scan[0]["sessionId"]);

        app.dry_run = true;
        repair_run(&mut app, "one", "two").await;
        assert_eq!(app.last_usage_report, None, "a simulation repaired nothing");
    }

    /// Without the yes, the same scan and the same repairs send nothing.
    #[tokio::test]
    async fn nothing_is_reported_for_a_user_who_did_not_agree() {
        let mut app = App::new();
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        let (mut app, tx) = scanning_again(app);
        finish(
            &mut app,
            &tx,
            vec![("page_file", vec![page_file_issue("one")])],
        )
        .await;
        repair_run(&mut app, "one", "missing").await;
        assert_eq!(app.last_usage_report, None);
    }

    /// #255: Q, or the close button, while repairs run. The window does not
    /// close under the repair: the run is cancelled, and it closes when the
    /// run has ended and its outcome is on record.
    #[tokio::test]
    async fn quitting_during_repairs_cancels_the_run_and_closes_once_it_has_ended() {
        let mut app = App::new();
        let (tx, rx) = channel::<RepairEvent>(8);
        app.repair_event_rx = Some(rx);
        app.is_fixing = true;
        let cancel = tokio_util::sync::CancellationToken::new();
        app.cancel_token = Some(cancel.clone());

        app.request_quit();
        assert!(cancel.is_cancelled(), "the run is told to stop");
        app.process_background_events();
        assert!(!app.should_quit, "not while the repair still runs");
        assert!(app.status_message.as_deref().unwrap().contains("closes"));

        tx.send(RepairEvent::RepairsCancelled {
            fixed_count: 1,
            failed_count: 0,
            remaining: 2,
        })
        .await
        .unwrap();
        app.process_background_events();
        assert!(!app.is_fixing);
        assert_eq!(app.last_repair, Some((1, 0)), "the run is on record");
        assert!(app.should_quit);
    }

    /// With no repair running there is nothing to wait for; a scan changes
    /// nothing and is left behind.
    #[test]
    fn quitting_closes_at_once_when_no_repair_runs() {
        let mut app = App::new();
        app.request_quit();
        assert!(app.should_quit);

        let mut app = App::new();
        app.is_scanning = true;
        app.request_quit();
        assert!(app.should_quit);
    }

    /// #249: "Scan again", then Cancel after one check that found nothing.
    /// The other checks never ran, so the finding of the last complete scan
    /// is back, with its score, badge and time; the page read "Your PC is
    /// in good shape", and that was saved over the last scan.
    #[tokio::test]
    async fn a_cancelled_scan_brings_the_last_complete_scan_back() {
        let scanned_at = "2026-11-01 10:00:00";
        let mut app = App::new();
        app.issues = vec![dirty_bit()];
        app.health_score = DiagnosticEngine::calculate_health_score(&app.issues);
        app.last_scan_timestamp = Some(scanned_at.to_string());
        app.scan_duration = Some(std::time::Duration::from_secs(42));
        let storage = app
            .module_statuses
            .iter()
            .position(|m| m.0 == "storage")
            .expect("the storage check");
        app.module_statuses[storage].3 = ModuleStatus::Critical(1);
        let health = app.health_score;
        assert!(health < 100);

        let last_time =
            crate::modules::NotChecked::of("storage", &["Not checked last time.".to_string()]);
        app.not_checked = last_time.clone();

        let (mut app, tx) = scanning_again(app);
        assert!(app.issues.is_empty(), "off the screen while the scan runs");
        assert!(
            app.not_checked.is_empty(),
            "and so is what it left unchecked"
        );
        tx.send(ScanEvent::ModuleFinished {
            module_id: "network".to_string(),
            issues: Vec::new(),
            not_checked: vec!["Not checked this time.".to_string()],
        })
        .await
        .unwrap();
        tx.send(ScanEvent::ScanCancelled {
            completed_modules: 1,
            total_modules: 14,
        })
        .await
        .unwrap();
        app.process_background_events();

        assert!(!app.is_scanning);
        let shown: Vec<&str> = app.issues.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(shown, [dirty_bit().id.as_str()]);
        assert_eq!(app.health_score, health);
        assert_eq!(app.module_statuses[storage].3, ModuleStatus::Critical(1));
        assert_eq!(app.not_checked, last_time);
        assert_eq!(app.last_scan_timestamp.as_deref(), Some(scanned_at));
        assert_eq!(app.scan_duration, Some(std::time::Duration::from_secs(42)));
        let message = app.status_message.clone().unwrap();
        assert!(
            message.contains("1 of 14") && message.contains("last complete scan"),
            "{message}"
        );
        // What would be saved is still that scan.
        let saved = app.scan_to_save().expect("a scan to save");
        assert_eq!(saved.timestamp, scanned_at);
        assert_eq!(saved.issues.len(), 1);
        assert_eq!(saved.not_checked, last_time);
    }

    /// What a check that finished left unchecked is kept for the window,
    /// and is no finding: the health stays what the findings make it.
    #[tokio::test]
    async fn what_a_finished_check_left_unchecked_is_kept_without_a_finding() {
        let (mut app, tx) = scanning_again(App::new());
        tx.send(ScanEvent::ModuleFinished {
            module_id: "system_cleaner".to_string(),
            issues: Vec::new(),
            not_checked: vec!["The component store was not checked.".to_string()],
        })
        .await
        .unwrap();
        tx.send(ScanEvent::ScanCompleted {
            total_issues: 0,
            health_score: 100,
        })
        .await
        .unwrap();
        app.process_background_events();

        assert_eq!(
            app.not_checked,
            crate::modules::NotChecked::of(
                "system_cleaner",
                &["The component store was not checked.".to_string()]
            )
        );
        assert!(app.issues.is_empty());
        assert_eq!(app.health_score, 100);
    }

    /// A first scan that is cancelled leaves no scan: no time, nothing to
    /// save, and no badge left spinning.
    #[tokio::test]
    async fn a_cancelled_first_scan_is_no_scan() {
        let (mut app, tx) = scanning_again(App::new());
        tx.send(ScanEvent::ScanCancelled {
            completed_modules: 0,
            total_modules: 14,
        })
        .await
        .unwrap();
        app.process_background_events();

        assert!(!app.is_scanning);
        assert_eq!(app.last_scan_timestamp, None);
        assert!(app.scan_to_save().is_none());
        assert!(
            app.module_statuses
                .iter()
                .all(|m| m.3 != ModuleStatus::Scanning)
        );
    }

    /// #158: the dirty bit stays set until Windows checks the drive at the
    /// next start, so a scan before the restart reports it again. It waited
    /// for the restart and still does; ticked again, the next repair run
    /// would schedule chkdsk once more.
    #[tokio::test]
    async fn a_scan_before_the_restart_keeps_the_repair_waiting_for_it() {
        let mut app = App::new();
        app.issues = vec![waiting(dirty_bit())];
        let (mut app, tx) = scanning_again(app);
        assert_eq!(app.repairs_waiting_for_restart(), 1, "while the scan runs");

        finish(&mut app, &tx, vec![("storage", vec![dirty_bit()])]).await;

        assert_eq!(app.issues.len(), 1, "{:?}", app.issues);
        assert_eq!(app.repairs_waiting_for_restart(), 1);
        let issue = &app.issues[0];
        assert!(issue.is_reboot_pending && !issue.is_selected && !issue.will_repair());
        let storage = app.module_statuses.iter().find(|m| m.0 == "storage");
        assert_eq!(storage.map(|m| &m.3), Some(&ModuleStatus::Critical(1)));
    }

    /// The page file reads as repaired the moment it is set, so the scan
    /// before the restart no longer reports it - shown or archived, it still
    /// waits for the restart. Windows' own pending restart is the scan's to
    /// report.
    #[tokio::test]
    async fn a_repair_the_new_scan_no_longer_reports_still_waits_for_the_restart() {
        let page_file = waiting(
            Issue::new(
                "pagefile_disabled",
                "page_file",
                "Page file disabled on every drive",
                "Page File & Memory",
                crate::engine::issue::Severity::Warning,
                crate::engine::issue::RiskScore::High,
                "Description",
                "Details",
                "Fix",
                vec![],
            )
            .with_requires_reboot(true),
        );
        let mut archived = waiting(dirty_bit());
        archived.id = "winsock_reset".to_string();
        archived.module_id = "network".to_string();
        let windows =
            crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");
        let mut app = App::new();
        app.issues = vec![page_file, waiting(windows)];
        app.archived_issues = vec![archived];
        let (mut app, tx) = scanning_again(app);

        finish(
            &mut app,
            &tx,
            vec![
                ("page_file", Vec::new()),
                ("network", Vec::new()),
                ("windows_updates", Vec::new()),
            ],
        )
        .await;

        let ids = |issues: &[Issue]| issues.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&app.issues), ["pagefile_disabled"]);
        assert_eq!(ids(&app.archived_issues), ["winsock_reset"]);
        assert!(app.issues[0].is_reboot_pending && app.archived_issues[0].is_reboot_pending);
        assert_eq!(app.repairs_waiting_for_restart(), 1);
        let page_file = app.module_statuses.iter().find(|m| m.0 == "page_file");
        assert_eq!(page_file.map(|m| &m.3), Some(&ModuleStatus::Warning(1)));
    }

    /// What the user unticked stays unticked, and a repair that failed keeps
    /// its reason, as with a background scan.
    #[tokio::test]
    async fn a_new_scan_keeps_what_was_unticked_and_why_a_repair_failed() {
        let mut unticked = dirty_bit();
        unticked.requires_reboot = false;
        unticked.is_selected = false;
        let mut failed = dirty_bit();
        failed.id = "storage_temp".to_string();
        failed.requires_reboot = false;
        failed.is_selected = true;
        failed.fix_error = Some("access denied".to_string());
        let mut app = App::new();
        app.issues = vec![unticked, failed];
        let (mut app, tx) = scanning_again(app);
        let mut fresh_unticked = dirty_bit();
        fresh_unticked.requires_reboot = false;
        fresh_unticked.is_selected = true;
        let mut fresh_failed = dirty_bit();
        fresh_failed.id = "storage_temp".to_string();
        fresh_failed.requires_reboot = false;
        fresh_failed.is_selected = true;

        finish(
            &mut app,
            &tx,
            vec![("storage", vec![fresh_unticked, fresh_failed])],
        )
        .await;

        assert!(!app.issues[0].is_selected);
        assert!(app.issues[1].is_selected);
        assert_eq!(app.issues[1].fix_error.as_deref(), Some("access denied"));
    }

    #[tokio::test]
    async fn repairs_requiring_reboot_leave_the_restart_to_the_user() {
        let mut app = App::new();
        app.issues.clear();
        let issue = crate::engine::issue::Issue::new(
            "pagefile_disabled",
            "page_file",
            "Page file disabled on every drive",
            "Page File & Memory",
            crate::engine::issue::Severity::Warning,
            crate::engine::issue::RiskScore::High,
            "Description",
            "Details",
            "Fix",
            vec!["Step 1".to_string()],
        )
        .with_requires_reboot(true);

        app.issues.push(issue);
        let (tx, rx) = channel::<RepairEvent>(10);
        app.repair_event_rx = Some(rx);
        app.is_fixing = true;

        tx.send(RepairEvent::FixFinished {
            issue_id: "pagefile_disabled".to_string(),
            result: Ok(Repaired::Changed(
                "Takes effect after a restart.".to_string(),
            )),
        })
        .await
        .unwrap();

        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 1,
            failed_count: 0,
        })
        .await
        .unwrap();

        app.process_background_events();

        assert!(!app.is_fixing);
        assert!(app.issues[0].is_reboot_pending);
        assert!(!app.issues[0].is_fixed);
        assert_eq!(app.repairs_waiting_for_restart(), 1);
        assert!(
            !matches!(
                app.pending_confirm,
                Some(ConfirmRequest::RestartRequired { .. })
            ),
            "the banner offers the restart; a dialog would take the next key as a yes: {:?}",
            app.pending_confirm
        );
    }

    /// A cleanup that found nothing to remove reaches the window as done, not
    /// as failed (#228): no failure to count, and the log says why.
    #[tokio::test]
    async fn a_cleanup_with_nothing_to_remove_is_no_failed_repair() {
        let mut app = App::new();
        app.issues = vec![Issue::new(
            "sys_clean_winsxs",
            "system_cleaner",
            "WinSxS component store cleanup recommended (2 reclaimable packages)",
            "System & Cache Cleaner",
            crate::engine::issue::Severity::Warning,
            crate::engine::issue::RiskScore::Medium,
            "Description",
            "Details",
            "Fix",
            vec![],
        )];
        let (tx, rx) = channel::<RepairEvent>(10);
        app.repair_event_rx = Some(rx);
        app.is_fixing = true;
        let why = "DISM still reports 2 reclaimable package(s).";

        tx.send(RepairEvent::FixFinished {
            issue_id: "sys_clean_winsxs".to_string(),
            result: Ok(Repaired::NothingToRemove(why.to_string())),
        })
        .await
        .unwrap();
        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 1,
            failed_count: 0,
        })
        .await
        .unwrap();
        app.process_background_events();

        assert!(app.issues[0].is_fixed);
        assert_eq!(app.issues[0].nothing_to_remove.as_deref(), Some(why));
        assert_eq!(app.issues[0].fix_error, None);
        assert_eq!(app.last_repair, Some((1, 0)));
        assert!(
            app.repair_console_lines
                .contains(&format!("[OK] Nothing to remove: {why}")),
            "{:?}",
            app.repair_console_lines
        );
    }
}
