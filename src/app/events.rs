//! Non-blocking drain of scan, repair, and background channels into [`App`].

use super::archive::split as split_archived;
use super::state::{AI_COPIED_FEEDBACK_DURATION, App, ModuleScanProgress, carry_over};
use super::{BackgroundEvent, ConfirmRequest, ManualUpdateStatus, push_bounded_log};
use crate::engine::issue::Issue;
use crate::engine::runner::{
    IssueRepairDisposition, RepairEvent, RepairRunOutcome, RepairTermination, ScanEvent,
};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot};
use crate::modules::ModuleStatus;
use crate::utils::progress::percent;
use crate::utils::updater::UpdateCheckOutcome;
use std::time::Instant;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::oneshot::error::TryRecvError as OneshotTryRecvError;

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
    }

    fn module_progress_mut(&mut self, module_id: &str) -> Option<&mut ModuleScanProgress> {
        self.scan
            .module_progress_list
            .iter_mut()
            .find(|m| m.id == module_id)
    }

    fn recalculate_scan_progress(&mut self) {
        let (sum, total) =
            self.scan
                .module_progress_list
                .iter()
                .fold((0usize, 0usize), |(s, t), m| {
                    let w = m.weight as usize;
                    (s + m.percent as usize * w, t + w)
                });
        self.scan.overall_progress = (sum / total.max(1)) as u8;
    }

    fn mark_module_done(
        &mut self,
        module_id: &str,
        failure: Option<String>,
        step: &str,
        status: ModuleStatus,
    ) {
        if let Some(m) = self.module_progress_mut(module_id) {
            m.percent = 100;
            m.is_done = true;
            m.duration = m.started_at.map(|s| s.elapsed());
            m.failure = failure;
            m.set_step(step);
        }
        if let Some(row) = self.module_statuses.iter_mut().find(|r| r.0 == module_id) {
            row.3 = status;
        }
        self.recalculate_scan_progress();
    }

    fn restore_or_abort_scan(&mut self, unfinished_step: &str) {
        self.scan.is_scanning = false;
        if let Some(before) = self.scan.before_scan.take() {
            self.issues = before.issues;
            self.scan.archived_issues = before.archived_issues;
            self.module_statuses = before.module_statuses;
            self.scan.module_progress_list = before.module_progress_list;
            self.scan.not_checked = before.not_checked;
            self.scan.last_diff = before.last_diff;
            self.repair.last_repair = before.last_repair;
            self.repair.last_simulation = before.last_simulation;
        } else {
            for m in &mut self.scan.module_progress_list {
                if !m.is_done {
                    m.is_done = true;
                    m.set_step(unfinished_step);
                }
            }
        }
        for row in &mut self.module_statuses {
            if row.3 == ModuleStatus::Scanning {
                row.3 = ModuleStatus::Idle;
            }
        }
    }

    fn process_scan_events(&mut self) {
        let mut batch = Vec::new();
        let mut disconnected = false;
        if let Some(mut rx) = self.scan.event_rx.take() {
            loop {
                match rx.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if !disconnected {
                self.scan.event_rx = Some(rx);
            }
        }

        let mut completed = false;
        let mut ended = false;
        for event in batch {
            match event {
                ScanEvent::ModuleStarted(id) => {
                    if let Some(m) = self.module_progress_mut(&id) {
                        m.started_at = Some(Instant::now());
                        m.duration = None;
                        m.set_step("Starting up...");
                    }
                }
                ScanEvent::ModuleProgressUpdate(prog) => {
                    // Ignore log-only or late updates after a module finished or scan ended.
                    if self.scan.is_scanning
                        && !prog.is_log_only()
                        && let Some(m) = self.module_progress_mut(&prog.module_id)
                        && !m.is_done
                    {
                        m.percent = prog.progress_percent;
                        m.set_step(&prog.current_step);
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
                    let reported = |kept: &Issue| {
                        kept.module_id == module_id && issues.iter().any(|i| i.id == kept.id)
                    };
                    self.issues.retain(|k| !reported(k));
                    self.scan.archived_issues.retain(|k| !reported(k));
                    let (shown, archived) = split_archived(issues, &self.config.archived_findings);
                    let step = format!(
                        "Finished - {}",
                        match shown.len() {
                            0 => "nothing to report".to_string(),
                            1 => "1 finding".to_string(),
                            n => format!("{n} findings"),
                        }
                    );
                    self.issues.extend(shown);
                    self.scan.archived_issues.extend(archived);
                    let status = ModuleStatus::from_findings(
                        self.issues.iter().filter(|i| i.module_id == module_id),
                    );
                    self.mark_module_done(&module_id, None, &step, status);
                    push_bounded_log(
                        &mut self.scan.log_messages,
                        format!("Module '{module_id}' finished."),
                    );
                }
                ScanEvent::ModuleFailed { module_id, error } => {
                    let step = format!("Failed - {error}");
                    self.mark_module_done(
                        &module_id,
                        Some(error.clone()),
                        &step,
                        ModuleStatus::Failed(error.clone()),
                    );
                    push_bounded_log(
                        &mut self.scan.log_messages,
                        format!("Error in module '{module_id}': {error}"),
                    );
                }
                ScanEvent::ScanCancelled {
                    completed_modules,
                    total_modules,
                } => {
                    ended = true;
                    self.restore_or_abort_scan("Cancelled");
                    let tail = if self.scan.last_timestamp.is_some() {
                        "The last complete scan is shown."
                    } else {
                        "Nothing was scanned to the end yet."
                    };
                    let msg = format!(
                        "Scan cancelled after {completed_modules} of {total_modules} checks. {tail}"
                    );
                    push_bounded_log(&mut self.scan.log_messages, format!("[STOP] {msg}"));
                    self.status_message = Some(msg);
                }
                ScanEvent::ScanCompleted { .. } => {
                    self.scan.overall_progress = 100;
                    self.scan.is_scanning = false;
                    self.scan.before_scan = None;
                    completed = true;
                    ended = true;
                    let failed = self
                        .module_statuses
                        .iter()
                        .filter(|(.., s)| matches!(s, ModuleStatus::Failed(_)))
                        .count();
                    let gap = match failed {
                        0 => String::new(),
                        1 => ", 1 check could not run".to_string(),
                        n => format!(", {n} checks could not run"),
                    };
                    self.status_message = Some(format!(
                        "Scan finished: health {} / 100{gap}",
                        self.health_score()
                    ));
                }
            }
        }
        if !ended && disconnected {
            ended = true;
            self.restore_or_abort_scan("Stopped unexpectedly");
            let msg = "Diagnostic scan stopped unexpectedly.".to_string();
            push_bounded_log(&mut self.scan.log_messages, format!("[X] {msg}"));
            self.status_message = Some(msg);
        }
        if ended {
            self.clamp_filtered_selection();
            if completed {
                self.scan.duration = self.scan.started_at.map(|s| s.elapsed());
                let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                self.scan.last_timestamp = Some(ts.clone());
                let snap = ScanSnapshot::from_issues_at(&self.issues, self.health_score(), ts);
                self.scan.last_diff = self
                    .scan
                    .snapshot_store
                    .load()
                    .map(|prev| ScanDiff::compute(&prev, &snap));
                let any_failed = self
                    .module_statuses
                    .iter()
                    .any(|(.., s)| matches!(s, ModuleStatus::Failed(_)));
                if !any_failed {
                    let _ = self
                        .scan
                        .snapshot_store
                        .save(&snap.with_previous_diff(self.scan.last_diff.clone()));
                }
            }
            self.scan.started_at = None;
            self.scan.last_findings.clear();
            self.scan.event_rx = None;
            self.cancel_token = None;
            self.safety.audit_entries = self.safety.audit_logger.recent_history();
            if completed {
                self.save_scan_state();
                let report = self.scan_usage_report();
                self.report_usage(report);
            }
            self.catch_up_on_settings();
        }
    }

    fn start_repair_step(&mut self, title: &str) {
        self.repair.current_fix_title = title.to_string();
        self.repair.step_since = Some(Instant::now());
        self.repair.step_percent = None;
    }

    // Replace consecutive progress-percentage lines in-place to match DISM/SFC output.
    fn push_fix_output(&mut self, line: String) {
        if let Some(p) = percent(&line) {
            let redraw = self.repair.step_percent.is_some()
                && self
                    .repair
                    .console_lines
                    .back()
                    .is_some_and(|last| percent(last).is_some());
            self.repair.step_percent = Some(p);
            if redraw && let Some(last) = self.repair.console_lines.back_mut() {
                *last = line;
                return;
            }
        }
        push_bounded_log(&mut self.repair.console_lines, line);
    }

    fn drain_repair_progress_events(&mut self) -> bool {
        let mut disconnected = false;
        if let Some(mut rx) = self.repair.event_rx.take() {
            loop {
                let event = match rx.try_recv() {
                    Ok(ev) => ev,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                };
                match event {
                    RepairEvent::DryRunStarted { issue_count } => push_bounded_log(
                        &mut self.repair.console_lines,
                        format!("Simulating {issue_count} repair(s) - no restore point needed."),
                    ),
                    RepairEvent::VssStarted => {
                        self.start_repair_step("Creating a restore point");
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            "Creating a Windows System Restore point (VSS)...",
                        );
                    }
                    RepairEvent::VssCompleted { message, .. } => {
                        push_bounded_log(&mut self.repair.console_lines, format!("VSS: {message}"));
                    }
                    RepairEvent::FixStarted { title, .. } => {
                        self.start_repair_step(&title);
                        let verb = if self.dry_run {
                            "Simulating"
                        } else {
                            "Repairing"
                        };
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            format!("{verb}: {title}"),
                        );
                    }
                    RepairEvent::FixStep { step, .. } => {
                        if self.repair.current_fix_title != step {
                            self.start_repair_step(&step);
                        }
                    }
                    RepairEvent::FixOutput { line, .. } => self.push_fix_output(line),
                    RepairEvent::FixFinished { issue_id, result } => {
                        self.repair.step_since = None;
                        self.repair.step_percent = None;
                        // Persist each completed repair immediately so a crash never loses it.
                        if !self.dry_run
                            && let Some(issue) = self.issues.iter_mut().find(|i| i.id == issue_id)
                        {
                            issue.record_repair(&result);
                            self.save_scan_state();
                        }
                        match result {
                            Ok(repaired) => {
                                self.repair.fixed_count += 1;
                                push_bounded_log(
                                    &mut self.repair.console_lines,
                                    format!("[OK] {}", repaired.message()),
                                );
                            }
                            Err(msg) => {
                                self.repair.failed_count += 1;
                                push_bounded_log(
                                    &mut self.repair.console_lines,
                                    format!("[X] Error: {msg}"),
                                );
                            }
                        }
                    }
                    RepairEvent::FixCancelled { .. } => {
                        self.repair.step_since = None;
                        self.repair.step_percent = None;
                        push_bounded_log(
                            &mut self.repair.console_lines,
                            "[STOP] Repair cancelled by the user.",
                        );
                    }
                    RepairEvent::RestorePointMissing { .. }
                    | RepairEvent::RepairsCancelled { .. }
                    | RepairEvent::AllRepairsCompleted { .. } => {}
                }
            }
            if !disconnected {
                self.repair.event_rx = Some(rx);
            }
        }
        disconnected
    }

    fn process_repair_events(&mut self) {
        let progress_disconnected = self.drain_repair_progress_events();
        let outcome = if let Some(mut rx) = self.repair.outcome_rx.take() {
            match rx.try_recv() {
                Ok(out) => Some(Ok(out)),
                Err(OneshotTryRecvError::Closed) => Some(Err(())),
                Err(OneshotTryRecvError::Empty) => {
                    self.repair.outcome_rx = Some(rx);
                    None
                }
            }
        } else if progress_disconnected && self.repair.is_fixing {
            Some(Err(()))
        } else {
            None
        };

        let Some(outcome) = outcome else { return };
        match outcome {
            Ok(out) => {
                // Drain remaining log lines that happened-before `outcome_tx.send`.
                let _ = self.drain_repair_progress_events();
                self.repair.is_fixing = false;
                out.apply_to_issues(&mut self.issues);
                self.record_repair_telemetry(&out);
                self.apply_repair_termination(&out);
                self.finish_repair_session(!out.dry_run && self.repair.fixed_count > 0);
            }
            Err(()) => {
                self.repair.is_fixing = false;
                let msg = "Repairs stopped unexpectedly.".to_string();
                push_bounded_log(&mut self.repair.console_lines, format!("[X] {msg}"));
                self.status_message = Some(msg);
                self.finish_repair_session(!self.dry_run && self.repair.fixed_count > 0);
            }
        }
    }

    fn record_repair_telemetry(&mut self, outcome: &RepairRunOutcome) {
        self.repair.vss_seconds = outcome.vss.elapsed.map(|d| d.as_secs());
        self.repair.vss_failed = outcome.vss.missing_aborted;
        self.repair.tally.clear();
        self.repair.slowest = None;
        self.repair.last_failed = None;
        self.repair.cancelled_fix = None;
        if outcome.dry_run {
            return;
        }
        for item in &outcome.issues {
            let fix = self
                .issues
                .iter()
                .find(|i| i.id == item.issue_id)
                .map_or_else(
                    || crate::utils::usage_data::fix_kind(&item.issue_id).to_string(),
                    |i| i.effective_fix_kind().to_string(),
                );
            if let Some(secs) = item.elapsed.map(|d| d.as_secs())
                && self
                    .repair
                    .slowest
                    .as_ref()
                    .is_none_or(|(_, _, p)| secs >= *p)
            {
                self.repair.slowest = Some((item.module_id.clone(), fix.clone(), secs));
            }
            match &item.disposition {
                IssueRepairDisposition::Fixed { .. }
                | IssueRepairDisposition::NothingToRemove { .. }
                | IssueRepairDisposition::RebootPending { .. } => {
                    self.repair
                        .tally
                        .entry(item.module_id.clone())
                        .or_default()
                        .repaired += 1;
                }
                IssueRepairDisposition::Failed { error } => {
                    self.repair
                        .tally
                        .entry(item.module_id.clone())
                        .or_default()
                        .failed += 1;
                    self.repair.last_failed = Some((
                        fix.clone(),
                        crate::utils::usage_data::failure_reason_kind(error),
                    ));
                }
                IssueRepairDisposition::Cancelled {
                    was_started: true, ..
                } => {
                    self.repair
                        .tally
                        .entry(item.module_id.clone())
                        .or_default()
                        .cancelled += 1;
                    self.repair.cancelled_fix = Some(fix);
                }
                IssueRepairDisposition::Cancelled {
                    was_started: false, ..
                }
                | IssueRepairDisposition::SkippedVssMissing { .. }
                | IssueRepairDisposition::Simulated { .. } => {}
            }
        }
    }

    fn apply_repair_termination(&mut self, outcome: &RepairRunOutcome) {
        self.repair.fixed_count = outcome.fixed_count;
        self.repair.failed_count = if outcome.termination == RepairTermination::RestorePointMissing
        {
            outcome.attempted_failed_count()
        } else {
            outcome.failed_count
        };
        let should_record = outcome.termination != RepairTermination::RestorePointMissing
            || self.repair.fixed_count > 0
            || self.repair.failed_count > 0;
        if should_record {
            if outcome.dry_run {
                self.repair.last_simulation = Some(self.repair.fixed_count);
            } else {
                self.repair.last_repair = Some((self.repair.fixed_count, self.repair.failed_count));
            }
        }

        match outcome.termination {
            RepairTermination::RestorePointMissing => {
                let message = outcome.vss.message.clone().unwrap_or_default();
                let fixed = self.repair.fixed_count;
                if fixed > 0 {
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
                    self.status_message =
                        Some("Nothing was repaired: Windows created no restore point.".to_string());
                }
                if !self.quit_when_repairs_end {
                    self.open_or_defer_confirm(ConfirmRequest::RepairWithoutRestorePoint {
                        reason: message,
                    });
                }
            }
            RepairTermination::Cancelled { remaining } => {
                self.repair.remaining_on_cancel = remaining as u64;
                let msg = format!(
                    "Repairs cancelled: {} done, {} failed, {remaining} never attempted.",
                    outcome.fixed_count, outcome.failed_count
                );
                push_bounded_log(&mut self.repair.console_lines, format!("[STOP] {msg}"));
                self.status_message = Some(msg);
            }
            RepairTermination::Completed => {
                self.status_message = Some(if outcome.dry_run {
                    format!(
                        "Simulation finished: {} repair(s) planned, nothing changed.",
                        outcome.fixed_count
                    )
                } else {
                    format!(
                        "Repairs finished: {} fixed, {} failed",
                        outcome.fixed_count, outcome.failed_count
                    )
                });
            }
        }
    }

    fn finish_repair_session(&mut self, clear_scan_diff: bool) {
        if clear_scan_diff {
            self.scan.last_diff = None;
        }
        self.repair.current_fix_title.clear();
        self.repair.step_since = None;
        self.repair.step_percent = None;
        self.repair.event_rx = None;
        self.repair.outcome_rx = None;
        self.cancel_token = None;
        self.safety.audit_entries = self.safety.audit_logger.recent_history();
        self.safety.backup_records = self.host.list_backups();
        self.clamp_backup_selection();
        self.save_scan_state();
        if let Some(report) = self.repair_usage_report() {
            self.report_usage(report);
        }
        self.repair.started_at = None;
        self.catch_up_on_settings();
        if self.quit_when_repairs_end && !self.is_mutating() {
            self.should_quit = true;
        }
    }

    fn handle_update_checked(&mut self, manual: bool, outcome: UpdateCheckOutcome) {
        match outcome {
            // Park async update results so a stray keypress never confirms an unexpected modal.
            UpdateCheckOutcome::UpdateAvailable(info) => {
                self.status_message = Some(format!(
                    "Update available: v{} (current: v{}) - [U] for details",
                    info.latest_version.trim_start_matches(['v', 'V']),
                    info.current_version.trim_start_matches(['v', 'V'])
                ));
                self.available_update = Some(info);
                if manual {
                    self.update.manual_status = ManualUpdateStatus::UpdateAvailable;
                }
            }
            UpdateCheckOutcome::UpToDate if manual => {
                self.update.manual_status = ManualUpdateStatus::UpToDate;
                self.available_update = None;
                self.status_message = Some(format!(
                    "WinMedic v{} is up to date.",
                    env!("CARGO_PKG_VERSION")
                ));
            }
            UpdateCheckOutcome::Failed if manual => {
                self.update.manual_status = ManualUpdateStatus::Failed;
                self.status_message = Some("Could not check for updates.".to_string());
            }
            _ => {}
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
                        "Backup rollback",
                        if success { "SUCCESS" } else { "FAILED" },
                        &message,
                    );
                    self.safety.audit_entries = self.safety.audit_logger.recent_history();
                    self.catch_up_on_settings();
                    if self.quit_when_repairs_end && !self.is_mutating() {
                        self.should_quit = true;
                    }
                }
                BackgroundEvent::UpdateChecked { manual, outcome } => {
                    self.handle_update_checked(manual, outcome);
                }
                BackgroundEvent::LegacyRegistrationsRemoved(result) => {
                    self.finish_legacy_clean_up(result);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
