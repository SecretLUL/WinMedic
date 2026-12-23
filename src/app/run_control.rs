//! Starting, cancelling and simulating scans and repair runs.

use super::TAB_HOME;
use super::state::{App, BeforeScan, repair_waits_for_restart};
use crate::engine::runner::{RepairEvent, RepairOptions, RepairRunOutcome, ScanEvent};
use crate::modules::ModuleStatus;
use std::time::Instant;
use tokio::sync::mpsc::channel;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

impl App {
    pub fn start_scan(&mut self) {
        if self.is_busy() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.status_message =
                Some("Could not start scan: no async runtime available.".to_string());
            return;
        };

        self.scan.is_scanning = true;
        self.scan.overall_progress = 0;
        self.scan.started_at = Some(Instant::now());
        self.clear_ai_copied_feedback();
        self.repair.total_to_fix = 0;
        self.active_tab = TAB_HOME;
        self.set_findings_aside();
        self.selected_filtered_index = 0;
        self.scan.log_messages.clear();
        self.push_scan_log("Starting a full system health scan...");

        for item in &mut self.scan.module_progress_list {
            item.reset();
        }
        for item in &mut self.module_statuses {
            item.3 = ModuleStatus::Scanning;
        }

        let (tx, rx) = channel::<ScanEvent>(100);
        self.scan.event_rx = Some(rx);

        let cancel = CancellationToken::new();
        self.cancel_token = Some(cancel.clone());

        let engine_clone = self.engine.clone();
        handle.spawn(async move {
            engine_clone.run_scan(tx, cancel).await;
        });

        self.status_message = Some("Diagnostic scan running... [Esc] cancels".to_string());
    }

    /// Take the findings off the screen for the scan that starts now, and
    /// remember them in case it is cancelled.
    pub(super) fn set_findings_aside(&mut self) {
        self.scan.before_scan = Some(BeforeScan {
            issues: self.issues.clone(),
            archived_issues: self.scan.archived_issues.clone(),
            module_statuses: self.module_statuses.clone(),
            module_progress_list: self.scan.module_progress_list.clone(),
            not_checked: std::mem::take(&mut self.scan.not_checked),
            last_diff: self.scan.last_diff.clone(),
            last_repair: self.repair.last_repair.take(),
            last_simulation: self.repair.last_simulation.take(),
        });
        // What was decided against the findings on screen carries over to
        // the new scan's, see `carry_over`. A repair that waits for the
        // restart stays: no restart can have happened while this process
        // ran, and the scan may no longer report it.
        self.scan.last_findings = self
            .issues
            .iter()
            .chain(&self.scan.archived_issues)
            .cloned()
            .collect();
        self.issues.retain(repair_waits_for_restart);
        self.scan.archived_issues.retain(repair_waits_for_restart);
    }

    /// Q, or the window's close button.
    ///
    /// While repairs run, WinMedic does not close under them: the tool that
    /// is running would be ended where it stands, the services it stopped
    /// would stay stopped, and what the repairs before it did would not be
    /// saved. The run is cancelled instead, as Esc cancels it, and the
    /// window closes once it has ended. A scan changes nothing and is left
    /// behind at once.
    pub fn request_quit(&mut self) {
        // Explicit user quit supersedes any pending deferred self-update relaunch.
        self.update.restart_into = None;
        if !self.is_mutating() {
            self.should_quit = true;
            return;
        }
        self.quit_when_repairs_end = true;
        if self.repair.is_fixing {
            if let Some(cancel) = &self.cancel_token {
                cancel.cancel();
            }
            self.status_message = Some(
                "Stopping the repair that is running. WinMedic closes once it has stopped."
                    .to_string(),
            );
        } else if self.safety.is_restoring {
            self.status_message = Some(
                "A registry restore is running. WinMedic closes once it has finished.".to_string(),
            );
        } else if self.is_updating {
            self.status_message = Some(
                "An update is being installed. WinMedic closes once it has finished.".to_string(),
            );
        }
    }

    pub fn start_repairs(&mut self) {
        self.start_repairs_with(self.config.create_vss_before_repair);
    }

    /// Repair the same selection again, without the restore point Windows
    /// would not create; the user said yes to that.
    pub fn start_repairs_without_restore_point(&mut self) {
        self.start_repairs_with(false);
    }

    fn start_repairs_with(&mut self, create_vss: bool) {
        if self.is_busy() {
            return;
        }

        let selected_count = self.issues.iter().filter(|i| i.will_repair()).count();
        if selected_count == 0 {
            self.status_message = Some("Nothing is selected for repair.".to_string());
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.status_message =
                Some("Could not start repairs: no async runtime available.".to_string());
            return;
        };

        self.repair.is_fixing = true;
        self.clear_ai_copied_feedback();
        self.active_tab = TAB_HOME;
        self.repair.fixed_count = 0;
        self.repair.failed_count = 0;
        self.repair.tally.clear();
        self.repair.started_at = Some(Instant::now());
        self.repair.vss_seconds = None;
        self.repair.vss_failed = false;
        self.repair.remaining_on_cancel = 0;
        self.repair.slowest = None;
        self.repair.last_failed = None;
        self.repair.cancelled_fix = None;
        self.repair.total_to_fix = selected_count;
        self.repair.console_lines.clear();
        self.push_repair_log(if self.dry_run {
            format!(
                "SIMULATION: showing the planned steps for {} findings. Nothing will be changed.",
                selected_count
            )
        } else if !create_vss {
            format!(
                "Starting repairs for {} selected findings (without a restore point)...",
                selected_count
            )
        } else {
            format!(
                "Starting repairs for {} selected findings...",
                selected_count
            )
        });

        let (tx, rx) = channel::<RepairEvent>(100);
        let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
        self.repair.event_rx = Some(rx);
        self.repair.outcome_rx = Some(outcome_rx);

        let cancel = CancellationToken::new();
        self.cancel_token = Some(cancel.clone());

        let mut issues_for_run = self.issues.clone();
        let engine_clone = self.engine.clone();
        let options = RepairOptions {
            create_vss,
            ..RepairOptions::from_config(&self.config, self.dry_run)
        };

        // Keep one progress sender alive until `outcome_tx` is fulfilled so
        // `event_rx` cannot observe `Disconnected` before `outcome_rx` receives
        // the authoritative `RepairRunOutcome`.
        let keep_tx = tx.clone();
        handle.spawn(async move {
            let outcome = engine_clone
                .run_repairs(&mut issues_for_run, options, tx, cancel)
                .await;
            let _ = outcome_tx.send(outcome);
            drop(keep_tx);
        });

        self.status_message = Some(if self.dry_run {
            "Simulation running... [Esc] cancels".to_string()
        } else {
            "Running repairs... [Esc] cancels".to_string()
        });
    }

    /// Signal the running scan or repair to stop at the next safe point.
    ///
    /// Returns false when there was nothing to cancel.
    pub fn cancel_current_operation(&mut self) -> bool {
        let Some(token) = self.cancel_token.as_ref() else {
            return false;
        };
        if token.is_cancelled() {
            return true;
        }

        token.cancel();
        let target = if self.scan.is_scanning {
            "Scan"
        } else {
            "Repair"
        };
        self.status_message = Some(format!("Cancelling the {}...", target.to_lowercase()));
        let line = format!(
            "[STOP] Cancellation requested - stopping the running {}.",
            target.to_lowercase()
        );
        if self.scan.is_scanning {
            self.push_scan_log(line);
        } else {
            self.push_repair_log(line);
        }
        true
    }

    /// Toggle simulation mode. Not allowed while a run is in progress.
    pub fn toggle_dry_run(&mut self) {
        if self.is_busy() {
            self.status_message =
                Some("Simulation mode cannot be changed while a run is in progress.".to_string());
            return;
        }
        self.dry_run = !self.dry_run;
        self.status_message = Some(if self.dry_run {
            "Simulation mode ON - [F] only shows the planned steps.".to_string()
        } else {
            "Simulation mode OFF - [F] really executes repairs.".to_string()
        });
    }
}
