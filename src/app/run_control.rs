//! Starting, cancelling, and simulating scans and repair runs.

use super::TAB_HOME;
use super::state::{App, BeforeScan, repair_waits_for_restart};
use crate::engine::runner::{RepairEvent, RepairOptions, RepairRunOutcome, ScanEvent};
use crate::modules::ModuleStatus;
use std::time::Instant;
use tokio::sync::mpsc::channel;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

impl App {
    pub fn can_start_operation(&self) -> bool {
        !self.is_busy() && !self.quit_when_repairs_end && !self.should_quit
    }

    pub fn start_scan(&mut self) {
        if !self.can_start_operation() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.status_message = Some("Could not start scan: no async runtime available.".into());
            return;
        };
        self.scan.is_scanning = true;
        self.scan.overall_progress = 0;
        self.scan.started_at = Some(Instant::now());
        self.overlays.ai_copied_at = None;
        self.repair.total_to_fix = 0;
        self.active_tab = TAB_HOME;
        self.set_findings_aside();
        self.selected_filtered_index = 0;
        self.scan.log_messages.clear();
        self.push_scan_log("Starting a full system health scan...");
        self.scan
            .module_progress_list
            .iter_mut()
            .for_each(|m| m.reset());
        self.module_statuses
            .iter_mut()
            .for_each(|r| r.3 = ModuleStatus::Scanning);

        let (tx, rx) = channel::<ScanEvent>(100);
        self.scan.event_rx = Some(rx);
        let cancel = CancellationToken::new();
        self.cancel_token = Some(cancel.clone());
        let engine = self.engine.clone();
        handle.spawn(async move { engine.run_scan(tx, cancel).await });
        self.status_message = Some("Diagnostic scan running... [Esc] cancels".into());
    }

    // Keep prior findings to restore on cancel and retain repairs still waiting for restart.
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
        self.scan.last_findings = self
            .issues
            .iter()
            .chain(&self.scan.archived_issues)
            .cloned()
            .collect();
        self.issues.retain(repair_waits_for_restart);
        self.scan.archived_issues.retain(repair_waits_for_restart);
    }

    // Never exit mid-mutation; cancel and close once the running repair/restore finishes.
    pub fn request_quit(&mut self) {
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
                "Stopping the repair that is running. WinMedic closes once it has stopped.".into(),
            );
        } else if self.safety.is_restoring {
            self.status_message =
                Some("A registry restore is running. WinMedic closes once it has finished.".into());
        }
    }

    pub fn start_repairs(&mut self) {
        self.start_repairs_with(self.config.create_vss_before_repair);
    }

    pub fn start_repairs_without_restore_point(&mut self) {
        self.start_repairs_with(false);
    }

    fn start_repairs_with(&mut self, create_vss: bool) {
        if !self.can_start_operation() {
            return;
        }
        let selected_count = self.issues.iter().filter(|i| i.will_repair()).count();
        if selected_count == 0 {
            self.status_message = Some("Nothing is selected for repair.".into());
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.status_message =
                Some("Could not start repairs: no async runtime available.".into());
            return;
        };
        self.overlays.ai_copied_at = None;
        self.active_tab = TAB_HOME;
        self.repair.reset_for_run(selected_count);
        self.push_repair_log(if self.dry_run {
            format!("SIMULATION: showing the planned steps for {selected_count} findings. Nothing will be changed.")
        } else if !create_vss {
            format!("Starting repairs for {selected_count} selected findings (without a restore point)...")
        } else {
            format!("Starting repairs for {selected_count} selected findings...")
        });

        let (tx, rx) = channel::<RepairEvent>(100);
        let (outcome_tx, outcome_rx) = oneshot::channel::<RepairRunOutcome>();
        self.repair.event_rx = Some(rx);
        self.repair.outcome_rx = Some(outcome_rx);
        let cancel = CancellationToken::new();
        self.cancel_token = Some(cancel.clone());
        let mut issues = self.issues.clone();
        let engine = self.engine.clone();
        let options = RepairOptions {
            create_vss,
            ..RepairOptions::from_config(&self.config, self.dry_run)
        };
        // Keep one progress sender alive until outcome_tx resolves so Disconnect never races outcome.
        let keep_tx = tx.clone();
        handle.spawn(async move {
            let outcome = engine.run_repairs(&mut issues, options, tx, cancel).await;
            let _ = outcome_tx.send(outcome);
            drop(keep_tx);
        });
        self.status_message = Some(if self.dry_run {
            "Simulation running... [Esc] cancels".into()
        } else {
            "Running repairs... [Esc] cancels".into()
        });
    }

    pub fn cancel_current_operation(&mut self) -> bool {
        let Some(token) = self.cancel_token.as_ref() else {
            return false;
        };
        if token.is_cancelled() {
            return true;
        }
        token.cancel();
        let target = if self.scan.is_scanning {
            "scan"
        } else {
            "repair"
        };
        self.status_message = Some(format!("Cancelling the {target}..."));
        let line = format!("[STOP] Cancellation requested - stopping the running {target}.");
        if self.scan.is_scanning {
            self.push_scan_log(line);
        } else {
            self.push_repair_log(line);
        }
        true
    }

    pub fn toggle_dry_run(&mut self) {
        if !self.can_start_operation() {
            self.status_message =
                Some("Simulation mode cannot be changed while a run is in progress.".into());
            return;
        }
        self.dry_run = !self.dry_run;
        self.status_message = Some(if self.dry_run {
            "Simulation mode ON - [F] only shows the planned steps.".into()
        } else {
            "Simulation mode OFF - [F] really executes repairs.".into()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_helpers::{test_backup, test_issue};
    use crate::engine::issue::Severity;
    use crate::engine::runner::DiagnosticEngine;
    use crate::safety::reg_backup::BackupKind;
    use std::sync::Arc;

    fn ready_app() -> App {
        let mut app = App::new();
        app.engine = Arc::new(DiagnosticEngine::with_modules(Vec::new()));
        app.issues = vec![test_issue("net_dns_failure", "network", Severity::Warning)];
        app.safety.backup_records = vec![test_backup("b1", BackupKind::Registry)];
        app
    }

    #[tokio::test]
    async fn can_start_operation_blocks_all_actions_when_busy_or_quitting() {
        type AppMutator = fn(&mut App);
        let cases: [(&str, AppMutator); 5] = [
            ("scanning", |a| a.scan.is_scanning = true),
            ("fixing", |a| a.repair.is_fixing = true),
            ("restoring", |a| a.safety.is_restoring = true),
            ("quit_pending", |a| a.quit_when_repairs_end = true),
            ("should_quit", |a| a.should_quit = true),
        ];
        for (label, block) in cases {
            let mut app = ready_app();
            block(&mut app);
            assert!(!app.can_start_operation(), "{label}");
            let (was_scan, was_fix, was_dry) =
                (app.scan.is_scanning, app.repair.is_fixing, app.dry_run);
            app.start_scan();
            app.start_repairs();
            app.start_repairs_without_restore_point();
            app.request_rollback();
            app.toggle_dry_run();
            assert_eq!(
                (
                    app.scan.is_scanning,
                    app.repair.is_fixing,
                    app.dry_run,
                    app.pending_confirm().is_some()
                ),
                (was_scan, was_fix, was_dry, false),
                "{label}"
            );
            assert!(app.scan.event_rx.is_none() && app.repair.event_rx.is_none());
        }

        let mut scan = ready_app();
        assert!(scan.can_start_operation());
        scan.start_scan();
        assert!(scan.scan.is_scanning && scan.scan.event_rx.is_some());

        let mut repair = ready_app();
        repair.start_repairs();
        assert!(repair.repair.is_fixing && repair.repair.event_rx.is_some());

        let mut rb = ready_app();
        rb.request_rollback();
        assert!(rb.pending_confirm().is_some());
    }
}
