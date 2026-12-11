//! Easy mode view-model builder.

use super::home::{
    deletes_ticked_files, format_duration, has_scanned, plural, repair_label, selected_for_repair,
};
use crate::app::App;
use crate::app::state::waits_for_restart;
use crate::engine::issue::Severity;
use crate::gui::EasyState;
use crate::modules::ModuleStatus;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(30);

/// Whether Easy mode's page is the restart prompt itself.
pub(crate) fn asks_for_restart(app: &App) -> bool {
    !app.config.advanced_mode
        && !app.scan.is_scanning
        && !app.repair.is_fixing
        && has_scanned(app)
        && app.restart_pending()
        && app
            .issues
            .iter()
            .all(|i| i.is_fixed || waits_for_restart(i))
}

pub fn build_state(app: &App) -> EasyState {
    let mut state = EasyState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        subtitle: "A scan finds common Windows problems. It changes nothing.".into(),
        health_score: i32::from(app.scan.health_score),
        has_health: false,
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_status: SharedString::new(),
        progress_note: SharedString::new(),
        show_reassurance: false,
        reassurance_title: SharedString::new(),
        reassurance_detail: SharedString::new(),
        show_forecast: false,
        forecast_lines: ModelRc::default(),
        pace_text: SharedString::new(),
        can_repair: false,
        repair_label: SharedString::new(),
        scan_is_primary: true,
        is_busy: app.is_busy(),
        can_restart: !app.is_busy() && !app.is_updating,
        dry_run: app.dry_run,
        safety_note: SharedString::new(),
        failed_repairs_text: SharedString::new(),
        left_alone_text: SharedString::new(),
        failed_checks_text: SharedString::new(),
        show_advanced_link: false,
    };

    let mut more = false;

    if app.scan.is_scanning {
        state.stage = 1;
        state.headline = "Checking your PC...".into();
        state.subtitle = "This takes a minute or two. Nothing is changed.".into();
        state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
        state.progress_indeterminate = app.scan.overall_progress == 0;
        let mut status = format!("{}%", app.scan.overall_progress);
        if let Some(elapsed) = app.scan_elapsed() {
            status.push_str(&format!(" · {}", format_duration(elapsed)));
            if elapsed >= PATIENCE {
                state.show_reassurance = true;
                state.reassurance_title =
                    "All good, WinMedic is still checking. The last checks take the longest."
                        .into();
            }
        }
        state.progress_status = status.into();
    } else if app.repair.is_fixing {
        state.stage = 2;
        state.headline = if app.dry_run {
            "Simulating the repair...".into()
        } else {
            "Repairing...".into()
        };
        state.subtitle = SharedString::new();
        let done = app.repair.fixed_count + app.repair.failed_count;
        state.progress_fraction = app.repair_fraction();
        state.progress_indeterminate = state.progress_fraction <= 0.0;
        state.progress_status = format!("{done} of {} done", app.repair.total_to_fix).into();
        if let Some(elapsed) = app.repair_step_elapsed().filter(|e| *e >= PATIENCE) {
            state.show_reassurance = true;
            state.reassurance_title =
                "Don't worry, everything is fine. WinMedic needs some time to heal.".into();
            if elapsed >= Duration::from_secs(120) {
                state.reassurance_detail = format!(
                    "Running for {}.",
                    plural(elapsed.as_secs() as usize / 60, "minute")
                )
                .into();
            }
        }
    } else if asks_for_restart(app) {
        state.stage = 4;
        state.headline = "Almost done".into();
        state.headline_tone = 2;
        state.subtitle = if app.repairs_waiting_for_restart() > 0 {
            "Restart Windows to finish the repair.".into()
        } else {
            "Windows is waiting for a restart to finish its updates.".into()
        };
        state.scan_is_primary = false;
    } else if has_scanned(app) {
        state.stage = 3;
        state.has_health = true;
        let open: Vec<Severity> = app
            .issues
            .iter()
            .filter(|i| !i.is_fixed && !i.is_reboot_pending)
            .map(|i| i.severity)
            .collect();
        let problems = open.len();
        let to_repair = selected_for_repair(app);

        if problems == 0 {
            let repaired = app
                .issues
                .iter()
                .any(|i| i.is_fixed && i.nothing_to_remove.is_none());
            state.headline = if repaired {
                "All problems are fixed".into()
            } else {
                "Your PC is in good shape".into()
            };
            state.headline_tone = 1;
            state.subtitle = format!("Health {} / 100", app.scan.health_score).into();
            state.scan_is_primary = true;
        } else {
            let worst = [Severity::Critical, Severity::Warning, Severity::Info]
                .into_iter()
                .find(|s| open.contains(s))
                .unwrap_or(Severity::Info);
            state.headline = format!("{} found", plural(problems, "problem")).into();
            state.headline_tone = match worst {
                Severity::Critical => 3,
                Severity::Warning => 2,
                Severity::Info => 4,
            };
            state.subtitle = format!("Health {} / 100", app.scan.health_score).into();
            state.can_repair = to_repair > 0;
            state.scan_is_primary = to_repair == 0;
            if to_repair > 0 {
                state.repair_label = repair_label(app.dry_run, to_repair, "problem").into();
                let preview = app.repair_preview();
                let mut lines: Vec<SharedString> = Vec::new();
                if let Some(space) = preview.space_line() {
                    lines.push(space.into());
                }
                for benefit in &preview.benefits {
                    lines.push(benefit.text().into());
                }
                if preview.health_after > app.scan.health_score {
                    lines.push(
                        format!("Health goes up to about {} / 100", preview.health_after).into(),
                    );
                }
                state.show_forecast = !lines.is_empty();
                state.forecast_lines = ModelRc::from(Rc::new(VecModel::from(lines)));
                if !app.dry_run {
                    state.pace_text = preview.pace.text().into();
                }

                let mut note = Vec::new();
                if app.dry_run {
                    note.push("A simulation changes nothing and creates no restore point.");
                } else {
                    if app.config.create_vss_before_repair {
                        note.push(
                            "A restore point is created first. It can undo changes to system files, settings and programs.",
                        );
                        if deletes_ticked_files(app) {
                            note.push("Deleted files do not come back.");
                        }
                    } else {
                        note.push("Restore points are switched off in Settings.");
                    }
                    if preview.needs_restart {
                        note.push("Windows needs a restart afterwards.");
                    }
                }
                state.safety_note = note.join(" ").into();
            } else {
                state.safety_note = "None of them is repaired automatically.".into();
            }

            let failed = app
                .issues
                .iter()
                .filter(|i| !i.is_fixed && i.fix_error.is_some())
                .count();
            if failed > 0 {
                state.failed_repairs_text =
                    format!("{} did not work.", plural(failed, "repair")).into();
                more = true;
            }
            let left_alone = problems - to_repair;
            if left_alone > 0 {
                state.left_alone_text = format!(
                    "{left_alone} more {} your decision.",
                    if left_alone == 1 { "needs" } else { "need" }
                )
                .into();
                more = true;
            }
        }
    }

    if !app.scan.is_scanning {
        let failed_checks: Vec<&str> = app
            .module_statuses
            .iter()
            .filter(|(.., status)| matches!(status, ModuleStatus::Failed(_)))
            .map(|(_, name, ..)| name.as_str())
            .collect();
        if !failed_checks.is_empty() {
            state.failed_checks_text =
                format!("Could not check {}.", failed_checks.join(", ")).into();
            more = true;
        }
    }
    state.show_advanced_link = more;

    state
}
