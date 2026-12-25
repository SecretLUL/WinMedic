//! Easy mode view-model builder projecting [`crate::app::App`] into [`EasyState`].

use super::home::{
    deletes_ticked_files, failed_checks, format_duration, format_scan_diff, health_rating, plural,
    repair_label, worst_severity_tone,
};
use crate::app::App;
use crate::app::state::{ModuleScanProgress, waits_for_restart};
use crate::gui::EasyState;
use crate::gui::bridge::{UiModels, sync_vec_model};
use slint::SharedString;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(30);
const TIMED: Duration = Duration::from_secs(2 * 60);

/// Shared restart-prompt phrasing for both Easy mode stage 4 and the top restart banner.
pub(crate) fn restart_pending_text(repairs: usize, suffix: &str) -> String {
    if repairs > 0 {
        format!(
            "Restart Windows to finish {}{suffix}",
            plural(repairs, "repair")
        )
    } else {
        "Windows is waiting for a restart to finish its updates.".to_string()
    }
}

/// True when Easy mode's page itself is the restart prompt (hides duplicate top banner).
pub(crate) fn asks_for_restart(app: &App) -> bool {
    !app.config.advanced_mode
        && !app.scan.is_scanning
        && !app.repair.is_fixing
        && app.has_scanned()
        && app.restart_pending()
        && app
            .issues
            .iter()
            .all(|i| i.is_fixed || waits_for_restart(i))
}

fn active_scan_label(app: &App) -> String {
    let total = app.scan.module_progress_list.len();
    let running: Vec<&ModuleScanProgress> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|m| !m.is_done)
        .collect();
    let done = total.saturating_sub(running.len());
    match running.as_slice() {
        [] if total > 0 => "Finishing checks...".to_string(),
        [] => "Starting diagnostic checks...".to_string(),
        [only] if !only.step.is_empty() => {
            if only.step.starts_with("Checking ") {
                format!("{} — {}", only.name, only.step)
            } else {
                format!("Checking {} — {}", only.name, only.step)
            }
        }
        [only] => format!("Checking {}...", only.name),
        [first, second] => format!(
            "Checking {} and {} ({done} of {total} done)",
            first.name, second.name
        ),
        many => {
            let active = many
                .iter()
                .find(|m| !m.step.is_empty() || m.percent > 0)
                .copied()
                .unwrap_or(many[0]);
            format!("Checking {} ({done} of {total} done)", active.name)
        }
    }
}

fn still_checking(app: &App) -> Option<String> {
    let running: Vec<&str> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|m| !m.is_done)
        .map(|m| m.name.as_str())
        .collect();
    match running[..] {
        [] => None,
        [one] => Some(format!("Still running: {one}.")),
        [one, other] => Some(format!("Still running: {one} and {other}.")),
        _ => Some(format!("Still running: {} checks.", running.len())),
    }
}

fn active_repair_label(app: &App) -> String {
    if !app.repair.current_fix_title.is_empty() {
        if let Some(pct) = app.repair.step_percent {
            format!("Now: {} ({pct:.0}%)", app.repair.current_fix_title)
        } else {
            format!("Now: {}", app.repair.current_fix_title)
        }
    } else if app.dry_run {
        "Preparing simulation...".to_string()
    } else if app.config.create_vss_before_repair
        && app.repair.fixed_count == 0
        && app.repair.failed_count == 0
    {
        "Creating a Windows restore point...".to_string()
    } else {
        "Preparing next repair step...".to_string()
    }
}

fn patience_time(app: &App, elapsed: Duration) -> Option<String> {
    if elapsed < TIMED {
        return None;
    }
    Some(match app.repair_step_remaining() {
        Some(left) if left < Duration::from_secs(60) => {
            "Less than a minute left for this step.".to_string()
        }
        Some(left) => match (left.as_secs_f64() / 60.0).round() as usize {
            1 => "About a minute left for this step.".to_string(),
            minutes => format!("About {minutes} minutes left for this step."),
        },
        None => format!(
            "Running for {}.",
            plural(elapsed.as_secs() as usize / 60, "minute")
        ),
    })
}

fn apply_scanning_stage(state: &mut EasyState, app: &App) {
    state.stage = 1;
    state.headline = "Checking your PC...".into();
    state.subtitle = "This takes a minute or two. Scanning only reads and changes nothing.".into();
    state.safety_note = SharedString::new();
    state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
    state.progress_indeterminate = app.scan.overall_progress == 0;
    state.progress_note = active_scan_label(app).into();
    let mut status = format!("{}%", app.scan.overall_progress);
    if let Some(elapsed) = app.scan_elapsed() {
        status.push_str(&format!(" · {}", format_duration(elapsed)));
        if elapsed >= PATIENCE {
            state.show_reassurance = true;
            state.reassurance_title =
                "All good, WinMedic is still checking. Windows tools like DISM and SFC take the longest.".into();
            if let Some(detail) = still_checking(app) {
                state.reassurance_detail = detail.into();
            }
        }
    }
    state.progress_status = status.into();
}

fn apply_repairing_stage(state: &mut EasyState, app: &App) {
    state.stage = 2;
    state.headline = if app.dry_run {
        "Simulating the repair..."
    } else {
        "Repairing your PC..."
    }
    .into();
    state.subtitle = if app.dry_run {
        "Simulation mode — checking what would run without changing your PC.".into()
    } else {
        "Please keep WinMedic open until repairs finish.".into()
    };
    let done = app.repair.fixed_count + app.repair.failed_count;
    state.progress_fraction = app.repair_fraction();
    state.progress_indeterminate = state.progress_fraction <= 0.0;
    state.progress_note = active_repair_label(app).into();
    let mut status = format!("{done} of {} done", app.repair.total_to_fix);
    if let Some(elapsed) = app.repair_step_elapsed() {
        if elapsed >= Duration::from_secs(3) {
            status.push_str(&format!(" · {}", format_duration(elapsed)));
        }
        if elapsed >= PATIENCE {
            state.show_reassurance = true;
            state.reassurance_title =
                "Don't worry, everything is fine. Windows repair tools like DISM and SFC can take several minutes.".into();
            if let Some(detail) = patience_time(app, elapsed) {
                state.reassurance_detail = detail.into();
            }
        }
    }
    state.progress_status = status.into();
    state.safety_note = if app.dry_run {
        "Simulation mode: no files, settings, or restore points are modified.".into()
    } else if app.config.create_vss_before_repair {
        "Protected: a Windows restore point and automatic registry backups let you undo system changes.".into()
    } else {
        "Automatic registry backups are saved before changes. Restore points are turned off in Settings.".into()
    };
}

fn apply_restart_stage(state: &mut EasyState, app: &App) {
    state.stage = 4;
    state.headline = "Almost done".into();
    state.headline_tone = 2;
    state.subtitle = restart_pending_text(
        app.repairs_waiting_for_restart(),
        " and apply changes cleanly.",
    )
    .into();
    state.safety_note =
        "Save any open work first. WinMedic asks for confirmation before restarting Windows."
            .into();
    state.scan_is_primary = false;
}

fn apply_result_stage(
    state: &mut EasyState,
    app: &App,
    failed_checks: &[&str],
    health_score: u8,
    forecast_lines_buf: &mut Vec<SharedString>,
) -> bool {
    state.stage = 3;
    state.has_health = true;
    state.safety_note = SharedString::new();
    if let Some(ref diff) = app.scan.last_diff {
        let (summary, badge, tone) = format_scan_diff(diff);
        state.diff_summary = summary.into();
        state.diff_badge = badge.into();
        state.diff_tone = tone;
    }

    let problems = app
        .issues
        .iter()
        .filter(|i| !i.is_fixed && !i.is_reboot_pending)
        .count();
    // A repair that found nothing to remove fixed nothing.
    let repaired_issues = app
        .issues
        .iter()
        .filter(|i| i.is_fixed && i.nothing_to_remove.is_none())
        .count();

    if problems == 0 {
        state.headline_tone = if failed_checks.is_empty() { 1 } else { 2 };
        state.scan_is_primary = true;
        let incomplete = format!(
            "{} could not run, so this result is incomplete.",
            plural(failed_checks.len(), "check")
        );
        if repaired_issues > 0 {
            state.headline = if failed_checks.is_empty() {
                "All problems are fixed"
            } else {
                "The problems found are fixed"
            }
            .into();
            let repaired = format!(
                "{} repaired successfully.",
                plural(repaired_issues, "problem")
            );
            state.subtitle = if failed_checks.is_empty() {
                format!("{repaired} Your PC is in good shape.").into()
            } else {
                format!("{repaired} {incomplete}").into()
            };
            state.safety_note = if !app.dry_run && app.config.create_vss_before_repair {
                "Need to undo a change later? Open Settings → Undo changes to restore backups or restore points.".into()
            } else {
                "Registry backups are available in Settings → Undo changes if you ever need to roll back.".into()
            };
        } else if !failed_checks.is_empty() {
            state.headline = "No problems found so far".into();
            state.subtitle = incomplete.into();
            state.safety_note = "Scan again to repeat the checks that did not run.".into();
        } else {
            state.headline = "Your PC is in good shape".into();
            state.subtitle = match app.scan.duration {
                Some(dur) => format!(
                    "No problems were found in the latest scan ({}).",
                    format_duration(dur)
                )
                .into(),
                None => "No problems were found across your Windows checks.".into(),
            };
            state.safety_note = "You can run a fresh scan anytime.".into();
        }
        return false;
    }

    let to_repair = app.selected_for_repair_count();
    state.headline = format!("{} found", plural(problems, "problem")).into();
    state.headline_tone = worst_severity_tone(
        app.issues
            .iter()
            .filter(|i| !i.is_fixed && !i.is_reboot_pending)
            .map(|i| i.severity),
    );
    state.subtitle = if repaired_issues > 0 {
        format!(
            "{} repaired earlier · {} still open.",
            plural(repaired_issues, "problem"),
            plural(problems, "problem")
        )
        .into()
    } else if to_repair > 0 {
        if app.dry_run {
            "Simulation mode is on. Review what would run below.".into()
        } else {
            "WinMedic can fix the recommended problems for you.".into()
        }
    } else {
        format!(
            "WinMedic does not repair {} by itself.",
            if problems == 1 { "it" } else { "them" }
        )
        .into()
    };
    state.can_repair = to_repair > 0;
    state.scan_is_primary = to_repair == 0;
    state.show_copy_for_ai = true;

    if to_repair > 0 {
        state.repair_label = repair_label(app.dry_run, to_repair, "problem").into();
        let preview = app.repair_preview();
        if let Some(space) = preview.space_line() {
            forecast_lines_buf.push(space.into());
        }
        for benefit in &preview.benefits {
            forecast_lines_buf.push(benefit.text().into());
        }
        if preview.health_after > health_score {
            forecast_lines_buf
                .push(format!("Health goes up to about {} / 100", preview.health_after).into());
        }
        state.show_forecast = !forecast_lines_buf.is_empty();
        if !app.dry_run {
            state.pace_text = preview.pace.text().into();
        }
        let mut note = Vec::new();
        if app.dry_run {
            note.push("A simulation changes nothing and creates no restore point.");
        } else {
            if app.config.create_vss_before_repair {
                note.push("A restore point is created first. It can undo changes to system files, settings and programs.");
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
    }

    let failed = app
        .issues
        .iter()
        .filter(|i| !i.is_fixed && i.fix_error.is_some())
        .count();
    if failed > 0 {
        state.failed_repairs_text = format!("{} did not work.", plural(failed, "repair")).into();
    }
    let left_alone = problems - to_repair;
    if left_alone > 0 {
        let needs = if left_alone == 1 { "needs" } else { "need" };
        state.left_alone_text = if to_repair > 0 {
            format!("{left_alone} more {needs} your decision.")
        } else if left_alone == 1 {
            "It needs your decision.".to_string()
        } else {
            "They need your decision.".to_string()
        }
        .into();
    }
    true
}

pub fn build_state(app: &App, models: &UiModels) -> EasyState {
    let failed_checks = failed_checks(app);
    let health_score = app.health_score();
    let (health_tone, health_word) = health_rating(health_score, !failed_checks.is_empty());
    let mut forecast_lines_buf: Vec<SharedString> = Vec::new();
    let mut state = EasyState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        subtitle:
            "Run a quick check to find common Windows, update, network, and storage problems."
                .into(),
        health_score: i32::from(health_score),
        health_tone,
        health_rating: health_word.into(),
        forecast_heading: if app.dry_run {
            "What a real repair would do"
        } else {
            "What Repair does"
        }
        .into(),
        scan_is_primary: true,
        is_busy: !app.can_start_operation(),
        can_restart: app.can_start_operation(),
        dry_run: app.dry_run,
        safety_note: "Read-only scan — nothing is changed or deleted until you choose to repair."
            .into(),
        ai_copied: app.is_ai_copied(),
        ..EasyState::default()
    };

    let mut more = false;
    if app.scan.is_scanning {
        apply_scanning_stage(&mut state, app);
    } else if app.repair.is_fixing {
        apply_repairing_stage(&mut state, app);
    } else if asks_for_restart(app) {
        apply_restart_stage(&mut state, app);
    } else if app.has_scanned() {
        more = apply_result_stage(
            &mut state,
            app,
            &failed_checks,
            health_score,
            &mut forecast_lines_buf,
        );
    }

    state.forecast_lines = sync_vec_model(&models.forecast_lines, &forecast_lines_buf);
    if !app.scan.is_scanning && !failed_checks.is_empty() {
        state.failed_checks_text = format!("Could not check {}.", failed_checks.join(", ")).into();
        more = true;
    }
    state.show_advanced_link = more;
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use std::time::Instant;

    fn iss(id: &str, s: Severity) -> Issue {
        Issue::new(
            id,
            "sys",
            id,
            "Sys",
            s,
            RiskScore::Low,
            "d",
            "t",
            "f",
            vec![],
        )
    }
    fn bld(app: &App) -> EasyState {
        build_state(app, &UiModels::default())
    }

    #[test]
    fn stages_and_result_honesty_invariants() {
        assert_eq!(bld(&App::new()).stage, 0);
        let mut a = App::new();
        a.scan.is_scanning = true;
        a.scan.started_at = Instant::now().checked_sub(Duration::from_secs(45));
        a.scan
            .module_progress_list
            .iter_mut()
            .for_each(|m| m.is_done = true);
        a.scan.module_progress_list[0].is_done = false;
        assert!(bld(&a).stage == 1 && bld(&a).show_reassurance);

        let mut r = App::new();
        r.repair.is_fixing = true;
        r.repair.step_percent = Some(50.0);
        r.repair.step_since = Instant::now().checked_sub(Duration::from_secs(180));
        assert!(bld(&r).stage == 2 && bld(&r).show_reassurance);

        let mut rb = iss("sys_dism_corrupt", Severity::Critical).with_requires_reboot(true);
        (rb.is_fixed, rb.is_reboot_pending) = (true, true);
        let mut rest = App::new();
        (rest.scan.duration, rest.issues) = (Some(Duration::from_secs(10)), vec![rb]);
        assert!(asks_for_restart(&rest) && bld(&rest).stage == 4);

        let mut ok = App::new();
        ok.scan.duration = Some(Duration::from_secs(10));
        let hs = bld(&ok);
        let mut ntr = iss("sys_clean_winsxs", Severity::Warning);
        ntr.record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
            "kept".into(),
        )));
        ok.issues = vec![ntr];
        ok.repair.last_repair = Some((1, 0));
        assert_eq!(bld(&ok).headline, hs.headline);

        ok.issues.clear();
        ok.module_statuses[0].3 = crate::modules::ModuleStatus::Failed("denied".into());
        assert_eq!((bld(&ok).headline_tone, bld(&ok).health_tone), (2, 2));
    }
}
