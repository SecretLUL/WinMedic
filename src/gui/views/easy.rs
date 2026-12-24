//! Easy mode view-model builder: projects [`crate::app::App`] into [`EasyState`]
//! for the centered Windows 11 Fluent Easy Mode experience.

use super::home::{
    deletes_ticked_files, failed_checks, format_duration, format_scan_diff, health_rating, plural,
    repair_label, worst_severity_tone,
};
use crate::app::App;
use crate::app::state::{ModuleScanProgress, waits_for_restart};
use crate::gui::EasyState;
use crate::gui::bridge::{UiModels, sync_vec_model};
use slint::{ModelRc, SharedString};
use std::time::Duration;

/// How long a scan or a single repair step runs before showing a Patience Card.
const PATIENCE: Duration = Duration::from_secs(30);

/// When the repair Patience Card starts estimating remaining or elapsed minutes.
const TIMED: Duration = Duration::from_secs(2 * 60);

/// Whether Easy mode's page is the restart prompt itself: after a scan or a
/// repair, with a restart all that is left, for repairs or for Windows' own
/// updates. The top restart banner stays hidden then so the window does not
/// ask twice.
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

/// Live current-module label while a scan is running.
fn active_scan_label(app: &App) -> String {
    let total = app.scan.module_progress_list.len();
    let running: Vec<&ModuleScanProgress> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|module| !module.is_done)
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
                .find(|module| !module.step.is_empty() || module.percent > 0)
                .copied()
                .unwrap_or(many[0]);
            format!("Checking {} ({done} of {total} done)", active.name)
        }
    }
}

/// Which checks the scan is still waiting for, shown inside the Patience Card.
fn still_checking(app: &App) -> Option<String> {
    let running: Vec<&str> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|module| !module.is_done)
        .map(|module| module.name.as_str())
        .collect();
    match running[..] {
        [] => None,
        [one] => Some(format!("Still running: {one}.")),
        [one, other] => Some(format!("Still running: {one} and {other}.")),
        _ => Some(format!("Still running: {} checks.", running.len())),
    }
}

/// Live current-step label while repairs (or a simulation) are running.
fn active_repair_label(app: &App) -> String {
    if !app.repair.current_fix_title.is_empty() {
        if let Some(percent) = app.repair.step_percent {
            format!("Now: {} ({percent:.0}%)", app.repair.current_fix_title)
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

/// How long the running repair step still takes, or has taken; nothing before [`TIMED`].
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
                "All good, WinMedic is still checking. Windows tools like DISM and SFC take the longest."
                    .into();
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
        "Simulating the repair...".into()
    } else {
        "Repairing your PC...".into()
    };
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
                "Don't worry, everything is fine. Windows repair tools like DISM and SFC can take several minutes."
                    .into();
            if let Some(detail) = patience_time(app, elapsed) {
                state.reassurance_detail = detail.into();
            }
        }
    }
    state.progress_status = status.into();

    state.safety_note = if app.dry_run {
        "Simulation mode: no files, settings, or restore points are modified.".into()
    } else if app.config.create_vss_before_repair {
        "Protected: a Windows restore point and automatic registry backups let you undo system changes."
            .into()
    } else {
        "Automatic registry backups are saved before changes. Restore points are turned off in Settings."
            .into()
    };
}

fn apply_restart_stage(state: &mut EasyState, app: &App) {
    state.stage = 4;
    state.headline = "Almost done".into();
    state.headline_tone = 2;
    let waiting = app.repairs_waiting_for_restart();
    state.subtitle = if waiting > 0 {
        format!(
            "Restart Windows to finish {} and apply changes cleanly.",
            plural(waiting, "repair")
        )
        .into()
    } else {
        "Windows is waiting for a restart to finish its updates.".into()
    };
    state.safety_note =
        "Save any open work first. WinMedic asks for confirmation before restarting Windows."
            .into();
    state.scan_is_primary = false;
}

fn apply_clean_result(
    state: &mut EasyState,
    app: &App,
    failed_checks: &[&str],
    repaired_issues: usize,
) {
    state.headline_tone = if failed_checks.is_empty() { 1 } else { 2 };
    state.scan_is_primary = true;
    // What could not be looked at is not known to be fine.
    let incomplete = format!(
        "{} could not run, so this result is incomplete.",
        plural(failed_checks.len(), "check")
    );

    if repaired_issues > 0 {
        state.headline = if failed_checks.is_empty() {
            "All problems are fixed".into()
        } else {
            "The problems found are fixed".into()
        };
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
            "Need to undo a change later? Open Settings → Undo changes to restore backups or restore points."
                .into()
        } else {
            "Registry backups are available in Settings → Undo changes if you ever need to roll back."
                .into()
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
}

fn apply_problems_result(
    state: &mut EasyState,
    app: &App,
    problems: usize,
    repaired_issues: usize,
    health_score: u8,
    forecast_lines_buf: &mut Vec<SharedString>,
) {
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
        state.safety_note = SharedString::new();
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
            format!("{left_alone} more {needs} your decision.").into()
        } else if left_alone == 1 {
            "It needs your decision.".into()
        } else {
            "They need your decision.".into()
        };
    }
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
    // A repair that found nothing to remove fixed nothing (#228).
    let repaired_issues = app
        .issues
        .iter()
        .filter(|i| i.is_fixed && i.nothing_to_remove.is_none())
        .count();

    if problems == 0 {
        apply_clean_result(state, app, failed_checks, repaired_issues);
        false
    } else {
        apply_problems_result(
            state,
            app,
            problems,
            repaired_issues,
            health_score,
            forecast_lines_buf,
        );
        true
    }
}

pub fn build_state(app: &App, models: &UiModels) -> EasyState {
    let failed_checks = failed_checks(app);
    let health_score = app.health_score();
    let (health_tone, health_word) = health_rating(health_score, !failed_checks.is_empty());
    let mut forecast_lines_buf: Vec<SharedString> = Vec::new();
    let mut state = EasyState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        subtitle:
            "Run a quick check to find common Windows, update, network, and storage problems."
                .into(),
        health_score: i32::from(health_score),
        has_health: false,
        health_tone,
        health_rating: health_word.into(),
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_status: SharedString::new(),
        progress_note: SharedString::new(),
        show_reassurance: false,
        reassurance_title: SharedString::new(),
        reassurance_detail: SharedString::new(),
        show_forecast: false,
        forecast_heading: if app.dry_run {
            "What a real repair would do".into()
        } else {
            "What Repair does".into()
        },
        forecast_lines: ModelRc::default(),
        pace_text: SharedString::new(),
        can_repair: false,
        repair_label: SharedString::new(),
        scan_is_primary: true,
        is_busy: !app.can_start_operation(),
        can_restart: app.can_start_operation(),
        dry_run: app.dry_run,
        safety_note: "Read-only scan — nothing is changed or deleted until you choose to repair."
            .into(),
        failed_repairs_text: SharedString::new(),
        left_alone_text: SharedString::new(),
        failed_checks_text: SharedString::new(),
        show_advanced_link: false,
        diff_summary: SharedString::new(),
        diff_badge: SharedString::new(),
        diff_tone: 0,
        show_copy_for_ai: false,
        ai_copied: app.is_ai_copied(),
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
    use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
    use slint::Model;
    use std::time::Instant;

    fn sample_issue(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "system_files",
            id,
            "System Files",
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    fn build(app: &App) -> EasyState {
        build_state(app, &UiModels::default())
    }

    #[test]
    fn stages_project_unscanned_scanning_repairing_and_restart() {
        // Stage 0: unscanned.
        let s0 = build(&App::new());
        assert_eq!(s0.stage, 0);
        assert!(!s0.has_health && s0.scan_is_primary && !s0.can_repair && !s0.show_advanced_link);

        // Stage 1: scanning — reassurance appears only once elapsed >= 30s.
        let mut scanning = App::new();
        scanning.scan.is_scanning = true;
        scanning.scan.overall_progress = 64;
        scanning.scan.started_at = Instant::now().checked_sub(Duration::from_secs(15));
        assert!(!build(&scanning).show_reassurance);

        scanning.scan.started_at = Instant::now().checked_sub(Duration::from_secs(45));
        for m in &mut scanning.scan.module_progress_list {
            m.is_done = true;
        }
        if let Some(first) = scanning.scan.module_progress_list.first_mut() {
            first.is_done = false;
            first.step = "Scanning component store".into();
        }
        let s1 = build(&scanning);
        assert_eq!(s1.stage, 1);
        assert!(!s1.progress_indeterminate && (s1.progress_fraction - 0.64).abs() < 0.01);
        assert!(s1.show_reassurance && !s1.reassurance_detail.is_empty());

        // Stage 2: repairing — reassurance with time estimate after 2 minutes.
        let mut repairing = App::new();
        repairing.repair.is_fixing = true;
        repairing.repair.total_to_fix = 3;
        repairing.repair.fixed_count = 1;
        repairing.repair.current_fix_title = "Repair component store".into();
        repairing.repair.step_percent = Some(50.0);
        repairing.repair.step_since = Instant::now().checked_sub(Duration::from_secs(180));
        let s2 = build(&repairing);
        assert_eq!(s2.stage, 2);
        assert!(s2.show_reassurance && !s2.reassurance_detail.is_empty());

        // Stage 4: restart takes precedence when only a reboot remains.
        let mut restart = App::new();
        restart.scan.duration = Some(Duration::from_secs(15));
        let mut reboot_issue =
            sample_issue("sys_dism_corrupt", Severity::Critical).with_requires_reboot(true);
        reboot_issue.is_fixed = true;
        reboot_issue.is_reboot_pending = true;
        restart.issues = vec![reboot_issue];
        assert!(asks_for_restart(&restart));
        let s4 = build(&restart);
        assert_eq!(s4.stage, 4);
        assert!(s4.can_restart && !s4.scan_is_primary);
    }

    #[test]
    fn result_stage_projects_issues_forecast_manual_only_dry_run_and_archived() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(20));

        let mut repairable = sample_issue("sys_dism_corrupt", Severity::Critical)
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_reclaimable_bytes(2 * 1024 * 1024 * 1024)
            .with_requires_reboot(true);
        repairable.is_selected = true;
        let mut manual = sample_issue("manual_issue", Severity::Warning);
        manual.is_selected = false;
        let mut failed = sample_issue("failed_issue", Severity::Warning);
        failed.fix_error = Some("Access denied".into());
        failed.is_selected = false;
        app.issues = vec![repairable, manual, failed];

        let state = build(&app);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline_tone, 3);
        assert!(state.can_repair && !state.scan_is_primary && state.show_forecast);
        assert!(state.forecast_lines.row_count() >= 2);
        assert!(!state.pace_text.is_empty());
        assert!(!state.failed_repairs_text.is_empty() && !state.left_alone_text.is_empty());
        assert!(state.show_advanced_link);

        // Advice-only: scan stays primary, no repair or forecast.
        let mut advice_app = App::new();
        advice_app.scan.duration = Some(Duration::from_secs(12));
        advice_app.issues = vec![sample_issue("smart_warn", Severity::Warning).with_advice_only()];
        let adv = build(&advice_app);
        assert_eq!(adv.headline_tone, 2);
        assert!(!adv.can_repair && adv.scan_is_primary && !adv.show_forecast);
        assert!(adv.show_advanced_link && !adv.left_alone_text.is_empty());

        // Dry run keeps repair enabled and omits real-repair pace text.
        let mut sim = App::new();
        sim.dry_run = true;
        sim.scan.duration = Some(Duration::from_secs(10));
        sim.issues = vec![sample_issue("storage_temp_bloat", Severity::Warning)];
        let sim_state = build(&sim);
        assert!(sim_state.dry_run && sim_state.can_repair && sim_state.pace_text.is_empty());

        // Archiving all findings excludes them from Easy mode open counts.
        let mut archived = App::new();
        archived.scan.duration = Some(Duration::from_secs(10));
        archived.issues = vec![sample_issue("a", Severity::Warning)];
        archived.archive_issue(0);
        let arch_state = build(&archived);
        assert_eq!(arch_state.stage, 3);
        assert_eq!(arch_state.headline_tone, 1);
        assert!(!arch_state.can_repair);
    }

    /// A check that could not run must never end in an all-clear.
    #[test]
    fn failed_checks_never_look_healthy() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(5));
        let healthy = build(&app);
        assert_eq!((healthy.headline_tone, healthy.health_tone), (1, 1));

        app.module_statuses[0].3 = crate::modules::ModuleStatus::Failed("access denied".into());
        let mut repaired = sample_issue("fixed", Severity::Warning);
        repaired.is_fixed = true;
        for issues in [vec![], vec![repaired]] {
            app.issues = issues;
            let state = build(&app);
            assert_eq!(
                (state.stage, state.headline_tone, state.health_tone),
                (3, 2, 2)
            );
            assert!(!state.failed_checks_text.is_empty() && state.show_advanced_link);
        }
    }

    #[test]
    fn nothing_to_remove_and_clean_scan_do_not_report_repaired_state() {
        let mut healthy = App::new();
        healthy.scan.duration = Some(Duration::from_secs(20));
        let healthy_state = build(&healthy);

        let mut repaired = App::new();
        repaired.scan.duration = Some(Duration::from_secs(20));
        let mut fixed = sample_issue("storage_temp_bloat", Severity::Warning);
        fixed.is_fixed = true;
        repaired.issues.push(fixed);
        repaired.repair.last_repair = Some((1, 0));
        let repaired_state = build(&repaired);
        assert_ne!(healthy_state.headline, repaired_state.headline);

        // Stale last_repair on a clean scan reports healthy, not repaired.
        healthy.repair.last_repair = Some((2, 0));
        assert_eq!(build(&healthy).headline, healthy_state.headline);

        // NothingToRemove with settled last_repair must report healthy, not repaired (#228).
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(18));
        let mut ntr = sample_issue("sys_clean_winsxs", Severity::Warning);
        ntr.record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
            "kept".into(),
        )));
        app.issues = vec![ntr];
        app.repair.last_repair = Some((1, 0));

        let ntr_state = build(&app);
        assert_eq!(ntr_state.stage, 3);
        assert_eq!(ntr_state.headline, healthy_state.headline);
        assert_ne!(ntr_state.headline, repaired_state.headline);
    }

    #[test]
    fn easy_action_enablement_tracks_central_operation_gate() {
        type Case = (&'static str, fn(&mut App), bool);
        let cases: [Case; 8] = [
            ("idle", |_| {}, false),
            ("scanning", |a| a.scan.is_scanning = true, true),
            ("fixing", |a| a.repair.is_fixing = true, true),
            ("restoring", |a| a.safety.is_restoring = true, true),
            ("updating", |a| a.is_updating = true, true),
            (
                "pending_update_restart",
                |a| a.update.restart_into = Some(std::path::PathBuf::from(r"C:\tmp\winmedic.exe")),
                true,
            ),
            (
                "quit_when_repairs_end",
                |a| {
                    a.is_updating = true;
                    a.request_quit();
                    a.is_updating = false;
                },
                true,
            ),
            ("should_quit", |a| a.should_quit = true, true),
        ];

        for (label, configure, expected_disabled) in cases {
            let mut app = App::new();
            configure(&mut app);
            let state = build(&app);
            assert_eq!(state.is_busy, expected_disabled, "{label}");
            assert_eq!(state.is_busy, !app.can_start_operation(), "{label}");
            assert_eq!(state.can_restart, !expected_disabled, "{label}");
            assert_eq!(state.can_restart, app.can_start_operation(), "{label}");
        }
    }
}
