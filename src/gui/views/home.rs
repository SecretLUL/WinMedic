//! Advanced mode Home view-model builder and shared formatting helpers.

use crate::app::App;
use crate::app::state::ModuleScanProgress;
use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::ScanDiff;
use crate::gui::bridge::{LogKind, UiModels, sync_vec_model};
use crate::gui::{HomeState, LogLine, ModuleCheckItem};
use crate::modules::ModuleStatus;
use crate::modules::devices::PRINT_QUEUE_STUCK;
use slint::SharedString;
use std::time::Duration;

const MAX_VISIBLE_LOG_LINES: usize = 500;

pub(super) fn repair_label(dry_run: bool, selected: usize, noun: &str) -> String {
    match (dry_run, selected) {
        (_, 0) => "Repair".to_string(),
        (true, n) => format!("Simulate {}", plural(n, "repair")),
        (false, n) => format!("Repair {}", plural(n, noun)),
    }
}

pub(crate) fn deletes_files(issue: &Issue) -> bool {
    issue.deletes_files
        || issue.reclaimable_bytes.is_some()
        || matches!(
            issue.id.as_str(),
            "sys_clean_winsxs" | "storage_icon_cache_bloated" | PRINT_QUEUE_STUCK
        )
}

pub(super) fn deletes_ticked_files(app: &App) -> bool {
    app.issues
        .iter()
        .any(|i| i.will_repair() && deletes_files(i))
}

pub(super) fn failed_checks(app: &App) -> Vec<&str> {
    app.module_statuses
        .iter()
        .filter(|(.., status)| matches!(status, ModuleStatus::Failed(_)))
        .map(|(_, name, ..)| name.as_str())
        .collect()
}

/// Health rating tone (`1=green`, `2=amber`, `3=red`); incomplete scans never show green.
pub(super) fn health_rating(score: u8, incomplete: bool) -> (i32, &'static str) {
    match (score, incomplete) {
        (80.., true) => (2, "Incomplete"),
        (80.., false) => (1, "Good"),
        (50.., _) => (2, "Fair"),
        _ => (3, "Needs attention"),
    }
}

pub(super) fn worst_severity_tone(severities: impl IntoIterator<Item = Severity>) -> i32 {
    let mut tone = 4;
    for s in severities {
        match s {
            Severity::Critical => return 3,
            Severity::Warning => tone = 2,
            Severity::Info => {}
        }
    }
    tone
}

pub(crate) fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

pub fn format_duration(duration: Duration) -> String {
    let s = duration.as_secs();
    if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn with_gap(findings: String, partly: bool) -> String {
    if partly {
        format!("{findings}, partly not checked")
    } else {
        findings
    }
}

// 0=default, 1=green, 2=red, 3=amber.
fn classify_log_tone(line: &str) -> i32 {
    if ["[X]", "[FAIL]", "[ERROR]", "Failed", "Error:", "CRITICAL"]
        .iter()
        .any(|p| line.contains(p))
    {
        2
    } else if [
        "[!]",
        "[WARN]",
        "Warning",
        "Skipped",
        "Cancelled",
        "Simulated",
    ]
    .iter()
    .any(|p| line.contains(p))
    {
        3
    } else if ["[OK]", "Passed", "Fixed", "repaired", "Complete"]
        .iter()
        .any(|p| line.contains(p))
    {
        1
    } else {
        0
    }
}

pub(crate) fn format_scan_diff(diff: &ScanDiff) -> (String, String, i32) {
    let summary = format!(
        "Since last scan: {} resolved · {} still open · {} new",
        diff.resolved.len(),
        diff.persisting.len(),
        diff.new.len()
    );
    let delta = diff.health_score_delta();
    let (badge, tone) = if delta > 0 {
        (format!("+{delta} health"), 1)
    } else if delta < 0 {
        (format!("{delta} health"), 3)
    } else if !diff.resolved.is_empty() && diff.new.is_empty() {
        ("Improved".to_string(), 1)
    } else if !diff.new.is_empty() {
        ("New findings".to_string(), 2)
    } else {
        ("Unchanged".to_string(), 0)
    };
    (summary, badge, tone)
}

fn apply_scanning_stage(state: &mut HomeState, app: &App) {
    state.stage = 1;
    state.headline = "Scanning this PC...".into();
    state.headline_tone = 4;
    state.body_text = SharedString::new();
    state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
    state.progress_indeterminate = app.scan.overall_progress == 0;
    let done = app
        .scan
        .module_progress_list
        .iter()
        .filter(|m| m.is_done)
        .count();
    let total = app.scan.module_progress_list.len();
    let mut parts = vec![format!("{}% complete", app.scan.overall_progress)];
    if total > 0 {
        parts.push(format!("{done} of {total} modules finished"));
    }
    if let Some(elapsed) = app.scan_elapsed() {
        parts.push(format!("running for {}", format_duration(elapsed)));
    }
    state.progress_line = parts.join(" · ").into();
    state.cancel_label = "Cancel scan".into();
}

fn apply_repairing_stage(state: &mut HomeState, app: &App) {
    state.stage = 2;
    state.headline = if app.dry_run {
        "Simulating repairs..."
    } else {
        "Repairing..."
    }
    .into();
    state.headline_tone = if app.repair.failed_count > 0 { 2 } else { 4 };
    state.body_text = SharedString::new();
    let done = app.repair.fixed_count + app.repair.failed_count;
    state.progress_fraction = app.repair_fraction();
    state.progress_indeterminate = state.progress_fraction <= 0.0;
    state.progress_warn = app.repair.failed_count > 0;
    let mut line = format!("{done} of {} done", app.repair.total_to_fix);
    if !app.repair.current_fix_title.is_empty() {
        line.push_str(&format!(" · now: {}", app.repair.current_fix_title));
    }
    if let Some(percent) = app.repair.step_percent {
        line.push_str(&format!(" · {percent:.0}%"));
    }
    if let Some(elapsed) = app.repair_step_elapsed() {
        line.push_str(&format!(" · running for {}", format_duration(elapsed)));
    }
    state.progress_line = line.into();
    state.cancel_label = "Cancel repair".into();
}

fn apply_scanned_stage(
    state: &mut HomeState,
    app: &App,
    open: usize,
    selected: usize,
    failed_checks: usize,
) {
    state.stage = 3;
    if open == 0 {
        if failed_checks > 0 {
            state.headline = format!(
                "No open findings, but {} could not run",
                plural(failed_checks, "check")
            )
            .into();
            state.headline_tone = 2;
        } else {
            state.headline = "No open findings".into();
            state.headline_tone = 1;
        }
        state.body_text = SharedString::new();
    } else {
        state.headline = format!(
            "{open} open {}",
            if open == 1 { "finding" } else { "findings" }
        )
        .into();
        state.headline_tone = worst_severity_tone(
            app.issues
                .iter()
                .filter(|i| !i.is_fixed)
                .map(|i| i.severity),
        );
        state.body_text = if app.dry_run {
            "Simulation mode is active — no system changes or restore points will be made.".into()
        } else if app.config.create_vss_before_repair {
            if deletes_ticked_files(app) {
                "A System Restore point is created before repairs run. Deleted files cannot be recovered.".into()
            } else {
                "A System Restore point is created automatically before repairs run.".into()
            }
        } else {
            "System Restore points are switched off in Settings.".into()
        };
        let hidden = app.selected_but_hidden();
        if hidden > 0 {
            state.body_text = format!(
                "The filter hides {hidden} of the {} selected. Repair includes them.",
                plural(selected, "finding")
            )
            .into();
            state.body_is_caution = true;
        }
    }

    state.last_scan_text = match (&app.scan.last_timestamp, app.scan.duration) {
        (Some(ts), Some(dur)) => format!("Last scan: {ts} ({})", format_duration(dur)).into(),
        (Some(ts), None) => format!("Last scan: {ts}").into(),
        (None, Some(dur)) => format!("Last scan took {}", format_duration(dur)).into(),
        (None, None) => SharedString::new(),
    };
    if let Some((repaired, failed)) = app.repair.last_repair {
        state.has_last_repair = true;
        state.last_repaired_text = format!("{repaired} repaired").into();
        if failed > 0 {
            state.last_failed_text = format!("{failed} failed").into();
        }
    }
    if let Some(planned) = app.repair.last_simulation.filter(|_| app.dry_run) {
        state.last_simulation_text = format!("Last simulation: {planned} planned").into();
    }
    if let Some(ref diff) = app.scan.last_diff {
        let (summary, badge, tone) = format_scan_diff(diff);
        state.diff_summary = summary.into();
        state.diff_badge = badge.into();
        state.diff_tone = tone;
    }
}

fn build_check_row(
    m: &ModuleScanProgress,
    status: Option<&ModuleStatus>,
    partly: bool,
    scanning: bool,
    scanned: bool,
) -> ModuleCheckItem {
    let (status_text, status_tone, has_failure, step_text, elapsed_text, percent, is_done) =
        if scanning {
            let (st, tone) = if m.failure.is_some() {
                ("Failed".to_string(), 3)
            } else if m.is_done {
                match status {
                    Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                    Some(ModuleStatus::Passed) => ("Done".to_string(), 1),
                    Some(ModuleStatus::Warning(n)) => (plural(*n, "warning"), 2),
                    Some(ModuleStatus::Critical(n)) => (format!("{n} critical"), 3),
                    Some(ModuleStatus::Failed(_)) => ("Failed".to_string(), 3),
                    _ => ("Done".to_string(), 1),
                }
            } else if !m.step.is_empty() || m.percent > 0 {
                (format!("Running ({}%)", m.percent), 4)
            } else {
                ("Waiting".to_string(), 0)
            };
            let fail = m.failure.is_some() || matches!(status, Some(ModuleStatus::Failed(_)));
            let step = match (&m.failure, status) {
                (Some(e), _) | (None, Some(ModuleStatus::Failed(e))) => e.clone(),
                _ if m.is_done => String::new(),
                _ => m.step.clone(),
            };
            let elapsed = m
                .step_elapsed()
                .filter(|e| *e >= Duration::from_secs(3))
                .map(|e| format!("({})", format_duration(e)))
                .unwrap_or_default();
            let pct = if m.is_done && !fail {
                1.0
            } else {
                f32::from(m.percent) / 100.0
            };
            (st, tone, fail, step, elapsed, pct, m.is_done)
        } else {
            let (st, tone) = match status {
                Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                Some(ModuleStatus::Passed) => ("Passed".to_string(), 1),
                Some(ModuleStatus::Warning(n)) => (with_gap(plural(*n, "warning"), partly), 2),
                Some(ModuleStatus::Critical(n)) => {
                    (with_gap(plural(*n, "critical finding"), partly), 3)
                }
                Some(ModuleStatus::Failed(_)) => ("Failed".to_string(), 3),
                Some(ModuleStatus::Scanning) => ("Running".to_string(), 4),
                Some(ModuleStatus::Idle) | None if scanned => ("Skipped".to_string(), 0),
                _ => (String::new(), 0),
            };
            let fail = matches!(status, Some(ModuleStatus::Failed(_)));
            let step = match status {
                Some(ModuleStatus::Failed(e)) => e.clone(),
                _ => String::new(),
            };
            let pct = if matches!(
                status,
                Some(ModuleStatus::Passed | ModuleStatus::Warning(_) | ModuleStatus::Critical(_))
            ) {
                1.0
            } else {
                0.0
            };
            let done = !matches!(
                status,
                Some(ModuleStatus::Idle | ModuleStatus::Scanning) | None
            );
            (st, tone, fail, step, String::new(), pct, done)
        };
    ModuleCheckItem {
        id: m.id.clone().into(),
        name: m.name.clone().into(),
        percent,
        is_done,
        has_failure,
        step_text: step_text.into(),
        elapsed_text: elapsed_text.into(),
        status_text: status_text.into(),
        status_tone,
    }
}

pub fn build_state(app: &App, log_open: bool, log_kind: LogKind, models: &UiModels) -> HomeState {
    let open = app.open_issue_count();
    let selected = app.selected_for_repair_count();
    let scanned = app.has_scanned();
    let failed_checks = failed_checks(app).len();
    let health_score = app.health_score();
    let (health_tone, health_word) = health_rating(health_score, failed_checks > 0);
    let show_checks = app.scan.is_scanning || app.issues.is_empty();

    let failed_notices_vec: Vec<SharedString> = if show_checks {
        Vec::new()
    } else {
        app.module_statuses
            .iter()
            .filter_map(|(_, name, _, status)| match status {
                ModuleStatus::Failed(r) => Some(format!("{name} could not be checked: {r}").into()),
                _ => None,
            })
            .collect()
    };

    let mut state = HomeState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        body_text: "A scan checks system files, updates, network, storage, startup entries and more. It only reads — nothing is changed until you choose to repair.".into(),
        cancel_show_esc: !app.has_active_filters(),
        health_text: format!("Health {} / 100 · {health_word}", health_score).into(),
        health_tone,
        open_count: open as i32,
        selected_count: selected as i32,
        repair_label: repair_label(app.dry_run, selected, "finding").into(),
        dry_run: app.dry_run,
        is_busy: !app.can_start_operation(),
        failed_notices: sync_vec_model(&models.failed_notices, &failed_notices_vec),
        ai_copied: app.is_ai_copied(),
        show_checks,
        checks_heading: format!(
            "{} ({} modules)",
            if app.scan.is_scanning { "Diagnostic progress" } else { "Diagnostic modules" },
            app.scan.module_progress_list.len()
        )
        .into(),
        checks_caption: if app.scan.is_scanning {
            "Checks run side by side".into()
        } else if !scanned {
            "Ready to inspect your PC".into()
        } else if failed_checks > 0 {
            format!("{} could not run", plural(failed_checks, "check")).into()
        } else if !app.scan.not_checked.is_empty() {
            "No findings, but some checks are incomplete".into()
        } else {
            "All checks passed".into()
        },
        log_open,
        log_kind: i32::from(log_kind == LogKind::Repair),
        ..HomeState::default()
    };

    if app.scan.is_scanning {
        apply_scanning_stage(&mut state, app);
    } else if app.repair.is_fixing {
        apply_repairing_stage(&mut state, app);
    } else if scanned {
        apply_scanned_stage(&mut state, app, open, selected, failed_checks);
    }

    let checks: Vec<ModuleCheckItem> = app
        .scan
        .module_progress_list
        .iter()
        .map(|module| {
            let status = app
                .module_statuses
                .iter()
                .find(|(id, ..)| *id == module.id)
                .map(|(.., s)| s);
            let partly = app
                .scan
                .not_checked
                .iter()
                .any(|n| n.module_id == module.id);
            build_check_row(module, status, partly, app.scan.is_scanning, scanned)
        })
        .collect();
    state.checks = sync_vec_model(&models.checks, &checks);

    // Always project log lines so the `Logs (N)` counter stays live while collapsed.
    let source = match log_kind {
        LogKind::Scan => &app.scan.log_messages,
        LogKind::Repair => &app.repair.console_lines,
    };
    let lines: Vec<LogLine> = source
        .iter()
        .skip(source.len().saturating_sub(MAX_VISIBLE_LOG_LINES))
        .map(|l| LogLine {
            text: l.clone().into(),
            tone: classify_log_tone(l),
        })
        .collect();
    state.log_lines = sync_vec_model(&models.log_lines, &lines);
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;
    use slint::Model;

    fn sample_issue(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "system_integrity",
            id,
            "System Files",
            severity,
            RiskScore::Low,
            "d",
            "t",
            "f",
            vec![],
        )
    }

    fn build(app: &App) -> HomeState {
        build_state(app, false, LogKind::Scan, &UiModels::default())
    }

    #[test]
    fn home_stage_checks_and_deletes_files_invariants() {
        let mut app = App::new();
        app.scan.log_messages.clear();
        for msg in ["[OK] Passed", "[WARN] Cache", "[X] Failed"] {
            app.scan.log_messages.push_back(msg.into());
        }
        let s0 = build(&app);
        let tones: Vec<_> = (0..s0.log_lines.row_count())
            .map(|i| s0.log_lines.row_data(i).unwrap().tone)
            .collect();
        assert_eq!((s0.stage, tones), (0, vec![1, 3, 2]));

        app.scan.is_scanning = true;
        app.scan.module_progress_list[0].is_done = true;
        app.scan.module_progress_list[1].percent = 55;
        app.scan.module_progress_list[2].is_done = true;
        app.scan.module_progress_list[2].failure = Some("denied".into());
        let s1 = build(&app);
        assert_eq!(
            (
                s1.stage,
                s1.checks.row_data(0).unwrap().status_tone,
                s1.checks.row_data(1).unwrap().status_tone,
                s1.checks.row_data(2).unwrap().status_tone
            ),
            (1, 1, 4, 3)
        );

        app.scan.is_scanning = false;
        app.scan.duration = Some(Duration::from_secs(74));
        app.module_statuses
            .iter_mut()
            .for_each(|s| s.3 = ModuleStatus::Passed);
        app.scan.not_checked = crate::modules::NotChecked::of("system_cleaner", &["skip".into()]);
        let partial = build(&app);
        let cleaner = (0..partial.checks.row_count())
            .map(|i| partial.checks.row_data(i).unwrap())
            .find(|c| c.id == "system_cleaner")
            .unwrap();
        assert_ne!(cleaner.status_tone, 1);

        assert!(deletes_files(
            &sample_issue("storage_temp_bloat", Severity::Info).with_reclaimable_bytes(1024)
        ));
        assert!(deletes_files(
            &sample_issue("custom", Severity::Info).with_deletes_files(true)
        ));
        for id in [
            "sys_clean_winsxs",
            "storage_icon_cache_bloated",
            PRINT_QUEUE_STUCK,
        ] {
            assert!(deletes_files(&sample_issue(id, Severity::Info)));
        }
        assert!(!deletes_files(&sample_issue(
            "net_dns_failure",
            Severity::Warning
        )));
    }
}
