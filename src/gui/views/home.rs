//! Advanced mode Home view-model builder and shared formatting helpers.

use crate::app::App;
use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::ScanDiff;
use crate::gui::bridge::LogKind;
use crate::gui::{HomeState, LogLine, ModuleCheckItem};
use crate::modules::ModuleStatus;
use crate::modules::devices::PRINT_QUEUE_STUCK;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::time::Duration;

/// Maximum number of log lines projected into the Slint collapsible log drawer.
const MAX_VISIBLE_LOG_LINES: usize = 500;

pub(super) fn selected_for_repair(app: &App) -> usize {
    app.issues.iter().filter(|i| i.will_repair()).count()
}

/// What the repair button says: how many, and whether it only simulates.
pub(super) fn repair_label(dry_run: bool, selected: usize, noun: &str) -> String {
    match (dry_run, selected) {
        (_, 0) => "Repair".to_string(),
        (true, n) => format!("Simulate {}", plural(n, "repair")),
        (false, n) => format!("Repair {}", plural(n, noun)),
    }
}

/// Whether repairing `issue` deletes files.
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

pub(super) fn has_scanned(app: &App) -> bool {
    app.scan.duration.is_some() || app.scan.last_timestamp.is_some() || !app.issues.is_empty()
}

/// The checks of the last scan that failed to run at all, by name.
pub(super) fn failed_checks(app: &App) -> Vec<&str> {
    app.module_statuses
        .iter()
        .filter(|(.., status)| matches!(status, ModuleStatus::Failed(_)))
        .map(|(_, name, ..)| name.as_str())
        .collect()
}

/// The tone and the word for a health score, the same in both modes:
/// `1 = green` from 80, `2 = amber` from 50, `3 = red` below.
///
/// A score is only as good as the checks behind it, so while some of them
/// could not run it is never green.
pub(super) fn health_rating(score: u8, incomplete: bool) -> (i32, &'static str) {
    match (score, incomplete) {
        (80.., true) => (2, "Incomplete"),
        (80.., false) => (1, "Good"),
        (50.., _) => (2, "Fair"),
        _ => (3, "Needs attention"),
    }
}

pub(crate) fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// `1m 04s` rather than `64.213s`.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

fn with_gap(findings: String, partly: bool) -> String {
    if partly {
        format!("{findings}, partly not checked")
    } else {
        findings
    }
}

/// Classify a scan or repair log line into a semantic tone for monospace display:
/// `0 = default`, `1 = green`, `2 = red`, `3 = amber`.
fn classify_log_tone(line: &str) -> i32 {
    if line.contains("[X]")
        || line.contains("[FAIL]")
        || line.contains("[ERROR]")
        || line.contains("Failed")
        || line.contains("Error:")
        || line.contains("CRITICAL")
    {
        2
    } else if line.contains("[!]")
        || line.contains("[WARN]")
        || line.contains("Warning")
        || line.contains("Skipped")
        || line.contains("Cancelled")
        || line.contains("Simulated")
    {
        3
    } else if line.contains("[OK]")
        || line.contains("Passed")
        || line.contains("Fixed")
        || line.contains("repaired")
        || line.contains("Complete")
    {
        1
    } else {
        0
    }
}

/// Format a compact, calm single-line before/after scan diff plus a semantic
/// badge (`0 = neutral, 1 = green, 2 = amber, 3 = red`) for Easy & Advanced
/// mode headers.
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

pub fn build_state(app: &App, log_open: bool, log_kind: LogKind) -> HomeState {
    let open = app.issues.iter().filter(|i| !i.is_fixed).count();
    let selected = selected_for_repair(app);
    let scanned = has_scanned(app);
    let failed_checks = failed_checks(app).len();
    let health_score = app.health_score();
    let (health_tone, health_word) = health_rating(health_score, failed_checks > 0);
    let show_checks = app.scan.is_scanning || app.issues.is_empty();

    let mut state = HomeState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        body_text: "A scan checks system files, updates, network, storage, startup entries and \
                    more. It only reads — nothing is changed until you choose to repair."
            .into(),
        body_is_caution: false,
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_warn: false,
        progress_line: SharedString::new(),
        cancel_label: SharedString::new(),
        cancel_show_esc: !app.has_active_filters(),
        last_scan_text: SharedString::new(),
        health_text: format!("Health {} / 100 · {health_word}", health_score).into(),
        health_tone,
        has_last_repair: false,
        last_repaired_text: SharedString::new(),
        last_failed_text: SharedString::new(),
        last_simulation_text: SharedString::new(),
        open_count: open as i32,
        selected_count: selected as i32,
        repair_label: repair_label(app.dry_run, selected, "finding").into(),
        dry_run: app.dry_run,
        is_busy: app.is_busy(),
        failed_notices: ModelRc::default(),
        diff_summary: SharedString::new(),
        diff_badge: SharedString::new(),
        diff_tone: 0,
        ai_copied: app.is_ai_copied(),
        show_checks,
        checks_heading: if app.scan.is_scanning {
            format!(
                "Diagnostic progress ({} modules)",
                app.scan.module_progress_list.len()
            )
            .into()
        } else {
            format!(
                "Diagnostic modules ({})",
                app.scan.module_progress_list.len()
            )
            .into()
        },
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
        checks: ModelRc::default(),
        log_open,
        log_kind: match log_kind {
            LogKind::Scan => 0,
            LogKind::Repair => 1,
        },
        log_lines: ModelRc::default(),
    };

    if app.scan.is_scanning {
        state.stage = 1;
        state.headline = "Scanning this PC...".into();
        state.headline_tone = 4;
        state.body_text = SharedString::new();
        state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
        state.progress_indeterminate = app.scan.overall_progress == 0;
        let done_modules = app
            .scan
            .module_progress_list
            .iter()
            .filter(|m| m.is_done)
            .count();
        let total_modules = app.scan.module_progress_list.len();
        let mut parts = vec![format!("{}% complete", app.scan.overall_progress)];
        if total_modules > 0 {
            parts.push(format!(
                "{done_modules} of {total_modules} modules finished"
            ));
        }
        if let Some(elapsed) = app.scan_elapsed() {
            parts.push(format!("running for {}", format_duration(elapsed)));
        }
        state.progress_line = parts.join(" · ").into();
        state.cancel_label = "Cancel scan".into();
    } else if app.repair.is_fixing {
        state.stage = 2;
        state.headline = if app.dry_run {
            "Simulating repairs...".into()
        } else {
            "Repairing...".into()
        };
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
    } else if scanned {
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
            let worst = [Severity::Critical, Severity::Warning, Severity::Info]
                .into_iter()
                .find(|s| app.issues.iter().any(|i| !i.is_fixed && i.severity == *s))
                .unwrap_or(Severity::Info);
            state.headline = format!(
                "{open} open {}",
                if open == 1 { "finding" } else { "findings" }
            )
            .into();
            state.headline_tone = match worst {
                Severity::Critical => 3,
                Severity::Warning => 2,
                Severity::Info => 4,
            };
            state.body_text = if app.dry_run {
                "Simulation mode is active — no system changes or restore points will be made."
                    .into()
            } else if app.config.create_vss_before_repair {
                if deletes_ticked_files(app) {
                    "A System Restore point is created before repairs run. Deleted files cannot be recovered."
                        .into()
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

    // With the list of checks on screen, each failed one says why in its row.
    if !show_checks {
        let notices: Vec<SharedString> = app
            .module_statuses
            .iter()
            .filter_map(|(_, name, _, status)| match status {
                ModuleStatus::Failed(reason) => {
                    Some(format!("{name} could not be checked: {reason}").into())
                }
                _ => None,
            })
            .collect();
        state.failed_notices = ModelRc::from(Rc::new(VecModel::from(notices)));
    }

    // Build per-module progress / status rows.
    let checks: Vec<ModuleCheckItem> = app
        .scan
        .module_progress_list
        .iter()
        .map(|module| {
            let status = app
                .module_statuses
                .iter()
                .find(|(id, ..)| *id == module.id)
                .map(|(.., status)| status);
            let partly = app
                .scan
                .not_checked
                .iter()
                .any(|n| n.module_id == module.id);
            let (status_text, status_tone) = if app.scan.is_scanning {
                if module.failure.is_some() {
                    ("Failed".to_string(), 3)
                } else if module.is_done {
                    match status {
                        Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                        Some(ModuleStatus::Passed) => ("Done".to_string(), 1),
                        Some(ModuleStatus::Warning(n)) => (plural(*n, "warning"), 2),
                        Some(ModuleStatus::Critical(n)) => (format!("{n} critical"), 3),
                        Some(ModuleStatus::Failed(_)) => ("Failed".to_string(), 3),
                        _ => ("Done".to_string(), 1),
                    }
                } else if !module.step.is_empty() || module.percent > 0 {
                    (format!("Running ({}%)", module.percent), 4)
                } else {
                    ("Waiting".to_string(), 0)
                }
            } else {
                match status {
                    Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                    Some(ModuleStatus::Passed) => ("Passed".to_string(), 1),
                    Some(ModuleStatus::Warning(n)) => (with_gap(plural(*n, "warning"), partly), 2),
                    Some(ModuleStatus::Critical(n)) => {
                        (with_gap(plural(*n, "critical finding"), partly), 3)
                    }
                    Some(ModuleStatus::Failed(_)) => ("Failed".to_string(), 3),
                    Some(ModuleStatus::Scanning) => ("Running".to_string(), 4),
                    Some(ModuleStatus::Idle) | None => {
                        if scanned {
                            ("Skipped".to_string(), 0)
                        } else {
                            (String::new(), 0)
                        }
                    }
                }
            };

            let elapsed_text = if app.scan.is_scanning {
                module
                    .step_elapsed()
                    .filter(|e| *e >= Duration::from_secs(3))
                    .map(|e| format!("({})", format_duration(e)))
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let has_failure = if app.scan.is_scanning {
                module.failure.is_some() || matches!(status, Some(ModuleStatus::Failed(_)))
            } else {
                matches!(status, Some(ModuleStatus::Failed(_)))
            };

            let step_text = if app.scan.is_scanning {
                match (&module.failure, status) {
                    (Some(err), _) | (None, Some(ModuleStatus::Failed(err))) => err.clone(),
                    _ if module.is_done => String::new(),
                    _ => module.step.clone(),
                }
            } else {
                match status {
                    Some(ModuleStatus::Failed(err)) => err.clone(),
                    _ => String::new(),
                }
            };

            let is_done = if app.scan.is_scanning {
                module.is_done
            } else {
                !matches!(
                    status,
                    Some(ModuleStatus::Idle | ModuleStatus::Scanning) | None
                )
            };

            let percent = if app.scan.is_scanning {
                if module.is_done && !has_failure {
                    1.0
                } else {
                    f32::from(module.percent) / 100.0
                }
            } else if matches!(
                status,
                Some(ModuleStatus::Passed | ModuleStatus::Warning(_) | ModuleStatus::Critical(_))
            ) {
                1.0
            } else {
                0.0
            };

            ModuleCheckItem {
                id: module.id.clone().into(),
                name: module.name.clone().into(),
                percent,
                is_done,
                has_failure,
                step_text: step_text.into(),
                elapsed_text: elapsed_text.into(),
                status_text: status_text.into(),
                status_tone,
            }
        })
        .collect();
    state.checks = ModelRc::from(Rc::new(VecModel::from(checks)));

    // Always project active log lines so the header card's `Logs (N)` counter
    // stays live even when the collapsible log drawer is closed.
    let source = match log_kind {
        LogKind::Scan => &app.scan.log_messages,
        LogKind::Repair => &app.repair.console_lines,
    };
    let skip = source.len().saturating_sub(MAX_VISIBLE_LOG_LINES);
    let lines: Vec<LogLine> = source
        .iter()
        .skip(skip)
        .map(|line| LogLine {
            text: line.clone().into(),
            tone: classify_log_tone(line),
        })
        .collect();
    state.log_lines = ModelRc::from(Rc::new(VecModel::from(lines)));

    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;
    use slint::Model;

    fn sample_issue(id: &str, severity: Severity, selected: bool) -> Issue {
        let mut issue = Issue::new(
            id,
            "system_integrity",
            format!("Sample {id}"),
            "System Files",
            severity,
            RiskScore::Low,
            "Plain description",
            "Details",
            "Fix",
            vec!["Step".into()],
        );
        issue.is_selected = selected;
        issue
    }

    #[test]
    fn stages_logs_and_module_progress_project_cleanly() {
        // Stage 0: unscanned + collapsed log tones.
        let mut app = App::new();
        app.scan.log_messages.clear();
        for msg in ["[OK] Passed", "[WARN] Cache", "[X] Failed"] {
            app.scan.log_messages.push_back(msg.into());
        }
        let s0 = build_state(&app, false, LogKind::Scan);
        assert_eq!(s0.stage, 0);
        assert!(s0.show_checks && s0.checks.row_count() > 0 && !s0.log_open);
        assert_eq!(
            (0..s0.log_lines.row_count())
                .map(|i| s0.log_lines.row_data(i).unwrap().tone)
                .collect::<Vec<_>>(),
            vec![1, 3, 2]
        );

        // Stage 1: scanning per-module progress tones and failure flag.
        app.scan.is_scanning = true;
        app.scan.overall_progress = 42;
        if let Some(m) = app.scan.module_progress_list.get_mut(0) {
            m.is_done = true;
            m.percent = 100;
        }
        if let Some(m) = app.scan.module_progress_list.get_mut(1) {
            m.percent = 55;
            m.step = "Scanning".into();
        }
        if let Some(m) = app.scan.module_progress_list.get_mut(2) {
            m.is_done = true;
            m.failure = Some("Access denied".into());
        }
        let s1 = build_state(&app, false, LogKind::Scan);
        assert_eq!(s1.stage, 1);
        assert!(s1.show_checks);
        assert_eq!(s1.checks.row_data(0).unwrap().status_tone, 1);
        assert_eq!(s1.checks.row_data(1).unwrap().status_tone, 4);
        assert!(s1.checks.row_data(2).unwrap().has_failure);
        assert_eq!(s1.checks.row_data(2).unwrap().status_tone, 3);

        // Stage 3: result header counts & severity tone.
        app.scan.is_scanning = false;
        app.scan.duration = Some(Duration::from_secs(74));
        app.issues = vec![
            sample_issue("a", Severity::Critical, true),
            sample_issue("b", Severity::Warning, true),
            sample_issue("c", Severity::Info, false),
        ];
        let s3 = build_state(&app, false, LogKind::Scan);
        assert_eq!(s3.stage, 3);
        assert!(!s3.show_checks && s3.headline_tone == 3);
        assert_eq!((s3.open_count, s3.selected_count), (3, 2));
    }

    #[test]
    fn idle_checks_follow_module_statuses_and_mark_partial_not_checked() {
        let mut app = App::new();
        app.scan.last_timestamp = Some("2026-12-15 10:00:00".into());
        app.scan.duration = Some(Duration::from_secs(18));
        for status in &mut app.module_statuses {
            status.3 = ModuleStatus::Passed;
        }
        // Stale progress failure/step must be ignored when idle.
        if let Some(first) = app.scan.module_progress_list.get_mut(0) {
            first.is_done = true;
            first.failure = Some("DISM timed out".into());
            first.step = "Failed - DISM timed out".into();
        }
        let clean = build_state(&app, false, LogKind::Scan);
        assert!(clean.show_checks);
        for idx in 0..clean.checks.row_count() {
            let row = clean.checks.row_data(idx).unwrap();
            assert_eq!(row.status_tone, 1);
            assert!(!row.has_failure && row.step_text.is_empty());
        }

        // A module with not_checked entries must NOT appear as Passed (tone 1).
        app.scan.not_checked =
            crate::modules::NotChecked::of("system_cleaner", &["DISM skipped".into()]);
        let partial = build_state(&app, false, LogKind::Scan);
        let cleaner = (0..partial.checks.row_count())
            .map(|i| partial.checks.row_data(i).unwrap())
            .find(|c| c.id.as_str() == "system_cleaner")
            .expect("system_cleaner row");
        assert_ne!(cleaner.status_tone, 1);
    }

    #[test]
    fn deletes_files_classifies_cleanup_and_non_destructive_issues() {
        for id in [
            "storage_temp_bloat",
            "wu_cache_bloat",
            "crash_stale_dumps",
            "sys_clean_recycle_bin",
            "sys_clean_system_temp",
        ] {
            let cleanup = sample_issue(id, Severity::Info, true).with_reclaimable_bytes(1024);
            assert!(deletes_files(&cleanup), "{id}");
        }
        for id in [
            "sys_clean_winsxs",
            "storage_icon_cache_bloated",
            PRINT_QUEUE_STUCK,
        ] {
            assert!(
                deletes_files(&sample_issue(id, Severity::Info, true)),
                "{id}"
            );
        }
        assert!(deletes_files(
            &sample_issue("custom_cleanup", Severity::Info, true).with_deletes_files(true)
        ));
        for id in ["net_dns_failure", "pagefile_disabled", "reg_orphaned_run_x"] {
            assert!(
                !deletes_files(&sample_issue(id, Severity::Warning, true)),
                "{id}"
            );
        }
    }
}
