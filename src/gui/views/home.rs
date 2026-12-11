//! Advanced mode Home view-model builder and shared formatting helpers.

use crate::app::App;
use crate::engine::issue::{Issue, Severity};
use crate::gui::bridge::LogKind;
use crate::gui::{HomeState, LogLine, ModuleCheckItem};
use crate::modules::ModuleStatus;
use crate::modules::devices::PRINT_QUEUE_STUCK;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::time::Duration;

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

pub fn build_state(app: &App, log_open: bool, log_kind: LogKind) -> HomeState {
    let open = app.issues.iter().filter(|i| !i.is_fixed).count();
    let selected = selected_for_repair(app);

    let mut state = HomeState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        body_text: "A scan looks for problems with system files, updates, network, storage, \
                    startup entries and more. It only reads - nothing is changed until you \
                    choose to repair something."
            .into(),
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_warn: false,
        progress_line: SharedString::new(),
        cancel_label: SharedString::new(),
        cancel_show_esc: !app.has_active_filters(),
        last_scan_text: SharedString::new(),
        health_text: format!("Health {} / 100", app.scan.health_score).into(),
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
        show_checks: app.scan.is_scanning || app.issues.is_empty(),
        checks_heading: format!(
            "What the scan checks ({})",
            app.scan.module_progress_list.len()
        )
        .into(),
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
        state.body_text = SharedString::new();
        state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
        state.progress_indeterminate = app.scan.overall_progress == 0;
        let mut parts = vec![format!("{}% complete", app.scan.overall_progress)];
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
    } else if has_scanned(app) {
        state.stage = 3;
        if open == 0 {
            state.headline = "No open findings".into();
            state.headline_tone = 1;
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
                "Tick what you want simulated, then click Simulate. A simulation changes \
                 nothing and creates no restore point."
                    .into()
            } else {
                let mut text = String::from("Tick what you want fixed, then click Repair.");
                if app.config.create_vss_before_repair {
                    text.push_str(
                        " A restore point is created first. It can undo changes to system \
                         files, the registry and programs.",
                    );
                    if deletes_ticked_files(app) {
                        text.push_str(" Deleted files do not come back.");
                    }
                } else {
                    text.push_str(" Restore points are switched off in Settings.");
                }
                text.into()
            };
        }

        state.last_scan_text = match (&app.scan.last_timestamp, app.scan.duration) {
            (Some(ts), Some(dur)) => {
                format!("Last scan: {ts} (took {})", format_duration(dur)).into()
            }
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
    }

    if !app.scan.is_scanning {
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

    // Build check rows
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
            let (status_text, status_tone) = match status {
                Some(ModuleStatus::Passed) if partly => ("Partly not checked".to_string(), 2),
                Some(ModuleStatus::Passed) => ("Passed".to_string(), 1),
                Some(ModuleStatus::Warning(n)) => (with_gap(plural(*n, "warning"), partly), 2),
                Some(ModuleStatus::Critical(n)) => {
                    (with_gap(plural(*n, "critical finding"), partly), 3)
                }
                Some(ModuleStatus::Failed(err)) => (format!("Failed: {err}"), 3),
                _ => ("Not checked yet".to_string(), 0),
            };
            let elapsed_text = module
                .step_elapsed()
                .filter(|e| *e >= Duration::from_secs(3))
                .map(|e| format!("({})", format_duration(e)))
                .unwrap_or_default();

            ModuleCheckItem {
                id: module.id.clone().into(),
                name: module.name.clone().into(),
                percent: f32::from(module.percent) / 100.0,
                is_done: module.is_done,
                has_failure: module.failure.is_some(),
                step_text: if module.step.is_empty() {
                    "Waiting".into()
                } else {
                    module.step.clone().into()
                },
                elapsed_text: elapsed_text.into(),
                status_text: status_text.into(),
                status_tone,
            }
        })
        .collect();
    state.checks = ModelRc::from(Rc::new(VecModel::from(checks)));

    if log_open {
        let lines: Vec<LogLine> = match log_kind {
            LogKind::Scan => app
                .scan
                .log_messages
                .iter()
                .map(|line| LogLine {
                    text: line.clone().into(),
                    tone: 0,
                })
                .collect(),
            LogKind::Repair => app
                .repair
                .console_lines
                .iter()
                .map(|line| {
                    let tone = if line.contains("[X]") || line.contains("Failed") {
                        2
                    } else if line.contains("[OK]") {
                        1
                    } else {
                        0
                    };
                    LogLine {
                        text: line.clone().into(),
                        tone,
                    }
                })
                .collect(),
        };
        state.log_lines = ModelRc::from(Rc::new(VecModel::from(lines)));
    }

    state
}
