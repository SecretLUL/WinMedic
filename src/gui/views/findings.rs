//! Findings master-detail view-model builder.

use crate::app::App;
use crate::app::state::waits_for_restart;
use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::gui::{FindingDetail, FindingItem, FindingsState};
use crate::utils::fs_stats::format_bytes;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;

fn severity_int(severity: Severity) -> i32 {
    match severity {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Critical => 2,
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::Warning => "WARNING",
        Severity::Info => "INFO",
    }
}

fn risk_detail_text(issue: &Issue) -> &'static str {
    if issue.advice_only {
        return "Manual / Advice only";
    }
    match issue.risk_score {
        RiskScore::Low => "Safe to repair",
        RiskScore::Medium if issue.id == "sys_clean_recycle_bin" => "Caution · permanent cleanup",
        RiskScore::Medium => "Caution · may restart a service",
        RiskScore::High => "High risk · reboot or system change",
    }
}

/// Resolve a human-readable module display name from `app.module_statuses`.
fn module_display_name<'a>(app: &'a App, module_id: &'a str) -> &'a str {
    app.module_statuses
        .iter()
        .find(|(id, ..)| id == module_id)
        .map_or(module_id, |(_, name, ..)| name.as_str())
}

/// Format category + module metadata without duplicating identical strings.
fn format_category_line(category: &str, module_name: &str) -> String {
    if category.is_empty() {
        module_name.to_string()
    } else if module_name.is_empty() || category.eq_ignore_ascii_case(module_name) {
        category.to_string()
    } else {
        format!("{category} · {module_name}")
    }
}

/// Determine the concise row badge text and semantic tone:
/// `0 = none`, `1 = red`, `2 = muted`, `3 = amber`, `4 = green`.
fn row_tag(issue: &Issue) -> (&'static str, i32) {
    if !issue.is_fixed && issue.fix_error.is_some() {
        ("Repair failed", 1)
    } else if issue.nothing_to_remove.is_some() {
        ("Nothing to remove", 2)
    } else if issue.is_fixed {
        ("Fixed", 4)
    } else if waits_for_restart(issue) {
        ("Restart needed", 3)
    } else if issue.advice_only {
        ("Manual", 2)
    } else {
        match issue.risk_score {
            RiskScore::Low => ("Safe", 4),
            RiskScore::Medium => ("Caution", 3),
            RiskScore::High => ("High risk", 1),
        }
    }
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_lowercase().contains(needle_lower)
}

/// Count `(critical, warning, info)` findings under the current search and
/// module filters (excluding the active severity filter so pill counters remain
/// informative when toggling severities).
pub(crate) fn severity_counts(app: &App) -> (usize, usize, usize) {
    let query_lower = (!app.search_query.is_empty()).then(|| app.search_query.to_lowercase());
    let (mut crit, mut warn, mut info) = (0usize, 0usize, 0usize);
    for issue in &app.issues {
        if let Some(ref mod_id) = app.module_filter
            && &issue.module_id != mod_id
        {
            continue;
        }
        if let Some(ref q) = query_lower {
            let matched = contains_ci(&issue.title, q)
                || contains_ci(&issue.description, q)
                || contains_ci(&issue.category, q)
                || contains_ci(&issue.module_id, q)
                || contains_ci(&issue.technical_details, q);
            if !matched {
                continue;
            }
        }
        match issue.severity {
            Severity::Critical => crit += 1,
            Severity::Warning => warn += 1,
            Severity::Info => info += 1,
        }
    }
    (crit, warn, info)
}

fn build_fix_steps(app: &App, issue: &Issue) -> Vec<SharedString> {
    let mut steps: Vec<SharedString> = issue
        .fix_steps
        .iter()
        .enumerate()
        .map(|(n, step)| {
            if let Some(manual) = step.strip_prefix(BY_HAND) {
                format!("{}. Manual step: {manual}", n + 1).into()
            } else {
                format!("{}. {step}", n + 1).into()
            }
        })
        .collect();

    if let Some(bytes) = issue.reclaimable_bytes {
        steps.push(format!("Note: Frees about {} on disk.", format_bytes(bytes)).into());
    }
    if issue.requires_reboot || issue.is_reboot_pending {
        steps.push("Warning: Requires a Windows restart to finish applying.".into());
    }
    if !issue.advice_only {
        if super::home::deletes_files(issue) {
            steps.push(
                "Warning: Deletes files. A System Restore point cannot recover deleted files."
                    .into(),
            );
        } else if app.config.create_vss_before_repair {
            steps.push("Note: A System Restore point is created before this repair runs.".into());
        } else {
            steps.push("Warning: System Restore points are switched off in Settings.".into());
        }
    }
    if let Some(pace) = issue.pace {
        steps.push(format!("Note: {}", pace.text()).into());
    }

    steps
}

pub fn build_state(app: &App, focus_search_tick: i32) -> FindingsState {
    let indices = app.filtered_issue_indices();
    let shown = indices.len();
    let total = app.issues.len();
    let fixable = app
        .issues
        .iter()
        .filter(|i| !i.is_fixed && !i.advice_only && !waits_for_restart(i))
        .count();
    let selected_count = app.issues.iter().filter(|i| i.will_repair()).count();
    let (crit_count, warn_count, info_count) = severity_counts(app);
    let archived = match app.scan.archived_issues.len() {
        0 => String::new(),
        n => format!(" · {n} archived"),
    };

    let summary_text = if total == 0 {
        format!("No findings{archived}")
    } else {
        let mut sev_parts = Vec::new();
        if crit_count > 0 {
            sev_parts.push(format!("{crit_count} critical"));
        }
        if warn_count > 0 {
            sev_parts.push(format!("{warn_count} warning"));
        }
        if info_count > 0 {
            sev_parts.push(format!("{info_count} info"));
        }
        let sev_suffix = if sev_parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", sev_parts.join(", "))
        };
        format!(
            "{selected_count} of {fixable} fixable selected · {shown} of {total} shown{sev_suffix}{archived}"
        )
    };

    let all_modules_label = if total > 0 {
        format!("All modules ({total})")
    } else {
        "All modules".to_string()
    };
    let mut module_labels: Vec<SharedString> = vec![all_modules_label.into()];
    let mut module_filter_index = 0i32;
    for (idx, (id, name, ..)) in app.module_statuses.iter().enumerate() {
        let count = app.issues.iter().filter(|i| &i.module_id == id).count();
        module_labels.push(format!("{name} ({count})").into());
        if app.module_filter.as_deref() == Some(id.as_str()) {
            module_filter_index = (idx + 1) as i32;
        }
    }

    let items: Vec<FindingItem> = indices
        .iter()
        .enumerate()
        .map(|(pos, &issue_index)| {
            let issue = &app.issues[issue_index];
            let module_name = module_display_name(app, &issue.module_id);
            let row_mode = if issue.nothing_to_remove.is_some() {
                4
            } else if issue.is_fixed {
                1
            } else if waits_for_restart(issue) {
                2
            } else if issue.advice_only {
                3
            } else {
                0
            };
            let (status_badge, status_badge_tone) = row_tag(issue);
            FindingItem {
                issue_index: issue_index as i32,
                title: issue.title.clone().into(),
                category: format_category_line(&issue.category, module_name).into(),
                severity: severity_int(issue.severity),
                severity_label: severity_label(issue.severity).into(),
                is_selected: issue.is_selected,
                is_fixed: issue.is_fixed,
                row_mode,
                status_badge: status_badge.into(),
                status_badge_tone,
                highlighted: pos == app.selected_filtered_index,
            }
        })
        .collect();

    let detail = if let Some(&issue_index) = indices.get(app.selected_filtered_index) {
        let issue = &app.issues[issue_index];
        let module_name = module_display_name(app, &issue.module_id);
        let steps = build_fix_steps(app, issue);
        FindingDetail {
            has_selection: true,
            issue_index: issue_index as i32,
            title: issue.title.clone().into(),
            category_line: format_category_line(&issue.category, module_name).into(),
            severity: severity_int(issue.severity),
            severity_label: severity_label(issue.severity).into(),
            risk_label: risk_detail_text(issue).into(),
            risk_is_high: !issue.advice_only && issue.risk_score == RiskScore::High,
            can_archive: !issue.is_fixed && !app.is_busy(),
            description: issue.description.clone().into(),
            fix_error: issue.fix_error.clone().unwrap_or_default().into(),
            nothing_to_remove: issue.nothing_to_remove.clone().unwrap_or_default().into(),
            technical_details: issue.technical_details.clone().into(),
            fix_heading: if issue.advice_only {
                "What to do (manual)".into()
            } else {
                "What Repair does".into()
            },
            recommended_fix: issue.recommended_fix.clone().into(),
            fix_steps: ModelRc::from(Rc::new(VecModel::from(steps))),
        }
    } else {
        FindingDetail {
            has_selection: false,
            issue_index: -1,
            title: SharedString::new(),
            category_line: SharedString::new(),
            severity: 0,
            severity_label: SharedString::new(),
            risk_label: SharedString::new(),
            risk_is_high: false,
            can_archive: false,
            description: SharedString::new(),
            fix_error: SharedString::new(),
            nothing_to_remove: SharedString::new(),
            technical_details: SharedString::new(),
            fix_heading: SharedString::new(),
            recommended_fix: SharedString::new(),
            fix_steps: ModelRc::default(),
        }
    };

    FindingsState {
        search_query: app.search_query.clone().into(),
        focus_search_tick,
        severity_filter: app.severity_filter.map(severity_int).unwrap_or(-1),
        critical_count: crit_count as i32,
        warning_count: warn_count as i32,
        info_count: info_count as i32,
        module_filter_index,
        module_filter_labels: ModelRc::from(Rc::new(VecModel::from(module_labels))),
        has_active_filters: app.has_active_filters(),
        summary_text: summary_text.into(),
        selection_locked: app.selection_locked(),
        items: ModelRc::from(Rc::new(VecModel::from(items))),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::Model;

    fn make_issue(
        id: &str,
        module_id: &str,
        severity: Severity,
        risk: RiskScore,
        advice_only: bool,
    ) -> Issue {
        let mut issue = Issue::new(
            id,
            module_id,
            format!("Issue {id}"),
            "Category",
            severity,
            risk,
            "Description",
            "Details",
            "Fix",
            vec!["Step one".into()],
        );
        issue.advice_only = advice_only;
        issue.is_selected = !advice_only;
        issue
    }

    #[test]
    fn empty_and_populated_rows_project_tones_modes_and_severity_counts() {
        let empty = build_state(&App::new(), 0);
        assert_eq!(empty.items.row_count(), 0);
        assert!(!empty.detail.has_selection && empty.severity_filter == -1);

        let mut app = App::new();
        let mut fixed = make_issue("fixed", "network", Severity::Info, RiskScore::Low, false);
        fixed.is_fixed = true;
        let mut failed = make_issue(
            "failed",
            "network",
            Severity::Warning,
            RiskScore::Low,
            false,
        );
        failed.fix_error = Some("Exit code 5".into());
        app.issues = vec![
            make_issue("safe", "network", Severity::Info, RiskScore::Low, false),
            make_issue(
                "caution",
                "windows_updates",
                Severity::Warning,
                RiskScore::Medium,
                false,
            ),
            make_issue(
                "high",
                "system_integrity",
                Severity::Critical,
                RiskScore::High,
                false,
            ),
            make_issue("advice", "storage", Severity::Info, RiskScore::Low, true),
            fixed,
            failed,
        ];

        let state = build_state(&app, 3);
        assert_eq!(state.focus_search_tick, 3);
        let projected: Vec<(i32, i32)> = (0..state.items.row_count())
            .map(|i| {
                let r = state.items.row_data(i).unwrap();
                (r.row_mode, r.status_badge_tone)
            })
            .collect();
        assert_eq!(
            projected,
            vec![(0, 4), (0, 3), (0, 1), (3, 2), (1, 4), (0, 1)]
        );

        // Severity counts respect module filter but ignore active severity filter.
        app.severity_filter = Some(Severity::Critical);
        assert_eq!(severity_counts(&app), (1, 2, 3));
        app.module_filter = Some("network".into());
        assert_eq!(severity_counts(&app), (0, 1, 2));
    }

    #[test]
    fn detail_warnings_and_recycle_bin_risk_classification() {
        let mut app = App::new();
        let mut winsxs = make_issue(
            "sys_clean_winsxs",
            "system_cleaner",
            Severity::Warning,
            RiskScore::Low,
            false,
        );
        winsxs.requires_reboot = true;
        winsxs.reclaimable_bytes = Some(2_048_000_000);
        let recycle = make_issue(
            "sys_clean_recycle_bin",
            "system_cleaner",
            Severity::Info,
            RiskScore::Medium,
            false,
        )
        .with_deletes_files(true)
        .with_selected(false);
        app.issues = vec![winsxs, recycle];

        let state0 = build_state(&app, 0);
        assert!(state0.detail.has_selection);
        // Base step + reclaimable + reboot + file-deletion warnings.
        assert!(state0.detail.fix_steps.row_count() >= 4);

        app.selected_filtered_index = 1;
        let state1 = build_state(&app, 0);
        let row = state1.items.row_data(1).unwrap();
        assert_eq!(row.status_badge_tone, 3);
        assert!(!row.is_selected && !state1.detail.risk_is_high);
        assert!(state1.detail.fix_steps.row_count() >= 2);
    }
}
