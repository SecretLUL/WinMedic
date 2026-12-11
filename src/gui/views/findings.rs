//! Findings master-detail view-model builder.

use crate::app::App;
use crate::app::state::waits_for_restart;
use crate::engine::issue::{RiskScore, Severity};
use crate::gui::{FindingDetail, FindingItem, FindingsState};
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

fn risk_text(risk: RiskScore) -> &'static str {
    match risk {
        RiskScore::Low => "Low risk - safe to repair",
        RiskScore::Medium => "Medium risk - may restart a service",
        RiskScore::High => "High risk - needs a restart or changes the system",
    }
}

pub fn build_state(app: &App, focus_search_tick: i32) -> FindingsState {
    let indices = app.filtered_issue_indices();
    let shown = indices.len();
    let selected_count = app.issues.iter().filter(|i| i.will_repair()).count();
    let archived = match app.scan.archived_issues.len() {
        0 => String::new(),
        n => format!(" · {n} archived"),
    };
    let summary_text = format!(
        "{shown} of {} findings shown · {selected_count} selected for repair{archived}",
        app.issues.len()
    );

    let mut module_labels: Vec<SharedString> = vec!["All modules".into()];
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
            let (status_badge, status_badge_tone) = if !issue.is_fixed && issue.fix_error.is_some()
            {
                ("Repair failed", 1)
            } else if issue.nothing_to_remove.is_some() {
                ("Nothing to remove", 2)
            } else {
                ("", 0)
            };
            FindingItem {
                issue_index: issue_index as i32,
                title: issue.title.clone().into(),
                category: issue.category.clone().into(),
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
        let steps: Vec<SharedString> = issue
            .fix_steps
            .iter()
            .enumerate()
            .map(|(n, step)| format!("{}. {step}", n + 1).into())
            .collect();
        FindingDetail {
            has_selection: true,
            issue_index: issue_index as i32,
            title: issue.title.clone().into(),
            category_line: format!("{} · {}", issue.category, issue.module_id).into(),
            severity: severity_int(issue.severity),
            severity_label: severity_label(issue.severity).into(),
            risk_label: if issue.advice_only {
                "No automatic repair".into()
            } else {
                risk_text(issue.risk_score).into()
            },
            risk_is_high: !issue.advice_only && issue.risk_score == RiskScore::High,
            can_archive: !issue.is_fixed && !app.is_busy(),
            description: issue.description.clone().into(),
            fix_error: issue.fix_error.clone().unwrap_or_default().into(),
            nothing_to_remove: issue.nothing_to_remove.clone().unwrap_or_default().into(),
            technical_details: issue.technical_details.clone().into(),
            fix_heading: if issue.advice_only {
                "What to do".into()
            } else {
                "Recommended fix".into()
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
        module_filter_index,
        module_filter_labels: ModelRc::from(Rc::new(VecModel::from(module_labels))),
        has_active_filters: app.has_active_filters(),
        summary_text: summary_text.into(),
        selection_locked: app.selection_locked(),
        items: ModelRc::from(Rc::new(VecModel::from(items))),
        detail,
    }
}
