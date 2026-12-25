//! Findings master-detail view-model builder.

use crate::app::App;
use crate::app::state::waits_for_restart;
use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::gui::bridge::{UiModels, sync_vec_model};
use crate::gui::{FindingDetail, FindingItem, FindingsState};
use crate::utils::fs_stats::format_bytes;
use slint::SharedString;

fn severity_meta(severity: Severity) -> (i32, &'static str) {
    match severity {
        Severity::Info => (0, "Info"),
        Severity::Warning => (1, "Warning"),
        Severity::Critical => (2, "Critical"),
    }
}

// 0=muted, 1=green, 2=amber, 3=red.
fn risk_detail(issue: &Issue) -> (&'static str, i32) {
    if issue.advice_only {
        return ("Manual, not repaired by WinMedic", 0);
    }
    match issue.risk_score {
        RiskScore::Low => ("Low risk", 1),
        RiskScore::Medium if issue.id == "sys_clean_recycle_bin" => {
            ("Some risk · deletes files for good", 2)
        }
        RiskScore::Medium => ("Some risk · may restart a service", 2),
        RiskScore::High => ("High risk · reboot or system change", 3),
    }
}

pub(crate) fn module_display_name<'a>(app: &'a App, module_id: &'a str) -> &'a str {
    app.module_statuses
        .iter()
        .find(|(id, ..)| id == module_id)
        .map_or(module_id, |(_, name, ..)| name.as_str())
}

fn format_category_line(category: &str, module_name: &str) -> String {
    if category.is_empty() {
        module_name.to_string()
    } else if module_name.is_empty() || category.eq_ignore_ascii_case(module_name) {
        category.to_string()
    } else {
        format!("{category} · {module_name}")
    }
}

// 0=none, 1=red, 2=muted, 3=amber, 4=green.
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
            RiskScore::Low => ("Low risk", 4),
            RiskScore::Medium => ("Some risk", 3),
            RiskScore::High => ("High risk", 1),
        }
    }
}

fn build_fix_lists(
    app: &App,
    issue: &Issue,
) -> (Vec<SharedString>, Vec<SharedString>, Vec<SharedString>) {
    let steps = issue
        .fix_steps
        .iter()
        .enumerate()
        .map(|(n, step)| match step.strip_prefix(BY_HAND) {
            Some(manual) => format!("{}. Manual step: {manual}", n + 1).into(),
            None => format!("{}. {step}", n + 1).into(),
        })
        .collect();
    let (mut warnings, mut notes) = (Vec::new(), Vec::new());
    if !issue.advice_only {
        if super::home::deletes_files(issue) {
            warnings.push(
                "Deletes files. A System Restore point cannot bring deleted files back.".into(),
            );
        } else if app.config.create_vss_before_repair {
            notes.push("A System Restore point is created before this repair runs.".into());
        } else {
            warnings.push("System Restore points are switched off in Settings.".into());
        }
    }
    if issue.requires_reboot || issue.is_reboot_pending {
        warnings.push("Needs a Windows restart to finish.".into());
    }
    if let Some(bytes) = issue.reclaimable_bytes {
        notes.push(format!("Frees about {} on the disk.", format_bytes(bytes)).into());
    }
    if let Some(pace) = issue.pace {
        notes.push(pace.text().into());
    }
    (steps, warnings, notes)
}

pub fn build_state(app: &App, models: &UiModels) -> FindingsState {
    let indices = app.filtered_issue_indices();
    let (shown, total) = (indices.len(), app.issues.len());
    let (fixable, selected_count) = (
        app.repairable_issue_count(),
        app.selected_for_repair_count(),
    );
    let (crit_count, warn_count, info_count) = app.filtered_severity_counts();
    let selected_idx = app.selected_filtered_index();
    let archived = match app.scan.archived_issues.len() {
        0 => String::new(),
        n => format!(" · {n} archived"),
    };
    let summary_text = if total == 0 {
        format!("No findings{archived}")
    } else {
        let selected = format!("{selected_count} of {fixable} repairable selected");
        if app.has_active_filters() {
            format!("{shown} of {total} findings shown · {selected}{archived}")
        } else {
            format!("{selected}{archived}")
        }
    };

    let mut module_labels: Vec<SharedString> = vec![
        if total > 0 {
            format!("All modules ({total})")
        } else {
            "All modules".to_string()
        }
        .into(),
    ];
    let mut module_filter_index = 0i32;
    for (idx, (id, name, ..)) in app.module_statuses.iter().enumerate() {
        let count = app.issues.iter().filter(|i| &i.module_id == id).count();
        module_labels.push(format!("{name} ({count})").into());
        if app.module_filter() == Some(id.as_str()) {
            module_filter_index = (idx + 1) as i32;
        }
    }

    let items: Vec<FindingItem> = indices
        .iter()
        .enumerate()
        .map(|(pos, &issue_index)| {
            let issue = &app.issues[issue_index];
            let (severity, severity_label) = severity_meta(issue.severity);
            let (status_badge, status_badge_tone) = row_tag(issue);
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
            FindingItem {
                issue_index: issue_index as i32,
                title: issue.title.clone().into(),
                category: format_category_line(
                    &issue.category,
                    module_display_name(app, &issue.module_id),
                )
                .into(),
                severity,
                severity_label: severity_label.into(),
                is_selected: issue.is_selected,
                is_fixed: issue.is_fixed,
                row_mode,
                status_badge: status_badge.into(),
                status_badge_tone,
                highlighted: pos == selected_idx,
            }
        })
        .collect();

    let detail = if let Some(&issue_index) = indices.get(selected_idx) {
        let issue = &app.issues[issue_index];
        let (severity, severity_label) = severity_meta(issue.severity);
        let (steps, warnings, notes) = build_fix_lists(app, issue);
        let (risk_label, risk_tone) = risk_detail(issue);
        FindingDetail {
            has_selection: true,
            issue_index: issue_index as i32,
            issue_id: issue.id.clone().into(),
            title: issue.title.clone().into(),
            category_line: format_category_line(
                &issue.category,
                module_display_name(app, &issue.module_id),
            )
            .into(),
            severity,
            severity_label: severity_label.into(),
            risk_label: risk_label.into(),
            risk_tone,
            can_archive: !issue.is_fixed && !app.is_busy(),
            description: issue.description.clone().into(),
            fix_error: issue.fix_error.clone().unwrap_or_default().into(),
            nothing_to_remove: issue.nothing_to_remove.clone().unwrap_or_default().into(),
            technical_details: issue.technical_details.clone().into(),
            fix_heading: if issue.advice_only {
                "What to do (manual)"
            } else {
                "What Repair does"
            }
            .into(),
            recommended_fix: issue.recommended_fix.clone().into(),
            fix_steps: sync_vec_model(&models.fix_steps, &steps),
            fix_warnings: sync_vec_model(&models.fix_warnings, &warnings),
            fix_notes: sync_vec_model(&models.fix_notes, &notes),
        }
    } else {
        FindingDetail {
            issue_index: -1,
            fix_steps: sync_vec_model(&models.fix_steps, &[]),
            fix_warnings: sync_vec_model(&models.fix_warnings, &[]),
            fix_notes: sync_vec_model(&models.fix_notes, &[]),
            ..FindingDetail::default()
        }
    };

    FindingsState {
        search_query: app.search_query().into(),
        focus_search_tick: app.search_focus_tick(),
        severity_filter: app
            .severity_filter()
            .map(|s| severity_meta(s).0)
            .unwrap_or(-1),
        critical_count: crit_count as i32,
        warning_count: warn_count as i32,
        info_count: info_count as i32,
        module_filter_index,
        module_filter_labels: sync_vec_model(&models.module_filter_labels, &module_labels),
        has_active_filters: app.has_active_filters(),
        summary_text: summary_text.into(),
        selection_locked: app.selection_locked(),
        items: sync_vec_model(&models.findings_items, &items),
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
        Issue::new(
            id,
            module_id,
            id,
            "Category",
            severity,
            risk,
            "d",
            "t",
            "f",
            vec!["Step".into()],
        )
        .with_selected(!advice_only)
        .with_advice_only_flag(advice_only)
    }

    trait IssueTestExt {
        fn with_advice_only_flag(self, advice: bool) -> Self;
    }
    impl IssueTestExt for Issue {
        fn with_advice_only_flag(self, advice: bool) -> Self {
            if advice {
                self.with_advice_only()
            } else {
                self
            }
        }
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

        let s0 = build_state(&app, &UiModels::default());
        assert_eq!(
            (
                s0.detail.fix_steps.row_count(),
                s0.detail.fix_warnings.row_count()
            ),
            (1, 2)
        );
        assert!(s0.detail.fix_notes.row_count() >= 1);

        app.select_filtered_row(1);
        let s1 = build_state(&app, &UiModels::default());
        let row = s1.items.row_data(1).unwrap();
        assert_eq!(
            (row.status_badge_tone, s1.detail.risk_tone, row.is_selected),
            (3, 2, false)
        );
        assert!(s1.detail.fix_warnings.row_count() >= 1);
    }

    #[test]
    fn detail_issue_id_changes_when_archiving_shifts_successor_into_same_index() {
        let mut app = App::new();
        app.issues = vec![
            make_issue(
                "first",
                "network",
                Severity::Critical,
                RiskScore::Low,
                false,
            ),
            make_issue(
                "second",
                "network",
                Severity::Warning,
                RiskScore::Low,
                false,
            ),
        ];
        assert_eq!(
            build_state(&app, &UiModels::default())
                .detail
                .issue_id
                .as_str(),
            "first"
        );
        app.archive_issue(0);
        let after = build_state(&app, &UiModels::default());
        assert_eq!(
            (after.detail.issue_index, after.detail.issue_id.as_str()),
            (0, "second")
        );
        app.archive_issue(0);
        let empty = build_state(&app, &UiModels::default());
        assert!(!empty.detail.has_selection && empty.detail.issue_index == -1);
    }
}
