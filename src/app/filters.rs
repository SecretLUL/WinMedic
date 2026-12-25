//! Issue triage: severity/module filtering, live search, and selection.

use super::state::{App, waits_for_restart};
use crate::engine::issue::{Issue, Severity};

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let (h, n) = (haystack.as_bytes(), needle_lower.as_bytes());
        return h
            .windows(n.len())
            .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b));
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn matches_non_severity_filters(
    issue: &Issue,
    module_filter: Option<&str>,
    query_lower: Option<&str>,
) -> bool {
    if module_filter.is_some_and(|m| issue.module_id != m) {
        return false;
    }
    query_lower.is_none_or(|q| {
        [
            &issue.title,
            &issue.description,
            &issue.category,
            &issue.module_id,
            &issue.technical_details,
        ]
        .iter()
        .any(|field| contains_case_insensitive(field, q))
    })
}

fn is_triage_repairable(issue: &Issue) -> bool {
    issue.is_repairable() && !waits_for_restart(issue)
}

impl App {
    pub fn severity_filter(&self) -> Option<Severity> {
        self.severity_filter
    }
    pub fn module_filter(&self) -> Option<&str> {
        self.module_filter.as_deref()
    }
    pub fn search_query(&self) -> &str {
        &self.search_query
    }
    pub fn selected_filtered_index(&self) -> usize {
        self.selected_filtered_index
    }
    pub fn search_focus_tick(&self) -> i32 {
        self.overlays.focus_search_tick
    }
    pub fn request_search_focus(&mut self) {
        let next = self.overlays.focus_search_tick.wrapping_add(1);
        self.overlays.focus_search_tick = if next <= 0 { 1 } else { next };
    }
    pub fn open_issue_count(&self) -> usize {
        self.issues.iter().filter(|i| !i.is_fixed).count()
    }
    pub fn selected_for_repair_count(&self) -> usize {
        self.issues.iter().filter(|i| i.will_repair()).count()
    }
    pub fn repairable_issue_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| is_triage_repairable(i))
            .count()
    }

    fn search_query_lower(&self) -> Option<String> {
        (!self.search_query.is_empty()).then(|| self.search_query.to_lowercase())
    }

    fn matches_active_filters(&self, issue: &Issue, query_lower: Option<&str>) -> bool {
        self.severity_filter.is_none_or(|s| issue.severity == s)
            && matches_non_severity_filters(issue, self.module_filter.as_deref(), query_lower)
    }

    fn filtered_issue_count(&self) -> usize {
        let q = self.search_query_lower();
        self.issues
            .iter()
            .filter(|i| self.matches_active_filters(i, q.as_deref()))
            .count()
    }

    /// Counts `(critical, warning, info)` matching search/module filters (ignoring severity filter).
    pub fn filtered_severity_counts(&self) -> (usize, usize, usize) {
        let q = self.search_query_lower();
        self.issues.iter().fold((0, 0, 0), |acc, issue| {
            if !matches_non_severity_filters(issue, self.module_filter.as_deref(), q.as_deref()) {
                return acc;
            }
            match issue.severity {
                Severity::Critical => (acc.0 + 1, acc.1, acc.2),
                Severity::Warning => (acc.0, acc.1 + 1, acc.2),
                Severity::Info => (acc.0, acc.1, acc.2 + 1),
            }
        })
    }

    pub fn filtered_issue_indices(&self) -> Vec<usize> {
        let q = self.search_query_lower();
        let mut indices: Vec<usize> = self
            .issues
            .iter()
            .enumerate()
            .filter(|(_, i)| self.matches_active_filters(i, q.as_deref()))
            .map(|(idx, _)| idx)
            .collect();
        indices.sort_by_key(|&idx| match self.issues[idx].severity {
            Severity::Critical => 0,
            Severity::Warning => 1,
            Severity::Info => 2,
        });
        indices
    }

    pub fn selected_but_hidden(&self) -> usize {
        let q = self.search_query_lower();
        self.issues
            .iter()
            .filter(|i| i.will_repair() && !self.matches_active_filters(i, q.as_deref()))
            .count()
    }

    pub fn clamp_filtered_selection(&mut self) {
        let count = self.filtered_issue_count();
        self.selected_filtered_index = if count == 0 {
            0
        } else {
            self.selected_filtered_index.min(count - 1)
        };
    }

    // Lock selection while scanning or repairing so ticks stay consistent with the run.
    pub fn selection_locked(&self) -> bool {
        self.is_busy()
    }

    pub fn toggle_issue(&mut self, filtered_pos: usize, issue_index: usize) -> bool {
        if self.selection_locked() {
            return false;
        }
        let Some(issue) = self.issues.get_mut(issue_index) else {
            return false;
        };
        if !is_triage_repairable(issue) {
            return false;
        }
        issue.is_selected = !issue.is_selected;
        self.selected_filtered_index = filtered_pos;
        self.clamp_filtered_selection();
        self.save_scan_state();
        true
    }

    pub fn toggle_selected_issue(&mut self) {
        let pos = self.selected_filtered_index;
        if let Some(&orig) = self.filtered_issue_indices().get(pos) {
            self.toggle_issue(pos, orig);
        }
    }

    fn set_filtered_selection(&mut self, selected: bool) {
        if self.selection_locked() {
            return;
        }
        for orig in self.filtered_issue_indices() {
            if let Some(issue) = self.issues.get_mut(orig)
                && (!selected || is_triage_repairable(issue))
            {
                issue.is_selected = selected;
            }
        }
        self.save_scan_state();
    }

    pub fn select_all_issues(&mut self) {
        self.set_filtered_selection(true);
    }
    pub fn deselect_all_issues(&mut self) {
        self.set_filtered_selection(false);
    }

    fn move_filtered_cursor(&mut self, next: impl FnOnce(usize, usize) -> usize) {
        if self.scan.is_scanning {
            return;
        }
        let count = self.filtered_issue_count();
        if count > 0 {
            self.selected_filtered_index = next(self.selected_filtered_index, count);
        }
    }

    pub fn next_issue(&mut self) {
        self.move_filtered_cursor(|c, n| (c + 1) % n);
    }
    pub fn prev_issue(&mut self) {
        self.move_filtered_cursor(|c, n| if c == 0 { n - 1 } else { c - 1 });
    }
    pub fn first_issue(&mut self) {
        self.move_filtered_cursor(|_, _| 0);
    }
    pub fn last_issue(&mut self) {
        self.move_filtered_cursor(|_, n| n - 1);
    }
    pub fn page_up_issue(&mut self, step: usize) {
        self.move_filtered_cursor(|c, _| c.saturating_sub(step));
    }
    pub fn page_down_issue(&mut self, step: usize) {
        self.move_filtered_cursor(|c, n| c.saturating_add(step).min(n - 1));
    }

    pub fn toggle_severity_filter(&mut self, sev: Severity) {
        self.severity_filter = if self.severity_filter == Some(sev) {
            None
        } else {
            Some(sev)
        };
        self.clamp_filtered_selection();
    }

    pub fn cycle_module_filter(&mut self) {
        let mut ids: Vec<&str> = self.engine.modules().iter().map(|m| m.id()).collect();
        ids.dedup();
        let next = match &self.module_filter {
            None => ids.first().copied(),
            Some(cur) => ids
                .iter()
                .position(|&id| id == cur)
                .and_then(|pos| ids.get(pos + 1).copied()),
        };
        self.module_filter = next.map(str::to_owned);
        self.clamp_filtered_selection();
    }

    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
        self.clamp_filtered_selection();
    }
    pub fn set_module_filter(&mut self, module_id: Option<String>) {
        self.module_filter = module_id;
        self.clamp_filtered_selection();
    }
    pub fn select_module_filter_index(&mut self, idx: usize) {
        self.module_filter = idx
            .checked_sub(1)
            .and_then(|i| self.module_statuses.get(i))
            .map(|(id, ..)| id.clone());
        self.clamp_filtered_selection();
    }
    pub fn select_filtered_row(&mut self, position: usize) {
        self.selected_filtered_index = position;
        self.clamp_filtered_selection();
    }
    pub fn clear_filters(&mut self) {
        self.severity_filter = None;
        self.module_filter = None;
        self.search_query.clear();
        self.overlays.focus_search_tick = 0;
        self.clamp_filtered_selection();
    }
    pub fn has_active_filters(&self) -> bool {
        self.severity_filter.is_some()
            || self.module_filter.is_some()
            || !self.search_query.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_helpers::test_issue;

    #[test]
    fn filters_search_composition_and_severity_counts() {
        let mut app = App::new();
        app.issues = vec![
            test_issue("sfc_1", "system_integrity", Severity::Critical),
            test_issue("temp_1", "storage", Severity::Warning),
            test_issue("net_1", "network", Severity::Info),
        ];
        assert!(!app.has_active_filters() && app.filtered_issue_indices() == vec![0, 1, 2]);
        for (q, expected) in [
            ("net_1", vec![2]),
            ("no_such_finding", vec![]),
            ("SYSTEM_INTEGRITY", vec![0]),
            ("DETAILS", vec![0, 1, 2]),
            ("Title temp", vec![1]),
        ] {
            app.set_search_query(q);
            assert_eq!(app.filtered_issue_indices(), expected, "q={q}");
        }
        app.clear_filters();
        app.toggle_severity_filter(Severity::Critical);
        assert_eq!(app.filtered_severity_counts(), (1, 1, 1));
        app.set_module_filter(Some("storage".into()));
        assert_eq!(app.filtered_severity_counts(), (0, 1, 0));
        assert!(app.filtered_issue_indices().is_empty());
        assert_eq!(app.selected_but_hidden(), 3);
        app.clear_filters();
        assert!(!app.has_active_filters());
    }

    #[test]
    fn repairability_gate_scoping_and_busy_lock() {
        let mut app = App::new();
        let fixable = test_issue("fix", "network", Severity::Critical);
        let mut advice = test_issue("adv", "network", Severity::Warning).with_advice_only();
        advice.is_selected = false;
        let mut fixed = test_issue("done", "storage", Severity::Info);
        fixed.is_fixed = true;
        fixed.is_selected = false;
        let mut wait = test_issue("wait", "storage", Severity::Warning);
        wait.is_reboot_pending = true;
        wait.is_selected = false;
        let mut win_rb = test_issue(
            crate::modules::windows_updates::REBOOT_PENDING,
            "windows_updates",
            Severity::Info,
        );
        win_rb.is_selected = false;
        app.issues = vec![fixable, advice, fixed, wait, win_rb];

        assert_eq!(
            (
                app.open_issue_count(),
                app.repairable_issue_count(),
                app.selected_for_repair_count()
            ),
            (4, 1, 1)
        );
        for idx in [1, 2, 3, 4, 99] {
            assert!(!app.toggle_issue(idx, idx), "idx={idx}");
        }
        assert!(app.toggle_issue(0, 0) && !app.issues[0].is_selected);

        for lock in [
            |a: &mut App, v| a.repair.is_fixing = v,
            |a: &mut App, v| a.scan.is_scanning = v,
        ] {
            lock(&mut app, true);
            assert!(app.selection_locked() && !app.toggle_issue(0, 0));
            app.select_all_issues();
            assert!(!app.issues[0].is_selected);
            lock(&mut app, false);
        }
        app.select_all_issues();
        assert_eq!(app.selected_for_repair_count(), 1);
    }
}
