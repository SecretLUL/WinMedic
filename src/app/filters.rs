//! Issue triage: severity and module filtering, live search, and selection.
//!
//! Self-contained and pure — every function here reads and writes `App` fields
//! without touching the filesystem, the network or a child process, which is
//! what makes this the easiest part of the app to unit test.

use super::state::{App, waits_for_restart};
use crate::engine::issue::{Issue, Severity};

/// Allocation-free ASCII case-insensitive substring check with Unicode fallback.
fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        return h
            .windows(n.len())
            .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Single search + module filter predicate shared by both filtered issue listing
/// and severity pill counters.
fn matches_non_severity_filters(
    issue: &Issue,
    module_filter: Option<&str>,
    query_lower: Option<&str>,
) -> bool {
    if let Some(mod_id) = module_filter
        && issue.module_id != mod_id
    {
        return false;
    }
    if let Some(q) = query_lower {
        let matched = contains_case_insensitive(&issue.title, q)
            || contains_case_insensitive(&issue.description, q)
            || contains_case_insensitive(&issue.category, q)
            || contains_case_insensitive(&issue.module_id, q)
            || contains_case_insensitive(&issue.technical_details, q);
        if !matched {
            return false;
        }
    }
    true
}

/// Single repairability gate for interactive triage selection: an issue can be
/// toggled/selected only when it is repairable and not waiting for a restart.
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

    /// Monotonic counter incremented when `/` requests focus in the triage
    /// search box (reset to `0` by [`Self::clear_filters`]).
    pub fn search_focus_tick(&self) -> i32 {
        self.overlays.focus_search_tick
    }

    /// Request keyboard focus in the triage search box without requiring the
    /// bridge to mutate [`App`] on sync.
    pub fn request_search_focus(&mut self) {
        let next = self.overlays.focus_search_tick.wrapping_add(1);
        self.overlays.focus_search_tick = if next <= 0 { 1 } else { next };
    }

    /// Count of open (not yet fixed) findings.
    pub fn open_issue_count(&self) -> usize {
        self.issues.iter().filter(|i| !i.is_fixed).count()
    }

    /// Count of findings currently scheduled for the next repair run.
    pub fn selected_for_repair_count(&self) -> usize {
        self.issues.iter().filter(|i| i.will_repair()).count()
    }

    /// Count of findings eligible to be selected for repair.
    pub fn repairable_issue_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| is_triage_repairable(i))
            .count()
    }

    /// Count `(critical, warning, info)` findings under the current search and
    /// module filters (excluding the active severity filter so pill counters
    /// stay informative while toggling severities).
    pub fn filtered_severity_counts(&self) -> (usize, usize, usize) {
        let query_lower = (!self.search_query.is_empty()).then(|| self.search_query.to_lowercase());
        let (mut crit, mut warn, mut info) = (0usize, 0usize, 0usize);
        for issue in &self.issues {
            if !matches_non_severity_filters(
                issue,
                self.module_filter.as_deref(),
                query_lower.as_deref(),
            ) {
                continue;
            }
            match issue.severity {
                Severity::Critical => crit += 1,
                Severity::Warning => warn += 1,
                Severity::Info => info += 1,
            }
        }
        (crit, warn, info)
    }

    /// Indices into `self.issues` that survive the active filters and search,
    /// the most severe first and otherwise in the order of the scan.
    pub fn filtered_issue_indices(&self) -> Vec<usize> {
        let query_lower = (!self.search_query.is_empty()).then(|| self.search_query.to_lowercase());
        let mut indices: Vec<usize> = self
            .issues
            .iter()
            .enumerate()
            .filter(|(_idx, issue)| {
                if let Some(sev) = self.severity_filter
                    && issue.severity != sev
                {
                    return false;
                }
                matches_non_severity_filters(
                    issue,
                    self.module_filter.as_deref(),
                    query_lower.as_deref(),
                )
            })
            .map(|(idx, _)| idx)
            .collect();
        indices.sort_by_key(|&idx| match self.issues[idx].severity {
            Severity::Critical => 0,
            Severity::Warning => 1,
            Severity::Info => 2,
        });
        indices
    }

    /// How many findings the next repair works on although the active filters
    /// hide them from the list.
    pub fn selected_but_hidden(&self) -> usize {
        let shown = self.filtered_issue_indices();
        self.issues
            .iter()
            .enumerate()
            .filter(|(idx, issue)| issue.will_repair() && !shown.contains(idx))
            .count()
    }

    pub fn clamp_filtered_selection(&mut self) {
        let count = self.filtered_issue_indices().len();
        if count == 0 {
            self.selected_filtered_index = 0;
        } else if self.selected_filtered_index >= count {
            self.selected_filtered_index = count - 1;
        }
    }

    /// Whether the ticks may change now. Locked during both scans (so
    /// keyboard shortcuts cannot mutate partial findings or overwrite
    /// `last_scan.json` while `FindingsView` is hidden) and repair runs (so
    /// ticks cannot diverge from the snapshot being repaired, #262).
    pub fn selection_locked(&self) -> bool {
        self.is_busy()
    }

    /// Toggle repair selection for the finding at `(filtered_pos, issue_index)`,
    /// enforcing the selection lock and single repairability gate.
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
        if self.selection_locked() {
            return;
        }
        let indices = self.filtered_issue_indices();
        if let Some(&orig_idx) = indices.get(self.selected_filtered_index)
            && let Some(issue) = self.issues.get_mut(orig_idx)
            && is_triage_repairable(issue)
        {
            issue.is_selected = !issue.is_selected;
            self.save_scan_state();
        }
    }

    pub fn toggle_select_all_issues(&mut self) {
        if self.selection_locked() {
            return;
        }
        let indices = self.filtered_issue_indices();
        let any_unselected = indices.iter().any(|&idx| {
            self.issues
                .get(idx)
                .is_some_and(|issue| is_triage_repairable(issue) && !issue.is_selected)
        });

        for &orig_idx in &indices {
            if let Some(issue) = self.issues.get_mut(orig_idx)
                && is_triage_repairable(issue)
            {
                issue.is_selected = any_unselected;
            }
        }
        self.save_scan_state();
    }

    pub fn select_all_issues(&mut self) {
        if self.selection_locked() {
            return;
        }
        let indices = self.filtered_issue_indices();
        for &orig_idx in &indices {
            if let Some(issue) = self.issues.get_mut(orig_idx)
                && is_triage_repairable(issue)
            {
                issue.is_selected = true;
            }
        }
        self.save_scan_state();
    }

    pub fn deselect_all_issues(&mut self) {
        if self.selection_locked() {
            return;
        }
        let indices = self.filtered_issue_indices();
        for &orig_idx in &indices {
            if let Some(issue) = self.issues.get_mut(orig_idx) {
                issue.is_selected = false;
            }
        }
        self.save_scan_state();
    }

    pub fn next_issue(&mut self) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            self.selected_filtered_index = (self.selected_filtered_index + 1) % indices.len();
        }
    }

    pub fn prev_issue(&mut self) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            if self.selected_filtered_index == 0 {
                self.selected_filtered_index = indices.len() - 1;
            } else {
                self.selected_filtered_index -= 1;
            }
        }
    }

    pub fn first_issue(&mut self) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            self.selected_filtered_index = 0;
        }
    }

    pub fn last_issue(&mut self) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            self.selected_filtered_index = indices.len() - 1;
        }
    }

    pub fn page_up_issue(&mut self, step: usize) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            self.selected_filtered_index = self.selected_filtered_index.saturating_sub(step);
        }
    }

    pub fn page_down_issue(&mut self, step: usize) {
        if self.scan.is_scanning {
            return;
        }
        let indices = self.filtered_issue_indices();
        if !indices.is_empty() {
            self.selected_filtered_index =
                (self.selected_filtered_index + step).min(indices.len() - 1);
        }
    }

    pub fn toggle_severity_filter(&mut self, sev: Severity) {
        if self.severity_filter == Some(sev) {
            self.severity_filter = None;
        } else {
            self.severity_filter = Some(sev);
        }
        self.clamp_filtered_selection();
    }

    pub fn cycle_module_filter(&mut self) {
        let mut module_ids: Vec<String> = self
            .engine
            .modules()
            .iter()
            .map(|m| m.id().to_string())
            .collect();
        module_ids.dedup();

        if module_ids.is_empty() {
            self.module_filter = None;
            return;
        }

        self.module_filter = match &self.module_filter {
            None => Some(module_ids[0].clone()),
            Some(current) => {
                if let Some(pos) = module_ids.iter().position(|m| m == current) {
                    if pos + 1 < module_ids.len() {
                        Some(module_ids[pos + 1].clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };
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

    /// Select a module filter by dropdown index (`0` = all modules,
    /// `1..=len` = index into `self.module_statuses`).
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
    use crate::engine::issue::{Issue, RiskScore};

    fn issue(id: &str, module: &str, title: &str, category: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            module,
            title,
            category,
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    fn app_with_issues() -> App {
        let mut app = App::new();
        app.issues = vec![
            issue(
                "sfc_1",
                "system_integrity",
                "CBS log corrupt",
                "System",
                Severity::Critical,
            ),
            issue(
                "temp_1",
                "storage",
                "Temp bloat files",
                "Storage",
                Severity::Warning,
            ),
            issue(
                "net_1",
                "network",
                "DNS cache full",
                "Network",
                Severity::Info,
            ),
        ];
        app
    }

    #[test]
    fn filters_search_composition_and_active_flag() {
        let mut app = app_with_issues();
        assert!(!app.has_active_filters());
        assert_eq!(app.filtered_issue_indices(), vec![0, 1, 2]);

        // Severity toggle, clear, and module filter.
        app.toggle_severity_filter(Severity::Critical);
        assert!(app.has_active_filters());
        assert_eq!(app.filtered_issue_indices(), vec![0]);
        app.toggle_severity_filter(Severity::Critical);
        assert!(!app.has_active_filters());

        app.module_filter = Some("storage".to_string());
        assert!(app.has_active_filters());
        assert_eq!(app.filtered_issue_indices(), vec![1]);
        app.clear_filters();

        // Case-insensitive search covers title, category, module_id, and details.
        for (query, expected) in [
            ("DNS", vec![2]),
            ("Storage", vec![1]),
            ("system_integrity", vec![0]),
            ("DETAILS", vec![0, 1, 2]),
        ] {
            app.search_query = query.to_string();
            assert!(app.has_active_filters());
            assert_eq!(app.filtered_issue_indices(), expected, "query={query}");
        }

        // Severity filter and search query compose.
        app.toggle_severity_filter(Severity::Critical);
        app.search_query = "DNS".to_string();
        assert!(app.filtered_issue_indices().is_empty());

        // What the filter hides is still selected, and the next repair takes it.
        let selected = app.issues.iter().filter(|i| i.will_repair()).count();
        assert!(selected > 0);
        assert_eq!(app.selected_but_hidden(), selected);

        app.clear_filters();
        assert!(!app.has_active_filters());
        assert_eq!(app.filtered_issue_indices(), vec![0, 1, 2]);
    }

    #[test]
    fn selection_clamping_wrapping_empty_and_paging() {
        let mut app = app_with_issues();
        app.selected_filtered_index = 2;
        app.toggle_severity_filter(Severity::Critical);
        assert_eq!(app.selected_filtered_index, 0);
        app.clear_filters();

        app.prev_issue();
        assert_eq!(app.selected_filtered_index, 2);
        app.next_issue();
        assert_eq!(app.selected_filtered_index, 0);

        app.last_issue();
        assert_eq!(app.selected_filtered_index, 2);
        app.first_issue();
        assert_eq!(app.selected_filtered_index, 0);
        app.page_down_issue(1);
        assert_eq!(app.selected_filtered_index, 1);
        app.page_down_issue(10);
        assert_eq!(app.selected_filtered_index, 2);
        app.page_up_issue(1);
        assert_eq!(app.selected_filtered_index, 1);
        app.page_up_issue(10);
        assert_eq!(app.selected_filtered_index, 0);

        // Empty filtered set never panics.
        app.search_query = "no_match".to_string();
        app.clamp_filtered_selection();
        app.next_issue();
        app.prev_issue();
        app.toggle_selected_issue();
        assert_eq!(app.selected_filtered_index, 0);
    }

    #[test]
    fn selection_scoping_fixed_exclusion_and_repair_lock() {
        let mut app = app_with_issues();
        app.deselect_all_issues();
        assert!(app.issues.iter().all(|i| !i.is_selected));

        // Bulk select only affects the visible filtered subset.
        app.toggle_severity_filter(Severity::Warning);
        app.select_all_issues();
        assert_eq!(
            app.issues.iter().map(|i| i.is_selected).collect::<Vec<_>>(),
            [false, true, false]
        );
        app.clear_filters();

        // While repairs or scans run, selection mutations are locked (#262).
        let locks: [fn(&mut App, bool); 2] = [
            |a, on| a.repair.is_fixing = on,
            |a, on| a.scan.is_scanning = on,
        ];
        for lock in locks {
            lock(&mut app, true);
            assert!(app.selection_locked());
            app.select_all_issues();
            app.toggle_select_all_issues();
            app.selected_filtered_index = 0;
            app.toggle_selected_issue();
            app.deselect_all_issues();
            assert_eq!(
                app.issues.iter().map(|i| i.is_selected).collect::<Vec<_>>(),
                [false, true, false]
            );
            lock(&mut app, false);
        }

        // Already-fixed issues cannot be reselected.
        app.deselect_all_issues();
        app.issues[0].is_fixed = true;
        app.select_all_issues();
        app.selected_filtered_index = 0;
        app.toggle_selected_issue();
        assert!(!app.issues[0].is_selected);
    }

    #[test]
    fn toggle_issue_and_counts_enforce_repairability_gate_and_single_filter() {
        let mut app = App::new();
        let fixable = issue(
            "fixable",
            "network",
            "DNS cache",
            "Network",
            Severity::Critical,
        );
        let mut advice = issue(
            "advice",
            "network",
            "BIOS update",
            "Hardware",
            Severity::Warning,
        )
        .with_advice_only();
        advice.is_selected = false;
        let mut fixed = issue("fixed", "storage", "Temp files", "Storage", Severity::Info);
        fixed.is_fixed = true;
        fixed.is_selected = false;
        let mut reboot_wait = issue("reboot", "storage", "Chkdsk", "Storage", Severity::Warning);
        reboot_wait.is_reboot_pending = true;
        reboot_wait.is_selected = false;
        let mut win_reboot = issue(
            crate::modules::windows_updates::REBOOT_PENDING,
            "windows_updates",
            "Windows update restart",
            "Windows Update",
            Severity::Info,
        );
        win_reboot.is_selected = false;
        app.issues = vec![fixable, advice, fixed, reboot_wait, win_reboot];

        assert_eq!(app.open_issue_count(), 4);
        assert_eq!(app.repairable_issue_count(), 1);
        assert_eq!(app.selected_for_repair_count(), 1);

        // Non-repairable issues (advice, fixed, reboot-pending, Windows reboot) and out-of-bounds
        // indices are rejected by the single repairability gate.
        for idx in [1, 2, 3, 4, 99] {
            assert!(!app.toggle_issue(idx, idx), "idx={idx} must be rejected");
        }
        assert!(app.toggle_issue(0, 0));
        assert!(!app.issues[0].is_selected);
        assert_eq!(app.selected_for_repair_count(), 0);

        // Busy state blocks toggle_issue.
        app.repair.is_fixing = true;
        assert!(!app.toggle_issue(0, 0));
        assert!(!app.issues[0].is_selected);
        app.repair.is_fixing = false;
        assert!(app.toggle_issue(0, 0));
        assert!(app.issues[0].is_selected);

        // filtered_severity_counts shares the exact search + module filter with filtered_issue_indices
        // while remaining independent of severity_filter.
        assert_eq!(app.filtered_severity_counts(), (1, 2, 2));
        app.toggle_severity_filter(Severity::Critical);
        assert_eq!(app.filtered_severity_counts(), (1, 2, 2));
        app.set_module_filter(Some("network".into()));
        assert_eq!(app.filtered_severity_counts(), (1, 1, 0));
        assert_eq!(app.filtered_issue_indices(), vec![0]);
        app.set_search_query("BIOS");
        assert_eq!(app.filtered_severity_counts(), (0, 1, 0));
        assert!(app.filtered_issue_indices().is_empty());
    }
}
