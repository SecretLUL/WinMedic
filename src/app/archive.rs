//! Archived findings: the ones the user chose to stop seeing.
//!
//! They are sorted out as findings come in (a scan, the last scan on disk,
//! the background scan's results) into [`App::archived_issues`], so nothing
//! that reads [`App::issues`] has to know about them: the list and its counts,
//! Easy mode, the restart banner, a repair run and the health score leave them
//! out by themselves. Settings lists them and brings them back.

use super::state::App;
use crate::config::ArchivedFinding;
use crate::engine::issue::Issue;
use crate::engine::runner::DiagnosticEngine;
use crate::modules::ModuleStatus;

/// Sort `issues` into the ones shown and the ones archived, each in the order
/// they came.
pub fn split(
    issues: impl IntoIterator<Item = Issue>,
    archived: &[ArchivedFinding],
) -> (Vec<Issue>, Vec<Issue>) {
    issues
        .into_iter()
        .partition(|issue| !archived.iter().any(|entry| entry.id == issue.id))
}

impl App {
    /// Archive the finding at `index` in [`App::issues`]. Not while a scan or
    /// a repair runs, and not a fixed one, which is history already.
    pub fn archive_issue(&mut self, index: usize) {
        if self.is_busy() {
            return;
        }
        let Some(issue) = self.issues.get(index).filter(|issue| !issue.is_fixed) else {
            return;
        };
        let title = issue.title.clone();
        if !self
            .config
            .archived_findings
            .iter()
            .any(|entry| entry.id == issue.id)
        {
            self.config.archived_findings.push(ArchivedFinding {
                id: issue.id.clone(),
                title: title.clone(),
                archived_at: chrono::Local::now().format("%Y-%m-%d").to_string(),
            });
        }
        let (shown, archived) = split(
            std::mem::take(&mut self.issues),
            &self.config.archived_findings,
        );
        self.issues = shown;
        self.scan.archived_issues.extend(archived);
        let unsaved = self.archive_changed();
        self.status_message = Some(format!(
            "Archived: {title}. Settings brings it back.{unsaved}"
        ));
    }

    /// Take the finding `id` out of the archive. One the last scan reported
    /// is shown again at once; any other returns with the next scan.
    pub fn show_archived_again(&mut self, id: &str) {
        if self.is_busy() {
            return;
        }
        self.config.archived_findings.retain(|entry| entry.id != id);
        let (back, still): (Vec<Issue>, Vec<Issue>) =
            std::mem::take(&mut self.scan.archived_issues)
                .into_iter()
                .partition(|issue| issue.id == id);
        self.scan.archived_issues = still;
        let message = match back.first() {
            Some(issue) => format!("Shown again: {}.", issue.title),
            None => "It returns with the next scan.".to_string(),
        };
        self.issues.extend(back);
        let unsaved = self.archive_changed();
        self.status_message = Some(format!("{message}{unsaved}"));
    }

    /// The health score and the module badges follow the findings shown, and
    /// the scan and the archive are saved. Returns a sentence to append when
    /// the archive could not be saved.
    fn archive_changed(&mut self) -> String {
        self.clear_ai_copied_feedback();
        self.scan.health_score = DiagnosticEngine::calculate_health_score(&self.issues);
        self.recount_module_statuses();
        self.clamp_filtered_selection();
        self.save_scan_state();
        if self.system_actions.persist_config
            && let Err(e) = self.config.save()
        {
            return format!(" The archive could not be saved: {e}");
        }
        String::new()
    }

    /// The badge of each module that finished, from the findings shown.
    pub(super) fn recount_module_statuses(&mut self) {
        for (id, _, _, status) in &mut self.module_statuses {
            if matches!(
                status,
                ModuleStatus::Passed | ModuleStatus::Warning(_) | ModuleStatus::Critical(_)
            ) {
                *status = ModuleStatus::from_findings(
                    self.issues.iter().filter(|issue| &issue.module_id == id),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ScanState;
    use crate::config::{AppConfig, ConfigStatus};
    use crate::engine::issue::{RiskScore, Severity};
    use crate::engine::runner::ScanEvent;
    use crate::utils::test_tmp::TempDir;

    fn finding(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "network",
            format!("Title {id}"),
            "Network",
            severity,
            RiskScore::Low,
            "",
            "",
            "",
            vec![],
        )
    }

    fn entry(id: &str) -> ArchivedFinding {
        ArchivedFinding {
            id: id.to_string(),
            title: format!("Title {id}"),
            archived_at: "2026-10-09".to_string(),
        }
    }

    fn ids(issues: &[Issue]) -> Vec<&str> {
        issues.iter().map(|issue| issue.id.as_str()).collect()
    }

    fn health(issues: &[Issue]) -> u8 {
        DiagnosticEngine::calculate_health_score(issues)
    }

    fn scanned() -> App {
        let mut app = App::new();
        app.issues = vec![
            finding("crit", Severity::Critical),
            finding("warn", Severity::Warning),
        ];
        app.scan.health_score = health(&app.issues);
        app.scan.last_timestamp = Some("2026-10-09 18:30:00".to_string());
        app
    }

    #[test]
    fn split_archive_unarchive_and_guards() {
        // split preserves relative order for both visible and archived slices.
        let issues = ["a", "b", "c", "d"].map(|id| finding(id, Severity::Warning));
        let (shown, archived) = split(issues, &[entry("d"), entry("b"), entry("gone")]);
        assert_eq!(ids(&shown), ["a", "c"]);
        assert_eq!(ids(&archived), ["b", "d"]);

        // Archiving removes from active list, records ISO date, and recalculates health.
        let mut app = scanned();
        let before = app.scan.health_score;
        app.archive_issue(0);
        assert_eq!(ids(&app.issues), ["warn"]);
        assert_eq!(ids(&app.scan.archived_issues), ["crit"]);
        assert_eq!(app.config.archived_findings.len(), 1);
        assert_eq!(app.config.archived_findings[0].id, "crit");
        assert!(
            chrono::NaiveDate::parse_from_str(
                &app.config.archived_findings[0].archived_at,
                "%Y-%m-%d"
            )
            .is_ok()
        );
        assert!(app.scan.health_score > before && app.scan.health_score == health(&app.issues));

        // Showing an archived finding again restores it immediately with original health.
        app.show_archived_again("crit");
        assert!(app.config.archived_findings.is_empty() && app.scan.archived_issues.is_empty());
        assert_eq!(ids(&app.issues), ["warn", "crit"]);
        assert_eq!(app.scan.health_score, before);

        // Unarchiving an ID absent from the last scan clears config entry without adding an issue.
        app.config.archived_findings.push(entry("elsewhere"));
        app.show_archived_again("elsewhere");
        assert!(app.config.archived_findings.is_empty());
        assert_eq!(ids(&app.issues), ["warn", "crit"]);

        // Fixed issues and any issue during an active repair run cannot be archived.
        let mut guarded = scanned();
        guarded.issues[0].is_fixed = true;
        guarded.archive_issue(0);
        guarded.repair.is_fixing = true;
        guarded.archive_issue(1);
        assert!(guarded.config.archived_findings.is_empty());
        assert_eq!(ids(&guarded.issues), ["crit", "warn"]);

        // Repair runs never target archived findings.
        let mut all_archived = scanned();
        all_archived.archive_issue(0);
        all_archived.archive_issue(0);
        all_archived.start_repairs();
        assert!(!all_archived.repair.is_fixing && all_archived.status_message.is_some());
    }

    #[tokio::test]
    async fn live_scan_filters_archived_and_new_scan_clears_both_lists() {
        let mut app = App::new();
        app.config.archived_findings.push(entry("crit"));
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        app.scan.event_rx = Some(rx);
        app.scan.is_scanning = true;
        tx.try_send(ScanEvent::ModuleFinished {
            module_id: "network".to_string(),
            issues: vec![
                finding("crit", Severity::Critical),
                finding("warn", Severity::Warning),
            ],
            not_checked: Vec::new(),
        })
        .unwrap();
        tx.try_send(ScanEvent::ScanCompleted {
            total_issues: 2,
            health_score: 0,
        })
        .unwrap();
        app.process_background_events();

        assert_eq!(ids(&app.issues), ["warn"]);
        assert_eq!(ids(&app.scan.archived_issues), ["crit"]);
        let network = app.module_statuses.iter().find(|m| m.0 == "network");
        assert_eq!(network.map(|m| &m.3), Some(&ModuleStatus::Warning(1)));
        assert_eq!(app.scan.health_score, health(&app.issues));

        // Starting a new scan clears both active and archived findings.
        app.engine = std::sync::Arc::new(DiagnosticEngine::with_modules(Vec::new()));
        app.start_scan();
        assert!(app.issues.is_empty() && app.scan.archived_issues.is_empty());
    }

    #[test]
    fn saved_and_background_scans_apply_current_archive_config_and_round_trip() {
        // App::build sorts by current archived_findings rather than what was archived on save.
        let saved = ScanState::new(
            0,
            vec![
                finding("crit", Severity::Critical),
                finding("warn", Severity::Warning),
            ],
            Vec::new(),
            None,
        )
        .with_archived(vec![finding("old", Severity::Warning)]);
        let mut config = AppConfig::default();
        config.archived_findings.push(entry("crit"));
        let app = App::build(config, ConfigStatus::Loaded, Some(saved), false);
        assert_eq!(ids(&app.issues), ["warn", "old"]);
        assert_eq!(ids(&app.scan.archived_issues), ["crit"]);
        assert_eq!(app.scan.health_score, health(&app.issues));

        // Background scan ingestion sorts the same way.
        let mut bg_app = App::new();
        bg_app.config.archived_findings.push(entry("crit"));
        bg_app.take_in_background_scan(ScanState::new(
            0,
            vec![
                finding("crit", Severity::Critical),
                finding("warn", Severity::Warning),
            ],
            Vec::new(),
            None,
        ));
        assert_eq!(ids(&bg_app.issues), ["warn"]);
        assert_eq!(ids(&bg_app.scan.archived_issues), ["crit"]);
        assert_eq!(bg_app.scan.health_score, health(&bg_app.issues));

        // Saved scan excludes archived findings from health_score and preserves them across reload.
        let mut app = scanned();
        app.archive_issue(0);
        let state = app.scan_to_save().expect("scan to save");
        assert_eq!(ids(&state.issues), ["warn"]);
        assert_eq!(ids(&state.archived_issues), ["crit"]);
        assert_eq!(
            state.health_score,
            health(&[finding("warn", Severity::Warning)])
        );

        let dir = TempDir::new("archive_scan");
        let path = dir.join("scan.json");
        state.save_to(&path).unwrap();
        let loaded = ScanState::load_from(&path);
        let mut reopened = App::build(app.config.clone(), ConfigStatus::Loaded, loaded, false);
        assert_eq!(ids(&reopened.issues), ["warn"]);
        assert_eq!(ids(&reopened.scan.archived_issues), ["crit"]);
        reopened.show_archived_again("crit");
        assert_eq!(ids(&reopened.issues), ["warn", "crit"]);
    }
}
