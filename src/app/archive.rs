//! Archived findings sorted out of `App::issues` on ingest and restorable in Settings.

use super::state::App;
use crate::config::ArchivedFinding;
use crate::engine::issue::Issue;
use crate::modules::ModuleStatus;

pub fn split(
    issues: impl IntoIterator<Item = Issue>,
    archived: &[ArchivedFinding],
) -> (Vec<Issue>, Vec<Issue>) {
    issues
        .into_iter()
        .partition(|issue| !archived.iter().any(|entry| entry.id == issue.id))
}

impl App {
    pub fn archive_issue(&mut self, index: usize) {
        if self.is_busy() {
            return;
        }
        let Some(issue) = self.issues.get(index).filter(|i| !i.is_fixed) else {
            return;
        };
        let title = issue.title.clone();
        if !self
            .config
            .archived_findings
            .iter()
            .any(|e| e.id == issue.id)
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

    pub fn show_archived_again(&mut self, id: &str) {
        if self.is_busy() {
            return;
        }
        self.config.archived_findings.retain(|e| e.id != id);
        let (back, still): (Vec<Issue>, Vec<Issue>) =
            std::mem::take(&mut self.scan.archived_issues)
                .into_iter()
                .partition(|i| i.id == id);
        self.scan.archived_issues = still;
        let msg = back.first().map_or_else(
            || "It returns with the next scan.".to_string(),
            |i| format!("Shown again: {}.", i.title),
        );
        self.issues.extend(back);
        let unsaved = self.archive_changed();
        self.status_message = Some(format!("{msg}{unsaved}"));
    }

    fn archive_changed(&mut self) -> String {
        self.scan.last_diff = None;
        self.overlays.ai_copied_at = None;
        self.recount_module_statuses();
        self.clamp_filtered_selection();
        self.save_scan_state();
        self.persist_config().map_or_else(String::new, |e| {
            format!(" The archive could not be saved: {e}")
        })
    }

    pub(super) fn recount_module_statuses(&mut self) {
        for (id, _, _, status) in &mut self.module_statuses {
            if matches!(
                status,
                ModuleStatus::Passed | ModuleStatus::Warning(_) | ModuleStatus::Critical(_)
            ) {
                *status =
                    ModuleStatus::from_findings(self.issues.iter().filter(|i| &i.module_id == id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{InertDesktopHost, ScanState, test_helpers::test_issue};
    use crate::config::ConfigStatus;
    use crate::engine::issue::Severity;
    use crate::engine::runner::{DiagnosticEngine, ScanEvent};
    use crate::engine::scan_diff::{ScanDiff, ScanSnapshot};
    use crate::utils::test_tmp::TempDir;

    fn entry(id: &str) -> ArchivedFinding {
        ArchivedFinding {
            id: id.into(),
            title: id.into(),
            archived_at: "2026-10-09".into(),
        }
    }
    fn ids(issues: &[Issue]) -> Vec<&str> {
        issues.iter().map(|i| i.id.as_str()).collect()
    }
    fn scanned() -> App {
        let mut app = App::new();
        app.issues = vec![
            test_issue("crit", "network", Severity::Critical),
            test_issue("warn", "network", Severity::Warning),
        ];
        app.scan.last_timestamp = Some("2026-10-09 18:30:00".into());
        app
    }

    #[test]
    fn split_archive_unarchive_diff_clear_and_guards() {
        let (shown, arch) = split(
            ["a", "b", "c"].map(|id| test_issue(id, "network", Severity::Warning)),
            &[entry("b"), entry("gone")],
        );
        assert_eq!((ids(&shown), ids(&arch)), (vec!["a", "c"], vec!["b"]));

        let mut app = scanned();
        let diff = ScanDiff::compute(
            &ScanSnapshot::from_issues_at(&app.issues[..1], 75, "2026-10-09 18:00:00"),
            &ScanSnapshot::from_issues_at(&app.issues, 65, "2026-10-09 18:30:00"),
        );
        let before = app.health_score();
        app.scan.last_diff = Some(diff.clone());
        app.archive_issue(0);
        assert_eq!(
            (
                ids(&app.issues),
                ids(&app.scan.archived_issues),
                app.scan.last_diff.clone()
            ),
            (vec!["warn"], vec!["crit"], None)
        );
        assert!(app.health_score() > before);

        app.scan.last_diff = Some(diff);
        app.show_archived_again("crit");
        assert!(app.config.archived_findings.is_empty() && app.scan.last_diff.is_none());
        assert_eq!(app.health_score(), before);

        let mut guarded = scanned();
        guarded.issues[0].is_fixed = true;
        guarded.archive_issue(0);
        guarded.repair.is_fixing = true;
        guarded.archive_issue(1);
        assert!(guarded.config.archived_findings.is_empty());
    }

    #[tokio::test]
    async fn live_scan_filters_archived_and_round_trips() {
        let mut app = App::new();
        app.config.archived_findings.push(entry("crit"));
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        app.scan.event_rx = Some(rx);
        app.scan.is_scanning = true;
        tx.try_send(ScanEvent::ModuleFinished {
            module_id: "network".into(),
            issues: vec![
                test_issue("crit", "network", Severity::Critical),
                test_issue("warn", "network", Severity::Warning),
            ],
            not_checked: vec![],
        })
        .unwrap();
        tx.try_send(ScanEvent::ScanCompleted {
            total_issues: 2,
            health_score: 0,
        })
        .unwrap();
        app.process_background_events();
        assert_eq!(
            (ids(&app.issues), ids(&app.scan.archived_issues)),
            (vec!["warn"], vec!["crit"])
        );

        let dir = TempDir::new("archive_rt");
        let path = dir.join("scan.json");
        app.scan_to_save().unwrap().save_to(&path).unwrap();
        let reopened = App::build(
            app.config.clone(),
            ConfigStatus::Loaded,
            ScanState::load_from(&path),
            std::sync::Arc::new(InertDesktopHost),
        );
        assert_eq!(
            (ids(&reopened.issues), ids(&reopened.scan.archived_issues)),
            (vec!["warn"], vec!["crit"])
        );

        app.engine = std::sync::Arc::new(DiagnosticEngine::with_modules(Vec::new()));
        app.start_scan();
        assert!(app.issues.is_empty() && app.scan.archived_issues.is_empty());
    }
}
