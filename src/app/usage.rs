//! Anonymous usage-data consent modal and redacted report assembly.

use super::state::{App, UsageConsentState};
use crate::config::AppConfig;
use crate::engine::runner::DiagnosticEngine;
use crate::modules::ModuleStatus;
use crate::utils::crash_log;
use crate::utils::usage_data::{self, CheckRepairCounts, RepairSummary, Report, ScanSummary};
use chrono::Utc;

const OTHER_CHECK: &str = "other";

// Only emit built-in module IDs; arbitrary IDs from saved JSON collapse to "other".
fn known_checks() -> Vec<String> {
    DiagnosticEngine::new(&AppConfig::default())
        .modules()
        .iter()
        .map(|m| m.id().to_string())
        .collect()
}

fn check_name<'a>(known: &'a [String], module_id: &str) -> &'a str {
    known
        .iter()
        .find(|c| c.as_str() == module_id)
        .map_or(OTHER_CHECK, String::as_str)
}

impl App {
    pub fn offers_usage_data(&self) -> bool {
        self.usage.receiver.is_some()
    }
    pub fn usage_consent(&self) -> Option<&UsageConsentState> {
        self.modals.usage_consent.as_ref()
    }
    pub fn is_first_start_modal_open(&self) -> bool {
        self.modals
            .usage_consent
            .as_ref()
            .is_some_and(|c| c.is_first_start)
    }
    pub fn usage_preview(&self) -> Option<&str> {
        self.modals.usage_preview.as_deref()
    }

    // Usage consent always starts unchecked on first start; updates stay deferred until Continue.
    pub fn open_first_start_modal(&mut self) {
        self.modals.usage_consent = Some(UsageConsentState {
            is_first_start: true,
            updates_checked: true,
            consent_checked: false,
        });
    }

    pub fn open_usage_question(&mut self) {
        if self.offers_usage_data() {
            self.modals.usage_consent = Some(UsageConsentState {
                is_first_start: false,
                updates_checked: true,
                consent_checked: true,
            });
        }
    }

    pub fn set_first_start_updates_checked(&mut self, checked: bool) {
        if let Some(c) = self.modals.usage_consent.as_mut()
            && c.is_first_start
        {
            c.updates_checked = checked;
        }
    }

    pub fn set_usage_consent_checked(&mut self, checked: bool) {
        if let Some(c) = self.modals.usage_consent.as_mut() {
            c.consent_checked = checked;
        }
    }

    pub fn confirm_usage_question(&mut self) {
        if let Some(c) = self.modals.usage_consent {
            self.finish_usage_modal(c.consent_checked, c.updates_checked);
        }
    }

    pub fn answer_usage_question(&mut self, share: bool) {
        self.finish_usage_modal(share, share);
    }

    fn finish_usage_modal(&mut self, share: bool, check_updates: bool) {
        let Some(consent) = self.modals.usage_consent.take() else {
            return;
        };
        self.modals.usage_preview = None;
        self.config.share_usage_data = share && self.offers_usage_data();
        if consent.is_first_start {
            self.config.check_for_updates = check_updates;
        }
        let said = if consent.is_first_start {
            match (self.config.check_for_updates, self.config.share_usage_data) {
                (true, true) => {
                    "Update checks and anonymous usage data are on. Settings > General changes these anytime."
                }
                (true, false) => {
                    "Automatic update checks are on; no usage data is sent. Settings > General changes these anytime."
                }
                (false, true) => {
                    "Automatic update checks are off; anonymous usage data is on. Settings > General changes these anytime."
                }
                (false, false) => {
                    "Update checks and usage data are off. Settings > General can switch them on."
                }
            }
        } else if self.config.share_usage_data {
            "Anonymous usage data is on. Settings > General switches it off."
        } else {
            "No usage data is sent. Settings > General can switch it on."
        };
        self.status_message = Some(match self.persist_config() {
            None => said.to_string(),
            Some(e) => format!("{said} The choice could not be saved: {e}"),
        });
        if std::mem::take(&mut self.update.deferred_startup_check) && self.config.check_for_updates
        {
            self.start_update_check();
        }
        if std::mem::take(&mut self.overlays.deferred_crash_check) {
            self.start_crash_check();
        }
    }

    pub fn open_usage_preview(&mut self) {
        let shown = self.scan_usage_report().shown(
            &self.usage.session,
            Utc::now(),
            &crash_log::windows_build(),
        );
        self.modals.usage_preview = Some(shown);
    }

    pub fn close_usage_preview(&mut self) {
        self.modals.usage_preview = None;
    }

    pub(super) fn scan_usage_report(&self) -> Report {
        let known = known_checks();
        let found: Vec<&str> = self
            .issues
            .iter()
            .map(|i| check_name(&known, &i.module_id))
            .collect();
        let failed: Vec<&str> = self
            .module_statuses
            .iter()
            .filter(|s| matches!(s.3, ModuleStatus::Failed(_)))
            .map(|s| check_name(&known, &s.0))
            .collect();
        let not_checked: Vec<&str> = self
            .scan
            .not_checked
            .iter()
            .map(|n| check_name(&known, &n.module_id))
            .collect();
        let slowest_check = self
            .scan
            .module_progress_list
            .iter()
            .filter_map(|m| m.duration.map(|d| (m.id.as_str(), d)))
            .max_by_key(|(_, d)| *d)
            .map(|(id, d)| (check_name(&known, id), d.as_secs()));
        Report::scan(&ScanSummary {
            advanced: self.config.advanced_mode,
            seconds: self.scan.duration.map_or(0, |d| d.as_secs()),
            health: self.health_score(),
            found: &found,
            failed_checks: &failed,
            not_checked: &not_checked,
            slowest_check,
        })
    }

    pub(super) fn repair_usage_report(&self) -> Option<Report> {
        if self.dry_run || (self.repair.tally.is_empty() && !self.repair.vss_failed) {
            return None;
        }
        let known = known_checks();
        let mut by_check = std::collections::BTreeMap::new();
        for (module_id, c) in &self.repair.tally {
            let e: &mut CheckRepairCounts = by_check
                .entry(check_name(&known, module_id).to_string())
                .or_default();
            e.repaired += c.repaired;
            e.failed += c.failed;
            e.cancelled += c.cancelled;
        }
        let slowest = self
            .repair
            .slowest
            .as_ref()
            .map(|(m, fix, secs)| (check_name(&known, m).to_string(), fix.clone(), *secs));
        Some(Report::repair(&RepairSummary {
            advanced: self.config.advanced_mode,
            seconds: self.repair.started_at.map_or(0, |s| s.elapsed().as_secs()),
            selected: self.repair.total_to_fix as u64,
            remaining: self.repair.remaining_on_cancel,
            vss_seconds: self.repair.vss_seconds,
            vss_failed: self.repair.vss_failed,
            by_check,
            slowest,
            failed_fix: self.repair.last_failed.clone(),
            cancelled_fix: self.repair.cancelled_fix.clone(),
        }))
    }

    pub(super) fn report_usage(&mut self, report: Report) {
        if !self.config.share_usage_data {
            return;
        }
        let Some(receiver) = self.usage.receiver else {
            return;
        };
        let now = Utc::now();
        if now - self.usage.session_since > chrono::Duration::days(1) {
            self.usage.session = usage_data::new_session(now);
            self.usage.session_since = now;
        }
        let sent = report.json(&self.usage.session, now, &crash_log::windows_build());
        self.usage.last_report = Some(sent.to_string());
        self.host.send_usage_data(receiver, sent.to_string());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::{InertDesktopHost, ScanState, test_helpers::test_issue};
    use crate::config::ConfigStatus;
    use crate::engine::issue::Severity;
    use crate::utils::usage_data::Receiver;
    use std::sync::Arc;

    pub(crate) const RECEIVER: Receiver = Receiver {
        where_it_goes: "To an example server in Germany, which does not store your IP address.",
        url: "https://usage.example.test/api/v0/events",
        app_key: "A-EU-0000000000",
    };

    #[test]
    fn first_start_and_usage_consent_gates() {
        let mut app = App::opening(
            AppConfig::default(),
            ConfigStatus::Missing,
            None,
            Arc::new(InertDesktopHost),
        );
        app.usage.receiver = Some(RECEIVER);
        assert!(app.is_first_start_modal_open() && !app.config.share_usage_data);
        app.start_update_check();
        app.start_crash_check();
        assert!(app.update.deferred_startup_check && app.overlays.deferred_crash_check);

        // Continue untouched leaves usage sharing off; Esc turns both off.
        let mut esc = App::opening(
            AppConfig::default(),
            ConfigStatus::Missing,
            None,
            Arc::new(InertDesktopHost),
        );
        esc.start_update_check();
        crate::app::handle_key(&mut esc, crate::app::Key::Esc);
        assert!(
            !esc.config.check_for_updates
                && !esc.config.share_usage_data
                && !esc.update.deferred_startup_check
        );

        app.confirm_usage_question();
        assert!(app.config.check_for_updates && !app.config.share_usage_data);

        // Non-first-start openings never trigger modal.
        let scan = ScanState::new(0, Vec::new(), Vec::new(), None);
        for (status, saved) in [
            (ConfigStatus::Missing, Some(scan.clone())),
            (ConfigStatus::Loaded, None),
            (
                ConfigStatus::Corrupt {
                    error: "bad".into(),
                    quarantined: None,
                },
                None,
            ),
        ] {
            let a = App::opening(
                AppConfig::default(),
                status,
                saved,
                Arc::new(InertDesktopHost),
            );
            assert!(a.usage_consent().is_none() && !a.config.share_usage_data);
        }

        // Settings consent modal: Esc declines without touching updates; Continue persists.
        let mut s = App::new();
        s.usage.receiver = Some(RECEIVER);
        s.config.check_for_updates = true;
        s.open_usage_question();
        crate::app::handle_key(&mut s, crate::app::Key::Esc);
        assert!(!s.config.share_usage_data && s.config.check_for_updates);
        s.open_usage_question();
        s.confirm_usage_question();
        assert!(s.config.share_usage_data);
        // Without an active modal, answer_usage_question is ignored.
        let mut idle = App::new();
        idle.usage.receiver = Some(RECEIVER);
        idle.answer_usage_question(true);
        assert!(!idle.config.share_usage_data);
    }

    #[test]
    fn receiver_consent_redaction_and_session_rotation() {
        let mut no_recv = App::new();
        no_recv.usage.receiver = None;
        no_recv.config.share_usage_data = true;
        let r = no_recv.scan_usage_report();
        no_recv.report_usage(r);
        assert_eq!(no_recv.usage.last_report, None);

        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        let r = app.scan_usage_report();
        app.report_usage(r);
        assert_eq!(app.usage.last_report, None);

        app.config.share_usage_data = true;
        let mut pii = test_issue(r"dev_USB\VID_046D", r"C:\Users\Bob", Severity::Warning);
        pii.title = "Logitech Bob".into();
        app.issues = vec![pii, test_issue("dns", "network", Severity::Info)];
        app.repair.tally.insert(
            "DESKTOP-BOB".into(),
            CheckRepairCounts {
                repaired: 1,
                failed: 0,
                cancelled: 0,
            },
        );
        app.dry_run = true;
        assert!(app.repair_usage_report().is_none());
        app.dry_run = false;

        app.open_usage_preview();
        let preview = app.usage_preview().unwrap().to_string();
        assert!(preview.contains("\"found_network\": 1") && !preview.contains("Bob"));
        app.close_usage_preview();

        for report in [app.scan_usage_report(), app.repair_usage_report().unwrap()] {
            app.report_usage(report);
            let raw = app.usage.last_report.take().unwrap();
            for secret in ["Bob", "BOB", "VID_046D", "Logitech"] {
                assert!(!raw.contains(secret), "{secret} leaked in {raw}");
            }
            assert!(raw.contains("_other\""), "{raw}");
        }
        assert!(
            known_checks()
                .iter()
                .all(|c| c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'))
        );

        let first = app.usage.session.clone();
        app.usage.session_since = Utc::now() - chrono::Duration::days(2);
        let r = app.scan_usage_report();
        app.report_usage(r);
        assert_ne!(app.usage.session, first);
    }
}
